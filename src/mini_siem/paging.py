"""Paging through event results, newest first.

Two ways to ask for the next page:

* ``offset``: skip that many matching events. Simple, but while new events
  arrive, every page shifts: the same event can show up twice and others
  get skipped.
* ``cursor``: continue straight after the last event of the previous page,
  using the ``next_cursor`` that page returned. New events never shift it,
  so following the cursors visits every event that existed at the start
  exactly once. Use this to read everything, or for live data.

Order is timestamp (newest first, events without one last), then id, so
events sharing a timestamp still have one fixed order.
"""

import base64
import binascii
import json
from datetime import datetime

from fastapi import HTTPException, Query
from sqlalchemy import ColumnElement
from sqlalchemy.sql.expression import UnaryExpression
from sqlalchemy.sql.operators import custom_op
from sqlmodel import Session, and_, func, or_, select
from sqlmodel.sql._expression_select_cls import SelectOfScalar

from mini_siem.models import Event, EventPage

MAX_PAGE_SIZE = 1000
Limit = Query(100, ge=1, le=MAX_PAGE_SIZE, description="Events per page")
Offset = Query(0, ge=0, description="Matching events to skip (use cursor for live data)")
Cursor = Query(
    None,
    description="The next_cursor of the previous page: continue right after it",
)

_ORDER = (Event.timestamp.desc().nulls_last(), Event.id.desc())

# With only a few matches, finding them first and then sorting is faster than
# walking through all events from the newest and testing each. The + stops
# SQLite from doing the latter; it doesn't change the order.
FEW_MATCHES = 1000
_ORDER_FEW = (UnaryExpression(Event.timestamp, operator=custom_op("+")).desc().nulls_last(), Event.id.desc())


def encode_cursor(event: Event) -> str:
    position = {"t": event.timestamp.isoformat() if event.timestamp else None, "i": event.id}
    return base64.urlsafe_b64encode(json.dumps(position).encode()).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime | None, int]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        position = json.loads(raw)
        timestamp = None if position["t"] is None else datetime.fromisoformat(position["t"])
        event_id = position["i"]
        if not isinstance(event_id, int) or isinstance(event_id, bool):
            raise ValueError("id")
        return timestamp, event_id
    except (binascii.Error, ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid cursor.") from exc


def _after(timestamp: datetime | None, event_id: int) -> ColumnElement[bool]:
    """Events that come after (timestamp, id) in the newest-first order."""
    if timestamp is None:
        # Already among the events without a timestamp, which come last.
        return and_(Event.timestamp.is_(None), Event.id < event_id)
    return or_(
        Event.timestamp < timestamp,
        and_(Event.timestamp == timestamp, Event.id < event_id),
        Event.timestamp.is_(None),
    )


def paginate(
    session: Session,
    statement: SelectOfScalar[Event],
    limit: int,
    offset: int = 0,
    cursor: str | None = None,
) -> EventPage:
    """Runs an event query one page at a time, newest events first."""
    if cursor is not None and offset:
        raise HTTPException(status_code=400, detail="Use either cursor or offset, not both.")
    total = session.exec(select(func.count()).select_from(statement.subquery())).one()

    page = statement
    if cursor is not None:
        page = page.where(_after(*_decode_cursor(cursor)))
    # One extra row tells whether there's a next page.
    order = _ORDER_FEW if total <= FEW_MATCHES else _ORDER
    rows = list(session.exec(page.order_by(*order).limit(limit + 1).offset(offset)).all())
    items = rows[:limit]
    return EventPage(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        next_cursor=encode_cursor(items[-1]) if len(rows) > limit else None,
    )
