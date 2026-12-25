"""Detection rules: running them, and trying them against history.

A rule is a saved query that runs every `interval` (mini_siem.scheduler):

* **Filter rule** (no `| stats`): each run looks at the events that arrived
  since the previous run (by event id, so late or back-dated events are
  still seen, and no event is looked at twice) and raises one alert if any
  match.
* **Stats rule**: each run computes the stats over events with a timestamp
  in the last `window` (default: the interval) and raises one alert per
  result row. A row whose groups (its `by` values and `span` bucket) already
  raised an alert within the window is skipped, so a lasting condition
  alerts once per window instead of on every run.

A backtest replays the runs over stored events to show how often a rule
would have alerted, for saved rules and for drafts.
"""

import json
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import Integer, and_, cast as sql_cast
from sqlmodel import Session, func, select

from mini_siem import stats
from mini_siem.models import (
    Alert,
    BacktestAlert,
    BacktestResult,
    Event,
    Rule,
    duration_seconds,
)
from mini_siem.parser import CompiledQuery, QueryError, compile_query

MAX_ROWS_PER_RUN = 200  # stats rows (alerts) one run may raise
MAX_BACKTEST_RUNS = 2000
BACKTEST_SAMPLE = 20


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass
class Found:
    """Something a run would alert on."""

    summary: str
    count: int
    query: str | None
    key: str = ""
    row: dict | None = None


def check(query: str) -> CompiledQuery:
    """Compiles a rule query, raising QueryError or a lark syntax error."""
    compiled = compile_query(query, text_index=False)
    if compiled.is_stats:
        stats.build(compiled)  # checks the pipeline too
    return compiled


def _window_seconds(interval: str, window: str | None) -> int:
    return duration_seconds(window or interval)


def _iso(moment: datetime) -> str:
    return '"%s"' % moment.isoformat()


# Filter rules -----------------------------------------------------------------


def _filter_matches(session: Session, compiled: CompiledQuery, *conditions) -> tuple[int, int | None, int | None]:
    statement = select(func.count(), func.min(Event.id), func.max(Event.id)).select_from(Event)
    where = [c for c in (compiled.where, *conditions) if c is not None]
    if where:
        statement = statement.where(and_(*where))
    return session.exec(statement).one()


def _with_filter(text: str | None, extra: str) -> str:
    return "(%s) and %s" % (text, extra) if text else extra


def _filter_found(compiled: CompiledQuery, count: int, extra: str) -> Found:
    return Found(
        summary="%d matching event%s" % (count, "" if count == 1 else "s"),
        count=count,
        query=_with_filter(compiled.filter_text, extra),
    )


# Stats rules ------------------------------------------------------------------


def _in_window(compiled: CompiledQuery, start: datetime, end: datetime) -> CompiledQuery:
    """The query restricted to timestamps in [start, end)."""
    window = and_(Event.timestamp >= start, Event.timestamp < end)
    where = window if compiled.where is None else and_(compiled.where, window)
    text = _with_filter(compiled.filter_text, "timestamp >= %s and timestamp < %s" % (_iso(start), _iso(end)))
    return CompiledQuery(where, text, compiled.stages)


def _format(value) -> str:
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, float):
        return ("%.2f" % value).rstrip("0").rstrip(".") if math.isfinite(value) else str(value)
    return str(value)


def _stats_found(session: Session, compiled: CompiledQuery, start: datetime, end: datetime) -> list[Found]:
    windowed = _in_window(compiled, start, end)
    plan = stats.build(windowed)
    page = stats.run(session, plan, MAX_ROWS_PER_RUN, 0)
    found = []
    for row, query in zip(page.rows, page.row_queries):
        groups = {c.name: row[c.name] for c in plan.groups}
        key = json.dumps(groups, default=_format, sort_keys=True)
        if query is not None:
            count = session.exec(
                select(func.count()).select_from(compile_query(query, text_index=False).events().subquery())
            ).one()
        else:
            count = 0
        summary = ", ".join("%s = %s" % (name, _format(value)) for name, value in row.items())
        stored = json.loads(json.dumps(row, default=lambda v: v.isoformat() if isinstance(v, datetime) else str(v)))
        found.append(Found(summary, count, query, key, stored))
    return found


# Running a saved rule ---------------------------------------------------------


def run_rule(session: Session, rule: Rule, now: datetime | None = None) -> list[Alert]:
    """Runs a rule once, stores the alerts it raises and returns them.
    A failing rule records the error on the rule instead of raising."""
    now = now or utcnow()
    alerts: list[Alert] = []
    try:
        compiled = check(rule.query)
        if compiled.is_stats:
            seconds = _window_seconds(rule.interval, rule.window)
            start = now - timedelta(seconds=seconds)
            recent = {
                a.key
                for a in session.exec(
                    select(Alert).where(Alert.rule_id == rule.id, Alert.created_at >= start)
                ).all()
            }
            for found in _stats_found(session, compiled, start, now):
                if found.key in recent:
                    continue
                recent.add(found.key)
                alerts.append(_alert(rule, found, now, start, now))
        else:
            newest = session.exec(select(func.max(Event.id))).one() or 0
            if newest > rule.last_event_id:
                count, first_id, last_id = _filter_matches(
                    session, compiled, Event.id > rule.last_event_id, Event.id <= newest
                )
                if count:
                    extra = "id >= %d and id <= %d" % (first_id, last_id)
                    alerts.append(_alert(rule, _filter_found(compiled, count, extra), now, None, now))
            rule.last_event_id = newest
        rule.last_error = None
    except Exception as exc:  # noqa: BLE001  a broken rule mustn't stop the others
        session.rollback()
        alerts = []
        rule.last_error = "%s: %s" % (type(exc).__name__, exc)
    rule.last_run_at = now
    session.add(rule)
    session.add_all(alerts)
    session.commit()
    for alert in alerts:
        session.refresh(alert)
    return alerts


def _alert(rule: Rule, found: Found, now: datetime, start: datetime | None, end: datetime) -> Alert:
    return Alert(
        rule_id=rule.id,
        created_at=now,
        severity=rule.severity,
        title=rule.name,
        summary=found.summary,
        count=found.count,
        row=found.row,
        query=found.query,
        key=found.key,
        window_start=start,
        window_end=end,
    )


def is_due(rule: Rule, now: datetime) -> bool:
    if not rule.enabled:
        return False
    if rule.last_run_at is None:
        return True
    return now - rule.last_run_at >= timedelta(seconds=duration_seconds(rule.interval))


def run_due_rules(session: Session, now: datetime | None = None) -> int:
    """Runs every enabled rule whose interval has passed; returns how many alerts they raised."""
    now = now or utcnow()
    raised = 0
    for rule in session.exec(select(Rule).where(Rule.enabled == True)).all():  # noqa: E712
        if is_due(rule, now):
            raised += len(run_rule(session, rule, now))
    return raised


def newest_event_id(session: Session) -> int:
    return session.exec(select(func.max(Event.id))).one() or 0


# Backtests --------------------------------------------------------------------


def backtest(
    session: Session,
    query: str,
    interval: str,
    window: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> BacktestResult:
    """How often the rule would have alerted, running every interval from
    `since` to `until` (default: the oldest to the newest stored event).

    Filter rules are replayed by event timestamp, since stored events
    don't record when they arrived: each run covers the events stamped in
    the interval before it.
    """
    compiled = check(query)
    step = duration_seconds(interval)
    if since is None or until is None:
        oldest, newest = session.exec(select(func.min(Event.timestamp), func.max(Event.timestamp))).one()
        since = since or oldest
        until = until or (newest + timedelta(seconds=1) if newest else None)
    if since is None or until is None or until <= since:
        return BacktestResult(since=since, until=until, runs=0, alerts=0, events=0, first=[])
    runs = math.ceil((until - since).total_seconds() / step)

    if not compiled.is_stats:
        return _backtest_filter(session, compiled, since, until, step, runs)

    if runs > MAX_BACKTEST_RUNS:
        raise QueryError(
            "That's %d runs; a backtest does at most %d. Use a longer interval or a shorter time range."
            % (runs, MAX_BACKTEST_RUNS)
        )
    seconds = _window_seconds(interval, window)
    last_alert: dict[str, datetime] = {}
    first: list[BacktestAlert] = []
    alerts = 0
    for i in range(1, runs + 1):
        end = since + timedelta(seconds=step * i)
        start = end - timedelta(seconds=seconds)
        for found in _stats_found(session, compiled, start, end):
            previous = last_alert.get(found.key)
            if previous is not None and previous >= start:
                continue
            last_alert[found.key] = end
            alerts += 1
            if len(first) < BACKTEST_SAMPLE:
                first.append(BacktestAlert(at=end, summary=found.summary, count=found.count, query=found.query))
    events, _, _ = _filter_matches(session, compiled, Event.timestamp >= since, Event.timestamp < until)
    return BacktestResult(since=since, until=until, runs=runs, alerts=alerts, events=events, first=first)


def _backtest_filter(session, compiled, since, until, step, runs) -> BacktestResult:
    # One query: matching events per interval, by the interval's start.
    epoch = sql_cast(func.strftime("%s", Event.timestamp), Integer)
    origin = int(since.replace(tzinfo=timezone.utc).timestamp())
    bucket = epoch - (epoch - origin) % step
    statement = select(bucket, func.count(), func.min(Event.id), func.max(Event.id)).where(
        Event.timestamp >= since, Event.timestamp < until
    )
    if compiled.where is not None:
        statement = statement.where(compiled.where)
    rows = session.exec(statement.group_by(bucket).order_by(bucket)).all()
    first = []
    for start_epoch, count, _, _ in rows[:BACKTEST_SAMPLE]:
        start = datetime.fromtimestamp(start_epoch, tz=timezone.utc).replace(tzinfo=None)
        end = start + timedelta(seconds=step)
        extra = "timestamp >= %s and timestamp < %s" % (_iso(start), _iso(end))
        found = _filter_found(compiled, count, extra)
        first.append(BacktestAlert(at=end, summary=found.summary, count=count, query=found.query))
    return BacktestResult(
        since=since, until=until, runs=runs, alerts=len(rows), events=sum(r[1] for r in rows), first=first
    )
