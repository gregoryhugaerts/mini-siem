from contextlib import asynccontextmanager

import lark
from fastapi import Depends, FastAPI, HTTPException, Query
from sqlmodel import Session, func, select
from sqlmodel.sql._expression_select_cls import SelectOfScalar

from mini_siem import auth
from mini_siem.auth import current_user
from mini_siem.db import get_session
from mini_siem.models import (
    Event,
    EventCreate,
    EventPage,
    Source,
    SourceCreate,
    SourceUpdate,
    create_database,
)
from mini_siem.parser import QueryError, generate_event_sql_query, parser
from mini_siem.security import require_api_key


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_database()
    yield


# Every endpoint needs the X-API-Key header (see mini_siem.security). Those
# that show or change data also need a logged-in user (see mini_siem.auth);
# ingestion (POST /sources, POST /events) works with the API key alone, so
# collectors and scripts can send events.
app = FastAPI(lifespan=lifespan, dependencies=[Depends(require_api_key)])
app.include_router(auth.router)

USER_REQUIRED = [Depends(current_user)]


@app.post(
    "/sources",
    tags=["source"],
    summary="Add a new source",
    response_description="The created source",
    response_model=Source,
    status_code=201,
)
def add_source(source: SourceCreate, session: Session = Depends(get_session)):
    db_source = Source.model_validate(source)
    session.add(db_source)
    session.commit()
    session.refresh(db_source)
    return db_source


@app.get(
    "/sources",
    dependencies=USER_REQUIRED,
    tags=["source"],
    summary="Get all sources",
    response_description="List of sources",
    response_model=list[Source],
)
def get_sources(session: Session = Depends(get_session)):
    sources = session.exec(select(Source)).all()
    return sources


@app.get(
    "/sources/{source_id}",
    dependencies=USER_REQUIRED,
    tags=["source"],
    summary="Get a source by ID",
    response_description="Source details",
    response_model=Source,
)
def get_source(source_id: int, session: Session = Depends(get_session)):
    source = session.get(Source, source_id)
    if source is None:
        raise HTTPException(status_code=404, detail="Source not found")
    return source


@app.patch(
    "/sources/{source_id}",
    dependencies=USER_REQUIRED,
    tags=["source"],
    summary="Update a source",
    response_description="Updated source",
    response_model=Source,
)
def update_source(
    source_id: int,
    source: SourceUpdate,
    session: Session = Depends(get_session),
):
    db_source = session.get(Source, source_id)
    if db_source is None:
        raise HTTPException(status_code=404, detail="Source not found")
    source_data = source.model_dump(exclude_unset=True)
    db_source.sqlmodel_update(source_data)
    session.add(db_source)
    session.commit()
    session.refresh(db_source)
    return db_source


@app.post(
    "/events",
    tags=["event"],
    summary="Add a new event or a list of events",
    description=(
        "Timestamps may be ISO-8601 strings (an offset is optional; none means UTC) "
        "or Unix epoch seconds, and are stored in UTC. If any event in a list is "
        "invalid, none are stored and the 422 response says which one."
    ),
    response_description="Number of events stored",
    response_model=dict[str, int],
    status_code=201,
)
def add_event(
    events: EventCreate | list[EventCreate],
    session: Session = Depends(get_session),
):
    if not isinstance(events, list):
        events = [events]
    session.add_all(Event.model_validate(event) for event in events)
    session.commit()
    return {"created": len(events)}


# Shared paging parameters for the event list endpoints.
MAX_PAGE_SIZE = 1000
Limit = Query(100, ge=1, le=MAX_PAGE_SIZE, description="Events per page")
Offset = Query(0, ge=0, description="Matching events to skip")


def _paginate(
    session: Session, statement: SelectOfScalar[Event], limit: int, offset: int
) -> EventPage:
    """Runs an event query one page at a time, newest events first.

    Ordering by id as well as timestamp keeps the order stable when several
    events share a timestamp, so no event shows up on two pages or none.
    """
    total = session.exec(select(func.count()).select_from(statement.subquery())).one()
    items = session.exec(
        statement.order_by(Event.timestamp.desc().nulls_last(), Event.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return EventPage(items=list(items), total=total, limit=limit, offset=offset)


@app.get(
    "/events",
    dependencies=USER_REQUIRED,
    tags=["event"],
    summary="List events, newest first",
    response_description="One page of events",
    response_model=EventPage,
)
def get_events(
    limit: int = Limit,
    offset: int = Offset,
    session: Session = Depends(get_session),
):
    return _paginate(session, select(Event), limit, offset)


@app.get(
    "/events/search",
    dependencies=USER_REQUIRED,
    tags=["event"],
    summary="Search events by query",
    response_description="One page of matching events, newest first",
    response_model=EventPage,
    responses={400: {"description": "The query is invalid"}},
)
def search_events(
    query: str,
    limit: int = Limit,
    offset: int = Offset,
    session: Session = Depends(get_session),
):
    try:
        sql_query = generate_event_sql_query(parser.parse(query))
    except lark.exceptions.UnexpectedInput as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid query at column {exc.column}: {query!r}",
        ) from exc
    except QueryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _paginate(session, sql_query, limit, offset)


@app.get(
    "/events/{event_id}",
    dependencies=USER_REQUIRED,
    response_model=Event,
    tags=["event"],
    summary="Retrieve an event by ID",
    description="Get a single event by its unique ID",
    response_description="The retrieved event",
    responses={404: {"description": "Event not found"}},
)
def get_event(event_id: int, session: Session = Depends(get_session)):
    event = session.get(Event, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


def main():
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
