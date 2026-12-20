from contextlib import asynccontextmanager
from typing import cast

import lark
from fastapi import Depends, FastAPI, HTTPException
from sqlmodel import Session, select

from mini_siem.models import (
    Event,
    Source,
    SourceCreate,
    SourceUpdate,
    create_database,
    engine,
)
from mini_siem.parser import QueryError, generate_event_sql_query, parser


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_database()
    yield


app = FastAPI(lifespan=lifespan)


def get_session():
    with Session(engine) as session:
        yield session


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
    response_description="Number of events stored",
    response_model=dict[str, int],
    status_code=201,
)
def add_event(
    events: Event | list[Event],
    session: Session = Depends(get_session),
):
    if not isinstance(events, list):
        events = cast(list[Event], [events])
    for event in events:
        db_event = Event.model_validate(event)
        session.add(db_event)
    session.commit()
    return {"created": len(events)}


@app.get(
    "/events",
    tags=["event"],
    summary="Get all events",
    response_description="List of events",
    response_model=list[Event],
)
def get_events(session: Session = Depends(get_session)):
    events = session.exec(select(Event)).all()
    return events


@app.get(
    "/events/search",
    tags=["event"],
    summary="Search events by query",
    response_description="List of matching events",
    response_model=list[Event],
    responses={400: {"description": "The query is invalid"}},
)
def search_events(
    query: str,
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
    return session.exec(sql_query).all()


@app.get(
    "/events/{event_id}",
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
