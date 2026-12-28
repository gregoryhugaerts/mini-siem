from typing import TypeVar

from fastapi import HTTPException
from sqlmodel import Session, SQLModel, func, select

from mini_siem.models import engine

T = TypeVar("T", bound=SQLModel)


def get_session():
    """FastAPI dependency: one database session per request."""
    with Session(engine) as session:
        yield session


def get_or_404(session: Session, model: type[T], id: int) -> T:
    """The row with that id, or a 404 such as "Rule not found"."""
    row = session.get(model, id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"{model.__name__} not found")
    return row


def save(session: Session, row: T) -> T:
    """Stores the row and reloads it (to get its id and defaults)."""
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


def count_rows(session: Session, statement) -> int:
    """How many rows the select returns."""
    return session.exec(select(func.count()).select_from(statement.subquery())).one()
