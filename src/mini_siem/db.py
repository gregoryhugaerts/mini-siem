from sqlmodel import Session

from mini_siem.models import engine


def get_session():
    """FastAPI dependency: one database session per request."""
    with Session(engine) as session:
        yield session
