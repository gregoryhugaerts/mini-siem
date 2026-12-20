from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

from mini_siem import app, get_session
from mini_siem.models import Event, Source


@pytest.fixture
def session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


@pytest.fixture
def events(session):
    session.add(Source(id=1, name="suricata", type="ids"))
    rows = [
        Event(
            timestamp=datetime(2024, 1, 1, 12, 0),
            source=1,
            data={
                "src_ip": "10.0.0.5",
                "alert": {"severity": 2, "signature": "ET SCAN nmap", "score": 7.5},
            },
        ),
        Event(
            timestamp=datetime(2024, 6, 1, 12, 0),
            source=1,
            data={
                "src_ip": "192.168.1.9",
                "alert": {"severity": 1, "signature": "ET POLICY curl", "score": 2.0},
            },
        ),
    ]
    session.add_all(rows)
    session.commit()
    return rows


@pytest.fixture
def client(session):
    app.dependency_overrides[get_session] = lambda: session
    yield TestClient(app)
    app.dependency_overrides.clear()
