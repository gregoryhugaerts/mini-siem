from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

from mini_siem import app, get_session
from mini_siem.auth import issue_token, login_limiter
from mini_siem.models import Event, Source, User
from mini_siem.security import hash_password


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


API_KEY = "test-api-key"
TEST_PASSWORD = "correct horse battery staple"
# Hashing is deliberately slow, so hash the shared test password only once.
TEST_PASSWORD_HASH = hash_password(TEST_PASSWORD)


@pytest.fixture(autouse=True)
def _fresh_rate_limiter():
    login_limiter.reset()
    yield
    login_limiter.reset()


def _make_client(session, monkeypatch, headers):
    monkeypatch.setenv("MINI_SIEM_API_KEY", API_KEY)
    app.dependency_overrides[get_session] = lambda: session
    return TestClient(app, headers=headers)


@pytest.fixture
def tester(session):
    """A user account for tests that need someone logged in."""
    user = User(username="tester", password_hash=TEST_PASSWORD_HASH)
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@pytest.fixture
def api_client(session, monkeypatch):
    """Sends the API key but no user token: what a collector or script does."""
    yield _make_client(session, monkeypatch, {"X-API-Key": API_KEY})
    app.dependency_overrides.clear()


@pytest.fixture
def client(session, monkeypatch, tester):
    """Sends the API key and a valid token for the 'tester' user."""
    token, _ = issue_token(session, tester)
    yield _make_client(
        session, monkeypatch, {"X-API-Key": API_KEY, "Authorization": f"Bearer {token}"}
    )
    app.dependency_overrides.clear()


@pytest.fixture
def anonymous_client(session, monkeypatch):
    """Sends no API key (the server still has one configured)."""
    yield _make_client(session, monkeypatch, {})
    app.dependency_overrides.clear()
