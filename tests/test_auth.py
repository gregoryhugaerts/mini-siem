import io
from datetime import datetime, timedelta, timezone

import pytest
from conftest import TEST_PASSWORD
from sqlmodel import select

from mini_siem import users
from mini_siem.auth import hash_token
from mini_siem.models import AuthToken, User
from mini_siem.ratelimit import LoginRateLimiter
from mini_siem.security import hash_password, verify_password

PASSWORD = TEST_PASSWORD


def test_hash_round_trip():
    stored = hash_password(PASSWORD)
    assert stored.startswith("scrypt$")
    assert PASSWORD not in stored
    assert verify_password(PASSWORD, stored)
    assert not verify_password(PASSWORD + "!", stored)


def test_same_password_gets_different_salts():
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


@pytest.mark.parametrize("stored", ["", "plain", "bcrypt$1$2$3$aa$bb", "scrypt$x$8$1$aa$bb"])
def test_malformed_hashes_never_verify(stored):
    assert not verify_password(PASSWORD, stored)


# API key -------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/events", "/sources", "/events/search?query=id=1"])
def test_requests_without_key_are_rejected(anonymous_client, path):
    resp = anonymous_client.get(path)
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "APIKey"


def test_wrong_key_is_rejected(anonymous_client):
    resp = anonymous_client.get("/events", headers={"X-API-Key": "nope"})
    assert resp.status_code == 401


def test_no_configured_key_fails_closed(client, monkeypatch):
    monkeypatch.delenv("MINI_SIEM_API_KEY")
    resp = client.get("/events")
    assert resp.status_code == 503
    assert "MINI_SIEM_API_KEY" in resp.json()["detail"]


def test_right_key_is_accepted(client):
    assert client.get("/events").status_code == 200


# Which endpoints need a user -----------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/events"),
        ("get", "/events/search?query=id=1"),
        ("get", "/events/1"),
        ("get", "/sources"),
        ("get", "/sources/1"),
        ("patch", "/sources/1"),
        ("get", "/auth/me"),
    ],
)
def test_data_endpoints_need_a_user(api_client, method, path):
    resp = getattr(api_client, method)(path, **({"json": {}} if method == "patch" else {}))
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "Bearer"


def test_ingestion_needs_only_the_api_key(api_client):
    resp = api_client.post("/sources", json={"name": "s", "type": "t"})
    assert resp.status_code == 201
    event = {"timestamp": "2024-01-01T00:00:00", "source": 1, "data": {}}
    assert api_client.post("/events", json=event).status_code == 201


# Login and tokens ----------------------------------------------------------


def _login(c, username="tester", password=PASSWORD, **kwargs):
    return c.post("/auth/login", json={"username": username, "password": password}, **kwargs)


def test_login_returns_user_and_token(api_client, session, tester):
    resp = _login(api_client)
    assert resp.status_code == 200
    body = resp.json()
    assert body["user"] == {"id": tester.id, "username": "tester"}
    expires = datetime.fromisoformat(body["expires_at"])
    assert timedelta(hours=7) < expires - datetime.now(timezone.utc) <= timedelta(hours=8)
    # Only the hash is stored, never the token itself.
    stored = session.exec(select(AuthToken)).one()
    assert stored.token_hash == hash_token(body["token"])
    assert body["token"] not in stored.token_hash


def test_token_logs_requests_in(api_client, tester):
    token = _login(api_client).json()["token"]
    resp = api_client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.json() == {"id": tester.id, "username": "tester"}


@pytest.mark.parametrize("header", ["Bearer not-a-real-token", "Basic dGVzdGVyOnB3", ""])
def test_bad_tokens_are_rejected(api_client, header):
    resp = api_client.get("/events", headers={"Authorization": header} if header else {})
    assert resp.status_code == 401


def test_expired_token_is_rejected(api_client, session, tester):
    token = _login(api_client).json()["token"]
    row = session.exec(select(AuthToken)).one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    session.add(row)
    session.commit()
    resp = api_client.get("/events", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_logout_revokes_token(api_client, tester):
    auth = {"Authorization": f"Bearer {_login(api_client).json()['token']}"}
    assert api_client.post("/auth/logout", headers=auth).status_code == 204
    assert api_client.get("/events", headers=auth).status_code == 401
    assert api_client.post("/auth/logout", headers=auth).status_code == 401


@pytest.mark.parametrize(
    ("username", "password"), [("tester", "wrong password!"), ("nobody", PASSWORD)]
)
def test_bad_credentials_get_the_same_401(api_client, tester, username, password):
    resp = _login(api_client, username, password)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Wrong username or password."


def test_disabled_user_cannot_log_in(api_client, session, tester):
    users.set_active(session, "tester", False)
    assert _login(api_client).status_code == 401


def test_login_needs_the_api_key(anonymous_client, tester):
    assert _login(anonymous_client).status_code == 401


@pytest.mark.parametrize(
    "change",
    [
        lambda s: users.set_password(s, "tester", "a brand new password"),
        lambda s: users.set_active(s, "tester", False),
        lambda s: users.delete(s, "tester"),
    ],
    ids=["password change", "disable", "delete"],
)
def test_account_changes_log_the_user_out(api_client, session, tester, change):
    auth = {"Authorization": f"Bearer {_login(api_client).json()['token']}"}
    change(session)
    assert api_client.get("/events", headers=auth).status_code == 401
    assert session.exec(select(AuthToken)).all() == []


# Rate limiting -------------------------------------------------------------


def test_username_locks_after_five_failures(api_client, tester):
    for _ in range(5):
        assert _login(api_client, password="wrong").status_code == 401
    resp = _login(api_client)  # even the right password is refused now
    assert resp.status_code == 429
    assert 0 < int(resp.headers["Retry-After"]) <= 15 * 60
    assert "Too many failed login attempts" in resp.json()["detail"]


def test_lockout_is_case_insensitive_and_hides_unknown_users(api_client, tester):
    for name in ["Nobody", "NOBODY", "nobody", "nobody ", "noBody"]:
        _login(api_client, name, "wrong")
    assert _login(api_client, "nobody", "wrong").status_code == 429


def test_client_address_is_limited_across_usernames(api_client, tester):
    ip = {"X-Client-IP": "203.0.113.9"}
    for i in range(20):
        assert _login(api_client, f"user{i}", "wrong", headers=ip).status_code == 401
    assert _login(api_client, headers=ip).status_code == 429
    # A different address can still log in.
    assert _login(api_client, headers={"X-Client-IP": "198.51.100.1"}).status_code == 200


def test_success_clears_the_username_count(api_client, tester):
    for _ in range(4):
        _login(api_client, password="wrong")
    assert _login(api_client).status_code == 200
    for _ in range(4):
        assert _login(api_client, password="wrong").status_code == 401
    assert _login(api_client).status_code == 200


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_limiter_window_slides():
    clock = FakeClock()
    limiter = LoginRateLimiter(max_per_user=3, window_seconds=60, clock=clock)
    for _ in range(3):
        limiter.record_failure("alice", "a")
        clock.now += 10
    # failures at 1000, 1010, 1020; now 1030: blocked until 1000 + 60
    assert limiter.retry_after("alice", "a") == 31
    clock.now = 1060.5
    assert limiter.retry_after("alice", "a") == 0  # the first failure aged out
    limiter.record_failure("alice", "a")
    assert limiter.retry_after("alice", "a") > 0


def test_limiter_forgets_old_entries():
    clock = FakeClock()
    limiter = LoginRateLimiter(window_seconds=60, clock=clock)
    limiter.record_failure("alice", "a")
    clock.now += 61
    limiter.retry_after("alice", "a")
    assert limiter._failures == {}


# User management -----------------------------------------------------------


@pytest.fixture
def alice(session):
    return users.create(session, "alice", PASSWORD)


def test_duplicate_username_is_refused(session, alice):
    with pytest.raises(users.UserError, match="already exists"):
        users.create(session, "alice", PASSWORD)


def test_password_change(session, alice):
    users.set_password(session, "alice", "a different long password")
    session.refresh(alice)
    assert verify_password("a different long password", alice.password_hash)
    assert not verify_password(PASSWORD, alice.password_hash)


def test_delete(session, alice):
    users.delete(session, "alice")
    assert session.get(User, alice.id) is None
    with pytest.raises(users.UserError, match="No user"):
        users.delete(session, "alice")


@pytest.fixture
def cli(session, monkeypatch):
    """Runs the users CLI against the test database, not ./database.db."""
    monkeypatch.setattr(users, "engine", session.get_bind())
    monkeypatch.setattr(users, "create_database", lambda: None)
    return users.main


def test_cli_create_and_list(cli, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert cli(["create", "bob", "--password-stdin"]) == 0
    assert cli(["disable", "bob"]) == 0
    assert cli(["list"]) == 0
    out = capsys.readouterr().out
    assert "Created user 'bob'" in out
    assert "bob  (disabled)" in out


def test_cli_rejects_short_password(cli, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert cli(["create", "bob", "--password-stdin"]) == 1
    assert "at least" in capsys.readouterr().err
