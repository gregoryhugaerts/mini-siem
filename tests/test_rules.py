"""Rules and alerts: live runs, backtests, the scheduler's timing and the API."""

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, select

from mini_siem import rules
from mini_siem.models import Alert, AlertStatus, Event, Rule, Source, create_database
from mini_siem.parser import QueryError, compile_query

NOW = datetime(2024, 5, 1, 12, 0, 0)
SPRAY = ("data.EventID = 4625 | stats count, dc(data.TargetUserName) as users "
         "by data.IpAddress | where users > 3")


def add(session, minutes_ago, **data):
    event = Event(source=1, timestamp=NOW - timedelta(minutes=minutes_ago), data=data)
    session.add(event)
    session.commit()
    return event


def spray(session, minutes_ago, ip="10.20.0.33", users=5):
    for i in range(users):
        add(session, minutes_ago, EventID="4625", TargetUserName=f"user{i}", IpAddress=ip)


@pytest.fixture
def src(session):
    session.add(Source(id=1, name="lab-win-security", type="windows"))
    session.commit()


def make_rule(session, query, **kw):
    rule = Rule(name=kw.pop("name", "r"), query=query, last_event_id=rules.newest_event_id(session), **kw)
    session.add(rule)
    session.commit()
    session.refresh(rule)
    return rule


def matching(session, query):
    return len(session.exec(compile_query(query).events()).all())


# Filter rules ----------------------------------------------------------------


def test_filter_rule_alerts_once_on_new_events_only(session, src):
    add(session, 30, EventID="7045", ServiceName="old")  # before the rule existed
    rule = make_rule(session, "data.EventID = 7045", severity="high")
    assert rules.run_rule(session, rule, NOW) == []

    add(session, 1, EventID="7045", ServiceName="x1")
    add(session, 1, EventID="4624")
    add(session, 1, EventID=7045, ServiceName="x2")
    (alert,) = rules.run_rule(session, rule, NOW)
    assert (alert.count, alert.summary, alert.severity, alert.title) == (2, "2 matching events", "high", "r")
    assert alert.status == AlertStatus.OPEN
    assert matching(session, alert.query) == 2
    # Nothing new: no new alert.
    assert rules.run_rule(session, rule, NOW + timedelta(minutes=5)) == []


def test_filter_rule_sees_back_dated_events(session, src):
    rule = make_rule(session, "data.EventID = 7045")
    add(session, 60 * 24, EventID="7045")  # arrives now, stamped yesterday
    (alert,) = rules.run_rule(session, rule, NOW)
    assert alert.count == 1


# Stats rules -----------------------------------------------------------------


def test_stats_rule_alerts_per_row_and_not_again_within_window(session, src):
    rule = make_rule(session, SPRAY, window="15m")
    spray(session, 2)
    spray(session, 3, ip="10.20.0.40", users=2)  # too few accounts
    (alert,) = rules.run_rule(session, rule, NOW)
    assert alert.row == {"data.IpAddress": "10.20.0.33", "count": 5, "users": 5}
    assert alert.summary == "data.IpAddress = 10.20.0.33, count = 5, users = 5"
    assert alert.count == 5 and matching(session, alert.query) == 5
    assert alert.window_start == NOW - timedelta(minutes=15)

    # Still spraying 5 minutes later: same group within the window, no repeat.
    spray(session, -4)
    assert rules.run_rule(session, rule, NOW + timedelta(minutes=5)) == []
    # A new address alerts.
    spray(session, -6, ip="10.20.0.50")
    (new,) = rules.run_rule(session, rule, NOW + timedelta(minutes=7))
    assert new.row["data.IpAddress"] == "10.20.0.50"
    # After the window has passed, the first address alerts again.
    spray(session, -20)
    again = rules.run_rule(session, rule, NOW + timedelta(minutes=21))
    assert [a.row["data.IpAddress"] for a in again] == ["10.20.0.33"]


def test_stats_rule_only_counts_events_in_window(session, src):
    rule = make_rule(session, SPRAY, window="10m")
    spray(session, 30)  # too old
    assert rules.run_rule(session, rule, NOW) == []


def test_span_buckets_alert_once_each(session, src):
    rule = make_rule(session, "data.EventID = 4625 | stats count span 5m | where count >= 3",
                     interval="5m", window="15m")
    spray(session, 7)  # bucket 11:50
    assert len(rules.run_rule(session, rule, NOW)) == 1
    spray(session, -2)  # bucket 12:00
    later = rules.run_rule(session, rule, NOW + timedelta(minutes=5))
    assert [a.row["time"] for a in later] == ["2024-05-01T12:00:00"]


def test_broken_rule_records_error_and_others_still_run(session, src):
    good = make_rule(session, "data.EventID = 1", name="good")
    bad = make_rule(session, "data.EventID = 1", name="bad")
    bad.query = "| where count > 1"  # invalid, e.g. edited in the database
    session.add(bad)
    session.commit()
    add(session, 0, EventID=1)
    assert rules.run_due_rules(session, NOW) == 1
    session.refresh(bad)
    session.refresh(good)
    assert "only works after" in bad.last_error and bad.last_run_at == NOW
    assert good.last_error is None


def test_due_rules_follow_their_interval(session, src):
    rule = make_rule(session, "data.EventID = 1", interval="10m")
    assert rules.is_due(rule, NOW)
    rules.run_rule(session, rule, NOW)
    assert not rules.is_due(rule, NOW + timedelta(minutes=9))
    assert rules.is_due(rule, NOW + timedelta(minutes=10))
    rule.enabled = False
    assert not rules.is_due(rule, NOW + timedelta(hours=1))


# Backtests -------------------------------------------------------------------


def test_backtest_filter_rule_counts_intervals_with_matches(session, src):
    add(session, 58, EventID="4625")
    add(session, 57, EventID="4625")
    add(session, 20, EventID="4625")
    add(session, 10, EventID="4624")
    result = rules.backtest(session, "data.EventID = 4625", "5m",
                            since=NOW - timedelta(hours=1), until=NOW)
    assert (result.runs, result.alerts, result.events) == (12, 2, 3)
    assert [a.count for a in result.first] == [2, 1]
    assert all(matching(session, a.query) == a.count for a in result.first)


def test_backtest_stats_rule_replays_runs_with_suppression(session, src):
    spray(session, 50)  # one spray...
    spray(session, 45)  # ...lasting 5 minutes: one alert with a 15m window
    spray(session, 10, ip="10.20.0.40")
    result = rules.backtest(session, SPRAY, "5m", "15m", since=NOW - timedelta(hours=1), until=NOW)
    assert result.runs == 12
    assert result.alerts == 2
    assert [a.summary.split(",")[0] for a in result.first] == [
        "data.IpAddress = 10.20.0.33", "data.IpAddress = 10.20.0.40"]
    assert result.events == 15


def test_backtest_defaults_to_all_history_and_handles_none(session, src):
    assert rules.backtest(session, "data.x = 1", "5m").runs == 0
    add(session, 60, x=1)
    add(session, 0, x=1)
    result = rules.backtest(session, "data.x = 1", "5m")
    assert result.since == NOW - timedelta(minutes=60) and result.alerts == 2


def test_backtest_refuses_too_many_stats_runs(session, src):
    add(session, 60 * 24 * 30, x=1)
    add(session, 0, x=1)
    with pytest.raises(QueryError, match="at most"):
        rules.backtest(session, "| stats count", "1m")


# Migration -------------------------------------------------------------------


def test_old_rule_tables_are_set_aside():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE rule (id INTEGER PRIMARY KEY, name VARCHAR, description VARCHAR, "
                          "condition VARCHAR, action JSON, enabled BOOLEAN)"))
        conn.execute(text("CREATE TABLE alert (id INTEGER PRIMARY KEY, rule_id INTEGER REFERENCES rule(id))"))
        conn.execute(text("INSERT INTO rule (name, condition) VALUES ('kept', 'x')"))
    create_database(engine)
    tables = inspect(engine).get_table_names()
    assert {"rule", "alert", "rule_unused_v0", "alert_unused_v0"} <= set(tables)
    assert "query" in {c["name"] for c in inspect(engine).get_columns("rule")}
    with engine.connect() as conn:
        assert conn.execute(text("SELECT name FROM rule_unused_v0")).scalar() == "kept"
    create_database(engine)  # a second start changes nothing
    with Session(engine) as session:
        assert session.exec(select(Rule)).all() == []


# API -------------------------------------------------------------------------


def _events(client, *rows):
    client.post("/sources", json={"name": "s", "type": "t"})
    client.post("/events", json=[{"source": 1, "timestamp": rules.utcnow().isoformat(), "data": d}
                                 for d in rows])


def test_api_rule_lifecycle(client):
    _events(client, {"EventID": "7045"})
    resp = client.post("/rules", json={"name": "new service", "query": "data.EventID = 7045",
                                       "severity": "high", "interval": "1m"})
    assert resp.status_code == 201
    rule = resp.json()
    assert (rule["created_by"], rule["open_alerts"], rule["window"]) == ("tester", 0, None)

    # Starts from now: the existing event doesn't alert.
    assert client.post(f"/rules/{rule['id']}/run").json() == []
    _events(client, {"EventID": 7045})
    (alert,) = client.post(f"/rules/{rule['id']}/run").json()
    assert alert["count"] == 1 and alert["status"] == "open"
    assert client.get(f"/rules/{rule['id']}").json()["open_alerts"] == 1

    resp = client.patch(f"/alerts/{alert['id']}", json={"status": "acknowledged", "note": "looking"})
    assert resp.json()["updated_by"] == "tester" and resp.json()["note"] == "looking"
    assert client.get("/alerts", params={"status": "open"}).json()["total"] == 0
    assert client.get("/alerts", params={"status": ["open", "acknowledged"]}).json()["total"] == 1
    client.patch(f"/alerts/{alert['id']}", json={"status": "closed"})
    assert client.get(f"/rules/{rule['id']}").json()["open_alerts"] == 0

    resp = client.patch(f"/rules/{rule['id']}", json={"enabled": False, "window": "15m"})
    assert (resp.json()["enabled"], resp.json()["window"]) == (False, "15m")
    assert client.get("/rules").json()[0]["name"] == "new service"

    assert client.delete(f"/rules/{rule['id']}").status_code == 204
    assert client.get(f"/rules/{rule['id']}").status_code == 404
    assert client.get("/alerts").json()["total"] == 0


def test_api_rule_validation(client):
    bad = client.post("/rules", json={"name": "x", "query": "| where count > 1"})
    assert bad.status_code == 400 and "only works after" in bad.json()["detail"]
    assert client.post("/rules", json={"name": "x", "query": "id ="}).status_code == 400
    assert client.post("/rules", json={"name": "x", "query": "id = 1", "interval": "5 minutes"}).status_code == 422
    assert client.post("/rules", json={"name": "x", "query": "id = 1", "severity": "urgent"}).status_code == 422
    assert client.post("/rules", json={"name": "x", "query": "id = 1", "window": "0m"}).status_code == 422
    assert client.post("/rules/backtest", json={"query": "id = 1", "interval": "fast"}).status_code == 422
    assert client.post("/rules", json={"name": "x", "query": "id = 1"}).status_code == 201
    assert client.post("/rules", json={"name": "x", "query": "id = 2"}).status_code == 409
    other = client.post("/rules", json={"name": "y", "query": "id = 2"}).json()
    assert client.patch(f"/rules/{other['id']}", json={"name": "x"}).status_code == 409
    assert client.patch(f"/rules/{other['id']}", json={"query": "id >"}).status_code == 400
    assert client.patch("/rules/999", json={"enabled": False}).status_code == 404
    assert client.patch("/alerts/999", json={"status": "closed"}).status_code == 404
    assert client.patch("/alerts/1", json={"status": "gone"}).status_code == 422


def test_api_backtest(client):
    _events(client, *[{"EventID": "4625", "TargetUserName": f"u{i}", "IpAddress": "10.0.0.1"} for i in range(5)])
    resp = client.post("/rules/backtest", json={"query": SPRAY, "interval": "5m"})
    assert resp.status_code == 200
    result = resp.json()
    assert (result["runs"], result["alerts"], result["events"]) == (1, 1, 5)
    assert result["first"][0]["count"] == 5
    assert client.post("/rules/backtest", json={"query": "id ="}).status_code == 400


def test_rules_and_alerts_need_a_user(api_client):
    assert api_client.get("/rules").status_code == 401
    assert api_client.get("/alerts").status_code == 401
    assert api_client.post("/rules/backtest", json={"query": "id = 1"}).status_code == 401
