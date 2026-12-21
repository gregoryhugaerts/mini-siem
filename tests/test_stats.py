"""`| stats`, `| where` and `| sort`: counting and grouping events."""

from datetime import datetime, timedelta

import pytest

from mini_siem import stats
from mini_siem.models import Event, Source
from mini_siem.parser import QueryError, compile_query

T0 = datetime(2024, 5, 1, 9, 0, 0)


def at(minutes, seconds=0):
    return T0 + timedelta(minutes=minutes, seconds=seconds)


@pytest.fixture
def lab(session):
    """A password spray from 10.20.0.33 next to ordinary typos, and proxy traffic."""
    session.add_all([Source(id=1, name="lab-win-security", type="windows"),
                     Source(id=2, name="lab-bcn-proxy", type="proxy")])
    rows = []
    # Spray: 8 different accounts in 4 minutes from one address (EventID as text).
    for i, user in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "gina", "svc-backup"]):
        rows.append((1, at(5, i * 30), {"EventID": "4625", "TargetUserName": user, "IpAddress": "10.20.0.33"}))
    # Typos: the same user twice from their own workstation (EventID as a number).
    rows.append((1, at(2), {"EventID": 4625, "TargetUserName": "jreyes", "IpAddress": "10.20.0.35"}))
    rows.append((1, at(31), {"EventID": 4625, "TargetUserName": "jreyes", "IpAddress": "10.20.0.35"}))
    # Successful logon.
    rows.append((1, at(20), {"EventID": "4624", "TargetUserName": "svc-backup", "IpAddress": "10.20.0.33"}))
    # Proxy: a beacon (one client, constant size) and normal browsing.
    for i in range(5):
        rows.append((2, at(10 + i), {"client": "10.30.1.103", "host": "update-srv-4f.example", "bytes_in": 24}))
    rows.append((2, at(11), {"client": "10.30.1.101", "host": "teams.example", "bytes_in": 900}))
    rows.append((2, at(12), {"client": "10.30.1.102", "host": "teams.example", "bytes_in": "1100"}))
    rows.append((2, at(13), {"client": "10.30.1.102", "host": "teams.example", "bytes_in": "n/a"}))
    for source, ts, data in rows:
        session.add(Event(source=source, timestamp=ts, data=data))
    session.commit()


def run(session, query, limit=100, offset=0):
    return stats.run(session, stats.build(compile_query(query)), limit, offset)


def test_password_spray(session, lab):
    page = run(session, "data.EventID = 4625 | stats count, dc(data.TargetUserName) as users "
                        "by data.IpAddress span 5m | where users > 5")
    assert page.columns == ["time", "data.IpAddress", "count", "users"]
    assert page.rows == [{"time": at(5), "data.IpAddress": "10.20.0.33", "count": 8, "users": 8}]
    assert page.total == 1


def test_count_by_field_is_biggest_first(session, lab):
    page = run(session, 'source = "lab-win-security" | stats count by data.IpAddress')
    assert [(r["data.IpAddress"], r["count"]) for r in page.rows] == [("10.20.0.33", 9), ("10.20.0.35", 2)]


def test_number_and_text_values_group_separately_but_filter_together(session, lab):
    page = run(session, "data.EventID = 4625 | stats count by data.EventID")
    assert {r["data.EventID"]: r["count"] for r in page.rows} == {"4625": 8, 4625: 2}


def test_stats_without_filter_or_groups(session, lab):
    assert run(session, "| stats count").rows == [{"count": 19}]
    assert run(session, "| stats count by source").rows == [
        {"source": 1, "count": 11}, {"source": 2, "count": 8}]


def test_beacon_shape(session, lab):
    page = run(session, 'source = "lab-bcn-proxy" | stats count, dc(data.client) as clients, '
                        "dc(data.bytes_in) as sizes, min(timestamp) as first, max(timestamp) as last "
                        "by data.host | sort clients, -count")
    assert page.rows[0] == {"data.host": "update-srv-4f.example", "count": 5, "clients": 1,
                            "sizes": 1, "first": at(10), "last": at(14)}
    assert page.rows[1]["clients"] == 2


def test_avg_and_sum_use_numbers_only(session, lab):
    page = run(session, 'data.host = "teams.example" | stats count, count(data.bytes_in) as n, '
                        "sum(data.bytes_in) as total, avg(data.bytes_in) as mean, min(data.bytes_in) as low")
    row = page.rows[0]
    assert (row["count"], row["n"], row["total"], row["mean"]) == (3, 3, 2000, 1000)


def test_where_combines_and_compares_group_fields(session, lab):
    q = "| stats count by data.TargetUserName | where count >= 2 and not data.TargetUserName = \"jreyes\""
    assert run(session, q).rows == [{"data.TargetUserName": "svc-backup", "count": 2}]
    q = "| stats count by data.TargetUserName | where data.TargetUserName in [\"bob\", \"jreyes\"]"
    assert {r["data.TargetUserName"] for r in run(session, q).rows} == {"bob", "jreyes"}
    q = "| stats count by data.bytes_in | where data.bytes_in > 100"  # numbers stored as text too
    assert sorted(str(r["data.bytes_in"]) for r in run(session, q).rows) == ["1100", "900"]


def test_where_by_written_name_or_alias(session, lab):
    by_name = run(session, "| stats dc(data.client) by data.host | where dc(data.client) = 2").rows
    assert by_name == [{"data.host": "teams.example", "dc(data.client)": 2}]


def test_sort_and_paging(session, lab):
    q = "data.EventID = 4625 | stats count by data.TargetUserName | sort data.TargetUserName"
    names = [r["data.TargetUserName"] for r in run(session, q).rows]
    assert names == sorted(names)
    page = run(session, q, limit=3, offset=3)
    assert [r["data.TargetUserName"] for r in page.rows] == names[3:6]
    assert page.total == 9


def test_span_buckets_in_time_order(session, lab):
    page = run(session, 'source = "lab-win-security" | stats count span 10m')
    assert [(r["time"], r["count"]) for r in page.rows] == [(at(0), 9), (at(20), 1), (at(30), 1)]


def test_drilldown_queries_list_the_events_behind_each_row(session, lab):
    q = 'data.EventID = 4625 and data.TargetUserName != "x" | stats count by data.IpAddress span 5m'
    page = run(session, q)
    for row, drill in zip(page.rows, page.row_queries):
        events = session.exec(compile_query(drill).events()).all()
        assert len(events) == row["count"], drill
    assert page.row_queries[0].startswith('(data.EventID = 4625 and data.TargetUserName != "x") and ')


def test_drilldown_escapes_text_and_skips_missing_values(session, lab):
    session.add(Event(source=1, timestamp=T0, data={"CommandLine": 'cmd /c "C:\\t.bat"'}))
    session.commit()
    page = run(session, "| stats count by data.CommandLine")
    by_value = dict(zip((r["data.CommandLine"] for r in page.rows), page.row_queries))
    assert by_value[None] is None
    drill = by_value['cmd /c "C:\\t.bat"']
    assert len(session.exec(compile_query(drill).events()).all()) == 1
    assert run(session, "| stats count").row_queries == [""]


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("| where count > 1", "only works after `| stats`"),
        ("| stats count | stats count", "Only one"),
        ("| stats count | where users > 1", "No column `users`"),
        ("| stats count | sort -nope", "No column `nope`"),
        ("| stats count, count", "Two columns are called `count`"),
        ("| stats avg(timestamp)", "needs a number field"),
        ("| stats count span 5m | where time > 1", "before `| stats`"),
        ("| stats count | where count ~ \"1\"", "not `~`"),
        ("| stats count | where count in 1", "needs a list"),
        ("| stats count | where count = now", "numbers or text"),
        ("| stats count by data", "inside data"),
        ("| stats count by data.a, data.b, data.c, data.d, data.e, data.f", "at most 5"),
        ("| stats count span 0m", "longer than 0"),
    ],
)
def test_stats_errors(query, message):
    with pytest.raises(QueryError, match=message.replace("(", r"\(").replace("|", r"\|")):
        stats.build(compile_query(query))


def test_api_returns_stats_pages(client):
    client.post("/sources", json={"name": "s", "type": "t"})
    client.post("/events", json=[{"source": 1, "data": {"user": u}} for u in "aab"])
    page = client.get("/events/search", params={"query": "| stats count by data.user"}).json()
    assert page["columns"] == ["data.user", "count"]
    assert page["rows"] == [{"data.user": "a", "count": 2}, {"data.user": "b", "count": 1}]
    assert page["row_queries"] == ['data.user = "a"', 'data.user = "b"']
    assert (page["total"], page["limit"], page["offset"]) == (2, 100, 0)
    # Filters still return events.
    assert "items" in client.get("/events/search", params={"query": 'data.user = "a"'}).json()


def test_api_stats_errors(client):
    assert client.get("/events/search", params={"query": "| stats count by"}).status_code == 400
    resp = client.get("/events/search", params={"query": "| stats count | where x > 1"})
    assert resp.status_code == 400 and "No column `x`" in resp.json()["detail"]
    resp = client.get("/events/search", params={"query": "| stats count", "cursor": "abc"})
    assert resp.status_code == 400 and "offset" in resp.json()["detail"]
