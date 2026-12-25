"""The text index (~, startswith, endswith) and IP ranges: used by searches,
in step with the events, and never changing what a search finds."""

import sqlite3
from datetime import datetime

import pytest
from sqlmodel import Session, create_engine, select, text

from mini_siem import rules
from mini_siem.models import Event, Source, create_database
from mini_siem.parser import compile_query
from test_indexes import plans, search_plans

T0 = datetime(2024, 5, 1, 9, 0, 0)


def add(session, **data):
    row = Event(source=1, timestamp=T0, data=data)
    session.add(row)
    session.commit()
    return row


def ids(session, query):
    return sorted(e.id for e in session.exec(compile_query(query).events()).all())


def uses_text_index(plans):
    return all("event_text" in plan and "SCAN event " not in plan + " " for plan in plans)


@pytest.mark.parametrize("field", ["CommandLine", "NewProcessName", "ParentProcessName", "Image", "ParentImage"])
@pytest.mark.parametrize("op", ["~", "startswith", "endswith"])
def test_text_searches_use_the_text_index(session, field, op):
    assert uses_text_index(search_plans(session, 'data.%s %s "MiniDump"' % (field, op)))


@pytest.mark.parametrize("query", ['data.CommandLine ~ "ab"', 'data.other ~ "MiniDump"', 'data.a.CommandLine ~ "MiniDump"'])
def test_other_text_searches_do_not(session, query):
    assert not uses_text_index(search_plans(session, query))


# Every value is stored in an indexed field and in one without an index; a
# search has to find the same either way.
VALUES = [
    "rundll32 comsvcs.dll, MiniDump 624 full", "MINIDUMP", "mini dump", "x", "", "ab", "abc", None, 4625, 7.5,
    True, ["MiniDump", 1], {"k": "MiniDump"}, 'say "hi there" now', "50%_done", "50% done", "a*b AND c", "C:\\Windows\\t.dmp",
    "naïve café", "NAÏVE CAFÉ", "ſtraße", "日本語テキスト", "tab\tand\nnewline", "null\x00byte here",
    "emoji 😀😀😀 end", "İstanbul", "\u212aelvin",
]
TEXTS = [
    "MiniDump", "minidump", "Mini", "abc", "ab", "x", "", "462", "4625", "7.5", '\\"hi', '\\"hi there\\"', "50%_", "0% ", "a*b AND",
    "C:\\\\Win", "\\t.dmp", "naïve", "NAÏVE", "café", "cafe", "straße", "STRASSE", "日本語", "本語テ", "tab\tand",
    "null", "byte", "😀😀😀", "istanbul", "İst", "kelvin", "Kelvin", "\u212aelvin", "NOT x", "NEAR(", '[\\"Mini', "col : x",
]


@pytest.mark.parametrize("template", ['{} ~ "%s"', '{} startswith "%s"', '{} endswith "%s"', '{} !~ "%s"', 'not {} ~ "%s"'])
def test_text_searches_find_the_same_with_and_without_the_index(session, template):
    for value in VALUES:
        session.add(Event(source=1, timestamp=T0, data={"CommandLine": value, "Other": value}))
    session.commit()
    for wanted in TEXTS:
        query = template.replace("%s", wanted)
        assert ids(session, query.format("data.CommandLine")) == ids(session, query.format("data.Other")), wanted


ADDRESSES = ["10.30.1.0", "10.30.1.7", "10.30.1.255", "10.30.10.1", "10.30.2.1", "10.3.1.1", "110.30.1.1", "10.30.0.255",
             "10.31.0.1", "11.0.0.1", " 10.30.1.9 ", "\t10.30.1.9", "10.30.1", "10.30.1.256", "10.30.1.x", "", "n/a",
             None, 10, "::ffff:10.30.1.1", ["10.30.1.1"]]
NETWORKS = ["10.30.1.0/24", "10.30.1.0/25", "10.30.0.0/16", "10.30.0.0/15", "10.0.0.0/8", "8.0.0.0/5", "0.0.0.0/0",
            "10.30.1.7/32", "10.30.1.6/31", "[10.30.1.0/24, 11.0.0.0/8, 10.31.0.1]"]


@pytest.mark.parametrize("network", NETWORKS)
def test_ip_ranges_match_the_same_as_checking_every_address(session, network):
    from mini_siem.sqlfuncs import mini_ip_in

    for address in ADDRESSES:
        session.add(Event(source=1, timestamp=T0, data={"src": address, "other": address}))
    session.commit()
    items = network.strip("[]").split(", ")
    expected = [i for i, a in enumerate(ADDRESSES, 1) if any(mini_ip_in(a, n) for n in items)]
    known = [i for i, a in enumerate(ADDRESSES, 1) if a is not None]
    for field in ("data.src", "data.other"):
        assert ids(session, f"{field} in {network}") == expected
        assert ids(session, f"not {field} in {network}") == sorted(set(known) - set(expected))


@pytest.mark.parametrize("field", ["src", "dst", "src_ip", "IpAddress", "client"])
def test_ip_ranges_use_the_index(session, field):
    for network in ("10.30.1.0/24", "10.30.0.0/15", "10.30.1.7/32"):
        # For the page of results, SQLite may decide that reading the table is cheaper.
        count = search_plans(session, f"data.{field} in {network}")[0]
        assert f"ix_event_data_{field}" in count and "SCAN event" not in count


def test_rules_do_not_use_the_text_index(session):
    # Looking the text up means collecting every matching event of all time,
    # which costs more than reading one short window. Backtests do it per run.
    add(session, CommandLine="chrome.exe", Computer="WS01")
    query = 'data.CommandLine ~ "chrome" | stats count by data.Computer'
    found = plans(session, lambda: rules.backtest(session, query, "1m"))
    assert found and not any("event_text" in plan for plan in found)


def test_text_index_follows_changes_and_deletes(session):
    row = add(session, CommandLine="powershell -enc AAAA")
    other = add(session, CommandLine="whoami /all")
    assert (row.id, other.id) == (1, 2)
    row.data = {"CommandLine": "ipconfig /all"}
    session.add(row)
    session.commit()
    assert ids(session, 'data.CommandLine ~ "powershell"') == []
    assert ids(session, 'data.CommandLine ~ "/all"') == [1, 2]
    session.delete(row)
    session.commit()
    assert ids(session, 'data.CommandLine ~ "/all"') == [2]
    count = "SELECT count(*) FROM event_text"
    assert session.exec(text(count)).one()[0] == 1


def test_events_without_text_fields_are_not_in_the_index(session):
    add(session, client="10.0.0.1")
    assert session.exec(text("SELECT count(*) FROM event_text")).one()[0] == 0


@pytest.fixture
def old_database(tmp_path):
    """A database with one event, as it was before the text index."""
    path = tmp_path / "database.db"
    engine = create_engine(f"sqlite:///{path}")
    create_database(engine)
    with Session(engine) as session:
        session.add(Source(id=1, name="lab", type="t"))
        add(session, CommandLine="comsvcs.dll MiniDump")
    raw = sqlite3.connect(path)
    for (name,) in raw.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        raw.execute(f'DROP TRIGGER "{name}"')
    raw.execute("DROP TABLE event_text")
    raw.commit()
    raw.close()
    return path, engine


def test_existing_events_are_indexed_at_startup(old_database):
    path, engine = old_database
    create_database(engine)
    create_database(engine)
    with Session(engine) as session:
        add(session, CommandLine="another MiniDump")
        assert ids(session, 'data.CommandLine ~ "minidump"') == [1, 2]
    # Plain SQLite can still write to and check the database.
    raw = sqlite3.connect(path)
    raw.execute("""INSERT INTO event (source, data) VALUES (1, '{"CommandLine": "third MiniDump"}')""")
    raw.commit()
    assert raw.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    raw.close()
    with Session(engine) as session:
        assert ids(session, 'data.CommandLine ~ "minidump"') == [1, 2, 3]


def test_index_with_other_fields_is_rebuilt(old_database):
    # What a database looks like after the list of fields was changed.
    path, engine = old_database
    raw = sqlite3.connect(path)
    raw.execute("CREATE VIRTUAL TABLE event_text USING fts5(CommandLine, Gone, tokenize='trigram')")
    raw.commit()
    raw.close()
    create_database(engine)
    with Session(engine) as session:
        assert ids(session, 'data.CommandLine ~ "minidump"') == [1]
        assert ids(session, 'data.Image ~ "minidump"') == []


def test_interrupted_build_starts_over(old_database, monkeypatch):
    from mini_siem import textindex

    path, engine = old_database
    fill = textindex._FILL
    monkeypatch.setattr(textindex, "_FILL", "SELECT * FROM no_such_table")
    with pytest.raises(Exception, match="no_such_table"):
        create_database(engine)
    monkeypatch.setattr(textindex, "_FILL", fill)
    create_database(engine)
    with Session(engine) as session:
        assert ids(session, 'data.CommandLine ~ "minidump"') == [1]


def test_api_stores_events_in_the_text_index(client):
    client.post("/sources", json={"name": "s", "type": "t"})
    client.post("/events", json=[{"source": 1, "data": {"CommandLine": f"cmd {i}"}} for i in range(3)])
    page = client.get("/events/search", params={"query": 'data.CommandLine ~ "cmd 1"'}).json()
    assert [e["id"] for e in page["items"]] == [2]
