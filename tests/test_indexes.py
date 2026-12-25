"""Indexes on the event table: queries use them, results stay the same, and
databases from before they existed get them too."""

import sqlite3
from datetime import datetime, timedelta

import pytest
from sqlalchemy import event
from sqlmodel import Session, SQLModel, create_engine, func, select

from mini_siem import models, rules
from mini_siem.models import Event, Source, create_database
from mini_siem.paging import paginate
from mini_siem.parser import compile_query

T0 = datetime(2024, 5, 1, 9, 0, 0)


def plans(session, run):
    """EXPLAIN QUERY PLAN of the SQL `run` really sends, parameters included."""
    sent = []

    def record(conn, cursor, statement, parameters, context, executemany):
        sent.append((statement, parameters))

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", record)
    try:
        run()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    raw = session.connection().connection
    return [
        " / ".join(row[3] for row in raw.execute("EXPLAIN QUERY PLAN " + sql, parameters))
        for sql, parameters in sent
        if sql.startswith("SELECT") and "event" in sql
    ]


def search_plans(session, query):
    return plans(session, lambda: paginate(session, compile_query(query).events(), 100))


@pytest.mark.parametrize(
    ("query", "index"),
    [
        ('timestamp >= "2024-05-01" and timestamp < "2024-05-02"', "ix_event_timestamp"),
        ("source = 1", "ix_event_source"),
        ("data.EventID = 4625", "ix_event_data_EventID"),
        ('data.EventID = "4625"', "ix_event_data_EventID"),
        ("data.EventID in [4720, 4728]", "ix_event_data_EventID"),
        ('source = "lab" and data.EventID = 4625', "ix_event_data_EventID"),
        ("data.IpAddress = 10.20.0.33", "ix_event_data_IpAddress"),
        ('data.TargetUserName in ["alice", "bob"]', "ix_event_data_TargetUserName"),
        ("data.src_ip = 10.0.0.5", "ix_event_data_src_ip"),
        ("data.client = 10.30.1.103", "ix_event_data_client"),
        ('data.host = "teams.example"', "ix_event_data_host"),
    ],
)
def test_searches_use_the_index(session, query, index):
    for plan in search_plans(session, query):
        assert index in plan
        assert "SCAN event" not in plan


def test_an_indexed_field_also_narrows_by_time(session):
    # A rule window on a common EventID must not read every event with that id.
    query = 'data.EventID = 4688 and timestamp >= "2024-05-01" and timestamp < "2024-05-02"'
    for plan in search_plans(session, query):
        assert "ix_event_data_EventID (<expr>=? AND timestamp>? AND timestamp<?)" in plan


def test_few_matches_are_found_first_and_then_sorted(session):
    page = search_plans(session, "data.n = 1")[-1]
    assert "ix_event_timestamp" not in page
    assert "TEMP B-TREE" in page


def test_many_matches_need_no_sort(session, monkeypatch):
    monkeypatch.setattr("mini_siem.paging.FEW_MATCHES", -1)
    page = search_plans(session, "")[-1]
    assert "ix_event_timestamp" in page
    assert "TEMP B-TREE" not in page


def test_fields_without_an_index_still_work(session):
    session.add(Event(source=1, timestamp=T0, data={"port": "22", "a": {"b": 5}}))
    session.commit()
    for query in ("data.port = 22", "data.a.b = 5", 'data.a.b = "5"'):
        assert len(session.exec(compile_query(query).events()).all()) == 1


# The EventID index holds SQLite's own number conversion, which reads "46abc"
# as 46. The query has to keep matching exactly what mini_num matches.
@pytest.mark.parametrize(
    ("stored", "matches"),
    [
        (4625, True), ("4625", True), (4625.0, True), ("4625.0", True), (" 4625 ", True), ("+4625", True),
        ("4.625e3", True), ("4625abc", False), ("4625 4626", False), ("", False), (None, False),
        ([4625], False), ("4_625", False), ("٤٦٢٥", False), (46250, False),
    ],
)
def test_indexed_numbers_match_the_same_values(session, stored, matches):
    session.add(Event(source=1, timestamp=T0, data={"EventID": stored, "Other": stored}))
    session.commit()
    for field in ("EventID", "Other"):  # with and without an index
        for value in ("4625", '"4625"', "4625.0", "[1, 4625]"):
            query = "data.%s %s %s" % (field, "in" if "[" in value else "=", value)
            assert bool(session.exec(compile_query(query).events()).all()) is matches, query


@pytest.mark.parametrize("stored", [4625, "4625", "4625abc", "n/a", None, 7])
@pytest.mark.parametrize(
    "template",
    ["{} != 4625", '{} != "4625"', "not {} = 4625", "not {} in [1, 4625]", "not not {} = 4625",
     "not ({} = 4625 and source = 1)", "not (not {} = 4625 or source = 2)"],
)
def test_negations_are_the_same_with_and_without_an_index(session, stored, template):
    session.add(Event(source=1, timestamp=T0, data={"EventID": stored, "Other": stored}))
    session.commit()
    indexed, plain = (
        len(session.exec(compile_query(template.format(field)).events()).all())
        for field in ("data.EventID", "data.Other")
    )
    assert indexed == plain


def test_zero_does_not_match_text(session):
    session.add(Event(source=1, timestamp=T0, data={"EventID": "n/a"}))
    session.commit()
    assert not session.exec(compile_query("data.EventID = 0").events()).all()
    assert session.exec(compile_query("not data.EventID = 0").events()).all() == []
    assert len(session.exec(compile_query('data.EventID = "n/a"').events()).all()) == 1


def test_existing_databases_get_the_indexes(tmp_path):
    path = tmp_path / "database.db"
    engine = create_engine(f"sqlite:///{path}")
    create_database(engine)
    with Session(engine) as session:
        session.add(Source(id=1, name="lab", type="t"))
        session.add(Event(source=1, timestamp=T0, data={"EventID": "4625"}))
        session.commit()
    names = "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'event' ORDER BY name"
    # As it was before there were indexes.
    with sqlite3.connect(path) as raw:
        created = [name for (name,) in raw.execute(names)]
        assert created
        for name in created:
            raw.execute(f'DROP INDEX "{name}"')
    raw.close()

    create_database(engine)
    create_database(engine)  # and starting again is fine

    # Other tools can still read, check and write the database: the indexes
    # don't depend on functions that only Mini SIEM registers.
    raw = sqlite3.connect(path)
    assert [name for (name,) in raw.execute(names)] == created
    raw.execute("""INSERT INTO event (source, timestamp, data) VALUES (1, NULL, '{"EventID": 1}')""")
    assert raw.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    raw.close()


def test_backtest_runs_do_not_scan_all_events(session):
    session.add(Source(id=1, name="lab", type="t"))
    for i in range(4):
        session.add(Event(source=1, timestamp=T0 + timedelta(minutes=i),
                          data={"EventID": "4625", "IpAddress": "10.0.0.1"}))
    session.commit()
    query = "data.EventID = 4625 | stats count by data.IpAddress"
    for plan in plans(session, lambda: rules.backtest(session, query, "1m")):
        assert "SCAN event" not in plan or "USING COVERING INDEX" in plan


def test_sql_is_not_logged():
    assert not models.engine.echo


@pytest.mark.parametrize("matches", [5, 1005])
def test_small_and_large_results_page_in_the_same_order(session, matches):
    # Small results are sorted, large ones read in time order from the index.
    for i in range(matches):
        moment = None if i % 5 == 0 else T0 + timedelta(minutes=i * 7 % 50)
        session.add(Event(source=1, timestamp=moment, data={"n": 1}))
    session.commit()
    expected = sorted(
        session.exec(select(Event)).all(), key=lambda e: (e.timestamp or datetime.min, e.id), reverse=True
    )
    statement = compile_query("data.n = 1").events()
    seen, cursor = [], None
    while True:
        page = paginate(session, statement, 400 if matches > 5 else 2, cursor=cursor)
        assert page.total == matches
        seen += [e.id for e in page.items]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == [e.id for e in expected]
