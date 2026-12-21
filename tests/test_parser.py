import lark
import pytest

from mini_siem.parser import QueryError, generate_event_sql_query, parser


def ids(session, query):
    stmt = generate_event_sql_query(parser.parse(query))
    return sorted(e.id for e in session.exec(stmt).all())


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("id = 1", [1]),
        ("id=1 and source=1", [1]),
        ("source in [1, 2]", [1, 2]),
        ("not (id = 2)", [1]),
        ("id = 1 or id = 2", [1, 2]),
        # JSON string fields
        ('data.src_ip = "10.0.0.5"', [1]),
        ('data.src_ip != "10.0.0.5"', [2]),
        ('data.src_ip in ["10.0.0.5", "192.168.1.9"]', [1, 2]),
        ('data.alert.signature ~ "nmap"', [1]),
        ('data.alert.signature !~ "nmap"', [2]),
        # JSON numeric fields, nested
        ("data.alert.severity = 2", [1]),
        ("data.alert.severity > 1", [1]),
        ("data.alert.severity > 100", []),
        ("data.alert.severity < 100", [1, 2]),
        ("data.alert.severity in [1, 2]", [1, 2]),
        ("data.alert.score >= 7.5", [1]),
        ("data.alert.score < 5", [2]),
        # timestamps: ISO strings and epoch seconds
        ('timestamp > "2024-03-01"', [2]),
        ('timestamp < "2024-03-01T00:00:00"', [1]),
        ("timestamp > 1709251200", [2]),  # 2024-03-01T00:00:00Z
        # offsets in queries are converted to UTC, like stored timestamps:
        # event 1 is at 2024-01-01T12:00:00 UTC
        ('timestamp = "2024-01-01T14:00:00+02:00"', [1]),
        ('timestamp = "2024-01-01T12:00:00Z"', [1]),
        # these would match differently if the offset were ignored:
        ('timestamp < "2024-01-01T13:30:00+02:00"', []),  # 11:30 UTC
        ('timestamp > "2024-01-01T07:30:00-05:00"', [2]),  # 12:30 UTC
        # missing JSON key matches nothing rather than erroring
        ('data.nope = "x"', []),
    ],
)
def test_query_results(session, events, query, expected):
    assert ids(session, query) == expected


@pytest.mark.parametrize(
    "query",
    [
        "id in 1",
        "id = [1, 2]",
        'data.x in [1, "a"]',
        'timestamp > "not a date"',
        "data = 1",
        "data.x ~ 5",
    ],
)
def test_invalid_values_raise_query_error(query):
    with pytest.raises(QueryError):
        generate_event_sql_query(parser.parse(query))


@pytest.mark.parametrize("query", ["id ==", "and id = 1", "foo = 1", "(id = 1"])
def test_syntax_errors(query):
    with pytest.raises(lark.exceptions.UnexpectedInput):
        parser.parse(query)
