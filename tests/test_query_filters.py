"""The query language's filters: source names, relative times, number/text
equality, IP networks, startswith/endswith and escaped strings."""

from datetime import datetime, timedelta, timezone

import lark
import pytest

from mini_siem.models import Event, Source
from mini_siem.parser import QueryError, generate_event_sql_query, parser
from mini_siem.sqlfuncs import mini_ip_in, mini_num

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.fixture
def lab(session):
    """Events shaped like the homelab's Windows, proxy and flow logs."""
    session.add_all([
        Source(id=1, name="lab-win-security", type="windows"),
        Source(id=2, name="lab-bcn-proxy", type="proxy"),
        Source(id=3, name="lab-bcn-flow", type="flow"),
    ])
    rows = [
        # 1: failed logon, EventID stored as text like real Windows exports
        (1, NOW - timedelta(minutes=5), {"EventID": "4625", "TargetUserName": "svc-backup",
                                         "IpAddress": "10.20.0.33", "LogonType": "3"}),
        # 2: successful logon, EventID stored as a number
        (1, NOW - timedelta(hours=2), {"EventID": 4624, "TargetUserName": "adm-jreyes",
                                       "IpAddress": "10.20.0.20", "LogonType": 3}),
        # 3: process creation with a Windows path and quotes on the command line
        (1, NOW - timedelta(days=2), {"EventID": "4688",
                                      "NewProcessName": "C:\\Windows\\System32\\rundll32.exe",
                                      "CommandLine": 'rundll32 comsvcs.dll, MiniDump 624 "C:\\t.dmp" full'}),
        # 4: proxy request
        (2, NOW - timedelta(minutes=1), {"client": "10.30.1.103", "host": "update-srv-4f.example",
                                         "uri": "/api/50%_done", "bytes_in": 24}),
        # 5: flow straight to the internet
        (3, NOW - timedelta(minutes=30), {"src": "10.30.1.111", "dst": "203.0.113.77", "dport": 443}),
        # 6: flow to the proxy
        (3, NOW - timedelta(minutes=30), {"src": "10.30.1.105", "dst": "10.30.0.5", "dport": 3128}),
    ]
    for source, ts, data in rows:
        session.add(Event(source=source, timestamp=ts, data=data))
    session.commit()


def ids(session, query):
    stmt = generate_event_sql_query(parser.parse(query))
    return sorted(e.id for e in session.exec(stmt).all())


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        # Sources by name
        ('source = "lab-win-security"', [1, 2, 3]),
        ('source = "lab-bcn-proxy"', [4]),
        ('source in ["lab-bcn-proxy", "lab-bcn-flow"]', [4, 5, 6]),
        ('source startswith "lab-bcn-"', [4, 5, 6]),
        ('source ~ "FLOW"', [5, 6]),
        ('source != "lab-win-security"', [4, 5, 6]),
        ('source = "no-such-source"', []),
        ("source = 2", [4]),  # ids still work
        # Relative times
        ("timestamp > now-10m", [1, 4]),
        ("timestamp > now - 1h", [1, 4, 5, 6]),
        ("timestamp >= now-3h and timestamp < now-1h", [2]),
        ("timestamp > now-1d", [1, 2, 4, 5, 6]),
        ("timestamp > now-1w", [1, 2, 3, 4, 5, 6]),
        ("timestamp > now", []),
        ("timestamp < now", [1, 2, 3, 4, 5, 6]),
        # Numbers and text compare equal
        ("data.EventID = 4625", [1]),
        ('data.EventID = "4625"', [1]),
        ("data.EventID = 4624", [2]),
        ('data.EventID = "4624"', [2]),
        ("data.EventID in [4624, 4625]", [1, 2]),
        ('data.EventID in ["4624", 4625]', [1, 2]),
        ("data.EventID != 4625", [2, 3]),
        ("data.LogonType = 3", [1, 2]),
        # Ordering is numeric for numbers stored either way, never text-vs-number
        ("data.EventID > 4624", [1, 3]),
        ("data.EventID >= 4624", [1, 2, 3]),
        ("data.EventID < 100", []),
        ("data.bytes_in < 100", [4]),
        ("data.TargetUserName > 5", []),  # text that isn't a number never matches
        # IP networks
        ("data.src in 10.30.1.0/24", [5, 6]),
        ("data.dst in 10.0.0.0/8", [6]),
        ("not data.dst in 10.0.0.0/8", [5]),  # only flows: others have no dst
        ("not data.src in 10.30.1.0/24", []),
        ("data.IpAddress in [10.20.0.32/30, 10.20.0.20]", [1, 2]),
        ("data.dst in [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]", [6]),
        ("data.client = 10.30.1.103", [4]),  # a bare address is text
        ("data.client in 10.30.1.103/32", [4]),
        ("data.uri in 10.0.0.0/8", []),  # not an address: no match, no error
        # startswith / endswith / contains
        ('data.TargetUserName startswith "adm-"', [2]),
        ('data.TargetUserName startswith "ADM-"', [2]),  # ignores case
        ('data.NewProcessName endswith "\\rundll32.exe"', [3]),
        ('data.host endswith ".example"', [4]),
        ('data.CommandLine ~ "comsvcs"', [3]),
        # % and _ are literal now
        ('data.uri ~ "50%_"', [4]),
        ('data.uri ~ "5_%"', []),
        ('data.uri ~ "%"', [4]),
        ('data.host ~ "_"', []),
        # Escaped strings; other backslashes are kept as typed
        ('data.CommandLine ~ "\\"C:\\\\t.dmp\\""', [3]),
        ('data.NewProcessName = "C:\\Windows\\System32\\rundll32.exe"', [3]),
        ('data.NewProcessName = "C:\\\\Windows\\\\System32\\\\rundll32.exe"', [3]),
        # Everything together
        ('source = "lab-bcn-flow" and data.src in 10.30.1.0/24 and not data.dst in 10.0.0.0/8 '
         "and timestamp > now-1h", [5]),
    ],
)
def test_filters(session, lab, query, expected):
    assert ids(session, query) == expected


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("data.user = now", "only work with `timestamp`"),
        ("data.x > now-5m", "only work with `timestamp`"),
        ("id > now", "compared with numbers"),
        ('source > "lab"', "can't be compared"),
        ('source in [1, "lab"]', "not both"),
        ("data.src > 10.0.0.0/8", "Use `in`"),
        ("data.x startswith 5", "needs a text value"),
        ("timestamp startswith \"2024\"", "can't be used with `timestamp`"),
        ("data.src in 10.0.0.0/33", "Invalid IP"),
        ("data.src = 999.1.1.1", "Invalid IP"),
        ("timestamp > 10.0.0.0/8", "Invalid timestamp"),
        ("timestamp > now15m", "Invalid timestamp"),  # a word, not a relative time
        ("id in 5", "needs a list or an IP network"),
    ],
)
def test_bad_filters_explain_themselves(query, message):
    with pytest.raises(QueryError, match=message.replace("(", r"\(")):
        generate_event_sql_query(parser.parse(query))


@pytest.mark.parametrize(
    "query",
    ["timestamp > now-15", "timestamp > now-15x", "id IN [1]"],
)
def test_malformed_filters_are_syntax_errors(query):
    with pytest.raises(lark.exceptions.UnexpectedInput):
        generate_event_sql_query(parser.parse(query))


def test_words_starting_with_now_or_keywords_are_still_words(session, lab):
    session.add(Event(source=1, timestamp=NOW, data={"user": "nowak", "role": "index"}))
    session.commit()
    assert ids(session, "data.user = nowak") == [7]
    assert ids(session, "data.role = index") == [7]


@pytest.mark.parametrize(
    ("value", "expected"),
    [(5, 5), (7.5, 7.5), ("4625", 4625.0), (" 7.5 ", 7.5), ("abc", None), ("", None),
     ("nan", None), ("inf", None), (True, None), (None, None)],
)
def test_mini_num(value, expected):
    assert mini_num(value) == expected


@pytest.mark.parametrize(
    ("ip", "cidr", "expected"),
    [("10.1.2.3", "10.0.0.0/8", 1), ("11.0.0.1", "10.0.0.0/8", 0), (" 10.0.0.1", "10.0.0.0/8", 1),
     ("not-an-ip", "10.0.0.0/8", 0), (None, "10.0.0.0/8", None), (5, "10.0.0.0/8", 0),
     ("fd00::1", "10.0.0.0/8", 0)],
)
def test_mini_ip_in(ip, cidr, expected):
    assert mini_ip_in(ip, cidr) == expected


@pytest.mark.parametrize(
    "query",
    ["data.inbound = 1", "data.nowait = now_ish", "data.startswith_x = in_progress",
     'data.ends endswith "x"'],
)
def test_keys_starting_with_keywords_parse(query):
    generate_event_sql_query(parser.parse(query))
