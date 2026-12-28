"""Data models and database tables.

* Events and their sources (`Event`, `Source`), with request and page models.
* Users and login tokens (`User`, `AuthToken`).
* Detection rules and the alerts they raise (`Rule`, `Alert`, see
  mini_siem.rules), with backtest request and result models.
* The indexes that keep searches and rules fast (`INDEXED_NUMBERS`,
  `INDEXED_TEXT`; the text index is in mini_siem.textindex).
* `create_database()` creates missing tables and indexes (and sets aside the
  unused rule/alert tables of earlier versions).
"""

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import field_validator
from sqlalchemy import JSON, REAL, TIMESTAMP, Column, Index, String, bindparam, cast, event, func, inspect, text
from sqlalchemy.schema import CreateIndex
from sqlmodel import Field, SQLModel, create_engine

# Registers the SQL functions the query parser uses on every SQLite connection.
import mini_siem.sqlfuncs  # noqa: F401  isort: skip
from mini_siem.textindex import create_text_index

# Define the SQLite database file name
_sqlite_file_name = "database.db"
# Construct the SQLite URL
_sqlite_url = f"sqlite:///{_sqlite_file_name}"

engine = create_engine(_sqlite_url)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"


def to_utc_naive(value: datetime) -> datetime:
    """Converts a datetime to UTC without timezone info, for storing and comparing.

    Event timestamps are stored as UTC without an offset, because the SQLite
    column can't hold one: an aware datetime written as-is would silently lose
    its offset, so 12:00+02:00 would be stored as 12:00 instead of 10:00 UTC.
    Values without timezone info are taken to be UTC already.
    """
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def utcnow() -> datetime:
    """The current time in UTC, without timezone info (like stored times)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def from_epoch(seconds: float) -> datetime:
    """Unix epoch seconds as a UTC datetime without timezone info."""
    return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)


class EventCreate(SQLModel):
    """Request body for one event.

    timestamp accepts ISO-8601 strings (with or without an offset; no offset
    means UTC) or Unix epoch seconds. It's converted to UTC before storing.
    """

    timestamp: datetime | None = None
    source: int
    data: dict

    @field_validator("timestamp")
    @classmethod
    def _timestamp_to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else to_utc_naive(value)


class Event(SQLModel, table=True):
    """Represents an event that occurred in the system.

    Attributes:
    id (int | None): Unique identifier for the event (primary key).
    timestamp (datetime): When the event occurred, in UTC.
    source_type (int): Foreign key referencing the source of the event.
    data (dict): Additional data associated with the event stored as JSON.

    """

    id: int | None = Field(primary_key=True, default=None)
    timestamp: datetime | None = Field(sa_column=Column(TIMESTAMP))
    source: int = Field(foreign_key="source.id")
    data: dict = Field(sa_column=Column(JSON))


# Indexes on events ------------------------------------------------------------

# Fields inside data that get an index, for `=` and `in` searches (also with IP
# networks). For `~`, see mini_siem.textindex. Every index
# makes storing events a little slower, so only list fields that are searched
# often and narrow things down. INDEXED_NUMBERS are compared with numbers
# (stored as a number or as text), INDEXED_TEXT with text.
#
# Existing databases get new entries at the next start. An index is recognised
# by its name, so when changing what one contains, also rename it.
INDEXED_NUMBERS = ("EventID",)
INDEXED_TEXT = ("IpAddress", "TargetUserName", "client", "dst", "host", "src", "src_ip")


def json_value(path: list[str], type_=None):
    """The value at data.<path>, as SQLite stores it: a number stays a number
    and text stays text.

    The path is written into the SQL (quoted by SQLAlchemy) rather than sent
    as a parameter: SQLite only uses an index on an expression when the query
    contains that same expression.
    """
    json_path = "$" + "".join('."%s"' % key for key in path)
    return func.json_extract(
        Event.data, bindparam(None, json_path, String, literal_execute=True), type_=type_
    )


def json_number(path: list[str]):
    """The value at data.<path> as SQLite's own idea of a number.

    Only for narrowing down with an index: text that merely starts with a
    number counts too ("46abc" is 46), and other text is 0. The parser checks
    the exact value with mini_num as well. The index can't contain mini_num
    itself, because then the database could only be written or checked by
    programs that define that function (not sqlite3, or the lab's backup test).
    """
    return cast(json_value(path), REAL)


def _event_indexes() -> list[Index]:
    # The timestamp comes second, so a search for one value within a time range
    # reads only that range. Events without the field are left out of the index.
    fields = [(name, json_number([name])) for name in INDEXED_NUMBERS]
    fields += [(name, json_value([name])) for name in INDEXED_TEXT]
    return [
        Index("ix_event_timestamp", Event.timestamp),
        Index("ix_event_source", Event.source, Event.timestamp),
        *(
            Index("ix_event_data_" + name, value, Event.timestamp, sqlite_where=value.is_not(None))
            for name, value in fields
        ),
    ]


EVENT_INDEXES = _event_indexes()


@event.listens_for(Event.__table__, "after_create")
def _text_index_with_new_table(_table, connection, **_kw):
    create_text_index(connection)


class Source(SQLModel, table=True):
    """Represents a source of events in the system.

    Attributes:
    id (int | None): Unique identifier for the source (primary key).
    name (str): Name of the source.
    type (str): Type of the source.
    description (str): Description of the source.

    """

    id: int | None = Field(primary_key=True, default=None)
    name: str
    type: str
    description: str | None = None


class SourceCreate(SQLModel):
    """Request body for creating a source (the server assigns the id)."""

    name: str
    type: str
    description: str | None = None


class SourceUpdate(SQLModel):
    """Request body for a partial source update: every field is optional."""

    name: str | None = None
    type: str | None = None
    description: str | None = None


class EventPage(SQLModel):
    """One page of events, newest first.

    Attributes:
    items (list[Event]): The events on this page.
    total (int): How many events match in total, across all pages.
    limit (int): The page size that was requested.
    offset (int): How many matching events were skipped before this page.
    next_cursor (str | None): Pass as ``cursor`` to get the next page; None
        on the last page. Unlike offset, it isn't shifted by new events.

    """

    items: list[Event]
    total: int
    limit: int
    offset: int
    next_cursor: str | None = None


class StatsPage(SQLModel):
    """One page of `| stats` results: grouped rows instead of events.

    Attributes:
    columns (list[str]): Column names, in order: span bucket (`time`), group
        fields, then aggregates.
    rows (list[dict]): One dict per group, column name -> value.
    row_queries (list[str | None]): For each row, a query listing the events
        it counts (None when a group value can't be written as a filter).
    total (int): How many groups there are, across all pages.
    limit (int), offset (int): As for EventPage.
    """

    columns: list[str]
    rows: list[dict[str, Any]]
    row_queries: list[str | None]
    total: int
    limit: int
    offset: int


DURATION_PATTERN = r"^\d+[smhdw]$"
_DURATION_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def duration_seconds(duration: str) -> int:
    """'5m' -> 300. Units: s, m, h, d, w."""
    return int(duration[:-1]) * _DURATION_SECONDS[duration[-1]]


class Rule(SQLModel, table=True):
    """A saved query that runs on a schedule and raises alerts.

    Attributes:
    name (str): Unique name, shown on its alerts.
    description (str): What it detects and how to respond.
    query (str): A filter, or a filter with `| stats` (docs/rules.md).
    severity (Severity): Copied to its alerts.
    interval (str): How often it runs, e.g. "5m".
    window (str | None): For stats rules, how far back each run looks
        (default: the interval). Filter rules look at events that arrived
        since the previous run instead.
    enabled (bool): Disabled rules don't run.
    last_run_at, last_error: The latest run, and its error if it failed.
    last_event_id (int): Filter rules: the newest event id already looked
        at. Starts at the newest event when the rule is created, so a new
        rule only alerts on new events (use a backtest for the history).
    """

    id: int | None = Field(primary_key=True, default=None)
    name: str = Field(unique=True, index=True)
    description: str = ""
    query: str
    severity: Severity = Severity.MEDIUM
    interval: str = "5m"
    window: str | None = None
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: str | None = None
    last_run_at: datetime | None = Field(default=None, sa_column=Column(TIMESTAMP))
    last_error: str | None = None
    last_event_id: int = 0


def _check_duration(value: str | None) -> str | None:
    if value is not None and not re.fullmatch(DURATION_PATTERN, value):
        raise ValueError("use a number and a unit (s, m, h, d or w), e.g. 5m")
    if value is not None and duration_seconds(value) <= 0:
        raise ValueError("must be longer than 0")
    return value


class _Durations(SQLModel):
    @field_validator("interval", "window", check_fields=False)
    @classmethod
    def _durations(cls, value):
        return _check_duration(value)


class RuleCreate(_Durations):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    query: str = Field(min_length=1)
    severity: Severity = Severity.MEDIUM
    interval: str = "5m"
    window: str | None = None
    enabled: bool = True


class RuleUpdate(_Durations):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    query: str | None = Field(default=None, min_length=1)
    severity: Severity | None = None
    interval: str | None = None
    window: str | None = None
    enabled: bool | None = None


class RulePublic(SQLModel):
    id: int
    name: str
    description: str
    query: str
    severity: Severity
    interval: str
    window: str | None
    enabled: bool
    created_at: datetime
    created_by: str | None
    last_run_at: datetime | None
    last_error: str | None
    open_alerts: int = 0


class Alert(SQLModel, table=True):
    """Raised by a rule run: matching events (filter rules) or one result
    row (stats rules).

    Attributes:
    rule_id (int): The rule that raised it (its alerts go when it's deleted).
    created_at (datetime): When it was raised (UTC).
    status (AlertStatus): open, acknowledged or closed.
    severity (Severity): The rule's severity at the time.
    title (str): The rule's name at the time.
    summary (str): What matched, e.g. "8 events" or the row's values.
    count (int): How many events it covers.
    row (dict | None): The stats row, for stats rules.
    query (str | None): Lists the events behind the alert.
    key (str): What repeats are recognised by (stats: the row's groups).
    window_start, window_end: The time range the run looked at.
    updated_at, updated_by, note: The latest status change.
    """

    id: int | None = Field(primary_key=True, default=None)
    rule_id: int = Field(foreign_key="rule.id", index=True)
    created_at: datetime = Field(sa_column=Column(TIMESTAMP, index=True))
    status: AlertStatus = Field(default=AlertStatus.OPEN, index=True)
    severity: Severity
    title: str
    summary: str
    count: int
    row: dict[str, Any] | None = Field(default=None, sa_column=Column(JSON))
    query: str | None = None
    key: str = ""
    window_start: datetime | None = Field(default=None, sa_column=Column(TIMESTAMP))
    window_end: datetime | None = Field(default=None, sa_column=Column(TIMESTAMP))
    updated_at: datetime | None = Field(default=None, sa_column=Column(TIMESTAMP))
    updated_by: str | None = None
    note: str | None = None


class AlertUpdate(SQLModel):
    status: AlertStatus
    note: str | None = Field(default=None, max_length=2000)


class AlertPage(SQLModel):
    items: list[Alert]
    total: int
    limit: int
    offset: int


class BacktestRequest(_Durations):
    """A rule to try against stored events: a saved rule's settings or new ones."""

    query: str = Field(min_length=1)
    interval: str = "5m"
    window: str | None = None
    since: datetime | None = None
    until: datetime | None = None

    @field_validator("since", "until")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else to_utc_naive(value)


class BacktestAlert(SQLModel):
    at: datetime
    summary: str
    count: int
    query: str | None


class BacktestResult(SQLModel):
    since: datetime | None
    until: datetime | None
    runs: int
    alerts: int
    events: int
    first: list[BacktestAlert]


class User(SQLModel, table=True):
    """A person who can log in to Mini SIEM.

    Attributes:
    id (int | None): Unique identifier for the user (primary key).
    username (str): Unique login name.
    password_hash (str): scrypt hash from mini_siem.security.hash_password.
    is_active (bool): Inactive users can't log in.
    created_at (datetime): When the account was created (UTC).

    """

    id: int | None = Field(primary_key=True, default=None)
    username: str = Field(unique=True, index=True)
    password_hash: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class UserPublic(SQLModel):
    """A user as returned by the API: never includes the password hash."""

    id: int
    username: str


class LoginRequest(SQLModel):
    """Request body for logging in."""

    username: str
    password: str


class AuthToken(SQLModel, table=True):
    """A login session: the bearer token a user's client sends with requests.

    Only a SHA-256 hash of the token is stored, so a copy of the database
    can't be used to act as a logged-in user.

    Attributes:
    id (int | None): Unique identifier (primary key).
    user_id (int): The user this token logs in as.
    token_hash (str): Hex SHA-256 of the token.
    created_at (datetime): When the token was issued (UTC).
    expires_at (datetime): After this, the token is refused (UTC).

    """

    id: int | None = Field(primary_key=True, default=None)
    user_id: int = Field(foreign_key="user.id", index=True)
    token_hash: str = Field(unique=True, index=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime


class LoginResponse(SQLModel):
    """A successful login: send ``token`` as ``Authorization: Bearer <token>``."""

    user: UserPublic
    token: str
    expires_at: datetime


def _set_aside_old_rule_tables(connection) -> None:
    """Before rules worked, `rule` and `alert` tables with another layout
    were created (and never used). Rename them out of the way, keeping any
    rows, so the current tables can be created."""
    inspector = inspect(connection)
    tables = inspector.get_table_names()
    if "rule" not in tables:
        return
    if "condition" not in {c["name"] for c in inspector.get_columns("rule")}:
        return  # already the current layout
    for table in ("alert", "rule"):  # alert first: it refers to rule
        if table in tables:
            old = table + "_unused_v0"
            connection.execute(text(f'DROP TABLE IF EXISTS "{old}"'))
            connection.execute(text(f'ALTER TABLE "{table}" RENAME TO "{old}"'))


def create_database(engine=engine):
    """Creates the tables and event indexes that don't exist yet."""
    with engine.begin() as connection:
        _set_aside_old_rule_tables(connection)
    SQLModel.metadata.create_all(engine)
    # create_all only adds indexes along with a new table.
    with engine.begin() as connection:
        for index in EVENT_INDEXES:
            connection.execute(CreateIndex(index, if_not_exists=True))
    with engine.begin() as connection:
        create_text_index(connection)
