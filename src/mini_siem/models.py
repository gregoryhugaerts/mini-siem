"""This module defines the data models and database schema for an event-driven system.

It includes the following components:

* An `Action` enum representing possible actions that can be taken in response to an event.
* An `Event` model representing an event that occurred in the system.
* A `Source` model representing a source of events in the system.
* An `Alert` model representing an alert triggered by a rule.
* A `Rule` model representing a rule that triggers alerts based on events.
* A `create_database` function that creates a SQLite database with the specified file name and constructs the database engine.

The database schema is defined using SQLModel, and the `create_database` function creates all tables in the database based on the SQLModel metadata.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import field_validator
from sqlalchemy import JSON, TIMESTAMP, Column
from sqlmodel import Field, SQLModel, create_engine

# Registers the SQL functions the query parser uses on every SQLite connection.
import mini_siem.sqlfuncs  # noqa: F401  isort: skip

# Define the SQLite database file name
_sqlite_file_name = "database.db"
# Construct the SQLite URL
_sqlite_url = f"sqlite:///{_sqlite_file_name}"

# Create a database engine with echo mode enabled
engine = create_engine(_sqlite_url, echo=True)


class Action(Enum):
    """Enum representing possible actions that can be taken in response to an event.

    Attributes:
    ALERT (str): Send an alert.
    RUN_SCRIPT (str): Run a script.

    """

    ALERT = "alert"
    RUN_SCRIPT = "run script"


class Status(Enum):
    OPEN = "open"
    CLOSED = "closed"
    RESOLVED = "resolved"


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


class Alert(SQLModel, table=True):
    """Represents an alert triggered by a rule.

    Attributes:
    id (int | None): Unique identifier for the alert (primary key).
    timestamp (datetime): Timestamp when the alert was triggered.
    rule_id (int): Foreign key referencing the rule that triggered the alert.
    event_id (int): Foreign key referencing the event that triggered the alert.
    status (Literal["open", "closed", "resolved"]): Status of the alert.
    description (str): Description of the alert.

    """

    id: int | None = Field(primary_key=True, default=None)
    timestamp: datetime | None = Field(sa_column=Column(TIMESTAMP))
    rule_id: int = Field(foreign_key="rule.id")
    event_id: int = Field(foreign_key="event.id")
    status: Status
    description: str


class Rule(SQLModel, table=True):
    """Represents a rule that triggers alerts based on events.

    Attributes:
    id (int | None): Unique identifier for the rule (primary key).
    name (str): Name of the rule.
    description (str): Description of the rule.
    condition (str): Condition that triggers the rule.
    action (list[Action]): Action to take when the rule is triggered.
    enabled (bool): Whether the rule is enabled.

    """

    id: int | None = Field(primary_key=True, default=None)
    name: str
    description: str
    condition: str
    action: list[Action] = Field(sa_column=Column(JSON))
    enabled: bool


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


def create_database():
    # Create all tables in the database based on the SQLModel metadata
    SQLModel.metadata.create_all(engine)
