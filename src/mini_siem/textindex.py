"""The text index: makes `~`, `startswith` and `endswith` fast on a few fields.

`event_text` is an SQLite full-text (FTS5) table with one column per field in
TEXT_FIELDS, and the event's id as its rowid. It uses the trigram tokenizer,
which indexes every three letters in a row, so it finds text anywhere inside
a value, not just whole words. Texts shorter than three characters can't use it.

Triggers on the event table keep it in step, whichever program writes the
events. It only narrows a search down: the parser still compares the value
itself, so the index never decides what matches.
"""

from sqlalchemy import Select, column, select, table

# Fields inside data that are in the text index: ones with long values that are
# searched for a part. Each makes storing an event with that field slower. After
# a change here, the index is rebuilt at the next start.
TEXT_FIELDS = ("CommandLine", "NewProcessName", "ParentProcessName", "Image", "ParentImage")

_COLUMNS = ", ".join('"%s"' % f for f in TEXT_FIELDS)


def _values(data: str) -> str:
    return ", ".join("json_extract(%s, '$.\"%s\"')" % (data, f) for f in TEXT_FIELDS)


def _any_value(data: str) -> str:
    return "coalesce(%s) IS NOT NULL" % _values(data)


_CREATE = f"CREATE VIRTUAL TABLE event_text USING fts5({_COLUMNS}, tokenize='trigram')"
_FILL = (
    f"INSERT INTO event_text (rowid, {_COLUMNS}) SELECT id, {_values('data')} FROM event WHERE {_any_value('data')}"
)
_ADD_NEW = f"INSERT INTO event_text (rowid, {_COLUMNS}) SELECT new.id, {_values('new.data')} WHERE {_any_value('new.data')};"
_REMOVE_OLD = "DELETE FROM event_text WHERE rowid = old.id;"
_TRIGGERS = {
    "event_text_insert": f"AFTER INSERT ON event BEGIN {_ADD_NEW} END",
    "event_text_update": f"AFTER UPDATE OF id, data ON event BEGIN {_REMOVE_OLD} {_ADD_NEW} END",
    "event_text_delete": f"AFTER DELETE ON event BEGIN {_REMOVE_OLD} END",
}


def _is_current(connection) -> bool:
    rows = connection.exec_driver_sql("PRAGMA table_info(event_text)").all()
    return tuple(row[1] for row in rows) == TEXT_FIELDS


def create_text_index(connection) -> None:
    """Creates the text index and fills it with the stored events, unless it's
    there already with the same fields.

    It's all one transaction. A half-filled index would make searches miss
    events without any sign of it.
    """
    if _is_current(connection):
        return
    # Python's sqlite3 module doesn't start a transaction by itself for CREATE.
    if not connection.connection.in_transaction:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        if _is_current(connection):  # another process was faster
            return
    for name in _TRIGGERS:
        connection.exec_driver_sql(f"DROP TRIGGER IF EXISTS {name}")
    connection.exec_driver_sql("DROP TABLE IF EXISTS event_text")
    connection.exec_driver_sql(_CREATE)
    connection.exec_driver_sql(_FILL)
    for name, body in _TRIGGERS.items():
        connection.exec_driver_sql(f"CREATE TRIGGER {name} {body}")


def ids_containing(field: str, text: str) -> Select | None:
    """A select of the ids of events whose field may contain the text, ignoring
    case, or None if the index can't tell."""
    if field not in TEXT_FIELDS or len(text) < 3 or "\0" in text:
        return None
    phrase = '"%s" : "%s"' % (field, text.replace('"', '""'))
    event_text = table("event_text", column("rowid"))
    return select(event_text.c.rowid).where(column("event_text").op("MATCH")(phrase))
