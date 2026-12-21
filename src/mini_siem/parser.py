"""The Mini SIEM query language: parsing and translation to SQL.

A query is comparisons (``field operator value``) combined with ``and``,
``or``, ``not`` and brackets. The user-facing reference is
docs/query-syntax.md; keep it in step with this module.

    data.src_ip in 10.30.1.0/24 and data.EventID = 4625 and timestamp > now-15m

The parser (Lark) turns the text into a tree; generate_event_sql_query()
turns the tree into a SQLAlchemy select over Event. Values that can't be
used as written raise QueryError, which the API reports as a 400.

Two SQLite functions from mini_siem.sqlfuncs do the comparisons SQL can't:
mini_num (text that reads as a number) and mini_ip_in (CIDR ranges).
"""

import ipaddress
import operator
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import cast

import lark
from sqlalchemy import ColumnElement, false, func, not_ as sql_not
from sqlmodel import and_, or_, select
from sqlmodel.sql._expression_select_cls import SelectOfScalar

from mini_siem.models import Event, Source, to_utc_naive

query_grammar = r"""
    start: query
    ?query: or_expr
    ?or_expr: and_expr (OR and_expr)*
    ?and_expr: not_expr (AND not_expr)*
    ?not_expr: NOT not_expr
             | atom
    ?atom: filter
         | "(" query ")"
    filter: attr cmp value | nested_attr cmp value
    cmp: ">=" | "<=" | "!=" | "!~" | ">" | "<" | "=" | "~"
       | IN | STARTSWITH | ENDSWITH
    attr: "id" | "timestamp" | "source"
    nested_attr: "data" ( "." key )*
    key: CNAME
    value: RELTIME | IPV4 | SIGNED_NUMBER | ESCAPED_STRING | VARIABLE | list
    list: "[" value ("," value)* "]"
    AND.2: "and"
    OR.2: "or"
    NOT.2: "not"
    IN.2: "in"
    STARTSWITH.2: "startswith"
    ENDSWITH.2: "endswith"
    // now, now-15m, now - 2h ... (s, m, h, d or w). Not part of a longer word.
    RELTIME.3: /now(?![A-Za-z0-9_])(\s*-\s*\d+\s*[smhdw](?![A-Za-z0-9_]))?/
    // An IPv4 address, optionally with a /prefix (a network).
    IPV4.3: /\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?(?![\d.])/
    %import common.CNAME
    %import common.ESCAPED_STRING
    %import common.SIGNED_NUMBER
    %import common.WS
    %ignore WS
    VARIABLE: /[a-zA-Z_][a-zA-Z_0-9]*/
"""

parser = lark.Lark(query_grammar, start="start", keep_all_tokens=True)


class QueryError(ValueError):
    """A query that parsed but cannot be turned into SQL (bad value or type)."""


@dataclass(frozen=True)
class RelativeTime:
    """``now`` or ``now-<n><unit>``: resolved when the query runs."""

    ago: timedelta

    def resolve(self) -> datetime:
        return datetime.now(timezone.utc).replace(tzinfo=None) - self.ago


@dataclass(frozen=True)
class Network:
    """An IPv4 network written as CIDR, e.g. 10.30.1.0/24."""

    network: ipaddress.IPv4Network

    def __str__(self) -> str:
        return str(self.network)


_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}

_ORDERING = {
    ">": operator.gt,
    "<": operator.lt,
    ">=": operator.ge,
    "<=": operator.le,
}
_TEXT_MATCH = {"~", "!~", "startswith", "endswith"}
_NEGATED = {"!=": "=", "!~": "~"}


def generate_event_sql_query(tree: lark.Tree) -> SelectOfScalar:
    """Generates a SQL query from a parsed query tree.

    Example:
        >>> generate_event_sql_query(parser.parse("id = 1 and timestamp > now-1h"))
    """
    return select(Event).where(_eval(tree.children[0]))


def _eval(node) -> ColumnElement[bool]:
    """Recursively turns a tree node (filter, and/or chain, not, brackets) into SQL."""
    if node.data == "filter":
        return _handle_filter(node)

    if node.data == "not_expr":
        # children: [NOT token, <nested not_expr or atom>]
        return sql_not(_eval(node.children[1]))

    if node.data == "atom":
        # Brackets: the children include the "(" and ")" tokens.
        return _eval(next(c for c in node.children if isinstance(c, lark.Tree)))

    if node.data in ("and_expr", "or_expr"):
        # children alternate: expr, AND/OR token, expr, ...
        result = _eval(node.children[0])
        for op_token, right in zip(node.children[1::2], node.children[2::2]):
            combine = and_ if cast(lark.Token, op_token).type == "AND" else or_
            result = combine(result, _eval(right))
        return result

    raise ValueError("Unexpected node type: %s" % node.data)


# Values ---------------------------------------------------------------------


def _unescape(quoted: str) -> str:
    r"""Strips the quotes and resolves \" and \\. Any other backslash is kept
    as typed, so Windows paths like "C:\Windows" work without doubling."""
    return re.sub(r'\\(["\\])', r"\1", quoted[1:-1])


def _parse_value(value_node: lark.Tree):
    """Converts a `value` node into str, int, float, RelativeTime, Network or a list."""
    child = value_node.children[0]

    if isinstance(child, lark.Tree) and child.data == "list":
        # The children include the "[", "," and "]" tokens.
        return [
            _parse_value(item)
            for item in child.children
            if isinstance(item, lark.Tree) and item.data == "value"
        ]

    token = cast(lark.Token, child)
    if token.type == "ESCAPED_STRING":
        return _unescape(token.value)
    if token.type == "SIGNED_NUMBER":
        return float(token.value) if "." in token.value else int(token.value)
    if token.type == "RELTIME":
        match = re.fullmatch(r"now(?:\s*-\s*(\d+)\s*([smhdw]))?", token.value)
        assert match is not None
        amount, unit = match.groups()
        return RelativeTime(timedelta(**{_UNITS[unit]: int(amount)}) if amount else timedelta())
    if token.type == "IPV4":
        try:
            if "/" in token.value:
                return Network(ipaddress.IPv4Network(token.value, strict=False))
            return str(ipaddress.IPv4Address(token.value))
        except ValueError as exc:
            raise QueryError("Invalid IP address or network: %s" % token.value) from exc
    return token.value  # VARIABLE: a bare word, used as text


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_number(text: str) -> float | None:
    """The number a text value reads as, if any ("4625" -> 4625.0)."""
    try:
        return float(text)
    except ValueError:
        return None


def _describe(value) -> str:
    if isinstance(value, RelativeTime):
        return "a relative time"
    if isinstance(value, Network):
        return "an IP network"
    return repr(value)


# Comparisons ----------------------------------------------------------------


def _handle_filter(filter: lark.Tree) -> ColumnElement[bool]:
    target = filter.children[0]
    cmp: str = cast(lark.Token, filter.children[1].children[0]).value
    value = _parse_value(filter.children[2])

    if cmp == "in" and not isinstance(value, (list, Network)):
        raise QueryError("`in` needs a list or an IP network, e.g. field in [1, 2, 3]")
    if cmp != "in" and isinstance(value, list):
        raise QueryError("A list value is only allowed with `in`")

    # Negations are built from the positive comparison. Note that a field an
    # event doesn't have never matches either way (SQL NULL), see the docs.
    if cmp in _NEGATED:
        return sql_not(_compare(target, _NEGATED[cmp], value))
    return _compare(target, cmp, value)


def _compare(target: lark.Tree, cmp: str, value) -> ColumnElement[bool]:
    if target.data == "nested_attr":
        # children: ["data" token, "." token, key tree, "." token, key tree, ...]
        path = [
            cast(lark.Token, part.children[0]).value
            for part in target.children
            if isinstance(part, lark.Tree) and part.data == "key"
        ]
        if not path:
            raise QueryError("Query a field inside data, e.g. data.src_ip")
        return _compare_data(path, cmp, value)

    name = cast(lark.Token, target.children[0]).value
    if name == "timestamp":
        return _compare_timestamp(cmp, value)
    if name == "source":
        return _compare_source(cmp, value)
    return _compare_plain(Event.id, "id", cmp, value)


def _values(value) -> list:
    return value if isinstance(value, list) else [value]


def _text_match(column, cmp: str, text) -> ColumnElement[bool]:
    """~, startswith, endswith: case-insensitive (for ASCII letters), and
    % and _ in the text are matched literally."""
    if not isinstance(text, str):
        raise QueryError("`%s` needs a text value, not %s" % (cmp, _describe(text)))
    if cmp == "~":
        return column.contains(text, autoescape=True)
    if cmp == "startswith":
        return column.startswith(text, autoescape=True)
    return column.endswith(text, autoescape=True)


def _compare_plain(column, name: str, cmp: str, value) -> ColumnElement[bool]:
    """id (and source ids): numbers only."""
    for v in _values(value):
        if not _is_number(v):
            raise QueryError("`%s` is compared with numbers, not %s" % (name, _describe(v)))
    if cmp in _TEXT_MATCH:
        raise QueryError("`%s` can't be used with `%s`" % (cmp, name))
    if cmp == "in":
        return column.in_(value)
    if cmp == "=":
        return column == value
    return _ORDERING[cmp](column, value)


def _compare_source(cmp: str, value) -> ColumnElement[bool]:
    """source = 3 compares the id; source = "lab-win-security" (or any text
    operator) compares the source's name."""
    values = _values(value)
    if all(_is_number(v) for v in values):
        return _compare_plain(Event.source, "source", cmp, value)
    if not all(isinstance(v, str) for v in values):
        raise QueryError("Compare `source` with ids or with names, not both")
    if cmp in _ORDERING:
        raise QueryError("Source names can't be compared with `%s`" % cmp)
    if cmp in _TEXT_MATCH:
        names = _text_match(Source.name, cmp, value)
    elif cmp == "in":
        names = Source.name.in_(values)
    else:
        names = Source.name == value
    return Event.source.in_(select(Source.id).where(names))


def _timestamp_value(value) -> datetime:
    """A query value for `timestamp` as a UTC datetime: ISO-8601 text (with
    or without an offset), Unix epoch seconds, or now / now-<n><unit>."""
    if isinstance(value, RelativeTime):
        return value.resolve()
    if _is_number(value):
        return datetime.fromtimestamp(value, tz=timezone.utc).replace(tzinfo=None)
    if isinstance(value, str):
        try:
            # Stored timestamps are UTC, so an offset in the query is converted too.
            return to_utc_naive(datetime.fromisoformat(value))
        except ValueError:
            pass
    raise QueryError(
        "Invalid timestamp %s; use ISO-8601, epoch seconds or now-15m" % _describe(value)
    )


def _compare_timestamp(cmp: str, value) -> ColumnElement[bool]:
    if cmp in _TEXT_MATCH:
        raise QueryError("`%s` can't be used with `timestamp`" % cmp)
    if cmp == "in":
        return Event.timestamp.in_([_timestamp_value(v) for v in _values(value)])
    moment = _timestamp_value(value)
    if cmp == "=":
        return Event.timestamp == moment
    return _ORDERING[cmp](Event.timestamp, moment)


def _compare_data(path: list[str], cmp: str, value) -> ColumnElement[bool]:
    # The JSON value itself, as SQLite stores it: a number stays a number and
    # text stays text (data['x'] would give JSON-quoted text instead).
    json_path = "$" + "".join('."%s"' % key for key in path)
    raw = func.json_extract(Event.data, json_path)
    text = Event.data[path[0] if len(path) == 1 else tuple(path)].as_string()
    number = func.mini_num(raw)

    if any(isinstance(v, RelativeTime) for v in _values(value)):
        raise QueryError("Relative times like now-15m only work with `timestamp`")

    if cmp in _TEXT_MATCH:
        return _text_match(text, cmp, value)

    if cmp in _ORDERING:
        if isinstance(value, Network):
            raise QueryError("Use `in` (or `=`) with an IP network, not `%s`" % cmp)
        if _is_number(value):
            # Numeric order, also for numbers stored as text ("4625").
            # Text that isn't a number never matches.
            return _ORDERING[cmp](number, value)
        return _ORDERING[cmp](text, value)  # text order

    # = and in: match if any of the values matches.
    terms = []
    for v in _values(value):
        if isinstance(v, Network):
            terms.append(func.mini_ip_in(text, str(v)) == 1)
        elif _is_number(v):
            # 4625 matches the number 4625 and the text "4625".
            terms.append(number == v)
        else:
            # "4625" matches the text "4625" and the number 4625.
            as_number = _as_number(v)
            if as_number is None:
                terms.append(text == v)
            else:
                terms.append(or_(text == v, number == as_number))
    return or_(*terms) if terms else false()
