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
from functools import partial
from typing import cast

import lark
from sqlalchemy import ColumnElement, String, false, func, not_ as sql_not, true
from sqlmodel import and_, or_, select
from sqlmodel.sql._expression_select_cls import SelectOfScalar

from mini_siem.models import INDEXED_NUMBERS, Event, Source, json_number, json_value, to_utc_naive
from mini_siem.sqlfuncs import mini_num
from mini_siem.textindex import ids_containing

query_grammar = r"""
    start: query? stage*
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

    // Pipeline stages: query | stats ... | where ... | sort ...
    stage: PIPE STATS aggs (BY fields)? (SPAN DURATION)?    -> stats_stage
         | PIPE WHERE h_or_expr                           -> where_stage
         | PIPE SORT sort_key ("," sort_key)*             -> sort_stage
    aggs: agg ("," agg)*
    agg: agg_call (AS VARIABLE)?
    agg_call: COUNT ("(" field ")")? | AGG_FUNC "(" field ")"
    fields: field ("," field)*
    ?field: attr | nested_attr
    ?h_or_expr: h_and_expr (OR h_and_expr)*
    ?h_and_expr: h_not_expr (AND h_not_expr)*
    ?h_not_expr: NOT h_not_expr
               | h_atom
    ?h_atom: h_cmp
           | "(" h_or_expr ")"
    h_cmp: colref cmp value
    colref: agg_call | field | VARIABLE
    sort_key: MINUS? colref
    PIPE: "|"
    MINUS: "-"
    STATS.2: "stats"
    WHERE.2: "where"
    SORT.2: "sort"
    BY.2: "by"
    SPAN.2: "span"
    AS.2: "as"
    COUNT.2: "count"
    AGG_FUNC.2: "dc" | "min" | "max" | "avg" | "sum"
    DURATION.3: /\d+[smhdw](?![A-Za-z0-9_])/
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

parser = lark.Lark(query_grammar, start="start", keep_all_tokens=True, propagate_positions=True)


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


@dataclass
class CompiledQuery:
    """A parsed query: the event filter, and the stats pipeline if it has one."""

    where: ColumnElement[bool] | None
    filter_text: str | None  # the filter as typed, for drill-down queries
    stages: list[lark.Tree]

    @property
    def is_stats(self) -> bool:
        return bool(self.stages)

    def events(self) -> SelectOfScalar:
        statement = select(Event)
        return statement if self.where is None else statement.where(self.where)


def compile_query(text: str, text_index: bool = True) -> CompiledQuery:
    """Parses a query. Raises lark.exceptions.UnexpectedInput for syntax
    errors and QueryError for values that don't fit.

    text_index=False is for queries over a short time window: the text index
    first collects the matching events of all time, which takes longer than
    reading the window."""
    tree = parser.parse(text)
    filter_node = next(
        (c for c in tree.children if isinstance(c, lark.Tree) and not c.data.endswith("_stage")),
        None,
    )
    stages = [c for c in tree.children if isinstance(c, lark.Tree) and c.data.endswith("_stage")]
    where = filter_text = None
    if filter_node is not None:
        where = _eval(filter_node, text_index)
        filter_text = text[filter_node.meta.start_pos : filter_node.meta.end_pos]
    return CompiledQuery(where, filter_text, stages)


def generate_event_sql_query(tree: lark.Tree) -> SelectOfScalar:
    """The event select for a parsed query without a stats pipeline.

    Example:
        >>> generate_event_sql_query(parser.parse("id = 1 and timestamp > now-1h"))
    """
    statement = select(Event)
    for child in tree.children:
        if isinstance(child, lark.Tree):
            if child.data.endswith("_stage"):
                raise QueryError("This query has a pipeline; use compile_query()")
            statement = statement.where(_eval(child))
    return statement


def eval_bool(node, leaf, leaf_in_not=None) -> ColumnElement[bool]:
    """and / or / not / brackets over leaf comparisons. Used for the event
    filter (leaf = one filter) and for `| where` after stats. leaf_in_not
    replaces leaf inside a `not`."""
    leaf_in_not = leaf_in_not or leaf
    kind = node.data.removeprefix("h_")
    if kind == "not_expr":
        # children: [NOT token, <nested not_expr or atom>]
        return sql_not(eval_bool(node.children[1], leaf_in_not))
    if kind == "atom":
        # Brackets: the children include the "(" and ")" tokens.
        return eval_bool(next(c for c in node.children if isinstance(c, lark.Tree)), leaf, leaf_in_not)
    if kind in ("and_expr", "or_expr"):
        # children alternate: expr, AND/OR token, expr, ...
        result = eval_bool(node.children[0], leaf, leaf_in_not)
        for op_token, right in zip(node.children[1::2], node.children[2::2]):
            combine = and_ if cast(lark.Token, op_token).type == "AND" else or_
            result = combine(result, eval_bool(right, leaf, leaf_in_not))
        return result
    return leaf(node)


def _eval(node, text_index: bool = True) -> ColumnElement[bool]:
    """Turns an event filter tree node into SQL."""
    return eval_bool(node, partial(_handle_filter, text_index=text_index), partial(_handle_filter, narrow=False))


# Values ---------------------------------------------------------------------


def _unescape(quoted: str) -> str:
    r"""Strips the quotes and resolves \" and \\. Any other backslash is kept
    as typed, so Windows paths like "C:\Windows" work without doubling."""
    return re.sub(r'\\(["\\])', r"\1", quoted[1:-1])


def parse_value(value_node: lark.Tree):
    return _parse_value(value_node)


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


def _describe(value) -> str:
    if isinstance(value, RelativeTime):
        return "a relative time"
    if isinstance(value, Network):
        return "an IP network"
    return repr(value)


# Comparisons ----------------------------------------------------------------


def _handle_filter(filter: lark.Tree, narrow: bool = True, text_index: bool = True) -> ColumnElement[bool]:
    """One comparison as SQL. narrow=False leaves out the extra conditions
    that let a search use an index. Negations need that: where the exact
    comparison gives NULL (a missing field, or text that isn't a number), an
    extra condition can make it false, which `not` would turn into a match."""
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
        return sql_not(_compare(target, _NEGATED[cmp], value, narrow=False))
    return _compare(target, cmp, value, narrow, text_index)


def _compare(target: lark.Tree, cmp: str, value, narrow: bool, text_index: bool = True) -> ColumnElement[bool]:
    if target.data == "nested_attr":
        # children: ["data" token, "." token, key tree, "." token, key tree, ...]
        path = [
            cast(lark.Token, part.children[0]).value
            for part in target.children
            if isinstance(part, lark.Tree) and part.data == "key"
        ]
        if not path:
            raise QueryError("Query a field inside data, e.g. data.src_ip")
        return _compare_data(path, cmp, value, narrow, text_index)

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


def _may_be_in(text, network: ipaddress.IPv4Network) -> ColumnElement[bool]:
    """Compares only the start of the address, which can use an index: for
    10.30.1.0/24 (and /25 up to /31), addresses that start with "10.30.1.".
    True for every address in the network, and for some outside it."""
    octets = str(network.network_address).split(".")[: network.prefixlen // 8]
    if not octets:
        return true()
    if len(octets) == 4:
        starts = text == ".".join(octets)
    else:
        prefix = ".".join(octets)
        starts = and_(text >= prefix + ".", text < prefix + "/")  # "/" comes right after "."
    # mini_ip_in ignores spaces around an address; those sort before "!".
    return or_(starts, text < "!")


def _compare_data(
    path: list[str], cmp: str, value, narrow: bool, text_index: bool
) -> ColumnElement[bool]:
    text = json_value(path, String)
    number = func.mini_num(json_value(path))

    def equals_number(v):
        exact = number == v
        if narrow and len(path) == 1 and path[0] in INDEXED_NUMBERS:
            return and_(json_number(path) == float(v), exact)  # the first part uses the index
        return exact

    if any(isinstance(v, RelativeTime) for v in _values(value)):
        raise QueryError("Relative times like now-15m only work with `timestamp`")

    if cmp in _TEXT_MATCH:
        exact = _text_match(text, cmp, value)
        found = ids_containing(path[0], value) if narrow and text_index and len(path) == 1 else None
        return exact if found is None else and_(Event.id.in_(found), exact)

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
            exact = func.mini_ip_in(text, str(v)) == 1
            terms.append(and_(_may_be_in(text, v.network), exact) if narrow else exact)
        elif _is_number(v):
            # 4625 matches the number 4625 and the text "4625".
            terms.append(equals_number(v))
        else:
            # "4625" matches the text "4625" and the number 4625 (mini_num
            # reads both as 4625). Other text only matches itself.
            as_number = mini_num(v)
            terms.append(text == v if as_number is None else equals_number(as_number))
    return or_(*terms) if terms else false()
