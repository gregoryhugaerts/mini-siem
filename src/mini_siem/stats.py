"""`| stats`: counting and grouping events, in SQL.

    data.EventID = 4625
    | stats count, dc(data.TargetUserName) as users by data.IpAddress span 5m
    | where users > 5
    | sort -users

compiles to one SELECT ... WHERE <filter> GROUP BY ... HAVING ... ORDER BY,
so SQLite does the counting and only the result rows leave the database.

Columns are named after what they hold: the group fields as written
(``data.IpAddress``, ``source``), ``time`` for the span bucket, and each
aggregate by its ``as`` name or as written (``count``, ``dc(data.User)``).
`where` and `sort` refer to columns by those names.

Every row also gets a drill-down query: the original filter plus
``field = value`` for each group (and the bucket's time range), which lists
the events counted in that row.
"""

import math
from dataclasses import dataclass, field as dc_field
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import lark
from sqlalchemy import ColumnElement, Integer, cast as sql_cast, false, func, or_
from sqlmodel import Session, select

from mini_siem.models import Event, StatsPage
from mini_siem.parser import CompiledQuery, QueryError, eval_bool, parse_value

_DURATION_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_ORDERING = {
    "=": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
}
MAX_GROUP_FIELDS = 5


@dataclass
class Column:
    name: str
    expr: Any  # SQL expression
    kind: str  # "group", "time" or "agg"
    json: bool = False  # a raw data.* value (number or text)


@dataclass
class StatsPlan:
    columns: list[Column]
    statement: Any
    span_seconds: int | None
    filter_text: str | None
    groups: list[Column] = dc_field(default_factory=list)


# Fields ---------------------------------------------------------------------


def _children(node: lark.Tree) -> list:
    return [c for c in node.children if isinstance(c, lark.Tree)]


def _field(node: lark.Tree) -> tuple[str, Any, bool]:
    """(name as written, SQL expression, is a data.* value) for a field node."""
    if node.data == "nested_attr":
        path = [cast(lark.Token, k.children[0]).value for k in _children(node) if k.data == "key"]
        if not path:
            raise QueryError("Use a field inside data, e.g. data.src_ip")
        json_path = "$" + "".join('."%s"' % key for key in path)
        return "data." + ".".join(path), func.json_extract(Event.data, json_path), True
    name = cast(lark.Token, node.children[0]).value
    return name, getattr(Event, name), False


def _agg_call(node: lark.Tree) -> tuple[str, Any]:
    """(default name, SQL expression) for count / count(f) / dc(f) / ..."""
    func_name = cast(lark.Token, node.children[0]).value
    targets = _children(node)
    if not targets:  # bare count
        return "count", func.count()
    field_name, expr, is_json = _field(targets[0])
    name = "%s(%s)" % (func_name, field_name)
    if func_name == "count":
        return name, func.count(expr)
    if func_name == "dc":
        return name, func.count(expr.distinct())
    if func_name in ("min", "max"):
        return name, getattr(func, func_name)(expr)
    # avg / sum: numbers only (text that reads as a number counts, other text is skipped)
    if field_name in ("timestamp", "source"):
        raise QueryError("`%s` needs a number field, not `%s`" % (func_name, field_name))
    number = func.mini_num(expr) if is_json else expr
    return name, getattr(func, func_name)(number)


# Building the plan ----------------------------------------------------------


def build(query: CompiledQuery) -> StatsPlan:
    stages = query.stages
    if stages[0].data != "stats_stage":
        raise QueryError("`| %s` only works after `| stats`" % stages[0].data.removesuffix("_stage"))
    if any(s.data == "stats_stage" for s in stages[1:]):
        raise QueryError("Only one `| stats` per query")

    stats = stages[0]
    columns: list[Column] = []
    span_seconds = None
    for part in _children(stats):
        if part.data == "fields":
            fields = _children(part)
            if len(fields) > MAX_GROUP_FIELDS:
                raise QueryError("Group by at most %d fields" % MAX_GROUP_FIELDS)
            for f in fields:
                name, expr, is_json = _field(f)
                columns.append(Column(name, expr, "group", is_json))
    tokens = [c for c in stats.children if isinstance(c, lark.Token)]
    duration = next((t for t in tokens if t.type == "DURATION"), None)
    if duration is not None:
        span_seconds = int(duration.value[:-1]) * _DURATION_SECONDS[duration.value[-1]]
        if span_seconds <= 0:
            raise QueryError("`span` must be longer than 0")
        epoch = sql_cast(func.strftime("%s", Event.timestamp), Integer)
        columns.insert(0, Column("time", epoch - epoch % span_seconds, "time"))
    groups = list(columns)

    aggs = next(p for p in _children(stats) if p.data == "aggs")
    for agg in _children(aggs):
        call = _children(agg)[0]
        name, expr = _agg_call(call)
        alias = next((t for t in agg.children if isinstance(t, lark.Token) and t.type == "VARIABLE"), None)
        columns.append(Column(alias.value if alias else name, expr, "agg"))

    names = [c.name for c in columns]
    duplicate = next((n for n in names if names.count(n) > 1), None)
    if duplicate:
        raise QueryError("Two columns are called `%s`; rename one with `as`" % duplicate)
    by_name = {c.name: c for c in columns}

    labelled = [c.expr.label("c%d" % i) for i, c in enumerate(columns)]
    statement = select(*labelled).select_from(Event)
    if query.where is not None:
        statement = statement.where(query.where)
    if groups:
        statement = statement.group_by(*(c.expr for c in groups))

    sort_keys = []
    for stage in stages[1:]:
        if stage.data == "where_stage":
            condition = eval_bool(_children(stage)[0], lambda n: _having(n, by_name))
            statement = statement.having(condition)
        elif stage.data == "sort_stage":
            for key in _children(stage):
                descending = any(isinstance(t, lark.Token) and t.type == "MINUS" for t in key.children)
                column = _column(_children(key)[0], by_name)
                sort_keys.append(column.expr.desc() if descending else column.expr.asc())

    if not sort_keys:
        # Time order for time buckets; otherwise the biggest first aggregate first.
        first_agg = next(c for c in columns if c.kind == "agg")
        sort_keys = [by_name["time"].expr.asc()] if span_seconds else [first_agg.expr.desc()]
    # Then the groups themselves, so pages have one fixed order.
    statement = statement.order_by(*sort_keys, *(c.expr.asc() for c in groups))
    return StatsPlan(columns, statement, span_seconds, query.filter_text, groups)


def _colref_name(node: lark.Tree) -> str:
    inner = node.children[0]
    if isinstance(inner, lark.Token):
        return inner.value
    if inner.data == "agg_call":
        return _agg_call(inner)[0]
    return _field(inner)[0]


def _column(colref: lark.Tree, by_name: dict[str, Column]) -> Column:
    name = _colref_name(colref)
    if name not in by_name:
        raise QueryError(
            "No column `%s`; the columns are %s" % (name, ", ".join("`%s`" % n for n in by_name))
        )
    return by_name[name]


def _having(node: lark.Tree, by_name: dict[str, Column]) -> ColumnElement[bool]:
    colref, cmp_node, value_node = node.children
    column = _column(colref, by_name)
    cmp = cast(lark.Token, cmp_node.children[0]).value
    value = parse_value(value_node)
    values = value if isinstance(value, list) else [value]
    if not all(isinstance(v, (int, float, str)) and not isinstance(v, bool) for v in values):
        raise QueryError("`| where` compares with numbers or text")
    if column.kind == "time":
        raise QueryError("Filter on `timestamp` before `| stats` instead")

    def side(v):
        is_number = isinstance(v, (int, float))
        return func.mini_num(column.expr) if column.json and is_number else column.expr

    if cmp == "in":
        if not isinstance(value, list):
            raise QueryError("`in` needs a list, e.g. count in [1, 2]")
        terms = [side(v) == v for v in values]
        return or_(*terms) if terms else false()
    if isinstance(value, list):
        raise QueryError("A list value is only allowed with `in`")
    if cmp not in _ORDERING:
        raise QueryError("`| where` supports = != < > <= >= and in, not `%s`" % cmp)
    return _ORDERING[cmp](side(value), value)


# Running it -----------------------------------------------------------------


def _bucket_time(epoch) -> datetime | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).replace(tzinfo=None)


def _literal(value) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, datetime):
        return '"%s"' % value.isoformat()
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"%s"' % text


def _drilldown(plan: StatsPlan, row: dict) -> str | None:
    """The query for the events behind one row, or None if a group value
    can't be written as a filter (a missing field or a nested object)."""
    parts = ["(%s)" % plan.filter_text] if plan.filter_text else []
    for column in plan.groups:
        value = row[column.name]
        if value is None or isinstance(value, (dict, list)):
            return None
        if isinstance(value, float) and not math.isfinite(value):
            return None
        if column.kind == "time":
            end = value + timedelta(seconds=cast(int, plan.span_seconds))
            parts.append('timestamp >= %s and timestamp < %s' % (_literal(value), _literal(end)))
        else:
            parts.append("%s = %s" % (column.name, _literal(value)))
    return " and ".join(parts) if parts else ""


def run(session: Session, plan: StatsPlan, limit: int, offset: int) -> StatsPage:
    total = session.exec(select(func.count()).select_from(plan.statement.subquery())).one()
    rows = []
    queries = []
    for raw in session.exec(plan.statement.limit(limit).offset(offset)).all():
        if len(plan.columns) == 1:
            raw = (raw,)  # one column comes back as plain values, not rows
        row = {}
        for column, value in zip(plan.columns, raw):
            row[column.name] = _bucket_time(value) if column.kind == "time" else value
        rows.append(row)
        queries.append(_drilldown(plan, row))
    return StatsPage(
        columns=[c.name for c in plan.columns],
        rows=rows,
        row_queries=queries,
        total=total,
        limit=limit,
        offset=offset,
    )
