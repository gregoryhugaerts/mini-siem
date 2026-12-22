"""HTTP API for rules and alerts. Everything here needs a logged-in user."""

import lark
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlmodel import Session, delete, func, select

from mini_siem import rules
from mini_siem.auth import current_user
from mini_siem.db import get_session
from mini_siem.models import (
    Alert,
    AlertPage,
    AlertStatus,
    AlertUpdate,
    BacktestRequest,
    BacktestResult,
    Rule,
    RuleCreate,
    RulePublic,
    RuleUpdate,
    Severity,
    User,
)
from mini_siem.parser import QueryError

router = APIRouter(dependencies=[Depends(current_user)])


def _check_query(query: str) -> None:
    """400 with the parser's message if the query can't be used."""
    try:
        rules.check(query)
    except lark.exceptions.UnexpectedInput as exc:
        raise HTTPException(status_code=400, detail=f"Invalid query at column {exc.column}: {query!r}") from exc
    except QueryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _get_rule(session: Session, rule_id: int) -> Rule:
    rule = session.get(Rule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


def _public(session: Session, rule: Rule) -> RulePublic:
    open_alerts = session.exec(
        select(func.count()).where(Alert.rule_id == rule.id, Alert.status != AlertStatus.CLOSED)
    ).one()
    return RulePublic.model_validate(rule, update={"open_alerts": open_alerts})


def _name_taken(session: Session, name: str, rule_id: int | None = None) -> None:
    other = session.exec(select(Rule).where(Rule.name == name)).first()
    if other is not None and other.id != rule_id:
        raise HTTPException(status_code=409, detail=f"There's already a rule called {name!r}")


# Rules ------------------------------------------------------------------------


@router.get("/rules", tags=["rule"], summary="List rules", response_model=list[RulePublic])
def list_rules(session: Session = Depends(get_session)):
    return [_public(session, r) for r in session.exec(select(Rule).order_by(Rule.name)).all()]


@router.post(
    "/rules",
    tags=["rule"],
    summary="Create a rule",
    description="The rule starts with events that arrive from now on; use /rules/backtest for history.",
    status_code=201,
    response_model=RulePublic,
    responses={400: {"description": "The query is invalid"}, 409: {"description": "The name is taken"}},
)
def create_rule(
    body: RuleCreate,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    _check_query(body.query)
    _name_taken(session, body.name)
    rule = Rule.model_validate(
        body, update={"created_by": user.username, "last_event_id": rules.newest_event_id(session)}
    )
    session.add(rule)
    session.commit()
    session.refresh(rule)
    return _public(session, rule)


@router.post(
    "/rules/backtest",
    tags=["rule"],
    summary="Try a rule against stored events",
    description=(
        "Replays the rule's runs (every interval) from `since` to `until` (default: the "
        "oldest to the newest event) and reports how often it would have alerted. "
        "Nothing is stored."
    ),
    response_model=BacktestResult,
    responses={400: {"description": "The query is invalid or the range too long"}},
)
def backtest_rule(body: BacktestRequest, session: Session = Depends(get_session)):
    _check_query(body.query)
    try:
        return rules.backtest(session, body.query, body.interval, body.window, body.since, body.until)
    except QueryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/rules/{rule_id}", tags=["rule"], summary="Get a rule", response_model=RulePublic,
            responses={404: {"description": "Rule not found"}})
def get_rule(rule_id: int, session: Session = Depends(get_session)):
    return _public(session, _get_rule(session, rule_id))


@router.patch("/rules/{rule_id}", tags=["rule"], summary="Change a rule", response_model=RulePublic,
              responses={400: {"description": "The query is invalid"}, 404: {"description": "Rule not found"},
                         409: {"description": "The name is taken"}})
def update_rule(rule_id: int, body: RuleUpdate, session: Session = Depends(get_session)):
    rule = _get_rule(session, rule_id)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("query") is not None:
        _check_query(changes["query"])
    if changes.get("name") is not None:
        _name_taken(session, changes["name"], rule.id)
    for field, value in changes.items():
        if value is None and field not in ("window",):
            continue  # name, query etc. can't be emptied
        setattr(rule, field, value)
    if "query" in changes or "enabled" in changes:
        rule.last_error = None
    session.add(rule)
    session.commit()
    session.refresh(rule)
    return _public(session, rule)


@router.delete("/rules/{rule_id}", tags=["rule"], summary="Delete a rule and its alerts", status_code=204,
               responses={404: {"description": "Rule not found"}})
def delete_rule(rule_id: int, session: Session = Depends(get_session)):
    rule = _get_rule(session, rule_id)
    session.exec(delete(Alert).where(Alert.rule_id == rule.id))
    session.delete(rule)
    session.commit()
    return Response(status_code=204)


@router.post("/rules/{rule_id}/run", tags=["rule"], summary="Run a rule now",
             description="Runs the rule once, as the scheduler would, and returns the alerts it raised.",
             response_model=list[Alert], responses={404: {"description": "Rule not found"}})
def run_rule_now(rule_id: int, session: Session = Depends(get_session)):
    rule = _get_rule(session, rule_id)
    alerts = rules.run_rule(session, rule)
    if rule.last_error:
        raise HTTPException(status_code=400, detail=rule.last_error)
    return alerts


# Alerts -----------------------------------------------------------------------


@router.get("/alerts", tags=["alert"], summary="List alerts, newest first", response_model=AlertPage)
def list_alerts(
    status: list[AlertStatus] | None = Query(None, description="Only these statuses (repeat for several)"),
    rule_id: int | None = None,
    severity: list[Severity] | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
):
    statement = select(Alert)
    if status:
        statement = statement.where(Alert.status.in_(status))
    if rule_id is not None:
        statement = statement.where(Alert.rule_id == rule_id)
    if severity:
        statement = statement.where(Alert.severity.in_(severity))
    total = session.exec(select(func.count()).select_from(statement.subquery())).one()
    items = session.exec(
        statement.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).offset(offset)
    ).all()
    return AlertPage(items=list(items), total=total, limit=limit, offset=offset)


@router.get("/alerts/{alert_id}", tags=["alert"], summary="Get an alert", response_model=Alert,
            responses={404: {"description": "Alert not found"}})
def get_alert(alert_id: int, session: Session = Depends(get_session)):
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/alerts/{alert_id}", tags=["alert"], summary="Acknowledge, close or reopen an alert",
              response_model=Alert, responses={404: {"description": "Alert not found"}})
def update_alert(
    alert_id: int,
    body: AlertUpdate,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = body.status
    if body.note is not None:
        alert.note = body.note
    alert.updated_at = rules.utcnow()
    alert.updated_by = user.username
    session.add(alert)
    session.commit()
    session.refresh(alert)
    return alert
