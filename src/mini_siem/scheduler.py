"""Runs the rules on their schedule, inside the backend process.

Every TICK seconds it runs the enabled rules whose interval has passed
(mini_siem.rules.run_due_rules). The database work runs in a thread so the
API stays responsive.

Run one backend process: with several (e.g. uvicorn --workers 4) each would
run the rules. Set MINI_SIEM_SCHEDULER=off to not run rules in a process.
"""

import asyncio
import logging
import os

from sqlmodel import Session

from mini_siem.rules import run_due_rules

log = logging.getLogger("mini_siem.scheduler")
TICK = int(os.environ.get("MINI_SIEM_SCHEDULER_TICK", "15"))


def enabled() -> bool:
    return os.environ.get("MINI_SIEM_SCHEDULER", "on").strip().lower() not in ("0", "off", "false", "no")


def _tick(engine) -> None:
    with Session(engine) as session:
        raised = run_due_rules(session)
    if raised:
        log.info("rules raised %d alert(s)", raised)


async def run_forever(engine, tick: int = TICK) -> None:
    log.info("rule scheduler running every %ds", tick)
    while True:
        try:
            await asyncio.to_thread(_tick, engine)
        except Exception:  # noqa: BLE001  keep scheduling after a database hiccup
            log.exception("rule scheduler tick failed")
        await asyncio.sleep(tick)
