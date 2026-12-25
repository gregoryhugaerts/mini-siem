"""SQL functions Mini SIEM adds to every SQLite connection.

SQLite has no IP address type and compares text and numbers in surprising
ways, so a couple of small Python functions are registered on each new
connection (the query parser uses them):

* ``mini_num(x)``: x as a number. Numbers pass through, text that reads as
  a number ("4625", " 7.5 ") is converted, anything else is NULL. This lets
  ``data.EventID = 4625`` match an EventID stored as the text "4625", and
  stops ``<``/``>`` comparing text against numbers (SQLite orders every
  text value above every number).
* ``mini_ip_in(ip, network)``: 1 if the text ``ip`` is an address inside
  ``network`` (CIDR like "10.0.0.0/8"), else 0. NULL when ``ip`` is NULL,
  so a missing field never matches, not even with ``not``, like every
  other comparison.
"""

import ipaddress
import math
import sqlite3
from functools import lru_cache

from sqlalchemy import event
from sqlalchemy.engine import Engine


def mini_num(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        # Python also reads "4_625" and non-Latin digits; SQLite, whose
        # conversion the number indexes use, doesn't.
        if "_" in value or not value.isascii():
            return None
        try:
            number = float(value)
        except ValueError:
            return None
        return number if math.isfinite(number) else None
    return None


@lru_cache(maxsize=256)
def _network(cidr: str):
    return ipaddress.ip_network(cidr, strict=False)


def mini_ip_in(ip, cidr) -> int | None:
    if ip is None:
        return None
    if not isinstance(ip, str) or not isinstance(cidr, str):
        return 0
    try:
        return int(ipaddress.ip_address(ip.strip()) in _network(cidr))
    except ValueError:
        return 0


@event.listens_for(Engine, "connect")
def _register(dbapi_connection, _record):
    if isinstance(dbapi_connection, sqlite3.Connection):
        dbapi_connection.create_function("mini_num", 1, mini_num, deterministic=True)
        dbapi_connection.create_function("mini_ip_in", 2, mini_ip_in, deterministic=True)
