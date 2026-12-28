# How Mini SIEM works

Two programs: the **backend** (FastAPI, `mini-siem/`) stores events and runs
queries and rules; the **frontend** (Flask + htmx, `mini-siem-frontend/`) is
the web UI and talks to the backend over HTTP only.

## Components

```mermaid
flowchart LR
    analyst(["Analyst<br/>(browser)"])
    collectors(["Collectors and scripts<br/>examples/submit_suricata, seed_demo.py"])
    admin(["Admin<br/>mini-siem-users CLI"])

    subgraph FE["Frontend: Flask + htmx"]
        direction TB
        fe_auth["Login, session cookie, CSRF"]
        fe_pages["Pages: search, alerts, rules"]
        fe_api["_backend(): calls the API<br/>with X-API-Key + Bearer token"]
        fe_auth --> fe_pages --> fe_api
    end

    subgraph BE["Backend: FastAPI"]
        direction TB
        security["security.py<br/>X-API-Key on every request"]
        auth["auth.py<br/>/auth/login, bearer tokens,<br/>login rate limit"]
        events_api["/sources, /events,<br/>/events/search"]
        rules_api["rules_api.py<br/>/rules, /rules/backtest, /alerts"]
        parser["parser.py<br/>query language to SQL"]
        stats["stats.py<br/>| stats, | where, | sort"]
        paging["paging.py<br/>offset and cursor pages"]
        rules["rules.py<br/>run rules, backtests"]
        scheduler["scheduler.py<br/>runs due rules every 15 s"]

        security --> auth
        security --> events_api
        security --> rules_api
        events_api --> parser
        events_api --> stats
        events_api --> paging
        rules_api --> rules
        scheduler --> rules
        rules --> parser
        rules --> stats
    end

    subgraph DB["SQLite: database.db"]
        direction TB
        t_events[("event, source")]
        t_index[("JSON field indexes<br/>event_text FTS5 + triggers")]
        t_rules[("rule, alert")]
        t_users[("user, authtoken")]
        t_events -.-> t_index
    end

    analyst -->|HTTP| FE
    fe_api -->|HTTP JSON| security
    collectors -->|"POST /events (API key only)"| security
    admin --> t_users

    events_api --> t_events
    parser --> t_index
    rules --> t_rules
    auth --> t_users
```

## A search, end to end

```mermaid
sequenceDiagram
    actor A as Analyst
    participant F as Frontend
    participant B as Backend
    participant P as parser.py / stats.py
    participant D as SQLite

    A->>F: type a query (htmx GET /events/search)
    F->>B: GET /events/search?query=...<br/>X-API-Key + Bearer token
    B->>B: check API key, then the user's token
    B->>P: compile_query(text)
    alt syntax or value error
        P-->>B: UnexpectedInput / QueryError
        B-->>F: 400 with the reason
        F-->>A: error message in the results area
    else filter only
        P-->>B: WHERE clause (uses JSON and text indexes)
        B->>D: count + one page, newest first
        D-->>B: events
        B-->>F: EventPage (items, total, next_cursor)
        F-->>A: events table + pager
    else with | stats
        P-->>B: GROUP BY / HAVING / ORDER BY plan
        B->>D: grouped query
        D-->>B: rows
        B-->>F: StatsPage (rows + a drill-down query per row)
        F-->>A: stats table, rows link to their events
    end
```

## A rule run

```mermaid
flowchart TD
    tick["scheduler: every tick"] --> due{"rule enabled and<br/>interval passed?"}
    manual["POST /rules/{id}/run"] --> kind
    due -->|no| skip(["skip"])
    due -->|yes| kind{"query has | stats?"}
    kind -->|no: filter rule| f1["events with id > last_event_id"]
    f1 --> f2{"any match?"}
    f2 -->|yes| f3["one alert: count + id range query"]
    f2 -->|no| f4(["no alert"])
    f3 --> f5["last_event_id = newest id"]
    f4 --> f5
    kind -->|yes: stats rule| s1["stats over the last window"]
    s1 --> s2["one alert per row, unless the<br/>same groups alerted within the window"]
    f5 --> done["store alerts, last_run_at, last_error"]
    s2 --> done
```

A backtest (`POST /rules/backtest`) replays the same logic over stored
events without saving anything, to show how often a rule would have alerted.
