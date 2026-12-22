# Rules and alerts

A **rule** is a saved [query](query-syntax.md) that the backend runs on a
schedule. When it matches, it raises an **alert**, which someone then
acknowledges and closes. In the frontend these are the **Rules** and
**Alerts** pages.

```
Name:      Password spray
Query:     data.EventID = 4625
           | stats count, dc(data.TargetUserName) as users by data.IpAddress
           | where users > 5
Severity:  high
Run every: 5m
Look back: 15m
```

## Two kinds of rule

**Filter rules** (no `| stats`) alert on events as they arrive. Each run
looks at the events that arrived since the previous run and, if any match,
raises one alert: "3 matching events", linked to exactly those events.

* "Arrived" goes by the order events were stored, not their timestamps, so
  events sent late or with old timestamps are still seen, and no event is
  alerted on twice.
* A new rule starts from the moment it's created: events that were already
  stored don't alert. Use a [backtest](#trying-a-rule-backtest) to see how
  it would have done on them.

```
data.EventID = 7045                                  any new service
data.CommandLine ~ "comsvcs.dll" and data.CommandLine ~ "MiniDump"
source = "lab-bcn-flow" and data.src in 10.30.1.0/24 and not data.dst in 10.0.0.0/8
```

**Stats rules** (with `| stats`) alert on patterns. Each run computes the
stats over the events with a timestamp in the last **look back** window
(default: the same as **run every**) and raises **one alert per result
row**. Use `| where` to keep only the rows that matter.

* A row whose groups (its `by` values, and its `span` bucket if any)
  already raised an alert within the look-back window is skipped. So a spray
  that goes on for ten minutes alerts once, not on every run; if the same
  address sprays again after the window, that's a new alert.
* With `span`, each time bucket alerts at most once.
* Events without a timestamp aren't in any window, so stats rules never
  count them.

```
# Many accounts failing from one address
data.EventID = 4625 | stats count, dc(data.TargetUserName) as users by data.IpAddress | where users > 5

# An admin who both created an account and added one to a group, within the window
data.EventID in [4720, 4728] | stats dc(data.EventID) as steps by data.SubjectUserName | where steps = 2

# A destination only one client talks to, often
source = "lab-bcn-proxy" | stats count, dc(data.client) as clients by data.host | where clients = 1 and count > 20
```

## Settings

| Setting | Meaning |
|---|---|
| Name | Unique. Shown on the rule's alerts. |
| Query | A filter, or a filter with `\| stats` |
| Severity | `low`, `medium`, `high` or `critical`, copied to the alerts |
| Run every | How often the rule runs: a number and `s`, `m`, `h`, `d` or `w`, e.g. `5m` |
| Look back | Stats rules: how far back each run looks (default: run every). Make it longer than run every to catch patterns that straddle two runs. |
| Description | What the alert means and what to do about it |
| Enabled | Disabled rules don't run |

Changing a rule keeps its alerts. Deleting a rule deletes its alerts too.

## Trying a rule: backtest

**Test against history** on the rule form (or `POST /rules/backtest`)
replays the rule over the stored events, without saving anything: a run
every interval from the oldest stored event to the newest. It reports how
many alerts the rule would have raised, how many events its filter
matched, and the first 20 alerts with links to their events.

* For filter rules, the replay goes by event timestamps (the events don't
  record when they arrived): each run covers the events stamped in the
  interval before it.
* A stats backtest does at most 2,000 runs. For longer histories, use a
  longer interval or pass `since` / `until` to the API.

This is how to tune a rule before enabling it: if the backtest raises
hundreds of alerts on normal activity, tighten the `where` or the filter.

## Alerts

Each alert has the rule's name and severity, a summary of what matched
(the stats row's values, or how many events), when it was raised, and an
**Events →** link to the events behind it. Its status is one of:

| Status | Meaning |
|---|---|
| open | New |
| acknowledged | Someone is looking at it |
| closed | Dealt with (or a false positive) |

The Alerts page shows open and acknowledged alerts first; its tabs show the
others. Each status change records who made it and when. A closed alert can
be reopened.

## How rules run

The backend runs the scheduler itself, checking every 15 seconds for rules
whose interval has passed. A rule whose query fails records the error (shown
on the Rules page) and the other rules carry on; **Run now** runs a rule
immediately and shows its error, if any.

* Run **one** backend process. With several (`uvicorn --workers 4`), each
  runs the rules. Set `MINI_SIEM_SCHEDULER=off` on any process that
  shouldn't run them.
* `MINI_SIEM_SCHEDULER_TICK` changes the check interval (seconds).
* When the backend was down, each overdue rule runs once when it's back.
  Filter rules then catch up on everything that arrived meanwhile; stats
  rules only look at their last window.

## API

Everything needs a logged-in user (`Authorization: Bearer <token>`).

| Request | Does |
|---|---|
| `GET /rules` | All rules, with `open_alerts` counts |
| `POST /rules` | Create: `{name, query, severity, interval, window, description, enabled}` |
| `GET/PATCH/DELETE /rules/{id}` | Read, change (any of the fields), delete with its alerts |
| `POST /rules/{id}/run` | Run now; returns the new alerts, or 400 with the error |
| `POST /rules/backtest` | `{query, interval, window, since, until}`: replay, store nothing |
| `GET /alerts` | Newest first; filter with `status` (repeatable), `rule_id`, `severity`; `limit`, `offset` |
| `GET /alerts/{id}` | One alert |
| `PATCH /alerts/{id}` | `{status, note}`: acknowledge, close or reopen |
