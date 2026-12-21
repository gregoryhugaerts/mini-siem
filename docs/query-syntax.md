# Query syntax

Mini SIEM searches events with a small filter language. You type it into the
frontend's search box, or send it to the API as `GET /events/search?query=...`.

```
data.src_ip = "203.0.113.66" and (data.outcome = "success" or data.alert.severity <= 2)
```

A query is one or more **comparisons** (`field operator value`), combined
with `and`, `or` and `not`. Results come back newest first, one page at a
time.

## Fields

| Field | What it is |
|---|---|
| `id` | The event's number |
| `timestamp` | When the event happened, stored in UTC |
| `source` | The source that sent the event: its id (`source = 3`) or its name (`source = "lab-win-security"`) |
| `data.<path>` | Any value inside the event's JSON data |

`data` paths follow the JSON structure with dots. For this event:

```json
{"src_ip": "10.0.0.5", "alert": {"signature": "ET SCAN nmap", "severity": 2}}
```

`data.src_ip` is `"10.0.0.5"` and `data.alert.severity` is `2`.

Each part of a path must be letters, digits and underscores, and can't
start with a digit. Keys containing other characters, such as `dest-port`
or `@timestamp`, can't be queried yet.

## Operators

| Operator | Meaning | Example |
|---|---|---|
| `=` | equals | `data.user = "root"` |
| `!=` | doesn't equal | `data.proto != "UDP"` |
| `<` `<=` `>` `>=` | less / greater than | `data.alert.severity <= 2` |
| `in` | equals one of a list, or is inside an IP network | `data.dest_port in [22, 3389]`, `data.src in 10.30.1.0/24` |
| `~` | contains | `data.alert.signature ~ "SCAN"` |
| `!~` | doesn't contain | `data.alert.signature !~ "POLICY"` |
| `startswith` | begins with | `data.TargetUserName startswith "adm-"` |
| `endswith` | ends with | `data.NewProcessName endswith "\\rundll32.exe"` |

Spaces around operators are optional: `id=1` and `id = 1` are the same.

### Text matching (`~`, `!~`, `startswith`, `endswith`)

* **Ignores case** for English letters: `~ "scan"` matches `ET SCAN`.
* Every character means itself: `~ "50%"` looks for the text `50%`. There
  are no wildcards.
* Works on text. Use `=` or `<`/`>` for numbers.
* They also work on source names: `source startswith "lab-bcn-"`.

### IP addresses and networks

Write an IPv4 address or network without quotes:

```
data.client = 10.30.1.103                   one address
data.src in 10.30.1.0/24                    inside a network
data.dst in [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
not data.dst in 10.0.0.0/8                  outside it
```

A field that doesn't hold an address (or holds an IPv6 one) is never
inside a network. IPv6 networks aren't supported yet.

## Values

| Kind | Examples | Notes |
|---|---|---|
| Text | `"10.0.0.5"`, `"ET SCAN nmap"` | In double quotes; `\"` for a quote inside |
| Single word | `root`, `TCP` | Text without quotes is allowed for letters, digits and `_` |
| Number | `22`, `-1`, `7.5` | `5` and `5.0` are equal |
| IP address or network | `10.0.0.5`, `10.0.0.0/8` | See above |
| Relative time | `now`, `now-15m` | Only for `timestamp`, see below |
| List | `[22, 80, 443]`, `["alice", 10.0.0.0/8]` | Only with `in` |

**Numbers and text that look like numbers are equal.** Windows logs store
`EventID` as text, other sources store numbers: `data.EventID = 4625` and
`data.EventID = "4625"` both find either.

How `<`, `>`, `<=` and `>=` compare depends on the value:

* A **number** compares numerically, also with numbers stored as text:
  `data.EventID > 4700`. A field holding text that isn't a number never
  matches.
* **Text** compares as text, character by character. So
  `data.port > "3"` treats `22` as `"22"`, which sorts *before* `"3"`. Leave
  numbers unquoted.

In quoted text, `\"` is a quote and `\\` is a backslash. Any other backslash
is kept as typed, so Windows paths work as they are: `"C:\Windows\System32"`
and `"C:\\Windows\\System32"` are the same.

There are no `true`, `false` or `null` values: `data.ok = true` looks for the
text `"true"`.

## Timestamps

`timestamp` accepts ISO-8601 dates and times or Unix epoch seconds:

```
timestamp > "2024-03-01"                    midnight UTC
timestamp > "2024-03-01T08:00:00"           no offset means UTC
timestamp > "2024-03-01T08:00:00+02:00"     converted to 06:00 UTC
timestamp > 1709251200                      seconds since 1970 (UTC)
timestamp > now-15m                         the last 15 minutes
timestamp >= now-2d and timestamp < now-1d  the day before yesterday's 24 hours
```

Relative times are `now`, or `now-` followed by a number and a unit: `s`
(seconds), `m` (minutes), `h` (hours), `d` (days) or `w` (weeks). They're
worked out when the search runs, so refreshing a search moves the window.

## Combining: `and`, `or`, `not`

```
data.outcome = "failure" and data.user = "root"
data.user = "alice" or data.user = "bob"
not data.proto = "UDP"
not (data.action = "allow" or data.action = "block")
```

* `not` comes first, then `and`, then `or`. So
  `a or b and c` means `a or (b and c)`. Use brackets when in doubt.
* `and`, `or`, `not`, `in`, `startswith` and `endswith` must be
  **lowercase**: `AND` is a syntax error.

## Missing fields

A comparison on a `data` field that an event doesn't have never matches
that event, **including with `!=` and `not`**. For example,
`data.user != "root"` only returns events that *have* a `user` that isn't
`root`. It skips firewall events, which have no `user` at all.

## Errors

A query that can't be understood is rejected with a message, shown in the
search box's error area (or as a `400` from the API):

| Query | Problem |
|---|---|
| `id ==` | syntax error, with the column where it went wrong |
| `foo = 1` | unknown field; use `data.foo` |
| `id in 1` | `in` needs a list or a network |
| `id = [1, 2]` | a list only works with `in` |
| `timestamp > "yesterday"` | not a valid timestamp |
| `timestamp > now-15` | a relative time needs a unit, such as `now-15m` |
| `data.user = now` | relative times only work with `timestamp` |
| `data.src > 10.0.0.0/8` | use `in` with a network |
| `data.src in 10.0.0.0/33` | not a valid address or network |
| `source > "lab"` | source names can't be ordered |
| `data = 1` | `data` needs a path, such as `data.src_ip` |

## Examples

These work with the demo data from `examples/seed_demo.py`.

```
# A successful login after a brute force
data.src_ip = "203.0.113.66" and (data.outcome = "success" or data.alert.severity <= 2)

# Failed SSH logins, newest first
data.program = "sshd" and data.outcome = "failure"

# Everything the firewall blocked from the scanning address
data.src_ip = "198.51.100.23" and data.action = "block"

# Suricata scan alerts
data.event_type = "alert" and data.alert.signature ~ "SCAN"

# Traffic to remote-access ports
data.dest_port in [22, 3389, 5900]

# High-severity alerts (1 is the highest) since a given time
data.alert.severity <= 2 and timestamp > "2024-03-01T00:00:00Z"

# Firewall events that weren't allowed (events without an action, like
# SSH logins, aren't included: see "Missing fields")
not data.action = "allow"

# Connections from outside the private ranges
not data.src_ip in [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]

# One source, by name
source = "suricata" and data.event_type = "alert"
```

And with the homelab's scenarios:

```
# Failed Windows logons in the last 15 minutes
source = "lab-win-security" and data.EventID = 4625 and timestamp > now-15m

# Admin accounts logging on from servers instead of workstations
data.EventID = 4624 and data.TargetUserName startswith "adm-" and data.IpAddress in [10.20.0.10, 10.20.0.20, 10.20.0.50]

# Workstations talking to the internet without the proxy
source = "lab-bcn-flow" and data.src in 10.30.1.0/24 and not data.dst in 10.0.0.0/8

# lsass dumps
data.CommandLine ~ "comsvcs.dll" and data.CommandLine ~ "MiniDump"
```

## Paging (API)

`/events` and `/events/search` return a page: `items`, `total` (all
matches), `limit`, `offset` and `next_cursor`. For the next page, either:

* pass `cursor=<next_cursor>`: continues right after the last event you
  got. New events arriving meanwhile don't shift it, so following the
  cursors until `next_cursor` is `null` gives every event once. Use this
  for anything that reads all results, or for live data.
* or pass `offset=<n>` to skip `n` matches. Fine for jumping to a page, but
  while events arrive the pages shift: events show up twice or get skipped.

`cursor` and `offset` can't be combined.
