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
| `source` | The id of the source that sent the event |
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
| `in` | equals one of a list | `data.dest_port in [22, 3389]` |
| `~` | contains | `data.alert.signature ~ "SCAN"` |
| `!~` | doesn't contain | `data.alert.signature !~ "POLICY"` |

Spaces around operators are optional: `id=1` and `id = 1` are the same.

### Contains (`~` and `!~`)

* **Ignores case** for English letters: `~ "scan"` matches `ET SCAN`.
* **`%` and `_` are wildcards**: `%` matches any run of characters and `_`
  any single character. So `~ "5_"` matches `50`, `5a` and so on. There's
  no way to search for a literal `%` or `_` yet.
* Works on text. Use `=` or `<`/`>` for numbers.

## Values

| Kind | Examples | Notes |
|---|---|---|
| Text | `"10.0.0.5"`, `"ET SCAN nmap"` | In double quotes |
| Single word | `root`, `TCP` | Text without quotes is allowed for letters, digits and `_` |
| Number | `22`, `-1`, `7.5` | `5` and `5.0` are equal |
| List | `[22, 80, 443]`, `["alice", "bob"]` | Only with `in`; all numbers or all text |

The type of the value decides how a `data` field is compared:

* A **number** compares numerically: `data.alert.severity > 1`.
* **Text** compares as text, character by character. So
  `data.port > "3"` treats `22` as `"22"`, which sorts *before* `"3"`. Leave
  numbers unquoted.

There are no `true`, `false` or `null` values: `data.ok = true` looks for the
text `"true"`.

Escaped quotes inside text (`"say \"hi\""`) don't work yet.

## Timestamps

`timestamp` accepts ISO-8601 dates and times or Unix epoch seconds:

```
timestamp > "2024-03-01"                    midnight UTC
timestamp > "2024-03-01T08:00:00"           no offset means UTC
timestamp > "2024-03-01T08:00:00+02:00"     converted to 06:00 UTC
timestamp > 1709251200                      seconds since 1970 (UTC)
```

Relative times like "last 24 hours" aren't supported yet.

## Combining: `and`, `or`, `not`

```
data.outcome = "failure" and data.user = "root"
data.user = "alice" or data.user = "bob"
not data.proto = "UDP"
not (data.action = "allow" or data.action = "block")
```

* `not` comes first, then `and`, then `or`. So
  `a or b and c` means `a or (b and c)`. Use brackets when in doubt.
* `and`, `or`, `not` and `in` must be **lowercase**: `AND` is a syntax
  error.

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
| `id in 1` | `in` needs a list |
| `id = [1, 2]` | a list only works with `in` |
| `data.x in [1, "a"]` | mixed numbers and text |
| `timestamp > "yesterday"` | not a valid timestamp |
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
```
