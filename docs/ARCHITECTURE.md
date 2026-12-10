# Architecture

This document describes how the Log Monitoring & Threat Detection System is
organised, what each component does, and how data flows between them.

## 1. Big picture

```mermaid
flowchart LR
    A["/var/log/auth.log<br/>or journalctl<br/>or sample log"] -->|raw lines| B[collector.py]
    B -->|raw lines| C[parser.py]
    C -->|event dicts| D[(SQLite<br/>events)]
    D -->|recent events| E[detection.py]
    E -->|alert dicts| F[(SQLite<br/>alerts)]
    D --> G[api.py<br/>FastAPI]
    F --> G
    G -->|JSON over HTTP| H[Dashboard<br/>HTML/CSS/JS + Chart.js]
    I[config.toml] -.-> B & E & G
```

The system is a **pipeline**. Each stage is a plain Python module with plain
functions, and each stage only talks to the next one through simple data
(strings, dictionaries, database rows):

| Stage | Module | Input | Output |
|---|---|---|---|
| Collection | `logmonitor/collector.py` | log file / journal | raw text lines |
| Parsing | `logmonitor/parser.py` | one raw line | one event `dict` (or `None`) |
| Storage | `logmonitor/database.py` | event / alert dicts | SQLite rows |
| Detection | `logmonitor/detection.py` | list of events | list of alert dicts |
| Orchestration | `logmonitor/pipeline.py` | file path / lines | runs the stages above |
| API | `logmonitor/api.py` | HTTP requests | JSON |
| Dashboard | `frontend/` | JSON from the API | charts and tables |

Two processes run side by side and share the SQLite file:

* `python -m logmonitor watch` – follows the log, parses, stores, detects.
* `python -m logmonitor serve` – the FastAPI server (bound to `127.0.0.1`)
  that also serves the dashboard files.

SQLite runs in WAL mode so the API can read while the watcher writes.

## 2. Folder structure

```
.
├── config.toml              # all tunable values (thresholds, paths, port)
├── requirements.txt         # pinned Python dependencies
├── logmonitor/              # the Python package
│   ├── __main__.py          # CLI: ingest / watch / serve / check
│   ├── config.py            # loads config.toml and fills in defaults
│   ├── collector.py         # reads new lines from auth.log or journald
│   ├── parser.py            # raw line -> structured event
│   ├── detection.py         # rule-based detection -> alerts
│   ├── database.py          # SQLite schema and queries
│   ├── pipeline.py          # glue: collect -> parse -> store -> detect
│   └── api.py               # FastAPI routes + static dashboard
├── frontend/
│   ├── index.html
│   ├── css/style.css
│   ├── js/api.js            # fetch helpers
│   ├── js/charts.js         # Chart.js setup
│   ├── js/app.js            # page logic, tables, filters
│   └── vendor/chart.umd.min.js
├── samples/                 # fictional logs used for development and tests
├── tests/                   # pytest test suite
├── docs/                    # this document
└── data/                    # SQLite database (git-ignored)
```

Why functions and modules instead of classes: every stage transforms data
from one shape to another. Functions make that explicit and easy to test
(`parse_line("...") == {...}`). There is no long-lived object state that would
justify classes.

## 3. Event format (parser output)

Every recognised log line becomes one dictionary:

```python
{
    "timestamp":    datetime(2026, 12, 1, 8, 15, 2, tzinfo=UTC),  # always UTC
    "hostname":     "web-server-01",
    "process":      "sshd",
    "pid":          1234,
    "event_type":   "ssh_login_failed",
    "result":       "failure",          # success | failure | info
    "username":     "root",             # None when not present
    "source_ip":    "203.0.113.45",     # None when not present / not an IP
    "source_port":  52144,
    "auth_method":  "password",         # password, publickey, ...
    "details":      None,               # extra context (e.g. sudo command)
    "repeat_count": 1,                  # >1 for "message repeated N times"
    "raw":          "<the original line>",
}
```

Supported `event_type` values:

| event_type | result | Example message |
|---|---|---|
| `ssh_login_success` | success | `Accepted password for alice from 198.51.100.10 port 50122 ssh2` |
| `ssh_login_failed` | failure | `Failed password for root from 203.0.113.45 port 4022 ssh2` (also `for invalid user ...`) |
| `ssh_invalid_user` | failure | `Invalid user admin from 192.0.2.77 port 41234` |
| `ssh_max_auth_exceeded` | failure | `error: maximum authentication attempts exceeded for root from ...` |
| `auth_failure` | failure | `pam_unix(sudo:auth): authentication failure; ... user=alice` (non-SSH services) |
| `sudo_command` | info | `alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update` |
| `sudo_auth_failure` | failure | `alice : 3 incorrect password attempts ; TTY=pts/0 ; ...` |
| `su_success` / `su_failure` | success / failure | `(to root) alice on pts/1` / `FAILED SU (to root) alice on pts/1` |
| `session_opened` / `session_closed` | info | `pam_unix(sshd:session): session opened for user alice(uid=1001) ...` |
| `user_created` | info | `new user: name=bob, UID=1002, ...` |
| `password_changed` | info | `pam_unix(passwd:chauthtok): password changed for bob` |
| `user_added_to_group` | info | `add 'bob' to group 'sudo'` |
| `pkexec_command` | info | `alice: Executing command [USER=root] [TTY=unknown] [CWD=/home/alice] [COMMAND=...]` |

Two timestamp formats are supported:

* **RFC 3339** – `2026-10-16T09:16:02.131079+00:00` (Ubuntu 24.04 default,
  also what `journalctl -o short-iso-precise` prints).
* **Classic syslog** – `Oct 16 09:16:02` (older systems). It has no year and
  no time zone, so the parser assumes the local time zone and the current
  year (or the previous year if the date would be in the future).

Lines that cannot be split into *timestamp / host / process / message* are
counted as **malformed**. Well-formed lines whose message is not
authentication-related (e.g. `CRON` session noise) are counted as
**ignored**. Neither crashes the parser.

Design decisions:

* `pam_unix(sshd:auth): authentication failure` lines are ignored because sshd
  always logs a matching `Failed password` line; counting both would double
  every SSH failure.
* `Invalid user X` and the following `Failed password for invalid user X` are
  stored as two separate events, but each detection rule counts only one of
  them (brute force counts password failures, invalid-user counts
  `ssh_invalid_user`).

## 4. Database schema

```sql
CREATE TABLE events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT    NOT NULL,     -- UTC, 'YYYY-MM-DDTHH:MM:SSZ'
    hostname     TEXT,
    process      TEXT,
    pid          INTEGER,
    event_type   TEXT    NOT NULL,
    result       TEXT    NOT NULL CHECK (result IN ('success','failure','info')),
    username     TEXT,
    source_ip    TEXT,
    source_port  INTEGER,
    auth_method  TEXT,
    details      TEXT,
    repeat_count INTEGER NOT NULL DEFAULT 1,
    raw          TEXT    NOT NULL UNIQUE,   -- prevents duplicates on re-import
    ingested_at  TEXT    NOT NULL
);

CREATE TABLE alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    rule         TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
    source_ip    TEXT,
    username     TEXT,
    description  TEXT NOT NULL,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    event_count  INTEGER NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE log_state (           -- where the watcher stopped reading
    source   TEXT PRIMARY KEY,     -- file path or 'journal'
    position TEXT NOT NULL,        -- byte offset, or journald cursor
    inode    INTEGER               -- detects log rotation
);
```

Indexes exist on `events(timestamp)`, `events(source_ip)`,
`events(username)`, `events(event_type)` and `alerts(rule, source_ip)`.

**Why two main tables and not more?** Events are an append-only log: each row
is a fact read from a line, so storing the IP or username directly in the row
is the natural shape (splitting IPs or hostnames into their own tables would
add joins without removing real redundancy). Alerts are a separate entity
with their own lifecycle. An alert's related events are found with a query
(same source IP, same time range) instead of a link table, which keeps
inserts simple.

**Why `raw UNIQUE`?** Importing the same file twice must not double the
counts. `INSERT OR IGNORE` skips lines already stored.

## 5. Detection rules

All rules group activity by **source IP** and use **time windows**. All
numbers live in `config.toml`.

| Rule | Triggers when | Default | Severity |
|---|---|---|---|
| `brute_force` | ≥ *threshold* failed SSH passwords from one IP within *window* | 5 in 5 min | High |
| `invalid_user` | an IP tries usernames that do not exist | any attempt, grouped per 10 min | Low → **Medium** if ≥ 3 distinct usernames (user enumeration) |
| `success_after_failures` | a successful SSH login from an IP that had ≥ *min_failures* failures in the preceding *window* | 3 in 15 min | Critical |
| `root_login` | a successful SSH login as `root` | any | Medium |

**Sliding window.** For brute force, the failure timestamps of one IP are
sorted. Two pointers mark a window; the left pointer moves forward until the
window is no longer than `window_seconds`. If the number of attempts between
the pointers reaches the threshold, an alert is raised.

**No duplicate alerts.** Alerts describe *incidents*, not single events. While
the same IP keeps triggering the same rule and the gap since the incident's
`last_seen` is within the rule's window, the existing alert is updated
(`last_seen`, `event_count`, severity can only go up). A new alert is created
only after the activity stops for longer than the window. This also makes the
watcher safe to re-run detection on overlapping data.

**False positives considered.** A user mistyping a password once or twice
then logging in does not alert (thresholds), failures spread over hours do not
alert (window), and failures from different IPs are never combined.

## 6. REST API

All endpoints are `GET` (the dashboard is read-only) and return JSON.

| Endpoint | Purpose | Main parameters |
|---|---|---|
| `/api/health` | liveness check | – |
| `/api/stats` | KPI cards | – |
| `/api/events` | list / search / filter events | `search`, `username`, `ip`, `event_type`, `result`, `start`, `end`, `limit`, `offset` |
| `/api/events/{id}` | one event | – |
| `/api/event-types` | values for the filter dropdown | – |
| `/api/alerts` | list alerts | `severity`, `rule`, `ip`, `limit`, `offset` |
| `/api/alerts/{id}` | alert + its related events | – |
| `/api/charts/failed-over-time` | failed logins per hour/day | `bucket=hour\|day` |
| `/api/charts/severity-distribution` | alert count per severity | – |
| `/api/charts/top-ips` | most suspicious IPs | `limit` |
| `/api/charts/success-vs-failed` | successful vs failed logins | `bucket=hour\|day` |

Status codes: `200` success, `404` unknown id, `422` invalid parameters
(FastAPI validation, e.g. `severity=Extreme` or `limit=-1`), `503` when the
database cannot be opened.

`/` serves the dashboard so the browser and API share one origin (no CORS
configuration needed).

## 7. Security decisions

* **Least privilege.** The app never runs as root. On Ubuntu, members of the
  `adm` group can read `/var/log/auth.log`; that is the recommended way to
  grant access.
* **Localhost only.** The server binds to `127.0.0.1` by default.
* **Untrusted log content.** Usernames in logs are chosen by attackers
  (`Invalid user <script>...`). The dashboard inserts all values with
  `textContent`, never `innerHTML`, to prevent XSS. SQL uses parameterised
  queries only.
* **Fictional data.** Sample logs use the documentation IP ranges reserved by
  RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## 8. Milestones

| # | Milestone | Branch |
|---|---|---|
| 2 | Architecture (this document) | `milestone-2-architecture` |
| 3 | Sample logs + parser + tests | `milestone-3-parser` |
| 4 | Config + detection engine + tests | `milestone-4-detection` |
| 5 | SQLite storage + ingest pipeline + tests | `milestone-5-database` |
| 6 | FastAPI backend + tests | `milestone-6-api` |
| 7 | Dashboard | `milestone-7-frontend` |
| 8 | Live log collection (file + journald) | `milestone-8-live-logs` |
| 9 | Final testing, README | `milestone-9-docs` |

Each branch is created from the previous one.
