# Cybersecurity Log Monitoring & Threat Detection System

A system that monitors Linux authentication logs (`/var/log/auth.log` or the
systemd journal), detects suspicious activity with explainable rule-based
detection, stores events and alerts in SQLite, and shows them on a web
dashboard.

Built with Python, FastAPI, SQLite, vanilla JavaScript and Chart.js, with a
pytest suite of 200+ tests.

![Dashboard showing KPIs, security alerts, severity and IP charts, and login activity over time](docs/images/dashboard.png)

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick start with the sample logs](#quick-start-with-the-sample-logs)
- [Monitoring the real logs](#monitoring-the-real-logs)
- [Configuration](#configuration)
- [Detection rules](#detection-rules)
- [REST API](#rest-api)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Security considerations](#security-considerations)
- [Limitations and possible improvements](#limitations-and-possible-improvements)

## Features

- **Log parsing:** turns raw auth log lines into structured events: SSH
  logins (success, failure, invalid user, too many attempts), PAM
  authentication failures, sudo, su, pkexec, sessions, new users, group
  membership changes and password changes.
  - Supports Ubuntu 24.04's RFC 3339 timestamps and the classic syslog format.
  - Handles rsyslog's `message repeated N times` lines.
  - Counts malformed lines instead of crashing on them.
- **Threat detection:** four configurable rules (brute force, invalid
  usernames / user enumeration, login after failures, direct root login).
  - Severity levels from Low to Critical.
  - One alert per incident instead of one per log line.
- **Live monitoring:** follows `/var/log/auth.log`, surviving log rotation, or
  the systemd journal. Runs as a normal user, never root.
- **REST API:** read-only JSON endpoints with input validation (422), not-found
  handling (404) and database error handling (503).
- **Dashboard:**
  - KPI overview and an alert feed.
  - Alert details showing the exact log lines that caused each alert.
  - Four charts.
  - A searchable, filterable events table.

![Alert details dialog listing the raw log lines that triggered a Critical alert](docs/images/alert-details.png)

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        A["/var/log/auth.log"]
        J["systemd journal"]
        S["sample log file"]
    end
    A & J -->|new lines| C[collector.py]
    S -->|all lines| P
    C --> P[parser.py]
    P -->|event dicts| DB[(SQLite<br/>events · alerts · log_state)]
    DB -->|recent events| D[detection.py]
    D -->|alert dicts| DB
    DB --> API[api.py<br/>FastAPI]
    API -->|JSON| UI[Dashboard<br/>HTML · CSS · JS · Chart.js]
    CFG[config.toml] -.-> C & D & API
```

The system is a pipeline of small modules that pass plain data (strings,
dictionaries, database rows) to each other:

| Component | File | Responsibility |
|---|---|---|
| Collector | `logmonitor/collector.py` | Reads *new* lines from auth.log (saved byte offset + inode) or from journalctl (saved cursor). Handles rotation and partial lines. |
| Parser | `logmonitor/parser.py` | Splits a line into timestamp / host / process / message, then matches the message against known patterns. Returns an event dict or `None`. |
| Detection | `logmonitor/detection.py` | Groups events by source IP, applies time-window rules, returns alert dicts. Pure functions: no database or I/O. |
| Database | `logmonitor/database.py` | SQLite schema, inserts (duplicate-safe), queries, statistics, alert merging. |
| Pipeline | `logmonitor/pipeline.py` | Glue: parse → store events → detect → store alerts. |
| API | `logmonitor/api.py` | FastAPI routes; also serves the dashboard files. |
| CLI | `logmonitor/__main__.py` | `ingest`, `watch`, `check`, `serve` commands. |
| Dashboard | `frontend/` | HTML, CSS, vanilla JS (ES modules) and Chart.js. Fetches all data from the API. |

Two processes share the SQLite database (in WAL mode, so reads and writes
don't block each other):

```
python -m logmonitor watch    # collector → parser → database → detection
python -m logmonitor serve    # API + dashboard on http://127.0.0.1:8000
```

More detail (event format, schema, design decisions) is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Database schema

```mermaid
erDiagram
    events {
        int id PK
        text timestamp "UTC, YYYY-MM-DDTHH:MM:SSZ"
        text hostname
        text process
        int pid
        text event_type
        text result "success | failure | info"
        text username
        text source_ip
        int source_port
        text auth_method
        text details
        int repeat_count
        text raw UK "original line, prevents duplicates"
        text ingested_at
    }
    alerts {
        int id PK
        text rule
        text severity "Low | Medium | High | Critical"
        text source_ip
        text username
        text description
        text first_seen
        text last_seen
        int event_count
        text created_at
        text updated_at
    }
    log_state {
        text source PK "file path or 'journal'"
        text position "byte offset or journal cursor"
        int inode
    }
```

An alert's related events are found with a query (same source IP, inside
`first_seen`–`last_seen`, of the event types the rule uses) rather than a link
table.

## Installation

Requirements: Ubuntu (tested on 24.04) or another Linux with Python 3.11+
(for the built-in `tomllib`).

```bash
git clone https://github.com/yessineyns/Cybersecurity-Log-Monitoring-Threat-Detection-System.git
cd Cybersecurity-Log-Monitoring-Threat-Detection-System

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Ubuntu marks the system Python as "externally managed", so packages must be
installed in a virtual environment as shown above.

Dependencies: `fastapi` (web framework), `uvicorn` (ASGI server), `pytest`
and `httpx2` (tests; `httpx2` is what FastAPI's `TestClient` uses). Chart.js
4.6.3 (MIT license) is included in `frontend/vendor/`, so the dashboard
loads nothing from the internet.

## Quick start with the sample logs

`samples/auth_sample.log` is a fictional day on a server, written to exercise
every rule. It uses the documentation IP ranges reserved by RFC 5737, so no
real addresses appear.

```bash
python -m logmonitor ingest --reset samples/auth_sample.log
python -m logmonitor serve
```

Then open <http://127.0.0.1:8000/>. The interactive API documentation is at
<http://127.0.0.1:8000/docs>.

Expected output of the import:

```
Lines:  56 parsed, 10 ignored, 3 malformed
Events: 56 new, 0 already stored
Alerts: 6 created, 0 updated
```

What the sample contains, and what the detection engine makes of it:

| Activity in the sample | Alert |
|---|---|
| 203.0.113.45: 10 failed root/admin passwords in 89 s | **High**, brute force |
| 192.0.2.77: tries admin, test, oracle, guest, ubuntu | **Medium**, invalid users (enumeration) |
| 198.51.100.77: tries `jenkins` once | **Low**, invalid user |
| 203.0.113.99: 6 failed passwords for `deploy`, then a successful login | **High**, brute force + **Critical**, login after failures |
| 198.51.100.10: logs in directly as root | **Medium**, root login |
| bob mistypes his password once, then logs in | none (normal) |
| 198.51.100.50: 4 failures in 90 s | none (below the threshold of 5) |
| 192.0.2.200: 6 failures spread over an hour | none (never 5 within 5 minutes) |

## Monitoring the real logs

### 1. Check access

```bash
python -m logmonitor check
```

```
Configured log source: file (/var/log/auth.log)
OK: /var/log/auth.log is readable by yessine.
```

On Ubuntu, `/var/log/auth.log` belongs to `syslog:adm` with mode `640`.
Members of the **`adm` group** can read it. That is the standard, least-privilege
way to grant access. If `check` reports a permission problem:

```bash
sudo usermod -aG adm "$USER"    # then log out and back in
```

**Do not run the application as root.** It only needs to *read* logs. If an
attacker could exploit a bug in a root process (for example through a crafted
log line), they would control the whole machine.

### 2. Follow the log

```bash
python -m logmonitor watch              # imports existing history, then follows
python -m logmonitor watch --from-end   # first run: skip history, only new lines
```

```
Watching /var/log/auth.log every 5 s (Ctrl+C to stop).
01:20:32 1 new events (1 lines ignored, 0 malformed), alerts: 0 created, 1 updated
```

Run `serve` in a second terminal to see the results on the dashboard, which
refreshes every 30 seconds. The read position is stored in the database, so
stopping and restarting `watch` continues where it left off. Run only one
watcher per database.

How the watcher handles rotation: logrotate renames `auth.log` to `auth.log.1`
weekly and rsyslog starts a new file. The watcher notices the file's inode
number has changed, finishes reading the old file, then starts the new one
from the beginning, so no lines are lost.

### 3. Systems without auth.log: the systemd journal

Some installations log only to journald (no rsyslog). Set the source in
`config.toml`:

```toml
[log_source]
type = "journal"
journal_initial_hours = 24   # history to read on the first run
```

The watcher then runs
`journalctl -o short-iso-precise SYSLOG_FACILITY=4 SYSLOG_FACILITY=10`
(the auth and authpriv facilities, the same messages rsyslog writes to
auth.log) and remembers journald's cursor between polls.

### Trying it safely

To see a real event appear, make a harmless failed login against **your own
machine**:

```bash
ssh -o BatchMode=yes -o UserKnownHostsFile=/dev/null nosuchuser@localhost true
```

sshd logs `Invalid user nosuchuser from 127.0.0.1`, and within one poll the
dashboard shows a Low `invalid_user` alert. Never test against machines you
are not authorised to test.

## Configuration

All settings live in [`config.toml`](config.toml). Every value has a built-in
default, and invalid values are rejected at startup with a clear message. Use
another file with `--config path` or the `LOGMONITOR_CONFIG` environment
variable.

| Setting | Default | Meaning |
|---|---|---|
| `database.path` | `data/logmonitor.db` | SQLite file (relative to the project folder) |
| `log_source.type` | `file` | `file` or `journal` |
| `log_source.path` | `/var/log/auth.log` | log file for `file` mode |
| `log_source.poll_interval_seconds` | `5` | how often `watch` checks for new lines |
| `log_source.journal_initial_hours` | `24` | journal history read on the first run |
| `server.host` / `server.port` | `127.0.0.1` / `8000` | where the dashboard listens |
| `detection.<rule>.enabled` | `true` | turn a rule on or off |
| `detection.<rule>.window_seconds` | see below | time window of the rule |
| `detection.<rule>.severity` | see below | `Low`, `Medium`, `High` or `Critical` |
| `detection.brute_force.threshold` | `5` | failures needed within the window |
| `detection.invalid_user.enumeration_threshold` | `3` | distinct usernames that escalate the alert |
| `detection.success_after_failures.min_failures` | `3` | failures before a success that trigger the rule |

## Detection rules

All rules work the same way: select the relevant events, **group them by
source IP**, sort them by time, and apply a **time window**. Each alert
describes an *incident*: it records `first_seen`, `last_seen` and
`event_count`, so a 500-attempt attack is one alert, not 500.

### 1. Brute force (`brute_force`, High)

> At least **5 failed SSH passwords from the same IP within 5 minutes**.

Implemented with a **sliding window**: for each failed attempt, the start of
the window moves forward until the window covers at most 300 seconds. If the
window holds 5 or more attempts, an incident starts. Later attempts within 300
seconds of the incident's last attempt extend it instead of creating a new
alert.

- 4 failures → no alert, 5 failures → alert (tested).
- First and fifth attempt exactly 300 s apart → alert; 301 s → no alert (tested).
- `message repeated 3 times: [Failed password ...]` counts as 3 attempts.
- Failures from different IPs are never added together.
- Successful logins are never counted as failures.

### 2. Invalid usernames (`invalid_user`, Low → Medium)

> Login attempts for **usernames that do not exist** (`Invalid user X from IP`).

Attempts from one IP are grouped while the gaps between them are under
10 minutes. One distinct username is **Low**; **3 or more distinct usernames**
from one IP is **Medium**. That pattern is *user enumeration*: the attacker is
guessing which accounts exist, typically from a wordlist (admin, test,
oracle...).

### 3. Login after failures (`success_after_failures`, Critical)

> A **successful SSH login from an IP that had ≥ 3 failed attempts in the
> previous 15 minutes**.

The most serious pattern: after guessing for a while, the attacker got in.
Responding means checking that session, changing the password and reviewing
what the account did. A single typo followed by a successful login does not
trigger it (tested).

### 4. Direct root login (`root_login`, Medium)

> Any **successful SSH login as `root`**.

Logging in directly as root removes accountability (which admin was it?) and
is disabled by default on hardened servers (`PermitRootLogin no`). Root logins
from the same IP within an hour are grouped into one alert.

### Avoiding duplicate alerts

Detection runs again whenever new events arrive, so it sees the same attack
more than once. Before inserting, `save_alerts` looks for an alert with the
**same rule and IP whose time range is within the rule's window**. If it finds
one, it updates it instead of inserting:
- the time range can only grow,
- the count takes the larger value,
- severity can only go up.

### Limitations of the rules

These are simple, explainable rules. They have known blind spots:

- **Distributed attacks:** a botnet using many IPs, each staying under the
  threshold, is not detected by per-IP grouping. A global "failures per minute"
  rule would help.
- **Slow attacks:** 4 attempts every 5 minutes, forever, never triggers brute
  force. Longer windows or daily counts per IP would catch it.
- **False positives:** a legitimate user who forgets a password 3 times and
  then succeeds triggers the Critical rule. Allow-lists of trusted networks
  would reduce noise.
- **Shared IPs:** many users behind one NAT address look like one source.
- **Key-only servers:** with password authentication disabled, attackers
  produce `Invalid user` and `Connection closed` lines rather than
  `Failed password`, so brute force is seen mostly through the invalid-user rule.
- **Log trust:** an attacker who already has root can edit or delete logs.
  Production systems ship logs to a separate server (SIEM) for this reason.
- **Approximations:** a `message repeated N times` line has one timestamp, so
  its N attempts are counted at that moment. When merging, the alert's count
  is the largest count seen, not an exact recount.

## REST API

All endpoints are `GET` and return JSON. Full interactive documentation with
schemas: <http://127.0.0.1:8000/docs>.

| Endpoint | Description | Parameters |
|---|---|---|
| `/api/health` | Liveness check | – |
| `/api/stats` | KPI numbers, alerts per severity, data time range | – |
| `/api/events` | Events, newest first | `search` (part of username/IP), `username`, `ip`, `event_type`, `result`, `start`, `end` (YYYY-MM-DD, UTC), `limit` (1–500), `offset` |
| `/api/events/{id}` | One event | – |
| `/api/event-types` | Event types present in the database | – |
| `/api/alerts` | Alerts, most recent activity first | `severity`, `rule`, `ip`, `limit`, `offset` |
| `/api/alerts/{id}` | One alert with the events that caused it | – |
| `/api/charts/failed-over-time` | Failed SSH logins per period | `bucket` = `auto`/`hour`/`day` |
| `/api/charts/success-vs-failed` | Successful and failed logins per period | `bucket` |
| `/api/charts/severity-distribution` | Alert count per severity | – |
| `/api/charts/top-ips` | IPs with the most failed attempts | `limit` (1–50) |

Status codes: `200` OK, `404` unknown id, `405` method not allowed, `422`
invalid parameter (e.g. `severity=Extreme`, `ip=abc`, `limit=0`, start after
end), `503` database unavailable.

```bash
curl -s "http://127.0.0.1:8000/api/alerts?severity=Critical"
curl -s "http://127.0.0.1:8000/api/events?search=203.0.113&result=failure&limit=5"
curl -s "http://127.0.0.1:8000/api/events?ip=abc"   # → 422 {"detail": "Invalid IP address: 'abc'"}
```

## Project structure

```
.
├── config.toml               # settings (thresholds, windows, paths, port)
├── requirements.txt          # pinned dependencies
├── pytest.ini
├── logmonitor/
│   ├── __main__.py           # CLI: ingest / watch / check / serve
│   ├── config.py             # load + validate config.toml
│   ├── collector.py          # read new lines: file (offset+inode) or journal (cursor)
│   ├── parser.py             # raw line -> event dict
│   ├── detection.py          # rules -> alert dicts
│   ├── database.py           # SQLite schema and queries
│   ├── pipeline.py           # parse -> store -> detect -> store
│   └── api.py                # FastAPI app
├── frontend/
│   ├── index.html
│   ├── css/style.css
│   ├── js/api.js             # fetch wrapper
│   ├── js/charts.js          # Chart.js setup
│   ├── js/app.js             # rendering, filters, paging
│   └── vendor/chart.umd.min.js
├── samples/                  # fictional auth logs (RFC 5737 IPs)
├── tests/                    # pytest suite
└── docs/                     # architecture notes, screenshots
```

## Testing

```bash
python -m pytest            # or: pytest -v
```

| Test file | Covers |
|---|---|
| `test_parser.py` | every event type, both timestamp formats, time zones, year inference, IPv6, repeated messages, malformed lines |
| `test_detection.py` | thresholds (4 vs 5), window boundaries (300 s vs 301 s), separate IPs, successes not counted, repeated messages, one alert per incident, false-positive edge cases, expected alerts for the sample log |
| `test_database.py` | schema, duplicate-safe inserts, filters, LIKE wildcard escaping, alert merging, statistics, chart series, importing in two parts gives the same alerts as one |
| `test_collector.py` | incremental reads, partial lines, truncation, rotation, permissions, journal cursor handling (with a fake journalctl), watcher restarts |
| `test_api.py` | every endpoint, filters, 404/405/422/503, SQL injection attempt, frontend files served, no `innerHTML` in the frontend |
| `test_config.py`, `test_cli.py` | defaults, overrides, invalid values, CLI commands |

## Security considerations

- **Least privilege:** reads logs through the `adm` group and warns if run as root.
- **Localhost only:** the server binds to `127.0.0.1` and warns if configured
  otherwise. There is no authentication, so it must not be exposed to a network
  as-is.
- **Untrusted input:** usernames in auth logs are chosen by attackers (anyone
  can try to log in as `<script>...`).
  - The dashboard inserts every value with `textContent`, never `innerHTML`,
    which prevents cross-site scripting. This was verified in a browser with an
    injected `<img onerror>` payload.
  - SQL queries use `?` placeholders only.
  - User search text has its `%` and `_` escaped before being used in `LIKE`.
- **Read-only API:** no endpoint changes data.
- **No external requests:** Chart.js is served locally and the dashboard uses fonts installed on the system (Ubuntu, with generic fallbacks).

## Limitations and possible improvements

- Two identical raw lines are stored once, because `raw` is unique. With
  microsecond timestamps (Ubuntu 24.04) this does not happen; with
  second-precision classic timestamps it could in rare cases.
- Classic syslog timestamps have no year or time zone, so the parser assumes
  the local time zone and the current year (previous year for future dates).
- The dashboard shows UTC times and filters by UTC days.
- Ideas: email/webhook notifications, IP allow-lists, GeoIP lookups, a global
  failure-rate rule for distributed attacks, a systemd unit for the watcher,
  authentication for the dashboard, alert acknowledgement.
