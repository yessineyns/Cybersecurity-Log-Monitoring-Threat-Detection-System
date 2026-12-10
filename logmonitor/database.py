"""SQLite storage for events and alerts.

All functions take an open connection as their first argument, so callers
(the CLI, the API, the tests) decide which database file is used.

Timestamps are stored as UTC text in a fixed format, 'YYYY-MM-DDTHH:MM:SSZ'.
Because every value has the same width and order of fields, comparing the
strings gives the same result as comparing the dates, so date filters are
simple `timestamp >= ?` conditions that can use an index.

Every query uses `?` placeholders: values are never pasted into SQL text,
which prevents SQL injection.
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
SEVERITIES = ["Low", "Medium", "High", "Critical"]
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES, start=1)}

# Which events belong to an alert of each rule (used for alert details).
RULE_EVENT_TYPES = {
    "brute_force": ("ssh_login_failed",),
    "invalid_user": ("ssh_invalid_user",),
    "success_after_failures": ("ssh_login_failed", "ssh_login_success"),
    "root_login": ("ssh_login_success",),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT    NOT NULL,
    hostname     TEXT,
    process      TEXT,
    pid          INTEGER,
    event_type   TEXT    NOT NULL,
    result       TEXT    NOT NULL CHECK (result IN ('success', 'failure', 'info')),
    username     TEXT,
    source_ip    TEXT,
    source_port  INTEGER,
    auth_method  TEXT,
    details      TEXT,
    repeat_count INTEGER NOT NULL DEFAULT 1,
    raw          TEXT    NOT NULL UNIQUE,
    ingested_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip  ON events (source_ip);
CREATE INDEX IF NOT EXISTS idx_events_username   ON events (username);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events (event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule        TEXT    NOT NULL,
    severity    TEXT    NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    source_ip   TEXT,
    username    TEXT,
    description TEXT    NOT NULL,
    first_seen  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL,
    event_count INTEGER NOT NULL,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_ip   ON alerts (rule, source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts (last_seen);

CREATE TABLE IF NOT EXISTS log_state (
    source   TEXT PRIMARY KEY,
    position TEXT NOT NULL,
    inode    INTEGER
);
"""

EVENT_COLUMNS = [
    "timestamp", "hostname", "process", "pid", "event_type", "result",
    "username", "source_ip", "source_port", "auth_method", "details",
    "repeat_count", "raw",
]


# --- Connection and schema --------------------------------------------------

def connect(path):
    """Open (and create if needed) the database, with the schema in place."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # WAL lets the API read while the watcher writes.
    conn.execute("PRAGMA journal_mode=WAL")
    init_db(conn)
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)


def reset_db(conn):
    """Delete all stored data (used by `ingest --reset`)."""
    with conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM log_state")


# --- Time helpers -----------------------------------------------------------

def format_ts(value):
    """aware datetime -> 'YYYY-MM-DDTHH:MM:SSZ' (UTC)."""
    return value.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_ts(text):
    """'YYYY-MM-DDTHH:MM:SSZ' -> aware UTC datetime."""
    return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)


def utc_now():
    return format_ts(datetime.now(timezone.utc))


# --- Events -----------------------------------------------------------------

def insert_events(conn, events):
    """Store parsed events. Returns how many were new.

    Lines already in the database (same raw text) are skipped, so importing
    the same file twice does not duplicate anything.
    """
    rows = []
    ingested_at = utc_now()
    for event in events:
        row = [event.get(column) for column in EVENT_COLUMNS]
        row[0] = format_ts(event["timestamp"])
        rows.append(row + [ingested_at])

    placeholders = ", ".join("?" * (len(EVENT_COLUMNS) + 1))
    sql = (
        f"INSERT OR IGNORE INTO events ({', '.join(EVENT_COLUMNS)}, ingested_at) "
        f"VALUES ({placeholders})"
    )
    before = conn.total_changes
    with conn:
        conn.executemany(sql, rows)
    return conn.total_changes - before


def get_events_since(conn, since):
    """Events at or after `since` (a datetime), as dicts for the detection
    engine (timestamps converted back to datetime)."""
    rows = conn.execute(
        "SELECT * FROM events WHERE timestamp >= ? ORDER BY timestamp, id",
        (format_ts(since),),
    ).fetchall()
    events = []
    for row in rows:
        event = dict(row)
        event["timestamp"] = parse_ts(event["timestamp"])
        events.append(event)
    return events


def query_events(conn, search=None, username=None, ip=None, event_type=None,
                 result=None, start=None, end=None, limit=50, offset=0):
    """Search and filter events, newest first. Returns (total, rows).

    `search` matches part of a username or IP. `start` and `end` are
    'YYYY-MM-DDTHH:MM:SSZ' strings (start inclusive, end exclusive).
    """
    conditions, params = [], []
    if search:
        pattern = f"%{escape_like(search)}%"
        conditions.append("(username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\')")
        params += [pattern, pattern]
    if username:
        conditions.append("username = ?")
        params.append(username)
    if ip:
        conditions.append("source_ip = ?")
        params.append(ip)
    if event_type:
        conditions.append("event_type = ?")
        params.append(event_type)
    if result:
        conditions.append("result = ?")
        params.append(result)
    if start:
        conditions.append("timestamp >= ?")
        params.append(start)
    if end:
        conditions.append("timestamp < ?")
        params.append(end)

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    total = conn.execute(f"SELECT COUNT(*) FROM events {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM events {where} ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    return total, [dict(row) for row in rows]


def get_event(conn, event_id):
    row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    return dict(row) if row else None


def list_event_types(conn):
    rows = conn.execute("SELECT DISTINCT event_type FROM events ORDER BY event_type").fetchall()
    return [row[0] for row in rows]


def escape_like(text):
    """Make %, _ and \\ in user input match literally inside LIKE."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --- Alerts -----------------------------------------------------------------

def save_alerts(conn, alerts, windows):
    """Store alerts, merging them with existing incidents.

    If an alert for the same rule and IP already exists and its last_seen is
    within the rule's window of the new alert, it is the same incident: the
    existing row is updated (time range widened, count and severity can only
    grow) instead of inserting a duplicate.

    `windows` maps rule name -> window in seconds.
    Returns {"created": n, "updated": n}.
    """
    created = updated = 0
    now = utc_now()
    with conn:
        for alert in alerts:
            window = timedelta(seconds=windows.get(alert["rule"], 0))
            first_seen = format_ts(alert["first_seen"])
            last_seen = format_ts(alert["last_seen"])
            existing = conn.execute(
                "SELECT * FROM alerts WHERE rule = ? AND source_ip IS ? AND last_seen >= ? "
                "AND first_seen <= ? ORDER BY last_seen DESC LIMIT 1",
                (alert["rule"], alert["source_ip"],
                 format_ts(alert["first_seen"] - window),
                 format_ts(alert["last_seen"] + window)),
            ).fetchone()

            if existing is None:
                conn.execute(
                    "INSERT INTO alerts (rule, severity, source_ip, username, description, "
                    "first_seen, last_seen, event_count, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (alert["rule"], alert["severity"], alert["source_ip"], alert["username"],
                     alert["description"], first_seen, last_seen, alert["event_count"], now, now),
                )
                created += 1
                continue

            merged = {
                "severity": max(existing["severity"], alert["severity"], key=SEVERITY_RANK.get),
                "first_seen": min(existing["first_seen"], first_seen),
                "last_seen": max(existing["last_seen"], last_seen),
                "event_count": max(existing["event_count"], alert["event_count"]),
                "username": alert["username"] or existing["username"],
                "description": (alert["description"]
                                if alert["event_count"] >= existing["event_count"]
                                else existing["description"]),
            }
            if any(merged[key] != existing[key] for key in merged):
                conn.execute(
                    "UPDATE alerts SET severity = ?, first_seen = ?, last_seen = ?, event_count = ?, "
                    "username = ?, description = ?, updated_at = ? WHERE id = ?",
                    (merged["severity"], merged["first_seen"], merged["last_seen"],
                     merged["event_count"], merged["username"], merged["description"],
                     now, existing["id"]),
                )
                updated += 1
    return {"created": created, "updated": updated}


def query_alerts(conn, severity=None, rule=None, ip=None, limit=50, offset=0):
    """List alerts, most recent activity first. Returns (total, rows)."""
    conditions, params = [], []
    if severity:
        conditions.append("severity = ?")
        params.append(severity)
    if rule:
        conditions.append("rule = ?")
        params.append(rule)
    if ip:
        conditions.append("source_ip = ?")
        params.append(ip)
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    total = conn.execute(f"SELECT COUNT(*) FROM alerts {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()
    return total, [dict(row) for row in rows]


def get_alert(conn, alert_id, max_related=500):
    """One alert plus the events that caused it, or None.

    Related events are found by query: same source IP, inside the alert's
    time range, and of the event types the rule looks at.
    """
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        return None
    alert = dict(row)
    event_types = RULE_EVENT_TYPES.get(alert["rule"], ())
    sql = (
        f"SELECT * FROM events WHERE source_ip IS ? AND timestamp BETWEEN ? AND ? "
        f"AND event_type IN ({', '.join('?' * len(event_types))})"
    )
    params = [alert["source_ip"], alert["first_seen"], alert["last_seen"], *event_types]
    if alert["rule"] == "root_login":
        sql += " AND username = 'root'"
    sql += " ORDER BY timestamp, id LIMIT ?"
    params.append(max_related)
    alert["events"] = [dict(r) for r in conn.execute(sql, params).fetchall()] if event_types else []
    return alert


# --- Dashboard statistics and chart data -----------------------------------

def get_stats(conn):
    """Numbers for the dashboard's overview cards."""
    def scalar(sql, params=()):
        return conn.execute(sql, params).fetchone()[0] or 0

    by_severity = {severity: 0 for severity in SEVERITIES}
    for row in conn.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity"):
        by_severity[row[0]] = row[1]

    time_range = conn.execute("SELECT MIN(timestamp), MAX(timestamp) FROM events").fetchone()
    return {
        "total_events": scalar("SELECT COUNT(*) FROM events"),
        "successful_logins": scalar(
            "SELECT SUM(repeat_count) FROM events WHERE event_type = 'ssh_login_success'"),
        "failed_logins": scalar(
            "SELECT SUM(repeat_count) FROM events WHERE event_type = 'ssh_login_failed'"),
        "invalid_user_attempts": scalar(
            "SELECT SUM(repeat_count) FROM events WHERE event_type = 'ssh_invalid_user'"),
        "unique_source_ips": scalar(
            "SELECT COUNT(DISTINCT source_ip) FROM events WHERE source_ip IS NOT NULL"),
        "total_alerts": scalar("SELECT COUNT(*) FROM alerts"),
        # A "threat" is a distinct attacking IP; one IP may cause several alerts.
        "threats_detected": scalar(
            "SELECT COUNT(DISTINCT source_ip) FROM alerts WHERE source_ip IS NOT NULL"),
        "alerts_by_severity": by_severity,
        "first_event": time_range[0],
        "last_event": time_range[1],
    }


def severity_distribution(conn):
    counts = get_stats(conn)["alerts_by_severity"]
    return [{"severity": severity, "count": counts[severity]} for severity in SEVERITIES]


def top_ips(conn, limit=10):
    """IPs with the most failed authentication attempts, plus their alerts."""
    rows = conn.execute(
        """
        SELECT source_ip,
               SUM(CASE WHEN event_type = 'ssh_login_failed' THEN repeat_count ELSE 0 END) AS failed_logins,
               SUM(CASE WHEN event_type = 'ssh_invalid_user' THEN repeat_count ELSE 0 END) AS invalid_users
        FROM events
        WHERE source_ip IS NOT NULL AND event_type IN ('ssh_login_failed', 'ssh_invalid_user')
        GROUP BY source_ip
        ORDER BY failed_logins + invalid_users DESC, source_ip
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    results = []
    for row in rows:
        alert_rows = conn.execute(
            "SELECT severity FROM alerts WHERE source_ip = ?", (row["source_ip"],)
        ).fetchall()
        severities = [r[0] for r in alert_rows]
        results.append({
            "ip": row["source_ip"],
            "failed_logins": row["failed_logins"],
            "invalid_users": row["invalid_users"],
            "alerts": len(severities),
            "max_severity": max(severities, key=SEVERITY_RANK.get) if severities else None,
        })
    return results


def choose_bucket(conn):
    """'hour' if the SSH logins span 3 days or less, otherwise 'day'."""
    first, last = conn.execute(
        "SELECT MIN(timestamp), MAX(timestamp) FROM events "
        "WHERE event_type IN ('ssh_login_success', 'ssh_login_failed')"
    ).fetchone()
    if not first:
        return "hour"
    return "hour" if parse_ts(last) - parse_ts(first) <= timedelta(days=3) else "day"


def login_activity(conn, bucket="auto"):
    """Successful and failed SSH logins per hour or per day.

    Empty periods are included with zero counts so a chart's time axis has no
    misleading gaps. Returns (bucket, [{"period", "success", "failed"}]).
    """
    if bucket == "auto":
        bucket = choose_bucket(conn)
    length = 13 if bucket == "hour" else 10  # 'YYYY-MM-DDTHH' or 'YYYY-MM-DD'
    rows = conn.execute(
        f"""
        SELECT substr(timestamp, 1, {length}) AS period,
               SUM(CASE WHEN event_type = 'ssh_login_success' THEN repeat_count ELSE 0 END) AS success,
               SUM(CASE WHEN event_type = 'ssh_login_failed' THEN repeat_count ELSE 0 END) AS failed
        FROM events
        WHERE event_type IN ('ssh_login_success', 'ssh_login_failed')
        GROUP BY period
        ORDER BY period
        """
    ).fetchall()
    counts = {row["period"]: (row["success"], row["failed"]) for row in rows}
    if not counts:
        return bucket, []

    step = timedelta(hours=1) if bucket == "hour" else timedelta(days=1)
    key_format = "%Y-%m-%dT%H" if bucket == "hour" else "%Y-%m-%d"
    current = datetime.strptime(min(counts), key_format)
    last = datetime.strptime(max(counts), key_format)
    series = []
    while current <= last and len(series) < 2000:
        key = current.strftime(key_format)
        success, failed = counts.get(key, (0, 0))
        period = f"{key}:00:00Z" if bucket == "hour" else key
        series.append({"period": period, "success": success, "failed": failed})
        current += step
    return bucket, series


# --- Watcher state ----------------------------------------------------------

def get_log_state(conn, source):
    row = conn.execute("SELECT position, inode FROM log_state WHERE source = ?", (source,)).fetchone()
    return (row["position"], row["inode"]) if row else (None, None)


def set_log_state(conn, source, position, inode=None):
    with conn:
        conn.execute(
            "INSERT INTO log_state (source, position, inode) VALUES (?, ?, ?) "
            "ON CONFLICT(source) DO UPDATE SET position = excluded.position, inode = excluded.inode",
            (source, str(position), inode),
        )
