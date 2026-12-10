from datetime import datetime, timedelta, timezone

import pytest

from logmonitor import database
from logmonitor.config import DEFAULTS
from logmonitor.pipeline import ingest_file, ingest_lines

START = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
CONFIG = {"detection": DEFAULTS["detection"]}


@pytest.fixture
def conn():
    connection = database.connect(":memory:")
    yield connection
    connection.close()


@pytest.fixture
def loaded(conn, sample_log_path):
    """A database with the sample log imported."""
    ingest_file(conn, sample_log_path, CONFIG)
    return conn


def make_alert(rule="brute_force", ip="203.0.113.1", start=0, end=60, count=5, severity="High"):
    return {
        "rule": rule,
        "severity": severity,
        "source_ip": ip,
        "username": "root",
        "description": f"{count} attempts",
        "first_seen": START + timedelta(seconds=start),
        "last_seen": START + timedelta(seconds=end),
        "event_count": count,
    }


# --- Schema and connection --------------------------------------------------

def test_connect_creates_tables_and_parent_folder(tmp_path):
    path = tmp_path / "nested" / "folder" / "test.db"
    conn = database.connect(path)
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"events", "alerts", "log_state"} <= tables
    assert path.exists()
    conn.close()


def test_init_db_is_idempotent(conn):
    database.init_db(conn)
    database.init_db(conn)


def test_check_constraint_rejects_unknown_severity(conn):
    alert = make_alert(severity="Extreme")
    with pytest.raises(Exception):
        database.save_alerts(conn, [alert], {})


def test_timestamp_round_trip():
    value = datetime(2026, 12, 1, 9, 0, 1, tzinfo=timezone.utc)
    assert database.format_ts(value) == "2026-12-01T09:00:01Z"
    assert database.parse_ts("2026-12-01T09:00:01Z") == value


# --- Events -----------------------------------------------------------------

def test_insert_events_and_skip_duplicates(conn, sample_log_path):
    first = ingest_file(conn, sample_log_path, CONFIG)
    second = ingest_file(conn, sample_log_path, CONFIG)
    assert first["new_events"] == 55
    assert second["new_events"] == 0
    assert second["duplicate_events"] == 55
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 55


def test_stored_event_fields(loaded):
    _, rows = database.query_events(loaded, ip="2001:db8::25")
    assert len(rows) == 1
    event = rows[0]
    assert event["timestamp"] == "2026-12-01T16:30:00Z"
    assert event["event_type"] == "ssh_login_success"
    assert event["username"] == "alice"
    assert event["raw"].startswith("2026-12-01T16:30:00")


def test_query_events_newest_first_with_paging(loaded):
    total, page1 = database.query_events(loaded, limit=10, offset=0)
    _, page2 = database.query_events(loaded, limit=10, offset=10)
    assert total == 55
    assert len(page1) == 10
    assert page1[0]["timestamp"] >= page1[-1]["timestamp"] >= page2[0]["timestamp"]
    assert not {e["id"] for e in page1} & {e["id"] for e in page2}


def test_query_events_filters(loaded):
    total, rows = database.query_events(loaded, ip="203.0.113.45", event_type="ssh_login_failed")
    assert total == 8
    assert all(r["source_ip"] == "203.0.113.45" for r in rows)

    total, rows = database.query_events(loaded, result="success")
    assert {r["result"] for r in rows} == {"success"}

    total, _ = database.query_events(loaded, username="deploy")
    assert total == 10


def test_query_events_search_matches_partial_username_or_ip(loaded):
    _, rows = database.query_events(loaded, search="depl")
    assert rows and all(r["username"] == "deploy" for r in rows)
    _, rows = database.query_events(loaded, search="203.0.113.4")
    assert rows and all(r["source_ip"].startswith("203.0.113.4") for r in rows)


def test_search_treats_wildcards_literally(loaded):
    total, _ = database.query_events(loaded, search="%")
    assert total == 0
    total, _ = database.query_events(loaded, search="_")
    assert total == 0


def test_query_events_date_range(loaded):
    total, rows = database.query_events(loaded, start="2026-12-01T12:00:00Z", end="2026-12-01T13:00:00Z")
    assert total == 10
    assert all("2026-12-01T12" in r["timestamp"] for r in rows)


def test_get_event(loaded):
    _, rows = database.query_events(loaded, limit=1)
    assert database.get_event(loaded, rows[0]["id"])["raw"] == rows[0]["raw"]
    assert database.get_event(loaded, 999999) is None


def test_list_event_types(loaded):
    types = database.list_event_types(loaded)
    assert "ssh_login_failed" in types and "sudo_command" in types
    assert types == sorted(types)


# --- Alerts -----------------------------------------------------------------

def test_sample_alerts_are_stored(loaded):
    total, rows = database.query_alerts(loaded, limit=100)
    assert total == 6
    assert {r["severity"] for r in rows} == {"Low", "Medium", "High", "Critical"}


def test_rerunning_detection_creates_no_duplicates(conn):
    windows = {"brute_force": 300}
    assert database.save_alerts(conn, [make_alert()], windows) == {"created": 1, "updated": 0}
    assert database.save_alerts(conn, [make_alert()], windows) == {"created": 0, "updated": 0}
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1


def test_continuing_attack_updates_existing_alert(conn):
    windows = {"brute_force": 300}
    database.save_alerts(conn, [make_alert(start=0, end=60, count=5)], windows)
    result = database.save_alerts(conn, [make_alert(start=0, end=200, count=12)], windows)
    assert result == {"created": 0, "updated": 1}
    row = conn.execute("SELECT * FROM alerts").fetchone()
    assert row["event_count"] == 12
    assert row["last_seen"] == "2026-12-01T09:03:20Z"
    assert row["description"] == "12 attempts"


def test_partial_view_of_same_attack_is_merged(conn):
    # the watcher may only see the tail of an attack it already alerted on
    windows = {"brute_force": 300}
    database.save_alerts(conn, [make_alert(start=0, end=100, count=10)], windows)
    database.save_alerts(conn, [make_alert(start=150, end=250, count=5)], windows)
    rows = conn.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1
    assert rows[0]["first_seen"] == "2026-12-01T09:00:00Z"
    assert rows[0]["last_seen"] == "2026-12-01T09:04:10Z"
    assert rows[0]["event_count"] == 10


def test_severity_never_decreases_on_merge(conn):
    windows = {"invalid_user": 600}
    database.save_alerts(conn, [make_alert(rule="invalid_user", severity="Medium")], windows)
    database.save_alerts(conn, [make_alert(rule="invalid_user", severity="Low")], windows)
    assert conn.execute("SELECT severity FROM alerts").fetchone()[0] == "Medium"


def test_later_attack_creates_new_alert(conn):
    windows = {"brute_force": 300}
    database.save_alerts(conn, [make_alert(start=0, end=60)], windows)
    database.save_alerts(conn, [make_alert(start=5000, end=5060)], windows)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 2


def test_different_ip_or_rule_creates_new_alert(conn):
    windows = {"brute_force": 300, "root_login": 3600}
    database.save_alerts(conn, [make_alert(ip="203.0.113.1")], windows)
    database.save_alerts(conn, [make_alert(ip="203.0.113.2")], windows)
    database.save_alerts(conn, [make_alert(rule="root_login")], windows)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 3


def test_query_alerts_filter_by_severity_and_rule(loaded):
    total, rows = database.query_alerts(loaded, severity="High")
    assert total == 2 and all(r["severity"] == "High" for r in rows)
    total, rows = database.query_alerts(loaded, rule="invalid_user")
    assert total == 2


def test_get_alert_includes_related_events(loaded):
    _, rows = database.query_alerts(loaded, rule="success_after_failures")
    alert = database.get_alert(loaded, rows[0]["id"])
    types = [e["event_type"] for e in alert["events"]]
    assert types == ["ssh_login_failed"] * 6 + ["ssh_login_success"]


def test_get_alert_root_login_only_shows_root(loaded):
    _, rows = database.query_alerts(loaded, rule="root_login")
    alert = database.get_alert(loaded, rows[0]["id"])
    assert [e["username"] for e in alert["events"]] == ["root"]


def test_get_missing_alert(loaded):
    assert database.get_alert(loaded, 999999) is None


# --- Statistics and charts --------------------------------------------------

def test_stats(loaded):
    stats = database.get_stats(loaded)
    assert stats["total_events"] == 55
    assert stats["successful_logins"] == 5
    assert stats["failed_logins"] == 30  # 28 lines, one of them "repeated 3 times"
    assert stats["invalid_user_attempts"] == 6
    assert stats["total_alerts"] == 6
    assert stats["threats_detected"] == 5  # 203.0.113.99 has two alerts
    assert stats["alerts_by_severity"] == {"Low": 1, "Medium": 2, "High": 2, "Critical": 1}


def test_stats_on_empty_database(conn):
    stats = database.get_stats(conn)
    assert stats["total_events"] == 0
    assert stats["failed_logins"] == 0
    assert stats["first_event"] is None


def test_severity_distribution_includes_zero_counts(conn):
    assert database.severity_distribution(conn) == [
        {"severity": s, "count": 0} for s in ("Low", "Medium", "High", "Critical")
    ]


def test_top_ips(loaded):
    top = database.top_ips(loaded, limit=3)
    assert [row["ip"] for row in top] == ["203.0.113.45", "192.0.2.77", "192.0.2.200"]
    assert top[0] == {"ip": "203.0.113.45", "failed_logins": 10, "invalid_users": 0,
                      "alerts": 1, "max_severity": "High"}
    assert top[2]["alerts"] == 0 and top[2]["max_severity"] is None


def test_login_activity_hourly_fills_gaps(loaded):
    bucket, series = database.login_activity(loaded, "auto")
    assert bucket == "hour"
    periods = [row["period"] for row in series]
    assert periods[0] == "2026-12-01T08:00:00Z"
    assert periods[-1] == "2026-12-01T16:00:00Z"
    assert len(periods) == 9  # 08..16 with no gaps
    by_period = {row["period"]: row for row in series}
    assert by_period["2026-12-01T09:00:00Z"]["failed"] == 10
    assert by_period["2026-12-01T11:00:00Z"] == {"period": "2026-12-01T11:00:00Z", "success": 0, "failed": 0}
    assert sum(row["success"] for row in series) == 5
    assert sum(row["failed"] for row in series) == 30


def test_login_activity_daily(loaded):
    bucket, series = database.login_activity(loaded, "day")
    assert bucket == "day"
    assert series == [{"period": "2026-12-01", "success": 5, "failed": 30}]


def test_login_activity_empty(conn):
    assert database.login_activity(conn, "auto") == ("hour", [])


# --- Watcher state ----------------------------------------------------------

def test_log_state_round_trip(conn):
    assert database.get_log_state(conn, "/var/log/auth.log") == (None, None)
    database.set_log_state(conn, "/var/log/auth.log", 1234, inode=42)
    database.set_log_state(conn, "/var/log/auth.log", 5678, inode=42)
    assert database.get_log_state(conn, "/var/log/auth.log") == ("5678", 42)


def test_reset_db(loaded):
    database.reset_db(loaded)
    assert database.get_stats(loaded)["total_events"] == 0


# --- Pipeline ---------------------------------------------------------------

def test_ingest_in_two_parts_gives_same_alerts_as_one_go(conn, sample_log_path):
    lines = sample_log_path.read_text().splitlines()
    # split in the middle of the 203.0.113.45 brute-force attack
    split = next(i for i, line in enumerate(lines) if "09:00:15" in line)
    ingest_lines(conn, lines[:split], CONFIG)
    ingest_lines(conn, lines[split:], CONFIG)
    rows = conn.execute("SELECT rule, source_ip, severity, event_count FROM alerts ORDER BY first_seen").fetchall()
    assert [tuple(r) for r in rows] == [
        ("brute_force", "203.0.113.45", "High", 10),
        ("invalid_user", "192.0.2.77", "Medium", 5),
        ("invalid_user", "198.51.100.77", "Low", 1),
        ("brute_force", "203.0.113.99", "High", 6),
        ("success_after_failures", "203.0.113.99", "Critical", 7),
        ("root_login", "198.51.100.10", "Medium", 1),
    ]


def test_ingest_summary_counts(conn, sample_log_path):
    summary = ingest_file(conn, sample_log_path, CONFIG)
    assert summary == {
        "parsed": 55, "ignored": 10, "malformed": 3,
        "new_events": 55, "duplicate_events": 0,
        "alerts_created": 6, "alerts_updated": 0,
    }
