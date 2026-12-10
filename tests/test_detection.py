from datetime import datetime, timedelta, timezone

import pytest

from logmonitor.config import DEFAULTS
from logmonitor.detection import (
    detect_brute_force,
    detect_invalid_users,
    detect_root_login,
    detect_success_after_failures,
    run_detection,
)
from logmonitor.parser import parse_file

START = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)


def event(event_type, ip, seconds, username="root", repeat_count=1):
    """Build a minimal event `seconds` after START."""
    return {
        "event_type": event_type,
        "source_ip": ip,
        "username": username,
        "timestamp": START + timedelta(seconds=seconds),
        "repeat_count": repeat_count,
    }


def failures(ip, *seconds, username="root"):
    return [event("ssh_login_failed", ip, s, username) for s in seconds]


def success(ip, seconds, username="root"):
    return event("ssh_login_success", ip, seconds, username)


def invalid(ip, seconds, username):
    return event("ssh_invalid_user", ip, seconds, username)


# --- Brute force: thresholds -----------------------------------------------

def test_four_failures_do_not_trigger_with_threshold_five():
    events = failures("203.0.113.1", 0, 10, 20, 30)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_five_failures_trigger_with_threshold_five():
    events = failures("203.0.113.1", 0, 10, 20, 30, 40)
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["rule"] == "brute_force"
    assert alert["severity"] == "High"
    assert alert["source_ip"] == "203.0.113.1"
    assert alert["event_count"] == 5
    assert alert["first_seen"] == START
    assert alert["last_seen"] == START + timedelta(seconds=40)
    assert "203.0.113.1" in alert["description"]


def test_threshold_is_configurable():
    events = failures("203.0.113.1", 0, 10, 20)
    assert detect_brute_force(events, threshold=3, window_seconds=300) != []
    assert detect_brute_force(events, threshold=4, window_seconds=300) == []


def test_severity_is_configurable():
    events = failures("203.0.113.1", 0, 1, 2, 3, 4)
    alerts = detect_brute_force(events, threshold=5, window_seconds=300, severity="Critical")
    assert alerts[0]["severity"] == "Critical"


# --- Brute force: time windows ---------------------------------------------

def test_failures_spread_beyond_window_do_not_trigger():
    # 6 failures, one every 10 minutes: never 5 within 5 minutes
    events = failures("192.0.2.200", 0, 600, 1200, 1800, 2400, 3000)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_window_boundary_is_inclusive():
    # first and fifth attempt exactly 300 s apart: counts as inside the window
    events = failures("203.0.113.1", 0, 75, 150, 225, 300)
    assert len(detect_brute_force(events, threshold=5, window_seconds=300)) == 1


def test_one_second_outside_window_does_not_trigger():
    events = failures("203.0.113.1", 0, 75, 150, 225, 301)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_window_is_configurable():
    events = failures("203.0.113.1", 0, 100, 200, 300, 400)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []
    assert len(detect_brute_force(events, threshold=5, window_seconds=400)) == 1


def test_slow_failures_before_a_burst_are_not_counted_in_window():
    # two old failures, then a burst of five: alert covers only the burst
    events = failures("203.0.113.1", 0, 100, 1000, 1001, 1002, 1003, 1004)
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 5
    assert alerts[0]["first_seen"] == START + timedelta(seconds=1000)


# --- Brute force: different IPs and event types ----------------------------

def test_failures_from_different_ips_are_not_combined():
    events = (
        failures("203.0.113.1", 0, 10)
        + failures("203.0.113.2", 20, 30)
        + failures("203.0.113.3", 40)
    )
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_each_attacking_ip_gets_its_own_alert():
    events = failures("203.0.113.1", 0, 1, 2, 3, 4) + failures("203.0.113.2", 0, 1, 2, 3, 4)
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert sorted(a["source_ip"] for a in alerts) == ["203.0.113.1", "203.0.113.2"]


def test_successful_logins_are_not_counted_as_failures():
    events = failures("198.51.100.5", 0, 10, 20, 30) + [success("198.51.100.5", 40)]
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_invalid_user_lines_are_not_counted_as_password_failures():
    # "Invalid user X" accompanies "Failed password for invalid user X";
    # counting both would double the attempts.
    events = failures("192.0.2.7", 0, 10) + [invalid("192.0.2.7", s, "admin") for s in (1, 11, 21)]
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_events_without_ip_are_ignored():
    events = failures(None, 0, 1, 2, 3, 4, 5)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_repeated_message_counts_as_several_attempts():
    events = failures("203.0.113.1", 0, 10) + [
        event("ssh_login_failed", "203.0.113.1", 20, repeat_count=3)
    ]
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 5


def test_unsorted_input_is_handled():
    events = failures("203.0.113.1", 40, 0, 30, 10, 20)
    assert len(detect_brute_force(events, threshold=5, window_seconds=300)) == 1


# --- Brute force: duplicate alerts -----------------------------------------

def test_long_attack_produces_one_alert_not_many():
    # 50 attempts, one every 10 seconds
    events = failures("203.0.113.1", *range(0, 500, 10))
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 50


def test_attacks_separated_by_a_quiet_period_are_separate_alerts():
    first_attack = list(range(0, 50, 10))
    second_attack = list(range(4000, 4050, 10))
    events = failures("203.0.113.1", *first_attack, *second_attack)
    alerts = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(alerts) == 2


def test_targeted_usernames_are_reported():
    events = failures("203.0.113.1", 0, 1, 2, username="root") + failures("203.0.113.1", 3, 4, username="admin")
    alert = detect_brute_force(events, threshold=5, window_seconds=300)[0]
    assert alert["username"] == "root"  # most targeted
    assert "root" in alert["description"] and "admin" in alert["description"]


# --- Invalid users ----------------------------------------------------------

def test_single_invalid_user_is_low():
    alerts = detect_invalid_users([invalid("198.51.100.77", 0, "jenkins")])
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Low"
    assert alerts[0]["username"] == "jenkins"


def test_same_invalid_user_repeated_stays_low():
    events = [invalid("198.51.100.77", s, "jenkins") for s in (0, 10, 20, 30)]
    alerts = detect_invalid_users(events, enumeration_threshold=3)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Low"
    assert alerts[0]["event_count"] == 4


def test_many_distinct_invalid_users_is_enumeration():
    events = [invalid("192.0.2.77", i * 30, name) for i, name in enumerate(["admin", "test", "oracle"])]
    alerts = detect_invalid_users(events, enumeration_threshold=3)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["username"] is None
    assert "enumeration" in alerts[0]["description"]


def test_two_distinct_invalid_users_below_enumeration_threshold():
    events = [invalid("192.0.2.77", 0, "admin"), invalid("192.0.2.77", 30, "test")]
    assert detect_invalid_users(events, enumeration_threshold=3)[0]["severity"] == "Low"


def test_invalid_users_far_apart_are_separate_alerts():
    events = [invalid("192.0.2.77", 0, "admin"), invalid("192.0.2.77", 7200, "test")]
    assert len(detect_invalid_users(events, window_seconds=600)) == 2


def test_invalid_users_from_different_ips_are_separate():
    events = [invalid("192.0.2.1", 0, "admin"), invalid("192.0.2.2", 1, "test"), invalid("192.0.2.3", 2, "guest")]
    alerts = detect_invalid_users(events, enumeration_threshold=3)
    assert len(alerts) == 3
    assert all(a["severity"] == "Low" for a in alerts)


# --- Success after failures -------------------------------------------------

def test_login_after_many_failures_is_critical():
    events = failures("203.0.113.99", 0, 20, 40, username="deploy") + [success("203.0.113.99", 60, "deploy")]
    alerts = detect_success_after_failures(events, min_failures=3, window_seconds=900)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Critical"
    assert alerts[0]["username"] == "deploy"
    assert alerts[0]["last_seen"] == START + timedelta(seconds=60)


def test_user_typo_then_login_is_not_an_alert():
    # the most common false positive: one or two typos, then success
    events = failures("198.51.100.22", 0, 5, username="bob") + [success("198.51.100.22", 10, "bob")]
    assert detect_success_after_failures(events, min_failures=3, window_seconds=900) == []


def test_old_failures_outside_window_do_not_count():
    events = failures("203.0.113.99", 0, 20, 40) + [success("203.0.113.99", 2000)]
    assert detect_success_after_failures(events, min_failures=3, window_seconds=900) == []


def test_failures_from_another_ip_do_not_count():
    events = failures("203.0.113.1", 0, 20, 40) + [success("198.51.100.10", 60)]
    assert detect_success_after_failures(events, min_failures=3, window_seconds=900) == []


def test_failures_after_the_login_do_not_count():
    events = [success("203.0.113.99", 0)] + failures("203.0.113.99", 10, 20, 30)
    assert detect_success_after_failures(events, min_failures=3, window_seconds=900) == []


# --- Root login -------------------------------------------------------------

def test_root_login_alert():
    alerts = detect_root_login([success("198.51.100.10", 0, "root")])
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["username"] == "root"


def test_non_root_login_is_not_alerted():
    assert detect_root_login([success("198.51.100.10", 0, "alice")]) == []


def test_failed_root_login_is_not_a_root_login_alert():
    assert detect_root_login(failures("198.51.100.10", 0)) == []


def test_root_logins_close_together_are_grouped():
    events = [success("198.51.100.10", s, "root") for s in (0, 600, 1200)]
    alerts = detect_root_login(events, window_seconds=3600)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 3


# --- run_detection and configuration ---------------------------------------

def test_disabled_rule_produces_no_alerts():
    config = {name: dict(value) if isinstance(value, dict) else value
              for name, value in DEFAULTS["detection"].items()}
    config["brute_force"]["enabled"] = False
    events = failures("203.0.113.1", 0, 1, 2, 3, 4)
    assert run_detection(events, config) == []


def test_no_events_no_alerts():
    assert run_detection([], DEFAULTS["detection"]) == []


def test_normal_activity_produces_no_alerts():
    events = [
        success("198.51.100.10", 0, "alice"),
        success("198.51.100.11", 60, "bob"),
        *failures("198.51.100.12", 120, username="carol"),
        success("198.51.100.12", 130, "carol"),
    ]
    assert run_detection(events, DEFAULTS["detection"]) == []


def test_sample_log_produces_expected_alerts(sample_log_path):
    events, _ = parse_file(sample_log_path)
    alerts = run_detection(events, DEFAULTS["detection"])
    summary = [(a["rule"], a["source_ip"], a["severity"], a["event_count"]) for a in alerts]
    assert summary == [
        ("brute_force", "203.0.113.45", "High", 10),
        ("invalid_user", "192.0.2.77", "Medium", 5),
        ("invalid_user", "198.51.100.77", "Low", 1),
        ("brute_force", "203.0.113.99", "High", 6),
        ("success_after_failures", "203.0.113.99", "Critical", 7),
        ("root_login", "198.51.100.10", "Medium", 1),
    ]


@pytest.mark.parametrize("quiet_ip", ["198.51.100.22", "198.51.100.50", "192.0.2.200"])
def test_sample_log_near_misses_are_not_alerted(sample_log_path, quiet_ip):
    # bob's typo, 4 failures (below threshold), 6 failures spread over an hour
    events, _ = parse_file(sample_log_path)
    alerts = run_detection(events, DEFAULTS["detection"])
    assert quiet_ip not in {a["source_ip"] for a in alerts}
