"""Glue between the stages: parse lines -> store events -> detect -> store alerts."""

from datetime import timedelta

from . import database
from .detection import rule_windows, run_detection
from .parser import parse_lines


def ingest_lines(conn, lines, config, default_year=None):
    """Parse raw lines, store new events, and run detection.

    Returns a summary dict with parsing stats, new event count and
    created/updated alert counts.
    """
    events, stats = parse_lines(lines, default_year=default_year)
    new_events = database.insert_events(conn, events)

    alert_counts = {"created": 0, "updated": 0}
    if new_events:
        earliest = min(event["timestamp"] for event in events)
        alert_counts = detect_and_store(conn, config["detection"], since=earliest)

    return {
        **stats,
        "new_events": new_events,
        "duplicate_events": len(events) - new_events,
        "alerts_created": alert_counts["created"],
        "alerts_updated": alert_counts["updated"],
    }


def ingest_file(conn, path, config, default_year=None):
    with open(path, encoding="utf-8", errors="replace") as log_file:
        return ingest_lines(conn, log_file, config, default_year)


def detect_and_store(conn, detection_config, since):
    """Run detection on stored events from `since` (minus the longest rule
    window, so attacks that started just before are seen in full)."""
    windows = rule_windows(detection_config)
    longest_window = timedelta(seconds=max(windows.values(), default=0))
    events = database.get_events_since(conn, since - longest_window)
    alerts = run_detection(events, detection_config)
    return database.save_alerts(conn, alerts, windows)
