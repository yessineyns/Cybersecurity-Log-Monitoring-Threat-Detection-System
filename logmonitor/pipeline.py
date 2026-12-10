"""Glue between the stages: parse lines -> store events -> detect -> store alerts."""

from datetime import timedelta

from . import collector, database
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


def poll_once(conn, config, from_end=False):
    """Read whatever is new in the configured log source and ingest it.

    The read position is saved in the database, so stopping and restarting
    the watcher continues where it left off. With `from_end`, the first run
    skips the existing history and only follows new lines.
    Returns the ingest summary (or None when nothing was new).
    """
    source = config["log_source"]
    if source["type"] == "journal":
        cursor, _ = database.get_log_state(conn, "journal")
        lines, new_cursor = collector.read_journal(cursor, source["journal_initial_hours"])
        summary = ingest_lines(conn, lines, config) if lines else None
        if new_cursor and new_cursor != cursor:
            database.set_log_state(conn, "journal", new_cursor)
        return summary

    path = source["path"]
    position, inode = database.get_log_state(conn, path)
    if position is None and from_end:
        position, inode = collector.end_position(path)
    lines, new_position, new_inode = collector.read_new_lines(path, int(position or 0), inode)
    summary = ingest_lines(conn, lines, config) if lines else None
    database.set_log_state(conn, path, new_position, new_inode)
    return summary


def detect_and_store(conn, detection_config, since):
    """Run detection on stored events from `since` (minus the longest rule
    window, so attacks that started just before are seen in full)."""
    windows = rule_windows(detection_config)
    longest_window = timedelta(seconds=max(windows.values(), default=0))
    events = database.get_events_since(conn, since - longest_window)
    alerts = run_detection(events, detection_config)
    return database.save_alerts(conn, alerts, windows)
