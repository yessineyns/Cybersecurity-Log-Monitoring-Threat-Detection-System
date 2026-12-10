import os
import subprocess

import pytest

from logmonitor import database
from logmonitor.collector import (
    CollectorError,
    check_log_access,
    read_journal,
    read_new_lines,
)
from logmonitor.config import DEFAULTS
from logmonitor.pipeline import poll_once

LINE = "2026-12-01T09:00:{:02d}+00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"


def append(path, text):
    with open(path, "a") as log_file:
        log_file.write(text)


# --- File reading -------------------------------------------------------------

def test_reads_from_start_then_only_new_lines(tmp_path):
    log = tmp_path / "auth.log"
    append(log, LINE.format(1) + LINE.format(2))
    lines, position, inode = read_new_lines(log)
    assert len(lines) == 2

    lines, position2, _ = read_new_lines(log, position, inode)
    assert lines == [] and position2 == position

    append(log, LINE.format(3))
    lines, _, _ = read_new_lines(log, position, inode)
    assert lines == [LINE.format(3).rstrip("\n")]


def test_incomplete_last_line_is_read_later(tmp_path):
    log = tmp_path / "auth.log"
    full = LINE.format(1)
    append(log, full + full[:20])  # second line still being written
    lines, position, inode = read_new_lines(log)
    assert len(lines) == 1
    append(log, full[20:])
    lines, _, _ = read_new_lines(log, position, inode)
    assert lines == [full.rstrip("\n")]


def test_truncated_file_is_read_from_start(tmp_path):
    log = tmp_path / "auth.log"
    append(log, LINE.format(1) * 5)
    _, position, inode = read_new_lines(log)
    log.write_text(LINE.format(9))  # copytruncate-style rotation, same inode
    lines, _, _ = read_new_lines(log, position, inode)
    assert lines == [LINE.format(9).rstrip("\n")]


def test_rotation_finishes_old_file_then_reads_new_one(tmp_path):
    log = tmp_path / "auth.log"
    append(log, LINE.format(1))
    _, position, inode = read_new_lines(log)

    append(log, LINE.format(2))            # written just before rotation
    log.rename(tmp_path / "auth.log.1")    # logrotate renames the file...
    append(log, LINE.format(3))            # ...and rsyslog creates a new one

    lines, new_position, new_inode = read_new_lines(log, position, inode)
    assert lines == [LINE.format(2).rstrip("\n"), LINE.format(3).rstrip("\n")]
    assert new_inode != inode
    assert new_position == len(LINE.format(3))


def test_missing_file_raises_collector_error(tmp_path):
    with pytest.raises(CollectorError, match="does not exist"):
        read_new_lines(tmp_path / "missing.log")


def test_invalid_utf8_does_not_crash(tmp_path):
    log = tmp_path / "auth.log"
    log.write_bytes(b"2026-12-01T09:00:00+00:00 host sshd[1]: Invalid user \xff\xfe from 192.0.2.1 port 22\n")
    lines, _, _ = read_new_lines(log)
    assert len(lines) == 1


# --- Access checks -------------------------------------------------------------

def test_check_readable_file(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("x\n")
    ok, message = check_log_access(log)
    assert ok and "readable" in message


def test_check_missing_file_suggests_journal(tmp_path):
    ok, message = check_log_access(tmp_path / "auth.log")
    assert not ok
    assert "journal" in message


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_check_unreadable_file_explains_safe_fix(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("x\n")
    log.chmod(0o000)
    try:
        ok, message = check_log_access(log)
    finally:
        log.chmod(0o600)
    assert not ok
    assert "Do NOT run this application as root" in message
    assert "usermod -aG" in message


# --- Journal --------------------------------------------------------------------

JOURNAL_OUTPUT = (
    "2026-12-10T01:00:00.000001+01:00 host sshd[1]: Accepted publickey for alice from 192.0.2.10 port 5000 ssh2\n"
    "-- Boot 1234 --\n"
    "2026-12-10T01:00:05.000001+01:00 host sudo[2]:    alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id\n"
    "-- cursor: s=abc;i=2\n"
)


def fake_run(stdout="", returncode=0, stderr="", calls=None):
    def run(command, **kwargs):
        if calls is not None:
            calls.append(command)
        return subprocess.CompletedProcess(command, returncode, stdout, stderr)
    return run


def test_read_journal_first_run_uses_time_window():
    calls = []
    lines, cursor = read_journal(None, since_hours=12, run=fake_run(JOURNAL_OUTPUT, calls=calls))
    assert len(lines) == 2
    assert cursor == "s=abc;i=2"
    assert "--since" in calls[0] and "-12h" in calls[0]
    assert "SYSLOG_FACILITY=4" in calls[0] and "SYSLOG_FACILITY=10" in calls[0]


def test_read_journal_continues_after_cursor():
    calls = []
    read_journal("s=abc;i=2", run=fake_run("", calls=calls))
    assert calls[0][-2:] == ["--after-cursor", "s=abc;i=2"]


def test_read_journal_no_new_entries_keeps_cursor():
    lines, cursor = read_journal("s=abc;i=2", run=fake_run(""))
    assert lines == [] and cursor == "s=abc;i=2"


def test_invalid_cursor_falls_back_to_time_window():
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if "--after-cursor" in command:
            return subprocess.CompletedProcess(command, 1, "", "Failed to seek to cursor")
        return subprocess.CompletedProcess(command, 0, JOURNAL_OUTPUT, "")

    lines, cursor = read_journal("stale", run=run)
    assert len(lines) == 2 and cursor == "s=abc;i=2"
    assert len(calls) == 2


def test_journal_failure_raises_collector_error():
    with pytest.raises(CollectorError, match="journalctl failed"):
        read_journal(None, run=fake_run(returncode=1, stderr="No journal files"))


def test_missing_journalctl_raises_collector_error():
    def run(command, **kwargs):
        raise FileNotFoundError
    with pytest.raises(CollectorError, match="not installed"):
        read_journal(None, run=run)


# --- poll_once (watcher step) ------------------------------------------------------

@pytest.fixture
def file_config(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    return {
        "log_source": {"type": "file", "path": str(log), "poll_interval_seconds": 1,
                       "journal_initial_hours": 24},
        "detection": DEFAULTS["detection"],
    }


def test_poll_once_detects_attack_written_over_several_polls(file_config):
    conn = database.connect(":memory:")
    log = file_config["log_source"]["path"]

    append(log, LINE.format(1) + LINE.format(2) + LINE.format(3))
    assert poll_once(conn, file_config)["new_events"] == 3
    assert database.get_stats(conn)["total_alerts"] == 0

    assert poll_once(conn, file_config) is None  # nothing new

    append(log, LINE.format(4) + LINE.format(5))
    summary = poll_once(conn, file_config)
    assert summary["alerts_created"] == 1

    append(log, LINE.format(6))
    summary = poll_once(conn, file_config)
    assert summary["alerts_created"] == 0 and summary["alerts_updated"] == 1
    _, alerts = database.query_alerts(conn)
    assert len(alerts) == 1 and alerts[0]["event_count"] == 6


def test_poll_once_from_end_skips_history(file_config):
    conn = database.connect(":memory:")
    log = file_config["log_source"]["path"]
    append(log, LINE.format(1) * 3)
    assert poll_once(conn, file_config, from_end=True) is None
    append(log, LINE.format(2))
    assert poll_once(conn, file_config, from_end=True)["new_events"] == 1


def test_poll_once_position_survives_restart(file_config, tmp_path):
    db_path = tmp_path / "watch.db"
    log = file_config["log_source"]["path"]
    append(log, LINE.format(1))
    conn = database.connect(db_path)
    poll_once(conn, file_config)
    conn.close()

    append(log, LINE.format(2))
    conn = database.connect(db_path)  # "restart"
    assert poll_once(conn, file_config)["new_events"] == 1


def test_poll_once_journal(file_config, monkeypatch):
    conn = database.connect(":memory:")
    file_config["log_source"]["type"] = "journal"
    monkeypatch.setattr("logmonitor.collector.subprocess.run", fake_run(JOURNAL_OUTPUT))
    summary = poll_once(conn, file_config)
    assert summary["new_events"] == 2
    assert database.get_log_state(conn, "journal")[0] == "s=abc;i=2"
