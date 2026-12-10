from datetime import datetime, timedelta, timezone

import pytest

from logmonitor.parser import (
    parse_classic_timestamp,
    parse_file,
    parse_line,
    parse_lines,
)

UTC = timezone.utc
PREFIX = "2026-12-01T09:00:01.000000+00:00 web-server-01 sshd[1300]: "


def ssh(message):
    """Build an ISO-format sshd line around a message."""
    return PREFIX + message


# --- Header and timestamps --------------------------------------------------

def test_iso_header_fields():
    event = parse_line(ssh("Failed password for root from 203.0.113.45 port 40001 ssh2"))
    assert event["timestamp"] == datetime(2026, 12, 1, 9, 0, 1, tzinfo=UTC)
    assert event["hostname"] == "web-server-01"
    assert event["process"] == "sshd"
    assert event["pid"] == 1300


def test_iso_timestamp_with_offset_is_converted_to_utc():
    line = "2026-12-01T10:00:01+01:00 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2"
    assert parse_line(line)["timestamp"] == datetime(2026, 12, 1, 9, 0, 1, tzinfo=UTC)


def test_classic_header_uses_given_year_and_timezone():
    line = "Dec  1 08:30:00 legacy-host sshd[3200]: Failed password for root from 203.0.113.7 port 53001 ssh2"
    event = parse_line(line, default_year=2026, local_tz=UTC)
    assert event["timestamp"] == datetime(2026, 12, 1, 8, 30, 0, tzinfo=UTC)
    assert event["hostname"] == "legacy-host"
    assert event["event_type"] == "ssh_login_failed"


def test_classic_timestamp_converts_local_time_to_utc():
    cet = timezone(timedelta(hours=1))
    value = parse_classic_timestamp("Dec  1 10:00:00", default_year=2026, local_tz=cet)
    assert value == datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)


def test_classic_timestamp_in_future_belongs_to_previous_year():
    tomorrow_plus = datetime.now(UTC) + timedelta(days=3)
    text = tomorrow_plus.strftime("%b %d %H:%M:%S")
    value = parse_classic_timestamp(text, local_tz=UTC)
    assert value.year == tomorrow_plus.year - 1


def test_process_without_pid():
    line = "2026-12-01T08:05:00+00:00 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
    event = parse_line(line)
    assert event["process"] == "sudo"
    assert event["pid"] is None


# --- SSH events -------------------------------------------------------------

def test_successful_password_login():
    event = parse_line(ssh("Accepted password for bob from 198.51.100.22 port 51000 ssh2"))
    assert event["event_type"] == "ssh_login_success"
    assert event["result"] == "success"
    assert event["username"] == "bob"
    assert event["source_ip"] == "198.51.100.22"
    assert event["source_port"] == 51000
    assert event["auth_method"] == "password"


def test_successful_publickey_login_with_key_fingerprint():
    event = parse_line(ssh("Accepted publickey for alice from 198.51.100.10 port 50122 ssh2: ED25519 SHA256:abc"))
    assert event["event_type"] == "ssh_login_success"
    assert event["auth_method"] == "publickey"


def test_failed_password():
    event = parse_line(ssh("Failed password for root from 203.0.113.45 port 40001 ssh2"))
    assert event["event_type"] == "ssh_login_failed"
    assert event["result"] == "failure"
    assert event["username"] == "root"
    assert event["source_ip"] == "203.0.113.45"
    assert event["details"] is None


def test_failed_password_for_invalid_user():
    event = parse_line(ssh("Failed password for invalid user admin from 192.0.2.77 port 41234 ssh2"))
    assert event["event_type"] == "ssh_login_failed"
    assert event["username"] == "admin"
    assert event["details"] == "invalid user"


def test_failed_keyboard_interactive():
    event = parse_line(ssh("Failed keyboard-interactive/pam for root from 192.0.2.5 port 22 ssh2"))
    assert event["event_type"] == "ssh_login_failed"
    assert event["auth_method"] == "keyboard-interactive/pam"


def test_invalid_user():
    event = parse_line(ssh("Invalid user oracle from 192.0.2.77 port 41250"))
    assert event["event_type"] == "ssh_invalid_user"
    assert event["result"] == "failure"
    assert event["username"] == "oracle"
    assert event["source_ip"] == "192.0.2.77"


def test_invalid_user_with_empty_username():
    event = parse_line(ssh("Invalid user  from 192.0.2.77 port 41250"))
    assert event["event_type"] == "ssh_invalid_user"
    assert event["username"] is None


def test_max_auth_attempts_exceeded():
    event = parse_line(ssh("error: maximum authentication attempts exceeded for root from 203.0.113.45 port 40001 ssh2 [preauth]"))
    assert event["event_type"] == "ssh_max_auth_exceeded"
    assert event["username"] == "root"


def test_ipv6_source_address():
    event = parse_line(ssh("Accepted publickey for alice from 2001:db8::25 port 50500 ssh2"))
    assert event["source_ip"] == "2001:db8::25"


def test_hostname_instead_of_ip_is_not_stored_as_ip():
    event = parse_line(ssh("Failed password for root from attacker.example port 22 ssh2"))
    assert event["event_type"] == "ssh_login_failed"
    assert event["source_ip"] is None


def test_repeated_message_sets_repeat_count():
    event = parse_line(ssh("message repeated 3 times: [ Failed password for root from 203.0.113.45 port 40002 ssh2]"))
    assert event["event_type"] == "ssh_login_failed"
    assert event["repeat_count"] == 3
    assert event["source_ip"] == "203.0.113.45"


def test_raw_line_is_kept():
    line = ssh("Failed password for root from 203.0.113.45 port 40001 ssh2")
    assert parse_line(line + "\n")["raw"] == line


# --- Other authentication events -------------------------------------------

def test_pam_failure_for_sshd_is_ignored_to_avoid_double_counting():
    line = ssh("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.45  user=root")
    assert parse_line(line) is None


def test_pam_failure_for_local_service():
    line = "2026-12-01T15:40:00+00:00 host gdm-password][1970]: pam_unix(gdm-password:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=alice"
    event = parse_line(line)
    assert event["event_type"] == "auth_failure"
    assert event["username"] == "alice"
    assert event["source_ip"] is None
    assert event["details"] == "service=gdm-password"


def test_sudo_command():
    line = "2026-12-01T08:05:00+00:00 host sudo[1150]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"
    event = parse_line(line)
    assert event["event_type"] == "sudo_command"
    assert event["result"] == "info"
    assert event["username"] == "alice"
    assert event["details"] == "as=root; command=/usr/bin/apt update"


def test_sudo_incorrect_password_attempts():
    line = "2026-12-01T12:03:20+00:00 host sudo[1650]:   deploy : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"
    event = parse_line(line)
    assert event["event_type"] == "sudo_auth_failure"
    assert event["result"] == "failure"
    assert event["username"] == "deploy"


def test_su_success_and_failure():
    ok = parse_line("2026-12-01T15:30:00+00:00 host su[1950]: (to root) alice on pts/0")
    bad = parse_line("2026-12-01T15:35:02+00:00 host su[1960]: FAILED SU (to root) bob on pts/2")
    assert (ok["event_type"], ok["result"], ok["username"]) == ("su_success", "success", "alice")
    assert (bad["event_type"], bad["result"], bad["username"]) == ("su_failure", "failure", "bob")


def test_ssh_session_opened_and_closed():
    opened = parse_line(ssh("pam_unix(sshd:session): session opened for user alice(uid=1001) by alice(uid=0)"))
    closed = parse_line(ssh("pam_unix(sshd:session): session closed for user alice"))
    assert opened["event_type"] == "session_opened"
    assert opened["username"] == "alice"
    assert closed["event_type"] == "session_closed"


def test_cron_session_is_ignored():
    line = "2026-12-01T08:00:01+00:00 host CRON[1001]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"
    assert parse_line(line) is None


def test_user_created_and_password_changed():
    created = parse_line("2026-12-01T16:00:00+00:00 host useradd[2001]: new user: name=backup, UID=1004, GID=1004, home=/home/backup, shell=/bin/bash, from=/dev/pts/0")
    changed = parse_line("2026-12-01T16:01:00+00:00 host passwd[2010]: pam_unix(passwd:chauthtok): password changed for backup")
    assert (created["event_type"], created["username"]) == ("user_created", "backup")
    assert (changed["event_type"], changed["username"]) == ("password_changed", "backup")


def test_user_added_to_group():
    event = parse_line("2026-12-01T16:02:00+00:00 host usermod[2020]: add 'backup' to group 'sudo'")
    assert (event["event_type"], event["username"], event["details"]) == ("user_added_to_group", "backup", "group=sudo")


def test_shadow_group_line_is_also_recognised():
    event = parse_line("2026-12-01T16:02:00+00:00 host usermod[2020]: add 'backup' to shadow group 'sudo'")
    assert event["event_type"] == "user_added_to_group"


def test_pkexec_command():
    line = ("2026-12-01T16:03:00+00:00 host pkexec[2030]: alice: Executing command [USER=root] "
            "[TTY=unknown] [CWD=/home/alice] [COMMAND=/usr/lib/update-notifier/package-system-locked]")
    event = parse_line(line)
    assert event["event_type"] == "pkexec_command"
    assert event["username"] == "alice"
    assert event["details"] == "as=root; command=/usr/lib/update-notifier/package-system-locked"


# --- Malformed and irrelevant input ----------------------------------------

@pytest.mark.parametrize("line", [
    "this is not a valid log line",
    "2026-12-01T25:99:00+00:00 web-server-01 sshd[2200]: Failed password for root from 203.0.113.1 port 1 ssh2",
    "2026-12-01T16:40:00.000000+00:00 web-server-01",
    "Foo 99 99:99:99 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",
    "",
])
def test_malformed_lines_return_none(line):
    assert parse_line(line) is None


def test_unrelated_message_returns_none():
    assert parse_line(ssh("Connection closed by authenticating user root 203.0.113.45 port 40004 [preauth]")) is None


def test_parse_lines_counts_malformed_and_ignored_and_skips_blank_lines():
    lines = [
        ssh("Failed password for root from 203.0.113.45 port 40001 ssh2"),
        ssh("Server listening on 0.0.0.0 port 22."),
        "garbage",
        "",
        "   ",
    ]
    events, stats = parse_lines(lines)
    assert len(events) == 1
    assert stats == {"parsed": 1, "ignored": 1, "malformed": 1}


# --- Whole sample files -----------------------------------------------------

def test_sample_log_file(sample_log_path):
    events, stats = parse_file(sample_log_path)
    assert stats == {"parsed": 56, "ignored": 10, "malformed": 3}

    by_type = {}
    for event in events:
        by_type[event["event_type"]] = by_type.get(event["event_type"], 0) + 1
    assert by_type["ssh_login_success"] == 5
    assert by_type["ssh_login_failed"] == 28
    assert by_type["ssh_invalid_user"] == 6


def test_successful_logins_are_never_failures(sample_log_path):
    events, _ = parse_file(sample_log_path)
    for event in events:
        if event["event_type"] == "ssh_login_success":
            assert event["result"] == "success"


def test_classic_format_file(classic_log_path):
    events, stats = parse_file(classic_log_path, default_year=2026, local_tz=UTC)
    assert stats == {"parsed": 9, "ignored": 0, "malformed": 0}
    assert events[0]["timestamp"] == datetime(2026, 12, 1, 8, 2, 10, tzinfo=UTC)
