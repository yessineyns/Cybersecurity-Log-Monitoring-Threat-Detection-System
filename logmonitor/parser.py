r"""Turn raw authentication log lines into structured event dictionaries.

A log line has two parts:

    2026-12-01T09:00:01.000000+00:00 web-server-01 sshd[1300]: Failed password for root from ...
    \_____________ header: timestamp, host, process[pid] ____/ \___________ message ________/

1. ``parse_header`` splits the line into those parts and converts the
   timestamp to a UTC ``datetime``. If this fails, the line is *malformed*.
2. ``parse_message`` tries each known message pattern. If none matches, the
   line is well-formed but not interesting, and is *ignored*.
"""

import ipaddress
import re
from datetime import datetime, timedelta, timezone

# --- Header patterns --------------------------------------------------------

# Ubuntu 24.04 / journalctl -o short-iso-precise:
#   2026-12-01T09:00:01.000000+00:00 host sshd[1300]: message
ISO_HEADER = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# Classic syslog (older systems):
#   Dec  1 09:00:01 host sshd[1300]: message
CLASSIC_HEADER = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# rsyslog collapses identical consecutive lines into:
#   message repeated 3 times: [ Failed password for root from ... ]
REPEATED = re.compile(r"^message repeated (?P<count>\d+) times: \[\s*(?P<inner>.*?)\s*\]$")

# --- Message patterns -------------------------------------------------------

SSH_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?$"
)
SSH_MAX_AUTH = re.compile(
    r"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S*) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
PAM_AUTH_FAILURE = re.compile(r"^pam_unix\((?P<service>[^:]+):auth\): authentication failure;(?P<fields>.*)$")
PAM_SESSION = re.compile(
    r"^pam_unix\((?P<service>[^:]+):session\): session (?P<action>opened|closed) for user (?P<user>[^\s(]+)"
)
SUDO_COMMAND = re.compile(r"^(?P<user>\S+) : (?:TTY=\S+ ; )?PWD=\S.* ; USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$")
SUDO_FAILURE = re.compile(
    r"^(?P<user>\S+) : (?P<count>\d+) incorrect password attempts? ; .*?COMMAND=(?P<command>.+)$"
)
SU_SUCCESS = re.compile(r"^\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)$")
SU_FAILURE = re.compile(r"^FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)$")
USER_CREATED = re.compile(r"^new user: name=(?P<user>[^,]+),")
GROUP_ADDED = re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'$")
PKEXEC_COMMAND = re.compile(
    r"^(?P<user>\S+): Executing command \[USER=(?P<target>[^\]]+)\].*\[COMMAND=(?P<command>.+)\]$"
)
PASSWORD_CHANGED = re.compile(r"^pam_unix\((?P<service>[^:]+):chauthtok\): password changed for (?P<user>\S+)$")

# Session events from these PAM services are routine noise: cron runs jobs
# every minute, and sudo sessions duplicate the sudo_command event.
IGNORED_SESSION_SERVICES = {"cron", "systemd-user", "sudo"}


def parse_line(line, default_year=None, local_tz=None):
    """Parse one raw log line. Returns an event dict, or None."""
    header = parse_header(line, default_year, local_tz)
    if header is None:
        return None
    return parse_message(header)


def parse_lines(lines, default_year=None, local_tz=None):
    """Parse many lines. Returns (events, stats).

    stats counts how lines were handled: 'parsed', 'ignored' (well-formed but
    not authentication-related) and 'malformed' (could not be understood).
    Blank lines are skipped without being counted.
    """
    events = []
    stats = {"parsed": 0, "ignored": 0, "malformed": 0}
    for line in lines:
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        header = parse_header(line, default_year, local_tz)
        if header is None:
            stats["malformed"] += 1
            continue
        event = parse_message(header)
        if event is None:
            stats["ignored"] += 1
        else:
            stats["parsed"] += 1
            events.append(event)
    return events, stats


def parse_file(path, default_year=None, local_tz=None):
    """Parse a whole log file. Returns (events, stats)."""
    with open(path, encoding="utf-8", errors="replace") as log_file:
        return parse_lines(log_file, default_year, local_tz)


# --- Header -----------------------------------------------------------------

def parse_header(line, default_year=None, local_tz=None):
    """Split a line into timestamp/hostname/process/pid/message.

    Returns a dict, or None if the line is malformed.
    """
    line = line.rstrip("\r\n")
    match = ISO_HEADER.match(line)
    if match:
        timestamp = parse_iso_timestamp(match["timestamp"])
    else:
        match = CLASSIC_HEADER.match(line)
        if not match:
            return None
        timestamp = parse_classic_timestamp(match["timestamp"], default_year, local_tz)

    if timestamp is None:
        return None

    return {
        "timestamp": timestamp,
        "hostname": match["hostname"],
        "process": match["process"],
        "pid": int(match["pid"]) if match["pid"] else None,
        "message": match["message"].strip(),
        "raw": line,
    }


def parse_iso_timestamp(text):
    """'2026-12-01T09:00:01.123+00:00' -> aware UTC datetime (None if invalid)."""
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        return None
    if value.tzinfo is None:  # no offset given: assume UTC
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def parse_classic_timestamp(text, default_year=None, local_tz=None):
    """'Dec  1 09:00:01' -> aware UTC datetime (None if invalid).

    Classic syslog timestamps carry neither a year nor a time zone, so we
    assume the machine's local time zone and the current year. A date that
    would land more than a day in the future must be from last year
    (e.g. reading December logs in January).
    """
    text = " ".join(text.split())  # 'Dec  1' -> 'Dec 1'
    if local_tz is None:
        local_tz = datetime.now().astimezone().tzinfo
    now = datetime.now(local_tz)
    year = default_year or now.year
    try:
        value = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    value = value.replace(tzinfo=local_tz)
    if default_year is None and value > now + timedelta(days=1):
        value = value.replace(year=year - 1)
    return value.astimezone(timezone.utc)


# --- Message ----------------------------------------------------------------

def parse_message(header):
    """Recognise the message part of a parsed header. Returns an event or None."""
    message = header["message"]
    repeat_count = 1

    repeated = REPEATED.match(message)
    if repeated:
        repeat_count = int(repeated["count"])
        message = repeated["inner"]

    fields = recognise(message)
    if fields is None:
        return None

    event = {
        "timestamp": header["timestamp"],
        "hostname": header["hostname"],
        "process": header["process"],
        "pid": header["pid"],
        "event_type": None,
        "result": None,
        "username": None,
        "source_ip": None,
        "source_port": None,
        "auth_method": None,
        "details": None,
        "repeat_count": repeat_count,
        "raw": header["raw"],
    }
    event.update(fields)
    return event


def recognise(message):
    """Match a message against the known patterns.

    Returns a dict with the event-specific fields, or None if the message is
    not one we care about. Order matters only where patterns could overlap.
    """
    match = SSH_ACCEPTED.match(message)
    if match:
        return {
            "event_type": "ssh_login_success",
            "result": "success",
            "username": match["user"],
            "auth_method": match["method"],
            **ip_and_port(match),
        }

    match = SSH_FAILED.match(message)
    if match:
        return {
            "event_type": "ssh_login_failed",
            "result": "failure",
            "username": match["user"] or None,
            "auth_method": match["method"],
            "details": "invalid user" if match["invalid"] else None,
            **ip_and_port(match),
        }

    match = SSH_INVALID_USER.match(message)
    if match:
        return {
            "event_type": "ssh_invalid_user",
            "result": "failure",
            "username": match["user"].strip() or None,
            **ip_and_port(match),
        }

    match = SSH_MAX_AUTH.match(message)
    if match:
        return {
            "event_type": "ssh_max_auth_exceeded",
            "result": "failure",
            "username": match["user"] or None,
            **ip_and_port(match),
        }

    match = PAM_AUTH_FAILURE.match(message)
    if match:
        service = match["service"]
        # sshd always logs a matching "Failed password" line; skip the
        # duplicate so SSH failures are not counted twice.
        if service == "sshd":
            return None
        pam_fields = parse_key_values(match["fields"])
        return {
            "event_type": "auth_failure",
            "result": "failure",
            "username": pam_fields.get("user") or None,
            "source_ip": valid_ip(pam_fields.get("rhost")),
            "details": f"service={service}",
        }

    match = PAM_SESSION.match(message)
    if match:
        service = match["service"]
        if service in IGNORED_SESSION_SERVICES:
            return None
        return {
            "event_type": f"session_{match['action']}",
            "result": "info",
            "username": match["user"],
            "details": f"service={service}",
        }

    match = SUDO_FAILURE.match(message)
    if match:
        return {
            "event_type": "sudo_auth_failure",
            "result": "failure",
            "username": match["user"],
            "details": f"{match['count']} incorrect attempts; command={match['command']}",
        }

    match = SUDO_COMMAND.match(message)
    if match:
        return {
            "event_type": "sudo_command",
            "result": "info",
            "username": match["user"],
            "details": f"as={match['target']}; command={match['command']}",
        }

    match = SU_FAILURE.match(message)
    if match:
        return {
            "event_type": "su_failure",
            "result": "failure",
            "username": match["user"],
            "details": f"target={match['target']}; tty={match['tty']}",
        }

    match = SU_SUCCESS.match(message)
    if match:
        return {
            "event_type": "su_success",
            "result": "success",
            "username": match["user"],
            "details": f"target={match['target']}; tty={match['tty']}",
        }

    match = USER_CREATED.match(message)
    if match:
        return {
            "event_type": "user_created",
            "result": "info",
            "username": match["user"],
            "details": message.removeprefix("new user: "),
        }

    match = GROUP_ADDED.match(message)
    if match:
        # e.g. a user added to 'sudo' or 'adm' gains admin or log access
        return {
            "event_type": "user_added_to_group",
            "result": "info",
            "username": match["user"],
            "details": f"group={match['group']}",
        }

    match = PKEXEC_COMMAND.match(message)
    if match:
        return {
            "event_type": "pkexec_command",
            "result": "info",
            "username": match["user"],
            "details": f"as={match['target']}; command={match['command']}",
        }

    match = PASSWORD_CHANGED.match(message)
    if match:
        return {
            "event_type": "password_changed",
            "result": "info",
            "username": match["user"],
            "details": f"service={match['service']}",
        }

    return None


# --- Small helpers ----------------------------------------------------------

def ip_and_port(match):
    """Extract a validated source IP and port from a regex match."""
    port = match["port"]
    return {
        "source_ip": valid_ip(match["ip"]),
        "source_port": int(port) if port else None,
    }


def valid_ip(text):
    """Return the IP address as a string if valid (IPv4 or IPv6), else None.

    sshd may log a hostname instead of an IP when UseDNS is enabled; we only
    store real IP addresses so grouping by IP stays reliable.
    """
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse_key_values(text):
    """'logname= uid=0 rhost=1.2.3.4  user=root' -> {'logname': '', 'uid': '0', ...}"""
    result = {}
    for part in text.split():
        key, sep, value = part.partition("=")
        if sep:
            result[key] = value
    return result
