"""Read new authentication log lines from a file or from the systemd journal.

File mode remembers a byte offset and the file's inode number between polls:

* the offset says where we stopped reading, so each poll only reads new data;
* the inode identifies the file itself. When logrotate renames auth.log to
  auth.log.1 and creates a fresh auth.log, the inode changes. We then finish
  reading the old file (now auth.log.1) and start the new one at offset 0,
  so no lines are lost across a rotation.

Journal mode uses journald's cursor (an opaque bookmark string) the same way.

Nothing here needs root. On Ubuntu, members of the `adm` group can read
/var/log/auth.log and the system journal.
"""

import getpass
import grp
import os
import subprocess
from pathlib import Path

MAX_READ_BYTES = 5 * 1024 * 1024  # read at most 5 MB per poll

# journald facilities that rsyslog writes to auth.log: 4 = auth, 10 = authpriv
JOURNAL_COMMAND = [
    "journalctl", "--no-pager", "--quiet", "-o", "short-iso-precise", "--show-cursor",
    "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10",
]


class CollectorError(Exception):
    """A problem reading the log source, with a message for the user."""


# --- Access checks ----------------------------------------------------------

def check_log_access(path):
    """Return (ok, message) describing whether `path` can be read."""
    path = Path(path)
    user = getpass.getuser()
    if not path.exists():
        return False, (
            f"{path} does not exist.\n"
            "  Some systems log only to the systemd journal (no rsyslog).\n"
            "  Option 1: set  type = \"journal\"  under [log_source] in config.toml.\n"
            "  Option 2: install rsyslog:  sudo apt install rsyslog"
        )
    if not path.is_file():
        return False, f"{path} is not a regular file."
    try:
        with open(path, "rb") as log_file:
            log_file.read(1)
    except PermissionError:
        return False, permission_help(path, user)
    return True, f"{path} is readable by {user}."


def permission_help(path, user):
    try:
        owner_group = grp.getgrgid(os.stat(path).st_gid).gr_name
    except (KeyError, OSError):
        owner_group = "adm"
    return (
        f"Permission denied: {user} cannot read {path}.\n"
        f"  Do NOT run this application as root. Instead give your user read access:\n"
        f"  Recommended: join the '{owner_group}' group, which is allowed to read system logs:\n"
        f"      sudo usermod -aG {owner_group} {user}\n"
        f"    then log out and back in (or run: newgrp {owner_group}).\n"
        f"  Alternative: a file ACL (lost when logrotate creates a new file):\n"
        f"      sudo setfacl -m u:{user}:r {path}"
    )


def check_journal_access():
    """Return (ok, message) describing whether the journal can be read."""
    try:
        result = subprocess.run(
            ["journalctl", "--no-pager", "-n", "1", "SYSLOG_FACILITY=10"],
            capture_output=True, text=True, timeout=15,
        )
    except FileNotFoundError:
        return False, "journalctl is not installed (systemd is not available)."
    except subprocess.TimeoutExpired:
        return False, "journalctl did not answer within 15 seconds."
    if result.returncode != 0:
        return False, f"journalctl failed: {result.stderr.strip()}"
    if not result.stdout.strip() or "No journal files" in result.stderr:
        return False, ("The journal returned no auth entries. Your user may not be allowed to read "
                       "the system journal; members of 'adm' or 'systemd-journal' can.")
    return True, "The systemd journal is readable."


# --- File source ------------------------------------------------------------

def read_new_lines(path, position=0, inode=None, max_bytes=MAX_READ_BYTES):
    """Read complete lines added to `path` since the last poll.

    Returns (lines, new_position, inode). Pass the returned position and
    inode back in on the next call. A final line without a newline is not
    returned yet (rsyslog may still be writing it); it is read next time.
    """
    path = Path(path)
    try:
        current_inode = path.stat().st_ino
    except FileNotFoundError:
        # during rotation the file can briefly not exist; try again later
        raise CollectorError(f"{path} does not exist (log rotation in progress?)")

    lines = []
    if inode is not None and inode != current_inode:
        # rotated: finish reading the old file, now named <path>.1
        rotated = Path(f"{path}.1")
        if rotated.exists() and rotated.stat().st_ino == inode:
            old_lines, _ = read_from(rotated, position, max_bytes)
            lines += old_lines
        position = 0
    elif path.stat().st_size < position:
        position = 0  # truncated (e.g. copytruncate rotation)

    new_lines, position = read_from(path, position, max_bytes)
    return lines + new_lines, position, current_inode


def read_from(path, position, max_bytes):
    """Read complete lines from byte `position`. Returns (lines, new_position)."""
    try:
        with open(path, "rb") as log_file:
            log_file.seek(position)
            data = log_file.read(max_bytes)
    except PermissionError:
        raise CollectorError(permission_help(path, getpass.getuser()))

    last_newline = data.rfind(b"\n")
    if last_newline == -1:
        return [], position  # no complete line yet
    complete = data[:last_newline + 1]
    text = complete.decode("utf-8", errors="replace")
    return text.splitlines(), position + len(complete)


def end_position(path):
    """Current size of the file: start here to skip existing history."""
    stat = Path(path).stat()
    return stat.st_size, stat.st_ino


# --- Journal source ---------------------------------------------------------

def read_journal(cursor=None, since_hours=24, run=None):
    """Read auth entries from the journal after `cursor`.

    The first time (no cursor) it reads the last `since_hours` hours.
    Returns (lines, new_cursor). `run` can be replaced in tests.
    """
    run = run or subprocess.run
    command = list(JOURNAL_COMMAND)
    if cursor:
        command += ["--after-cursor", cursor]
    else:
        command += ["--since", f"-{since_hours}h"]

    try:
        result = run(command, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        raise CollectorError("journalctl is not installed (systemd is not available).")
    except subprocess.TimeoutExpired:
        raise CollectorError("journalctl did not answer within 60 seconds.")

    if result.returncode != 0:
        if cursor:
            # the bookmark is no longer valid (journal vacuumed or rotated):
            # start again from the time window instead of failing forever
            return read_journal(None, since_hours, run)
        raise CollectorError(f"journalctl failed: {result.stderr.strip()}")

    lines, new_cursor = [], cursor
    for line in result.stdout.splitlines():
        if line.startswith("-- cursor: "):
            new_cursor = line.removeprefix("-- cursor: ").strip()
        elif line.startswith("-- "):
            continue  # "-- No entries --", "-- Boot ... --"
        else:
            lines.append(line)
    return lines, new_cursor
