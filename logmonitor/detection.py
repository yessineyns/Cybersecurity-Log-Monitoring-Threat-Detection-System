"""Rule-based threat detection.

Each rule is a function that takes a list of parsed events and returns a
list of alert dicts. Every rule follows the same recipe:

1. keep only the event types the rule cares about,
2. group them by source IP and sort them by time,
3. apply a time window to decide whether the activity is suspicious.

An alert describes an *incident* (a period of related activity from one IP),
not a single log line, so a 50-attempt brute-force attack produces one alert
with event_count=50 instead of 50 alerts.

Alert format:
    {"rule", "severity", "source_ip", "username", "description",
     "first_seen", "last_seen", "event_count"}
"""

from collections import Counter
from datetime import timedelta

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Event types that count as a failed SSH password guess. "Invalid user" and
# "maximum authentication attempts exceeded" lines are deliberately excluded:
# they accompany failed-password lines and would double-count attempts.
SSH_FAILURE_TYPES = {"ssh_login_failed"}


def run_detection(events, detection_config):
    """Run every enabled rule. Returns alerts sorted by first_seen."""
    alerts = []

    rule = detection_config["brute_force"]
    if rule["enabled"]:
        alerts += detect_brute_force(
            events,
            threshold=rule["threshold"],
            window_seconds=rule["window_seconds"],
            severity=rule["severity"],
        )

    rule = detection_config["invalid_user"]
    if rule["enabled"]:
        alerts += detect_invalid_users(
            events,
            window_seconds=rule["window_seconds"],
            severity=rule["severity"],
            enumeration_threshold=rule["enumeration_threshold"],
            enumeration_severity=rule["enumeration_severity"],
        )

    rule = detection_config["success_after_failures"]
    if rule["enabled"]:
        alerts += detect_success_after_failures(
            events,
            min_failures=rule["min_failures"],
            window_seconds=rule["window_seconds"],
            severity=rule["severity"],
        )

    rule = detection_config["root_login"]
    if rule["enabled"]:
        alerts += detect_root_login(
            events,
            window_seconds=rule["window_seconds"],
            severity=rule["severity"],
        )

    alerts.sort(key=lambda alert: (alert["first_seen"], alert["rule"]))
    return alerts


def rule_windows(detection_config):
    """Map each rule name to its window in seconds (used to merge alerts)."""
    return {
        name: settings["window_seconds"]
        for name, settings in detection_config.items()
        if isinstance(settings, dict) and "window_seconds" in settings
    }


# --- Rules ------------------------------------------------------------------

def detect_brute_force(events, threshold=5, window_seconds=300, severity="High"):
    """Many failed SSH passwords from one IP in a short time.

    Sliding window: for each attempt, move the window's start forward until
    the window spans at most ``window_seconds``. When the window holds
    ``threshold`` attempts or more, an incident starts. Later attempts that
    arrive within ``window_seconds`` of the incident's last attempt are
    added to the same incident instead of creating a new alert.
    """
    window = timedelta(seconds=window_seconds)
    incidents = []  # each incident is the list of attempts that belong to it

    for ip_events in group_by_ip(events, SSH_FAILURE_TYPES).values():
        attempts = expand_repeats(ip_events)
        incident = None
        start = 0
        for end, attempt in enumerate(attempts):
            now = attempt["timestamp"]
            while now - attempts[start]["timestamp"] > window:
                start += 1

            if incident and now - incident[-1]["timestamp"] <= window:
                incident.append(attempt)          # same attack, still going
            elif end - start + 1 >= threshold:
                incident = attempts[start:end + 1]  # new attack detected
                incidents.append(incident)
            # otherwise: not enough attempts in the window yet

    return [brute_force_alert(attempts, severity) for attempts in incidents]


def brute_force_alert(attempts, severity):
    first, last = attempts[0], attempts[-1]
    users = Counter(a["username"] for a in attempts if a["username"])
    top_user = users.most_common(1)[0][0] if users else None
    seconds = int((last["timestamp"] - first["timestamp"]).total_seconds())
    return make_alert(
        rule="brute_force",
        severity=severity,
        source_ip=first["source_ip"],
        username=top_user,
        description=(
            f"{len(attempts)} failed SSH login attempts from {first['source_ip']} "
            f"within {format_duration(seconds)} (targeted users: {', '.join(users) or 'unknown'})."
        ),
        first_seen=first["timestamp"],
        last_seen=last["timestamp"],
        event_count=len(attempts),
    )


def detect_invalid_users(
    events,
    window_seconds=600,
    severity="Low",
    enumeration_threshold=3,
    enumeration_severity="Medium",
):
    """Login attempts for usernames that do not exist.

    Attempts from one IP are grouped while the gap between them is at most
    ``window_seconds``. One distinct username is suspicious (Low); many
    distinct usernames from the same IP looks like user enumeration
    (Medium), because the attacker is guessing which accounts exist.
    """
    window = timedelta(seconds=window_seconds)
    alerts = []

    for ip, ip_events in group_by_ip(events, {"ssh_invalid_user"}).items():
        for group in split_by_gap(expand_repeats(ip_events), window):
            usernames = unique_in_order(a["username"] or "(empty)" for a in group)
            enumeration = len(usernames) >= enumeration_threshold
            attempts_text = "attempt" if len(group) == 1 else "attempts"
            names_text = "a nonexistent username" if len(usernames) == 1 else "nonexistent usernames"
            description = (
                f"{len(group)} login {attempts_text} with {names_text} from {ip} "
                f"({', '.join(usernames)})."
            )
            if enumeration:
                description += f" {len(usernames)} different usernames: possible user enumeration."
            alerts.append(make_alert(
                rule="invalid_user",
                severity=enumeration_severity if enumeration else severity,
                source_ip=ip,
                username=usernames[0] if len(usernames) == 1 else None,
                description=description,
                first_seen=group[0]["timestamp"],
                last_seen=group[-1]["timestamp"],
                event_count=len(group),
            ))
    return alerts


def detect_success_after_failures(events, min_failures=3, window_seconds=900, severity="Critical"):
    """A successful SSH login right after several failures from the same IP.

    For each successful login, count the failed attempts from that IP in the
    preceding ``window_seconds``. Reaching ``min_failures`` suggests the
    password was guessed. Triggering logins close together are grouped.
    """
    window = timedelta(seconds=window_seconds)
    failures_by_ip = {
        ip: expand_repeats(ip_events)
        for ip, ip_events in group_by_ip(events, SSH_FAILURE_TYPES).items()
    }
    alerts = []

    for ip, successes in group_by_ip(events, {"ssh_login_success"}).items():
        failures = failures_by_ip.get(ip, [])
        triggering = []
        for success in successes:
            login_time = success["timestamp"]
            recent = [f for f in failures if login_time - window <= f["timestamp"] <= login_time]
            if len(recent) >= min_failures:
                triggering.append((success, recent))

        for group in split_by_gap(triggering, window, key=lambda pair: pair[0]["timestamp"]):
            first_success, first_failures = group[0]
            last_success = group[-1][0]
            minutes = window_seconds // 60
            alerts.append(make_alert(
                rule="success_after_failures",
                severity=severity,
                source_ip=ip,
                username=first_success["username"],
                description=(
                    f"Successful SSH login as '{first_success['username']}' from {ip} after "
                    f"{len(first_failures)} failed attempts in the previous {minutes} minutes: "
                    f"possible compromised account."
                ),
                first_seen=first_failures[0]["timestamp"],
                last_seen=last_success["timestamp"],
                event_count=len(first_failures) + len(group),
            ))
    return alerts


def detect_root_login(events, window_seconds=3600, severity="Medium"):
    """Any successful SSH login as root.

    Logging in directly as root removes accountability (who was it?) and is
    disabled by default on hardened servers (PermitRootLogin no).
    """
    window = timedelta(seconds=window_seconds)
    root_logins = [
        e for e in events
        if e["event_type"] == "ssh_login_success" and e["username"] == "root"
    ]
    alerts = []
    for ip, ip_events in group_by_ip(root_logins, {"ssh_login_success"}).items():
        for group in split_by_gap(ip_events, window):
            logins_text = "login" if len(group) == 1 else "logins"
            alerts.append(make_alert(
                rule="root_login",
                severity=severity,
                source_ip=ip,
                username="root",
                description=(
                    f"Direct SSH login as root from {ip} ({len(group)} {logins_text}). "
                    f"Consider disabling it with 'PermitRootLogin no'."
                ),
                first_seen=group[0]["timestamp"],
                last_seen=group[-1]["timestamp"],
                event_count=len(group),
            ))
    return alerts


# --- Helpers ----------------------------------------------------------------

def make_alert(rule, severity, source_ip, username, description, first_seen, last_seen, event_count):
    return {
        "rule": rule,
        "severity": severity,
        "source_ip": source_ip,
        "username": username,
        "description": description,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "event_count": event_count,
    }


def group_by_ip(events, event_types):
    """{ip: [events sorted by time]} for the given event types.

    Events without a source IP (e.g. local sudo) cannot be attributed to an
    attacker address and are skipped.
    """
    groups = {}
    for event in events:
        if event["event_type"] in event_types and event["source_ip"]:
            groups.setdefault(event["source_ip"], []).append(event)
    for ip_events in groups.values():
        ip_events.sort(key=lambda e: e["timestamp"])
    return groups


def expand_repeats(events):
    """Repeat each event ``repeat_count`` times.

    rsyslog writes "message repeated 3 times: [...]" instead of three
    identical lines; expanding them lets the rules count real attempts.
    """
    expanded = []
    for event in events:
        expanded.extend([event] * event.get("repeat_count", 1))
    return expanded


def split_by_gap(items, max_gap, key=lambda item: item["timestamp"]):
    """Split a time-sorted list into groups where consecutive items are at
    most ``max_gap`` apart."""
    groups = []
    for item in items:
        if groups and key(item) - key(groups[-1][-1]) <= max_gap:
            groups[-1].append(item)
        else:
            groups.append([item])
    return groups


def unique_in_order(values):
    seen = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


def format_duration(seconds):
    if seconds < 60:
        return f"{seconds} seconds"
    minutes, rest = divmod(seconds, 60)
    return f"{minutes} min {rest} s" if rest else f"{minutes} min"
