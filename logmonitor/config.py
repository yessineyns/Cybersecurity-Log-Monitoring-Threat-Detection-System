"""Load settings from config.toml, filling in defaults and validating values."""

import copy
import os
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.toml"

SEVERITIES = ["Low", "Medium", "High", "Critical"]

DEFAULTS = {
    "database": {"path": "data/logmonitor.db"},
    "log_source": {
        "type": "file",
        "path": "/var/log/auth.log",
        "poll_interval_seconds": 5,
        "journal_initial_hours": 24,
    },
    "server": {"host": "127.0.0.1", "port": 8000},
    "detection": {
        "brute_force": {
            "enabled": True,
            "threshold": 5,
            "window_seconds": 300,
            "severity": "High",
        },
        "invalid_user": {
            "enabled": True,
            "window_seconds": 600,
            "severity": "Low",
            "enumeration_threshold": 3,
            "enumeration_severity": "Medium",
        },
        "success_after_failures": {
            "enabled": True,
            "min_failures": 3,
            "window_seconds": 900,
            "severity": "Critical",
        },
        "root_login": {
            "enabled": True,
            "window_seconds": 3600,
            "severity": "Medium",
        },
    },
}


def load_config(path=None):
    """Return the configuration as a dict.

    The file is chosen in this order: the ``path`` argument, the
    LOGMONITOR_CONFIG environment variable, then ``config.toml`` in the
    project folder. A missing default file is fine (defaults are used); a
    missing file that was asked for explicitly is an error.
    """
    explicit = path or os.environ.get("LOGMONITOR_CONFIG")
    config_path = Path(explicit) if explicit else DEFAULT_CONFIG_PATH

    config = copy.deepcopy(DEFAULTS)
    if config_path.exists():
        with open(config_path, "rb") as config_file:
            try:
                user_values = tomllib.load(config_file)
            except tomllib.TOMLDecodeError as error:
                raise ValueError(f"Invalid TOML in {config_path}: {error}") from error
        merge(config, user_values)
    elif explicit:
        raise FileNotFoundError(f"Config file not found: {config_path}")

    validate(config)

    db_path = Path(config["database"]["path"]).expanduser()
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    config["database"]["path"] = str(db_path)
    return config


def merge(base, overrides):
    """Recursively copy values from ``overrides`` into ``base``."""
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = value


def validate(config):
    """Raise ValueError with a readable message if a setting is invalid."""
    if config["log_source"]["type"] not in ("file", "journal"):
        raise ValueError('log_source.type must be "file" or "journal"')
    require_positive_int(config["log_source"], "poll_interval_seconds", "log_source")
    require_positive_int(config["server"], "port", "server")
    require_positive_int(config["log_source"], "journal_initial_hours", "log_source")

    rules = config["detection"]
    numeric_settings = {
        "brute_force": ["threshold", "window_seconds"],
        "invalid_user": ["window_seconds", "enumeration_threshold"],
        "success_after_failures": ["min_failures", "window_seconds"],
        "root_login": ["window_seconds"],
    }
    for rule, keys in numeric_settings.items():
        for key in keys:
            require_positive_int(rules[rule], key, f"detection.{rule}")
        for key, value in rules[rule].items():
            if key.endswith("severity") and value not in SEVERITIES:
                raise ValueError(
                    f"detection.{rule}.{key} must be one of {SEVERITIES}, got {value!r}"
                )


def require_positive_int(section, key, section_name):
    value = section[key]
    # bool is a subclass of int in Python, so exclude it explicitly
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{section_name}.{key} must be a positive integer, got {value!r}")
