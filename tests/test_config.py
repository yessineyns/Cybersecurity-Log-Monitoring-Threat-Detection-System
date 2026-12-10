from pathlib import Path

import pytest

from logmonitor.config import PROJECT_ROOT, load_config


def write_config(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    return path


def test_project_config_loads():
    config = load_config()
    assert config["detection"]["brute_force"]["threshold"] == 5
    assert config["server"]["host"] == "127.0.0.1"


def test_partial_file_keeps_defaults(tmp_path):
    path = write_config(tmp_path, "[detection.brute_force]\nthreshold = 10\n")
    config = load_config(path)
    assert config["detection"]["brute_force"]["threshold"] == 10
    assert config["detection"]["brute_force"]["window_seconds"] == 300
    assert config["detection"]["root_login"]["enabled"] is True


def test_relative_database_path_is_resolved_from_project_root(tmp_path):
    path = write_config(tmp_path, '[database]\npath = "data/test.db"\n')
    assert load_config(path)["database"]["path"] == str(PROJECT_ROOT / "data" / "test.db")


def test_env_variable_selects_config(tmp_path, monkeypatch):
    path = write_config(tmp_path, "[server]\nport = 9000\n")
    monkeypatch.setenv("LOGMONITOR_CONFIG", str(path))
    assert load_config()["server"]["port"] == 9000


def test_missing_explicit_file_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.toml")


@pytest.mark.parametrize("text, message", [
    ("[detection.brute_force]\nthreshold = 0\n", "threshold"),
    ("[detection.brute_force]\nthreshold = \"five\"\n", "threshold"),
    ("[detection.brute_force]\nwindow_seconds = -5\n", "window_seconds"),
    ("[detection.root_login]\nseverity = \"Extreme\"\n", "severity"),
    ("[log_source]\ntype = \"syslog-ng\"\n", "log_source.type"),
    ("[detection.brute_force]\nenabled = true\nthreshold = true\n", "threshold"),
])
def test_invalid_values_are_rejected(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        load_config(write_config(tmp_path, text))


def test_invalid_toml_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="Invalid TOML"):
        load_config(write_config(tmp_path, "this is = = not toml"))
