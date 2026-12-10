from logmonitor.__main__ import main


def write_config(tmp_path):
    db = tmp_path / "cli.db"
    config = tmp_path / "config.toml"
    config.write_text(f'[database]\npath = "{db}"\n')
    return config


def test_ingest_command(tmp_path, sample_log_path, capsys):
    config = write_config(tmp_path)
    assert main(["--config", str(config), "ingest", str(sample_log_path)]) == 0
    output = capsys.readouterr().out
    assert "56 parsed, 10 ignored, 3 malformed" in output
    assert "6 created" in output


def test_ingest_missing_file(tmp_path, capsys):
    config = write_config(tmp_path)
    assert main(["--config", str(config), "ingest", str(tmp_path / "nope.log")]) == 1
    assert "File not found" in capsys.readouterr().err


def test_bad_config(tmp_path, capsys):
    config = tmp_path / "bad.toml"
    config.write_text("[detection.brute_force]\nthreshold = -1\n")
    assert main(["--config", str(config), "ingest", "x.log"]) == 2
    assert "Configuration error" in capsys.readouterr().err


def watch_config(tmp_path, log):
    config = tmp_path / "watch.toml"
    config.write_text(
        f'[database]\npath = "{tmp_path / "watch.db"}"\n'
        f'[log_source]\ntype = "file"\npath = "{log}"\n'
    )
    return config


def test_watch_once_reads_new_lines(tmp_path, sample_log_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text(sample_log_path.read_text())
    config = watch_config(tmp_path, log)
    assert main(["--config", str(config), "watch", "--once"]) == 0
    assert "56 new events" in capsys.readouterr().out
    assert main(["--config", str(config), "watch", "--once"]) == 0
    assert "nothing new" in capsys.readouterr().out


def test_watch_missing_log_fails_with_help(tmp_path, capsys):
    config = watch_config(tmp_path, tmp_path / "missing.log")
    assert main(["--config", str(config), "watch", "--once"]) == 1
    assert "journal" in capsys.readouterr().err


def test_check_command(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("")
    assert main(["--config", str(watch_config(tmp_path, log)), "check"]) == 0
    assert "OK:" in capsys.readouterr().out
