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
    assert "55 parsed, 10 ignored, 3 malformed" in output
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
