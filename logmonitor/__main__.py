"""Command-line interface.

    python -m logmonitor ingest samples/auth_sample.log   # import a log file
    python -m logmonitor ingest --reset samples/auth_sample.log
    python -m logmonitor serve                            # dashboard + API
    python -m logmonitor check                            # can we read the logs?
    python -m logmonitor watch                            # follow the live log
"""

import argparse
import os
import signal
import sqlite3
import sys
import time
from datetime import datetime

from . import database
from .collector import CollectorError, check_journal_access, check_log_access
from .config import load_config
from .pipeline import ingest_file, poll_once


def main(argv=None):
    parser = argparse.ArgumentParser(prog="logmonitor", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="path to config.toml (default: project config.toml)")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="parse a log file, store events and detect threats")
    ingest.add_argument("file", help="log file to import")
    ingest.add_argument("--reset", action="store_true", help="delete existing data first")
    ingest.add_argument("--year", type=int, help="year for classic syslog timestamps (no year in the log)")

    serve = commands.add_parser("serve", help="start the API and dashboard")
    serve.add_argument("--host", help="interface to bind (default from config: 127.0.0.1)")
    serve.add_argument("--port", type=int, help="port (default from config: 8000)")

    commands.add_parser("check", help="check that the configured log source is readable")

    watch = commands.add_parser("watch", help="follow the live log and detect threats continuously")
    watch.add_argument("--from-end", action="store_true",
                       help="on the first run, skip existing history and only follow new lines")
    watch.add_argument("--once", action="store_true", help="read what is new once, then exit")

    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except (OSError, ValueError) as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2

    try:
        if args.command == "ingest":
            return command_ingest(args, config)
        if args.command == "serve":
            return command_serve(args, config)
        if args.command == "check":
            return command_check(config)
        if args.command == "watch":
            return command_watch(args, config)
    except sqlite3.Error as error:
        print(f"Database error: {error}", file=sys.stderr)
        return 1
    return 0


def command_ingest(args, config):
    conn = database.connect(config["database"]["path"])
    if args.reset:
        database.reset_db(conn)
    try:
        summary = ingest_file(conn, args.file, config, default_year=args.year)
    except FileNotFoundError:
        print(f"File not found: {args.file}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Permission denied: {args.file} (see `python -m logmonitor check`)", file=sys.stderr)
        return 1

    print(f"Database: {config['database']['path']}")
    print(f"Lines:  {summary['parsed']} parsed, {summary['ignored']} ignored, "
          f"{summary['malformed']} malformed")
    print(f"Events: {summary['new_events']} new, {summary['duplicate_events']} already stored")
    print(f"Alerts: {summary['alerts_created']} created, {summary['alerts_updated']} updated")
    return 0


def command_serve(args, config):
    import uvicorn  # imported here so other commands work without it

    from .api import create_app

    host = args.host or config["server"]["host"]
    port = args.port or config["server"]["port"]
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: binding to {host} makes the dashboard reachable from the network. "
              "There is no authentication.", file=sys.stderr)
    print(f"Dashboard: http://{host}:{port}/   API docs: http://{host}:{port}/docs")
    uvicorn.run(create_app(config), host=host, port=port, log_level="info")
    return 0


def warn_if_root():
    if os.geteuid() == 0:
        print("WARNING: running as root is not needed and not recommended. "
              "Run `python -m logmonitor check` as your normal user for safer options.",
              file=sys.stderr)


def command_check(config):
    warn_if_root()
    source = config["log_source"]
    print(f"Configured log source: {source['type']}"
          + (f" ({source['path']})" if source["type"] == "file" else ""))
    if source["type"] == "file":
        ok, message = check_log_access(source["path"])
    else:
        ok, message = check_journal_access()
    print(("OK: " if ok else "PROBLEM: ") + message)

    if not ok and source["type"] == "file":
        journal_ok, journal_message = check_journal_access()
        print(f"Fallback, systemd journal: {journal_message}")
        if journal_ok:
            print('  You can switch to it with  type = "journal"  under [log_source] in config.toml.')
    return 0 if ok else 1


def command_watch(args, config):
    # print each status line immediately, even when output goes to a file
    sys.stdout.reconfigure(line_buffering=True)
    # `kill` and systemd send SIGTERM: stop as cleanly as with Ctrl+C
    signal.signal(signal.SIGTERM, stop_on_signal)
    signal.signal(signal.SIGINT, stop_on_signal)
    warn_if_root()
    source = config["log_source"]
    if source["type"] == "file":
        ok, message = check_log_access(source["path"])
        if not ok:
            print(message, file=sys.stderr)
            return 1
    label = source["path"] if source["type"] == "file" else "systemd journal"
    interval = source["poll_interval_seconds"]
    conn = database.connect(config["database"]["path"])
    print(f"Watching {label} every {interval} s (Ctrl+C to stop). Database: {config['database']['path']}")

    try:
        while True:
            try:
                summary = poll_once(conn, config, from_end=args.from_end)
            except CollectorError as error:
                print(f"{now()} {error}", file=sys.stderr)
                if args.once:
                    return 1
                summary = None
            if summary:
                print(f"{now()} {summary['new_events']} new events "
                      f"({summary['ignored']} lines ignored, {summary['malformed']} malformed), "
                      f"alerts: {summary['alerts_created']} created, {summary['alerts_updated']} updated")
            if args.once:
                if not summary:
                    print(f"{now()} nothing new")
                return 0
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped. The read position is saved; the next run continues from here.")
        return 0
    finally:
        conn.close()


def stop_on_signal(signum, frame):
    raise KeyboardInterrupt


def now():
    return datetime.now().strftime("%H:%M:%S")


if __name__ == "__main__":
    sys.exit(main())
