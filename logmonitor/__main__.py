"""Command-line interface.

    python -m logmonitor ingest samples/auth_sample.log   # import a log file
    python -m logmonitor ingest --reset samples/auth_sample.log
    python -m logmonitor serve                            # dashboard + API
"""

import argparse
import sqlite3
import sys

from . import database
from .config import load_config
from .pipeline import ingest_file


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


if __name__ == "__main__":
    sys.exit(main())
