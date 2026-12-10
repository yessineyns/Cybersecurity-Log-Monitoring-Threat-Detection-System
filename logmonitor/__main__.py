"""Command-line interface.

    python -m logmonitor ingest samples/auth_sample.log   # import a log file
    python -m logmonitor ingest --reset samples/auth_sample.log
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

    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except (OSError, ValueError) as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2

    try:
        if args.command == "ingest":
            return command_ingest(args, config)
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


if __name__ == "__main__":
    sys.exit(main())
