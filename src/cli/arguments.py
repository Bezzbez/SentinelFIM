"""The command line: commands, options and their validation."""

import argparse
from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path

from src.core.events import EventType
from src.core.parsing import parse_last_moment, parse_moment, parse_positive
from src.core.severity import Severity
from src.storage.database import MAX_PAGE_SIZE


def parse_arguments(argv: Sequence[str] | None, project_root: Path) -> argparse.Namespace:
    """Parse the command line, or exit with an explanation."""
    parser = argparse.ArgumentParser(
        prog="python -m src.main",
        description="Detect created, modified and deleted files.",
        epilog="Exit codes: 0 = nothing to report, 1 = differences or unreadable paths, "
        "2 = the command failed, 130 = interrupted.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=project_root / "config" / "config.json",
        help="configuration file (default: config/config.json); relative directories "
        "in it always refer to the project folder",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser("baseline", help="create a trusted snapshot")
    command.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the existing baseline, after showing what changes",
    )
    command.add_argument(
        "--replace-untrusted",
        action="store_true",
        help="like --overwrite, even if the existing baseline is missing, damaged or forged",
    )
    command.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    command.add_argument("--reason", default="", help="why it is approved, kept in the baseline")

    commands.add_parser("scan", help="list current files and hashes")

    commands.add_parser("verify", help="compare the current state with the baseline")

    command = commands.add_parser("report", help="write a report of the latest verification")
    command.add_argument("--format", choices=("json", "txt"), default="txt", help="default: txt")
    command.add_argument(
        "--summary",
        action="store_true",
        help="a security summary of a period, instead of the latest verification",
    )
    command.add_argument(
        "--days", type=parse_positive, default=7, help="with --summary: the last DAYS days"
    )
    command.add_argument("--since", type=parse_moment, help="with --summary: start of the period")
    command.add_argument("--until", type=parse_last_moment, help="with --summary: end, inclusive")

    commands.add_parser("history", help="list and check the previous baselines")

    command = commands.add_parser("key", help="show or replace the key that signs the baseline")
    command.add_argument("action", choices=("show", "rotate"))

    command = commands.add_parser("events", help="search the recorded security events")
    command.add_argument("--severity", type=_enum(Severity), help="this severity or higher")
    command.add_argument("--type", type=_enum(EventType), help="for example FILE_MODIFIED")
    command.add_argument("--alerts", action="store_true", help="only alerts")
    command.add_argument("--search", default="", help="text in a path, detail, hash or event ID")
    command.add_argument("--since", type=parse_moment, help="date or time, normally in UTC")
    command.add_argument("--until", type=parse_last_moment, help="date or time, inclusive")
    command.add_argument("--limit", type=_limit, default=20, help="events per page, default: 20")
    command.add_argument("--page", type=parse_positive, default=1, help="1 has the latest events")
    command.add_argument("--details", action="store_true", help="show every field")

    command = commands.add_parser("database", help="check, back up or shorten the event database")
    actions = command.add_subparsers(dest="action", required=True)
    actions.add_parser("info", help="show its size and check the file")
    action = actions.add_parser("backup", help="write a copy, even while the monitor runs")
    action.add_argument("destination", type=Path, help="a file that does not exist yet")
    action = actions.add_parser("prune", help="delete old events permanently")
    action.add_argument("--older-than", type=parse_positive, required=True, metavar="DAYS")
    action.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    commands.add_parser("monitor", help="watch for changes until Ctrl-C is pressed")

    command = commands.add_parser("dashboard", help="show everything in a browser")
    command.add_argument("--port", type=_port, default=8765, help="default: 8765")

    commands.add_parser("password", help="set the password of the dashboard")

    commands.add_parser("status", help="show whether the monitor is running")

    return parser.parse_args(argv)


def _enum[E: StrEnum](kind: type[E]) -> Callable[[str], E]:
    def parse(text: str) -> E:
        try:
            return kind(text.upper())
        except ValueError:
            raise argparse.ArgumentTypeError(f"choose from {', '.join(kind)}") from None

    return parse


def _port(text: str) -> int:
    if not 1024 <= (number := parse_positive(text)) <= 65535:
        raise argparse.ArgumentTypeError("must be from 1024 to 65535")
    return number


def _limit(text: str) -> int:
    if (number := parse_positive(text)) > MAX_PAGE_SIZE:
        raise argparse.ArgumentTypeError(f"must not be more than {MAX_PAGE_SIZE}")
    return number
