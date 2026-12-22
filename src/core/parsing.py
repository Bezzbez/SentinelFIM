"""Parse dates and numbers that people type, for the command line and the dashboard.

Errors are argparse.ArgumentTypeError, whose message both show as it is.
"""

import argparse
from datetime import UTC, datetime, time


def parse_positive(text: str) -> int:
    if not text.isascii() or not text.isdigit() or not 1 <= int(text[:10]) <= 1_000_000:
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 1000000")
    return int(text)


def parse_moment(text: str, default_time: time = time.min) -> datetime:
    try:
        moment = datetime.fromisoformat(text)
        if len(text) <= 10:  # only a date
            moment = datetime.combine(moment, default_time)
        # Converted here, because it fails for the first and last years.
        return moment.astimezone(UTC) if moment.tzinfo else moment.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError("use 2026-12-31 or 2026-12-31T23:59:59") from None


def parse_last_moment(text: str) -> datetime:
    return parse_moment(text, time.max)
