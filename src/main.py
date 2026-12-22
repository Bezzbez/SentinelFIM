"""Entry point: python -m src.main <command>. The commands are in src/cli/commands.py."""

import sys

from src.cli.commands import main

if __name__ == "__main__":
    sys.exit(main())
