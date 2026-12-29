"""Command line entry point for the Larcombe control plane.

Only the version flag and the ``doctor`` placeholder exist in G0. ``doctor``
prints a placeholder message and exits zero; real environment checks arrive
with the deploy hardening work in G7.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from larcombe_core import __version__

DOCTOR_PLACEHOLDER = "not implemented yet"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

    ``prog`` is fixed so the usage line and ``--version`` output are the same
    whether the command is started from the console script or ``python -m``.
    """
    parser = argparse.ArgumentParser(prog="larcombe", description="Larcombe control plane.")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    subparsers.add_parser("doctor", help="Check the local installation.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command.

    ``argv`` defaults to the process arguments. Returns the process exit code:
    zero for ``doctor`` and for bare invocation (help text), while argparse
    exits with status two on an unknown command.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        print(DOCTOR_PLACEHOLDER)
        return 0
    parser.print_help()
    return 0
