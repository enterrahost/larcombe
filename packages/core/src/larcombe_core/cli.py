"""Command line entry point for the Larcombe control plane.

``doctor`` remains the G0 placeholder until G7; ``admin bootstrap`` is the
privileged G2 path that creates identity rows and prints a one-time invite URL.
"""

from __future__ import annotations

import argparse
import sys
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
    admin_parser = subparsers.add_parser("admin", help="Privileged administration commands.")
    admin_sub = admin_parser.add_subparsers(dest="admin_command", metavar="<command>")
    bootstrap_parser = admin_sub.add_parser(
        "bootstrap",
        help="Create a tenant/user/membership if absent and issue a one-time invite URL.",
    )
    bootstrap_parser.add_argument("--tenant", required=True, help="Tenant slug.")
    bootstrap_parser.add_argument("--email", required=True, help="Invitee email address.")
    bootstrap_parser.add_argument(
        "--role",
        default="owner",
        choices=("owner", "operator", "viewer"),
        help="Membership role (default: owner).",
    )
    bootstrap_parser.add_argument("--display-name", default=None, help="User display name.")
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
    if args.command == "admin":
        if args.admin_command == "bootstrap":
            from larcombe_core.auth.bootstrap import bootstrap

            try:
                result = bootstrap(
                    tenant_slug=args.tenant,
                    email=args.email,
                    role=args.role,
                    display_name=args.display_name,
                )
            except (ValueError, RuntimeError) as exc:
                print(f"larcombe admin bootstrap: {exc}", file=sys.stderr)
                return 1
            # The raw invite token is printed once and never stored or logged.
            print(result["invite_url"])
            return 0
        print("usage: larcombe admin bootstrap --tenant <slug> --email <address>", file=sys.stderr)
        return 2
    parser.print_help()
    return 0
