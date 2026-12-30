"""Command line entry point for ``larcombe-sender`` (``run`` and ``doctor``)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence

from . import __version__
from .client import ControlPlaneClient
from .config import (
    SenderAppConfig,
    default_config_path,
    load_config,
    resolve_env_secret,
)
from .doctor import run_doctor
from .errors import ConfigError
from .loop import SenderLoop

_LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def _configure_logging() -> None:
    level_name = os.environ.get("LARCOMBE_SENDER_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    if not isinstance(level, int):
        level = logging.INFO
    logging.basicConfig(level=level, format=_LOG_FORMAT)
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the two subcommands."""
    parser = argparse.ArgumentParser(
        prog="larcombe-sender",
        description="Larcombe tenant-side Sender App: pull leases, send via SMTP, report outcomes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", default=None, help="path to the 0600 TOML config file")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="run the fetch/send/report loop")
    run_parser.add_argument(
        "--config", dest="sub_config", default=None, help="path to the 0600 TOML config file"
    )
    run_parser.add_argument(
        "--once",
        action="store_true",
        help="perform at most one replay/fetch/send/report cycle and exit",
    )

    doctor_parser = subparsers.add_parser("doctor", help="run read-only connectivity checks")
    doctor_parser.add_argument(
        "--config", dest="sub_config", default=None, help="path to the 0600 TOML config file"
    )
    return parser


def _build_loop(
    config: SenderAppConfig, environment: dict[str, str]
) -> tuple[SenderLoop, ControlPlaneClient]:
    token = resolve_env_secret(config.worker.token_env, environment, purpose="worker token")
    smtp_password: str | None = None
    if config.provider.username:
        smtp_password = resolve_env_secret(
            config.provider.password_env or "", environment, purpose="SMTP password"
        )
    imap_password: str | None = None
    if config.imap.enabled:
        imap_password = resolve_env_secret(
            config.imap.password_env or "", environment, purpose="IMAP password"
        )
    client = ControlPlaneClient(
        config.control_plane.url,
        token,
        timeout_seconds=config.control_plane.timeout_seconds,
        verify_tls=config.control_plane.verify_tls,
    )
    loop = SenderLoop(
        config,
        token=token,
        client=client,
        smtp_password=smtp_password,
        imap_password=imap_password,
    )
    return loop, client


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    config_path = args.sub_config or args.config or default_config_path()

    if args.command == "doctor":
        report = run_doctor(config_path)
        for line in report.lines():
            print(line)
        return report.exit_code

    if args.command == "run":
        _configure_logging()
        try:
            config = load_config(config_path)
            loop, client = _build_loop(config, dict(os.environ))
        except ConfigError as exc:
            print(f"larcombe-sender: {exc}", file=sys.stderr)
            return 2
        try:
            if args.once:
                return loop.run_once()
            return loop.run_forever()
        except KeyboardInterrupt:
            return 130
        except Exception as exc:  # noqa: BLE001 - never print a traceback that may carry secrets
            logging.getLogger("larcombe_sender").error(
                "sender: unexpected failure (%s)", type(exc).__name__
            )
            return 2
        finally:
            client.close()

    parser.error("unknown command")
    return 2


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
