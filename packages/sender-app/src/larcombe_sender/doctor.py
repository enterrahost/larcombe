"""Read-only diagnostics for ``larcombe-sender doctor`` (ADR 0007 §8.3, ADR 0008 §9.5).

Checks config and permissions, secret environment variable *names*, state
directory safety, control-plane ``whoami`` (token auth, allowlist status and
the ``replies:write`` scope when IMAP is enabled), read-only SMTP probes
(connect/EHLO/STARTTLS/login/NOOP/QUIT) and read-only IMAP probes
(connect/login/readonly SELECT/NOOP/LOGOUT). It never issues MAIL/RCPT/DATA,
never FETCH/STORE/SEARCHes IMAP and never prints a secret value.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from .client import ControlPlaneClient
from .config import SenderAppConfig, load_config
from .errors import ConfigError
from .imap_connection import ImapFactory, check_imap
from .journal import state_dir_is_secure
from .redaction import sanitize_error
from .smtp_transport import SmtpFactory, check_smtp

Env = Mapping[str, str]


@dataclass(frozen=True)
class Check:
    """One doctor check result."""

    name: str
    ok: bool
    detail: str = ""


@dataclass
class DoctorReport:
    """All doctor checks; exit code 0 only when every check passed."""

    checks: list[Check] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return 0 if self.checks and all(check.ok for check in self.checks) else 1

    def lines(self) -> list[str]:
        lines = []
        for check in self.checks:
            marker = "ok" if check.ok else "FAIL"
            text = (
                f"[{marker}] {check.name}: {check.detail}"
                if check.detail
                else f"[{marker}] {check.name}"
            )
            lines.append(text)
        return lines


def _check_env(config: SenderAppConfig, env: Env) -> list[Check]:
    checks: list[Check] = []
    for name in config.required_env_names():
        present = bool(env.get(name, ""))
        checks.append(
            Check(
                f"env.{name}",
                present,
                "present" if present else "missing or empty (set this environment variable)",
            )
        )
    return checks


def _check_whoami(
    config: SenderAppConfig,
    env: Env,
    *,
    http_transport: httpx.BaseTransport | None,
) -> list[Check]:
    token = env.get(config.worker.token_env, "")
    if not token:
        return [
            Check(
                "control_plane",
                False,
                f"skipped: token environment variable {config.worker.token_env} is not set",
            )
        ]
    client = ControlPlaneClient(
        config.control_plane.url,
        token,
        timeout_seconds=config.control_plane.timeout_seconds,
        verify_tls=config.control_plane.verify_tls,
        transport=http_transport,
    )
    try:
        try:
            response = client.whoami()
        except (httpx.HTTPError, OSError) as exc:
            return [
                Check(
                    "control_plane",
                    False,
                    f"unreachable ({type(exc).__name__})",
                )
            ]
    finally:
        client.close()
    status = response.status_code
    if status == 200 and isinstance(response.data, dict):
        data = response.data
        allowed = data.get("allowed")
        client_ip = data.get("client_ip")
        safe_ip = (
            sanitize_error(client_ip, (), max_length=64) if client_ip is not None else "unknown"
        )
        if allowed is True:
            parts = [f"connected; client_ip={safe_ip}", "allowed=true"]
            if data.get("tenant_id"):
                parts.append(
                    f"tenant_id={sanitize_error(data.get('tenant_id'), (), max_length=64)}"
                )
            if data.get("token_name"):
                parts.append(f"token={sanitize_error(data.get('token_name'), (), max_length=64)}")
            scopes = data.get("scopes")
            if isinstance(scopes, list):
                parts.append(
                    "scopes="
                    + ",".join(sanitize_error(scope, (), max_length=32) for scope in scopes)
                )
            if data.get("allowlist_count") is not None:
                parts.append(f"allowlist_count={data.get('allowlist_count')}")
            checks = [Check("control_plane", True, "; ".join(parts))]
            if config.imap.enabled:
                if isinstance(scopes, list) and "replies:write" in scopes:
                    checks.append(
                        Check("control_plane.replies_scope", True, "replies:write present")
                    )
                else:
                    checks.append(
                        Check(
                            "control_plane.replies_scope",
                            False,
                            "worker token lacks replies:write scope; create or rotate a "
                            "worker token with replies:write for IMAP reply reporting",
                        )
                    )
            return checks
        if allowed is False:
            return [
                Check(
                    "control_plane",
                    False,
                    f"token accepted but client_ip={safe_ip} is not allowlisted "
                    "(allowed=false); add the egress IP/CIDR to the tenant worker allowlist",
                )
            ]
        return [Check("control_plane", False, "whoami response did not include an allowed flag")]
    if status == 401:
        return [Check("control_plane", False, "token rejected (HTTP 401 worker_auth_required)")]
    if status == 403:
        return [
            Check(
                "control_plane",
                False,
                f"refused (HTTP 403 {response.error_code or 'forbidden'})",
            )
        ]
    return [
        Check(
            "control_plane",
            False,
            f"unexpected response (HTTP {status} {response.error_code or ''})".strip(),
        )
    ]


def _check_imap(
    config: SenderAppConfig,
    env: Env,
    *,
    imap_factory: ImapFactory | None,
) -> list[Check]:
    if not config.imap.enabled:
        return [Check("imap", True, "inactive (enabled=false; not connected)")]
    env_name = config.imap.password_env or ""
    password = env.get(env_name, "")
    if not password:
        return [
            Check(
                "imap.connect",
                False,
                f"skipped: IMAP password environment variable {env_name} is not set",
            )
        ]
    steps = check_imap(config.imap, password=password, imap_factory=imap_factory)
    return [Check(step.name, step.ok, step.detail) for step in steps]


def _check_smtp(
    config: SenderAppConfig,
    env: Env,
    *,
    smtp_factory: SmtpFactory | None,
) -> list[Check]:
    password: str | None = None
    if config.provider.username:
        env_name = config.provider.password_env or ""
        password = env.get(env_name, "")
        if not password:
            return [
                Check(
                    "smtp.connect",
                    False,
                    f"skipped: SMTP password environment variable {env_name} is not set",
                )
            ]
    steps = check_smtp(config.provider, password=password, smtp_factory=smtp_factory)
    return [Check(step.name, step.ok, step.detail) for step in steps]


def run_doctor(
    config_path: str | os.PathLike[str],
    *,
    env: Env | None = None,
    http_transport: httpx.BaseTransport | None = None,
    smtp_factory: SmtpFactory | None = None,
    imap_factory: ImapFactory | None = None,
) -> DoctorReport:
    """Run every doctor check and return a redacted report.

    ``http_transport``/``smtp_factory``/``imap_factory`` exist so tests can
    exercise the checks without any network access. The CLI passes none and
    uses real transports.
    """
    environment: Env = env if env is not None else os.environ
    report = DoctorReport()
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        report.checks.append(Check("config", False, sanitize_error(exc)))
        return report
    mode = stat.S_IMODE(Path(config.path).stat().st_mode)
    report.checks.append(
        Check(
            "config",
            True,
            f"valid (mode {mode:04o}); {config.redacted_summary()}",
        )
    )
    ok, detail = state_dir_is_secure(config.worker.state_dir)
    report.checks.append(Check("state_dir", ok, detail))
    report.checks.extend(_check_env(config, environment))
    report.checks.extend(_check_imap(config, environment, imap_factory=imap_factory))
    report.checks.extend(_check_whoami(config, environment, http_transport=http_transport))
    report.checks.extend(_check_smtp(config, environment, smtp_factory=smtp_factory))
    return report
