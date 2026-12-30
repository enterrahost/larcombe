"""TOML configuration for ``larcombe-sender`` (ADR 0007 section 8.1).

The config file contains variable *names* for secrets, never values. It must
not be group/world readable; ``http`` control-plane URLs, ``verify_tls=false``
and the plaintext ``none`` SMTP transport are refused unless every affected
host is loopback. IMAP is modelled for forward compatibility but must be
disabled at G5.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .errors import ConfigError
from .headers import validate_address_header, validate_header_value

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TRANSPORTS = ("implicit_tls", "starttls", "none")
DEFAULT_TRANSPORT_PORTS = {"implicit_tls": 465, "starttls": 587, "none": 25}


def default_config_path() -> Path:
    """Return the default config path, overridable via env/config flag."""
    override = os.environ.get("LARCOMBE_SENDER_CONFIG")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "larcombe-sender" / "config.toml"


def is_loopback_host(host: str) -> bool:
    """Return whether ``host`` is localhost/loopback (never a DNS lookup)."""
    text = str(host).strip().strip("[]").lower()
    if not text:
        return False
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class ControlPlaneConfig:
    """Control-plane endpoint and TLS policy."""

    url: str
    hostname: str
    timeout_seconds: float = 15.0
    verify_tls: bool = True


@dataclass(frozen=True)
class SenderConfig:
    """Envelope/header identity used to build every outgoing message."""

    from_header: str
    from_address: str
    reply_to: str | None = None


@dataclass(frozen=True)
class ProviderConfig:
    """Tenant-owned SMTP submission settings (password resolved from env)."""

    type: str
    host: str
    port: int
    transport: str
    username: str | None = None
    password_env: str | None = None
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class WorkerConfig:
    """Polling, backoff and local journal location."""

    token_env: str
    poll_seconds: float = 15.0
    max_backoff_seconds: float = 300.0
    state_dir: Path = field(default_factory=lambda: Path("/var/lib/larcombe-sender"))


@dataclass(frozen=True)
class ImapConfig:
    """IMAP reply-polling settings (active when ``enabled`` is true)."""

    enabled: bool = False
    host: str = ""
    port: int = 993
    transport: str = "implicit_tls"
    username: str = ""
    password_env: str = ""
    mailbox: str = "INBOX"
    poll_seconds: float = 60.0
    max_backoff_seconds: float = 300.0
    max_messages_per_poll: int = 20
    max_message_bytes: int = 131072
    mark_seen: bool = False
    own_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class SenderAppConfig:
    """Validated Sender App configuration."""

    control_plane: ControlPlaneConfig
    sender: SenderConfig
    provider: ProviderConfig
    worker: WorkerConfig
    imap: ImapConfig
    path: Path

    def required_env_names(self) -> tuple[str, ...]:
        """Return the environment variable names whose values are required."""
        names = [self.worker.token_env]
        if self.provider.username and self.provider.password_env:
            names.append(self.provider.password_env)
        if self.imap.enabled and self.imap.password_env:
            names.append(self.imap.password_env)
        return tuple(names)

    def redacted_summary(self) -> str:
        """Return a config summary that contains no secret values."""
        cp = self.control_plane
        provider = self.provider
        worker = self.worker
        auth = "username+env password" if provider.username else "no auth"
        summary = (
            f"control_plane={cp.url} timeout={cp.timeout_seconds:g}s "
            f"verify_tls={str(cp.verify_tls).lower()}; "
            f"sender_from=<{self.sender.from_address}>; "
            f"provider=smtp {provider.host}:{provider.port} transport={provider.transport} "
            f"({auth} via {provider.password_env or '-'}); "
            f"worker token_env={worker.token_env} poll={worker.poll_seconds:g}s "
            f"max_backoff={worker.max_backoff_seconds:g}s state_dir={worker.state_dir}; "
            f"imap_enabled={str(self.imap.enabled).lower()}"
        )
        if self.imap.enabled:
            imap_summary = (
                f" imap={self.imap.host}:{self.imap.port} transport={self.imap.transport} "
                f"mailbox={self.imap.mailbox} poll={self.imap.poll_seconds:g}s "
                f"mark_seen={str(self.imap.mark_seen).lower()}"
            )
            return summary + imap_summary
        return summary


def _check_permissions(path: Path) -> None:
    """Refuse group/world-accessible config files (must be 0600 or stricter)."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise ConfigError(f"cannot stat config file: {path}") from exc
    if mode & 0o077:
        raise ConfigError(
            f"config file {path} must not be group/world accessible; "
            f"run chmod 600 (mode {mode:04o})"
        )


def _table(data: dict, name: str, *, required: bool = True) -> dict:
    value = data.get(name)
    if value is None:
        if required:
            raise ConfigError(f"missing required [{name}] section")
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a table")
    return value


def _check_keys(table: dict, section: str, allowed: tuple[str, ...]) -> None:
    unknown = sorted(set(table) - set(allowed))
    if unknown:
        raise ConfigError(f"unknown key(s) in [{section}]: {', '.join(unknown)}")


def _string(
    table: dict,
    section: str,
    key: str,
    *,
    required: bool = False,
    default: str | None = None,
    allow_empty: bool = False,
) -> str | None:
    if key not in table:
        if required:
            raise ConfigError(f"missing required key [{section}].{key}")
        return default
    value = table[key]
    if not isinstance(value, str):
        raise ConfigError(f"[{section}].{key} must be a string")
    if not allow_empty and not value.strip():
        raise ConfigError(f"[{section}].{key} must not be empty")
    return value.strip() if not allow_empty else value


def _number(
    table: dict,
    section: str,
    key: str,
    *,
    default: float,
    minimum: float,
    maximum: float,
) -> float:
    if key not in table:
        return default
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"[{section}].{key} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < minimum or number > maximum:
        raise ConfigError(f"[{section}].{key} must be between {minimum:g} and {maximum:g}")
    return number


def _integer(
    table: dict,
    section: str,
    key: str,
    *,
    default: int | None,
    minimum: int,
    maximum: int,
) -> int:
    if key not in table:
        if default is None:
            raise ConfigError(f"missing required key [{section}].{key}")
        return default
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"[{section}].{key} must be an integer")
    if value < minimum or value > maximum:
        raise ConfigError(f"[{section}].{key} must be between {minimum} and {maximum}")
    return value


def _boolean(table: dict, section: str, key: str, *, default: bool) -> bool:
    if key not in table:
        return default
    value = table[key]
    if not isinstance(value, bool):
        raise ConfigError(f"[{section}].{key} must be a boolean")
    return value


def _env_name(value: str | None, section: str, key: str, *, required: bool) -> str | None:
    if value is None or value == "":
        if required:
            raise ConfigError(f"missing required key [{section}].{key}")
        return None
    if not ENV_NAME_RE.match(value):
        raise ConfigError(f"[{section}].{key} must be an environment variable name")
    return value


def _parse_control_plane(data: dict) -> ControlPlaneConfig:
    section = "control_plane"
    table = _table(data, section)
    _check_keys(table, section, ("url", "timeout_seconds", "verify_tls"))
    url = _string(table, section, "url", required=True)
    assert url is not None
    if any(ord(char) < 33 or ord(char) == 127 for char in url):
        raise ConfigError(f"[{section}].url must not contain whitespace or control characters")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ConfigError(f"[{section}].url must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"[{section}].url must not embed credentials")
    if not parsed.hostname:
        raise ConfigError(f"[{section}].url must include a host")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"[{section}].url must not contain a query or fragment")
    loopback = is_loopback_host(parsed.hostname)
    if parsed.scheme == "http" and not loopback:
        raise ConfigError(f"[{section}].url must use https except for a loopback host")
    verify_tls = _boolean(table, section, "verify_tls", default=True)
    if not verify_tls and not loopback:
        raise ConfigError(f"[{section}].verify_tls=false is allowed only for a loopback host")
    timeout = _number(table, section, "timeout_seconds", default=15.0, minimum=0.1, maximum=300.0)
    return ControlPlaneConfig(
        url=url.rstrip("/"),
        hostname=str(parsed.hostname),
        timeout_seconds=timeout,
        verify_tls=verify_tls,
    )


def _parse_sender(data: dict) -> SenderConfig:
    section = "sender"
    table = _table(data, section)
    _check_keys(table, section, ("from", "reply_to"))
    from_header = _string(table, section, "from", required=True)
    assert from_header is not None
    try:
        from_address = validate_address_header(from_header, "sender.from", allow_display_name=True)
    except ValueError as exc:
        raise ConfigError(f"[{section}].from: {exc}") from exc
    reply_raw = _string(table, section, "reply_to", allow_empty=True)
    reply_to: str | None = None
    if reply_raw is not None and reply_raw.strip():
        try:
            reply_to = validate_header_value(
                validate_address_header(reply_raw, "sender.reply_to", allow_display_name=False),
                "sender.reply_to",
            )
        except ValueError as exc:
            raise ConfigError(f"[{section}].reply_to: {exc}") from exc
    return SenderConfig(
        from_header=validate_header_value(from_header, "sender.from"),
        from_address=from_address,
        reply_to=reply_to,
    )


def _parse_provider(data: dict) -> ProviderConfig:
    section = "provider"
    table = _table(data, section)
    _check_keys(
        table,
        section,
        ("type", "host", "port", "transport", "username", "password_env", "timeout_seconds"),
    )
    provider_type = _string(table, section, "type", required=True)
    if provider_type != "smtp":
        raise ConfigError(f"[{section}].type must be 'smtp' at G5")
    host = _string(table, section, "host", required=True)
    assert host is not None
    if any(ord(char) <= 32 or ord(char) == 127 for char in host):
        raise ConfigError(f"[{section}].host must not contain whitespace or control characters")
    transport = _string(table, section, "transport", required=True)
    if transport not in TRANSPORTS:
        raise ConfigError(f"[{section}].transport must be one of: {', '.join(TRANSPORTS)}")
    port = _integer(
        table,
        section,
        "port",
        default=DEFAULT_TRANSPORT_PORTS.get(transport, 587),
        minimum=1,
        maximum=65535,
    )
    username_raw = _string(table, section, "username", allow_empty=True)
    username = username_raw if username_raw else None
    password_env = _env_name(
        _string(table, section, "password_env", allow_empty=True),
        section,
        "password_env",
        required=username is not None,
    )
    if transport == "none" and not is_loopback_host(host):
        raise ConfigError(f"[{section}].transport='none' is allowed only for a loopback host")
    timeout = _number(table, section, "timeout_seconds", default=30.0, minimum=1.0, maximum=600.0)
    return ProviderConfig(
        type=provider_type,
        host=host,
        port=port,
        transport=transport,
        username=username,
        password_env=password_env,
        timeout_seconds=timeout,
    )


def _parse_worker(data: dict) -> WorkerConfig:
    section = "worker"
    table = _table(data, section)
    _check_keys(
        table,
        section,
        ("token_env", "poll_seconds", "max_backoff_seconds", "state_dir"),
    )
    token_env = _env_name(
        _string(table, section, "token_env", required=True),
        section,
        "token_env",
        required=True,
    )
    assert token_env is not None
    poll = _number(table, section, "poll_seconds", default=15.0, minimum=0.1, maximum=3600.0)
    max_backoff = _number(
        table, section, "max_backoff_seconds", default=300.0, minimum=0.1, maximum=86400.0
    )
    state_raw = _string(table, section, "state_dir", required=True)
    assert state_raw is not None
    if any(ord(char) < 32 or ord(char) == 127 for char in state_raw):
        raise ConfigError(f"[{section}].state_dir contains control characters")
    return WorkerConfig(
        token_env=token_env,
        poll_seconds=poll,
        max_backoff_seconds=max_backoff,
        state_dir=Path(state_raw).expanduser(),
    )


def _parse_own_addresses(table: dict) -> tuple[str, ...]:
    """Validate optional [imap].own_addresses (bare emails, <=20, lower-cased)."""
    if "own_addresses" not in table:
        return ()
    raw = table["own_addresses"]
    if not isinstance(raw, list):
        raise ConfigError("[imap].own_addresses must be an array of email addresses")
    if len(raw) > 20:
        raise ConfigError("[imap].own_addresses allows at most 20 entries")
    addresses: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ConfigError("[imap].own_addresses entries must be strings")
        try:
            address = validate_address_header(item, "imap.own_addresses", allow_display_name=False)
        except ValueError as exc:
            raise ConfigError(f"[imap].own_addresses: {exc}") from exc
        normalized = address.lower()
        if normalized not in addresses:
            addresses.append(normalized)
    return tuple(addresses)


def _parse_imap(data: dict) -> ImapConfig:
    section = "imap"
    table = _table(data, section, required=False)
    _check_keys(
        table,
        section,
        (
            "enabled",
            "host",
            "port",
            "transport",
            "username",
            "password_env",
            "mailbox",
            "poll_seconds",
            "max_backoff_seconds",
            "max_messages_per_poll",
            "max_message_bytes",
            "mark_seen",
            "own_addresses",
        ),
    )
    enabled = _boolean(table, section, "enabled", default=False)
    host = _string(table, section, "host", default="", allow_empty=True) or ""
    if host and (any(ord(char) <= 32 or ord(char) == 127 for char in host) or len(host) > 255):
        raise ConfigError(f"[{section}].host must not contain whitespace or control characters")
    transport = _string(table, section, "transport", default="implicit_tls") or "implicit_tls"
    if transport not in TRANSPORTS:
        raise ConfigError(f"[{section}].transport must be one of: {', '.join(TRANSPORTS)}")
    default_port = 993 if transport == "implicit_tls" else 143
    port = _integer(table, section, "port", default=default_port, minimum=1, maximum=65535)
    username = _string(table, section, "username", default="", allow_empty=True) or ""
    if username and len(username) > 320:
        raise ConfigError(f"[{section}].username is too long")
    password_env = (
        _env_name(
            _string(table, section, "password_env", default="", allow_empty=True),
            section,
            "password_env",
            required=False,
        )
        or ""
    )
    mailbox = _string(table, section, "mailbox", default="INBOX")
    assert mailbox is not None
    if any(ord(char) < 32 or ord(char) == 127 for char in mailbox) or len(mailbox) > 255:
        raise ConfigError(f"[{section}].mailbox must not contain control characters")
    poll_seconds = _number(
        table, section, "poll_seconds", default=60.0, minimum=5.0, maximum=3600.0
    )
    max_backoff_seconds = _number(
        table, section, "max_backoff_seconds", default=300.0, minimum=1.0, maximum=3600.0
    )
    max_messages_per_poll = _integer(
        table, section, "max_messages_per_poll", default=20, minimum=1, maximum=100
    )
    max_message_bytes = _integer(
        table,
        section,
        "max_message_bytes",
        default=131072,
        minimum=65536,
        maximum=1048576,
    )
    mark_seen = _boolean(table, section, "mark_seen", default=False)
    own_addresses = _parse_own_addresses(table)
    if transport == "none" and host and not is_loopback_host(host):
        raise ConfigError(f"[{section}].transport='none' is allowed only for a loopback host")
    if enabled:
        if not host:
            raise ConfigError(f"[{section}].host is required when imap.enabled is true")
        if not username:
            raise ConfigError(f"[{section}].username is required when imap.enabled is true")
        if not password_env:
            raise ConfigError(f"[{section}].password_env is required when imap.enabled is true")
    return ImapConfig(
        enabled=enabled,
        host=host,
        port=port,
        transport=transport,
        username=username,
        password_env=password_env,
        mailbox=mailbox,
        poll_seconds=poll_seconds,
        max_backoff_seconds=max_backoff_seconds,
        max_messages_per_poll=max_messages_per_poll,
        max_message_bytes=max_message_bytes,
        mark_seen=mark_seen,
        own_addresses=own_addresses,
    )


def load_config(path: str | os.PathLike[str] | None = None) -> SenderAppConfig:
    """Load and validate the TOML config file, refusing insecure permissions."""
    config_path = Path(path).expanduser() if path is not None else default_config_path()
    try:
        config_path = config_path.resolve()
    except OSError as exc:
        raise ConfigError("config path cannot be resolved") from exc
    if not config_path.is_file():
        raise ConfigError(f"config file not found: {config_path}")
    _check_permissions(config_path)
    try:
        raw = config_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"config file cannot be read: {config_path}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError("config file is not valid UTF-8 TOML") from exc
    if not isinstance(data, dict):
        raise ConfigError("config file must contain TOML tables")
    allowed_sections = {"control_plane", "sender", "provider", "worker", "imap"}
    unknown_sections = sorted(set(data) - allowed_sections)
    if unknown_sections:
        raise ConfigError(f"unknown section(s) in config: {', '.join(unknown_sections)}")
    return SenderAppConfig(
        control_plane=_parse_control_plane(data),
        sender=_parse_sender(data),
        provider=_parse_provider(data),
        worker=_parse_worker(data),
        imap=_parse_imap(data),
        path=config_path,
    )


def resolve_env_secret(name: str, env: dict[str, str], *, purpose: str) -> str:
    """Return the secret value from ``env[name]`` or raise a safe ConfigError."""
    value = env.get(name, "")
    if not value:
        raise ConfigError(f"{purpose} environment variable {name} is not set")
    return value


def check_state_dir_permissions(state_dir: Path) -> None:
    """Refuse a state directory that is group/world accessible or not a directory."""
    try:
        info = state_dir.stat()
    except OSError as exc:
        raise ConfigError(f"state_dir does not exist: {state_dir}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise ConfigError(f"state_dir is not a directory: {state_dir}")
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o077:
        raise ConfigError(
            f"state_dir {state_dir} must not be group/world accessible (mode {mode:04o})"
        )


def ensure_state_dir(state_dir: Path) -> None:
    """Create the state directory (0700) if absent and enforce its permissions."""
    if not state_dir.exists():
        try:
            state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise ConfigError(f"cannot create state_dir: {state_dir}") from exc
        try:
            os.chmod(state_dir, 0o700)
        except OSError as exc:
            raise ConfigError(f"cannot set state_dir permissions: {state_dir}") from exc
    check_state_dir_permissions(state_dir)
