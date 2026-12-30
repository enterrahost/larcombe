"""Secret loading from environment settings or 0600 files, with dev-key guards."""

from __future__ import annotations

import base64
import binascii
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from larcombe_core.config import REPO_ROOT

KEY_SIZE = 32
DEV_KEY_IDS = frozenset({"dev-key-1", "test-key", "e2e-key-1"})


def _setting(settings: Any, name: str, default: Any = None) -> Any:
    if isinstance(settings, dict):
        return settings.get(name, default)
    return getattr(settings, name, default)


def _secret_text(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "get_secret_value"):
        value = value.get_secret_value()
    text = str(value).strip()
    return text or None


def read_secret_value(
    settings: Any,
    *,
    value_attr: str,
    file_attr: str,
    setting_name: str,
    web_dir: Path | None = None,
) -> str | None:
    """Resolve an env or _FILE secret; both set or an unsafe file is an error."""
    value = _secret_text(_setting(settings, value_attr))
    file_value = _setting(settings, file_attr)
    if value is not None and file_value not in (None, ""):
        raise ValueError(f"{setting_name} and {setting_name}_FILE are both set")
    if value is not None:
        return value
    if file_value in (None, ""):
        return None
    path = Path(file_value).expanduser()
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{setting_name}_FILE must be a regular file: {path}")
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError(f"{setting_name}_FILE must be mode 0600: {path}")
        resolved = path.resolve()
        web = web_dir if web_dir is not None else _setting(settings, "web_dir")
        if web is not None:
            web_resolved = Path(web).expanduser().resolve()
            if resolved == web_resolved or web_resolved in resolved.parents:
                raise ValueError(f"{setting_name}_FILE must be outside the web root")
        repo = Path(REPO_ROOT).resolve()
        if resolved == repo or repo in resolved.parents:
            raise ValueError(f"{setting_name}_FILE must be outside the repository")
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"{setting_name}_FILE could not be read: {path}") from exc
    if not text:
        raise ValueError(f"{setting_name}_FILE is empty: {path}")
    return text


def decode_key(encoded: str, *, setting: str) -> bytes:
    try:
        key = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{setting} must be base64-encoded") from exc
    if len(key) != KEY_SIZE:
        raise ValueError(f"{setting} must decode to {KEY_SIZE} bytes")
    return key


def is_local_origin(origin: object) -> bool:
    if not isinstance(origin, str) or not origin.strip():
        return False
    parsed = urlsplit(origin.strip())
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1", "testserver"}


def is_dev_key_id(key_id: str) -> bool:
    lowered = key_id.strip().lower()
    return lowered in DEV_KEY_IDS or lowered.startswith("dev-")


def is_weak_key_bytes(key: bytes) -> bool:
    # Deterministic fixture keys are a single repeated byte; never accept those
    # outside a local/test origin.
    return len(set(key)) == 1


def enforce_dev_guard(
    settings: Any,
    *,
    master_key: bytes,
    blind_index_key: bytes,
    audit_keys: dict[int, bytes],
) -> None:
    origin = _setting(settings, "origin")
    if is_local_origin(origin):
        return
    key_id = str(_setting(settings, "key_id", "dev-key-1"))
    if is_dev_key_id(key_id):
        raise ValueError("development/test key id is refused outside a local origin")
    for name, key in (
        ("master key", master_key),
        ("blind-index key", blind_index_key),
        *((f"audit key version {v}", k) for v, k in audit_keys.items()),
    ):
        if is_weak_key_bytes(key):
            raise ValueError(f"deterministic development {name} is refused outside a local origin")


def secret_values(settings: Any) -> list[bytes]:
    """Return raw bytes of session/worker/secrets that must not equal a data key."""
    values: list[bytes] = []
    for attr in ("session_secret", "worker_token_secret"):
        raw = _secret_text(_setting(settings, attr))
        if raw:
            values.append(raw.encode("utf-8"))
            try:
                decoded = base64.b64decode(raw, validate=True)
            except Exception:
                decoded = b""
            if decoded:
                values.append(decoded)
    return values


def enforce_key_distinctness(settings: Any, keys: list[bytes], encoded: list[str]) -> None:
    """Reject data/audit keys equal to session/worker secrets or each other."""
    if len(set(keys)) != len(keys):
        raise ValueError("master, blind-index and audit keys must be pairwise distinct")
    secrets = secret_values(settings)
    for key in keys:
        if key in secrets:
            raise ValueError("data/audit keys must differ from session and worker secrets")
    if len(set(encoded)) != len(encoded):
        raise ValueError("master, blind-index and audit keys must be pairwise distinct")
