"""Per-tenant DEK storage/wrapping and runtime cipher construction (ADR 0009 §3)."""

from __future__ import annotations

import base64
import os
import uuid
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from larcombe_core.audit_chain import AuditKeyRing
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.secret_files import (
    decode_key,
    enforce_dev_guard,
    enforce_key_distinctness,
    read_secret_value,
)

KEY_SIZE = 32
TENANT_DEK_KEY_ID = "tenant-dek"


class KeyStoreError(RuntimeError):
    """Secret-free tenant key store error."""


class TenantKeyStore:
    """Wraps/unwraps tenant DEKs under the legacy master key and caches unwrapped keys."""

    def __init__(
        self,
        *,
        engine: Engine,
        master_key: bytes,
        master_key_id: str,
        master_key_version: int,
        cache_size: int = 128,
    ) -> None:
        if len(master_key) != KEY_SIZE:
            raise KeyStoreError("master key must be 32 bytes")
        self.engine = engine
        self._master_key = master_key
        self.master_key_id = master_key_id
        self.master_key_version = master_key_version
        self._cache_size = max(8, cache_size)
        self._cache: OrderedDict[tuple[str, int], bytes] = OrderedDict()

    def _cache_get(self, key: tuple[str, int]) -> bytes | None:
        value = self._cache.get(key)
        if value is not None:
            self._cache.move_to_end(key)
        return value

    def _cache_put(self, key: tuple[str, int], value: bytes) -> None:
        self._cache[key] = value
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    def _wrap(self, tenant_id: uuid.UUID, version: int, dek: bytes) -> bytes:
        aad = (
            f"{tenant_id}|tenant_data_keys|{version}|wrap|"
            f"{self.master_key_id}|{self.master_key_version}"
        ).encode()
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._master_key).encrypt(nonce, dek, aad)
        return nonce + ciphertext

    def _unwrap(self, row: Any, tenant_id: uuid.UUID, version: int) -> bytes:
        if (
            str(row["wrap_key_id"]) != self.master_key_id
            or int(row["wrap_key_version"]) != self.master_key_version
        ):
            raise KeyStoreError("tenant data key was wrapped by an unknown master key")
        wrapped = bytes(row["wrapped_key"])
        if len(wrapped) != 60:
            raise KeyStoreError("wrapped tenant data key has invalid length")
        aad = (
            f"{tenant_id}|tenant_data_keys|{version}|wrap|"
            f"{row['wrap_key_id']}|{row['wrap_key_version']}"
        ).encode()
        try:
            return AESGCM(self._master_key).decrypt(wrapped[:12], wrapped[12:], aad)
        except InvalidTag:
            raise KeyStoreError("tenant data key unwrap authentication failed") from None

    def _create_active(self, session: Session, tenant_id: uuid.UUID) -> Any:
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"larcombe:dek:{tenant_id}"},
        )
        row = session.execute(
            text(
                "SELECT tenant_id, key_version, wrapped_key, wrap_key_id, "
                "wrap_key_version, state FROM public.tenant_data_keys "
                "WHERE tenant_id = :tid AND state = 'active'"
            ),
            {"tid": tenant_id},
        ).mappings().first()
        if row is not None:
            return row
        existing_versions = session.execute(
            text(
                "SELECT key_version FROM public.tenant_data_keys WHERE tenant_id = :tid "
                "ORDER BY key_version"
            ),
            {"tid": tenant_id},
        ).scalars().all()
        version = (max(existing_versions) + 1) if existing_versions else 1
        dek = os.urandom(KEY_SIZE)
        wrapped = self._wrap(tenant_id, version, dek)
        try:
            session.execute(
                text(
                    "INSERT INTO public.tenant_data_keys "
                    "(tenant_id, key_version, wrapped_key, wrap_key_id, wrap_key_version, "
                    "state, created_at, activated_at) VALUES "
                    "(:tid, :ver, :wrapped, :kid, :kver, 'active', :now, :now)"
                ),
                {
                    "tid": tenant_id,
                    "ver": version,
                    "wrapped": wrapped,
                    "kid": self.master_key_id,
                    "kver": self.master_key_version,
                    "now": datetime.now(UTC),
                },
            )
            session.commit()
        except IntegrityError:
            session.rollback()
        row = session.execute(
            text(
                "SELECT tenant_id, key_version, wrapped_key, wrap_key_id, "
                "wrap_key_version, state FROM public.tenant_data_keys "
                "WHERE tenant_id = :tid AND state = 'active'"
            ),
            {"tid": tenant_id},
        ).mappings().one()
        return row

    def load(
        self, tenant_id: object, version: int | None = None, *,
        create_active: bool = False,
    ) -> tuple[int, bytes]:
        """Return (version, unwrapped DEK) for a tenant; decrypt never creates."""
        try:
            tid = uuid.UUID(str(tenant_id))
        except (ValueError, TypeError):
            raise KeyStoreError("tenant data keys require a valid tenant UUID") from None
        if version is not None:
            cached = self._cache_get((str(tid), int(version)))
            if cached is not None:
                return int(version), cached
        with Session(self.engine) as session:
            bind_tenant(session, tid)
            if version is None:
                row = session.execute(
                    text(
                        "SELECT tenant_id, key_version, wrapped_key, wrap_key_id, "
                        "wrap_key_version, state FROM public.tenant_data_keys "
                        "WHERE tenant_id = :tid AND state = 'active'"
                    ),
                    {"tid": tid},
                ).mappings().first()
                if row is None:
                    if not create_active:
                        raise KeyStoreError("tenant has no active data key")
                    row = self._create_active(session, tid)
            else:
                row = session.execute(
                    text(
                        "SELECT tenant_id, key_version, wrapped_key, wrap_key_id, "
                        "wrap_key_version, state FROM public.tenant_data_keys "
                        "WHERE tenant_id = :tid AND key_version = :ver"
                    ),
                    {"tid": tid, "ver": int(version)},
                ).mappings().first()
                if row is None:
                    raise KeyStoreError(f"tenant data key version {version} not found")
            ver = int(row["key_version"])
            cached = self._cache_get((str(tid), ver))
            if cached is not None:
                return ver, cached
            dek = self._unwrap(row, tid, ver)
            if len(dek) != KEY_SIZE:
                raise KeyStoreError("unwrapped tenant data key has invalid length")
            self._cache_put((str(tid), ver), dek)
            return ver, dek

    def active_version(self, tenant_id: object, *, create_active: bool = False) -> int:
        return self.load(tenant_id, None, create_active=create_active)[0]

    def rotate(self, tenant_id: object) -> tuple[int, bytes]:
        """Create the next active DEK and retire the old active key atomically."""
        tid = uuid.UUID(str(tenant_id))
        with Session(self.engine) as session:
            bind_tenant(session, tid)
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"larcombe:dek:{tid}"},
            )
            rows = session.execute(
                text(
                    "SELECT key_version, state FROM public.tenant_data_keys "
                    "WHERE tenant_id = :tid ORDER BY key_version"
                ),
                {"tid": tid},
            ).mappings().all()
            if not rows:
                raise KeyStoreError("tenant has no data key to rotate; initialize it first")
            active = [r for r in rows if r["state"] == "active"]
            if len(active) != 1:
                raise KeyStoreError("tenant must have exactly one active data key")
            new_version = max(int(r["key_version"]) for r in rows) + 1
            now = datetime.now(UTC)
            session.execute(
                text(
                    "UPDATE public.tenant_data_keys SET state = 'retired', retired_at = :now "
                    "WHERE tenant_id = :tid AND state = 'active'"
                ),
                {"tid": tid, "now": now},
            )
            dek = os.urandom(KEY_SIZE)
            wrapped = self._wrap(tid, new_version, dek)
            session.execute(
                text(
                    "INSERT INTO public.tenant_data_keys "
                    "(tenant_id, key_version, wrapped_key, wrap_key_id, wrap_key_version, "
                    "state, created_at, activated_at) VALUES "
                    "(:tid, :ver, :wrapped, :kid, :kver, 'active', :now, :now)"
                ),
                {
                    "tid": tid, "ver": new_version, "wrapped": wrapped,
                    "kid": self.master_key_id, "kver": self.master_key_version,
                    "now": now,
                },
            )
            session.commit()
        self._cache_put((str(tid), new_version), dek)
        return new_version, dek


def build_field_cipher(
    settings: Any,
    engine: Engine | None = None,
    *,
    legacy_only: bool = False,
    require_audit: bool = True,
):
    """Build the runtime FieldCipher (with TenantKeyStore) and audit key ring."""
    from larcombe_core.crypto import FieldCipher

    master_text = read_secret_value(
        settings, value_attr="master_key", file_attr="master_key_file",
        setting_name="LARCOMBE_MASTER_KEY",
    )
    blind_text = read_secret_value(
        settings, value_attr="blind_index_key", file_attr="blind_index_key_file",
        setting_name="LARCOMBE_BLIND_INDEX_KEY",
    )
    if master_text is None:
        raise ValueError("LARCOMBE_MASTER_KEY is not set")
    if blind_text is None:
        raise ValueError("LARCOMBE_BLIND_INDEX_KEY is not set")
    master_key = decode_key(master_text, setting="LARCOMBE_MASTER_KEY")
    blind_key = decode_key(blind_text, setting="LARCOMBE_BLIND_INDEX_KEY")
    if master_key == blind_key:
        raise ValueError("the blind-index key must differ from the encryption key")
    key_id = str(getattr(settings, "key_id", "dev-key-1"))
    key_version = int(getattr(settings, "key_version", 1))
    audit_ring: AuditKeyRing | None = None
    try:
        audit_ring = AuditKeyRing.from_settings(settings)
    except Exception:
        if require_audit:
            raise
    if audit_ring is not None:
        all_keys = [master_key, blind_key, *[audit_ring.key(v) for v in audit_ring.versions]]
        if len(set(all_keys)) != len(all_keys):
            raise ValueError("master, blind-index and audit keys must be pairwise distinct")
        enforce_key_distinctness(
            settings, all_keys,
            [
                master_text, blind_text,
                *[
                    base64.b64encode(audit_ring.key(v)).decode("ascii")
                    for v in audit_ring.versions
                ],
            ],
        )
        enforce_dev_guard(
            settings, master_key=master_key, blind_index_key=blind_key,
            audit_keys={v: audit_ring.key(v) for v in audit_ring.versions},
        )
    else:
        enforce_dev_guard(
            settings, master_key=master_key, blind_index_key=blind_key, audit_keys={}
        )
    store = (
        TenantKeyStore(
            engine=engine, master_key=master_key, master_key_id=key_id,
            master_key_version=key_version,
        )
        if engine is not None and not legacy_only else None
    )
    cipher = FieldCipher(
        master_key=master_key, blind_index_key=blind_key,
        key_id=key_id, key_version=key_version,
        blind_index_version=str(getattr(settings, "blind_index_key_version", "1")),
        key_store=store,
    )
    return cipher, audit_ring
