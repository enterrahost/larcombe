"""Field-level encryption and blind indexes for tenant data.

Each field value is encrypted with AES-256-GCM under a fresh random 96-bit
nonce. The associated data binds a ciphertext to its tenant, table, column
and row id, so moving a value to another row, column or tenant fails
authentication. The email blind index uses a separate HMAC-SHA256 key and is
never the encryption key.

The ciphertext value stored in a ``bytea`` column is ``nonce || ciphertext``
(the GCM tag is part of the ciphertext). ``key_id`` and ``key_version`` are
stored in row columns by the caller so G7 can rotate keys without rewriting
this format.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import struct
from collections.abc import Mapping
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from larcombe_core.config import Settings
from larcombe_core.secret_files import (
    decode_key,
    enforce_dev_guard,
    enforce_key_distinctness,
    read_secret_value,
)

NONCE_SIZE = 12
KEY_SIZE = 32


def _decode_key(encoded: str, *, setting: str) -> bytes:
    """Decode one base64 32-byte key, raising a non-secret error otherwise."""
    try:
        key = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{setting} must be base64-encoded") from exc
    if len(key) != KEY_SIZE:
        raise ValueError(f"{setting} must decode to {KEY_SIZE} bytes")
    return key


class FieldCipher:
    """AES-256-GCM field cipher plus the separate email blind-index key."""

    def __init__(
        self,
        *,
        master_key: bytes,
        blind_index_key: bytes,
        key_id: str = "dev-key-1",
        key_version: int = 1,
        blind_index_version: str = "1",
        key_store=None,
    ) -> None:
        if len(master_key) != KEY_SIZE:
            raise ValueError(f"master_key must be {KEY_SIZE} bytes")
        if len(blind_index_key) != KEY_SIZE:
            raise ValueError(f"blind_index_key must be {KEY_SIZE} bytes")
        if hmac.compare_digest(master_key, blind_index_key):
            raise ValueError("the blind-index key must differ from the encryption key")
        self._master_key = master_key
        self._blind_index_key = blind_index_key
        self.key_id = key_id
        self.key_version = key_version
        self.blind_index_version = blind_index_version
        self._key_store = key_store

    @classmethod
    def from_settings(cls, settings: Mapping[str, object] | None = None) -> FieldCipher:
        """Build a cipher from environment-backed settings.

        ``settings`` may be supplied by a caller that already loaded them;
        otherwise the process environment is read through ``Settings``.
        """
        resolved: Settings | Mapping[str, object]
        if settings is None:
            resolved = Settings()
        else:
            resolved = settings

        key_id = (
            str(resolved.get("key_id", "dev-key-1"))
            if isinstance(resolved, Mapping)
            else str(getattr(resolved, "key_id", "dev-key-1"))
        )
        key_version = (
            int(resolved.get("key_version", 1))
            if isinstance(resolved, Mapping)
            else int(getattr(resolved, "key_version", 1))
        )
        master_text = read_secret_value(
            resolved, value_attr="master_key", file_attr="master_key_file",
            setting_name="LARCOMBE_MASTER_KEY",
        )
        if master_text is None:
            raise ValueError("LARCOMBE_MASTER_KEY is not set")
        blind_text = read_secret_value(
            resolved, value_attr="blind_index_key", file_attr="blind_index_key_file",
            setting_name="LARCOMBE_BLIND_INDEX_KEY",
        )
        if blind_text is None:
            raise ValueError("LARCOMBE_BLIND_INDEX_KEY is not set")
        master_key = decode_key(master_text, setting="LARCOMBE_MASTER_KEY")
        blind_key = decode_key(blind_text, setting="LARCOMBE_BLIND_INDEX_KEY")
        enforce_dev_guard(
            resolved, master_key=master_key, blind_index_key=blind_key, audit_keys={}
        )
        enforce_key_distinctness(resolved, [master_key, blind_key], [master_text, blind_text])
        return cls(
            master_key=master_key,
            blind_index_key=blind_key,
            key_id=key_id,
            key_version=key_version,
            blind_index_version=str(
                resolved.get("blind_index_key_version", "1")
                if isinstance(resolved, Mapping)
                else getattr(resolved, "blind_index_key_version", "1")
            ),
        )

    @staticmethod
    def _aad(*, tenant_id: UUID | str, table: str, column: str, row_id: UUID | str) -> bytes:
        """Build the associated data that binds a ciphertext to its location."""
        return f"{tenant_id}|{table}|{column}|{row_id}".encode()

    def encrypt(
        self,
        plaintext: str,
        *,
        tenant_id: UUID | str,
        table: str,
        column: str,
        row_id: UUID | str,
    ) -> bytes:
        """Encrypt one field value with a fresh nonce and its location-bound AAD."""
        if self._key_store is not None and str(tenant_id) != "global":
            version, dek = self._key_store.load(tenant_id, None, create_active=True)
            key_id = "tenant-dek"
            nonce = os.urandom(NONCE_SIZE)
            aad = (
                f"{tenant_id}|{table}|{column}|{row_id}|dek|{key_id}|{version}"
            ).encode()
            key_id_bytes = key_id.encode("utf-8")
            ciphertext = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
            return (
                b"LC2" + struct.pack(">I", int(version))
                + struct.pack(">H", len(key_id_bytes)) + key_id_bytes
                + nonce + ciphertext
            )
        nonce = os.urandom(NONCE_SIZE)
        aad = self._aad(tenant_id=tenant_id, table=table, column=column, row_id=row_id)
        ciphertext = AESGCM(self._master_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return nonce + ciphertext

    def decrypt(
        self,
        value: bytes,
        *,
        tenant_id: UUID | str,
        table: str,
        column: str,
        row_id: UUID | str,
    ) -> str:
        """Decrypt one field value, failing authentication on the wrong key or AAD."""
        if value.startswith(b"LC2"):
            if self._key_store is None:
                raise ValueError("LC2 ciphertext requires a runtime key store")
            if len(value) < 9:
                raise ValueError("LC2 envelope is truncated")
            version = struct.unpack(">I", value[3:7])[0]
            key_len = struct.unpack(">H", value[7:9])[0]
            if key_len == 0 or key_len > 64 or len(value) < 9 + key_len + NONCE_SIZE:
                raise ValueError("LC2 envelope is malformed")
            key_id = value[9:9 + key_len].decode("utf-8")
            if key_id != "tenant-dek":
                raise ValueError("LC2 envelope has an unknown key id")
            if str(tenant_id) == "global":
                raise ValueError("LC2 tenant envelope cannot be used for global AAD")
            nonce = value[9 + key_len:9 + key_len + NONCE_SIZE]
            ciphertext = value[9 + key_len + NONCE_SIZE:]
            if len(ciphertext) < 16:
                raise ValueError("LC2 envelope ciphertext is truncated")
            try:
                _version, dek = self._key_store.load(
                    tenant_id, int(version), create_active=False
                )
            except Exception as exc:
                raise ValueError("tenant data key is unavailable") from exc
            aad = (
                f"{tenant_id}|{table}|{column}|{row_id}|dek|{key_id}|{version}"
            ).encode()
            plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad)
            return plaintext.decode("utf-8")
        if len(value) < NONCE_SIZE:
            raise ValueError("ciphertext is shorter than a nonce")
        nonce, ciphertext = value[:NONCE_SIZE], value[NONCE_SIZE:]
        aad = self._aad(tenant_id=tenant_id, table=table, column=column, row_id=row_id)
        plaintext = AESGCM(self._master_key).decrypt(nonce, ciphertext, aad)
        return plaintext.decode("utf-8")

    def key_metadata(self, tenant_id: object) -> tuple[str, int]:
        """Return the (key_id, key_version) to store on a newly created row."""
        if self._key_store is not None and str(tenant_id) != "global":
            version = self._key_store.active_version(tenant_id, create_active=True)
            return "tenant-dek", int(version)
        return self.key_id, self.key_version

    def blind_index(self, value: str) -> str:
        """Return the lowercase hex HMAC-SHA256 blind index of a normalised value."""
        return hmac.new(self._blind_index_key, value.encode("utf-8"), hashlib.sha256).hexdigest()

    def email_hash(self, email: str) -> str:
        """Return the email blind index used for exact-email facts."""
        return self.blind_index(normalise_email(email))


def normalise_email(email: str) -> str:
    """Return the canonical email form: trimmed and lowercased."""
    return email.strip().lower()
