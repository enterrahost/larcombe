"""G7 unit checks: audit canonicalization/key ring, LC2 envelope, key files, public CSS."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import uuid
from datetime import UTC, datetime

import pytest
from cryptography.exceptions import InvalidTag

from larcombe_core.audit import _validate_snapshot
from larcombe_core.audit_chain import (
    GENESIS,
    AuditChainError,
    AuditKeyRing,
    canonical_row,
    chain_key_for,
    compute_hash,
    parse_anchor_file,
)
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.g6.unsubscribe import theme_css
from larcombe_core.secret_files import (
    enforce_dev_guard,
    enforce_key_distinctness,
    is_local_origin,
    read_secret_value,
)

pytestmark = pytest.mark.gate_g7

TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")


def _row(**overrides):
    row = {
        "id": 7,
        "tenant_id": TENANT,
        "actor_type": "user",
        "actor_id": "user-1",
        "action": "contact.create",
        "target_type": "contact",
        "target_id": "c-1",
        "before_json": None,
        "after_json": {"z": 1, "a": True, "company_key": "c:acme", "n": None},
        "reason": None,
        "request_id": "req-1",
        "ip": "2001:0db8:0:0:0:0:0:1",
        "user_agent": "pytest",
        "created_at": datetime(2026, 12, 30, 9, 0, 0, 123456, tzinfo=UTC),
    }
    row.update(overrides)
    return row


def test_canonical_row_golden_and_hash_formula() -> None:
    raw = canonical_row(_row())
    assert raw == (
        b'{"action":"contact.create","actor_id":"user-1","actor_type":"user",'
        b'"after_json":{"a":true,"company_key":"c:acme","n":null,"z":1},'
        b'"before_json":null,"created_at":"2026-12-30T09:00:00.123456Z",'
        b'"id":7,"ip":"2001:db8::1","reason":null,"request_id":"req-1",'
        b'"target_id":"c-1","target_type":"contact","tenant_id":'
        b'"11111111-1111-1111-1111-111111111111","user_agent":"pytest"}'
    )
    key = b"k" * 32
    digest = compute_hash(key, GENESIS, raw)
    expected = hmac.new(
        key, b"larcombe-audit-row-v1\n" + GENESIS + b"\n" + raw, hashlib.sha256
    ).digest()
    assert digest == expected and len(digest) == 32
    assert chain_key_for(None) == "global"
    assert chain_key_for(TENANT) == f"tenant:{TENANT}"


def test_canonical_rejects_float_unicode_surrogate_and_invalid_shapes() -> None:
    with pytest.raises(AuditChainError):
        canonical_row(_row(after_json={"n": 1.5}))
    with pytest.raises(AuditChainError):
        canonical_row(_row(created_at="not-a-date"))
    with pytest.raises(AuditChainError):
        canonical_row({k: v for k, v in _row().items() if k != "action"})
    with pytest.raises(TypeError):
        _validate_snapshot({"count": 1.5}, "after")
    assert _validate_snapshot({"count": 2, "outcome": "ok", "note": "é"}, "after")


def test_audit_key_ring_current_previous_and_duplicate(monkeypatch) -> None:
    k1 = base64.b64encode(b"1" * 32).decode()
    k2 = base64.b64encode(b"2" * 32).decode()
    monkeypatch.setenv("LARCOMBE_AUDIT_KEY", k2)
    monkeypatch.setenv("LARCOMBE_AUDIT_KEY_VERSION", "2")
    monkeypatch.setenv("LARCOMBE_AUDIT_PREVIOUS_KEYS", '{"1": "' + k1 + '"}')
    ring = AuditKeyRing.from_settings(Settings())
    assert ring.current_version == 2
    assert ring.versions == (1, 2)
    assert ring.key(1) == b"1" * 32 and ring.key(2) == b"2" * 32
    assert "key" not in repr(ring).lower().replace("keyring", "").replace("version", "")
    monkeypatch.setenv("LARCOMBE_AUDIT_PREVIOUS_KEYS", '{"2": "' + k1 + '"}')
    with pytest.raises(AuditChainError):
        AuditKeyRing.from_settings(Settings())


def test_key_file_loading_modes_and_dev_guard(tmp_path, monkeypatch) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_text(base64.b64encode(b"m" * 32).decode() + "\n")
    os.chmod(key_file, 0o600)
    assert read_secret_value(
        {"master_key_file": str(key_file)}, value_attr="master_key",
        file_attr="master_key_file",
        setting_name="LARCOMBE_MASTER_KEY", web_dir=tmp_path / "web",
    ) == base64.b64encode(b"m" * 32).decode()
    with pytest.raises(ValueError, match="both set"):
        read_secret_value(
            {"master_key": "x", "master_key_file": str(key_file)},
            value_attr="master_key", file_attr="master_key_file",
            setting_name="LARCOMBE_MASTER_KEY",
        )
    os.chmod(key_file, 0o644)
    with pytest.raises(ValueError, match="0600"):
        read_secret_value(
            {"master_key": None, "master_key_file": str(key_file)},
            value_attr="master_key", file_attr="master_key_file",
            setting_name="LARCOMBE_MASTER_KEY",
        )
    # Local origin allows test keys; non-local rejects dev/test ids and weak bytes.
    enforce_dev_guard(
        {"origin": "http://localhost:8000", "key_id": "test-key"},
        master_key=b"0" * 32, blind_index_key=b"1" * 32, audit_keys={1: b"9" * 32},
    )
    with pytest.raises(ValueError):
        enforce_dev_guard(
            {"origin": "https://mail.example.org", "key_id": "test-key"},
            master_key=b"0" * 32, blind_index_key=b"1" * 32, audit_keys={1: b"9" * 32},
        )
    with pytest.raises(ValueError):
        enforce_dev_guard(
            {"origin": "https://mail.example.org", "key_id": "prod-key-1"},
            master_key=b"z" * 32, blind_index_key=bytes(range(1, 33)),
            audit_keys={1: bytes(range(2, 34))},
        )
    # Missing origin is NOT local and therefore refuses dev/test keys.
    assert is_local_origin(None) is False and is_local_origin("") is False
    with pytest.raises(ValueError):
        enforce_dev_guard(
            {"origin": None, "key_id": "test-key"},
            master_key=b"0" * 32, blind_index_key=b"1" * 32, audit_keys={1: b"9" * 32},
        )
    same = base64.b64encode(b"a" * 32).decode()
    with pytest.raises(ValueError):
        enforce_key_distinctness(
            {"session_secret": same}, [b"a" * 32, b"b" * 32], [same, "YmJi"],
        )


class _FakeStore:
    def __init__(self):
        self.keys = {1: b"d" * 32, 2: b"e" * 32}
        self.active = 2
        self.created = False

    def load(self, tenant_id, version=None, *, create_active=False):
        if version is None:
            version = self.active
        if int(version) not in self.keys:
            raise KeyError(version)
        return int(version), self.keys[int(version)]

    def active_version(self, tenant_id, *, create_active=False):
        return self.active


def test_lc2_envelope_and_legacy_decrypt() -> None:
    store = _FakeStore()
    master = b"a" * 32
    cipher = FieldCipher(
        master_key=master, blind_index_key=b"b" * 32, key_id="legacy-1",
        key_version=1, key_store=store,
    )
    row_id = uuid.UUID("22222222-2222-2222-2222-222222222222")
    value = cipher.encrypt(
        "hello@example.test", tenant_id=TENANT, table="contacts",
        column="email_enc", row_id=row_id,
    )
    assert value.startswith(b"LC2")
    assert b"hello@example.test" not in value
    assert cipher.key_metadata(TENANT) == ("tenant-dek", 2)
    assert cipher.decrypt(
        value, tenant_id=TENANT, table="contacts", column="email_enc", row_id=row_id
    ) == "hello@example.test"
    # Moving to another tenant/column fails authentication or key lookup.
    with pytest.raises((InvalidTag, ValueError)):
        cipher.decrypt(
            value, tenant_id=uuid.uuid4(), table="contacts", column="email_enc", row_id=row_id
        )
    with pytest.raises(InvalidTag):
        cipher.decrypt(
            value, tenant_id=TENANT, table="contacts", column="first_name_enc", row_id=row_id
        )
    # Legacy ciphertext (no LC2 magic) remains readable by the runtime cipher.
    legacy = FieldCipher(master_key=master, blind_index_key=b"b" * 32, key_id="legacy-1")
    old = legacy.encrypt(
        "legacy@example.test", tenant_id=TENANT, table="contacts",
        column="email_enc", row_id=row_id,
    )
    assert not old.startswith(b"LC2")
    assert cipher.decrypt(
        old, tenant_id=TENANT, table="contacts", column="email_enc", row_id=row_id
    ) == "legacy@example.test"
    # Global identity always uses the legacy path even with a store.
    global_value = cipher.encrypt(
        "admin@example.test", tenant_id="global", table="users",
        column="email_enc", row_id=row_id,
    )
    assert not global_value.startswith(b"LC2")
    assert cipher.key_metadata("global") == ("legacy-1", 1)


def test_theme_css_is_self_contained_base_plus_accent() -> None:
    css = theme_css("#123456")
    for selector in (
        "[data-lc-component='skip-link']", "[data-lc-component='card']",
        "[data-lc-component='eyebrow']", "[data-lc-component='muted']",
        "[data-lc-component='alert']", "[data-lc-component='hint']",
        "form[data-lc-form='unsubscribe-confirm']", "button:focus-visible",
        "@media (max-width:32rem)",
    ):
        assert selector in css, selector
    assert "#123456" in css
    assert "/static/" not in css and "url(" not in css
    assert "#123456" not in theme_css("not-a-color")


def test_anchor_file_requires_row_count_and_nonempty_chains(tmp_path) -> None:
    assert parse_anchor_file(
        '{"chains":[{"chain_key":"global","last_id":1,"last_hash":"00",'
        '"row_count":1,"captured_at":"now"}]}'
    )[0]["row_count"] == 1
    with pytest.raises(AuditChainError, match="required fields"):
        parse_anchor_file(
            '{"chains":[{"chain_key":"global","last_id":1,"last_hash":"00"}]}'
        )
    with pytest.raises(AuditChainError, match="no chains"):
        parse_anchor_file('{"chains":[]}')
