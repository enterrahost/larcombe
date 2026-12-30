"""G1 crypto checks: AES-256-GCM field cipher and the separate blind index."""

from __future__ import annotations

import base64
import uuid

import pytest
from cryptography.exceptions import InvalidTag

from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher, normalise_email

pytestmark = pytest.mark.gate_g1

TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
ROW = uuid.UUID("22222222-2222-2222-2222-222222222222")


@pytest.fixture
def cipher() -> FieldCipher:
    return FieldCipher(
        master_key=b"a" * 32,
        blind_index_key=b"b" * 32,
        key_id="dev-key-1",
        key_version=3,
    )


def _encrypt(cipher: FieldCipher, text: str = "hello@example.test") -> bytes:
    return cipher.encrypt(
        text, tenant_id=TENANT, table="contacts", column="email_enc", row_id=ROW
    )


def test_encrypt_decrypt_round_trip(cipher: FieldCipher) -> None:
    """A field value round-trips and the cipher exposes its key id and version."""
    value = _encrypt(cipher)
    assert cipher.decrypt(
        value, tenant_id=TENANT, table="contacts", column="email_enc", row_id=ROW
    ) == "hello@example.test"
    assert cipher.key_id == "dev-key-1"
    assert cipher.key_version == 3


def test_fresh_nonce_makes_every_ciphertext_differ(cipher: FieldCipher) -> None:
    """The same plaintext in the same location encrypts differently every time."""
    first = _encrypt(cipher)
    second = _encrypt(cipher)
    assert first != second
    assert len(first) == 12 + len("hello@example.test") + 16


def test_ciphertext_does_not_contain_plaintext(cipher: FieldCipher) -> None:
    """Raw ciphertext bytes never contain the plaintext."""
    assert b"hello@example.test" not in _encrypt(cipher)


def test_wrong_key_fails_authentication(cipher: FieldCipher) -> None:
    """A different encryption key cannot decrypt the ciphertext."""
    other = FieldCipher(master_key=b"c" * 32, blind_index_key=b"b" * 32)
    with pytest.raises(InvalidTag):
        other.decrypt(
            _encrypt(cipher), tenant_id=TENANT, table="contacts", column="email_enc", row_id=ROW
        )


@pytest.mark.parametrize(
    ("tenant_id", "table", "column", "row_id"),
    [
        (uuid.UUID("33333333-3333-3333-3333-333333333333"), "contacts", "email_enc", ROW),
        (TENANT, "messages", "email_enc", ROW),
        (TENANT, "contacts", "first_name_enc", ROW),
        (TENANT, "contacts", "email_enc", uuid.UUID("44444444-4444-4444-4444-444444444444")),
    ],
)
def test_wrong_aad_location_fails(
    cipher: FieldCipher, tenant_id: uuid.UUID, table: str, column: str, row_id: uuid.UUID
) -> None:
    """Moving a ciphertext to another tenant, table, column or row fails."""
    with pytest.raises(InvalidTag):
        cipher.decrypt(
            _encrypt(cipher), tenant_id=tenant_id, table=table, column=column, row_id=row_id
        )


def test_blind_index_matches_normalised_email_and_uses_separate_key(cipher: FieldCipher) -> None:
    """The email blind index is stable, normalises case and differs from the cipher key."""
    h1 = cipher.email_hash("  Person@Example.TEST ")
    h2 = cipher.email_hash("person@example.test")
    assert h1 == h2
    assert len(h1) == 64
    assert normalise_email("  Person@Example.TEST ") == "person@example.test"
    other = FieldCipher(master_key=b"a" * 32, blind_index_key=b"d" * 32)
    assert other.email_hash("person@example.test") != h1
    assert cipher.blind_index("person@example.test") == h1
    assert cipher.blind_index("person@example.test") != cipher.blind_index("other@example.test")


def test_cipher_rejects_equal_keys_and_bad_lengths() -> None:
    """The blind-index key must differ from the encryption key and both must be 32 bytes."""
    with pytest.raises(ValueError):
        FieldCipher(master_key=b"a" * 32, blind_index_key=b"a" * 32)
    with pytest.raises(ValueError):
        FieldCipher(master_key=b"short", blind_index_key=b"b" * 32)
    with pytest.raises(ValueError):
        FieldCipher(master_key=b"a" * 32, blind_index_key=b"short")


def test_from_settings_reads_base64_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings decode base64 keys, expose a key id/version and never print secrets."""
    master = base64.b64encode(b"m" * 32).decode()
    blind = base64.b64encode(b"b" * 32).decode()
    monkeypatch.setenv("LARCOMBE_MASTER_KEY", master)
    monkeypatch.setenv("LARCOMBE_BLIND_INDEX_KEY", blind)
    monkeypatch.setenv("LARCOMBE_KEY_ID", "test-key")
    monkeypatch.setenv("LARCOMBE_KEY_VERSION", "2")
    monkeypatch.setenv("LARCOMBE_ORIGIN", "http://localhost:8000")
    cipher = FieldCipher.from_settings(Settings())
    assert cipher.key_id == "test-key"
    assert cipher.key_version == 2
    assert "mmmm" not in repr(Settings())
    assert "not set" not in repr(Settings())


def test_from_settings_requires_both_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing key raises a clear, secret-free error."""
    monkeypatch.delenv("LARCOMBE_MASTER_KEY", raising=False)
    monkeypatch.delenv("LARCOMBE_BLIND_INDEX_KEY", raising=False)
    monkeypatch.setenv("LARCOMBE_ORIGIN", "http://localhost:8000")
    with pytest.raises(ValueError, match="LARCOMBE_MASTER_KEY"):
        FieldCipher.from_settings(Settings())
