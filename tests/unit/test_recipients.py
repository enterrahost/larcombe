"""G1 recipient-key derivation checks (ADR 0003 §2)."""

from __future__ import annotations

import pytest

from larcombe_core.recipients import (
    FREE_MAIL_SET_VERSION,
    derive_company_key,
    email_domain,
    is_corporate_domain,
    is_free_mail,
    registrable_domain,
)

pytestmark = pytest.mark.gate_g1


def test_email_domain_normalises() -> None:
    """Domain extraction trims and lowercases the address."""
    assert email_domain(" Person@Example.TEST ") == "example.test"
    assert email_domain("no-at-sign") == ""


def test_registrable_domain_handles_multi_label_suffixes() -> None:
    """co.za and co.uk domains keep three labels; plain domains keep two."""
    assert registrable_domain("mail.acme.co.za") == "acme.co.za"
    assert registrable_domain("acme.co.za") == "acme.co.za"
    assert registrable_domain("mail.acme.example") == "acme.example"
    assert registrable_domain("ACME.EXAMPLE.") == "acme.example"
    with pytest.raises(ValueError):
        registrable_domain("localhost")


def test_free_mail_set_is_curated_and_not_corporate() -> None:
    """Free-mail domains are recognised and never treated as company domains."""
    assert is_free_mail("Gmail.com")
    assert is_free_mail("googlemail.com")
    assert not is_free_mail("acme.example")
    assert is_corporate_domain("acme.example")
    assert not is_corporate_domain("gmail.com")
    assert not is_corporate_domain("localhost")
    assert FREE_MAIL_SET_VERSION


def test_company_key_derivation() -> None:
    """Corporate domains give d:, free-mail gives e:, and a curated alias wins."""
    email_hash = "f" * 64
    assert derive_company_key("a@acme.example", email_hash) == "d:acme.example"
    assert derive_company_key("a@mail.acme.example", email_hash) == "d:acme.example"
    assert derive_company_key("a@gmail.com", email_hash) == f"e:{email_hash}"
    assert derive_company_key("a@gmail.com", email_hash, "c:acme") == "c:acme"
    assert derive_company_key("a@acme.example", email_hash, "c:acme") == "c:acme"
    assert derive_company_key("a@localhost", email_hash) == f"e:{email_hash}"
