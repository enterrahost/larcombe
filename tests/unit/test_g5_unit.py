"""G5 unit checks: templates, pacing, tokens, delivery validation and retry math."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from larcombe_core.config import Settings
from larcombe_core.g5 import pacing, templates
from larcombe_core.g5.campaigns import G5Error, campaign_kind
from larcombe_core.g5.delivery import (
    sanitize_error,
    validate_delivery_payload,
)
from larcombe_core.g5.tokens import (
    hash_worker_token,
    new_worker_token,
    normalise_scopes,
    parse_bearer,
    token_hint,
)
from larcombe_core.g5.worker_api import ApiError, _read_json

pytestmark = pytest.mark.gate_g5


class _FakeCipher:
    def decrypt(self, value, **kwargs):
        return value.decode("utf-8")


def _policy(config=None):
    return SimpleNamespace(config_json=config or {
        "legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street",
        "opt_out_line": "Reply STOP to opt out",
    })


def _tenant():
    return SimpleNamespace(
        legal_name="Tenant Legal", display_name="Tenant Display",
        registration_number=None, address=None, sending_domains=["acme.example"],
    )


def _contact(first="Ann", company="Acme"):
    return SimpleNamespace(
        id=1, tenant_id="t", first_name_enc=first.encode() if first else None,
        company_enc=company.encode() if company else None,
    )


def _render(template, *, first="Ann", company="Acme", config=None):
    return templates.render_message(
        template, tenant=_tenant(), policy=_policy(config), contact=_contact(first, company),
        cipher=_FakeCipher(),
    )


def test_template_validation_and_render_footer_fallbacks() -> None:
    rendered = _render(
        {"subject": "A question about {{company}}", "body": "Hello {{ first_name }},\nWe write."}
    )
    assert rendered.subject == "A question about Acme"
    assert rendered.body == (
        "Hello Ann,\nWe write.\n\n--\nAcme (Pty) Ltd\n1 Test Street\nReply STOP to opt out"
    )
    assert rendered.letter_body == rendered.body and rendered.within_bounds
    fallback = _render(
        {
            "subject": "Hello {{first_name}}",
            "body": "About {{company}} and {{legal_name}} by {{sender_name}}",
        },
        first="", company="",
    )
    assert fallback.subject == "Hello there"
    assert "your company" in fallback.body
    assert set(fallback.fallbacks) == {"first_name", "company"}
    polite = _render({"subject": "Hi", "body": "Hello."}, first="", company="")
    assert polite.fallbacks == ()


@pytest.mark.parametrize(
    "template",
    [
        {}, {"subject": "x"}, {"subject": "x", "body": "y", "extra": "z"},
        {"subject": 1, "body": "y"}, {"subject": "", "body": "y"},
        {"subject": "x", "body": "y" * 10001}, {"subject": "x" * 201, "body": "y"},
        {"subject": "{{unknown}}", "body": "y"}, {"subject": "{{ first_name", "body": "y"},
        {"subject": "x", "body": "stray }} brace"},
    ],
)
def test_template_rejects_invalid_schema_variables_and_limits(template) -> None:
    with pytest.raises(templates.TemplateError):
        templates.validate_template(template)


def test_rendered_bound_flags_do_not_raise() -> None:
    rendered = _render({"subject": "Hi", "body": "{{company}}"}, company="x" * 10001)
    assert rendered.body_ok is False and rendered.subject_ok is True


def test_merge_values_are_literal_and_never_reexpanded() -> None:
    rendered = _render(
        {"subject": "Hello {{first_name}}", "body": "About {{company}}."},
        first="{{x}}", company="{{ legal_name }}",
    )
    assert rendered.subject == "Hello {{x}}"
    assert rendered.body.startswith("About {{ legal_name }}.")


def test_g5_settings_ranges_and_presets_are_validated() -> None:
    valid = Settings()
    assert valid.hourly_pace == 20 and valid.lease_seconds == 120
    for bad in (
        {"hourly_pace": 25},
        {"daily_cap": 0},
        {"daily_cap": 10_001},
        {"lease_seconds": 10},
        {"lease_seconds": 3601},
        {"delivery_max_attempts": 0},
        {"delivery_max_attempts": 6},
        {"worker_rate_limit_per_minute": 0},
        {"worker_rate_limit_per_minute": 601},
        {"tenant_timezone": "Not/AZone"},
    ):
        with pytest.raises(ValidationError):
            Settings(**bad)


def test_worker_body_reader_streams_and_aborts_without_full_buffer() -> None:
    class FakeRequest:
        headers = {"content-type": "application/json"}

        async def body(self):
            raise AssertionError("request.body() must not be used")

        async def stream(self):
            yield b"[" + b" " * 40000
            yield b" " * 40000 + b"]"

    with pytest.raises(ApiError) as excinfo:
        asyncio.run(_read_json(FakeRequest()))
    assert excinfo.value.status_code == 413


def test_sender_identity_precedence_and_campaign_kind() -> None:
    from larcombe_core.g5.identity import resolve_sender_identity

    identity = resolve_sender_identity(_tenant(), _policy())
    assert identity["legal_name"] == "Acme (Pty) Ltd"
    assert identity["sender_name"] == "Tenant Display"
    assert resolve_sender_identity(
        _tenant(), _policy({"sender_name": "Policy Sender"})
    )["sender_name"] == "Policy Sender"
    assert campaign_kind(
        SimpleNamespace(requires=frozenset({"ledger.one_shot"}))
    ) == "consent_request"
    assert campaign_kind(SimpleNamespace(requires=frozenset({"audit.append"}))) == "sequence"


def test_pacing_presets_and_backoff() -> None:
    assert pacing.spacing_seconds(20) == 180
    assert pacing.spacing_seconds(50) == 72
    assert pacing.spacing_seconds(100) == 36
    with pytest.raises(ValueError):
        pacing.spacing_seconds(25)
    for bad in (0, 10001, True):
        with pytest.raises(ValueError):
            pacing.validate_pacing(per_hour=20, daily_cap=bad, timezone="UTC")
    with pytest.raises(ValueError):
        pacing.validate_pacing(per_hour=30, daily_cap=10, timezone="UTC")
    with pytest.raises(ValueError):
        pacing.validate_pacing(per_hour=20, daily_cap=10, timezone="Not/AZone")
    config = pacing.validate_pacing(per_hour=100, daily_cap=5, timezone="Africa/Johannesburg")
    assert config.spacing_seconds == 36
    assert pacing.retry_backoff_seconds(300, 1) == 300
    assert pacing.retry_backoff_seconds(300, 2) == 600
    assert pacing.retry_backoff_seconds(300, 5) == 3600


def test_worker_token_format_hash_and_bearer_parsing() -> None:
    raw = new_worker_token()
    assert raw.startswith("lcw_") and len(raw) > 40 and "=" not in raw
    assert new_worker_token() != raw
    secret = b"s" * 48
    first = hash_worker_token(secret, raw)
    assert len(first) == 64 and first == hash_worker_token(secret, raw)
    assert first != hash_worker_token(b"x" * 48, raw)
    assert token_hint(first) == first[:8]
    assert parse_bearer(f"Bearer {raw}") == raw
    assert parse_bearer(f"bearer {raw}") == raw
    for bad in (None, "", raw, f"Basic {raw}", f"Bearer {raw} extra", "Bearer "):
        assert parse_bearer(bad) is None
    assert normalise_scopes(["delivery:write", "outbox:read", "outbox:read"]) == [
        "outbox:read", "delivery:write",
    ]
    with pytest.raises(ValueError):
        normalise_scopes([])
    with pytest.raises(ValueError):
        normalise_scopes(["pacing"])


def test_delivery_payload_validation_and_error_sanitization() -> None:
    base = {
        "message_id": "00000000-0000-0000-0000-000000000001", "status": "failed",
        "idempotency_key": "lease:abc",
    }
    assert validate_delivery_payload(base)["definitive"] is False
    assert validate_delivery_payload({**base, "definitive": True})["definitive"] is True
    assert validate_delivery_payload({**base, "status": "sent"})["definitive"] is True
    with pytest.raises(G5Error):
        validate_delivery_payload({**base, "status": "sent", "definitive": False})
    for bad in (
        {**base, "status": "other"}, {**base, "extra": "x"},
        {**base, "error_code": "BAD CODE"}, {**base, "definitive": "yes"},
        {**base, "message_id": "nope"}, {**base, "idempotency_key": ""},
        {**base, "provider_message_id": "bad\nline"},
    ):
        with pytest.raises(G5Error):
            validate_delivery_payload(bad)
    assert sanitize_error("boom\r\n  user@example.test password=hunter2") == (
        "boom [redacted] [redacted]"
    )
    assert len(sanitize_error("x" * 900)) == 500
    payload = validate_delivery_payload(
        {**base, "error": "bad user@example.test", "error_code": "smtp_5xx"}
    )
    assert "user@example.test" not in payload["error"]
