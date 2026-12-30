"""G6 template/footer link-mode unit checks (ADR 0008 §3, §7)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from larcombe_core.g5 import templates

pytestmark = pytest.mark.gate_g6


class _FakeCipher:
    def decrypt(self, value, **kwargs):
        return value.decode("utf-8")


def _meta(link, wording=None):
    return SimpleNamespace(
        id="can-spam", unsubscribe_link=link, unsubscribe_wording=wording
    )


CAN = _meta(
    {"sequence": "required", "follow_up": "required", "reply": "required"},
    "Unsubscribe: {url}",
)
CAN_NO_WORDING = _meta(
    {"sequence": "required", "follow_up": "required", "reply": "required"}, None
)
POPIA = _meta(
    {"consent_request": "forbidden", "follow_up": "allowed", "reply": "allowed"}, None
)


def _render(template, metadata, *, kind="sequence", url="https://acme.example/u/abc",
            preview=False):
    tenant = SimpleNamespace(
        legal_name="Tenant Legal", display_name="Tenant Display",
        registration_number=None, address=None, sending_domains=["acme.example"],
    )
    policy = SimpleNamespace(config_json={
        "legal_name": "Acme (Pty) Ltd", "postal_address": "1 Test Street",
        "opt_out_line": "Reply STOP to opt out",
    })
    contact = SimpleNamespace(
        id=1, tenant_id="t", first_name_enc=b"Ann", company_enc=b"Acme",
    )
    return templates.render_message(
        template, tenant=tenant, policy=policy, contact=contact,
        cipher=_FakeCipher(), metadata=metadata, message_kind=kind,
        unsubscribe_url=url, preview=preview,
    )


def test_required_wording_auto_appends_once_and_never_duplicates() -> None:
    template = {"subject": "Hi {{first_name}}", "body": "Hello {{first_name}},\nNews."}
    rendered = _render(template, CAN)
    assert rendered.link_mode == "required"
    assert rendered.unsubscribe_link_rendered is True
    assert rendered.body.count("Unsubscribe: https://acme.example/u/abc") == 1
    assert rendered.footer.count("Unsubscribe:") == 1
    assert rendered.body.endswith(
        "Unsubscribe: https://acme.example/u/abc"
    )
    # A template that also contains the variable is rejected, not duplicated.
    with pytest.raises(templates.TemplateError) as exc:
        templates.validate_template_for_module(
            {"subject": "Hi", "body": "Hello {{unsubscribe_url}}"}, CAN, "sequence"
        )
    assert exc.value.code == "unsubscribe_url_auto_appended"


def test_required_no_wording_requires_variable_and_substitutes_it() -> None:
    with pytest.raises(templates.TemplateError) as exc:
        templates.validate_template_for_module(
            {"subject": "Hi", "body": "Hello."}, CAN_NO_WORDING, "sequence"
        )
    assert exc.value.code == "missing_unsubscribe_url"
    rendered = _render(
        {"subject": "Hi", "body": "Hello.\n{{unsubscribe_url}}"}, CAN_NO_WORDING
    )
    assert "https://acme.example/u/abc" in rendered.body
    assert rendered.body.count("https://acme.example/u/abc") == 1
    assert "Unsubscribe:" not in rendered.body
    assert rendered.unsubscribe_link_rendered is True


def test_forbidden_and_allowed_modes() -> None:
    with pytest.raises(templates.TemplateError) as exc:
        templates.validate_template_for_module(
            {"subject": "Hi", "body": "Hello {{unsubscribe_url}}"}, POPIA, "consent_request"
        )
    assert exc.value.code == "unsubscribe_url_not_allowed"
    consent = _render(
        {"subject": "Hi", "body": "Hello."}, POPIA, kind="consent_request"
    )
    assert "https://acme.example/u/abc" not in consent.body
    assert consent.unsubscribe_link_rendered is False
    allowed = _render(
        {"subject": "Hi", "body": "Hello.\n{{unsubscribe_url}}"}, POPIA, kind="follow_up"
    )
    assert "https://acme.example/u/abc" in allowed.body
    assert allowed.unsubscribe_link_rendered is True
    plain = _render({"subject": "Hi", "body": "Hello."}, POPIA, kind="follow_up")
    assert "https://acme.example/u/abc" not in plain.body
    assert plain.unsubscribe_link_rendered is False


def test_unsubscribe_variable_is_body_only_and_preview_does_not_claim_rendered() -> None:
    with pytest.raises(templates.TemplateError) as exc:
        templates.validate_template_for_module(
            {"subject": "Hi {{unsubscribe_url}}", "body": "Hello."}, POPIA, "follow_up"
        )
    assert exc.value.code == "unsubscribe_url_not_allowed"
    preview = _render(
        {"subject": "Hi", "body": "Hello {{unsubscribe_url}}"}, POPIA,
        kind="follow_up", url=None, preview=True,
    )
    assert "[unsubscribe link]" in preview.body
    assert preview.unsubscribe_link_rendered is False
    # A URL is required for a real render when the variable is present.
    with pytest.raises(templates.TemplateError) as exc2:
        _render(
            {"subject": "Hi", "body": "Hello {{unsubscribe_url}}"}, POPIA,
            kind="follow_up", url=None,
        )
    assert exc2.value.code == "unsubscribe_url_missing"
