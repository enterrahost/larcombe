"""Shared sender-identity precedence for engine, templates, preview and footer."""

from __future__ import annotations

from typing import Any


def resolve_sender_identity(tenant: Any, policy: Any) -> dict[str, Any]:
    config = dict(policy.config_json or {}) if policy is not None else {}
    identity: dict[str, Any] = {
        "legal_name": config.get("legal_name") or tenant.legal_name or tenant.display_name,
        "postal_address": config.get("postal_address") or tenant.address or "",
        "sender_name": config.get("sender_name") or tenant.display_name,
    }
    registration = config.get("registration_number") or tenant.registration_number
    if registration:
        identity["registration_number"] = registration
    return identity


def merge_values(tenant: Any, policy: Any, contact: Any, cipher: Any) -> dict[str, str]:
    """Resolve the four allowed merge variables (with documented fallbacks)."""
    identity = resolve_sender_identity(tenant, policy)

    def dec(value: bytes | None, column: str) -> str | None:
        if value is None:
            return None
        return cipher.decrypt(
            value, tenant_id=contact.tenant_id, table="contacts", column=column,
            row_id=contact.id,
        )

    first = (dec(contact.first_name_enc, "first_name_enc") or "").strip()
    company = (dec(contact.company_enc, "company_enc") or "").strip()
    return {
        "first_name": first or "there",
        "company": company or "your company",
        "sender_name": str(identity.get("sender_name") or tenant.display_name),
        "legal_name": str(identity.get("legal_name") or tenant.display_name),
    }
