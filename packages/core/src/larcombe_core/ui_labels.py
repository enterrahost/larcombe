"""Human-friendly labels for values shown in the portal templates."""

from __future__ import annotations

from typing import Any

_MODULE_NAMES: dict[str, tuple[str, str]] = {
    "can-spam": ("CAN-SPAM", "United States"),
    "popia": ("POPIA", "South Africa"),
}

_MESSAGE_KIND_LABELS: dict[str, str] = {
    "consent_request": "Consent request",
    "sequence": "Outreach sequence",
    "follow_up": "Follow-up",
    "reply": "Reply",
}


def module_name(value: Any) -> str:
    """Short compliance-type name, e.g. ``CAN-SPAM``."""
    key = str(value).strip() if value is not None else ""
    if not key:
        return "—"
    if key in _MODULE_NAMES:
        return _MODULE_NAMES[key][0]
    return key.replace("-", " ").replace("_", " ").title()


def module_label(value: Any) -> str:
    """Compliance-type label with its jurisdiction, e.g. ``POPIA (South Africa)``."""
    key = str(value).strip() if value is not None else ""
    if not key:
        return "—"
    if key in _MODULE_NAMES:
        name, jurisdiction = _MODULE_NAMES[key]
        return f"{name} ({jurisdiction})"
    return module_name(key)


def message_kind_label(value: Any) -> str:
    """Readable label for a message kind such as ``consent_request``."""
    key = str(value).strip() if value is not None else ""
    if not key:
        return "—"
    if key in _MESSAGE_KIND_LABELS:
        return _MESSAGE_KIND_LABELS[key]
    return key.replace("_", " ").replace("-", " ").capitalize()


TEMPLATE_FILTERS = {
    "module_name": module_name,
    "module_label": module_label,
    "message_kind_label": message_kind_label,
}
