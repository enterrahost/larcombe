"""CAN-SPAM module metadata and policy schema (G3-compatible declaration)."""

from __future__ import annotations

from .sources import SOURCES

__version__ = "0.1.0"

MODULE_METADATA = {
    "id": "can-spam",
    "version": __version__,
    "jurisdictions": ("US",),
    "requires": frozenset({"ledger.never_mail", "content.guard", "audit.append"}),
    "sources": SOURCES,
    "SOURCES": SOURCES,
    "strictness": 10,
    "sticky_mark": None,
    "contract_version": "1",
    "unsubscribe_link": {
        "sequence": "required",
        "follow_up": "required",
        "reply": "required",
    },
    "unsubscribe_wording": "Unsubscribe: {url}",
    "policy_schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["postal_address", "opt_out_line"],
        "properties": {
            "postal_address": {"type": "string", "maxLength": 500},
            "opt_out_line": {"type": "string", "maxLength": 500},
            "sender_name": {"type": "string", "maxLength": 200},
        },
    },
}
