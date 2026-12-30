"""POPIA module metadata and policy schema (G3-compatible declaration)."""

from __future__ import annotations

from .sources import SOURCES

__version__ = "0.1.0"

MODULE_METADATA = {
    "id": "popia",
    "version": __version__,
    "jurisdictions": ("ZA",),
    "requires": frozenset(
        {
            "ledger.one_shot",
            "ledger.never_mail",
            "ledger.consent",
            "ledger.sticky_marking",
            "content.guard",
            "reply.intent",
            "audit.append",
        }
    ),
    "sources": SOURCES,
    "SOURCES": SOURCES,
    "strictness": 50,
    "sticky_mark": "popia",
    "contract_version": "1",
    "unsubscribe_link": {
        "consent_request": "forbidden",
        "follow_up": "allowed",
        "reply": "allowed",
    },
    "unsubscribe_wording": None,
    "policy_schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["legal_name", "postal_address", "opt_out_line"],
        "properties": {
            "legal_name": {"type": "string", "maxLength": 200},
            "postal_address": {"type": "string", "maxLength": 500},
            "opt_out_line": {"type": "string", "maxLength": 500},
            "registration_number": {"type": "string", "maxLength": 200},
            "sender_name": {"type": "string", "maxLength": 200},
        },
    },
}

DEFAULT_CONSENT_SCOPE = "goods/services described in the approved consent request"
