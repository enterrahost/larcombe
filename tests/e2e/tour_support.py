"""Helpers for legacy browser tests that are not exercising first-visit tours.

Marking every per-page tour key done in an init script keeps older UI tests
focused on their own feature while the dedicated tour tests cover auto-open.
"""

from __future__ import annotations

import json

TOUR_PAGE_IDS = (
    "dashboard",
    "lists",
    "list-detail",
    "list-delete",
    "import-report",
    "contacts",
    "contact-edit",
    "contact-delete",
    "policies",
    "policy-new",
    "policy-edit",
    "policy-disable",
    "campaigns",
    "campaign-new",
    "campaign-edit",
    "campaign-detail",
    "campaign-preview",
    "message-detail",
    "review",
    "replies",
    "reply-detail",
    "follow-ups",
    "follow-up-edit",
    "settings-workers",
    "settings-guardrails",
    "settings-dns",
    "settings-unsubscribe",
    "settings-follow-ups",
    "sessions",
    "guide",
)


def disable_auto_tours(context) -> None:
    """Pre-mark every page tour as seen for one Playwright browser context."""
    keys = [f"larcombe.tour.{page_id}.v1" for page_id in TOUR_PAGE_IDS]
    script = (
        "(() => { const keys = "
        + json.dumps(keys)
        + "; try { for (const key of keys) { window.localStorage.setItem(key, 'done'); } }"
        " catch (error) { /* storage unavailable */ } })();"
    )
    context.add_init_script(script)
