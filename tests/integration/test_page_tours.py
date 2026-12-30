"""Static/contract checks for per-page walkthroughs and the Help button."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from g3_helpers import make_client

pytestmark = pytest.mark.gate_g8

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "web"
GUIDE_JS = WEB / "static" / "js" / "guide.js"
BASE_TEMPLATE = WEB / "templates" / "base.html"
TOUR_PARTIAL = WEB / "templates" / "partials" / "tour.html"

PORTAL_PAGE_IDS = (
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

EXCLUDED_PAGE_IDS = (
    "login",
    "invite",
    "totp-setup",
    "step-up",
    "recovery-codes",
    "error",
    "unsubscribe",
    "unsubscribe-invalid",
)

PAGE_TEMPLATES = {
    "dashboard": ["dashboard.html"],
    "lists": ["lists/index.html"],
    "list-detail": ["lists/detail.html"],
    "list-delete": ["lists/delete_confirm.html"],
    "import-report": ["lists/import_report.html"],
    "contacts": ["contacts/index.html"],
    "contact-edit": ["contacts/edit.html"],
    "contact-delete": ["contacts/delete_confirm.html"],
    "policies": ["policies/index.html"],
    "policy-new": ["policies/form.html", "policies/_compliance.html"],
    "policy-edit": ["policies/form.html", "policies/_compliance.html"],
    "policy-disable": ["policies/disable_confirm.html"],
    "campaigns": ["campaigns/index.html"],
    "campaign-new": [
        "campaigns/form.html",
        "campaigns/_merge_help.html",
    ],
    "campaign-edit": ["campaigns/form.html", "campaigns/_merge_help.html"],
    "campaign-detail": ["campaigns/detail.html"],
    "campaign-preview": ["campaigns/preview.html"],
    "message-detail": ["messages/detail.html"],
    "review": ["review/index.html"],
    "replies": ["replies/index.html"],
    "reply-detail": ["replies/detail.html"],
    "follow-ups": ["follow_ups/index.html"],
    "follow-up-edit": ["follow_ups/edit.html"],
    "settings-workers": ["settings/workers.html", "settings/_tabs.html"],
    "settings-guardrails": ["settings/guardrails.html", "settings/_tabs.html"],
    "settings-dns": ["settings/dns.html", "settings/_tabs.html"],
    "settings-unsubscribe": ["settings/unsubscribe.html", "settings/_tabs.html"],
    "settings-follow-ups": ["settings/follow_ups.html", "settings/_tabs.html"],
    "sessions": ["account/sessions.html"],
    "guide": ["guide.html"],
}


def _tour_definitions() -> dict[str, list[tuple[str, str, str]]]:
    """Parse PAGE_TOURS from guide.js into key -> [(target, title, body)]."""
    source = GUIDE_JS.read_text(encoding="utf-8")
    start = source.index("var PAGE_TOURS = {")
    end = source.index("  };", start)
    block = source[start:end]
    positions = [
        (match.start(), match.group(1) or match.group(2))
        for match in re.finditer(
            r'^    (?:"([a-z0-9-]+)"|([a-z0-9]+)): \[', block, re.M
        )
    ]
    positions.append((len(block), None))
    tours: dict[str, list[tuple[str, str, str]]] = {}
    for index in range(len(positions) - 1):
        segment = block[positions[index][0] : positions[index + 1][0]]
        key = positions[index][1]
        assert key is not None
        steps = re.findall(
            r'step\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)',
            segment,
            re.S,
        )
        tours[key] = steps
    return tours


def test_every_portal_page_has_page_specific_tour_and_targets_exist() -> None:
    tours = _tour_definitions()
    assert set(tours) == set(PORTAL_PAGE_IDS)
    assert len(tours) == 30
    assert not (set(EXCLUDED_PAGE_IDS) & set(tours))
    base = BASE_TEMPLATE.read_text(encoding="utf-8")
    for page_id, steps in tours.items():
        assert len(steps) >= 2, f"{page_id} needs at least two page-specific steps"
        # Every tour uses non-empty, unique-enough step copy and a target.
        for target, title, body in steps:
            assert title.strip(), f"{page_id} has an empty step title"
            assert body.strip(), f"{page_id} has an empty step body for {title!r}"
            assert target, f"{page_id} step {title!r} has no target"
            if target.startswith("#"):
                element_id = target[1:]
                templates = PAGE_TEMPLATES[page_id]
                assert any(
                    f'id="{element_id}"' in (WEB / "templates" / file).read_text(
                        encoding="utf-8"
                    )
                    for file in templates
                ), f"{page_id} target {target} missing from template"
                continue
            match = re.fullmatch(r"\[data-lc-tour='([^']+)'\]", target)
            assert match, f"unexpected tour target {target!r} on {page_id}"
            marker = f'data-lc-tour="{match.group(1)}"'
            texts = [
                (WEB / "templates" / file).read_text(encoding="utf-8")
                for file in PAGE_TEMPLATES[page_id]
            ]
            # Highlighted navigation/Help targets are rendered by base.html.
            assert any(marker in text for text in texts) or marker in base, (
                page_id,
                marker,
            )
    source = GUIDE_JS.read_text(encoding="utf-8")
    # Common final Help step, per-page storage key format, excluded pages and
    # unknown-page fallback are all defined in the external script.
    assert 'var STORAGE_PREFIX = "larcombe.tour."' in source
    assert 'var STORAGE_SUFFIX = ".v1"' in source
    assert "STORAGE_PREFIX + pageId + STORAGE_SUFFIX" in source
    assert "var HELP_STEP = step(" in source
    assert "\"[data-lc-tour='help']\"" in source
    assert "return pageSteps.concat([HELP_STEP]);" in source
    assert "var GENERIC_TOUR = [" in source
    assert "var pageSteps = PAGE_TOURS[pageId] || GENERIC_TOUR;" in source
    excluded_block = re.search(
        r"var EXCLUDED_PAGES = \[(.*?)\];", source, re.S
    )
    assert excluded_block is not None
    excluded_js = set(re.findall(r'"([a-z0-9-]+)"', excluded_block.group(1)))
    assert excluded_js == set(EXCLUDED_PAGE_IDS)
    assert "storageDone(pageId)" in source
    assert "markDone(pageId)" in source


def test_help_button_guide_link_overlay_and_excluded_pages_markup() -> None:
    base = BASE_TEMPLATE.read_text(encoding="utf-8")
    help_button = re.search(
        r'<button[^>]*data-lc-action="start-tour"[^>]*data-lc-tour="help"'
        r"[^>]*>Help</button>",
        base,
        re.S,
    )
    assert help_button is not None
    assert "Show this page" in help_button.group(0)
    assert re.search(
        r'<a[^>]*data-lc-tour="guide"[^>]*href="[^\"]*guide[^\"]*"[^>]*>Guide</a>',
        base,
        re.S,
    )
    excluded_marker = re.search(r"lc_tour_excluded = lc_page_id in \[(.*?)\]", base, re.S)
    assert excluded_marker is not None
    excluded_base = set(re.findall(r"'([a-z-]+)'", excluded_marker.group(1)))
    assert excluded_base == set(EXCLUDED_PAGE_IDS)
    assert "{% if not lc_tour_excluded %}" in base
    partial = TOUR_PARTIAL.read_text(encoding="utf-8")
    assert 'data-lc-tour-overlay hidden' in partial
    assert "data-lc-tour-dialog" in partial
    assert "data-lc-tour-step" not in partial
    assert "data-lc-tour-title" not in partial
    # Every authenticated page template renders through base.html (so it gets
    # the Help button, Guide link and overlay; exclusions are decided there).
    for page_id, files in PAGE_TEMPLATES.items():
        for name in files:
            if Path(name).name.startswith("_"):  # included partials, not standalone pages
                continue
            text = (WEB / "templates" / name).read_text(encoding="utf-8")
            assert '{% extends "base.html" %}' in text, (page_id, name)
            if name not in ("campaigns/form.html", "policies/form.html"):
                assert page_id in text or name == "dashboard.html", (page_id, name)
    # Copy accuracy: critical honesty and read-only wording stays intact.
    source = GUIDE_JS.read_text(encoding="utf-8")
    for phrase in (
        "not post-send bounce tracking",
        "no automatic DSN or bounce/complaint webhook",
        "not inbox placement",
        "This page is read-only: it offers no retry and no approval control.",
        "Diagnostics only: it never changes DNS",
        "Check now only reads public DNS records",
        "A resolver error is not a DNS record verdict",
    ):
        assert phrase in source, phrase


def test_auth_page_is_excluded_from_help_and_auto_tour(g3_real_settings) -> None:
    app, client = make_client(g3_real_settings)
    try:
        login = client.get("/login")
        assert login.status_code == 200, login.text
        assert 'data-lc-page="login"' in login.text
        assert 'data-lc-tour="help"' not in login.text
        assert ">Help</button>" not in login.text
        # The script is loaded on every page but the page id is excluded.
        assert "js/guide.js" in login.text
    finally:
        client.close()
        app.state.engine.dispose()
