"""Per-page first-visit walkthroughs and the persistent Help button.

Iterates the authenticated portal pages in an empty tenant and a populated
tenant. Every page must open its own page-specific tour on first visit, store
completion under `larcombe.tour.<pageId>.v1`, let Help replay it, and expose
Help on desktop and mobile. Captures the task-145 screenshots when
LARCOMBE_E2E_SCREENSHOT_DIR is set.
"""

from __future__ import annotations

import base64
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pyotp
import pytest
from sqlalchemy import create_engine

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
from dashboard_data import (  # noqa: E402
    seed_follow_up_draft,
    seed_populated_dashboard,
)

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
LISTS_PATTERN = re.compile(r"/lists(?:\?.*)?$")
CAMPAIGNS_PATTERN = re.compile(r"/campaigns(?:\?.*)?$")
GUIDE_PATTERN = re.compile(r"/guide$")

HELP_TITLE = "Replay this walkthrough any time"
TITLES = {
    "dashboard": "Welcome to Larcombe",
    "lists": "Lists hold your audience",
    "list-detail": "This is one list",
    "list-delete": "Delete a list",
    "import-report": "Import report",
    "contacts": "Contacts are the people you may email",
    "contact-edit": "Edit a contact",
    "contact-delete": "Delete a contact",
    "policies": "Policies set the rules",
    "policy-new": "New policy",
    "policy-edit": "Edit a policy",
    "policy-disable": "Disable a policy",
    "campaigns": "Campaigns hold the message",
    "campaign-new": "New campaign",
    "campaign-edit": "Edit a campaign",
    "campaign-detail": "One campaign",
    "campaign-preview": "Preview a campaign",
    "message-detail": "One message",
    "review": "Review queue",
    "replies": "Replies received through the Sender App",
    "reply-detail": "One reply",
    "follow-ups": "Follow-ups",
    "follow-up-edit": "Edit a follow-up draft",
    "settings-workers": "Worker tokens and IP allowlist",
    "settings-guardrails": "Pacing guardrails",
    "settings-dns": "DNS diagnostics",
    "settings-unsubscribe": "Unsubscribe page",
    "settings-follow-ups": "Follow-up template",
    "sessions": "Your signed-in sessions",
    "guide": "The plain-language guide",
}


def _wait_ready(page) -> None:
    page.wait_for_load_state("load")
    page.wait_for_function("() => document.readyState === 'complete'")
    page.wait_for_function(
        "() => performance.getEntriesByType('resource').some("
        "r => r.name.endsWith('/static/js/auth.js') && r.responseEnd > 0)"
    )


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _enrol(page, invite_url: str, origin: str) -> None:
    page.goto(invite_url, wait_until="load")
    _wait_ready(page)
    page.locator('[data-lc-action="passkey-register"]').click()
    page.wait_for_url(TOTP_SETUP_PATTERN, timeout=20000)
    _wait_ready(page)
    page.locator("[data-lc-totp-start]").click()
    page.wait_for_function(
        "() => { const n = document.querySelector('[data-lc-totp-secret]');"
        " return !!n && n.textContent.trim().length > 0; }"
    )
    _wait_ready(page)
    secret = page.locator("[data-lc-totp-secret]").inner_text().strip()
    page.fill("#totp-setup-code", pyotp.TOTP(secret).now())
    page.locator('[data-lc-form="totp-confirm"] button[type="submit"]').click()
    page.wait_for_url(RECOVERY_PATTERN, timeout=20000)
    assert page.url.startswith(origin)


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        "() => ({scrollWidth: document.documentElement.scrollWidth,"
        " innerWidth: window.innerWidth, bodyWidth: document.body.scrollWidth})"
    )
    if (
        metrics["scrollWidth"] > metrics["innerWidth"] + 1
        or metrics["bodyWidth"] > metrics["innerWidth"] + 1
    ):
        offenders = page.evaluate(
            "() => { const out = []; const width = window.innerWidth;"
            " document.querySelectorAll('body *').forEach((el) => {"
            " const rect = el.getBoundingClientRect();"
            " if (rect.width > 0 && rect.right > width + 1) {"
            " out.push([el.tagName, el.getAttribute('data-lc-component') || '',"
            " (el.className || '').toString().slice(0, 40), Math.round(rect.left),"
            " Math.round(rect.right), (el.textContent || '').trim().slice(0, 35)]);"
            " } }); return out.slice(0, 12); }"
        )
        pytest.fail(f"horizontal overflow on {label}: {metrics}; offenders={offenders!r}")


def _key(page_id: str) -> str:
    return f"larcombe.tour.{page_id}.v1"


def _remove_key(page, page_id: str) -> None:
    page.evaluate(
        "(key) => window.localStorage.removeItem(key)", _key(page_id)
    )


def _storage(page, page_id: str):
    return page.evaluate(
        "(key) => window.localStorage.getItem(key)", _key(page_id)
    )


def _help_button(page):
    return page.locator('[data-lc-tour="help"]')


def _guide_link(page):
    return page.locator('[data-lc-tour="guide"]')


def _assert_help_desktop(page) -> None:
    help_button = _help_button(page)
    assert help_button.is_visible()
    assert help_button.evaluate("el => el.tagName") == "BUTTON"
    assert help_button.get_attribute("data-lc-action") == "start-tour"
    assert help_button.inner_text().strip() == "Help"
    account_chip = page.locator('[data-lc-component="account-chip"]')
    assert account_chip.locator('[data-lc-tour="help"]').count() == 1
    guide_link = _guide_link(page)
    assert guide_link.is_visible()
    assert guide_link.inner_text().strip() == "Guide"
    assert guide_link.get_attribute("href").endswith("/guide")


def _start_tour(page, origin: str, path: str):
    page.goto(f"{origin}{path}", wait_until="load")
    _wait_ready(page)
    dialog = page.locator("[data-lc-tour-dialog]")
    dialog.wait_for(state="visible", timeout=10000)
    return dialog


def _walk_tour(page, dialog, page_id: str, expected_total: int | None) -> list[str]:
    """Walk every active step, assert targets resolve, then click Finish."""
    title = page.locator("#lc-tour-title")
    body = page.locator("#lc-tour-body")
    progress = page.locator("[data-lc-tour-progress]")
    next_button = page.locator("[data-lc-tour-next]")
    first_progress = _norm(progress.text_content())
    match = re.fullmatch(r"Step 1 of (\d+)", first_progress)
    assert match, (page_id, first_progress)
    total = int(match.group(1))
    if expected_total is not None:
        assert total == expected_total, (page_id, total, expected_total)
    else:
        assert total >= 3, (page_id, total)
    titles: list[str] = []
    for index in range(total):
        assert _norm(progress.text_content()) == f"Step {index + 1} of {total}", page_id
        step_title = title.inner_text().strip()
        step_body = body.inner_text().strip()
        assert step_title and step_body, (page_id, index)
        titles.append(step_title)
        highlighted = page.locator(".lc-tour-highlight")
        assert highlighted.count() >= 1, (page_id, index, step_title)
        if index == total - 1:
            assert step_title == HELP_TITLE, (page_id, step_title)
            assert _norm(next_button.text_content()) == "Finish", page_id
            assert highlighted.first.evaluate("el => el.tagName") == "BUTTON"
            assert highlighted.first.get_attribute("data-lc-tour") == "help"
            next_button.click()
        else:
            assert _norm(next_button.text_content()) == "Next", (page_id, index)
            next_button.click()
    dialog.wait_for(state="hidden")
    assert _storage(page, page_id) == "done", page_id
    return titles


def _page_specs(ids: dict) -> list[tuple[str, str, int]]:
    """(page_id, path, expected active step count) after seeding."""
    return [
        ("dashboard", "/", 6),
        ("lists", "/lists", 4),
        ("list-detail", f"/lists/{ids['list_ids'][0]}", 6),
        ("list-delete", f"/lists/{ids['list_ids'][0]}/delete", 4),
        ("contacts", "/contacts", 5),
        ("contact-edit", f"/contacts/{ids['contact_ids'][0]}/edit", 4),
        ("contact-delete", f"/contacts/{ids['contact_ids'][0]}/delete", 4),
        ("policies", "/policies", 4),
        ("policy-new", "/policies/new", 3),
        ("policy-edit", f"/policies/{ids['policy_ids']['popia']}/edit", 6),
        ("policy-disable", f"/policies/{ids['policy_ids']['popia']}/disable", 4),
        ("campaigns", "/campaigns", 4),
        ("campaign-new", "/campaigns/new", 6),
        ("campaign-edit", f"/campaigns/{ids['campaign_ids']['main']}/edit", 5),
        ("campaign-detail", f"/campaigns/{ids['campaign_ids']['main']}", 5),
        ("campaign-preview", f"/campaigns/{ids['campaign_ids']['main']}/preview", 4),
        ("message-detail", f"/messages/{ids['message_ids']['sent']}", 5),
        ("review", "/review", 4),
        ("replies", "/replies", 5),
        ("reply-detail", f"/replies/{ids['reply_ids'][0]}", 5),
        ("follow-ups", "/follow-ups", 4),
        ("follow-up-edit", f"/follow-ups/{ids['follow_up_id']}/edit", 5),
        ("settings-workers", "/settings/workers", 5),
        ("settings-guardrails", "/settings/guardrails", 4),
        ("settings-dns", "/settings/dns", 4),
        ("settings-unsubscribe", "/settings/unsubscribe", 4),
        ("settings-follow-ups", "/settings/follow-ups", 5),
        ("sessions", "/account/sessions", 4),
        ("guide", "/guide", 6),
    ]


@pytest.mark.gate_g8
def test_per_page_first_visit_tours_help_button_and_mobile(live_app) -> None:
    settings = Settings(
        admin_database_url=live_app.admin_database_url,
        origin=live_app.origin,
        root_path="",
        session_secret=live_app.session_secret,
        master_key=live_app.master_key,
        blind_index_key=live_app.blind_index_key,
        key_id="e2e-key-1",
        key_version=1,
        web_dir=live_app.web_dir,
    )
    suffix = uuid.uuid4().hex[:10]
    email = f"tours-{suffix}@example.test"
    slug = f"tours-{suffix}"
    origin = live_app.origin
    result = bootstrap(
        tenant_slug=slug,
        email=email,
        display_name="Tour Owner",
        settings=settings,
    )
    tenant_id = result["tenant_id"]
    invite_url = result["invite_url"]

    shot_root = os.environ.get("LARCOMBE_E2E_SCREENSHOT_DIR")
    shot_dir = Path(shot_root) if shot_root else None
    if shot_dir is not None:
        shot_dir.mkdir(parents=True, exist_ok=True)

    def screenshot(page, name: str) -> None:
        if shot_dir is not None:
            page.wait_for_timeout(250)
            page.evaluate("() => window.scrollTo(0, 0)")
            page.screenshot(path=str(shot_dir / name))

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    engine = create_engine(live_app.admin_database_url)
    try:
        with sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(headless=True)
            except PlaywrightError as exc:  # pragma: no cover - environment
                pytest.fail(f"Chromium is not installed for Playwright. ({exc})")
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            console_errors: list[str] = []
            page_errors: list[str] = []
            page.on(
                "console",
                lambda message: console_errors.append(message.text)
                if message.type == "error"
                else None,
            )
            page.on("pageerror", lambda error: page_errors.append(str(error)))
            cdp = context.new_cdp_session(page)
            cdp.send("WebAuthn.enable")
            cdp.send(
                "WebAuthn.addVirtualAuthenticator",
                {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                    }
                },
            )
            try:
                _enrol(page, invite_url, origin)
                dialog = page.locator("[data-lc-tour-dialog]")
                title = page.locator("#lc-tour-title")
                progress = page.locator("[data-lc-tour-progress]")
                next_button = page.locator("[data-lc-tour-next]")
                skip_button = page.locator("[data-lc-tour-skip]")

                # --- Empty tenant: first Dashboard visit, Skip, per-page key --
                page.goto(f"{origin}/", wait_until="load")
                _wait_ready(page)
                dialog.wait_for(state="visible")
                assert page.locator("h1").inner_text().strip() == "Dashboard"
                assert title.inner_text().strip() == TITLES["dashboard"]
                assert _norm(progress.text_content()) == "Step 1 of 6"
                assert _storage(page, "dashboard") is None
                assert _help_button(page).is_visible()
                assert _help_button(page).evaluate("el => el.tagName") == "BUTTON"
                assert _guide_link(page).is_visible()
                _assert_help_desktop(page)
                skip_button.click()
                dialog.wait_for(state="hidden")
                assert _storage(page, "dashboard") == "done"
                assert _storage(page, "lists") is None
                assert _help_button(page).get_attribute("data-lc-tour") == "help"

                # Navigating to a new page auto-opens that page's own tour.
                page.locator('nav[data-lc-component="nav"] a', has_text="Lists").click()
                page.wait_for_url(LISTS_PATTERN, timeout=20000)
                _wait_ready(page)
                dialog.wait_for(state="visible")
                assert page.locator("h1").inner_text().strip() == "Lists"
                assert title.inner_text().strip() == TITLES["lists"]
                assert _norm(progress.text_content()) == "Step 1 of 4"
                assert _storage(page, "lists") is None
                assert _storage(page, "dashboard") == "done"
                _assert_help_desktop(page)
                screenshot(page, "lists-tour-first-visit-1440x900.png")
                # Next/Back move through the page-specific steps and highlight
                # real targets; Finish marks only this page's key done.
                next_button.click()
                assert _norm(progress.text_content()) == "Step 2 of 4"
                assert title.inner_text().strip() == "Create a list"
                assert page.locator(".lc-tour-highlight").count() >= 1
                next_button.click()
                assert _norm(progress.text_content()) == "Step 3 of 4"
                assert page.locator(".lc-tour-highlight").count() >= 1
                next_button.click()
                assert _norm(progress.text_content()) == "Step 4 of 4"
                assert title.inner_text().strip() == HELP_TITLE
                assert _norm(next_button.text_content()) == "Finish"
                next_button.click()
                dialog.wait_for(state="hidden")
                assert _storage(page, "lists") == "done"
                assert _storage(page, "policies") is None
                assert _storage(page, "dashboard") == "done"

                # Help replays the current page's tour even after it is done;
                # Escape closes it and returns focus to Help.
                page.locator('nav[data-lc-component="nav"] a', has_text="Policies").click()
                page.wait_for_url(re.compile(r"/policies$"), timeout=20000)
                _wait_ready(page)
                dialog.wait_for(state="visible")
                assert title.inner_text().strip() == TITLES["policies"]
                skip_button.click()
                dialog.wait_for(state="hidden")
                assert _storage(page, "policies") == "done"
                _help_button(page).click()
                dialog.wait_for(state="visible")
                assert title.inner_text().strip() == TITLES["policies"]
                assert _norm(progress.text_content()).startswith("Step 1 of ")
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector('[data-lc-tour=\"help\"]')"
                )
                assert _storage(page, "policies") == "done"

                # Returning to a completed page does not auto-open.
                page.locator('nav[data-lc-component="nav"] a', has_text="Lists").click()
                page.wait_for_url(LISTS_PATTERN, timeout=20000)
                _wait_ready(page)
                assert dialog.is_hidden()
                page.locator('nav[data-lc-component="nav"] a', has_text="Dashboard").click()
                page.wait_for_url(re.compile(r"/$"), timeout=20000)
                _wait_ready(page)
                assert dialog.is_hidden()
                # Dashboard "Take the tour" still reopens the dashboard tour.
                dashboard_take_tour = page.locator(
                    '[data-lc-tour="intro"] [data-lc-action="start-tour"]'
                )
                assert dashboard_take_tour.inner_text().strip() == "Take the tour"
                dashboard_take_tour.click()
                dialog.wait_for(state="visible")
                assert title.inner_text().strip() == TITLES["dashboard"]
                assert _norm(progress.text_content()) == "Step 1 of 6"
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector("
                    "'[data-lc-tour=\"intro\"] [data-lc-action=\"start-tour\"]')"
                )

                # Empty-state tours for the remaining nav/settings pages. All
                # target always-present sections, so their step counts are full.
                empty_pages = [
                    ("contacts", "/contacts", 5),
                    ("policies", "/policies", 4),
                    ("campaigns", "/campaigns", 4),
                    ("campaign-new", "/campaigns/new", 3),
                    ("review", "/review", 4),
                    ("replies", "/replies", 5),
                    ("follow-ups", "/follow-ups", 4),
                    ("settings-workers", "/settings/workers", 5),
                    ("settings-guardrails", "/settings/guardrails", 4),
                    ("settings-dns", "/settings/dns", 4),
                    ("settings-unsubscribe", "/settings/unsubscribe", 4),
                    ("settings-follow-ups", "/settings/follow-ups", 5),
                    ("sessions", "/account/sessions", 4),
                    ("guide", "/guide", 6),
                ]
                for page_id, path, count in empty_pages:
                    _remove_key(page, page_id)
                    page.goto(f"{origin}{path}", wait_until="load")
                    _wait_ready(page)
                    dialog.wait_for(state="visible")
                    assert page.locator("body").get_attribute("data-lc-page") == page_id
                    assert title.inner_text().strip() == TITLES[page_id], page_id
                    _assert_help_desktop(page)
                    titles = _walk_tour(page, dialog, page_id, count)
                    if page_id == "campaign-new":
                        assert "No eligible lists yet" in titles
                    assert _storage(page, page_id) == "done"
                # "?tour=1" forces the current page's tour even after done and
                # removes the query parameter.
                _remove_key(page, "campaigns")
                page.goto(f"{origin}/campaigns?tour=1", wait_until="load")
                _wait_ready(page)
                dialog.wait_for(state="visible")
                assert title.inner_text().strip() == TITLES["campaigns"]
                page.wait_for_function("() => window.location.search === ''")
                assert page.url == f"{origin}/campaigns"
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                assert _storage(page, "campaigns") == "done"

                # --- Populated tenant: every portal page's full tour ----------
                cipher = FieldCipher(
                    master_key=base64.b64decode(live_app.master_key),
                    blind_index_key=base64.b64decode(live_app.blind_index_key),
                    key_id="e2e-key-1",
                    key_version=1,
                )
                domain = f"tours-{suffix}.example"
                ids = seed_populated_dashboard(
                    engine,
                    cipher,
                    tenant_id,
                    now=datetime.now(UTC),
                    domain=domain,
                    configure_dns=False,
                )
                ids["follow_up_id"] = seed_follow_up_draft(
                    engine,
                    cipher,
                    tenant_id,
                    now=datetime.now(UTC),
                    list_id=ids["list_ids"][1],
                    policy_id=ids["policy_ids"]["popia"],
                    contact_id=ids["contact_ids"][1],
                    source_campaign_id=ids["campaign_ids"]["main"],
                    source_reply_id=ids["reply_ids"][0],
                    domain=domain,
                )
                specs = _page_specs(ids)
                assert len(specs) == 29
                for page_id, path, count in specs:
                    _remove_key(page, page_id)
                    page.goto(f"{origin}{path}", wait_until="load")
                    _wait_ready(page)
                    dialog.wait_for(state="visible", timeout=10000)
                    assert page.locator("body").get_attribute("data-lc-page") == page_id
                    assert title.inner_text().strip() == TITLES[page_id], page_id
                    _assert_help_desktop(page)
                    _walk_tour(page, dialog, page_id, count)
                    if page_id == "list-detail":
                        # Help reopens this sub-page's own tour, with the focus
                        # trap, Back/Next and Escape focus return intact.
                        _help_button(page).click()
                        dialog.wait_for(state="visible")
                        assert title.inner_text().strip() == TITLES["list-detail"]
                        assert _norm(progress.text_content()) == "Step 1 of 6"
                        screenshot(page, "help-reopen-list-detail-1440x900.png")
                        next_button.click()
                        assert _norm(progress.text_content()) == "Step 2 of 6"
                        back_button = page.locator("[data-lc-tour-back]")
                        back_button.click()
                        assert _norm(progress.text_content()) == "Step 1 of 6"
                        assert page.evaluate(
                            "() => document.querySelector('[data-lc-tour-dialog]')"
                            ".contains(document.activeElement)"
                        )
                        page.keyboard.press("Tab")
                        assert page.evaluate(
                            "() => document.querySelector('[data-lc-tour-dialog]')"
                            ".contains(document.activeElement)"
                        )
                        page.keyboard.press("Shift+Tab")
                        assert page.evaluate(
                            "() => document.querySelector('[data-lc-tour-dialog]')"
                            ".contains(document.activeElement)"
                        )
                        page.keyboard.press("Escape")
                        dialog.wait_for(state="hidden")
                        assert page.evaluate(
                            "() => document.activeElement === "
                            "document.querySelector('[data-lc-tour=\"help\"]')"
                        )
                        assert _storage(page, "list-detail") == "done"
                    elif page_id == "campaign-detail":
                        # Help reopens the campaign-detail tour step by step.
                        _help_button(page).click()
                        dialog.wait_for(state="visible")
                        assert title.inner_text().strip() == TITLES["campaign-detail"]
                        assert _norm(progress.text_content()) == "Step 1 of 5"
                        page.keyboard.press("Escape")
                        dialog.wait_for(state="hidden")

                # Guide "Take the tour" still opens the full dashboard tour.
                page.goto(f"{origin}/guide", wait_until="load")
                _wait_ready(page)
                assert dialog.is_hidden()
                page.locator('[data-lc-component="actions"] a').filter(
                    has_text="Take the tour"
                ).first.click()
                dialog.wait_for(state="visible")
                page.wait_for_function(
                    "() => window.location.pathname === '/' && window.location.search === ''"
                )
                assert title.inner_text().strip() == TITLES["dashboard"]
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")

                # --- Mobile 390: Help visible on every page, tours fit ------
                page.set_viewport_size({"width": 390, "height": 844})
                mobile_overflow: list[tuple[str, dict]] = []
                for page_id, path, _ in specs:
                    page.goto(f"{origin}{path}", wait_until="load")
                    _wait_ready(page)
                    assert dialog.is_hidden(), page_id
                    assert _help_button(page).is_visible(), page_id
                    assert _help_button(page).get_attribute("data-lc-action") == "start-tour"
                    assert _guide_link(page).is_visible(), page_id
                    metrics = page.evaluate(
                        "() => ({scrollWidth: document.documentElement.scrollWidth,"
                        " clientWidth: document.documentElement.clientWidth,"
                        " innerWidth: window.innerWidth,"
                        " bodyWidth: document.body.scrollWidth,"
                        " scrollX: window.scrollX})"
                    )
                    if (
                        metrics["scrollWidth"] > metrics["clientWidth"] + 1
                        or metrics["bodyWidth"] > metrics["clientWidth"] + 1
                    ):
                        mobile_overflow.append((page_id, metrics))
                    table_state = page.evaluate(
                        "() => Array.from(document.querySelectorAll("
                        "'[data-lc-component=\"table-wrap\"]')).filter("
                        "el => el.offsetParent !== null).map((wrap) => {"
                        " const rect = wrap.getBoundingClientRect();"
                        " const before = wrap.scrollLeft; wrap.scrollLeft = 99999;"
                        " const moved = wrap.scrollLeft; wrap.scrollLeft = before;"
                        " return {right: Math.round(rect.right),"
                        " clientWidth: wrap.clientWidth, scrollWidth: wrap.scrollWidth,"
                        " moved, windowScrollX: window.scrollX}; })"
                    )
                    for item in table_state:
                        assert item["right"] <= 390 + 1, (page_id, item)
                        if item["scrollWidth"] > item["clientWidth"] + 1:
                            assert item["moved"] > 0, (page_id, item)
                            assert item["windowScrollX"] == 0, (page_id, item)
                page.goto(f"{origin}/lists/{ids['list_ids'][0]}", wait_until="load")
                _wait_ready(page)
                _help_button(page).click()
                dialog.wait_for(state="visible")
                assert title.inner_text().strip() == TITLES["list-detail"]
                box = dialog.bounding_box()
                assert box is not None
                assert box["x"] >= 0 and box["y"] >= 0
                assert box["x"] + box["width"] <= 390 + 1
                assert box["y"] + box["height"] <= 844 + 1
                open_metrics = page.evaluate(
                    "() => ({scrollWidth: document.documentElement.scrollWidth,"
                    " clientWidth: document.documentElement.clientWidth})"
                )
                assert open_metrics["scrollWidth"] <= open_metrics["clientWidth"] + 1, (
                    "mobile-tour-open",
                    open_metrics,
                )
                screenshot(page, "mobile-help-tour-390x844.png")
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector('[data-lc-tour=\"help\"]')"
                )
                assert not mobile_overflow, f"mobile overflow pages: {mobile_overflow!r}"

                assert not page_errors, f"uncaught page errors: {page_errors!r}"
                csp_violations = [
                    item for item in console_errors if "Content Security Policy" in item
                ]
                assert not csp_violations, f"CSP violations: {csp_violations!r}"
            finally:
                context.close()
                browser.close()
    finally:
        engine.dispose()
