"""Dashboard, Guide and first-run tour browser checks.

Drives the real app and templates with Chromium: first-run auto tour, tour
navigation/skip/escape/finish/focus, Guide page links and mobile layout,
empty and populated dashboard cards, review/replies/settings links, JS-failure
fallback, and responsive screenshots (when LARCOMBE_E2E_SCREENSHOT_DIR is set).
"""

from __future__ import annotations

import base64
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import pyotp
import pytest
from sqlalchemy import create_engine

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
from dashboard_data import seed_populated_dashboard  # noqa: E402

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
GUIDE_PATTERN = re.compile(r"/guide$")
LISTS_PATTERN = re.compile(r"/lists(?:\?.*)?$")
DASHBOARD_PATTERN = re.compile(r"/$")
TOUR_STORAGE_KEY = "larcombe.tour.dashboard.v1"


def _wait_ready(page) -> None:
    page.wait_for_load_state("load")
    page.wait_for_function("() => document.readyState === 'complete'")
    page.wait_for_function(
        "() => performance.getEntriesByType('resource').some("
        "r => r.name.endsWith('/static/js/auth.js') && r.responseEnd > 0)"
    )


def _enrol(page, invite_url: str, origin: str) -> str:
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
    return secret


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _metric(page, key: str, part: str = "metric-value") -> str:
    locator = page.locator(
        f'[data-lc-metric="{key}"] [data-lc-component="{part}"]'
    ).first
    locator.wait_for(state="visible")
    return _norm(locator.inner_text())


def _metric_subs(page, key: str) -> list[str]:
    return [
        _norm(item)
        for item in page.locator(
            f'[data-lc-metric="{key}"] [data-lc-component="metric-sub"]'
        ).all_inner_texts()
    ]


def _metric_hints(page, key: str) -> list[str]:
    return [
        _norm(item)
        for item in page.locator(
            f'[data-lc-metric="{key}"] [data-lc-component="metric-hint"]'
        ).all_inner_texts()
    ]


def _href_target(page, selector: str) -> tuple[str, str]:
    href = page.locator(selector).first.get_attribute("href")
    assert href
    split = urlsplit(href)
    return split.path, split.query


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        "() => ({scrollWidth: document.documentElement.scrollWidth,"
        " innerWidth: window.innerWidth, bodyWidth: document.body.scrollWidth})"
    )
    assert metrics["scrollWidth"] <= metrics["innerWidth"] + 1, (label, metrics)
    assert metrics["bodyWidth"] <= metrics["innerWidth"] + 1, (label, metrics)


def _dismiss_tour_if_open(page) -> None:
    """Skip a first-visit page tour when a legacy flow just needs the page."""
    dialog = page.locator("[data-lc-tour-dialog]")
    if dialog.is_visible():
        page.locator("[data-lc-tour-skip]").click()
        dialog.wait_for(state="hidden")


@pytest.mark.gate_g8
def test_dashboard_guide_tour_and_responsive_browser(live_app) -> None:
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
    email = f"dashboard-{suffix}@example.test"
    slug = f"dashboard-{suffix}"
    result = bootstrap(
        tenant_slug=slug,
        email=email,
        display_name="Dashboard Owner",
        settings=settings,
    )
    tenant_id = result["tenant_id"]
    invite_url = result["invite_url"]
    origin = live_app.origin

    shot_root = os.environ.get("LARCOMBE_E2E_SCREENSHOT_DIR")
    shot_dir = Path(shot_root) if shot_root else None
    if shot_dir is not None:
        shot_dir.mkdir(parents=True, exist_ok=True)

    def screenshot(page, name: str) -> None:
        if shot_dir is not None:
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
                overlay = page.locator("[data-lc-tour-overlay]")
                dialog = page.locator("[data-lc-tour-dialog]")
                title = page.locator("#lc-tour-title")
                progress = page.locator("[data-lc-tour-progress]")
                next_button = page.locator("[data-lc-tour-next]")
                back_button = page.locator("[data-lc-tour-back]")
                skip_button = page.locator("[data-lc-tour-skip]")
                step_count = 6

                # --- First visit: tour auto-opens with the key absent. ------
                page.goto(f"{origin}/", wait_until="load")
                _wait_ready(page)
                try:
                    dialog.wait_for(state="visible", timeout=10000)
                except Exception:
                    storage_value = page.evaluate(
                        "() => window.localStorage.getItem('larcombe.tour.dashboard.v1')"
                    )
                    pytest.fail(
                        "tour did not auto-open after first dashboard visit; "
                        f"url={page.url}; page_errors={page_errors!r}; "
                        f"console_errors={console_errors!r}; "
                        f"localStorage={storage_value!r}; "
                        f"body_page={page.locator('body').get_attribute('data-lc-page')!r}; "
                        "overlay_html="
                        f"{overlay.evaluate('el => el.outerHTML.slice(0, 200)')!r}"
                    )
                assert (
                    page.evaluate(
                        "() => window.localStorage.getItem('larcombe.tour.dashboard.v1')"
                    )
                    is None
                )
                assert page.locator("body").get_attribute("data-lc-page") == "dashboard"
                assert page.locator("h1").inner_text().strip() == "Dashboard"
                assert dialog.get_attribute("role") == "dialog"
                assert dialog.get_attribute("aria-modal") == "true"
                first_title = title.inner_text().strip()
                assert first_title
                assert _norm(progress.text_content()) == f"Step 1 of {step_count}"
                assert back_button.is_hidden()
                assert skip_button.is_visible()
                assert (
                    page.locator('[data-lc-tour="intro"]')
                    .evaluate("el => el.classList.contains('lc-tour-highlight')")
                )
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector('[data-lc-tour-dialog]')"
                )

                # Next advances and moves the highlight; Back returns.
                next_button.click()
                assert _norm(progress.text_content()) == f"Step 2 of {step_count}"
                assert title.inner_text().strip() != first_title
                assert back_button.is_visible()
                assert (
                    page.locator('[data-lc-tour="workflow"]')
                    .evaluate("el => el.classList.contains('lc-tour-highlight')")
                )
                assert not (
                    page.locator('[data-lc-tour="intro"]')
                    .evaluate("el => el.classList.contains('lc-tour-highlight')")
                )
                back_button.click()
                assert _norm(progress.text_content()) == f"Step 1 of {step_count}"
                assert title.inner_text().strip() == first_title
                # Focus stays inside the modal when Back hides itself: it moves
                # to Next, and Tab / Shift+Tab loop within the dialog.
                assert page.evaluate(
                    "() => document.querySelector('[data-lc-tour-dialog]')"
                    ".contains(document.activeElement)"
                )
                page.keyboard.press("Tab")
                assert page.evaluate(
                    "() => document.querySelector('[data-lc-tour-dialog]')"
                    ".contains(document.activeElement)"
                )
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector('[data-lc-tour-skip]')"
                )
                page.keyboard.press("Shift+Tab")
                assert page.evaluate(
                    "() => document.querySelector('[data-lc-tour-dialog]')"
                    ".contains(document.activeElement)"
                )
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector('[data-lc-tour-next]')"
                )
                next_button.click()
                assert _norm(progress.text_content()) == f"Step 2 of {step_count}"

                # Skip marks done; reload does not auto-open again.
                skip_button.click()
                dialog.wait_for(state="hidden")
                assert (
                    page.evaluate(
                        "() => window.localStorage.getItem('larcombe.tour.dashboard.v1')"
                    )
                    == "done"
                )
                page.reload(wait_until="load")
                _wait_ready(page)
                assert overlay.get_attribute("hidden") is not None
                assert page.locator("h1").inner_text().strip() == "Dashboard"

                # Take the tour reopens; Escape closes and focus returns.
                start_tour = page.locator(
                    '[data-lc-tour="intro"] [data-lc-action="start-tour"]'
                )
                start_tour.click()
                dialog.wait_for(state="visible")
                assert _norm(progress.text_content()) == f"Step 1 of {step_count}"
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                assert page.evaluate(
                    "() => document.activeElement === "
                    "document.querySelector("
                    "'[data-lc-tour=\"intro\"] [data-lc-action=\"start-tour\"]')"
                )

                # --- Empty dashboard cards and zero states at 1440x900. -----
                page.goto(f"{origin}/", wait_until="load")
                _wait_ready(page)
                assert overlay.get_attribute("hidden") is not None
                assert page.locator("h1").inner_text().strip() == "Dashboard"
                for key, label in (
                    ("lists", "Lists"),
                    ("active-contacts", "Active contacts"),
                    ("do-not-mail", "Do not mail"),
                    ("active-campaigns", "Active campaigns"),
                    ("sending-pace", "Sending pace"),
                    ("delivery-rate", "Delivery rate (last 30 days)"),
                    ("failed-deliveries", "Failed deliveries"),
                    ("unsubscribes", "Unsubscribes"),
                    ("positive-replies", "Positive replies"),
                    ("dns-health", "DNS health"),
                ):
                    assert (
                        _norm(
                            page.locator(
                                f'[data-lc-metric="{key}"] [data-lc-component="metric-title"]'
                            ).text_content()
                        ).casefold()
                        == label.casefold()
                    )
                assert _metric(page, "lists") == "0"
                assert _metric(page, "active-contacts") == "0"
                assert _metric(page, "do-not-mail") == "0"
                assert _metric(page, "active-campaigns") == "0"
                assert _metric(page, "delivery-rate") == "—"
                assert _metric(page, "failed-deliveries") == "0"
                assert _metric(page, "unsubscribes") == "0"
                assert _metric(page, "positive-replies") == "0"
                assert _metric(page, "dns-health") == "Not set up"
                assert "0 of 5 done" in _norm(page.locator("main").inner_text())
                assert "Nothing needs attention right now." in _norm(
                    page.locator("main").inner_text()
                )
                assert page.locator("[data-lc-workflow-step]").count() == 5
                assert page.locator("[data-lc-checklist-step]").count() == 5

                # --- Guide page: sections, labels, links, responsive. -------
                page.locator('[data-lc-tour="guide"]').click()
                page.wait_for_url(GUIDE_PATTERN, timeout=20000)
                _wait_ready(page)
                # First visit to the Guide opens its own page-specific tour.
                dialog.wait_for(state="visible")
                assert (
                    page.locator("#lc-tour-title").inner_text().strip()
                    == "The plain-language guide"
                )
                skip_button.click()
                dialog.wait_for(state="hidden")
                assert (
                    page.evaluate(
                        "() => window.localStorage.getItem('larcombe.tour.guide.v1')"
                    )
                    == "done"
                )
                assert overlay.get_attribute("hidden") is not None
                assert page.locator("h1").inner_text().strip() == "How Larcombe works"
                assert page.locator("body").get_attribute("data-lc-page") == "guide"
                assert page.locator('[data-lc-tour="guide"]').get_attribute(
                    "aria-current"
                ) == "page"
                sections = page.locator("[data-lc-guide-section]").evaluate_all(
                    "els => els.map(e => e.getAttribute('data-lc-guide-section'))"
                )
                assert sections == [
                    "intro",
                    "workflow",
                    "pages",
                    "glossary",
                    "limits",
                    "first-send",
                ]
                guide_text = _norm(page.locator("main").inner_text())
                for text in (
                    "Larcombe in 60 seconds",
                    "How work moves through Larcombe",
                    "The pages",
                    "Key ideas",
                    "Limits to know",
                    "Your first send, step by step",
                    "Take the tour",
                ):
                    assert text in guide_text
                assert "no DSN or mailbox-provider bounce/complaint webhook" in guide_text
                assert "not post-send bounce tracking" in guide_text
                pages_items = page.locator('[data-lc-component="guide-item"]')
                assert pages_items.count() >= 11
                pages_text = _norm(pages_items.all_inner_texts().__str__())
                for label in (
                    "Dashboard",
                    "Lists",
                    "Contacts",
                    "Policies",
                    "Campaigns",
                    "Review",
                    "Replies",
                    "Follow-ups",
                    "Quarantine",
                    "Settings",
                    "Sessions",
                    "Worker tokens and IP allowlist",
                    "Pacing guardrails",
                    "DNS diagnostics",
                    "Unsubscribe page",
                    "Follow-up template",
                ):
                    assert label in pages_text, label
                guide_links = page.locator("main a[href]")
                targets = {
                    _href_target(page, f"main a[href] >> nth={index}")
                    for index in range(guide_links.count())
                }
                paths = {path for path, _ in targets}
                for path in (
                    "/",
                    "/lists",
                    "/contacts",
                    "/policies",
                    "/campaigns",
                    "/review",
                    "/replies",
                    "/follow-ups",
                    "/account/sessions",
                    "/settings/workers",
                    "/settings/guardrails",
                    "/settings/dns",
                    "/settings/unsubscribe",
                    "/settings/follow-ups",
                ):
                    assert path in paths, path
                assert any(
                    path == "/" and query == "tour=1" for path, query in targets
                )
                page.set_viewport_size({"width": 1440, "height": 900})
                screenshot(page, "guide-1440x900.png")
                page.set_viewport_size({"width": 390, "height": 844})
                page.reload(wait_until="load")
                _wait_ready(page)
                _assert_no_horizontal_overflow(page, "guide-390x844")
                screenshot(page, "guide-390x844.png")
                page.set_viewport_size({"width": 1440, "height": 900})

                # Guide "Take the tour" CTA navigates to /?tour=1 and opens it.
                page.locator('[data-lc-component="actions"] a').filter(
                    has_text="Take the tour"
                ).first.click()
                dialog.wait_for(state="visible")
                page.wait_for_function(
                    "() => window.location.pathname === '/' && window.location.search === ''"
                )
                assert page.url == f"{origin}/"
                assert _norm(progress.text_content()) == f"Step 1 of {step_count}"
                assert dialog.get_attribute("role") == "dialog"

                # Screenshot one tour step (workflow highlighted) at 1440x900.
                next_button.click()
                assert _norm(progress.text_content()) == f"Step 2 of {step_count}"
                page.wait_for_timeout(350)
                screenshot(page, "tour-step-1440x900.png")

                # Continue to the last step (Finish) and verify it closes.
                while _norm(next_button.text_content()) != "Finish":
                    next_button.click()
                assert _norm(progress.text_content()) == f"Step {step_count} of {step_count}"
                assert (
                    page.locator('[data-lc-tour="help"]')
                    .evaluate("el => el.classList.contains('lc-tour-highlight')")
                )
                next_button.click()
                dialog.wait_for(state="hidden")
                assert (
                    page.evaluate(
                        "() => window.localStorage.getItem('larcombe.tour.dashboard.v1')"
                    )
                    == "done"
                )
                page.reload(wait_until="load")
                _wait_ready(page)
                assert overlay.get_attribute("hidden") is not None

                # --- Empty dashboard screenshots at three viewports. --------
                for width, height in ((1920, 1051), (1440, 900), (390, 844)):
                    page.set_viewport_size({"width": width, "height": height})
                    page.goto(f"{origin}/", wait_until="load")
                    _wait_ready(page)
                    assert overlay.get_attribute("hidden") is not None
                    assert page.locator("h1").inner_text().strip() == "Dashboard"
                    _assert_no_horizontal_overflow(
                        page, f"empty-dashboard-{width}x{height}"
                    )
                    screenshot(page, f"empty-dashboard-{width}x{height}.png")

                # --- JS failure fallback: hidden overlay never blocks. ------
                page.evaluate(
                    "() => window.localStorage.removeItem('larcombe.tour.dashboard.v1')"
                )
                fail_page = context.new_page()
                fail_page.route("**/static/js/guide.js", lambda route: route.abort())
                fail_page.goto(f"{origin}/", wait_until="load")
                assert fail_page.locator("h1").inner_text().strip() == "Dashboard"
                fail_overlay = fail_page.locator("[data-lc-tour-overlay]")
                assert fail_overlay.get_attribute("hidden") is not None
                fail_page.locator(
                    '[data-lc-tour="intro"] [data-lc-action="start-tour"]'
                ).click()
                assert fail_overlay.get_attribute("hidden") is not None
                fail_page.locator('nav[data-lc-component="nav"] a', has_text="Lists").click()
                fail_page.wait_for_url(LISTS_PATTERN, timeout=20000)
                assert fail_page.locator("h1").inner_text().strip()
                fail_page.close()
                page.evaluate(
                    "() => window.localStorage.setItem('larcombe.tour.dashboard.v1', 'done')"
                )

                # --- Populate via the tenant repository, then check cards. ---
                cipher = FieldCipher(
                    master_key=base64.b64decode(live_app.master_key),
                    blind_index_key=base64.b64decode(live_app.blind_index_key),
                    key_id="e2e-key-1",
                    key_version=1,
                )
                seed_populated_dashboard(
                    engine,
                    cipher,
                    tenant_id,
                    now=datetime.now(UTC),
                    domain=f"dash-{suffix}.example",
                    configure_dns=False,
                )
                page.set_viewport_size({"width": 1440, "height": 900})
                page.goto(f"{origin}/", wait_until="load")
                _wait_ready(page)
                assert overlay.get_attribute("hidden") is not None
                assert page.locator("h1").inner_text().strip() == "Dashboard"
                assert _metric(page, "lists") == "2"
                assert _metric_subs(page, "lists")[0] == "3 memberships · 3 contacts"
                assert _metric(page, "active-contacts") == "1"
                assert (
                    _metric_subs(page, "active-contacts")[0]
                    == "2 do not mail of 3 total"
                )
                assert _metric(page, "do-not-mail") == "4"
                assert (
                    _metric_subs(page, "do-not-mail")[0]
                    == "3 addresses · 1 companies · 4 rules"
                )
                assert _metric(page, "active-campaigns") == "1"
                assert (
                    _metric_subs(page, "active-campaigns")[0] == "1 drafts · 4 total"
                )
                assert _metric(page, "sending-pace") == "50/hour"
                assert (
                    _metric_subs(page, "sending-pace")[0]
                    == "Daily cap 1500 · Africa/Johannesburg"
                )
                assert _metric(page, "delivery-rate") == "50%"
                assert (
                    _metric_subs(page, "delivery-rate")[0] == "2 sent · 2 failed"
                )
                assert _metric(page, "failed-deliveries") == "2"
                failed_subs = " ".join(
                    _metric_subs(page, "failed-deliveries")
                    + _metric_hints(page, "failed-deliveries")
                )
                assert "By cause:" in failed_subs
                assert "recipient 1" in failed_subs
                assert "auth/sender 0" in failed_subs
                assert "content/data 1" in failed_subs
                assert "other 0" in failed_subs
                assert "not post-send bounce tracking" in failed_subs
                assert _metric(page, "unsubscribes") == "1"
                assert _metric_subs(page, "unsubscribes")[0] == "Permanent opt-outs"
                assert "Reply and unsubscribe-page opt-outs" in " ".join(
                    _metric_hints(page, "unsubscribes")
                )
                assert page.locator(
                    '[data-lc-metric="unsubscribes"] a'
                ).count() == 0
                assert _metric(page, "positive-replies") == "3"
                assert (
                    _metric_subs(page, "positive-replies")[0]
                    == "2 in the last 30 days"
                )
                assert _metric(page, "dns-health") == "Not set up"
                assert "7 waiting" in _norm(page.locator("main").inner_text())
                assert page.locator("[data-lc-attention-row]").count() == 6
                assert "Getting started" not in page.locator("main").inner_text()
                workflow_review = page.locator('[data-lc-workflow-step="review"]')
                assert "Approve messages" in _norm(workflow_review.inner_text())
                assert _href_target(
                    page, '[data-lc-workflow-step="review"] h3 a'
                )[0] == "/campaigns"
                for row, path, query in (
                    ("possibly_sent", "/review", "state=possibly_sent"),
                    ("quarantined", "/replies", "filter=quarantined"),
                    ("failed", "/review", "state=failed"),
                    ("held", "/review", "state=held"),
                    ("pending_review", "/review", "state=pending_review"),
                    ("draft_messages", "/campaigns", ""),
                ):
                    actual_path, actual_query = _href_target(
                        page, f'[data-lc-attention-row="{row}"] a'
                    )
                    assert actual_path == path, row
                    assert actual_query == query, row

                # --- Links from dashboard cards to review/replies/settings. -
                page.locator(
                    '[data-lc-metric="failed-deliveries"] [data-lc-component="metric-title"] a'
                ).click()
                page.wait_for_url(re.compile(r"/review(?:\?.*)?$"), timeout=20000)
                assert "/review" in page.url and "state=failed" in page.url
                page.wait_for_load_state("load")
                _wait_ready(page)
                _dismiss_tour_if_open(page)
                page.locator('nav[data-lc-component="nav"] a', has_text="Dashboard").click()
                page.wait_for_url(DASHBOARD_PATTERN, timeout=20000)
                _wait_ready(page)
                page.locator(
                    '[data-lc-metric="positive-replies"] [data-lc-component="metric-title"] a'
                ).click()
                page.wait_for_url(re.compile(r"/replies(?:\?.*)?$"), timeout=20000)
                assert "/replies" in page.url and "intent=positive" in page.url
                page.wait_for_load_state("load")
                _wait_ready(page)
                _dismiss_tour_if_open(page)
                page.locator('nav[data-lc-component="nav"] a', has_text="Dashboard").click()
                page.wait_for_url(DASHBOARD_PATTERN, timeout=20000)
                _wait_ready(page)
                page.locator(
                    '[data-lc-metric="sending-pace"] [data-lc-component="metric-title"] a'
                ).click()
                page.wait_for_url(
                    re.compile(r"/settings/guardrails(?:\?.*)?$"), timeout=20000
                )
                assert "/settings/guardrails" in page.url
                page.wait_for_load_state("load")
                _wait_ready(page)
                _dismiss_tour_if_open(page)
                page.locator('nav[data-lc-component="nav"] a', has_text="Dashboard").click()
                page.wait_for_url(DASHBOARD_PATTERN, timeout=20000)
                _wait_ready(page)

                # --- Populated dashboard screenshots + mobile overflow. -----
                for width, height in ((1920, 1051), (1440, 900), (390, 844)):
                    page.set_viewport_size({"width": width, "height": height})
                    page.goto(f"{origin}/", wait_until="load")
                    _wait_ready(page)
                    assert overlay.get_attribute("hidden") is not None
                    assert _metric(page, "lists") == "2"
                    assert _metric(page, "positive-replies") == "3"
                    _assert_no_horizontal_overflow(
                        page, f"populated-dashboard-{width}x{height}"
                    )
                    screenshot(page, f"populated-dashboard-{width}x{height}.png")

                # Mobile tour dialog stays inside the viewport (bottom sheet).
                page.set_viewport_size({"width": 390, "height": 844})
                page.goto(f"{origin}/?tour=1", wait_until="load")
                _wait_ready(page)
                dialog.wait_for(state="visible")
                box = dialog.bounding_box()
                assert box is not None
                assert box["x"] >= 0 and box["y"] >= 0
                assert box["x"] + box["width"] <= 390 + 1
                assert box["y"] + box["height"] <= 844 + 1
                page.wait_for_timeout(350)
                screenshot(page, "tour-mobile-390x844.png")
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")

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
