"""G4 browser test: the policy page shows compliance sources and recorded decisions.

Creates a POPIA policy through the UI, records one compliance event for it in the
test database, then checks that the read-only "Compliance sources and decisions"
section shows the pinned module/version/strictness/sticky mark, the module's
source citations (with safe link attributes) and the event's decision, reason,
explanation and cited sources - without raw recipient or message content.
"""

from __future__ import annotations

import re
import time
import uuid

import pyotp
import pytest
from sqlalchemy import create_engine, text
from tour_support import disable_auto_tours

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
POLICY_EDIT_PATTERN = re.compile(r"/policies/([0-9a-f-]{36})/edit")

EXPLANATION = "Consent request allowed under the POPIA direct-marketing rules."


def _wait_ready(page) -> None:
    """Wait for the deferred auth.js to be loaded before a JS-driven action."""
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


def _run_sensitive(page, secret: str, action) -> None:
    action()
    page.wait_for_load_state("load")
    if page.locator('[data-lc-form="step-up"]').count() > 0:
        _wait_ready(page)
        page.fill("#step-up-totp-code", pyotp.TOTP(secret).at(int(time.time()) + 30))
        page.locator('[data-lc-form="step-up"] [data-lc-factor="totp"]').click()
        page.locator('[data-lc-form="step-up"]').wait_for(state="detached", timeout=20000)
        page.wait_for_load_state("load")
        action()
        page.wait_for_load_state("load")


@pytest.mark.gate_g4
def test_policy_page_shows_sources_and_recorded_decisions(live_app) -> None:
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
    email = f"g4-owner-{uuid.uuid4().hex[:12]}@example.test"
    tenant_slug = f"g4-{uuid.uuid4().hex[:8]}"
    result = bootstrap(
        tenant_slug=tenant_slug,
        email=email,
        display_name="G4 Owner",
        settings=settings,
    )
    invite_url = result["invite_url"]
    tenant_id = result["tenant_id"]
    policy_name = "G4 POPIA policy"

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:  # pragma: no cover - depends on the environment
            pytest.fail(f"Chromium is not installed for Playwright. ({exc})")
        context = browser.new_context()
        disable_auto_tours(context)
        page = context.new_page()
        page_errors: list[str] = []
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
            secret = _enrol(page, invite_url, live_app.origin)

            # Create a POPIA policy through the UI.
            page.goto(f"{live_app.origin}/policies/new", wait_until="load")
            option = page.locator('section[data-lc-module-option="popia"] a')
            option.wait_for(state="visible")
            option.click()
            page.wait_for_load_state("load")
            section = page.locator('section[data-lc-module="popia"]')
            section.wait_for(state="visible")

            def create_policy() -> None:
                page.fill("#policy-name-new-popia", policy_name)
                page.fill("#new-popia-legal_name", "Acme G4 (Pty) Ltd")
                page.fill("#new-popia-postal_address", "1 Test Road, Cape Town, 8001")
                page.fill(
                    "#new-popia-opt_out_line", "Reply STOP and we will not contact you again."
                )
                section.locator('form button[type="submit"]').click()

            _run_sensitive(page, secret, create_policy)
            match = POLICY_EDIT_PATTERN.search(page.url)
            assert match, f"policy create did not land on the edit page: {page.url}"
            policy_id = match.group(1)

            # Record one compliance event for this policy (the G4 engine writes
            # these rows; the UI test seeds the same safe columns directly).
            engine = create_engine(live_app.admin_database_url)
            try:
                with engine.begin() as connection:
                    connection.execute(
                        text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                        {"tid": tenant_id},
                    )
                    event_id = connection.execute(
                        text(
                            "INSERT INTO compliance_events "
                            "(tenant_id, policy_id, module_id, module_version, message_id, "
                            "event_type, decision, reason_code, explanation, source_ids, "
                            "actor_type, created_at) VALUES "
                            "(CAST(:tid AS uuid), CAST(:pid AS uuid), 'popia', '0.1.0', NULL, "
                            "'assess', 'allowed', 'consent_request_allowed', :explanation, "
                            "ARRAY['ZA-POPIA-ACT-S11','ZA-POPIA-ACT'], 'system', now()) "
                            "RETURNING id"
                        ),
                        {"tid": tenant_id, "pid": policy_id, "explanation": EXPLANATION},
                    ).scalar_one()
            finally:
                engine.dispose()
            assert event_id

            # Open the policy page and inspect the read-only section.
            page.goto(f"{live_app.origin}/policies/{policy_id}/edit", wait_until="load")
            section = page.locator("#compliance")
            section.wait_for(state="visible")
            assert section.locator("h2").inner_text().strip() == (
                "Compliance sources and decisions"
            )
            section_text = section.inner_text()
            section_lower = section_text.lower()
            assert "pinned module" in section_lower
            assert "popia" in section_text and "v0.1.0" in section_text
            assert "strictness" in section_lower and "50" in section_text
            assert "sticky mark" in section_lower

            # Module sources: citation links with safe attributes and visible URLs.
            source_items = section.locator('[data-lc-component="source"]')
            source_count = source_items.count()
            assert source_count >= 2, f"expected module sources, got {source_count}"
            source_ids = {
                source_items.nth(i).get_attribute("data-lc-source-id")
                for i in range(source_count)
            }
            assert {"ZA-POPIA-ACT-S11", "ZA-POPIA-ACT"} <= source_ids
            link_checks = section.locator('[data-lc-component="source-link"]')
            assert link_checks.count() == source_count
            for index in range(link_checks.count()):
                link = link_checks.nth(index)
                assert link.get_attribute("rel") == "noopener noreferrer"
                assert link.get_attribute("target") == "_blank"
                assert (link.get_attribute("href") or "").startswith("https://")
            official_badges = source_items.locator('[data-lc-component="badge"]')
            assert any(
                "Official" in official_badges.nth(i).inner_text()
                for i in range(official_badges.count())
            )
            url_nodes = section.locator('[data-lc-component="source-url"]')
            assert url_nodes.count() == source_count
            for index in range(url_nodes.count()):
                assert "https://" in url_nodes.nth(index).inner_text()

            # The recorded event: decision, reason, explanation and citations.
            events = section.locator("[data-lc-event]")
            assert events.count() >= 1
            event = events.first
            assert event.locator('[data-lc-event-type]').inner_text().strip() == "assess"
            assert (
                event.locator('[data-lc-event-reason]').inner_text().strip()
                == "consent_request_allowed"
            )
            assert event.locator('[data-lc-event-explanation]').inner_text().strip() == EXPLANATION
            assert "Allowed" in event.inner_text()
            assert "v0.1.0" in event.inner_text()
            assert event.locator("time[datetime]").count() == 1
            citations = event.locator('[data-lc-component="citation-link"]')
            assert citations.count() == 2
            cited_hrefs = set()
            for index in range(citations.count()):
                citation = citations.nth(index)
                assert citation.get_attribute("rel") == "noopener noreferrer"
                assert citation.get_attribute("target") == "_blank"
                cited_hrefs.add(citation.get_attribute("href"))
            assert len(cited_hrefs) >= 1
            assert all(href and href.startswith("https://") for href in cited_hrefs)

            # No recipient or message content on the policy page.
            assert email not in page.content()

            # The policies index links to the section.
            page.goto(f"{live_app.origin}/policies", wait_until="load")
            sources_link = page.locator(
                f'a[href$="/policies/{policy_id}/edit#compliance"]'
            )
            assert sources_link.count() >= 1
            assert "Sources" in sources_link.first.inner_text()

            assert not page_errors, f"uncaught page errors: {page_errors!r}"
        finally:
            context.close()
            browser.close()
