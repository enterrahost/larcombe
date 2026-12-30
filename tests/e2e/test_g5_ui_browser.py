"""G5 browser flow: campaigns, preview, approval, review queue, workers and guardrails.

Drives the real app and templates with Chromium and the G2 virtual authenticator:
create a POPIA policy, list, contacts and a neutral campaign; preview without
side effects; activate and batch-approve messages; approve a guard-failing
campaign message into the held state with explanation and citations; inspect a
seeded possibly_sent message in the read-only review queue; create/rotate/revoke
worker tokens (raw token shown once); add/remove an allowlist CIDR; validate
pacing settings; and check that audit/compliance surfaces contain no raw
recipient or message content.
"""

from __future__ import annotations

import csv
import io
import json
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
LIST_PATTERN = re.compile(r"/lists/([0-9a-f-]{36})(?:\?.*)?$")
CAMPAIGN_PATTERN = re.compile(r"/campaigns/([0-9a-f-]{36})")
MESSAGE_HREF_PATTERN = re.compile(r"/messages/[0-9a-f-]{36}")

NEUTRAL_SUBJECT = "Permission to share more information"
NEUTRAL_BODY = (
    "Hi {{first_name}},\n\n"
    "My name is Alex, from {{legal_name}}. We provide invoice software for small businesses.\n\n"
    "If you would like more information, please reply and let me know."
)
SALESY_SUBJECT = "A special offer for {{company}}"
SALESY_BODY = (
    "Hello {{first_name}},\n\n"
    "Book a call at https://example.com today and get 50% off our invoice software. "
    "This offer ends today only."
)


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


def _run_page_action(page, action) -> None:
    """Run a form action and wait for the resulting navigation to finish."""
    with page.expect_navigation(wait_until="load", timeout=30000):
        action()


def _run_sensitive(page, secret: str, action) -> None:
    """Run a form action; if the server answers with step-up, complete it and retry."""
    _run_page_action(page, action)
    if page.locator('[data-lc-form="step-up"]').count() > 0:
        _wait_ready(page)
        page.fill("#step-up-totp-code", pyotp.TOTP(secret).at(int(time.time()) + 30))
        page.locator('[data-lc-form="step-up"] [data-lc-factor="totp"]').click()
        page.locator('[data-lc-form="step-up"]').wait_for(state="detached", timeout=20000)
        page.wait_for_load_state("load")
        _run_page_action(page, action)


def _contacts_csv() -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["email", "first_name", "last_name", "company", "country"])
    writer.writerow(["alice@alpha.test", "Alice", "Alpha", "Alpha Co", "ZA"])
    writer.writerow(["bob@beta.test", "Bob", "Beta", "Beta Co", "ZA"])
    return out.getvalue().encode("utf-8")


@pytest.mark.gate_g5
def test_g5_campaign_approval_review_workers_and_guardrails(live_app) -> None:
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
    owner_email = f"g5-owner-{uuid.uuid4().hex[:12]}@example.test"
    tenant_slug = f"g5-{uuid.uuid4().hex[:8]}"
    result = bootstrap(
        tenant_slug=tenant_slug,
        email=owner_email,
        display_name="G5 Owner",
        settings=settings,
    )
    invite_url = result["invite_url"]
    tenant_id = result["tenant_id"]

    engine = create_engine(live_app.admin_database_url)

    def _bind(connection) -> None:
        connection.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )

    def db_scalar(sql: str, **params):
        with engine.begin() as connection:
            _bind(connection)
            return connection.execute(text(sql), params).scalar_one_or_none()

    def db_rows(sql: str, **params):
        with engine.begin() as connection:
            _bind(connection)
            return [tuple(row) for row in connection.execute(text(sql), params)]

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    base = live_app.origin
    token_names = "G5 sender app"
    allowlist_cidr = "203.0.113.10/32"

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:  # pragma: no cover - depends on the environment
            pytest.fail(f"Chromium is not installed for Playwright. ({exc})")
        context = browser.new_context(viewport={"width": 1366, "height": 900})
        disable_auto_tours(context)
        page = context.new_page()
        page_errors: list[str] = []
        console_errors: list[str] = []
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on(
            "console",
            lambda message: console_errors.append(message.text)
            if message.type == "error"
            else None,
        )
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
            secret = _enrol(page, invite_url, base)

            # ---- POPIA policy through the UI
            page.goto(f"{base}/policies/new", wait_until="load")
            page.locator('section[data-lc-module-option="popia"] a').click()
            page.wait_for_load_state("load")
            section = page.locator('section[data-lc-module="popia"]')
            section.wait_for(state="visible")

            def create_policy() -> None:
                page.fill("#policy-name-new-popia", "G5 POPIA policy")
                page.fill("#new-popia-legal_name", "Acme G5 (Pty) Ltd")
                page.fill("#new-popia-postal_address", "1 Test Road, Cape Town, 8001")
                page.fill("#new-popia-opt_out_line", "Reply STOP to opt out.")
                section.locator('form button[type="submit"]').click()

            _run_sensitive(page, secret, create_policy)
            match = POLICY_EDIT_PATTERN.search(page.url)
            assert match, f"policy create failed at {page.url}"
            policy_id = match.group(1)

            # ---- POPIA list and two contacts (different companies) via CSV import
            page.goto(f"{base}/lists", wait_until="load")
            page.fill("#list-name", "G5 prospects")
            page.select_option("#list-policy", value=policy_id)
            page.locator('form[data-lc-form="list-create"] button[type="submit"]').click()
            page.wait_for_load_state("load")
            match = LIST_PATTERN.search(page.url)
            assert match, f"list create failed at {page.url}"
            list_id = match.group(1)

            page.locator('form[data-lc-form="list-import"] input[type="file"]').set_input_files(
                {"name": "g5-contacts.csv", "mimeType": "text/csv", "buffer": _contacts_csv()}
            )
            page.locator('form[data-lc-form="list-import"] button[type="submit"]').click()
            page.wait_for_url(
                re.compile(rf"/lists/{re.escape(list_id)}/import(?:\?.*)?$"), timeout=30000
            )
            assert page.locator("main h1").inner_text().strip() == "Import report"
            assert page.locator('[data-lc-import-stat="accepted"] dd').inner_text().strip() == "2"
            page.goto(f"{base}/lists/{list_id}", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "G5 prospects"

            # ---- Campaigns list and creation
            page.goto(f"{base}/campaigns", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Campaigns"
            assert "No campaigns yet" in page.locator("main").inner_text()

            def create_campaign(name: str, subject: str, body: str) -> str:
                page.goto(f"{base}/campaigns/new", wait_until="load")

                def action() -> None:
                    page.fill("#campaign-name", name)
                    page.select_option("#campaign-list", value=list_id)
                    page.fill("#campaign-subject", subject)
                    page.fill("#campaign-body", body)
                    page.locator(
                        'form[data-lc-form="campaign-create"] button[type="submit"]'
                    ).click()

                _run_sensitive(page, secret, action)
                match = CAMPAIGN_PATTERN.search(page.url)
                assert match, f"campaign create failed at {page.url}"
                campaign_id = match.group(1)
                page.goto(f"{base}/campaigns/{campaign_id}", wait_until="load")
                return campaign_id

            neutral_id = create_campaign("G5 neutral consent", NEUTRAL_SUBJECT, NEUTRAL_BODY)
            assert page.locator("main h1").inner_text().strip() == "G5 neutral consent"
            assert "Draft" in page.locator("main").inner_text()

            # ---- Preview: rendered per contact, no message/claim created
            page.goto(f"{base}/campaigns/{neutral_id}/preview", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Preview"
            preview_text = page.locator("main").inner_text()
            assert "Preview only" in preview_text
            assert page.locator("[data-lc-preview]").count() >= 1
            first_preview = page.locator("[data-lc-preview]").first.inner_text()
            assert "Alice" in first_preview
            letter = (
                page.locator("[data-lc-preview] [data-lc-component='letter']")
                .first.inner_text()
            )
            assert "invoice software" in letter
            assert "Acme G5 (Pty) Ltd" in letter
            assert "1 Test Road, Cape Town, 8001" in letter
            assert "Reply STOP to opt out." in letter
            page.select_option("#preview-contact", label="bob@beta.test")
            with page.expect_navigation(wait_until="load", timeout=30000):
                page.locator('form[data-lc-form="preview-pick"] button[type="submit"]').click()
            assert "Bob" in page.locator("[data-lc-preview]").first.inner_text()
            assert (
                db_scalar(
                    "SELECT count(*) FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND campaign_id = CAST(:cid AS uuid)",
                    tid=tenant_id,
                    cid=neutral_id,
                )
                == 0
            )

            # ---- Activate and batch approve the two messages
            page.goto(f"{base}/campaigns/{neutral_id}", wait_until="load")

            def activate(campaign_id: str) -> None:
                page.goto(f"{base}/campaigns/{campaign_id}", wait_until="load")
                _run_sensitive(
                    page,
                    secret,
                    lambda: page.locator(
                        'form[action$="/activate"] button[type="submit"]'
                    ).click(),
                )
                page.wait_for_load_state("load")

            activate(neutral_id)
            page.goto(f"{base}/campaigns/{neutral_id}", wait_until="load")
            assert page.locator("tr[data-lc-message-row]").count() == 2
            assert page.locator('tr[data-lc-message-state="draft"]').count() == 2
            assert (
                db_scalar(
                    "SELECT count(*) FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND campaign_id = CAST(:cid AS uuid)",
                    tid=tenant_id,
                    cid=neutral_id,
                )
                == 2
            )

            def batch_approve() -> None:
                boxes = page.locator('input[name="message_ids"]:not([disabled])')
                assert boxes.count() == 2
                for index in range(boxes.count()):
                    boxes.nth(index).check()
                page.locator(
                    'form[data-lc-form="campaign-approve"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, batch_approve)
            page.goto(f"{base}/campaigns/{neutral_id}", wait_until="load")
            assert page.locator('tr[data-lc-message-state="approved"]').count() == 2
            approved_audit = db_scalar(
                "SELECT count(*) FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                "AND action = 'message.approved' AND after_json::text LIKE :pat",
                tid=tenant_id,
                pat=f"%{neutral_id}%",
            )
            assert approved_audit == 2

            # ---- Guard-failing campaign: per-message approval lands in held
            guard_id = create_campaign("G5 salesy consent", SALESY_SUBJECT, SALESY_BODY)
            activate(guard_id)
            page.goto(f"{base}/campaigns/{guard_id}", wait_until="load")

            def approve_alice() -> None:
                row = page.locator("tr[data-lc-message-row]", has_text="alice@alpha.test")
                row.locator('form[action$="/approve"] button[type="submit"]').click()

            _run_sensitive(page, secret, approve_alice)
            page.goto(f"{base}/campaigns/{guard_id}", wait_until="load")
            alice_row = page.locator('tr[data-lc-message-row][data-lc-message-state="held"]')
            assert alice_row.count() == 1
            held_text = alice_row.inner_text()
            assert "alice@alpha.test" in held_text
            assert alice_row.locator('[data-lc-component="reason"]').count() >= 1
            assert alice_row.locator('[data-lc-component="citations"] a').count() >= 1
            href = alice_row.locator('a[href*="/messages/"]').first.get_attribute("href")
            assert href and MESSAGE_HREF_PATTERN.search(href), href
            held_message_id = MESSAGE_HREF_PATTERN.search(href).group(0).rsplit("/", 1)[-1]

            # ---- Message detail: state, explanation, citations; no send/retry controls
            page.goto(f"{base}{href}" if href.startswith("/") else href, wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Message"
            detail_text = page.locator("main").inner_text()
            assert "Held" in detail_text
            assert "50% off" in detail_text
            decisions = page.locator("main [data-lc-event]")
            assert decisions.count() >= 1
            explanation_node = page.locator(
                "main [data-lc-event] [data-lc-component='explanation']"
            ).first
            explanation_text = explanation_node.inner_text().strip()
            assert explanation_text
            assert "alice@alpha.test" not in explanation_text
            assert (
                page.locator("main [data-lc-event] [data-lc-component='citations'] a").count()
                >= 1
            )
            for selector in ('button:has-text("Approve")', 'button:has-text("Retry")',
                             'button:has-text("Send")'):
                assert page.locator(f"main {selector}").count() == 0

            # ---- Review queue: seeded possibly_sent row, read-only, filters
            seed_id = create_campaign(
                "G5 review seed",
                "Seed subject",
                "Hi {{first_name}},\n\nThis is a seed campaign for the review queue.",
            )
            contact_id = db_scalar(
                "SELECT id FROM contacts WHERE tenant_id = CAST(:tid AS uuid) "
                "ORDER BY created_at, id LIMIT 1",
                tid=tenant_id,
            )
            seed_message_id = db_scalar(
                "INSERT INTO messages (tenant_id, campaign_id, contact_id, policy_id, "
                "message_kind, state, subject_enc, body_enc, key_id, key_version, "
                "scheduled_at, dispatched_at, lease_expires_at, error, sending_domain, "
                "attempt_count) VALUES (CAST(:tid AS uuid), CAST(:cid AS uuid), "
                "CAST(:kid AS uuid), CAST(:pid AS uuid), 'consent_request', "
                "'possibly_sent', :subj, :body, 'e2e-key-1', 1, now(), now(), "
                "now() + interval '10 minutes', 'lease_expired', 'alpha.test', 1) "
                "RETURNING id",
                tid=tenant_id,
                cid=seed_id,
                kid=str(contact_id),
                pid=policy_id,
                subj=b"seed-subject-ciphertext",
                body=b"seed-body-ciphertext",
            )
            assert seed_message_id

            page.goto(f"{base}/review", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Review queue"
            assert "never retried automatically" in page.locator("main").inner_text()
            review_rows = page.locator("tr[data-lc-review-row]")
            assert review_rows.count() >= 1
            assert "G5 review seed" in review_rows.first.inner_text()
            assert "Possibly sent" in review_rows.first.inner_text()
            assert (
                page.locator(
                    'tr[data-lc-review-row] button:has-text("Approve"), '
                    'tr[data-lc-review-row] button:has-text("Retry"), '
                    'tr[data-lc-review-row] a:has-text("Approve"), '
                    'tr[data-lc-review-row] a:has-text("Retry")'
                ).count()
                == 0
            )
            with page.expect_navigation(wait_until="load", timeout=30000):
                page.locator('nav[data-lc-component="tabs"] a', has_text="Held").click()
            assert "state=held" in page.url
            assert page.locator('tr[data-lc-review-state="held"]').count() >= 1

            # ---- Worker tokens: create (raw once), rotate, revoke
            page.goto(f"{base}/settings/workers", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == (
                "Worker tokens and IP allowlist"
            )
            assert page.locator('form[data-lc-form="worker-token-create"]').count() == 1
            assert page.locator('input[name="scopes"]:checked').count() == 2

            def create_token() -> None:
                page.fill("#worker-token-name", token_names)
                page.locator(
                    'form[data-lc-form="worker-token-create"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, create_token)
            page.locator("[data-lc-new-token]").wait_for(state="visible")
            first_raw = page.locator("[data-lc-new-token]").inner_text().strip()
            assert first_raw.startswith("lcw_") and len(first_raw) == 47
            db_row = db_rows(
                "SELECT token_hint, token_hash, revoked_at, name FROM worker_tokens "
                "WHERE tenant_id = CAST(:tid AS uuid) AND name = :name "
                "ORDER BY created_at DESC LIMIT 1",
                tid=tenant_id,
                name=token_names,
            )
            assert len(db_row) == 1
            hint, token_hash, revoked_at, name = db_row[0]
            assert revoked_at is None
            assert hint == token_hash[:8]
            assert first_raw not in (hint, token_hash)

            page.goto(f"{base}/settings/workers", wait_until="load")
            assert page.locator("[data-lc-new-token]").count() == 0
            assert first_raw not in page.content()

            def rotate_token() -> None:
                row = page.locator("tr[data-lc-worker-token]").filter(has_text="Active").first
                details = row.locator("details").filter(has_text="Rotate")
                details.locator("summary").click()
                details.locator('form[action$="/rotate"] button[type="submit"]').click()

            _run_sensitive(page, secret, rotate_token)
            page.locator("[data-lc-new-token]").wait_for(state="visible")
            second_raw = page.locator("[data-lc-new-token]").inner_text().strip()
            assert second_raw.startswith("lcw_") and len(second_raw) == 47
            assert second_raw != first_raw
            rows = db_rows(
                "SELECT revoked_reason, rotated_from IS NOT NULL, revoked_at IS NULL "
                "FROM worker_tokens WHERE tenant_id = CAST(:tid AS uuid) "
                "AND name = :name ORDER BY created_at",
                tid=tenant_id,
                name=token_names,
            )
            assert len(rows) == 2
            assert rows[0][0] == "rotated" and rows[0][2] is False
            assert rows[1][1] is True and rows[1][2] is True

            def revoke_token() -> None:
                row = page.locator("tr[data-lc-worker-token]").filter(has_text="Active").first
                row.locator("summary").filter(has_text=re.compile(r"^Revoke")).click()
                row.locator('form[action$="/revoke"] button[type="submit"]').click()

            _run_sensitive(page, secret, revoke_token)
            page.wait_for_load_state("load")
            assert "Token revoked." in page.locator("main").inner_text()
            active_count = db_scalar(
                "SELECT count(*) FROM worker_tokens "
                "WHERE tenant_id = CAST(:tid AS uuid) AND revoked_at IS NULL",
                tid=tenant_id,
            )
            assert active_count == 0

            # ---- Allowlist: add, show, remove and empty warning
            def add_allowlist() -> None:
                page.fill("#allowlist-cidr", allowlist_cidr)
                page.fill("#allowlist-note", "G5 sender egress")
                page.locator(
                    'form[data-lc-form="worker-allowlist-add"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, add_allowlist)
            page.wait_for_load_state("load")
            assert "Allowlist entry added." in page.locator("main").inner_text()
            entry = page.locator("tr[data-lc-allowlist-entry]").first
            assert allowlist_cidr in entry.inner_text()
            assert "G5 sender egress" in entry.inner_text()
            assert (
                db_scalar(
                    "SELECT count(*) FROM worker_ip_allowlist "
                    "WHERE tenant_id = CAST(:tid AS uuid)",
                    tid=tenant_id,
                )
                == 1
            )

            def remove_allowlist() -> None:
                row = page.locator("tr[data-lc-allowlist-entry]").first
                details = row.locator("details").filter(has_text="Remove")
                details.locator("summary").click()
                details.locator('form[action$="/remove"] button[type="submit"]').click()

            _run_sensitive(page, secret, remove_allowlist)
            page.wait_for_load_state("load")
            assert "Allowlist entry removed." in page.locator("main").inner_text()
            assert page.locator("tr[data-lc-allowlist-entry]").count() == 0
            assert "The allowlist is empty." in page.locator("main").inner_text()
            assert (
                db_scalar(
                    "SELECT count(*) FROM worker_ip_allowlist "
                    "WHERE tenant_id = CAST(:tid AS uuid)",
                    tid=tenant_id,
                )
                == 0
            )

            # ---- Guardrails: invalid timezone rejected, valid pacing saved
            page.goto(f"{base}/settings/guardrails", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Pacing guardrails"
            assert page.locator("[data-lc-current-ip]").inner_text().strip()

            def invalid_pacing() -> None:
                page.select_option("#guardrails-per-hour", "50")
                page.fill("#guardrails-daily-cap", "100")
                page.fill("#guardrails-timezone", "Mars/Olympus")
                page.locator(
                    'form[data-lc-form="guardrails-update"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, invalid_pacing)
            page.wait_for_load_state("load")
            error_text = page.locator("main").inner_text().lower()
            assert any(
                part in error_text
                for part in (
                    "timezone",
                    "something went wrong",
                    "invalid",
                    "check the fields",
                    "need attention",
                )
            )
            assert (
                db_scalar(
                    "SELECT value_json FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND key = 'pacing'",
                    tid=tenant_id,
                )
                is None
            )

            page.goto(f"{base}/settings/guardrails", wait_until="load")

            def valid_pacing() -> None:
                page.select_option("#guardrails-per-hour", "50")
                page.fill("#guardrails-daily-cap", "100")
                page.fill("#guardrails-timezone", "Africa/Johannesburg")
                page.locator(
                    'form[data-lc-form="guardrails-update"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, valid_pacing)
            page.wait_for_load_state("load")
            assert "Pacing guardrails saved." in page.locator("main").inner_text()
            pacing_value = db_scalar(
                "SELECT value_json FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                "AND key = 'pacing'",
                tid=tenant_id,
            )
            if isinstance(pacing_value, str):
                pacing_value = json.loads(pacing_value)
            assert pacing_value["per_hour"] == 50
            assert pacing_value["daily_cap"] == 100
            assert pacing_value["timezone"] == "Africa/Johannesburg"

            # ---- Audit/compliance PII checks and no JS errors
            actions = [
                row[0]
                for row in db_rows(
                    "SELECT action FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                    "ORDER BY id",
                    tid=tenant_id,
                )
            ]
            for expected in (
                "campaign.created",
                "campaign.activated",
                "message.approved",
                "message.approval_refused",
                "worker_token.created",
                "worker_token.rotated",
                "worker_token.revoked",
                "worker_allowlist.added",
                "worker_allowlist.removed",
                "pacing.updated",
            ):
                assert expected in actions, f"missing audit action {expected}"
            snapshots = db_rows(
                "SELECT COALESCE(before_json::text, ''), COALESCE(after_json::text, '') "
                "FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) AND action IN "
                "('campaign.created','campaign.updated','message.approved',"
                "'message.approval_refused','worker_token.created','worker_token.rotated',"
                "'worker_token.revoked','worker_allowlist.added','worker_allowlist.removed',"
                "'pacing.updated')",
                tid=tenant_id,
            )
            audit_text = "\n".join(before + "\n" + after for before, after in snapshots)
            for secret_value in (
                "alice@alpha.test",
                "bob@beta.test",
                owner_email,
                "50% off",
                "invoice software",
                first_raw,
                second_raw,
            ):
                assert secret_value not in audit_text, f"PII leaked to audit: {secret_value}"
            event_rows = db_rows(
                "SELECT COALESCE(explanation, ''), source_ids, COALESCE(reason_code, ''), "
                "COALESCE(module_version, '') FROM compliance_events "
                "WHERE tenant_id = CAST(:tid AS uuid) AND message_id = CAST(:mid AS uuid)",
                tid=tenant_id,
                mid=held_message_id,
            )
            assert event_rows
            for explanation, _unused, reason_code, module_version in event_rows:
                assert reason_code
                assert "alice@alpha.test" not in explanation
                assert "50% off" not in explanation
                assert module_version == "0.1.0"
            assert any(row[1] for row in event_rows)

            assert not page_errors, f"uncaught page errors: {page_errors!r}"
            csp_errors = [
                message for message in console_errors if "Content Security Policy" in message
            ]
            assert not csp_errors, f"CSP violations: {csp_errors!r}"
        finally:
            context.close()
            browser.close()
            engine.dispose()
