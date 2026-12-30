"""G6 browser flow: public unsubscribe, replies/quarantine, follow-ups, DNS and settings.

Drives the real app and templates with Chromium and the G2 virtual authenticator. The
public `/u/<token>` page is exercised in a fresh browser context with no session and no
JavaScript; the portal covers replies, quarantine, follow-up drafts (placeholder badge,
edit, approve), message-detail extensions, DNS diagnostics and the G6 settings pages.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import time
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from tour_support import disable_auto_tours

from larcombe_core.audit_chain import configure_audit_ring
from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.compliance import loader as compliance_loader
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.config import Settings
from larcombe_core.db.models import CompliancePolicy, Contact
from larcombe_core.db.repository import tenant_repository
from larcombe_core.g6.replies import handle_reply
from larcombe_core.g6.unsubscribe import (
    FOLLOW_UP_PLACEHOLDER,
    hash_unsubscribe_token,
    issue_unsubscribe_token,
)
from larcombe_core.keys import build_field_cipher

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
POLICY_EDIT_PATTERN = re.compile(r"/policies/([0-9a-f-]{36})/edit")
LIST_PATTERN = re.compile(r"/lists/([0-9a-f-]{36})(?:\?.*)?$")
CAMPAIGN_PATTERN = re.compile(r"/campaigns/([0-9a-f-]{36})")

SUBJECT = "Permission to share more information"
BODY = (
    "Hi {{first_name}},\n\n"
    "My name is Alex, from {{legal_name}}. We provide invoice software for small businesses.\n\n"
    "If you would like more information, please reply and let me know."
)
UNSUB_DISPLAY_NAME = "G6 Brand Co"
UNSUB_ACCENT = "#7a1f5c"
UNSUB_ACCENT_RGB = "rgb(122, 31, 92)"
UNSUB_INTRO = "We send occasional updates about invoicing. Confirm below to stop them."
FOLLOW_UP_SUBJECT = "Following up on your question"
FOLLOW_UP_BODY = (
    "Hi {{first_name}},\n\n"
    "Thanks for your reply. Would you like a short call about invoice software?\n\n"
    "{{sender_name}}"
)
DNS_DOMAIN = "g6.example.test"
DNS_SELECTOR = "mail"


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
    writer.writerow(["carol@gamma.test", "Carol", "Gamma", "Gamma Co", "ZA"])
    return out.getvalue().encode("utf-8")


@pytest.mark.gate_g6
def test_g6_unsubscribe_replies_followups_dns_and_settings(live_app) -> None:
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
        audit_key=live_app.env["LARCOMBE_AUDIT_KEY"],
    )
    owner_email = f"g6-owner-{uuid.uuid4().hex[:12]}@example.test"
    tenant_slug = f"g6-{uuid.uuid4().hex[:8]}"
    result = bootstrap(
        tenant_slug=tenant_slug,
        email=owner_email,
        display_name="G6 Owner",
        settings=settings,
    )
    invite_url = result["invite_url"]
    tenant_id = result["tenant_id"]

    engine = create_engine(live_app.admin_database_url)
    cipher, audit_ring = build_field_cipher(settings, engine)
    configure_audit_ring(audit_ring)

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

    def db_exec(sql: str, **params):
        with engine.begin() as connection:
            _bind(connection)
            return connection.execute(text(sql), params)

    def _seed_reply(payload: dict) -> dict:
        with Session(engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            compliance_engine = ComplianceEngine(repo, cipher)
            return handle_reply(
                repo,
                compliance_engine,
                cipher,
                payload=payload,
                now=datetime.now(UTC),
                base_url=live_app.origin,
                settings=settings,
            )

    def _issue_token(email: str, message_id: str | None, *, now=None) -> str:
        with Session(engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            policy = repo.get(CompliancePolicy, uuid.UUID(policy_id))
            contact = session.scalar(
                repo.select(Contact, Contact.email_hash == cipher.email_hash(email))
            )
            assert policy is not None and contact is not None
            loaded = compliance_loader.get_loaded_module(
                policy.module_id, version=policy.module_version
            )
            assert loaded is not None
            raw_url = issue_unsubscribe_token(
                repo,
                cipher,
                policy=policy,
                contact=contact,
                message_id=message_id,
                metadata=loaded.metadata,
                message_kind="follow_up",
                now=now or datetime.now(UTC),
                settings=settings,
                base_url=live_app.origin,
            )
            session.commit()
            return raw_url.rsplit("/u/", 1)[-1]

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    base = live_app.origin
    policy_id = ""
    bob_reply_id = ""
    bob_follow_up_id = ""

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:  # pragma: no cover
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
        public_context = None
        try:
            secret = _enrol(page, invite_url, base)

            # ---- Tenant sending domain for DNS diagnostics
            db_exec(
                "UPDATE tenants SET sending_domains = ARRAY[:domain]::text[] "
                "WHERE id = CAST(:tid AS uuid)",
                tid=tenant_id,
                domain=DNS_DOMAIN,
            )

            # ---- Unsubscribe settings: invalid then valid branding/expiry
            page.goto(f"{base}/settings/unsubscribe", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Unsubscribe page"
            assert page.locator('[data-lc-preview="unsubscribe"]').count() == 1

            def invalid_unsubscribe_settings() -> None:
                page.fill("#unsub-display-name", UNSUB_DISPLAY_NAME)
                page.fill("#unsub-accent", "not-a-colour")
                page.fill("#unsub-expiry", "0")
                page.locator(
                    'form[data-lc-form="unsubscribe-settings"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, invalid_unsubscribe_settings)
            page.wait_for_load_state("load")
            error_text = page.locator("main").inner_text().lower()
            assert any(
                part in error_text
                for part in ("error 422", "check the fields", "need attention", "invalid")
            )
            assert (
                db_scalar(
                    "SELECT count(*) FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND key IN ('unsubscribe_page', 'unsubscribe')",
                    tid=tenant_id,
                )
                == 0
            )

            page.goto(f"{base}/settings/unsubscribe", wait_until="load")

            def valid_unsubscribe_settings() -> None:
                page.fill("#unsub-display-name", UNSUB_DISPLAY_NAME)
                page.fill("#unsub-accent", UNSUB_ACCENT)
                page.fill("#unsub-intro", UNSUB_INTRO)
                page.fill("#unsub-expiry", "120")
                page.locator(
                    'form[data-lc-form="unsubscribe-settings"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, valid_unsubscribe_settings)
            page.wait_for_load_state("load")
            assert "Unsubscribe page saved." in page.locator("main").inner_text()
            branding_rows = db_rows(
                "SELECT key, value_json FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                "AND key IN ('unsubscribe_page', 'unsubscribe')",
                tid=tenant_id,
            )
            branding = {
                key: (json.loads(value) if isinstance(value, str) else value)
                for key, value in branding_rows
            }
            assert branding["unsubscribe_page"]["display_name"] == UNSUB_DISPLAY_NAME
            assert branding["unsubscribe_page"]["accent_color"] == UNSUB_ACCENT
            assert branding["unsubscribe_page"]["intro_text"] == UNSUB_INTRO
            assert branding["unsubscribe"]["expiry_days"] == 120

            # ---- POPIA policy, list and three contacts through the UI
            page.goto(f"{base}/policies/new", wait_until="load")
            page.locator('section[data-lc-module-option="popia"] a').click()
            page.wait_for_load_state("load")
            section = page.locator('section[data-lc-module="popia"]')
            section.wait_for(state="visible")

            def create_policy() -> None:
                page.fill("#policy-name-new-popia", "G6 POPIA policy")
                page.fill("#new-popia-legal_name", "Acme G6 (Pty) Ltd")
                page.fill("#new-popia-postal_address", "1 Test Road, Cape Town, 8001")
                page.fill("#new-popia-opt_out_line", "Reply STOP to opt out.")
                section.locator('form button[type="submit"]').click()

            _run_sensitive(page, secret, create_policy)
            match = POLICY_EDIT_PATTERN.search(page.url)
            assert match, f"policy create failed at {page.url}"
            policy_id = match.group(1)

            page.goto(f"{base}/lists", wait_until="load")
            page.fill("#list-name", "G6 prospects")
            page.select_option("#list-policy", value=policy_id)
            page.locator('form[data-lc-form="list-create"] button[type="submit"]').click()
            page.wait_for_load_state("load")
            match = LIST_PATTERN.search(page.url)
            assert match, f"list create failed at {page.url}"
            list_id = match.group(1)

            page.locator('form[data-lc-form="list-import"] input[type="file"]').set_input_files(
                {"name": "g6-contacts.csv", "mimeType": "text/csv", "buffer": _contacts_csv()}
            )
            page.locator('form[data-lc-form="list-import"] button[type="submit"]').click()
            page.wait_for_url(
                re.compile(rf"/lists/{re.escape(list_id)}/import(?:\?.*)?$"), timeout=30000
            )
            assert page.locator('[data-lc-import-stat="accepted"] dd').inner_text().strip() == "3"

            # ---- Campaign: create, activate, approve, then mark sent via the DB
            page.goto(f"{base}/campaigns/new", wait_until="load")

            def create_campaign() -> None:
                page.fill("#campaign-name", "G6 positive consent")
                page.select_option("#campaign-list", value=list_id)
                page.fill("#campaign-subject", SUBJECT)
                page.fill("#campaign-body", BODY)
                page.locator('form[data-lc-form="campaign-create"] button[type="submit"]').click()

            _run_sensitive(page, secret, create_campaign)
            match = CAMPAIGN_PATTERN.search(page.url)
            assert match, f"campaign create failed at {page.url}"
            campaign_id = match.group(1)

            page.goto(f"{base}/campaigns/{campaign_id}", wait_until="load")
            _run_sensitive(
                page,
                secret,
                lambda: page.locator('form[action$="/activate"] button[type="submit"]').click(),
            )
            page.wait_for_load_state("load")
            page.goto(f"{base}/campaigns/{campaign_id}", wait_until="load")

            def batch_approve() -> None:
                boxes = page.locator('input[name="message_ids"]:not([disabled])')
                assert boxes.count() == 3
                for index in range(boxes.count()):
                    boxes.nth(index).check()
                page.locator(
                    'form[data-lc-form="campaign-approve"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, batch_approve)
            page.goto(f"{base}/campaigns/{campaign_id}", wait_until="load")
            assert page.locator('tr[data-lc-message-state="approved"]').count() == 3

            db_exec(
                "UPDATE messages SET state = 'sent', "
                "provider_message_id = 'g6-' || id::text || '@mail.test', sent_at = now() "
                "WHERE tenant_id = CAST(:tid AS uuid) AND campaign_id = CAST(:cid AS uuid)",
                tid=tenant_id,
                cid=campaign_id,
            )
            contact_rows = db_rows(
                "SELECT id, email_hash, company_key FROM contacts "
                "WHERE tenant_id = CAST(:tid AS uuid)",
                tid=tenant_id,
            )
            contact_by_email = {
                email: row
                for row in contact_rows
                for email in ("alice@alpha.test", "bob@beta.test", "carol@gamma.test")
                if row[1] == cipher.email_hash(email)
            }
            assert set(contact_by_email) == {
                "alice@alpha.test",
                "bob@beta.test",
                "carol@gamma.test",
            }
            message_rows = db_rows(
                "SELECT id, contact_id FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                "AND campaign_id = CAST(:cid AS uuid)",
                tid=tenant_id,
                cid=campaign_id,
            )
            message_by_email = {
                email: str(row[0])
                for email, c in contact_by_email.items()
                for row in message_rows
                if str(row[1]) == str(c[0])
            }
            assert set(message_by_email) == {
                "alice@alpha.test",
                "bob@beta.test",
                "carol@gamma.test",
            }
            assert (
                db_scalar(
                    "SELECT count(*) FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND state = 'sent'",
                    tid=tenant_id,
                )
                == 3
            )

            # ---- Public /u/<token>: GET confirms without mutating, POST opts out
            valid_token = _issue_token("carol@gamma.test", message_by_email["carol@gamma.test"])
            expired_token = _issue_token(
                "carol@gamma.test",
                message_by_email["carol@gamma.test"],
                now=datetime.now(UTC) - timedelta(days=5000),
            )
            token_hash = hash_unsubscribe_token(valid_token)

            def _public_state() -> tuple[int, int, bool, str]:
                return (
                    db_scalar(
                        "SELECT count(*) FROM ledger_never_mail "
                        "WHERE tenant_id = CAST(:tid AS uuid) AND reason = 'opt_out'",
                        tid=tenant_id,
                    ),
                    db_scalar(
                        "SELECT count(*) FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                        "AND action = 'unsubscribe.applied'",
                        tid=tenant_id,
                    ),
                    bool(
                        db_scalar(
                            "SELECT applied_at IS NOT NULL FROM unsubscribe_tokens "
                            "WHERE tenant_id = CAST(:tid AS uuid) AND token_hash = :th",
                            tid=tenant_id,
                            th=token_hash,
                        )
                    ),
                    db_scalar(
                        "SELECT state FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                        "AND id = CAST(:mid AS uuid)",
                        tid=tenant_id,
                        mid=message_by_email["carol@gamma.test"],
                    ),
                )

            before_get = _public_state()
            assert before_get == (0, 0, False, "sent")

            public_context = browser.new_context(viewport={"width": 1280, "height": 900})
            public_page = public_context.new_page()
            public_errors: list[str] = []
            public_console: list[str] = []
            public_requests: list[tuple[str, str]] = []
            public_page.on("pageerror", lambda error: public_errors.append(str(error)))
            public_page.on(
                "console",
                lambda message: public_console.append(message.text)
                if message.type == "error"
                else None,
            )
            public_page.on(
                "request", lambda req: public_requests.append((req.url, req.resource_type))
            )

            def _assert_public_assets() -> None:
                """G7: the public page is self-contained under /u/ and uses no /static/ asset."""
                assert all(url.startswith(base) for url, _kind in public_requests)
                assert not any(
                    "/static/" in url for url, _kind in public_requests
                ), public_requests
                assert all(
                    kind in ("document", "stylesheet") for _url, kind in public_requests
                ), public_requests
                stylesheets = [
                    url for url, kind in public_requests if kind == "stylesheet"
                ]
                assert stylesheets, public_requests
                assert all(
                    "/u/" in url and url.endswith("/theme.css") for url in stylesheets
                ), stylesheets

            response = public_page.goto(f"{base}/u/{valid_token}", wait_until="load")
            assert response is not None and response.status == 200
            assert public_page.locator("main h1").inner_text().strip() == "Stop these emails?"
            public_text = public_page.locator("main").inner_text()
            assert UNSUB_DISPLAY_NAME in public_text
            assert "c***@gamma.test" in public_text
            assert UNSUB_INTRO in public_text
            assert "carol@gamma.test" not in public_page.content()
            assert "G6 Owner" not in public_page.content()
            assert public_page.locator("script").count() == 0
            assert public_page.locator("style").count() == 0
            assert public_page.locator("[style]").count() == 0
            assert public_page.locator('link[rel="stylesheet"]').count() == 1
            assert public_page.locator('link[data-lc-style="system-default"]').count() == 0
            assert public_page.locator('link[data-lc-style="custom"]').count() == 0
            assert public_page.locator("img").count() == 0
            form = public_page.locator('form[data-lc-form="unsubscribe-confirm"]')
            assert form.count() == 1
            assert form.get_attribute("action") == f"/u/{valid_token}"
            theme_link = public_page.locator('link[data-lc-style="tenant-theme"]')
            assert theme_link.count() == 1
            assert theme_link.get_attribute("href") == f"/u/{valid_token}/theme.css"
            assert "reply to the email" in public_text.lower()
            assert (
                public_page.eval_on_selector(
                    "main h1", "el => getComputedStyle(el).color"
                )
                == UNSUB_ACCENT_RGB
            )
            body_bg = public_page.eval_on_selector(
                "body", "el => getComputedStyle(el).backgroundColor"
            )
            assert body_bg not in ("rgba(0, 0, 0, 0)", "transparent")
            card_style = public_page.eval_on_selector(
                "main [data-lc-component='card']",
                "el => { const s = getComputedStyle(el);"
                " return [s.backgroundColor, s.paddingTop, s.borderRadius]; }",
            )
            assert card_style[0] not in ("rgba(0, 0, 0, 0)", "transparent")
            assert card_style[1] != "0px"
            assert card_style[2] != "0px"
            assert _public_state() == before_get
            headers = response.headers
            csp = headers.get("content-security-policy", "")
            assert "default-src 'none'" in csp
            assert "script-src 'none'" in csp
            assert "style-src 'self'" in csp
            assert headers.get("referrer-policy") == "no-referrer"
            assert headers.get("cache-control") == "no-store"
            assert "noindex" in headers.get("x-robots-tag", "")
            _assert_public_assets()
            assert not public_errors
            assert not public_console, f"unexpected public console errors: {public_console}"
            theme = public_context.request.get(f"{base}/u/{valid_token}/theme.css")
            assert theme.status == 200
            assert "text/css" in theme.headers.get("content-type", "")
            assert UNSUB_ACCENT in theme.text()
            assert valid_token not in theme.text()

            with public_page.expect_navigation(wait_until="load", timeout=30000):
                form.locator('button[type="submit"]').click()
            assert (
                public_page.locator("main h1").inner_text().strip()
                == "You have been unsubscribed"
            )
            done_text = public_page.locator("main").inner_text()
            assert "We have recorded your choice." in done_text
            assert "c***@gamma.test" in done_text
            assert "already unsubscribed" not in done_text.lower()
            assert "carol@gamma.test" not in public_page.content()
            assert public_page.locator('form[data-lc-form="unsubscribe-confirm"]').count() == 0
            after_post = _public_state()
            assert after_post[0] >= 1
            assert after_post[1] == 1
            assert after_post[2] is True
            assert public_page.locator('link[rel="stylesheet"]').count() == 1
            _assert_public_assets()

            # A second POST is harmless and reports "already unsubscribed".
            second = public_context.request.post(f"{base}/u/{valid_token}", form={})
            assert second.status == 200
            assert "already unsubscribed" in second.text().lower()
            second_state = _public_state()
            assert second_state[0] == after_post[0]
            assert second_state[1] == after_post[1] + 1
            assert second_state[2] is True

            # Revisiting the link (GET) is confirmation-only and never mutates.
            revisit = public_page.goto(f"{base}/u/{valid_token}", wait_until="load")
            assert revisit is not None and revisit.status == 200
            assert public_page.locator("main h1").inner_text().strip() == "Stop these emails?"
            assert "c***@gamma.test" in public_page.locator("main").inner_text()
            _assert_public_assets()
            assert _public_state() == second_state

            # Invalid, expired and malformed tokens are generic and reveal no tenant data.
            bad_token = "v1." + os.urandom(32).hex()
            for candidate in (bad_token, expired_token, "not-a-token"):
                bad_response = public_page.goto(f"{base}/u/{candidate}", wait_until="load")
                assert bad_response is not None and bad_response.status == 404
                assert (
                    public_page.locator("main h1").inner_text().strip()
                    == "This link is not valid"
                )
                bad_text = public_page.locator("main").inner_text()
                assert UNSUB_DISPLAY_NAME not in bad_text
                assert "c***@gamma.test" not in bad_text
                assert public_page.locator('link[rel="stylesheet"]').count() == 1
                bad_theme = public_page.locator('link[data-lc-style="tenant-theme"]')
                assert bad_theme.count() == 1
                bad_href = bad_theme.get_attribute("href") or ""
                assert bad_href.endswith(f"/u/{candidate}/theme.css"), bad_href
                assert public_page.locator('link[data-lc-style="system-default"]').count() == 0
                assert public_page.locator("img").count() == 0
                assert public_page.locator("script").count() == 0
                assert "style-src 'self'" in bad_response.headers.get(
                    "content-security-policy", ""
                )
                bad_color = public_page.eval_on_selector(
                    "main h1", "el => getComputedStyle(el).color"
                )
                assert bad_color != UNSUB_ACCENT_RGB
                bad_card_bg = public_page.eval_on_selector(
                    "main [data-lc-component='card']",
                    "el => getComputedStyle(el).backgroundColor",
                )
                assert bad_card_bg not in ("rgba(0, 0, 0, 0)", "transparent")
                _assert_public_assets()
            assert not public_errors
            assert not [
                message
                for message in public_console
                if "Content Security Policy" in message
            ], public_console

            # ---- Seed replies through the real G6 service: positive, opt-out, quarantine
            idem = uuid.uuid4().hex[:10]
            positive = _seed_reply(
                {
                    "message_ref": message_by_email["bob@beta.test"],
                    "from": "bob@beta.test",
                    "subject": f"Re: {SUBJECT}",
                    "text": (
                        "Hi Alex,\n\nYes, I am interested in learning more about your "
                        "invoice software.\n\nBob"
                    ),
                    "headers": {},
                    "provider_message_id": f"g6-positive-{idem}@mail.test",
                    "idempotency_key": f"g6-positive-{idem}",
                }
            )
            opt_out = _seed_reply(
                {
                    "message_ref": message_by_email["alice@alpha.test"],
                    "from": "alice@alpha.test",
                    "subject": f"Re: {SUBJECT}",
                    "text": "Please stop emailing me about this.",
                    "headers": {},
                    "provider_message_id": f"g6-optout-{idem}@mail.test",
                    "idempotency_key": f"g6-optout-{idem}",
                }
            )
            quarantined = _seed_reply(
                {
                    "message_ref": None,
                    "from": "stranger@example.test",
                    "subject": "Hello from a stranger",
                    "text": "I think you have the wrong address.",
                    "headers": {},
                    "provider_message_id": f"g6-quarantine-{idem}@mail.test",
                    "idempotency_key": f"g6-quarantine-{idem}",
                }
            )
            bob_reply_id = positive["reply_id"]
            assert positive["quarantined"] is False
            assert opt_out["quarantined"] is False
            assert quarantined["quarantined"] is True
            assert quarantined["reply_id"] != bob_reply_id

            follow_up_rows = db_rows(
                "SELECT id, state, origin FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                "AND origin = 'follow_up'",
                tid=tenant_id,
            )
            assert len(follow_up_rows) == 1, follow_up_rows
            bob_follow_up_id = str(follow_up_rows[0][0])
            assert str(follow_up_rows[0][1]) in ("draft", "held", "pending_review")
            assert (
                db_scalar(
                    "SELECT count(*) FROM reply_events WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND from_email_hash = :h AND reply_matches_recipient IS TRUE",
                    tid=tenant_id,
                    h=cipher.email_hash("bob@beta.test"),
                )
                == 1
            )

            # ---- Replies list: filters, quarantine badge and intent filters
            page.goto(f"{base}/replies", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Replies"
            rows = page.locator("tr[data-lc-reply-row]")
            assert rows.count() == 3
            assert page.locator("[data-lc-nav-badge]").count() >= 1
            assert page.locator("[data-lc-nav-badge]").first.inner_text().strip() == "1"
            bob_row = page.locator("tr[data-lc-reply-row]", has_text="bob@beta.test")
            assert bob_row.count() == 1
            assert "Positive" in bob_row.inner_text()
            quarantined_rows = page.locator('tr[data-lc-reply-row][data-lc-quarantined="true"]')
            assert quarantined_rows.count() == 1
            assert "stranger@example.test" in quarantined_rows.first.inner_text()
            assert "Quarantined" in quarantined_rows.first.inner_text()

            page.goto(f"{base}/replies?filter=quarantined", wait_until="load")
            assert page.locator("tr[data-lc-reply-row]").count() == 1
            assert page.locator('tr[data-lc-reply-row][data-lc-quarantined="true"]').count() == 1
            assert "no consent, suppression or message state" in (
                page.locator("main").inner_text().lower()
            )

            page.goto(f"{base}/replies?filter=matched", wait_until="load")
            assert page.locator("tr[data-lc-reply-row]").count() == 2
            assert page.locator('tr[data-lc-reply-row][data-lc-quarantined="true"]').count() == 0

            page.goto(f"{base}/replies?filter=matched&intent=positive", wait_until="load")
            assert page.locator("tr[data-lc-reply-row]").count() == 1
            assert "bob@beta.test" in page.locator("tr[data-lc-reply-row]").inner_text()

            page.goto(f"{base}/replies?filter=matched&intent=opt_out", wait_until="load")
            assert page.locator("tr[data-lc-reply-row]").count() == 1
            assert "alice@alpha.test" in page.locator("tr[data-lc-reply-row]").inner_text()

            page.goto(f"{base}/replies?filter=quarantined&intent=positive", wait_until="load")
            assert page.locator("tr[data-lc-reply-row]").count() == 0
            assert "No quarantined replies." in page.locator("main").inner_text()

            # ---- Reply detail: body, classification, decision evidence, follow-up link
            page.goto(f"{base}/replies/{bob_reply_id}", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Reply"
            detail_text = page.locator("main").inner_text()
            assert "bob@beta.test" in detail_text
            assert "Positive" in detail_text
            letter_text = page.locator("[data-lc-component='letter']").inner_text()
            assert "interested in learning" in letter_text
            assert "matched rule" in detail_text.lower()
            assert "positive_phrase" in detail_text
            assert "matches recipient" in detail_text.lower()
            assert "Yes" in detail_text
            assert page.locator("main a[href*='/messages/']").count() >= 1
            assert page.locator("main a[href*='/campaigns/']").count() >= 1
            assert page.locator("[data-lc-component='citations'] a").count() >= 1
            explanation = page.locator(
                "[data-lc-component='explanation']"
            ).first.inner_text().strip()
            assert explanation and "bob@beta.test" not in explanation
            follow_link = page.locator("a:has-text('Edit follow-up draft')")
            assert follow_link.count() == 1
            follow_href = follow_link.get_attribute("href") or ""
            assert follow_href.endswith(f"/follow-ups/{bob_follow_up_id}/edit")
            assert page.locator("a:has-text('View follow-up message')").count() == 1
            assert page.locator('form[action$="/follow-up"]').count() == 0
            for selector in (
                'button:has-text("Approve")',
                'button:has-text("Retry")',
                'button:has-text("Send")',
                'a:has-text("Approve")',
                'a:has-text("Retry")',
            ):
                assert page.locator(f"main {selector}").count() == 0, selector

            # Quarantined reply detail: read-only, no follow-up action.
            page.goto(f"{base}/replies/{quarantined['reply_id']}", wait_until="load")
            q_text = page.locator("main").inner_text()
            assert "quarantined" in q_text.lower()
            assert "unmatched" in q_text
            assert "wrong address" in page.locator("[data-lc-component='letter']").inner_text()
            assert page.locator('form[action$="/follow-up"]').count() == 0
            assert page.locator('form[action$="/approve"]').count() == 0
            assert page.locator('button:has-text("Retry")').count() == 0

            # ---- Follow-ups list: placeholder badge, source/consent evidence, filters
            page.goto(f"{base}/follow-ups", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Follow-ups"
            follow_rows = page.locator("tr[data-lc-follow-up-row]")
            assert follow_rows.count() == 1
            follow_row = follow_rows.first
            follow_text = follow_row.inner_text()
            assert "bob@beta.test" in follow_text
            assert "Needs review" in follow_text
            assert "placeholder template" in follow_text
            assert follow_row.locator("[data-lc-placeholder-badge]").count() == 1
            assert "Consent recorded" in follow_text
            assert follow_row.locator("a:has-text('Source reply')").count() == 1
            assert follow_row.locator("a:has-text('Source message')").count() == 1
            assert follow_row.locator('form[action$="/approve"] button[type="submit"]').count() == 1
            assert follow_row.locator("a:has-text('Edit draft')").count() == 1

            page.goto(f"{base}/follow-ups?state=draft", wait_until="load")
            assert page.locator("tr[data-lc-follow-up-row]").count() == 1
            page.goto(f"{base}/follow-ups?state=approved", wait_until="load")
            assert page.locator("tr[data-lc-follow-up-row]").count() == 0
            assert "No follow-up drafts match this filter." in page.locator("main").inner_text()

            # ---- Reply detail: follow-up create is not offered when one already exists
            page.goto(f"{base}/replies/{bob_reply_id}", wait_until="load")
            assert page.locator('form[action$="/follow-up"]').count() == 0

            # ---- Follow-up edit: placeholder warning, merge help, preview, validation, save
            page.goto(f"{base}/follow-ups/{bob_follow_up_id}/edit", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Edit follow-up draft"
            edit_text = page.locator("main").inner_text()
            assert "placeholder template" in edit_text
            assert "{{first_name}}" in edit_text
            assert "{{unsubscribe_url}}" in edit_text
            assert "Body only" in edit_text
            subject_value = page.locator("#follow-up-subject").input_value()
            assert subject_value == FOLLOW_UP_PLACEHOLDER["subject"]
            assert "{{unsubscribe_url}}" in page.locator("#follow-up-body").input_value()
            preview = page.locator("[data-lc-preview='follow-up']")
            assert preview.count() == 1
            assert "Bob" in preview.inner_text()
            assert "preview.invalid/u/preview" in preview.inner_text()

            def invalid_follow_up() -> None:
                page.fill("#follow-up-subject", "Following up")
                page.fill("#follow-up-body", "Hi {{first_name}},\n\nHello {{unknown_variable}}.")
                page.locator(
                    'form[data-lc-form="follow-up-edit"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, invalid_follow_up)
            page.wait_for_load_state("load")
            invalid_text = page.locator("main").inner_text()
            assert "Some fields need attention" in invalid_text
            assert page.locator("[data-lc-component='alert'][data-lc-variant='error']").count() >= 1
            stored_template = db_scalar(
                "SELECT draft_template_json FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                "AND id = CAST(:mid AS uuid)",
                tid=tenant_id,
                mid=bob_follow_up_id,
            )
            if isinstance(stored_template, str):
                stored_template = json.loads(stored_template)
            assert stored_template["subject"] == FOLLOW_UP_PLACEHOLDER["subject"]
            assert stored_template["body"] == FOLLOW_UP_PLACEHOLDER["body"]

            page.goto(f"{base}/follow-ups/{bob_follow_up_id}/edit", wait_until="load")

            def valid_follow_up() -> None:
                page.fill("#follow-up-subject", FOLLOW_UP_SUBJECT)
                page.fill("#follow-up-body", FOLLOW_UP_BODY)
                page.locator(
                    'form[data-lc-form="follow-up-edit"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, valid_follow_up)
            page.wait_for_load_state("load")
            assert "/follow-ups" in page.url
            assert "Follow-up draft saved." in page.locator("main").inner_text()
            stored_rows = db_rows(
                "SELECT draft_template_json, state FROM messages WHERE tenant_id = "
                "CAST(:tid AS uuid) AND id = CAST(:mid AS uuid)",
                tid=tenant_id,
                mid=bob_follow_up_id,
            )
            assert len(stored_rows) == 1
            stored_json = stored_rows[0][0]
            if isinstance(stored_json, str):
                stored_json = json.loads(stored_json)
            assert stored_json["subject"] == FOLLOW_UP_SUBJECT
            assert stored_json["body"].replace("\r\n", "\n") == FOLLOW_UP_BODY
            assert str(stored_rows[0][1]) in ("draft", "held", "pending_review")
            edit_audit = db_scalar(
                "SELECT count(*) FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                "AND action = 'follow_up.edited'",
                tid=tenant_id,
            )
            assert edit_audit == 1

            page.goto(f"{base}/follow-ups/{bob_follow_up_id}/edit", wait_until="load")
            preview = page.locator("[data-lc-preview='follow-up']")
            assert preview.count() == 1
            preview_text = preview.inner_text()
            assert "Bob" in preview_text
            assert "short call about invoice software" in preview_text
            assert "Acme G6 (Pty) Ltd" in preview_text

            # ---- Approve the follow-up through the existing G5 approve route
            page.goto(f"{base}/follow-ups", wait_until="load")
            follow_row = page.locator("tr[data-lc-follow-up-row]").first

            def approve_follow_up() -> None:
                row = page.locator("tr[data-lc-follow-up-row]", has_text="bob@beta.test")
                row.locator('form[action$="/approve"] button[type="submit"]').click()

            _run_sensitive(page, secret, approve_follow_up)
            page.wait_for_load_state("load")
            assert "Message approved." in page.locator("main").inner_text()
            approved_state = db_scalar(
                "SELECT state FROM messages WHERE tenant_id = CAST(:tid AS uuid) "
                "AND id = CAST(:mid AS uuid)",
                tid=tenant_id,
                mid=bob_follow_up_id,
            )
            assert approved_state == "approved"
            assert (
                db_scalar(
                    "SELECT count(*) FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND action = 'message.approved' AND target_id = :mid",
                    tid=tenant_id,
                    mid=bob_follow_up_id,
                )
                >= 1
            )

            page.goto(f"{base}/follow-ups?state=approved", wait_until="load")
            assert page.locator("tr[data-lc-follow-up-row]").count() == 1
            approved_row_text = page.locator("tr[data-lc-follow-up-row]").inner_text()
            assert "bob@beta.test" in approved_row_text
            assert "Approved" in approved_row_text
            assert page.locator("tr[data-lc-follow-up-row] a:has-text('Edit draft')").count() == 0
            assert page.locator('form[action$="/approve"]').count() == 0

            # ---- Message detail extensions: follow-up source, replies, no send/approve
            page.goto(f"{base}/messages/{bob_follow_up_id}", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Message"
            message_text = page.locator("main").inner_text()
            assert "Follow-up" in message_text
            assert "Follow-up draft" in message_text
            source = page.locator("[data-lc-follow-up-source]")
            assert source.count() == 1
            source_text = source.inner_text()
            assert "source reply" in source_text.lower()
            assert "source message" in source_text.lower()
            assert "source campaign" in source_text.lower()
            assert source.locator("a:has-text('View reply')").count() == 1
            assert source.locator("[data-lc-placeholder-badge]").count() == 1
            assert source.locator("a[href*='/messages/']").count() == 1
            for selector in (
                'button:has-text("Approve")',
                'button:has-text("Retry")',
                'button:has-text("Send")',
            ):
                assert page.locator(f"main {selector}").count() == 0, selector

            page.goto(f"{base}/messages/{message_by_email['bob@beta.test']}", wait_until="load")
            replies_section = page.locator("[data-lc-replies]")
            assert replies_section.count() == 1
            assert replies_section.locator("tr[data-lc-message-reply-row]").count() >= 1
            assert "bob@beta.test" in replies_section.inner_text()
            assert "interested in learning" not in replies_section.inner_text()

            # ---- Settings: follow-up template (invalid, valid, reset to placeholder)
            page.goto(f"{base}/settings/follow-ups", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "Follow-up template"
            assert "No custom follow-up template is set" in page.locator("main").inner_text()
            assert page.locator("[data-lc-placeholder-badge]").count() >= 1

            def invalid_follow_up_template() -> None:
                page.fill("#follow-up-template-subject", "Hello {{unsubscribe_url}}")
                page.fill(
                    "#follow-up-template-body",
                    "Hi {{first_name}},\n\nThanks for your reply.",
                )
                page.locator(
                    'form[data-lc-form="follow-up-template"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, invalid_follow_up_template)
            page.wait_for_load_state("load")
            template_error = page.locator("main").inner_text().lower()
            assert any(
                part in template_error
                for part in ("error 422", "check the fields", "need attention", "invalid")
            )
            assert (
                db_scalar(
                    "SELECT count(*) FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND key = 'follow_up_template'",
                    tid=tenant_id,
                )
                == 0
            )

            page.goto(f"{base}/settings/follow-ups", wait_until="load")

            def valid_follow_up_template() -> None:
                page.fill("#follow-up-template-subject", FOLLOW_UP_SUBJECT)
                page.fill(
                    "#follow-up-template-body",
                    "Hi {{first_name}},\n\nThanks for your reply. "
                    "Would you like a short call?\n\n{{sender_name}}",
                )
                page.locator(
                    'form[data-lc-form="follow-up-template"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, valid_follow_up_template)
            page.wait_for_load_state("load")
            assert "Follow-up template saved." in page.locator("main").inner_text()
            template_value = db_scalar(
                "SELECT value_json FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                "AND key = 'follow_up_template'",
                tid=tenant_id,
            )
            if isinstance(template_value, str):
                template_value = json.loads(template_value)
            assert template_value["subject"] == FOLLOW_UP_SUBJECT
            assert "short call?" in template_value["body"]
            assert "A custom follow-up template is set" in page.locator("main").inner_text()

            def reset_follow_up_template() -> None:
                page.locator(
                    'form[data-lc-form="follow-up-template-reset"] button[type="submit"]'
                ).click()

            _run_sensitive(page, secret, reset_follow_up_template)
            page.wait_for_load_state("load")
            assert "Follow-up template reset" in page.locator("main").inner_text()
            assert (
                db_scalar(
                    "SELECT count(*) FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND key = 'follow_up_template'",
                    tid=tenant_id,
                )
                == 0
            )
            assert "No custom follow-up template is set" in page.locator("main").inner_text()

            # ---- Settings: DNS diagnostics wording, save and check
            page.goto(f"{base}/settings/dns", wait_until="load")
            assert page.locator("main h1").inner_text().strip() == "DNS diagnostics"
            dns_text = page.locator("main").inner_text().lower()
            assert "compliant" not in dns_text
            assert "diagnostic" in dns_text
            option_values = page.locator("#dns-domain option").evaluate_all(
                "options => options.map(o => o.value)"
            )
            assert DNS_DOMAIN in option_values

            def save_dns_settings() -> None:
                page.select_option("#dns-domain", value=DNS_DOMAIN)
                page.fill("#dns-selector", DNS_SELECTOR)
                page.select_option("#dns-mode", value="hold")
                page.locator('form[data-lc-form="dns-update"] button[type="submit"]').click()

            _run_sensitive(page, secret, save_dns_settings)
            page.wait_for_load_state("load")
            assert "DNS settings saved." in page.locator("main").inner_text()
            dns_value = db_scalar(
                "SELECT value_json FROM settings WHERE tenant_id = CAST(:tid AS uuid) "
                "AND key = 'dns'",
                tid=tenant_id,
            )
            if isinstance(dns_value, str):
                dns_value = json.loads(dns_value)
            assert dns_value == {"domain": DNS_DOMAIN, "selector": DNS_SELECTOR, "mode": "hold"}

            page.goto(f"{base}/settings/dns", wait_until="load")
            check_link = page.locator("[data-lc-dns-check]")
            assert check_link.count() == 1
            check_href = check_link.get_attribute("href") or ""
            assert check_href.endswith("/settings/dns?check=1")
            page.goto(f"{base}/settings/dns?check=1", wait_until="load")
            dns_result_text = page.locator("main").inner_text()
            assert "compliant" not in dns_result_text.lower()
            assert page.locator("[data-lc-dns-record]").count() == 3
            statuses = {
                el.get_attribute("data-lc-dns-status")
                for el in page.locator("[data-lc-dns-record]").all()
            }
            assert statuses <= {"found", "not_found", "error"}, statuses
            assert any(
                label in dns_result_text
                for label in ("Record found", "Record not found", "Check error")
            )
            assert "not a compliance certificate" in dns_result_text.lower()
            if statuses & {"not_found", "error"}:
                assert (
                    "Warning" in dns_result_text
                    or "resolver reported an error" in dns_result_text
                )

            # ---- Audit and compliance: expected actions, no raw PII/bodies/tokens
            action_rows = db_rows(
                "SELECT action FROM audit_log WHERE tenant_id = CAST(:tid AS uuid)",
                tid=tenant_id,
            )
            actions = [row[0] for row in action_rows]
            for expected in (
                "unsubscribe.settings_updated",
                "unsubscribe.applied",
                "reply.processed",
                "follow_up.created",
                "follow_up.edited",
                "message.approved",
                "follow_up_template.updated",
                "follow_up_template.reset",
                "dns.settings_updated",
            ):
                assert expected in actions, f"missing audit action {expected}"
            snapshots = db_rows(
                "SELECT COALESCE(before_json::text, ''), COALESCE(after_json::text, '') "
                "FROM audit_log WHERE tenant_id = CAST(:tid AS uuid)",
                tid=tenant_id,
            )
            audit_text = "\n".join(before + "\n" + after for before, after in snapshots)
            for secret_value in (
                "alice@alpha.test",
                "bob@beta.test",
                "carol@gamma.test",
                "stranger@example.test",
                owner_email,
                "interested in learning",
                "Please stop emailing",
                "wrong address",
                valid_token,
                expired_token,
                FOLLOW_UP_SUBJECT,
                FOLLOW_UP_BODY,
                SUBJECT,
            ):
                assert secret_value not in audit_text, f"content leaked to audit: {secret_value}"
            compliance_rows = db_rows(
                "SELECT COALESCE(explanation, ''), COALESCE(source_ids::text, '') "
                "FROM compliance_events WHERE tenant_id = CAST(:tid AS uuid)",
                tid=tenant_id,
            )
            compliance_text = "\n".join(
                explanation + "\n" + sources for explanation, sources in compliance_rows
            )
            for secret_value in (
                "alice@alpha.test",
                "bob@beta.test",
                "carol@gamma.test",
                "stranger@example.test",
                "interested in learning",
                "Please stop emailing",
                "wrong address",
                valid_token,
            ):
                assert secret_value not in compliance_text, (
                    f"content leaked to compliance events: {secret_value}"
                )

            assert not page_errors, f"uncaught page errors: {page_errors!r}"
            csp_errors = [
                message for message in console_errors if "Content Security Policy" in message
            ]
            assert not csp_errors, f"CSP violations: {csp_errors!r}"
        finally:
            if public_context is not None:
                public_context.close()
            context.close()
            browser.close()
            engine.dispose()
