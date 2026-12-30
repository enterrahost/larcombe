"""G3 browser flow: policies, lists, 500-row CSV import, downgrade and delete.

Runs the real app on a loopback port with Chromium and the G2 virtual
authenticator, then drives the real templates: create a POPIA policy and a
CAN-SPAM policy, create a POPIA list, import 500 CSV rows through the file
input, attempt a POPIA-to-CAN-SPAM policy change (refused), delete the list
through its confirmation page and check in the database that contacts, POPIA
marks and audit rows remain.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
import uuid
from urllib.parse import quote

import pyotp
import pytest
from sqlalchemy import create_engine, text
from tour_support import disable_auto_tours

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
LIST_DETAIL_PATTERN = re.compile(r"/lists/([0-9a-f-]{36})")
POLICY_EDIT_PATTERN = re.compile(r"/policies/([0-9a-f-]{36})/edit")
LISTS_PATTERN = re.compile(r"/lists(?:\?.*)?$")


def _build_csv() -> tuple[bytes, list[str], list[str]]:
    """Return 500 data rows: 480 accepted, 10 in-file duplicates, 10 rejected."""
    emails = [f"g3-{uuid.uuid4().hex[:10]}-{i}@acme.test" for i in range(480)]
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["email", "first_name", "last_name", "company", "country"])
    for index, email in enumerate(emails):
        writer.writerow([email, f"Person{index}", "Test", "Acme", "ZA"])
    for email in emails[:10]:
        writer.writerow([email, "Duplicate", "Row", "Acme", "ZA"])
    for index in range(10):
        writer.writerow([f"not-an-email-{index}", "Bad", "Row", "Acme", "ZA"])
    return out.getvalue().encode("utf-8"), emails, emails[:10]


def _enrol(page, invite_url: str, origin: str) -> str:
    """Invite -> passkey -> TOTP start + confirm -> recovery page; return the TOTP key."""
    page.goto(invite_url, wait_until="load")
    page.locator('[data-lc-action="passkey-register"]').click()
    page.wait_for_url(TOTP_SETUP_PATTERN, timeout=20000)
    page.locator("[data-lc-totp-start]").click()
    page.wait_for_function(
        "() => { const n = document.querySelector('[data-lc-totp-secret]');"
        " return !!n && n.textContent.trim().length > 0; }"
    )
    secret = page.locator("[data-lc-totp-secret]").inner_text().strip()
    page.fill("#totp-setup-code", pyotp.TOTP(secret).now())
    page.locator('[data-lc-form="totp-confirm"] button[type="submit"]').click()
    page.wait_for_url(RECOVERY_PATTERN, timeout=20000)
    assert page.url.startswith(origin)
    return secret


def _complete_step_up(page, secret: str) -> None:
    """Complete the TOTP step-up page the app returns for a sensitive form post."""
    page.fill("#step-up-totp-code", pyotp.TOTP(secret).at(int(time.time()) + 30))
    page.locator('[data-lc-form="step-up"] [data-lc-factor="totp"]').click()
    page.locator('[data-lc-form="step-up"]').wait_for(state="detached", timeout=20000)
    page.wait_for_load_state("load")


def _run_sensitive(page, secret: str, action) -> None:
    """Run a form action; if the server answers with step-up, complete it and retry."""
    action()
    page.wait_for_load_state("load")
    if page.locator('[data-lc-form="step-up"]').count() > 0:
        _complete_step_up(page, secret)
        action()
        page.wait_for_load_state("load")


@pytest.mark.gate_g3
def test_g3_lists_import_downgrade_and_delete(live_app) -> None:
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
    email = f"g3-owner-{uuid.uuid4().hex[:12]}@example.test"
    tenant_slug = f"g3-{uuid.uuid4().hex[:8]}"
    result = bootstrap(
        tenant_slug=tenant_slug,
        email=email,
        display_name="G3 Owner",
        settings=settings,
    )
    tenant_id = result["tenant_id"]
    invite_url = result["invite_url"]

    engine = create_engine(live_app.admin_database_url)

    def _bind(connection) -> None:
        """Set the transaction-local tenant for RLS (the e2e DB uses FORCE RLS)."""
        connection.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )

    def scalar(sql: str, **params):
        with engine.begin() as connection:
            _bind(connection)
            return connection.execute(text(sql), params).scalar_one_or_none()

    def table_count(table: str) -> int:
        return int(
            scalar(
                f"SELECT count(*) FROM {table} WHERE tenant_id = CAST(:tid AS uuid)",
                tid=tenant_id,
            )
            or 0
        )

    def audit_actions() -> list[str]:
        with engine.begin() as connection:
            _bind(connection)
            rows = connection.execute(
                text(
                    "SELECT action FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                    "ORDER BY id"
                ),
                {"tid": tenant_id},
            )
            return [row[0] for row in rows]

    def latest_audit(action: str):
        with engine.begin() as connection:
            _bind(connection)
            row = connection.execute(
                text(
                    "SELECT after_json FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                    "AND action = :action ORDER BY id DESC LIMIT 1"
                ),
                {"tid": tenant_id, "action": action},
            ).scalar_one_or_none()
        return json.loads(row) if isinstance(row, str) else row

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(f"Playwright is not installed. ({exc})")

    popia_name = "POPIA compliance"
    canspam_name = "CAN-SPAM compliance"
    list_name = "POPIA prospects"
    csv_bytes, accepted_emails, _ = _build_csv()

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:  # pragma: no cover - depends on the environment
            pytest.fail(
                "Chromium is not installed for Playwright. Run "
                f"`uv run playwright install --with-deps chromium`. ({exc})"
            )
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

            # The authenticated nav reaches the G3 pages and keeps Sessions.
            page.goto(f"{live_app.origin}/lists", wait_until="load")
            nav_links = [
                text.strip()
                for text in page.locator('[data-lc-component="nav"] a').all_inner_texts()
            ]
            assert {"Lists", "Contacts", "Policies", "Sessions"} <= set(nav_links)

            def create_policy(module_id: str, name: str, fields: dict[str, str]) -> str:
                page.goto(f"{live_app.origin}/policies/new", wait_until="load")
                option = page.locator(f'section[data-lc-module-option="{module_id}"] a')
                option.wait_for(state="visible")
                option.click()
                page.wait_for_load_state("load")
                section = page.locator(f'section[data-lc-module="{module_id}"]')
                section.wait_for(state="visible")
                assert f"module_id={module_id}" in page.url

                def action() -> None:
                    page.fill(f"#policy-name-new-{module_id}", name)
                    for key, value in fields.items():
                        page.fill(f"#new-{module_id}-{key}", value)
                    section.locator('form button[type="submit"]').click()

                _run_sensitive(page, secret, action)
                match = POLICY_EDIT_PATTERN.search(page.url)
                assert match, f"policy create did not land on the edit page: {page.url}"
                assert page.input_value("#policy-name-edit") == name
                return match.group(1)

            popia_id = create_policy(
                "popia",
                popia_name,
                {
                    "legal_name": "Acme Test (Pty) Ltd",
                    "postal_address": "1 Test Road, Cape Town, 8001",
                    "opt_out_line": "Reply STOP and we will not contact you again.",
                },
            )
            canspam_id = create_policy(
                "can-spam",
                canspam_name,
                {
                    "postal_address": "1 Test Road, Cape Town, 8001",
                    "opt_out_line": "Reply STOP to opt out.",
                },
            )
            assert popia_id != canspam_id

            # Create a POPIA list through the list form.
            page.goto(f"{live_app.origin}/lists", wait_until="load")
            page.fill("#list-name", list_name)
            page.select_option("#list-policy", value=popia_id)
            page.locator('form[data-lc-form="list-create"] button[type="submit"]').click()
            page.wait_for_load_state("load")
            list_match = LIST_DETAIL_PATTERN.search(page.url)
            assert list_match, f"list create did not land on the list page: {page.url}"
            list_id = list_match.group(1)
            assert page.locator("main h1").inner_text().strip() == list_name
            assert popia_name in page.locator("main").inner_text()

            # Import a 500-row CSV through the file input; report shows the counts.
            file_input = page.locator('form[data-lc-form="list-import"] input[type="file"]')
            file_input.set_input_files(
                {"name": "g3-import.csv", "mimeType": "text/csv", "buffer": csv_bytes}
            )
            page.locator('form[data-lc-form="list-import"] button[type="submit"]').click()
            page.wait_for_url(
                re.compile(rf"/lists/{re.escape(list_id)}/import(?:\?.*)?$"), timeout=30000
            )
            assert page.locator("main h1").inner_text().strip() == "Import report"

            def stat(name: str) -> str:
                return page.locator(f'[data-lc-import-stat="{name}"] dd').inner_text().strip()

            assert stat("total") == "500"
            assert stat("accepted") == "480"
            assert stat("duplicates") == "10"
            assert stat("rejected") == "10"
            assert page.locator("[data-lc-import-rows] tbody tr").count() == 500
            rejected_text = page.locator(
                '[data-lc-import-row][data-lc-import-status="rejected"]'
            ).first.inner_text()
            assert "Invalid or missing email" in rejected_text
            duplicate_text = page.locator(
                '[data-lc-import-row][data-lc-import-status="duplicate"]'
            ).first.inner_text()
            assert (
                "Already in contacts" in duplicate_text
                or "Repeated in this file" in duplicate_text
            )

            import_audit = latest_audit("list.import")
            assert import_audit, "list.import audit row missing"
            assert import_audit.get("total_rows") == 500
            assert import_audit.get("accepted_count") == 480
            assert "acme.test" not in json.dumps(import_audit)

            assert table_count("contacts") == 480
            assert table_count("list_memberships") == 480
            marks_before = table_count("ledger_marks")
            assert marks_before > 0
            assert scalar(
                "SELECT count(*) FROM ledger_marks WHERE tenant_id = CAST(:tid AS uuid) "
                "AND mark = 'popia'",
                tid=tenant_id,
            ) == marks_before

            # Attempt a POPIA -> CAN-SPAM downgrade through the list page.
            page.goto(f"{live_app.origin}/lists/{list_id}", wait_until="load")

            def downgrade_action() -> None:
                page.select_option("#list-policy-change", value=canspam_id)
                page.locator('form[data-lc-form="list-policy"] button[type="submit"]').click()

            _run_sensitive(page, secret, downgrade_action)
            refusal_text = page.locator("main").inner_text()
            assert "stricter policy" in refusal_text, refusal_text
            assert "policy_downgrade_refused" not in refusal_text
            assert scalar(
                "SELECT policy_id::text FROM lists WHERE tenant_id = CAST(:tid AS uuid) "
                "AND id = CAST(:lid AS uuid)",
                tid=tenant_id,
                lid=list_id,
            ) == popia_id
            assert "list.policy_change_refused" in audit_actions()

            # The same refusal through the JSON API returns the error code.
            page.goto(f"{live_app.origin}/lists/{list_id}", wait_until="load")
            csrf = page.locator('meta[name="csrf-token"]').get_attribute("content") or ""
            api_response = context.request.post(
                f"{live_app.origin}/lists/{list_id}/policy",
                data={"policy_id": canspam_id},
                headers={"X-CSRF-Token": csrf, "Accept": "application/json"},
            )
            assert api_response.status == 409, api_response.text()
            assert api_response.json().get("error") == "policy_downgrade_refused"

            # Delete the POPIA list through its confirmation page.
            contacts_before = table_count("contacts")
            members_before = table_count("list_memberships")
            audit_before = table_count("audit_log")
            page.goto(f"{live_app.origin}/lists/{list_id}", wait_until="load")
            page.locator("a", has_text="Delete list").first.click()
            page.wait_for_load_state("load")
            assert page.locator("main h1").inner_text().strip() == "Delete this list?"
            assert "memberships only" in page.locator("main").inner_text()

            _run_sensitive(
                page,
                secret,
                lambda: page.locator(
                    'form[data-lc-form="list-delete"] button[type="submit"]'
                ).click(),
            )
            page.wait_for_url(LISTS_PATTERN, timeout=20000)
            assert page.locator("main h1").inner_text().strip() == "Lists"
            assert list_name not in page.locator("main").inner_text()
            assert table_count("lists") == 0
            assert table_count("contacts") == contacts_before == 480
            assert table_count("list_memberships") == 0
            assert members_before == 480
            assert table_count("ledger_marks") == marks_before
            assert table_count("audit_log") >= audit_before + 1
            actions = audit_actions()
            assert "list.import" in actions
            assert "list.delete" in actions
            assert "list.policy_change_refused" in actions

            # The contacts remain in the tenant and are still reachable by exact email.
            page.goto(
                f"{live_app.origin}/contacts?email={quote(accepted_emails[0])}",
                wait_until="load",
            )
            assert accepted_emails[0] in page.locator("main").inner_text()

            assert not page_errors, f"uncaught page errors: {page_errors!r}"
        finally:
            context.close()
            browser.close()
            engine.dispose()
