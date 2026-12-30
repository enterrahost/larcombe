"""Large CSV import through the real browser UI (2,600 rows + 10,001 error).

Verifies the updated list-detail hint, a 2,600-row upload whose HTML report is
trimmed to 2,000 rows (non-accepted rows prioritised) while stats cover the
whole file, database counts/marks/audit, and the browser error page copy for
a 10,001-row file.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import time
import uuid
from pathlib import Path

import pyotp
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from tour_support import disable_auto_tours

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.repository import tenant_repository

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")


def _wait_ready(page) -> None:
    page.wait_for_load_state("load")
    page.wait_for_function("() => document.readyState === 'complete'")
    page.wait_for_function(
        "() => performance.getEntriesByType('resource').some("
        "r => r.name.endsWith('/static/js/auth.js') && r.responseEnd > 0)"
    )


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


def _csv(rows: list[str]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["email", "first_name", "last_name", "company", "country"])
    for row in rows:
        writer.writerow(row.split(","))
    return out.getvalue().encode("utf-8")


@pytest.mark.gate_g3
def test_large_csv_browser_import_truncated_report_and_error_copy(live_app) -> None:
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
    email = f"import-big-{suffix}@example.test"
    result = bootstrap(
        tenant_slug=f"import-big-{suffix}",
        email=email,
        display_name="Import Owner",
        settings=settings,
    )
    tenant_id = result["tenant_id"]
    invite_url = result["invite_url"]
    origin = live_app.origin

    engine = create_engine(live_app.admin_database_url)
    cipher = FieldCipher(
        master_key=base64.b64decode(live_app.master_key),
        blind_index_key=base64.b64decode(live_app.blind_index_key),
        key_id="e2e-key-1",
        key_version=1,
    )
    with Session(engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        policy = repo.add_policy(
            name="POPIA large import",
            module_id="popia",
            module_version="0.1.0",
            strictness=50,
            sticky_mark="popia",
            config={
                "legal_name": "Acme (Pty) Ltd",
                "postal_address": "1 Test Road",
                "opt_out_line": "Reply STOP",
            },
        )
        list_row = repo.add_list("Large import list", policy_id=policy.id)
        session.commit()
        list_id = str(list_row.id)

    accepted_emails = [f"big-{suffix}-{i}@acme.test" for i in range(2_400)]
    rows = [f"{email},Bulk,{i},Acme,ZA" for i, email in enumerate(accepted_emails)]
    rows += [f"{email},Dup,Row,Acme,ZA" for email in accepted_emails[:100]]
    rows += [f"not-an-email-{suffix}-{i},Bad,Row,Acme,ZA" for i in range(100)]
    assert len(rows) == 2_600
    csv_bytes = _csv(rows)
    assert len(csv_bytes) < 10 * 1024 * 1024

    shot_root = os.environ.get("LARCOMBE_E2E_SCREENSHOT_DIR")
    shot_dir = Path(shot_root) if shot_root else None
    if shot_dir is not None:
        shot_dir.mkdir(parents=True, exist_ok=True)

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        pytest.fail(f"Playwright is not installed. ({exc})")

    try:
        with sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(headless=True)
            except PlaywrightError as exc:  # pragma: no cover
                pytest.fail(f"Chromium is not installed for Playwright. ({exc})")
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            disable_auto_tours(context)
            page = context.new_page()
            page_errors: list[str] = []
            console_errors: list[str] = []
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
                page.goto(f"{origin}/lists/{list_id}", wait_until="load")
                _wait_ready(page)
                main_text = page.locator("main").inner_text()
                assert "Up to 10,000 rows and 10 MiB" in main_text
                assert "500 rows" not in main_text and "2 MiB" not in main_text

                file_input = page.locator(
                    'form[data-lc-form="list-import"] input[type="file"]'
                )
                file_input.set_input_files(
                    {"name": "large-import.csv", "mimeType": "text/csv", "buffer": csv_bytes}
                )
                started = time.perf_counter()
                page.locator(
                    'form[data-lc-form="list-import"] button[type="submit"]'
                ).click()
                page.wait_for_url(
                    re.compile(rf"/lists/{re.escape(list_id)}/import(?:\?.*)?$"),
                    timeout=60000,
                )
                _wait_ready(page)
                elapsed = time.perf_counter() - started
                print(f"\n2,600-row browser import elapsed={elapsed:.2f}s")

                assert page.locator("main h1").inner_text().strip() == "Import report"

                def stat(name: str) -> str:
                    return page.locator(
                        f'[data-lc-import-stat="{name}"] dd'
                    ).inner_text().strip()

                assert stat("total") == "2600"
                assert stat("accepted") == "2400"
                assert stat("duplicates") == "100"
                assert stat("rejected") == "100"
                alert = page.locator("[data-lc-import-truncated]")
                assert alert.is_visible()
                alert_text = alert.inner_text()
                assert "2000 of 2600" in alert_text
                assert "up to 2,000 rows" in alert_text
                heading_count = page.locator(
                    '[data-lc-tour="import-rows"] [data-lc-component="count"]'
                ).inner_text().strip()
                assert heading_count == "2000 of 2600 shown"
                report_rows = page.locator("[data-lc-import-rows] tbody tr")
                assert report_rows.count() == 2000
                statuses = page.locator("[data-lc-import-row]").evaluate_all(
                    "els => els.map(el => el.getAttribute('data-lc-import-status'))"
                )
                assert len(statuses) == 2000
                assert statuses[:100] == ["duplicate"] * 100
                assert statuses[100:200] == ["rejected"] * 100
                assert set(statuses[200:]) == {"accepted"}
                assert statuses.count("accepted") == 1800
                assert statuses.count("duplicate") == 100
                assert statuses.count("rejected") == 100
                if shot_dir is not None:
                    page.screenshot(
                        path=str(
                            shot_dir / "large-import-truncated-report-1440x900.png"
                        )
                    )

                # Database: accepted rows only, encrypted, marked and audited.
                with Session(engine) as session:
                    session.execute(
                        text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                        {"tid": tenant_id},
                    )
                    assert session.scalar(
                        text(
                            "SELECT count(*) FROM contacts WHERE tenant_id = CAST(:tid AS uuid)"
                        ),
                        {"tid": tenant_id},
                    ) == 2400
                    assert session.scalar(
                        text(
                            "SELECT count(*) FROM list_memberships "
                            "WHERE tenant_id = CAST(:tid AS uuid) AND list_id = CAST(:lid AS uuid)"
                        ),
                        {"tid": tenant_id, "lid": list_id},
                    ) == 2400
                    assert session.scalar(
                        text(
                            "SELECT count(*) FROM ledger_marks "
                            "WHERE tenant_id = CAST(:tid AS uuid) AND mark = 'popia'"
                        ),
                        {"tid": tenant_id},
                    ) > 0
                    raw_emails = session.execute(
                        text(
                            "SELECT email_enc FROM contacts WHERE tenant_id = CAST(:tid AS uuid)"
                        ),
                        {"tid": tenant_id},
                    ).scalars().all()
                    assert all(b"big-" not in bytes(value) for value in raw_emails)
                    audit_row = session.execute(
                        text(
                            "SELECT after_json FROM audit_log WHERE tenant_id = CAST(:tid AS uuid) "
                            "AND action = 'list.import' ORDER BY id DESC LIMIT 1"
                        ),
                        {"tid": tenant_id},
                    ).scalar_one()
                    after = json.loads(audit_row) if isinstance(audit_row, str) else audit_row
                    assert after == {
                        "list_id": list_id,
                        "total_rows": 2600,
                        "accepted_count": 2400,
                        "duplicate_count": 100,
                        "rejected_count": 100,
                        "file_size": len(csv_bytes),
                    }
                    assert "acme.test" not in json.dumps(after)
                    assert "not-an-email" not in json.dumps(after)

                # 10,001-row upload: browser error page copy; nothing imported.
                too_many = _csv(
                    [
                        f"toomany-{suffix}-{i}@acme.test,Too,Many,Acme,ZA"
                        for i in range(10_001)
                    ]
                )
                page.goto(f"{origin}/lists/{list_id}", wait_until="load")
                _wait_ready(page)
                page.locator(
                    'form[data-lc-form="list-import"] input[type="file"]'
                ).set_input_files(
                    {"name": "too-many.csv", "mimeType": "text/csv", "buffer": too_many}
                )
                page.locator(
                    'form[data-lc-form="list-import"] button[type="submit"]'
                ).click()
                page.get_by_text(
                    "A CSV file can contain at most 10,000 data rows. Nothing was imported."
                ).wait_for(state="visible", timeout=30000)
                body_text = page.locator("body").inner_text()
                assert "A CSV file can contain at most 10,000 data rows." in body_text
                with Session(engine) as session:
                    session.execute(
                        text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
                        {"tid": tenant_id},
                    )
                    assert session.scalar(
                        text(
                            "SELECT count(*) FROM contacts WHERE tenant_id = CAST(:tid AS uuid)"
                        ),
                        {"tid": tenant_id},
                    ) == 2400
                    reason = session.execute(
                        text(
                            "SELECT after_json->>'reason_code' FROM audit_log "
                            "WHERE tenant_id = CAST(:tid AS uuid) "
                            "AND action = 'list.import_failed' ORDER BY id DESC LIMIT 1"
                        ),
                        {"tid": tenant_id},
                    ).scalar_one()
                    assert reason == "too_many_rows"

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
