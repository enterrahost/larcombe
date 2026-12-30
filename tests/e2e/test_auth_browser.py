"""G2 browser smoke: invite -> passkey -> TOTP -> recovery codes -> sign-in.

Drives the real app on a loopback port with Chromium and a CDP virtual
authenticator (ADR 0004 section 12). The flow proves the full enrolment and
sign-in paths in a browser: passkey registration and login, TOTP enrolment and
login, one-time display and single use of recovery codes, and a generic failure
when a used recovery code is presented again. It also proves the TOTP setup
page is read-only on GET: a GET creates no secret and does not rotate an
existing unconfirmed one; only the CSRF-protected POST does.
"""

from __future__ import annotations

import re
import time
import uuid

import pyotp
import pytest
from sqlalchemy import create_engine, text

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings

LOGIN_PATTERN = re.compile(r"/login(?:\?.*)?$")
TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
SESSIONS_PATTERN = re.compile(r"/account/sessions(?:\?.*)?$")
DASHBOARD_PATTERN = re.compile(r"/$")


def _totp_secret_enc(admin_database_url: str, user_id: str) -> bytes | None:
    """Return the stored TOTP secret ciphertext for the user, or None."""
    engine = create_engine(admin_database_url)
    try:
        with engine.connect() as connection:
            value = connection.execute(
                text(
                    "SELECT secret_enc FROM totp_secrets "
                    "WHERE user_id = CAST(:uid AS uuid)"
                ),
                {"uid": user_id},
            ).scalar_one_or_none()
            return bytes(value) if value is not None else None
    finally:
        engine.dispose()


def _wait_for_url(page, pattern: re.Pattern[str], what: str) -> None:
    """Wait for a URL pattern, reporting the visible page error on failure."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.wait_for_url(pattern, timeout=20000)
    except PlaywrightError as exc:
        detail = ""
        error_node = page.locator("[data-lc-error]")
        try:
            if error_node.count() and error_node.first.is_visible():
                detail = f" Visible error: {error_node.first.inner_text()!r}."
        except PlaywrightError:
            detail = ""
        pytest.fail(
            f"expected {what} ({pattern.pattern}); browser at {page.url}.{detail} ({exc})"
        )


@pytest.mark.gate_g2
def test_invite_passkey_totp_recovery_sign_in(live_app) -> None:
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
    email = f"browser-{uuid.uuid4().hex[:12]}@example.test"
    tenant_slug = f"browser-{uuid.uuid4().hex[:8]}"
    bootstrap_result = bootstrap(
        tenant_slug=tenant_slug,
        email=email,
        display_name="Browser Owner",
        settings=settings,
    )
    invite_url = bootstrap_result["invite_url"]
    user_id = bootstrap_result["user_id"]
    assert invite_url.startswith(f"{live_app.origin}/invite/")

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the environment
        pytest.fail(
            "Playwright is not installed. Run `uv sync --all-packages --dev` and "
            f"`uv run playwright install --with-deps chromium`. ({exc})"
        )

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as exc:  # pragma: no cover - depends on the environment
            pytest.fail(
                "Chromium is not installed for Playwright. Run "
                f"`uv run playwright install --with-deps chromium`. ({exc})"
            )
        context = browser.new_context()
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
            # The generic error page shows no tenant data.
            page.goto(f"{live_app.origin}/no-such-page", wait_until="load")
            assert page.locator("h1").inner_text().strip() == "Page not found"
            assert email not in page.content()

            # Invite page -> passkey registration -> TOTP setup page.
            page.goto(invite_url, wait_until="load")
            assert page.url == invite_url
            register_button = page.locator('[data-lc-action="passkey-register"]')
            register_button.wait_for(state="visible")
            register_button.click()
            _wait_for_url(
                page, TOTP_SETUP_PATTERN, "the TOTP setup page after passkey registration"
            )

            # The invite page and TOTP setup page are on the expected origin.
            assert page.url == f"{live_app.origin}/auth/totp/setup"

            # The invite redirect lands on the read-only TOTP setup page (GET):
            # no secret is shown or stored yet, only a CSRF-protected start form.
            start_button = page.locator("[data-lc-totp-start]")
            start_button.wait_for(state="visible")
            assert page.locator("[data-lc-totp-secret]").count() == 0
            assert _totp_secret_enc(live_app.admin_database_url, user_id) is None

            # Starting setup is a POST that creates the secret and renders the
            # QR code, manual key and confirm form.
            start_button.click()
            page.wait_for_function(
                "() => { const n = document.querySelector('[data-lc-totp-secret]');"
                " return !!n && n.textContent.trim().length > 0; }"
            )
            secret = page.locator("[data-lc-totp-secret]").inner_text().strip()
            assert secret
            enc_after_start = _totp_secret_enc(live_app.admin_database_url, user_id)
            assert enc_after_start is not None
            assert page.url == f"{live_app.origin}/auth/totp/setup"

            # A fresh GET shows the existing unconfirmed key and must not rotate
            # or rewrite it (checked in the page and in the stored ciphertext).
            page.goto(f"{live_app.origin}/auth/totp/setup", wait_until="load")
            page.wait_for_function(
                "() => { const n = document.querySelector('[data-lc-totp-secret]');"
                " return !!n && n.textContent.trim().length > 0; }"
            )
            assert page.locator("[data-lc-totp-secret]").inner_text().strip() == secret
            assert _totp_secret_enc(live_app.admin_database_url, user_id) == enc_after_start

            # Generating a new key goes through the POST form and replaces both
            # the displayed key and the stored secret.
            page.locator("[data-lc-totp-regenerate]").click()
            page.wait_for_function(
                "(previous) => { const n = document.querySelector('[data-lc-totp-secret]');"
                " return !!n && n.textContent.trim().length > 0"
                " && n.textContent.trim() !== previous; }",
                arg=secret,
            )
            secret = page.locator("[data-lc-totp-secret]").inner_text().strip()
            assert secret
            enc_after_rotate = _totp_secret_enc(live_app.admin_database_url, user_id)
            assert enc_after_rotate is not None
            assert enc_after_rotate != enc_after_start

            # Confirm with a code generated from the current manual key.
            code = pyotp.TOTP(secret).now()
            page.fill("#totp-setup-code", code)
            page.locator('[data-lc-form="totp-confirm"] button[type="submit"]').click()
            _wait_for_url(
                page, RECOVERY_PATTERN, "the recovery codes page after TOTP confirmation"
            )

            # Ten recovery codes are shown once; a reload shows none.
            code_items = page.locator("[data-lc-recovery-codes] li")
            code_items.first.wait_for(state="visible")
            recovery_codes = [item.strip() for item in code_items.all_inner_texts()]
            assert len(recovery_codes) == 10
            assert all(recovery_codes)
            page.reload(wait_until="load")
            page.locator("[data-lc-recovery-empty]").wait_for(state="visible")
            assert page.locator("[data-lc-recovery-codes] li").count() == 0

            def sign_out() -> None:
                page.locator('header [data-lc-component="logout"] button').click()
                _wait_for_url(page, LOGIN_PATTERN, "the login page after signing out")

            def fill_email() -> None:
                page.fill("#login-email", email)

            # Sign out, then sign in with the passkey.
            sign_out()
            fill_email()
            page.locator('[data-lc-action="passkey-login"]').click()
            _wait_for_url(page, DASHBOARD_PATTERN, "the dashboard after passkey login")
            assert page.url == f"{live_app.origin}/"
            assert page.locator("h1").inner_text().strip() == "Dashboard"
            assert page.locator("body").get_attribute("data-lc-page") == "dashboard"
            # First visit auto-opens the tour; dismiss it before using the page.
            page.locator("[data-lc-tour-dialog]").wait_for(state="visible")
            page.locator("[data-lc-tour-skip]").click()
            page.locator("[data-lc-tour-dialog]").wait_for(state="hidden")
            assert (
                page.evaluate(
                    "() => window.localStorage.getItem('larcombe.tour.dashboard.v1')"
                )
                == "done"
            )
            # Sessions stays reachable from the nav even though login lands on Dashboard.
            page.locator('nav[data-lc-component="nav"] a', has_text="Sessions").click()
            _wait_for_url(page, SESSIONS_PATTERN, "the sessions page via the nav link")
            assert page.url == f"{live_app.origin}/account/sessions"
            assert page.locator("h1").inner_text().strip() == "Sessions"
            assert page.locator('[data-lc-component="session"]').count() >= 1
            # First visit to Sessions opens its own page-specific tour; dismiss
            # it and confirm the storage key is per page.
            page.locator("[data-lc-tour-dialog]").wait_for(state="visible")
            assert (
                page.locator("#lc-tour-title").inner_text().strip()
                == "Your signed-in sessions"
            )
            page.locator("[data-lc-tour-skip]").click()
            page.locator("[data-lc-tour-dialog]").wait_for(state="hidden")
            assert (
                page.evaluate(
                    "() => window.localStorage.getItem('larcombe.tour.sessions.v1')"
                )
                == "done"
            )
            sign_out()

            # Sign in with a TOTP code for the next step (never a replayed step).
            fill_email()
            totp_code = pyotp.TOTP(secret).at(int(time.time()) + 30)
            page.fill("#login-totp-code", totp_code)
            page.locator('[data-lc-factor="totp"]').click()
            _wait_for_url(page, DASHBOARD_PATTERN, "the dashboard after TOTP login")
            assert page.url == f"{live_app.origin}/"
            assert page.locator("h1").inner_text().strip() == "Dashboard"
            assert page.locator("[data-lc-tour-overlay]").get_attribute("hidden") is not None

            # The step-up page renders for the authenticated session.
            page.goto(f"{live_app.origin}/auth/step-up", wait_until="load")
            assert page.locator("h1").inner_text().strip() == "Confirm your identity"
            assert page.locator('[data-lc-action="passkey-step-up"]').is_visible()
            sign_out()

            # Sign in with one recovery code, then present the same code again.
            fill_email()
            page.fill("#login-recovery-code", recovery_codes[0])
            page.locator('[data-lc-factor="recovery"]').click()
            _wait_for_url(
                page, DASHBOARD_PATTERN, "the dashboard after recovery-code login"
            )
            assert page.url == f"{live_app.origin}/"
            assert page.locator("h1").inner_text().strip() == "Dashboard"
            sign_out()

            fill_email()
            page.fill("#login-recovery-code", recovery_codes[0])
            page.locator('[data-lc-factor="recovery"]').click()
            error_node = page.locator("[data-lc-error]")
            error_node.wait_for(state="visible")
            error_text = error_node.inner_text()
            assert error_text.strip()
            assert recovery_codes[0] not in error_text
            assert email not in error_text
            assert LOGIN_PATTERN.search(page.url)
            page.goto(f"{live_app.origin}/account/sessions", wait_until="load")
            _wait_for_url(
                page,
                LOGIN_PATTERN,
                "a redirect to login for a session-less portal request",
            )

            assert not page_errors, f"uncaught page errors: {page_errors!r}"
            csp_violations = [
                text for text in console_errors if "Content Security Policy" in text
            ]
            assert not csp_violations, f"CSP violations reported: {csp_violations!r}"
        finally:
            context.close()
            browser.close()
