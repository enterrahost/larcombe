"""Form-control sizing regression: selects match text inputs across the portal.

Measures the real Chromium layout on every portal page that renders a select,
plus input-only settings/policy/campaign pages, at 1920x1051, 1440x900 and
390x844 in light and dark colour schemes. Auth pages keep the 40px desktop /
44px mobile compact override and textareas keep their auto height.
"""

from __future__ import annotations

import base64
import re
import uuid

import pyotp
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from tour_support import disable_auto_tours

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.repository import tenant_repository

TOTP_SETUP_PATTERN = re.compile(r"/auth/totp/setup(?:\?.*)?$")
RECOVERY_PATTERN = re.compile(r"/auth/recovery-codes(?:\?.*)?$")
VIEWPORTS = ((1920, 1051), (1440, 900), (390, 844))
THEMES = ("light", "dark")
BASE_HEIGHT = 44.0
AUTH_DESKTOP_HEIGHT = 40.0

CONTROL_SELECTOR = (
    "select, input[type='text'], input[type='email'], input[type='password'],"
    " input[type='search'], input[type='number'], textarea, input[type='file']"
)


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


def _measure(page) -> dict:
    return page.evaluate(
        """(selector) => {
          const round = (v) => Math.round(v * 100) / 100;
          const out = [];
          for (const el of document.querySelectorAll(selector)) {
            const rect = el.getBoundingClientRect();
            if (rect.width <= 0 || rect.height <= 0) continue;
            if (el.offsetParent === null) continue;
            const style = getComputedStyle(el);
            out.push({
              tag: el.tagName.toLowerCase(),
              id: el.id || '',
              type: (el.getAttribute('type') || '').toLowerCase(),
              height: round(rect.height),
              width: round(rect.width),
              paddingLeft: style.paddingLeft,
              paddingRight: style.paddingRight,
              fontSize: style.fontSize,
              lineHeight: style.lineHeight,
              boxSizing: style.boxSizing,
              appearance: style.appearance || style.webkitAppearance || '',
              backgroundImage: style.backgroundImage,
              backgroundSize: style.backgroundSize,
              backgroundPosition: style.backgroundPosition,
              textOverflow: style.textOverflow,
              overflow: style.overflow,
              whiteSpace: style.whiteSpace,
            });
          }
          return out;
        }""",
        CONTROL_SELECTOR,
    )


def _focused_style(page, selector: str) -> dict:
    page.locator(selector).first.focus()
    return page.evaluate(
        """() => {
          const el = document.activeElement;
          const style = getComputedStyle(el);
          return {
            tag: el.tagName.toLowerCase(),
            id: el.id || '',
            outlineStyle: style.outlineStyle,
            outlineWidth: style.outlineWidth,
            outlineOffset: style.outlineOffset,
            outlineColor: style.outlineColor,
            borderColor: style.borderColor,
          };
        }"""
    )


@pytest.mark.gate_g3
def test_selects_match_text_inputs_all_pages_viewports_and_themes(live_app) -> None:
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
    result = bootstrap(
        tenant_slug=f"forms-{suffix}",
        email=f"forms-{suffix}@example.test",
        display_name="Forms Owner",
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
            name="POPIA forms",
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
        second_policy = repo.add_policy(
            name="CAN-SPAM forms",
            module_id="can-spam",
            module_version="0.1.0",
            strictness=10,
            sticky_mark=None,
            config={"postal_address": "1 Test Road", "opt_out_line": "Reply STOP"},
        )
        list_row = repo.add_list("Forms list", policy_id=policy.id)
        contact = repo.add_contact(
            email="forms-contact@acme.example", first_name="Form", company="Acme"
        )
        repo.add_list_member(list_row.id, contact.id)
        campaign = repo.add_campaign(
            list_id=list_row.id,
            policy_id=policy.id,
            name="Forms campaign",
            message_kind="consent_request",
            template_json={"subject": "Hello", "body": "Hello {{first_name}}"},
        )
        session.commit()
        list_id = str(list_row.id)
        policy_id = str(policy.id)
        campaign_id = str(campaign.id)
        _ = second_policy

    # (page id, path, expected visible select count)
    pages = [
        ("lists", "/lists", 1),
        ("list-detail", f"/lists/{list_id}", 1),
        ("contacts", "/contacts", 1),
        ("campaign-new", "/campaigns/new", 1),
        ("campaign-edit", f"/campaigns/{campaign_id}/edit", 0),
        ("campaign-preview", f"/campaigns/{campaign_id}/preview", 1),
        ("policy-new", "/policies/new?module_id=popia", 0),
        ("policy-edit", f"/policies/{policy_id}/edit", 0),
        ("settings-workers", "/settings/workers", 0),
        ("settings-guardrails", "/settings/guardrails", 1),
        ("settings-dns", "/settings/dns", 2),
        ("settings-unsubscribe", "/settings/unsubscribe", 0),
        ("settings-follow-ups", "/settings/follow-ups", 0),
    ]

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        pytest.fail(f"Playwright is not installed. ({exc})")

    report_rows: list[str] = []
    try:
        with sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(headless=True)
            except PlaywrightError as exc:  # pragma: no cover
                pytest.fail(f"Chromium is not installed for Playwright. ({exc})")
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            disable_auto_tours(context)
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
                for width, height in VIEWPORTS:
                    page.set_viewport_size({"width": width, "height": height})
                    for theme in THEMES:
                        page.emulate_media(color_scheme=theme)
                        for page_id, path, expected_selects in pages:
                            page.goto(f"{origin}{path}", wait_until="load")
                            _wait_ready(page)
                            controls = _measure(page)
                            selects = [c for c in controls if c["tag"] == "select"]
                            input_types = (
                                "text",
                                "email",
                                "password",
                                "search",
                                "number",
                            )
                            inputs = [
                                c
                                for c in controls
                                if c["tag"] == "input"
                                and c["type"] in input_types
                            ]
                            textareas = [
                                c for c in controls if c["tag"] == "textarea"
                            ]
                            files = [
                                c
                                for c in controls
                                if c["tag"] == "input" and c["type"] == "file"
                            ]
                            assert len(selects) == expected_selects, (
                                page_id, width, height, theme,
                                [s["id"] for s in selects], expected_selects,
                            )
                            for item in inputs + selects:
                                assert abs(item["height"] - BASE_HEIGHT) < 0.5, (
                                    page_id, width, height, theme, item,
                                )
                            for item in textareas:
                                assert item["height"] > BASE_HEIGHT + 8, (
                                    page_id, "textarea forced shorter", item,
                                )
                            for select in selects:
                                assert select["appearance"] == "none", (page_id, select)
                                assert select["paddingRight"] == "36px", (page_id, select)
                                assert select["textOverflow"] == "ellipsis", (page_id, select)
                                assert select["overflow"] in ("hidden", "clip"), (
                                    page_id, select,
                                )
                                assert select["whiteSpace"] == "nowrap", (page_id, select)
                                assert select["fontSize"] == "16px", (page_id, select)
                                assert select["lineHeight"] == "20px", (page_id, select)
                                assert select["backgroundSize"] == "12px 8px", (
                                    page_id, select
                                )
                                assert select["boxSizing"] == "border-box", (page_id, select)
                                expected_svg = f"chevron-down-{theme}.svg"
                                assert select["backgroundImage"].endswith(
                                    f'{expected_svg}")'
                                ), (page_id, theme, select["backgroundImage"])
                                assert 'url("' in select["backgroundImage"], select
                                # Self-hosted asset is served successfully (CSP img-src 'self').
                                url = (
                                    select["backgroundImage"]
                                    .split('url("', 1)[1]
                                    .rsplit('"', 1)[0]
                                )
                                asset = context.request.get(url)
                                assert asset.status == 200, (url, asset.status)
                                assert "svg" in (asset.headers.get("content-type") or "")
                                for text_input in inputs:
                                    assert select["height"] == text_input["height"], (
                                        page_id, select, text_input,
                                    )
                                    assert select["fontSize"] == text_input["fontSize"]
                                    assert select["lineHeight"] == text_input["lineHeight"]
                                    assert select["paddingLeft"] == text_input["paddingLeft"]
                            if width == 390:
                                metrics = page.evaluate(
                                    "() => ({s: document.documentElement.scrollWidth,"
                                    " c: document.documentElement.clientWidth})"
                                )
                                assert metrics["s"] <= metrics["c"] + 1, (
                                    page_id, theme, metrics,
                                )
                            if selects:
                                focused = _focused_style(
                                    page,
                                    f"#{selects[0]['id']}" if selects[0]["id"] else "select",
                                )
                                assert focused["tag"] == "select", focused
                                assert focused["outlineStyle"] == "solid", (page_id, focused)
                                assert focused["outlineWidth"] == "2px", (page_id, focused)
                                assert focused["outlineOffset"] == "1px", (page_id, focused)
                                assert focused["outlineColor"] != "rgba(0, 0, 0, 0)", focused
                            if page_id == "list-detail":
                                assert len(files) == 1, ("file input missing/changed", files)
                                assert files[0]["height"] >= 16, files
                            report_rows.append(
                                f"{width}x{height} {theme:5} {page_id:20} "
                                f"selects={[s['id'] + ':' + str(s['height']) for s in selects]} "
                                f"inputs={len(inputs)}x{[i['height'] for i in inputs][:3]} "
                                f"textarea={[t['height'] for t in textareas]} "
                                f"file={[f['height'] for f in files]}"
                            )
                        assert not page_errors, (width, height, theme, page_errors)
                        csp = [m for m in console_errors if "Content Security Policy" in m]
                        assert not csp, (width, height, theme, csp)

                # Auth pages keep the compact auth-shell override: 40px at
                # desktop/tablet, 44px at mobile (<=36rem).
                auth_context = browser.new_context(viewport={"width": 1920, "height": 1051})
                auth_page = auth_context.new_page()
                auth_errors: list[str] = []
                auth_console: list[str] = []
                auth_page.on("pageerror", lambda error: auth_errors.append(str(error)))
                auth_page.on(
                    "console",
                    lambda message: auth_console.append(message.text)
                    if message.type == "error"
                    else None,
                )
                try:
                    for width, height in VIEWPORTS:
                        auth_page.set_viewport_size({"width": width, "height": height})
                        for theme in THEMES:
                            auth_page.emulate_media(color_scheme=theme)
                            auth_page.goto(f"{origin}/login", wait_until="load")
                            _wait_ready(auth_page)
                            controls = _measure(auth_page)
                            inputs = [
                                c
                                for c in controls
                                if c["tag"] == "input"
                                and c["type"] in ("text", "email", "password", "search", "number")
                            ]
                            selects = [c for c in controls if c["tag"] == "select"]
                            assert selects == [], ("unexpected auth select", selects)
                            assert len(inputs) >= 1, "login inputs missing"
                            expected = 44.0 if width <= 576 else AUTH_DESKTOP_HEIGHT
                            for item in inputs:
                                assert abs(item["height"] - expected) < 0.5, (
                                    "auth", width, height, theme, expected, item,
                                )
                            metrics = auth_page.evaluate(
                                "() => ({s: document.documentElement.scrollWidth,"
                                " c: document.documentElement.clientWidth})"
                            )
                            assert metrics["s"] <= metrics["c"] + 1, metrics
                            auth_page.locator("input[type='email']").first.focus()
                            focus = auth_page.evaluate(
                                "() => { const s = getComputedStyle(document.activeElement);"
                                " return {w: s.outlineWidth, st: s.outlineStyle}; }"
                            )
                            assert focus == {"w": "2px", "st": "solid"}, focus
                            report_rows.append(
                                f"{width}x{height} {theme:5} auth-login           "
                                f"inputs={[i['height'] for i in inputs]}"
                            )
                    assert not auth_errors, auth_errors
                    assert not [m for m in auth_console if "Content Security Policy" in m]
                finally:
                    auth_context.close()

                print("\nFORM CONTROL HEIGHT MATRIX")
                print("\n".join(report_rows))
                assert not page_errors, page_errors
            finally:
                context.close()
                browser.close()
    finally:
        engine.dispose()
