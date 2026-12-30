"""Dashboard and Guide route integration checks against the real templates."""

from __future__ import annotations

import html
import re
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.db.models import Membership
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
from dashboard_data import make_dns_resolver, seed_populated_dashboard  # noqa: E402
from g3_helpers import (  # noqa: E402
    enrol,
    fake_registration,
    make_client,
    post_json,
)

pytestmark = pytest.mark.gate_g8

METRIC_LABELS = (
    "Lists",
    "Active contacts",
    "Do not mail",
    "Active campaigns",
    "Sending pace",
    "Delivery rate (last 30 days)",
    "Failed deliveries",
    "Unsubscribes",
    "Positive replies",
    "DNS health",
)


def _clean(fragment: str) -> str:
    text = re.sub(r"<[^>]+>", "", fragment)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _metric(page: str, key: str) -> tuple[str, list[str], str]:
    """Return (value, sub lines, raw block) for one dashboard metric card."""
    match = re.search(
        rf'<article[^>]*data-lc-metric="{re.escape(key)}".*?</article>',
        page,
        re.S,
    )
    assert match, f"metric card {key!r} missing"
    block = match.group(0)
    value = re.search(
        r'data-lc-component="metric-value"[^>]*>(.*?)</p>', block, re.S
    )
    assert value, f"metric value missing for {key!r}"
    subs = [
        _clean(item)
        for item in re.findall(
            r'data-lc-component="metric-(?:sub|hint)"[^>]*>(.*?)</p>', block, re.S
        )
    ]
    return _clean(value.group(1)), subs, block


def _hrefs(page: str) -> list[str]:
    return [html.unescape(value) for value in re.findall(r'href="([^"]+)"', page)]


def _targets(page: str) -> set[tuple[str, str]]:
    targets: set[tuple[str, str]] = set()
    for value in _hrefs(page):
        split = urlsplit(value)
        if split.scheme and split.netloc not in ("", "localhost:8000"):
            continue
        targets.add((split.path or "/", split.query))
    return targets


def _set_role_viewer(owner_engine, tenant_id: str, user_id: str) -> None:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        membership = session.scalar(
            select(Membership).where(
                Membership.tenant_id == uuid.UUID(tenant_id),
                Membership.user_id == uuid.UUID(user_id),
            )
        )
        assert membership is not None
        membership.role = "viewer"
        session.commit()


def test_empty_dashboard_checklist_workflow_zero_states_and_guide(
    g3_real_settings, owner_engine, cipher, monkeypatch, fixed_clock
) -> None:
    suffix = uuid.uuid4().hex[:10]
    info = enrol(
        g3_real_settings,
        monkeypatch,
        fixed_clock,
        tenant_slug=f"dash-empty-{suffix}",
        email=f"dash-empty-{suffix}@example.test",
    )
    client = info["client"]
    try:
        home = client.get("/")
        assert home.status_code == 200, home.text
        body = home.text
        assert "data-lc-page=\"dashboard\"" in body
        assert re.search(r"<h1[^>]*>Dashboard</h1>", body)
        assert "Take the tour" in body
        assert 'data-lc-action="start-tour"' in body
        assert f'href="{g3_real_settings.origin}/guide"' in body
        # The first-run tour markup is present but starts hidden (no JS needed
        # for the page itself to work); steps now live in guide.js, so the
        # partial is overlay-only and the external script is loaded deferred.
        assert re.search(r"<div data-lc-tour-overlay hidden>", body)
        assert "data-lc-tour-dialog" in body
        assert "data-lc-tour-step" not in body
        assert "data-lc-tour-steps" not in body
        assert body.count("js/guide.js") == 1
        assert 'data-lc-tour="nav"' in body
        assert 'data-lc-tour="help"' in body
        # Persistent Help button (account bar) and Guide link are separate
        # controls: Help replays the page tour, Guide opens the full reference.
        help_button = re.search(
            r'<button[^>]*data-lc-action="start-tour"[^>]*data-lc-tour="help"'
            r"[^>]*>Help</button>",
            body,
            re.S,
        )
        assert help_button is not None
        assert "Show this page" in help_button.group(0)
        assert re.search(r'<a[^>]*data-lc-tour="guide"[^>]*>Guide</a>', body, re.S)
        # Navigation: Dashboard is current; existing links remain.
        nav = re.search(
            r'<nav[^>]*data-lc-component="nav"[^>]*>(.*?)</nav>', body, re.S
        )
        assert nav is not None
        nav_text = _clean(nav.group(1))
        for label in ("Dashboard", "Lists", "Contacts", "Policies", "Sessions"):
            assert label in nav_text
        assert re.search(
            r'href="[^"]*/"[^>]*aria-current="page"[^>]*>Dashboard</a>', body
        )

        # Attention calm state, five-step workflow and getting-started checklist.
        assert "Nothing needs attention right now." in body
        assert "All clear" in body
        assert "How it works" in body
        assert body.count("data-lc-workflow-step=") == 5
        assert "Getting started" in body
        assert "0 of 5 done" in body
        assert body.count("data-lc-checklist-step=") == 5
        assert body.count('data-lc-done="false"') == 5
        assert 'data-lc-done="true"' not in body
        for label in (
            "Create a compliance policy",
            "Create a list",
            "Add contacts",
            "Create a campaign",
            "Approve and send your first message",
        ):
            assert label in body
        # Workflow step 4 sends operators to campaign approval (not the
        # read-only Review queue), while Review stays described as read-only.
        workflow_review = re.search(
            r'<li data-lc-workflow-step="review">.*?</li>', body, re.S
        )
        assert workflow_review is not None
        assert "Approve messages" in _clean(workflow_review.group(0))
        assert "/campaigns" in workflow_review.group(0)

        # Empty metric values and friendly labels.
        for label in METRIC_LABELS:
            assert label in body
        assert _metric(body, "lists")[0] == "0"
        assert _metric(body, "lists")[1][0] == "0 memberships · 0 contacts"
        assert _metric(body, "active-contacts")[0] == "0"
        assert _metric(body, "do-not-mail")[0] == "0"
        assert _metric(body, "active-campaigns")[0] == "0"
        assert _metric(body, "sending-pace")[0].endswith("/hour")
        assert _metric(body, "delivery-rate")[0] == "—"
        assert _metric(body, "failed-deliveries")[0] == "0"
        assert _metric(body, "unsubscribes")[0] == "0"
        assert _metric(body, "positive-replies")[0] == "0"
        dns_value, dns_subs, _ = _metric(body, "dns-health")
        assert dns_value == "Not set up"
        assert any("Configure DNS" in sub for sub in dns_subs)
        assert any("Setup health, not inbox placement." in sub for sub in dns_subs)

        # Guide is authenticated, renders every section and links to live pages.
        guide = client.get("/guide")
        assert guide.status_code == 200, guide.text
        page = guide.text
        assert 'data-lc-page="guide"' in page
        assert re.search(r"<h1[^>]*>How Larcombe works</h1>", page)
        assert re.findall(r'data-lc-guide-section="([^"]+)"', page) == [
            "intro",
            "workflow",
            "pages",
            "glossary",
            "limits",
            "first-send",
        ]
        for text in (
            "Larcombe in 60 seconds",
            "How work moves through Larcombe",
            "The pages",
            "Key ideas",
            "Limits to know",
            "Your first send, step by step",
            "Compliance policy and strictness",
            "Do not mail / never-mail",
            "One-shot consent request vs outreach sequence",
            "Message states",
            "Sticky mark",
            "Unsubscribe link",
            "Quarantine",
            "Take the tour",
        ):
            assert text in page
        # Honest limits: failed delivery reports are not bounce tracking and
        # there is no automatic DSN/bounce/complaint webhook in this release.
        guide_plain = _clean(page)
        assert "no DSN or mailbox-provider bounce/complaint webhook" in guide_plain
        assert "not post-send bounce tracking" in guide_plain
        assert "Every portal page has its own short walkthrough" in guide_plain
        assert "Help" in guide_plain and "Guide" in guide_plain
        assert "Approve messages" in guide_plain
        guide_workflow_review = re.search(
            r'<li data-lc-workflow-step="review">.*?</li>', page, re.S
        )
        assert guide_workflow_review is not None
        assert "/campaigns" in guide_workflow_review.group(0)
        assert f'href="{g3_real_settings.origin}/?tour=1"' in page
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
            assert label in _clean(page)
        # No dead guide link: every same-origin GET link renders successfully.
        checked = set()
        for href in _hrefs(page):
            split = urlsplit(href)
            if split.scheme and split.netloc != "localhost:8000":
                continue
            if split.path in ("", "/") and not split.query:
                target = "/"
            else:
                target = split.path + (("?" + split.query) if split.query else "")
            if target.startswith("/static/") or target == "/guide":
                continue
            if target in checked:
                continue
            checked.add(target)
            response = client.get(target)
            assert response.status_code == 200, (target, response.status_code)
        assert len(checked) >= 12

        # Access control: unauthenticated users are redirected to login.
        anonymous = TestClient(
            info["app"],
            base_url=g3_real_settings.origin,
            client=("127.0.0.1", 50000),
            follow_redirects=False,
        )
        try:
            anon_home = anonymous.get("/")
            assert anon_home.status_code == 303
            assert anon_home.headers["location"] == "/login"
            anon_guide = anonymous.get("/guide")
            assert anon_guide.status_code == 303
            assert anon_guide.headers["location"] == "/login"
        finally:
            anonymous.close()
    finally:
        info["client"].close()
        info["app"].state.engine.dispose()


def test_pending_enrolment_still_redirects_home_to_totp_setup(
    g3_real_settings, owner_engine, cipher, monkeypatch, fixed_clock
) -> None:
    suffix = uuid.uuid4().hex[:10]
    result = bootstrap(
        tenant_slug=f"dash-pending-{suffix}",
        email=f"dash-pending-{suffix}@example.test",
        role="owner",
        settings=g3_real_settings,
    )
    invite_token = result["invite_url"].rsplit("/invite/", 1)[1]
    app, client = make_client(g3_real_settings)
    fake_registration(monkeypatch, credential_id=f"dash-pending-cred-{suffix}")
    try:
        assert client.get("/login").status_code == 200
        begin = post_json(
            client,
            "/auth/passkey/register/begin",
            {"invite_token": invite_token, "name": "Pending browser"},
        )
        assert begin.status_code == 200, begin.text
        complete = post_json(
            client,
            "/auth/passkey/register/complete",
            {
                "invite_token": invite_token,
                "challenge_id": begin.json()["challenge_id"],
                "credential": {
                    "id": f"dash-pending-cred-{suffix}",
                    "rawId": f"dash-pending-cred-{suffix}",
                },
                "name": "Pending browser",
            },
        )
        assert complete.status_code == 200, complete.text
        home = client.get("/")
        assert home.status_code == 303, home.text
        assert home.headers["location"] == "/auth/totp/setup"
    finally:
        client.close()
        app.state.engine.dispose()


def test_populated_dashboard_counts_labels_dns_isolation_and_viewer(
    g3_real_settings, owner_engine, cipher, monkeypatch, fixed_clock
) -> None:
    suffix = uuid.uuid4().hex[:10]
    info = enrol(
        g3_real_settings,
        monkeypatch,
        fixed_clock,
        tenant_slug=f"dash-full-{suffix}",
        email=f"dash-full-{suffix}@example.test",
    )
    client, app = info["client"], info["app"]
    domain = f"dash-{suffix}.example"
    try:
        seed_populated_dashboard(
            owner_engine,
            cipher,
            info["tenant_id"],
            now=fixed_clock.now,
            domain=domain,
        )
        app.state.dns_resolver = make_dns_resolver(domain)

        home = client.get("/")
        assert home.status_code == 200, home.text
        body = home.text
        assert re.search(r"<h1[^>]*>Dashboard</h1>", body)

        lists_value, lists_subs, _ = _metric(body, "lists")
        assert lists_value == "2"
        assert lists_subs[0] == "3 memberships · 3 contacts"
        contacts_value, contacts_subs, _ = _metric(body, "active-contacts")
        assert contacts_value == "1"
        assert contacts_subs[0] == "2 do not mail of 3 total"
        dnm_value, dnm_subs, _ = _metric(body, "do-not-mail")
        assert dnm_value == "4"
        assert dnm_subs[0] == "3 addresses · 1 companies · 4 rules"
        campaigns_value, campaigns_subs, _ = _metric(body, "active-campaigns")
        assert campaigns_value == "1"
        assert campaigns_subs[0] == "1 drafts · 4 total"
        pace_value, pace_subs, _ = _metric(body, "sending-pace")
        assert pace_value == "50/hour"
        assert pace_subs[0] == "Daily cap 1500 · Africa/Johannesburg"
        rate_value, rate_subs, _ = _metric(body, "delivery-rate")
        assert rate_value == "50%"
        assert rate_subs[0] == "2 sent · 2 failed"
        failed_value, failed_subs, _ = _metric(body, "failed-deliveries")
        assert failed_value == "2"
        assert "recipient 1" in failed_subs[0]
        assert "auth/sender 0" in failed_subs[0]
        assert "content/data 1" in failed_subs[0]
        assert "other 0" in failed_subs[0]
        assert failed_subs[0].startswith("By cause:")
        assert any("From recorded delivery reports" in sub for sub in failed_subs)
        assert any("not post-send bounce tracking" in sub for sub in failed_subs)
        unsub_value, unsub_subs, _ = _metric(body, "unsubscribes")
        assert unsub_value == "1"
        assert unsub_subs[0] == "Permanent opt-outs"
        assert any("Reply and unsubscribe-page opt-outs" in sub for sub in unsub_subs)
        unsub_block = _metric(body, "unsubscribes")[2]
        assert "<a " not in unsub_block
        positive_value, positive_subs, _ = _metric(body, "positive-replies")
        assert positive_value == "3"
        assert positive_subs[0] == "2 in the last 30 days"
        dns_value, dns_subs, dns_block = _metric(body, "dns-health")
        assert dns_value == "90/100"
        assert "Warning" in _clean(dns_block)
        assert any("SPF 70" in sub and "DKIM 100" in sub and "DMARC 100" in sub for sub in dns_subs)
        assert any("Setup health, not inbox placement." in sub for sub in dns_subs)

        # Needs attention rows link to the right queues with live counts.
        assert "7 waiting" in body
        for label, href in (
            ("Possibly sent messages", "/review?state=possibly_sent"),
            ("Quarantined replies", "/replies?filter=quarantined"),
            ("Failed deliveries", "/review?state=failed"),
            ("Held messages", "/review?state=held"),
            ("Messages pending review", "/review?state=pending_review"),
            ("Draft messages awaiting approval", "/campaigns"),
        ):
            path, _, query = href.partition("?")
            assert label in body
            assert (path, query) in _targets(body), href
        # All five getting-started steps are complete, so the checklist hides.
        assert "Getting started" not in body
        assert "0 of 5 done" not in body

        # Tenant isolation: a second tenant sees its own empty workspace only.
        info_b = enrol(
            g3_real_settings,
            monkeypatch,
            fixed_clock,
            tenant_slug=f"dash-empty-b-{suffix}",
            email=f"dash-empty-b-{suffix}@example.test",
        )
        try:
            home_b = info_b["client"].get("/")
            assert home_b.status_code == 200, home_b.text
            body_b = home_b.text
            assert _metric(body_b, "lists")[0] == "0"
            assert _metric(body_b, "active-contacts")[0] == "0"
            assert _metric(body_b, "do-not-mail")[0] == "0"
            assert _metric(body_b, "active-campaigns")[0] == "0"
            assert _metric(body_b, "delivery-rate")[0] == "—"
            assert _metric(body_b, "failed-deliveries")[0] == "0"
            assert _metric(body_b, "unsubscribes")[0] == "0"
            assert _metric(body_b, "positive-replies")[0] == "0"
            assert _metric(body_b, "dns-health")[0] == "Not set up"
            assert "0 of 5 done" in body_b
            assert "7 waiting" not in body_b
            assert domain not in body_b
            assert "90/100" not in body_b
            # Tenant A still renders its own populated view after B exists.
            still_a = client.get("/")
            assert still_a.status_code == 200
            assert _metric(still_a.text, "lists")[0] == "2"
            assert _metric(still_a.text, "positive-replies")[0] == "3"
        finally:
            info_b["client"].close()
            info_b["app"].state.engine.dispose()

        # Viewer role can read the dashboard (read-only role is not blocked).
        _set_role_viewer(owner_engine, info["tenant_id"], info["user_id"])
        viewer_home = client.get("/")
        assert viewer_home.status_code == 200, viewer_home.text
        assert re.search(r"<h1[^>]*>Dashboard</h1>", viewer_home.text)
        assert _metric(viewer_home.text, "lists")[0] == "2"
        assert _metric(viewer_home.text, "positive-replies")[0] == "3"
        viewer_guide = client.get("/guide")
        assert viewer_guide.status_code == 200
    finally:
        client.close()
        app.state.engine.dispose()


def test_dashboard_dns_unavailable_and_missing_record_states(
    g3_real_settings, owner_engine, cipher, monkeypatch, fixed_clock
) -> None:
    suffix = uuid.uuid4().hex[:10]
    info = enrol(
        g3_real_settings,
        monkeypatch,
        fixed_clock,
        tenant_slug=f"dash-dns-{suffix}",
        email=f"dash-dns-{suffix}@example.test",
    )
    client, app = info["client"], info["app"]
    tenant_id = info["tenant_id"]
    try:
        unresolved_domain = f"unresolved-{suffix}.example"
        with Session(owner_engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            repo.put_setting(
                "dns",
                {"domain": unresolved_domain, "selector": "sel", "mode": "warn"},
            )
            session.commit()
        app.state.dns_resolver = make_dns_resolver(
            unresolved_domain, unresolved=True
        )
        unavailable = client.get("/")
        assert unavailable.status_code == 200, unavailable.text
        value, subs, block = _metric(unavailable.text, "dns-health")
        assert value == "Unavailable"
        assert any("Open DNS diagnostics" in sub for sub in subs)
        assert "0/100" not in block
        assert "Needs attention" not in _clean(block)

        # A missing DKIM record without a lookup error still scores 0/100 and
        # shows "Needs attention" (only unresolved lookups become Unavailable).
        missing_domain = f"missing-{suffix}.example"
        with Session(owner_engine) as session:
            repo = tenant_repository(session, tenant_id, cipher=cipher)
            repo.put_setting(
                "dns",
                {"domain": missing_domain, "selector": "sel", "mode": "warn"},
            )
            session.commit()
        app.state.dns_resolver = make_dns_resolver(
            missing_domain, spf="v=spf1 -all", dkim=None
        )
        missing = client.get("/")
        assert missing.status_code == 200, missing.text
        value, subs, block = _metric(missing.text, "dns-health")
        assert value == "67/100"
        assert "Needs attention" in _clean(block)
        assert any(
            "SPF 100" in sub and "DKIM 0" in sub and "DMARC 100" in sub
            for sub in subs
        )
        assert "Unavailable" not in _clean(block)
    finally:
        client.close()
        app.state.engine.dispose()
