"""G2 review regression tests: lockout ordering/clock, step-up failures, TOTP GET
read-only, audit redaction, malformed bodies, collision handling, cookies/invites."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

import larcombe_core.app as app_module
from larcombe_core.app import create_app
from larcombe_core.auth import passkey, totp
from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.db.models import Membership, Tenant
from larcombe_core.db.models_auth import AuthChallenge, AuthSession, LoginAttempt, TotpSecret
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.services.identity import create_membership, create_tenant

pytestmark = pytest.mark.gate_g2

REPO_ROOT = Path(__file__).resolve().parents[2]


def _csrf(client: TestClient) -> str:
    value = client.cookies.get("larcombe_csrf")
    assert value
    return value


def _post_json(client: TestClient, url: str, payload: dict | None = None, **kwargs):
    headers = {"X-CSRF-Token": _csrf(client)}
    headers.update(kwargs.pop("headers", {}))
    return client.post(
        url, json=payload if payload is not None else {}, headers=headers, **kwargs
    )


def _form_post(client: TestClient, url: str, **kwargs):
    return client.post(url, data={"csrf_token": _csrf(client)}, **kwargs)


def _bootstrap(settings, *, tenant="acme", email="owner@acme.example"):
    result = bootstrap(tenant_slug=tenant, email=email, role="owner", settings=settings)
    token = result["invite_url"].rsplit("/invite/", 1)[1]
    return result, token


def _fake_registration(monkeypatch, *, credential_id="cred-1"):
    def fake(**kwargs):
        return passkey.RegisteredCredential(
            credential_id=credential_id,
            public_key=b"public-key-bytes",
            sign_count=0,
            transports=["internal"],
            aaguid=None,
            backup_eligible=False,
            backup_state=False,
        )

    monkeypatch.setattr(passkey, "verify_registration", fake)


def _fake_authentication(monkeypatch, counter: int):
    def fake(**kwargs):
        return passkey.AuthenticatedCredential(new_sign_count=counter)

    monkeypatch.setattr(passkey, "verify_authentication", fake)


def _enrol(client, settings, monkeypatch, clock, *, email="owner@acme.example"):
    result, invite_token = _bootstrap(settings, email=email)
    _fake_registration(monkeypatch)
    client.get("/login")
    begin = _post_json(
        client, "/auth/passkey/register/begin",
        {"invite_token": invite_token, "name": "Laptop"},
    )
    assert begin.status_code == 200, begin.text
    complete = _post_json(
        client, "/auth/passkey/register/complete",
        {
            "invite_token": invite_token,
            "challenge_id": begin.json()["challenge_id"],
            "credential": {"id": "cred-1", "rawId": "cred-1"},
            "name": "Laptop",
        },
    )
    assert complete.status_code == 200, complete.text
    setup = _post_json(client, "/auth/totp/setup")
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    step = int(clock.now.timestamp()) // 30
    confirm = _post_json(client, "/auth/totp/confirm", {"code": totp.hotp(secret, step)})
    assert confirm.status_code == 200, confirm.text
    return {
        "result": result,
        "invite_token": invite_token,
        "email": email,
        "tenant_id": result["tenant_id"],
        "user_id": result["user_id"],
        "secret": secret,
        "recovery_codes": confirm.json()["recovery_codes"],
        "step": step,
    }


def _logout(client: TestClient) -> None:
    response = _form_post(client, "/auth/logout")
    assert response.status_code == 303
    assert client.cookies.get("larcombe_session") is None


def _totp_login(client, email, secret, clock, offset=1):
    client.get("/login")
    clock.advance(30)
    step = int(clock.now.timestamp()) // 30 + offset
    return _post_json(
        client, "/auth/totp/login", {"email": email, "code": totp.hotp(secret, step)}
    )


def _client(settings, *, peer=("127.0.0.1", 50000), base_url="http://localhost:8000"):
    app = create_app(settings)
    client = TestClient(
        app, base_url=base_url, client=peer, follow_redirects=False
    )
    return app, client


@pytest.fixture(autouse=True)
def _clean_review_tables(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                "RESTART IDENTITY CASCADE"
            )
        )


def _capture_audit(monkeypatch):
    captured: list[tuple[str, dict]] = []
    original = app_module.write_audit

    def wrapper(*args, **kwargs):
        captured.append((kwargs.get("action", ""), dict(kwargs)))
        return original(*args, **kwargs)

    monkeypatch.setattr(app_module, "write_audit", wrapper)
    return captured


def _failures(owner_engine, **where) -> int:
    with Session(owner_engine) as session:
        rows = session.execute(
            text("SELECT user_id, email_hash, outcome FROM login_attempts")
        ).all()
    count = 0
    for row in rows:
        if row.outcome != "failure":
            continue
        if "user_id" in where and str(row.user_id) != str(where["user_id"]):
            continue
        if "email_hash" in where and row.email_hash != where["email_hash"]:
            continue
        count += 1
    return count


def _tenant_actions(owner_engine, tenant_id) -> list[str]:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.execute(
                text("SELECT action FROM audit_log WHERE tenant_id = :t"), {"t": tenant_id}
            ).scalars().all()
        )


def test_lockout_known_unknown_ip_cap_clock_and_no_verify(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Lockout at N works for known/unknown emails and per IP, with no verification while locked."""
    settings = g2_settings.model_copy(
        update={"login_max_failures": 3, "ip_max_failures": 10}
    )
    captured = _capture_audit(monkeypatch)
    app, client = _client(settings)
    info = _enrol(client, settings, monkeypatch, fixed_clock)
    secret = info["secret"]
    user_id = info["user_id"]
    _logout(client)
    client.get("/login")
    for _ in range(3):
        bad = _post_json(client, "/auth/totp/login", {"email": info["email"], "code": "000000"})
        assert bad.status_code == 401 and bad.json()["error"] == "login_failed"
    assert _failures(owner_engine, user_id=user_id) == 3
    assert sum(1 for action, _ in captured if action == "auth.lockout") == 1
    with Session(owner_engine) as session:
        before = session.scalar(
            select(TotpSecret.last_used_step).where(TotpSecret.user_id == uuid.UUID(user_id))
        )
    valid = totp.hotp(secret, int(fixed_clock.now.timestamp()) // 30 + 1)
    locked = _post_json(client, "/auth/totp/login", {"email": info["email"], "code": valid})
    assert locked.status_code == 429 and locked.json()["error"] == "login_locked"
    assert _failures(owner_engine, user_id=user_id) == 3
    with Session(owner_engine) as session:
        after = session.scalar(
            select(TotpSecret.last_used_step).where(TotpSecret.user_id == uuid.UUID(user_id))
        )
    assert after == before
    fixed_clock.advance(15 * 60 + 1)
    unlocked = _totp_login(client, info["email"], secret, fixed_clock, offset=1)
    assert unlocked.status_code == 200, unlocked.text
    _logout(client)
    fixed_clock.advance(20 * 60)
    client.get("/login")
    unknown = "nobody@example.test"
    for _ in range(3):
        bad = _post_json(client, "/auth/totp/login", {"email": unknown, "code": "000000"})
        assert bad.status_code == 401 and bad.json()["error"] == "login_failed"
    locked_unknown = _post_json(client, "/auth/totp/login", {"email": unknown, "code": "000000"})
    assert locked_unknown.status_code == 429
    assert locked_unknown.json()["error"] == "login_locked"
    assert sum(1 for action, _ in captured if action == "auth.lockout") == 2
    fixed_clock.advance(15 * 60 + 1)
    after_unlock = _post_json(client, "/auth/totp/login", {"email": unknown, "code": "000000"})
    assert after_unlock.status_code == 401
    client.close()
    app.state.engine.dispose()

    captured.clear()
    ip_settings = g2_settings.model_copy(
        update={"login_max_failures": 5, "ip_max_failures": 4}
    )
    app2, client2 = _client(ip_settings)
    fixed_clock.advance(20 * 60)
    client2.get("/login")
    for index in range(4):
        attempt = _post_json(
            client2, "/auth/totp/login",
            {"email": f"unknown-{index}@example.test", "code": "000000"},
        )
        assert attempt.status_code == 401, attempt.text
    assert sum(1 for action, _ in captured if action == "auth.lockout") == 1
    with Session(owner_engine) as session:
        before2 = session.scalar(
            select(TotpSecret.last_used_step).where(TotpSecret.user_id == uuid.UUID(user_id))
        )
    blocked = _totp_login(client2, info["email"], secret, fixed_clock, offset=1)
    assert blocked.status_code == 429 and blocked.json()["error"] == "login_locked"
    assert _failures(owner_engine, user_id=user_id) == 3
    with Session(owner_engine) as session:
        after2 = session.scalar(
            select(TotpSecret.last_used_step).where(TotpSecret.user_id == uuid.UUID(user_id))
        )
    assert after2 == before2
    fixed_clock.advance(15 * 60 + 1)
    allowed = _totp_login(client2, info["email"], secret, fixed_clock, offset=1)
    assert allowed.status_code == 200, allowed.text
    client2.close()
    app2.state.engine.dispose()


def test_lockout_attempt_clock_is_injectable(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """login_attempts.created_at comes from clock.now()."""
    app, client = _client(g2_settings)
    client.get("/login")
    _post_json(client, "/auth/totp/login", {"email": "clock@example.test", "code": "000000"})
    with Session(owner_engine) as session:
        created = session.scalar(select(LoginAttempt.created_at))
    assert created is not None
    assert created.replace(tzinfo=None) == fixed_clock.now.replace(tzinfo=None)
    client.close()
    app.state.engine.dispose()


def test_step_up_totp_failures_lock_then_unlock_and_no_verify(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Step-up TOTP failures record attempts/audit, lock at N, and 429 without verifying."""
    captured = _capture_audit(monkeypatch)
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _logout(client)
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    fixed_clock.advance(11 * 60)
    for _ in range(5):
        bad = _post_json(client, "/auth/step-up", {"method": "totp", "code": "000000"})
        assert bad.status_code == 400 and bad.json()["error"] == "totp_failed"
    assert _failures(owner_engine, user_id=info["user_id"]) == 5
    assert sum(1 for action, _ in captured if action == "auth.lockout") == 1
    with Session(owner_engine) as session:
        before = session.scalar(
            select(TotpSecret.last_used_step).where(
                TotpSecret.user_id == uuid.UUID(info["user_id"])
            )
        )
    step = int(fixed_clock.now.timestamp()) // 30 + 1
    locked = _post_json(
        client, "/auth/step-up", {"method": "totp", "code": totp.hotp(info["secret"], step)}
    )
    assert locked.status_code == 429 and locked.json()["error"] == "login_locked"
    with Session(owner_engine) as session:
        after = session.scalar(
            select(TotpSecret.last_used_step).where(
                TotpSecret.user_id == uuid.UUID(info["user_id"])
            )
        )
    assert after == before
    fixed_clock.advance(15 * 60 + 1)
    step2 = int(fixed_clock.now.timestamp()) // 30 + 1
    ok = _post_json(
        client, "/auth/step-up", {"method": "totp", "code": totp.hotp(info["secret"], step2)}
    )
    assert ok.status_code == 200 and ok.json()["ok"] is True
    assert "auth.step_up" in _tenant_actions(owner_engine, info["tenant_id"])
    client.close()
    app.state.engine.dispose()


def test_passkey_step_up_success_and_failure_lockout(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Passkey step-up success elevates and audits; failures record attempts and lock out."""
    captured = _capture_audit(monkeypatch)
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _fake_authentication(monkeypatch, 1)
    begin = _post_json(client, "/auth/step-up/passkey/begin")
    assert begin.status_code == 200
    complete = _post_json(
        client, "/auth/step-up/passkey/complete",
        {
            "challenge_id": begin.json()["challenge_id"],
            "credential": {"id": "cred-1", "rawId": "cred-1"},
        },
    )
    assert complete.status_code == 200 and complete.json()["ok"] is True
    assert "auth.step_up" in _tenant_actions(owner_engine, info["tenant_id"])

    def broken(**kwargs):
        raise ValueError("bad assertion")

    monkeypatch.setattr(passkey, "verify_authentication", broken)
    fixed_clock.advance(11 * 60)
    for _ in range(5):
        begin = _post_json(client, "/auth/step-up/passkey/begin")
        assert begin.status_code == 200, begin.text
        fail = _post_json(
            client, "/auth/step-up/passkey/complete",
            {
                "challenge_id": begin.json()["challenge_id"],
                "credential": {"id": "cred-1", "rawId": "cred-1"},
            },
        )
        assert fail.status_code == 400 and fail.json()["error"] == "passkey_failed"
    assert _failures(owner_engine, user_id=info["user_id"]) == 5
    assert sum(1 for action, _ in captured if action == "auth.lockout") == 1
    assert "auth.login_failed" in _tenant_actions(owner_engine, info["tenant_id"])
    locked = _post_json(client, "/auth/step-up/passkey/begin")
    assert locked.status_code == 429 and locked.json()["error"] == "login_locked"
    client.close()
    app.state.engine.dispose()


def test_recovery_step_up_revokes_other_sessions_and_audits(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """A recovery-code step-up revokes other sessions and audits step_up/recovery/sessions."""
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _logout(client)
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    user_id = uuid.UUID(info["user_id"])
    with Session(owner_engine) as session:
        active = list(
            session.scalars(
                select(AuthSession)
                .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
                .order_by(AuthSession.created_at)
            ).all()
        )
        assert len(active) == 2
        other_id = active[0].id
    wrong = _post_json(
        client, "/auth/step-up", {"method": "recovery", "code": "AAAAA-BBBBB"}
    )
    assert wrong.status_code == 400 and wrong.json()["error"] == "recovery_failed"
    assert _failures(owner_engine, user_id=info["user_id"]) == 1
    ok = _post_json(
        client, "/auth/step-up", {"method": "recovery", "code": info["recovery_codes"][0]}
    )
    assert ok.status_code == 200 and ok.json()["ok"] is True
    with Session(owner_engine) as session:
        assert session.get(AuthSession, other_id).revoked_at is not None
    actions = _tenant_actions(owner_engine, info["tenant_id"])
    for expected in (
        "auth.step_up", "auth.recovery_used", "auth.sessions_revoked", "auth.login_failed",
    ):
        assert expected in actions, expected
    client.close()
    app.state.engine.dispose()


def test_successful_factor_without_tenant_does_not_count_as_failure(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Suspended/disabled/missing tenant after a correct factor is not a login failure/lockout."""
    captured = _capture_audit(monkeypatch)
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    user_id = uuid.UUID(info["user_id"])
    tenant_id = uuid.UUID(info["tenant_id"])
    _logout(client)
    # Sole tenant suspended: the correct code fails generically with no failure count.
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "suspended"
        session.commit()
    denied = _totp_login(client, info["email"], info["secret"], fixed_clock, 1)
    assert denied.status_code == 400
    assert _failures(owner_engine, user_id=info["user_id"]) == 0
    assert not any(action == "auth.lockout" for action, _ in captured)
    # Membership disabled for the only tenant: again no failure count.
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "active"
        membership = session.scalar(
            select(Membership).where(
                Membership.user_id == user_id, Membership.tenant_id == tenant_id
            )
        )
        membership.status = "disabled"
        session.commit()
    denied2 = _totp_login(client, info["email"], info["secret"], fixed_clock, 1)
    assert denied2.status_code == 400
    assert _failures(owner_engine, user_id=info["user_id"]) == 0
    with Session(owner_engine) as session:
        membership = session.scalar(
            select(Membership).where(
                Membership.user_id == user_id, Membership.tenant_id == tenant_id
            )
        )
        membership.status = "active"
        second = create_tenant(
            session, slug="second-co", display_name="Second", legal_name="Second"
        )
        session.commit()
        create_membership(session, tenant_id=second.id, user_id=user_id, role="operator")
        session.commit()
    # Two active tenants and no tenant_slug: correct factor -> tenant_required, no failure count.
    ambiguous = _totp_login(client, info["email"], info["secret"], fixed_clock, 1)
    assert ambiguous.status_code == 400 and ambiguous.json()["error"] == "tenant_required"
    assert _failures(owner_engine, user_id=info["user_id"]) == 0
    assert not any(action == "auth.lockout" for action, _ in captured)
    client.close()
    app.state.engine.dispose()


def test_cookie_flags_path_root_prefix_and_invite_expiry_and_used(
    g2_settings, g2_client, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Set-Cookie flags/path, root_path cookie path, invite expiry and used-token rejection."""
    secure_settings = g2_settings.model_copy(update={"cookie_secure": True})
    app, client = _client(secure_settings, base_url="https://localhost:8000")
    info = _enrol(client, secure_settings, monkeypatch, fixed_clock)
    _logout(client)
    client.get("/login")
    fixed_clock.advance(30)
    step = int(fixed_clock.now.timestamp()) // 30 + 1
    login = _post_json(
        client, "/auth/totp/login",
        {"email": info["email"], "code": totp.hotp(info["secret"], step)},
    )
    assert login.status_code == 200, login.text
    cookies = login.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("larcombe_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("larcombe_csrf="))
    for header in (session_cookie, csrf_cookie):
        assert "HttpOnly" in header
        assert "SameSite=lax" in header
        assert "Secure" in header
        assert "Path=/" in header
    client.close()
    app.state.engine.dispose()
    prefix_settings = g2_settings.model_copy(update={"root_path": "/larcombe"})
    app2, client2 = _client(prefix_settings)
    page = client2.get("/login")
    assert page.status_code == 200
    csrf_header = next(
        c for c in page.headers.get_list("set-cookie") if c.startswith("larcombe_csrf=")
    )
    assert "Path=/larcombe" in csrf_header
    home = client2.get("/")
    assert home.status_code in (303, 307)
    assert home.headers["location"] == "/larcombe/login"
    client2.close()
    app2.state.engine.dispose()
    # Used invite token is rejected after enrolment.
    assert g2_client.get(f"/invite/{info['invite_token']}").status_code == 404
    g2_client.get("/login")
    used_begin = _post_json(
        g2_client, "/auth/passkey/register/begin", {"invite_token": info["invite_token"]}
    )
    assert used_begin.status_code == 400
    # Expired invite token is rejected.
    _result, fresh_token = _bootstrap(g2_settings, tenant="expiry-co", email="exp@example.test")
    fixed_clock.advance(25 * 3600)
    assert g2_client.get(f"/invite/{fresh_token}").status_code == 404
    g2_client.get("/login")
    expired_begin = _post_json(
        g2_client, "/auth/passkey/register/begin", {"invite_token": fresh_token}
    )
    assert expired_begin.status_code == 400


def test_audit_redaction_user_agent_malformed_body_and_next_url(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Invite tokens/emails/long tokens are never stored raw in audit paths, UA or attempts."""
    setup_app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _logout(client)
    crafted = "EvilBrowser person@example.test " + info["invite_token"] + " " * 300
    client.get("/login")
    fixed_clock.advance(30)
    step = int(fixed_clock.now.timestamp()) // 30 + 1
    ok = _post_json(
        client, "/auth/totp/login",
        {"email": info["email"], "code": totp.hotp(info["secret"], step)},
        headers={"User-Agent": crafted},
    )
    assert ok.status_code == 200, ok.text
    with Session(owner_engine) as session:
        attempts = session.execute(text("SELECT user_agent FROM login_attempts")).scalars().all()
        assert attempts
        for agent in attempts:
            assert agent is not None and len(agent) <= 256
            assert "person@example.test" not in agent
            assert info["invite_token"] not in agent
        bind_tenant(session, info["tenant_id"])
        audit_agents = session.execute(
            text("SELECT user_agent FROM audit_log WHERE tenant_id = :t"),
            {"t": info["tenant_id"]},
        ).scalars().all()
        assert audit_agents
        for agent in audit_agents:
            if agent is not None:
                assert "person@example.test" not in agent
                assert info["invite_token"] not in agent
                assert len(agent) <= 256
    client.get("/login")
    malformed = _post_json(client, "/auth/totp/login", {"email": 123, "code": None})
    assert malformed.status_code == 401 and malformed.json()["error"] == "login_failed"
    with Session(owner_engine) as session:
        row = session.execute(
            text("SELECT method, outcome, reason_code FROM login_attempts ORDER BY id DESC LIMIT 1")
        ).one()
        assert row.method == "totp" and row.outcome == "failure"
        assert row.reason_code == "malformed_body"
    malformed_passkey = _post_json(client, "/auth/passkey/login/begin", {"email": 7})
    assert malformed_passkey.status_code == 400
    with Session(owner_engine) as session:
        row = session.execute(
            text("SELECT method, reason_code FROM login_attempts ORDER BY id DESC LIMIT 1")
        ).one()
        assert row.method == "passkey" and row.reason_code == "malformed_body"
    for bad in ("//evil.example", "/\\evil.example", "https://evil.example/x"):
        page = client.get("/auth/step-up", params={"next": bad})
        assert page.status_code == 200
        assert "evil" not in page.text
    safe = client.get("/auth/step-up", params={"next": "/account/sessions"})
    assert safe.status_code == 200 and "/account/sessions" in safe.text
    captured: list[dict] = []
    monkeypatch.setattr(
        app_module, "_audit_engine",
        lambda engine, action, **kwargs: captured.append({"action": action, **kwargs}),
    )
    blocked_app, blocked = _client(g2_settings, peer=("203.0.113.9", 50000))
    denied = blocked.get(f"/invite/{info['invite_token']}")
    assert denied.status_code == 403
    ip_entries = [entry for entry in captured if entry["action"] == "auth.ip_denied"]
    assert ip_entries
    serialised = str(ip_entries)
    assert info["invite_token"] not in serialised
    assert "/invite/[redacted]" in serialised
    blocked.close()
    blocked_app.state.engine.dispose()
    client.close()
    setup_app.state.engine.dispose()


def test_passkey_registration_collision_keeps_challenge_consumed_and_audits(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """A colliding credential is rejected; the challenge stays consumed and is audited."""
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _fake_registration(monkeypatch, credential_id="cred-1")
    begin = _post_json(client, "/auth/passkey/register/begin", {"name": "Duplicate"})
    assert begin.status_code == 200, begin.text
    challenge_id = begin.json()["challenge_id"]
    complete = _post_json(
        client, "/auth/passkey/register/complete",
        {
            "challenge_id": challenge_id,
            "credential": {"id": "cred-1", "rawId": "cred-1"},
            "name": "Duplicate",
        },
    )
    assert complete.status_code == 400 and complete.json()["error"] == "passkey_failed"
    with Session(owner_engine) as session:
        challenge = session.get(AuthChallenge, uuid.UUID(challenge_id))
        assert challenge is not None and challenge.consumed_at is not None
    assert "auth.passkey_register_failed" in _tenant_actions(owner_engine, info["tenant_id"])
    client.close()
    app.state.engine.dispose()


def test_factor_change_revokes_other_sessions(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """TOTP re-setup/confirm and passkey registration revoke the user's other sessions."""
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    _logout(client)
    for _ in range(2):
        assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    user_id = uuid.UUID(info["user_id"])
    new_setup = _post_json(client, "/auth/totp/setup")
    assert new_setup.status_code == 200, new_setup.text
    new_secret = new_setup.json()["secret"]
    step = int(fixed_clock.now.timestamp()) // 30
    confirm = _post_json(client, "/auth/totp/confirm", {"code": totp.hotp(new_secret, step)})
    assert confirm.status_code == 200, confirm.text
    with Session(owner_engine) as session:
        active = list(
            session.scalars(
                select(AuthSession).where(
                    AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                )
            ).all()
        )
        assert len(active) == 1
    fixed_clock.advance(30)
    assert _totp_login(client, info["email"], new_secret, fixed_clock, 1).status_code == 200
    _fake_registration(monkeypatch, credential_id="cred-2")
    begin = _post_json(client, "/auth/passkey/register/begin", {"name": "Second"})
    assert begin.status_code == 200, begin.text
    complete = _post_json(
        client, "/auth/passkey/register/complete",
        {
            "challenge_id": begin.json()["challenge_id"],
            "credential": {"id": "cred-2", "rawId": "cred-2"},
            "name": "Second",
        },
    )
    assert complete.status_code == 200, complete.text
    with Session(owner_engine) as session:
        active = list(
            session.scalars(
                select(AuthSession).where(
                    AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                )
            ).all()
        )
        assert len(active) == 1
    actions = _tenant_actions(owner_engine, info["tenant_id"])
    assert actions.count("auth.passkey_registered") >= 2
    assert "auth.sessions_revoked" in actions
    client.close()
    app.state.engine.dispose()


def test_real_templates_smoke(g2_settings, fixed_clock, monkeypatch) -> None:
    """The real web templates render login/invite/step-up/sessions with the backend context."""
    web_dir = REPO_ROOT / "web"
    if not (web_dir / "templates" / "base.html").is_file():
        pytest.skip("frontend web templates are not present in this checkout")
    settings = g2_settings.model_copy(update={"web_dir": web_dir})
    app, client = _client(settings)
    login = client.get("/login")
    assert login.status_code == 200
    assert "csrf-token" in login.text and "auth.js" in login.text
    info = _enrol(client, settings, monkeypatch, fixed_clock)
    _logout(client)
    assert client.get(f"/invite/{info['invite_token']}").status_code == 404
    _result, fresh_token = _bootstrap(settings, tenant="real-tpl", email="tpl@example.test")
    page = client.get(f"/invite/{fresh_token}")
    assert page.status_code == 200
    assert "tpl@example.test" not in page.text and "t***@example.test" in page.text
    assert client.get("/auth/step-up").status_code == 303
    logged_in = _totp_login(client, info["email"], info["secret"], fixed_clock, 1)
    assert logged_in.status_code == 200
    sessions = client.get("/account/sessions")
    assert sessions.status_code == 200 and "larcombe_session" not in sessions.text
    assert client.get("/auth/step-up").status_code == 200
    client.close()
    app.state.engine.dispose()


def _assert_session_cookie_cleared(response, client: TestClient) -> None:
    headers = [
        header
        for header in response.headers.get_list("set-cookie")
        if header.startswith("larcombe_session=")
    ]
    assert headers, response.headers.get_list("set-cookie")
    header = headers[0]
    lowered = header.lower()
    assert "max-age=0" in lowered or "expires=" in lowered
    assert "path=/" in lowered
    assert "samesite=lax" in lowered
    assert "httponly" in lowered
    assert client.cookies.get("larcombe_session") is None


def _invalid_context_audits(owner_engine, tenant_id) -> list:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.execute(
                text(
                    "SELECT after_json, actor_type FROM audit_log "
                    "WHERE tenant_id = :t AND action = 'auth.session_revoked' ORDER BY id"
                ),
                {"t": tenant_id},
            ).all()
        )


def test_invalid_context_revocation_audited_and_stale_session_cookie_cleared(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Disabled membership/tenant and expired/revoked sessions clear the cookie and audit it."""
    app, client = _client(g2_settings)
    info = _enrol(client, g2_settings, monkeypatch, fixed_clock)
    user_id = uuid.UUID(info["user_id"])
    tenant_id = uuid.UUID(info["tenant_id"])
    _logout(client)
    # Disabled membership: rejection clears the cookie and writes a tenant audit row.
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    with Session(owner_engine) as session:
        membership = session.scalar(
            select(Membership).where(
                Membership.user_id == user_id, Membership.tenant_id == tenant_id
            )
        )
        membership.status = "disabled"
        session.commit()
    denied = client.get("/account/sessions")
    assert denied.status_code == 303 and denied.headers["location"] == "/login"
    _assert_session_cookie_cleared(denied, client)
    audits = _invalid_context_audits(owner_engine, info["tenant_id"])
    assert len(audits) == 1
    assert audits[0].actor_type == "system"
    assert audits[0].after_json["reason_code"] == "invalid_context"
    assert audits[0].after_json["session_id"]
    assert info["email"] not in str(audits[0].after_json)
    with Session(owner_engine) as session:
        revoked = session.scalar(
            select(AuthSession).where(
                AuthSession.user_id == user_id,
                AuthSession.revoked_reason == "invalid_context",
            )
        )
        assert revoked is not None and revoked.revoked_at is not None
        membership = session.scalar(
            select(Membership).where(
                Membership.user_id == user_id, Membership.tenant_id == tenant_id
            )
        )
        membership.status = "active"
        session.commit()
    # Suspended tenant: same rejection, cookie clearing and a second audit row.
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "suspended"
        session.commit()
    denied_tenant = client.get("/account/sessions")
    assert denied_tenant.status_code == 303 and denied_tenant.headers["location"] == "/login"
    _assert_session_cookie_cleared(denied_tenant, client)
    audits = _invalid_context_audits(owner_engine, info["tenant_id"])
    assert len(audits) == 2
    assert all(row.after_json["reason_code"] == "invalid_context" for row in audits)
    assert info["email"] not in str([row.after_json for row in audits])
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "active"
        session.commit()
    # Expired (idle) session: cookie is cleared, no new session_revoked audit needed.
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    fixed_clock.advance(31 * 60)
    expired = client.get("/account/sessions")
    assert expired.status_code == 303 and expired.headers["location"] == "/login"
    _assert_session_cookie_cleared(expired, client)
    # Revoked session row: rejection clears the stale cookie too.
    assert _totp_login(client, info["email"], info["secret"], fixed_clock, 1).status_code == 200
    with Session(owner_engine) as session:
        active_sessions = list(
            session.scalars(
                select(AuthSession).where(
                    AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                )
            ).all()
        )
        assert active_sessions
        for row in active_sessions:
            row.revoked_at = fixed_clock.now
            row.revoked_reason = "test_revoked"
        session.commit()
    revoked_response = client.get("/account/sessions")
    assert revoked_response.status_code == 303
    assert revoked_response.headers["location"] == "/login"
    _assert_session_cookie_cleared(revoked_response, client)
    client.close()
    app.state.engine.dispose()
