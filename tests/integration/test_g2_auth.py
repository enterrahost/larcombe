"""G2 integration checks: migration 0002, bootstrap, enrolment, logins, sessions,
step-up, CSRF/origin, security headers and IP allowlists."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session

import larcombe_core.app as app_module
from larcombe_core.app import create_app
from larcombe_core.auth import passkey, totp
from larcombe_core.auth.bootstrap import bootstrap
from larcombe_core.auth.security import hash_session_token
from larcombe_core.db.models import Membership, Tenant
from larcombe_core.db.models_auth import (
    AuthChallenge,
    AuthSession,
    Invite,
    PasskeyCredential,
    RecoveryCode,
    TotpSecret,
)
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.services.identity import create_membership, create_tenant

pytestmark = pytest.mark.gate_g2

G2_TABLES = {
    "sessions",
    "passkey_credentials",
    "totp_secrets",
    "recovery_codes",
    "invites",
    "login_attempts",
    "auth_challenges",
}


def _csrf(client: TestClient) -> str:
    value = client.cookies.get("larcombe_csrf")
    assert value, "GET /login should set the csrf cookie"
    return value


def _post_json(client: TestClient, url: str, payload: dict | None = None, **kwargs):
    headers = {"X-CSRF-Token": _csrf(client)}
    headers.update(kwargs.pop("headers", {}))
    return client.post(url, json=payload if payload is not None else {}, headers=headers, **kwargs)


def _form_post(client: TestClient, url: str, **kwargs):
    return client.post(url, data={"csrf_token": _csrf(client)}, **kwargs)


def _bootstrap(settings, *, tenant="acme", email="owner@acme.example", role="owner"):
    result = bootstrap(tenant_slug=tenant, email=email, role=role, settings=settings)
    token = result["invite_url"].rsplit("/invite/", 1)[1]
    return result, token


def _fake_registration(monkeypatch, *, credential_id="cred-1", sign_count=0):
    def fake(**kwargs):
        assert kwargs["expected_origin"] == "http://localhost:8000"
        assert kwargs["expected_rp_id"] == "localhost"
        return passkey.RegisteredCredential(
            credential_id=credential_id,
            public_key=b"public-key-bytes",
            sign_count=sign_count,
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


def _enrol(client, settings, monkeypatch, clock, *, tenant="acme", email="owner@acme.example"):
    """Bootstrap and complete the invite -> passkey -> TOTP enrolment flow."""
    result, invite_token = _bootstrap(settings, tenant=tenant, email=email)
    _fake_registration(monkeypatch)
    assert client.get("/login").status_code == 200
    begin = _post_json(
        client,
        "/auth/passkey/register/begin",
        {"invite_token": invite_token, "name": "Laptop"},
    )
    assert begin.status_code == 200, begin.text
    complete = _post_json(
        client,
        "/auth/passkey/register/complete",
        {
            "invite_token": invite_token,
            "challenge_id": begin.json()["challenge_id"],
            "credential": {"id": "cred-1", "rawId": "cred-1"},
            "name": "Laptop",
        },
    )
    assert complete.status_code == 200, complete.text
    assert complete.json()["next"] == "totp"
    page = client.get("/auth/totp/setup")
    assert page.status_code == 200, page.text
    assert "|None|" in page.text
    setup = _post_json(client, "/auth/totp/setup")
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    step = int(clock.now.timestamp()) // 30
    confirm = _post_json(
        client, "/auth/totp/confirm", {"code": totp.hotp(secret, step)}
    )
    assert confirm.status_code == 200, confirm.text
    codes = confirm.json()["recovery_codes"]
    assert len(codes) == 10
    return {
        "result": result,
        "invite_token": invite_token,
        "email": email,
        "tenant_id": result["tenant_id"],
        "user_id": result["user_id"],
        "secret": secret,
        "recovery_codes": codes,
    }


def _logout(client: TestClient) -> None:
    response = _form_post(client, "/auth/logout")
    assert response.status_code == 303
    assert client.cookies.get("larcombe_session") is None


def _totp_login(client: TestClient, email: str, secret: str, clock, offset: int = 1):
    client.get("/login")
    clock.advance(30)
    step = int(clock.now.timestamp()) // 30 + offset
    return _post_json(
        client, "/auth/totp/login", {"email": email, "code": totp.hotp(secret, step)}
    )


def _tenant_audit_rows(owner_engine, tenant_id: str):
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return session.execute(
            text(
                "SELECT action, before_json, after_json FROM audit_log "
                "WHERE tenant_id = :t ORDER BY id"
            ),
            {"t": tenant_id},
        ).all()


@pytest.fixture(autouse=True)
def _clean_g2_tables(owner_engine):
    """Start every G2 flow test from an empty identity/auth state."""
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                "RESTART IDENTITY CASCADE"
            )
        )


# --------------------------------------------------------------------- migration
def test_g2_migration_tables_columns_grants_and_triggers(owner_engine) -> None:
    """Migration 0002 creates the auth tables, guard triggers and least-privilege grants."""
    inspector = inspect(owner_engine)
    tables = set(inspector.get_table_names())
    assert G2_TABLES <= tables
    required = {
        "sessions": {
            "id", "tenant_id", "user_id", "membership_id", "token_hash", "created_at",
            "last_seen_at", "idle_expires_at", "absolute_expires_at", "elevated_until",
            "revoked_at", "revoked_reason", "enrolment_pending", "invite_id", "ip",
            "user_agent",
        },
        "passkey_credentials": {
            "id", "user_id", "credential_id", "public_key", "sign_count", "transports",
            "name", "aaguid", "backup_eligible", "backup_state", "created_at", "last_used_at",
        },
        "totp_secrets": {
            "id", "user_id", "secret_enc", "key_id", "key_version", "confirmed_at",
            "last_used_step", "created_at", "updated_at",
        },
        "recovery_codes": {"id", "user_id", "code_hash", "used_at", "created_at"},
        "invites": {
            "id", "tenant_id", "email_hash", "token_hash", "role", "created_by",
            "expires_at", "used_at", "revoked_at", "created_at",
        },
        "login_attempts": {
            "id", "tenant_id", "user_id", "email_hash", "ip", "user_agent", "method",
            "outcome", "reason_code", "created_at",
        },
        "auth_challenges": {
            "id", "user_id", "invite_id", "purpose", "challenge", "expires_at",
            "consumed_at", "created_at",
        },
    }
    for table, columns in required.items():
        present = {c["name"] for c in inspector.get_columns(table)}
        assert columns <= present, f"{table} missing {columns - present}"
    with owner_engine.connect() as conn:
        def privilege(table: str, action: str) -> bool:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege('larcombe_app', :tbl, :action)"),
                    {"tbl": f"public.{table}", "action": action},
                ).scalar()
            )

        for table in (
            "sessions", "passkey_credentials", "totp_secrets", "recovery_codes",
            "auth_challenges",
        ):
            assert privilege(table, "SELECT")
            assert privilege(table, "INSERT")
            assert privilege(table, "UPDATE")
            assert not privilege(table, "DELETE"), table
        assert privilege("invites", "SELECT") and privilege("invites", "UPDATE")
        assert not privilege("invites", "INSERT") and not privilege("invites", "DELETE")
        assert privilege("login_attempts", "SELECT") and privilege("login_attempts", "INSERT")
        assert not privilege("login_attempts", "UPDATE")
        assert not privilege("login_attempts", "DELETE")
        triggers = {
            (table, name)
            for table, name in conn.execute(
                text(
                    "SELECT event_object_table, trigger_name FROM information_schema.triggers "
                    "WHERE trigger_schema = 'public'"
                )
            ).all()
        }
    assert ("login_attempts", "forbid_mutation") in triggers
    for table in (
        "sessions", "passkey_credentials", "totp_secrets", "recovery_codes",
        "invites", "auth_challenges",
    ):
        assert (table, f"guard_{table}") in triggers, table


# --------------------------------------------------------------------- bootstrap
def test_bootstrap_creates_invite_hashes_token_and_audits(
    g2_settings, test_db_url, app_db_url, owner_engine, fixed_clock
) -> None:
    """Bootstrap stores only the invite hash, audits creation and refuses the runtime role."""
    result, token = _bootstrap(g2_settings)
    assert result["invite_url"] == f"http://localhost:8000/invite/{token}"
    with Session(owner_engine) as session:
        invite = session.scalar(
            select(Invite).where(
                Invite.token_hash
                == hash_session_token(g2_settings.session_secret.get_secret_value().encode(), token)
            )
        )
        assert invite is not None
        assert invite.token_hash != token
        assert invite.used_at is None and invite.revoked_at is None
        assert invite.expires_at > fixed_clock.now
    actions = [row.action for row in _tenant_audit_rows(owner_engine, result["tenant_id"])]
    assert "tenant.created" in actions
    assert "invite.created" in actions
    # Missing admin URL and the runtime role are both refused.

    no_admin = g2_settings.model_copy(update={"admin_database_url": None})
    with pytest.raises(ValueError, match="LARCOMBE_ADMIN_DATABASE_URL"):
        bootstrap(tenant_slug="acme", email="owner@acme.example", settings=no_admin)
    runtime_admin = g2_settings.model_copy(update={"admin_database_url": app_db_url})
    with pytest.raises(RuntimeError):
        bootstrap(tenant_slug="acme", email="owner@acme.example", settings=runtime_admin)


def test_rebootstrap_revokes_previous_invite_and_makes_new_one_valid(
    g2_settings, g2_client, fixed_clock
) -> None:
    """A second bootstrap revokes the old active invite; only the new token works."""
    _first, first_token = _bootstrap(g2_settings)
    assert g2_client.get(f"/invite/{first_token}").status_code == 200
    _second, second_token = _bootstrap(g2_settings)
    assert g2_client.get(f"/invite/{first_token}").status_code == 404
    assert g2_client.get(f"/invite/{second_token}").status_code == 200


# ------------------------------------------------------------ enrolment and logins
def test_invite_enrolment_pending_restriction_and_all_login_factors(
    g2_client, g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Full invite enrolment, recovery codes once, and passkey/TOTP/recovery logins."""
    result, invite_token = _bootstrap(g2_settings)
    _fake_registration(monkeypatch)
    assert g2_client.get("/login").status_code == 200
    invite_page = g2_client.get(f"/invite/{invite_token}")
    assert invite_page.status_code == 200
    assert "o***@acme.example" in invite_page.text
    begin = _post_json(
        g2_client,
        "/auth/passkey/register/begin",
        {"invite_token": invite_token, "name": "Laptop"},
    )
    assert begin.status_code == 200
    assert begin.json()["publicKey"]["rp"]["id"] == "localhost"
    challenge_id = begin.json()["challenge_id"]
    with Session(owner_engine) as session:
        challenge = session.get(AuthChallenge, uuid.UUID(challenge_id))
        assert challenge is not None and challenge.purpose == "passkey_register"
        assert challenge.consumed_at is None
    complete = _post_json(
        g2_client,
        "/auth/passkey/register/complete",
        {
            "invite_token": invite_token,
            "challenge_id": challenge_id,
            "credential": {"id": "cred-1", "rawId": "cred-1"},
            "name": "Laptop",
        },
    )
    assert complete.status_code == 200, complete.text
    assert complete.json() == {"ok": True, "next": "totp"}
    # Challenge is single use.
    replay = _post_json(
        g2_client,
        "/auth/passkey/register/complete",
        {
            "invite_token": invite_token,
            "challenge_id": challenge_id,
            "credential": {"id": "cred-1", "rawId": "cred-1"},
            "name": "Laptop",
        },
    )
    assert replay.status_code == 400
    # Pending session: enrolment pages allowed, portal denied.
    assert g2_client.get("/account/sessions").status_code == 403
    home = g2_client.get("/")
    assert home.status_code == 303
    assert home.headers["location"] == "/auth/totp/setup"
    with Session(owner_engine) as session:
        sess = session.scalar(select(AuthSession).where(AuthSession.revoked_at.is_(None)))
        assert sess is not None and sess.enrolment_pending is True
        assert sess.invite_id == uuid.UUID(result["invite_id"])
        invite = session.get(Invite, uuid.UUID(result["invite_id"]))
        assert invite is not None and invite.used_at is None
    setup_page = g2_client.get("/auth/totp/setup")
    assert setup_page.status_code == 200
    assert "|None|" in setup_page.text
    with Session(owner_engine) as session:
        assert session.scalar(select(TotpSecret.id)) is None
    setup_post = _post_json(g2_client, "/auth/totp/setup")
    assert setup_post.status_code == 200, setup_post.text
    secret = setup_post.json()["secret"]
    with Session(owner_engine) as session:
        stored_before = session.scalar(select(TotpSecret.secret_enc))
    read_only_one = g2_client.get("/auth/totp/setup")
    read_only_two = g2_client.get("/auth/totp/setup")
    assert secret in read_only_one.text and secret in read_only_two.text
    with Session(owner_engine) as session:
        assert session.scalar(select(TotpSecret.secret_enc)) == stored_before
    qr = g2_client.get("/auth/totp/qr.svg")
    assert qr.status_code == 200
    assert qr.headers["content-type"].startswith("image/svg+xml")
    assert qr.headers["cache-control"] == "no-store"
    assert qr.headers["x-content-type-options"] == "nosniff"
    assert b"<svg" in qr.content
    step = int(fixed_clock.now.timestamp()) // 30
    confirm = _post_json(g2_client, "/auth/totp/confirm", {"code": totp.hotp(secret, step)})
    assert confirm.status_code == 200
    codes = confirm.json()["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    with Session(owner_engine) as session:
        sess = session.scalar(
            select(AuthSession).where(AuthSession.user_id == uuid.UUID(result["user_id"]))
        )
        assert sess.enrolment_pending is False
        invite = session.get(Invite, uuid.UUID(result["invite_id"]))
        assert invite.used_at is not None
        totp_row = session.scalar(
            select(TotpSecret).where(TotpSecret.user_id == uuid.UUID(result["user_id"]))
        )
        assert totp_row.confirmed_at is not None and totp_row.last_used_step == step
        assert session.scalar(
            select(text("count(*)")).select_from(RecoveryCode).where(
                RecoveryCode.user_id == uuid.UUID(result["user_id"]),
                RecoveryCode.used_at.is_(None),
            )
        ) == 10
    assert g2_client.get("/account/sessions").status_code == 200
    # Reloading does not show recovery codes again.
    again = g2_client.get("/auth/recovery-codes")
    assert again.status_code == 200
    assert "None" in again.text
    # Logout, then each login factor.
    _logout(g2_client)
    totp_ok = _totp_login(g2_client, "owner@acme.example", secret, fixed_clock, offset=1)
    assert totp_ok.status_code == 200 and totp_ok.json()["ok"] is True
    _logout(g2_client)
    # TOTP replay is rejected.
    replay_code = totp.hotp(secret, int(fixed_clock.now.timestamp()) // 30 + 1)
    g2_client.get("/login")
    replayed = _post_json(
        g2_client,
        "/auth/totp/login",
        {"email": "owner@acme.example", "code": replay_code},
    )
    assert replayed.status_code == 401 and replayed.json()["error"] == "login_failed"
    # Passkey login (counter advances) and count regression rejection.
    _fake_authentication(monkeypatch, 1)
    g2_client.get("/login")
    passkey_begin = _post_json(
        g2_client, "/auth/passkey/login/begin", {"email": "owner@acme.example"}
    )
    assert passkey_begin.status_code == 200
    passkey_ok = _post_json(
        g2_client,
        "/auth/passkey/login/complete",
        {
            "challenge_id": passkey_begin.json()["challenge_id"],
            "credential": {"id": "cred-1", "rawId": "cred-1"},
        },
    )
    assert passkey_ok.status_code == 200 and passkey_ok.json()["ok"] is True
    with Session(owner_engine) as session:
        credential = session.scalar(select(PasskeyCredential))
        assert credential is not None and credential.sign_count == 1
    _logout(g2_client)
    _fake_authentication(monkeypatch, 0)
    g2_client.get("/login")
    begin_two = _post_json(
        g2_client, "/auth/passkey/login/begin", {"email": "owner@acme.example"}
    )
    regressed = _post_json(
        g2_client,
        "/auth/passkey/login/complete",
        {
            "challenge_id": begin_two.json()["challenge_id"],
            "credential": {"id": "cred-1", "rawId": "cred-1"},
        },
    )
    assert regressed.status_code == 401 and regressed.json()["error"] == "login_failed"
    # Recovery code login works once and a reuse fails.
    g2_client.get("/login")
    recovery_ok = _post_json(
        g2_client,
        "/auth/recovery/login",
        {"email": "owner@acme.example", "code": codes[0]},
    )
    assert recovery_ok.status_code == 200
    _logout(g2_client)
    g2_client.get("/login")
    recovery_reused = _post_json(
        g2_client,
        "/auth/recovery/login",
        {"email": "owner@acme.example", "code": codes[0]},
    )
    assert recovery_reused.status_code == 401
    # Tenant audit rows for success events; no raw email/code/secret/token in audit.
    rows = _tenant_audit_rows(owner_engine, result["tenant_id"])
    actions = {row.action for row in rows}
    for expected in (
        "tenant.created",
        "invite.created",
        "auth.passkey_registered",
        "invite.passkey_registered",
        "auth.totp_confirmed",
        "invite.redeemed",
        "auth.enrolment_completed",
        "auth.login_succeeded",
        "auth.logout",
        "auth.recovery_used",
    ):
        assert expected in actions, expected
    for row in rows:
        blob = str(row.before_json) + str(row.after_json)
        assert "owner@acme.example" not in blob
        assert secret not in blob
        assert codes[0] not in blob
        assert invite_token not in blob
    with Session(owner_engine) as session:
        attempts = session.execute(
            text("SELECT method, outcome, email_hash FROM login_attempts")
        ).all()
        assert {row.method for row in attempts} >= {"passkey", "totp", "recovery"}
        assert "success" in {row.outcome for row in attempts}
        assert "failure" in {row.outcome for row in attempts}
        assert all("owner@" not in (row.email_hash or "") for row in attempts)
    # A user who already has factors cannot be issued another invite.
    with pytest.raises(RuntimeError, match="already has a confirmed passkey or TOTP"):
        _bootstrap(g2_settings)


# --------------------------------------------------------- sessions and step-up
def test_sessions_step_up_revocation_and_expiry(
    g2_client, g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Revoke-other requires step-up; step-up expires; revoke-all clears the cookie."""
    info = _enrol(g2_client, g2_settings, monkeypatch, fixed_clock)
    user_id = uuid.UUID(info["user_id"])
    secret = info["secret"]
    _logout(g2_client)
    # Three active sessions: last one is current.
    for _ in range(3):
        response = _totp_login(g2_client, "owner@acme.example", secret, fixed_clock, 1)
        assert response.status_code == 200, response.text
    with Session(owner_engine) as session:
        sessions = list(
            session.scalars(
                select(AuthSession)
                .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
                .order_by(AuthSession.created_at)
            ).all()
        )
        assert len(sessions) == 3
        other_id, current_id = str(sessions[0].id), str(sessions[-1].id)
    page = g2_client.get("/account/sessions")
    assert page.status_code == 200
    assert current_id in page.text
    revoke = _form_post(g2_client, f"/auth/sessions/{other_id}/revoke")
    assert revoke.status_code == 303
    with Session(owner_engine) as session:
        assert session.get(AuthSession, uuid.UUID(other_id)).revoked_at is not None
    # Advance past the step-up window (10 min) but not idle (30 min).
    fixed_clock.advance(11 * 60)
    with Session(owner_engine) as session:
        active = list(
            session.scalars(
                select(AuthSession)
                .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
                .order_by(AuthSession.created_at)
            ).all()
        )
        assert len(active) == 2
        target_id = str(active[0].id)
    expired = _form_post(g2_client, f"/auth/sessions/{target_id}/revoke")
    assert expired.status_code == 403
    assert "STEPUP" in expired.text
    step = int(fixed_clock.now.timestamp()) // 30 + 1
    step_up = _post_json(
        g2_client,
        "/auth/step-up",
        {"method": "totp", "code": totp.hotp(secret, step)},
    )
    assert step_up.status_code == 200 and step_up.json()["ok"] is True
    revoke_after = _form_post(g2_client, f"/auth/sessions/{target_id}/revoke")
    assert revoke_after.status_code == 303
    # Revoke-all requires step-up (still elevated) and revokes every session.
    revoke_all = _form_post(g2_client, "/auth/sessions/revoke-all")
    assert revoke_all.status_code == 303
    assert g2_client.cookies.get("larcombe_session") is None
    with Session(owner_engine) as session:
        remaining = session.scalar(
            select(text("count(*)")).select_from(AuthSession).where(
                AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
            )
        )
        assert remaining == 0
    rows = _tenant_audit_rows(owner_engine, info["tenant_id"])
    actions = [row.action for row in rows]
    assert "auth.step_up" in actions
    assert "auth.session_revoked" in actions
    assert "auth.sessions_revoked" in actions
    # Idle expiry: after 31 minutes the session is rejected and the cookie is not re-issued.
    fresh = _totp_login(g2_client, "owner@acme.example", secret, fixed_clock, offset=1)
    assert fresh.status_code == 200
    assert g2_client.get("/account/sessions").status_code == 200
    fixed_clock.advance(31 * 60)
    stale = g2_client.get("/account/sessions")
    assert stale.status_code == 303
    assert stale.headers["location"] == "/login"


def test_session_absolute_expiry_even_when_idle_slides(
    g2_client, g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """Sliding idle never extends the 12-hour absolute cap."""
    info = _enrol(g2_client, g2_settings, monkeypatch, fixed_clock)
    _logout(g2_client)
    assert (
        _totp_login(
            g2_client, "owner@acme.example", info["secret"], fixed_clock, offset=1
        ).status_code
        == 200
    )
    assert g2_client.get("/account/sessions").status_code == 200
    rejected = False
    for _ in range(36):
        fixed_clock.advance(20 * 60)
        response = g2_client.get("/account/sessions")
        if response.status_code == 303:
            rejected = True
            assert response.headers["location"] == "/login"
            break
        assert response.status_code == 200
    assert rejected


def test_disabled_membership_and_suspended_tenant_deny_and_revoke_session(
    g2_client, g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """A disabled membership or suspended tenant invalidates the session."""
    info = _enrol(g2_client, g2_settings, monkeypatch, fixed_clock)
    tenant_id = uuid.UUID(info["tenant_id"])
    user_id = uuid.UUID(info["user_id"])
    _logout(g2_client)
    assert (
        _totp_login(g2_client, "owner@acme.example", info["secret"], fixed_clock, 1).status_code
        == 200
    )
    with Session(owner_engine) as session:
        membership = session.scalar(
            select(Membership).where(
                Membership.user_id == user_id, Membership.tenant_id == tenant_id
            )
        )
        membership.status = "disabled"
        session.commit()
        membership_id = membership.id
    denied = g2_client.get("/account/sessions")
    assert denied.status_code == 303
    assert denied.headers["location"] == "/login"
    with Session(owner_engine) as session:
        revoked = list(
            session.scalars(
                select(AuthSession).where(
                    AuthSession.user_id == user_id, AuthSession.revoked_at.is_not(None)
                )
            ).all()
        )
        assert revoked and revoked[-1].revoked_reason == "invalid_context"
        session.get(Membership, membership_id).status = "active"
        session.commit()
    # Suspended tenant is denied too.
    assert (
        _totp_login(g2_client, "owner@acme.example", info["secret"], fixed_clock, 1).status_code
        == 200
    )
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "suspended"
        session.commit()
    denied_tenant = g2_client.get("/account/sessions")
    assert denied_tenant.status_code == 303
    with Session(owner_engine) as session:
        session.get(Tenant, tenant_id).status = "active"
        session.commit()


def test_multi_tenant_user_requires_slug_and_session_is_bound_to_chosen_tenant(
    g2_client, g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    """A second membership yields tenant_required without a slug and a tenant-bound session."""
    info = _enrol(g2_client, g2_settings, monkeypatch, fixed_clock)
    user_id = uuid.UUID(info["user_id"])
    _logout(g2_client)
    with Session(owner_engine) as session:
        second = create_tenant(
            session, slug="second-co", display_name="Second Co", legal_name="Second Co"
        )
        session.commit()
        second_id = second.id
        create_membership(session, tenant_id=second_id, user_id=user_id, role="operator")
        session.commit()
    g2_client.get("/login")
    step = int(fixed_clock.now.timestamp()) // 30 + 1
    ambiguous = _post_json(
        g2_client,
        "/auth/totp/login",
        {"email": "owner@acme.example", "code": totp.hotp(info["secret"], step)},
    )
    assert ambiguous.status_code == 400 and ambiguous.json()["error"] == "tenant_required"
    g2_client.get("/login")
    fixed_clock.advance(30)
    step2 = int(fixed_clock.now.timestamp()) // 30 + 1
    chosen = _post_json(
        g2_client,
        "/auth/totp/login",
        {
            "email": "owner@acme.example",
            "code": totp.hotp(info["secret"], step2),
            "tenant_slug": "second-co",
        },
    )
    assert chosen.status_code == 200
    raw_cookie = g2_client.cookies.get("larcombe_session")
    assert raw_cookie
    with Session(owner_engine) as session:
        sess = session.scalar(
            select(AuthSession).where(
                AuthSession.token_hash
                == hash_session_token(
                    g2_settings.session_secret.get_secret_value().encode(), raw_cookie
                )
            )
        )
        assert sess is not None and sess.tenant_id == second_id
    page = g2_client.get("/account/sessions")
    assert page.status_code == 200
    assert info["tenant_id"] not in page.text.replace("second", "")


# ------------------------------------------------------- CSRF, headers, IP, roles
def test_security_headers_csrf_origin_and_custom_css(
    g2_client, g2_settings, monkeypatch, tmp_path
) -> None:
    """Headers are on every response; CSRF/origin rejections audit; custom.css is validated."""
    captured: list[str] = []
    original = app_module._audit_engine

    def capture(engine, action, **kwargs):
        captured.append(action)
        return original(engine, action, **kwargs)

    monkeypatch.setattr(app_module, "_audit_engine", capture)
    login = g2_client.get("/login")
    assert login.status_code == 200
    for path in ("/login", "/healthz", "/static/css/style.css"):
        response = g2_client.get(path)
        assert response.status_code == 200, path
        assert response.headers["content-security-policy"].startswith("default-src 'self'")
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "same-origin"
        assert response.headers["x-frame-options"] == "DENY"
        assert "camera=()" in response.headers["permissions-policy"]
    assert g2_client.get("/login").headers["cache-control"] == "no-store"
    assert g2_client.get("/healthz").json() == {"status": "ok"}
    # Missing/wrong CSRF, bad Origin and cross-site Fetch-Metadata are rejected.
    payload = {"email": "nobody@example.test", "code": "123456"}
    no_csrf = g2_client.post("/auth/totp/login", json=payload)
    assert no_csrf.status_code == 403 and no_csrf.json()["error"] == "csrf_failed"
    assert "auth.csrf_failed" in captured
    wrong = g2_client.post(
        "/auth/totp/login", json=payload, headers={"X-CSRF-Token": "wrong"}
    )
    assert wrong.status_code == 403 and wrong.json()["error"] == "csrf_failed"
    bad_origin = _post_json(
        g2_client,
        "/auth/totp/login",
        payload,
        headers={"Origin": "http://evil.example"},
    )
    assert bad_origin.status_code == 403 and bad_origin.json()["error"] == "bad_origin"
    cross_site = _post_json(
        g2_client,
        "/auth/totp/login",
        payload,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 403
    assert captured.count("auth.origin_rejected") >= 2
    good = _post_json(
        g2_client,
        "/auth/totp/login",
        payload,
        headers={"Origin": "http://localhost:8000", "Sec-Fetch-Site": "same-origin"},
    )
    assert good.status_code == 401 and good.json()["error"] == "login_failed"
    # custom.css is absent by default.
    assert g2_client.get("/theme/custom.css").status_code == 404
    # A valid custom.css is served and advertised; an invalid one is ignored.
    valid = tmp_path / "custom.css"
    valid.write_text(":root{--lc-accent:#123456}", encoding="utf-8")
    valid_settings = g2_settings.model_copy(update={"custom_css_path": valid})
    app = create_app(valid_settings)
    client = TestClient(app, base_url="http://localhost:8000", client=("127.0.0.1", 50000))
    page = client.get("/login")
    assert page.status_code == 200 and "/theme/custom.css" in page.text
    css = client.get("/theme/custom.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert css.headers["etag"] and css.headers["x-content-type-options"] == "nosniff"
    client.close()
    app.state.engine.dispose()
    invalid = tmp_path / "bad.css"
    invalid.write_text("@import url(https://evil.example/x.css);", encoding="utf-8")
    bad_app = create_app(g2_settings.model_copy(update={"custom_css_path": invalid}))
    bad_client = TestClient(
        bad_app, base_url="http://localhost:8000", client=("127.0.0.1", 50000)
    )
    assert bad_client.get("/theme/custom.css").status_code == 404
    assert "/theme/custom.css" not in bad_client.get("/login").text
    bad_client.close()
    bad_app.state.engine.dispose()


def test_ip_allowlist_trusted_proxy_and_exemptions(
    g2_settings, monkeypatch, test_db_url, app_db_url
) -> None:
    """Portal IPs are audited; healthz/static/theme are exempt; XFF trusts proxies only."""
    captured: list[str] = []
    monkeypatch.setattr(
        app_module, "_audit_engine", lambda engine, action, **kwargs: captured.append(action)
    )
    # Default fixture app allows 127.0.0.1 only; a different peer is refused.
    app = create_app(g2_settings)
    blocked = TestClient(app, base_url="http://localhost:8000", client=("203.0.113.9", 50000))
    denied = blocked.get("/login")
    assert denied.status_code == 403
    assert "auth.ip_denied" in captured
    assert blocked.get("/healthz").status_code == 200
    assert blocked.get("/static/css/style.css").status_code == 200
    assert blocked.get("/theme/custom.css").status_code == 404  # exempt: not 403
    blocked.close()
    app.state.engine.dispose()
    # Spoofed XFF from an untrusted peer is ignored.
    spoof = TestClient(
        app_module.create_app(g2_settings),
        base_url="http://localhost:8000",
        client=("203.0.113.9", 50000),
        headers={"X-Forwarded-For": "127.0.0.1"},
    )
    assert spoof.get("/login").status_code == 403
    spoof.close()
    # Trusted peer: XFF chain selects the client; allowed when it matches.
    proxied_settings = g2_settings.model_copy(
        update={
            "trusted_proxy_ips": "127.0.0.1/32",
            "allowed_ips": "203.0.113.5/32",
        }
    )
    app = create_app(proxied_settings)
    proxied = TestClient(
        app,
        base_url="http://localhost:8000",
        client=("127.0.0.1", 50000),
        headers={"X-Forwarded-For": "203.0.113.5"},
    )
    assert proxied.get("/login").status_code == 200
    proxied.headers["X-Forwarded-For"] = "198.51.100.9"
    assert proxied.get("/login").status_code == 403
    proxied.close()
    app.state.engine.dispose()


def test_no_password_route_and_runtime_role_validation(g2_app, g2_settings, test_db_url) -> None:
    """No route authenticates with a password; the owner role is refused for runtime."""
    paths = [getattr(route, "path", "") for route in g2_app.routes]
    assert not any("password" in path.lower() or "passwd" in path.lower() for path in paths)
    client = TestClient(g2_app, base_url="http://localhost:8000", client=("127.0.0.1", 50000))
    client.get("/login")
    shape = _post_json(
        client,
        "/auth/login",
        {"email": "owner@acme.example", "password": "hunter2"},
        headers={"Accept": "application/json"},
    )
    assert shape.status_code in (404, 405)
    client.close()
    with pytest.raises(RuntimeError, match="must not own Larcombe tables|SUPERUSER"):
        create_app(g2_settings.model_copy(update={"database_url": test_db_url}))
    from larcombe_core.auth.runtime import load_runtime_config

    with pytest.raises(ValueError, match="LARCOMBE_ORIGIN is required"):
        load_runtime_config(g2_settings.model_copy(update={"origin": None}))
