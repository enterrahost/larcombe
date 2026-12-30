"""FastAPI application factory for the Larcombe portal (ADR 0004).

The factory validates settings and the runtime database role, mounts static
files, and registers the G2 auth, session, step-up and allowlist routes.
"""

from __future__ import annotations

import io
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urlsplit
from uuid import UUID, uuid4

import qrcode
import qrcode.image.svg
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import and_, create_engine, select, update
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from larcombe_core import clock, g3
from larcombe_core.audit import write_audit
from larcombe_core.audit_chain import configure_audit_ring
from larcombe_core.auth import passkey as passkey_lib
from larcombe_core.auth import recovery, totp
from larcombe_core.auth.invites import resolve_invite, resolve_invite_by_id
from larcombe_core.auth.ip import client_ip, is_allowed
from larcombe_core.auth.runtime import RuntimeConfig, custom_css_version, load_runtime_config
from larcombe_core.auth.security import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    derive_csrf_token,
    hash_session_token,
    new_csrf_token,
    new_session_token,
    origin_allowed,
    tokens_match,
)
from larcombe_core.auth.utils import mask_email
from larcombe_core.compliance import loader as g5_loader
from larcombe_core.compliance import modules as compliance_modules
from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.models import (
    Campaign,
    ComplianceEvent,
    CompliancePolicy,
    Contact,
    DeliveryEvent,
    List,
    ListMembership,
    Membership,
    Message,
    ReplyEvent,
    Setting,
    Tenant,
    User,
)
from larcombe_core.db.models_auth import (
    AuthChallenge,
    AuthSession,
    Invite,
    LoginAttempt,
    PasskeyCredential,
    RecoveryCode,
    TotpSecret,
)
from larcombe_core.db.models_g5 import WorkerIpAllowlist, WorkerToken
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.runtime_role import assert_runtime_role
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g5 import campaigns as g5_campaigns
from larcombe_core.g5 import templates as g5_templates
from larcombe_core.g5.campaigns import G5Error
from larcombe_core.g5.pacing import PRESETS, get_pacing, save_pacing
from larcombe_core.g5.tokens import (
    DEFAULT_SCOPES,
    SCOPES,
    hash_worker_token,
    new_worker_token,
    normalise_scopes,
    token_hint,
    worker_token_secret,
)
from larcombe_core.g5.worker_api import build_worker_router
from larcombe_core.services.identity import find_user_by_email
from larcombe_core.ui_labels import TEMPLATE_FILTERS

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
    "form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "X-Frame-Options": "DENY",
}
GLOBAL_AAD_TENANT = "global"
CHALLENGE_TTL = timedelta(minutes=5)


class AuthError(Exception):
    """An auth/portal error rendered as JSON or the generic HTML error page."""

    def __init__(
        self,
        status_code: int,
        code: str,
        *,
        message: str | None = None,
        force_html: bool = False,
        next_url: str | None = None,
        fields: list[str] | None = None,
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.force_html = force_html
        self.next_url = next_url
        self.fields = fields


@dataclass
class AuthContext:
    """Snapshot of a resolved, tenant-bound session for the current request."""

    session_id: UUID
    tenant_id: UUID
    user_id: UUID
    membership_id: UUID
    token_hash: str
    elevated_until: datetime | None
    enrolment_pending: bool
    invite_id: UUID | None
    user_email: str
    user_display_name: str
    tenant_name: str


PENDING_ALLOWED_PATHS = {
    "/",
    "/login",
    "/auth/totp/setup",
    "/auth/totp/confirm",
    "/auth/totp/qr.svg",
    "/auth/recovery-codes",
    "/auth/logout",
    "/auth/passkey/register/begin",
    "/auth/passkey/register/complete",
}


def _is_pending_allowed(path: str) -> bool:
    return (
        path in PENDING_ALLOWED_PATHS
        or path.startswith("/invite/")
        or path.startswith("/static/")
        or path == "/theme/custom.css"
    )


def _wants_html(request: Request, exc: AuthError | None = None) -> bool:
    if exc is not None and exc.force_html:
        return True
    accept = request.headers.get("accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return False
    content_type = request.headers.get("content-type", "")
    if request.method not in ("GET", "HEAD") and (
        content_type.startswith("application/x-www-form-urlencoded")
        or content_type.startswith("multipart/form-data")
    ):
        return True
    if request.method in ("GET", "HEAD"):
        # A browser navigation (or a client without an explicit Accept header)
        # is treated as an HTML request; JSON callers must ask for JSON.
        return "application/json" not in accept
    return "text/html" in accept and "application/json" not in accept


def _audit_engine(
    engine,
    action: str,
    *,
    actor_type: str = "system",
    tenant_id: UUID | None = None,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    after: dict[str, Any] | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> None:
    """Write one audit row in its own short transaction (error paths/middleware)."""
    try:
        with Session(engine) as db:
            write_audit(
                db,
                tenant_id=tenant_id,
                actor_type=actor_type,
                actor_id=actor_id,
                action=action,
                target_type=target_type,
                target_id=target_id,
                after=after,
                ip=ip,
                user_agent=user_agent,
            )
            db.commit()
    except Exception:
        # Audit failures in error paths must not mask the original denial.
        pass


def _request_ip(request: Request) -> str | None:
    return getattr(request.state, "client_ip", None)


_EMAIL_RE = re.compile(r"[^\s\"']+@[^\s\"']+")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{24,}")


def _sanitize_user_agent(value: str | None) -> str | None:
    """Drop control characters, redact emails/long tokens and truncate to 256 chars."""
    if value is None:
        return None
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in value)
    cleaned = _EMAIL_RE.sub("[redacted]", cleaned)
    cleaned = _LONG_TOKEN_RE.sub("[redacted]", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:256] if cleaned else None


def _user_agent(request: Request) -> str | None:
    return _sanitize_user_agent(request.headers.get("user-agent"))


def _redact_path(path: str) -> str:
    """Never write an invite raw token into an audited path."""
    if path.startswith("/invite/"):
        return "/invite/[redacted]"
    return path


def _safe_next_url(value: str | None) -> str | None:
    """Accept only a same-origin absolute path; reject //, backslashes and schemes."""
    if not value or not value.startswith("/") or value.startswith("//"):
        return None
    if (
        "\\" in value or "://" in value
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        return None
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc:
        return None
    return value


def _decrypt_user_email(cipher: FieldCipher, user: User) -> str:
    return cipher.decrypt(
        user.email_enc,
        tenant_id=GLOBAL_AAD_TENANT,
        table="users",
        column="email_enc",
        row_id=user.id,
    )


def _decode_credential_id(credential: object) -> str:
    if isinstance(credential, dict):
        value = credential.get("id") or credential.get("rawId") or ""
        return value if isinstance(value, str) else ""
    return ""


def resolve_auth(request: Request) -> AuthContext | None:
    """Resolve the session cookie into a tenant-bound AuthContext, or None."""
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not raw_token:
        return None
    app = request.app
    cfg: RuntimeConfig = app.state.cfg
    engine = app.state.engine
    cipher: FieldCipher = app.state.cipher
    now = clock.now()
    with Session(engine) as db:
        sess = db.scalar(
            select(AuthSession).where(
                AuthSession.token_hash
                == hash_session_token(cfg.session_secret, raw_token)
            )
        )
        if sess is None:
            request.state.clear_session_cookie = True
            return None
        if (
            sess.revoked_at is not None
            or now >= sess.idle_expires_at
            or now >= sess.absolute_expires_at
        ):
            request.state.clear_session_cookie = True
            return None
        membership = db.get(Membership, sess.membership_id)
        tenant = db.get(Tenant, sess.tenant_id)
        user = db.get(User, sess.user_id)
        if (
            membership is None
            or tenant is None
            or user is None
            or membership.status != "active"
            or tenant.status != "active"
            or user.status != "active"
            or membership.tenant_id != sess.tenant_id
            or membership.user_id != sess.user_id
        ):
            request.state.clear_session_cookie = True
            if sess.revoked_at is None:
                sess.revoked_at = now
                sess.revoked_reason = "invalid_context"
                # A disabled membership/user or suspended tenant invalidates the
                # session; record the revocation in the session's own tenant audit
                # trail (ids/reason only, no PII) before the shared commit.
                write_audit(
                    db,
                    tenant_id=sess.tenant_id,
                    actor_type="system",
                    action="auth.session_revoked",
                    target_type="session",
                    target_id=str(sess.id),
                    after={
                        "session_id": str(sess.id),
                        "reason_code": "invalid_context",
                    },
                )
                db.commit()
            return None
        sess.last_seen_at = now
        sess.idle_expires_at = min(now + cfg.idle, sess.absolute_expires_at)
        db.commit()
        email = _decrypt_user_email(cipher, user)
        return AuthContext(
            session_id=sess.id,
            tenant_id=sess.tenant_id,
            user_id=sess.user_id,
            membership_id=sess.membership_id,
            token_hash=sess.token_hash,
            elevated_until=sess.elevated_until,
            enrolment_pending=sess.enrolment_pending,
            invite_id=sess.invite_id,
            user_email=email,
            user_display_name=user.display_name,
            tenant_name=tenant.display_name,
        )


def optional_auth(request: Request) -> AuthContext | None:
    """FastAPI dependency: the current AuthContext, or None for anonymous requests."""
    return resolve_auth(request)


def require_auth(
    request: Request, auth: AuthContext | None = Depends(optional_auth)
) -> AuthContext:
    """FastAPI dependency: an authenticated, non-pending session."""
    if auth is None:
        raise AuthError(401, "not_authenticated", message="Please sign in.")
    if auth.enrolment_pending and not _is_pending_allowed(request.url.path):
        raise AuthError(403, "enrolment_incomplete", message="Finish account enrolment first.")
    return auth


def require_step_up(request: Request, auth: AuthContext = Depends(require_auth)) -> AuthContext:
    """FastAPI dependency: recent authentication within the step-up window."""
    now = clock.now()
    if (
        auth.enrolment_pending
        or auth.elevated_until is None
        or now >= auth.elevated_until
    ):
        raise AuthError(403, "step_up_required", message="Confirm your identity to continue.")
    return auth


def optional_enrolled_step_up(
    request: Request, auth: AuthContext | None = Depends(optional_auth)
) -> AuthContext | None:
    """Step-up dependency for routes that also allow an anonymous invite context.

    A pending enrolment session passes (its invite token is the context); an
    already-enrolled authenticated account must have authenticated recently.
    """
    if auth is None or auth.enrolment_pending:
        return auth
    if auth.elevated_until is None or clock.now() >= auth.elevated_until:
        raise AuthError(403, "step_up_required", message="Confirm your identity to continue.")
    return auth


async def _payload(request: Request) -> dict[str, Any]:
    content_type = request.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        try:
            data = await request.json()
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}
    if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
        try:
            form = await request.form()
        except Exception:
            return {}
        return {k: v for k, v in form.items() if isinstance(v, str)}
    return {}


async def require_csrf(
    request: Request, *, auth: AuthContext | None
) -> dict[str, Any]:
    """Validate Origin/Fetch-Metadata and the CSRF cookie/token for an unsafe request.

    Returns the parsed JSON/form payload for the route to reuse.
    """
    return await verify_csrf(request, auth=auth, data=await _payload(request))


async def verify_csrf(
    request: Request, *, auth: AuthContext | None, data: dict[str, Any]
) -> dict[str, Any]:
    """Validate Origin/Fetch-Metadata and CSRF for an already-parsed payload.

    Multipart import parses its form once and passes the string fields here;
    everything else uses ``require_csrf`` which parses first.
    """
    cfg: RuntimeConfig = request.app.state.cfg
    if not origin_allowed(
        request.headers.get("origin"),
        request.headers.get("sec-fetch-site"),
        cfg.origin,
    ):
        _audit_engine(
            request.app.state.engine,
            "auth.origin_rejected",
            actor_type="anonymous",
            after={"method": request.method, "path": _redact_path(request.url.path)},
            ip=_request_ip(request),
            user_agent=_user_agent(request),
        )
        raise AuthError(403, "bad_origin", message="Request origin rejected.")
    submitted = request.headers.get("x-csrf-token") or data.get("csrf_token")
    cookie = request.cookies.get(CSRF_COOKIE)
    ok = isinstance(submitted, str) and tokens_match(cookie, submitted)
    if ok and auth is not None:
        expected = derive_csrf_token(cfg.session_secret, auth.token_hash)
        ok = tokens_match(expected, submitted)
    if not ok:
        _audit_engine(
            request.app.state.engine,
            "auth.csrf_failed",
            actor_type="anonymous",
            after={"method": request.method, "path": _redact_path(request.url.path)},
            ip=_request_ip(request),
            user_agent=_user_agent(request),
        )
        raise AuthError(403, "csrf_failed", message="Request could not be verified.")
    return data


def _csrf_value(request: Request, auth: AuthContext | None, cfg: RuntimeConfig) -> str:
    if auth is not None:
        return derive_csrf_token(cfg.session_secret, auth.token_hash)
    return request.cookies.get(CSRF_COOKIE) or new_csrf_token()


def _render(
    request: Request,
    template_name: str,
    *,
    auth: AuthContext | None,
    status_code: int = 200,
    page_title: str = "",
    set_csrf: bool = True,
    **extra: Any,
) -> Response:
    cfg: RuntimeConfig = request.app.state.cfg
    token = _csrf_value(request, auth, cfg)
    context: dict[str, Any] = {
        "request": request,
        "csrf_token": token,
        "root_path": cfg.root_path,
        "page_title": page_title,
        "custom_css_url": (
            f"{cfg.root_path}/theme/custom.css" if cfg.custom_css_path else None
        ),
        "authenticated": auth is not None,
        "tenant_name": auth.tenant_name if auth else None,
        "user_display_name": auth.user_display_name if auth else None,
    }
    context.update(extra)
    response = request.app.state.templates.TemplateResponse(
        request, template_name, context, status_code=status_code
    )
    response.headers["Cache-Control"] = "no-store"
    if set_csrf and request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(
            CSRF_COOKIE,
            token,
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
            path=cfg.cookie_path,
        )
    return response


def _redirect(request: Request, path: str, status_code: int = 303) -> RedirectResponse:
    cfg: RuntimeConfig = request.app.state.cfg
    return RedirectResponse(url=f"{cfg.root_path}{path}", status_code=status_code)


def _set_session_cookies(
    response: Response, cfg: RuntimeConfig, sess: AuthSession, raw_token: str
) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        raw_token,
        httponly=True,
        samesite="lax",
        secure=cfg.cookie_secure,
        path=cfg.cookie_path,
    )
    response.set_cookie(
        CSRF_COOKIE,
        derive_csrf_token(cfg.session_secret, sess.token_hash),
        httponly=True,
        samesite="lax",
        secure=cfg.cookie_secure,
        path=cfg.cookie_path,
    )


def _clear_cookies(response: Response, cfg: RuntimeConfig) -> None:
    response.delete_cookie(SESSION_COOKIE, path=cfg.cookie_path)
    response.delete_cookie(CSRF_COOKIE, path=cfg.cookie_path)


def _mint_session(
    db: Session,
    cfg: RuntimeConfig,
    *,
    tenant_id: UUID,
    user_id: UUID,
    membership_id: UUID,
    invite_id: UUID | None = None,
    enrolment_pending: bool = False,
    ip: str | None,
    user_agent: str | None,
) -> tuple[AuthSession, str]:
    now = clock.now()
    raw_token = new_session_token()
    sess = AuthSession(
        id=uuid4(),
        tenant_id=tenant_id,
        user_id=user_id,
        membership_id=membership_id,
        token_hash=hash_session_token(cfg.session_secret, raw_token),
        created_at=now,
        last_seen_at=now,
        idle_expires_at=now + cfg.idle,
        absolute_expires_at=now + cfg.absolute,
        elevated_until=now + cfg.step_up,
        enrolment_pending=enrolment_pending,
        invite_id=invite_id,
        ip=ip,
        user_agent=user_agent,
    )
    db.add(sess)
    db.flush()
    return sess, raw_token


def _revoke_other_sessions(
    db: Session, *, user_id: UUID, keep_session_id: UUID | None
) -> int:
    stmt = update(AuthSession).where(
        AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
    )
    if keep_session_id is not None:
        stmt = stmt.where(AuthSession.id != keep_session_id)
    return int(
        db.execute(stmt.values(revoked_at=clock.now(), revoked_reason="factor_change")).rowcount
    )


def _revoke_all_sessions(db: Session, *, user_id: UUID, reason: str) -> int:
    return int(
        db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=clock.now(), revoked_reason=reason)
        ).rowcount
    )


def _record_attempt(
    db: Session,
    request: Request,
    *,
    tenant_id: UUID | None,
    user_id: UUID | None,
    email_hash: str | None,
    method: str,
    outcome: str,
    reason_code: str | None = None,
) -> None:
    db.add(
        LoginAttempt(
            tenant_id=tenant_id,
            user_id=user_id,
            email_hash=email_hash,
            ip=_request_ip(request),
            user_agent=_user_agent(request),
            method=method,
            outcome=outcome,
            reason_code=reason_code,
            created_at=clock.now(),
        )
    )
    db.flush()


def _lock_state(
    db: Session,
    cfg: RuntimeConfig,
    *,
    user_id: UUID | None,
    email_hash: str | None,
    ip: str | None,
    now: datetime,
) -> tuple[datetime | None, int, int]:
    """Return (locked_until, user_or_email_failure_count, ip_failure_count)."""
    window_start = now - cfg.login_window
    rows: list[datetime] = []
    if user_id is not None:
        statement = select(LoginAttempt.created_at).where(
            LoginAttempt.outcome == "failure",
            LoginAttempt.created_at >= window_start,
            LoginAttempt.user_id == user_id,
        )
        rows = list(db.scalars(statement.order_by(LoginAttempt.created_at)).all())
    elif email_hash is not None:
        statement = select(LoginAttempt.created_at).where(
            LoginAttempt.outcome == "failure",
            LoginAttempt.created_at >= window_start,
            LoginAttempt.email_hash == email_hash,
        )
        rows = list(db.scalars(statement.order_by(LoginAttempt.created_at)).all())
    user_count = len(rows)
    locked_until = (
        rows[-1] + cfg.lockout
        if rows and user_count >= cfg.login_max_failures
        else None
    )
    ip_count = 0
    if ip:
        ip_rows = list(
            db.scalars(
                select(LoginAttempt.created_at)
                .where(
                    LoginAttempt.ip == ip,
                    LoginAttempt.outcome == "failure",
                    LoginAttempt.created_at >= window_start,
                )
                .order_by(LoginAttempt.created_at)
            ).all()
        )
        ip_count = len(ip_rows)
        if ip_rows and ip_count >= cfg.ip_max_failures:
            candidate = ip_rows[-1] + cfg.lockout
            locked_until = max(locked_until, candidate) if locked_until else candidate
    return locked_until, user_count, ip_count


def _check_locked(
    db: Session,
    cfg: RuntimeConfig,
    *,
    user_id: UUID | None,
    email_hash: str | None,
    ip: str | None,
) -> None:
    """Raise 429 before any verification when the user/email or IP is locked."""
    now = clock.now()
    locked_until, _user_count, _ip_count = _lock_state(
        db, cfg, user_id=user_id, email_hash=email_hash, ip=ip, now=now
    )
    if locked_until is not None and now < locked_until:
        raise AuthError(
            429, "login_locked", message="Too many attempts. Try again later."
        )


def _failure_response(
    db: Session,
    request: Request,
    cfg: RuntimeConfig,
    *,
    user_id: UUID | None,
    email_hash: str | None,
    method: str,
    reason: str,
    tenant_id: UUID | None = None,
    status_code: int = 401,
    error: str = "login_failed",
) -> None:
    """Record a failed attempt, audit login_failed/lockout, and raise the generic error."""
    now = clock.now()
    _record_attempt(
        db,
        request,
        tenant_id=tenant_id,
        user_id=user_id,
        email_hash=email_hash,
        method=method,
        outcome="failure",
        reason_code=reason,
    )
    locked_until, user_count, ip_count = _lock_state(
        db, cfg, user_id=user_id, email_hash=email_hash, ip=_request_ip(request), now=now
    )
    actor_type = "anonymous"
    audit_tenant = None
    if tenant_id is not None:
        actor_type = "user"
        audit_tenant = tenant_id
    write_audit(
        db,
        tenant_id=audit_tenant,
        actor_type=actor_type,
        actor_id=str(user_id) if user_id is not None else None,
        action="auth.login_failed",
        after={
            "method": method,
            "outcome": "failure",
            "email_hash": email_hash,
            "reason_code": reason,
            "attempt_count": user_count,
        },
        ip=_request_ip(request),
        user_agent=_user_agent(request),
    )
    if locked_until is not None and (
        user_count == cfg.login_max_failures or ip_count == cfg.ip_max_failures
    ):
        write_audit(
            db,
            tenant_id=audit_tenant,
            actor_type=actor_type,
            actor_id=str(user_id) if user_id is not None else None,
            action="auth.lockout",
            after={
                "method": method,
                "email_hash": email_hash,
                "attempt_count": user_count,
                "ip_attempt_count": ip_count,
                "locked_until": locked_until.isoformat(),
            },
            ip=_request_ip(request),
            user_agent=_user_agent(request),
        )
    db.commit()
    raise AuthError(status_code, error, message="Sign-in failed.")


def _resolve_login_tenant(
    db: Session, *, user_id: UUID, tenant_slug: str | None
) -> tuple[Tenant | None, Membership | None, str | None]:
    statement = (
        select(Membership, Tenant)
        .join(Tenant, Tenant.id == Membership.tenant_id)
        .where(
            Membership.user_id == user_id,
            Membership.status == "active",
            Tenant.status == "active",
        )
    )
    if tenant_slug:
        statement = statement.where(Tenant.slug == tenant_slug)
    rows = list(db.execute(statement).all())
    if tenant_slug:
        if not rows:
            return None, None, "login_failed"
        membership, tenant = rows[0]
        return tenant, membership, None
    if len(rows) == 1:
        membership, tenant = rows[0]
        return tenant, membership, None
    if len(rows) > 1:
        return None, None, "tenant_required"
    return None, None, "login_failed"


def _login_success(
    db: Session,
    request: Request,
    cfg: RuntimeConfig,
    *,
    user: User,
    tenant: Tenant,
    membership: Membership,
    method: str,
    email_hash: str,
) -> JSONResponse:
    sess, raw_token = _mint_session(
        db,
        cfg,
        tenant_id=tenant.id,
        user_id=user.id,
        membership_id=membership.id,
        ip=_request_ip(request),
        user_agent=_user_agent(request),
    )
    _record_attempt(
        db,
        request,
        tenant_id=tenant.id,
        user_id=user.id,
        email_hash=email_hash,
        method=method,
        outcome="success",
    )
    write_audit(
        db,
        tenant_id=tenant.id,
        actor_type="user",
        actor_id=str(user.id),
        action="auth.login_succeeded",
        target_type="session",
        target_id=str(sess.id),
        after={"method": method, "outcome": "success", "session_id": str(sess.id)},
        ip=_request_ip(request),
        user_agent=_user_agent(request),
    )
    db.commit()
    response = JSONResponse({"ok": True, "redirect": f"{cfg.root_path}/"})
    _set_session_cookies(response, cfg, sess, raw_token)
    return response


def _load_totp(db: Session, user_id: UUID) -> TotpSecret | None:
    return db.scalar(select(TotpSecret).where(TotpSecret.user_id == user_id))


def _store_totp_secret(
    db: Session, cfg: RuntimeConfig, cipher: FieldCipher, *, user_id: UUID, secret: str
) -> TotpSecret:
    row = _load_totp(db, user_id)
    if row is None:
        row = TotpSecret(
            id=uuid4(),
            user_id=user_id,
            secret_enc=b"",
            key_id=cipher.key_id,
            key_version=cipher.key_version,
        )
        db.add(row)
    row.secret_enc = cipher.encrypt(
        secret,
        tenant_id=GLOBAL_AAD_TENANT,
        table="totp_secrets",
        column="secret_enc",
        row_id=row.id,
    )
    row.key_id = cipher.key_id
    row.key_version = cipher.key_version
    row.confirmed_at = None
    row.last_used_step = None
    row.updated_at = clock.now()
    db.flush()
    return row


def _decrypt_totp(cipher: FieldCipher, row: TotpSecret) -> str:
    return cipher.decrypt(
        row.secret_enc,
        tenant_id=GLOBAL_AAD_TENANT,
        table="totp_secrets",
        column="secret_enc",
        row_id=row.id,
    )


def _qr_svg(uri: str) -> bytes:
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return buffer.getvalue()


def _create_challenge(
    db: Session,
    *,
    purpose: str,
    user_id: UUID | None,
    invite_id: UUID | None = None,
) -> tuple[AuthChallenge, bytes]:
    raw_challenge = secrets.token_bytes(32)
    row = AuthChallenge(
        id=uuid4(),
        user_id=user_id,
        invite_id=invite_id,
        purpose=purpose,
        challenge=passkey_lib.encode_challenge(raw_challenge),
        expires_at=clock.now() + CHALLENGE_TTL,
    )
    db.add(row)
    db.flush()
    return row, raw_challenge


def _consume_challenge(
    db: Session,
    challenge_id: UUID,
    *,
    purpose: str,
    user_id: UUID | None = None,
) -> AuthChallenge | None:
    statement = (
        update(AuthChallenge)
        .where(
            AuthChallenge.id == challenge_id,
            AuthChallenge.purpose == purpose,
            AuthChallenge.consumed_at.is_(None),
            AuthChallenge.expires_at > clock.now(),
        )
        .values(consumed_at=clock.now())
        .returning(AuthChallenge)
    )
    if user_id is not None:
        statement = statement.where(AuthChallenge.user_id == user_id)
    return db.execute(statement).scalar_one_or_none()


def _parse_uuid(value: object) -> UUID | None:
    try:
        return UUID(str(value))
    except (TypeError, ValueError):
        return None


class PortalMiddleware(BaseHTTPMiddleware):
    """Client IP allowlist, security headers and CSP for every response."""

    async def dispatch(self, request: Request, call_next):
        app = request.app
        cfg: RuntimeConfig = app.state.cfg
        peer = request.client.host if request.client else None
        client = client_ip(
            peer, request.headers.get("x-forwarded-for"), cfg.trusted_proxy_networks
        )
        request.state.client_ip = client
        path = request.url.path
        exempt = (
            path == "/healthz"
            or path.startswith("/static/")
            or path == "/theme/custom.css"
            or path.startswith("/u/")
            or path.startswith("/api/v1/")
        )
        if not exempt and not is_allowed(client, cfg.allowed_networks):
            _audit_engine(
                app.state.engine,
                "auth.ip_denied",
                actor_type="anonymous",
                after={
                    "method": request.method,
                    "path": _redact_path(path),
                    "context": "portal",
                },
                ip=client,
                user_agent=_user_agent(request),
            )
            accept = request.headers.get("accept", "")
            if "application/json" in accept and "text/html" not in accept:
                response: Response = JSONResponse({"error": "ip_denied"}, status_code=403)
            else:
                context = {
                    "request": request,
                    "csrf_token": request.cookies.get(CSRF_COOKIE, ""),
                    "root_path": cfg.root_path,
                    "page_title": "Access denied",
                    "custom_css_url": None,
                    "authenticated": False,
                    "tenant_name": None,
                    "user_display_name": None,
                    "status_code": 403,
                    "message": "Access denied.",
                }
                response = app.state.templates.TemplateResponse(
                    request, "error.html", context, status_code=403
                )
                response.headers["Cache-Control"] = "no-store"
        else:
            response = await call_next(request)
            if getattr(request.state, "clear_session_cookie", False):
                response.delete_cookie(
                    SESSION_COOKIE,
                    path=cfg.cookie_path,
                    secure=cfg.cookie_secure,
                    httponly=True,
                    samesite="lax",
                )
        if not path.startswith("/u/"):
            for name, value in SECURITY_HEADERS.items():
                response.headers[name] = value
        return response


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the Larcombe portal app, validating config and the runtime DB role."""
    resolved = settings or Settings()
    cfg = load_runtime_config(resolved)
    if not resolved.database_url:
        raise ValueError("LARCOMBE_DATABASE_URL (or DATABASE_URL) is required for the runtime app")
    engine = create_engine(resolved.database_url)
    try:
        assert_runtime_role(engine)
    except Exception:
        engine.dispose()
        raise
    from larcombe_core.keys import build_field_cipher

    cipher, audit_ring = build_field_cipher(resolved, engine)
    if audit_ring is None:
        engine.dispose()
        raise RuntimeError("LARCOMBE_AUDIT_KEY is required for the runtime app")
    configure_audit_ring(audit_ring)
    app = FastAPI(
        root_path=cfg.root_path,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = resolved
    app.state.cfg = cfg
    app.state.engine = engine
    app.state.cipher = cipher
    app.state.templates = Jinja2Templates(directory=str(cfg.web_dir / "templates"))
    templates: Jinja2Templates = app.state.templates
    templates.env.filters.update(TEMPLATE_FILTERS)
    if resolved.admin_database_url:
        observation_engine = create_engine(resolved.admin_database_url)
        try:
            compliance_modules.record_module_observations(observation_engine)
        except Exception:
            pass
        finally:
            observation_engine.dispose()
    app.add_middleware(PortalMiddleware)
    app.mount(
        "/static",
        StaticFiles(directory=str(cfg.web_dir / "static"), html=False),
        name="static",
    )
    app.include_router(build_worker_router())

    @app.exception_handler(AuthError)
    async def _auth_error_handler(request: Request, exc: AuthError) -> Response:
        html = _wants_html(request, exc)
        if exc.code == "not_authenticated" and html:
            return _redirect(request, "/login")
        if exc.code == "step_up_required" and html:
            context = {
                "request": request,
                "csrf_token": request.cookies.get(CSRF_COOKIE, ""),
                "root_path": cfg.root_path,
                "page_title": "Confirm your identity",
                "custom_css_url": (
                    f"{cfg.root_path}/theme/custom.css" if cfg.custom_css_path else None
                ),
                "authenticated": True,
                "tenant_name": None,
                "user_display_name": None,
                "next_url": exc.next_url or f"{cfg.root_path}/account/sessions",
            }
            response = templates.TemplateResponse(
                request, "auth/step_up.html", context, status_code=403
            )
            response.headers["Cache-Control"] = "no-store"
            return response
        if html:
            context = {
                "request": request,
                "csrf_token": request.cookies.get(CSRF_COOKIE, ""),
                "root_path": cfg.root_path,
                "page_title": "Error",
                "custom_css_url": (
                    f"{cfg.root_path}/theme/custom.css" if cfg.custom_css_path else None
                ),
                "authenticated": False,
                "tenant_name": None,
                "user_display_name": None,
                "status_code": exc.status_code,
                "message": exc.message or "Request could not be completed.",
                "error": exc.code,
            }
            response = templates.TemplateResponse(
                request, "error.html", context, status_code=exc.status_code
            )
            response.headers["Cache-Control"] = "no-store"
            return response
        error_body: dict[str, Any] = {"error": exc.code}
        if exc.fields:
            error_body["fields"] = exc.fields
        return JSONResponse(
            error_body,
            status_code=exc.status_code,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error_handler(request: Request, exc: StarletteHTTPException) -> Response:
        accept = request.headers.get("accept", "")
        if "application/json" in accept and "text/html" not in accept:
            return JSONResponse(
                {"error": "not_found" if exc.status_code == 404 else "error"},
                status_code=exc.status_code,
            )
        context = {
            "request": request,
            "csrf_token": request.cookies.get(CSRF_COOKIE, ""),
            "root_path": cfg.root_path,
            "page_title": "Error",
            "custom_css_url": (
                f"{cfg.root_path}/theme/custom.css" if cfg.custom_css_path else None
            ),
            "authenticated": False,
            "tenant_name": None,
            "user_display_name": None,
            "status_code": exc.status_code,
            "message": (
                "Page not found."
                if exc.status_code == 404
                else "Request could not be completed."
            ),
        }
        response = templates.TemplateResponse(
            request, "error.html", context, status_code=exc.status_code
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ routes
    @app.get("/healthz", name="healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", name="home")
    def home(request: Request, auth: AuthContext | None = Depends(optional_auth)):
        if auth is None:
            return _redirect(request, "/login")
        if auth.enrolment_pending:
            return _redirect(request, "/auth/totp/setup")
        from larcombe_core.dashboard import build_dashboard

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            tenant = db.get(Tenant, auth.tenant_id)
            dashboard = build_dashboard(
                repo,
                tenant,
                now=clock.now(),
                settings=request.app.state.settings,
                dns_resolver=getattr(request.app.state, "dns_resolver", None),
            )
        return _render(
            request,
            "dashboard.html",
            auth=auth,
            page_title="Dashboard",
            dashboard=dashboard,
            quarantine_count=dashboard["replies"]["quarantined"],
        )

    @app.get("/guide", name="guide_page")
    def guide_page(request: Request, auth: AuthContext = Depends(require_auth)):
        return _render(
            request,
            "guide.html",
            auth=auth,
            page_title="Guide",
        )

    @app.get("/login", name="login")
    def login_page(request: Request, auth: AuthContext | None = Depends(optional_auth)):
        if auth is not None:
            return _redirect(request, "/")
        error = request.query_params.get("error")
        if error not in ("login_failed", "login_locked", "tenant_required", "csrf_failed"):
            error = None
        return _render(
            request,
            "auth/login.html",
            auth=None,
            page_title="Sign in",
            email="",
            tenant_slug="",
            error=error,
        )

    @app.get("/invite/{token}", name="invite")
    def invite_page(
        request: Request, token: str, auth: AuthContext | None = Depends(optional_auth)
    ):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        now = clock.now()
        with Session(engine) as db:
            resolved_invite = resolve_invite(
                db, session_secret=cfg.session_secret, raw_token=token, now=now
            )
            if resolved_invite is None:
                _audit_engine(
                    engine,
                    "auth.invite_invalid",
                    actor_type="anonymous",
                    after={"context": "invite_page"},
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
                return _render(
                    request,
                    "error.html",
                    auth=auth,
                    status_code=404,
                    page_title="Invitation not valid",
                    status=404,
                    message="This invitation is not valid.",
                )
            invite, tenant, user, membership = resolved_invite
            email = _decrypt_user_email(cipher, user)
            return _render(
                request,
                "auth/invite.html",
                auth=auth,
                page_title="Set up your account",
                invite_token=token,
                tenant_name=tenant.display_name,
                masked_email=mask_email(email),
            )

    @app.get("/theme/custom.css", name="custom_css")
    def custom_css(request: Request):
        cfg = request.app.state.cfg
        if cfg.custom_css_path is None:
            raise AuthError(404, "not_found", message="Not found.")
        content = cfg.custom_css_path.read_bytes()
        version = custom_css_version(cfg.custom_css_path)
        headers = {
            "ETag": f'"{version}"',
            "Cache-Control": "no-cache",
            "X-Content-Type-Options": "nosniff",
        }
        if request.headers.get("if-none-match") == f'"{version}"':
            return Response(status_code=304, headers=headers)
        return Response(content=content, media_type="text/css", headers=headers)

    # ------------------------------------------------------------ passkey flows
    @app.post("/auth/passkey/register/begin", name="passkey_register_begin")
    async def passkey_register_begin(
        request: Request, auth: AuthContext | None = Depends(optional_enrolled_step_up)
    ):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        payload = await require_csrf(request, auth=auth)
        now = clock.now()
        with Session(engine) as db:
            invite: Invite | None = None
            if auth is not None:
                user = db.get(User, auth.user_id)
                if user is None or user.status != "active":
                    raise AuthError(400, "passkey_failed")
                user_id = user.id
                user_email = auth.user_email
                display_name = user.display_name
                if auth.enrolment_pending and auth.invite_id is not None:
                    resolved_invite = resolve_invite_by_id(
                        db, invite_id=auth.invite_id, now=now
                    )
                    if resolved_invite is not None:
                        invite = resolved_invite[0]
            else:
                invite_token = payload.get("invite_token")
                if not isinstance(invite_token, str) or not invite_token:
                    raise AuthError(400, "passkey_failed")
                resolved_invite = resolve_invite(
                    db, session_secret=cfg.session_secret, raw_token=invite_token, now=now
                )
                if resolved_invite is None:
                    _audit_engine(
                        engine,
                        "auth.passkey_register_failed",
                        actor_type="anonymous",
                        after={"context": "invite", "outcome": "failure"},
                        ip=_request_ip(request),
                        user_agent=_user_agent(request),
                    )
                    raise AuthError(400, "passkey_failed")
                invite, _tenant, user, _membership = resolved_invite
                user_id = user.id
                user_email = _decrypt_user_email(cipher, user)
                display_name = user.display_name
            credentials = list(
                db.scalars(
                    select(PasskeyCredential).where(PasskeyCredential.user_id == user_id)
                ).all()
            )
            _challenge_row, raw_challenge = _create_challenge(
                db,
                purpose="passkey_register",
                user_id=user_id,
                invite_id=invite.id if invite is not None else None,
            )
            options = passkey_lib.registration_options(
                rp_id=cfg.rp_id,
                challenge=raw_challenge,
                user_id=user_id.bytes,
                user_name=user_email,
                display_name=display_name,
                exclude_credentials=[
                    (cred.credential_id, cred.transports) for cred in credentials
                ],
            )
            challenge_id = str(_challenge_row.id)
            db.commit()
            return JSONResponse(
                {"challenge_id": challenge_id, "publicKey": options},
                headers={"Cache-Control": "no-store"},
            )

    @app.post("/auth/passkey/register/complete", name="passkey_register_complete")
    async def passkey_register_complete(
        request: Request, auth: AuthContext | None = Depends(optional_enrolled_step_up)
    ):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        payload = await require_csrf(request, auth=auth)
        now = clock.now()
        challenge_id = _parse_uuid(payload.get("challenge_id"))
        credential = payload.get("credential")
        provided_name = payload.get("name")
        name = (
            provided_name.strip()[:80]
            if isinstance(provided_name, str) and provided_name.strip()
            else "Passkey"
        )
        if challenge_id is None or not isinstance(credential, dict):
            raise AuthError(400, "passkey_failed")
        with Session(engine) as db:
            invite: Invite | None = None
            if auth is not None:
                user = db.get(User, auth.user_id)
                if user is None or user.status != "active":
                    raise AuthError(400, "passkey_failed")
                user_id = user.id
                tenant_id = auth.tenant_id
                membership_id = auth.membership_id
                if auth.enrolment_pending and auth.invite_id is not None:
                    resolved_invite = resolve_invite_by_id(db, invite_id=auth.invite_id, now=now)
                    if resolved_invite is not None:
                        invite = resolved_invite[0]
                        tenant_id = invite.tenant_id
                        membership_id = resolved_invite[3].id
            else:
                invite_token = payload.get("invite_token")
                if not isinstance(invite_token, str) or not invite_token:
                    raise AuthError(400, "passkey_failed")
                resolved_invite = resolve_invite(
                    db, session_secret=cfg.session_secret, raw_token=invite_token, now=now
                )
                if resolved_invite is None:
                    _audit_engine(
                        engine,
                        "auth.passkey_register_failed",
                        actor_type="anonymous",
                        after={"context": "invite", "outcome": "failure"},
                        ip=_request_ip(request),
                        user_agent=_user_agent(request),
                    )
                    raise AuthError(400, "passkey_failed")
                invite, _tenant, user, membership = resolved_invite
                user_id = user.id
                tenant_id = invite.tenant_id
                membership_id = membership.id
            challenge = _consume_challenge(
                db, challenge_id, purpose="passkey_register", user_id=user_id
            )
            if challenge is None:
                _audit_engine(
                    engine,
                    "auth.passkey_register_failed",
                    actor_type="user" if auth is not None else "anonymous",
                    tenant_id=tenant_id if auth is not None else None,
                    actor_id=str(user_id),
                    after={"factor": "passkey", "outcome": "failure", "context": "register"},
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
                raise AuthError(400, "passkey_failed")
            try:
                verified = passkey_lib.verify_registration(
                    credential=credential,
                    expected_challenge=passkey_lib.decode_challenge(challenge.challenge),
                    expected_origin=cfg.origin,
                    expected_rp_id=cfg.rp_id,
                )
            except Exception:
                db.commit()
                write_audit(
                    db,
                    tenant_id=tenant_id,
                    actor_type="user",
                    actor_id=str(user_id),
                    action="auth.passkey_register_failed",
                    after={"factor": "passkey", "outcome": "failure", "context": "register"},
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
                db.commit()
                raise AuthError(400, "passkey_failed") from None
            collision = db.scalar(
                select(PasskeyCredential.id).where(
                    PasskeyCredential.credential_id == verified.credential_id
                )
            )
            if collision is not None:
                # Keep the consumed challenge committed (single use) and audit the
                # failed registration instead of rolling the whole attempt back.
                write_audit(
                    db, tenant_id=tenant_id, actor_type="user", actor_id=str(user_id),
                    action="auth.passkey_register_failed",
                    after={"factor": "passkey", "outcome": "failure",
                           "context": "register_collision"},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
                db.commit()
                raise AuthError(400, "passkey_failed")
            passkey_row = PasskeyCredential(
                id=uuid4(),
                user_id=user_id,
                credential_id=verified.credential_id,
                public_key=verified.public_key,
                sign_count=verified.sign_count,
                transports=verified.transports,
                name=name,
                aaguid=verified.aaguid,
                backup_eligible=verified.backup_eligible,
                backup_state=verified.backup_state,
            )
            db.add(passkey_row)
            db.flush()
            write_audit(
                db,
                tenant_id=tenant_id,
                actor_type="user",
                actor_id=str(user_id),
                action="auth.passkey_registered",
                target_type="passkey",
                target_id=str(passkey_row.id),
                after={"passkey_id": str(passkey_row.id), "factor": "passkey"},
                ip=_request_ip(request),
                user_agent=_user_agent(request),
            )
            if auth is None:
                # Invite flow: pending session until TOTP is confirmed.
                sess, raw_token = _mint_session(
                    db,
                    cfg,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    membership_id=membership_id,
                    invite_id=invite.id if invite is not None else None,
                    enrolment_pending=True,
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
                write_audit(
                    db,
                    tenant_id=tenant_id,
                    actor_type="user",
                    actor_id=str(user_id),
                    action="invite.passkey_registered",
                    target_type="invite",
                    target_id=str(invite.id) if invite is not None else None,
                    after={"invite_id": str(invite.id) if invite is not None else None},
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
                db.commit()
                response = JSONResponse({"ok": True, "next": "totp"})
                _set_session_cookies(response, cfg, sess, raw_token)
                return response
            if auth.enrolment_pending:
                db.commit()
                return JSONResponse({"ok": True, "next": "totp"})
            revoked = _revoke_other_sessions(
                db, user_id=user_id, keep_session_id=auth.session_id
            )
            if revoked:
                write_audit(
                    db,
                    tenant_id=tenant_id,
                    actor_type="user",
                    actor_id=str(user_id),
                    action="auth.sessions_revoked",
                    after={"count": revoked, "session_id": str(auth.session_id)},
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
            db.commit()
            return JSONResponse({"ok": True})

    @app.post("/auth/passkey/login/begin", name="passkey_login_begin")
    async def passkey_login_begin(request: Request):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=None)
        email = payload.get("email")
        if not isinstance(email, str) or "@" not in email:
            with Session(engine) as db:
                _check_locked(
                    db, cfg, user_id=None, email_hash=None, ip=_request_ip(request)
                )
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=None,
                    method="passkey", reason="malformed_body", status_code=400,
                    error="login_failed",
                )
        email_hash = cipher.email_hash(email)
        with Session(engine) as db:
            user = find_user_by_email(db, cipher=cipher, email=email)
            active_user_id = (
                user.id if user is not None and user.status == "active" else None
            )
            _check_locked(
                db, cfg, user_id=active_user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            if user is None or user.status != "active":
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=email_hash,
                    method="passkey", reason="unknown_user", status_code=400,
                    error="login_failed",
                )
            credentials = list(
                db.scalars(
                    select(PasskeyCredential).where(PasskeyCredential.user_id == user.id)
                ).all()
            )
            if not credentials:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="passkey", reason="no_passkey", status_code=400,
                    error="login_failed",
                )
            challenge_row, raw_challenge = _create_challenge(
                db, purpose="passkey_login", user_id=user.id
            )
            options = passkey_lib.authentication_options(
                rp_id=cfg.rp_id,
                challenge=raw_challenge,
                allow_credentials=[
                    (cred.credential_id, cred.transports) for cred in credentials
                ],
            )
            challenge_id = str(challenge_row.id)
            db.commit()
            return JSONResponse(
                {"challenge_id": challenge_id, "publicKey": options},
                headers={"Cache-Control": "no-store"},
            )

    @app.post("/auth/passkey/login/complete", name="passkey_login_complete")
    async def passkey_login_complete(request: Request):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        payload = await require_csrf(request, auth=None)
        challenge_id = _parse_uuid(payload.get("challenge_id"))
        credential = payload.get("credential")
        tenant_slug = (
            payload.get("tenant_slug")
            if isinstance(payload.get("tenant_slug"), str)
            else None
        )
        if challenge_id is None or not isinstance(credential, dict):
            with Session(engine) as db:
                _check_locked(
                    db, cfg, user_id=None, email_hash=None, ip=_request_ip(request)
                )
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=None,
                    method="passkey", reason="malformed_body",
                )
        now = clock.now()
        with Session(engine) as db:
            challenge = _consume_challenge(
                db, challenge_id, purpose="passkey_login"
            )
            if challenge is None or challenge.user_id is None:
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=None,
                    method="passkey", reason="invalid_challenge",
                )
            user = db.get(User, challenge.user_id)
            email_hash = user.email_hash if user is not None else None
            active_user_id = (
                user.id if user is not None and user.status == "active" else None
            )
            _check_locked(
                db, cfg, user_id=active_user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            if user is None or user.status != "active":
                _failure_response(
                    db, request, cfg, user_id=challenge.user_id, email_hash=email_hash,
                    method="passkey", reason="unknown_user",
                )
            credential_id = _decode_credential_id(credential)
            passkey_row = db.scalar(
                select(PasskeyCredential).where(
                    PasskeyCredential.user_id == user.id,
                    PasskeyCredential.credential_id == credential_id,
                )
            )
            if passkey_row is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="passkey", reason="unknown_credential",
                )
            try:
                verified = passkey_lib.verify_authentication(
                    credential=credential,
                    expected_challenge=passkey_lib.decode_challenge(challenge.challenge),
                    expected_origin=cfg.origin,
                    expected_rp_id=cfg.rp_id,
                    credential_public_key=passkey_row.public_key,
                    credential_current_sign_count=passkey_row.sign_count,
                )
            except Exception:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="passkey", reason="verification_failed",
                )
            if passkey_row.sign_count > 0 and verified.new_sign_count <= passkey_row.sign_count:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="passkey", reason="counter_regression",
                )
            passkey_row.sign_count = verified.new_sign_count
            passkey_row.last_used_at = now
            tenant, membership, resolution_error = _resolve_login_tenant(
                db, user_id=user.id, tenant_slug=tenant_slug
            )
            if tenant is None or membership is None:
                # The factor succeeded: consume the factor state but do not count this
                # as a login failure or lockout attempt.
                db.commit()
                if resolution_error == "tenant_required":
                    raise AuthError(400, "tenant_required", message="Choose a workspace.")
                raise AuthError(
                    400, "login_failed", message="No active workspace is available."
                )
            return _login_success(
                db, request, cfg, user=user, tenant=tenant, membership=membership,
                method="passkey", email_hash=email_hash or "",
            )

    # ------------------------------------------------------------ TOTP / recovery
    @app.get("/auth/totp/setup", name="totp_setup_page")
    def totp_setup_page(request: Request, auth: AuthContext = Depends(require_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        now = clock.now()
        with Session(engine) as db:
            row = _load_totp(db, auth.user_id)
        if (
            row is not None
            and row.confirmed_at is not None
            and not auth.enrolment_pending
            and (auth.elevated_until is None or now >= auth.elevated_until)
        ):
            raise AuthError(
                403,
                "step_up_required",
                next_url=f"{cfg.root_path}/auth/totp/setup",
            )
        secret = None
        uri = None
        qr_svg_url = None
        if row is not None and row.confirmed_at is None:
            secret = _decrypt_totp(cipher, row)
            uri = totp.provisioning_uri(secret, email=auth.user_email)
            qr_svg_url = f"{cfg.root_path}/auth/totp/qr.svg"
        return _render(
            request, "auth/totp_setup.html", auth=auth,
            page_title="Set up two-factor authentication",
            secret=secret, otpauth_uri=uri, qr_svg_url=qr_svg_url,
        )

    @app.post("/auth/totp/setup", name="totp_setup")
    async def totp_setup(request: Request, auth: AuthContext = Depends(require_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        await require_csrf(request, auth=auth)
        now = clock.now()
        with Session(engine) as db:
            existing = _load_totp(db, auth.user_id)
            if (
                existing is not None
                and existing.confirmed_at is not None
                and not auth.enrolment_pending
                and (auth.elevated_until is None or now >= auth.elevated_until)
            ):
                raise AuthError(403, "step_up_required")
            secret = totp.generate_secret()
            _store_totp_secret(db, cfg, cipher, user_id=auth.user_id, secret=secret)
            write_audit(
                db, tenant_id=auth.tenant_id, actor_type="user",
                actor_id=str(auth.user_id), action="auth.totp_setup_started",
                after={"factor": "totp", "session_id": str(auth.session_id)},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            db.commit()
        uri = totp.provisioning_uri(secret, email=auth.user_email)
        qr_svg_url = f"{cfg.root_path}/auth/totp/qr.svg"
        accept = request.headers.get("accept", "")
        wants_json = request.headers.get("content-type", "").startswith(
            "application/json"
        ) or ("application/json" in accept and "text/html" not in accept)
        if wants_json:
            return JSONResponse(
                {"ok": True, "otpauth_uri": uri, "secret": secret, "qr_svg_url": qr_svg_url},
                headers={"Cache-Control": "no-store"},
            )
        return _render(
            request, "auth/totp_setup.html", auth=auth,
            page_title="Set up two-factor authentication",
            secret=secret, otpauth_uri=uri, qr_svg_url=qr_svg_url,
        )

    @app.get("/auth/totp/qr.svg", name="totp_qr")
    def totp_qr(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine) as db:
            row = _load_totp(db, auth.user_id)
            if row is None or row.confirmed_at is not None:
                raise AuthError(404, "not_found", message="Not found.")
            secret = _decrypt_totp(cipher, row)
        svg = _qr_svg(totp.provisioning_uri(secret, email=auth.user_email))
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/auth/totp/confirm", name="totp_confirm")
    async def totp_confirm(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        code = payload.get("code")
        if not isinstance(code, str):
            raise AuthError(400, "totp_failed")
        now = clock.now()
        with Session(engine) as db:
            row = _load_totp(db, auth.user_id)
            if row is None or row.confirmed_at is not None:
                raise AuthError(400, "totp_failed")
            secret = _decrypt_totp(cipher, row)
            matched_step = totp.verify_totp(secret, code, now=now)
            if matched_step is None:
                raise AuthError(400, "totp_failed")
            advanced = db.execute(
                update(TotpSecret)
                .where(
                    TotpSecret.id == row.id,
                    TotpSecret.confirmed_at.is_(None),
                    (TotpSecret.last_used_step.is_(None))
                    | (TotpSecret.last_used_step < matched_step),
                )
                .values(
                    confirmed_at=now, last_used_step=matched_step, updated_at=now
                )
                .returning(TotpSecret.id)
            ).scalar_one_or_none()
            if advanced is None:
                db.rollback()
                raise AuthError(400, "totp_failed")
            db.execute(
                update(RecoveryCode)
                .where(
                    RecoveryCode.user_id == auth.user_id,
                    RecoveryCode.used_at.is_(None),
                )
                .values(used_at=now)
            )
            codes = recovery.generate_codes(10)
            for code_value in codes:
                db.add(
                    RecoveryCode(
                        id=uuid4(),
                        user_id=auth.user_id,
                        code_hash=recovery.hash_code(code_value),
                    )
                )
            db.flush()
            write_audit(
                db, tenant_id=auth.tenant_id, actor_type="user",
                actor_id=str(auth.user_id), action="auth.totp_confirmed",
                after={"factor": "totp", "session_id": str(auth.session_id)},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            if auth.enrolment_pending:
                invite = db.get(Invite, auth.invite_id) if auth.invite_id is not None else None
                if (
                    invite is None
                    or invite.used_at is not None
                    or invite.revoked_at is not None
                    or invite.expires_at <= now
                ):
                    db.rollback()
                    raise AuthError(400, "totp_failed")
                invite.used_at = now
                sess = db.get(AuthSession, auth.session_id)
                if sess is None:
                    db.rollback()
                    raise AuthError(400, "totp_failed")
                sess.enrolment_pending = False
                revoked = _revoke_other_sessions(
                    db, user_id=auth.user_id, keep_session_id=auth.session_id
                )
                write_audit(
                    db, tenant_id=auth.tenant_id, actor_type="user",
                    actor_id=str(auth.user_id), action="invite.redeemed",
                    target_type="invite", target_id=str(invite.id),
                    after={"invite_id": str(invite.id)},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
                write_audit(
                    db, tenant_id=auth.tenant_id, actor_type="user",
                    actor_id=str(auth.user_id), action="auth.enrolment_completed",
                    after={"enrolment_pending": False, "session_id": str(auth.session_id)},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
                if revoked:
                    write_audit(
                        db, tenant_id=auth.tenant_id, actor_type="user",
                        actor_id=str(auth.user_id), action="auth.sessions_revoked",
                        after={"count": revoked, "session_id": str(auth.session_id)},
                        ip=_request_ip(request), user_agent=_user_agent(request),
                    )
            else:
                revoked = _revoke_other_sessions(
                    db, user_id=auth.user_id, keep_session_id=auth.session_id
                )
                if revoked:
                    write_audit(
                        db, tenant_id=auth.tenant_id, actor_type="user",
                        actor_id=str(auth.user_id), action="auth.sessions_revoked",
                        after={"count": revoked, "session_id": str(auth.session_id)},
                        ip=_request_ip(request), user_agent=_user_agent(request),
                    )
            db.commit()
            return JSONResponse(
                {"ok": True, "recovery_codes": codes},
                headers={"Cache-Control": "no-store"},
            )

    @app.post("/auth/totp/login", name="totp_login")
    async def totp_login(request: Request):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=None)
        email = payload.get("email")
        code = payload.get("code")
        if not isinstance(email, str) or "@" not in email or not isinstance(code, str):
            valid_email = isinstance(email, str) and "@" in email
            with Session(engine) as db:
                _check_locked(
                    db, cfg, user_id=None,
                    email_hash=cipher.email_hash(email) if valid_email else None,
                    ip=_request_ip(request),
                )
                _failure_response(
                    db, request, cfg, user_id=None,
                    email_hash=cipher.email_hash(email) if valid_email else None,
                    method="totp", reason="malformed_body",
                )
        email_hash = cipher.email_hash(email)
        tenant_slug = (
            payload.get("tenant_slug")
            if isinstance(payload.get("tenant_slug"), str)
            else None
        )
        now = clock.now()
        with Session(engine) as db:
            user = find_user_by_email(db, cipher=cipher, email=email)
            active_user_id = (
                user.id if user is not None and user.status == "active" else None
            )
            _check_locked(
                db, cfg, user_id=active_user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            if user is None or user.status != "active":
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=email_hash,
                    method="totp", reason="unknown_user",
                )
            row = _load_totp(db, user.id)
            if row is None or row.confirmed_at is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="totp", reason="totp_not_enrolled",
                )
            secret = _decrypt_totp(cipher, row)
            matched_step = totp.verify_totp(secret, code, now=now)
            if matched_step is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="totp", reason="invalid_code",
                )
            advanced = db.execute(
                update(TotpSecret)
                .where(
                    TotpSecret.id == row.id,
                    TotpSecret.confirmed_at.is_not(None),
                    (TotpSecret.last_used_step.is_(None))
                    | (TotpSecret.last_used_step < matched_step),
                )
                .values(last_used_step=matched_step, updated_at=now)
                .returning(TotpSecret.id)
            ).scalar_one_or_none()
            if advanced is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="totp", reason="replay",
                )
            tenant, membership, resolution_error = _resolve_login_tenant(
                db, user_id=user.id, tenant_slug=tenant_slug
            )
            if tenant is None or membership is None:
                # Factor succeeded but no usable workspace: consume the code step
                # without counting a login failure or lockout attempt.
                db.commit()
                if resolution_error == "tenant_required":
                    raise AuthError(400, "tenant_required", message="Choose a workspace.")
                raise AuthError(
                    400, "login_failed", message="No active workspace is available."
                )
            return _login_success(
                db, request, cfg, user=user, tenant=tenant, membership=membership,
                method="totp", email_hash=email_hash,
            )

    @app.post("/auth/recovery/login", name="recovery_login")
    async def recovery_login(request: Request):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=None)
        email = payload.get("email")
        code = payload.get("code")
        if not isinstance(email, str) or "@" not in email or not isinstance(code, str):
            valid_email = isinstance(email, str) and "@" in email
            with Session(engine) as db:
                _check_locked(
                    db, cfg, user_id=None,
                    email_hash=cipher.email_hash(email) if valid_email else None,
                    ip=_request_ip(request),
                )
                _failure_response(
                    db, request, cfg, user_id=None,
                    email_hash=cipher.email_hash(email) if valid_email else None,
                    method="recovery", reason="malformed_body",
                )
        email_hash = cipher.email_hash(email)
        tenant_slug = (
            payload.get("tenant_slug")
            if isinstance(payload.get("tenant_slug"), str)
            else None
        )
        now = clock.now()
        with Session(engine) as db:
            user = find_user_by_email(db, cipher=cipher, email=email)
            active_user_id = (
                user.id if user is not None and user.status == "active" else None
            )
            _check_locked(
                db, cfg, user_id=active_user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            if user is None or user.status != "active":
                _failure_response(
                    db, request, cfg, user_id=None, email_hash=email_hash,
                    method="recovery", reason="unknown_user",
                )
            rows = list(
                db.scalars(
                    select(RecoveryCode).where(
                        RecoveryCode.user_id == user.id,
                        RecoveryCode.used_at.is_(None),
                    )
                ).all()
            )
            matched = next(
                (row for row in rows if recovery.verify_code(code, row.code_hash)), None
            )
            if matched is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="recovery", reason="invalid_code",
                )
            consumed = db.execute(
                update(RecoveryCode)
                .where(
                    RecoveryCode.id == matched.id,
                    RecoveryCode.used_at.is_(None),
                )
                .values(used_at=now)
                .returning(RecoveryCode.id)
            ).scalar_one_or_none()
            if consumed is None:
                _failure_response(
                    db, request, cfg, user_id=user.id, email_hash=email_hash,
                    method="recovery", reason="reused",
                )
            tenant, membership, resolution_error = _resolve_login_tenant(
                db, user_id=user.id, tenant_slug=tenant_slug
            )
            if tenant is None or membership is None:
                db.commit()
                if resolution_error == "tenant_required":
                    raise AuthError(400, "tenant_required", message="Choose a workspace.")
                raise AuthError(
                    400, "login_failed", message="No active workspace is available."
                )
            revoked = _revoke_all_sessions(db, user_id=user.id, reason="recovery_used")
            write_audit(
                db, tenant_id=tenant.id, actor_type="user", actor_id=str(user.id),
                action="auth.recovery_used",
                after={"method": "recovery", "factor": "recovery"},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            if revoked:
                write_audit(
                    db, tenant_id=tenant.id, actor_type="user", actor_id=str(user.id),
                    action="auth.sessions_revoked",
                    after={"count": revoked, "context": "recovery"},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
            return _login_success(
                db, request, cfg, user=user, tenant=tenant, membership=membership,
                method="recovery", email_hash=email_hash,
            )

    @app.get("/auth/recovery-codes", name="recovery_codes_page")
    def recovery_codes_page(request: Request, auth: AuthContext = Depends(require_auth)):
        return _render(
            request, "auth/recovery_codes.html", auth=auth,
            page_title="Recovery codes", recovery_codes=None,
        )

    # ----------------------------------------------------------------- step-up
    @app.get("/auth/step-up", name="step_up_page")
    def step_up_page(request: Request, auth: AuthContext = Depends(require_auth)):
        next_url = _safe_next_url(request.query_params.get("next"))
        return _render(
            request, "auth/step_up.html", auth=auth,
            page_title="Confirm your identity", next_url=next_url,
        )

    @app.post("/auth/step-up", name="step_up")
    async def step_up(request: Request, auth: AuthContext = Depends(require_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        method = payload.get("method")
        code = payload.get("code")
        now = clock.now()
        email_hash = cipher.email_hash(auth.user_email)
        with Session(engine) as db:
            _check_locked(
                db, cfg, user_id=auth.user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            if method not in ("totp", "recovery") or not isinstance(code, str):
                attempt_method = "recovery" if method == "recovery" else "totp"
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method=attempt_method, reason="malformed_step_up",
                    tenant_id=auth.tenant_id, status_code=400,
                    error=(
                        "recovery_failed" if attempt_method == "recovery" else "totp_failed"
                    ),
                )
            recovery_step_up = method == "recovery"
            if method == "totp":
                row = _load_totp(db, auth.user_id)
                if row is None or row.confirmed_at is None:
                    _failure_response(
                        db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                        method="totp", reason="step_up_not_enrolled",
                        tenant_id=auth.tenant_id, status_code=400, error="totp_failed",
                    )
                secret = _decrypt_totp(cipher, row)
                matched_step = totp.verify_totp(secret, code, now=now)
                if matched_step is None:
                    _failure_response(
                        db, request, cfg, user_id=auth.user_id,
                        email_hash=email_hash,
                        method="totp", reason="step_up_invalid", tenant_id=auth.tenant_id,
                        status_code=400, error="totp_failed",
                    )
                advanced = db.execute(
                    update(TotpSecret)
                    .where(
                        TotpSecret.id == row.id,
                        TotpSecret.confirmed_at.is_not(None),
                        (TotpSecret.last_used_step.is_(None))
                        | (TotpSecret.last_used_step < matched_step),
                    )
                    .values(last_used_step=matched_step, updated_at=now)
                    .returning(TotpSecret.id)
                ).scalar_one_or_none()
                if advanced is None:
                    _failure_response(
                        db, request, cfg, user_id=auth.user_id,
                        email_hash=email_hash,
                        method="totp", reason="step_up_replay", tenant_id=auth.tenant_id,
                        status_code=400, error="totp_failed",
                    )
            else:
                rows = list(
                    db.scalars(
                        select(RecoveryCode).where(
                            RecoveryCode.user_id == auth.user_id,
                            RecoveryCode.used_at.is_(None),
                        )
                    ).all()
                )
                matched = next(
                    (row for row in rows if recovery.verify_code(code, row.code_hash)), None
                )
                if matched is None:
                    _failure_response(
                        db, request, cfg, user_id=auth.user_id,
                        email_hash=email_hash,
                        method="recovery", reason="step_up_invalid", tenant_id=auth.tenant_id,
                        status_code=400, error="recovery_failed",
                    )
                consumed = db.execute(
                    update(RecoveryCode)
                    .where(
                        RecoveryCode.id == matched.id,
                        RecoveryCode.used_at.is_(None),
                    )
                    .values(used_at=now)
                    .returning(RecoveryCode.id)
                ).scalar_one_or_none()
                if consumed is None:
                    _failure_response(
                        db, request, cfg, user_id=auth.user_id,
                        email_hash=email_hash,
                        method="recovery", reason="step_up_reuse", tenant_id=auth.tenant_id,
                        status_code=400, error="recovery_failed",
                    )
            sess = db.get(AuthSession, auth.session_id)
            if sess is None or sess.revoked_at is not None:
                raise AuthError(401, "not_authenticated")
            sess.elevated_until = min(now + cfg.step_up, sess.absolute_expires_at)
            if recovery_step_up:
                revoked = _revoke_other_sessions(
                    db, user_id=auth.user_id, keep_session_id=auth.session_id
                )
                write_audit(
                    db, tenant_id=auth.tenant_id, actor_type="user",
                    actor_id=str(auth.user_id), action="auth.recovery_used",
                    after={"method": "recovery", "factor": "recovery"},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
                if revoked:
                    write_audit(
                        db, tenant_id=auth.tenant_id, actor_type="user",
                        actor_id=str(auth.user_id), action="auth.sessions_revoked",
                        after={"count": revoked, "session_id": str(auth.session_id),
                               "context": "recovery_step_up"},
                        ip=_request_ip(request), user_agent=_user_agent(request),
                    )
            write_audit(
                db, tenant_id=auth.tenant_id, actor_type="user", actor_id=str(auth.user_id),
                action="auth.step_up",
                after={"method": method, "session_id": str(auth.session_id)},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            db.commit()
            return JSONResponse({"ok": True})

    @app.post("/auth/step-up/passkey/begin", name="step_up_passkey_begin")
    async def step_up_passkey_begin(request: Request, auth: AuthContext = Depends(require_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        await require_csrf(request, auth=auth)
        with Session(engine) as db:
            _check_locked(
                db, request.app.state.cfg, user_id=auth.user_id,
                email_hash=request.app.state.cipher.email_hash(auth.user_email),
                ip=_request_ip(request),
            )
            credentials = list(
                db.scalars(
                    select(PasskeyCredential).where(
                        PasskeyCredential.user_id == auth.user_id
                    )
                ).all()
            )
            if not credentials:
                raise AuthError(400, "passkey_failed")
            challenge_row, raw_challenge = _create_challenge(
                db, purpose="step_up_passkey", user_id=auth.user_id
            )
            options = passkey_lib.authentication_options(
                rp_id=cfg.rp_id,
                challenge=raw_challenge,
                allow_credentials=[
                    (cred.credential_id, cred.transports) for cred in credentials
                ],
            )
            challenge_id = str(challenge_row.id)
            db.commit()
            return JSONResponse(
                {"challenge_id": challenge_id, "publicKey": options},
                headers={"Cache-Control": "no-store"},
            )

    @app.post("/auth/step-up/passkey/complete", name="step_up_passkey_complete")
    async def step_up_passkey_complete(request: Request, auth: AuthContext = Depends(require_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        challenge_id = _parse_uuid(payload.get("challenge_id"))
        credential = payload.get("credential")
        email_hash = cipher.email_hash(auth.user_email)
        if challenge_id is None or not isinstance(credential, dict):
            with Session(engine) as db:
                _check_locked(
                    db, cfg, user_id=auth.user_id, email_hash=email_hash,
                    ip=_request_ip(request),
                )
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method="passkey", reason="malformed_step_up",
                    tenant_id=auth.tenant_id, status_code=400, error="passkey_failed",
                )
        now = clock.now()
        with Session(engine) as db:
            _check_locked(
                db, cfg, user_id=auth.user_id, email_hash=email_hash,
                ip=_request_ip(request),
            )
            challenge = _consume_challenge(
                db, challenge_id, purpose="step_up_passkey", user_id=auth.user_id
            )
            if challenge is None:
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method="passkey", reason="step_up_invalid_challenge",
                    tenant_id=auth.tenant_id, status_code=400, error="passkey_failed",
                )
            credential_id = _decode_credential_id(credential)
            passkey_row = db.scalar(
                select(PasskeyCredential).where(
                    PasskeyCredential.user_id == auth.user_id,
                    PasskeyCredential.credential_id == credential_id,
                )
            )
            if passkey_row is None:
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method="passkey", reason="step_up_unknown_credential",
                    tenant_id=auth.tenant_id, status_code=400, error="passkey_failed",
                )
            try:
                verified = passkey_lib.verify_authentication(
                    credential=credential,
                    expected_challenge=passkey_lib.decode_challenge(challenge.challenge),
                    expected_origin=cfg.origin,
                    expected_rp_id=cfg.rp_id,
                    credential_public_key=passkey_row.public_key,
                    credential_current_sign_count=passkey_row.sign_count,
                )
            except Exception:
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method="passkey", reason="step_up_verification_failed",
                    tenant_id=auth.tenant_id, status_code=400, error="passkey_failed",
                )
            if passkey_row.sign_count > 0 and verified.new_sign_count <= passkey_row.sign_count:
                _failure_response(
                    db, request, cfg, user_id=auth.user_id, email_hash=email_hash,
                    method="passkey", reason="step_up_counter_regression",
                    tenant_id=auth.tenant_id, status_code=400, error="passkey_failed",
                )
            passkey_row.sign_count = verified.new_sign_count
            passkey_row.last_used_at = now
            sess = db.get(AuthSession, auth.session_id)
            if sess is None or sess.revoked_at is not None:
                raise AuthError(401, "not_authenticated")
            sess.elevated_until = min(now + cfg.step_up, sess.absolute_expires_at)
            write_audit(
                db, tenant_id=auth.tenant_id, actor_type="user", actor_id=str(auth.user_id),
                action="auth.step_up",
                after={"method": "passkey", "session_id": str(auth.session_id)},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            db.commit()
            return JSONResponse({"ok": True})

    # --------------------------------------------------------------- sessions
    @app.get("/account/sessions", name="sessions_page")
    def sessions_page(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        with Session(engine) as db:
            rows = list(
                db.scalars(
                    select(AuthSession)
                    .where(
                        AuthSession.user_id == auth.user_id,
                        AuthSession.tenant_id == auth.tenant_id,
                        AuthSession.revoked_at.is_(None),
                    )
                    .order_by(AuthSession.created_at.desc())
                ).all()
            )
            sessions = [
                {
                    "id": str(row.id),
                    "created_at": row.created_at.isoformat(),
                    "last_seen_at": row.last_seen_at.isoformat(),
                    "ip": str(row.ip) if row.ip is not None else None,
                    "user_agent": row.user_agent,
                    "current": row.id == auth.session_id,
                }
                for row in rows
            ]
        return _render(
            request, "account/sessions.html", auth=auth,
            page_title="Sessions", sessions=sessions,
        )

    @app.post("/auth/sessions/{session_id}/revoke", name="session_revoke")
    async def session_revoke(
        request: Request, session_id: str, auth: AuthContext = Depends(require_auth)
    ):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        await require_csrf(request, auth=auth)
        target_id = _parse_uuid(session_id)
        now = clock.now()
        with Session(engine) as db:
            target = db.get(AuthSession, target_id) if target_id is not None else None
            if (
                target is None
                or target.user_id != auth.user_id
                or target.tenant_id != auth.tenant_id
            ):
                raise AuthError(404, "not_found", force_html=True, message="Session not found.")
            is_current = target.id == auth.session_id
            if not is_current and (
                auth.elevated_until is None or now >= auth.elevated_until
            ):
                raise AuthError(
                    403, "step_up_required", force_html=True,
                    next_url=f"{cfg.root_path}/account/sessions",
                )
            if target.revoked_at is None:
                target.revoked_at = now
                target.revoked_reason = "user_revoked"
                write_audit(
                    db, tenant_id=auth.tenant_id, actor_type="user",
                    actor_id=str(auth.user_id), action="auth.session_revoked",
                    target_type="session", target_id=str(target.id),
                    after={"session_id": str(target.id), "method": "session"},
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
                db.commit()
            if is_current:
                response = _redirect(request, "/login")
                _clear_cookies(response, cfg)
                return response
            return _redirect(request, "/account/sessions")

    @app.post("/auth/sessions/revoke-all", name="sessions_revoke_all")
    async def sessions_revoke_all(request: Request, auth: AuthContext = Depends(require_step_up)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        await require_csrf(request, auth=auth)
        with Session(engine) as db:
            count = _revoke_all_sessions(db, user_id=auth.user_id, reason="user_revoke_all")
            write_audit(
                db, tenant_id=auth.tenant_id, actor_type="user", actor_id=str(auth.user_id),
                action="auth.sessions_revoked",
                after={"count": count, "session_id": str(auth.session_id), "context": "revoke_all"},
                ip=_request_ip(request), user_agent=_user_agent(request),
            )
            db.commit()
        response = _redirect(request, "/login")
        _clear_cookies(response, cfg)
        return response

    @app.post("/auth/logout", name="logout")
    async def logout(request: Request, auth: AuthContext | None = Depends(optional_auth)):
        cfg = request.app.state.cfg
        engine = request.app.state.engine
        await require_csrf(request, auth=auth)
        if auth is not None:
            with Session(engine) as db:
                sess = db.get(AuthSession, auth.session_id)
                if sess is not None and sess.revoked_at is None:
                    sess.revoked_at = clock.now()
                    sess.revoked_reason = "logout"
                    write_audit(
                        db, tenant_id=auth.tenant_id, actor_type="user",
                        actor_id=str(auth.user_id), action="auth.logout",
                        target_type="session", target_id=str(auth.session_id),
                        after={"session_id": str(auth.session_id)},
                        ip=_request_ip(request), user_agent=_user_agent(request),
                    )
                    db.commit()
        response = _redirect(request, "/login")
        _clear_cookies(response, cfg)
        return response

    # --------------------------------------------------------------- G3 helpers
    def _g3_prefers_json(request: Request) -> bool:
        content_type = request.headers.get("content-type", "")
        accept = request.headers.get("accept", "")
        if "application/json" in accept and "text/html" not in accept:
            return True
        return content_type.startswith("application/json")

    def _g3_step_up(
        request: Request,
        auth: AuthContext,
        payload: dict[str, Any],
        default_path: str,
    ) -> None:
        """Enforce step-up for sensitive G3 posts, returning to a safe same-origin page."""
        cfg = request.app.state.cfg
        next_url: str | None = None
        candidate = payload.get("next")
        if isinstance(candidate, str):
            safe = _safe_next_url(candidate)
            if safe is not None and (
                not cfg.root_path
                or safe == cfg.root_path
                or safe.startswith(cfg.root_path + "/")
            ):
                next_url = safe
        if next_url is None:
            next_url = f"{cfg.root_path}{default_path}"
        if (
            auth.enrolment_pending
            or auth.elevated_until is None
            or clock.now() >= auth.elevated_until
        ):
            raise AuthError(
                403,
                "step_up_required",
                message="Confirm your identity to continue.",
                next_url=next_url,
            )

    def _g3_page_url(request: Request, path: str, page: int, **params: Any) -> str:
        cfg = request.app.state.cfg
        query: dict[str, Any] = {"page": page}
        for key, value in params.items():
            if value is not None and value != "":
                query[key] = value
        return f"{cfg.root_path}{path}?{urlencode(query)}"

    def _g3_pagination(
        request: Request, total: int, size: int, path: str, **params: Any
    ) -> dict[str, Any]:
        info = g3.clamp_pagination(request.query_params.get("page"), total, size)
        info["prev_url"] = (
            _g3_page_url(request, path, info["page"] - 1, **params)
            if info["page"] > 1
            else None
        )
        info["next_url"] = (
            _g3_page_url(request, path, info["page"] + 1, **params)
            if info["page"] < info["pages"]
            else None
        )
        return info

    def _g3_audit(
        db: Session,
        request: Request,
        auth: AuthContext,
        action: str,
        *,
        target_type: str,
        target_id: str,
        before: dict[str, Any] | None = None,
        after: dict[str, Any] | None = None,
    ) -> None:
        write_audit(
            db,
            tenant_id=auth.tenant_id,
            actor_type="user",
            actor_id=str(auth.user_id),
            action=action,
            target_type=target_type,
            target_id=target_id,
            before=before,
            after=after,
            ip=_request_ip(request),
            user_agent=_user_agent(request),
        )

    def _g3_ok(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
        payload: dict[str, Any] = {"ok": True}
        payload.update(body)
        return JSONResponse(
            payload, status_code=status_code, headers={"Cache-Control": "no-store"}
        )

    def _g3_modules() -> list[dict[str, Any]]:
        return [meta.as_dict() for meta in compliance_modules.available_modules().values()]

    def _g3_policy_dict(
        policy: CompliancePolicy, *, list_count: int | None = None
    ) -> dict[str, Any]:
        return {
            "id": str(policy.id),
            "name": policy.name,
            "module_id": policy.module_id,
            "module_version": policy.module_version,
            "module_contract_version": policy.module_contract_version,
            "strictness": policy.strictness,
            "sticky_mark": policy.sticky_mark,
            "disabled": policy.disabled_at is not None,
            "list_count": list_count,
        }

    def _g3_assignable_policies(repo: Any) -> list[dict[str, Any]]:
        available = compliance_modules.available_modules()
        rows = repo.all(CompliancePolicy, CompliancePolicy.disabled_at.is_(None))
        result: list[dict[str, Any]] = []
        for policy in rows:
            meta = available.get(policy.module_id)
            if meta is not None and meta.version == policy.module_version:
                result.append(_g3_policy_dict(policy))
        result.sort(key=lambda item: (item["name"].lower(), item["id"]))
        return result

    def _g3_list_dict(
        repo: Any,
        list_row: List,
        *,
        policy: CompliancePolicy | None = None,
        member_count: int | None = None,
    ) -> dict[str, Any]:
        if policy is None and list_row.policy_id is not None:
            policy = repo.get(CompliancePolicy, list_row.policy_id)
        if member_count is None:
            member_count = repo.count(
                ListMembership, ListMembership.list_id == list_row.id
            )
        return {
            "id": str(list_row.id),
            "name": list_row.name,
            "policy_id": str(list_row.policy_id) if list_row.policy_id else None,
            "policy_name": policy.name if policy is not None else None,
            "policy": _g3_policy_dict(policy) if policy is not None else None,
            "module_id": policy.module_id if policy is not None else None,
            "module_version": policy.module_version if policy is not None else None,
            "strictness": policy.strictness if policy is not None else None,
            "sticky_mark": policy.sticky_mark if policy is not None else None,
            "member_count": member_count,
        }

    def _g3_contact_dict(cipher: FieldCipher, contact: Contact) -> dict[str, Any]:
        def decrypt(value: bytes | None, column: str) -> str | None:
            if value is None:
                return None
            return cipher.decrypt(
                value,
                tenant_id=contact.tenant_id,
                table="contacts",
                column=column,
                row_id=contact.id,
            )

        return {
            "id": str(contact.id),
            "contact_id": str(contact.id),
            "email": decrypt(contact.email_enc, "email_enc"),
            "first_name": decrypt(contact.first_name_enc, "first_name_enc"),
            "last_name": decrypt(contact.last_name_enc, "last_name_enc"),
            "company": decrypt(contact.company_enc, "company_enc"),
            "country": contact.country,
        }

    def _g3_contact_by_email(
        repo: Any, cipher: FieldCipher, email: str
    ) -> Contact | None:
        return repo.session.scalar(
            repo.select(Contact, Contact.email_hash == cipher.email_hash(email)).limit(1)
        )

    # ------------------------------------------------------------------- lists
    @app.get("/lists", name="lists_index")
    def lists_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            total = repo.count(List)
            info = _g3_pagination(request, total, g3.PAGE_SIZE_LISTS, "/lists")
            rows = db.scalars(
                select(List)
                .where(List.tenant_id == repo.tenant_id)
                .order_by(List.created_at, List.id)
                .offset(info["offset"])
                .limit(info["limit"])
            ).all()
            lists = [_g3_list_dict(repo, row) for row in rows]
            policies = _g3_assignable_policies(repo)
        return _render(
            request,
            "lists/index.html",
            auth=auth,
            page_title="Lists",
            notice=g3.safe_notice(request.query_params.get("notice")),
            lists=lists,
            policies=policies,
            **info,
        )

    @app.post("/lists", name="list_create")
    async def list_create(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        name, name_errors = g3.validate_name(payload.get("name"))
        if name_errors or name is None:
            raise AuthError(
                422, "validation_failed", message="Check the list name.",
                fields=["name"],
            )
        policy_raw = payload.get("policy_id")
        policy_uuid: UUID | None = None
        if isinstance(policy_raw, str) and policy_raw.strip():
            policy_uuid = _parse_uuid(policy_raw.strip())
            if policy_uuid is None:
                raise AuthError(404, "not_found", message="Not found.")
        elif policy_raw not in (None, ""):
            raise AuthError(404, "not_found", message="Not found.")
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            policy: CompliancePolicy | None = None
            if policy_uuid is not None:
                policy = repo.get(CompliancePolicy, policy_uuid)
                if policy is None:
                    raise AuthError(404, "not_found", message="Not found.")
                if policy.disabled_at is not None:
                    raise AuthError(
                        409, "policy_disabled", message="That policy is disabled."
                    )
                if (
                    compliance_modules.get_module_metadata(
                        policy.module_id, version=policy.module_version
                    )
                    is None
                ):
                    raise AuthError(
                        422,
                        "module_unavailable",
                        message="That compliance module is not available.",
                    )
            list_row = repo.add_list(name)
            if policy is not None:
                repo.attach_policy(
                    list_row.id,
                    policy.id,
                    actor_type="user",
                    actor_id=auth.user_id,
                    ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
            _g3_audit(
                db, request, auth, "list.create",
                target_type="list", target_id=str(list_row.id),
                after={
                    "list_id": str(list_row.id),
                    "policy_id": str(policy.id) if policy is not None else None,
                },
            )
            db.commit()
            body = _g3_list_dict(repo, list_row, policy=policy, member_count=0)
        if wants_json:
            return _g3_ok({"id": body["id"], "list": body}, status_code=201)
        return _redirect(request, f"/lists/{body['id']}?notice=created")

    @app.get("/lists/{list_id}", name="list_detail")
    def list_detail(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        list_uuid = _parse_uuid(list_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            policy = (
                repo.get(CompliancePolicy, list_row.policy_id)
                if list_row.policy_id is not None
                else None
            )
            total = repo.count(ListMembership, ListMembership.list_id == list_row.id)
            info = _g3_pagination(
                request, total, g3.PAGE_SIZE_MEMBERS, f"/lists/{list_row.id}"
            )
            member_rows = db.scalars(
                select(Contact)
                .join(
                    ListMembership,
                    and_(
                        ListMembership.tenant_id == Contact.tenant_id,
                        ListMembership.contact_id == Contact.id,
                    ),
                )
                .where(
                    ListMembership.tenant_id == repo.tenant_id,
                    ListMembership.list_id == list_row.id,
                )
                .order_by(Contact.created_at, Contact.id)
                .offset(info["offset"])
                .limit(info["limit"])
            ).all()
            members = [_g3_contact_dict(cipher, row) for row in member_rows]
            list_dict = _g3_list_dict(
                repo, list_row, policy=policy, member_count=total
            )
            policies = _g3_assignable_policies(repo)
        return _render(
            request,
            "lists/detail.html",
            auth=auth,
            page_title=list_dict["name"],
            notice=g3.safe_notice(request.query_params.get("notice")),
            list=list_dict,
            policy=(
                _g3_policy_dict(policy) if policy is not None else None
            ),
            members=members,
            policies=policies,
            **info,
        )

    @app.post("/lists/{list_id}/rename", name="list_rename")
    async def list_rename(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        name, name_errors = g3.validate_name(payload.get("name"))
        if name_errors or name is None:
            raise AuthError(
                422, "validation_failed", message="Check the list name.",
                fields=["name"],
            )
        list_uuid = _parse_uuid(list_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            repo.update(List, list_row.id, name=name, updated_at=clock.now())
            db.refresh(list_row)
            _g3_audit(
                db, request, auth, "list.rename",
                target_type="list", target_id=str(list_row.id),
                after={"list_id": str(list_row.id)},
            )
            db.commit()
            body = _g3_list_dict(repo, list_row)
        if wants_json:
            return _g3_ok({"id": body["id"], "list": body})
        return _redirect(request, f"/lists/{body['id']}?notice=renamed")

    @app.post("/lists/{list_id}/policy", name="list_policy")
    async def list_policy(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        _g3_step_up(request, auth, payload, f"/lists/{list_id}")
        list_uuid = _parse_uuid(list_id)
        requested_raw = payload.get("policy_id")
        if isinstance(requested_raw, str):
            requested_raw = requested_raw.strip() or None
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            current = (
                repo.get(CompliancePolicy, list_row.policy_id)
                if list_row.policy_id is not None
                else None
            )
            current_policy_id = str(current.id) if current is not None else None
            current_strictness = current.strictness if current is not None else None

            def refuse(code: str, status: int, message: str) -> None:
                _g3_audit(
                    db, request, auth, "list.policy_change_refused",
                    target_type="list", target_id=str(list_row.id),
                    before={
                        "policy_id": current_policy_id,
                        "strictness": current_strictness,
                    },
                    after={
                        "list_id": str(list_row.id),
                        "policy_id": current_policy_id,
                        "requested_policy_id": (
                            str(requested_raw)
                            if isinstance(requested_raw, str)
                            else None
                        ),
                        "strictness": current_strictness,
                        "reason_code": code,
                    },
                )
                db.commit()
                raise AuthError(status, code, message=message)

            if requested_raw is None:
                if current is not None:
                    refuse(
                        "policy_clear_refused",
                        409,
                        "A policy cannot be removed from a list.",
                    )
                db.commit()
                body = _g3_list_dict(repo, list_row, policy=None)
                if wants_json:
                    return _g3_ok({"id": body["id"], "list": body})
                return _redirect(
                    request, f"/lists/{body['id']}?notice=policy_changed"
                )
            if not isinstance(requested_raw, str):
                raise AuthError(404, "not_found", message="Not found.")
            policy_uuid = _parse_uuid(requested_raw)
            policy = (
                repo.get(CompliancePolicy, policy_uuid)
                if policy_uuid is not None
                else None
            )
            if policy is None:
                raise AuthError(404, "not_found", message="Not found.")
            if policy.disabled_at is not None:
                refuse(
                    "policy_disabled", 409, "That policy is disabled."
                )
            if (
                compliance_modules.get_module_metadata(
                    policy.module_id, version=policy.module_version
                )
                is None
            ):
                refuse(
                    "module_unavailable",
                    422,
                    "That compliance module is not available.",
                )
            if (
                current is not None
                and current.id != policy.id
                and policy.strictness < current.strictness
            ):
                refuse(
                    "policy_downgrade_refused",
                    409,
                    "A list policy cannot be downgraded to a less strict policy.",
                )
            repo.attach_policy(
                list_row.id,
                policy.id,
                actor_type="user",
                actor_id=auth.user_id,
                ip=_request_ip(request),
                user_agent=_user_agent(request),
            )
            db.commit()
            body = _g3_list_dict(repo, list_row, policy=policy)
        if wants_json:
            return _g3_ok({"id": body["id"], "list": body})
        return _redirect(request, f"/lists/{body['id']}?notice=policy_changed")

    @app.get("/lists/{list_id}/delete", name="list_delete_confirm")
    def list_delete_confirm(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        list_uuid = _parse_uuid(list_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            list_dict = _g3_list_dict(repo, list_row)
        return _render(
            request,
            "lists/delete_confirm.html",
            auth=auth,
            page_title="Delete list",
            list=list_dict,
            notice=None,
        )

    @app.post("/lists/{list_id}/delete", name="list_delete")
    async def list_delete(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        _g3_step_up(request, auth, payload, f"/lists/{list_id}/delete")
        list_uuid = _parse_uuid(list_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            member_count = repo.count(
                ListMembership, ListMembership.list_id == list_row.id
            )
            policy_id = str(list_row.policy_id) if list_row.policy_id else None
            campaign_count = repo.count(Campaign, Campaign.list_id == list_row.id)
            if campaign_count > 0:
                _g3_audit(
                    db, request, auth, "list.delete_refused",
                    target_type="list", target_id=str(list_row.id),
                    after={
                        "list_id": str(list_row.id),
                        "member_count": member_count,
                        "policy_id": policy_id,
                        "reason_code": "list_has_campaigns",
                    },
                )
                db.commit()
                raise AuthError(
                    409,
                    "list_has_campaigns",
                    message="This list is used by a campaign and cannot be deleted.",
                )
            list_id_str = str(list_row.id)
            repo.delete(List, list_row.id)
            _g3_audit(
                db, request, auth, "list.delete",
                target_type="list", target_id=list_id_str,
                after={
                    "list_id": list_id_str,
                    "member_count": member_count,
                    "policy_id": policy_id,
                },
            )
            db.commit()
        if wants_json:
            return _g3_ok({"id": list_id_str, "deleted": True})
        return _redirect(request, "/lists?notice=deleted")

    @app.post("/lists/{list_id}/members", name="list_member_add")
    async def list_member_add(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        list_uuid = _parse_uuid(list_id)
        contact_id_raw = payload.get("contact_id")
        email_raw = payload.get("email")
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            contact: Contact | None = None
            if isinstance(contact_id_raw, str) and contact_id_raw.strip():
                contact_uuid = _parse_uuid(contact_id_raw.strip())
                contact = (
                    repo.get(Contact, contact_uuid)
                    if contact_uuid is not None
                    else None
                )
            elif isinstance(email_raw, str) and email_raw.strip():
                email = g3.validate_email(email_raw)
                if email is not None:
                    contact = _g3_contact_by_email(repo, cipher, email)
            else:
                raise AuthError(
                    422,
                    "validation_failed",
                    message="Choose a contact to add.",
                    fields=["contact_id"],
                )
            if contact is None:
                raise AuthError(
                    404, "contact_not_found", message="Contact not found."
                )
            existing = db.scalar(
                select(ListMembership.list_id).where(
                    ListMembership.tenant_id == repo.tenant_id,
                    ListMembership.list_id == list_row.id,
                    ListMembership.contact_id == contact.id,
                )
            )
            if existing is not None:
                if wants_json:
                    return _g3_ok(
                        {"id": str(list_row.id), "already_member": True}
                    )
                return _redirect(
                    request, f"/lists/{list_row.id}?notice=already_member"
                )
            repo.add_list_member(
                list_row.id,
                contact.id,
                actor_type="user",
                actor_id=auth.user_id,
            )
            list_id_str = str(list_row.id)
            contact_id_str = str(contact.id)
            _g3_audit(
                db, request, auth, "list.member_added",
                target_type="list", target_id=str(list_row.id),
                after={
                    "list_id": str(list_row.id),
                    "contact_id": str(contact.id),
                    "email_hash": contact.email_hash,
                },
            )
            db.commit()
        if wants_json:
            return _g3_ok(
                {"id": list_id_str, "contact_id": contact_id_str}
            )
        return _redirect(request, f"/lists/{list_id_str}?notice=member_added")

    @app.post("/lists/{list_id}/members/{contact_id}/remove", name="list_member_remove")
    async def list_member_remove(
        request: Request,
        list_id: str,
        contact_id: str,
        auth: AuthContext = Depends(require_auth),
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        list_uuid = _parse_uuid(list_id)
        contact_uuid = _parse_uuid(contact_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")
            removed = (
                repo.remove_list_member(list_row.id, contact_uuid)
                if contact_uuid is not None
                else 0
            )
            if not removed:
                raise AuthError(404, "not_found", message="Not found.")
            _g3_audit(
                db, request, auth, "list.member_removed",
                target_type="list", target_id=str(list_row.id),
                after={
                    "list_id": str(list_row.id),
                    "contact_id": str(contact_uuid),
                },
            )
            db.commit()
        if wants_json:
            return _g3_ok({"id": str(list_uuid), "contact_id": str(contact_uuid)})
        return _redirect(request, f"/lists/{list_uuid}?notice=member_removed")

    # ---------------------------------------------------------------- contacts
    @app.get("/contacts", name="contacts_index")
    def contacts_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        email_raw = request.query_params.get("email", "") or ""
        list_id_raw = request.query_params.get("list_id", "") or ""
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            criteria: list[Any] = []
            if email_raw.strip():
                email = g3.validate_email(email_raw)
                if email is None:
                    criteria.append(Contact.id.is_(None))
                else:
                    criteria.append(Contact.email_hash == cipher.email_hash(email))
            if list_id_raw.strip():
                filter_list = _parse_uuid(list_id_raw)
                if filter_list is None:
                    criteria.append(Contact.id.is_(None))
                else:
                    criteria.append(
                        Contact.id.in_(
                            select(ListMembership.contact_id).where(
                                ListMembership.tenant_id == repo.tenant_id,
                                ListMembership.list_id == filter_list,
                            )
                        )
                    )
            total = repo.count(Contact, *criteria)
            info = _g3_pagination(
                request,
                total,
                g3.PAGE_SIZE_CONTACTS,
                "/contacts",
                email=email_raw or None,
                list_id=list_id_raw or None,
            )
            rows = db.scalars(
                repo.select(Contact, *criteria)
                .order_by(Contact.created_at, Contact.id)
                .offset(info["offset"])
                .limit(info["limit"])
            ).all()
            contacts = [_g3_contact_dict(cipher, row) for row in rows]
            lists = [
                {"id": str(row.id), "name": row.name}
                for row in db.scalars(
                    select(List)
                    .where(List.tenant_id == repo.tenant_id)
                    .order_by(List.created_at, List.id)
                ).all()
            ]
        return _render(
            request,
            "contacts/index.html",
            auth=auth,
            page_title="Contacts",
            notice=g3.safe_notice(request.query_params.get("notice")),
            contacts=contacts,
            lists=lists,
            email_filter=email_raw,
            list_id_filter=list_id_raw or None,
            filters={"email": email_raw, "list_id": list_id_raw or None},
            **info,
        )

    @app.post("/contacts", name="contact_create")
    async def contact_create(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        email = g3.validate_email(payload.get("email"))
        fields, field_errors = g3.normalise_contact_fields(
            first_name=payload.get("first_name"),
            last_name=payload.get("last_name"),
            company=payload.get("company"),
            country=payload.get("country"),
        )
        errors = list(field_errors)
        if email is None:
            errors.insert(0, "email")
        if errors:
            raise AuthError(
                422,
                "validation_failed",
                message="Check the contact details.",
                fields=errors,
            )
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            if _g3_contact_by_email(repo, cipher, email) is not None:
                raise AuthError(
                    409,
                    "contact_exists",
                    message="A contact with that email already exists.",
                )
            contact = repo.add_contact(
                email=email,
                first_name=fields["first_name"],
                last_name=fields["last_name"],
                company=fields["company"],
                country=fields["country"],
            )
            _g3_audit(
                db, request, auth, "contact.create",
                target_type="contact", target_id=str(contact.id),
                after={
                    "contact_id": str(contact.id),
                    "email_hash": contact.email_hash,
                    "country": contact.country,
                },
            )
            db.commit()
            body = _g3_contact_dict(cipher, contact)
        if wants_json:
            return _g3_ok({"id": body["id"], "contact": body}, status_code=201)
        return _redirect(request, f"/contacts/{body['id']}/edit?notice=created")

    @app.get("/contacts/{contact_id}/edit", name="contact_edit")
    def contact_edit(
        request: Request, contact_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        contact_uuid = _parse_uuid(contact_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            contact = (
                repo.get(Contact, contact_uuid) if contact_uuid is not None else None
            )
            if contact is None:
                raise AuthError(404, "not_found", message="Not found.")
            contact_dict = _g3_contact_dict(cipher, contact)
        return _render(
            request,
            "contacts/edit.html",
            auth=auth,
            page_title="Edit contact",
            contact=contact_dict,
            notice=g3.safe_notice(request.query_params.get("notice")),
        )

    @app.post("/contacts/{contact_id}", name="contact_update")
    async def contact_update(
        request: Request, contact_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        contact_uuid = _parse_uuid(contact_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            contact = (
                repo.get(Contact, contact_uuid) if contact_uuid is not None else None
            )
            if contact is None:
                raise AuthError(404, "not_found", message="Not found.")
            current = _g3_contact_dict(cipher, contact)
            merged = {
                "first_name": current["first_name"],
                "last_name": current["last_name"],
                "company": current["company"],
                "country": current["country"],
            }
            for key in merged:
                if key in payload:
                    merged[key] = payload.get(key)
            fields, errors = g3.normalise_contact_fields(**merged)
            if errors:
                raise AuthError(
                    422,
                    "validation_failed",
                    message="Check the contact details.",
                    fields=errors,
                )
            updated_values = {
                "first_name_enc": repo._encrypt(
                    fields["first_name"],
                    table="contacts",
                    column="first_name_enc",
                    row_id=contact.id,
                ),
                "last_name_enc": repo._encrypt(
                    fields["last_name"],
                    table="contacts",
                    column="last_name_enc",
                    row_id=contact.id,
                ),
                "company_enc": repo._encrypt(
                    fields["company"],
                    table="contacts",
                    column="company_enc",
                    row_id=contact.id,
                ),
                "country": fields["country"],
                "updated_at": clock.now(),
            }
            repo.update(Contact, contact.id, **updated_values)
            _g3_audit(
                db, request, auth, "contact.update",
                target_type="contact", target_id=str(contact.id),
                before={
                    "contact_id": str(contact.id),
                    "email_hash": contact.email_hash,
                    "country": current["country"],
                },
                after={
                    "contact_id": str(contact.id),
                    "email_hash": contact.email_hash,
                    "country": fields["country"],
                },
            )
            db.commit()
            body = {
                **current,
                "first_name": fields["first_name"],
                "last_name": fields["last_name"],
                "company": fields["company"],
                "country": fields["country"],
            }
        if wants_json:
            return _g3_ok({"id": body["id"], "contact": body})
        return _redirect(request, f"/contacts/{body['id']}/edit?notice=updated")

    @app.get("/contacts/{contact_id}/delete", name="contact_delete_confirm")
    def contact_delete_confirm(
        request: Request, contact_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        contact_uuid = _parse_uuid(contact_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            contact = (
                repo.get(Contact, contact_uuid) if contact_uuid is not None else None
            )
            if contact is None:
                raise AuthError(404, "not_found", message="Not found.")
            contact_dict = _g3_contact_dict(cipher, contact)
        return _render(
            request,
            "contacts/delete_confirm.html",
            auth=auth,
            page_title="Delete contact",
            contact=contact_dict,
            notice=None,
        )

    @app.post("/contacts/{contact_id}/delete", name="contact_delete")
    async def contact_delete(
        request: Request, contact_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        contact_uuid = _parse_uuid(contact_id)
        _g3_step_up(request, auth, payload, f"/contacts/{contact_id}/delete")
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            contact = (
                repo.get(Contact, contact_uuid) if contact_uuid is not None else None
            )
            if contact is None:
                raise AuthError(404, "not_found", message="Not found.")
            if repo.count(Message, Message.contact_id == contact.id) > 0:
                _g3_audit(
                    db, request, auth, "contact.delete_refused",
                    target_type="contact", target_id=str(contact.id),
                    after={
                        "contact_id": str(contact.id),
                        "email_hash": contact.email_hash,
                        "country": contact.country,
                        "reason_code": "contact_has_messages",
                    },
                )
                db.commit()
                raise AuthError(
                    409,
                    "contact_has_messages",
                    message="This contact has message history and cannot be deleted.",
                )
            contact_id_str = str(contact.id)
            email_hash = contact.email_hash
            country = contact.country
            repo.delete(Contact, contact.id)
            _g3_audit(
                db, request, auth, "contact.delete",
                target_type="contact", target_id=contact_id_str,
                after={
                    "contact_id": contact_id_str,
                    "email_hash": email_hash,
                    "country": country,
                },
            )
            db.commit()
        if wants_json:
            return _g3_ok({"id": str(contact_uuid), "deleted": True})
        return _redirect(request, "/contacts?notice=deleted")

    # ---------------------------------------------------------------- policies
    @app.get("/policies", name="policies_index")
    def policies_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            total = repo.count(CompliancePolicy)
            info = _g3_pagination(request, total, g3.PAGE_SIZE_POLICIES, "/policies")
            rows = db.scalars(
                repo.select(CompliancePolicy)
                .order_by(CompliancePolicy.created_at, CompliancePolicy.id)
                .offset(info["offset"])
                .limit(info["limit"])
            ).all()
            policies = [
                _g3_policy_dict(
                    row,
                    list_count=repo.count(List, List.policy_id == row.id),
                )
                for row in rows
            ]
        return _render(
            request,
            "policies/index.html",
            auth=auth,
            page_title="Policies",
            notice=g3.safe_notice(request.query_params.get("notice")),
            policies=policies,
            **info,
        )

    @app.get("/policies/new", name="policy_new")
    def policy_new(request: Request, auth: AuthContext = Depends(require_auth)):
        modules = _g3_modules()
        selected_id = request.query_params.get("module_id")
        selected = next(
            (module for module in modules if module["id"] == selected_id), None
        )
        return _render(
            request,
            "policies/form.html",
            auth=auth,
            page_title="New policy",
            policy=None,
            modules=modules,
            module=selected,
            schema=selected["policy_schema"] if selected is not None else None,
            notice=None,
        )

    @app.post("/policies", name="policy_create")
    async def policy_create(request: Request, auth: AuthContext = Depends(require_auth)):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        _g3_step_up(request, auth, payload, "/policies/new")
        name, name_errors = g3.validate_name(payload.get("name"))
        if name_errors or name is None:
            raise AuthError(
                422, "validation_failed", message="Check the policy name.",
                fields=["name"],
            )
        module_id = payload.get("module_id")
        meta = (
            compliance_modules.get_module_metadata(module_id)
            if isinstance(module_id, str)
            else None
        )
        if meta is None:
            raise AuthError(
                422,
                "module_unavailable",
                message="That compliance module is not available.",
                fields=["module_id"],
            )
        raw_config = (
            payload.get("config", {})
            if request.headers.get("content-type", "").startswith("application/json")
            else g3.policy_form_config(meta.policy_schema, payload)
        )
        config, config_errors = g3.validate_policy_config(
            meta.policy_schema, raw_config
        )
        if config_errors:
            raise AuthError(
                422,
                "invalid_policy_config",
                message="Check the policy settings.",
                fields=config_errors,
            )
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            duplicate = db.scalar(
                repo.select(CompliancePolicy, CompliancePolicy.name == name)
            )
            if duplicate is not None:
                raise AuthError(
                    409,
                    "policy_name_exists",
                    message="A policy with that name already exists.",
                )
            policy = repo.add_policy(
                name=name,
                module_id=meta.id,
                module_version=meta.version,
                module_contract_version=meta.contract_version,
                strictness=meta.strictness,
                sticky_mark=meta.sticky_mark,
                config=config,
                created_by=auth.user_id,
            )
            _g3_audit(
                db, request, auth, "policy.create",
                target_type="policy", target_id=str(policy.id),
                after={
                    "policy_id": str(policy.id),
                    "module_id": policy.module_id,
                    "module_version": policy.module_version,
                    "strictness": policy.strictness,
                    "mark": policy.sticky_mark,
                    "config_hash": g3.config_hash(config),
                },
            )
            db.commit()
            body = _g3_policy_dict(policy, list_count=0)
        if wants_json:
            return _g3_ok({"id": body["id"], "policy": body}, status_code=201)
        return _redirect(request, f"/policies/{body['id']}/edit?notice=created")

    @app.get("/policies/{policy_id}/edit", name="policy_edit")
    def policy_edit(
        request: Request, policy_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        policy_uuid = _parse_uuid(policy_id)
        modules = _g3_modules()
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            policy = (
                repo.get(CompliancePolicy, policy_uuid)
                if policy_uuid is not None
                else None
            )
            if policy is None:
                raise AuthError(404, "not_found", message="Not found.")
            selected = next(
                (
                    module
                    for module in modules
                    if module["id"] == policy.module_id
                    and module["version"] == policy.module_version
                ),
                None,
            )
            list_count = repo.count(List, List.policy_id == policy.id)
            policy_dict = _g3_policy_dict(policy, list_count=list_count)
            policy_dict["config"] = dict(policy.config_json or {})
            loaded = compliance_modules.get_loaded_module(
                policy.module_id, version=policy.module_version
            )
            pinned_sources = (
                list(loaded.metadata.sources) if loaded is not None else []
            )
            compliance_sources = [source.as_dict() for source in pinned_sources]
            source_by_id = {item["id"]: item for item in compliance_sources}
            event_rows = db.scalars(
                repo.select(
                    ComplianceEvent,
                    ComplianceEvent.policy_id == policy.id,
                )
                .order_by(
                    ComplianceEvent.created_at.desc(), ComplianceEvent.id.desc()
                )
                .limit(50)
            ).all()
            compliance_events = [
                {
                    "id": row.id,
                    "event_type": row.event_type,
                    "message_id": str(row.message_id) if row.message_id else None,
                    "decision": row.decision,
                    "reason_code": row.reason_code,
                    "explanation": row.explanation,
                    "module_id": row.module_id,
                    "module_version": row.module_version,
                    "source_ids": list(row.source_ids or []),
                    "sources": [
                        source_by_id[source_id]
                        for source_id in (row.source_ids or [])
                        if source_id in source_by_id
                    ],
                    "created_at": (
                        row.created_at.isoformat() if row.created_at else None
                    ),
                }
                for row in event_rows
            ]
        return _render(
            request,
            "policies/form.html",
            auth=auth,
            page_title="Edit policy",
            policy=policy_dict,
            modules=modules,
            module=selected,
            schema=selected["policy_schema"] if selected is not None else None,
            compliance_sources=compliance_sources,
            compliance_events=compliance_events,
            notice=g3.safe_notice(request.query_params.get("notice")),
        )

    @app.post("/policies/{policy_id}", name="policy_update")
    async def policy_update(
        request: Request, policy_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        _g3_step_up(request, auth, payload, f"/policies/{policy_id}/edit")
        policy_uuid = _parse_uuid(policy_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            policy = (
                repo.get(CompliancePolicy, policy_uuid)
                if policy_uuid is not None
                else None
            )
            if policy is None:
                raise AuthError(404, "not_found", message="Not found.")
            if policy.disabled_at is not None:
                raise AuthError(
                    409,
                    "policy_disabled",
                    message="A disabled policy cannot be edited.",
                )
            meta = compliance_modules.get_module_metadata(
                policy.module_id, version=policy.module_version
            )
            if meta is None:
                raise AuthError(
                    422,
                    "module_unavailable",
                    message="That compliance module is not available.",
                )
            new_name = policy.name
            if "name" in payload:
                new_name, name_errors = g3.validate_name(payload.get("name"))
                if name_errors or new_name is None:
                    raise AuthError(
                        422, "validation_failed", message="Check the policy name.",
                        fields=["name"],
                    )
            if request.headers.get("content-type", "").startswith("application/json"):
                raw_config = (
                    payload.get("config", policy.config_json)
                    if "config" in payload
                    else policy.config_json
                )
            else:
                raw_config = g3.policy_form_config(meta.policy_schema, payload)
            config, config_errors = g3.validate_policy_config(
                meta.policy_schema, raw_config
            )
            if config_errors:
                raise AuthError(
                    422,
                    "invalid_policy_config",
                    message="Check the policy settings.",
                    fields=config_errors,
                )
            if new_name != policy.name:
                duplicate = db.scalar(
                    repo.select(
                        CompliancePolicy,
                        CompliancePolicy.name == new_name,
                        CompliancePolicy.id != policy.id,
                    )
                )
                if duplicate is not None:
                    raise AuthError(
                        409,
                        "policy_name_exists",
                        message="A policy with that name already exists.",
                    )
            before_hash = g3.config_hash(policy.config_json or {})
            repo.update(
                CompliancePolicy,
                policy.id,
                name=new_name,
                config_json=config,
                updated_at=clock.now(),
            )
            _g3_audit(
                db, request, auth, "policy.update",
                target_type="policy", target_id=str(policy.id),
                before={
                    "policy_id": str(policy.id),
                    "module_id": policy.module_id,
                    "module_version": policy.module_version,
                    "strictness": policy.strictness,
                    "mark": policy.sticky_mark,
                    "config_hash": before_hash,
                },
                after={
                    "policy_id": str(policy.id),
                    "module_id": policy.module_id,
                    "module_version": policy.module_version,
                    "strictness": policy.strictness,
                    "mark": policy.sticky_mark,
                    "config_hash": g3.config_hash(config),
                },
            )
            db.commit()
            body = _g3_policy_dict(policy)
            body["name"] = new_name
            body["config"] = dict(config)
        if wants_json:
            return _g3_ok({"id": body["id"], "policy": body})
        return _redirect(request, f"/policies/{body['id']}/edit?notice=updated")

    @app.get("/policies/{policy_id}/disable", name="policy_disable_confirm")
    def policy_disable_confirm(
        request: Request, policy_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        policy_uuid = _parse_uuid(policy_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            policy = (
                repo.get(CompliancePolicy, policy_uuid)
                if policy_uuid is not None
                else None
            )
            if policy is None:
                raise AuthError(404, "not_found", message="Not found.")
            list_count = repo.count(List, List.policy_id == policy.id)
            policy_dict = _g3_policy_dict(policy, list_count=list_count)
        return _render(
            request,
            "policies/disable_confirm.html",
            auth=auth,
            page_title="Disable policy",
            policy=policy_dict,
            list_count=list_count,
            notice=None,
        )

    @app.post("/policies/{policy_id}/disable", name="policy_disable")
    async def policy_disable(
        request: Request, policy_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        wants_json = _g3_prefers_json(request)
        _g3_step_up(request, auth, payload, f"/policies/{policy_id}/disable")
        policy_uuid = _parse_uuid(policy_id)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            policy = (
                repo.get(CompliancePolicy, policy_uuid)
                if policy_uuid is not None
                else None
            )
            if policy is None:
                raise AuthError(404, "not_found", message="Not found.")
            list_count = repo.count(List, List.policy_id == policy.id)
            if list_count > 0:
                raise AuthError(
                    409,
                    "policy_in_use",
                    message="This policy is still assigned to a list.",
                )
            if policy.disabled_at is None:
                repo.update(
                    CompliancePolicy,
                    policy.id,
                    disabled_at=clock.now(),
                    updated_at=clock.now(),
                )
                _g3_audit(
                    db, request, auth, "policy.disable",
                    target_type="policy", target_id=str(policy.id),
                    after={
                        "policy_id": str(policy.id),
                        "module_id": policy.module_id,
                        "module_version": policy.module_version,
                        "strictness": policy.strictness,
                        "mark": policy.sticky_mark,
                        "member_count": list_count,
                    },
                )
                db.commit()
            else:
                db.commit()
        if wants_json:
            return _g3_ok({"id": str(policy_uuid), "disabled": True})
        return _redirect(request, "/policies?notice=policy_disabled")

    # ------------------------------------------------------------------ import
    @app.post("/lists/{list_id}/import", name="list_import")
    async def list_import(
        request: Request, list_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        list_uuid = _parse_uuid(list_id)
        content_length: int | None = None
        header_value = request.headers.get("content-length")
        if header_value is not None and header_value.isdigit():
            content_length = int(header_value)
        if content_length is not None and content_length > g3.MAX_IMPORT_REQUEST_BYTES:
            with Session(engine) as db:
                repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
                list_row = repo.get(List, list_uuid) if list_uuid is not None else None
                if list_row is None:
                    raise AuthError(404, "not_found", message="Not found.")
                _g3_audit(
                    db, request, auth, "list.import_failed",
                    target_type="list", target_id=str(list_row.id),
                    after={
                        "list_id": str(list_row.id),
                        "reason_code": "file_too_large",
                        "file_size": content_length,
                    },
                )
                db.commit()
            raise AuthError(
                413, "file_too_large", message="The file is too large."
            )
        try:
            form = await request.form(
                max_files=5, max_fields=50, max_part_size=g3.MAX_IMPORT_BYTES
            )
        except Exception:
            raise AuthError(
                400, "invalid_csv", message="The upload could not be read."
            ) from None
        string_fields = {key: value for key, value in form.items() if isinstance(value, str)}
        await verify_csrf(request, auth=auth, data=string_fields)
        files = form.getlist("file")
        upload = files[0] if len(files) == 1 else None
        wants_json = _g3_prefers_json(request)
        with Session(engine) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            list_row = repo.get(List, list_uuid) if list_uuid is not None else None
            if list_row is None:
                raise AuthError(404, "not_found", message="Not found.")

            def failed(code: str, status: int, file_size: int | None) -> None:
                _g3_audit(
                    db, request, auth, "list.import_failed",
                    target_type="list", target_id=str(list_row.id),
                    after={
                        "list_id": str(list_row.id),
                        "reason_code": code,
                        "file_size": file_size,
                    },
                )
                db.commit()
                messages = {
                    "file_too_large": "The file is too large.",
                    "too_many_rows": "The file has too many rows.",
                    "invalid_header": "The file header is not valid.",
                    "invalid_encoding": "The file is not valid UTF-8 text.",
                    "invalid_csv": "The file could not be read as CSV.",
                }
                raise AuthError(
                    status, code, message=messages.get(code, "The import failed.")
                )

            if upload is None:
                failed("invalid_csv", 422, None)
            raw = await upload.read(g3.MAX_IMPORT_BYTES + 1)
            await upload.close()
            file_size = len(raw)
            if file_size > g3.MAX_IMPORT_BYTES:
                failed("file_too_large", 413, file_size)
            try:
                raw_rows = g3.parse_import_csv(raw)
            except g3.ImportFileError as exc:
                failed(exc.code, exc.status_code, file_size)
            aliases = repo.alias_snapshot()
            report_rows: list[dict[str, Any]] = []
            accepted = duplicates = rejected = 0
            validated_rows = [
                (raw_row, *g3.validate_import_row(raw_row))
                for raw_row in raw_rows
            ]
            existing_hashes = repo.existing_email_hashes(
                [
                    cipher.email_hash(valid.email)
                    for _raw_row, valid, _reason, _email in validated_rows
                    if valid is not None
                ]
            )
            seen: set[str] = set()
            accepted_rows: list[Any] = []
            for raw_row, valid, reason, report_email in validated_rows:
                if valid is None:
                    rejected += 1
                    report_rows.append(
                        {
                            "row": raw_row.row,
                            "email": report_email,
                            "status": "rejected",
                            "reason": reason,
                        }
                    )
                    continue
                if valid.email in seen:
                    duplicates += 1
                    report_rows.append(
                        {
                            "row": raw_row.row,
                            "email": valid.email,
                            "status": "duplicate",
                            "reason": "duplicate_in_file",
                        }
                    )
                    continue
                if cipher.email_hash(valid.email) in existing_hashes:
                    duplicates += 1
                    report_rows.append(
                        {
                            "row": raw_row.row,
                            "email": valid.email,
                            "status": "duplicate",
                            "reason": "duplicate_existing",
                        }
                    )
                    continue
                seen.add(valid.email)
                accepted_rows.append(valid)
                accepted += 1
                report_rows.append(
                    {
                        "row": raw_row.row,
                        "email": valid.email,
                        "status": "accepted",
                        "reason": None,
                    }
                )
            if accepted_rows:
                repo.bulk_add_contacts_to_list(
                    list_row.id,
                    [
                        {
                            "email": valid.email,
                            "first_name": valid.first_name,
                            "last_name": valid.last_name,
                            "company": valid.company,
                            "country": valid.country,
                        }
                        for valid in accepted_rows
                    ],
                    aliases=aliases,
                    actor_type="user",
                    actor_id=auth.user_id,
                )
            total_rows = len(report_rows)
            _g3_audit(
                db, request, auth, "list.import",
                target_type="list", target_id=str(list_row.id),
                after={
                    "list_id": str(list_row.id),
                    "total_rows": total_rows,
                    "accepted_count": accepted,
                    "duplicate_count": duplicates,
                    "rejected_count": rejected,
                    "file_size": file_size,
                },
            )
            db.commit()
            list_dict = {"id": str(list_row.id), "name": list_row.name}
            report = {
                "list_id": str(list_row.id),
                "total_rows": total_rows,
                "accepted": accepted,
                "duplicates": duplicates,
                "rejected": rejected,
                "rows": report_rows,
            }
        if wants_json:
            return JSONResponse(
                report, headers={"Cache-Control": "no-store"}
            )
        display_rows = g3.display_import_rows(report_rows)
        return _render(
            request,
            "lists/import_report.html",
            auth=auth,
            page_title="Import report",
            list=list_dict,
            report=report,
            total_rows=total_rows,
            accepted=accepted,
            duplicates=duplicates,
            rejected=rejected,
            counts={
                "total_rows": total_rows,
                "accepted": accepted,
                "duplicates": duplicates,
                "rejected": rejected,
            },
            rows=display_rows,
            rows_shown=len(display_rows),
            rows_truncated=total_rows - len(display_rows),
            notice=None,
        )

    # ----------------------------------------------------------------- G5 portal
    G5_NOTICES = frozenset(
        {
            "created", "updated", "activated", "paused", "resumed", "archived",
            "approved", "token_created", "token_rotated", "token_revoked",
            "allowlist_added", "allowlist_removed", "pacing_updated",
            "dns_updated", "unsubscribe_updated", "follow_up_updated",
            "follow_up_held", "follow_up_created", "follow_up_skipped",
            "follow_up_reset", "template_reset",
            "follow_up_template_updated", "follow_up_template_reset",
        }
    )

    def _g5_notice(request: Request) -> str | None:
        value = request.query_params.get("notice")
        return value if isinstance(value, str) and value in G5_NOTICES else None

    def _g5_role(db: Session, auth: AuthContext) -> str:
        membership = db.get(Membership, auth.membership_id)
        return membership.role if membership is not None else "viewer"

    def _g5_require_manage(db: Session, auth: AuthContext) -> str:
        role = _g5_role(db, auth)
        if role not in ("owner", "operator"):
            raise AuthError(403, "forbidden", message="You do not have permission to do that.")
        return role

    def _g5_audit(db, request, auth, action, *, target_type, target_id, after, before=None):
        write_audit(
            db, tenant_id=auth.tenant_id, actor_type="user", actor_id=str(auth.user_id),
            action=action, target_type=target_type, target_id=str(target_id),
            before=before, after=after, ip=_request_ip(request),
            user_agent=_user_agent(request),
        )

    def _g5_template_payload(payload: dict[str, Any]) -> dict[str, Any]:
        template = payload.get("template")
        if isinstance(template, dict):
            return template
        return {"subject": payload.get("subject", ""), "body": payload.get("body", "")}

    def _g5_campaign_or_404(repo, campaign_id: str) -> Campaign:
        cid = _parse_uuid(campaign_id)
        campaign = repo.get(Campaign, cid) if cid is not None else None
        if campaign is None:
            raise AuthError(404, "not_found", message="Not found.")
        return campaign

    def _g5_message_or_404(repo, message_id: str) -> Message:
        mid = _parse_uuid(message_id)
        message = repo.get(Message, mid) if mid is not None else None
        if message is None:
            raise AuthError(404, "not_found", message="Not found.")
        return message

    def _g5_decrypt(cipher: FieldCipher, row, table: str, column: str) -> str:
        value = getattr(row, column)
        if value is None:
            return ""
        return cipher.decrypt(
            value, tenant_id=row.tenant_id, table=table, column=column, row_id=row.id
        )

    def _g5_contact_info(repo, cipher: FieldCipher | None, contact_id) -> tuple[str, str]:
        contact = repo.get(Contact, contact_id)
        if contact is None:
            return "", ""
        if cipher is None:
            return "", ""
        email = _g5_decrypt(cipher, contact, "contacts", "email_enc")
        first = _g5_decrypt(cipher, contact, "contacts", "first_name_enc")
        last = _g5_decrypt(cipher, contact, "contacts", "last_name_enc")
        return email, " ".join(part for part in (first, last) if part).strip() or email

    def _g5_source_map(policy) -> dict[str, dict[str, Any]]:
        if policy is None:
            return {}
        loaded = compliance_modules.get_loaded_module(
            policy.module_id, version=policy.module_version
        )
        if loaded is None:
            return {}
        return {source.id: source.as_dict() for source in loaded.metadata.sources}

    def _g5_decision(repo, message: Message, policy) -> dict[str, Any] | None:
        event = repo.session.scalar(
            repo.select(
                ComplianceEvent,
                ComplianceEvent.message_id == message.id,
                ComplianceEvent.event_type.in_(("assess", "content_guard")),
            )
            .order_by(ComplianceEvent.id.desc())
            .limit(1)
        )
        if event is None:
            return None
        sources = _g5_source_map(policy)
        return {
            "reason_code": event.reason_code,
            "explanation": event.explanation,
            "decision": event.decision,
            "sources": [sources[sid] for sid in (event.source_ids or []) if sid in sources],
        }

    def _g5_campaign_context(repo, campaign) -> dict[str, Any]:
        list_row = repo.get(List, campaign.list_id)
        policy = repo.get(CompliancePolicy, campaign.policy_id)
        return {
            "id": str(campaign.id), "name": campaign.name, "status": campaign.status,
            "list_id": str(campaign.list_id), "list_name": list_row.name if list_row else None,
            "policy_id": str(campaign.policy_id),
            "policy_name": policy.name if policy else None,
            "module_id": policy.module_id if policy else None,
            "module_version": policy.module_version if policy else None,
            "message_kind": campaign.message_kind,
        }

    def _g5_detail_context(
        db, repo, cipher, request, auth, campaign, role, *,
        batch_result=None, notice=None,
    ):
        policy = repo.get(CompliancePolicy, campaign.policy_id)
        total = repo.count(Message, Message.campaign_id == campaign.id)
        info = _g3_pagination(
            request, total, g3.PAGE_SIZE_MEMBERS, f"/campaigns/{campaign.id}"
        )
        rows = db.scalars(
            repo.select(Message, Message.campaign_id == campaign.id)
            .order_by(Message.created_at, Message.id)
            .offset(info["offset"]).limit(info["limit"])
        ).all()
        messages = []
        for row in rows:
            email, display = _g5_contact_info(repo, cipher, row.contact_id)
            subject = _g5_decrypt(cipher, row, "messages", "subject_enc")
            messages.append(
                {
                    "id": str(row.id), "state": row.state,
                    "contact_id": str(row.contact_id), "email": email,
                    "display_name": display, "subject_preview": subject[:80],
                    "error": row.error,
                    "decision": _g5_decision(repo, row, policy),
                }
            )
        list_row = repo.get(List, campaign.list_id)
        policy_mismatch = True
        if list_row is not None and list_row.policy_id == campaign.policy_id:
            list_policy = repo.get(CompliancePolicy, list_row.policy_id)
            if (
                list_policy is not None
                and list_policy.disabled_at is None
                and compliance_modules.get_loaded_module(
                    list_policy.module_id, version=list_policy.module_version
                )
                is not None
            ):
                policy_mismatch = False
        return {
            "campaign": _g5_campaign_context(repo, campaign),
            "messages": messages, "batch_result": batch_result,
            "notice": notice, "can_manage": _g5_can_manage(role), **info,
            "policy_mismatch": policy_mismatch,
        }

    def _g5_can_manage(role: str) -> bool:
        return role in ("owner", "operator")

    def _g5_workers_context(db, repo, request, auth, role, *, new_token=None, notice=None):
        tokens = []
        for token in db.scalars(
            repo.select(WorkerToken).order_by(WorkerToken.created_at, WorkerToken.id)
        ).all():
            tokens.append(
                {
                    "id": str(token.id), "name": token.name,
                    "token_hint": token.token_hint, "scopes": list(token.scopes or []),
                    "created_at": token.created_at.isoformat() if token.created_at else None,
                    "last_used_at": token.last_used_at.isoformat() if token.last_used_at else None,
                    "revoked_at": token.revoked_at.isoformat() if token.revoked_at else None,
                    "rotated_from": str(token.rotated_from) if token.rotated_from else None,
                }
            )
        entries = [
            {
                "id": str(entry.id), "cidr": str(entry.cidr), "note": entry.note,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
            }
            for entry in db.scalars(
                repo.select(WorkerIpAllowlist).order_by(
                    WorkerIpAllowlist.created_at, WorkerIpAllowlist.id
                )
            ).all()
        ]
        return {
            "tokens": tokens, "scopes_available": list(SCOPES),
            "default_scopes": list(DEFAULT_SCOPES), "allowlist": entries,
            "current_ip": getattr(request.state, "client_ip", None),
            "whoami_hint": "Run the Sender App doctor or POST /api/v1/whoami to see its egress IP.",
            "new_token": new_token, "notice": notice, "can_manage": _g5_can_manage(role),
        }

    @app.get("/campaigns", name="campaigns_index")
    def campaigns_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            total = repo.count(Campaign)
            info = _g3_pagination(request, total, g3.PAGE_SIZE_LISTS, "/campaigns")
            rows = db.scalars(
                repo.select(Campaign).order_by(Campaign.created_at, Campaign.id)
                .offset(info["offset"]).limit(info["limit"])
            ).all()
            counts: dict[tuple[Any, str], int] = {}
            message_states = db.execute(
                repo.select(Message).with_only_columns(Message.campaign_id, Message.state)
            ).all()
            for campaign_id, state in message_states:
                key = (campaign_id, state)
                counts[key] = counts.get(key, 0) + 1
            states = (
                "draft", "approved", "held", "pending_review", "dispatched", "sent",
                "possibly_sent", "failed", "replied",
            )
            campaigns = []
            for row in rows:
                base = _g5_campaign_context(repo, row)
                base["counts"] = {s: counts.get((row.id, s), 0) for s in states}
                campaigns.append(base)
        return _render(
            request, "campaigns/index.html", auth=auth, page_title="Campaigns",
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
            campaigns=campaigns, **info,
        )

    @app.get("/campaigns/new", name="campaign_new")
    def campaign_new(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            lists = g5_campaigns.eligible_lists(repo)
        return _render(
            request, "campaigns/form.html", auth=auth, page_title="New campaign",
            campaign=None, lists=lists,
            values={"name": "", "list_id": "", "subject": "", "body": ""},
            errors=[], notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/campaigns", name="campaign_create")
    async def campaign_create(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/campaigns/new")
        wants_json = _g3_prefers_json(request)
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            try:
                campaign = g5_campaigns.create_campaign(
                    repo, name=payload.get("name"), list_id=payload.get("list_id"),
                    template=_g5_template_payload(payload), now=clock.now(),
                    actor_id=str(auth.user_id), loader=compliance_modules,
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
            except G5Error as exc:
                raise AuthError(exc.status_code, exc.code, fields=exc.fields) from None
            data = _g5_campaign_context(repo, campaign)
        if wants_json:
            return _g3_ok({"id": data["id"], "campaign": data}, status_code=201)
        return _redirect(request, f"/campaigns/{data['id']}?notice=created")

    @app.get("/campaigns/{campaign_id}", name="campaign_detail")
    def campaign_detail(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            context = _g5_detail_context(
                db, repo, cipher, request, auth, campaign, role,
                notice=_g5_notice(request),
            )
        return _render(
            request, "campaigns/detail.html", auth=auth,
            page_title=context["campaign"]["name"], **context,
        )

    @app.get("/campaigns/{campaign_id}/edit", name="campaign_edit")
    def campaign_edit(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            if campaign.status != "draft":
                raise AuthError(
                    409, "invalid_state", message="This campaign can no longer be edited."
                )
            data = _g5_campaign_context(repo, campaign)
            template = dict(campaign.template_json or {})
            data["subject"] = template.get("subject", "")
            data["body"] = template.get("body", "")
            lists = g5_campaigns.eligible_lists(repo)
        return _render(
            request, "campaigns/form.html", auth=auth, page_title="Edit campaign",
            campaign=data, lists=lists,
            values={"name": data["name"], "list_id": data["list_id"],
                    "subject": data["subject"], "body": data["body"]},
            errors=[], notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/campaigns/{campaign_id}", name="campaign_update")
    async def campaign_update(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/campaigns/{campaign_id}/edit")
        wants_json = _g3_prefers_json(request)
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            try:
                campaign = g5_campaigns.update_campaign(
                    repo, campaign, name=payload.get("name"),
                    list_id=payload.get("list_id"), template=_g5_template_payload(payload),
                    now=clock.now(), actor_id=str(auth.user_id),
                    loader=compliance_modules, ip=_request_ip(request),
                    user_agent=_user_agent(request),
                )
            except G5Error as exc:
                raise AuthError(exc.status_code, exc.code, fields=exc.fields) from None
            data = _g5_campaign_context(repo, campaign)
        if wants_json:
            return _g3_ok({"id": data["id"], "campaign": data})
        return _redirect(request, f"/campaigns/{data['id']}?notice=updated")

    @app.get("/campaigns/{campaign_id}/preview", name="campaign_preview")
    def campaign_preview(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        selected = request.query_params.get("contact_id")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            list_row = repo.get(List, campaign.list_id)
            policy = repo.get(CompliancePolicy, campaign.policy_id)
            tenant = db.get(Tenant, auth.tenant_id)
            contacts = []
            member_contacts = []
            if list_row is not None:
                member_contacts = db.scalars(
                    select(Contact).join(
                        ListMembership,
                        and_(ListMembership.tenant_id == Contact.tenant_id,
                             ListMembership.contact_id == Contact.id),
                    ).where(
                        ListMembership.tenant_id == repo.tenant_id,
                        ListMembership.list_id == list_row.id,
                        Contact.tenant_id == repo.tenant_id,
                    ).order_by(Contact.created_at, Contact.id)
                ).all()
            member_pairs = sorted(
                (
                    (_g5_contact_info(repo, cipher, contact.id)[0], contact)
                    for contact in member_contacts
                ),
                key=lambda pair: pair[0],
            )
            member_contacts = [contact for _email, contact in member_pairs]
            contacts = [
                {"id": str(contact.id), "email": email}
                for email, contact in member_pairs
            ]
            chosen = member_contacts
            if selected:
                chosen = [c for c in member_contacts if str(c.id) == selected]
                if not chosen:
                    raise AuthError(404, "not_found", message="Not found.")
                chosen = chosen[:1]
            else:
                chosen = member_contacts[:3]
            previews = []
            preview_error = None
            if policy is not None and tenant is not None:
                try:
                    loaded = g5_loader.get_loaded_module(
                        policy.module_id, version=policy.module_version
                    )
                    if loaded is None:
                        raise g5_templates.TemplateError("module_unavailable")
                    for contact in chosen:
                        url = None
                        if g5_templates.template_needs_unsubscribe_url(
                            campaign.template_json, loaded.metadata, campaign.message_kind
                        ):
                            url = "https://preview.invalid/u/preview"
                        rendered = g5_templates.render_message(
                            campaign.template_json, tenant=tenant, policy=policy,
                            contact=contact, cipher=cipher, metadata=loaded.metadata,
                            message_kind=campaign.message_kind, unsubscribe_url=url,
                            preview=True,
                        )
                        email, _display = _g5_contact_info(repo, cipher, contact.id)
                        previews.append(
                            {
                                "contact_id": str(contact.id), "email": email,
                                "subject": rendered.subject, "body": rendered.letter_body,
                                "legal_name": rendered.values.get("legal_name"),
                                "sender_name": rendered.values.get("sender_name"),
                                "fallbacks": list(rendered.fallbacks),
                            }
                        )
                except g5_templates.TemplateError as exc:
                    preview_error = exc.code
            else:
                preview_error = "module_unavailable"
            data = _g5_campaign_context(repo, campaign)
        return _render(
            request, "campaigns/preview.html", auth=auth, page_title="Preview",
            campaign=data, contacts=contacts,
            selected_contact_id=selected if selected else None,
            previews=previews, preview_error=preview_error,
            notice=None, can_manage=_g5_can_manage(role),
        )

    async def _g5_lifecycle(request, campaign_id, auth, action):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/campaigns/{campaign_id}")
        wants_json = _g3_prefers_json(request)
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            code = {"activate": "invalid_state"}.get(action, "invalid_state")
            if action == "activate":
                if campaign.status != "draft":
                    raise AuthError(409, code, message="Only draft campaigns can be activated.")
                tenant = db.get(Tenant, auth.tenant_id)
                try:
                    cfg = request.app.state.cfg
                    counts = g5_campaigns.activate_campaign(
                        repo, cipher, tenant=tenant, campaign=campaign, now=clock.now(),
                        actor_id=str(auth.user_id), loader=compliance_modules,
                        ip=_request_ip(request), user_agent=_user_agent(request),
                        public_base_url=f"{cfg.origin}{cfg.root_path}",
                        settings=request.app.state.settings,
                    )
                except G5Error as exc:
                    raise AuthError(exc.status_code, exc.code) from None
                body = {"id": str(campaign.id), "state": "active", **counts}
                notice = "activated"
            else:
                expected_from = {
                    "pause": ("active",), "resume": ("paused",),
                    "archive": ("active", "paused"),
                }[action]
                if campaign.status not in expected_from:
                    raise AuthError(409, "invalid_state", message="This action is not available.")
                new_status = {"pause": "paused", "resume": "active", "archive": "archived"}[action]
                campaign.status = new_status
                campaign.updated_at = clock.now()
                audit_action = {
                    "pause": "paused", "resume": "resumed", "archive": "archived"
                }[action]
                _g5_audit(
                    db, request, auth, f"campaign.{audit_action}",
                    target_type="campaign", target_id=str(campaign.id),
                    after={"campaign_id": str(campaign.id), "state": new_status},
                )
                repo.session.commit()
                body = {"id": str(campaign.id), "state": new_status}
                notice = {"pause": "paused", "resume": "resumed", "archive": "archived"}[action]
        if wants_json:
            return _g3_ok(body)
        return _redirect(request, f"/campaigns/{body['id']}?notice={notice}")

    @app.post("/campaigns/{campaign_id}/activate", name="campaign_activate")
    async def campaign_activate(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        return await _g5_lifecycle(request, campaign_id, auth, "activate")

    @app.post("/campaigns/{campaign_id}/pause", name="campaign_pause")
    async def campaign_pause(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        return await _g5_lifecycle(request, campaign_id, auth, "pause")

    @app.post("/campaigns/{campaign_id}/resume", name="campaign_resume")
    async def campaign_resume(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        return await _g5_lifecycle(request, campaign_id, auth, "resume")

    @app.post("/campaigns/{campaign_id}/archive", name="campaign_archive")
    async def campaign_archive(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        return await _g5_lifecycle(request, campaign_id, auth, "archive")

    @app.post("/campaigns/{campaign_id}/approve", name="campaign_approve")
    async def campaign_approve(
        request: Request, campaign_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/campaigns/{campaign_id}")
        wants_json = _g3_prefers_json(request)
        content_type = request.headers.get("content-type", "")
        if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form()
            raw_ids = [v for v in form.getlist("message_ids") if isinstance(v, str)]
        else:
            raw_value = payload.get("message_ids")
            raw_ids = (
                [v for v in raw_value if isinstance(v, str)]
                if isinstance(raw_value, list) else []
            )
        if not raw_ids or len(raw_ids) > 100:
            raise AuthError(422, "validation_failed", fields=["message_ids"])
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_require_manage(db, auth)
            campaign = _g5_campaign_or_404(repo, campaign_id)
            engine_obj = ComplianceEngine(repo, cipher)
            items = []
            approved = refused = held = 0
            for raw_id in raw_ids:
                mid = _parse_uuid(raw_id)
                message = repo.get(Message, mid) if mid is not None else None
                if message is None or message.campaign_id != campaign.id:
                    continue
                try:
                    result = g5_campaigns.approve_message(
                        repo, engine_obj, cipher, message_id=message.id,
                        actor_id=str(auth.user_id), now=clock.now(),
                        ip=_request_ip(request), user_agent=_user_agent(request),
                    )
                except G5Error as exc:
                    result = g5_campaigns.ApprovalResult(
                        str(message.id), False, "refused", message.state, exc.code,
                        campaign_id=str(campaign.id),
                    )
                if result.approved:
                    outcome = "approved"
                    approved += 1
                elif result.state == "held" or result.outcome == "held":
                    outcome = "held"
                    held += 1
                else:
                    outcome = "refused"
                    refused += 1
                items.append(
                    {"message_id": str(message.id), "outcome": outcome,
                     "reason_code": result.reason_code}
                )
            batch_result = {
                "approved": approved, "refused": refused, "held": held, "items": items,
            }
            db.expire_all()
            campaign = _g5_campaign_or_404(repo, campaign_id)
            context = _g5_detail_context(
                db, repo, cipher, request, auth, campaign, role, batch_result=batch_result
            )
        if wants_json:
            return _g3_ok(batch_result)
        return _render(
            request, "campaigns/detail.html", auth=auth,
            page_title=context["campaign"]["name"], **context,
        )

    @app.post("/messages/{message_id}/approve", name="message_approve")
    async def message_approve(
        request: Request, message_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/messages/{message_id}")
        wants_json = _g3_prefers_json(request)
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            message = _g5_message_or_404(repo, message_id)
            campaign_id = str(message.campaign_id)
            engine_obj = ComplianceEngine(repo, cipher)
            try:
                result = g5_campaigns.approve_message(
                    repo, engine_obj, cipher, message_id=message.id,
                    actor_id=str(auth.user_id), now=clock.now(),
                    ip=_request_ip(request), user_agent=_user_agent(request),
                )
            except G5Error as exc:
                raise AuthError(exc.status_code, exc.code) from None
            campaign = repo.get(Campaign, message.campaign_id)
            campaign_id = str(campaign.id) if campaign else campaign_id
        if result.approved:
            if wants_json:
                return _g3_ok({"id": result.message_id, "state": "approved",
                               "outcome": result.outcome})
            return _redirect(request, f"/campaigns/{campaign_id}?notice=approved")
        code = result.reason_code or "invalid_state"
        if wants_json:
            return JSONResponse(
                {"error": code, "approved": False, "outcome": result.outcome,
                 "state": result.state},
                status_code=409, headers={"Cache-Control": "no-store"},
            )
        raise AuthError(409, code, message=result.explanation or "Approval was refused.")

    @app.get("/messages/{message_id}", name="message_detail")
    def message_detail(
        request: Request, message_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            message = _g5_message_or_404(repo, message_id)
            campaign = repo.get(Campaign, message.campaign_id)
            policy = repo.get(CompliancePolicy, message.policy_id)
            email, display = _g5_contact_info(repo, cipher, message.contact_id)
            subject = _g5_decrypt(cipher, message, "messages", "subject_enc")
            body = _g5_decrypt(cipher, message, "messages", "body_enc")
            sources = _g5_source_map(policy)
            decisions = [
                {
                    "event_type": ev.event_type, "decision": ev.decision,
                    "reason_code": ev.reason_code, "explanation": ev.explanation,
                    "module_id": ev.module_id, "module_version": ev.module_version,
                    "created_at": ev.created_at.isoformat() if ev.created_at else None,
                    "sources": [sources[s] for s in (ev.source_ids or []) if s in sources],
                }
                for ev in db.scalars(
                    repo.select(ComplianceEvent, ComplianceEvent.message_id == message.id)
                    .order_by(ComplianceEvent.id.asc()).limit(50)
                ).all()
            ]
            delivery_events = [
                {
                    "status": ev.status, "definitive": ev.definitive,
                    "provider_message_id": ev.provider_message_id,
                    "error": (
                        (ev.raw_json or {}).get("error")
                        if isinstance(ev.raw_json, dict) else None
                    ),
                    "reported_at": ev.reported_at.isoformat() if ev.reported_at else None,
                }
                for ev in db.scalars(
                    repo.select(DeliveryEvent, DeliveryEvent.message_id == message.id)
                    .order_by(DeliveryEvent.created_at.asc(), DeliveryEvent.id.asc()).limit(50)
                ).all()
            ]
            reply_rows = db.scalars(
                repo.select(ReplyEvent, ReplyEvent.message_id == message.id)
                .order_by(ReplyEvent.received_at.desc(), ReplyEvent.id.desc()).limit(50)
            ).all()
            reply_events = []
            for reply_row in reply_rows:
                r_email = ""
                r_subject = ""
                if reply_row.from_email_enc is not None:
                    try:
                        r_email = cipher.decrypt(
                            reply_row.from_email_enc, tenant_id=auth.tenant_id,
                            table="reply_events", column="from_email_enc",
                            row_id=reply_row.id,
                        )
                    except Exception:
                        r_email = ""
                if reply_row.subject_enc is not None:
                    try:
                        r_subject = cipher.decrypt(
                            reply_row.subject_enc, tenant_id=auth.tenant_id,
                            table="reply_events", column="subject_enc",
                            row_id=reply_row.id,
                        )
                    except Exception:
                        r_subject = ""
                reply_events.append({
                    "id": str(reply_row.id), "received_at": reply_row.received_at,
                    "intent": reply_row.intent, "email": r_email,
                    "subject": r_subject,
                    "matched": reply_row.message_id is not None,
                    "quarantined": reply_row.message_id is None,
                    "message_state": message.state,
                    "evidence_ref": reply_row.evidence_ref,
                })
            follow_up_source = None
            if message.origin == "follow_up" and message.follow_up_reply_event_id:
                src_reply = repo.get(ReplyEvent, message.follow_up_reply_event_id)
                src_campaign = repo.get(Campaign, campaign.source_campaign_id) if (
                    campaign is not None and campaign.source_campaign_id
                ) else None
                follow_up_source = {
                    "reply_id": str(message.follow_up_reply_event_id),
                    "source_campaign_id": (
                        str(src_campaign.id) if src_campaign is not None else None
                    ),
                    "source_campaign_name": (
                        src_campaign.name if src_campaign is not None else None
                    ),
                    "source_message_id": (
                        str(src_reply.message_id) if src_reply is not None else None
                    ),
                    "follow_up_template_source": (
                        campaign.follow_up_template_source if campaign is not None else None
                    ),
                    "placeholder": bool(
                        campaign is not None
                        and campaign.follow_up_template_source == "placeholder"
                    ),
                }
            data = {
                "id": str(message.id), "state": message.state,
                "campaign_id": str(message.campaign_id),
                "campaign_name": campaign.name if campaign else None,
                "email": email, "display_name": display,
                "subject": subject, "body": body, "message_kind": message.message_kind,
                "policy_name": policy.name if policy else None,
                "module_id": policy.module_id if policy else None,
                "module_version": policy.module_version if policy else None,
                "attempt_count": message.attempt_count,
                "created_at": message.created_at.isoformat() if message.created_at else None,
                "approved_at": message.approved_at.isoformat() if message.approved_at else None,
                "dispatched_at": (
                    message.dispatched_at.isoformat() if message.dispatched_at else None
                ),
                "sent_at": message.sent_at.isoformat() if message.sent_at else None,
                "lease_expires_at": (
                    message.lease_expires_at.isoformat() if message.lease_expires_at else None
                ),
                "next_available_at": (
                    message.next_available_at.isoformat() if message.next_available_at else None
                ),
                "error": message.error,
                "provider_message_id": message.provider_message_id,
                "origin": message.origin,
                "follow_up_template_source": (
                    campaign.follow_up_template_source if campaign is not None else None
                ),
                "follow_up_reply_event_id": (
                    str(message.follow_up_reply_event_id)
                    if message.follow_up_reply_event_id else None
                ),
            }
        return _render(
            request, "messages/detail.html", auth=auth, page_title="Message",
            message=data, decisions=decisions, delivery_events=delivery_events,
            reply_events=reply_events, follow_up_source=follow_up_source,
            audit_url=None, notice=None, can_manage=_g5_can_manage(role),
        )

    @app.get("/review", name="review_index")
    def review_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        state_filter = request.query_params.get("state") or "possibly_sent"
        if state_filter not in ("possibly_sent", "held", "pending_review", "failed"):
            state_filter = "possibly_sent"
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            total = repo.count(Message, Message.state == state_filter)
            info = _g3_pagination(
                request, total, g3.PAGE_SIZE_MEMBERS, "/review", state=state_filter
            )
            rows = db.scalars(
                repo.select(Message, Message.state == state_filter)
                .order_by(Message.updated_at.desc(), Message.id.desc())
                .offset(info["offset"]).limit(info["limit"])
            ).all()
            messages = []
            for row in rows:
                campaign = repo.get(Campaign, row.campaign_id)
                email, display = _g5_contact_info(repo, cipher, row.contact_id)
                last = db.scalar(
                    repo.select(DeliveryEvent, DeliveryEvent.message_id == row.id)
                    .order_by(DeliveryEvent.id.desc()).limit(1)
                )
                messages.append(
                    {
                        "id": str(row.id), "state": row.state,
                        "campaign_id": str(row.campaign_id),
                        "campaign_name": campaign.name if campaign else None,
                        "email": email, "display_name": display,
                        "attempt_count": row.attempt_count,
                        "dispatched_at": (
                            row.dispatched_at.isoformat() if row.dispatched_at else None
                        ),
                        "lease_expires_at": (
                            row.lease_expires_at.isoformat() if row.lease_expires_at else None
                        ),
                        "last_delivery_status": last.status if last else None,
                        "definitive": last.definitive if last else None,
                        "provider_message_id": last.provider_message_id if last else None,
                        "error": row.error,
                    }
                )
        return _render(
            request, "review/index.html", auth=auth, page_title="Review",
            messages=messages, state=state_filter, notice=None,
            can_manage=_g5_can_manage(role), **info,
        )

    @app.get("/settings/workers", name="settings_workers")
    def settings_workers(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            context = _g5_workers_context(
                db, repo, request, auth, role, notice=_g5_notice(request)
            )
        return _render(
            request, "settings/workers.html", auth=auth,
            page_title="Worker tokens", **context,
        )

    @app.post("/settings/workers/tokens", name="worker_token_create")
    async def worker_token_create(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/workers")
        wants_json = _g3_prefers_json(request)
        content_type = request.headers.get("content-type", "")
        if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form()
            raw_scopes = [v for v in form.getlist("scopes") if isinstance(v, str)]
            if not raw_scopes:
                raw_scopes = list(DEFAULT_SCOPES)
        else:
            raw_scopes = payload.get("scopes", list(DEFAULT_SCOPES))
        name = payload.get("name")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 200:
            raise AuthError(422, "validation_failed", fields=["name"])
        try:
            scopes = normalise_scopes(raw_scopes)
        except ValueError:
            raise AuthError(422, "validation_failed", fields=["scopes"]) from None
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_require_manage(db, auth)
            raw_token = new_worker_token()
            secret = worker_token_secret(request.app.state.settings, request.app.state.cfg)
            token_hash = hash_worker_token(secret, raw_token)
            now = clock.now()
            token = repo.add(
                WorkerToken(
                    tenant_id=repo.tenant_id, name=name.strip(), token_hash=token_hash,
                    token_hint=token_hint(token_hash), scopes=scopes,
                    created_by=auth.user_id, created_at=now,
                )
            )
            _g5_audit(
                db, request, auth, "worker_token.created",
                target_type="worker_token", target_id=str(token.id),
                after={"worker_token_id": str(token.id), "token_hint": token.token_hint,
                       "scopes": scopes, "state": "active"},
            )
            repo.session.commit()
            if wants_json:
                return _g3_ok(
                    {"id": str(token.id), "token": raw_token,
                     "token_hint": token.token_hint, "scopes": scopes},
                    status_code=201,
                )
            context = _g5_workers_context(
                db, repo, request, auth, role, new_token=raw_token,
                notice="token_created",
            )
        return _render(
            request, "settings/workers.html", auth=auth,
            page_title="Worker tokens", **context,
        )

    @app.post("/settings/workers/tokens/{token_id}/rotate", name="worker_token_rotate")
    async def worker_token_rotate(
        request: Request, token_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/workers")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_require_manage(db, auth)
            tid = _parse_uuid(token_id)
            old = repo.get(WorkerToken, tid) if tid is not None else None
            if old is None:
                raise AuthError(404, "not_found", message="Not found.")
            if old.revoked_at is not None:
                raise AuthError(409, "invalid_state", message="Token is already revoked.")
            now = clock.now()
            raw_token = new_worker_token()
            secret = worker_token_secret(request.app.state.settings, request.app.state.cfg)
            token_hash = hash_worker_token(secret, raw_token)
            new_row = repo.add(
                WorkerToken(
                    tenant_id=repo.tenant_id, name=old.name, token_hash=token_hash,
                    token_hint=token_hint(token_hash), scopes=list(old.scopes or []),
                    created_by=auth.user_id, created_at=now, rotated_from=old.id,
                )
            )
            old.revoked_at = now
            old.revoked_reason = "rotated"
            db.flush()
            _g5_audit(
                db, request, auth, "worker_token.rotated",
                target_type="worker_token", target_id=str(new_row.id),
                after={"worker_token_id": str(new_row.id), "rotated_from": str(old.id),
                       "token_hint": new_row.token_hint,
                       "scopes": list(new_row.scopes or []), "state": "active"},
            )
            repo.session.commit()
            if _g3_prefers_json(request):
                return _g3_ok(
                    {"id": str(new_row.id), "token": raw_token,
                     "token_hint": new_row.token_hint,
                     "scopes": list(new_row.scopes or [])},
                    status_code=201,
                )
            context = _g5_workers_context(
                db, repo, request, auth, role, new_token=raw_token,
                notice="token_rotated",
            )
        return _render(
            request, "settings/workers.html", auth=auth,
            page_title="Worker tokens", **context,
        )

    @app.post("/settings/workers/tokens/{token_id}/revoke", name="worker_token_revoke")
    async def worker_token_revoke(
        request: Request, token_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/workers")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            tid = _parse_uuid(token_id)
            token = repo.get(WorkerToken, tid) if tid is not None else None
            if token is None:
                raise AuthError(404, "not_found", message="Not found.")
            if token.revoked_at is None:
                token.revoked_at = clock.now()
                token.revoked_reason = "revoked"
                _g5_audit(
                    db, request, auth, "worker_token.revoked",
                    target_type="worker_token", target_id=str(token.id),
                    after={"worker_token_id": str(token.id), "state": "revoked",
                           "token_hint": token.token_hint},
                )
                repo.session.commit()
        if _g3_prefers_json(request):
            return _g3_ok({"id": str(tid), "revoked": True})
        return _redirect(request, "/settings/workers?notice=token_revoked")

    @app.post("/settings/workers/allowlist", name="worker_allowlist_add")
    async def worker_allowlist_add(request: Request, auth: AuthContext = Depends(require_auth)):
        import ipaddress

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/workers")
        cidr_raw = payload.get("cidr")
        if not isinstance(cidr_raw, str) or not cidr_raw.strip():
            raise AuthError(422, "validation_failed", fields=["cidr"])
        try:
            network = ipaddress.ip_network(cidr_raw.strip(), strict=False)
        except ValueError:
            raise AuthError(422, "validation_failed", fields=["cidr"]) from None
        note_raw = payload.get("note")
        note = note_raw.strip() if isinstance(note_raw, str) and note_raw.strip() else None
        if note is not None and (
            len(note) > 200
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in note)
        ):
            raise AuthError(422, "validation_failed", fields=["note"])
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            if repo.count(WorkerIpAllowlist) >= 50:
                raise AuthError(409, "allowlist_limit", message="At most 50 entries are allowed.")
            existing = db.scalar(
                repo.select(WorkerIpAllowlist, WorkerIpAllowlist.cidr == str(network))
            )
            if existing is not None:
                raise AuthError(409, "allowlist_exists", message="That network is already listed.")
            entry = repo.add(
                WorkerIpAllowlist(
                    tenant_id=repo.tenant_id, cidr=str(network), note=note,
                    created_by=auth.user_id,
                )
            )
            entry_id = str(entry.id)
            entry_cidr = str(network)
            _g5_audit(
                db, request, auth, "worker_allowlist.added",
                target_type="worker_allowlist", target_id=entry_id,
                after={"id": entry_id, "cidr": entry_cidr},
            )
            repo.session.commit()
        if _g3_prefers_json(request):
            return _g3_ok({"id": entry_id, "cidr": entry_cidr, "note": note},
                          status_code=201)
        return _redirect(request, "/settings/workers?notice=allowlist_added")

    @app.post(
        "/settings/workers/allowlist/{entry_id}/remove", name="worker_allowlist_remove"
    )
    async def worker_allowlist_remove(
        request: Request, entry_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/workers")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            eid = _parse_uuid(entry_id)
            entry = repo.get(WorkerIpAllowlist, eid) if eid is not None else None
            if entry is None:
                raise AuthError(404, "not_found", message="Not found.")
            cidr_value = str(entry.cidr)
            repo.delete(WorkerIpAllowlist, entry.id)
            _g5_audit(
                db, request, auth, "worker_allowlist.removed",
                target_type="worker_allowlist", target_id=str(eid),
                after={"id": str(eid), "cidr": cidr_value},
            )
            repo.session.commit()
        if _g3_prefers_json(request):
            return _g3_ok({"id": str(eid), "removed": True})
        return _redirect(request, "/settings/workers?notice=allowlist_removed")

    @app.get("/settings/guardrails", name="settings_guardrails")
    def settings_guardrails(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            pacing = get_pacing(repo, request.app.state.settings)
        return _render(
            request, "settings/guardrails.html", auth=auth,
            page_title="Guardrails",
            pacing={"per_hour": pacing.per_hour, "daily_cap": pacing.daily_cap,
                    "timezone": pacing.timezone},
            presets=list(PRESETS),
            current_ip=getattr(request.state, "client_ip", None),
            whoami_hint="Run the Sender App doctor or POST /api/v1/whoami to see its egress IP.",
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/settings/guardrails", name="guardrails_update")
    async def guardrails_update(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/guardrails")
        try:
            per_hour = int(str(payload.get("per_hour", "")))
            daily_cap = int(str(payload.get("daily_cap", "")))
        except ValueError:
            raise AuthError(422, "validation_failed",
                            fields=["per_hour", "daily_cap"]) from None
        timezone_name = payload.get("timezone")
        if not isinstance(timezone_name, str):
            raise AuthError(422, "validation_failed", fields=["timezone"])
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            old = get_pacing(repo, request.app.state.settings)
            try:
                new = save_pacing(
                    repo, per_hour=per_hour, daily_cap=daily_cap,
                    timezone=timezone_name.strip(), updated_by=auth.user_id,
                )
            except ValueError as exc:
                code_field = str(exc)
                fields = (
                    ["per_hour"] if "per_hour" in code_field else
                    ["daily_cap"] if "daily_cap" in code_field else ["timezone"]
                )
                raise AuthError(422, "validation_failed", fields=fields) from None
            _g5_audit(
                db, request, auth, "pacing.updated",
                target_type="pacing", target_id=str(auth.tenant_id),
                before={"per_hour": old.per_hour, "daily_cap": old.daily_cap,
                        "timezone": old.timezone},
                after={"per_hour": new.per_hour, "daily_cap": new.daily_cap,
                       "timezone": new.timezone},
            )
            repo.session.commit()
        if _g3_prefers_json(request):
            return _g3_ok({"per_hour": new.per_hour, "daily_cap": new.daily_cap,
                           "timezone": new.timezone})
        return _redirect(request, "/settings/guardrails?notice=pacing_updated")

    # ---------------------------- G6 public unsubscribe ----------------------
    PUBLIC_CSP = (
        "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )

    def _public_response(request: Request, template: str, context: dict, status_code: int):
        cfg = request.app.state.cfg
        base = {
            "request": request, "root_path": cfg.root_path, "page_title": "Unsubscribe",
            "theme_css_url": None,
        }
        base.update(context)
        response = request.app.state.templates.TemplateResponse(
            request, template, base, status_code=status_code
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = PUBLIC_CSP
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def _public_invalid(
        request: Request, *, status_code: int = 404, rate_limited: bool = False,
        retry_after: int | None = None,
    ):
        response = _public_response(
            request, "public/unsubscribe_invalid.html", {"rate_limited": rate_limited},
            status_code,
        )
        if retry_after is not None:
            response.headers["Retry-After"] = str(retry_after)
        return response

    def _public_limited(request: Request, now: datetime) -> tuple[bool, int | None]:
        from larcombe_core.g6.unsubscribe import public_rate_limit

        cfg = request.app.state.cfg
        return public_rate_limit(
            request.app.state.engine,
            client_ip=getattr(request.state, "client_ip", None),
            secret=cfg.session_secret, now=now,
            limit=request.app.state.settings.unsubscribe_rate_limit,
        )

    def _public_token(request: Request, now: datetime):
        from larcombe_core.g6.unsubscribe import resolve_unsubscribe_token

        raw = request.path_params.get("token", "")
        with Session(request.app.state.engine) as session:
            return resolve_unsubscribe_token(session, raw, now)

    @app.get("/u/{token}", name="unsubscribe_page")
    def unsubscribe_page(request: Request):
        from larcombe_core.g6.unsubscribe import unsubscribe_page_context

        now = clock.now()
        allowed, retry = _public_limited(request, now)
        if not allowed:
            return _public_invalid(
                request, status_code=429, rate_limited=True, retry_after=retry
            )
        record = _public_token(request, now)
        if record is None:
            return _public_invalid(request)
        cipher = request.app.state.cipher
        with Session(request.app.state.engine) as db:
            bind_tenant(db, record.tenant_id)
            repo = tenant_repository(db, record.tenant_id, cipher=cipher)
            token = request.path_params["token"]
            context = unsubscribe_page_context(repo, record, cipher=cipher)
            context["post_url"] = f"{request.app.state.cfg.root_path}/u/{token}"
            context["theme_css_url"] = (
                f"{request.app.state.cfg.root_path}/u/{token}/theme.css"
            )
        return _public_response(request, "public/unsubscribe.html", context, 200)

    @app.post("/u/{token}", name="unsubscribe_submit")
    async def unsubscribe_submit(request: Request):
        from larcombe_core.compliance.engine import ComplianceEngine
        from larcombe_core.g6.unsubscribe import (
            apply_unsubscribe_opt_out,
            unsubscribe_page_context,
        )

        now = clock.now()
        allowed, retry = _public_limited(request, now)
        if not allowed:
            with Session(request.app.state.engine) as gdb:
                write_audit(
                    gdb, tenant_id=None, actor_type="anonymous",
                    action="unsubscribe.rate_limited", target_type="public",
                    target_id="unsubscribe",
                    after={"method": "POST", "context": "unsubscribe"},
                    user_agent=_user_agent(request),
                )
                gdb.commit()
            return _public_invalid(
                request, status_code=429, rate_limited=True, retry_after=retry
            )
        record = _public_token(request, now)
        if record is None:
            return _public_invalid(request)
        cipher = request.app.state.cipher
        with Session(request.app.state.engine) as db:
            bind_tenant(db, record.tenant_id)
            repo = tenant_repository(db, record.tenant_id, cipher=cipher)
            engine_obj = ComplianceEngine(repo, cipher)
            context = unsubscribe_page_context(repo, record, cipher=cipher)
            already = context.get("already_unsubscribed", False)
            result = apply_unsubscribe_opt_out(
                engine_obj, tenant_id=record.tenant_id, record=record, now=now,
                evidence_ref=f"unsubscribe:{record.token_hash[:8]}",
            )
            context = unsubscribe_page_context(
                repo, record, cipher=cipher, unsubscribed=True,
                already=bool(already or result.get("already_unsubscribed")),
            )
            token = request.path_params["token"]
            context["post_url"] = f"{request.app.state.cfg.root_path}/u/{token}"
            context["theme_css_url"] = (
                f"{request.app.state.cfg.root_path}/u/{token}/theme.css"
            )
        return _public_response(request, "public/unsubscribe.html", context, 200)

    @app.get("/u/{token}/theme.css", name="unsubscribe_theme_css")
    def unsubscribe_theme_css(request: Request):
        from larcombe_core.g6.unsubscribe import get_unsubscribe_branding, theme_css

        now = clock.now()
        allowed, retry = _public_limited(request, now)
        if not allowed:
            response = Response(
                content=theme_css(None), status_code=429,
                media_type="text/css",
                headers={
                    "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy": "default-src 'none'",
                    "X-Robots-Tag": "noindex, nofollow",
                },
            )
            if retry is not None:
                response.headers["Retry-After"] = str(retry)
            return response
        record = _public_token(request, now)
        accent = None
        if record is not None:
            with Session(request.app.state.engine) as db:
                bind_tenant(db, record.tenant_id)
                repo = tenant_repository(db, record.tenant_id, cipher=request.app.state.cipher)
                accent = get_unsubscribe_branding(repo).get("accent_color")
        return Response(
            content=theme_css(accent), media_type="text/css",
            headers={
                "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'",
                "X-Robots-Tag": "noindex, nofollow",
            },
        )

    # ---------------------------- G6 portal replies --------------------------
    def _g6_reply_view(repo, cipher, reply) -> dict[str, Any]:

        message = repo.get(Message, reply.message_id) if reply.message_id else None
        campaign = repo.get(Campaign, message.campaign_id) if message is not None else None
        email = ""
        if reply.from_email_enc is not None:
            try:
                email = cipher.decrypt(
                    reply.from_email_enc, tenant_id=repo.tenant_id, table="reply_events",
                    column="from_email_enc", row_id=reply.id,
                )
            except Exception:
                email = ""
        subject = ""
        if reply.subject_enc is not None:
            try:
                subject = cipher.decrypt(
                    reply.subject_enc, tenant_id=repo.tenant_id, table="reply_events",
                    column="subject_enc", row_id=reply.id,
                )
            except Exception:
                subject = ""
        classification = dict(reply.classification_json or {})
        quarantined = message is None
        return {
            "id": str(reply.id), "received_at": reply.received_at,
            "intent": reply.intent, "email": email, "subject": subject,
            "matched": message is not None, "quarantined": quarantined,
            "matched_message_id": str(message.id) if message is not None else None,
            "matched_campaign_id": str(campaign.id) if campaign is not None else None,
            "matched_campaign_name": campaign.name if campaign is not None else None,
            "message_state": message.state if message is not None else None,
            "processed": reply.processed_at is not None,
            "processed_at": reply.processed_at,
            "reply_matches_recipient": reply.reply_matches_recipient,
            "classification": classification,
            "quarantine_reason": "unmatched" if quarantined else None,
            "evidence_ref": reply.evidence_ref,
            "follow_up_message_id": None,
            "body": "",
        }

    def _g6_follow_up_message(repo, cipher, message: Message) -> dict[str, Any]:
        campaign = repo.get(Campaign, message.campaign_id)
        contact = repo.get(Contact, message.contact_id)
        email, display = _g5_contact_info(repo, cipher, contact.id) if contact else ("", "")
        subject = ""
        if message.subject_enc is not None:
            try:
                subject = cipher.decrypt(
                    message.subject_enc, tenant_id=repo.tenant_id, table="messages",
                    column="subject_enc", row_id=message.id,
                )
            except Exception:
                subject = ""
        result = {
            "id": str(message.id), "state": message.state,
            "campaign_id": str(message.campaign_id),
            "campaign_name": campaign.name if campaign is not None else None,
            "contact_id": str(message.contact_id),
            "email": email, "display_name": display,
            "subject_preview": subject[:80],
            "error": message.error,
            "placeholder": bool(
                campaign is not None
                and campaign.follow_up_template_source == "placeholder"
            ),
            "follow_up_template_source": (
                campaign.follow_up_template_source if campaign is not None else None
            ),
            "source_reply_id": (
                str(message.follow_up_reply_event_id)
                if message.follow_up_reply_event_id else None
            ),
            "source_message_id": None,
            "source_campaign_id": (
                str(campaign.source_campaign_id)
                if campaign is not None and campaign.source_campaign_id else None
            ),
            "consent_recorded": True,
        }
        if message.follow_up_reply_event_id is not None:
            src_reply = repo.get(ReplyEvent, message.follow_up_reply_event_id)
            if src_reply is not None and src_reply.message_id is not None:
                result["source_message_id"] = str(src_reply.message_id)
        return result

    def _g6_reply_or_404(repo, reply_id: str) -> ReplyEvent:
        rid = _parse_uuid(reply_id)
        reply = repo.get(ReplyEvent, rid) if rid is not None else None
        if reply is None:
            raise AuthError(404, "not_found", message="Not found.")
        return reply

    def _g6_follow_up_or_404(repo, message_id: str) -> Message:
        mid = _parse_uuid(message_id)
        message = repo.get(Message, mid) if mid is not None else None
        if message is None or message.origin != "follow_up":
            raise AuthError(404, "not_found", message="Not found.")
        return message

    def _g6_safe_next(request: Request, payload: dict, fallback: str) -> str:
        candidate = payload.get("next")
        if isinstance(candidate, str):
            safe = _safe_next_url(candidate)
            if safe is not None:
                return safe
        return fallback

    @app.get("/replies", name="replies_index")
    def replies_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        filter_value = request.query_params.get("filter", "all")
        if filter_value not in ("all", "matched", "quarantined"):
            filter_value = "all"
        intent_value = request.query_params.get("intent", "")
        if intent_value not in ("opt_out", "positive", "negative", "auto_reply", "unknown"):
            intent_value = ""
        page = max(1, int(str(request.query_params.get("page", "1")) or "1")) if str(
            request.query_params.get("page", "1")
        ).isdigit() else 1
        page_size = 25
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            rows = list(db.scalars(repo.select(ReplyEvent).order_by(
                ReplyEvent.received_at.desc(), ReplyEvent.id.desc()
            )).all())
            total_quarantine = sum(1 for r in rows if r.message_id is None)
            views = [_g6_reply_view(repo, cipher, r) for r in rows]
            if filter_value == "matched":
                views = [v for v in views if v["matched"]]
            elif filter_value == "quarantined":
                views = [v for v in views if v["quarantined"]]
            if intent_value:
                views = [v for v in views if v["intent"] == intent_value]
            total = len(views)
            pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, pages)
            views = views[(page - 1) * page_size: page * page_size]
            prev_url = (
                f"{request.app.state.cfg.root_path}/replies?filter={filter_value}"
                f"&intent={intent_value}&page={page - 1}" if page > 1 else None
            )
            next_url = (
                f"{request.app.state.cfg.root_path}/replies?filter={filter_value}"
                f"&intent={intent_value}&page={page + 1}" if page < pages else None
            )
        return _render(
            request, "replies/index.html", auth=auth, page_title="Replies",
            replies=views, filter=filter_value, intent=intent_value, page=page,
            pages=pages, total=total, quarantine_count=total_quarantine,
            prev_url=prev_url, next_url=next_url, notice=_g5_notice(request),
            can_manage=_g5_can_manage(role),
        )

    @app.get("/replies/{reply_id}", name="reply_detail")
    def reply_detail(request: Request, reply_id: str, auth: AuthContext = Depends(require_auth)):
        from larcombe_core.g6.unsubscribe import get_follow_up_template

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            reply = _g6_reply_or_404(repo, reply_id)
            view = _g6_reply_view(repo, cipher, reply)
            if reply.body_enc is not None:
                try:
                    view["body"] = cipher.decrypt(
                        reply.body_enc, tenant_id=repo.tenant_id, table="reply_events",
                        column="body_enc", row_id=reply.id,
                    )
                except Exception:
                    view["body"] = ""
            existing = db.scalar(
                repo.select(Message, Message.follow_up_reply_event_id == reply.id).limit(1)
            )
            view["follow_up_message_id"] = str(existing.id) if existing is not None else None
            _tmpl, source = get_follow_up_template(repo)
            can_create = (
                reply.message_id is not None
                and reply.reply_matches_recipient is True
                and reply.intent == "positive"
                and existing is None
            )
            follow_up_note = None
            skip_reason = None
            if not can_create:
                if reply.message_id is None:
                    skip_reason = "unmatched"
                elif reply.intent != "positive":
                    skip_reason = "not_positive"
                elif reply.reply_matches_recipient is not True:
                    skip_reason = "not_matched_positive"
                elif existing is not None:
                    skip_reason = "already_created"
            source_msg = repo.get(Message, reply.message_id) if reply.message_id else None
            source_campaign = (
                repo.get(Campaign, source_msg.campaign_id) if source_msg is not None else None
            )
            follow_source = None
            if existing is not None and source_msg is not None:
                follow_source = {
                    "reply_id": str(reply.id),
                    "source_campaign_id": str(source_campaign.id) if source_campaign else None,
                    "source_campaign_name": source_campaign.name if source_campaign else None,
                    "source_message_id": str(source_msg.id),
                    "follow_up_template_source": source,
                    "placeholder": source == "placeholder",
                }
            decision = None
            if reply.message_id is not None:
                source_message = repo.get(Message, reply.message_id)
                policy = (
                    repo.get(CompliancePolicy, source_message.policy_id)
                    if source_message is not None else None
                )
                if policy is not None:
                    events = list(db.scalars(
                        repo.select(ComplianceEvent)
                        .where(ComplianceEvent.message_id == source_message.id)
                        .order_by(ComplianceEvent.created_at.desc())
                        .limit(20)
                    ).all())
                    sources_map = _g5_source_map(policy)
                    # Prefer the event that carries an explanation/citation;
                    # reply events may be boundary marker rows with no decision.
                    chosen = None
                    for candidate_event in events:
                        if (
                            candidate_event.explanation
                            or candidate_event.source_ids
                            or candidate_event.reason_code
                        ):
                            chosen = candidate_event
                            break
                    chosen = chosen or (events[0] if events else None)
                    if chosen is not None:
                        citation_ids = list(chosen.source_ids or [])
                        if not citation_ids:
                            for candidate_event in events:
                                if candidate_event.source_ids:
                                    citation_ids = list(candidate_event.source_ids)
                                    break
                        if not citation_ids:
                            citation_ids = list(sources_map.keys())[:4]
                        decision = {
                            "decision": chosen.decision,
                            "reason_code": chosen.reason_code,
                            "explanation": (
                                chosen.explanation
                                or "The reply was classified and matched to this message."
                            ),
                            "sources": [
                                sources_map[s] for s in citation_ids if s in sources_map
                            ],
                        }
        return _render(
            request, "replies/detail.html", auth=auth, page_title="Reply",
            reply=view, decision=decision, can_create_follow_up=can_create,
            follow_up_note=follow_up_note, skip_reason=skip_reason,
            follow_up_source=follow_source, notice=_g5_notice(request),
            can_manage=_g5_can_manage(role),
        )

    @app.post("/replies/{reply_id}/follow-up", name="reply_follow_up_create")
    async def reply_follow_up_create(
        request: Request, reply_id: str, auth: AuthContext = Depends(require_auth)
    ):
        from larcombe_core.compliance.engine import ComplianceEngine
        from larcombe_core.g6.replies import create_follow_up_for_reply

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/replies/{reply_id}")
        cfg = request.app.state.cfg
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            reply = _g6_reply_or_404(repo, reply_id)
            engine_obj = ComplianceEngine(repo, cipher)
            created = create_follow_up_for_reply(
                repo, engine_obj, cipher, reply_id=reply.id, now=clock.now(),
                base_url=f"{cfg.origin}{cfg.root_path}", settings=request.app.state.settings,
                actor_type="user", actor_id=str(auth.user_id),
            )
        if created.get("created"):
            return _redirect(request, "/follow-ups?notice=follow_up_created")
        return _redirect(
            request, f"/replies/{reply_id}?notice=follow_up_skipped"
        )

    @app.get("/follow-ups", name="follow_ups_index")
    def follow_ups_index(request: Request, auth: AuthContext = Depends(require_auth)):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        state_filter = request.query_params.get("state", "")
        if state_filter not in ("draft", "held", "pending_review", "approved", "sent", "replied"):
            state_filter = ""
        page = 1
        if str(request.query_params.get("page", "1")).isdigit():
            page = max(1, int(str(request.query_params.get("page", "1"))))
        page_size = 25
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            rows = list(db.scalars(repo.select(Message).where(
                Message.origin == "follow_up"
            ).order_by(Message.created_at.desc(), Message.id.desc())).all())
            if state_filter:
                rows = [m for m in rows if m.state == state_filter]
            total = len(rows)
            pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, pages)
            messages = [
                _g6_follow_up_message(repo, cipher, m)
                for m in rows[(page - 1) * page_size: page * page_size]
            ]
        return _render(
            request, "follow_ups/index.html", auth=auth, page_title="Follow-ups",
            messages=messages, state=state_filter, page=page, pages=pages, total=total,
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    def _g6_follow_up_values(repo, cipher, message: Message) -> dict[str, str]:
        if isinstance(message.draft_template_json, dict):
            return {
                "subject": str(message.draft_template_json.get("subject", "")),
                "body": str(message.draft_template_json.get("body", "")),
            }
        if message.subject_enc is not None and message.body_enc is not None:
            try:
                return {
                    "subject": cipher.decrypt(
                        message.subject_enc, tenant_id=repo.tenant_id, table="messages",
                        column="subject_enc", row_id=message.id,
                    ),
                    "body": cipher.decrypt(
                        message.body_enc, tenant_id=repo.tenant_id, table="messages",
                        column="body_enc", row_id=message.id,
                    ),
                }
            except Exception:
                pass
        return {"subject": "", "body": ""}

    def _g6_follow_up_preview(repo, cipher, message: Message, values: dict[str, str]):
        from larcombe_core.compliance import loader as compliance_loader
        from larcombe_core.g5 import templates as g5_templates

        tenant = repo.session.get(Tenant, repo.tenant_id)
        policy = repo.get(CompliancePolicy, message.policy_id)
        contact = repo.get(Contact, message.contact_id)
        if tenant is None or policy is None or contact is None:
            return None
        loaded = compliance_loader.get_loaded_module(
            policy.module_id, version=policy.module_version
        )
        if loaded is None:
            return None
        try:
            url = None
            if g5_templates.template_needs_unsubscribe_url(
                values, loaded.metadata, "follow_up"
            ):
                url = "https://preview.invalid/u/preview"
            rendered = g5_templates.render_message(
                values, tenant=tenant, policy=policy, contact=contact, cipher=cipher,
                metadata=loaded.metadata, message_kind="follow_up",
                unsubscribe_url=url, preview=True,
            )
            return {"subject": rendered.subject, "body": rendered.letter_body}
        except Exception:
            return None

    @app.get("/follow-ups/{message_id}/edit", name="follow_up_edit")
    def follow_up_edit(
        request: Request, message_id: str, auth: AuthContext = Depends(require_auth)
    ):
        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            message = _g6_follow_up_or_404(repo, message_id)
            summary = _g6_follow_up_message(repo, cipher, message)
            values = _g6_follow_up_values(repo, cipher, message)
            preview = _g6_follow_up_preview(repo, cipher, message, values)
        return _render(
            request, "follow_ups/edit.html", auth=auth, page_title="Edit follow-up",
            message=summary, values=values, preview=preview, errors=[],
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/follow-ups/{message_id}/edit", name="follow_up_update")
    async def follow_up_update(
        request: Request, message_id: str, auth: AuthContext = Depends(require_auth)
    ):
        from larcombe_core.compliance.engine import ComplianceEngine
        from larcombe_core.g6.replies import edit_follow_up

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, f"/follow-ups/{message_id}/edit")
        cfg = request.app.state.cfg
        subject = payload.get("subject", "")
        body = payload.get("body", "")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            message = _g6_follow_up_or_404(repo, message_id)
            engine_obj = ComplianceEngine(repo, cipher)
            try:
                updated = edit_follow_up(
                    repo, engine_obj, cipher, message_id=message.id, subject=subject,
                    body=body, now=clock.now(), actor_id=str(auth.user_id),
                    base_url=f"{cfg.origin}{cfg.root_path}",
                    settings=request.app.state.settings,
                )
            except G5Error as exc:
                if exc.status_code == 422:
                    summary = _g6_follow_up_message(repo, cipher, message)
                    values = {"subject": subject, "body": body}
                    return _render(
                        request, "follow_ups/edit.html", auth=auth,
                        page_title="Edit follow-up", message=summary, values=values,
                        preview=_g6_follow_up_preview(repo, cipher, message, values),
                        errors=[exc.code], notice=None, can_manage=True,
                        status_code=422,
                    )
                raise AuthError(exc.status_code, exc.code, message="Could not update.") from None
            if updated is None or updated.state != "draft":
                notice = "follow_up_held"
            else:
                notice = "follow_up_updated"
        return _redirect(request, f"/follow-ups?notice={notice}")

    # ---------------------------- G6 settings --------------------------------
    @app.get("/settings/dns", name="settings_dns")
    def settings_dns(request: Request, auth: AuthContext = Depends(require_auth)):
        from larcombe_core.g6.dns_check import check_dns
        from larcombe_core.g6.dns_settings import MODES, get_dns_settings

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        result = None
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            tenant = db.get(Tenant, auth.tenant_id)
            dns = get_dns_settings(repo, tenant)
            domains = list(tenant.sending_domains or [])
            if request.query_params.get("check") == "1" and dns["domain"] and dns["selector"]:
                resolver = getattr(request.app.state, "dns_resolver", None)
                try:
                    result = check_dns(
                        dns["domain"], dns["selector"], resolver=resolver, now=clock.now()
                    )
                except ValueError:
                    result = None
        return _render(
            request, "settings/dns.html", auth=auth, page_title="DNS diagnostics",
            dns=dns, domains=domains, modes=list(MODES), result=result,
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/settings/dns", name="settings_dns_update")
    async def settings_dns_update(request: Request, auth: AuthContext = Depends(require_auth)):
        from larcombe_core.g6.dns_settings import save_dns_settings

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/dns")
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            tenant = db.get(Tenant, auth.tenant_id)
            try:
                save_dns_settings(
                    repo, tenant, domain=payload.get("domain"),
                    selector=payload.get("selector", ""), mode=payload.get("mode", "warn"),
                    actor_id=str(auth.user_id), now=clock.now(),
                )
            except G5Error as exc:
                raise AuthError(422, "validation_failed", fields=exc.fields) from None
        next_path = _g6_safe_next(request, payload, "/settings/dns?notice=dns_updated")
        return _redirect(request, next_path)

    @app.get("/settings/unsubscribe", name="settings_unsubscribe")
    def settings_unsubscribe(request: Request, auth: AuthContext = Depends(require_auth)):
        from larcombe_core.g6.unsubscribe import get_unsubscribe_branding, get_unsubscribe_expiry

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            branding = get_unsubscribe_branding(repo)
            expiry = get_unsubscribe_expiry(repo, request.app.state.settings)
        preview = {
            "display_name": branding.get("display_name") or auth.tenant_name,
            "masked_recipient": "j***@example.com",
            "intro_text": branding.get("intro_text")
            or "Confirm below and we will stop sending you campaign emails.",
            "logo_url": branding.get("logo_url"),
            "accent_color": branding.get("accent_color"),
        }
        return _render(
            request, "settings/unsubscribe.html", auth=auth, page_title="Unsubscribe page",
            branding=branding, expiry_days=expiry, expiry_default=365, preview=preview,
            notice=_g5_notice(request), can_manage=_g5_can_manage(role),
        )

    @app.post("/settings/unsubscribe", name="settings_unsubscribe_update")
    async def settings_unsubscribe_update(
        request: Request, auth: AuthContext = Depends(require_auth)
    ):
        from larcombe_core.g6.unsubscribe import (
            save_unsubscribe_page,
            validate_branding,
        )

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/unsubscribe")
        try:
            branding = validate_branding(
                display_name=payload.get("display_name"),
                accent_color=payload.get("accent_color"),
                logo_url=payload.get("logo_url"),
                intro_text=payload.get("intro_text"),
            )
            expiry = int(str(payload.get("expiry_days", "365")))
        except (ValueError, TypeError):
            raise AuthError(422, "validation_failed",
                            fields=["display_name", "accent_color", "logo_url",
                                    "intro_text", "expiry_days"]) from None
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            try:
                save_unsubscribe_page(repo, branding=branding, expiry_days=expiry)
            except ValueError:
                raise AuthError(422, "validation_failed", fields=["expiry_days"]) from None
            _g5_audit(
                db, request, auth, "unsubscribe.settings_updated",
                target_type="settings", target_id="unsubscribe_page",
                after={**branding, "expiry_days": expiry},
            )
            repo.session.commit()
        return _redirect(request, "/settings/unsubscribe?notice=unsubscribe_updated")

    @app.get("/settings/follow-ups", name="settings_follow_ups")
    def settings_follow_ups(request: Request, auth: AuthContext = Depends(require_auth)):
        from larcombe_core.g6.unsubscribe import FOLLOW_UP_PLACEHOLDER, get_follow_up_template

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            role = _g5_role(db, auth)
            template, source = get_follow_up_template(repo)
        return _render(
            request, "settings/follow_ups.html", auth=auth,
            page_title="Follow-up template", template=None if source == "placeholder" else template,
            placeholder=FOLLOW_UP_PLACEHOLDER, follow_up_template_source=source,
            values=None, errors=None, notice=_g5_notice(request),
            can_manage=_g5_can_manage(role),
        )

    @app.post("/settings/follow-ups", name="settings_follow_ups_update")
    async def settings_follow_ups_update(
        request: Request, auth: AuthContext = Depends(require_auth)
    ):
        from larcombe_core.g6.unsubscribe import save_follow_up_template

        engine_db = request.app.state.engine
        cipher: FieldCipher = request.app.state.cipher
        payload = await require_csrf(request, auth=auth)
        _g3_step_up(request, auth, payload, "/settings/follow-ups")
        reset = payload.get("reset") == "1"
        with Session(engine_db) as db:
            repo = tenant_repository(db, auth.tenant_id, cipher=cipher)
            _g5_require_manage(db, auth)
            if reset:
                row = db.get(Setting, (auth.tenant_id, "follow_up_template"))
                if row is not None:
                    db.delete(row)
                _g5_audit(
                    db, request, auth, "follow_up_template.reset",
                    target_type="settings", target_id="follow_up_template",
                    after={"source": "placeholder"},
                )
                db.commit()
            else:
                try:
                    save_follow_up_template(
                        repo, {"subject": payload.get("subject", ""),
                               "body": payload.get("body", "")}
                    )
                except ValueError as exc:
                    raise AuthError(422, str(exc)) from None
                _g5_audit(
                    db, request, auth, "follow_up_template.updated",
                    target_type="settings", target_id="follow_up_template",
                    after={"source": "tenant"},
                )
                repo.session.commit()
        notice = "follow_up_template_reset" if reset else "follow_up_template_updated"
        return _redirect(request, f"/settings/follow-ups?notice={notice}")

    return app
