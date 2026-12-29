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
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import qrcode
import qrcode.image.svg
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, select, text, update
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from larcombe_core import clock
from larcombe_core.audit import write_audit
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
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.models import Membership, Tenant, User
from larcombe_core.db.models_auth import (
    AuthChallenge,
    AuthSession,
    Invite,
    LoginAttempt,
    PasskeyCredential,
    RecoveryCode,
    TotpSecret,
)
from larcombe_core.services.identity import find_user_by_email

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
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.force_html = force_html
        self.next_url = next_url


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
    content_type = request.headers.get("content-type", "")
    if request.method not in ("GET", "HEAD") and (
        content_type.startswith("application/x-www-form-urlencoded")
        or content_type.startswith("multipart/form-data")
    ):
        return True
    accept = request.headers.get("accept", "")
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
    if "\\" in value or "\r" in value or "\n" in value or "://" in value:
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
    cfg: RuntimeConfig = request.app.state.cfg
    data = await _payload(request)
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
    template: str,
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
        request, template, context, status_code=status_code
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
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the Larcombe portal app, validating config and the runtime DB role."""
    resolved = settings or Settings()
    cfg = load_runtime_config(resolved)
    if not resolved.database_url:
        raise ValueError("LARCOMBE_DATABASE_URL (or DATABASE_URL) is required for the runtime app")
    cipher = FieldCipher.from_settings(resolved)
    engine = create_engine(resolved.database_url)
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles "
                "WHERE rolname = current_user"
            )
        ).one()
        current_user, is_super, bypass_rls = row
        if is_super or bypass_rls:
            engine.dispose()
            raise RuntimeError(
                "runtime database role must not be SUPERUSER or BYPASSRLS; "
                "use the larcombe_app role"
            )
        owner = conn.execute(
            text(
                "SELECT tableowner FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename = 'users'"
            )
        ).scalar()
        if owner == current_user:
            engine.dispose()
            raise RuntimeError(
                "runtime database role must not own Larcombe tables; use the larcombe_app role"
            )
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
    app.add_middleware(PortalMiddleware)
    app.mount(
        "/static",
        StaticFiles(directory=str(cfg.web_dir / "static"), html=False),
        name="static",
    )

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
            }
            response = templates.TemplateResponse(
                request, "error.html", context, status_code=exc.status_code
            )
            response.headers["Cache-Control"] = "no-store"
            return response
        return JSONResponse(
            {"error": exc.code},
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
        return _redirect(request, "/account/sessions")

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

    return app
