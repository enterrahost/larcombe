"""Opaque unsubscribe tokens, public rate limit, settings and opt-out application (ADR 0008 §4)."""

from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.auth.security import hmac_sha256_hex
from larcombe_core.db.models import Contact, LedgerNeverMail, Message, Setting, Tenant
from larcombe_core.db.models_g6 import PublicRateLimit, UnsubscribeToken
from larcombe_core.g5.templates import (
    TemplateError,
    validate_template,
)

TOKEN_PREFIX = "v1."
_TOKEN_RE = re.compile(r"^v1\.[A-Za-z0-9_-]+$")
RATE_WINDOW_SECONDS = 600
_ACCENT_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
DEFAULT_ACCENT = "#1f5f5b"

FOLLOW_UP_PLACEHOLDER: dict[str, str] = {
    "subject": "Following up",
    "body": (
        "Hello {{first_name}},\n\n"
        "Thank you for your reply. As requested, here is a little more information "
        "about {{legal_name}}.\n\n"
        "Please reply if you would like to discuss this further.\n\n"
        "To stop receiving these emails, you can unsubscribe here: {{unsubscribe_url}}"
    ),
}


def new_unsubscribe_token() -> str:
    raw = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    return f"{TOKEN_PREFIX}{raw}"


def hash_unsubscribe_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def mask_email(email: str | None) -> str | None:
    if not email or "@" not in email:
        return None
    local, domain = email.split("@", 1)
    prefix = local[:1] or "*"
    return f"{prefix}***@{domain}"


def issue_unsubscribe_token(
    repo, cipher, *, policy, contact, message_id, metadata, message_kind,
    now: datetime, settings=None, base_url: str = "https://localhost",
) -> str:
    email_hash = contact.email_hash
    expires_at = None
    if getattr(metadata, "id", None) != "can-spam":
        days = get_unsubscribe_expiry(repo, settings)
        expires_at = now + timedelta(days=days)
    raw = new_unsubscribe_token()
    repo.add(
        UnsubscribeToken(
            tenant_id=repo.tenant_id, token_hash=hash_unsubscribe_token(raw),
            recipient_key=contact.company_key, email_hash=email_hash,
            policy_id=policy.id if policy is not None else None,
            message_id=uuid.UUID(str(message_id)) if message_id is not None else None,
            expires_at=expires_at, created_at=now,
        )
    )
    return f"{base_url.rstrip('/')}/u/{raw}"


def resolve_unsubscribe_token(
    session: Session, raw: object, now: datetime
) -> UnsubscribeToken | None:
    if not isinstance(raw, str) or len(raw) > 256 or not _TOKEN_RE.fullmatch(raw):
        return None
    record = session.scalar(
        select(UnsubscribeToken).where(
            UnsubscribeToken.token_hash == hash_unsubscribe_token(raw)
        )
    )
    if record is None or record.revoked_at is not None:
        return None
    if record.expires_at is not None and record.expires_at <= now:
        return None
    return record


def public_rate_limit(
    engine, *, client_ip: str | None, secret: bytes, now: datetime, limit: int
) -> tuple[bool, int | None]:
    """Atomic hashed-IP fixed-window increment before token lookup (no raw IP stored)."""
    bucket = "unsubscribe:" + hmac_sha256_hex(
        secret, f"larcombe-public-rate:{client_ip or 'unknown'}"
    )
    for _attempt in range(3):
        try:
            with Session(engine) as session:
                row = session.scalar(
                    select(PublicRateLimit)
                    .where(PublicRateLimit.bucket == bucket)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if row is None:
                    session.add(
                        PublicRateLimit(
                            bucket=bucket, window_started_at=now, count=1, updated_at=now
                        )
                    )
                    session.commit()
                    return True, None
                elapsed = (now - row.window_started_at).total_seconds()
                if elapsed >= RATE_WINDOW_SECONDS:
                    row.window_started_at = now
                    row.count = 1
                    row.updated_at = now
                elif row.count >= limit:
                    retry = max(1, math.ceil(RATE_WINDOW_SECONDS - elapsed))
                    session.commit()
                    return False, retry
                else:
                    row.count += 1
                    row.updated_at = now
                session.commit()
                return True, None
        except IntegrityError:
            continue
    return True, None


def _setting(repo, key: str) -> dict[str, Any] | None:
    row = repo.session.scalar(
        select(Setting).where(Setting.tenant_id == repo.tenant_id, Setting.key == key)
    )
    if row is None or not isinstance(row.value_json, dict):
        return None
    return row.value_json


def get_unsubscribe_expiry(repo, settings=None) -> int:
    value = _setting(repo, "unsubscribe") or {}
    days = value.get("expiry_days")
    if isinstance(days, int) and not isinstance(days, bool) and 1 <= days <= 3650:
        return days
    default = getattr(settings, "unsubscribe_expiry_days", 365) if settings is not None else 365
    return int(default) if isinstance(default, int) and 1 <= default <= 3650 else 365


def validate_branding(
    *, display_name: object = None, accent_color: object = None,
    logo_url: object = None, intro_text: object = None,
) -> dict[str, Any]:
    branding: dict[str, Any] = {
        "display_name": None, "accent_color": None, "logo_url": None, "intro_text": None,
    }
    def _unsafe_text(value: str) -> bool:
        return "@" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)

    if display_name not in (None, ""):
        if (
            not isinstance(display_name, str) or len(display_name.strip()) > 100
            or _unsafe_text(display_name)
        ):
            raise ValueError("invalid_display_name")
        branding["display_name"] = display_name.strip() or None
    if accent_color not in (None, ""):
        if not isinstance(accent_color, str) or not _ACCENT_RE.fullmatch(accent_color.strip()):
            raise ValueError("invalid_accent_color")
        branding["accent_color"] = accent_color.strip()
    if logo_url not in (None, ""):
        if (
            not isinstance(logo_url, str) or len(logo_url) > 500
            or not logo_url.startswith("/") or logo_url.startswith("//")
            or "://" in logo_url or "\\" in logo_url
            or any(ch.isspace() or ord(ch) < 32 for ch in logo_url)
            or "@" in logo_url
        ):
            raise ValueError("invalid_logo_url")
        branding["logo_url"] = logo_url
    if intro_text not in (None, ""):
        if (
            not isinstance(intro_text, str) or len(intro_text) > 500
            or _unsafe_text(intro_text)
        ):
            raise ValueError("invalid_intro_text")
        branding["intro_text"] = intro_text.strip() or None
    return branding


def get_unsubscribe_branding(repo) -> dict[str, Any]:
    try:
        return validate_branding(**(_setting(repo, "unsubscribe_page") or {}))
    except ValueError:
        return validate_branding()


def save_unsubscribe_page(repo, *, branding: dict[str, Any], expiry_days: int) -> None:
    if (
        isinstance(expiry_days, bool) or not isinstance(expiry_days, int)
        or not 1 <= expiry_days <= 3650
    ):
        raise ValueError("invalid_expiry_days")
    repo.put_setting("unsubscribe_page", branding)
    repo.put_setting("unsubscribe", {"expiry_days": expiry_days})


def theme_css(accent_color: str | None) -> str:
    accent = (
        accent_color
        if isinstance(accent_color, str) and _ACCENT_RE.fullmatch(accent_color)
        else DEFAULT_ACCENT
    )
    return (
        ":root{color-scheme:light}"
        "*,*::before,*::after{box-sizing:border-box}"
        "body{margin:0;background:#f6f7f8;color:#182024;"
        "font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
        "line-height:1.5}"
        "main{max-width:40rem;margin:0 auto;padding:2rem 1rem}"
        "[data-lc-component='skip-link']{position:absolute;left:-9999px;top:0;"
        "background:#182024;color:#fff;padding:.6rem 1rem;z-index:100}"
        "[data-lc-component='skip-link']:focus{left:1rem;top:1rem;outline:2px solid "
        f"{accent};outline-offset:2px}}"
        "[data-lc-component='public-shell']{width:100%}"
        "[data-lc-component='card']{background:#fff;border:1px solid #e2e6ea;"
        "border-radius:.75rem;padding:2rem;box-shadow:0 1px 2px rgba(24,32,36,.06);"
        f"border-top:.4rem solid {accent}}}"
        "[data-lc-component='eyebrow']{margin:0 0 .35rem;color:#5b6770;"
        "font-size:.78rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase}"
        f"h1,[data-lc-component='heading']{{margin:0 0 1rem;color:{accent};"
        "font-size:1.75rem;line-height:1.25}"
        "[data-lc-component='muted']{margin:0 0 1rem;color:#344148}"
        "a{color:#1f5f5b}"
        "[data-lc-component='alert']{margin:1.25rem 0;padding:.85rem 1rem;"
        "border-radius:.5rem;border:1px solid #cfe0df;background:#f1f8f7;color:#23383a}"
        "[data-lc-component='hint']{margin:1rem 0 0;color:#5b6770;font-size:.875rem}"
        "form[data-lc-form='unsubscribe-confirm']{margin:1.5rem 0 .5rem}"
        "button,[data-lc-component='button']{display:inline-block;cursor:pointer;"
        "background:#182024;color:#fff;border:0;border-radius:.45rem;"
        "padding:.75rem 1.25rem;font-size:1rem;font-weight:600;line-height:1.2}"
        "button:hover,[data-lc-component='button']:hover{background:#2c3a42}"
        "button:focus-visible,[data-lc-component='button']:focus-visible{"
        f"outline:3px solid {accent};outline-offset:2px}}"
        "p{margin:0 0 1rem;line-height:1.55}"
        "@media (max-width:32rem){main{padding:1rem .75rem}"
        "[data-lc-component='card']{padding:1.25rem}h1,"
        "[data-lc-component='heading']{font-size:1.45rem}}"
    )


def get_follow_up_template(repo, metadata=None) -> tuple[dict[str, str], str]:
    raw = _setting(repo, "follow_up_template")
    if isinstance(raw, dict):
        try:
            subject, body = validate_template(raw, link_mode="allowed")
            return {"subject": subject, "body": body}, "tenant"
        except TemplateError:
            pass
    return dict(FOLLOW_UP_PLACEHOLDER), "placeholder"


def validate_follow_up_template(repo, template: object) -> dict[str, str]:
    subject, body = validate_template(template, link_mode="allowed")
    return {"subject": subject, "body": body}


def save_follow_up_template(repo, template: object) -> dict[str, str]:
    clean = validate_follow_up_template(repo, template)
    repo.put_setting("follow_up_template", clean)
    return clean


def apply_unsubscribe_opt_out(
    engine, *, tenant_id, record: UnsubscribeToken, now: datetime, evidence_ref: str
) -> dict[str, Any]:
    """Permanent never-mail by opaque keys, then optional engine opt_out baseline."""
    repo = engine.repo
    session = repo.session
    message = repo.get(Message, record.message_id) if record.message_id is not None else None
    contact = repo.get(Contact, message.contact_id) if message is not None else None
    ledger_message_id = message.id if message is not None else None
    engine_message_id = (
        message.id
        if (
            message is not None and contact is not None
            and contact.email_hash == record.email_hash
            and contact.company_key == record.recipient_key
        )
        else None
    )
    # Serialise concurrent POSTs on the token row and make applied_at strictly
    # one-way: the loser blocks then sees rowcount 0 without touching the row.
    session.execute(
        update(UnsubscribeToken)
        .where(
            UnsubscribeToken.tenant_id == repo.tenant_id,
            UnsubscribeToken.id == record.id,
            UnsubscribeToken.applied_at.is_(None),
        )
        .values(applied_at=now)
    )
    existing = session.scalars(
        select(LedgerNeverMail).where(
            LedgerNeverMail.tenant_id == repo.tenant_id,
            LedgerNeverMail.reason == "opt_out",
            LedgerNeverMail.recipient_key.in_([f"e:{record.email_hash}", record.recipient_key]),
        )
    ).all()
    already = bool(existing)
    created = repo.record_opt_out_by_keys(
        email_hash=record.email_hash, recipient_key=record.recipient_key,
        evidence_ref=evidence_ref, message_id=ledger_message_id,
    )
    write_audit(
        session, tenant_id=repo.tenant_id, actor_type="system",
        action="unsubscribe.applied", target_type="unsubscribe_token",
        target_id=str(record.id),
        after={
            "token_hint": record.token_hash[:8],
            "message_id": str(record.message_id) if record.message_id else None,
            "policy_id": str(record.policy_id) if record.policy_id else None,
            "recipient_key": record.recipient_key, "email_hash": record.email_hash,
            "evidence_ref": evidence_ref, "already_unsubscribed": already,
            "idempotent": not bool(created), "count": len(created), "source": "link",
        },
    )
    session.commit()
    engine_error = None
    if engine_message_id is not None:
        try:
            engine.handle_event(
                "opt_out", message_id=engine_message_id, evidence_ref=evidence_ref,
                actor_type="system", actor_id=None,
            )
        except Exception as exc:
            engine_error = type(exc).__name__
            try:
                session.rollback()
                write_audit(
                    session, tenant_id=repo.tenant_id, actor_type="system",
                    action="module_error", target_type="unsubscribe_token",
                    target_id=str(record.id),
                    after={
                        "message_id": str(record.message_id) if record.message_id else None,
                        "reason_code": "module_error", "error_code": engine_error,
                        "token_hint": record.token_hash[:8],
                    },
                )
                session.commit()
            except Exception:
                session.rollback()
    return {
        "already_unsubscribed": already, "created": len(created),
        "engine_error": engine_error,
    }


def unsubscribe_page_context(
    repo, record: UnsubscribeToken, *, unsubscribed: bool = False,
    already: bool = False, cipher=None,
) -> dict[str, Any]:
    """Tenant display name/masked recipient only; no token/tenant ids."""
    tenant = repo.session.get(Tenant, record.tenant_id)
    branding = get_unsubscribe_branding(repo)
    contact = repo.session.scalar(
        select(Contact).where(
            Contact.tenant_id == repo.tenant_id,
            Contact.email_hash == record.email_hash,
        ).limit(1)
    )
    masked = "your email address"
    if contact is not None:
        try:
            if cipher is None:
                from larcombe_core.crypto import FieldCipher

                cipher = FieldCipher.from_settings()
            email = cipher.decrypt(
                contact.email_enc, tenant_id=record.tenant_id, table="contacts",
                column="email_enc", row_id=contact.id,
            )
            masked = mask_email(email) or masked
        except Exception:
            pass
    display_name = branding.get("display_name") or (tenant.display_name if tenant else "")
    intro_text = branding.get("intro_text")
    if unsubscribed:
        intro_default = (
            "Your unsubscribe request has been recorded. Future emails to this address "
            "will stop. A suppression and audit record may be kept as required."
        )
    else:
        intro_default = (
            "Confirm below to stop future emails to this address. You can also reply to "
            "the email to opt out. A suppression and audit record may be kept as required."
        )
    return {
        "tenant_display_name": display_name or "Larcombe",
        "masked_recipient": masked,
        "intro_text": intro_text or intro_default,
        "logo_url": branding.get("logo_url"),
        "accent_color": branding.get("accent_color") or DEFAULT_ACCENT,
        "unsubscribed": unsubscribed,
        "already_unsubscribed": already,
    }
