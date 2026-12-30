"""Privileged bootstrap: create tenant/user/membership and a one-time invite.

Reads only LARCOMBE_ADMIN_DATABASE_URL and refuses a role without INSERT on the
identity and invite tables (in particular the runtime larcombe_app role).
"""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from larcombe_core import clock
from larcombe_core.audit import write_audit
from larcombe_core.auth.security import hash_session_token, new_session_token
from larcombe_core.auth.utils import mask_email
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.models import Membership
from larcombe_core.db.models_auth import Invite, PasskeyCredential, TotpSecret
from larcombe_core.services.identity import (
    create_membership,
    create_tenant,
    create_user,
    find_tenant_by_slug,
    find_user_by_email,
)


def _admin_settings(settings: Settings) -> tuple[str, str, str, str, bytes, FieldCipher, timedelta]:
    """Validate the settings bootstrap needs and return resolved components."""
    admin_url = (settings.admin_database_url or "").strip()
    if not admin_url:
        raise ValueError(
            "LARCOMBE_ADMIN_DATABASE_URL is required for admin bootstrap; "
            "there is no fallback to runtime or migration URLs"
        )
    if settings.session_secret is None:
        raise ValueError("LARCOMBE_SESSION_SECRET is required")
    secret_text = settings.session_secret.get_secret_value()
    if len(secret_text.encode("utf-8")) < 32:
        raise ValueError("LARCOMBE_SESSION_SECRET must be at least 32 bytes")
    origin = (settings.origin or "").strip().rstrip("/")
    if not origin.startswith(("http://", "https://")):
        raise ValueError("LARCOMBE_ORIGIN is required (scheme://host[:port])")
    root_path = (settings.root_path or "").strip()
    if root_path == "/":
        root_path = ""
    if root_path and not root_path.startswith("/"):
        raise ValueError("LARCOMBE_ROOT_PATH must start with '/'")
    root_path = root_path.rstrip("/")
    cipher = FieldCipher.from_settings(settings)
    from larcombe_core.audit_chain import AuditKeyRing, configure_audit_ring
    from larcombe_core.secret_files import decode_key, enforce_dev_guard, read_secret_value

    ring = AuditKeyRing.from_settings(settings)
    configure_audit_ring(ring)
    master_text = read_secret_value(
        settings, value_attr="master_key", file_attr="master_key_file",
        setting_name="LARCOMBE_MASTER_KEY",
    )
    blind_text = read_secret_value(
        settings, value_attr="blind_index_key", file_attr="blind_index_key_file",
        setting_name="LARCOMBE_BLIND_INDEX_KEY",
    )
    assert master_text is not None and blind_text is not None
    enforce_dev_guard(
        settings,
        master_key=decode_key(master_text, setting="LARCOMBE_MASTER_KEY"),
        blind_index_key=decode_key(blind_text, setting="LARCOMBE_BLIND_INDEX_KEY"),
        audit_keys={v: ring.key(v) for v in ring.versions},
    )
    return (
        admin_url,
        origin,
        root_path,
        secret_text,
        secret_text.encode("utf-8"),
        cipher,
        timedelta(hours=settings.invite_ttl_hours),
    )


def bootstrap(
    *,
    tenant_slug: str,
    email: str,
    role: str = "owner",
    display_name: str | None = None,
    settings: Settings | None = None,
) -> dict[str, str]:
    """Create the tenant/user/membership when absent and issue one invite.

    Returns ``{"invite_url": ..., "tenant_id": ..., "user_id": ..., ...}``. The
    raw invite token appears only in ``invite_url``; the database stores its
    HMAC hash.
    """
    resolved = settings or Settings()
    admin_url, origin, root_path, _secret_text, secret, cipher, invite_ttl = _admin_settings(
        resolved
    )
    from sqlalchemy import create_engine

    engine = create_engine(admin_url)
    try:
        with Session(engine) as db:
            current_user = db.execute(text("SELECT current_user")).scalar_one()
            if current_user == "larcombe_app":
                raise RuntimeError(
                    "admin bootstrap refuses the runtime role larcombe_app; "
                    "use a privileged LARCOMBE_ADMIN_DATABASE_URL"
                )
            for table in ("tenants", "users", "memberships", "invites"):
                allowed = db.execute(
                    text("SELECT has_table_privilege(current_user, :tbl, 'INSERT')"),
                    {"tbl": f"public.{table}"},
                ).scalar()
                if not allowed:
                    raise RuntimeError(
                        "admin bootstrap requires INSERT on identity and invite tables "
                        f"(missing on {table}); use a privileged admin URL"
                    )
            now = clock.now()
            email_hash = cipher.email_hash(email)
            tenant = find_tenant_by_slug(db, tenant_slug)
            if tenant is None:
                tenant = create_tenant(
                    db,
                    slug=tenant_slug,
                    display_name=tenant_slug.replace("-", " ").title(),
                    legal_name=tenant_slug.replace("-", " ").title(),
                )
                write_audit(
                    db,
                    tenant_id=tenant.id,
                    actor_type="system",
                    action="tenant.created",
                    target_type="tenant",
                    target_id=str(tenant.id),
                    after={"state": tenant.status},
                )
            if tenant.status != "active":
                raise RuntimeError("tenant is not active; refusing to issue an invite")
            user = find_user_by_email(db, cipher=cipher, email=email)
            if user is None:
                name = display_name or email.split("@", 1)[0]
                user = create_user(
                    db, cipher=cipher, email=email, display_name=name
                )
            if user.status != "active":
                raise RuntimeError("user is disabled; refusing to issue an invite")
            membership = db.scalar(
                select(Membership).where(
                    Membership.tenant_id == tenant.id, Membership.user_id == user.id
                )
            )
            if membership is None:
                membership = create_membership(
                    db, tenant_id=tenant.id, user_id=user.id, role=role
                )
            if membership.status != "active":
                raise RuntimeError("membership is disabled; refusing to issue an invite")
            has_passkey = (
                db.scalar(
                    select(func.count())
                    .select_from(PasskeyCredential)
                    .where(PasskeyCredential.user_id == user.id)
                )
                or 0
            ) > 0
            has_totp = db.scalar(
                select(TotpSecret.id).where(
                    TotpSecret.user_id == user.id, TotpSecret.confirmed_at.is_not(None)
                )
            ) is not None
            if has_passkey or has_totp:
                raise RuntimeError(
                    "user already has a confirmed passkey or TOTP; sign in and add factors "
                    "with step-up instead of issuing an invite"
                )
            db.execute(
                update(Invite)
                .where(
                    Invite.tenant_id == tenant.id,
                    Invite.email_hash == email_hash,
                    Invite.used_at.is_(None),
                    Invite.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            raw_token = new_session_token()
            invite = Invite(
                id=uuid4(),
                tenant_id=tenant.id,
                email_hash=email_hash,
                token_hash=hash_session_token(secret, raw_token),
                role=role,
                expires_at=now + invite_ttl,
            )
            db.add(invite)
            db.flush()
            write_audit(
                db,
                tenant_id=tenant.id,
                actor_type="system",
                action="invite.created",
                target_type="invite",
                target_id=str(invite.id),
                after={"role": role, "invite_id": str(invite.id)},
            )
            db.commit()
            invite_url = f"{origin}{root_path}/invite/{raw_token}"
            return {
                "invite_url": invite_url,
                "tenant_id": str(tenant.id),
                "user_id": str(user.id),
                "membership_id": str(membership.id),
                "invite_id": str(invite.id),
                "email_masked": mask_email(email),
            }
    finally:
        engine.dispose()
