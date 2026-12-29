"""Global identity helpers: tenants, users and memberships.

These rows are outside tenant RLS by design (they are resolved before a
tenant context exists) and are written by privileged bootstrap/administration
paths, never by a tenant request.
"""

from __future__ import annotations

from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from larcombe_core.crypto import FieldCipher, normalise_email
from larcombe_core.db.models import Membership, Tenant, User

# users is global identity; its encrypted email binds AAD to the literal
# "global" tenant component because the row belongs to no single tenant.
GLOBAL_AAD_TENANT = "global"


def create_tenant(
    session: Session,
    *,
    slug: str,
    display_name: str,
    legal_name: str | None = None,
    registration_number: str | None = None,
    address: str | None = None,
    sending_domains: list[str] | None = None,
) -> Tenant:
    """Create a tenant (sending legal entity) and flush it."""
    tenant = Tenant(
        slug=slug,
        display_name=display_name,
        legal_name=legal_name or display_name,
        registration_number=registration_number,
        address=address,
        sending_domains=sending_domains or [],
    )
    session.add(tenant)
    session.flush()
    return tenant


def create_user(
    session: Session,
    *,
    cipher: FieldCipher,
    email: str,
    display_name: str,
) -> User:
    """Create a global user with an encrypted email and blind index."""
    user_id = uuid4()
    user = User(
        id=user_id,
        email_enc=cipher.encrypt(
            normalise_email(email),
            tenant_id=GLOBAL_AAD_TENANT,
            table="users",
            column="email_enc",
            row_id=user_id,
        ),
        email_hash=cipher.email_hash(email),
        display_name=display_name,
        key_id=cipher.key_id,
        key_version=cipher.key_version,
    )
    session.add(user)
    session.flush()
    return user


def create_membership(
    session: Session,
    *,
    tenant_id: UUID | str,
    user_id: UUID | str,
    role: str = "owner",
) -> Membership:
    """Bind a user to a tenant with a role."""
    membership = Membership(
        tenant_id=UUID(str(tenant_id)),
        user_id=UUID(str(user_id)),
        role=role,
    )
    session.add(membership)
    session.flush()
    return membership


def find_tenant_by_slug(session: Session, slug: str) -> Tenant | None:
    """Return a tenant by its unique slug, or None."""
    return session.scalar(select(Tenant).where(Tenant.slug == slug))


def find_user_by_email(session: Session, *, cipher: FieldCipher, email: str) -> User | None:
    """Return a global user by the blind index of the normalised email."""
    return session.scalar(select(User).where(User.email_hash == cipher.email_hash(email)))
