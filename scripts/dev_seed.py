"""Seed one demo tenant, owner, membership, list and contact for development.

The seed follows ADR 0003 §8: it creates no compliance policy (a list's
policy_id stays NULL) and no module can authorise a send until G4. It refuses
to run against any database whose name does not end in ``_test`` so it can
never touch ``larcombe_stage``.
"""

from __future__ import annotations

import os
import sys

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.config import Settings
from larcombe_core.crypto import FieldCipher
from larcombe_core.db.models import Contact, List, ListMembership, Membership
from larcombe_core.db.repository import tenant_repository
from larcombe_core.services.identity import (
    create_membership,
    create_tenant,
    create_user,
    find_tenant_by_slug,
    find_user_by_email,
)

SEED_TENANT_SLUG = "demo"
SEED_USER_EMAIL = "owner@demo.example"
SEED_CONTACT_EMAIL = "contact@acme.example"
SEED_LIST_NAME = "Demo list"


def seed_database_url() -> str:
    """Return the test database URL, refusing any database not named ``*_test``."""
    url = os.environ.get("LARCOMBE_SEED_DATABASE_URL") or os.environ.get("TEST_DATABASE_URL")
    if not url:
        raise SystemExit("dev_seed: TEST_DATABASE_URL is not set; refusing to guess a database")
    db_name = url.rsplit("/", 1)[-1].split("?", 1)[0]
    if not db_name.endswith("_test"):
        raise SystemExit(
            f"dev_seed: refusing to seed database {db_name!r} (name must end in _test)"
        )
    return url


def seed(session: Session, cipher: FieldCipher) -> dict[str, str]:
    """Create or reuse the demo rows and return their ids."""
    tenant = find_tenant_by_slug(session, SEED_TENANT_SLUG)
    if tenant is None:
        tenant = create_tenant(
            session,
            slug=SEED_TENANT_SLUG,
            display_name="Demo Sender",
            legal_name="Demo Sender (Pty) Ltd",
            sending_domains=["demo.example"],
        )
    user = find_user_by_email(session, cipher=cipher, email=SEED_USER_EMAIL)
    if user is None:
        user = create_user(
            session, cipher=cipher, email=SEED_USER_EMAIL, display_name="Demo Owner"
        )
    membership = session.scalar(
        select(Membership).where(
            Membership.tenant_id == tenant.id, Membership.user_id == user.id
        )
    )
    if membership is None:
        membership = create_membership(session, tenant_id=tenant.id, user_id=user.id, role="owner")

    repo = tenant_repository(session, tenant.id, cipher=cipher)
    list_row = next((row for row in repo.all(List) if row.name == SEED_LIST_NAME), None)
    if list_row is None:
        list_row = repo.add_list(SEED_LIST_NAME)
    contact = next(
        (
            row
            for row in repo.all(Contact)
            if row.email_hash == cipher.email_hash(SEED_CONTACT_EMAIL)
        ),
        None,
    )
    if contact is None:
        contact = repo.add_contact(
            email=SEED_CONTACT_EMAIL,
            first_name="Test",
            last_name="Contact",
            company="Acme Test Co",
            country="ZA",
        )
        write_audit(
            session,
            tenant_id=tenant.id,
            actor_type="system",
            action="contact.create",
            target_type="contact",
            target_id=str(contact.id),
            after={
                "email_hash": contact.email_hash,
                "company_key": contact.company_key,
            },
        )
    membership_row = next(
        (
            row
            for row in repo.all(ListMembership)
            if row.list_id == list_row.id and row.contact_id == contact.id
        ),
        None,
    )
    if membership_row is None:
        repo.add_list_member(list_row.id, contact.id)
    return {
        "tenant_id": str(tenant.id),
        "user_id": str(user.id),
        "membership_id": str(membership.id),
        "list_id": str(list_row.id),
        "contact_id": str(contact.id),
    }


def main() -> int:
    """Seed the test database and print the created ids."""
    url = seed_database_url()
    settings = Settings()
    cipher = FieldCipher.from_settings(settings)
    engine = create_engine(url)
    try:
        with Session(engine) as session:
            ids = seed(session, cipher)
            session.commit()
    finally:
        engine.dispose()
    for key, value in ids.items():
        print(f"{key}={value}")
    print("policies=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
