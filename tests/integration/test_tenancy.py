"""G1 tenancy checks: repositories, RLS via larcombe_app, composite FKs and marks."""

from __future__ import annotations

import uuid

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.db.models import Contact, LedgerMark, LedgerOneShot, List
from larcombe_core.db.repository import (
    PolicyDowngradeError,
    tenant_repository,
)
from larcombe_core.db.tenant import bind_tenant, clear_tenant
from larcombe_core.services.identity import create_user

pytestmark = pytest.mark.gate_g1

RLS_TABLES = (
    "company_aliases",
    "lists",
    "contacts",
    "list_memberships",
    "compliance_policies",
    "campaigns",
    "messages",
    "delivery_events",
    "reply_events",
    "settings",
    "audit_log",
    "compliance_events",
    "ledger_one_shot",
    "ledger_never_mail",
    "ledger_send_hold",
    "ledger_consent",
    "ledger_marks",
)


def test_repository_scopes_every_statement_to_tenant(owner_engine, cipher, make_tenant) -> None:
    """Tenant B cannot read, update or delete tenant A rows through its repository."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        repo_a = tenant_repository(session, tenant_a, cipher=cipher)
        contact = repo_a.add_contact(email="only-a@acme.example", first_name="Ann")
        session.commit()
        contact_id = contact.id
    with Session(owner_engine) as session:
        repo_b = tenant_repository(session, tenant_b, cipher=cipher)
        assert repo_b.get(Contact, contact_id) is None
        assert repo_b.update(Contact, contact_id, country="XX") == 0
        assert repo_b.delete(Contact, contact_id) == 0
        assert repo_b.all(Contact) == []
        session.commit()
    with Session(owner_engine) as session:
        repo_a = tenant_repository(session, tenant_a, cipher=cipher)
        stored = repo_a.get(Contact, contact_id)
        assert stored is not None
        assert stored.country is None


def test_repository_rejects_mismatched_tenant_and_immutable_fields(
    owner_engine, cipher, make_tenant
) -> None:
    """A mismatched row and a forged tenant/id update are rejected before SQL."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        repo_b = tenant_repository(session, tenant_b, cipher=cipher)
        foreign = Contact(
            tenant_id=tenant_a,
            email_enc=b"x",
            email_hash="h" * 64,
            company_key="e:" + "h" * 64,
            key_id="k",
            key_version=1,
        )
        with pytest.raises(ValueError):
            repo_b.add(foreign)
        with pytest.raises(ValueError):
            repo_b.update(Contact, uuid.uuid4(), tenant_id=tenant_a)
        with pytest.raises(ValueError):
            repo_b.update(Contact, uuid.uuid4(), id=uuid.uuid4())
        session.rollback()


def test_rls_fails_closed_on_app_role_without_tenant_context(
    app_engine, owner_engine, cipher, make_tenant, make_world
) -> None:
    """larcombe_app with no tenant setting reads nothing and cannot insert."""
    tenant = make_tenant()
    make_world(tenant)
    with app_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM contacts")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM lists")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM ledger_one_shot")).scalar() == 0
        assert (
            conn.execute(text("SELECT larcombe.current_tenant_id()")).scalar() is None
        )
    with Session(app_engine) as session:
        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "INSERT INTO contacts (tenant_id, email_enc, email_hash, company_key, "
                    "key_id, key_version) VALUES (:t, :e, :h, :ck, 'test-key', 1)"
                ),
                {"t": tenant, "e": b"x", "h": "a" * 64, "ck": "d:acme.example"},
            )
        session.rollback()


def test_rls_app_role_isolates_tenants_on_read_write(
    app_engine, cipher, make_tenant, make_world
) -> None:
    """larcombe_app bound to tenant B sees no tenant A rows and cannot write them."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    world_a = make_world(tenant_a, email="a-only@acme.example")
    with Session(app_engine) as session:
        bind_tenant(session, tenant_b)
        assert session.execute(select(Contact)).scalars().all() == []
        assert session.execute(text("SELECT count(*) FROM messages")).scalar() == 0
        updated = session.execute(
            text("UPDATE contacts SET country = 'XX' WHERE id = :id"),
            {"id": world_a.contact_id},
        )
        assert updated.rowcount == 0
        deleted = session.execute(
            text("DELETE FROM lists WHERE id = :id"), {"id": world_a.list_id}
        )
        assert deleted.rowcount == 0
        session.rollback()
    with Session(app_engine) as session:
        bind_tenant(session, tenant_b)
        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "INSERT INTO contacts (tenant_id, email_enc, email_hash, company_key, "
                    "key_id, key_version) VALUES (:t, :e, :h, 'd:acme.example', 'k', 1)"
                ),
                {"t": tenant_a, "e": b"x", "h": "b" * 64},
            )
        session.rollback()
        inserted = session.execute(
            text(
                "INSERT INTO contacts (tenant_id, email_enc, email_hash, company_key, "
                "key_id, key_version) VALUES (:t, :e, :h, 'd:b.example', 'k', 1) RETURNING id"
            ),
            {"t": tenant_b, "e": b"x", "h": "c" * 64},
        ).scalar_one()
        assert inserted is not None
        session.rollback()


def test_audit_rows_are_tenant_isolated_and_global_rows_invisible(
    owner_engine, app_engine, cipher, make_tenant
) -> None:
    """A tenant sees its own audit rows only; global audit rows stay hidden."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        global_id = write_audit(session, actor_type="system", action="system.maintenance")
        session.commit()
    with Session(app_engine) as session:
        bind_tenant(session, tenant_a)
        own_id = write_audit(
            session,
            tenant_id=tenant_a,
            actor_type="user",
            actor_id="user-1",
            action="contact.create",
            target_type="contact",
            target_id="c-1",
            after={"state": "active"},
        )
        session.commit()
    with Session(app_engine) as session:
        bind_tenant(session, tenant_a)
        visible = set(session.execute(text("SELECT id FROM audit_log")).scalars().all())
        assert own_id in visible
        assert global_id not in visible
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO audit_log (tenant_id, actor_type, action) "
                        "VALUES (:t, 'user', 'forged')"
                    ),
                    {"t": tenant_b},
                )
        session.rollback()
    with Session(app_engine) as session:
        bind_tenant(session, tenant_b)
        assert session.execute(text("SELECT count(*) FROM audit_log")).scalar() == 0


def test_audit_helper_rejects_tenant_mismatch(owner_engine, make_tenant) -> None:
    """The helper refuses to write into a tenant other than the session's binding."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_b)
        with pytest.raises(ValueError):
            write_audit(session, tenant_id=tenant_a, actor_type="user", action="x")
        with pytest.raises(ValueError):
            write_audit(session, actor_type="user", action="x")
        session.rollback()


def test_app_role_has_select_only_on_identity_tables(
    app_engine, owner_engine, make_tenant
) -> None:
    """larcombe_app reads identity tables but cannot insert, update or delete them."""
    tenant_a = make_tenant()
    with Session(app_engine) as session:
        assert (
            session.execute(
                text("SELECT count(*) FROM tenants WHERE id = :t"), {"t": tenant_a}
            ).scalar()
            == 1
        )
        assert session.execute(text("SELECT count(*) FROM users")).scalar() >= 0
        assert session.execute(text("SELECT count(*) FROM memberships")).scalar() >= 0
        attempts = (
            (
                "INSERT INTO tenants (slug, display_name, legal_name) "
                "VALUES (:s, 'Evil', 'Evil')",
                {"s": f"evil-{uuid.uuid4().hex[:10]}"},
            ),
            (
                "INSERT INTO users (email_enc, email_hash, display_name, key_id) "
                "VALUES (:e, :h, 'Evil', 'k')",
                {"e": b"x", "h": uuid.uuid4().hex * 2},
            ),
            (
                "INSERT INTO memberships (tenant_id, user_id, role) "
                "VALUES (:t, :u, 'owner')",
                {"t": tenant_a, "u": uuid.uuid4()},
            ),
            (
                "UPDATE tenants SET display_name = 'Evil' WHERE id = :t",
                {"t": tenant_a},
            ),
            ("UPDATE users SET display_name = 'Evil'", {}),
            ("UPDATE memberships SET role = 'viewer'", {}),
            ("DELETE FROM tenants WHERE id = :t", {"t": tenant_a}),
            ("DELETE FROM users", {}),
            ("DELETE FROM memberships", {}),
        )
        for sql, params in attempts:
            with pytest.raises(DBAPIError) as excinfo:
                with session.begin_nested():
                    session.execute(text(sql), params)
            assert "permission denied" in str(excinfo.value).lower(), sql
        session.rollback()


def test_composite_fks_reject_cross_tenant_parents(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """A tenant A child row cannot reference a tenant B parent, including ledger reply refs."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    world_a = make_world(tenant_a, email="a@acme.example")
    world_b = make_world(tenant_b, email="b@acme.example")
    with Session(owner_engine) as session:
        repo_b = tenant_repository(session, tenant_b, cipher=cipher)
        reply_b = repo_b.add_reply_event(
            message_id=world_b.message_id,
            body="no",
            intent="negative",
            from_email="b@acme.example",
            evidence_ref="ev-b",
        )
        session.commit()
        reply_b_id = reply_b.id
    with Session(owner_engine) as session:
        repo_a = tenant_repository(session, tenant_a, cipher=cipher)
        claim_id = repo_a.claim_one_shot(
            message_id=world_a.message_id,
            email="alpha@acme.example",
            channel="email",
            policy_id=world_a.policy_id,
        )
        assert claim_id is not None
        hold_id = repo_a.consume_one_shot(
            claim_id,
            outcome="provider_accepted",
            hold={
                "email": "alpha@acme.example",
                "message_id": world_a.message_id,
                "channel": "email",
                "policy_id": world_a.policy_id,
            },
        )
        assert hold_id is not None
        session.commit()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_a)
        email_hash = "d" * 64
        attempts = [
            (
                "INSERT INTO list_memberships (tenant_id, list_id, contact_id) "
                "VALUES (:a, :la, :cb)",
                {"a": tenant_a, "la": world_a.list_id, "cb": world_b.contact_id},
            ),
            (
                "INSERT INTO messages (tenant_id, campaign_id, contact_id, policy_id, "
                "message_kind, key_id, key_version) VALUES (:a, :ca, :cb, :pa, "
                "'consent_request', 'k', 1)",
                {
                    "a": tenant_a,
                    "ca": world_a.campaign_id,
                    "cb": world_b.contact_id,
                    "pa": world_a.policy_id,
                },
            ),
            (
                "INSERT INTO reply_events (tenant_id, message_id, key_id, key_version) "
                "VALUES (:a, :mb, 'k', 1)",
                {"a": tenant_a, "mb": world_b.message_id},
            ),
            (
                "INSERT INTO ledger_one_shot (tenant_id, recipient_key, email_hash, channel, "
                "policy_id, message_id, state) VALUES (:a, 'd:acme.example', :h, 'email', "
                ":pa, :mb, 'claimed')",
                {"a": tenant_a, "h": email_hash, "pa": world_a.policy_id, "mb": world_b.message_id},
            ),
            (
                "INSERT INTO ledger_never_mail (tenant_id, recipient_scope, recipient_key, "
                "reason, reply_event_id) VALUES (:a, 'email', 'e:abc', 'opt_out', :rb)",
                {"a": tenant_a, "rb": reply_b_id},
            ),
            (
                "INSERT INTO ledger_consent (tenant_id, email_hash, recipient_key, channel, "
                "scope, granted_at, reply_event_id, evidence_ref) VALUES (:a, :h, "
                "'d:acme.example', 'email', 'goods', now(), :rb, 'ev')",
                {"a": tenant_a, "h": email_hash, "rb": reply_b_id},
            ),
            (
                "INSERT INTO ledger_marks (tenant_id, recipient_key, recipient_scope, mark, "
                "source_list_id) VALUES (:a, 'd:acme.example', 'company', 'popia', :lb)",
                {"a": tenant_a, "lb": world_b.list_id},
            ),
            (
                "UPDATE ledger_send_hold SET state = 'lifted', lifted_at = now(), "
                "lift_reply_event_id = :rb, lift_evidence_ref = 'ev' WHERE id = :hold",
                {"a": tenant_a, "rb": reply_b_id, "hold": hold_id},
            ),
        ]
        for sql, params in attempts:
            with pytest.raises(IntegrityError):
                with session.begin_nested():
                    session.execute(text(sql), params)
        session.rollback()


def test_same_email_allowed_in_two_tenants_and_duplicate_blocked_within(
    owner_engine, cipher, make_tenant
) -> None:
    """The email blind index is unique per tenant, not globally."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        tenant_repository(session, tenant_a, cipher=cipher).add_contact(
            email="shared@acme.example"
        )
        session.commit()
    with Session(owner_engine) as session:
        tenant_repository(session, tenant_b, cipher=cipher).add_contact(
            email=" Shared@Acme.Example "
        )
        session.commit()
    with Session(owner_engine) as session:
        repo_a = tenant_repository(session, tenant_a, cipher=cipher)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                repo_a.add_contact(email="shared@acme.example")
        session.rollback()


def test_contact_company_key_derivation_and_alias_resolution(
    owner_engine, cipher, make_tenant
) -> None:
    """Contacts store d:/e:/c: keys by the derivation rules; aliases resolve later."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        corporate = repo.add_contact(email="a@acme.example")
        free = repo.add_contact(email="b@gmail.com")
        later = repo.add_contact(email="c@b.example")
        assert corporate.company_key == "d:acme.example"
        assert free.company_key == f"e:{cipher.email_hash('b@gmail.com')}"
        assert later.company_key == "d:b.example"
        repo.add_company_alias(domain="b.example", canonical_company_key="c:acme")
        after = repo.add_contact(email="d@b.example")
        assert after.company_key == "c:acme"
        session.rollback()


def test_policy_attach_and_upgrade_marks_all_existing_members(
    owner_engine, cipher, make_tenant
) -> None:
    """Attaching or upgrading to POPIA marks existing members; downgrade is refused."""
    fresh = make_tenant()
    upgraded = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, fresh, cipher=cipher)
        policy = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        corporate = repo.add_contact(email="a@acme.example", company="Acme")
        free = repo.add_contact(email="b@gmail.com")
        list_row = repo.add_list("fresh")
        repo.add_list_member(list_row.id, corporate.id)
        repo.add_list_member(list_row.id, free.id)
        assert repo.count(LedgerMark) == 0
        written = repo.attach_policy(list_row.id, policy.id)
        assert written == 3
        marks = {(row.recipient_key, row.recipient_scope) for row in repo.all(LedgerMark)}
        assert marks == {
            (f"e:{corporate.email_hash}", "email"),
            ("d:acme.example", "company"),
            (f"e:{free.email_hash}", "email"),
        }
        assert repo.has_mark("sibling@acme.example", "popia")
        assert repo.has_mark("b@gmail.com", "popia")
        session.commit()

    with Session(owner_engine) as session:
        repo = tenant_repository(session, upgraded, cipher=cipher)
        can_spam = repo.add_policy(name="can", module_id="can-spam", strictness=10)
        popia = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        contact = repo.add_contact(email="u@upgraded.example")
        list_row = repo.add_list("upgrade")
        repo.add_list_member(list_row.id, contact.id)
        assert repo.attach_policy(list_row.id, can_spam.id) == 0
        assert repo.count(LedgerMark) == 0
        assert repo.attach_policy(list_row.id, popia.id) == 2
        assert repo.count(LedgerMark) == 2
        with pytest.raises(PolicyDowngradeError):
            repo.attach_policy(list_row.id, can_spam.id)
        assert repo.count(LedgerMark) == 2
        assert repo.get(List, list_row.id).policy_id == popia.id
        session.rollback()


def test_alias_class_lookup_expands_marks_and_claim_resolution(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """A mark on d:a.example blocks d:b.example once aliased; claims use c:."""
    tenant = make_tenant()
    world = make_world(tenant, email="first@a.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.get(Contact, world.contact_id).company_key == "d:a.example"
        repo.add_company_alias(domain="a.example", canonical_company_key="c:acme")
        repo.add_company_alias(domain="b.example", canonical_company_key="c:acme")
        with pytest.raises(ValueError):
            repo.add_company_alias(domain="gmail.com", canonical_company_key="c:acme")
        with pytest.raises(ValueError):
            repo.add_company_alias(domain="c.example", canonical_company_key="d:c.example")
        repo.add_mark(recipient_key="d:a.example", recipient_scope="company", mark="popia")
        assert repo.has_mark("someone@b.example", "popia")
        assert repo.has_mark("someone@a.example", "popia")
        assert not repo.has_mark("someone@c.example", "popia")
        keys = repo.recipient_lookup_keys("someone@b.example")
        assert {"c:acme", "d:a.example", "d:b.example"} <= keys
        claim_id = repo.claim_one_shot(
            message_id=world.message_id,
            email="first@a.example",
            channel="email",
            policy_id=world.policy_id,
        )
        assert claim_id is not None
        claim = repo.get(LedgerOneShot, claim_id)
        assert claim.recipient_key == "c:acme"
        assert (
            repo.claim_one_shot(
                message_id=world.message_id,
                email="second@b.example",
                channel="email",
                policy_id=world.policy_id,
            )
            is None
        )
        session.rollback()


def test_raw_sql_shows_ciphertext_for_contacts_messages_users_and_replies(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Raw SQL on encrypted tables returns ciphertext, not the plaintext values."""
    tenant = make_tenant()
    world = make_world(tenant, email="secret@acme.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        reply = repo.add_reply_event(
            message_id=world.message_id,
            body="my secret reply body",
            intent="positive",
            from_email="secret@acme.example",
            evidence_ref="ev-1",
        )
        session.commit()
        reply_id = reply.id
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        row = session.execute(
            text(
                "SELECT email_enc, first_name_enc, last_name_enc, company_enc "
                "FROM contacts WHERE id = :id"
            ),
            {"id": world.contact_id},
        ).one()
        assert b"secret@acme.example" not in row.email_enc
        assert b"First" not in row.first_name_enc
        assert b"Last" not in row.last_name_enc
        assert b"Example Co" not in row.company_enc
        assert (
            cipher.decrypt(
                row.email_enc,
                tenant_id=tenant,
                table="contacts",
                column="email_enc",
                row_id=world.contact_id,
            )
            == "secret@acme.example"
        )
        message_row = session.execute(
            text("SELECT subject_enc, body_enc FROM messages WHERE id = :id"),
            {"id": world.message_id},
        ).one()
        assert b"Subject line" not in message_row.subject_enc
        assert b"Body text" not in message_row.body_enc
        reply_row = session.execute(
            text("SELECT body_enc FROM reply_events WHERE id = :id"), {"id": reply_id}
        ).one()
        assert b"my secret reply body" not in reply_row.body_enc
        session.rollback()
    with Session(owner_engine) as session:
        user = create_user(
            session, cipher=cipher, email="user-secret@acme.example", display_name="User"
        )
        session.commit()
        user_id = user.id
    with owner_engine.connect() as conn:
        stored = conn.execute(
            text("SELECT email_enc FROM users WHERE id = :id"), {"id": user_id}
        ).scalar_one()
        assert b"user-secret@acme.example" not in stored
        assert (
            cipher.decrypt(
                stored,
                tenant_id="global",
                table="users",
                column="email_enc",
                row_id=user_id,
            )
            == "user-secret@acme.example"
        )
        with pytest.raises(InvalidTag):
            cipher.decrypt(
                stored,
                tenant_id=tenant,
                table="users",
                column="email_enc",
                row_id=user_id,
            )


def test_add_list_member_writes_policy_sticky_mark(owner_engine, cipher, make_tenant) -> None:
    """Attach to an empty list then add contacts: marks exist; CAN-SPAM policy adds none."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        popia = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        can_spam = repo.add_policy(name="can", module_id="can-spam", strictness=10)
        corporate = repo.add_contact(email="a@acme.example", company="Acme")
        free = repo.add_contact(email="b@gmail.com")
        empty = repo.add_list("empty")
        repo.attach_policy(empty.id, popia.id)
        repo.add_list_member(empty.id, corporate.id)
        repo.add_list_member(empty.id, free.id)
        marks = {(row.recipient_key, row.recipient_scope) for row in repo.all(LedgerMark)}
        assert marks == {
            (f"e:{corporate.email_hash}", "email"),
            ("d:acme.example", "company"),
            (f"e:{free.email_hash}", "email"),
        }
        assert repo.count(LedgerMark) == 3
        can_list = repo.add_list("canspam")
        repo.attach_policy(can_list.id, can_spam.id)
        repo.add_list_member(can_list.id, corporate.id)
        assert repo.count(LedgerMark) == 3
        session.rollback()


def test_alias_added_after_claim_refuses_other_mapped_domain(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """claim d:a.example, then alias a/b -> c:acme: claim b@b.example is refused."""
    tenant = make_tenant()
    world = make_world(tenant, email="a@a.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        claim_id = repo.claim_one_shot(
            message_id=world.message_id,
            email="a@a.example",
            channel="email",
            policy_id=world.policy_id,
        )
        assert claim_id is not None
        assert repo.get(LedgerOneShot, claim_id).recipient_key == "d:a.example"
        repo.add_company_alias(domain="a.example", canonical_company_key="c:acme")
        repo.add_company_alias(domain="b.example", canonical_company_key="c:acme")
        second = repo.claim_one_shot(
            message_id=world.message_id,
            email="b@b.example",
            channel="email",
            policy_id=world.policy_id,
        )
        assert second is None
        live = [row for row in repo.all(LedgerOneShot) if row.state in ("claimed", "consumed")]
        assert len(live) == 1
        assert live[0].id == claim_id
        session.rollback()


def test_deactivated_alias_keeps_canonical_facts_visible_and_blocks_claims(
    owner_engine, cipher, make_tenant
) -> None:
    """claim/mark/suppression under c:acme remain visible after deactivation."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        alias = repo.add_company_alias(domain="a.example", canonical_company_key="c:acme")
        policy = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        contact = repo.add_contact(email="req@a.example", company="Acme")
        assert contact.company_key == "c:acme"
        list_row = repo.add_list("list")
        repo.add_list_member(list_row.id, contact.id)
        repo.attach_policy(list_row.id, policy.id)
        campaign = repo.add_campaign(
            list_id=list_row.id,
            policy_id=policy.id,
            name="camp",
            message_kind="consent_request",
        )
        message = repo.add_message(
            campaign_id=campaign.id,
            contact_id=contact.id,
            policy_id=policy.id,
            message_kind="consent_request",
        )
        claim_id = repo.claim_one_shot(
            message_id=message.id,
            email="req@a.example",
            channel="email",
            policy_id=policy.id,
        )
        assert claim_id is not None
        assert repo.get(LedgerOneShot, claim_id).recipient_key == "c:acme"
        repo.record_suppression(email="optout@a.example", reason="opt_out")
        assert repo.deactivate_alias(alias.id) == 1
        assert repo.resolve_claim_recipient_key("new@a.example") == "d:a.example"
        assert "c:acme" in repo.recipient_lookup_keys("new@a.example")
        assert repo.has_mark("new@a.example", "popia") is True
        assert repo.has_permanent_suppression("new@a.example") is True
        refused = repo.claim_one_shot(
            message_id=message.id,
            email="new@a.example",
            channel="email",
            policy_id=policy.id,
        )
        assert refused is None
        live = [row for row in repo.all(LedgerOneShot) if row.state in ("claimed", "consumed")]
        assert len(live) == 1
        assert live[0].recipient_key == "c:acme"
        session.commit()


def test_bind_tenant_refuses_rebinding_to_another_tenant(owner_engine, make_tenant) -> None:
    """A session bound to one tenant cannot silently be rebound to another."""
    tenant_a = make_tenant()
    tenant_b = make_tenant()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_a)
        bind_tenant(session, tenant_a)
        with pytest.raises(ValueError):
            bind_tenant(session, tenant_b)
        clear_tenant(session)
        bind_tenant(session, tenant_b)
        session.rollback()


def _cross_tenant_inserts(world: dict[str, object]) -> dict[str, tuple[str, dict[str, object]]]:
    """Return a valid insert statement per RLS table, targeting tenant A's id."""
    a = world["tenant_id"]
    tag = uuid.uuid4().hex[:12]
    return {
        "company_aliases": (
            "INSERT INTO company_aliases (tenant_id, domain, canonical_company_key) "
            "VALUES (:t, :v, 'c:evil')",
            {"t": a, "v": f"evil-{tag}.example"},
        ),
        "lists": (
            "INSERT INTO lists (tenant_id, name) VALUES (:t, :v)",
            {"t": a, "v": f"evil-{tag}"},
        ),
        "contacts": (
            "INSERT INTO contacts (tenant_id, email_enc, email_hash, company_key, "
            "key_id, key_version) VALUES (:t, :e, :h, 'd:evil.example', 'k', 1)",
            {"t": a, "e": b"x", "h": "f" * 64},
        ),
        "list_memberships": (
            "INSERT INTO list_memberships (tenant_id, list_id, contact_id) VALUES (:t, :l, :c)",
            {"t": a, "l": world["list_id"], "c": world["contact2_id"]},
        ),
        "compliance_policies": (
            "INSERT INTO compliance_policies (tenant_id, name, module_id, module_version, "
            "strictness) VALUES (:t, :v, 'can-spam', '1', 10)",
            {"t": a, "v": f"evil-{tag}"},
        ),
        "campaigns": (
            "INSERT INTO campaigns (tenant_id, list_id, policy_id, name, message_kind) "
            "VALUES (:t, :l, :p, :v, 'sequence')",
            {"t": a, "l": world["list_id"], "p": world["policy_id"], "v": f"evil-{tag}"},
        ),
        "messages": (
            "INSERT INTO messages (tenant_id, campaign_id, contact_id, policy_id, "
            "message_kind, key_id, key_version) VALUES (:t, :ca, :co, :p, 'sequence', 'k', 1)",
            {
                "t": a,
                "ca": world["campaign_id"],
                "co": world["contact_id"],
                "p": world["policy_id"],
            },
        ),
        "delivery_events": (
            "INSERT INTO delivery_events (tenant_id, message_id, status, idempotency_key) "
            "VALUES (:t, :m, 'sent', :v)",
            {"t": a, "m": world["message_id"], "v": f"evil-{tag}"},
        ),
        "reply_events": (
            "INSERT INTO reply_events (tenant_id, key_id, key_version) VALUES (:t, 'k', 1)",
            {"t": a},
        ),
        "settings": (
            "INSERT INTO settings (tenant_id, key) VALUES (:t, :v)",
            {"t": a, "v": f"evil-{tag}"},
        ),
        "audit_log": (
            "INSERT INTO audit_log (tenant_id, actor_type, action) VALUES (:t, 'system', 'evil')",
            {"t": a},
        ),
        "compliance_events": (
            "INSERT INTO compliance_events (tenant_id, event_type, actor_type) "
            "VALUES (:t, 'evil', 'system')",
            {"t": a},
        ),
        "ledger_one_shot": (
            "INSERT INTO ledger_one_shot (tenant_id, recipient_key, email_hash, channel, "
            "message_id, state) VALUES (:t, :rk, :h, 'email', :m, 'claimed')",
            {"t": a, "rk": f"d:evil-{tag}.example", "h": "e" * 64, "m": world["message_id"]},
        ),
        "ledger_never_mail": (
            "INSERT INTO ledger_never_mail (tenant_id, recipient_scope, recipient_key, reason) "
            "VALUES (:t, 'email', :k, 'opt_out')",
            {"t": a, "k": f"e:evil-{tag}"},
        ),
        "ledger_send_hold": (
            "INSERT INTO ledger_send_hold (tenant_id, email_hash, recipient_key, channel, "
            "message_id, one_shot_id, state) VALUES (:t, :h, 'd:evil.example', 'email', "
            ":m, :o, 'held')",
            {
                "t": a,
                "h": "d" * 64,
                "m": world["message_id"],
                "o": world["one_shot_id"],
            },
        ),
        "ledger_consent": (
            "INSERT INTO ledger_consent (tenant_id, email_hash, recipient_key, channel, "
            "scope, granted_at, reply_event_id, evidence_ref) VALUES (:t, :h, "
            "'d:evil.example', 'email', 'goods', now(), :r, 'ev')",
            {"t": a, "h": "c" * 64, "r": world["unused_reply_event_id"]},
        ),
        "ledger_marks": (
            "INSERT INTO ledger_marks (tenant_id, recipient_key, recipient_scope, mark) "
            "VALUES (:t, 'd:evil.example', 'company', 'evil')",
            {"t": a},
        ),
    }


@pytest.mark.parametrize("table", RLS_TABLES)
def test_rls_world_has_tenant_a_rows(owner_engine, rls_world, table) -> None:
    """The RLS matrix fixture really has a tenant A row in every enforced table."""
    with Session(owner_engine) as session:
        bind_tenant(session, rls_world["tenant_id"])
        count = session.execute(
            text(f"SELECT count(*) FROM {table} WHERE tenant_id = :a"),
            {"a": rls_world["tenant_id"]},
        ).scalar()
        assert count and count >= 1, table
        session.rollback()


@pytest.mark.parametrize("table", RLS_TABLES)
def test_app_role_cross_tenant_select_update_delete_denied(
    app_engine, make_tenant, rls_world, table
) -> None:
    """larcombe_app bound to tenant B cannot read, update or delete tenant A rows."""
    tenant_b = make_tenant()
    tenant_a = rls_world["tenant_id"]
    with Session(app_engine) as session:
        bind_tenant(session, tenant_b)
        assert (
            session.execute(
                text(f"SELECT count(*) FROM {table} WHERE tenant_id = :a"), {"a": tenant_a}
            ).scalar()
            == 0
        )
        for sql in (
            f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :a",
            f"DELETE FROM {table} WHERE tenant_id = :a",
        ):
            try:
                result = session.execute(text(sql), {"a": tenant_a})
            except DBAPIError:
                # Tables with no UPDATE/DELETE grant are denied even earlier.
                session.rollback()
                continue
            assert result.rowcount == 0, (table, sql)
            session.rollback()


@pytest.mark.parametrize("table", RLS_TABLES)
def test_app_role_cross_tenant_insert_denied(
    app_engine, make_tenant, rls_world, table
) -> None:
    """larcombe_app bound to tenant B cannot insert a row owned by tenant A."""
    tenant_b = make_tenant()
    sql, params = _cross_tenant_inserts(rls_world)[table]
    with Session(app_engine) as session:
        bind_tenant(session, tenant_b)
        with pytest.raises(DBAPIError) as excinfo:
            session.execute(text(sql), params)
        message = str(excinfo.value).lower()
        if table == "audit_log":
            assert (
                "audit row must carry" in message
                or "row-level security" in message
                or "audit chain" in message
            ), table
        else:
            assert "row-level security" in message, table
        session.rollback()
