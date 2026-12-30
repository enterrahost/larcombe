"""G7 per-tenant DEK encryption, legacy compatibility, lazy creation, rotation, raw scan."""

from __future__ import annotations

import base64
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.exceptions import InvalidTag
from g3_helpers import enrol, post_json
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.compliance.engine import ComplianceEngine
from larcombe_core.db.models import Contact, Message, ReplyEvent
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.g6.replies import handle_reply
from larcombe_core.g7_cli import _rotate_tenant
from larcombe_core.keys import build_field_cipher

pytestmark = pytest.mark.gate_g7

CAN_CONFIG = {"postal_address": "1 Test Street", "opt_out_line": "Reply STOP to opt out"}
CAN_TEMPLATE = {
    "subject": "Secret subject for {{first_name}}",
    "body": "Secret body for {{company}} at 1 Test Street.",
}


@pytest.fixture(autouse=True)
def _clean_g7(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
            "RESTART IDENTITY CASCADE"
        ))
    yield


def _setup(g2_settings, monkeypatch, fixed_clock):
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, app, tenant = info["client"], info["app"], info["tenant_id"]
    policy = post_json(client, "/policies", {
        "name": "CAN", "module_id": "can-spam", "config": CAN_CONFIG,
    })
    list_resp = post_json(client, "/lists", {
        "name": "G7 list", "policy_id": policy.json()["id"],
    })
    contact = post_json(client, "/contacts", {
        "email": "g7@acme.example", "first_name": "SecretFirst",
        "last_name": "SecretLast", "company": "SecretCompany",
    })
    assert contact.status_code == 201, contact.text
    post_json(client, f"/lists/{list_resp.json()['id']}/members",
              {"contact_id": contact.json()["id"]})
    campaign = post_json(client, "/campaigns", {
        "name": "G7 campaign", "list_id": list_resp.json()["id"], **CAN_TEMPLATE,
    })
    assert campaign.status_code == 201, campaign.text
    assert post_json(client, f"/campaigns/{campaign.json()['id']}/activate").status_code == 200
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant)
        msg = session.scalar(select(Message).where(
            Message.campaign_id == uuid.UUID(campaign.json()["id"])
        ).limit(1))
        assert msg is not None
        msg.state = "sent"
        msg.provider_message_id = "g7-provider-1"
        msg.idempotency_key = "lease:g7"
        session.commit()
        msg_id = str(msg.id)
    with Session(app.state.engine) as session:
        bind_tenant(session, tenant)
        repo = tenant_repository(session, tenant, cipher=app.state.cipher)
        engine = ComplianceEngine(repo, app.state.cipher)
        result = handle_reply(
            repo, engine, app.state.cipher,
            payload={
                "message_ref": msg_id, "from": "g7@acme.example",
                "subject": "Re: Secret subject SecretFirst",
                "text": "Secret reply body - yes please send more.",
                "headers": {}, "provider_message_id": "g7-reply-1",
                "idempotency_key": "reply:g7-1",
            },
            now=fixed_clock.now, base_url="http://localhost:8000",
            settings=app.state.settings, actor_type="user", actor_id=None,
        )
        assert result["quarantined"] is False
    return info, msg_id


def test_dek_round_trip_legacy_wrong_tenant_and_raw_plaintext_scan(
    g2_settings, owner_engine, cipher, fixed_clock, make_tenant, monkeypatch
) -> None:
    info, msg_id = _setup(g2_settings, monkeypatch, fixed_clock)
    app, tenant, client = info["app"], info["tenant_id"], info["client"]
    runtime = app.state.cipher
    # Legacy contact under the master key, in the same tenant.
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        legacy_repo = tenant_repository(session, tenant, cipher=cipher)
        legacy = legacy_repo.add_contact(
            email="legacy@acme.example", first_name="LegacyFirst",
            company="LegacyCompany",
        )
        session.commit()
        legacy_id = legacy.id
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        row = session.execute(
            text("SELECT key_id, key_version, email_enc FROM contacts WHERE id = :i"),
            {"i": legacy_id},
        ).one()
        assert row[0] == "test-key"
        legacy_value = bytes(row[2])
        assert runtime.decrypt(
            legacy_value, tenant_id=tenant, table="contacts", column="email_enc",
            row_id=legacy_id,
        ) == "legacy@acme.example"
    # Runtime-created rows use tenant-dek/version and decrypt correctly.
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        contact = session.execute(text(
            "SELECT id, email_enc, first_name_enc, last_name_enc, company_enc, key_id, key_version "
            "FROM contacts WHERE email_hash = :h"
        ), {"h": cipher.email_hash("g7@acme.example")}).one()
        assert contact[5] == "tenant-dek" and contact[6] >= 1
        assert bytes(contact[1]).startswith(b"LC2")
        assert runtime.decrypt(
            bytes(contact[1]), tenant_id=tenant, table="contacts",
            column="email_enc", row_id=contact[0],
        ) == "g7@acme.example"
        msg = session.execute(text(
            "SELECT id, subject_enc, body_enc, key_id, key_version FROM messages WHERE id = :i"
        ), {"i": msg_id}).one()
        assert msg[3] == "tenant-dek" and msg[4] >= 1
        assert runtime.decrypt(
            bytes(msg[1]), tenant_id=tenant, table="messages", column="subject_enc",
            row_id=msg[0],
        ) == "Secret subject for SecretFirst"
        assert runtime.decrypt(
            bytes(msg[2]), tenant_id=tenant, table="messages", column="body_enc",
            row_id=msg[0],
        ).startswith("Secret body for SecretCompany")
    # Raw scan of every encrypted column and audit snapshots.
    known = [
        b"g7@acme.example", b"SecretFirst", b"SecretLast", b"SecretCompany",
        b"Secret subject", b"Secret body", b"Secret reply body",
        b"legacy@acme.example", b"LegacyFirst", b"LegacyCompany",
    ]
    with owner_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant)},
        )
        encrypted_columns = [
            ("contacts", ["email_enc", "first_name_enc", "last_name_enc", "company_enc"]),
            ("messages", ["subject_enc", "body_enc"]),
            ("reply_events", ["body_enc", "from_email_enc", "subject_enc"]),
        ]
        for table, cols in encrypted_columns:
            rows = conn.execute(text(f"SELECT {', '.join(cols)} FROM {table}")).all()
            assert rows, table
            for row in rows:
                for value in row:
                    if value is None:
                        continue
                    raw = bytes(value)
                    for needle in known:
                        assert needle not in raw, (table, needle)
        # Contact/reply plaintext does not leak into audit snapshots.
        audits = conn.execute(text("SELECT after_json::text FROM audit_log")).scalars().all()
        for blob in audits:
            for needle in (b"g7@acme.example", b"Secret reply body", b"Secret subject"):
                assert needle.decode() not in (blob or "")
        scan = conn.execute(text(
            "SELECT wrapped_key, key_version, state FROM tenant_data_keys WHERE tenant_id = :tid"
        ), {"tid": tenant}).all()
        assert len(scan) == 1 and len(bytes(scan[0][0])) == 60
        for needle in known:
            assert needle not in bytes(scan[0][0])
    # Different tenants get distinct wrapped DEKs; moving ciphertext fails.
    tenant_b = make_tenant()
    wrapped_b = runtime.encrypt(
        "second", tenant_id=tenant_b, table="contacts", column="email_enc",
        row_id=uuid.uuid4(),
    )
    assert wrapped_b.startswith(b"LC2")
    with owner_engine.connect() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant)},
        )
        wrapped_a = bytes(conn.execute(text(
            "SELECT wrapped_key FROM tenant_data_keys WHERE tenant_id = :tid"
        ), {"tid": tenant}).scalar_one())
    with owner_engine.connect() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant_b)},
        )
        wrapped_b_db = bytes(conn.execute(text(
            "SELECT wrapped_key FROM tenant_data_keys WHERE tenant_id = :tid"
        ), {"tid": tenant_b}).scalar_one())
    assert wrapped_a != wrapped_b_db
    with pytest.raises((InvalidTag, ValueError)):
        runtime.decrypt(
            bytes(contact[1]), tenant_id=tenant_b, table="contacts",
            column="email_enc", row_id=contact[0],
        )
    with pytest.raises((InvalidTag, ValueError)):
        runtime.decrypt(
            bytes(contact[1]), tenant_id=tenant, table="contacts",
            column="first_name_enc", row_id=contact[0],
        )
    client.close()
    app.state.engine.dispose()


def test_lazy_dek_creation_race_single_active_key(
    g2_settings, owner_engine, make_tenant, monkeypatch
) -> None:
    from larcombe_core.app import create_app

    app = create_app(g2_settings)
    tenant = make_tenant()
    barrier = threading.Barrier(2)

    def encrypt(index: int) -> bytes:
        barrier.wait(timeout=10)
        return app.state.cipher.encrypt(
            f"value-{index}", tenant_id=tenant, table="contacts",
            column="email_enc", row_id=uuid.uuid4(),
        )

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(encrypt, range(2)))
        with Session(owner_engine) as session:
            bind_tenant(session, tenant)
            rows = session.execute(text(
                "SELECT key_version, state FROM tenant_data_keys WHERE tenant_id = :tid"
            ), {"tid": tenant}).all()
            assert rows == [(1, "active")]
        for value in values:
            assert value.startswith(b"LC2")
    finally:
        app.state.engine.dispose()


def test_rotation_reencrypts_mutable_only_and_keeps_retired_dek(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info, msg_id = _setup(g2_settings, monkeypatch, fixed_clock)
    app, tenant = info["app"], info["tenant_id"]
    # Legacy contact to prove rotation handles legacy rows too.
    from larcombe_core.crypto import FieldCipher
    legacy = FieldCipher(
        master_key=base64.b64decode(g2_settings.master_key.get_secret_value()),
        blind_index_key=base64.b64decode(g2_settings.blind_index_key.get_secret_value()),
        key_id=g2_settings.key_id, key_version=g2_settings.key_version,
    )
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        repo = tenant_repository(session, tenant, cipher=legacy)
        repo.add_contact(email="legacy-rotate@acme.example", first_name="RotLegacy")
        session.commit()
    owner_cipher, _ = build_field_cipher(g2_settings, owner_engine, require_audit=False)
    store = owner_cipher._key_store
    tid = uuid.UUID(tenant)
    dry = _rotate_tenant(owner_engine, owner_cipher, store, tid, dry_run=True, batch=10)
    assert dry["dry_run"] is True and dry["active_version"] == 1
    assert all(c["key_version"] == 1 for c in dry["counts"]["contacts"])
    # Rotation: contacts/messages move to v2; reply_events stay on creation v1.
    first = _rotate_tenant(owner_engine, owner_cipher, store, tid, dry_run=False, batch=10)
    assert first["processed"]["contacts"] == 2 and first["processed"]["messages"] == 1
    assert all(c["key_version"] == 2 for c in first["counts"]["contacts"])
    assert all(c["key_version"] == 2 for c in first["counts"]["messages"])
    assert first["counts"]["reply_events"] == [
        {"key_id": "tenant-dek", "key_version": 1, "rows": 1}
    ]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        keys = session.execute(text(
            "SELECT key_version, state FROM tenant_data_keys WHERE tenant_id = :tid "
            "ORDER BY key_version"
        ), {"tid": tid}).all()
        assert keys == [(1, "retired"), (2, "active")]
        reply = session.scalar(select(ReplyEvent))
        assert reply is not None and reply.key_version == 1
        reply_body = owner_cipher.decrypt(
            bytes(reply.body_enc), tenant_id=tenant, table="reply_events",
            column="body_enc", row_id=reply.id,
        )
        assert "Secret reply body" in reply_body
        contact = session.scalar(select(Contact).where(
            Contact.email_hash == owner_cipher.email_hash("g7@acme.example")
        ))
        assert contact is not None and contact.key_version == 2
        assert owner_cipher.decrypt(
            bytes(contact.email_enc), tenant_id=tenant, table="contacts",
            column="email_enc", row_id=contact.id,
        ) == "g7@acme.example"
        msg = session.get(Message, uuid.UUID(msg_id))
        assert msg is not None and msg.key_version == 2
        assert owner_cipher.decrypt(
            bytes(msg.body_enc), tenant_id=tenant, table="messages", column="body_enc",
            row_id=msg.id,
        ).startswith("Secret body for SecretCompany")
    # --resume continues an interrupted run on the active v2 without creating a
    # third key; it is idempotent when no rows remain.
    resumed = _rotate_tenant(
        owner_engine, owner_cipher, store, tid, dry_run=False, batch=10, resume=True
    )
    assert resumed["active_version"] == 2
    assert resumed["processed"] == {"contacts": 0, "messages": 0}
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        assert session.execute(text(
            "SELECT count(*) FROM tenant_data_keys WHERE tenant_id = :tid"
        ), {"tid": tid}).scalar() == 2
    # A normal second rotation advances v2 -> v3 and re-encrypts mutable rows.
    third = _rotate_tenant(
        owner_engine, owner_cipher, store, tid, dry_run=False, batch=10
    )
    assert third["active_version"] == 3
    assert third["processed"] == {"contacts": 2, "messages": 1}
    assert all(c["key_version"] == 3 for c in third["counts"]["contacts"])
    assert third["counts"]["reply_events"] == [
        {"key_id": "tenant-dek", "key_version": 1, "rows": 1}
    ]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        keys = session.execute(text(
            "SELECT key_version, state FROM tenant_data_keys WHERE tenant_id = :tid "
            "ORDER BY key_version"
        ), {"tid": tid}).all()
        assert keys == [(1, "retired"), (2, "retired"), (3, "active")]
    # A new reply after rotation uses the active v3; old reply remains readable.
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        repo = tenant_repository(session, tenant, cipher=app.state.cipher)
        new_reply = repo.add_reply_event(
            message_id=msg_id, body="post-rotation reply", intent="unknown",
            from_email="g7@acme.example", evidence_ref="reply:new",
        )
        session.commit()
        assert new_reply.key_id == "tenant-dek" and new_reply.key_version == 3
        assert app.state.cipher.decrypt(
            bytes(new_reply.body_enc), tenant_id=tenant, table="reply_events",
            column="body_enc", row_id=new_reply.id,
        ) == "post-rotation reply"
    app.state.engine.dispose()
