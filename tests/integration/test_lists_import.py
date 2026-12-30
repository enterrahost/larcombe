"""G3 integration: lists, contacts, CSV import, delete semantics and isolation."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import pytest
from g3_helpers import (
    audit_after,
    audit_rows,
    create_contact,
    create_list,
    create_policy,
    enrol,
    post_form,
    post_json,
    post_multipart,
    seed_contact,
    seed_list,
    seed_membership,
)
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core.db.models import (
    ComplianceEvent,
    CompliancePolicy,
    Contact,
    LedgerConsent,
    LedgerMark,
    LedgerNeverMail,
    LedgerOneShot,
    List,
    ListMembership,
)
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g3

REPO_ROOT = Path(__file__).resolve().parents[2]
TEN_MIB = 10 * 1024 * 1024
TWELVE_MIB = 12 * 1024 * 1024


@pytest.fixture(autouse=True)
def _clean_g3_tables(owner_engine):
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE tenants, users, login_attempts, auth_challenges "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield


def _id_from_location(location: str) -> str:
    parts = [part for part in location.split("?", 1)[0].split("/") if part]
    if parts and parts[-1] in ("edit", "delete"):
        parts = parts[:-1]
    return parts[-1] if parts else ""


def _tenant_count(owner_engine, tenant_id, table: str) -> int:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return int(
            session.execute(
                text(f"SELECT count(*) FROM {table} WHERE tenant_id = :tenant_id"),
                {"tenant_id": tenant_id},
            ).scalar_one()
        )


def test_list_crud_pagination_notices_and_audit(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]

    created = post_form(client, "/lists", {"name": "  Alpha  "})
    assert created.status_code == 303, created.text
    location = created.headers["location"]
    assert location.endswith("?notice=created")
    list_id = _id_from_location(location)

    index = client.get("/lists?notice=created")
    assert index.status_code == 200
    assert "Alpha" in index.text and "|created|" in index.text
    ignored = client.get("/lists?notice=evil")
    assert "evil" not in ignored.text

    detail = client.get(f"/lists/{list_id}")
    assert detail.status_code == 200 and "Alpha" in detail.text
    assert list_id in detail.text

    renamed = post_form(client, f"/lists/{list_id}/rename", {"name": "  Beta "})
    assert renamed.status_code == 303
    assert renamed.headers["location"] == f"/lists/{list_id}?notice=renamed"
    assert "Beta" in client.get(f"/lists/{list_id}").text

    invalid = post_form(client, f"/lists/{list_id}/rename", {"name": "   "})
    assert invalid.status_code == 422
    assert "validation_failed" in invalid.text

    json_create = post_json(client, "/lists", {"name": " Gamma "})
    assert json_create.status_code == 201
    body = json_create.json()
    assert body["ok"] is True and body["list"]["name"] == "Gamma"
    json_rename = post_json(client, f"/lists/{body['id']}/rename", {"name": "Delta"})
    assert json_rename.status_code == 200 and json_rename.json()["list"]["name"] == "Delta"

    # Create 24 more lists so the total is 26 and page 2 has one item.
    for index_no in range(24):
        seed_list(owner_engine, None, tenant_id, name=f"seed-{index_no:02d}")
    page_two = client.get("/lists?page=2")
    assert page_two.status_code == 200
    assert "2:2:26" in page_two.text
    assert client.get("/lists?page=999").text.count("2:2:26") == 1
    assert "1:2:26" in client.get("/lists?page=0").text
    assert "1:2:26" in client.get("/lists?page=abc").text

    create_rows = audit_rows(owner_engine, tenant_id, "list.create")
    assert len(create_rows) == 2
    assert all(row.actor_type == "user" and row.actor_id == info["user_id"] for row in create_rows)
    rename_rows = audit_rows(owner_engine, tenant_id, "list.rename")
    assert len(rename_rows) == 2
    assert all(row.after_json == {"list_id": row.target_id} for row in rename_rows)
    assert "Alpha" not in json.dumps([r.after_json for r in rename_rows])
    assert "Beta" not in json.dumps([r.after_json for r in rename_rows])

    client.close()
    info["app"].state.engine.dispose()


def test_contact_crud_normalisation_encryption_and_validation(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    runtime_cipher = info["app"].state.cipher

    created = post_json(
        client,
        "/contacts",
        {
            "email": "  Alice@Example.COM ",
            "first_name": " Alice ",
            "last_name": "   ",
            "company": " Acme ",
            "country": "za",
        },
    )
    assert created.status_code == 201, created.text
    contact = created.json()["contact"]
    contact_id = created.json()["id"]
    assert contact["email"] == "alice@example.com"
    assert contact["first_name"] == "Alice" and contact["last_name"] is None
    assert contact["company"] == "Acme" and contact["country"] == "ZA"

    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        row = session.execute(
            text(
                "SELECT email_enc, email_hash, first_name_enc, company_enc, "
                "company_key, country, key_id FROM contacts "
                "WHERE id = :id AND tenant_id = :tenant_id"
            ),
            {"id": uuid.UUID(contact_id), "tenant_id": tenant_id},
        ).one()
    assert row.email_hash == cipher.email_hash("alice@example.com")
    assert row.country == "ZA" and row.key_id == "tenant-dek"
    encrypted = bytes(row.email_enc)
    assert b"alice@example.com" not in encrypted and b"Alice" not in encrypted
    assert b"Alice" not in bytes(row.first_name_enc)
    assert b"Acme" not in bytes(row.company_enc)
    assert (
        runtime_cipher.decrypt(
            encrypted,
            tenant_id=tenant_id,
            table="contacts",
            column="email_enc",
            row_id=uuid.UUID(contact_id),
        )
        == "alice@example.com"
    )
    assert row.company_key.startswith(("d:", "c:"))

    duplicate = post_json(client, "/contacts", {"email": "ALICE@example.com"})
    assert duplicate.status_code == 409
    assert duplicate.json() == {"error": "contact_exists"}

    updated = post_json(
        client,
        f"/contacts/{contact_id}",
        {"first_name": "Bob", "last_name": "", "company": "", "country": "us",
         "email": "evil@example.com"},
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()["contact"]
    assert body["email"] == "alice@example.com" and body["first_name"] == "Bob"
    assert body["last_name"] is None and body["company"] is None and body["country"] == "US"

    invalid = post_json(
        client,
        "/contacts",
        {"email": "bad", "first_name": "x" * 201, "country": "ZZZ"},
    )
    assert invalid.status_code == 422
    assert invalid.json()["error"] == "validation_failed"
    assert set(invalid.json()["fields"]) == {"email", "first_name", "country"}

    form_create = post_form(
        client,
        "/contacts",
        {"email": "Form@Example.com", "first_name": "Form", "country": "za"},
    )
    assert form_create.status_code == 303
    form_location = form_create.headers["location"]
    assert form_location.endswith("?notice=created")
    form_id = _id_from_location(form_location)
    edit = client.get(form_location)
    assert edit.status_code == 200
    assert "form@example.com" in edit.text and "Form" in edit.text and "ZA" in edit.text
    form_update = post_form(
        client,
        f"/contacts/{form_id}",
        {"first_name": "Updated", "last_name": "Person", "company": "Co", "country": "gb"},
    )
    assert form_update.status_code == 303
    assert form_update.headers["location"].endswith("?notice=updated")
    delete_page = client.get(f"/contacts/{form_id}/delete")
    assert delete_page.status_code == 200 and "form@example.com" in delete_page.text

    # Same email in another tenant is allowed and each tenant decrypts only its own row.
    other = enrol(g2_settings, monkeypatch, fixed_clock)
    other_client, other_tenant = other["client"], other["tenant_id"]
    other_created = post_json(other_client, "/contacts", {"email": "alice@example.com"})
    assert other_created.status_code == 201
    other_contact_id = other_created.json()["id"]
    assert other_contact_id != contact_id
    assert client.get(f"/contacts/{other_contact_id}/edit").status_code == 404
    assert other_client.get(f"/contacts/{contact_id}/edit").status_code == 404
    with Session(owner_engine) as session:
        bind_tenant(session, other_tenant)
        assert session.scalar(
            select(Contact.email_hash).where(Contact.tenant_id == other_tenant)
        ) == cipher.email_hash("alice@example.com")

    for action in ("contact.create", "contact.update"):
        rows = audit_rows(owner_engine, tenant_id, action)
        assert rows, action
        assert all(row.actor_type == "user" and row.actor_id == info["user_id"] for row in rows)
        dumped = json.dumps([[r.before_json, r.after_json] for r in rows])
        for secret in ("Alice", "alice@example.com", "Acme", "Bob", "evil@example.com"):
            assert secret not in dumped
        assert "email_hash" in dumped

    client.close()
    info["app"].state.engine.dispose()
    other_client.close()
    other["app"].state.engine.dispose()


def test_contacts_index_pagination_exact_email_and_list_filters(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    list_row = seed_list(owner_engine, cipher, tenant_id, name="Filter list")
    for index_no in range(51):
        contact = seed_contact(
            owner_engine, cipher, tenant_id, email=f"person-{index_no:02d}@example.com"
        )
        if index_no == 0:
            seed_membership(owner_engine, cipher, tenant_id, list_row.id, contact.id)

    first = client.get("/contacts")
    assert first.status_code == 200 and "1:2:51" in first.text
    assert "person-00@example.com" in first.text
    assert "person-50@example.com" not in first.text
    second = client.get("/contacts?page=2")
    assert "2:2:51" in second.text and "person-50@example.com" in second.text
    assert "person-00@example.com" not in second.text
    assert "2:2:51" in client.get("/contacts?page=999").text

    exact = client.get("/contacts?email=PERSON-07@Example.com")
    assert exact.status_code == 200
    assert "person-07@example.com" in exact.text and "person-06@example.com" not in exact.text
    assert "1:1:1" in exact.text
    partial = client.get("/contacts?email=person-0")
    assert "1:1:0" in partial.text
    filtered = client.get(f"/contacts?list_id={list_row.id}")
    assert "1:1:1" in filtered.text and "person-00@example.com" in filtered.text
    other_list = seed_list(owner_engine, cipher, tenant_id, name="Empty list")
    empty = client.get(f"/contacts?list_id={other_list.id}")
    assert "1:1:0" in empty.text
    assert "1:1:0" in client.get("/contacts?list_id=not-a-uuid").text

    # Member table pagination on list detail: 50 per page.
    for index_no in range(51):
        contact = seed_contact(
            owner_engine, cipher, tenant_id, email=f"extra-{index_no:02d}@example.com"
        )
        seed_membership(owner_engine, cipher, tenant_id, list_row.id, contact.id)
    detail_first = client.get(f"/lists/{list_row.id}")
    assert "1:2:52" in detail_first.text
    detail_second = client.get(f"/lists/{list_row.id}?page=2")
    assert "2:2:52" in detail_second.text
    assert "2:2:52" in client.get(f"/lists/{list_row.id}?page=99").text

    client.close()
    info["app"].state.engine.dispose()


def test_list_member_add_by_id_and_email_idempotent_remove(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    list_id = create_list(client, name="Members")
    contact_id = create_contact(client, email="Member@Example.com", first_name="Mem")

    added = post_json(client, f"/lists/{list_id}/members", {"email": "member@example.com"})
    assert added.status_code == 200 and added.json()["ok"] is True
    again = post_json(client, f"/lists/{list_id}/members", {"contact_id": contact_id})
    assert again.status_code == 200 and again.json()["already_member"] is True
    html_again = post_form(
        client, f"/lists/{list_id}/members", {"email": "member@example.com"}
    )
    assert html_again.status_code == 303
    assert html_again.headers["location"].endswith("?notice=already_member")
    assert len(audit_rows(owner_engine, tenant_id, "list.member_added")) == 1
    assert _tenant_count(owner_engine, tenant_id, "list_memberships") == 1

    detail = client.get(f"/lists/{list_id}")
    assert "member@example.com" in detail.text and "Mem" in detail.text

    removed = post_form(
        client, f"/lists/{list_id}/members/{contact_id}/remove", {}
    )
    assert removed.status_code == 303
    assert removed.headers["location"].endswith("?notice=member_removed")
    assert _tenant_count(owner_engine, tenant_id, "list_memberships") == 0
    assert _tenant_count(owner_engine, tenant_id, "contacts") == 1
    assert post_json(client, f"/lists/{list_id}/members/{contact_id}/remove").status_code == 404

    by_id = post_json(client, f"/lists/{list_id}/members", {"contact_id": contact_id})
    assert by_id.status_code == 200
    assert len(audit_rows(owner_engine, tenant_id, "list.member_removed")) == 1
    assert len(audit_rows(owner_engine, tenant_id, "list.member_added")) == 2

    unknown_email = post_json(
        client, f"/lists/{list_id}/members", {"email": "nobody@example.com"}
    )
    assert unknown_email.status_code == 404
    assert unknown_email.json()["error"] == "contact_not_found"
    unknown_id = post_json(
        client, f"/lists/{list_id}/members", {"contact_id": str(uuid.uuid4())}
    )
    assert unknown_id.status_code == 404 and unknown_id.json()["error"] == "contact_not_found"
    missing = post_json(client, f"/lists/{list_id}/members", {})
    assert missing.status_code == 422

    add_rows = audit_rows(owner_engine, tenant_id, "list.member_added")
    assert all(row.after_json["list_id"] == list_id for row in add_rows)
    assert all("email_hash" in row.after_json for row in add_rows)

    client.close()
    info["app"].state.engine.dispose()


def test_list_and_contact_delete_semantics_and_refusals(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch, make_world
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy_id = create_policy(client, name="POPIA")
    list_id = create_list(client, name="POPIA list", policy_id=policy_id)
    contact_id = create_contact(client, email="keep@example.com", first_name="Keep")
    assert post_json(
        client, f"/lists/{list_id}/members", {"contact_id": contact_id}
    ).status_code == 200

    # A separate campaign/message world provides a one-shot claim and a list that
    # cannot be deleted because a campaign references it.
    world = make_world(
        tenant_id, email="world@acme.example", sticky_mark="popia"
    )
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        claim_id = repo.claim_one_shot(
            message_id=world.message_id,
            email=world.email,
            channel="email",
            policy_id=world.policy_id,
        )
        assert claim_id is not None
        reply = repo.add_reply_event(
            message_id=None,
            body="yes",
            intent="positive",
            from_email="keep@example.com",
            evidence_ref="ev-consent",
        )
        repo.add_consent(
            email="keep@example.com",
            reply_event_id=reply.id,
            channel="email",
            scope="marketing",
            wording_version="v1",
        )
        repo.record_suppression(email="keep@example.com", reason="opt_out")
        session.commit()

    def counts() -> dict[str, int]:
        with Session(owner_engine) as session:
            bind_tenant(session, tenant_id)
            return {
                "marks": len(
                    session.scalars(
                        select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
                    ).all()
                ),
                "never_mail": len(
                    session.scalars(
                        select(LedgerNeverMail).where(
                            LedgerNeverMail.tenant_id == tenant_id
                        )
                    ).all()
                ),
                "consent": len(
                    session.scalars(
                        select(LedgerConsent).where(
                            LedgerConsent.tenant_id == tenant_id
                        )
                    ).all()
                ),
                "one_shot": len(
                    session.scalars(
                        select(LedgerOneShot).where(
                            LedgerOneShot.tenant_id == tenant_id
                        )
                    ).all()
                ),
                "audit": _tenant_count(owner_engine, tenant_id, "audit_log"),
            }

    before = counts()
    assert before["marks"] >= 1 and before["never_mail"] >= 1
    assert before["consent"] == 1 and before["one_shot"] == 1

    deleted = post_json(client, f"/lists/{list_id}/delete")
    assert deleted.status_code == 200, deleted.text
    after = counts()
    assert after["marks"] == before["marks"]
    assert after["never_mail"] == before["never_mail"]
    assert after["consent"] == before["consent"]
    assert after["one_shot"] == before["one_shot"]
    assert after["audit"] > before["audit"]
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ) is None
        assert session.scalar(
            select(ListMembership).where(
                ListMembership.tenant_id == tenant_id,
                ListMembership.list_id == uuid.UUID(list_id),
            )
        ) is None
        assert session.scalar(
            select(Contact).where(
                Contact.tenant_id == tenant_id, Contact.id == uuid.UUID(contact_id)
            )
        ) is not None
        assert session.scalar(
            select(CompliancePolicy).where(
                CompliancePolicy.tenant_id == tenant_id,
                CompliancePolicy.id == uuid.UUID(policy_id),
            )
        ) is not None
        assert session.scalar(
            select(ListMembership.list_id).where(
                ListMembership.tenant_id == tenant_id
            )
        ) is not None  # world list
        assert all(
            mark.source_list_id is None
            for mark in session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
            if mark.recipient_key == f"e:{cipher.email_hash('keep@example.com')}"
        )
    deleted_audit = audit_after(owner_engine, tenant_id, "list.delete")[-1]
    assert deleted_audit["list_id"] == list_id
    assert deleted_audit["member_count"] == 1
    assert deleted_audit["policy_id"] == policy_id
    assert "keep@example.com" not in json.dumps(deleted_audit)

    # Contact delete removes the contact and membership only; ledger and audit remain.
    audit_before_contact = _tenant_count(owner_engine, tenant_id, "audit_log")
    deleted_contact = post_json(client, f"/contacts/{contact_id}/delete")
    assert deleted_contact.status_code == 200, deleted_contact.text
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(Contact).where(
                Contact.tenant_id == tenant_id, Contact.id == uuid.UUID(contact_id)
            )
        ) is None
        assert session.scalar(
            select(ListMembership).where(
                ListMembership.tenant_id == tenant_id,
                ListMembership.contact_id == uuid.UUID(contact_id),
            )
        ) is None
        assert len(
            session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
        ) == before["marks"]
        assert len(
            session.scalars(
                select(LedgerNeverMail).where(LedgerNeverMail.tenant_id == tenant_id)
            ).all()
        ) == before["never_mail"]
        assert len(
            session.scalars(
                select(LedgerConsent).where(LedgerConsent.tenant_id == tenant_id)
            ).all()
        ) == before["consent"]
    assert _tenant_count(owner_engine, tenant_id, "audit_log") > audit_before_contact
    contact_audit = audit_after(owner_engine, tenant_id, "contact.delete")[-1]
    assert contact_audit["contact_id"] == contact_id
    assert "keep@example.com" not in json.dumps(contact_audit)

    # Refusals: list with a campaign, contact with a message.
    list_refused = post_json(client, f"/lists/{world.list_id}/delete")
    assert list_refused.status_code == 409
    assert list_refused.json()["error"] == "list_has_campaigns"
    contact_refused = post_json(client, f"/contacts/{world.contact_id}/delete")
    assert contact_refused.status_code == 409
    assert contact_refused.json()["error"] == "contact_has_messages"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == world.list_id)
        ) is not None
        assert session.scalar(
            select(Contact).where(
                Contact.tenant_id == tenant_id, Contact.id == world.contact_id
            )
        ) is not None
    assert audit_after(owner_engine, tenant_id, "list.delete_refused")[-1]["reason_code"] == (
        "list_has_campaigns"
    )
    assert audit_after(owner_engine, tenant_id, "contact.delete_refused")[-1][
        "reason_code"
    ] == "contact_has_messages"

    client.close()
    info["app"].state.engine.dispose()


def test_cross_tenant_rows_are_404_everywhere(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    first = enrol(g2_settings, monkeypatch, fixed_clock)
    second = enrol(g2_settings, monkeypatch, fixed_clock, credential_id="cred-2")
    a_client, a_tenant = first["client"], first["tenant_id"]
    b_client, b_tenant = second["client"], second["tenant_id"]
    a_policy = create_policy(a_client, name="A POPIA")
    a_list = seed_list(owner_engine, cipher, a_tenant, name="A list").id
    a_contact = seed_contact(
        owner_engine, cipher, a_tenant, email="a-only@example.com"
    ).id
    b_policy = create_policy(b_client, name="B POPIA")
    b_list = seed_list(owner_engine, cipher, b_tenant, name="B list").id

    checks = [
        ("get", f"/lists/{a_list}", None),
        ("post", f"/lists/{a_list}/rename", {"name": "hijack"}),
        ("get", f"/lists/{a_list}/delete", None),
        ("post", f"/lists/{a_list}/delete", {}),
        ("post", f"/lists/{a_list}/policy", {"policy_id": str(a_policy)}),
        ("post", f"/lists/{a_list}/members", {"contact_id": str(uuid.uuid4())}),
        ("post", f"/lists/{a_list}/members/{uuid.uuid4()}/remove", {}),
        ("get", f"/contacts/{a_contact}/edit", None),
        ("post", f"/contacts/{a_contact}", {"first_name": "hijack"}),
        ("get", f"/contacts/{a_contact}/delete", None),
        ("post", f"/contacts/{a_contact}/delete", {}),
        ("get", f"/policies/{a_policy}/edit", None),
        ("post", f"/policies/{a_policy}", {"name": "hijack"}),
        ("get", f"/policies/{a_policy}/disable", None),
        ("post", f"/policies/{a_policy}/disable", {}),
    ]
    for method, url, payload in checks:
        response = (
            b_client.get(url, headers={"Accept": "application/json"})
            if method == "get"
            else post_json(b_client, url, payload)
        )
        assert response.status_code == 404, (method, url, response.status_code, response.text)
        assert response.json()["error"] == "not_found"

    # Creating a list referencing another tenant's policy is 404 too.
    bad_create = post_json(b_client, "/lists", {"name": "Bad", "policy_id": str(a_policy)})
    assert bad_create.status_code == 404
    assert post_json(
        b_client, f"/lists/{b_list}/policy", {"policy_id": str(a_policy)}
    ).status_code == 404
    assert post_json(
        b_client, f"/lists/{b_list}/members", {"email": "a-only@example.com"}
    ).status_code == 404
    foreign_import = post_multipart(
        b_client,
        f"/lists/{a_list}/import",
        content=b"email\nsmuggled@example.com\n",
        headers={"Accept": "application/json"},
    )
    assert foreign_import.status_code == 404
    assert foreign_import.json()["error"] == "not_found"
    assert not audit_rows(owner_engine, a_tenant, "list.import")
    assert not audit_rows(owner_engine, a_tenant, "list.import_failed")

    # Indexes never show the other tenant's rows.
    assert "A POPIA" not in b_client.get("/policies").text
    assert "A list" not in b_client.get("/lists").text
    assert "a-only@example.com" not in b_client.get("/contacts").text
    assert "B POPIA" not in a_client.get("/policies").text
    assert _tenant_count(owner_engine, a_tenant, "lists") == 1
    assert _tenant_count(owner_engine, b_tenant, "lists") == 1
    assert _tenant_count(owner_engine, a_tenant, "contacts") == 1
    assert b_policy and a_list

    a_client.close()
    first["app"].state.engine.dispose()
    b_client.close()
    second["app"].state.engine.dispose()


def _csv(rows: list[str]) -> bytes:
    return ("email,first_name,last_name,company,country\n" + "\n".join(rows) + "\n").encode(
        "utf-8"
    )


def test_import_valid_rows_marks_report_and_audit(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy_id = create_policy(client, name="POPIA")
    list_id = create_list(client, name="Import list", policy_id=policy_id)
    rows = [
        "Alice@Example.COM, Alice ,Smith,Acme,za",
        "bob@example.com,Bob,,,",
        '"carol@example.com","Carol, C",,,',
        "alice@example.com,Dup,,,",
        ",NoEmail,,,",
        "not-an-email,Bad,,,",
        "eve@example.com,only-two",
        "frank@example.com," + "x" * 201 + ",,,",
        "gina@example.com,Gina,,,ZZZ",
        "henry@example.com,Henry,,Acme,us",
    ]
    data = _csv(rows)
    response = post_multipart(
        client, f"/lists/{list_id}/import", content=data,
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    report = response.json()
    assert report["list_id"] == list_id
    assert (report["total_rows"], report["accepted"], report["duplicates"],
            report["rejected"]) == (10, 4, 1, 5)
    by_row = {row["row"]: row for row in report["rows"]}
    assert [by_row[i]["status"] for i in (1, 2, 3, 10)] == ["accepted"] * 4
    assert by_row[1]["email"] == "alice@example.com" and by_row[1]["reason"] is None
    assert by_row[3]["email"] == "carol@example.com"
    assert by_row[4] == {
        "row": 4, "email": "alice@example.com", "status": "duplicate",
        "reason": "duplicate_in_file",
    }
    assert by_row[5]["status"] == "rejected" and by_row[5]["reason"] == "invalid_email"
    assert by_row[6]["reason"] == "invalid_email"
    assert by_row[7]["reason"] == "malformed_row"
    assert by_row[8]["reason"] == "field_too_long"
    assert by_row[9]["reason"] == "invalid_country"

    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        contacts = list(
            session.scalars(
                select(Contact).where(Contact.tenant_id == tenant_id)
            ).all()
        )
        assert len(contacts) == 4
        by_email = {c.email_hash: c for c in contacts}
        assert set(by_email) == {
            cipher.email_hash(e)
            for e in (
                "alice@example.com", "bob@example.com", "carol@example.com",
                "henry@example.com",
            )
        }
        for contact in contacts:
            assert b"example.com" not in bytes(contact.email_enc)
            assert contact.company_key
        marks = list(
            session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
        )
        email_marks = {
            m.recipient_key
            for m in marks
            if m.recipient_scope == "email" and m.mark == "popia"
        }
        assert email_marks == {f"e:{cipher.email_hash(e)}" for e in (
            "alice@example.com", "bob@example.com", "carol@example.com",
            "henry@example.com",
        )}
        assert all(m.source_list_id == uuid.UUID(list_id) for m in marks)
        assert len(
            session.scalars(
                select(ListMembership).where(ListMembership.tenant_id == tenant_id)
            ).all()
        ) == 4
    audit = audit_rows(owner_engine, tenant_id, "list.import")
    assert len(audit) == 1
    after = audit[0].after_json
    assert after == {
        "list_id": list_id, "total_rows": 10, "accepted_count": 4,
        "duplicate_count": 1, "rejected_count": 5, "file_size": len(data),
    }
    dumped = json.dumps(after)
    for secret in ("alice", "bob", "carol", "henry", "Acme", "Alice"):
        assert secret not in dumped
    csv_files = [
        path for path in REPO_ROOT.rglob("*.csv")
        if not any(part.startswith(".") for part in path.relative_to(REPO_ROOT).parts)
    ]
    assert not csv_files

    # Re-import: every accepted address is now an existing duplicate.
    again = post_multipart(
        client, f"/lists/{list_id}/import", content=data,
        headers={"Accept": "application/json"},
    ).json()
    assert (again["accepted"], again["duplicates"], again["rejected"]) == (0, 5, 5)
    assert again["rows"][0]["reason"] == "duplicate_existing"
    assert len(audit_rows(owner_engine, tenant_id, "list.import")) == 2

    # Header-only file is a valid zero-row import, rendered as HTML for browsers.
    html = post_multipart(client, f"/lists/{list_id}/import", content=b"email\n")
    assert html.status_code == 200
    assert "IMPORT|" in html.text and "0|0|0|0" in html.text and list_id in html.text

    client.close()
    info["app"].state.engine.dispose()


@pytest.mark.parametrize(
    ("content", "status", "code"),
    [
        (b"", 422, "invalid_header"),
        (b"first_name\nAnn\n", 422, "invalid_header"),
        (b"email,phone\na@b.test,1\n", 422, "invalid_header"),
        (b"email,email\na@b.test,b@b.test\n", 422, "invalid_header"),
        (b"email\n\xff\xfe\n", 422, "invalid_encoding"),
        (b"email\n" + b"a" * 200000 + b"\n", 422, "invalid_csv"),
        (b"email\n" + b"a@b.test\n" * 10_001, 422, "too_many_rows"),
        (b"email\n" + b"a" * (TEN_MIB + 10), 413, "file_too_large"),
    ],
    ids=[
        "empty", "missing-email", "unknown-header", "duplicate-header",
        "bad-encoding", "nul-byte", "too-many-rows", "oversize",
    ],
)
def test_import_file_level_failures_import_nothing(
    g2_settings, owner_engine, fixed_clock, monkeypatch, content, status, code
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    list_id = create_list(client, name="Import failures")
    response = post_multipart(
        client, f"/lists/{list_id}/import", content=content,
        headers={"Accept": "application/json"},
    )
    assert response.status_code == status, response.text
    assert response.json()["error"] == code
    assert response.headers["cache-control"] == "no-store"
    assert _tenant_count(owner_engine, tenant_id, "contacts") == 0
    assert _tenant_count(owner_engine, tenant_id, "list_memberships") == 0
    audit = audit_rows(owner_engine, tenant_id, "list.import_failed")
    assert len(audit) == 1
    after = audit[0].after_json
    assert after["list_id"] == list_id and after["reason_code"] == code
    expected_size = len(content) if len(content) <= TEN_MIB else TEN_MIB + 1
    assert after["file_size"] == expected_size
    assert "a@b.test" not in json.dumps(after)
    assert not audit_rows(owner_engine, tenant_id, "list.import")
    client.close()
    info["app"].state.engine.dispose()


def test_import_request_over_12_mib_rejected_before_parsing(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    list_id = create_list(client, name="Oversize")
    big = b"email\n" + b"a" * (TWELVE_MIB + 100)
    response = post_multipart(
        client, f"/lists/{list_id}/import", content=big,
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"] == "file_too_large"
    assert _tenant_count(owner_engine, tenant_id, "contacts") == 0
    after = audit_after(owner_engine, tenant_id, "list.import_failed")[-1]
    assert after["reason_code"] == "file_too_large"
    assert after["file_size"] > TWELVE_MIB
    client.close()
    info["app"].state.engine.dispose()


def test_import_500_rows_succeeds_and_marks_every_accepted_contact(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy_id = create_policy(client, name="POPIA")
    list_id = create_list(client, name="Bulk", policy_id=policy_id)
    unique = uuid.uuid4().hex[:8]
    rows = [f"bulk-{unique}-{i}@example.com,Bulk,{i},Acme,za" for i in range(500)]
    data = _csv(rows)
    response = post_multipart(
        client, f"/lists/{list_id}/import", content=data,
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 200, response.text
    report = response.json()
    assert (report["total_rows"], report["accepted"], report["duplicates"],
            report["rejected"]) == (500, 500, 0, 0)
    assert len(report["rows"]) == 500
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert len(
            session.scalars(
                select(Contact).where(Contact.tenant_id == tenant_id)
            ).all()
        ) == 500
        assert len(
            session.scalars(
                select(ListMembership).where(ListMembership.tenant_id == tenant_id)
            ).all()
        ) == 500
        marks = list(
            session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
        )
        assert len([m for m in marks if m.recipient_scope == "email"]) == 500
        assert all(m.mark == "popia" for m in marks)
    client.close()
    info["app"].state.engine.dispose()


def test_import_10000_mixed_rows_html_truncated_json_full_marks_and_reimport(
    g3_real_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy_id = create_policy(client, name="POPIA bulk")
    list_id = create_list(client, name="Bulk 10k", policy_id=policy_id)
    unique = uuid.uuid4().hex[:8]
    accepted_emails = [f"lg-{unique}-{i}@acme.example" for i in range(9_800)]
    csv_rows = [f"{email},Bulk,{i},Acme,za" for i, email in enumerate(accepted_emails)]
    # Exactly 10,000 data rows: 9,800 accepted + 100 in-file duplicates + 100 rejected.
    csv_rows += [f"{email},Dup,Row,Acme,za" for email in accepted_emails[:100]]
    csv_rows += [
        f"not-an-email-{unique}-{i},Bad,Row,Acme,za" for i in range(100)
    ]
    assert len(csv_rows) == 10_000
    data = _csv(csv_rows)

    started = time.perf_counter()
    html = post_multipart(client, f"/lists/{list_id}/import", content=data)
    elapsed = time.perf_counter() - started
    print(f"\n10,000-row HTML import elapsed={elapsed:.2f}s html_bytes={len(html.text)}")
    assert html.status_code == 200, html.text[:500]
    html_text = html.text
    assert "Import report" in html_text
    assert "data-lc-import-truncated" in html_text
    assert "2000 of 10000 shown" in html_text
    # Stats cover the whole file, not only displayed rows.
    assert 'data-lc-import-stat="total"><dt>Rows in file</dt><dd>10000</dd>' in html_text
    assert 'data-lc-import-stat="accepted"><dt>Accepted</dt><dd>9800</dd>' in html_text
    assert 'data-lc-import-stat="duplicates"><dt>Duplicates skipped</dt><dd>100</dd>' in html_text
    assert 'data-lc-import-stat="rejected"><dt>Rejected</dt><dd>100</dd>' in html_text
    statuses = __import__("re").findall(r'data-lc-import-status="([^"]+)"', html_text)
    assert len(statuses) == 2000
    assert statuses[:200] == ["duplicate"] * 100 + ["rejected"] * 100
    assert set(statuses[200:]) == {"accepted"}
    assert statuses.count("accepted") == 1800
    assert len(html_text) < 2_000_000
    assert elapsed < 60, elapsed

    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        contacts = list(
            session.scalars(select(Contact).where(Contact.tenant_id == tenant_id)).all()
        )
        assert len(contacts) == 9_800
        assert len(
            session.scalars(
                select(ListMembership).where(ListMembership.tenant_id == tenant_id)
            ).all()
        ) == 9_800
        # Ciphertext at rest: raw CSV emails/names/company never appear in the
        # encrypted columns, and a sample decrypts to the original address.
        wanted_hash = cipher.email_hash(accepted_emails[0])
        sample = next(contact for contact in contacts if contact.email_hash == wanted_hash)
        for contact in contacts:
            assert b"lg-" not in bytes(contact.email_enc)
            assert b"@acme.example" not in bytes(contact.email_enc)
            assert b"Bulk" not in bytes(contact.first_name_enc or b"")
            assert b"Acme" not in bytes(contact.company_enc or b"")
        assert (
            info["app"].state.cipher.decrypt(
                sample.email_enc,
                tenant_id=sample.tenant_id,
                table="contacts",
                column="email_enc",
                row_id=sample.id,
            )
            == accepted_emails[0]
        )
        company_keys = set(
            session.execute(
                text(
                    "SELECT DISTINCT company_key FROM contacts "
                    "WHERE tenant_id = CAST(:tid AS uuid)"
                ),
                {"tid": tenant_id},
            ).scalars()
        )
        assert len(company_keys) == 1 and not next(iter(company_keys)).startswith("e:")
        marks = list(
            session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
        )
        assert all(mark.mark == "popia" for mark in marks)
        assert len([m for m in marks if m.recipient_scope == "email"]) == 9_800
        assert len([m for m in marks if m.recipient_scope == "company"]) == 1
        assert len(marks) == 9_801
        event_rows = session.execute(
            text(
                "SELECT effects_json->>'created' FROM compliance_events "
                "WHERE tenant_id = CAST(:tid AS uuid) AND event_type = 'mark.added'"
            ),
            {"tid": tenant_id},
        ).scalars().all()
        assert len(event_rows) == 19_600
        assert event_rows.count("true") == 9_801
        assert event_rows.count("false") == 9_799
        leaked_events = session.scalar(
            text(
                "SELECT count(*) FROM compliance_events "
                "WHERE tenant_id = CAST(:tid AS uuid) "
                "AND (effects_json::text LIKE '%lg-%' OR effects_json::text LIKE '%@%')"
            ),
            {"tid": tenant_id},
        )
        assert leaked_events == 0

    audit = audit_rows(owner_engine, tenant_id, "list.import")
    assert len(audit) == 1
    after = audit[0].after_json
    assert after == {
        "list_id": list_id,
        "total_rows": 10_000,
        "accepted_count": 9_800,
        "duplicate_count": 100,
        "rejected_count": 100,
        "file_size": len(data),
    }
    dumped_audit = json.dumps(after)
    for secret in ("lg-", "acme.example", "not-an-email"):
        assert secret not in dumped_audit
    assert not audit_rows(owner_engine, tenant_id, "list.import_failed")

    # Re-import the same 10,000-row file as JSON: every valid row is now an
    # existing duplicate, the JSON rows array still carries all 10,000 rows,
    # and no new contacts/memberships/marks/events are written.
    again_response = post_multipart(
        client,
        f"/lists/{list_id}/import",
        content=data,
        headers={"Accept": "application/json"},
    )
    assert again_response.status_code == 200, again_response.text[:300]
    again = again_response.json()
    assert (
        again["accepted"],
        again["duplicates"],
        again["rejected"],
        again["total_rows"],
    ) == (0, 9_900, 100, 10_000)
    assert len(again["rows"]) == 10_000
    assert again["rows"][0]["status"] == "duplicate"
    assert again["rows"][0]["reason"] == "duplicate_existing"
    assert all(row["status"] != "accepted" for row in again["rows"])
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        for model, expected in (
            (Contact, 9_800),
            (ListMembership, 9_800),
            (LedgerMark, 9_801),
        ):
            assert session.scalar(
                select(text("count(*)")).select_from(model).where(
                    model.tenant_id == tenant_id
                )
            ) == expected
        assert session.scalar(
            select(text("count(*)")).select_from(ComplianceEvent).where(
                ComplianceEvent.tenant_id == tenant_id,
                ComplianceEvent.event_type == "mark.added",
            )
        ) == 19_600
    assert len(audit_rows(owner_engine, tenant_id, "list.import")) == 2
    second_after = audit_rows(owner_engine, tenant_id, "list.import")[1].after_json
    assert second_after["total_rows"] == 10_000
    assert second_after["accepted_count"] == 0
    assert second_after["duplicate_count"] == 9_900
    assert second_after["rejected_count"] == 100

    # Tenant isolation: a second tenant can import an address already present
    # in tenant A (accepted in its own workspace) without touching tenant A.
    info_b = enrol(
        g3_real_settings,
        monkeypatch,
        fixed_clock,
        tenant_slug=f"bulk-iso-{unique}",
        email=f"bulk-iso-{unique}@example.test",
    )
    try:
        list_b = create_list(info_b["client"], name="Tenant B list")
        shared_csv = _csv([f"{accepted_emails[0]},Other,Person,Acme,za"])
        response_b = post_multipart(
            info_b["client"],
            f"/lists/{list_b}/import",
            content=shared_csv,
            headers={"Accept": "application/json"},
        )
        assert response_b.status_code == 200, response_b.text
        report_b = response_b.json()
        assert (
            report_b["accepted"],
            report_b["duplicates"],
            report_b["rejected"],
        ) == (1, 0, 0)
        assert _tenant_count(owner_engine, info_b["tenant_id"], "contacts") == 1
        assert _tenant_count(owner_engine, tenant_id, "contacts") == 9_800
        assert len(audit_rows(owner_engine, tenant_id, "list.import")) == 2
    finally:
        info_b["client"].close()
        info_b["app"].state.engine.dispose()

    client.close()
    info["app"].state.engine.dispose()


def test_ui_copy_and_tour_limits_no_stale_500_row_mentions() -> None:
    web = REPO_ROOT / "web"
    detail = (web / "templates" / "lists" / "detail.html").read_text(encoding="utf-8")
    error = (web / "templates" / "error.html").read_text(encoding="utf-8")
    guide = (web / "static" / "js" / "guide.js").read_text(encoding="utf-8")
    assert "Up to 10,000 rows and 10 MiB, UTF-8." in detail
    assert "A CSV file must be 10 MiB or smaller. Nothing was imported." in error
    assert "A CSV file can contain at most 10,000 data rows. Nothing was imported." in error
    assert "Up to 10,000 rows and 10 MiB" in guide
    portal_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in [
            *(web / "templates").rglob("*.html"),
            web / "static" / "js" / "guide.js",
        ]
    )
    for stale in (
        "500 rows",
        "at most 500 data rows",
        "2 MiB or smaller",
        "Up to 500 rows and 2 MiB",
        "3 MiB",
    ):
        assert stale not in portal_text, stale


def test_deploy_nginx_and_installer_render_portal_12m_120s_limits() -> None:
    import subprocess

    deploy_nginx = (
        REPO_ROOT / "deploy" / "nginx" / "larcombe-staging.conf.example"
    ).read_text(encoding="utf-8")

    def location_block(text: str, marker: str) -> str:
        start = text.index(marker)
        end = text.index("\n}", start)
        return text[start:end]

    portal = location_block(deploy_nginx, "location ^~ /larcombe/ {")
    assert "client_max_body_size 12m;" in portal
    assert "proxy_read_timeout 120s;" in portal
    assert "proxy_send_timeout 120s;" in portal
    public = location_block(deploy_nginx, "location ^~ /larcombe/u/ {")
    assert "client_max_body_size 16k;" in public
    assert "proxy_read_timeout 15s;" in public
    api = location_block(deploy_nginx, "location ^~ /larcombe/api/v1/ {")
    assert "client_max_body_size 128k;" in api
    assert "proxy_read_timeout 60s;" in api
    # The installer renders the same snippet with the new portal limits.
    script = (
        "set -e; DRY_RUN=1; UPGRADE=0; source scripts/install.sh;"
        " SRC_DIR=\"$PWD\"; ROOT_PATH=/larcombe; APP_PORT=8000; SCHEME=https;"
        " ADMIN_CIDRS_NORM=203.0.113.10/32; WORKER_CIDRS_NORM=;"
        " render_nginx_snippet"
    )
    rendered = subprocess.run(
        ["bash", "-c", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    rportal = location_block(rendered, "location ^~ /larcombe/ {")
    assert "client_max_body_size 12m;" in rportal
    assert "proxy_read_timeout 120s;" in rportal
    assert "proxy_send_timeout 120s;" in rportal
    assert "client_max_body_size 16k;" in location_block(
        rendered, "location ^~ /larcombe/u/ {"
    )
    assert "client_max_body_size 128k;" in location_block(
        rendered, "location ^~ /larcombe/api/v1/ {"
    )
    assert "<ADMIN_" not in rendered and "<WORKER_" not in rendered
    # Operator docs mention the 12m/120s portal limits.
    for doc in ("deploy/README.md", "docs/runbook.md"):
        text = (REPO_ROOT / doc).read_text(encoding="utf-8")
        assert "12m" in text and "120s" in text, doc


def test_real_templates_smoke_lists_contacts_policies_import(
    g3_real_settings, fixed_clock, monkeypatch
) -> None:
    """The real web/ templates render the G3 routes with real backend context."""
    info = enrol(g3_real_settings, monkeypatch, fixed_clock)
    client = info["client"]

    assert client.get("/lists").status_code == 200
    assert client.get("/contacts").status_code == 200
    assert client.get("/policies").status_code == 200
    new_page = client.get("/policies/new")
    assert new_page.status_code == 200
    assert "POPIA" in new_page.text and "CAN-SPAM" in new_page.text

    created = post_form(
        client,
        "/policies",
        {
            "name": "Real POPIA",
            "module_id": "popia",
            "config_legal_name": "Acme (Pty) Ltd",
            "config_postal_address": "1 Real Street",
            "config_opt_out_line": "Reply STOP",
            "config_sender_name": "",
            "next": "/policies/new",
        },
    )
    assert created.status_code == 303, created.text
    policy_id = _id_from_location(created.headers["location"])
    edit_page = client.get(created.headers["location"])
    assert edit_page.status_code == 200
    assert "Real POPIA" in edit_page.text and "1 Real Street" in edit_page.text

    list_created = post_form(
        client, "/lists", {"name": "Real list", "policy_id": policy_id}
    )
    assert list_created.status_code == 303, list_created.text
    list_id = _id_from_location(list_created.headers["location"])
    detail = client.get(list_created.headers["location"])
    assert detail.status_code == 200
    assert "Real list" in detail.text and "Real POPIA" in detail.text
    assert 'name="file"' in detail.text and "multipart/form-data" in detail.text

    contact_created = post_form(
        client,
        "/contacts",
        {"email": "real@example.com", "first_name": "Real", "country": "za"},
    )
    assert contact_created.status_code == 303, contact_created.text
    assert "real@example.com" in client.get("/contacts").text
    assert "real@example.com" in client.get(contact_created.headers["location"]).text

    added = post_form(
        client, f"/lists/{list_id}/members", {"email": "real@example.com"}
    )
    assert added.status_code == 303, added.text
    assert "real@example.com" in client.get(f"/lists/{list_id}").text

    csv_data = (
        b"email,first_name\nimport-one@example.com,One\nimport-two@example.com,Two\n"
    )
    report = post_multipart(client, f"/lists/{list_id}/import", content=csv_data)
    assert report.status_code == 200, report.text
    assert "import-one@example.com" in report.text
    assert "Accepted" in report.text
    assert client.get(f"/lists/{list_id}/delete").status_code == 200
    assert client.get(f"/policies/{policy_id}/disable").status_code == 200
    assert client.get(contact_created.headers["location"]).status_code == 200
    real_contact_id = _id_from_location(contact_created.headers["location"])
    assert client.get(f"/contacts/{real_contact_id}/delete").status_code == 200

    client.close()
    info["app"].state.engine.dispose()
