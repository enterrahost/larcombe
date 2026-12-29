"""G3 integration: policy metadata, downgrade/clear refusals, sticky marks,
step-up and CSRF on the new routes."""

from __future__ import annotations

import json
import uuid

import pytest
from g3_helpers import (
    audit_after,
    audit_rows,
    can_spam_config,
    create_contact,
    create_list,
    create_policy,
    enrol,
    popia_config,
    post_form,
    post_json,
    post_multipart,
    step_up,
)
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from larcombe_core import g3
from larcombe_core.db.models import (
    CompliancePolicy,
    Contact,
    LedgerMark,
    List,
)
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g3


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


def _policy_row(owner_engine, tenant_id, policy_id) -> CompliancePolicy | None:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return session.scalar(
            select(CompliancePolicy).where(
                CompliancePolicy.tenant_id == tenant_id,
                CompliancePolicy.id == uuid.UUID(policy_id),
            )
        )


def _marks(owner_engine, tenant_id) -> list[LedgerMark]:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return list(
            session.scalars(
                select(LedgerMark).where(LedgerMark.tenant_id == tenant_id)
            ).all()
        )


def _compliance_event_count(owner_engine, tenant_id, event_type: str) -> int:
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        return int(
            session.scalar(
                text(
                    "SELECT count(*) FROM compliance_events "
                    "WHERE event_type = :e AND tenant_id = :tenant_id"
                ),
                {"e": event_type, "tenant_id": tenant_id},
            )
            or 0
        )


def test_policy_create_update_disable_audit_and_immutability(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    new_page = client.get("/policies/new")
    assert new_page.status_code == 200
    assert "can-spam" in new_page.text and "popia" in new_page.text
    assert "10" in new_page.text and "50" in new_page.text

    created = post_json(
        client,
        "/policies",
        {
            "name": "  POPIA policy  ",
            "module_id": "popia",
            "config": {
                "legal_name": " Acme (Pty) Ltd ",
                "postal_address": "1 Test Street",
                "opt_out_line": "Reply STOP",
                "sender_name": "   ",
            },
            "strictness": 99,
            "sticky_mark": "evil",
            "module_version": "9.9.9",
            "module_contract_version": "9",
            "disabled_at": "2020-01-01T00:00:00Z",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    policy_id = body["id"]
    assert body["policy"]["name"] == "POPIA policy"
    assert body["policy"]["strictness"] == 50
    assert body["policy"]["sticky_mark"] == "popia"
    assert body["policy"]["module_version"] == "0.1.0"
    row = _policy_row(owner_engine, tenant_id, policy_id)
    assert row is not None
    assert (row.module_id, row.module_version, row.module_contract_version) == (
        "popia", "0.1.0", "1"
    )
    assert row.strictness == 50 and row.sticky_mark == "popia"
    assert row.config_json == {
        "legal_name": "Acme (Pty) Ltd",
        "postal_address": "1 Test Street",
        "opt_out_line": "Reply STOP",
    }
    assert row.created_by is not None and str(row.created_by) == info["user_id"]
    assert row.disabled_at is None
    create_audit = audit_after(owner_engine, tenant_id, "policy.create")[-1]
    assert create_audit == {
        "policy_id": policy_id,
        "module_id": "popia",
        "module_version": "0.1.0",
        "strictness": 50,
        "mark": "popia",
        "config_hash": g3.config_hash(row.config_json),
    }
    dumped = json.dumps(create_audit)
    for secret in ("Acme", "Test Street", "Reply STOP", "POPIA policy"):
        assert secret not in dumped
    assert audit_rows(owner_engine, tenant_id, "policy.create")[0].actor_id == info[
        "user_id"
    ]

    invalid_configs = [
        ({"legal_name": "Acme", "postal_address": "1 St"}, "opt_out_line"),
        (
            {"legal_name": "Acme", "postal_address": "1 St", "opt_out_line": "STOP",
             "extra": "x"},
            "extra",
        ),
        (
            {"legal_name": "Acme", "postal_address": "1 St", "opt_out_line": "STOP",
             "sender_name": 5},
            "sender_name",
        ),
        (
            {"legal_name": "Acme", "postal_address": "x" * 501, "opt_out_line": "STOP"},
            "postal_address",
        ),
        (
            {"legal_name": "   ", "postal_address": "1 St", "opt_out_line": "STOP"},
            "legal_name",
        ),
    ]
    for position, (config, field) in enumerate(invalid_configs):
        response = post_json(
            client,
            "/policies",
            {"name": f"Invalid {position}", "module_id": "popia", "config": config},
        )
        assert response.status_code == 422, response.text
        assert response.json()["error"] == "invalid_policy_config"
        assert field in response.json()["fields"]
    assert post_json(
        client, "/policies",
        {"name": "Unknown", "module_id": "bogus", "config": popia_config()},
    ).status_code == 422
    assert post_json(
        client, "/policies",
        {"name": "Unknown", "module_id": "bogus", "config": popia_config()},
    ).json()["error"] == "module_unavailable"
    duplicate = post_json(
        client, "/policies",
        {"name": "POPIA policy", "module_id": "popia", "config": popia_config()},
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"] == "policy_name_exists"
    invalid_name = post_json(
        client, "/policies",
        {"name": "  ", "module_id": "popia", "config": popia_config()},
    )
    assert invalid_name.status_code == 422
    assert invalid_name.json()["error"] == "validation_failed"
    assert invalid_name.json()["fields"] == ["name"]

    index = client.get("/policies")
    assert index.status_code == 200
    assert "POPIA policy" in index.text and "0.1.0" in index.text
    assert ":50:popia:0:0;" in index.text
    assert ":0:0;" in index.text

    edit_page = client.get(f"/policies/{policy_id}/edit")
    assert edit_page.status_code == 200
    assert "Acme (Pty) Ltd" in edit_page.text and "1 Test Street" in edit_page.text
    assert "0.1.0" in edit_page.text

    old_hash = g3.config_hash(row.config_json)
    updated = post_json(
        client,
        f"/policies/{policy_id}",
        {
            "name": "Renamed policy",
            "config": {
                "legal_name": "New Co",
                "postal_address": "2 New Street",
                "opt_out_line": "STOP now",
                "registration_number": "REG-1",
            },
            "strictness": 1,
            "sticky_mark": "evil",
            "module_version": "9.9.9",
        },
    )
    assert updated.status_code == 200, updated.text
    updated_body = updated.json()["policy"]
    assert updated_body["name"] == "Renamed policy"
    assert updated_body["strictness"] == 50 and updated_body["sticky_mark"] == "popia"
    assert updated_body["module_version"] == "0.1.0"
    row = _policy_row(owner_engine, tenant_id, policy_id)
    assert row.name == "Renamed policy"
    assert row.config_json["registration_number"] == "REG-1"
    new_hash = g3.config_hash(row.config_json)
    assert new_hash != old_hash
    update_row = audit_rows(owner_engine, tenant_id, "policy.update")[-1]
    update_audit = update_row.after_json
    assert update_row.before_json["config_hash"] == old_hash
    assert update_audit["config_hash"] == new_hash
    assert update_audit["strictness"] == 50
    dumped = json.dumps(update_audit)
    for secret in ("New Co", "New Street", "STOP now", "REG-1"):
        assert secret not in dumped

    # Partial JSON update (name only) keeps the stored config.
    partial = post_json(client, f"/policies/{policy_id}", {"name": "Renamed again"})
    assert partial.status_code == 200
    assert _policy_row(owner_engine, tenant_id, policy_id).config_json["legal_name"] == (
        "New Co"
    )

    other_id = create_policy(client, name="Other policy", module_id="can-spam")
    conflict = post_json(client, f"/policies/{policy_id}", {"name": "Other policy"})
    assert conflict.status_code == 409 and conflict.json()["error"] == "policy_name_exists"
    assert _policy_row(owner_engine, tenant_id, policy_id).name == "Renamed again"

    no_delete = client.delete(
        f"/policies/{policy_id}", headers={"Accept": "application/json"}
    )
    assert no_delete.status_code in (404, 405)
    assert _policy_row(owner_engine, tenant_id, policy_id) is not None

    # Disable an unused policy, then check it cannot be edited or assigned.
    disabled = post_json(client, f"/policies/{other_id}/disable")
    assert disabled.status_code == 200, disabled.text
    other = _policy_row(owner_engine, tenant_id, other_id)
    assert other.disabled_at is not None
    disable_audit = audit_after(owner_engine, tenant_id, "policy.disable")[-1]
    assert disable_audit["policy_id"] == other_id
    assert disable_audit["mark"] is None
    assert disable_audit["module_id"] == "can-spam"
    edit_disabled = post_json(client, f"/policies/{other_id}", {"name": "Nope"})
    assert edit_disabled.status_code == 409 and edit_disabled.json()["error"] == (
        "policy_disabled"
    )
    assert client.get(f"/policies/{other_id}/edit").status_code == 200
    list_id = create_list(client, name="Assign target")
    assign_disabled = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": other_id}
    )
    assert assign_disabled.status_code == 409
    assert assign_disabled.json()["error"] == "policy_disabled"
    create_with_disabled = post_json(
        client, "/lists", {"name": "With disabled", "policy_id": other_id}
    )
    assert create_with_disabled.status_code == 409
    assert create_with_disabled.json()["error"] == "policy_disabled"
    assert "Other policy" not in client.get("/lists").text
    assert "Other policy" in client.get("/policies").text
    assert ":1:0;" in client.get("/policies").text

    # HTML forms: create, update, disable confirmation and disable.
    form_created = post_form(
        client,
        "/policies",
        {
            "name": "CAN form",
            "module_id": "can-spam",
            "config_postal_address": "3 Form Street",
            "config_opt_out_line": "STOP form",
            "config_sender_name": "",
            "next": "/policies/new",
        },
    )
    assert form_created.status_code == 303, form_created.text
    form_id = form_created.headers["location"].split("?", 1)[0].strip("/").split("/")[1]
    form_edit = client.get(form_created.headers["location"])
    assert form_edit.status_code == 200 and "3 Form Street" in form_edit.text
    form_updated = post_form(
        client,
        f"/policies/{form_id}",
        {
            "name": "CAN form 2",
            "config_postal_address": "4 Form Street",
            "config_opt_out_line": "STOP form",
            "next": f"/policies/{form_id}/edit",
        },
    )
    assert form_updated.status_code == 303
    assert form_updated.headers["location"].endswith("?notice=updated")
    assert _policy_row(owner_engine, tenant_id, form_id).config_json == {
        "postal_address": "4 Form Street",
        "opt_out_line": "STOP form",
    }
    confirm = client.get(f"/policies/{form_id}/disable")
    assert confirm.status_code == 200 and "CAN form 2" in confirm.text
    form_disabled = post_form(
        client, f"/policies/{form_id}/disable", {"next": f"/policies/{form_id}/disable"}
    )
    assert form_disabled.status_code == 303
    assert form_disabled.headers["location"] == "/policies?notice=policy_disabled"
    assert _policy_row(owner_engine, tenant_id, form_id).disabled_at is not None

    client.close()
    info["app"].state.engine.dispose()


def test_policy_downgrade_clear_same_strictness_and_sticky_marks(
    g2_settings, owner_engine, cipher, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    can_id = create_policy(client, name="CAN", module_id="can-spam")
    popia_id = create_policy(client, name="POPIA")
    popia2_id = create_policy(client, name="POPIA 2")
    list_id = create_list(client, name="Marks list", policy_id=can_id)
    c1 = create_contact(client, email="one@acme.example")
    c2 = create_contact(client, email="two@example.com")
    c3 = create_contact(client, email="three@acme.example")

    # CAN-SPAM has no sticky mark: adding a member writes no mark.
    assert post_json(
        client, f"/lists/{list_id}/members", {"contact_id": c1}
    ).status_code == 200
    assert _marks(owner_engine, tenant_id) == []

    # Upgrade CAN-SPAM (10) -> POPIA (50): backfills marks for existing members.
    upgraded = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": popia_id}
    )
    assert upgraded.status_code == 200, upgraded.text
    assert upgraded.json()["list"]["policy_id"] == popia_id
    assert upgraded.json()["list"]["policy_name"] == "POPIA"
    marks = _marks(owner_engine, tenant_id)
    email_keys = {m.recipient_key for m in marks if m.recipient_scope == "email"}
    assert f"e:{cipher.email_hash('one@acme.example')}" in email_keys
    assert any(m.recipient_scope == "company" and m.mark == "popia" for m in marks)
    assert all(m.mark == "popia" and m.source_list_id == uuid.UUID(list_id) for m in marks)
    assert _compliance_event_count(owner_engine, tenant_id, "policy.attached") >= 1
    attach = audit_after(owner_engine, tenant_id, "list.policy_attach")[-1]
    assert attach == {"policy_id": popia_id, "strictness": 50, "mark": "popia"}
    attach_row = audit_rows(owner_engine, tenant_id, "list.policy_attach")[-1]
    assert attach_row.actor_type == "user" and attach_row.actor_id == info["user_id"]

    # Adding a contact by email and importing a contact both write the sticky mark.
    added = post_json(client, f"/lists/{list_id}/members", {"email": "two@example.com"})
    assert added.status_code == 200
    imported = post_multipart(
        client,
        f"/lists/{list_id}/import",
        content=b"email\nfour@acme.example\n",
        headers={"Accept": "application/json"},
    )
    assert imported.status_code == 200 and imported.json()["accepted"] == 1
    marks = _marks(owner_engine, tenant_id)
    email_keys = {m.recipient_key for m in marks if m.recipient_scope == "email"}
    for address in ("two@example.com", "four@acme.example"):
        assert f"e:{cipher.email_hash(address)}" in email_keys
    count_after_upgrade = len(marks)

    # Downgrade POPIA -> CAN-SPAM is refused, audited and leaves everything unchanged.
    downgrade = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": can_id}
    )
    assert downgrade.status_code == 409
    assert downgrade.json()["error"] == "policy_downgrade_refused"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ).policy_id == uuid.UUID(popia_id)
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade
    refused = audit_after(owner_engine, tenant_id, "list.policy_change_refused")[-1]
    assert refused["reason_code"] == "policy_downgrade_refused"
    assert refused["requested_policy_id"] == can_id
    assert refused["list_id"] == list_id
    assert refused["policy_id"] == popia_id
    assert refused["strictness"] == 50
    refused_row = audit_rows(owner_engine, tenant_id, "list.policy_change_refused")[-1]
    assert refused_row.before_json == {"policy_id": popia_id, "strictness": 50}
    assert refused_row.before_json is not None

    # Clearing a policy that is present is refused and audited.
    clear = post_json(client, f"/lists/{list_id}/policy", {"policy_id": None})
    assert clear.status_code == 409 and clear.json()["error"] == "policy_clear_refused"
    clear_audit = audit_after(owner_engine, tenant_id, "list.policy_change_refused")[-1]
    assert clear_audit["reason_code"] == "policy_clear_refused"
    assert clear_audit["requested_policy_id"] is None
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ).policy_id == uuid.UUID(popia_id)
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade

    # A policy-less list accepts an empty policy_id (no-op) and can be assigned one.
    empty_list = create_list(client, name="No policy")
    noop = post_json(client, f"/lists/{empty_list}/policy", {"policy_id": ""})
    assert noop.status_code == 200 and noop.json()["list"]["policy_id"] is None

    # Same-strictness replacement POPIA -> POPIA 2 is allowed; marks are idempotent.
    same = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": popia2_id}
    )
    assert same.status_code == 200, same.text
    assert same.json()["list"]["policy_id"] == popia2_id
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade
    idempotent = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": popia2_id}
    )
    assert idempotent.status_code == 200
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade
    assert _compliance_event_count(owner_engine, tenant_id, "policy.attached") >= 4

    # Moving a marked contact to a CAN-SPAM list, removing and deleting the POPIA
    # list/contact never clears a mark.
    can_list = create_list(client, name="CAN second", policy_id=can_id)
    assert post_json(
        client, f"/lists/{can_list}/members", {"contact_id": c1}
    ).status_code == 200
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade
    blocked = post_json(client, f"/policies/{popia2_id}/disable")
    assert blocked.status_code == 409 and blocked.json()["error"] == "policy_in_use"
    assert _policy_row(owner_engine, tenant_id, popia2_id).disabled_at is None
    removed = post_json(client, f"/lists/{list_id}/members/{c1}/remove")
    assert removed.status_code == 200
    assert len(_marks(owner_engine, tenant_id)) == count_after_upgrade
    deleted_list = post_json(client, f"/lists/{list_id}/delete")
    assert deleted_list.status_code == 200, deleted_list.text
    marks = _marks(owner_engine, tenant_id)
    assert len(marks) == count_after_upgrade
    assert all(m.mark == "popia" for m in marks)
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ) is None
        assert session.scalar(
            select(CompliancePolicy).where(
                CompliancePolicy.tenant_id == tenant_id,
                CompliancePolicy.id == uuid.UUID(popia2_id),
            )
        ) is not None
        for contact_id in (c1, c2, c3):
            assert session.scalar(
                select(Contact).where(
                    Contact.tenant_id == tenant_id,
                    Contact.id == uuid.UUID(contact_id),
                )
            ) is not None
        assert all(
            m.source_list_id is None for m in marks
            if m.recipient_key == f"e:{cipher.email_hash('one@acme.example')}"
        )
    deleted_c2 = post_json(client, f"/contacts/{c2}/delete")
    assert deleted_c2.status_code == 200, deleted_c2.text
    marks = _marks(owner_engine, tenant_id)
    assert len(marks) == count_after_upgrade
    assert f"e:{cipher.email_hash('two@example.com')}" in {
        m.recipient_key for m in marks
    }
    assert audit_rows(owner_engine, tenant_id, "list.delete")
    assert audit_rows(owner_engine, tenant_id, "contact.delete")

    # The POPIA policy is now unused and can be disabled; it still remains readable.
    disabled = post_json(client, f"/policies/{popia2_id}/disable")
    assert disabled.status_code == 200, disabled.text
    assert _policy_row(owner_engine, tenant_id, popia2_id).disabled_at is not None
    assert audit_after(owner_engine, tenant_id, "policy.disable")[-1]["mark"] == "popia"
    assigned = post_json(
        client, f"/lists/{empty_list}/policy", {"policy_id": popia2_id}
    )
    assert assigned.status_code == 409 and assigned.json()["error"] == "policy_disabled"

    client.close()
    info["app"].state.engine.dispose()


def test_step_up_required_then_succeeds_and_html_step_up_page(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    popia_id = create_policy(client, name="POPIA")
    can_id = create_policy(client, name="CAN", module_id="can-spam")
    list_id = create_list(client, name="Step-up list")
    contact_id = create_contact(client, email="step@example.com")

    # Non-sensitive mutations still work with a non-elevated session.
    fixed_clock.advance(601)
    list2 = create_list(client, name="Not sensitive")
    contact2 = create_contact(client, email="second@example.com")
    renamed = post_json(
        client, f"/lists/{list2}/rename", {"name": "Renamed freely"}
    )
    assert renamed.status_code == 200
    assert post_json(
        client, f"/lists/{list2}/members", {"contact_id": contact2}
    ).status_code == 200

    sensitive = [
        ("/policies", {"name": "Blocked", "module_id": "can-spam",
                       "config": can_spam_config()}),
        (f"/policies/{can_id}", {"name": "Blocked name"}),
        (f"/policies/{can_id}/disable", {}),
        (f"/lists/{list_id}/policy", {"policy_id": popia_id}),
        (f"/lists/{list_id}/delete", {}),
        (f"/contacts/{contact_id}/delete", {}),
    ]
    for url, payload in sensitive:
        response = post_json(client, url, payload)
        assert response.status_code == 403, (url, response.text)
        assert response.json() == {"error": "step_up_required"}
    assert "Blocked" not in client.get("/policies").text
    assert _policy_row(owner_engine, tenant_id, can_id).name == "CAN"
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ).policy_id is None
        assert session.scalar(
            select(Contact).where(
                Contact.tenant_id == tenant_id, Contact.id == uuid.UUID(contact_id)
            )
        ) is not None

    # HTML sensitive posts get the G2 step-up page with a safe same-origin next URL.
    html_page = post_form(
        client, f"/lists/{list_id}/delete", {"next": f"/lists/{list_id}"}
    )
    assert html_page.status_code == 403
    assert "STEPUP|" in html_page.text
    assert html_page.text.rstrip().endswith(f"|/lists/{list_id}")
    hostile = post_form(
        client,
        f"/lists/{list_id}/policy",
        {"policy_id": popia_id, "next": "//evil.example/steal"},
    )
    assert hostile.status_code == 403
    assert "evil.example" not in hostile.text
    assert hostile.text.rstrip().endswith(f"|/lists/{list_id}")
    with Session(owner_engine) as session:
        bind_tenant(session, tenant_id)
        assert session.scalar(
            select(List).where(List.tenant_id == tenant_id, List.id == uuid.UUID(list_id))
        ).policy_id is None

    html_sensitive = [
        (
            "/policies",
            {"name": "Blocked form", "module_id": "can-spam",
             "config_postal_address": "1 St", "config_opt_out_line": "STOP"},
            "/policies/new",
        ),
        (f"/policies/{can_id}", {"name": "Blocked edit"}, f"/policies/{can_id}/edit"),
        (f"/policies/{can_id}/disable", {}, f"/policies/{can_id}/disable"),
        (f"/contacts/{contact_id}/delete", {}, f"/contacts/{contact_id}/delete"),
    ]
    for url, data, default in html_sensitive:
        page = post_form(client, url, {**data, "next": default})
        assert page.status_code == 403, (url, page.text)
        assert "STEPUP|" in page.text
        assert page.text.rstrip().endswith("|" + default)
    assert "Blocked form" not in client.get("/policies").text

    step_up(client, info["secret"], fixed_clock)
    created = post_json(
        client,
        "/policies",
        {"name": "After step-up", "module_id": "can-spam", "config": can_spam_config()},
    )
    assert created.status_code == 201, created.text
    new_id = created.json()["id"]
    assert post_json(client, f"/policies/{new_id}", {"name": "After update"}).status_code == 200
    assigned = post_json(
        client, f"/lists/{list_id}/policy", {"policy_id": popia_id}
    )
    assert assigned.status_code == 200, assigned.text
    assert post_json(client, f"/policies/{new_id}/disable").status_code == 200
    assert post_json(client, f"/contacts/{contact2}/delete").status_code == 200
    assert post_json(client, f"/lists/{list_id}/delete").status_code == 200

    client.close()
    info["app"].state.engine.dispose()


def test_csrf_and_origin_rejected_on_g3_mutations(
    g2_settings, owner_engine, fixed_clock, monkeypatch
) -> None:
    info = enrol(g2_settings, monkeypatch, fixed_clock)
    client, tenant_id = info["client"], info["tenant_id"]
    policy_id = create_policy(client, name="POPIA")
    list_id = create_list(client, name="CSRF list")
    contact_id = create_contact(client, email="csrf@example.com")
    audit_before = len(audit_rows(owner_engine, tenant_id))
    state_before = client.get("/lists").text

    mutations = [
        ("/lists", {"name": "csrf list"}),
        ("/contacts", {"email": "csrf-new@example.com"}),
        (f"/lists/{list_id}/rename", {"name": "csrf rename"}),
        (f"/lists/{list_id}/members", {"contact_id": contact_id}),
        (f"/lists/{list_id}/policy", {"policy_id": policy_id}),
        (f"/lists/{list_id}/delete", {}),
        (f"/contacts/{contact_id}/delete", {}),
        ("/policies", {"name": "csrf policy", "module_id": "can-spam",
                       "config": can_spam_config()}),
        (f"/policies/{policy_id}", {"name": "csrf update"}),
        (f"/policies/{policy_id}/disable", {}),
    ]
    for url, payload in mutations:
        response = client.post(
            url,
            json=payload,
            headers={"Origin": "http://localhost:8000", "Accept": "application/json"},
        )
        assert response.status_code == 403, (url, response.text)
        assert response.json()["error"] == "csrf_failed"
        wrong_origin = client.post(
            url,
            json=payload,
            headers={
                "Origin": "https://evil.example",
                "X-CSRF-Token": client.cookies.get("larcombe_csrf"),
                "Accept": "application/json",
            },
        )
        assert wrong_origin.status_code == 403, (url, wrong_origin.text)
        assert wrong_origin.json()["error"] == "bad_origin"
    multipart = client.post(
        f"/lists/{list_id}/import",
        data={},
        files={"file": ("contacts.csv", b"email\nx@example.com\n", "text/csv")},
        headers={"Origin": "http://localhost:8000", "Accept": "application/json"},
    )
    assert multipart.status_code == 403
    assert multipart.json()["error"] == "csrf_failed"

    assert len(audit_rows(owner_engine, tenant_id)) == audit_before
    assert client.get("/lists").text == state_before
    assert "csrf@example.com" in client.get("/contacts").text
    assert "csrf-new@example.com" not in client.get("/contacts").text
    assert "csrf policy" not in client.get("/policies").text
    assert _policy_row(owner_engine, tenant_id, policy_id).name == "POPIA"

    client.close()
    info["app"].state.engine.dispose()
