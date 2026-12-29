"""G1 ledger checks: one-shot claims, send holds, suppression, consent and marks."""

from __future__ import annotations

import threading
import time
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from larcombe_core.db.models import (
    ComplianceEvent,
    Contact,
    DeliveryEvent,
    LedgerConsent,
    LedgerMark,
    LedgerNeverMail,
    LedgerOneShot,
    LedgerSendHold,
    List,
    ListMembership,
    ReplyEvent,
)
from larcombe_core.db.repository import tenant_repository
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g1


def _claim(owner_engine, cipher, world, *, email=None, channel="email", message_id=None):
    with Session(owner_engine) as session:
        repo = tenant_repository(session, world.tenant_id, cipher=cipher)
        claim_id = repo.claim_one_shot(
            message_id=message_id or world.message_id,
            email=email or world.email,
            channel=channel,
            policy_id=world.policy_id,
        )
        session.commit()
        return claim_id


def _extra_message(owner_engine, cipher, world, *, contact_id=None) -> uuid.UUID:
    with Session(owner_engine) as session:
        repo = tenant_repository(session, world.tenant_id, cipher=cipher)
        message = repo.add_message(
            campaign_id=world.campaign_id,
            contact_id=contact_id or world.contact_id,
            policy_id=world.policy_id,
            message_kind="consent_request",
        )
        session.commit()
        return message.id


def _setup_hold(
    owner_engine, cipher, world, *, email=None, message_id=None, outcome="provider_accepted"
):
    target_email = email or world.email
    target_message = message_id or world.message_id
    with Session(owner_engine) as session:
        repo = tenant_repository(session, world.tenant_id, cipher=cipher)
        claim_id = repo.claim_one_shot(
            message_id=target_message,
            email=target_email,
            channel="email",
            policy_id=world.policy_id,
        )
        assert claim_id is not None
        hold_id = repo.consume_one_shot(
            claim_id,
            outcome=outcome,
            hold={
                "email": target_email,
                "message_id": target_message,
                "channel": "email",
                "policy_id": world.policy_id,
                "module_id": "popia",
                "module_version": "1.0.0",
            },
        )
        session.commit()
        return claim_id, hold_id


def test_claim_conflicts_across_channel_and_domain_and_release_allows_retry(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """One live claim per canonical recipient key; a released row stays as history."""
    tenant = make_tenant()
    world = make_world(tenant, email="a@acme.example")
    second_message = _extra_message(owner_engine, cipher, world)
    first = _claim(owner_engine, cipher, world)
    assert first is not None
    # Same recipient key on another message/channel still conflicts.
    assert (
        _claim(owner_engine, cipher, world, channel="sms", message_id=second_message) is None
    )
    # A sibling address at the same company resolves to the same key.
    assert _claim(owner_engine, cipher, world, email="b@acme.example") is None
    # A different recipient key is allowed.
    other = _claim(owner_engine, cipher, world, email="c@other.example")
    assert other is not None
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        failed_event = repo.add_delivery_event(
            message_id=world.message_id,
            status="failed",
            definitive=True,
            idempotency_key=f"refused-{uuid.uuid4().hex}",
        )
        repo.session.flush()
        repo.release_one_shot(first)
        session.commit()
        failed_event_id = failed_event.id
    retry = _claim(owner_engine, cipher, world, message_id=second_message)
    assert retry is not None and retry != first
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        rows = repo.all(LedgerOneShot)
        states = sorted(row.state for row in rows)
        assert states == ["claimed", "claimed", "released"]
        released = next(row for row in rows if row.id == first)
        assert released.released_at is not None
        assert released.message_id == world.message_id
        assert released.release_reason == f"definitive_failure:{failed_event_id}"


def test_claimed_message_id_is_required_and_immutable(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """A claim always carries a message_id, key columns cannot change and delete is refused."""
    tenant = make_tenant()
    world = make_world(tenant)
    claim_id = _claim(owner_engine, cipher, world)
    assert claim_id is not None
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ledger_one_shot (tenant_id, recipient_key, email_hash, "
                        "channel, message_id, state) VALUES (:t, 'd:other.example', :h, "
                        "'email', NULL, 'claimed')"
                    ),
                    {"t": tenant, "h": "e" * 64},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE ledger_one_shot SET message_id = :m WHERE id = :id"),
                    {"m": uuid.uuid4(), "id": claim_id},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE ledger_one_shot SET policy_id = :p WHERE id = :id"),
                    {"p": uuid.uuid4(), "id": claim_id},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE ledger_one_shot SET state = 'claimed', updated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": claim_id},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("DELETE FROM ledger_one_shot WHERE id = :id"), {"id": claim_id}
                )
        session.rollback()


def test_claimed_to_consumed_creates_send_hold_in_one_transaction(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """claimed -> consumed keeps message_id and can create the hold in the same transaction."""
    tenant = make_tenant()
    world = make_world(tenant)
    claim_id, hold_id = _setup_hold(owner_engine, cipher, world, outcome="possibly_sent")
    assert claim_id is not None and hold_id is not None
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        claim = repo.get(LedgerOneShot, claim_id)
        assert claim.state == "consumed"
        assert claim.consumed_outcome == "possibly_sent"
        assert claim.consumed_at is not None
        assert claim.message_id == world.message_id
        hold = repo.get(LedgerSendHold, hold_id)
        assert hold.state == "held"
        assert hold.message_id == world.message_id
        assert hold.one_shot_id == claim_id
        assert hold.email_hash == world.email_hash
        assert hold.channel == "email"

    # A claimed row with no provider call stays claimed.
    quiet = make_world(tenant, email="quiet@quiet.example")
    quiet_claim = _claim(owner_engine, cipher, quiet)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.get(LedgerOneShot, quiet_claim).state == "claimed"
        # Repeat hold creation is idempotent while a hold is active.
        again = repo.create_send_hold(
            email=world.email,
            message_id=world.message_id,
            one_shot_id=claim_id,
            channel="email",
            policy_id=world.policy_id,
        )
        assert again == hold_id
        session.rollback()


def test_consumed_is_terminal_and_bounce_does_not_release(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """A consumed claim cannot be released and a post-acceptance bounce keeps the hold."""
    tenant = make_tenant()
    world = make_world(tenant)
    claim_id, hold_id = _setup_hold(owner_engine, cipher, world)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        repo.add_delivery_event(
            message_id=world.message_id,
            status="failed",
            definitive=True,
            idempotency_key=f"bounce-{uuid.uuid4().hex}",
        )
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        with pytest.raises(ValueError):
            repo.release_one_shot(claim_id)
        session.rollback()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE ledger_one_shot SET state = 'released', released_at = now(), "
                        "release_reason = 'x' WHERE id = :id"
                    ),
                    {"id": claim_id},
                )
        session.rollback()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.get(LedgerOneShot, claim_id).state == "consumed"
        assert repo.get(LedgerSendHold, hold_id).state == "held"
        assert repo.has_active_hold(world.email) is True
        assert repo.count(DeliveryEvent) == 1


def test_concurrent_claims_for_same_key_yield_one_row(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Two concurrent claims for one recipient key produce exactly one live claim."""
    tenant = make_tenant()
    world = make_world(tenant)
    barrier = threading.Barrier(2)
    results: list[uuid.UUID | None] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            with Session(owner_engine) as session:
                repo = tenant_repository(session, tenant, cipher=cipher)
                barrier.wait(timeout=10)
                claim = repo.claim_one_shot(
                    message_id=world.message_id,
                    email="race@acme.example",
                    channel="email",
                    policy_id=world.policy_id,
                )
                session.commit()
                results.append(claim)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors, errors
    assert len(results) == 2
    assert sum(1 for result in results if result is not None) == 1
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.count(LedgerOneShot) == 1


def test_concurrent_alias_class_claims_yield_one_row(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Two mapped domains in one alias class resolve to one canonical key and one claim."""
    tenant = make_tenant()
    world = make_world(tenant, email="x@a.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        y = repo.add_contact(email="y@b.example", company="Acme")
        message_y = repo.add_message(
            campaign_id=world.campaign_id,
            contact_id=y.id,
            policy_id=world.policy_id,
            message_kind="consent_request",
        )
        repo.add_company_alias(domain="a.example", canonical_company_key="c:acme")
        repo.add_company_alias(domain="b.example", canonical_company_key="c:acme")
        session.commit()
        message_y_id = message_y.id
    barrier = threading.Barrier(2)
    results: list[uuid.UUID | None] = []
    errors: list[BaseException] = []

    def worker(email: str, message_id: uuid.UUID) -> None:
        try:
            with Session(owner_engine) as session:
                repo = tenant_repository(session, tenant, cipher=cipher)
                barrier.wait(timeout=10)
                claim = repo.claim_one_shot(
                    message_id=message_id,
                    email=email,
                    channel="email",
                    policy_id=world.policy_id,
                )
                session.commit()
                results.append(claim)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=("x@a.example", world.message_id)),
        threading.Thread(target=worker, args=("y@b.example", message_y_id)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors, errors
    assert sum(1 for result in results if result is not None) == 1
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        rows = repo.all(LedgerOneShot)
        assert len(rows) == 1
        assert rows[0].recipient_key == "c:acme"
        assert rows[0].email_hash in {
            cipher.email_hash("x@a.example"),
            cipher.email_hash("y@b.example"),
        }


def test_alias_edit_is_serialised_against_claims(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """An alias edit waits for the tenant-scoped advisory lock held by a claim."""
    tenant = make_tenant()
    world = make_world(tenant, email="req@raw.example")
    claim_started = threading.Event()
    events: list[str] = []
    errors: list[BaseException] = []
    alias_duration: list[float] = []

    def claim_worker() -> None:
        try:
            with Session(owner_engine) as session:
                repo = tenant_repository(session, tenant, cipher=cipher)
                claim = repo.claim_one_shot(
                    message_id=world.message_id,
                    email="req@raw.example",
                    channel="email",
                    policy_id=world.policy_id,
                )
                assert claim is not None
                events.append("claimed")
                claim_started.set()
                time.sleep(0.4)
                session.commit()
                events.append("claim_committed")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
            claim_started.set()

    def alias_worker() -> None:
        try:
            claim_started.wait(timeout=10)
            with Session(owner_engine) as session:
                repo = tenant_repository(session, tenant, cipher=cipher)
                started = time.monotonic()
                repo.add_company_alias(domain="raw.example", canonical_company_key="c:acme")
                session.commit()
                alias_duration.append(time.monotonic() - started)
                events.append("alias_added")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=claim_worker), threading.Thread(target=alias_worker)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors, errors
    assert events.index("claimed") < events.index("alias_added")
    assert alias_duration and alias_duration[0] >= 0.25
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        rows = repo.all(LedgerOneShot)
        assert len(rows) == 1
        assert rows[0].recipient_key == "d:raw.example"


def test_send_hold_uniqueness_and_guard(owner_engine, cipher, make_tenant, make_world) -> None:
    """Only held -> lifted with evidence is allowed; an active email hold is unique."""
    tenant = make_tenant()
    world = make_world(tenant)
    claim_id, hold_id = _setup_hold(owner_engine, cipher, world)
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ledger_send_hold (tenant_id, email_hash, recipient_key, "
                        "channel, message_id, one_shot_id, state) VALUES (:t, :h, "
                        "'d:acme.example', 'email', :m, :o, 'held')"
                    ),
                    {
                        "t": tenant,
                        "h": world.email_hash,
                        "m": world.message_id,
                        "o": claim_id,
                    },
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE ledger_send_hold SET state = 'lifted', lifted_at = now(), "
                        "lift_reply_event_id = NULL, lift_evidence_ref = NULL WHERE id = :id"
                    ),
                    {"id": hold_id},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE ledger_send_hold SET state = 'held' WHERE id = :id"),
                    {"id": hold_id},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("DELETE FROM ledger_send_hold WHERE id = :id"), {"id": hold_id}
                )
        session.rollback()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.has_active_hold(world.email) is True
        assert repo.get(LedgerSendHold, hold_id).state == "held"


def test_suppression_rules_and_append_only(owner_engine, cipher, make_tenant) -> None:
    """Opt-out/negative write email + company rows; bounce only email; rows are immutable."""
    tenant = make_tenant()
    corporate_hash = cipher.email_hash("a@acme.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert len(repo.record_suppression(email="a@acme.example", reason="opt_out")) == 2
        rows = repo.all(LedgerNeverMail)
        assert {(row.recipient_scope, row.recipient_key) for row in rows} == {
            ("email", f"e:{corporate_hash}"),
            ("company", "d:acme.example"),
        }
        assert repo.record_suppression(email="a@acme.example", reason="opt_out") == []
        assert repo.count(LedgerNeverMail) == 2
        assert len(repo.record_suppression(email="b@acme.example", reason="hard_bounce")) == 1
        assert repo.count(LedgerNeverMail) == 3
        assert len(repo.record_suppression(email="free@gmail.com", reason="opt_out")) == 1
        assert repo.count(LedgerNeverMail) == 4
        assert len(repo.record_suppression(email="c@acme.example", reason="complaint")) == 1
        rows = repo.all(LedgerNeverMail)
        complaint = [row for row in rows if row.reason == "complaint"]
        assert len(complaint) == 1
        assert (complaint[0].recipient_scope, complaint[0].recipient_key) == (
            "company",
            "d:acme.example",
        )
        assert repo.has_permanent_suppression("sibling@acme.example") is True
        assert repo.has_permanent_suppression("free@gmail.com") is True
        assert repo.has_permanent_suppression("other@gmail.com") is False
        session.commit()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(text("UPDATE ledger_never_mail SET reason = 'legal_hold'"))
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(text("DELETE FROM ledger_never_mail"))
        session.rollback()


def test_consent_gate_exact_email_hold_and_coverage(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """b@acme is blocked for request, follow-up and CAN-SPAM; only a@acme's reply consents it."""
    tenant = make_tenant()
    world = make_world(tenant, email="a@acme.example", sticky_mark="popia")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        b = repo.add_contact(email="b@acme.example", company="Acme")
        repo.add_list_member(world.list_id, b.id)
        b_message = repo.add_message(
            campaign_id=world.campaign_id,
            contact_id=b.id,
            policy_id=world.policy_id,
            message_kind="consent_request",
        )
        session.commit()
        b_message_id = b_message.id
    claim_id, hold_id = _setup_hold(owner_engine, cipher, world)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        # (i) consent_request for b is blocked by the consumed company one-shot.
        assert (
            repo.claim_one_shot(
                message_id=b_message_id,
                email="b@acme.example",
                channel="email",
                policy_id=world.policy_id,
            )
            is None
        )
        # (ii) follow-up for b has no exact-email consent.
        assert repo.has_valid_consent("b@acme.example", channel="email", scope="goods") is False
        # (iii) CAN-SPAM send blocked by the company-scope POPIA sticky mark.
        assert repo.has_mark("b@acme.example", "popia") is True
        assert repo.has_active_hold("a@acme.example") is True
        assert repo.has_valid_consent("a@acme.example", channel="email", scope="goods") is False
        # Active hold beats even a consent row for the same address.
        manual_reply = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email="a@acme.example",
            evidence_ref="ev-manual",
        )
        repo.session.flush()
        repo.add_consent(
            email="a@acme.example",
            reply_event_id=manual_reply.id,
            evidence_ref="ev-manual",
            channel="email",
            scope="goods",
        )
        assert repo.has_valid_consent("a@acme.example", channel="email", scope="goods") is False
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        reply = repo.add_reply_event(
            message_id=world.message_id,
            body="yes please send more",
            intent="positive",
            from_email="a@acme.example",
            evidence_ref="ev-reply",
        )
        repo.session.flush()
        result = repo.lift_hold_for_reply(
            message_id=world.message_id,
            reply_email="a@acme.example",
            reply_event_id=reply.id,
            intent="positive",
            evidence_ref="ev-reply",
            consent_scope="goods",
        )
        assert result.lifted_hold_id == hold_id
        assert result.consent_id is not None and not result.quarantined
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.has_active_hold("a@acme.example") is False
        assert repo.has_valid_consent("a@acme.example", channel="email", scope="goods") is True
        # Consent for a does not cover sibling b.
        assert repo.has_valid_consent("b@acme.example", channel="email", scope="goods") is False
        # A later opt-out appends permanent suppression, which always wins over consent.
        repo.record_suppression(email="a@acme.example", reason="opt_out", evidence_ref="ev-optout")
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.has_valid_consent("a@acme.example", channel="email", scope="goods") is False
        assert repo.count(LedgerNeverMail) == 2
        assert repo.get(LedgerSendHold, hold_id).state == "lifted"


def test_positive_reply_variants_alias_quarantine_and_non_positive(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Alias reply lifts the original hold but consents the replying email; others lift nothing."""
    tenant = make_tenant()
    world = make_world(tenant, email="req@a.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        repo.add_company_alias(domain="a.example", canonical_company_key="c:acme")
        repo.add_company_alias(domain="b.example", canonical_company_key="c:acme")
        session.commit()
    claim_id, _ = _setup_hold(owner_engine, cipher, world)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        reply = repo.add_reply_event(
            message_id=world.message_id,
            body="yes, send more",
            intent="positive",
            from_email="rep@b.example",
            evidence_ref="ev-alias",
        )
        repo.session.flush()
        result = repo.lift_hold_for_reply(
            message_id=world.message_id,
            reply_email="rep@b.example",
            reply_event_id=reply.id,
            intent="positive",
            evidence_ref="ev-alias",
            consent_scope="goods",
        )
        session.commit()
        assert result.lifted_hold_id is not None
        assert result.reason == "positive_reply_alias"
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        consents = repo.all(LedgerConsent)
        assert len(consents) == 1
        assert consents[0].email_hash == cipher.email_hash("rep@b.example")
        assert consents[0].recipient_key == "c:acme"
        assert repo.has_valid_consent("rep@b.example", channel="email", scope="goods") is True
        assert repo.has_valid_consent("req@a.example", channel="email", scope="goods") is False
        assert repo.has_active_hold("req@a.example") is False
        assert repo.get(LedgerOneShot, claim_id).state == "consumed"

    # A non-aliased sibling address at the same company lifts nothing and is quarantined.
    sibling_tenant = make_tenant()
    sibling_world = make_world(sibling_tenant, email="req@corp.example")
    _setup_hold(owner_engine, cipher, sibling_world)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, sibling_tenant, cipher=cipher)
        reply = repo.add_reply_event(
            message_id=sibling_world.message_id,
            body="yes",
            intent="positive",
            from_email="other@corp.example",
            evidence_ref="ev-other",
        )
        repo.session.flush()
        result = repo.lift_hold_for_reply(
            message_id=sibling_world.message_id,
            reply_email="other@corp.example",
            reply_event_id=reply.id,
            intent="positive",
            evidence_ref="ev-other",
            consent_scope="goods",
        )
        session.commit()
        assert result.quarantined is True
        assert result.lifted_hold_id is None
        assert repo.has_active_hold("req@corp.example") is True
        assert repo.count(LedgerConsent) == 0

    # Negative, auto-reply and unknown intents never lift a hold.
    quiet_tenant = make_tenant()
    quiet_world = make_world(quiet_tenant, email="req@quiet.example")
    _setup_hold(owner_engine, cipher, quiet_world)
    for intent in ("auto_reply", "negative", "unknown"):
        with Session(owner_engine) as session:
            repo = tenant_repository(session, quiet_tenant, cipher=cipher)
            reply = repo.add_reply_event(
                message_id=quiet_world.message_id,
                body="out of office",
                intent=intent,
                from_email="req@quiet.example",
                evidence_ref=f"ev-{intent}",
            )
            repo.session.flush()
            result = repo.lift_hold_for_reply(
                message_id=quiet_world.message_id,
                reply_email="req@quiet.example",
                reply_event_id=reply.id,
                intent=intent,
                evidence_ref=f"ev-{intent}",
                consent_scope="goods",
            )
            session.commit()
            assert result.lifted_hold_id is None
            assert result.quarantined is False
            assert repo.has_active_hold("req@quiet.example") is True
            assert repo.count(LedgerConsent) == 0


def test_list_delete_keeps_marks_and_nulls_source(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Deleting a list removes memberships only; marks survive with source_list_id nulled."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        policy = repo.add_policy(
            name="popia", module_id="popia", strictness=50, sticky_mark="popia"
        )
        contact = repo.add_contact(email="a@acme.example", company="Acme")
        list_row = repo.add_list("marked")
        repo.add_list_member(list_row.id, contact.id)
        repo.attach_policy(list_row.id, policy.id)
        contact_id = contact.id
        list_id = list_row.id
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.count(LedgerMark) == 2
        assert repo.delete(List, list_id) == 1
        session.commit()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        marks = repo.all(LedgerMark)
        assert len(marks) == 2
        assert all(mark.source_list_id is None for mark in marks)
        assert all(mark.mark == "popia" for mark in marks)
        assert repo.count(ListMembership) == 0
        assert repo.get(Contact, contact_id) is not None
        bind_tenant(session, tenant)
        for sql in (
            "UPDATE ledger_marks SET mark = 'changed'",
            "DELETE FROM ledger_marks",
            "UPDATE ledger_marks SET source_list_id = NULL",
        ):
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.execute(text(sql))
        session.rollback()


def test_consent_is_append_only_and_one_per_reply_event(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """A reply event yields at most one consent row and consent rows are immutable."""
    tenant = make_tenant()
    world = make_world(tenant, email="consent@acme.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        reply = repo.add_reply_event(
            message_id=world.message_id,
            body="yes please",
            intent="positive",
            from_email="consent@acme.example",
            evidence_ref="ev-1",
        )
        repo.session.flush()
        first = repo.add_consent(
            email="consent@acme.example",
            reply_event_id=reply.id,
            evidence_ref="ev-1",
            channel="email",
            scope="goods",
        )
        second = repo.add_consent(
            email="consent@acme.example",
            reply_event_id=reply.id,
            evidence_ref="ev-1",
            channel="email",
            scope="goods",
        )
        assert first == second
        assert repo.count(LedgerConsent) == 1
        session.commit()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        for sql in ("UPDATE ledger_consent SET scope = 'other'", "DELETE FROM ledger_consent"):
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.execute(text(sql))
        session.rollback()


def test_delivery_and_reply_events_append_only_and_provider_unique(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Delivery/reply events are immutable; provider reply ids are unique per tenant."""
    tenant = make_tenant()
    world = make_world(tenant)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        repo.add_delivery_event(
            message_id=world.message_id, status="sent", idempotency_key="delivery-1"
        )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                repo.add_delivery_event(
                    message_id=world.message_id, status="sent", idempotency_key="delivery-1"
                )
        repo.add_reply_event(message_id=None, body="unknown one")
        repo.add_reply_event(message_id=None, body="unknown two")
        repo.add_reply_event(message_id=None, body="one", provider_message_id="provider-1")
        repo.add_compliance_event(
            event_type="one_shot.claimed",
            decision="allowed",
            message_id=world.message_id,
        )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                repo.add_reply_event(message_id=None, body="two", provider_message_id="provider-1")
        session.commit()
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        for sql in (
            "UPDATE reply_events SET intent = 'negative'",
            "DELETE FROM reply_events",
            "UPDATE delivery_events SET status = 'failed'",
            "DELETE FROM delivery_events",
            "UPDATE compliance_events SET event_type = 'x'",
            "DELETE FROM compliance_events",
        ):
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.execute(text(sql))
        session.rollback()
        repo = tenant_repository(session, tenant, cipher=cipher)
        assert repo.count(ReplyEvent) == 3
        assert repo.count(DeliveryEvent) == 1


def test_release_requires_persisted_definitive_failed_delivery_event(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """No event, a non-definitive failure or a sent event cannot release a claim."""
    tenant = make_tenant()
    world = make_world(tenant)
    claim_id = _claim(owner_engine, cipher, world)
    assert claim_id is not None
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        with pytest.raises(ValueError):
            repo.release_one_shot(claim_id)
        repo.add_delivery_event(
            message_id=world.message_id,
            status="failed",
            definitive=False,
            idempotency_key="non-definitive",
        )
        with pytest.raises(ValueError):
            repo.release_one_shot(claim_id)
        repo.add_delivery_event(
            message_id=world.message_id,
            status="sent",
            definitive=True,
            idempotency_key="sent-true",
        )
        with pytest.raises(ValueError):
            repo.release_one_shot(claim_id)
        assert repo.get(LedgerOneShot, claim_id).state == "claimed"
        definitive = repo.add_delivery_event(
            message_id=world.message_id,
            status="failed",
            definitive=True,
            idempotency_key="definitive-failure",
        )
        repo.session.flush()
        repo.release_one_shot(claim_id)
        row = repo.get(LedgerOneShot, claim_id)
        assert row.state == "released"
        assert row.release_reason == f"definitive_failure:{definitive.id}"
        released_events = [
            event for event in repo.all(ComplianceEvent) if event.event_type == "one_shot.released"
        ]
        assert len(released_events) == 1
        assert released_events[0].effects_json["delivery_event_id"] == str(definitive.id)
        session.commit()


def test_consent_requires_persisted_positive_reply_with_evidence(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Negative, missing, mismatched-email or evidence-less replies cannot create consent."""
    tenant = make_tenant()
    world = make_world(tenant)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        negative = repo.add_reply_event(
            message_id=world.message_id,
            body="no",
            intent="negative",
            from_email=world.email,
            evidence_ref="ev-neg",
        )
        no_evidence = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email=world.email,
            evidence_ref=None,
        )
        positive = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email=world.email,
            evidence_ref="ev-pos",
        )
        repo.session.flush()
        with pytest.raises(ValueError):
            repo.add_consent(
                email=world.email,
                reply_event_id=negative.id,
                evidence_ref="ev-neg",
                channel="email",
                scope="goods",
            )
        with pytest.raises(ValueError):
            repo.add_consent(
                email=world.email,
                reply_event_id=no_evidence.id,
                evidence_ref="ev",
                channel="email",
                scope="goods",
            )
        with pytest.raises(ValueError):
            repo.add_consent(
                email=world.email,
                reply_event_id=uuid.uuid4(),
                evidence_ref="ev",
                channel="email",
                scope="goods",
            )
        with pytest.raises(ValueError):
            repo.add_consent(
                email="other@acme.example",
                reply_event_id=positive.id,
                evidence_ref="ev-pos",
                channel="email",
                scope="goods",
            )
        with pytest.raises(ValueError):
            repo.add_consent(
                email=world.email,
                reply_event_id=positive.id,
                evidence_ref="ev-wrong",
                channel="email",
                scope="goods",
            )
        consent_id = repo.add_consent(
            email=world.email,
            reply_event_id=positive.id,
            evidence_ref="ev-pos",
            channel="email",
            scope="goods",
        )
        assert consent_id
        assert repo.count(LedgerConsent) == 1
        session.commit()


def test_lift_hold_requires_persisted_positive_reply_for_message(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Wrong event, negative intent, missing evidence or wrong sender cannot lift."""
    tenant = make_tenant()
    world = make_world(tenant)
    _setup_hold(owner_engine, cipher, world)
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        wrong_message = repo.add_reply_event(
            message_id=None,
            body="yes",
            intent="positive",
            from_email=world.email,
            evidence_ref="ev-x",
        )
        negative = repo.add_reply_event(
            message_id=world.message_id,
            body="no",
            intent="negative",
            from_email=world.email,
            evidence_ref="ev-neg",
        )
        no_evidence = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email=world.email,
            evidence_ref=None,
        )
        other_from = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email="someone@else.example",
            evidence_ref="ev-other",
        )
        good = repo.add_reply_event(
            message_id=world.message_id,
            body="yes",
            intent="positive",
            from_email=world.email,
            evidence_ref="ev-good",
        )
        repo.session.flush()
        with pytest.raises(ValueError):
            repo.lift_hold_for_reply(
                message_id=world.message_id,
                reply_email=world.email,
                reply_event_id=uuid.uuid4(),
                intent="positive",
                evidence_ref="ev",
                consent_scope="goods",
            )
        for reply_event, reply_email, expected in (
            (wrong_message, world.email, "message_mismatch"),
            (negative, world.email, "intent_negative"),
            (other_from, world.email, "from_email_mismatch"),
        ):
            result = repo.lift_hold_for_reply(
                message_id=world.message_id,
                reply_email=reply_email,
                reply_event_id=reply_event.id,
                intent=reply_event.intent,
                evidence_ref=reply_event.evidence_ref,
                consent_scope="goods",
            )
            assert result.lifted_hold_id is None
            assert result.reason == expected
        with pytest.raises(ValueError):
            repo.lift_hold_for_reply(
                message_id=world.message_id,
                reply_email=world.email,
                reply_event_id=no_evidence.id,
                intent="positive",
                evidence_ref="ev",
                consent_scope="goods",
            )
        with pytest.raises(ValueError):
            repo.lift_hold_for_reply(
                message_id=world.message_id,
                reply_email=world.email,
                reply_event_id=good.id,
                intent="positive",
                evidence_ref="ev-wrong",
                consent_scope="goods",
            )
        assert repo.has_active_hold(world.email) is True
        assert repo.count(LedgerConsent) == 0
        result = repo.lift_hold_for_reply(
            message_id=world.message_id,
            reply_email=world.email,
            reply_event_id=good.id,
            intent="positive",
            evidence_ref="ev-good",
            consent_scope="goods",
        )
        assert result.lifted_hold_id is not None
        assert result.consent_id is not None
        consent = repo.all(LedgerConsent)[0]
        assert consent.evidence_ref == "ev-good"
        assert repo.has_active_hold(world.email) is False
        session.commit()


def test_record_suppression_accepts_explicit_scope(owner_engine, cipher, make_tenant) -> None:
    """Explicit email/company scope limits writes; free-mail skips the company row."""
    tenant = make_tenant()
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        email_rows = repo.record_suppression(
            email="corp@acme.example", reason="manual_suppression", recipient_scope="email"
        )
        assert len(email_rows) == 1
        rows = repo.all(LedgerNeverMail)
        assert {(row.recipient_scope, row.recipient_key) for row in rows} == {
            ("email", f"e:{cipher.email_hash('corp@acme.example')}")
        }
        company_rows = repo.record_suppression(
            email="other@acme.example", reason="legal_hold", recipient_scope="company"
        )
        assert len(company_rows) == 1
        rows = repo.all(LedgerNeverMail)
        assert any(
            row.recipient_scope == "company" and row.recipient_key == "d:acme.example"
            for row in rows
        )
        assert (
            repo.record_suppression(
                email="free@gmail.com",
                reason="manual_suppression",
                recipient_scope="company",
            )
            == []
        )
        assert repo.count(LedgerNeverMail) == 2
        session.rollback()


def test_ledger_transitions_and_alias_changes_append_compliance_history(
    owner_engine, cipher, make_tenant, make_world
) -> None:
    """Repeated transitions append events while the ledger row stays unique."""
    tenant = make_tenant()
    world = make_world(tenant, email="a@acme.example")
    with Session(owner_engine) as session:
        repo = tenant_repository(session, tenant, cipher=cipher)
        repo.record_suppression(email="opt@acme.example", reason="opt_out")
        repo.record_suppression(email="opt@acme.example", reason="opt_out")
        assert repo.count(LedgerNeverMail) == 2
        suppression_events = [
            event for event in repo.all(ComplianceEvent) if event.event_type == "suppression.added"
        ]
        assert len(suppression_events) == 4
        repo.add_mark(recipient_key="d:repeat.example", recipient_scope="company", mark="popia")
        repo.add_mark(recipient_key="d:repeat.example", recipient_scope="company", mark="popia")
        repeat_events = [
            event
            for event in repo.all(ComplianceEvent)
            if event.event_type == "mark.added"
            and event.effects_json.get("recipient_key") == "d:repeat.example"
        ]
        assert len(repeat_events) == 2
        assert repeat_events[0].effects_json["created"] is True
        assert repeat_events[1].effects_json["created"] is False
        claim_id = repo.claim_one_shot(
            message_id=world.message_id,
            email="a@acme.example",
            channel="email",
            policy_id=world.policy_id,
        )
        assert claim_id is not None
        assert (
            repo.claim_one_shot(
                message_id=world.message_id,
                email="b@acme.example",
                channel="email",
                policy_id=world.policy_id,
            )
            is None
        )
        hold_id = repo.consume_one_shot(
            claim_id,
            outcome="provider_accepted",
            hold={
                "email": "a@acme.example",
                "message_id": world.message_id,
                "channel": "email",
                "policy_id": world.policy_id,
            },
        )
        assert hold_id is not None
        alias = repo.add_company_alias(domain="hist.example", canonical_company_key="c:hist")
        assert repo.deactivate_alias(alias.id) == 1
        event_types = [event.event_type for event in repo.all(ComplianceEvent)]
        for expected in (
            "one_shot.claimed",
            "one_shot.claim_refused",
            "one_shot.consumed",
            "send_hold.created",
            "alias.created",
            "alias.deactivated",
        ):
            assert expected in event_types, expected
        actions = session.execute(
            text(
                "SELECT action FROM audit_log WHERE action IN "
                "('company_alias.create', 'company_alias.deactivate') "
                "AND tenant_id = :t"
            ),
            {"t": tenant},
        ).scalars().all()
        assert sorted(actions) == ["company_alias.create", "company_alias.deactivate"]
        session.commit()
