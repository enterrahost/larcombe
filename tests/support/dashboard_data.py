"""Deterministic dashboard fixtures shared by integration and browser tests.

Not a test module. Seeds one populated tenant through the tenant-scoped
repository so the dashboard route renders real counts, labels and states. The
DNS resolver is a fake object so no test depends on live DNS.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_core.db.models import (
    Campaign,
    CompliancePolicy,
    DeliveryEvent,
    Message,
    ReplyEvent,
    Tenant,
)
from larcombe_core.db.repository import tenant_repository


def make_dns_resolver(
    domain: str,
    *,
    spf: str | None = "v=spf1 ~all",
    dkim: str | None = "v=DKIM1; k=rsa; p=" + "A" * 40,
    dmarc: str | None = "v=DMARC1; p=reject",
    unresolved: bool = False,
):
    """Return a resolver double for ``larcombe_core.g6.dns_check.check_dns``.

    The default SPF policy is ``~all`` (a soft warning, score 70), so the
    dashboard renders a non-perfect setup-health state: SPF 70, DKIM 100,
    DMARC 100, overall 90 with status warning.
    """

    class Answer:
        def __init__(self, value: str) -> None:
            self.value = value
            self.ttl = 300

        def to_text(self) -> str:
            return self.value

    class Resolver:
        def resolve(self, name, rdtype, **kwargs):
            import dns.resolver

            if unresolved:
                raise dns.resolver.Timeout("resolver unreachable")
            if name == domain and rdtype == "TXT" and spf is not None:
                return [Answer(spf)]
            if (
                name == f"sel._domainkey.{domain}"
                and rdtype == "TXT"
                and dkim is not None
            ):
                return [Answer(dkim)]
            if name == f"_dmarc.{domain}" and rdtype == "TXT" and dmarc is not None:
                return [Answer(dmarc)]
            raise dns.resolver.NXDOMAIN()

    return Resolver()


def _add_message(repo, campaign, contact, policy, *, state: str, **values) -> Message:
    message = repo.add_message(
        campaign_id=campaign.id,
        contact_id=contact.id,
        policy_id=policy.id,
        message_kind="sequence",
        subject="Hi",
        body="Hello",
    )
    repo.update(Message, message.id, state=state, **values)
    repo.session.flush()
    return message


def _add_reply(repo, cipher, message, intent: str, received_at: datetime, *, index: int):
    reply_id = uuid.uuid4()
    key_id, key_version = cipher.key_metadata(repo.tenant_id)
    reply = ReplyEvent(
        id=reply_id,
        tenant_id=repo.tenant_id,
        message_id=None if message is None else message.id,
        from_email_hash=cipher.email_hash(f"reply-{index}@example.test"),
        intent=intent,
        body_enc=None,
        key_id=key_id,
        key_version=key_version,
        evidence_ref=f"dashboard-reply:{reply_id}",
        idempotency_key=f"dashboard-reply-{reply_id}",
        provider_message_id=f"<{reply_id}@example.test>",
        received_at=received_at,
    )
    return repo.add(reply)


def _add_failed_event(repo, message, error_code: str, *, reported_at: datetime):
    event = DeliveryEvent(
        id=uuid.uuid4(),
        tenant_id=repo.tenant_id,
        message_id=message.id,
        status="failed",
        definitive=True,
        idempotency_key=f"dashboard-fail-{message.id}",
        raw_json={"error_code": error_code},
        reported_at=reported_at,
    )
    return repo.add(event)


def seed_populated_dashboard(
    engine: Engine,
    cipher,
    tenant_id: str | uuid.UUID,
    *,
    now: datetime,
    domain: str,
    configure_dns: bool = True,
) -> dict[str, Any]:
    """Seed one tenant with a populated dashboard; return ids/expected counts.

    Expected rendered values for this seed (asserted by integration/e2e):
    lists=2, list memberships=3, contacts=3, active contacts=1, do-not-mail
    contacts=2, active policies=2; suppression unique=4 (3 emails, 1 company,
    4 rules), opt-outs=1; campaigns active=1/draft=1/paused=1/archived=1/total=4;
    messages one each of draft/approved/dispatched/sent/replied/possibly_sent/
    held/pending_review plus failed=2, sent_30d=2, failed_30d=2, delivery rate
    50%; replies total=7 (positive=3, positive_30d=2, negative=1, opt_out=1,
    auto_reply=1, unknown=1, quarantined=1); delivery failures total=2
    (recipient_rejected=1, temporary=1); pacing 50/hour, daily cap 1500,
    Africa/Johannesburg; DNS scores SPF 70 / DKIM 100 / DMARC 100 / overall 90
    (warn) with a fake resolver supplied by the caller.
    """
    with Session(engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        tenant = session.get(Tenant, uuid.UUID(str(tenant_id)))
        assert tenant is not None
        tenant.sending_domains = [domain]

        policy1 = repo.add_policy(
            name="CAN-SPAM",
            module_id="can-spam",
            module_version="0.1.0",
            strictness=10,
            sticky_mark=None,
            config={"postal_address": "1 Test Road", "opt_out_line": "Reply STOP"},
        )
        policy2 = repo.add_policy(
            name="POPIA",
            module_id="popia",
            module_version="0.1.0",
            strictness=50,
            sticky_mark="popia",
            config={
                "legal_name": "Acme (Pty) Ltd",
                "postal_address": "1 Test Road",
                "opt_out_line": "Reply STOP",
            },
        )
        policy_disabled = repo.add_policy(
            name="Disabled policy",
            module_id="can-spam",
            module_version="0.1.0",
            strictness=10,
            sticky_mark=None,
            config={"postal_address": "1 Test Road", "opt_out_line": "Reply STOP"},
        )
        repo.update(
            CompliancePolicy,
            policy_disabled.id,
            disabled_at=now - timedelta(days=1),
        )

        list1 = repo.add_list("Prospects", policy_id=policy1.id)
        list2 = repo.add_list("Newsletter", policy_id=policy2.id)
        alice = repo.add_contact(
            email="alice@acme.example", first_name="Alice", company="Acme Co"
        )
        bob = repo.add_contact(
            email="bob@beta.example", first_name="Bob", company="Beta Co"
        )
        carol = repo.add_contact(
            email="carol@gmail.com", first_name="Carol", company="Gmail"
        )
        repo.add_list_member(list1.id, alice.id)
        repo.add_list_member(list2.id, bob.id)
        repo.add_list_member(list2.id, carol.id)

        # alice: opt_out writes email + corporate company rows; carol (free-mail)
        # negative_reply writes one email row; one manual email row is unrelated.
        repo.record_suppression(email="alice@acme.example", reason="opt_out")
        repo.record_suppression(email="carol@gmail.com", reason="negative_reply")
        repo.add_never_mail(
            recipient_scope="email",
            recipient_key=f"e:{cipher.email_hash('manual@x.test')}",
            reason="manual_suppression",
        )

        campaign1 = repo.add_campaign(
            list_id=list1.id,
            policy_id=policy1.id,
            name="Main campaign",
            message_kind="sequence",
            template_json={"subject": "Hi", "body": "Hello"},
        )
        campaign_ids = {"main": str(campaign1.id)}
        for status in ("active", "paused", "archived"):
            campaign = repo.add_campaign(
                list_id=list1.id,
                policy_id=policy1.id,
                name=f"Campaign {status}",
                message_kind="sequence",
                template_json={"subject": "Hi", "body": "Hello"},
            )
            repo.update(Campaign, campaign.id, status=status)
            campaign_ids[status] = str(campaign.id)

        message_ids: dict[str, Any] = {}
        draft = _add_message(repo, campaign1, alice, policy1, state="draft")
        message_ids["draft"] = str(draft.id)
        _add_message(repo, campaign1, alice, policy1, state="approved")
        _add_message(repo, campaign1, alice, policy1, state="dispatched")
        sent = _add_message(
            repo,
            campaign1,
            alice,
            policy1,
            state="sent",
            sent_at=now - timedelta(days=1),
        )
        message_ids["sent"] = str(sent.id)
        replied = _add_message(
            repo,
            campaign1,
            alice,
            policy1,
            state="replied",
            sent_at=now - timedelta(days=2),
        )
        message_ids["replied"] = str(replied.id)
        _add_message(repo, campaign1, alice, policy1, state="possibly_sent")
        _add_message(repo, campaign1, alice, policy1, state="held")
        _add_message(repo, campaign1, alice, policy1, state="pending_review")
        failed1 = _add_message(
            repo,
            campaign1,
            alice,
            policy1,
            state="failed",
            updated_at=now - timedelta(hours=1),
        )
        failed2 = _add_message(
            repo,
            campaign1,
            alice,
            policy1,
            state="failed",
            updated_at=now - timedelta(hours=2),
        )
        message_ids["failed"] = [str(failed1.id), str(failed2.id)]
        _add_failed_event(
            repo,
            failed1,
            "smtp_recipient_rejected",
            reported_at=now - timedelta(hours=1),
        )
        _add_failed_event(
            repo, failed2, "smtp_4xx", reported_at=now - timedelta(hours=2)
        )

        reply_ids = [
            str(_add_reply(repo, cipher, sent, "positive", now - timedelta(days=1), index=1).id),
            str(
                _add_reply(
                    repo, cipher, replied, "positive", now - timedelta(days=40), index=2
                ).id
            ),
            str(
                _add_reply(
                    repo, cipher, None, "positive", now - timedelta(days=1), index=3
                ).id
            ),
            str(
                _add_reply(
                    repo, cipher, replied, "negative", now - timedelta(days=1), index=4
                ).id
            ),
            str(
                _add_reply(
                    repo, cipher, replied, "opt_out", now - timedelta(days=1), index=5
                ).id
            ),
            str(
                _add_reply(
                    repo, cipher, replied, "auto_reply", now - timedelta(days=40), index=6
                ).id
            ),
            str(
                _add_reply(
                    repo, cipher, replied, "unknown", now - timedelta(days=1), index=7
                ).id
            ),
        ]

        repo.put_setting(
            "pacing",
            {
                "per_hour": 50,
                "daily_cap": 1500,
                "timezone": "Africa/Johannesburg",
            },
        )
        if configure_dns:
            repo.put_setting(
                "dns", {"domain": domain, "selector": "sel", "mode": "warn"}
            )
        session.commit()

        return {
            "tenant_id": str(tenant_id),
            "list_ids": [str(list1.id), str(list2.id)],
            "contact_ids": [str(alice.id), str(bob.id), str(carol.id)],
            "policy_ids": {
                "can_spam": str(policy1.id),
                "popia": str(policy2.id),
                "disabled": str(policy_disabled.id),
            },
            "campaign_ids": campaign_ids,
            "message_ids": message_ids,
            "reply_ids": reply_ids,
        }


def seed_follow_up_draft(
    engine: Engine,
    cipher,
    tenant_id: str | uuid.UUID,
    *,
    now: datetime,
    list_id: str,
    policy_id: str,
    contact_id: str,
    source_campaign_id: str,
    source_reply_id: str,
    domain: str,
) -> str:
    """Insert one draft follow-up campaign/message for the edit-page tour."""
    template = {
        "subject": "Following up",
        "body": (
            "Hi {{first_name}},\n\nThank you for your reply. "
            "Would you like more information?\n\n{{unsubscribe_url}}"
        ),
    }
    with Session(engine) as session:
        repo = tenant_repository(session, tenant_id, cipher=cipher)
        key_id, key_version = cipher.key_metadata(repo.tenant_id)
        campaign = Campaign(
            tenant_id=repo.tenant_id,
            list_id=uuid.UUID(list_id),
            policy_id=uuid.UUID(policy_id),
            name="Follow-up: Main campaign",
            template_json=template,
            message_kind="follow_up",
            origin="follow_up",
            source_campaign_id=uuid.UUID(source_campaign_id),
            source_reply_event_id=uuid.UUID(source_reply_id),
            follow_up_template_source="tenant",
            status="active",
        )
        repo.add(campaign)
        message_id = uuid.uuid4()
        message = Message(
            id=message_id,
            tenant_id=repo.tenant_id,
            campaign_id=campaign.id,
            contact_id=uuid.UUID(contact_id),
            policy_id=uuid.UUID(policy_id),
            message_kind="follow_up",
            origin="follow_up",
            follow_up_reply_event_id=uuid.UUID(source_reply_id),
            draft_template_json=template,
            unsubscribe_link_rendered=True,
            state="draft",
            subject_enc=None,
            body_enc=None,
            key_id=key_id,
            key_version=key_version,
            sending_domain=domain,
            scheduled_at=now,
            attempt_count=0,
            approved_by=None,
            approved_at=None,
            error=None,
        )
        repo.add(message)
        session.commit()
        return str(message_id)
