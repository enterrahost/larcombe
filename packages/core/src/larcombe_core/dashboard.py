"""Tenant dashboard aggregation and setup-health DNS scoring.

Contract notes
--------------
* All data is read through the tenant-scoped repository/session.
* ``sent_30d`` counts current ``sent``/``replied`` messages whose ``sent_at`` is
  at or after ``now - 30 days``. ``failed_30d`` counts current ``failed``
  messages whose ``updated_at`` is at or after the same cutoff. The 30-day
  delivery rate is ``sent_30d / (sent_30d + failed_30d)`` (``None`` when the
  denominator is zero).
* ``suppression.unique_recipients`` counts distinct recipient keys across
  ``ledger_never_mail``. ``email_addresses`` and ``companies`` count distinct
  keys among email-scoped and company-scoped rows respectively. ``rules``
  counts rows, ``opt_outs`` counts distinct email-scoped keys with reason
  ``opt_out``, and ``by_reason`` always includes all seven ledger reasons.
* A contact is permanently suppressed when a ``ledger_never_mail`` row matches
  its exact email key ``e:<email_hash>`` or a company-scoped key in the alias
  class of its current ``company_key``. The alias class is the closure of the
  contact's company key (plus its registrable ``d:`` domain for corporate
  keys) over every tenant ``company_aliases`` mapping, active or deactivated:
  a mapping connects its ``d:<domain>`` key with its canonical ``c:``/``d:``
  key. ``contacts_active`` is the number of contacts not permanently
  suppressed; ``contacts_suppressed`` is the remainder. Liftable POPIA send
  holds in ``ledger_send_hold`` are intentionally not permanent suppressions.
* Delivery failure categories use only the latest recorded ``delivery_events``
  row per currently ``failed`` message (ordering: ``reported_at``, then
  ``created_at``, then ``id``) and its ``raw_json.error_code``. The mapping is
  ``recipient_rejected`` = ``smtp_recipient_rejected``; ``sender_rejected`` =
  ``smtp_sender_rejected``; ``data_rejected`` = ``smtp_data_rejected`` /
  ``smtp_5xx``; ``temporary`` = ``smtp_4xx``; ``connection_auth`` =
  ``smtp_connect_failed`` / ``smtp_auth_failed`` / ``smtp_starttls_failed`` /
  ``smtp_tls_failed`` / ``smtp_ehlo_failed``; everything else (including a
  missing event or empty/unknown error code) is ``other``. Messages without a
  latest event are ``other``. ``total`` is the number of currently failed
  messages, so the categories sum to it.
* This release has **no separate asynchronous DSN or hard-bounce webhook**.
  The dashboard reflects the delivery reports recorded through the worker API
  plus the permanent suppression ledger; it does not fabricate bounce metrics.
  A ``hard_bounce`` row can only be present if it was recorded by an operator
  or import path through the normal suppression ledger.
* DNS scores are setup-health heuristics, **not inbox placement or
  deliverability guarantees**. SPF: 100 with a found record and no warnings;
  0 for missing/malformed/multiple/error; 25 for a permissive ``+all``/bare
  ``all`` warning; 70 for ``~all``/``?all``/``no_all``/lookup-limit or other
  non-fatal warnings. DKIM: 100 with a found record and no warnings; otherwise
  0. DMARC: 100 when found with reject/quarantine and pct=100; 65 for
  ``p=none``; minus 20 when pct is partial; 0 for missing/malformed/multiple/
  error. If ``dns_unresolved`` is among the result errors, all three components
  are failed. Component status is ``ok`` at 100, ``fail`` at 0, else ``warn``.
  Overall is the rounded arithmetic mean; status is ``ok`` when all three are
  100, ``fail`` when any is 0, else ``warn``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from larcombe_core.db.models import (
    Campaign,
    CompanyAlias,
    CompliancePolicy,
    Contact,
    DeliveryEvent,
    LedgerNeverMail,
    List,
    ListMembership,
    Message,
    ReplyEvent,
)
from larcombe_core.g5.pacing import get_pacing
from larcombe_core.g6.dns_check import check_dns
from larcombe_core.g6.dns_settings import get_dns_settings
from larcombe_core.recipients import (
    email_domain,
    is_corporate_domain,
    is_free_mail,
    registrable_domain,
)

SUPPRESSION_REASONS = (
    "opt_out",
    "negative_reply",
    "hard_bounce",
    "complaint",
    "manual_suppression",
    "legal_hold",
    "imported_suppression",
)
FAILURE_CATEGORIES = (
    "recipient_rejected",
    "sender_rejected",
    "data_rejected",
    "temporary",
    "connection_auth",
    "other",
)
_FAILURE_MAP = {
    "smtp_recipient_rejected": "recipient_rejected",
    "smtp_sender_rejected": "sender_rejected",
    "smtp_data_rejected": "data_rejected",
    "smtp_5xx": "data_rejected",
    "smtp_4xx": "temporary",
    "smtp_connect_failed": "connection_auth",
    "smtp_auth_failed": "connection_auth",
    "smtp_starttls_failed": "connection_auth",
    "smtp_tls_failed": "connection_auth",
    "smtp_ehlo_failed": "connection_auth",
}
_SPF_FATAL = {"spf_missing", "spf_malformed", "spf_multiple"}
_SPF_SOFT = {"spf_soft", "spf_no_all", "spf_lookup_limit"}
_DKIM_FATAL = {"dkim_missing", "dkim_malformed", "dkim_multiple", "dkim_revoked"}
_DMARC_FATAL = {"dmarc_missing", "dmarc_malformed", "dmarc_multiple"}


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _component_score(score: int, status: str) -> dict[str, Any]:
    return {"score": int(score), "status": status}


def _score_component(score: int) -> dict[str, Any]:
    status = "ok" if score == 100 else "fail" if score == 0 else "warn"
    return _component_score(score, status)


def _spf_score(record: Any) -> int:
    if not isinstance(record, dict):
        return 0
    warnings = set(record.get("warnings") or [])
    if (
        record.get("status") in ("error", "not_found")
        or warnings & _SPF_FATAL
    ):
        return 0
    if record.get("status") != "found":
        return 0
    if "spf_permissive" in warnings:
        return 25
    if warnings & _SPF_SOFT or warnings:
        return 70
    return 100


def _dkim_score(record: Any) -> int:
    if not isinstance(record, dict):
        return 0
    warnings = set(record.get("warnings") or [])
    if (
        record.get("status") != "found"
        or warnings & _DKIM_FATAL
        or warnings
    ):
        return 0
    return 100


def _dmarc_score(record: Any) -> int:
    if not isinstance(record, dict):
        return 0
    warnings = set(record.get("warnings") or [])
    if record.get("status") in ("error", "not_found") or warnings & _DMARC_FATAL:
        return 0
    if record.get("status") != "found":
        return 0
    score = 100
    if "dmarc_policy_none" in warnings:
        score = 65
    if "dmarc_pct_partial" in warnings:
        score -= 20
    return max(0, min(100, score))


def dns_health_scores(result: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Return deterministic setup-health scores for a ``check_dns`` result.

    Scores are heuristics for setup completeness, not inbox-placement or
    deliverability guarantees. ``dns_unresolved`` fails every component
    conservatively because the result may be incomplete.
    """
    result = result if isinstance(result, dict) else {}
    errors = result.get("errors") or []
    if "dns_unresolved" in errors:
        failed = _score_component(0)
        return {
            "spf": dict(failed),
            "dkim": dict(failed),
            "dmarc": dict(failed),
            "overall": dict(failed),
        }
    spf = _score_component(_spf_score(result.get("spf")))
    dkim = _score_component(_dkim_score(result.get("dkim")))
    dmarc = _score_component(_dmarc_score(result.get("dmarc")))
    values = (spf["score"], dkim["score"], dmarc["score"])
    overall_score = int(round(sum(values) / len(values)))
    if all(value == 100 for value in values):
        overall_status = "ok"
    elif any(value == 0 for value in values):
        overall_status = "fail"
    else:
        overall_status = "warn"
    return {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "overall": _component_score(overall_score, overall_status),
    }


def _alias_company_keys(company_key: str, aliases: list[CompanyAlias]) -> set[str]:
    """Return the alias-class company keys for a contact's current company key."""
    if not company_key or company_key.startswith("e:"):
        return {company_key} if company_key else set()
    keys = {company_key}
    if company_key.startswith("d:"):
        try:
            registrable = registrable_domain(company_key[2:])
        except ValueError:
            registrable = ""
        if registrable:
            keys.add(f"d:{registrable}")
    mappings = [(f"d:{alias.domain}", alias.canonical_company_key) for alias in aliases]
    changed = True
    while changed:
        changed = False
        for domain_key, canonical in mappings:
            if canonical in keys or domain_key in keys:
                for candidate in (domain_key, canonical):
                    if candidate and candidate not in keys:
                        keys.add(candidate)
                        changed = True
    return keys


def _contact_lookup_keys(repo, contact: Contact, aliases: list[CompanyAlias]) -> set[str]:
    """Return exact-email plus alias-class company keys for one contact."""
    email_key = f"e:{contact.email_hash}"
    keys = {email_key}
    try:
        address = repo.cipher.decrypt(
            contact.email_enc,
            tenant_id=repo.tenant_id,
            table="contacts",
            column="email_enc",
            row_id=contact.id,
        )
    except Exception:  # noqa: BLE001 - fall back to the stored company key
        return keys | _alias_company_keys(contact.company_key, aliases)
    domain = email_domain(address)
    if not domain or is_free_mail(domain) or not is_corporate_domain(domain):
        return keys
    try:
        registrable = registrable_domain(domain)
    except ValueError:
        return keys
    domains = {domain, registrable}
    canonical: set[str] = {
        alias.canonical_company_key for alias in aliases if alias.domain in domains
    }
    changed = True
    while changed:
        changed = False
        for alias in aliases:
            if alias.canonical_company_key in canonical and alias.domain not in domains:
                domains.add(alias.domain)
                changed = True
        for seen in list(domains):
            for alias in aliases:
                if alias.domain == seen and alias.canonical_company_key not in canonical:
                    canonical.add(alias.canonical_company_key)
                    changed = True
    keys |= canonical
    keys |= {f"d:{seen}" for seen in domains}
    return keys


def _contacts_suppression(
    repo, contacts: list[Contact], never_rows: list[LedgerNeverMail],
    aliases: list[CompanyAlias],
) -> tuple[int, int]:
    """Count contacts suppressed by an exact-email or alias-class company key."""
    blocked_email = {
        row.recipient_key for row in never_rows if row.recipient_scope == "email"
    }
    blocked_company = {
        row.recipient_key for row in never_rows if row.recipient_scope == "company"
    }
    suppressed = 0
    for contact in contacts:
        email_key = f"e:{contact.email_hash}"
        if email_key in blocked_email:
            suppressed += 1
            continue
        lookup = _contact_lookup_keys(repo, contact, aliases)
        if (lookup - {email_key}) & blocked_company:
            suppressed += 1
    total = len(contacts)
    return total - suppressed, suppressed


def _failure_categories(repo) -> tuple[int, dict[str, int]]:
    failed_ids = set(
        repo.session.scalars(
            select(Message.id).where(
                Message.tenant_id == repo.tenant_id,
                Message.state == "failed",
            )
        ).all()
    )
    categories = {name: 0 for name in FAILURE_CATEGORIES}
    if not failed_ids:
        return 0, categories
    events = repo.session.scalars(
        repo.select(DeliveryEvent).order_by(
            DeliveryEvent.reported_at.desc(),
            DeliveryEvent.created_at.desc(),
            DeliveryEvent.id.desc(),
        )
    ).all()
    latest: dict[uuid.UUID, DeliveryEvent] = {}
    for event in events:
        if event.message_id in failed_ids and event.message_id not in latest:
            latest[event.message_id] = event
    for message_id in failed_ids:
        event = latest.get(message_id)
        raw = event.raw_json if event is not None else None
        code = raw.get("error_code") if isinstance(raw, dict) else None
        category = _FAILURE_MAP.get(code, "other") if isinstance(code, str) else "other"
        categories[category] += 1
    return len(failed_ids), categories


def _dns_section(
    repo, tenant, *, now: datetime, dns_resolver: Any | None,
) -> dict[str, Any]:
    settings = get_dns_settings(repo, tenant)
    domain = str(settings.get("domain") or "")
    selector = str(settings.get("selector") or "")
    configured = bool(domain and selector)
    result: dict[str, Any] | None = None
    scores: dict[str, Any] | None = None
    error: str | None = None
    if configured:
        try:
            result = check_dns(
                domain, selector, resolver=dns_resolver, now=now
            )
            scores = dns_health_scores(result)
        except Exception as exc:  # noqa: BLE001 - dashboard must render on DNS failure
            result = None
            scores = None
            error = str(exc) or type(exc).__name__
    return {
        "configured": configured,
        "domain": domain,
        "selector": selector,
        "result": result,
        "scores": scores,
        "error": error,
    }


def build_dashboard(
    repo,
    tenant,
    *,
    now: datetime,
    settings,
    dns_resolver: Any | None = None,
) -> dict[str, Any]:
    """Build the tenant dashboard data contract.

    All counts are tenant-scoped through ``repo``. See the module docstring for
    the exact contact-suppression, delivery-failure, bounce-evidence and DNS
    scoring definitions; this release has no separate async DSN/hard-bounce
    webhook and the dashboard reflects only recorded delivery reports plus the
    suppression ledger.
    """
    now_utc = _utc(now)
    cutoff = now_utc - timedelta(days=30)

    contacts = repo.all(Contact)
    never_rows = repo.all(LedgerNeverMail)
    aliases = repo.all(CompanyAlias)
    contacts_active, contacts_suppressed = _contacts_suppression(
        repo, contacts, never_rows, aliases
    )
    policies = repo.count(
        CompliancePolicy, CompliancePolicy.disabled_at.is_(None)
    )
    audience = {
        "lists": repo.count(List),
        "list_memberships": repo.count(ListMembership),
        "contacts": len(contacts),
        "contacts_active": contacts_active,
        "contacts_suppressed": contacts_suppressed,
        "policies": policies,
    }

    by_reason = {reason: 0 for reason in SUPPRESSION_REASONS}
    for row in never_rows:
        if row.reason in by_reason:
            by_reason[row.reason] += 1
    suppression = {
        "unique_recipients": len({row.recipient_key for row in never_rows}),
        "email_addresses": len({
            row.recipient_key for row in never_rows if row.recipient_scope == "email"
        }),
        "companies": len({
            row.recipient_key for row in never_rows if row.recipient_scope == "company"
        }),
        "rules": len(never_rows),
        "opt_outs": len({
            row.recipient_key for row in never_rows
            if row.recipient_scope == "email" and row.reason == "opt_out"
        }),
        "by_reason": by_reason,
    }

    campaign_counts = {
        "active": repo.count(Campaign, Campaign.status == "active"),
        "draft": repo.count(Campaign, Campaign.status == "draft"),
        "paused": repo.count(Campaign, Campaign.status == "paused"),
        "archived": repo.count(Campaign, Campaign.status == "archived"),
    }
    campaign_counts["total"] = repo.count(Campaign)

    message_counts: dict[str, Any] = {
        state: repo.count(Message, Message.state == state)
        for state in (
            "draft", "approved", "dispatched", "sent", "replied",
            "possibly_sent", "held", "pending_review", "failed",
        )
    }
    sent_30d = repo.count(
        Message,
        Message.state.in_(("sent", "replied")),
        Message.sent_at.is_not(None),
        Message.sent_at >= cutoff,
    )
    failed_30d = repo.count(
        Message,
        Message.state == "failed",
        Message.updated_at >= cutoff,
    )
    denominator = sent_30d + failed_30d
    message_counts["sent_30d"] = sent_30d
    message_counts["failed_30d"] = failed_30d
    message_counts["delivery_rate_30d"] = (
        sent_30d / denominator if denominator else None
    )

    replies = {
        "total": repo.count(ReplyEvent),
        "positive": repo.count(ReplyEvent, ReplyEvent.intent == "positive"),
        "negative": repo.count(ReplyEvent, ReplyEvent.intent == "negative"),
        "opt_out": repo.count(ReplyEvent, ReplyEvent.intent == "opt_out"),
        "auto_reply": repo.count(ReplyEvent, ReplyEvent.intent == "auto_reply"),
        "unknown": repo.count(ReplyEvent, ReplyEvent.intent == "unknown"),
        "positive_30d": repo.count(
            ReplyEvent,
            ReplyEvent.intent == "positive",
            ReplyEvent.received_at >= cutoff,
        ),
        "quarantined": repo.count(ReplyEvent, ReplyEvent.message_id.is_(None)),
    }

    failure_total, failure_categories = _failure_categories(repo)
    delivery_failures = {"total": failure_total, "categories": failure_categories}
    pacing = get_pacing(repo, settings)
    dns = _dns_section(repo, tenant, now=now_utc, dns_resolver=dns_resolver)

    return {
        "audience": audience,
        "suppression": suppression,
        "campaigns": campaign_counts,
        "messages": message_counts,
        "replies": replies,
        "delivery_failures": delivery_failures,
        "pacing": {
            "per_hour": pacing.per_hour,
            "daily_cap": pacing.daily_cap,
            "timezone": pacing.timezone,
        },
        "dns": dns,
    }
