"""Tenant DNS diagnostic settings and dispatch hold evaluation (ADR 0008 §10)."""

from __future__ import annotations

from datetime import datetime

from larcombe_core.audit import write_audit
from larcombe_core.db.models import Setting
from larcombe_core.g6.dns_check import check_dns, dns_blocking, validate_domain, validate_selector

MODES = ("warn", "hold")


def get_dns_settings(repo, tenant) -> dict[str, str]:
    row = repo.session.get(Setting, (repo.tenant_id, "dns"))
    value = dict(row.value_json) if row is not None and isinstance(row.value_json, dict) else {}
    domains = list(tenant.sending_domains or [])
    domain = value.get("domain") or (domains[0] if domains else "")
    selector = value.get("selector") or ""
    mode = value.get("mode") if value.get("mode") in MODES else "warn"
    return {"domain": str(domain), "selector": str(selector), "mode": mode}


def save_dns_settings(
    repo, tenant, *, domain: object, selector: object, mode: object,
    actor_id: str | None, actor_type: str = "user", now: datetime | None = None,
) -> dict[str, str]:
    from larcombe_core.g5.campaigns import G5Error

    if not isinstance(domain, str) or domain not in (tenant.sending_domains or []):
        raise G5Error(422, "validation_failed", fields=["domain"])
    try:
        clean_domain = validate_domain(domain)
        clean_selector = validate_selector(selector)
    except ValueError:
        raise G5Error(422, "validation_failed", fields=["domain", "selector"]) from None
    if mode not in MODES:
        raise G5Error(422, "validation_failed", fields=["mode"])
    value = {"domain": clean_domain, "selector": clean_selector, "mode": mode}
    row = repo.session.get(Setting, (repo.tenant_id, "dns"))
    before = dict(row.value_json) if row is not None else None
    if row is None:
        row = Setting(tenant_id=repo.tenant_id, key="dns", value_json=value)
        repo.session.add(row)
    else:
        row.value_json = value
    write_audit(
        repo.session, tenant_id=repo.tenant_id, actor_type=actor_type, actor_id=actor_id,
        action="dns.settings_updated", target_type="settings", target_id="dns",
        before=before, after=value,
    )
    repo.session.commit()
    return value


def dns_hold_for_tenant(repo, tenant) -> str | None:
    """Return a safe hold code when hold mode lacks complete DNS records."""
    dns = get_dns_settings(repo, tenant)
    if dns["mode"] != "hold":
        return None
    if not dns["domain"] or not dns["selector"]:
        return "dns_not_configured"
    try:
        result = check_dns(dns["domain"], dns["selector"])
    except Exception:
        return "dns_unavailable"
    if result.get("errors"):
        return "dns_unavailable"
    blocked, _codes = dns_blocking(result)
    if blocked:
        return "dns_not_configured"
    return None
