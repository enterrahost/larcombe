"""Read-only SPF/DKIM/DMARC diagnostics with an in-process TTL cache (ADR 0008 §10)."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver

_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SELECTOR_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,98}[A-Za-z0-9_])?$")
CACHE: dict[tuple[str, str, str, str], tuple[float, dict[str, Any]]] = {}
_RESOLVER_OVERRIDE: Any | None = None
SPF_LOOKUP_MECHS = {
    "include", "a", "mx", "ptr", "exists", "redirect", "ip4", "ip6", "all",
}


def validate_domain(domain: object) -> str:
    if not isinstance(domain, str) or not domain or len(domain) > 253:
        raise ValueError("invalid_domain")
    value = domain.rstrip(".").lower()
    if "/" in value or "*" in value:
        raise ValueError("invalid_domain")
    labels = value.split(".")
    if any(
        not label or len(label) > 63 or not _DOMAIN_LABEL_RE.fullmatch(label)
        for label in labels
    ):
        raise ValueError("invalid_domain")
    return value


def validate_selector(selector: object) -> str:
    if not isinstance(selector, str) or not selector or len(selector) > 100:
        raise ValueError("invalid_selector")
    if not _SELECTOR_RE.fullmatch(selector):
        raise ValueError("invalid_selector")
    return selector


def _clock() -> float:
    return time.monotonic()


def _default_resolver():
    if _RESOLVER_OVERRIDE is not None:
        return _RESOLVER_OVERRIDE
    resolver = dns.resolver.Resolver()
    # Keep the authenticated home dashboard bounded even on an unreachable
    # resolver; explicit/cached diagnostics keep the normal resolver behavior.
    resolver.timeout = 1.5
    resolver.lifetime = 2.5
    return resolver


def _txt_strings(record: Any) -> tuple[str, float]:
    text = record.to_text() if hasattr(record, "to_text") else str(record)
    text = text.replace('" "', "").strip('"')
    ttl = float(getattr(record, "ttl", 300) or 300)
    return text, ttl


def _lookup(
    resolver, name: str, rdtype: str, now: float, cache
) -> tuple[list[tuple[str, float]], bool]:
    key = (name, rdtype)
    hit = cache.get(key)
    if hit is not None and hit[0] > now:
        return hit[1], True
    try:
        answer = resolver.resolve(name, rdtype)
        rows = [_txt_strings(record) for record in list(answer)]
        ttl = min([min(row[1], 300.0) for row in rows] or [30.0])
        cache[key] = (now + ttl, rows)
        return rows, False
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        cache[key] = (now + 30.0, [])
        return [], False
    except Exception:
        raise


def _record(rows: list[tuple[str, float]], *, found_status: str = "found") -> dict[str, Any]:
    return {
        "status": found_status if rows else "not_found",
        "summary": "",
        "records": [text for text, _ttl in rows],
        "warnings": [],
    }


def _spf(rows: list[tuple[str, float]]) -> dict[str, Any]:
    out = _record(rows)
    texts = [text for text, _ in rows]
    if not texts:
        out["warnings"].append("spf_missing")
        out["summary"] = "SPF record not found"
        return out
    spf = [text for text in texts if text.lower().startswith("v=spf1")]
    if not spf:
        out["status"] = "error"
        out["warnings"].append("spf_malformed")
        out["summary"] = "SPF record malformed"
        return out
    if len(spf) > 1:
        out["warnings"].append("spf_multiple")
        out["summary"] = "Multiple SPF records found"
        return out
    record = spf[0]
    tokens = record.split()
    mechanisms = tokens[1:]
    lower = " ".join(mechanisms).lower()
    if "+all" in record.lower().split() or any(t == "all" for t in mechanisms) or any(
        t.startswith("+all") for t in mechanisms
    ):
        out["warnings"].append("spf_permissive")
    if (
        any(t.lstrip("+-~?") == "all" and t[:1] in ("~", "?") for t in tokens[1:])
        or "~all" in lower or "?all" in lower
    ):
        out["warnings"].append("spf_soft")
    if not any(t.lstrip("+-~?") == "all" for t in mechanisms):
        out["warnings"].append("spf_no_all")
    lookups = sum(
        1 for token in mechanisms
        if token.lstrip("+-~?").split(":", 1)[0].split("/", 1)[0] in {
            "include", "a", "mx", "ptr", "exists", "redirect"
        }
    )
    if lookups > 10:
        out["warnings"].append("spf_lookup_limit")
    out["summary"] = "SPF record found"
    return out


def _dkim(rows: list[tuple[str, float]]) -> dict[str, Any]:
    out = _record(rows)
    texts = [text for text, _ in rows]
    if not texts:
        out["warnings"].append("dkim_missing")
        out["summary"] = "DKIM record not found"
        return out
    candidates = [text for text in texts if "v=dkim1" in text.lower() or "p=" in text.lower()]
    if not candidates:
        out["status"] = "error"
        out["warnings"].append("dkim_malformed")
        out["summary"] = "DKIM record malformed"
        return out
    if len(candidates) > 1:
        out["warnings"].append("dkim_multiple")
        out["summary"] = "Multiple DKIM records found"
        return out
    record = candidates[0]
    parts = {
        part.split("=", 1)[0].strip().lower(): part.split("=", 1)[1].strip()
        for part in record.split(";") if "=" in part
    }
    p_value = parts.get("p", "")
    if not p_value:
        out["warnings"].append("dkim_revoked")
        out["summary"] = "DKIM key revoked or missing p="
    elif len(p_value) < 32:
        out["warnings"].append("dkim_malformed")
        out["summary"] = "DKIM key too short"
    else:
        out["summary"] = "DKIM record found"
    return out


def _dmarc(rows: list[tuple[str, float]]) -> dict[str, Any]:
    out = _record(rows)
    texts = [text for text, _ in rows]
    if not texts:
        out["warnings"].append("dmarc_missing")
        out["summary"] = "DMARC record not found"
        return out
    records = [text for text in texts if text.lower().startswith("v=dmarc1")]
    if not records:
        out["status"] = "error"
        out["warnings"].append("dmarc_malformed")
        out["summary"] = "DMARC record malformed"
        return out
    if len(records) > 1:
        out["warnings"].append("dmarc_multiple")
        out["summary"] = "Multiple DMARC records found"
        return out
    parts = {
        part.split("=", 1)[0].strip().lower(): part.split("=", 1)[1].strip()
        for part in records[0].split(";") if "=" in part
    }
    policy = parts.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        out["warnings"].append("dmarc_malformed")
        out["status"] = "error"
        out["summary"] = "DMARC record malformed"
        return out
    if policy == "none":
        out["warnings"].append("dmarc_policy_none")
    try:
        pct = int(parts.get("pct", "100"))
    except ValueError:
        pct = 100
        out["warnings"].append("dmarc_malformed")
    if pct < 100:
        out["warnings"].append("dmarc_pct_partial")
    out["summary"] = "DMARC record found"
    return out


def _all_warnings(record: dict[str, Any]) -> list[str]:
    return list(record.get("warnings", []))


BLOCKING_WARNINGS = {
    "spf_missing", "spf_multiple", "spf_malformed", "spf_lookup_limit",
    "spf_permissive", "spf_soft",
    "dkim_missing", "dkim_multiple", "dkim_revoked", "dkim_malformed",
    "dmarc_missing", "dmarc_multiple", "dmarc_malformed",
}


def dns_blocking(result: dict[str, Any]) -> tuple[bool, list[str]]:
    codes: list[str] = []
    if result.get("errors"):
        codes.extend(result["errors"])
    for name in ("spf", "dkim", "dmarc"):
        record = result.get(name) or {}
        if record.get("status") == "error":
            codes.append(f"{name}_malformed")
        for warning in record.get("warnings", []):
            if warning in BLOCKING_WARNINGS:
                codes.append(warning)
    # de-duplicate preserving order
    return bool(codes), list(dict.fromkeys(codes))


def check_dns(
    domain: str,
    selector: str,
    *,
    resolver: Any | None = None,
    now: datetime | None = None,
    cache: dict | None = None,
) -> dict[str, Any]:
    """Run SPF/DKIM/DMARC checks with per-record TTL cache. DNS is diagnostics only."""
    dom = validate_domain(domain)
    sel = validate_selector(selector)
    if cache is None:
        cache = CACHE
    clock_now = now or datetime.now(UTC)
    resolver = resolver or _default_resolver()
    mono = _clock()
    errors: list[str] = []
    cached_flags: list[bool] = []

    def run(name: str, rdtype: str, builder) -> dict[str, Any]:
        try:
            rows, hit = _lookup(resolver, name, rdtype, mono, cache)
        except Exception:
            errors.append("dns_unresolved")
            return {
                "status": "error", "summary": "DNS lookup failed",
                "records": [], "warnings": [],
            }
        cached_flags.append(hit)
        return builder(rows)

    spf = run(dom, "TXT", _spf)
    dkim = run(f"{sel}._domainkey.{dom}", "TXT", _dkim)
    dmarc = run(f"_dmarc.{dom}", "TXT", _dmarc)
    warnings: list[str] = []
    for record in (spf, dkim, dmarc):
        warnings.extend(_all_warnings(record))
    return {
        "domain": dom,
        "selector": sel,
        "checked_at": clock_now.astimezone(UTC).isoformat(),
        "cached": bool(cached_flags) and all(cached_flags),
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "warnings": warnings,
        "errors": list(dict.fromkeys(errors)),
    }
