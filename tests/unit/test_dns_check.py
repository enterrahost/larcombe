"""G6 read-only SPF/DKIM/DMARC diagnostics with mocked resolver (ADR 0008 §10)."""

from __future__ import annotations

import dns.resolver
import pytest

from larcombe_core.g6 import dns_check
from larcombe_core.g6.dns_check import (
    check_dns,
    dns_blocking,
    validate_domain,
    validate_selector,
)

pytestmark = pytest.mark.gate_g6


class Answer:
    def __init__(self, text: str, ttl: int = 300):
        self.text = text
        self.strings = [text.encode()]
        self.ttl = ttl

    def to_text(self) -> str:
        return self.text


class FakeResolver:
    def __init__(self, records: dict[tuple[str, str], list[str]], errors=()):
        self.records = records
        self.errors = set(errors)
        self.calls = []

    def resolve(self, name, rdtype, **kwargs):
        key = (name.rstrip(".").lower(), rdtype)
        self.calls.append(key)
        if key in self.errors:
            raise dns.resolver.LifetimeTimeout()
        if key not in self.records:
            raise dns.resolver.NXDOMAIN()
        return [Answer(t) for t in self.records[key]]


def _records():
    return {
        ("acme.example", "TXT"): ["v=spf1 include:_spf.acme.example -all"],
        ("sel._domainkey.acme.example", "TXT"): [
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7"
        ],
        ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@acme.example"],
    }


def test_validation_rejects_bad_domain_and_selector() -> None:
    assert validate_domain("ACME.example.") == "acme.example"
    assert validate_selector("s1") == "s1"
    for bad in ("", "a b", "-bad.example", "x" * 300, "http://x"):
        with pytest.raises(ValueError):
            validate_domain(bad)
    for bad in ("", "a b", "x" * 101, "bad!"):
        with pytest.raises(ValueError):
            validate_selector(bad)


def test_complete_records_are_found_not_compliant() -> None:
    result = check_dns("acme.example", "sel", resolver=FakeResolver(_records()),
                       cache={}, now=None)
    assert result["spf"]["status"] == "found"
    assert result["dkim"]["status"] == "found"
    assert result["dmarc"]["status"] == "found"
    assert result["errors"] == []
    blocked, codes = dns_blocking(result)
    assert blocked is False and codes == []
    assert result["spf"]["summary"] and "compliant" not in result["spf"]["summary"].lower()


def test_missing_records_warn_never_positive() -> None:
    result = check_dns("acme.example", "sel", resolver=FakeResolver({}), cache={})
    assert result["spf"]["status"] == "not_found"
    assert result["dkim"]["status"] == "not_found"
    assert result["dmarc"]["status"] == "not_found"
    assert "spf_missing" in result["warnings"]
    assert "dmarc_missing" in result["warnings"]


def test_permissive_soft_multiple_and_malformed() -> None:
    resolver = FakeResolver({
        ("acme.example", "TXT"): ["v=spf1 +all", "v=spf1 -all"],
        ("sel._domainkey.acme.example", "TXT"): ["v=DKIM1; p=", "v=DKIM1; k=rsa; p=BAD"],
        ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=none", "v=DMARC1; p=reject"],
    })
    result = check_dns("acme.example", "sel", resolver=resolver, cache={})
    assert "spf_multiple" in result["warnings"]
    assert "dkim_multiple" in result["warnings"]
    assert "dmarc_multiple" in result["warnings"]
    blocked, _codes = dns_blocking(result)
    assert blocked is True


def test_softfail_and_lookup_limit_blocking() -> None:
    resolver = FakeResolver({
        ("acme.example", "TXT"): [
            "v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11))
            + " ~all"
        ],
        ("sel._domainkey.acme.example", "TXT"): ["v=DKIM1; k=rsa; p=abc"],
        ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=reject"],
    })
    result = check_dns("acme.example", "sel", resolver=resolver, cache={})
    assert "spf_soft" in result["warnings"]
    assert "spf_lookup_limit" in result["warnings"]
    blocked, codes = dns_blocking(result)
    assert blocked and "spf_soft" in codes


def test_resolver_error_returns_error_and_blocks() -> None:
    resolver = FakeResolver({}, errors={("acme.example", "TXT")})
    result = check_dns("acme.example", "sel", resolver=resolver, cache={})
    assert result["spf"]["status"] == "error"
    assert result["errors"]
    assert dns_blocking(result)[0] is True


def test_cache_ttl_and_negative_cache(monkeypatch) -> None:
    clock = {"now": 1000.0}
    monkeypatch.setattr(dns_check, "_clock", lambda: clock["now"])
    resolver = FakeResolver(_records())
    cache = {}
    first = check_dns("acme.example", "sel", resolver=resolver, cache=cache)
    assert first["cached"] is False
    calls = len(resolver.calls)
    second = check_dns("acme.example", "sel", resolver=resolver, cache=cache)
    assert second["cached"] is True
    assert len(resolver.calls) == calls
    clock["now"] += 301
    third = check_dns("acme.example", "sel", resolver=resolver, cache=cache)
    assert third["cached"] is False
    assert len(resolver.calls) > calls


def test_cli_dns_check_exit_codes_and_json(monkeypatch, capsys) -> None:
    import json

    from larcombe_core.cli import main

    def _result(*, errors=False):
        return {
            "domain": "acme.example", "selector": "sel1",
            "checked_at": "2026-12-29T12:00:00+00:00", "cached": False,
            "spf": {"status": "found", "summary": "SPF record found",
                    "records": ["v=spf1 -all"], "warnings": []},
            "dkim": {"status": "found", "summary": "DKIM record found",
                     "records": [], "warnings": []},
            "dmarc": {"status": "found", "summary": "DMARC record found",
                      "records": [], "warnings": []},
            "warnings": [], "errors": ["dns_unresolved"] if errors else [],
        }

    monkeypatch.setattr(dns_check, "check_dns", lambda *a, **k: _result())
    assert main(["dns", "check", "--domain", "acme.example", "--selector", "sel1"]) == 0
    printed = capsys.readouterr().out
    assert "SPF: found" in printed and "does not certify compliance" in printed
    assert main(["dns", "check", "--domain", "acme.example", "--selector", "sel1",
                 "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["domain"] == "acme.example" and data["errors"] == []
    monkeypatch.setattr(dns_check, "check_dns", lambda *a, **k: _result(errors=True))
    assert main(["dns", "check", "--domain", "acme.example", "--selector", "sel1"]) == 1
    capsys.readouterr()
    # Usage/validation errors exit 2, never 0.
    def _bad(*a, **k):
        raise ValueError("invalid_selector")

    monkeypatch.setattr(dns_check, "check_dns", _bad)
    assert main(["dns", "check", "--domain", "acme.example", "--selector", "bad!"]) == 2
    assert main(["dns"]) == 2
    with pytest.raises(SystemExit) as exc:
        main(["dns", "check", "--domain", "acme.example"])
    assert exc.value.code == 2
