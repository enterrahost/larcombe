"""G4 unit checks: loader metadata declaration validation, CLI module output."""

from __future__ import annotations

import pytest

from larcombe_contracts import Source
from larcombe_core.cli import main
from larcombe_core.compliance import loader
from larcombe_core.compliance.loader import (
    DiscoveryResult,
    ModuleDiagnostic,
    build_module_metadata,
)

pytestmark = pytest.mark.gate_g4

_SOURCE = Source(
    id="S-1", title="Title", url="https://example.test/s", publisher="Publisher",
    official=True,
)


def _declaration(**overrides):
    raw = {
        "id": "demo",
        "version": "1.0.0",
        "jurisdictions": ("US",),
        "strictness": 10,
        "sticky_mark": None,
        "contract_version": "1",
        "policy_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["a"],
            "properties": {"a": {"type": "string", "maxLength": 5}},
        },
    }
    raw.update(overrides)
    return raw


class _StubSettings:
    def __init__(self, *args, **kwargs) -> None:
        self.admin_database_url = None
        self.database_url = None


def test_declaration_accepts_g4_requires_and_sources() -> None:
    meta = build_module_metadata(
        _declaration(
            requires=frozenset({"content.guard", "audit.append"}),
            sources=(_SOURCE,),
            SOURCES=(_SOURCE,),
        )
    )
    assert meta.requires == frozenset({"content.guard", "audit.append"})
    assert meta.sources == (_SOURCE,)
    data = meta.as_dict()
    assert data["requires"] == ["audit.append", "content.guard"]
    assert data["sources"][0]["id"] == "S-1"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"extra": 1}, "unknown keys"),
        (
            {
                "sources": (_SOURCE,),
                "SOURCES": (
                    Source(
                        id="S-2", title="Other", url="https://example.test/other",
                        publisher="Publisher", official=True,
                    ),
                ),
            },
            "differ",
        ),
        ({"sources": ()}, "sources_empty"),
        ({"sources": ("not-a-source",)}, "source_invalid"),
        ({"requires": ["content.guard", 5]}, "strings"),
        ({"jurisdictions": ()}, "jurisdictions"),
        ({"policy_schema": {"type": "array"}}, "policy_schema"),
    ],
)
def test_declaration_rejects_bad_g4_fields(overrides, message) -> None:
    with pytest.raises(ValueError, match=message):
        build_module_metadata(_declaration(**overrides))


def test_cli_modules_list_shows_versions_requires_and_sources(
    monkeypatch, capsys
) -> None:
    monkeypatch.setattr("larcombe_core.config.Settings", _StubSettings)
    observed: list[str] = []
    monkeypatch.setattr(
        "larcombe_core.compliance.loader.record_module_observations",
        lambda *args, **kwargs: observed.append("called") or [],
    )
    assert main(["modules", "list"]) == 0
    out = capsys.readouterr().out
    assert "module can-spam version=0.1.0" in out
    assert "module popia version=0.1.0" in out
    for expected in (
        "jurisdictions=US", "jurisdictions=ZA", "strictness=10", "strictness=50",
        "sticky_mark=popia", "requires: audit.append, content.guard, ledger.never_mail",
        "source US-CANSPAM-STATUTE", "source ZA-POPIA-ACT-S11",
        "official=true", "https://",
    ):
        assert expected in out, expected
    assert "unavailable entry points:" not in out
    assert observed == []  # no database configured in this unit test


def test_cli_modules_list_all_prints_safe_diagnostics(monkeypatch, capsys) -> None:
    monkeypatch.setattr("larcombe_core.config.Settings", _StubSettings)
    fake = DiscoveryResult(
        modules={},
        diagnostics=(
            ModuleDiagnostic("bad-module", "bad-module", "capability_missing: pacing"),
            ModuleDiagnostic("broken", None, "entry_point_load_failed: ImportError"),
        ),
    )
    monkeypatch.setattr(loader, "discover_modules", lambda: fake)
    assert main(["modules", "list", "--all"]) == 0
    out = capsys.readouterr().out
    assert "No compliance modules are available." in out
    assert "unavailable entry points:" in out
    assert "entry=bad-module module_id=bad-module reason=capability_missing: pacing" in out
    assert "entry=broken module_id=- reason=entry_point_load_failed: ImportError" in out
    assert "Traceback" not in out and "synthetic load failure" not in out


def test_cli_command_usage_errors(capsys) -> None:
    assert main(["modules"]) == 2
    assert main(["policies"]) == 2
    out = capsys.readouterr()
    assert "usage: larcombe modules list" in out.err
    assert "usage: larcombe policies" in out.err
