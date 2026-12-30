"""Source/citation conformance tests for the two first-party modules (ADR 0006 §5, §9)."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from larcombe_compliance_can_spam import SOURCES as CAN_SPAM_SOURCES
from larcombe_compliance_can_spam import get_module as get_can_spam
from larcombe_compliance_popia import SOURCES as POPIA_SOURCES
from larcombe_compliance_popia import get_module as get_popia
from larcombe_contracts import Source
from larcombe_core.compliance.loader import validate_unsubscribe_attrs

pytestmark = pytest.mark.gate_g4

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_SOURCES = (REPO_ROOT / "docs" / "compliance-sources.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("module", "sources", "expected_ids"),
    [
        (
            get_popia(),
            POPIA_SOURCES,
            {
                "ZA-POPIA-ACT",
                "ZA-POPIA-S69",
                "ZA-POPIA-REG6",
                "ZA-POPIA-REG6-FORM4",
                "ZA-POPIA-DM-GUIDANCE",
                "ZA-POPIA-ACT-S11",
            },
        ),
        (
            get_can_spam(),
            CAN_SPAM_SOURCES,
            {"US-CANSPAM-STATUTE", "US-CANSPAM-RULE", "US-FTC-GUIDE"},
        ),
    ],
)
def test_sources_shape_and_official_entries(module, sources, expected_ids) -> None:
    assert isinstance(sources, tuple) and sources
    assert module.sources == module.SOURCES == sources
    assert {source.id for source in sources} == expected_ids
    assert len({source.id for source in sources}) == len(sources)
    assert all(isinstance(source, Source) for source in sources)
    assert any(source.official is True for source in sources)
    assert all(source.official is True for source in sources)
    assert all(source.url.startswith("https://") for source in sources)
    assert all(source.title.strip() for source in sources)
    assert all(source.publisher.strip() for source in sources)
    assert all(source.accessed_at == "2026-12-29" for source in sources)


@pytest.mark.parametrize("sources", [POPIA_SOURCES, CAN_SPAM_SOURCES])
def test_source_urls_match_documented_sources(sources) -> None:
    for source in sources:
        assert source.url in DOCS_SOURCES, source.id
        assert "http://" not in source.url


def test_popis_source_set_includes_s11_and_all_official() -> None:
    by_id = {source.id: source for source in POPIA_SOURCES}
    assert by_id["ZA-POPIA-ACT-S11"].official is True
    assert any("popia" in source.title.casefold() for source in POPIA_SOURCES)
    for source in POPIA_SOURCES:
        assert source.url.startswith("https://")


def test_popia_reply_allowed_cites_consent_source_s11() -> None:
    explanation = get_popia().explain("reply_allowed")
    assert "ZA-POPIA-ACT-S11" in explanation.source_ids


@pytest.mark.parametrize("package", ["compliance-can-spam", "compliance-popia"])
def test_compliance_package_declares_contracts_dependency(package) -> None:
    pyproject = REPO_ROOT / "packages" / package / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert "larcombe-contracts" in data["project"]["dependencies"]


def test_can_spam_statute_uses_correct_chapter_range() -> None:
    statute = next(
        source for source in CAN_SPAM_SOURCES if source.id == "US-CANSPAM-STATUTE"
    )
    assert "7701" in statute.title and "7713" in statute.title
    assert "7701" in statute.provision and "7713" in statute.provision
    assert "7705" not in statute.title
    assert "7705" not in statute.provision
    # The official govinfo chapter 103 URL is the authoritative link.
    assert "USCODE-2024-title15-chap103.htm" in statute.url


@pytest.mark.parametrize(
    ("module", "expected_link", "expected_wording"),
    [
        (
            get_popia(),
            {
                "consent_request": "forbidden",
                "follow_up": "allowed",
                "reply": "allowed",
            },
            None,
        ),
        (
            get_can_spam(),
            {
                "sequence": "required",
                "follow_up": "required",
                "reply": "required",
            },
            "Unsubscribe: {url}",
        ),
    ],
)
def test_g6_unsubscribe_module_attributes(
    module, expected_link, expected_wording
) -> None:
    assert dict(module.unsubscribe_link) == expected_link
    assert module.unsubscribe_wording == expected_wording
    metadata = module.__class__.__module__.replace(".module", ".metadata")
    import importlib

    mod_meta = importlib.import_module(metadata).MODULE_METADATA
    assert mod_meta["unsubscribe_link"] == expected_link
    assert mod_meta["unsubscribe_wording"] == expected_wording


@pytest.mark.parametrize(
    ("module", "codes", "expected_ids"),
    [
        (
            get_popia(),
            (
                "unsubscribe_recorded",
                "opt_out_recorded",
                "negative_reply_recorded",
            ),
            {
                "ZA-POPIA-S69",
                "ZA-POPIA-REG6",
                "ZA-POPIA-ACT-S11",
                "ZA-POPIA-DM-GUIDANCE",
            },
        ),
        (
            get_can_spam(),
            (
                "unsubscribe_recorded",
                "opt_out_recorded",
                "negative_reply_recorded",
                "missing_unsubscribe_url",
            ),
            {
                "US-CANSPAM-STATUTE",
                "US-CANSPAM-RULE",
                "US-FTC-GUIDE",
            },
        ),
    ],
)
def test_g6_reason_codes_cite_expected_sources(
    module, codes, expected_ids
) -> None:
    for code in codes:
        explanation = module.explain(code)
        assert explanation.text.strip()
        assert set(explanation.source_ids) == expected_ids


@pytest.mark.parametrize("module", [get_popia(), get_can_spam()])
def test_g6_unsubscribe_attributes_pass_loader_validation(module) -> None:
    link, wording = validate_unsubscribe_attrs(
        module.unsubscribe_link, module.unsubscribe_wording
    )
    assert link == dict(module.unsubscribe_link)
    assert wording == module.unsubscribe_wording


@pytest.mark.parametrize(
    ("link", "wording"),
    [
        (["not-a-mapping"], None),
        ({"sequence": "sometimes"}, None),
        ({"unknown_kind": "forbidden"}, None),
        ({"sequence": "required"}, ""),
        ({"sequence": "required"}, "Unsubscribe me"),
        (
            {"sequence": "required"},
            "Unsubscribe: {url} {url}",
        ),
        (
            {"sequence": "required"},
            "Unsubscribe: {url} {{other}}",
        ),
        ({"sequence": "required"}, "Unsubscribe: <b>{url}</b>"),
        ({"sequence": "required"}, "Unsubscribe: mailto:{url}@example.com"),
        ({"sequence": "required"}, "Unsubscribe: {url}\x00"),
        ({"sequence": "required"}, "x" * 500 + "{url}"),
    ],
)
def test_invalid_unsubscribe_attributes_are_rejected(link, wording) -> None:
    with pytest.raises(ValueError):
        validate_unsubscribe_attrs(link, wording)


@pytest.mark.parametrize("module", [get_popia(), get_can_spam()])
def test_every_reason_code_explains_with_declared_source_ids(module) -> None:
    source_ids = {source.id for source in module.sources}
    assert module.REASON_CODES
    for code in module.REASON_CODES:
        explanation = module.explain(code)
        assert explanation.text.strip()
        assert explanation.source_ids
        assert set(explanation.source_ids) <= source_ids
        assert "@" not in explanation.text
        for source_id in explanation.source_ids:
            assert source_id in source_ids


@pytest.mark.parametrize("module", [get_popia(), get_can_spam()])
def test_module_metadata_sources_equal_declared_sources(module) -> None:
    metadata = module.__class__.__module__.replace(".module", ".metadata")
    import importlib

    mod_meta = importlib.import_module(metadata).MODULE_METADATA
    assert mod_meta["sources"] == module.sources
    assert mod_meta["SOURCES"] == module.SOURCES
    assert mod_meta["requires"] == module.requires
