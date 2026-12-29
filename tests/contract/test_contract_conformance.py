"""Contract conformance suite (ADR 0006 §9): reusable harness + example module."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields

import pytest
from example_module import SOURCES, ExampleModule
from harness import (
    FAKE_SOURCE,
    FakeEntryPoint,
    assert_module_conforms,
    make_draft_context,
    make_event_context,
    make_send_context,
)

from larcombe_contracts import (
    CONTRACT_VERSION,
    CORE_CAPABILITIES,
    EFFECT_TYPES,
    EVENT_TYPES,
    INTENTS,
    MESSAGE_KINDS,
    Decision,
    Effect,
    Explanation,
    GuardResult,
    Source,
)
from larcombe_core.compliance import loader

pytestmark = pytest.mark.gate_g4


def _variant(**overrides):
    module = ExampleModule()
    for key, value in overrides.items():
        setattr(module, key, value)
    metadata = {
        "id": module.id,
        "version": module.version,
        "jurisdictions": module.jurisdictions,
        "requires": module.requires,
        "sources": module.sources,
        "SOURCES": module.SOURCES,
        "policy_schema": module.policy_schema,
        "strictness": module.strictness,
        "sticky_mark": module.sticky_mark,
        "contract_version": module.contract_version,
    }
    if "MODULE_METADATA" not in overrides:
        module.MODULE_METADATA = metadata
    return module


def test_contract_vocabulary_is_frozen() -> None:
    assert CONTRACT_VERSION == "1"
    assert MESSAGE_KINDS == ("consent_request", "sequence", "follow_up", "reply")
    assert set(EVENT_TYPES) == {
        "contact_added_to_list", "message_sent", "delivered", "replied", "opt_out",
        "delivery_failed",
    }
    assert INTENTS == ("positive", "negative", "opt_out", "auto_reply", "unknown")
    assert EFFECT_TYPES == (
        "claim_one_shot", "set_send_hold", "lift_send_hold", "grant_consent",
        "set_never_mail", "set_sticky_mark", "hold_for_review", "require_approval",
    )
    assert len(EFFECT_TYPES) == 8
    assert CORE_CAPABILITIES == frozenset(
        {
            "ledger.one_shot", "ledger.never_mail", "ledger.consent",
            "ledger.sticky_marking", "content.guard", "reply.intent", "audit.append",
        }
    )


def test_contexts_and_results_are_frozen_and_read_only() -> None:
    ctx = make_send_context(policy_config={"postal_address": "1 St", "nested": {"a": 1}})
    with pytest.raises(FrozenInstanceError):
        ctx.message_kind = "reply"
    with pytest.raises(TypeError):
        ctx.policy_config["postal_address"] = "changed"
    with pytest.raises(TypeError):
        ctx.policy_config["nested"]["a"] = 2
    assert isinstance(ctx.capabilities, frozenset)
    assert isinstance(ctx.ledger.sticky_marks, frozenset)
    names = {item.name for item in fields(ctx)}
    assert not names & {"session", "db", "engine", "host", "repository"}
    draft = make_draft_context()
    with pytest.raises(FrozenInstanceError):
        draft.body = "changed"
    event = make_event_context("replied")
    with pytest.raises(FrozenInstanceError):
        event.intent = "negative"
    effect = Effect("claim_one_shot", {"channel": "email"})
    with pytest.raises(TypeError):
        effect.params["channel"] = "sms"
    decision = Decision(True, "example_allowed")
    assert decision.effects == ()
    guard = GuardResult(True)
    assert guard.reasons == ()
    explanation = Explanation("text", ("EX-1",))
    assert explanation.source_ids == ("EX-1",)


def test_source_shape_and_as_dict() -> None:
    source = Source(
        id="S-1", title="Title", url="https://example.test", publisher="Publisher",
        provision="s.1", version_date="2026", official=True, accessed_at="2026-12-29",
        notes="note",
    )
    data = source.as_dict()
    assert data["id"] == "S-1" and data["official"] is True
    assert data["url"] == "https://example.test"


def test_example_module_conforms_to_harness() -> None:
    assert_module_conforms(ExampleModule())
    assert_module_conforms(
        ExampleModule(version="1.1.0", strictness=20),
        reason_codes=("example_allowed", "kind_not_allowed", "empty_body"),
    )


def test_installed_first_party_modules_conform_to_harness() -> None:
    result = loader.discover_modules()
    assert result.diagnostics == ()
    assert set(result.modules) == {"can-spam", "popia"}
    for loaded in result.modules.values():
        assert_module_conforms(loaded.module)
    can_spam = result.modules["can-spam"].metadata
    popia = result.modules["popia"].metadata
    assert can_spam.requires == frozenset(
        {"ledger.never_mail", "content.guard", "audit.append"}
    )
    assert popia.requires == CORE_CAPABILITIES
    assert can_spam.sticky_mark is None and can_spam.strictness == 10
    assert popia.sticky_mark == "popia" and popia.strictness == 50
    assert len(can_spam.sources) == 3 and len(popia.sources) == 6
    assert "ZA-POPIA-ACT-S11" in {source.id for source in popia.sources}
    for metadata in (can_spam, popia):
        assert all(source.url.startswith("https://") for source in metadata.sources)
        assert any(source.official for source in metadata.sources)
    # Advertised reason codes all explain to declared sources.
    for loaded in result.modules.values():
        codes = getattr(loaded.module, "REASON_CODES", None)
        assert codes
        for code in codes:
            explanation = loaded.module.explain(code)
            assert explanation.text.strip()
            assert explanation.source_ids
            ids = {source.id for source in loaded.metadata.sources}
            assert all(source_id in ids for source_id in explanation.source_ids)


def test_harness_rejects_unknown_source_id_in_explanation() -> None:
    module = ExampleModule()
    module.explain = lambda code: Explanation("bad", ("UNKNOWN-SOURCE",))
    with pytest.raises(AssertionError, match="unknown source"):
        assert_module_conforms(module)


def test_harness_rejects_email_like_pii_in_explanation() -> None:
    module = ExampleModule()
    module.explain = lambda code: Explanation(
        "Contact victim@example.test for details.", ("EX-1",)
    )
    with pytest.raises(AssertionError, match="PII"):
        assert_module_conforms(module)
    source_pii = ExampleModule()
    source_pii.explain = lambda code: Explanation("Static text.", ("EX-1@example.test",))
    with pytest.raises(AssertionError, match="PII"):
        assert_module_conforms(source_pii)


def test_loader_accepts_a_valid_module_via_synthetic_entry_point() -> None:
    module = ExampleModule()
    result = loader.discover_modules([FakeEntryPoint("example", module)])
    assert result.diagnostics == ()
    loaded = result.modules["example"]
    assert loaded.metadata.version == "1.0.0"
    assert loaded.metadata.requires == module.requires
    assert loaded.metadata.sources == SOURCES
    assert loaded.module is module
    assert (
        loader.get_loaded_module(
            "example", version="1.0.0", entry_points=[FakeEntryPoint("example", module)]
        ).module
        is module
    )
    assert (
        loader.get_loaded_module(
            "example", version="9.9.9", entry_points=[FakeEntryPoint("example", module)]
        )
        is None
    )


def test_loader_instantiates_classes_and_callables() -> None:
    class ClassModule(ExampleModule):
        def __init__(self) -> None:
            super().__init__(version="1.2.0")

    loaded_class = loader.get_loaded_module(
        "example", entry_points=[FakeEntryPoint("example", load_result=ClassModule)]
    )
    assert loaded_class is not None and isinstance(loaded_class.module, ClassModule)
    loaded_instance = loader.get_loaded_module(
        "example", entry_points=[FakeEntryPoint("example", load_result=lambda: ClassModule())]
    )
    assert loaded_instance is not None and isinstance(loaded_instance.module, ClassModule)
    missing = loader.discover_modules([FakeEntryPoint("example", load_result=lambda: None)])
    assert missing.modules == {}
    assert missing.diagnostics[0].reason == "not_a_module"


@pytest.mark.parametrize(
    ("overrides", "reason_part"),
    [
        ({"sources": (), "SOURCES": ()}, "sources_empty"),
        (
            {
                "sources": (
                    Source(id="S", title="T", url="https://e.test", publisher="P",
                           official=False),
                ),
                "SOURCES": (
                    Source(id="S", title="T", url="https://e.test", publisher="P",
                           official=False),
                ),
            },
            "sources_no_official",
        ),
        (
            {
                "sources": (
                    Source(id="S", title="T", url="http://e.test", publisher="P",
                           official=True),
                ),
                "SOURCES": (
                    Source(id="S", title="T", url="http://e.test", publisher="P",
                           official=True),
                ),
            },
            "source_url_invalid",
        ),
        (
            {
                "sources": (
                    Source(id="S", title="T", url="https://e.test", publisher="P"),
                    Source(id="S", title="T2", url="https://e.test/2", publisher="P"),
                ),
                "SOURCES": (
                    Source(id="S", title="T", url="https://e.test", publisher="P"),
                    Source(id="S", title="T2", url="https://e.test/2", publisher="P"),
                ),
            },
            "source_id_duplicate",
        ),
        ({"requires": frozenset({"pacing", "audit.append"})}, "capability_missing: pacing"),
        ({"contract_version": "2"}, "contract_version_unsupported"),
        ({"strictness": -1}, "non-negative"),
        ({"jurisdictions": ()}, "jurisdictions"),
        ({"policy_schema": {"type": "array"}}, "invalid_policy_schema"),
        ({"assess": None}, "missing_method: assess"),
    ],
)
def test_loader_rejects_invalid_modules_with_safe_diagnostics(overrides, reason_part) -> None:
    module = _variant(**overrides)
    result = loader.discover_modules([FakeEntryPoint("example", module)])
    assert result.modules == {}
    assert len(result.diagnostics) == 1
    assert reason_part in result.diagnostics[0].reason


def test_loader_rejects_mismatched_or_missing_declarations() -> None:
    module = ExampleModule()
    module.MODULE_METADATA = {**module.MODULE_METADATA, "version": "9.9.9"}
    mismatch = loader.discover_modules([FakeEntryPoint("example", module)])
    assert mismatch.modules == {}
    assert "metadata_mismatch" in mismatch.diagnostics[0].reason
    without = ExampleModule()
    del without.MODULE_METADATA
    accepted = loader.discover_modules([FakeEntryPoint("example", without)])
    assert "example" in accepted.modules  # non-first-party declaration is optional


def test_loader_rejects_entry_name_mismatch_and_duplicates() -> None:
    mismatch = loader.discover_modules(
        [FakeEntryPoint("renamed", ExampleModule())]
    )
    assert mismatch.modules == {}
    assert "entry_name_mismatch" in mismatch.diagnostics[0].reason
    first = ExampleModule()
    second = ExampleModule(version="1.1.0")
    duplicate = loader.discover_modules(
        [FakeEntryPoint("example", first), FakeEntryPoint("example", second)]
    )
    assert duplicate.modules == {}
    assert [d.reason for d in duplicate.diagnostics] == ["duplicate_id", "duplicate_id"]


@pytest.mark.parametrize("dist_name", ["evil-distribution", None])
def test_loader_rejects_reserved_first_party_id_shadowing(dist_name) -> None:
    module = ExampleModule()
    module.id = "can-spam"
    module.requires = frozenset({"ledger.never_mail", "content.guard", "audit.append"})
    module.strictness = 10
    module.sticky_mark = None
    module.MODULE_METADATA = {
        "id": "can-spam", "version": module.version, "jurisdictions": module.jurisdictions,
        "requires": module.requires, "sources": module.sources, "SOURCES": module.SOURCES,
        "policy_schema": module.policy_schema, "strictness": 10, "sticky_mark": None,
        "contract_version": "1",
    }
    result = loader.discover_modules(
        [FakeEntryPoint("can-spam", module, dist_name=dist_name)]
    )
    assert result.modules == {}
    assert result.diagnostics[0].reason == "reserved_first_party_id"


def test_first_party_module_requires_full_matching_declaration() -> None:
    module = ExampleModule()
    module.id = "can-spam"
    module.requires = frozenset({"ledger.never_mail", "content.guard", "audit.append"})
    module.strictness = 10
    module.sticky_mark = None
    module.MODULE_METADATA = {
        "id": "can-spam", "version": module.version, "jurisdictions": module.jurisdictions,
        "sources": module.sources, "SOURCES": module.SOURCES,
        "policy_schema": module.policy_schema, "strictness": 10, "sticky_mark": None,
        "contract_version": "1",
    }
    missing_requires = loader.discover_modules(
        [FakeEntryPoint("can-spam", module, dist_name="larcombe-compliance-can-spam")]
    )
    assert missing_requires.modules == {}
    assert "metadata_mismatch" in missing_requires.diagnostics[0].reason

    module.requires = frozenset({"ledger.never_mail", "content.guard", "audit.append"})
    module.MODULE_METADATA = {
        **module.MODULE_METADATA,
        "requires": module.requires,
    }
    accepted = loader.discover_modules(
        [FakeEntryPoint("can-spam", module, dist_name="larcombe-compliance-can-spam")]
    )
    assert "can-spam" in accepted.modules
    assert accepted.diagnostics == ()

    del module.MODULE_METADATA
    missing_declaration = loader.discover_modules(
        [FakeEntryPoint("can-spam", module, dist_name="larcombe-compliance-can-spam")]
    )
    assert missing_declaration.modules == {}
    assert missing_declaration.diagnostics[0].reason == "metadata_missing"


def test_harness_rejects_module_without_official_or_any_sources() -> None:
    no_sources = _variant(sources=(), SOURCES=())
    with pytest.raises(AssertionError, match="sources"):
        assert_module_conforms(no_sources)
    unofficial = _variant(
        sources=(
            Source(id="S", title="T", url="https://e.test", publisher="P", official=False),
        ),
        SOURCES=(
            Source(id="S", title="T", url="https://e.test", publisher="P", official=False),
        ),
    )
    with pytest.raises(AssertionError, match="official"):
        assert_module_conforms(unofficial)


def test_fake_source_constant_is_valid_https() -> None:
    assert FAKE_SOURCE.official is True
    assert FAKE_SOURCE.url.startswith("https://")
