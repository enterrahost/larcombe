"""G3 unit checks: metadata registry, policy config, contact fields, CSV, pagination."""

from __future__ import annotations

import sys
import types

import pytest

from larcombe_contracts import Source
from larcombe_core import g3
from larcombe_core.compliance.modules import (
    build_module_metadata,
    get_module_metadata,
    load_registry,
    validate_policy_schema,
)

pytestmark = pytest.mark.gate_g3

_FAKE_SOURCES = (
    Source(
        id="FAKE-1",
        title="Fake source",
        url="https://example.test/source",
        publisher="Tests",
        official=True,
    ),
)


def _fake_protocol_module(namespace) -> types.SimpleNamespace | None:
    """Build a protocol-valid module object from a test namespace's declaration."""
    raw = getattr(namespace, "MODULE_METADATA", None)
    if not isinstance(raw, dict):
        return None
    required = {
        "id", "version", "jurisdictions", "strictness", "sticky_mark",
        "contract_version", "policy_schema",
    }
    if not required.issubset(raw):
        return None
    declared_sources = tuple(raw.get("sources") or raw.get("SOURCES") or _FAKE_SOURCES)
    return types.SimpleNamespace(
        id=raw["id"],
        version=raw["version"],
        jurisdictions=tuple(raw["jurisdictions"]),
        requires=frozenset(raw.get("requires", ())),
        sources=declared_sources,
        SOURCES=declared_sources,
        policy_schema=raw["policy_schema"],
        strictness=raw["strictness"],
        sticky_mark=raw["sticky_mark"],
        contract_version=raw["contract_version"],
        MODULE_METADATA=raw,
        assess=lambda ctx: None,
        content_guard=lambda ctx: None,
        on_event=lambda event: (),
        explain=lambda code: None,
    )


def test_first_party_modules_expose_expected_metadata() -> None:
    from larcombe_core.compliance.modules import available_modules

    modules = available_modules()
    can_spam = modules["can-spam"]
    assert can_spam.strictness == 10 and can_spam.sticky_mark is None
    assert can_spam.jurisdictions == ("US",)
    assert can_spam.contract_version == "1"
    assert set(can_spam.policy_schema["properties"]) == {
        "postal_address", "opt_out_line", "sender_name"
    }
    popia = modules["popia"]
    assert popia.strictness == 50 and popia.sticky_mark == "popia"
    assert popia.jurisdictions == ("ZA",)
    assert set(popia.policy_schema["properties"]) == {
        "legal_name", "postal_address", "opt_out_line",
        "registration_number", "sender_name",
    }
    assert get_module_metadata("popia") is not None
    assert get_module_metadata("popia", version="9.9.9") is None
    assert get_module_metadata("nope") is None
    assert get_module_metadata(None) is None


def _valid_metadata() -> dict:
    return {
        "id": "demo",
        "version": "1.2.3",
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


def test_metadata_validation_rejects_malformed_or_unsupported_values() -> None:
    clean = build_module_metadata(_valid_metadata())
    assert clean.id == "demo" and clean.strictness == 10
    bad_values = [
        None,
        [],
        {**_valid_metadata(), "id": ""},
        {**_valid_metadata(), "version": 3},
        {**_valid_metadata(), "jurisdictions": ()},
        {**_valid_metadata(), "jurisdictions": [1]},
        {**_valid_metadata(), "strictness": "10"},
        {**_valid_metadata(), "strictness": True},
        {**_valid_metadata(), "sticky_mark": ""},
        {**_valid_metadata(), "contract_version": "2"},
        {**_valid_metadata(), "extra": 1},
        {k: v for k, v in _valid_metadata().items() if k != "policy_schema"},
    ]
    for raw in bad_values:
        with pytest.raises(ValueError):
            build_module_metadata(raw)


@pytest.mark.parametrize(
    "schema",
    [
        None,
        {},
        {"type": "array"},
        {"type": "object", "additionalProperties": True},
        {"type": "object", "additionalProperties": False, "properties": {}},
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"a": {"type": "integer"}},
        },
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"a": {"type": "string", "maxLength": 0}},
        },
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"a": {"type": "string", "pattern": "x"}},
        },
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["missing"],
            "properties": {"a": {"type": "string"}},
        },
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"a": {"type": "string"}},
            "unevaluatedProperties": False,
        },
    ],
)
def test_policy_schema_subset_rejects_unsupported_schemas(schema) -> None:
    with pytest.raises(ValueError):
        validate_policy_schema(schema)


class _FakeEntryPoint:
    def __init__(
        self,
        module: str,
        *,
        name: str | None = None,
        dist_name: str | None = None,
        fail_load: bool = False,
    ) -> None:
        self.module = module
        self.value = f"{module}:get_module"
        self.name = name if name is not None else module.rsplit(".", 1)[-1]
        self.dist = (
            types.SimpleNamespace(name=dist_name) if dist_name is not None else None
        )
        self._fail = fail_load

    def load(self):
        if self._fail:
            raise ImportError("boom")
        module = sys.modules.get(self.module)
        return lambda: _fake_protocol_module(module) if module is not None else None


def test_registry_excludes_modules_with_missing_or_broken_metadata(monkeypatch) -> None:
    good = types.ModuleType("fake_good_module")
    good.MODULE_METADATA = _valid_metadata()
    missing = types.ModuleType("fake_missing_module")
    malformed = types.ModuleType("fake_malformed_module")
    malformed.MODULE_METADATA = {"id": "bad"}
    monkeypatch.setitem(sys.modules, "fake_good_module", good)
    monkeypatch.setitem(sys.modules, "fake_missing_module", missing)
    monkeypatch.setitem(sys.modules, "fake_malformed_module", malformed)
    registry = load_registry(
        [
            _FakeEntryPoint("fake_good_module", name="demo"),
            _FakeEntryPoint("fake_missing_module", name="missing"),
            _FakeEntryPoint("fake_malformed_module", name="bad"),
            _FakeEntryPoint("does.not.exist", name="absent"),
        ]
    )
    assert list(registry) == ["demo"]
    assert registry["demo"].version == "1.2.3"


def test_registry_rejects_entry_point_name_metadata_id_mismatch(monkeypatch) -> None:
    good = types.ModuleType("fake_good_module")
    good.MODULE_METADATA = _valid_metadata()
    monkeypatch.setitem(sys.modules, "fake_good_module", good)
    registry = load_registry([_FakeEntryPoint("fake_good_module", name="renamed")])
    assert registry == {}


def test_registry_excludes_duplicate_ids_entirely(monkeypatch) -> None:
    first = types.ModuleType("fake_duplicate_one")
    first.MODULE_METADATA = _valid_metadata()
    second = types.ModuleType("fake_duplicate_two")
    second.MODULE_METADATA = _valid_metadata()
    missing = types.ModuleType("fake_duplicate_missing")
    monkeypatch.setitem(sys.modules, "fake_duplicate_one", first)
    monkeypatch.setitem(sys.modules, "fake_duplicate_two", second)
    monkeypatch.setitem(sys.modules, "fake_duplicate_missing", missing)
    registry = load_registry(
        [
            _FakeEntryPoint("fake_duplicate_one", name="demo"),
            _FakeEntryPoint("fake_duplicate_two", name="demo"),
        ]
    )
    assert registry == {}
    # A duplicate whose second entry point is broken still poisons the id.
    poisoned = load_registry(
        [
            _FakeEntryPoint("fake_duplicate_one", name="demo"),
            _FakeEntryPoint("fake_duplicate_missing", name="demo"),
        ]
    )
    assert poisoned == {}
    # An unrelated valid id is unaffected by another id's conflict.
    other = types.ModuleType("fake_unrelated_module")
    other.MODULE_METADATA = {
        **_valid_metadata(), "id": "unrelated", "sticky_mark": None
    }
    monkeypatch.setitem(sys.modules, "fake_unrelated_module", other)
    mixed = load_registry(
        [
            _FakeEntryPoint("fake_duplicate_one", name="demo"),
            _FakeEntryPoint("fake_duplicate_two", name="demo"),
            _FakeEntryPoint("fake_unrelated_module", name="unrelated"),
        ]
    )
    assert list(mixed) == ["unrelated"]


def _first_party_metadata(module_id: str) -> dict:
    raw = _valid_metadata()
    raw.update(
        {
            "id": module_id,
            "strictness": 50 if module_id == "popia" else 10,
            "sticky_mark": "popia" if module_id == "popia" else None,
            "jurisdictions": ("ZA",) if module_id == "popia" else ("US",),
            "requires": (
                frozenset(
                    {
                        "ledger.one_shot", "ledger.never_mail", "ledger.consent",
                        "ledger.sticky_marking", "content.guard", "reply.intent",
                        "audit.append",
                    }
                )
                if module_id == "popia"
                else frozenset({"ledger.never_mail", "content.guard", "audit.append"})
            ),
            "sources": _FAKE_SOURCES,
            "SOURCES": _FAKE_SOURCES,
        }
    )
    return raw


@pytest.mark.parametrize(
    ("module_id", "dist_name"),
    [
        ("can-spam", "evil-compliance"),
        ("popia", "evil-compliance"),
        ("can-spam", None),
        ("popia", None),
    ],
)
def test_registry_rejects_reserved_first_party_ids_from_other_distributions(
    monkeypatch, module_id, dist_name
) -> None:
    module_name = f"fake_shadow_{module_id.replace('-', '_')}"
    shadow = types.ModuleType(module_name)
    shadow.MODULE_METADATA = _first_party_metadata(module_id)
    monkeypatch.setitem(sys.modules, module_name, shadow)
    registry = load_registry(
        [_FakeEntryPoint(module_name, name=module_id, dist_name=dist_name)]
    )
    assert registry == {}


def test_registry_accepts_reserved_ids_only_from_matching_first_party_distribution(
    monkeypatch,
) -> None:
    can_spam = types.ModuleType("fake_first_party_can_spam")
    can_spam.MODULE_METADATA = _first_party_metadata("can-spam")
    popia = types.ModuleType("fake_first_party_popia")
    popia.MODULE_METADATA = _first_party_metadata("popia")
    monkeypatch.setitem(sys.modules, "fake_first_party_can_spam", can_spam)
    monkeypatch.setitem(sys.modules, "fake_first_party_popia", popia)
    registry = load_registry(
        [
            _FakeEntryPoint(
                "fake_first_party_can_spam",
                name="can-spam",
                dist_name="larcombe-compliance-can-spam",
            ),
            _FakeEntryPoint(
                "fake_first_party_popia",
                name="popia",
                dist_name="Larcombe_Compliance_POPIA",
            ),
        ]
    )
    assert sorted(registry) == ["can-spam", "popia"]
    assert registry["popia"].sticky_mark == "popia"


@pytest.mark.parametrize("strictness", [-1, -10, -1000])
def test_metadata_rejects_negative_strictness(strictness) -> None:
    raw = _valid_metadata()
    raw["strictness"] = strictness
    with pytest.raises(ValueError, match="non-negative"):
        build_module_metadata(raw)


def test_policy_config_validation_trims_and_omits_empty_optionals() -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["a", "b"],
        "properties": {
            "a": {"type": "string", "maxLength": 5},
            "b": {"type": "string", "maxLength": 10},
            "c": {"type": "string", "maxLength": 3},
        },
    }
    config, errors = g3.validate_policy_config(
        schema, {"a": "  x  ", "b": "hello", "c": "   "}
    )
    assert errors == [] and config == {"a": "x", "b": "hello"}
    assert g3.validate_policy_config(schema, {"a": "x", "b": "y", "c": "long"})[1] == ["c"]
    assert g3.validate_policy_config(schema, {"a": "x", "b": "y", "extra": "z"})[1] == [
        "extra"
    ]
    assert g3.validate_policy_config(schema, {"a": "x", "b": "y", "c": 5})[1] == ["c"]
    assert g3.validate_policy_config(schema, {"a": "x", "b": " "})[1] == ["b"]
    assert g3.validate_policy_config(schema, {"a": "x"})[1] == ["b"]
    assert g3.validate_policy_config(schema, {"a": "toolong", "b": "y"})[1] == ["a"]
    assert g3.validate_policy_config(schema, {})[1] == ["a", "b"]
    assert g3.validate_policy_config(schema, [])[1] == ["config"]
    assert g3.validate_policy_config(schema, {"b": "y", "a": "x", "c": None})[1] == ["c"]


def test_policy_form_config_only_reads_schema_keys() -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": [],
        "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
    }
    payload = {"config_a": "x", "config_b": "", "other": "y", "config_zzz": "nope"}
    assert g3.policy_form_config(schema, payload) == {"a": "x", "b": ""}


def test_contact_email_and_field_validation() -> None:
    assert g3.validate_email("  Owner@ACME.Example ") == "owner@acme.example"
    for bad in (
        None, 5, "", "   ", "a", "@b", "a@", "a@@b", "a b@c", "@@", "x@y@z",
        "a" * 250 + "@b.example",
    ):
        assert g3.validate_email(bad) is None, bad
    fields, errors = g3.normalise_contact_fields(
        first_name="  Ann ", last_name="", company=" Acme ", country="za"
    )
    assert errors == []
    assert fields == {
        "first_name": "Ann", "last_name": None, "company": "Acme", "country": "ZA"
    }
    fields, errors = g3.normalise_contact_fields(
        first_name="x" * 201, last_name=3, company="ok", country="ZAF"
    )
    assert set(errors) == {"first_name", "last_name", "country"}
    assert fields["company"] == "ok"
    fields, errors = g3.normalise_contact_fields(country="1A")
    assert errors == ["country"] and fields["country"] is None
    fields, errors = g3.normalise_contact_fields(country=" ")
    assert errors == [] and fields["country"] is None


def test_notice_allowlist_and_config_hash() -> None:
    for notice in (
        "created", "updated", "deleted", "renamed", "policy_changed", "member_added",
        "member_removed", "policy_disabled", "already_member",
    ):
        assert g3.safe_notice(notice) == notice
    for bad in (None, "evil", "Created", "<script>", 5):
        assert g3.safe_notice(bad) is None
    first = g3.config_hash({"b": "two", "a": "one"})
    second = g3.config_hash({"a": "one", "b": "two"})
    assert first == second
    assert len(first) == 64
    assert first != g3.config_hash({"a": "one", "b": "three"})


def test_pagination_clamps_invalid_and_out_of_range_pages() -> None:
    assert g3.clamp_pagination(None, 60, 25) == {
        "page": 1, "pages": 3, "total": 60, "offset": 0, "limit": 25
    }
    assert g3.clamp_pagination("2", 60, 25)["offset"] == 25
    assert g3.clamp_pagination("999", 60, 25)["page"] == 3
    assert g3.clamp_pagination("0", 60, 25)["page"] == 1
    assert g3.clamp_pagination("-5", 60, 25)["page"] == 1
    assert g3.clamp_pagination("abc", 60, 25)["page"] == 1
    empty = g3.clamp_pagination("4", 0, 25)
    assert empty["page"] == 1 and empty["pages"] == 1 and empty["offset"] == 0
    assert g3.clamp_pagination("2", 25, 25)["page"] == 1


def test_csv_parser_handles_quotes_bom_blank_rows_and_headers() -> None:
    data = (
        "\ufeffEmail,First_Name,last_name,company,country\n"
        "A@Example.test,Ann,Smith,\"Acme, Inc.\",za\n"
        "\n"
        "b@example.test,Bob,,\"Multi\nLine\",US\n"
    ).encode("utf-8")
    rows = g3.parse_import_csv(data)
    assert [row.row for row in rows] == [1, 2]
    assert rows[0].values == {
        "email": "A@Example.test", "first_name": "Ann", "last_name": "Smith",
        "company": "Acme, Inc.", "country": "za",
    }
    assert rows[1].values["company"] == "Multi\nLine"
    valid, reason, email = g3.validate_import_row(rows[1])
    assert valid is not None and reason is None and email == "b@example.test"
    assert valid.company == "Multi\nLine" and valid.country == "US"
    assert g3.parse_import_csv(b"email,first_name\n") == []


def test_csv_parser_file_level_failures() -> None:
    cases = [
        (b"", "invalid_header"),
        (b"first_name\nA\n", "invalid_header"),
        (b"email,email\nA,B\n", "invalid_header"),
        (b"email,phone\nA,B\n", "invalid_header"),
        (b"email,first_name\n" + b"a@b.test,x\n" * 10_001, "too_many_rows"),
        (b"email\n\xff\xfe\n", "invalid_encoding"),
        (b"email\n" + b"a" * 200000 + b"\n", "invalid_csv"),
    ]
    for data, code in cases:
        with pytest.raises(g3.ImportFileError) as excinfo:
            g3.parse_import_csv(data)
        assert excinfo.value.code == code, data[:30]
    rows = g3.parse_import_csv(b"email,first_name\n" + b"a@b.test,x\n" * 500)
    assert len(rows) == 500


def test_csv_import_limits_and_html_display_rows() -> None:
    assert g3.MAX_IMPORT_ROWS == 10_000
    assert g3.MAX_IMPORT_BYTES == 10 * 1024 * 1024
    assert g3.MAX_IMPORT_REQUEST_BYTES == 12 * 1024 * 1024
    assert g3.IMPORT_DISPLAY_ROWS == 2000

    ten_thousand = b"email,first_name\n" + b"a@b.test,x\n" * 10_000
    rows = g3.parse_import_csv(ten_thousand)
    assert len(rows) == 10_000
    assert rows[0].row == 1 and rows[-1].row == 10_000
    with pytest.raises(g3.ImportFileError) as excinfo:
        g3.parse_import_csv(ten_thousand + b"a@b.test,x\n")
    assert excinfo.value.code == "too_many_rows"

    def report_row(number: int, status: str) -> dict:
        return {
            "row": number,
            "email": f"row-{number}@example.test",
            "status": status,
            "reason": None if status == "accepted" else "invalid_email",
        }

    small = [
        report_row(1, "accepted"), report_row(2, "rejected"),
        report_row(3, "duplicate"), report_row(4, "accepted"),
    ]
    assert g3.display_import_rows(small) == small
    exactly_limit = [report_row(i, "accepted") for i in range(1, 2001)]
    assert g3.display_import_rows(exactly_limit) == exactly_limit

    mixed = (
        [report_row(i, "rejected" if i % 4 == 0 else "accepted") for i in range(1, 2501)]
    )
    displayed = g3.display_import_rows(mixed)
    assert len(displayed) == 2000
    non_accepted = [row for row in mixed if row["status"] != "accepted"]
    assert len(non_accepted) == 625
    assert displayed[:625] == non_accepted
    assert [row["row"] for row in displayed[625:]] == [
        row["row"] for row in mixed if row["status"] == "accepted"
    ][:1375]
    assert all(row["status"] == "accepted" for row in displayed[625:])

    all_rejected = [report_row(i, "rejected") for i in range(1, 2101)]
    displayed = g3.display_import_rows(all_rejected)
    assert displayed == all_rejected[:2000]
    assert not any(row["status"] == "accepted" for row in displayed)


def test_csv_row_validation_reasons_and_order() -> None:
    def raw(**values) -> g3.RawImportRow:
        return g3.RawImportRow(row=1, email=values.get("email", ""), values=values)

    valid, reason, _ = g3.validate_import_row(g3.RawImportRow(1, "", None))
    assert valid is None and reason == "malformed_row"
    for missing in ("", "   ", "not-an-email", "a@", "@b"):
        valid, reason, _ = g3.validate_import_row(raw(email=missing))
        assert valid is None and reason == "invalid_email", missing
    valid, reason, email = g3.validate_import_row(raw(email=" a@b.test "))
    assert valid is not None and email == "a@b.test" and reason is None
    assert valid.first_name is None and valid.country is None
    valid, reason, _ = g3.validate_import_row(
        raw(email="a@b.test", first_name="x" * 201, country="BAD")
    )
    assert reason == "field_too_long"
    valid, reason, _ = g3.validate_import_row(
        raw(email="a@b.test", first_name="ok", country="BAD")
    )
    assert reason == "invalid_country"
    valid, reason, _ = g3.validate_import_row(
        raw(email="a@b.test", company="c" * 200, country="za")
    )
    assert valid is not None and valid.country == "ZA" and valid.company == "c" * 200
