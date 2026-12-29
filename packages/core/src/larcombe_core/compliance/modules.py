"""G3 module metadata registry.

The registry reads the ``larcombe.compliance`` entry points, imports the module
named by each entry point and reads its ``MODULE_METADATA``. A module whose
metadata is missing, malformed or unsupported is simply not available: it is
excluded from policy creation and cannot be assigned to a list. This is the
only source of module versions, jurisdictions, strictness, sticky marks and
policy config schemas; no copy of those values lives in core.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

ENTRY_POINT_GROUP = "larcombe.compliance"
SUPPORTED_CONTRACT_VERSIONS = ("1",)
# First-party module ids are reserved to the first-party distributions that own
# them. A third-party distribution cannot shadow can-spam/popia by declaring an
# entry point with the same name.
RESERVED_FIRST_PARTY_DISTRIBUTIONS = {
    "can-spam": "larcombe-compliance-can-spam",
    "popia": "larcombe-compliance-popia",
}
_METADATA_KEYS = frozenset(
    {
        "id",
        "version",
        "jurisdictions",
        "strictness",
        "sticky_mark",
        "contract_version",
        "policy_schema",
    }
)
_SCHEMA_KEYS = frozenset({"type", "additionalProperties", "required", "properties"})
_PROPERTY_KEYS = frozenset({"type", "maxLength"})


@dataclass(frozen=True)
class ModuleMetadata:
    """Validated, immutable metadata for one compliance module."""

    id: str
    version: str
    jurisdictions: tuple[str, ...]
    strictness: int
    sticky_mark: str | None
    contract_version: str
    policy_schema: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        """Return the JSON/template-friendly representation exposed by the registry."""
        return {
            "id": self.id,
            "version": self.version,
            "jurisdictions": list(self.jurisdictions),
            "strictness": self.strictness,
            "sticky_mark": self.sticky_mark,
            "contract_version": self.contract_version,
            "policy_schema": self.policy_schema,
        }


def validate_policy_schema(schema: object) -> None:
    """Raise ``ValueError`` unless ``schema`` is in the supported JSON-Schema subset.

    Supported: ``type: "object"``, ``additionalProperties: false``, ``required``
    and ``properties`` whose values have ``type: "string"`` and optional
    positive integer ``maxLength``. Anything else is unsupported.
    """
    if not isinstance(schema, Mapping):
        raise ValueError("policy_schema must be an object")
    if set(schema) - _SCHEMA_KEYS:
        raise ValueError("policy_schema contains unsupported keywords")
    if schema.get("type") != "object":
        raise ValueError("policy_schema.type must be 'object'")
    if schema.get("additionalProperties") is not False:
        raise ValueError("policy_schema.additionalProperties must be false")
    properties = schema.get("properties")
    if not isinstance(properties, Mapping) or not properties:
        raise ValueError("policy_schema.properties must be a non-empty object")
    required = schema.get("required", [])
    if not isinstance(required, (list, tuple)):
        raise ValueError("policy_schema.required must be a list")
    if any(not isinstance(name, str) for name in required):
        raise ValueError("policy_schema.required entries must be strings")
    if len(set(required)) != len(required):
        raise ValueError("policy_schema.required contains duplicates")
    for name, spec in properties.items():
        if not isinstance(name, str) or not name:
            raise ValueError("policy_schema property names must be non-empty strings")
        if not isinstance(spec, Mapping):
            raise ValueError("policy_schema property specs must be objects")
        if set(spec) - _PROPERTY_KEYS:
            raise ValueError("policy_schema property contains unsupported keywords")
        if spec.get("type") != "string":
            raise ValueError("policy_schema properties must have type 'string'")
        if "maxLength" in spec:
            max_length = spec["maxLength"]
            if (
                not isinstance(max_length, int)
                or isinstance(max_length, bool)
                or max_length <= 0
            ):
                raise ValueError("policy_schema maxLength must be a positive integer")
    for name in required:
        if name not in properties:
            raise ValueError("policy_schema requires a property that is not declared")


def build_module_metadata(raw: object) -> ModuleMetadata:
    """Validate raw ``MODULE_METADATA`` and return ``ModuleMetadata`` or raise."""
    if not isinstance(raw, Mapping):
        raise ValueError("MODULE_METADATA must be a mapping")
    if set(raw) - _METADATA_KEYS:
        raise ValueError("MODULE_METADATA contains unknown keys")
    missing = _METADATA_KEYS - set(raw)
    if missing:
        raise ValueError(f"MODULE_METADATA is missing {sorted(missing)}")
    module_id = raw["id"]
    if not isinstance(module_id, str) or not module_id.strip():
        raise ValueError("MODULE_METADATA.id must be a non-empty string")
    version = raw["version"]
    if not isinstance(version, str) or not version.strip():
        raise ValueError("MODULE_METADATA.version must be a non-empty string")
    jurisdictions = raw["jurisdictions"]
    if (
        not isinstance(jurisdictions, (list, tuple))
        or not jurisdictions
        or any(not isinstance(item, str) or not item.strip() for item in jurisdictions)
    ):
        raise ValueError("MODULE_METADATA.jurisdictions must be non-empty strings")
    strictness = raw["strictness"]
    if (
        not isinstance(strictness, int)
        or isinstance(strictness, bool)
        or strictness < 0
    ):
        raise ValueError("MODULE_METADATA.strictness must be a non-negative integer")
    sticky_mark = raw["sticky_mark"]
    if sticky_mark is not None and (
        not isinstance(sticky_mark, str) or not sticky_mark.strip()
    ):
        raise ValueError("MODULE_METADATA.sticky_mark must be None or a non-empty string")
    contract_version = raw["contract_version"]
    if contract_version not in SUPPORTED_CONTRACT_VERSIONS:
        raise ValueError("MODULE_METADATA.contract_version is unsupported")
    validate_policy_schema(raw["policy_schema"])
    return ModuleMetadata(
        id=module_id,
        version=version,
        jurisdictions=tuple(jurisdictions),
        strictness=strictness,
        sticky_mark=sticky_mark,
        contract_version=contract_version,
        policy_schema=raw["policy_schema"],
    )


def _installed_entry_points() -> Iterable[Any]:
    found = importlib.metadata.entry_points()
    if hasattr(found, "select"):
        return found.select(group=ENTRY_POINT_GROUP)
    return found.get(ENTRY_POINT_GROUP, [])


def _normalise_distribution_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _distribution_name(entry_point: Any) -> str | None:
    dist = getattr(entry_point, "dist", None)
    name = getattr(dist, "name", None)
    if not isinstance(name, str) or not name.strip():
        return None
    return name


def _entry_point_allowed(entry_point: Any, metadata: ModuleMetadata) -> bool:
    """Fail-closed admission checks for one loaded entry point."""
    entry_name = getattr(entry_point, "name", None)
    if not isinstance(entry_name, str) or entry_name != metadata.id:
        return False
    reserved_distribution = RESERVED_FIRST_PARTY_DISTRIBUTIONS.get(metadata.id)
    if reserved_distribution is not None:
        actual = _distribution_name(entry_point)
        if actual is None:
            return False
        if _normalise_distribution_name(actual) != _normalise_distribution_name(
            reserved_distribution
        ):
            return False
    return True


def load_registry(entry_points: Iterable[Any] | None = None) -> dict[str, ModuleMetadata]:
    """Load available modules keyed by id.

    ``entry_points`` may be supplied by tests (any objects with ``load()`` and
    an importable module target). Entry points that fail to import, or whose
    module lacks valid metadata, are silently excluded.

    Shadowing is fail-closed: the metadata id must equal the entry point name,
    a duplicated entry point name/id makes that id unavailable entirely (no
    first-wins), and the first-party ids ``can-spam``/``popia`` are only
    accepted from their first-party distributions.
    """
    registry: dict[str, ModuleMetadata] = {}
    seen_names: set[str] = set()
    conflicted: set[str] = set()
    source = _installed_entry_points() if entry_points is None else entry_points
    for entry_point in source:
        entry_name = getattr(entry_point, "name", None)
        if not isinstance(entry_name, str) or not entry_name:
            continue
        if entry_name in seen_names:
            # Duplicate id: exclude the conflicting id entirely rather than
            # silently keeping the first entry point.
            conflicted.add(entry_name)
            registry.pop(entry_name, None)
            continue
        seen_names.add(entry_name)
        try:
            loaded = entry_point.load()
            module_name = getattr(entry_point, "module", None)
            if not module_name:
                value = getattr(entry_point, "value", "")
                module_name = value.split(":", 1)[0] if isinstance(value, str) else ""
            if not module_name:
                module_name = getattr(loaded, "__module__", "")
            module = importlib.import_module(module_name)
            metadata = build_module_metadata(getattr(module, "MODULE_METADATA", None))
        except Exception:
            continue
        if metadata.id in conflicted:
            continue
        if not _entry_point_allowed(entry_point, metadata):
            continue
        registry[metadata.id] = metadata
    return registry


def available_modules() -> dict[str, ModuleMetadata]:
    """Return the currently available module metadata keyed by id."""
    return load_registry()


def get_module_metadata(
    module_id: object, *, version: object | None = None
) -> ModuleMetadata | None:
    """Resolve an available module, optionally pinned to a version, or None."""
    if not isinstance(module_id, str) or not module_id:
        return None
    metadata = load_registry().get(module_id)
    if metadata is None:
        return None
    if version is not None and metadata.version != version:
        return None
    return metadata
