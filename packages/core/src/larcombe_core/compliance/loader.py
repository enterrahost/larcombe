"""Real compliance module loader (ADR 0006 §2).

Discovery reads the ``larcombe.compliance`` entry points, loads the callable
(or class) and validates the resulting module object against the frozen
contract. Modules are loaded in-process; an invalid, shadowing or capability-
starved module is unavailable with a safe diagnostic and never partially loads.
There is no fallback to another module, and an unavailable module can never be
used to create or assess a policy.

This module is also the single source of the G3-compatible metadata facade:
``load_registry`` / ``available_modules`` / ``get_module_metadata`` expose
validated :class:`larcombe_contracts.ModuleMetadata` values.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_contracts import (
    CONTRACT_VERSION,
    CORE_CAPABILITIES,
    MESSAGE_KINDS,
    ModuleMetadata,
    Source,
)
from larcombe_core.audit import write_audit
from larcombe_core.compliance.schema import validate_policy_schema

ENTRY_POINT_GROUP = "larcombe.compliance"
RESERVED_FIRST_PARTY_DISTRIBUTIONS = {
    "can-spam": "larcombe-compliance-can-spam",
    "popia": "larcombe-compliance-popia",
}
_METADATA_KEYS = frozenset(
    {
        "id",
        "version",
        "jurisdictions",
        "requires",
        "strictness",
        "sticky_mark",
        "contract_version",
        "policy_schema",
        "sources",
        "SOURCES",
        "unsubscribe_link",
        "unsubscribe_wording",
    }
)
_METHODS = ("assess", "content_guard", "on_event", "explain")


class ModuleInvalid(ValueError):
    """A module failed validation; the message is a safe diagnostic reason."""


@dataclass(frozen=True)
class ModuleDiagnostic:
    """Safe description of an unavailable entry point (never contains secrets)."""

    entry_point: str | None
    module_id: str | None
    reason: str


@dataclass(frozen=True)
class LoadedModule:
    """A validated module object plus its authoritative metadata."""

    metadata: ModuleMetadata
    module: Any
    entry_point: str
    distribution: str | None


@dataclass(frozen=True)
class DiscoveryResult:
    """Available modules keyed by id plus diagnostics for rejected entries."""

    modules: dict[str, LoadedModule]
    diagnostics: tuple[ModuleDiagnostic, ...]


def _normalise_distribution_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _distribution_name(entry_point: Any) -> str | None:
    dist = getattr(entry_point, "dist", None)
    name = getattr(dist, "name", None)
    if not isinstance(name, str) or not name.strip():
        return None
    return name


def _coerce_source(raw: object, *, allow_mapping: bool) -> Source:
    if isinstance(raw, Source):
        return raw
    if allow_mapping and isinstance(raw, Mapping):
        try:
            return Source(**dict(raw))
        except TypeError as exc:
            raise ValueError("source_invalid: bad fields") from exc
    raise ValueError("source_invalid: not a Source")


def validate_unsubscribe_attrs(link: object, wording: object) -> tuple[dict[str, str], str | None]:
    """Validate optional G6 module attrs; absent/invalid fail closed at load."""
    if link is None:
        link_map: dict[str, str] = {}
    elif isinstance(link, Mapping):
        link_map = {}
        for kind, mode in link.items():
            if kind not in MESSAGE_KINDS:
                raise ValueError("unsubscribe_link_invalid: unknown message kind")
            if mode not in ("required", "allowed", "forbidden"):
                raise ValueError("unsubscribe_link_invalid: unknown mode")
            link_map[kind] = mode
    else:
        raise ValueError("unsubscribe_link_invalid: must be a mapping")
    if wording is None:
        return link_map, None
    if not isinstance(wording, str) or not 1 <= len(wording) <= 500:
        raise ValueError("unsubscribe_wording_invalid")
    if wording.count("{url}") != 1:
        raise ValueError("unsubscribe_wording_invalid")
    rest = wording.replace("{url}", "")
    if "{" in rest or "}" in rest:
        raise ValueError("unsubscribe_wording_invalid")
    if any(ch in wording for ch in ("<", ">", "@")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in wording
    ):
        raise ValueError("unsubscribe_wording_invalid")
    return link_map, wording


def _normalise_sources(value: object, *, allow_mapping: bool) -> tuple[Source, ...]:
    if not isinstance(value, (tuple, list)) or not value:
        raise ValueError("sources_empty")
    sources = tuple(_coerce_source(item, allow_mapping=allow_mapping) for item in value)
    seen: set[str] = set()
    for source in sources:
        if not isinstance(source.id, str) or not source.id.strip():
            raise ValueError("source_invalid: empty id")
        if not isinstance(source.title, str) or not source.title.strip():
            raise ValueError(f"source_invalid: empty title for {source.id}")
        if not isinstance(source.publisher, str) or not source.publisher.strip():
            raise ValueError(f"source_invalid: empty publisher for {source.id}")
        if not isinstance(source.url, str):
            raise ValueError(f"source_url_invalid: {source.id}")
        parsed = urlsplit(source.url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError(f"source_url_invalid: {source.id}")
        if not isinstance(source.official, bool):
            raise ValueError(f"source_invalid: official flag for {source.id}")
        if source.id in seen:
            raise ValueError(f"source_id_duplicate: {source.id}")
        seen.add(source.id)
    if not any(source.official for source in sources):
        raise ValueError("sources_no_official")
    return sources


def _as_string_tuple(value: object, *, lab: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)) or not value:
        raise ValueError(f"invalid_metadata: {lab} must be a non-empty tuple/list")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ValueError(f"invalid_metadata: {lab} entries must be non-empty strings")
    return tuple(value)


def _as_requires(value: object) -> frozenset[str]:
    if not isinstance(value, (set, frozenset, tuple, list)):
        raise ValueError("invalid_metadata: requires must be a set/frozenset/tuple")
    if any(not isinstance(item, str) for item in value):
        raise ValueError("invalid_metadata: requires entries must be strings")
    return frozenset(value)


def build_module_metadata(raw: object) -> ModuleMetadata:
    """Validate a G3-compatible ``MODULE_METADATA`` declaration and normalise it.

    The original G3 keys are required; G4 declarations may additionally carry
    ``requires`` and ``sources``/``SOURCES``. Unknown keys are rejected.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("MODULE_METADATA must be a mapping")
    if set(raw) - _METADATA_KEYS:
        raise ValueError("MODULE_METADATA contains unknown keys")
    for key in (
        "id",
        "version",
        "jurisdictions",
        "strictness",
        "sticky_mark",
        "contract_version",
        "policy_schema",
    ):
        if key not in raw:
            raise ValueError(f"MODULE_METADATA is missing {key!r}")
    module_id = raw["id"]
    if not isinstance(module_id, str) or not module_id.strip():
        raise ValueError("MODULE_METADATA.id must be a non-empty string")
    version = raw["version"]
    if not isinstance(version, str) or not version.strip():
        raise ValueError("MODULE_METADATA.version must be a non-empty string")
    jurisdictions = _as_string_tuple(raw["jurisdictions"], lab="jurisdictions")
    requires = _as_requires(raw["requires"]) if "requires" in raw else frozenset()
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
    if contract_version not in (CONTRACT_VERSION,):
        raise ValueError("MODULE_METADATA.contract_version is unsupported")
    validate_policy_schema(raw["policy_schema"])

    sources: tuple[Source, ...] = ()
    if "sources" in raw or "SOURCES" in raw:
        declared_sources: tuple[Source, ...] | None = None
        if "sources" in raw:
            declared_sources = _normalise_sources(raw["sources"], allow_mapping=True)
        if "SOURCES" in raw:
            so_sources = _normalise_sources(raw["SOURCES"], allow_mapping=True)
            if declared_sources is not None and so_sources != declared_sources:
                raise ValueError("MODULE_METADATA sources and SOURCES differ")
            declared_sources = so_sources
        assert declared_sources is not None
        sources = declared_sources
    link_map, wording = validate_unsubscribe_attrs(
        raw.get("unsubscribe_link"), raw.get("unsubscribe_wording")
    )
    return ModuleMetadata(
        id=module_id,
        version=version,
        jurisdictions=jurisdictions,
        requires=requires,
        sources=sources,
        policy_schema=raw["policy_schema"],
        strictness=strictness,
        sticky_mark=sticky_mark,
        contract_version=contract_version,
        unsubscribe_link=link_map,
        unsubscribe_wording=wording,
    )


def _installed_entry_points() -> Iterable[Any]:
    found = importlib.metadata.entry_points()
    if hasattr(found, "select"):
        return found.select(group=ENTRY_POINT_GROUP)
    return found.get(ENTRY_POINT_GROUP, [])


_MISSING = object()


def _validate_module(
    obj: object, *, entry_name: str, declaration: object = _MISSING
) -> ModuleMetadata:
    """Validate one loaded object, returning authoritative metadata or raising."""
    if obj is None:
        raise ModuleInvalid("not_a_module")
    module_id = getattr(obj, "id", _MISSING)
    if not isinstance(module_id, str) or not module_id.strip():
        raise ModuleInvalid("invalid_metadata: id")
    if module_id != entry_name:
        raise ModuleInvalid(
            f"entry_name_mismatch: entry point {entry_name!r} exposes id {module_id!r}"
        )
    version = getattr(obj, "version", _MISSING)
    if not isinstance(version, str) or not version.strip():
        raise ModuleInvalid("invalid_metadata: version")
    raw_contract = getattr(obj, "contract_version", _MISSING)
    if raw_contract not in (CONTRACT_VERSION,):
        raise ModuleInvalid(f"contract_version_unsupported: {raw_contract!r}")
    try:
        jurisdictions = _as_string_tuple(
            getattr(obj, "jurisdictions", _MISSING), lab="jurisdictions"
        )
    except ValueError as exc:
        raise ModuleInvalid(str(exc)) from None
    try:
        requires = _as_requires(getattr(obj, "requires", _MISSING))
    except ValueError as exc:
        raise ModuleInvalid(str(exc)) from None
    missing_capabilities = sorted(requires - CORE_CAPABILITIES)
    if missing_capabilities:
        raise ModuleInvalid(
            "capability_missing: " + ", ".join(missing_capabilities)
        )
    strictness = getattr(obj, "strictness", _MISSING)
    if (
        not isinstance(strictness, int)
        or isinstance(strictness, bool)
        or strictness < 0
    ):
        raise ModuleInvalid("invalid_metadata: strictness must be a non-negative integer")
    sticky_mark = getattr(obj, "sticky_mark", _MISSING)
    if sticky_mark is not _MISSING and sticky_mark is not None and (
        not isinstance(sticky_mark, str) or not sticky_mark.strip()
    ):
        raise ModuleInvalid("invalid_metadata: sticky_mark")
    if sticky_mark is _MISSING:
        raise ModuleInvalid("invalid_metadata: missing sticky_mark")
    for method in _METHODS:
        if not callable(getattr(obj, method, None)):
            raise ModuleInvalid(f"missing_method: {method}")
    policy_schema = getattr(obj, "policy_schema", _MISSING)
    try:
        validate_policy_schema(policy_schema)
    except ValueError as exc:
        raise ModuleInvalid(f"invalid_policy_schema: {exc}") from None
    raw_sources = getattr(obj, "sources", _MISSING)
    raw_so_sources = getattr(obj, "SOURCES", _MISSING)
    try:
        sources = _normalise_sources(raw_sources, allow_mapping=False)
        so_sources = _normalise_sources(raw_so_sources, allow_mapping=False)
    except ValueError as exc:
        raise ModuleInvalid(str(exc)) from None
    if sources != so_sources:
        raise ModuleInvalid("sources_not_equal")
    try:
        link_map, link_wording = validate_unsubscribe_attrs(
            getattr(obj, "unsubscribe_link", None),
            getattr(obj, "unsubscribe_wording", None),
        )
    except ValueError as exc:
        raise ModuleInvalid(str(exc)) from None
    metadata = ModuleMetadata(
        id=module_id,
        version=version,
        jurisdictions=jurisdictions,
        requires=requires,
        sources=sources,
        policy_schema=policy_schema,
        strictness=strictness,
        sticky_mark=sticky_mark,
        contract_version=raw_contract,
        unsubscribe_link=link_map,
        unsubscribe_wording=link_wording,
    )
    _check_declaration(
        obj,
        metadata,
        first_party=module_id in RESERVED_FIRST_PARTY_DISTRIBUTIONS,
        declaration=declaration,
    )
    return metadata


def _check_declaration(
    obj: object,
    metadata: ModuleMetadata,
    *,
    first_party: bool,
    declaration: object = _MISSING,
) -> None:
    if declaration is _MISSING:
        raw = getattr(obj, "MODULE_METADATA", None)
    else:
        raw = declaration
    if raw is None:
        if first_party:
            raise ModuleInvalid("metadata_missing")
        return
    try:
        declared = build_module_metadata(raw)
    except ValueError as exc:
        raise ModuleInvalid(f"metadata_mismatch: {exc}") from None
    if first_party:
        if not isinstance(raw, Mapping) or "requires" not in raw:
            raise ModuleInvalid("metadata_mismatch: first-party requires missing")
        if "sources" not in raw and "SOURCES" not in raw:
            raise ModuleInvalid("metadata_mismatch: first-party sources missing")
    mismatch = (
        declared.id != metadata.id
        or declared.version != metadata.version
        or declared.jurisdictions != metadata.jurisdictions
        or declared.strictness != metadata.strictness
        or declared.sticky_mark != metadata.sticky_mark
        or declared.contract_version != metadata.contract_version
        or dict(declared.policy_schema) != dict(metadata.policy_schema)
    )
    if not mismatch and "requires" in raw:
        mismatch = declared.requires != metadata.requires
    if not mismatch and "sources" in raw:
        mismatch = declared.sources != metadata.sources
    if not mismatch and "SOURCES" in raw:
        mismatch = declared.sources != metadata.sources
    if not mismatch and "unsubscribe_link" in raw:
        mismatch = declared.unsubscribe_link != metadata.unsubscribe_link
    if not mismatch and "unsubscribe_wording" in raw:
        mismatch = declared.unsubscribe_wording != metadata.unsubscribe_wording
    if first_party and (metadata.unsubscribe_link or metadata.unsubscribe_wording):
        if "unsubscribe_link" not in raw or "unsubscribe_wording" not in raw:
            mismatch = True
    if mismatch:
        raise ModuleInvalid("metadata_mismatch")


def discover_modules(entry_points: Iterable[Any] | None = None) -> DiscoveryResult:
    """Discover and validate every entry point, returning modules and diagnostics."""
    points = list(_installed_entry_points() if entry_points is None else entry_points)
    name_counts: Counter[str] = Counter()
    for entry_point in points:
        name = getattr(entry_point, "name", None)
        if isinstance(name, str) and name:
            name_counts[name] += 1
    modules: dict[str, LoadedModule] = {}
    diagnostics: list[ModuleDiagnostic] = []
    for entry_point in points:
        name = getattr(entry_point, "name", None)
        if not isinstance(name, str) or not name:
            diagnostics.append(
                ModuleDiagnostic(None, None, "entry_point_name_invalid")
            )
            continue
        if name_counts[name] > 1:
            diagnostics.append(ModuleDiagnostic(name, None, "duplicate_id"))
            continue
        reserved_distribution = RESERVED_FIRST_PARTY_DISTRIBUTIONS.get(name)
        distribution = _distribution_name(entry_point)
        if reserved_distribution is not None:
            if distribution is None or _normalise_distribution_name(
                distribution
            ) != _normalise_distribution_name(reserved_distribution):
                diagnostics.append(
                    ModuleDiagnostic(name, name, "reserved_first_party_id")
                )
                continue
        try:
            loaded = entry_point.load()
            candidate = loaded
            if isinstance(loaded, type):
                candidate = loaded()
            elif callable(loaded):
                candidate = loaded()
                if isinstance(candidate, type):
                    candidate = candidate()
        except Exception as exc:
            diagnostics.append(
                ModuleDiagnostic(
                    name, None, f"entry_point_load_failed: {type(exc).__name__}"
                )
            )
            continue
        declaration: object = _MISSING
        module_name = getattr(entry_point, "module", None)
        if not module_name:
            value = getattr(entry_point, "value", "")
            module_name = value.split(":", 1)[0] if isinstance(value, str) else ""
        if module_name:
            try:
                namespace = importlib.import_module(module_name)
            except Exception:
                namespace = None
            if namespace is not None and hasattr(namespace, "MODULE_METADATA"):
                declaration = namespace.MODULE_METADATA
        try:
            metadata = _validate_module(
                candidate, entry_name=name, declaration=declaration
            )
        except ModuleInvalid as exc:
            candidate_id = getattr(candidate, "id", None)
            diagnostics.append(
                ModuleDiagnostic(
                    name,
                    candidate_id if isinstance(candidate_id, str) else None,
                    str(exc),
                )
            )
            continue
        except Exception as exc:
            diagnostics.append(
                ModuleDiagnostic(
                    name, None, f"module_validation_failed: {type(exc).__name__}"
                )
            )
            continue
        if metadata.id in modules:
            modules.pop(metadata.id, None)
            diagnostics.append(ModuleDiagnostic(name, metadata.id, "duplicate_id"))
            continue
        modules[metadata.id] = LoadedModule(
            metadata=metadata,
            module=candidate,
            entry_point=name,
            distribution=distribution,
        )
    return DiscoveryResult(modules=modules, diagnostics=tuple(diagnostics))


def load_registry(
    entry_points: Iterable[Any] | None = None,
) -> dict[str, ModuleMetadata]:
    """Return metadata for every available module keyed by module id."""
    result = discover_modules(entry_points)
    return {module_id: loaded.metadata for module_id, loaded in result.modules.items()}


def available_modules() -> dict[str, ModuleMetadata]:
    """Return the currently available module metadata keyed by id."""
    return load_registry()


def get_module_metadata(
    module_id: object, *, version: object | None = None
) -> ModuleMetadata | None:
    """Resolve an available module's metadata, optionally pinned to a version."""
    loaded = get_loaded_module(module_id, version=version)
    return loaded.metadata if loaded is not None else None


def get_loaded_module(
    module_id: object,
    *,
    version: object | None = None,
    entry_points: Iterable[Any] | None = None,
) -> LoadedModule | None:
    """Resolve an available module object plus metadata, optionally pinned to a version."""
    if not isinstance(module_id, str) or not module_id:
        return None
    if version is not None and not isinstance(version, str):
        return None
    result = discover_modules(entry_points)
    loaded = result.modules.get(module_id)
    if loaded is None:
        return None
    if version is not None and loaded.metadata.version != version:
        return None
    return loaded


def can_read_global_audit(engine: Engine) -> bool:
    """Whether the connection can see global (tenant-less) audit rows.

    Global rows are hidden by RLS from non-SUPERUSER/non-BYPASSRLS roles, so
    the observation comparison is only possible with a privileged connection.
    """
    try:
        with engine.connect() as conn:
            value = conn.execute(
                text(
                    "SELECT (rolsuper OR rolbypassrls) FROM pg_roles "
                    "WHERE rolname = current_user"
                )
            ).scalar()
            return bool(value)
    except Exception:
        return False


def _last_observation(session: Session, module_id: str) -> dict[str, Any] | None:
    raw = session.execute(
        text(
            "SELECT after_json FROM audit_log WHERE tenant_id IS NULL "
            "AND action = 'module.observed' AND target_id = :id "
            "ORDER BY id DESC LIMIT 1"
        ),
        {"id": module_id},
    ).scalar()
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None
    return None


def record_module_observations(
    engine: Engine,
    *,
    entry_points: Iterable[Any] | None = None,
    discovery: DiscoveryResult | None = None,
) -> list[str]:
    """Write one global ``module.observed`` row per new/changed available module.

    Requires a connection that can read global audit rows; otherwise no rows
    are written and an empty list is returned. Unchanged inventory writes
    nothing. Returns the ids observed in this call.
    """
    if not can_read_global_audit(engine):
        return []
    result = discovery if discovery is not None else discover_modules(entry_points)
    written: list[str] = []
    with Session(engine) as session:
        for module_id, loaded in result.modules.items():
            metadata = loaded.metadata
            previous = _last_observation(session, module_id)
            if (
                previous is not None
                and previous.get("module_version") == metadata.version
                and previous.get("module_contract_version") == metadata.contract_version
            ):
                continue
            write_audit(
                session,
                actor_type="system",
                action="module.observed",
                target_type="module",
                target_id=module_id,
                after={
                    "module_id": metadata.id,
                    "module_version": metadata.version,
                    "module_contract_version": metadata.contract_version,
                    "source_count": len(metadata.sources),
                },
            )
            written.append(module_id)
        session.commit()
    return written
