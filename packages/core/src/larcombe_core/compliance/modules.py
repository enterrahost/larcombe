"""G3-compatible facade over the real G4 module loader (ADR 0006 §2).

G3 routes import ``available_modules`` / ``get_module_metadata`` from this
module. The real discovery, validation, capability negotiation and shadowing
rules live in :mod:`larcombe_core.compliance.loader`; this facade keeps the
shape of the G3 registry without duplicating any values or logic.
"""

from __future__ import annotations

from larcombe_core.compliance.loader import (
    ENTRY_POINT_GROUP,
    RESERVED_FIRST_PARTY_DISTRIBUTIONS,
    DiscoveryResult,
    LoadedModule,
    ModuleDiagnostic,
    available_modules,
    build_module_metadata,
    discover_modules,
    get_loaded_module,
    get_module_metadata,
    load_registry,
    record_module_observations,
)
from larcombe_core.compliance.schema import validate_policy_schema

__all__ = [
    "ENTRY_POINT_GROUP",
    "RESERVED_FIRST_PARTY_DISTRIBUTIONS",
    "DiscoveryResult",
    "LoadedModule",
    "ModuleDiagnostic",
    "available_modules",
    "build_module_metadata",
    "discover_modules",
    "get_loaded_module",
    "get_module_metadata",
    "load_registry",
    "record_module_observations",
    "validate_policy_schema",
]
