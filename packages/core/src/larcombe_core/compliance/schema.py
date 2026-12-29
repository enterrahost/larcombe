"""Supported policy-config JSON-Schema subset shared by the G3/G4 validators (ADR 0005 §1)."""

from __future__ import annotations

from collections.abc import Mapping

_SCHEMA_KEYS = frozenset({"type", "additionalProperties", "required", "properties"})
_PROPERTY_KEYS = frozenset({"type", "maxLength"})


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
