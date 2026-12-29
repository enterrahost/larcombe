"""Explicit, audited policy module-version upgrade path (ADR 0006 §2)."""

from __future__ import annotations

import uuid

from larcombe_core import clock
from larcombe_core.audit import write_audit
from larcombe_core.compliance import loader as loader_module
from larcombe_core.db.models import CompliancePolicy


def upgrade_policy(
    repository,
    policy_id: object,
    to_version: str,
    *,
    entry_points=None,
    actor_type: str = "system",
    actor_id: str | None = None,
) -> CompliancePolicy:
    """Move one policy to an available target module version.

    Refuses a disabled policy, an unavailable target, a strictness decrease, a
    sticky-mark change, or config that no longer validates against the target
    schema. Never rewrites config, lists or ledgers; writes a tenant
    ``policy.module_upgrade`` audit row with before/after hashes and metadata.
    """
    from larcombe_core import g3

    try:
        policy_uuid = uuid.UUID(str(policy_id))
    except (TypeError, ValueError):
        raise ValueError("invalid policy id") from None
    policy = repository.get(CompliancePolicy, policy_uuid)
    if policy is None:
        raise LookupError("policy not found")
    if policy.disabled_at is not None:
        raise ValueError("policy_disabled")
    loaded = loader_module.get_loaded_module(
        policy.module_id, version=to_version, entry_points=entry_points
    )
    if loaded is None:
        raise ValueError("module_unavailable")
    metadata = loaded.metadata
    if metadata.id != policy.module_id:
        raise ValueError("module_mismatch")
    if metadata.strictness < policy.strictness:
        raise ValueError("strictness_downgrade_refused")
    if metadata.sticky_mark != policy.sticky_mark:
        raise ValueError("sticky_mark_change_refused")
    config = dict(policy.config_json or {})
    _normalised, errors = g3.validate_policy_config(metadata.policy_schema, config)
    if errors:
        raise ValueError("invalid_policy_config")
    before = {
        "policy_id": str(policy.id),
        "module_id": policy.module_id,
        "module_version": policy.module_version,
        "module_contract_version": policy.module_contract_version,
        "strictness": policy.strictness,
        "mark": policy.sticky_mark,
        "config_hash": g3.config_hash(config),
    }
    after = {
        "policy_id": str(policy.id),
        "module_id": metadata.id,
        "module_version": metadata.version,
        "module_contract_version": metadata.contract_version,
        "strictness": metadata.strictness,
        "mark": policy.sticky_mark,
        "config_hash": g3.config_hash(config),
    }
    repository.update(
        CompliancePolicy,
        policy.id,
        module_version=metadata.version,
        module_contract_version=metadata.contract_version,
        strictness=metadata.strictness,
        updated_at=clock.now(),
    )
    write_audit(
        repository.session,
        tenant_id=repository.tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="policy.module_upgrade",
        target_type="policy",
        target_id=str(policy.id),
        before=before,
        after=after,
    )
    repository.session.commit()
    repository.session.refresh(policy)
    return policy
