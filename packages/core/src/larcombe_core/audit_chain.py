"""Audit hash chain: key ring, canonical row, init, verify, export and anchors (ADR 0009 §2)."""

from __future__ import annotations

import hmac
import ipaddress
import json
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_core import clock
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.secret_files import decode_key, read_secret_value

GENESIS = b"\x00" * 32
HASH_KEY_VERSION_DEFAULT = 1
ROW_FIELDS = (
    "id", "tenant_id", "actor_type", "actor_id", "action", "target_type",
    "target_id", "before_json", "after_json", "reason", "request_id", "ip",
    "user_agent", "created_at",
)
CANONICAL_FIELDS = ROW_FIELDS


class AuditChainError(RuntimeError):
    """Secret-free audit-chain configuration/verification error."""


class AuditChainUninitialized(AuditChainError):
    """Raised by write_audit when the audit chain has not been initialized."""


class AuditKeyRing:
    """Active audit HMAC key plus retained previous versions for verification."""

    def __init__(self, keys: Mapping[int, bytes], current_version: int) -> None:
        if not keys or current_version not in keys:
            raise AuditChainError("audit key ring has no current key")
        for version, key in keys.items():
            if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
                raise AuditChainError("audit key version must be a positive integer")
            if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
                raise AuditChainError("audit key must be 32 bytes")
        if len(set(bytes(k) for k in keys.values())) != len(keys):
            raise AuditChainError("audit key versions must be distinct")
        self._keys = {int(v): bytes(k) for v, k in keys.items()}
        self.current_version = int(current_version)

    @property
    def current_key(self) -> bytes:
        return self._keys[self.current_version]

    @property
    def versions(self) -> tuple[int, ...]:
        return tuple(sorted(self._keys))

    def key(self, version: int) -> bytes:
        try:
            return self._keys[int(version)]
        except (KeyError, ValueError, TypeError):
            raise AuditChainError(f"unknown audit key version {version!r}") from None

    @classmethod
    def from_settings(cls, settings: Any = None) -> AuditKeyRing:
        if settings is None:
            from larcombe_core.config import Settings

            settings = Settings()
        current_text = read_secret_value(
            settings, value_attr="audit_key", file_attr="audit_key_file",
            setting_name="LARCOMBE_AUDIT_KEY",
        )
        if current_text is None:
            raise AuditChainError("LARCOMBE_AUDIT_KEY is not set")
        current_version = int(getattr(settings, "audit_key_version", 1) or 1)
        keys: dict[int, bytes] = {
            current_version: decode_key(current_text, setting="LARCOMBE_AUDIT_KEY")
        }
        previous_text = read_secret_value(
            settings, value_attr="audit_previous_keys",
            file_attr="audit_previous_keys_file",
            setting_name="LARCOMBE_AUDIT_PREVIOUS_KEYS",
        )
        if previous_text is not None:
            try:
                previous = json.loads(previous_text)
            except ValueError:
                raise AuditChainError(
                    "LARCOMBE_AUDIT_PREVIOUS_KEYS must be a JSON object"
                ) from None
            if not isinstance(previous, dict):
                raise AuditChainError("LARCOMBE_AUDIT_PREVIOUS_KEYS must be a JSON object")
            for version_text, encoded in previous.items():
                try:
                    version = int(version_text)
                except (TypeError, ValueError):
                    raise AuditChainError("audit previous key versions must be integers") from None
                if version in keys:
                    raise AuditChainError(f"duplicate audit key version {version}")
                if not isinstance(encoded, str):
                    raise AuditChainError("audit previous keys must be base64 strings")
                keys[version] = decode_key(
                    encoded, setting=f"LARCOMBE_AUDIT_PREVIOUS_KEYS[{version}]"
                )
        return cls(keys, current_version)

    def __repr__(self) -> str:
        return f"AuditKeyRing(current_version={self.current_version}, versions={self.versions})"


_AUDIT_RING: AuditKeyRing | None = None


def configure_audit_ring(ring: AuditKeyRing | None) -> None:
    global _AUDIT_RING
    _AUDIT_RING = ring


def get_audit_ring() -> AuditKeyRing:
    global _AUDIT_RING
    if _AUDIT_RING is None:
        _AUDIT_RING = AuditKeyRing.from_settings()
    return _AUDIT_RING


def chain_key_for(tenant_id: UUID | str | None) -> str:
    if tenant_id is None:
        return "global"
    return f"tenant:{uuid.UUID(str(tenant_id))}"


def _json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)) and not isinstance(value, bool):
        return value
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditChainError("audit snapshot object keys must be strings")
            out[key] = _json_value(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, float):
        raise AuditChainError("audit snapshots must not contain floating-point numbers")
    raise AuditChainError(f"unsupported audit snapshot value type {type(value).__name__}")


def canonical_row(row: Mapping[str, Any]) -> bytes:
    """Serialize the ADR 0009 canonical row; fail closed on unexpected shapes."""
    missing = set(CANONICAL_FIELDS) - set(row)
    extra = set(row) - set(CANONICAL_FIELDS)
    if missing or extra:
        raise AuditChainError("audit row fields do not match the canonical field set")
    row_id = row["id"]
    if isinstance(row_id, bool) or not isinstance(row_id, int):
        raise AuditChainError("audit id must be an integer")
    tenant = row["tenant_id"]
    if tenant is not None:
        try:
            tenant = str(uuid.UUID(str(tenant)))
        except (ValueError, TypeError):
            raise AuditChainError("audit tenant_id must be a UUID or null") from None
    for field in (
        "actor_type", "actor_id", "action", "target_type", "target_id", "reason",
        "request_id", "user_agent",
    ):
        value = row[field]
        if value is not None and not isinstance(value, str):
            raise AuditChainError(f"audit {field} must be a string or null")
    before = _json_value(row["before_json"])
    after = _json_value(row["after_json"])
    ip_value = row["ip"]
    if ip_value is None:
        ip = None
    else:
        try:
            ip = str(ipaddress.ip_address(str(ip_value)))
        except ValueError:
            raise AuditChainError("audit ip must be a valid IP address or null") from None
    created = row["created_at"]
    if isinstance(created, datetime):
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        created = created.astimezone(UTC)
    elif isinstance(created, str):
        try:
            parsed = datetime.fromisoformat(created.replace("Z", "+00:00"))
        except ValueError:
            raise AuditChainError("audit created_at must be ISO-8601") from None
        created = parsed.astimezone(UTC)
    else:
        raise AuditChainError("audit created_at must be a timestamp")
    canonical = {
        "id": row_id,
        "tenant_id": tenant,
        "actor_type": row["actor_type"],
        "actor_id": row["actor_id"],
        "action": row["action"],
        "target_type": row["target_type"],
        "target_id": row["target_id"],
        "before_json": before,
        "after_json": after,
        "reason": row["reason"],
        "request_id": row["request_id"],
        "ip": ip,
        "user_agent": row["user_agent"],
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    return json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_hash(audit_key: bytes, prev_hash: bytes, canonical: bytes) -> bytes:
    return hmac.new(
        audit_key, b"larcombe-audit-row-v1\n" + prev_hash + b"\n" + canonical,
        sha256,
    ).digest()


def hash_row(audit_key: bytes, prev_hash: bytes, row: Mapping[str, Any]) -> bytes:
    return compute_hash(audit_key, prev_hash, canonical_row(row))


def hash_hex(value: bytes | None) -> str | None:
    return value.hex() if value is not None else None


def _row_dict(mapping: Mapping[str, Any]) -> dict[str, Any]:
    return {field: mapping[field] for field in CANONICAL_FIELDS}


def _normalise_created(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).replace(microsecond=(value.microsecond // 1) * 1)


def role_is_privileged(engine: Engine) -> bool:
    """True when the connection role can read all audit rows (BYPASSRLS/superuser)."""
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
        ).one()
    return bool(row[0] or row[1])


def require_privileged_role(engine: Engine) -> None:
    if not role_is_privileged(engine):
        raise AuditChainError(
            "privileged audit database role (BYPASSRLS or superuser) is required"
        )


def init_chain(engine: Engine, ring: AuditKeyRing, *, admin_session: bool = True) -> str:
    """One-way backfill of pre-G7 unchained rows and chain heads."""
    require_privileged_role(engine)
    with Session(engine) as session:
        try:
            initialized = session.execute(
                text("SELECT initialized FROM public.audit_meta WHERE id = 1")
            ).scalar_one()
            if initialized:
                return "already_initialized"
            rows = session.execute(
                text(
                    "SELECT id, tenant_id, actor_type, actor_id, action, target_type, "
                    "target_id, before_json, after_json, reason, request_id, ip, user_agent, "
                    "prev_hash, hash, hash_key_version, created_at "
                    "FROM public.audit_log ORDER BY id"
                )
            ).mappings().all()
            for row in rows:
                fields = (row["prev_hash"], row["hash"], row["hash_key_version"])
                if any(v is not None for v in fields) and not all(v is not None for v in fields):
                    raise AuditChainError("mixed chained/unchained audit rows")
                if all(v is not None for v in fields):
                    raise AuditChainError("audit rows are already chained")
            # Deterministic order: global first, then tenants by UUID.
            chains: dict[str, list[Mapping[str, Any]]] = {}
            for row in rows:
                chains.setdefault(chain_key_for(row["tenant_id"]), []).append(row)
            heads: dict[str, tuple[int, bytes, int, UUID | None]] = {}
            for chain_key in sorted(chains, key=lambda k: (k != "global", k)):
                prev = GENESIS
                last_id = 0
                count = 0
                tenant = None
                for row in chains[chain_key]:
                    if row["tenant_id"] is not None:
                        tenant = uuid.UUID(str(row["tenant_id"]))
                    canonical = canonical_row(_row_dict(row))
                    digest = compute_hash(ring.current_key, prev, canonical)
                    session.execute(
                        text(
                            "UPDATE public.audit_log SET prev_hash = :prev, hash = :hash, "
                            "hash_key_version = :ver WHERE id = :id"
                        ),
                        {
                            "prev": prev, "hash": digest,
                            "ver": ring.current_version, "id": row["id"],
                        },
                    )
                    prev = digest
                    last_id = int(row["id"])
                    count += 1
                heads[chain_key] = (last_id, prev, count, tenant)
            for chain_key, (last_id, last_hash, count, tenant) in heads.items():
                session.execute(
                    text(
                        "INSERT INTO public.audit_chain_heads "
                        "(chain_key, tenant_id, last_id, last_hash, row_count, updated_at) "
                        "VALUES (:ck, :tid, :lid, :lh, :rc, now()) "
                        "ON CONFLICT (chain_key) DO UPDATE SET "
                        "last_id = EXCLUDED.last_id, last_hash = EXCLUDED.last_hash, "
                        "row_count = EXCLUDED.row_count, updated_at = now()"
                    ),
                    {
                        "ck": chain_key, "tid": tenant, "lid": last_id,
                        "lh": last_hash, "rc": count,
                    },
                )
            session.execute(
                text(
                    "UPDATE public.audit_meta SET initialized = true, initialized_at = now(), "
                    "audit_key_version_at_init = :ver WHERE id = 1"
                ),
                {"ver": ring.current_version},
            )
            session.commit()
            return "initialized"
        except Exception:
            session.rollback()
            raise


def _head_row(session: Session, chain_key: str) -> Mapping[str, Any] | None:
    return session.execute(
        text(
            "SELECT chain_key, tenant_id, last_id, last_hash, row_count, updated_at "
            "FROM public.audit_chain_heads WHERE chain_key = :ck"
        ),
        {"ck": chain_key},
    ).mappings().first()


def _reads_rows(session: Session, *, bound_tenant: UUID | str | None) -> None:
    if bound_tenant is not None:
        bind_tenant(session, bound_tenant)


def _chain_rows(session: Session, chain_key: str) -> list[Mapping[str, Any]]:
    if chain_key == "global":
        return session.execute(
            text(
                "SELECT id, tenant_id, actor_type, actor_id, action, target_type, target_id, "
                "before_json, after_json, reason, request_id, ip, user_agent, prev_hash, "
                "hash, hash_key_version, created_at FROM public.audit_log "
                "WHERE tenant_id IS NULL ORDER BY id"
            )
        ).mappings().all()
    tenant = chain_key.removeprefix("tenant:")
    return session.execute(
        text(
            "SELECT id, tenant_id, actor_type, actor_id, action, target_type, target_id, "
            "before_json, after_json, reason, request_id, ip, user_agent, prev_hash, "
            "hash, hash_key_version, created_at FROM public.audit_log "
            "WHERE tenant_id = CAST(:tid AS uuid) ORDER BY id"
        ),
        {"tid": tenant},
    ).mappings().all()


def verify_chains(
    engine: Engine,
    ring: AuditKeyRing,
    *,
    chain_keys: Iterable[str] | None = None,
    anchor_records: list[dict[str, Any]] | None = None,
    require_head: bool = False,
    allow_unchained: bool = False,
    bound_tenant: UUID | str | None = None,
) -> dict[str, Any]:
    requested = list(chain_keys) if chain_keys is not None else None
    anchors = {str(a["chain_key"]): a for a in (anchor_records or [])}
    results: list[dict[str, Any]] = []
    if bound_tenant is None:
        require_privileged_role(engine)
    with Session(engine) as session:
        _reads_rows(session, bound_tenant=bound_tenant)
        if requested is None:
            tenant_ids = set(session.execute(
                text("SELECT DISTINCT tenant_id FROM public.audit_log WHERE tenant_id IS NOT NULL")
            ).scalars().all())
            tenant_ids.update(
                session.execute(text("SELECT id FROM public.tenants")).scalars().all()
            )
            tenant_ids.update(
                session.execute(text(
                    "SELECT tenant_id FROM public.audit_chain_heads "
                    "WHERE tenant_id IS NOT NULL"
                )).scalars().all()
            )
            keys = ["global"] + [chain_key_for(t) for t in sorted(tenant_ids, key=str)]
        else:
            keys = requested
        for chain_key in keys:
            rows = _chain_rows(session, chain_key)
            head = _head_row(session, chain_key)
            report: dict[str, Any] = {
                "chain_key": chain_key, "ok": True, "rows_checked": 0,
                "chained_start_id": None, "last_id": None, "last_hash": None,
                "row_count": len(rows), "anchor": None, "first_error": None,
            }
            prev = GENESIS
            chained_start = None
            unchained_seen = False
            last_hash = None
            for row in rows:
                if report["first_error"] is not None:
                    break
                report["rows_checked"] += 1
                fields = (row["prev_hash"], row["hash"], row["hash_key_version"])
                if any(v is None for v in fields) or not all(v is not None for v in fields):
                    unchained_seen = True
                    if not allow_unchained:
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": row["id"], "reason_code": "unchained_row",
                            "expected_hash": None, "actual_hash": hash_hex(row["hash"]),
                        }
                        break
                    continue
                if chained_start is None:
                    chained_start = int(row["id"])
                try:
                    key = ring.key(int(row["hash_key_version"]))
                except AuditChainError:
                    report["ok"] = False
                    report["first_error"] = {
                        "row_id": row["id"], "reason_code": "unknown_key_version",
                        "expected_hash": None, "actual_hash": hash_hex(row["hash"]),
                    }
                    break
                expected_prev = prev
                if bytes(row["prev_hash"]) != expected_prev:
                    report["ok"] = False
                    report["first_error"] = {
                        "row_id": row["id"], "reason_code": "prev_mismatch",
                        "expected_hash": hash_hex(expected_prev),
                        "actual_hash": hash_hex(row["prev_hash"]),
                    }
                    break
                canonical = canonical_row(_row_dict(row))
                expected = compute_hash(key, bytes(row["prev_hash"]), canonical)
                if not hmac.compare_digest(bytes(row["hash"]), expected):
                    report["ok"] = False
                    report["first_error"] = {
                        "row_id": row["id"], "reason_code": "hash_mismatch",
                        "expected_hash": hash_hex(expected),
                        "actual_hash": hash_hex(row["hash"]),
                    }
                    break
                prev = bytes(row["hash"])
                last_hash = prev
            report["chained_start_id"] = chained_start
            if report["first_error"] is None:
                report["last_id"] = int(rows[-1]["id"]) if rows else None
                report["last_hash"] = hash_hex(last_hash)
                if head is None:
                    if rows:
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": None, "reason_code": "head_missing",
                            "expected_hash": None, "actual_hash": None,
                        }
                else:
                    head_hash = hash_hex(head["last_hash"])
                    if (
                        head["last_id"] != report["last_id"]
                        or head_hash != report["last_hash"]
                        or int(head["row_count"]) != len(rows)
                    ):
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": head["last_id"], "reason_code": "head_mismatch",
                            "expected_hash": head_hash,
                            "actual_hash": report["last_hash"],
                        }
                    elif int(head["row_count"]) == 0 and rows:
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": None, "reason_code": "head_mismatch",
                            "expected_hash": None, "actual_hash": None,
                        }
                anchor = anchors.get(chain_key)
                if anchor is not None and report["first_error"] is None:
                    report["anchor"] = anchor
                    if not {"last_id", "last_hash", "row_count"} <= set(anchor):
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": None, "reason_code": "anchor_invalid",
                            "expected_hash": None, "actual_hash": None,
                        }
                        results.append(report)
                        continue
                    a_id = int(anchor["last_id"])
                    a_hash = str(anchor["last_hash"])
                    a_count = int(anchor["row_count"])
                    found = next((r for r in rows if int(r["id"]) == a_id), None)
                    if found is None or hash_hex(found["hash"]) != a_hash:
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": a_id, "reason_code": "anchor_not_contained",
                            "expected_hash": a_hash,
                            "actual_hash": hash_hex(found["hash"]) if found else None,
                        }
                    elif require_head and (
                        report["last_id"] != a_id or report["last_hash"] != a_hash
                        or len(rows) != a_count
                    ):
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": a_id, "reason_code": "anchor_head_mismatch",
                            "expected_hash": a_hash,
                            "actual_hash": report["last_hash"],
                        }
                    elif report["last_id"] is not None and int(report["last_id"]) < a_id:
                        report["ok"] = False
                        report["first_error"] = {
                            "row_id": a_id, "reason_code": "anchor_truncated",
                            "expected_hash": a_hash,
                            "actual_hash": report["last_hash"],
                        }
                if unchained_seen and allow_unchained and report["ok"]:
                    report["warnings"] = ["unchained_rows_not_verified"]
            results.append(report)
    overall = all(item["ok"] for item in results)
    return {"ok": overall, "chains": results}


def parse_anchor_file(path_or_text: str) -> list[dict[str, Any]]:
    from pathlib import Path

    text_value = path_or_text
    path = Path(path_or_text)
    if path.exists():
        text_value = path.read_text(encoding="utf-8")
    stripped = text_value.strip()
    if not stripped:
        raise AuditChainError("anchor file is empty")
    try:
        if stripped.startswith("{") and "audit_chain_head" in stripped and "\n" in stripped:
            raise ValueError
        parsed = json.loads(stripped)
        if isinstance(parsed, dict) and "chains" in parsed:
            records = parsed["chains"]
        elif isinstance(parsed, list):
            records = parsed
        else:
            records = [parsed]
    except ValueError:
        records = []
        for line in stripped.splitlines():
            if not line.strip():
                continue
            parsed_line = json.loads(line)
            records.append(parsed_line)
    out = []
    for record in records:
        if not isinstance(record, dict):
            raise AuditChainError("anchor record must be an object")
        if record.get("type") == "audit_chain_head":
            record = {k: record[k] for k in ("chain_key", "last_id", "last_hash", "row_count")}
        if not {"chain_key", "last_id", "last_hash", "row_count"} <= set(record):
            raise AuditChainError("anchor record is missing required fields")
        out.append(record)
    if not out:
        raise AuditChainError("anchor file contains no chains")
    return out


def anchor_records(
    engine: Engine, *, chain_keys: Iterable[str] | None = None,
    bound_tenant: UUID | str | None = None,
) -> list[dict[str, Any]]:
    if bound_tenant is None:
        require_privileged_role(engine)
    with Session(engine) as session:
        _reads_rows(session, bound_tenant=bound_tenant)
        if chain_keys is None:
            rows = session.execute(
                text(
                    "SELECT chain_key, last_id, last_hash, row_count, updated_at "
                    "FROM public.audit_chain_heads ORDER BY chain_key"
                )
            ).mappings().all()
            row_keys = set()
            if session.execute(text(
                "SELECT 1 FROM public.audit_log WHERE tenant_id IS NULL LIMIT 1"
            )).scalar():
                row_keys.add("global")
            row_keys.update(
                chain_key_for(t) for t in session.execute(text(
                    "SELECT DISTINCT tenant_id FROM public.audit_log "
                    "WHERE tenant_id IS NOT NULL"
                )).scalars().all()
            )
            if row_keys - {r["chain_key"] for r in rows}:
                raise AuditChainError("audit chain head is missing")
        else:
            rows = []
            for ck in chain_keys:
                head = _head_row(session, ck)
                if head is None:
                    raise AuditChainError(f"audit chain head not found for {ck}")
                count = session.execute(
                    text(
                        "SELECT count(*) FROM public.audit_log WHERE "
                        + ("tenant_id IS NULL" if ck == "global"
                           else "tenant_id = CAST(:tid AS uuid)")
                    ),
                    {"tid": ck.removeprefix("tenant:")} if ck != "global" else {},
                ).scalar()
                if int(count) != int(head["row_count"]):
                    raise AuditChainError("audit chain head does not match row count")
                rows.append(head)
    now = clock.now().astimezone(UTC).isoformat()
    return [
        {
            "chain_key": row["chain_key"],
            "last_id": int(row["last_id"]) if row["last_id"] is not None else 0,
            "last_hash": hash_hex(row["last_hash"]) or hash_hex(GENESIS),
            "row_count": int(row["row_count"]),
            "captured_at": now,
        }
        for row in rows
    ]


def export_chain_rows(
    engine: Engine, chain_key: str, *, bound_tenant: UUID | str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if bound_tenant is None:
        require_privileged_role(engine)
    with Session(engine) as session:
        _reads_rows(session, bound_tenant=bound_tenant)
        rows = _chain_rows(session, chain_key)
        head = _head_row(session, chain_key)
        if head is None:
            raise AuditChainError(f"audit chain head not found for {chain_key}")
        if int(head["row_count"]) != len(rows):
            raise AuditChainError("audit chain head does not match row count")
    lines: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["tenant_id"] = str(item["tenant_id"]) if item["tenant_id"] is not None else None
        item["created_at"] = (
            item["created_at"].astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if item["created_at"] is not None else None
        )
        item["prev_hash"] = hash_hex(item["prev_hash"])
        item["hash"] = hash_hex(item["hash"])
        item["chain_key"] = chain_key
        lines.append(item)
    trailer = {
        "type": "audit_chain_head",
        "chain_key": chain_key,
        "last_id": int(head["last_id"]) if head and head["last_id"] is not None else 0,
        "last_hash": hash_hex(head["last_hash"]) if head else hash_hex(GENESIS),
        "row_count": int(head["row_count"]) if head else 0,
        "captured_at": clock.now().astimezone(UTC).isoformat(),
    }
    return lines, trailer
