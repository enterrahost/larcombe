"""G7 CLI handlers: audit chain operations and tenant DEK provisioning/rotation."""

from __future__ import annotations

import json
import os
import sys
import uuid
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from larcombe_core import clock
from larcombe_core.audit_chain import (
    AuditChainError,
    AuditKeyRing,
    anchor_records,
    chain_key_for,
    configure_audit_ring,
    export_chain_rows,
    init_chain,
    parse_anchor_file,
    require_privileged_role,
    verify_chains,
)
from larcombe_core.config import Settings
from larcombe_core.db.tenant import bind_tenant
from larcombe_core.keys import KeyStoreError, TenantKeyStore, build_field_cipher
from larcombe_core.secret_files import decode_key, read_secret_value


def _err(message: str) -> None:
    print(message, file=sys.stderr)


def _ring(settings: Settings) -> AuditKeyRing:
    return AuditKeyRing.from_settings(settings)


def _admin_engine(settings: Settings) -> Engine:
    url = (settings.admin_database_url or "").strip()
    if not url:
        raise RuntimeError("LARCOMBE_ADMIN_DATABASE_URL is required for this audit/key operation")
    return create_engine(url)


def _tenant_id(engine: Engine, selector: str) -> uuid.UUID:
    with Session(engine) as session:
        row = session.execute(
            text("SELECT id FROM tenants WHERE slug = :s OR id::text = :s LIMIT 1"),
            {"s": selector},
        ).scalar_one_or_none()
    if row is None:
        raise LookupError(f"tenant {selector!r} not found")
    return uuid.UUID(str(row))


def _all_tenants(engine: Engine) -> list[tuple[uuid.UUID, str]]:
    with Session(engine) as session:
        rows = session.execute(
            text("SELECT id, slug FROM tenants ORDER BY slug, id")
        ).all()
    return [(uuid.UUID(str(r[0])), str(r[1])) for r in rows]


def _selectors(args: Any) -> tuple[list[str], bool, str]:
    """Return (chain selectors, all_chains, mode)."""
    tenant = getattr(args, "tenant", None)
    global_ = bool(getattr(args, "global_", getattr(args, "global", False)))
    all_ = bool(getattr(args, "all", False))
    if tenant and (global_ or all_):
        raise ValueError("choose only one of --tenant, --global or --all")
    if tenant:
        return [tenant], False, "tenant"
    if global_:
        return ["global"], False, "global"
    return ["global"], True, "all"


def cmd_audit(args: Any) -> int:
    settings = Settings()
    action = args.audit_command
    ring = None
    if action in ("init", "verify"):
        try:
            ring = _ring(settings)
            configure_audit_ring(ring)
        except Exception:
            _err("audit: audit key ring is missing or invalid")
            return 2
    try:
        if action == "init":
            if not getattr(args, "all", False) or getattr(args, "tenant", None):
                _err("usage: larcombe audit init --all")
                return 2
            engine = _admin_engine(settings)
            try:
                result = init_chain(engine, ring, admin_session=True)
            finally:
                engine.dispose()
            print(
                "audit chain already initialized"
                if result == "already_initialized" else "audit chain initialized"
            )
            return 0
        if action in ("verify", "export", "anchor"):
            selectors, all_chains, mode = _selectors(args)
            admin_url = (settings.admin_database_url or "").strip()
            if mode in ("all", "global") and not admin_url:
                _err("audit: LARCOMBE_ADMIN_DATABASE_URL is required for --all/--global")
                return 2
            if mode == "tenant":
                # Resolve slugs against admin when available, otherwise runtime.
                resolve_engine = (
                    create_engine(admin_url)
                    if admin_url else create_engine(settings.database_url or "")
                )
                try:
                    tid = _tenant_id(resolve_engine, selectors[0])
                finally:
                    resolve_engine.dispose()
                chain_key = chain_key_for(tid)
                if admin_url:
                    engine = create_engine(admin_url)
                    bound = tid
                else:
                    if not settings.database_url:
                        _err("audit: no database URL configured")
                        return 2
                    engine = create_engine(settings.database_url)
                    bound = tid
            else:
                engine = create_engine(admin_url)
                bound = None
                chain_key = "global" if mode == "global" else None
                try:
                    require_privileged_role(engine)
                except AuditChainError:
                    engine.dispose()
                    _err("audit: privileged audit database role (BYPASSRLS/superuser) is required")
                    return 2
            try:
                if action == "verify":
                    anchors = None
                    if getattr(args, "anchor_file", None):
                        try:
                            anchors = parse_anchor_file(args.anchor_file)
                        except Exception:
                            _err("audit: anchor file is missing or invalid")
                            return 2
                    keys = None if all_chains else [chain_key] if chain_key else selectors
                    result = verify_chains(
                        engine, ring, chain_keys=keys, anchor_records=anchors,
                        require_head=bool(getattr(args, "require_head", False)),
                        allow_unchained=bool(getattr(args, "allow_unchained", False)),
                        bound_tenant=bound,
                    )
                    if getattr(args, "strict", False):
                        result["ok"] = result["ok"] and not any(
                            c.get("warnings") for c in result["chains"]
                        )
                    if getattr(args, "as_json", getattr(args, "json", False)):
                        print(json.dumps(result, sort_keys=True, default=str))
                    else:
                        for chain in result["chains"]:
                            status = "OK" if chain["ok"] else "FAIL"
                            print(
                                f"{status} {chain['chain_key']} rows={chain['rows_checked']} "
                                f"last_id={chain['last_id']} first_error="
                                f"{(chain.get('first_error') or {}).get('reason_code', '-')}"
                            )
                    return 0 if result["ok"] else 1
                if action == "export":
                    if mode == "all":
                        _err(
                            "usage: larcombe audit export --tenant <uuid|slug>|"
                            "--global --format jsonl"
                        )
                        return 2
                    fmt = getattr(args, "format", "jsonl")
                    if fmt != "jsonl":
                        _err("usage: --format must be jsonl")
                        return 2
                    rows, trailer = export_chain_rows(
                        engine, chain_key, bound_tenant=bound
                    )
                    lines = [
                        json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                        for row in rows
                    ]
                    lines.append(
                        json.dumps(
                            trailer, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False,
                        )
                    )
                    output = getattr(args, "output", None)
                    if output:
                        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        with os.fdopen(fd, "w", encoding="utf-8") as handle:
                            handle.write("\n".join(lines) + "\n")
                        os.chmod(output, 0o600)
                        print(f"exported {len(rows)} audit rows to {output}")
                    else:
                        print("\n".join(lines))
                    return 0
                if action == "anchor":
                    keys = None if all_chains else [chain_key] if chain_key else selectors
                    records = anchor_records(
                        engine, chain_keys=keys, bound_tenant=bound
                    )
                    document = {
                        "format": "larcombe-audit-anchor-v1",
                        "captured_at": clock.now().astimezone().isoformat(),
                        "chains": records,
                    }
                    output = getattr(args, "output", None)
                    if not output:
                        _err("usage: larcombe audit anchor ... --output FILE")
                        return 2
                    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(document, handle, sort_keys=True, indent=2)
                        handle.write("\n")
                    os.chmod(output, 0o600)
                    print(f"wrote audit anchor to {output}")
                    return 0
            finally:
                engine.dispose()
        _err("usage: larcombe audit <init|verify|export|anchor> ...")
        return 2
    except (AuditChainError, ValueError, RuntimeError, LookupError) as exc:
        _err(f"audit: {exc}")
        return 2
    except Exception:
        _err("audit: operation failed")
        return 2


def _load_master(settings: Settings) -> tuple[bytes, str, int]:
    text_value = read_secret_value(
        settings, value_attr="master_key", file_attr="master_key_file",
        setting_name="LARCOMBE_MASTER_KEY",
    )
    if text_value is None:
        raise ValueError("LARCOMBE_MASTER_KEY is not set")
    return (
        decode_key(text_value, setting="LARCOMBE_MASTER_KEY"),
        str(getattr(settings, "key_id", "dev-key-1")),
        int(getattr(settings, "key_version", 1)),
    )


def _counts_for_tenant(session: Session, tid: uuid.UUID) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for table in ("contacts", "messages", "reply_events"):
        rows = session.execute(
            text(
                f"SELECT key_id, key_version, count(*) FROM public.{table} "
                "WHERE tenant_id = :tid GROUP BY key_id, key_version ORDER BY key_id, key_version"
            ),
            {"tid": tid},
        ).all()
        out[table] = [
            {"key_id": r[0], "key_version": int(r[1]), "rows": int(r[2])} for r in rows
        ]
    return out


def _rotate_tenant(
    engine: Engine, cipher: Any, store: TenantKeyStore, tid: uuid.UUID, *, dry_run: bool,
    batch: int, resume: bool = False,
) -> dict[str, Any]:
    with Session(engine) as session:
        bind_tenant(session, tid)
        before = _counts_for_tenant(session, tid)
        active = session.execute(
            text(
                "SELECT key_version FROM public.tenant_data_keys "
                "WHERE tenant_id = :tid AND state = 'active'"
            ),
            {"tid": tid},
        ).scalar_one_or_none()
    if dry_run:
        return {"tenant_id": str(tid), "dry_run": True, "active_version": active, "counts": before}
    if active is None:
        if resume:
            raise KeyStoreError("--resume requires an existing active tenant data key")
        version, _dek = store.load(tid, None, create_active=True)
    elif resume:
        # Resume an interrupted rotation on the current target key without
        # creating another DEK version.
        version, _dek = store.load(tid, None, create_active=False)
    else:
        # A normal rotation always advances: v1->v2, v2->v3, ...
        version, _dek = store.rotate(tid)
    columns = {
        "contacts": ("email_enc", "first_name_enc", "last_name_enc", "company_enc"),
        "messages": ("subject_enc", "body_enc"),
    }
    processed: dict[str, int] = {}
    for table, cols in columns.items():
        processed[table] = 0
        while True:
            with Session(engine) as session:
                bind_tenant(session, tid)
                rows = session.execute(
                    text(
                        f"SELECT id, {', '.join(cols)}, key_id, key_version FROM public.{table} "
                        "WHERE tenant_id = :tid "
                        "AND NOT (key_id = 'tenant-dek' AND key_version = :ver) "
                        "ORDER BY id LIMIT :batch"
                    ),
                    {"tid": tid, "ver": version, "batch": batch},
                ).mappings().all()
                if not rows:
                    break
                for row in rows:
                    values: dict[str, Any] = {}
                    for col in cols:
                        value = row[col]
                        if value is None:
                            values[col] = None
                            continue
                        plaintext = cipher.decrypt(
                            bytes(value), tenant_id=tid, table=table, column=col,
                            row_id=row["id"],
                        )
                        new_value = cipher.encrypt(
                            plaintext, tenant_id=tid, table=table, column=col,
                            row_id=row["id"],
                        )
                        # Verify before commit.
                        if cipher.decrypt(
                            new_value, tenant_id=tid, table=table, column=col,
                            row_id=row["id"],
                        ) != plaintext:
                            raise KeyStoreError("rotation verification failed")
                        values[col] = new_value
                    assignments = ", ".join(f"{col} = :{col}" for col in cols)
                    params = {col: values[col] for col in cols}
                    params.update({"tid": tid, "id": row["id"], "ver": version})
                    session.execute(
                        text(
                            f"UPDATE public.{table} SET {assignments}, "
                            "key_id = 'tenant-dek', key_version = :ver "
                            "WHERE tenant_id = :tid AND id = :id"
                        ),
                        params,
                    )
                    processed[table] += 1
                session.commit()
    with Session(engine) as session:
        bind_tenant(session, tid)
        after = _counts_for_tenant(session, tid)
    return {
        "tenant_id": str(tid), "dry_run": False, "active_version": version,
        "processed": processed, "counts": after,
    }


def cmd_keys(args: Any) -> int:
    settings = Settings()
    action = args.keys_command
    try:
        engine = _admin_engine(settings)
    except Exception as exc:
        _err(f"keys: {exc}")
        return 2
    try:
        if action == "init":
            if not getattr(args, "all", False) and not getattr(args, "tenant", None):
                _err("usage: larcombe keys init --tenant <id|slug>|--all")
                return 2
            if getattr(args, "all", False) and getattr(args, "tenant", None):
                _err("choose only one of --tenant or --all")
                return 2
            cipher, _ring = build_field_cipher(settings, engine, require_audit=False)
            store: TenantKeyStore = cipher._key_store  # runtime store for this command
            targets = (
                _all_tenants(engine) if getattr(args, "all", False)
                else [(_tenant_id(engine, args.tenant), args.tenant)]
            )
            for tid, label in targets:
                version, _dek = store.load(tid, None, create_active=True)
                print(f"tenant {label} {tid}: active key version {version}")
            return 0
        if action == "rotate":
            if not getattr(args, "all", False) and not getattr(args, "tenant", None):
                _err("usage: larcombe keys rotate --tenant <id|slug>|--all [--dry-run]")
                return 2
            if getattr(args, "all", False) and getattr(args, "tenant", None):
                _err("choose only one of --tenant or --all")
                return 2
            batch = max(1, min(int(getattr(args, "batch", 100) or 100), 1000))
            cipher, _ring = build_field_cipher(settings, engine, require_audit=False)
            store = cipher._key_store
            targets = (
                _all_tenants(engine) if getattr(args, "all", False)
                else [(_tenant_id(engine, args.tenant), args.tenant)]
            )
            overall = 0
            for tid, label in targets:
                try:
                    summary = _rotate_tenant(
                        engine, cipher, store, tid, dry_run=bool(args.dry_run),
                        batch=batch, resume=bool(getattr(args, "resume", False)),
                    )
                    print(json.dumps({"tenant": label, **summary}, sort_keys=True, default=str))
                except Exception as exc:
                    overall = 1
                    _err(f"keys: tenant {label} rotation failed: {type(exc).__name__}")
            return overall
        _err("usage: larcombe keys <init|rotate> ...")
        return 2
    except (KeyStoreError, ValueError, RuntimeError, LookupError) as exc:
        _err(f"keys: {exc}")
        return 2
    except Exception:
        _err("keys: operation failed")
        return 2
    finally:
        engine.dispose()
