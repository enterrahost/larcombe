"""G7 audit hash chain: writes, heads, verify/tamper, init backfill, export and anchors."""

from __future__ import annotations

import base64
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.audit_chain import (
    GENESIS,
    AuditChainError,
    AuditKeyRing,
    anchor_records,
    canonical_row,
    chain_key_for,
    compute_hash,
    configure_audit_ring,
    export_chain_rows,
    get_audit_ring,
    hash_hex,
    init_chain,
    verify_chains,
)
from larcombe_core.config import Settings
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g7


@pytest.fixture(autouse=True)
def _clean_g7(owner_engine):
    ring = AuditKeyRing.from_settings(Settings())
    configure_audit_ring(ring)
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE audit_log, audit_chain_heads, tenants, users, "
            "login_attempts, auth_challenges RESTART IDENTITY CASCADE"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = true"))
    yield
    with owner_engine.begin() as conn:
        conn.execute(text(
            "TRUNCATE TABLE audit_log, audit_chain_heads, tenants, users, "
            "login_attempts, auth_challenges RESTART IDENTITY CASCADE"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = true"))


@pytest.fixture
def audit_engine(g7_privileged_urls):
    engine = create_engine(g7_privileged_urls["audit_url"])
    yield engine
    engine.dispose()


def _write_rows(engine, tenant_id, count=2, *, global_row=True):
    ids = []
    with Session(engine) as session:
        bind_tenant(session, tenant_id)
        for i in range(count):
            ids.append(write_audit(
                session, tenant_id=tenant_id, actor_type="user", actor_id="user-1",
                action=f"test.action.{i}", target_type="test", target_id=f"t-{i}",
                before={"state": "draft", "count": i},
                after={"state": "ok", "outcome": "ok"},
            ))
        if global_row:
            ids.append(write_audit(
                session, tenant_id=None, actor_type="system", action="system.test",
                after={"count": 1},
            ))
        session.commit()
    return ids


def test_chain_heads_canonical_hash_verify_export_and_rollback(
    owner_engine, make_tenant, audit_engine, app_engine
) -> None:
    tenant = make_tenant()
    ids = _write_rows(owner_engine, tenant, 2)
    ring = get_audit_ring()
    result = verify_chains(audit_engine, ring, chain_keys=None)
    assert result["ok"] is True
    by_chain = {c["chain_key"]: c for c in result["chains"]}
    tenant_key = chain_key_for(tenant)
    assert by_chain[tenant_key]["rows_checked"] == 2
    assert by_chain["global"]["rows_checked"] == 1
    # Exported chain is ordered and has a trailer.
    rows, trailer = export_chain_rows(audit_engine, tenant_key)
    assert [r["id"] for r in rows] == ids[:2]
    assert rows[0]["prev_hash"] == hash_hex(GENESIS)
    assert rows[1]["prev_hash"] == rows[0]["hash"]
    assert trailer["type"] == "audit_chain_head" and trailer["row_count"] == 2
    # Recompute the HMAC directly from the exported canonical row.
    for index, row in enumerate(rows):
        row_for_hash = {
            k: row[k] for k in (
                "id", "tenant_id", "actor_type", "actor_id", "action", "target_type",
                "target_id", "before_json", "after_json", "reason", "request_id",
                "ip", "user_agent", "created_at",
            )
        }
        prev = GENESIS if index == 0 else bytes.fromhex(rows[index - 1]["hash"])
        assert bytes.fromhex(row["hash"]) == compute_hash(
            ring.current_key, prev, canonical_row(row_for_hash)
        )
    # Global rows remain invisible to tenant SELECT; anchor still verifies both.
    with Session(app_engine) as session:
        bind_tenant(session, tenant)
        assert session.scalar(text(
            "SELECT count(*) FROM audit_log WHERE tenant_id IS NULL"
        )) == 0
    anchors = anchor_records(audit_engine, chain_keys=None)
    result = verify_chains(
        audit_engine, ring, chain_keys=None, anchor_records=anchors,
        require_head=True,
    )
    assert result["ok"] is True
    # Rollback rolls back the audit row and head update together.
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        write_audit(
            session, tenant_id=tenant, actor_type="user", action="test.rollback"
        )
        session.rollback()
    rows2, trailer2 = export_chain_rows(audit_engine, tenant_key)
    assert len(rows2) == 2 and trailer2["row_count"] == 2


def test_trigger_rejects_unchained_and_tamper_detected(
    owner_engine, make_tenant, audit_engine
) -> None:
    tenant = make_tenant()
    ids = _write_rows(owner_engine, tenant, 2)
    # Application role cannot UPDATE/DELETE audit rows even with the trigger.
    with pytest.raises(DBAPIError):
        with Session(owner_engine) as session:
            bind_tenant(session, tenant)
            session.execute(text("UPDATE audit_log SET action='x' WHERE id = :id"), {"id": ids[0]})
    # An unchained insert is rejected by the trigger.
    with pytest.raises(DBAPIError, match="chain hash|initialized"):
        with Session(owner_engine) as session:
            bind_tenant(session, tenant)
            session.execute(text(
                "INSERT INTO audit_log (tenant_id, actor_type, action) "
                "VALUES (:tid, 'user', 'unchained')"
            ), {"tid": tenant})
    # Tamper with the first row (owner disables the trigger).
    with owner_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant)},
        )
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER guard_audit_log"))
        conn.execute(text("UPDATE audit_log SET action='tampered' WHERE id = :id"), {"id": ids[0]})
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER guard_audit_log"))
    result = verify_chains(
        audit_engine, get_audit_ring(), chain_keys=[chain_key_for(tenant)]
    )
    assert result["ok"] is False
    error = result["chains"][0]["first_error"]
    assert error["reason_code"] == "hash_mismatch" and error["row_id"] == ids[0]
    # Delete the tail and the head row: an external anchor still detects truncation.
    tenant2 = make_tenant()
    _write_rows(owner_engine, tenant2, 2, global_row=False)
    key2 = chain_key_for(tenant2)
    anchors = anchor_records(audit_engine, chain_keys=[key2])
    with owner_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant2)},
        )
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER guard_audit_log"))
        conn.execute(text("ALTER TABLE audit_chain_heads DISABLE TRIGGER guard_audit_chain_heads"))
        conn.execute(text("DELETE FROM audit_log WHERE tenant_id = :tid"), {"tid": tenant2})
        conn.execute(text("DELETE FROM audit_chain_heads WHERE chain_key = :ck"), {"ck": key2})
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER guard_audit_log"))
        conn.execute(text(
            "ALTER TABLE audit_chain_heads ENABLE TRIGGER guard_audit_chain_heads"
        ))
    result = verify_chains(
        audit_engine, get_audit_ring(), chain_keys=[key2], anchor_records=anchors,
    )
    assert result["ok"] is False
    assert result["chains"][0]["first_error"]["reason_code"] == "anchor_not_contained"


def test_init_backfill_one_way_and_mixed_state(
    owner_engine, make_tenant, audit_engine
) -> None:
    tenant = make_tenant()
    with owner_engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER guard_audit_log"))
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant)},
        )
        conn.execute(text(
            "INSERT INTO audit_log (tenant_id, actor_type, action, after_json, created_at) "
            "VALUES (:tid, 'user', 'legacy.tenant', CAST(:after_json AS jsonb), "
            "'2026-12-30T10:00:00.000000+00:00')"
        ), {"tid": tenant, "after_json": '{"count":1}'})
        conn.execute(text(
            "INSERT INTO audit_log (tenant_id, actor_type, action, created_at) "
            "VALUES (NULL, 'system', 'legacy.global', '2026-12-30T10:00:01.000000+00:00')"
        ))
        conn.execute(text("UPDATE audit_meta SET initialized = false, initialized_at = NULL"))
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER guard_audit_log"))
    ring = get_audit_ring()
    assert init_chain(audit_engine, ring) == "initialized"
    assert init_chain(audit_engine, ring) == "already_initialized"
    result = verify_chains(audit_engine, ring, chain_keys=None)
    assert result["ok"] is True
    assert {c["chain_key"] for c in result["chains"]} == {"global", chain_key_for(tenant)}
    with audit_engine.connect() as conn:
        assert conn.execute(text(
            "SELECT count(*) FROM audit_log WHERE hash IS NOT NULL AND prev_hash IS NOT NULL "
            "AND hash_key_version = 1"
        )).scalar() == 2
        assert conn.execute(text(
            "SELECT count(*) FROM audit_chain_heads WHERE row_count > 0"
        )).scalar() == 2


def test_concurrent_chain_writes_serialize(
    owner_engine, make_tenant, audit_engine
) -> None:
    tenant = make_tenant()
    barrier = threading.Barrier(4)

    def worker(index: int) -> int:
        with Session(owner_engine) as session:
            bind_tenant(session, tenant)
            barrier.wait(timeout=10)
            row_id = write_audit(
                session, tenant_id=tenant, actor_type="system",
                action=f"concurrent.{index}", after={"count": index},
            )
            session.commit()
            return row_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(worker, range(4)))
    assert len(set(ids)) == 4
    result = verify_chains(
        audit_engine, get_audit_ring(), chain_keys=[chain_key_for(tenant)],
    )
    assert result["ok"] is True and result["chains"][0]["rows_checked"] == 4
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        hashes = session.execute(text(
            "SELECT id, prev_hash, hash FROM audit_log ORDER BY id"
        )).all()
        assert len(hashes) == 4 and bytes(hashes[0][1]) == GENESIS


def test_audit_cli_verify_export_anchor_and_exit_codes(
    owner_engine, make_tenant, test_db_url, app_db_url, g7_privileged_urls,
    monkeypatch, capsys, tmp_path
) -> None:
    from larcombe_core.cli import main

    tenant = make_tenant()
    _write_rows(owner_engine, tenant, 2)
    key = base64.b64encode(b"a" * 32).decode()
    blind = base64.b64encode(b"b" * 32).decode()
    audit = base64.b64encode(b"9" * 32).decode()
    monkeypatch.setenv("LARCOMBE_MASTER_KEY", key)
    monkeypatch.setenv("LARCOMBE_BLIND_INDEX_KEY", blind)
    monkeypatch.setenv("LARCOMBE_AUDIT_KEY", audit)
    monkeypatch.setenv("LARCOMBE_DATABASE_URL", app_db_url)
    monkeypatch.setenv("LARCOMBE_ADMIN_DATABASE_URL", g7_privileged_urls["audit_url"])
    monkeypatch.setenv("LARCOMBE_ORIGIN", "http://localhost:8000")
    anchor_path = tmp_path / "anchor.json"
    assert main(["audit", "anchor", "--all", "--output", str(anchor_path)]) == 0
    anchor = json.loads(anchor_path.read_text())
    assert anchor["chains"]
    assert oct(anchor_path.stat().st_mode & 0o777) == "0o600"
    capsys.readouterr()
    assert main(["audit", "verify", "--all", "--anchor-file", str(anchor_path),
                 "--require-head", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    export_path = tmp_path / "export.jsonl"
    assert main(["audit", "export", "--tenant", str(tenant), "--format", "jsonl",
                 "--output", str(export_path)]) == 0
    lines = export_path.read_text().splitlines()
    assert len(lines) == 3
    assert json.loads(lines[-1])["type"] == "audit_chain_head"
    assert oct(export_path.stat().st_mode & 0o777) == "0o600"
    # Tamper -> verify exits 1; bad anchor -> exit 2.
    with owner_engine.begin() as conn:
        conn.execute(
            text("SELECT set_config('larcombe.tenant_id', :tid, true)"),
            {"tid": str(tenant)},
        )
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER guard_audit_log"))
        conn.execute(
            text("UPDATE audit_log SET action='tampered' WHERE tenant_id = :tid"),
            {"tid": tenant},
        )
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER guard_audit_log"))
    assert main(["audit", "verify", "--tenant", str(tenant), "--json"]) == 1
    assert main(["audit", "verify", "--all", "--anchor-file", str(tmp_path / "missing.json")]) == 2


def test_audit_anchor_and_export_work_without_audit_key(
    owner_engine, make_tenant, g7_privileged_urls, monkeypatch, capsys, tmp_path
) -> None:
    from larcombe_core.cli import main

    tenant = make_tenant()
    _write_rows(owner_engine, tenant, 1)
    monkeypatch.setenv("LARCOMBE_DATABASE_URL", g7_privileged_urls["audit_url"])
    monkeypatch.setenv("LARCOMBE_ADMIN_DATABASE_URL", g7_privileged_urls["audit_url"])
    monkeypatch.setenv("LARCOMBE_ORIGIN", "http://localhost:8000")
    monkeypatch.delenv("LARCOMBE_AUDIT_KEY", raising=False)
    anchor = tmp_path / "keyless-anchor.json"
    assert main(["audit", "anchor", "--all", "--output", str(anchor)]) == 0
    assert json.loads(anchor.read_text())["chains"]
    export = tmp_path / "keyless-export.jsonl"
    assert main([
        "audit", "export", "--tenant", str(tenant), "--format", "jsonl",
        "--output", str(export),
    ]) == 0
    assert json.loads(export.read_text().splitlines()[-1])["type"] == "audit_chain_head"
    capsys.readouterr()
    # verify does need the audit key ring.
    assert main(["audit", "verify", "--all"]) == 2


def test_privileged_role_required_for_all_but_tenant_bound_runtime_works(
    owner_engine, app_engine, make_tenant
) -> None:
    tenant = make_tenant()
    _write_rows(owner_engine, tenant, 1, global_row=False)
    key = chain_key_for(tenant)
    ring = get_audit_ring()
    with pytest.raises(AuditChainError, match="privileged"):
        verify_chains(app_engine, ring, chain_keys=["global"])
    with pytest.raises(AuditChainError, match="privileged"):
        anchor_records(app_engine, chain_keys=None)
    with pytest.raises(AuditChainError, match="privileged"):
        export_chain_rows(app_engine, key)
    # A single tenant bound session can read its own chain under RLS.
    result = verify_chains(
        app_engine, ring, chain_keys=[key], bound_tenant=tenant
    )
    assert result["ok"] is True and result["chains"][0]["rows_checked"] == 1
    rows, trailer = export_chain_rows(app_engine, key, bound_tenant=tenant)
    assert len(rows) == 1 and trailer["row_count"] == 1
    anchors = anchor_records(app_engine, chain_keys=[key], bound_tenant=tenant)
    assert anchors[0]["chain_key"] == key
