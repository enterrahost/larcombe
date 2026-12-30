"""G7 encrypted backup -> fresh-DB restore drill using an ephemeral GPG key."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from larcombe_core.audit import write_audit
from larcombe_core.db.tenant import bind_tenant

pytestmark = pytest.mark.gate_g7

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _clean(owner_engine):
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


def _gpg(home: Path, *args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GNUPGHOME"] = str(home)
    return subprocess.run(
        ["gpg", "--batch", "--yes", "--no-tty", "--pinentry-mode", "loopback",
         "--passphrase", "", *args],
        input=input_bytes, capture_output=True, env=env, check=False,
    )


@pytest.fixture
def ephemeral_gpg(tmp_path):
    restore_home = tmp_path / "gnupg-restore"
    backup_home = tmp_path / "gnupg-backup"
    restore_home.mkdir(mode=0o700)
    backup_home.mkdir(mode=0o700)
    os.chmod(restore_home, 0o700)
    os.chmod(backup_home, 0o700)
    result = _gpg(
        restore_home, "--quick-gen-key",
        "Larcombe Test <larcombe-test@example.invalid>", "rsa2048", "encr", "never",
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    listing = _gpg(restore_home, "--with-colons", "--list-keys",
                   "larcombe-test@example.invalid")
    fingerprint = None
    for line in listing.stdout.decode().splitlines():
        parts = line.split(":")
        if parts[0] == "fpr":
            fingerprint = parts[9]
            break
    assert fingerprint
    exported = _gpg(restore_home, "--armor", "--export", fingerprint)
    imported = _gpg(
        backup_home, "--import", input_bytes=exported.stdout
    )
    assert imported.returncode == 0, imported.stderr.decode(errors="replace")
    return restore_home, backup_home, fingerprint


def _gpg_available() -> bool:
    tools = ("gpg", "pg_dump", "pg_restore", "createdb", "dropdb")
    return all(shutil.which(tool) for tool in tools)


def test_encrypted_backup_and_restore_drill(
    owner_engine, make_tenant, test_db_url, app_db_url, g7_privileged_urls,
    tmp_path, ephemeral_gpg
) -> None:
    if not _gpg_available():
        pytest.skip("gpg/pg_dump/pg_restore/createdb/dropdb unavailable")
    restore_home, backup_home, fingerprint = ephemeral_gpg
    tenant = make_tenant(slug="g7-backup", display_name="G7 Backup")
    with Session(owner_engine) as session:
        bind_tenant(session, tenant)
        write_audit(
            session, tenant_id=tenant, actor_type="user", actor_id="backup-user",
            action="backup.seed", after={"count": 1},
        )
        write_audit(session, tenant_id=None, actor_type="system", action="backup.global")
        session.commit()
    backup_dir = tmp_path / "backups"
    work_dir = tmp_path / "work"
    restore_work_dir = tmp_path / "restore-work"
    backup_dir.mkdir(mode=0o700)
    work_dir.mkdir(mode=0o700)
    restore_work_dir.mkdir(mode=0o700)
    os.chmod(backup_dir, 0o700)
    os.chmod(work_dir, 0o700)
    os.chmod(restore_work_dir, 0o700)
    config = tmp_path / "backup.env"
    cli_bin = str(Path(sys.executable).with_name("larcombe"))
    alembic_bin = str(Path(sys.executable).with_name("alembic"))
    test_url = make_url(test_db_url)
    backup_url = make_url(g7_privileged_urls["backup_url"])
    audit_url = g7_privileged_urls["audit_url"]
    db_name = test_url.database
    config.write_text("\n".join([
        f"BACKUP_LOCAL_DIR={backup_dir}",
        f"BACKUP_WORK_DIR={work_dir}",
        f"BACKUP_DB_NAME={db_name}",
        f"BACKUP_GPG_FINGERPRINT={fingerprint}",
        f"GNUPGHOME={backup_home}",
        "BACKUP_ENCRYPTION=gpg",
        "BACKUP_TYPE=full",
        "BACKUP_RETENTION_COUNT=2",
        "BACKUP_DESTINATION_TYPE=local",
        "BACKUP_ALLOW_TMP=1",
        f"LARCOMBE_ADMIN_DATABASE_URL={audit_url}",
        f"LARCOMBE_BIN={cli_bin}",
    ]) + "\n")
    os.chmod(config, 0o600)
    env = dict(os.environ)
    env.pop("LARCOMBE_AUDIT_KEY", None)
    env.update({
        "BACKUP_ALLOW_TMP": "1",
        "BACKUP_SUDO": "",
        "LARCOMBE_BIN": cli_bin,
        "PGHOST": backup_url.host or "/var/run/postgresql",
        "PGPORT": str(backup_url.port or 5432),
        "PGUSER": backup_url.username or "",
        "PGPASSWORD": backup_url.password or "",
        "PGDATABASE": db_name or "",
    })
    backup = subprocess.run(
        [str(ROOT / "scripts" / "backup.sh"), "--config", str(config)],
        capture_output=True, text=True, env=env, timeout=240,
    )
    assert backup.returncode == 0, (backup.stdout[-2000:], backup.stderr[-2000:])
    manifests = list(backup_dir.glob("*.manifest.json"))
    assert len(manifests) == 1
    manifest_path = manifests[0]
    assert (backup_dir / "latest").is_file()
    encrypted = list(backup_dir.glob("*.dump.gpg"))
    assert len(encrypted) == 1 and encrypted[0].stat().st_size > 0
    assert not list(work_dir.glob("*.dump")) and not list(work_dir.glob("*.dump.gpg"))
    # No plaintext SQL/plaintext prefixes in the artifact.
    blob = encrypted[0].read_bytes()
    assert b"CREATE TABLE" not in blob and b"PGDMP" not in blob
    # Restore into a fresh temporary database.
    restore_env = dict(env)
    restore_env.update({
        "RESTORE_GNUPGHOME": str(restore_home),
        "RESTORE_WORK_DIR": str(restore_work_dir),
        "RESTORE_ALLOW_TMP": "1",
        "BACKUP_ALLOW_TMP": "1",
        "RESTORE_SUDO": "",
        "RESTORE_ADMIN_DATABASE_URL": g7_privileged_urls["backup_url"],
        "RESTORE_APP_DATABASE_URL_BASE": app_db_url,
        "RESTORE_APP_DIR": str(ROOT),
        "LARCOMBE_ADMIN_DATABASE_URL": g7_privileged_urls["backup_url"],
        "LARCOMBE_DATABASE_URL": app_db_url,
        "RESTORE_ALEMBIC_BIN": alembic_bin,
        "LARCOMBE_BIN": cli_bin,
        "LARCOMBE_AUDIT_KEY": os.environ["LARCOMBE_AUDIT_KEY"],
    })
    restored = subprocess.run(
        [str(ROOT / "scripts" / "restore.sh"), str(manifest_path), "--yes"],
        capture_output=True, text=True, env=restore_env, timeout=300,
    )
    assert restored.returncode == 0, (restored.stdout[-3000:], restored.stderr[-3000:])
