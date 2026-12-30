"""G7 doctor: read-only checks, JSON/redaction, strict mode and backup checks."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime

import pytest

from larcombe_core import doctor
from larcombe_core.cli import main

pytestmark = pytest.mark.gate_g7


@pytest.fixture
def doctor_env(monkeypatch, test_db_url, app_db_url, g7_privileged_urls, real_web_dir):
    values = {
        "LARCOMBE_DATABASE_URL": app_db_url,
        "LARCOMBE_ADMIN_DATABASE_URL": g7_privileged_urls["audit_url"],
        "LARCOMBE_ORIGIN": "http://localhost:8000",
        "LARCOMBE_RP_ID": "localhost",
        "LARCOMBE_ROOT_PATH": "",
        "LARCOMBE_WEB_DIR": str(real_web_dir),
        "LARCOMBE_SESSION_SECRET": "s" * 48,
        "LARCOMBE_COOKIE_SECURE": "false",
        "LARCOMBE_MASTER_KEY": base64.b64encode(b"0" * 32).decode(),
        "LARCOMBE_BLIND_INDEX_KEY": base64.b64encode(b"1" * 32).decode(),
        "LARCOMBE_AUDIT_KEY": base64.b64encode(b"9" * 32).decode(),
        "LARCOMBE_KEY_ID": "test-key",
        "LARCOMBE_KEY_VERSION": "1",
        "ADMIN_ALLOWED_IPS": "127.0.0.1/32",
        "TRUSTED_PROXY_IPS": "",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("BACKUP_LOCAL_DIR", raising=False)
    monkeypatch.delenv("LARCOMBE_ENV_FILE", raising=False)
    monkeypatch.delenv("LARCOMBE_KEY_DIR", raising=False)
    monkeypatch.delenv("RESTORE_GNUPGHOME", raising=False)


def test_doctor_json_passes_with_warnings_and_redacts_secrets(
    doctor_env, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(doctor, "_http_check", lambda *a, **k: ("pass", "health endpoint ok"))
    original_which = doctor.shutil.which
    monkeypatch.setattr(
        doctor.shutil, "which",
        lambda name: None if name == "systemctl" else original_which(name),
    )

    rc = main(["doctor", "--json"])
    out = capsys.readouterr().out
    report = json.loads(out)
    assert rc == 0 and report["ok"] is True
    assert report["warnings"] >= 1
    assert base64.b64encode(b"0" * 32).decode() not in out
    assert base64.b64encode(b"9" * 32).decode() not in out
    assert "s" * 48 not in out
    strict = main(["doctor", "--json", "--strict"])
    report_strict = json.loads(capsys.readouterr().out)
    assert strict == 1 and report_strict["ok"] is False


def test_doctor_fails_on_insecure_config_and_reports_failure(
    doctor_env, monkeypatch, capsys
) -> None:
    monkeypatch.setenv("LARCOMBE_ORIGIN", "http://mail.example.org")
    monkeypatch.setattr(
        doctor, "_http_check", lambda *a, **k: ("fail", "health endpoint unreachable")
    )
    rc = main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert rc == 1 and report["ok"] is False
    names = {c["name"]: c for c in report["checks"]}
    assert names["config"]["status"] == "fail"
    assert names["keys"]["status"] == "fail"  # dev/test key outside local origin
    assert "0" * 32 not in json.dumps(report)


def test_doctor_backup_freshness_checksum_and_decrypt_marker(
    doctor_env, monkeypatch, tmp_path, capsys
) -> None:
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(mode=0o700)
    os.chmod(backup_dir, 0o700)
    encrypted = backup_dir / "larcombe-20261230T090000Z.dump.gpg"
    data = b"not-a-real-encrypted-dump"
    encrypted.write_bytes(data)
    os.chmod(encrypted, 0o600)
    manifest = {
        "format": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "filename": encrypted.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "gpg_recipient": "test-fingerprint",
        "anchor": {"content": {"chains": []}},
    }
    manifest_path = backup_dir / "larcombe-20261230T090000Z.manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    os.chmod(manifest_path, 0o600)
    latest = backup_dir / "latest"
    latest.write_text(manifest_path.name)
    os.chmod(latest, 0o600)
    monkeypatch.setenv("BACKUP_LOCAL_DIR", str(backup_dir))
    monkeypatch.delenv("RESTORE_GNUPGHOME", raising=False)
    monkeypatch.setattr(doctor, "_http_check", lambda *a, **k: ("pass", "health endpoint ok"))
    rc = main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    backup_check = next(c for c in report["checks"] if c["name"] == "backup")
    assert backup_check["status"] == "warn" and "not decrypt-tested" in backup_check["detail"]
    # Corrupt the checksum -> backup failure.
    encrypted.write_bytes(b"tampered")
    rc = main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    backup_check = next(c for c in report["checks"] if c["name"] == "backup")
    assert backup_check["status"] == "fail" and rc == 1


def test_doctor_checks_dispatch_and_backup_timers(
    doctor_env, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(doctor, "_systemd_available", lambda: True)
    monkeypatch.setattr(doctor, "_http_check", lambda *a, **k: ("pass", "health endpoint ok"))
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        from types import SimpleNamespace

        return SimpleNamespace(stdout="active\n", returncode=0)

    monkeypatch.setattr(doctor.subprocess, "run", fake_run)
    rc = main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    service_check = next(c for c in report["checks"] if c["name"] == "services")
    assert service_check["status"] == "pass"
    assert rc in (0, 1)  # backup warning may still make normal mode 0; failures vary by host
    units = [call[-1] for call in calls if call[0] == "systemctl"]
    assert units == [
        "larcombe-web", "larcombe-dispatch.timer", "larcombe-backup.timer",
    ]
