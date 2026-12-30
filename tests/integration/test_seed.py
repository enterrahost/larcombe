"""G1 seed check: dev_seed creates no policy and its data is visible via the repository."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from larcombe_core.db.models import CompliancePolicy, Contact, List, Tenant
from larcombe_core.db.repository import tenant_repository

pytestmark = pytest.mark.gate_g1

ROOT = Path(__file__).resolve().parents[2]


def test_dev_seed_creates_no_policy_and_is_tenant_scoped(
    owner_engine, cipher, make_tenant, test_db_url
) -> None:
    """The seed leaves compliance_policies empty, policy_id NULL, and data tenant-visible."""
    env = dict(os.environ)
    env["TEST_DATABASE_URL"] = test_db_url
    env["LARCOMBE_MASTER_KEY"] = base64.b64encode(b"m" * 32).decode()
    env["LARCOMBE_BLIND_INDEX_KEY"] = base64.b64encode(b"b" * 32).decode()
    env["LARCOMBE_ORIGIN"] = "http://localhost:8000"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "dev_seed.py")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "policies=0" in result.stdout
    assert "Demo Sender" not in result.stdout  # no secrets or personal data printed

    other_tenant = make_tenant()
    with Session(owner_engine) as session:
        demo = session.scalar(select(Tenant).where(Tenant.slug == "demo"))
        assert demo is not None
        policy_count = session.scalar(
            select(func.count())
            .select_from(CompliancePolicy)
            .where(CompliancePolicy.tenant_id == demo.id)
        )
        assert policy_count == 0
        repo = tenant_repository(session, demo.id, cipher=cipher)
        lists = repo.all(List)
        assert lists
        assert all(row.policy_id is None for row in lists)
        contacts = repo.all(Contact)
        assert contacts
        assert repo.has_permanent_suppression("nobody@example.test") is False
        session.rollback()
    with Session(owner_engine) as other_session:
        other_repo = tenant_repository(other_session, other_tenant, cipher=cipher)
        assert other_repo.all(Contact) == []
        other_session.rollback()
