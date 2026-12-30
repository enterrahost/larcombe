"""G8 release/CI configuration checks: gates, workflow, Makefile, docs."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.gate_g8

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("gate", range(9))
def test_every_gate_marker_collects_at_least_one_test(gate: int) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-m",
            f"gate_g{gate}",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert result.returncode == 0, (
        f"gate_g{gate} collection failed:\n{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
    )
    collected = [
        line.strip()
        for line in result.stdout.splitlines()
        if "::" in line and line.strip().startswith("tests/")
    ]
    assert collected, f"gate_g{gate} has no collected tests:\n{result.stdout[-1000:]}"


def test_ci_keeps_matrix_and_required_checks() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for expected in (
        "ubuntu-24.04",
        "image: postgres:16",
        "uv python install 3.12",
        "uv sync --all-packages --dev --locked",
        "uv run ruff check .",
        "python3 deploy/secret-scan.py",
        "uv run python deploy/license-scan.py",
        "pip-audit",
        "uv run playwright install --with-deps chromium",
        "uv run pytest -q",
        "--cov=larcombe_core",
        "--cov-report=term-missing",
    ):
        assert expected in workflow, expected
    assert (ROOT / "deploy" / "license-scan.py").is_file()
    assert (ROOT / "deploy" / "secret-scan.py").is_file()


def test_makefile_exposes_required_targets() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("help:", "test:", "gate:", "lint:", "acceptance:", "coverage:"):
        assert target in makefile, target
    for command in (
        "uv run pytest -q",
        "uv run pytest -m gate_g$(GATE) -q",
        "uv run ruff check .",
        "uv run pytest tests/e2e/test_acceptance.py -q",
        "uv run pytest --cov=larcombe_core --cov-report=term-missing -q",
    ):
        assert command in makefile, command
    assert "GATE ?= 0" in makefile


def test_acceptance_suite_is_marked_gate_g8() -> None:
    path = ROOT / "tests" / "e2e" / "test_acceptance.py"
    assert path.is_file()
    content = path.read_text(encoding="utf-8")
    assert "pytestmark = pytest.mark.gate_g8" in content
    for scenario in ("Scenario A", "Scenario B", "Scenario C", "Scenario D", "Scenario E"):
        assert scenario in content
