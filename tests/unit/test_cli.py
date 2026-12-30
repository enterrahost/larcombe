"""G0 checks for the ``larcombe`` command stubs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import larcombe_core
from larcombe_core.cli import main

pytestmark = pytest.mark.gate_g0


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a command with the current interpreter and return captured text output."""
    return subprocess.run(command, capture_output=True, text=True, check=False)


def test_module_version_flag_prints_version() -> None:
    """``python -m larcombe_core --version`` prints the package version."""
    result = _run([sys.executable, "-m", "larcombe_core", "--version"])
    assert result.returncode == 0
    assert result.stdout.strip() == f"larcombe {larcombe_core.__version__}"


def test_console_script_version_flag_prints_version() -> None:
    """The installed ``larcombe`` console script prints the package version."""
    script = Path(sys.executable).with_name("larcombe")
    assert script.is_file()
    result = _run([str(script), "--version"])
    assert result.returncode == 0
    assert result.stdout.strip() == f"larcombe {larcombe_core.__version__}"


def test_doctor_json_is_a_real_read_only_report(capsys: pytest.CaptureFixture[str]) -> None:
    """G7 replaces the G0 doctor placeholder with a JSON report."""
    result = main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert result in (0, 1)
    assert "checks" in report and report["checks"]


def test_bare_invocation_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    """``larcombe`` with no command shows usage and exits zero."""
    assert main([]) == 0
    assert "usage: larcombe" in capsys.readouterr().out
