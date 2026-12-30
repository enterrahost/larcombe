"""G0 checks for the workspace packages, entry points and repository metadata."""

from __future__ import annotations

import importlib
from importlib import metadata
from pathlib import Path

import pytest

pytestmark = pytest.mark.gate_g0

ROOT = Path(__file__).resolve().parents[2]

PACKAGES = [
    ("larcombe_contracts", "larcombe-contracts"),
    ("larcombe_core", "larcombe-core"),
    ("larcombe_compliance_can_spam", "larcombe-compliance-can-spam"),
    ("larcombe_compliance_popia", "larcombe-compliance-popia"),
    ("larcombe_sender", "larcombe-sender"),
]

COMPLIANCE_ENTRY_POINTS = {"can-spam", "popia"}


@pytest.mark.parametrize(("module_name", "distribution_name"), PACKAGES)
def test_package_imports_and_version_matches_metadata(
    module_name: str, distribution_name: str
) -> None:
    """Each workspace package imports and reports its installed distribution version."""
    module = importlib.import_module(module_name)
    assert module.__version__ == metadata.version(distribution_name)


def test_compliance_entry_points_are_declared_and_loadable() -> None:
    """The first-party compliance entry points are installed and loadable.

    Third-party modules may declare the same entry-point group, so only the
    presence of the first-party names is required, never an exact set.
    """
    entry_points = {
        entry.name: entry for entry in metadata.entry_points(group="larcombe.compliance")
    }
    assert COMPLIANCE_ENTRY_POINTS <= entry_points.keys()
    for name in sorted(COMPLIANCE_ENTRY_POINTS):
        assert callable(entry_points[name].load())


def test_license_and_notice_exist() -> None:
    """The repository carries the Apache-2.0 licence and the NOTICE attribution."""
    license_path = ROOT / "LICENSE"
    notice_path = ROOT / "NOTICE"
    assert license_path.is_file()
    assert notice_path.is_file()
    license_text = license_path.read_text(encoding="utf-8")
    notice_text = notice_path.read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "SellBird" in notice_text
    assert "not copied" in notice_text.lower()


def test_readme_attributes_sellbird_as_design_reference() -> None:
    """The README records the SellBird prior-art attribution and code boundary."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = readme.lower()
    assert "sellbird" in lowered
    assert "no sellbird code is copied" in lowered or "not copied" in lowered
    assert "not a fork" in lowered
