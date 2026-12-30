"""Shared pytest configuration for the Larcombe test suite.

Gate markers are declared canonically in the root pyproject. The helpers here
map a gate number to its marker and register the same markers defensively so
``--strict-markers`` still resolves them when a checkout is run without the
project configuration.
"""

from __future__ import annotations

import base64
import os

import pytest

# Deterministic test-only audit key. Runtime/dev guards reject test keys only
# outside loopback/test origins; tests always use local test origins.
os.environ.setdefault(
    "LARCOMBE_AUDIT_KEY", base64.b64encode(b"9" * 32).decode("ascii")
)

GATE_COUNT = 9


def gate_marker(number: int) -> pytest.MarkDecorator:
    """Return the ``gate_g<number>`` marker for a gate between 0 and 8.

    Raises ``ValueError`` outside that range so a typo cannot silently create
    a marker that no gate command selects.
    """
    if not 0 <= number < GATE_COUNT:
        raise ValueError(f"gate number must be between 0 and {GATE_COUNT - 1}")
    return getattr(pytest.mark, f"gate_g{number}")


def pytest_configure(config: pytest.Config) -> None:
    """Register the gate markers for every test run."""
    for number in range(GATE_COUNT):
        config.addinivalue_line(
            "markers",
            f"gate_g{number}: gate G{number} acceptance tests",
        )
