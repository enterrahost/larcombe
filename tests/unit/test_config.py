"""G1 settings checks: database URL selection never falls back to TEST_DATABASE_URL."""

from __future__ import annotations

import pytest

from larcombe_core.config import Settings

pytestmark = pytest.mark.gate_g1


def test_database_url_does_not_fall_back_to_test_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TEST_DATABASE_URL alone does not populate Settings.database_url."""
    monkeypatch.delenv("LARCOMBE_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("TEST_DATABASE_URL", "postgresql+psycopg://example/test_only")
    assert Settings().database_url is None


def test_database_url_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    """LARCOMBE_DATABASE_URL wins over DATABASE_URL; either is accepted."""
    monkeypatch.delenv("LARCOMBE_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://example/app")
    monkeypatch.setenv("TEST_DATABASE_URL", "postgresql+psycopg://example/test_only")
    assert Settings().database_url == "postgresql+psycopg://example/app"
    monkeypatch.setenv("LARCOMBE_DATABASE_URL", "postgresql+psycopg://example/larcombe")
    assert Settings().database_url == "postgresql+psycopg://example/larcombe"
