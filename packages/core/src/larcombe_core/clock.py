"""Injectable UTC clock for authentication timing.

Tests monkeypatch ``larcombe_core.clock.now`` so no test sleeps for expiry,
replay, TOTP-step or lockout windows.
"""

from __future__ import annotations

from datetime import UTC, datetime


def now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)
