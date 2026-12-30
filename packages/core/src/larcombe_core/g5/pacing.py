"""Tenant pacing settings, dispatch gates and lease-expiry retry computation."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select, text

from larcombe_core.db.models import Message, Setting

PRESETS = (20, 50, 100)


@dataclass(frozen=True)
class PacingConfig:
    per_hour: int
    daily_cap: int
    timezone: str

    @property
    def spacing_seconds(self) -> int:
        return spacing_seconds(self.per_hour)


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    reason: str | None = None
    retry_after: int | None = None


def spacing_seconds(per_hour: int) -> int:
    if per_hour not in PRESETS:
        raise ValueError("per_hour must be one of 20, 50, 100")
    return 3600 // per_hour


def validate_pacing(*, per_hour: object, daily_cap: object, timezone: object) -> PacingConfig:
    if isinstance(per_hour, bool) or not isinstance(per_hour, int) or per_hour not in PRESETS:
        raise ValueError("per_hour must be one of 20, 50, 100")
    if (
        isinstance(daily_cap, bool)
        or not isinstance(daily_cap, int)
        or not 1 <= daily_cap <= 10_000
    ):
        raise ValueError("daily_cap must be an integer between 1 and 10000")
    if not isinstance(timezone, str) or not timezone.strip():
        raise ValueError("timezone is required")
    try:
        ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError("timezone must be a valid IANA name") from None
    return PacingConfig(per_hour=per_hour, daily_cap=daily_cap, timezone=timezone)


def default_pacing(settings) -> PacingConfig:
    return validate_pacing(
        per_hour=settings.hourly_pace,
        daily_cap=settings.daily_cap,
        timezone=settings.tenant_timezone,
    )


def get_pacing(repo, settings) -> PacingConfig:
    row = repo.session.scalar(
        select(Setting).where(Setting.tenant_id == repo.tenant_id, Setting.key == "pacing")
    )
    if row is None or not isinstance(row.value_json, dict):
        return default_pacing(settings)
    value = row.value_json
    return validate_pacing(
        per_hour=value.get("per_hour"),
        daily_cap=value.get("daily_cap"),
        timezone=value.get("timezone"),
    )


def save_pacing(repo, *, per_hour, daily_cap, timezone, updated_by=None) -> PacingConfig:
    config = validate_pacing(per_hour=per_hour, daily_cap=daily_cap, timezone=timezone)
    repo.put_setting(
        "pacing",
        {"per_hour": config.per_hour, "daily_cap": config.daily_cap, "timezone": config.timezone},
        updated_by=updated_by,
    )
    return config


def _seconds_until_next_local_midnight(now: datetime, timezone: str) -> int:
    tz = ZoneInfo(timezone)
    local = now.astimezone(tz)
    next_day = local.date() + timedelta(days=1)
    midnight = datetime.combine(next_day, time.min, tzinfo=tz)
    return max(1, math.ceil((midnight - local).total_seconds()))


def dispatch_gate(repo, now: datetime, pacing: PacingConfig) -> GateResult:
    """One-outstanding-lease, pacing spacing and tenant-local daily-cap gate."""
    session = repo.session
    outstanding = session.execute(
        select(Message.lease_expires_at)
        .where(
            Message.tenant_id == repo.tenant_id,
            Message.state == "dispatched",
            Message.lease_expires_at.is_not(None),
            Message.lease_expires_at > now,
        )
        .order_by(Message.lease_expires_at.asc())
        .limit(1)
    ).scalar_one_or_none()
    if outstanding is not None:
        return GateResult(
            allowed=False,
            reason="lease_active",
            retry_after=max(1, math.ceil((outstanding - now).total_seconds())),
        )
    latest = session.scalar(
        select(func.max(Message.dispatched_at)).where(Message.tenant_id == repo.tenant_id)
    )
    pacing_retry: int | None = None
    pacing_blocked = False
    if latest is not None:
        slot = latest + timedelta(seconds=pacing.spacing_seconds)
        if now < slot:
            pacing_blocked = True
            pacing_retry = max(1, math.ceil((slot - now).total_seconds()))
    local = now.astimezone(ZoneInfo(pacing.timezone))
    dispatched_today = int(
        session.execute(
            text(
                "SELECT count(*) FROM messages WHERE tenant_id = :t "
                "AND dispatched_at IS NOT NULL "
                "AND (dispatched_at AT TIME ZONE :tz)::date = (:now AT TIME ZONE :tz)::date"
            ),
            {"t": repo.tenant_id, "tz": pacing.timezone, "now": now},
        ).scalar_one()
        or 0
    )
    del local
    if dispatched_today >= pacing.daily_cap:
        return GateResult(
            allowed=False,
            reason="daily_cap",
            retry_after=_seconds_until_next_local_midnight(now, pacing.timezone),
        )
    if pacing_blocked:
        return GateResult(allowed=False, reason="pacing", retry_after=pacing_retry)
    return GateResult(allowed=True)


def retry_backoff_seconds(base: int, attempt: int) -> int:
    """Exponential retry delay: base * 2^(attempt-1), capped at 3600 seconds."""
    return min(3600, base * (2 ** max(0, attempt - 1)))
