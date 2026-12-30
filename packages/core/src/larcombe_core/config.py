"""Environment-backed settings for the Larcombe control plane.

Secrets are ``SecretStr`` values so accidental logging or ``repr`` output
never prints a key. The database URL is chosen explicitly: the Larcombe-specific
variable wins, then ``DATABASE_URL``; ``TEST_DATABASE_URL`` is never read by
settings. Migrations and the development scripts select the test URL
explicitly and refuse to touch the staging database.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_WEB_DIR = REPO_ROOT / "web"


class Settings(BaseSettings):
    """Runtime settings read from process environment variables."""

    model_config = SettingsConfigDict(
        extra="ignore", case_sensitive=False, populate_by_name=True
    )

    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LARCOMBE_DATABASE_URL",
            "DATABASE_URL",
        ),
    )
    admin_database_url: str | None = Field(
        default=None, validation_alias="LARCOMBE_ADMIN_DATABASE_URL"
    )
    master_key: SecretStr | None = Field(default=None, validation_alias="LARCOMBE_MASTER_KEY")
    master_key_file: Path | None = Field(
        default=None, validation_alias="LARCOMBE_MASTER_KEY_FILE"
    )
    blind_index_key: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_BLIND_INDEX_KEY"
    )
    blind_index_key_file: Path | None = Field(
        default=None, validation_alias="LARCOMBE_BLIND_INDEX_KEY_FILE"
    )
    blind_index_key_version: str = Field(
        default="1", validation_alias="LARCOMBE_BLIND_INDEX_KEY_VERSION"
    )
    audit_key: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_AUDIT_KEY"
    )
    audit_key_file: Path | None = Field(
        default=None, validation_alias="LARCOMBE_AUDIT_KEY_FILE"
    )
    audit_key_version: int = Field(
        default=1, ge=1, validation_alias="LARCOMBE_AUDIT_KEY_VERSION"
    )
    audit_previous_keys: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_AUDIT_PREVIOUS_KEYS"
    )
    audit_previous_keys_file: Path | None = Field(
        default=None, validation_alias="LARCOMBE_AUDIT_PREVIOUS_KEYS_FILE"
    )
    key_id: str = Field(default="dev-key-1", validation_alias="LARCOMBE_KEY_ID")
    key_version: int = Field(default=1, validation_alias="LARCOMBE_KEY_VERSION")

    # G2 portal and authentication settings.
    origin: str | None = Field(default=None, validation_alias="LARCOMBE_ORIGIN")
    rp_id: str | None = Field(default=None, validation_alias="LARCOMBE_RP_ID")
    root_path: str = Field(default="", validation_alias="LARCOMBE_ROOT_PATH")
    web_dir: Path | None = Field(default=None, validation_alias="LARCOMBE_WEB_DIR")
    custom_css_path: Path | None = Field(default=None, validation_alias="LARCOMBE_CUSTOM_CSS")
    session_secret: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_SESSION_SECRET"
    )
    cookie_secure: bool | None = Field(default=None, validation_alias="LARCOMBE_COOKIE_SECURE")
    allowed_ips: str = Field(default="", validation_alias="ADMIN_ALLOWED_IPS")
    trusted_proxy_ips: str = Field(default="", validation_alias="TRUSTED_PROXY_IPS")
    session_idle_minutes: int = Field(default=30, validation_alias="LARCOMBE_SESSION_IDLE_MINUTES")
    session_absolute_hours: int = Field(
        default=12, validation_alias="LARCOMBE_SESSION_ABSOLUTE_HOURS"
    )
    step_up_minutes: int = Field(default=10, validation_alias="LARCOMBE_STEP_UP_MINUTES")
    invite_ttl_hours: int = Field(default=24, validation_alias="LARCOMBE_INVITE_TTL_HOURS")
    login_max_failures: int = Field(default=5, validation_alias="LARCOMBE_LOGIN_MAX_FAILURES")
    login_window_minutes: int = Field(
        default=15, validation_alias="LARCOMBE_LOGIN_WINDOW_MINUTES"
    )
    lockout_minutes: int = Field(default=15, validation_alias="LARCOMBE_LOCKOUT_MINUTES")
    ip_max_failures: int = Field(default=30, validation_alias="LARCOMBE_IP_MAX_FAILURES")

    # G5 dispatch, pacing and worker API settings.
    hourly_pace: Literal[20, 50, 100] = Field(
        default=20, validation_alias="LARCOMBE_HOURLY_PACE"
    )
    daily_cap: int = Field(
        default=200, ge=1, le=10_000, validation_alias="LARCOMBE_DAILY_CAP"
    )
    tenant_timezone: str = Field(default="UTC", validation_alias="LARCOMBE_TENANT_TIMEZONE")
    dispatch_interval_seconds: int = Field(
        default=15, ge=1, validation_alias="LARCOMBE_DISPATCH_INTERVAL_SECONDS"
    )
    preflight_batch: int = Field(
        default=20, ge=1, validation_alias="LARCOMBE_PREFLIGHT_BATCH"
    )
    lease_seconds: int = Field(
        default=120, ge=30, le=3600, validation_alias="LARCOMBE_LEASE_SECONDS"
    )
    delivery_max_attempts: int = Field(
        default=3, ge=1, le=5, validation_alias="LARCOMBE_DELIVERY_MAX_ATTEMPTS"
    )
    retry_backoff_seconds: int = Field(
        default=300, ge=1, validation_alias="LARCOMBE_RETRY_BACKOFF_SECONDS"
    )
    worker_rate_limit_per_minute: int = Field(
        default=60, ge=1, le=600,
        validation_alias="LARCOMBE_WORKER_RATE_LIMIT_PER_MINUTE",
    )
    worker_token_secret: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_WORKER_TOKEN_SECRET"
    )
    unsubscribe_expiry_days: int = Field(
        default=365, ge=1, le=3650, validation_alias="LARCOMBE_UNSUBSCRIBE_EXPIRY_DAYS"
    )
    unsubscribe_rate_limit: int = Field(
        default=30, ge=1, le=600, validation_alias="LARCOMBE_UNSUBSCRIBE_RATE_LIMIT"
    )

    @field_validator("tenant_timezone")
    @classmethod
    def _valid_tenant_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("tenant_timezone must be a valid IANA timezone name") from None
        return value
