"""Environment-backed settings for the Larcombe control plane.

Secrets are ``SecretStr`` values so accidental logging or ``repr`` output
never prints a key. The database URL is chosen explicitly: the Larcombe-specific
variable wins, then ``DATABASE_URL``; ``TEST_DATABASE_URL`` is never read by
settings. Migrations and the development scripts select the test URL
explicitly and refuse to touch the staging database.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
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
    blind_index_key: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_BLIND_INDEX_KEY"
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
