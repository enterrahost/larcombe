"""Environment-backed settings for the Larcombe control plane.

Secrets are ``SecretStr`` values so accidental logging or ``repr`` output
never prints a key. The database URL is chosen explicitly: the Larcombe-specific
variable wins, then ``DATABASE_URL``; ``TEST_DATABASE_URL`` is never read by
settings. Migrations and the development scripts select the test URL
explicitly and refuse to touch the staging database.
"""

from __future__ import annotations

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings read from process environment variables."""

    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False)

    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LARCOMBE_DATABASE_URL",
            "DATABASE_URL",
        ),
    )
    master_key: SecretStr | None = Field(default=None, validation_alias="LARCOMBE_MASTER_KEY")
    blind_index_key: SecretStr | None = Field(
        default=None, validation_alias="LARCOMBE_BLIND_INDEX_KEY"
    )
    key_id: str = Field(default="dev-key-1", validation_alias="LARCOMBE_KEY_ID")
    key_version: int = Field(default=1, validation_alias="LARCOMBE_KEY_VERSION")
