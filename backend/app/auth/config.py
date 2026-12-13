from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class AuthSettings(BaseSettings):
    """Domain-scoped settings for JWT signing and token rotation TTLs."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    JWT_SECRET_KEY: str = "aegisgate_dev_signing_secret_2026"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_TTL_SECONDS: int = 300
    REFRESH_TOKEN_TTL_SECONDS: int = 86400


@lru_cache
def get_auth_settings() -> AuthSettings:
    """Return cached authentication configuration."""
    return AuthSettings()


auth_settings = get_auth_settings()
