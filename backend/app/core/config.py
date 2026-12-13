from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class CoreSettings(BaseSettings):
    """Global application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PROJECT_NAME: str = "AegisGate Zero-Trust API Gateway"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "local"

    DATABASE_URL: str = (
        "postgresql+asyncpg://aegisgate:aegisgate_secret@postgres:5432/aegisgate_db"
    )
    REDIS_URL: str = "redis://redis:6379/0"

    MOCK_UPSTREAM: bool = True
    UPSTREAM_BASE_URL: str = "http://localhost:9000"
    CORS_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
    ]


@lru_cache
def get_core_settings() -> CoreSettings:
    """Return cached global settings instance."""
    return CoreSettings()


core_settings = get_core_settings()
