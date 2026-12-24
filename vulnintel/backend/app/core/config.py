from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-backed application configuration."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "VulnIntel"
    environment: str = "development"
    database_url: str = Field(
        default="postgresql+psycopg://vulnintel:vulnintel@localhost:5432/vulnintel"
    )
    redis_url: str = "redis://localhost:6379/0"
    cors_origins: list[str] = ["http://localhost:5173"]
    llm_provider: str = "anthropic"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-sonnet-4-20250514"
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 3
    api_key: str | None = None
    rate_limit_per_minute: int = 120


@lru_cache
def get_settings() -> Settings:
    """Return cached settings."""
    return Settings()
