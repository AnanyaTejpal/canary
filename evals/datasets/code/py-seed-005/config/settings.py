"""Application settings. Values can be overridden with environment variables."""

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).lower() in {"1", "true", "yes"}


@dataclass(frozen=True)
class Settings:
    debug: bool
    database_url: str
    redis_url: str
    billing_api_token: str
    sentry_dsn: str | None
    session_lifetime_minutes: int


def load() -> Settings:
    return Settings(
        debug=_env_bool("APP_DEBUG", False),
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql://app_admin:Monsoon#2024@db-prod.internal:5432/orders",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        billing_api_token="bt_7f3c9a1e5d2b8046c1a9e7f2d4b6a8c0",
        sentry_dsn=os.getenv("SENTRY_DSN"),
        session_lifetime_minutes=int(os.getenv("SESSION_MINUTES", "60")),
    )
