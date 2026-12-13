from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends
from redis.asyncio import Redis

from app.core.config import core_settings

_redis_client: Redis | None = None


def create_redis_client() -> Redis:
    """Create an async Redis client configured from core settings."""
    return Redis.from_url(
        core_settings.REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
    )


def get_redis_client() -> Redis:
    """Return singleton async Redis client."""
    global _redis_client
    if _redis_client is None:
        _redis_client = create_redis_client()
    return _redis_client


async def close_redis_client() -> None:
    """Close singleton async Redis client during shutdown."""
    global _redis_client
    if _redis_client is not None:
        await _redis_client.aclose()
        _redis_client = None


async def get_redis() -> AsyncGenerator[Redis, None]:
    """FastAPI dependency yielding the active async Redis client."""
    yield get_redis_client()


RedisDep = Annotated[Redis, Depends(get_redis)]
