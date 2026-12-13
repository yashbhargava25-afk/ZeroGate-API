from contextlib import asynccontextmanager
import os
from typing import AsyncGenerator

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.auth.router import router as auth_router
from app.core.config import core_settings
from app.core.redis import RedisDep, close_redis_client
from app.db.seed import seed_database
from app.db.session import AsyncSessionDep, engine
from app.gateway.router import router as gateway_router
from app.gateway.schemas import HealthResponse
from app.incidents.router import router as incidents_router


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize schema/seed data on startup and cleanly release pools on shutdown."""
    if core_settings.ENVIRONMENT != "test" and "PYTEST_CURRENT_TEST" not in os.environ:
        await seed_database()
    yield
    await close_redis_client()
    await engine.dispose()


app = FastAPI(
    title=core_settings.PROJECT_NAME,
    version=core_settings.VERSION,
    description=(
        "Enterprise-grade Zero-Trust API Gateway & Real-Time Behavioral Anomaly Detector "
        "with rotating refresh-token families, Redis sliding-window analytics, and YAML RBAC."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=core_settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(incidents_router)
app.include_router(gateway_router)


@app.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    tags=["health"],
    summary="Gateway health check",
)
async def health_check(
    session: AsyncSessionDep,
    redis: RedisDep,
) -> HealthResponse:
    """Verify PostgreSQL and Redis connectivity for orchestrators and monitors."""
    pg_status = "down"
    redis_status = "down"
    details: dict[str, str] = {}

    try:
        await session.execute(text("SELECT 1"))
        pg_status = "up"
    except Exception as exc:
        details["postgres_error"] = str(exc)

    try:
        pong = await redis.ping()
        if pong:
            redis_status = "up"
    except Exception as exc:
        details["redis_error"] = str(exc)

    overall = "healthy" if pg_status == "up" and redis_status == "up" else "degraded"
    return HealthResponse(
        status=overall,
        postgres=pg_status,
        redis=redis_status,
        mock_upstream=core_settings.MOCK_UPSTREAM,
        version=core_settings.VERSION,
        details=details,
    )
