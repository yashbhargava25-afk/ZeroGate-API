from typing import Annotated

from fastapi import APIRouter, Header, Request, status

from app.auth import token_manager
from app.auth.constants import DEFAULT_DEVICE_FINGERPRINT, DEFAULT_GEO_REGION
from app.auth.dependencies import AuthContextDep, extract_client_ip
from app.auth.schemas import (
    LoginRequest,
    LogoutResponse,
    RefreshRequest,
    TokenPairResponse,
    UserProfileResponse,
)
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.redis import RedisDep
from app.db.session import AsyncSessionDep
from app.gateway import anomaly_detector

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post(
    "/login",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate and issue rotating JWT pair",
    description=(
        "Verifies user credentials against PostgreSQL, enforces Redis credential-stuffing "
        "rate limiting, and anchors a new TokenFamily to device fingerprint and geo region."
    ),
)
async def login(
    payload: LoginRequest,
    request: Request,
    session: AsyncSessionDep,
    redis: RedisDep,
    x_device_fingerprint: Annotated[
        str | None, Header(alias="X-Device-Fingerprint")
    ] = None,
    x_geo_region: Annotated[str | None, Header(alias="X-Geo-Region")] = None,
) -> TokenPairResponse:
    """Authenticate principal and mint Access + Refresh JWT pair."""
    client_ip = extract_client_ip(request)
    await anomaly_detector.ensure_ip_not_blocked(redis, client_ip)

    user = await token_manager.authenticate_credentials(
        session, payload.email, payload.password
    )
    if user is None:
        await anomaly_detector.record_failed_login(
            session,
            redis,
            client_ip=client_ip,
            email=payload.email,
            endpoint="/api/v1/auth/login",
        )
        raise UnauthorizedError("invalid_credentials")

    if user.is_locked:
        raise ForbiddenError("account_locked")

    await anomaly_detector.clear_failed_logins(redis, client_ip)

    device_fp = (x_device_fingerprint or DEFAULT_DEVICE_FINGERPRINT).strip()
    geo_region = (x_geo_region or DEFAULT_GEO_REGION).strip().upper()

    return await token_manager.issue_session_tokens(
        session,
        user=user,
        device_fingerprint=device_fp,
        ip_address=client_ip,
        geo_region=geo_region,
    )


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate refresh token with reuse-theft detection",
    description=(
        "Rotates the active refresh token JTI. Replaying an already-rotated or "
        "revoked JTI revokes the entire TokenFamily and logs a CRITICAL incident."
    ),
)
async def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    session: AsyncSessionDep,
    redis: RedisDep,
    x_device_fingerprint: Annotated[
        str | None, Header(alias="X-Device-Fingerprint")
    ] = None,
    x_geo_region: Annotated[str | None, Header(alias="X-Geo-Region")] = None,
) -> TokenPairResponse:
    """Exchange a valid refresh token for a freshly rotated token pair."""
    client_ip = extract_client_ip(request)
    return await token_manager.rotate_refresh_token(
        session,
        redis,
        refresh_token=payload.refresh_token,
        client_ip=client_ip,
        incoming_geo=x_geo_region,
        incoming_fp=x_device_fingerprint,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke current TokenFamily session",
)
async def logout(
    ctx: AuthContextDep,
    session: AsyncSessionDep,
    redis: RedisDep,
) -> LogoutResponse:
    """Explicitly revoke the caller's active TokenFamily and cache in Redis."""
    await token_manager.revoke_token_family(
        session,
        redis,
        ctx.family,
        reason="Explicit user logout",
        commit=True,
    )
    return LogoutResponse(
        revoked=True,
        family_id=ctx.family.id,
        reason="Explicit user logout",
    )


@router.get(
    "/me",
    response_model=UserProfileResponse,
    status_code=status.HTTP_200_OK,
    summary="Get authenticated principal profile",
)
async def get_me(ctx: AuthContextDep) -> UserProfileResponse:
    """Return profile details for the authenticated Zero-Trust principal."""
    return UserProfileResponse.model_validate(ctx.user)
