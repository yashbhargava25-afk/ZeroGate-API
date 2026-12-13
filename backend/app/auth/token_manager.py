from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

import jwt
from jwt.exceptions import InvalidTokenError
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.config import auth_settings
from app.auth.constants import (
    REVOKED_FAMILY_PREFIX,
    REVOKED_JTI_PREFIX,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_REFRESH,
)
from app.auth.schemas import TokenPairResponse
from app.core.exceptions import UnauthorizedError
from app.core.security import hash_fingerprint, verify_password
from app.db.models import (
    ActionTaken,
    AttackType,
    GatewayUser,
    TokenFamily,
    utc_now,
)
from app.incidents import service as incident_service


def create_access_token(
    *,
    user: GatewayUser,
    family_id: uuid.UUID,
    jti: str,
    device_fingerprint: str,
) -> str:
    """Mint a short-lived Access JWT bound to family, JTI, role, and device fingerprint."""
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=auth_settings.ACCESS_TOKEN_TTL_SECONDS)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "family_id": str(family_id),
        "jti": jti,
        "fp_hash": hash_fingerprint(device_fingerprint),
        "type": TOKEN_TYPE_ACCESS,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(
        payload,
        auth_settings.JWT_SECRET_KEY,
        algorithm=auth_settings.JWT_ALGORITHM,
    )


def create_refresh_token(
    *,
    user_id: uuid.UUID,
    family_id: uuid.UUID,
    jti: str,
) -> str:
    """Mint a rotating Refresh JWT tracked against a TokenFamily."""
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=auth_settings.REFRESH_TOKEN_TTL_SECONDS)
    payload = {
        "sub": str(user_id),
        "family_id": str(family_id),
        "jti": jti,
        "type": TOKEN_TYPE_REFRESH,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(
        payload,
        auth_settings.JWT_SECRET_KEY,
        algorithm=auth_settings.JWT_ALGORITHM,
    )


def decode_token(token: str, expected_type: str | None = None) -> dict[str, Any]:
    """Validate signature, expiration, and optional token type claim."""
    try:
        payload = jwt.decode(
            token,
            auth_settings.JWT_SECRET_KEY,
            algorithms=[auth_settings.JWT_ALGORITHM],
        )
    except InvalidTokenError as exc:
        raise UnauthorizedError("invalid_or_expired_token") from exc

    if expected_type and payload.get("type") != expected_type:
        raise UnauthorizedError("invalid_token_type")

    if not payload.get("sub") or not payload.get("family_id") or not payload.get("jti"):
        raise UnauthorizedError("malformed_token_claims")

    return payload


async def push_revoked_jti(
    redis: Redis,
    jti: str,
    ttl_seconds: int | None = None,
) -> None:
    """Cache a revoked JTI in Redis for sub-millisecond gateway rejection."""
    ttl = ttl_seconds or auth_settings.REFRESH_TOKEN_TTL_SECONDS
    await redis.set(f"{REVOKED_JTI_PREFIX}{jti}", "1", ex=ttl)


async def push_revoked_family(
    redis: Redis,
    family_id: uuid.UUID | str,
    jti: str | None = None,
    ttl_seconds: int | None = None,
) -> None:
    """Cache a revoked TokenFamily (and optionally its active JTI) in Redis."""
    ttl = ttl_seconds or auth_settings.REFRESH_TOKEN_TTL_SECONDS
    await redis.set(f"{REVOKED_FAMILY_PREFIX}{family_id}", "1", ex=ttl)
    if jti:
        await push_revoked_jti(redis, jti, ttl_seconds=ttl)


async def is_token_denylisted(
    redis: Redis,
    jti: str,
    family_id: uuid.UUID | str,
) -> bool:
    """Check Redis denylist for either revoked JTI or revoked TokenFamily."""
    hits = await redis.exists(
        f"{REVOKED_JTI_PREFIX}{jti}",
        f"{REVOKED_FAMILY_PREFIX}{family_id}",
    )
    return bool(hits)


async def revoke_token_family(
    session: AsyncSession,
    redis: Redis,
    family: TokenFamily,
    reason: str,
    *,
    extra_jti: str | None = None,
    commit: bool = True,
) -> TokenFamily:
    """Mark a TokenFamily revoked in PostgreSQL and push denylist keys to Redis."""
    family.is_revoked = True
    family.revoked_reason = reason
    family.updated_at = utc_now()
    session.add(family)

    await push_revoked_family(redis, family.id, jti=family.current_jti)
    if extra_jti and extra_jti != family.current_jti:
        await push_revoked_jti(redis, extra_jti)

    if commit:
        await session.commit()
        await session.refresh(family)
    else:
        await session.flush()

    return family


async def authenticate_credentials(
    session: AsyncSession,
    email: str,
    password: str,
) -> GatewayUser | None:
    """Look up GatewayUser by email and verify bcrypt password hash."""
    user = await session.scalar(
        select(GatewayUser).where(GatewayUser.email == email.lower().strip())
    )
    if user is None:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


async def issue_session_tokens(
    session: AsyncSession,
    *,
    user: GatewayUser,
    device_fingerprint: str,
    ip_address: str,
    geo_region: str,
) -> TokenPairResponse:
    """Create a fresh TokenFamily and mint initial Access + Refresh JWTs."""
    jti = uuid.uuid4().hex
    family = TokenFamily(
        user_id=user.id,
        current_jti=jti,
        device_fingerprint=device_fingerprint,
        ip_address=ip_address,
        geo_region=geo_region,
        is_revoked=False,
    )
    session.add(family)
    await session.commit()
    await session.refresh(family)

    access_token = create_access_token(
        user=user,
        family_id=family.id,
        jti=jti,
        device_fingerprint=device_fingerprint,
    )
    refresh_token = create_refresh_token(
        user_id=user.id,
        family_id=family.id,
        jti=jti,
    )

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=auth_settings.ACCESS_TOKEN_TTL_SECONDS,
        refresh_expires_in=auth_settings.REFRESH_TOKEN_TTL_SECONDS,
        family_id=family.id,
        jti=jti,
        role=user.role,
        geo_region=family.geo_region,
    )


async def rotate_refresh_token(
    session: AsyncSession,
    redis: Redis,
    *,
    refresh_token: str,
    client_ip: str,
    incoming_geo: str | None = None,
    incoming_fp: str | None = None,
) -> TokenPairResponse:
    """Rotate refresh token with automatic reuse-theft detection and family revocation."""
    payload = decode_token(refresh_token, expected_type=TOKEN_TYPE_REFRESH)

    try:
        family_uuid = uuid.UUID(str(payload["family_id"]))
        user_uuid = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise UnauthorizedError("malformed_token_claims") from exc

    incoming_jti = str(payload["jti"])
    family = await session.get(TokenFamily, family_uuid)
    if family is None or family.user_id != user_uuid:
        raise UnauthorizedError("token_family_not_found")

    is_denylisted = await is_token_denylisted(redis, incoming_jti, family.id)
    is_stale_replay = incoming_jti != family.current_jti

    if family.is_revoked or is_stale_replay or is_denylisted:
        await revoke_token_family(
            session,
            redis,
            family,
            reason="Refresh token reuse detected (potential theft)",
            extra_jti=incoming_jti,
            commit=False,
        )
        await incident_service.record_incident(
            session,
            user_id=family.user_id,
            client_ip=client_ip,
            endpoint="/api/v1/auth/refresh",
            attack_type=AttackType.TOKEN_REUSE_THEFT.value,
            risk_score=98.5,
            action_taken=ActionTaken.FAMILY_REVOKED.value,
            details={
                "severity": "CRITICAL",
                "reason": "Stale or revoked refresh token replayed",
                "family_id": str(family.id),
                "reused_jti": incoming_jti,
                "expected_jti": family.current_jti,
                "was_already_revoked": family.is_revoked,
                "incoming_geo": incoming_geo,
            },
            commit=True,
        )
        raise UnauthorizedError("token_family_compromised")

    user = await session.get(GatewayUser, family.user_id)
    if user is None or user.is_locked:
        await revoke_token_family(
            session,
            redis,
            family,
            reason="Account missing or locked during refresh",
            commit=True,
        )
        raise UnauthorizedError("account_locked_or_unavailable")

    # Rotate JTI and invalidate the previous JTI in Redis immediately
    previous_jti = family.current_jti
    new_jti = uuid.uuid4().hex
    await push_revoked_jti(redis, previous_jti)

    family.current_jti = new_jti
    family.ip_address = client_ip
    if incoming_geo:
        family.geo_region = incoming_geo
    if incoming_fp:
        family.device_fingerprint = incoming_fp
    family.updated_at = utc_now()
    session.add(family)
    await session.commit()
    await session.refresh(family)

    access_token = create_access_token(
        user=user,
        family_id=family.id,
        jti=new_jti,
        device_fingerprint=family.device_fingerprint,
    )
    new_refresh_token = create_refresh_token(
        user_id=user.id,
        family_id=family.id,
        jti=new_jti,
    )

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in=auth_settings.ACCESS_TOKEN_TTL_SECONDS,
        refresh_expires_in=auth_settings.REFRESH_TOKEN_TTL_SECONDS,
        family_id=family.id,
        jti=new_jti,
        role=user.role,
        geo_region=family.geo_region,
    )
