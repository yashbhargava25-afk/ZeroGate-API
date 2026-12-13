from datetime import datetime, timezone
import re
import time
import uuid

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import token_manager
from app.core.exceptions import ForbiddenError, RateLimitedError, UnauthorizedError
from app.db.models import ActionTaken, AttackType, GatewayUser, TokenFamily
from app.gateway.policy_engine import get_policies
from app.incidents import service as incident_service

_STATIC_SEGMENTS = {
    "proxy",
    "admin",
    "users",
    "records",
    "reports",
    "analytics",
    "billing",
    "system",
    "orders",
    "service",
    "profile",
    "metrics",
    "incidents",
    "audit",
    "audit-logs",
    "settings",
    "summary",
    "threats",
    "health",
}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ID_WITH_DIGITS_RE = re.compile(r"^(?:\d+|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$")


def extract_object_id(path: str) -> str | None:
    """Extract a resource object identifier from a proxied REST path."""
    segments = [seg for seg in path.strip("/").split("/") if seg]
    for seg in reversed(segments):
        lower = seg.lower()
        if lower in _STATIC_SEGMENTS:
            continue
        if _UUID_RE.match(seg) or _ID_WITH_DIGITS_RE.match(seg):
            return seg
    return None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def check_bola_enumeration(
    session: AsyncSession,
    redis: Redis,
    *,
    user: GatewayUser,
    family: TokenFamily,
    endpoint: str,
    client_ip: str,
) -> int:
    """Detect BOLA/IDOR object ID enumeration using a 60s Redis set window."""
    object_id = extract_object_id(endpoint)
    if object_id is None:
        return 0

    thresholds = get_policies().thresholds
    window = int(time.time() // thresholds.sliding_window_seconds)
    redis_key = f"bola:{user.id}:{window}"

    await redis.sadd(redis_key, object_id)
    await redis.expire(redis_key, thresholds.sliding_window_seconds)
    distinct_count = int(await redis.scard(redis_key))

    if distinct_count > thresholds.bola_distinct_ids_per_minute:
        await token_manager.revoke_token_family(
            session,
            redis,
            family,
            reason=(
                f"BOLA/IDOR enumeration detected ({distinct_count} distinct IDs "
                f"> {thresholds.bola_distinct_ids_per_minute}/min)"
            ),
            commit=False,
        )
        await incident_service.record_incident(
            session,
            user_id=user.id,
            client_ip=client_ip,
            endpoint=endpoint,
            attack_type=AttackType.BOLA_IDOR_ENUMERATION.value,
            risk_score=91.5,
            action_taken=ActionTaken.FAMILY_REVOKED.value,
            details={
                "severity": "HIGH",
                "distinct_ids_in_window": distinct_count,
                "threshold": thresholds.bola_distinct_ids_per_minute,
                "triggering_object_id": object_id,
                "family_id": str(family.id),
                "redis_key": redis_key,
            },
            commit=True,
        )
        raise ForbiddenError("bola_idor_enumeration_detected")

    return distinct_count


async def ensure_ip_not_blocked(redis: Redis, client_ip: str) -> None:
    """Reject requests from IPs currently quarantined for credential stuffing."""
    blocked_key = f"blocked_ip:{client_ip}"
    if await redis.exists(blocked_key):
        ttl = await redis.ttl(blocked_key)
        raise RateLimitedError(
            "ip_blocked_credential_stuffing",
            retry_after=max(int(ttl), 1) if ttl and ttl > 0 else 60,
        )


async def record_failed_login(
    session: AsyncSession,
    redis: Redis,
    *,
    client_ip: str,
    email: str,
    endpoint: str = "/api/v1/auth/login",
) -> int:
    """Track failed login attempts per IP in a 60s Redis sliding window."""
    thresholds = get_policies().thresholds
    key = f"stuffing:{client_ip}"
    now_ts = time.time()
    cutoff = now_ts - thresholds.sliding_window_seconds
    member = f"{now_ts}:{uuid.uuid4().hex[:8]}"

    await redis.zremrangebyscore(key, "-inf", cutoff)
    await redis.zadd(key, {member: now_ts})
    await redis.expire(key, thresholds.sliding_window_seconds)
    fail_count = int(await redis.zcard(key))

    if fail_count > thresholds.credential_stuffing_fails_per_minute:
        await redis.set(
            f"blocked_ip:{client_ip}",
            "1",
            ex=thresholds.ip_block_ttl_seconds,
        )
        await incident_service.record_incident(
            session,
            user_id=None,
            client_ip=client_ip,
            endpoint=endpoint,
            attack_type=AttackType.CREDENTIAL_STUFFING.value,
            risk_score=88.0,
            action_taken=ActionTaken.RATE_LIMITED.value,
            details={
                "severity": "HIGH",
                "failed_attempts_1m": fail_count,
                "threshold": thresholds.credential_stuffing_fails_per_minute,
                "target_email": email,
                "block_ttl_seconds": thresholds.ip_block_ttl_seconds,
            },
            commit=True,
        )
        raise RateLimitedError(
            "credential_stuffing_detected",
            retry_after=thresholds.ip_block_ttl_seconds,
        )

    return fail_count


async def clear_failed_logins(redis: Redis, client_ip: str) -> None:
    """Reset failed login sliding window after successful authentication."""
    await redis.delete(f"stuffing:{client_ip}")


async def check_impossible_travel(
    session: AsyncSession,
    redis: Redis,
    *,
    family: TokenFamily,
    incoming_geo: str | None,
    incoming_fp: str | None,
    client_ip: str,
    endpoint: str,
) -> None:
    """Detect sudden geo-region jumps or device-fingerprint drift against TokenFamily."""
    thresholds = get_policies().thresholds
    if not thresholds.impossible_travel_enabled:
        return

    now = datetime.now(timezone.utc)
    elapsed_seconds = max(0.0, (now - _ensure_utc(family.updated_at)).total_seconds())

    geo_mismatch = (
        bool(incoming_geo)
        and incoming_geo.strip().upper() != family.geo_region.strip().upper()
        and elapsed_seconds <= thresholds.impossible_travel_window_seconds
    )
    fp_mismatch = (
        thresholds.require_device_fingerprint_match
        and bool(incoming_fp)
        and incoming_fp.strip() != family.device_fingerprint.strip()
    )

    if not geo_mismatch and not fp_mismatch:
        return

    reasons: list[str] = []
    if geo_mismatch:
        reasons.append(
            f"Geo jump {family.geo_region} -> {incoming_geo} in {elapsed_seconds:.1f}s"
        )
    if fp_mismatch:
        reasons.append("Device fingerprint drift from session baseline")
    reason_text = "; ".join(reasons)

    await token_manager.revoke_token_family(
        session,
        redis,
        family,
        reason=f"Impossible travel / context drift: {reason_text}",
        commit=False,
    )
    await incident_service.record_incident(
        session,
        user_id=family.user_id,
        client_ip=client_ip,
        endpoint=endpoint,
        attack_type=AttackType.IMPOSSIBLE_TRAVEL.value,
        risk_score=94.0,
        action_taken=ActionTaken.FAMILY_REVOKED.value,
        details={
            "severity": "CRITICAL",
            "reason": reason_text,
            "baseline_geo": family.geo_region,
            "incoming_geo": incoming_geo,
            "baseline_fp": family.device_fingerprint,
            "incoming_fp": incoming_fp,
            "elapsed_seconds": round(elapsed_seconds, 2),
            "family_id": str(family.id),
        },
        commit=True,
    )
    raise UnauthorizedError("impossible_travel_detected")
