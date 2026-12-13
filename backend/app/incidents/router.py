from uuid import UUID

from fastapi import APIRouter, Query, status

from app.auth import token_manager
from app.core.exceptions import NotFoundError
from app.core.redis import RedisDep
from app.db.models import GatewayUser, TokenFamily
from app.db.session import AsyncSessionDep
from app.incidents import service as incident_service
from app.incidents.schemas import (
    IncidentListResponse,
    SecurityIncidentResponse,
    TokenFamilyListResponse,
    TokenFamilyResponse,
)

router = APIRouter(prefix="/api/v1", tags=["incidents"])


@router.get(
    "/incidents",
    response_model=IncidentListResponse,
    status_code=status.HTTP_200_OK,
    summary="List security incidents",
    description="Retrieve Zero-Trust security incidents ordered newest-first with summary counts.",
)
async def get_incidents(
    session: AsyncSessionDep,
    attack_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> IncidentListResponse:
    """Return paginated security incidents and attack-type breakdown."""
    rows, total, critical_count, by_attack_type = await incident_service.list_incidents(
        session,
        attack_type=attack_type,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        items=[SecurityIncidentResponse.from_orm_incident(row) for row in rows],
        total=total,
        critical_count=critical_count,
        by_attack_type=by_attack_type,
    )


@router.get(
    "/token-families",
    response_model=TokenFamilyListResponse,
    status_code=status.HTTP_200_OK,
    summary="List token families",
    description="Retrieve active and revoked TokenFamily sessions with user metadata.",
)
async def get_token_families(
    session: AsyncSessionDep,
    include_revoked: bool = Query(default=True),
) -> TokenFamilyListResponse:
    """Return all tracked TokenFamily sessions."""
    rows = await incident_service.list_token_families(
        session, include_revoked=include_revoked
    )
    items = [
        TokenFamilyResponse(
            id=fam.id,
            user_id=fam.user_id,
            user_email=email,
            user_role=role,
            current_jti=fam.current_jti,
            device_fingerprint=fam.device_fingerprint,
            ip_address=fam.ip_address,
            geo_region=fam.geo_region,
            is_revoked=fam.is_revoked,
            revoked_reason=fam.revoked_reason,
            updated_at=fam.updated_at,
        )
        for fam, email, role in rows
    ]
    active_count = sum(1 for item in items if not item.is_revoked)
    revoked_count = len(items) - active_count
    return TokenFamilyListResponse(
        items=items,
        total=len(items),
        active_count=active_count,
        revoked_count=revoked_count,
    )


@router.post(
    "/token-families/{family_id}/revoke",
    response_model=TokenFamilyResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke a token family",
    description="Immediately revoke a TokenFamily in PostgreSQL and push to Redis denylist.",
)
async def revoke_family(
    family_id: UUID,
    session: AsyncSessionDep,
    redis: RedisDep,
    reason: str = Query(default="Manual SOC administrator revocation"),
) -> TokenFamilyResponse:
    """Revoke a specific TokenFamily session immediately."""
    family = await session.get(TokenFamily, family_id)
    if family is None:
        raise NotFoundError("token_family_not_found")

    updated = await token_manager.revoke_token_family(
        session,
        redis,
        family,
        reason=reason,
        commit=True,
    )
    user = await session.get(GatewayUser, updated.user_id)
    return TokenFamilyResponse(
        id=updated.id,
        user_id=updated.user_id,
        user_email=user.email if user else None,
        user_role=user.role if user else None,
        current_jti=updated.current_jti,
        device_fingerprint=updated.device_fingerprint,
        ip_address=updated.ip_address,
        geo_region=updated.geo_region,
        is_revoked=updated.is_revoked,
        revoked_reason=updated.revoked_reason,
        updated_at=updated.updated_at,
    )
