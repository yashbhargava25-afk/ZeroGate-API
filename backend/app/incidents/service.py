import json
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import GatewayUser, SecurityIncident, TokenFamily


async def record_incident(
    session: AsyncSession,
    *,
    client_ip: str,
    endpoint: str,
    attack_type: str,
    risk_score: float,
    action_taken: str,
    details: dict[str, Any],
    user_id: UUID | None = None,
    commit: bool = True,
) -> SecurityIncident:
    """Persist a Zero-Trust security incident row to PostgreSQL."""
    incident = SecurityIncident(
        user_id=user_id,
        client_ip=client_ip,
        endpoint=endpoint,
        attack_type=attack_type,
        risk_score=risk_score,
        action_taken=action_taken,
        details_json=json.dumps(details, default=str),
    )
    session.add(incident)
    if commit:
        await session.commit()
        await session.refresh(incident)
    else:
        await session.flush()
    return incident


async def list_incidents(
    session: AsyncSession,
    *,
    attack_type: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[SecurityIncident], int, int, dict[str, int]]:
    """Query security incidents ordered newest-first with aggregate breakdown."""
    stmt = select(SecurityIncident).order_by(desc(SecurityIncident.timestamp))
    if attack_type:
        stmt = stmt.where(SecurityIncident.attack_type == attack_type)

    rows = (await session.scalars(stmt.offset(offset).limit(limit))).all()

    total_stmt = select(func.count(SecurityIncident.id))
    if attack_type:
        total_stmt = total_stmt.where(SecurityIncident.attack_type == attack_type)
    total = int(await session.scalar(total_stmt) or 0)

    critical_count = int(
        await session.scalar(
            select(func.count(SecurityIncident.id)).where(
                SecurityIncident.risk_score >= 90.0
            )
        )
        or 0
    )

    breakdown_rows = (
        await session.execute(
            select(SecurityIncident.attack_type, func.count(SecurityIncident.id)).group_by(
                SecurityIncident.attack_type
            )
        )
    ).all()
    by_attack_type = {str(atype): int(cnt) for atype, cnt in breakdown_rows}

    return list(rows), total, critical_count, by_attack_type


async def list_token_families(
    session: AsyncSession,
    *,
    include_revoked: bool = True,
) -> list[tuple[TokenFamily, str | None, str | None]]:
    """Fetch token families joined with principal email and role."""
    stmt = (
        select(TokenFamily, GatewayUser.email, GatewayUser.role)
        .outerjoin(GatewayUser, TokenFamily.user_id == GatewayUser.id)
        .order_by(desc(TokenFamily.updated_at))
    )
    if not include_revoked:
        stmt = stmt.where(TokenFamily.is_revoked.is_(False))
    rows = (await session.execute(stmt)).all()
    return [(row[0], row[1], row[2]) for row in rows]
