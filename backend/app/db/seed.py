import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.db.models import (
    ActionTaken,
    AttackType,
    GatewayUser,
    SecurityIncident,
    TokenFamily,
    UserRole,
)
from app.db.session import async_session_factory, init_db


def _seed_uuid(name: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_DNS, f"aegisgate.seed.{name}")


@dataclass(frozen=True, slots=True)
class SeedUserSpec:
    id: uuid.UUID
    email: str
    password: str
    role: str


SEED_USERS: list[SeedUserSpec] = [
    SeedUserSpec(
        id=_seed_uuid("user.admin"),
        email="admin@aegisgate.io",
        password="AdminPass2026!",
        role=UserRole.ADMIN.value,
    ),
    SeedUserSpec(
        id=_seed_uuid("user.analyst"),
        email="analyst@aegisgate.io",
        password="AnalystPass2026!",
        role=UserRole.ANALYST.value,
    ),
    SeedUserSpec(
        id=_seed_uuid("user.member"),
        email="member@aegisgate.io",
        password="MemberPass2026!",
        role=UserRole.MEMBER.value,
    ),
]


async def seed_data(session: AsyncSession) -> None:
    """Idempotently populate demo accounts, active token families, and historical incidents."""
    users_by_email: dict[str, GatewayUser] = {}

    for user_spec in SEED_USERS:
        stmt = select(GatewayUser).where(GatewayUser.email == user_spec.email)
        existing_user = await session.scalar(stmt)
        if existing_user is None:
            existing_user = GatewayUser(
                id=user_spec.id,
                email=user_spec.email,
                hashed_password=hash_password(user_spec.password),
                role=user_spec.role,
                is_locked=False,
            )
            session.add(existing_user)
        users_by_email[user_spec.email] = existing_user

    await session.flush()

    now = datetime.now(timezone.utc)

    seed_families = [
        TokenFamily(
            id=_seed_uuid("family.admin.primary"),
            user_id=users_by_email["admin@aegisgate.io"].id,
            current_jti="jti_seed_admin_0192a4f8c1d24e77b2",
            device_fingerprint="fp-macbook-pro-16-secops-chrome132",
            ip_address="10.24.14.8",
            geo_region="US-EAST",
            is_revoked=False,
            revoked_reason=None,
            updated_at=now - timedelta(minutes=12),
        ),
        TokenFamily(
            id=_seed_uuid("family.analyst.primary"),
            user_id=users_by_email["analyst@aegisgate.io"].id,
            current_jti="jti_seed_analyst_8821c9b04a114d05",
            device_fingerprint="fp-thinkpad-x1-soc-firefox134",
            ip_address="10.24.18.42",
            geo_region="US-WEST",
            is_revoked=False,
            revoked_reason=None,
            updated_at=now - timedelta(minutes=6),
        ),
    ]

    for fam in seed_families:
        existing_fam = await session.get(TokenFamily, fam.id)
        if existing_fam is None:
            session.add(fam)

    seed_incidents = [
        SecurityIncident(
            id=_seed_uuid("incident.1.token_reuse"),
            timestamp=now - timedelta(hours=4, minutes=20),
            user_id=users_by_email["member@aegisgate.io"].id,
            client_ip="185.220.101.44",
            endpoint="/api/v1/auth/refresh",
            attack_type=AttackType.TOKEN_REUSE_THEFT.value,
            risk_score=98.5,
            action_taken=ActionTaken.FAMILY_REVOKED.value,
            details_json=json.dumps(
                {
                    "severity": "CRITICAL",
                    "description": "Stale rotated refresh JTI replayed from Tor exit node",
                    "reused_jti": "jti_hist_9912a81f",
                    "expected_jti": "jti_hist_b440e19c",
                    "geo_region": "EU-CENTRAL",
                }
            ),
        ),
        SecurityIncident(
            id=_seed_uuid("incident.2.bola"),
            timestamp=now - timedelta(hours=3, minutes=10),
            user_id=users_by_email["member@aegisgate.io"].id,
            client_ip="198.51.100.77",
            endpoint="/proxy/records/1009",
            attack_type=AttackType.BOLA_IDOR_ENUMERATION.value,
            risk_score=91.5,
            action_taken=ActionTaken.FAMILY_REVOKED.value,
            details_json=json.dumps(
                {
                    "severity": "HIGH",
                    "description": "Sequential object ID enumeration exceeded 8 distinct IDs/min",
                    "distinct_ids_count": 9,
                    "threshold": 8,
                    "sample_ids": ["1001", "1002", "1003", "1008", "1009"],
                }
            ),
        ),
        SecurityIncident(
            id=_seed_uuid("incident.3.stuffing"),
            timestamp=now - timedelta(hours=2, minutes=5),
            user_id=None,
            client_ip="203.0.113.195",
            endpoint="/api/v1/auth/login",
            attack_type=AttackType.CREDENTIAL_STUFFING.value,
            risk_score=88.0,
            action_taken=ActionTaken.RATE_LIMITED.value,
            details_json=json.dumps(
                {
                    "severity": "HIGH",
                    "description": "Automated credential stuffing burst blocked by sliding-window limiter",
                    "failed_attempts_1m": 7,
                    "threshold": 5,
                    "target_email": "admin@aegisgate.io",
                }
            ),
        ),
        SecurityIncident(
            id=_seed_uuid("incident.4.impossible_travel"),
            timestamp=now - timedelta(hours=1, minutes=15),
            user_id=users_by_email["analyst@aegisgate.io"].id,
            client_ip="91.198.174.192",
            endpoint="/proxy/analytics/threats",
            attack_type=AttackType.IMPOSSIBLE_TRAVEL.value,
            risk_score=94.0,
            action_taken=ActionTaken.FAMILY_REVOKED.value,
            details_json=json.dumps(
                {
                    "severity": "CRITICAL",
                    "description": "Session context jumped from US-WEST to AP-SOUTH within 14 seconds",
                    "baseline_geo": "US-WEST",
                    "incoming_geo": "AP-SOUTH",
                    "elapsed_seconds": 14,
                }
            ),
        ),
        SecurityIncident(
            id=_seed_uuid("incident.5.rbac_denied"),
            timestamp=now - timedelta(minutes=28),
            user_id=users_by_email["member@aegisgate.io"].id,
            client_ip="172.16.0.55",
            endpoint="/proxy/admin/audit-logs",
            attack_type=AttackType.RBAC_DENIED.value,
            risk_score=72.0,
            action_taken=ActionTaken.BLOCKED.value,
            details_json=json.dumps(
                {
                    "severity": "MEDIUM",
                    "description": "Zero-Trust YAML RBAC policy denied MEMBER access to admin route",
                    "role": "MEMBER",
                    "method": "GET",
                    "policy_rule": "deny_unlisted_route",
                }
            ),
        ),
    ]

    for inc in seed_incidents:
        existing_inc = await session.get(SecurityIncident, inc.id)
        if existing_inc is None:
            session.add(inc)

    await session.commit()


async def seed_database() -> None:
    """Create schema tables if missing and run idempotent data seeding."""
    await init_db()
    async with async_session_factory() as session:
        await seed_data(session)


if __name__ == "__main__":
    asyncio.run(seed_database())
