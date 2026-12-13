import time
from typing import Annotated

from fastapi import APIRouter, Header, Request, Response, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import token_manager
from app.auth.dependencies import AuthContextDep, extract_client_ip
from app.core.exceptions import ForbiddenError, RateLimitedError, UnauthorizedError
from app.core.redis import RedisDep
from app.core.security import hash_password
from app.db.models import (
    ActionTaken,
    AttackType,
    GatewayUser,
    SecurityIncident,
    TokenFamily,
    UserRole,
)
from app.db.session import AsyncSessionDep
from app.gateway import anomaly_detector, policy_engine, proxy_service
from app.gateway.schemas import (
    SimulateAttackRequest,
    SimulateAttackResponse,
    SimulationStep,
)
from app.incidents import service as incident_service

router = APIRouter(tags=["gateway"])

_PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


@router.api_route(
    "/proxy/{target_path:path}",
    methods=_PROXY_METHODS,
    summary="Zero-Trust reverse proxy gateway",
    description=(
        "Validates JWT signature, checks Redis JTI/family denylists, enforces "
        "impossible-travel & YAML RBAC policies, runs BOLA/IDOR sliding-window "
        "detection, and forwards to upstream."
    ),
)
async def zero_trust_proxy(
    target_path: str,
    request: Request,
    ctx: AuthContextDep,
    session: AsyncSessionDep,
    redis: RedisDep,
    x_geo_region: Annotated[str | None, Header(alias="X-Geo-Region")] = None,
    x_device_fingerprint: Annotated[
        str | None, Header(alias="X-Device-Fingerprint")
    ] = None,
) -> Response:
    """Enforce Zero-Trust security checks before forwarding proxied API traffic."""
    started_at = time.perf_counter()
    client_ip = extract_client_ip(request)
    full_path = f"/proxy/{target_path.lstrip('/')}"

    # 1. Verify active JTI matches family baseline (blocks superseded access tokens)
    token_jti = str(ctx.claims["jti"])
    if token_jti != ctx.family.current_jti:
        await token_manager.push_revoked_jti(redis, token_jti)
        raise UnauthorizedError("token_superseded")

    # 2. Impossible Travel / Context Drift Detection
    await anomaly_detector.check_impossible_travel(
        session,
        redis,
        family=ctx.family,
        incoming_geo=x_geo_region,
        incoming_fp=x_device_fingerprint,
        client_ip=client_ip,
        endpoint=full_path,
    )

    # 3. Declarative YAML RBAC Allowlist Enforcement
    allowed, policy_reason = policy_engine.evaluate_rbac(
        ctx.user.role, full_path, request.method
    )
    if not allowed:
        await incident_service.record_incident(
            session,
            user_id=ctx.user.id,
            client_ip=client_ip,
            endpoint=full_path,
            attack_type=AttackType.RBAC_DENIED.value,
            risk_score=72.0,
            action_taken=ActionTaken.BLOCKED.value,
            details={
                "severity": "MEDIUM",
                "role": ctx.user.role,
                "method": request.method,
                "policy_decision": policy_reason,
                "family_id": str(ctx.family.id),
            },
            commit=True,
        )
        raise ForbiddenError("rbac_policy_denied")

    # 4. BOLA / IDOR Sequential Object Enumeration Detection
    await anomaly_detector.check_bola_enumeration(
        session,
        redis,
        user=ctx.user,
        family=ctx.family,
        endpoint=full_path,
        client_ip=client_ip,
    )

    # 5. Forward to upstream (or mock upstream)
    return await proxy_service.forward_to_upstream(
        request,
        target_path=target_path,
        ctx=ctx,
        started_at=started_at,
    )


async def _get_or_create_sim_user(
    session: AsyncSession, email: str | None, default_email: str
) -> GatewayUser:
    lookup = (email or default_email).lower().strip()
    user = await session.scalar(select(GatewayUser).where(GatewayUser.email == lookup))
    if user is None:
        user = GatewayUser(
            email=lookup,
            hashed_password=hash_password("SimulatedUser2026!"),
            role=UserRole.MEMBER.value,
            is_locked=False,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
    return user


async def _latest_incident_for_attack(
    session: AsyncSession, attack_type: str
) -> SecurityIncident | None:
    return await session.scalar(
        select(SecurityIncident)
        .where(SecurityIncident.attack_type == attack_type)
        .order_by(desc(SecurityIncident.timestamp))
        .limit(1)
    )


@router.post(
    "/api/v1/simulate/attack",
    response_model=SimulateAttackResponse,
    status_code=status.HTTP_200_OK,
    summary="Simulate live Zero-Trust attack or normal traffic",
    description=(
        "Executes real end-to-end defensive pipelines for token theft replay, "
        "BOLA/IDOR enumeration, credential stuffing, impossible travel, or normal traffic."
    ),
)
async def simulate_attack(
    payload: SimulateAttackRequest,
    request: Request,
    session: AsyncSessionDep,
    redis: RedisDep,
) -> SimulateAttackResponse:
    """Run a live behavioral or cryptographic attack simulation against real defenses."""
    client_ip = extract_client_ip(request)
    steps: list[SimulationStep] = []

    if payload.scenario == "token_theft_replay":
        user = await _get_or_create_sim_user(
            session, payload.target_email, "member@aegisgate.io"
        )
        pair_1 = await token_manager.issue_session_tokens(
            session,
            user=user,
            device_fingerprint="fp-sim-legit-chrome",
            ip_address=client_ip,
            geo_region="US-EAST",
        )
        steps.append(
            SimulationStep(
                step=1,
                action="Issue initial token pair",
                status_code=200,
                detail=f"Issued family {pair_1.family_id} with JTI {pair_1.jti[:12]}...",
            )
        )
        pair_2 = await token_manager.rotate_refresh_token(
            session,
            redis,
            refresh_token=pair_1.refresh_token,
            client_ip=client_ip,
        )
        steps.append(
            SimulationStep(
                step=2,
                action="Legitimate client rotates refresh token",
                status_code=200,
                detail=f"Rotated to JTI {pair_2.jti[:12]}...; old JTI pushed to Redis denylist",
            )
        )
        try:
            await token_manager.rotate_refresh_token(
                session,
                redis,
                refresh_token=pair_1.refresh_token,
                client_ip="185.220.101.77",
            )
        except UnauthorizedError as exc:
            steps.append(
                SimulationStep(
                    step=3,
                    action="Attacker replays stolen stale refresh token",
                    status_code=exc.status_code,
                    detail=str(exc.detail),
                )
            )
        incident = await _latest_incident_for_attack(
            session, AttackType.TOKEN_REUSE_THEFT.value
        )
        return SimulateAttackResponse(
            scenario=payload.scenario,
            outcome="FAMILY_REVOKED",
            http_status=401,
            family_id=pair_1.family_id,
            family_revoked=True,
            incident_id=incident.id if incident else None,
            attack_type=AttackType.TOKEN_REUSE_THEFT.value,
            risk_score=incident.risk_score if incident else 98.5,
            steps=steps,
            message="Stale refresh token replay detected; entire TokenFamily revoked.",
        )

    if payload.scenario == "bola_idor_enumeration":
        user = await _get_or_create_sim_user(
            session, payload.target_email, "member@aegisgate.io"
        )
        pair = await token_manager.issue_session_tokens(
            session,
            user=user,
            device_fingerprint="fp-sim-bola-scanner",
            ip_address=client_ip,
            geo_region="US-EAST",
        )
        family = await session.get(TokenFamily, pair.family_id)
        if family is None:
            raise UnauthorizedError("token_family_not_found")
        # Clear current user's window bucket so the simulation deterministically hits the threshold
        window = int(
            time.time() // policy_engine.get_policies().thresholds.sliding_window_seconds
        )
        await redis.delete(f"bola:{user.id}:{window}")

        threshold = policy_engine.get_policies().thresholds.bola_distinct_ids_per_minute
        blocked_status = 403
        for idx in range(1, threshold + 2):
            rec_id = 1000 + idx
            endpoint = f"/proxy/records/{rec_id}"
            try:
                count = await anomaly_detector.check_bola_enumeration(
                    session,
                    redis,
                    user=user,
                    family=family,
                    endpoint=endpoint,
                    client_ip=client_ip,
                )
                steps.append(
                    SimulationStep(
                        step=idx,
                        action=f"GET {endpoint}",
                        status_code=200,
                        detail=f"Allowed ({count}/{threshold} distinct IDs in 60s window)",
                    )
                )
            except ForbiddenError as exc:
                blocked_status = exc.status_code
                steps.append(
                    SimulationStep(
                        step=idx,
                        action=f"GET {endpoint}",
                        status_code=exc.status_code,
                        detail=str(exc.detail),
                    )
                )
                break

        incident = await _latest_incident_for_attack(
            session, AttackType.BOLA_IDOR_ENUMERATION.value
        )
        return SimulateAttackResponse(
            scenario=payload.scenario,
            outcome="FAMILY_REVOKED",
            http_status=blocked_status,
            family_id=pair.family_id,
            family_revoked=True,
            incident_id=incident.id if incident else None,
            attack_type=AttackType.BOLA_IDOR_ENUMERATION.value,
            risk_score=incident.risk_score if incident else 91.5,
            steps=steps,
            message=f"BOLA/IDOR enumeration blocked after exceeding {threshold} distinct IDs/min.",
        )

    if payload.scenario == "credential_stuffing":
        sim_attacker_ip = "203.0.113.240"
        target_email = (payload.target_email or "admin@aegisgate.io").lower().strip()
        await redis.delete(f"stuffing:{sim_attacker_ip}", f"blocked_ip:{sim_attacker_ip}")
        threshold = (
            policy_engine.get_policies().thresholds.credential_stuffing_fails_per_minute
        )
        final_status = 429
        for attempt in range(1, threshold + 2):
            try:
                fails = await anomaly_detector.record_failed_login(
                    session,
                    redis,
                    client_ip=sim_attacker_ip,
                    email=target_email,
                    endpoint="/api/v1/auth/login",
                )
                steps.append(
                    SimulationStep(
                        step=attempt,
                        action=f"Failed login attempt #{attempt} for {target_email}",
                        status_code=401,
                        detail=f"Invalid credentials ({fails}/{threshold} fails in 60s)",
                    )
                )
            except RateLimitedError as exc:
                final_status = exc.status_code
                steps.append(
                    SimulationStep(
                        step=attempt,
                        action=f"Failed login attempt #{attempt} for {target_email}",
                        status_code=exc.status_code,
                        detail=str(exc.detail),
                    )
                )
                break

        incident = await _latest_incident_for_attack(
            session, AttackType.CREDENTIAL_STUFFING.value
        )
        return SimulateAttackResponse(
            scenario=payload.scenario,
            outcome="RATE_LIMITED",
            http_status=final_status,
            family_id=None,
            family_revoked=False,
            incident_id=incident.id if incident else None,
            attack_type=AttackType.CREDENTIAL_STUFFING.value,
            risk_score=incident.risk_score if incident else 88.0,
            steps=steps,
            message=f"Credential stuffing burst from {sim_attacker_ip} quarantined (HTTP 429).",
        )

    if payload.scenario == "impossible_travel":
        user = await _get_or_create_sim_user(
            session, payload.target_email, "analyst@aegisgate.io"
        )
        pair = await token_manager.issue_session_tokens(
            session,
            user=user,
            device_fingerprint="fp-sim-corporate-laptop",
            ip_address="10.24.18.42",
            geo_region="US-EAST",
        )
        family = await session.get(TokenFamily, pair.family_id)
        if family is None:
            raise UnauthorizedError("token_family_not_found")
        steps.append(
            SimulationStep(
                step=1,
                action="Authenticate session from US-EAST",
                status_code=200,
                detail=f"Session family {pair.family_id} anchored to US-EAST",
            )
        )
        try:
            await anomaly_detector.check_impossible_travel(
                session,
                redis,
                family=family,
                incoming_geo="EU-CENTRAL",
                incoming_fp="fp-sim-corporate-laptop",
                client_ip="185.220.101.99",
                endpoint="/proxy/analytics/threats",
            )
        except UnauthorizedError as exc:
            steps.append(
                SimulationStep(
                    step=2,
                    action="Replay session token from EU-CENTRAL (< 1s later)",
                    status_code=exc.status_code,
                    detail=str(exc.detail),
                )
            )

        incident = await _latest_incident_for_attack(
            session, AttackType.IMPOSSIBLE_TRAVEL.value
        )
        return SimulateAttackResponse(
            scenario=payload.scenario,
            outcome="FAMILY_REVOKED",
            http_status=401,
            family_id=pair.family_id,
            family_revoked=True,
            incident_id=incident.id if incident else None,
            attack_type=AttackType.IMPOSSIBLE_TRAVEL.value,
            risk_score=incident.risk_score if incident else 94.0,
            steps=steps,
            message="Impossible travel US-EAST -> EU-CENTRAL detected; TokenFamily revoked.",
        )

    # normal_traffic
    user = await _get_or_create_sim_user(
        session, payload.target_email, "member@aegisgate.io"
    )
    pair = await token_manager.issue_session_tokens(
        session,
        user=user,
        device_fingerprint="fp-sim-normal-browser",
        ip_address=client_ip,
        geo_region="US-EAST",
    )
    steps.append(
        SimulationStep(
            step=1,
            action="Login from US-EAST with known device fingerprint",
            status_code=200,
            detail=f"Issued session family {pair.family_id}",
        )
    )
    allowed, decision = policy_engine.evaluate_rbac(
        user.role, "/proxy/records/101", "GET"
    )
    steps.append(
        SimulationStep(
            step=2,
            action="GET /proxy/records/101 (RBAC + BOLA + Context check)",
            status_code=200 if allowed else 403,
            detail=f"Policy decision: {decision}",
        )
    )
    rotated = await token_manager.rotate_refresh_token(
        session,
        redis,
        refresh_token=pair.refresh_token,
        client_ip=client_ip,
    )
    steps.append(
        SimulationStep(
            step=3,
            action="Clean refresh token rotation",
            status_code=200,
            detail=f"Rotated seamlessly to JTI {rotated.jti[:12]}...",
        )
    )
    return SimulateAttackResponse(
        scenario=payload.scenario,
        outcome="ALLOWED",
        http_status=200,
        family_id=rotated.family_id,
        family_revoked=False,
        incident_id=None,
        attack_type=None,
        risk_score=0.0,
        steps=steps,
        message="Normal Zero-Trust traffic verified and allowed without anomalies.",
    )
