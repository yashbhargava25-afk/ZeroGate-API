import time
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse
import httpx

from app.auth.dependencies import AuthenticatedContext
from app.core.config import core_settings


def _build_mock_payload(
    *,
    target_path: str,
    method: str,
    ctx: AuthenticatedContext,
    latency_ms: float,
) -> dict[str, Any]:
    normalized = "/" + target_path.lstrip("/")
    segments = [seg for seg in normalized.split("/") if seg]
    resource = segments[0] if segments else "root"
    resource_id = segments[1] if len(segments) > 1 else None

    sample_data: dict[str, Any]
    if resource == "admin":
        sample_data = {
            "section": "admin_control_plane",
            "audit_status": "verified",
            "active_policies": 4,
            "target": normalized,
        }
    elif resource == "analytics":
        sample_data = {
            "window": "15m",
            "requests_inspected": 14820,
            "anomalies_blocked": 37,
            "p99_gateway_overhead_ms": 2.4,
        }
    elif resource == "records":
        sample_data = {
            "record_id": resource_id or "101",
            "classification": "CONFIDENTIAL",
            "owner_email": ctx.user.email,
            "checksum": "sha256:9f86d081884c7d659a2feaa0c55ad015",
        }
    elif resource == "users":
        sample_data = {
            "user_ref": resource_id or str(ctx.user.id),
            "role": ctx.user.role,
            "zero_trust_posture": "COMPLIANT",
        }
    else:
        sample_data = {
            "resource": resource,
            "resource_id": resource_id,
            "status": "ok",
        }

    return {
        "gateway": "AegisGate",
        "decision": "ALLOW",
        "upstream_mode": "mock",
        "method": method.upper(),
        "path": f"/proxy{normalized}",
        "principal": {
            "user_id": str(ctx.user.id),
            "email": ctx.user.email,
            "role": ctx.user.role,
            "family_id": str(ctx.family.id),
            "geo_region": ctx.family.geo_region,
        },
        "latency_ms": round(latency_ms, 2),
        "data": sample_data,
    }


async def forward_to_upstream(
    request: Request,
    *,
    target_path: str,
    ctx: AuthenticatedContext,
    started_at: float,
) -> Response:
    """Forward authorized request to configured upstream or synthesize mock response."""
    if core_settings.MOCK_UPSTREAM:
        latency_ms = (time.perf_counter() - started_at) * 1000.0
        payload = _build_mock_payload(
            target_path=target_path,
            method=request.method,
            ctx=ctx,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=200,
            content=payload,
            headers={
                "X-AegisGate-Decision": "ALLOW",
                "X-AegisGate-Role": ctx.user.role,
                "X-AegisGate-Family-Id": str(ctx.family.id),
                "X-AegisGate-Latency-Ms": f"{latency_ms:.2f}",
            },
        )

    upstream_url = (
        f"{core_settings.UPSTREAM_BASE_URL.rstrip('/')}/{target_path.lstrip('/')}"
    )
    body = await request.body()
    forward_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in {"host", "content-length", "connection"}
    }
    forward_headers["X-AegisGate-User-Id"] = str(ctx.user.id)
    forward_headers["X-AegisGate-User-Role"] = ctx.user.role
    forward_headers["X-AegisGate-Family-Id"] = str(ctx.family.id)

    async with httpx.AsyncClient(timeout=10.0) as client:
        upstream_resp = await client.request(
            method=request.method,
            url=upstream_url,
            params=request.query_params,
            content=body if body else None,
            headers=forward_headers,
        )

    latency_ms = (time.perf_counter() - started_at) * 1000.0
    resp_headers = {
        k: v
        for k, v in upstream_resp.headers.items()
        if k.lower() not in {"content-encoding", "transfer-encoding", "content-length"}
    }
    resp_headers["X-AegisGate-Decision"] = "ALLOW"
    resp_headers["X-AegisGate-Family-Id"] = str(ctx.family.id)
    resp_headers["X-AegisGate-Latency-Ms"] = f"{latency_ms:.2f}"

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
        media_type=upstream_resp.headers.get("content-type"),
    )
