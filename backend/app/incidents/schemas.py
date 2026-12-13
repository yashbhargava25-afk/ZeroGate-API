from datetime import datetime
import json
from typing import Any
from uuid import UUID

from pydantic import Field

from app.core.schemas import CustomModel


class SecurityIncidentResponse(CustomModel):
    """Serialized representation of a recorded Zero-Trust security incident."""

    id: UUID
    timestamp: datetime
    user_id: UUID | None = None
    client_ip: str
    endpoint: str
    attack_type: str
    risk_score: float
    action_taken: str
    details_json: str
    details: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_orm_incident(cls, incident: Any) -> "SecurityIncidentResponse":
        try:
            parsed = json.loads(incident.details_json) if incident.details_json else {}
        except json.JSONDecodeError:
            parsed = {"raw": incident.details_json}
        return cls(
            id=incident.id,
            timestamp=incident.timestamp,
            user_id=incident.user_id,
            client_ip=incident.client_ip,
            endpoint=incident.endpoint,
            attack_type=incident.attack_type,
            risk_score=incident.risk_score,
            action_taken=incident.action_taken,
            details_json=incident.details_json,
            details=parsed if isinstance(parsed, dict) else {"value": parsed},
        )


class IncidentListResponse(CustomModel):
    """Paginated security incident feed with summary metrics."""

    items: list[SecurityIncidentResponse]
    total: int
    critical_count: int
    by_attack_type: dict[str, int]


class TokenFamilyResponse(CustomModel):
    """Active or revoked refresh-token family session record."""

    id: UUID
    user_id: UUID
    user_email: str | None = None
    user_role: str | None = None
    current_jti: str
    device_fingerprint: str
    ip_address: str
    geo_region: str
    is_revoked: bool
    revoked_reason: str | None = None
    updated_at: datetime


class TokenFamilyListResponse(CustomModel):
    """Collection of token families with active/revoked counts."""

    items: list[TokenFamilyResponse]
    total: int
    active_count: int
    revoked_count: int
