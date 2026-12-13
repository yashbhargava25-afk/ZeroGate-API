from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from app.core.schemas import CustomModel


SimulationScenario = Literal[
    "token_theft_replay",
    "bola_idor_enumeration",
    "credential_stuffing",
    "impossible_travel",
    "normal_traffic",
]


class SimulateAttackRequest(CustomModel):
    """Payload to trigger a live end-to-end defense or traffic simulation."""

    scenario: SimulationScenario
    target_email: str | None = None


class SimulationStep(CustomModel):
    """Telemetry for an individual step within an attack simulation."""

    step: int
    action: str
    status_code: int
    detail: str


class SimulateAttackResponse(CustomModel):
    """Outcome summary returned by the attack simulation endpoint."""

    scenario: SimulationScenario
    outcome: Literal["BLOCKED", "FAMILY_REVOKED", "RATE_LIMITED", "ALLOWED"]
    http_status: int
    family_id: UUID | None = None
    family_revoked: bool = False
    incident_id: UUID | None = None
    attack_type: str | None = None
    risk_score: float | None = None
    steps: list[SimulationStep] = Field(default_factory=list)
    message: str


class HealthResponse(CustomModel):
    """Gateway dependency health check response."""

    status: Literal["healthy", "degraded"]
    postgres: Literal["up", "down"]
    redis: Literal["up", "down"]
    mock_upstream: bool
    version: str
    details: dict[str, Any] = Field(default_factory=dict)
