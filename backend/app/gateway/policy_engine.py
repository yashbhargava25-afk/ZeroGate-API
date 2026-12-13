from fnmatch import fnmatch
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, Field
import yaml


class ThresholdPolicy(BaseModel):
    """Behavioral anomaly detection thresholds loaded from policies.yaml."""

    bola_distinct_ids_per_minute: int = Field(default=8, ge=1)
    credential_stuffing_fails_per_minute: int = Field(default=5, ge=1)
    impossible_travel_enabled: bool = True
    impossible_travel_window_seconds: int = Field(default=3600, ge=1)
    sliding_window_seconds: int = Field(default=60, ge=1)
    ip_block_ttl_seconds: int = Field(default=300, ge=1)
    require_device_fingerprint_match: bool = True


class RouteRule(BaseModel):
    """Method and path allowlist rule."""

    methods: list[str]
    paths: list[str]


class RolePolicy(BaseModel):
    """Role-specific RBAC allowlist definition."""

    description: str = ""
    allow: list[RouteRule] = Field(default_factory=list)


class GatewayPolicies(BaseModel):
    """Root declarative Zero-Trust policy document."""

    version: str = "1.0"
    thresholds: ThresholdPolicy = Field(default_factory=ThresholdPolicy)
    roles: dict[str, RolePolicy] = Field(default_factory=dict)


POLICIES_PATH = Path(__file__).resolve().parent / "policies.yaml"


@lru_cache
def get_policies() -> GatewayPolicies:
    """Load and validate Zero-Trust RBAC and anomaly policies from YAML."""
    with POLICIES_PATH.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return GatewayPolicies.model_validate(raw)


def _match_path_pattern(request_path: str, pattern: str) -> bool:
    normalized_path = "/" + request_path.strip("/")
    normalized_pattern = "/" + pattern.strip("/")
    if normalized_pattern.endswith("/*"):
        base_prefix = normalized_pattern[:-2]
        if normalized_path == base_prefix:
            return True
    return fnmatch(normalized_path, normalized_pattern)


def evaluate_rbac(role: str, path: str, method: str) -> tuple[bool, str]:
    """Evaluate declarative RBAC allowlist for (role, path, method)."""
    policies = get_policies()
    role_policy = policies.roles.get(role.upper())
    if role_policy is None:
        return False, f"unknown_role:{role}"

    upper_method = method.upper()
    for rule in role_policy.allow:
        allowed_methods = {m.upper() for m in rule.methods}
        if upper_method not in allowed_methods and "*" not in allowed_methods:
            continue
        for pattern in rule.paths:
            if _match_path_pattern(path, pattern):
                return True, f"allow:{role}:{upper_method}:{pattern}"

    return False, f"deny_unlisted_route:{role}:{upper_method}:{path}"
