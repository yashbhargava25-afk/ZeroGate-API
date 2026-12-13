import type {
  HealthStatus,
  IncidentListResponse,
  SimulateAttackResponse,
  SimulationScenario,
  TokenFamily,
  TokenFamilyListResponse,
} from "../types/aegis";

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || "http://localhost:8000"
).replace(/\/+$/, "");

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`HTTP ${response.status}: ${text || response.statusText}`);
  }
  return (await response.json()) as T;
}

export async function fetchHealth(): Promise<HealthStatus> {
  return requestJson<HealthStatus>("/health");
}

export async function fetchIncidents(
  attackType?: string,
  limit = 100
): Promise<IncidentListResponse> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (attackType && attackType !== "ALL") {
    params.set("attack_type", attackType);
  }
  return requestJson<IncidentListResponse>(`/api/v1/incidents?${params.toString()}`);
}

export async function fetchTokenFamilies(): Promise<TokenFamilyListResponse> {
  return requestJson<TokenFamilyListResponse>("/api/v1/token-families");
}

export async function revokeTokenFamily(
  familyId: string,
  reason = "Revoked via SOC Control Plane Kill-Switch"
): Promise<TokenFamily> {
  const params = new URLSearchParams({ reason });
  return requestJson<TokenFamily>(
    `/api/v1/token-families/${encodeURIComponent(familyId)}/revoke?${params.toString()}`,
    { method: "POST" }
  );
}

export async function simulateAttack(
  scenario: SimulationScenario
): Promise<{ data: SimulateAttackResponse; latencyMs: number }> {
  const start = performance.now();
  const data = await requestJson<SimulateAttackResponse>("/api/v1/simulate/attack", {
    method: "POST",
    body: JSON.stringify({ scenario }),
  });
  const latencyMs = Number((performance.now() - start).toFixed(2));
  return { data, latencyMs };
}
