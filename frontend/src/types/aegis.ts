export type AttackType =
  | "TOKEN_REUSE_THEFT"
  | "BOLA_IDOR_ENUMERATION"
  | "CREDENTIAL_STUFFING"
  | "IMPOSSIBLE_TRAVEL"
  | "RBAC_DENIED";

export type ActionTaken =
  | "BLOCKED"
  | "FAMILY_REVOKED"
  | "RATE_LIMITED"
  | "ACCOUNT_LOCKED";

export type SimulationScenario =
  | "token_theft_replay"
  | "bola_idor_enumeration"
  | "impossible_travel"
  | "credential_stuffing"
  | "normal_traffic";

export interface HealthStatus {
  status: "healthy" | "degraded";
  postgres: "up" | "down";
  redis: "up" | "down";
  mock_upstream: boolean;
  version: string;
  details: Record<string, unknown>;
}

export interface SecurityIncident {
  id: string;
  timestamp: string;
  user_id: string | null;
  client_ip: string;
  endpoint: string;
  attack_type: AttackType | string;
  risk_score: number;
  action_taken: ActionTaken | string;
  details_json: string;
  details: Record<string, unknown>;
}

export interface IncidentListResponse {
  items: SecurityIncident[];
  total: number;
  critical_count: number;
  by_attack_type: Record<string, number>;
}

export interface TokenFamily {
  id: string;
  user_id: string;
  user_email: string | null;
  user_role: string | null;
  current_jti: string;
  device_fingerprint: string;
  ip_address: string;
  geo_region: string;
  is_revoked: boolean;
  revoked_reason: string | null;
  updated_at: string;
}

export interface TokenFamilyListResponse {
  items: TokenFamily[];
  total: number;
  active_count: number;
  revoked_count: number;
}

export interface SimulationStep {
  step: number;
  action: string;
  status_code: number;
  detail: string;
}

export interface SimulateAttackResponse {
  scenario: SimulationScenario;
  outcome: "BLOCKED" | "FAMILY_REVOKED" | "RATE_LIMITED" | "ALLOWED";
  http_status: number;
  family_id: string | null;
  family_revoked: boolean;
  incident_id: string | null;
  attack_type: string | null;
  risk_score: number | null;
  steps: SimulationStep[];
  message: string;
}
