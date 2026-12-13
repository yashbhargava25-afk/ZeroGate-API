# AegisGate Threat Model (STRIDE & OWASP API Top 10)

This document defines the security boundaries, adversary capabilities, STRIDE threat analysis, and OWASP API Security Top 10 (2023) mitigations enforced by the AegisGate Zero-Trust API Gateway.

---

## 1. Trust Boundaries

1. **Untrusted Edge Ingress (`Client -> Gateway`):** All external HTTP callers, headers (`X-Forwarded-For`, `X-Geo-Region`, `X-Device-Fingerprint`), and bearer/refresh tokens are treated as untrusted until cryptographically verified and contextually validated.
2. **Gateway Control Plane (`FastAPI + Redis + YAML Policy Engine`):** Performs stateless JWT signature checks, sub-millisecond Redis denylist lookups (`revoked_jti:*`, `revoked_family:*`), behavioral sliding-window analytics (`bola:*`, `stuffing:*`), and declarative RBAC enforcement (`policies.yaml`).
3. **Persistence Plane (`PostgreSQL`):** Stores authoritative `GatewayUser`, `TokenFamily`, and immutable `SecurityIncident` audit records.
4. **Upstream Services (`Gateway -> Upstream`):** Receives only requests that pass all Zero-Trust checks, enriched with verified identity headers (`X-AegisGate-User-Id`, `X-AegisGate-User-Role`, `X-AegisGate-Family-Id`).

---

## 2. STRIDE Threat Matrix

| STRIDE Category | Concrete Threat | Control Implemented in AegisGate | Enforcement Module |
| --- | --- | --- | --- |
| **Spoofing** | Stolen or replayed JWT / refresh token | Short-lived Access JWT (300s), rotating Refresh JWT `jti`, device fingerprint SHA-256 binding (`fp_hash`), Redis denylist + `TokenFamily` revocation | `backend/app/auth/token_manager.py` |
| **Tampering** | JWT claim modification or role elevation | HS256 cryptographic signature validation (`PyJWT`), strict `type` claim verification (`access` vs `refresh`), DB-backed `GatewayUser` role lookup | `backend/app/auth/dependencies.py` |
| **Repudiation** | Attacker denies performing BOLA or brute-force actions | Every block, rate-limit, and revocation persists an immutable `SecurityIncident` record with UTC timestamp, IP, endpoint, `risk_score`, and `details_json` | `backend/app/incidents/service.py` |
| **Information Disclosure** | Unauthorized sequential scraping of tenant records (IDOR) | Redis 60s set sliding window (`bola:<user_id>:<window>`) blocking >8 distinct IDs/min and revoking the session family | `backend/app/gateway/anomaly_detector.py` |
| **Denial of Service** | Automated login credential stuffing / password spraying | Redis sorted-set sliding window (`stuffing:<ip>`) quarantining offending IPs (`blocked_ip:<ip>`) with HTTP `429` | `backend/app/gateway/anomaly_detector.py` |
| **Elevation of Privilege** | Standard `MEMBER` invoking `/proxy/admin/*` endpoints | Default-deny declarative YAML RBAC allowlist (`policies.yaml`) evaluated per role, method, and path pattern | `backend/app/gateway/policy_engine.py` |

---

## 3. OWASP API Security Top 10 (2023) Coverage

| OWASP ID | Category | AegisGate Defense Mechanism |
| --- | --- | --- |
| **API1:2023** | **Broken Object Level Authorization (BOLA)** | Extracts resource IDs from proxied REST paths (`/proxy/records/{id}`, UUIDs, alphanumeric IDs) and tracks distinct object IDs per user in a 60s Redis set (`bola:<user_id>:<window>`). Exceeding `bola_distinct_ids_per_minute: 8` immediately returns `403 Forbidden`, revokes the entire `TokenFamily`, and logs a `BOLA_IDOR_ENUMERATION` incident (`risk_score=91.5`). |
| **API2:2023** | **Broken Authentication** | Issues short-lived Access JWTs (`300s`) paired with single-use rotating Refresh JWTs anchored to a `TokenFamily`. Replaying a previously rotated refresh `jti` triggers `TOKEN_REUSE_THEFT` (`risk_score=98.5`), revokes the entire family in PostgreSQL and Redis, and terminates both attacker and compromised sessions (`401 token_family_compromised`). |
| **API4:2023** | **Unrestricted Resource Consumption** | Enforces a 60s Redis sorted-set sliding window (`stuffing:<ip>`) on failed authentication attempts. Exceeding `credential_stuffing_fails_per_minute: 5` blocks the source IP (`blocked_ip:<ip>`) with HTTP `429 Too Many Requests` (`Retry-After`) and logs `CREDENTIAL_STUFFING` (`risk_score=88.0`). |
| **API5:2023** | **Broken Function Level Authorization** | Evaluates every proxied request against `backend/app/gateway/policies.yaml` using default-deny role-to-method/path allowlists (`ADMIN`, `ANALYST`, `MEMBER`, `SERVICE_ACCOUNT`). Unauthorized administrative or cross-role invocations return `403 Forbidden` (`rbac_policy_denied`) and log `RBAC_DENIED` (`risk_score=72.0`). |
| **API8:2023** | **Security Misconfiguration / Context Drift** | Impossible Travel & Device Context Drift detection (`check_impossible_travel`) compares `X-Geo-Region` and `X-Device-Fingerprint` against the `TokenFamily` baseline, revoking hijacked sessions on sudden geo jumps (e.g., `US-EAST` -> `EU-CENTRAL`). |
