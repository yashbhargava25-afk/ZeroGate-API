# AegisGate System Architecture

AegisGate follows a domain-driven FastAPI layout (`core/`, `db/`, `auth/`, `gateway/`, `incidents/`) separating cryptographic identity lifecycle, declarative RBAC policy evaluation, Redis behavioral sliding-window analytics, and forensic audit persistence.

---

## 1. Zero-Trust Request Inspection & Token-Family Rotation Flow

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant Gateway as AegisGate Proxy / Auth
    participant Redis as Redis 7 (Denylist & Sliding Windows)
    participant Policy as YAML RBAC Policy Engine
    participant DB as PostgreSQL 16 (Async SQLAlchemy)
    participant Upstream as Upstream Service / Mock

    Client->>Gateway: POST /api/v1/auth/login (X-Device-Fingerprint, X-Geo-Region)
    Gateway->>Redis: EXISTS blocked_ip:<ip>
    Gateway->>DB: Verify GatewayUser bcrypt hash & create TokenFamily (jti_1)
    Gateway-->>Client: Access JWT (300s, jti_1) + Refresh JWT (jti_1)

    Note over Client,Upstream: Normal Proxied API Request
    Client->>Gateway: GET /proxy/records/101 (Bearer jti_1)
    Gateway->>Gateway: PyJWT signature, exp & type=access check
    Gateway->>Redis: EXISTS revoked_jti:jti_1, revoked_family:<fam_id>
    Gateway->>DB: Load TokenFamily & GatewayUser (active & unlocked)
    Gateway->>Gateway: Impossible Travel & Fingerprint Drift check
    Gateway->>Policy: evaluate_rbac(role, "/proxy/records/101", "GET")
    Gateway->>Redis: SADD bola:<user_id>:<window> "101" & SCARD <= 8
    Gateway->>Upstream: Forward request + X-AegisGate-* headers
    Upstream-->>Client: 200 OK (X-AegisGate-Decision: ALLOW)

    Note over Client,DB: Refresh Token Rotation & Theft Detection
    Client->>Gateway: POST /api/v1/auth/refresh (jti_1)
    Gateway->>Redis: SET revoked_jti:jti_1 "1"
    Gateway->>DB: Rotate TokenFamily.current_jti = jti_2
    Gateway-->>Client: New Access JWT (jti_2) + Refresh JWT (jti_2)

    Client->>Gateway: Attacker replays stale Refresh JWT (jti_1)
    Gateway->>Redis: SET revoked_family:<fam_id> "1", revoked_jti:jti_2 "1"
    Gateway->>DB: Revoke TokenFamily + INSERT SecurityIncident (TOKEN_REUSE_THEFT, 98.5)
    Gateway-->>Client: 401 Unauthorized (token_family_compromised)
```

---

## 2. Domain Package Responsibilities

| Domain | Path | Responsibilities |
| --- | --- | --- |
| **Core** | `backend/app/core/` | Global `CoreSettings`, async Redis client lifecycle, bcrypt/SHA-256 helpers, standardized UTC Pydantic base model, typed HTTP exceptions. |
| **Database** | `backend/app/db/` | Async SQLAlchemy 2.0 ORM models (`GatewayUser`, `TokenFamily`, `SecurityIncident`), session factory, and idempotent CLI/startup seeder. |
| **Auth** | `backend/app/auth/` | JWT minting/decoding (`PyJWT`), single-use refresh rotation, JTI & family denylist caching in Redis, bearer context extraction. |
| **Gateway** | `backend/app/gateway/` | YAML RBAC loader & evaluator (`policies.yaml`), Redis BOLA/stuffing/impossible-travel detectors, reverse proxy, and live attack simulator. |
| **Incidents** | `backend/app/incidents/` | Forensic `SecurityIncident` queries, `TokenFamily` inventory, and one-click session kill-switch APIs. |
