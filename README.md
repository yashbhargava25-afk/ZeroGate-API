# AegisGate — Zero-Trust API Gateway & Real-Time Behavioral Anomaly Detector

[![Zero-Trust CI](https://img.shields.io/badge/CI-Ruff%20%7C%20Bandit%20%7C%20Pytest%20%7C%20Vite-10b981?style=flat-square)](./.github/workflows/zero-trust-ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab?style=flat-square)](./backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square)](./backend/app/main.py)
[![React 18](https://img.shields.io/badge/SOC%20Dashboard-React%2018%20%2B%20Tailwind-38bdf8?style=flat-square)](./frontend/package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](./LICENSE)

**AegisGate** is an enterprise-grade **Zero-Trust API Gateway & Real-Time Behavioral Anomaly Detector** combining domain-driven FastAPI architecture, cryptographic refresh-token family rotation, Redis sliding-window behavioral analytics, declarative YAML RBAC, an adversarial benchmark CLI, and a dark-mode React SOC control plane.

![AegisGate Zero-Trust Dashboard](docs/zerotrust-dashboard.png)

---

## Core Security Capabilities

- **Cryptographic Refresh-Token Family Rotation (`PyJWT` + Redis Denylist):** Issues 5-minute Access JWTs bound to `family_id`, `jti`, and SHA-256 `fp_hash`. Replaying any previously rotated refresh `jti` immediately revokes the entire `TokenFamily`, caches `revoked_family:*` and `revoked_jti:*` in Redis, and logs a `CRITICAL` (`risk_score=98.5`) `TOKEN_REUSE_THEFT` incident.
- **BOLA / IDOR Enumeration Detector (OWASP API1):** Tracks distinct object IDs accessed per user in a 60s Redis set (`bola:<user_id>:<window>`). Exceeding `8` distinct IDs/min blocks the request (`403 Forbidden`), revokes the session family, and records `BOLA_IDOR_ENUMERATION`.
- **Credential Stuffing Limiter (OWASP API4):** Uses a 60s Redis sorted-set sliding window (`stuffing:<ip>`) to quarantine brute-force IPs (`429 Too Many Requests`) after `5` failed logins/min.
- **Impossible Travel & Device Context Drift:** Compares incoming `X-Geo-Region` and `X-Device-Fingerprint` headers against the `TokenFamily` baseline and revokes compromised sessions on instant geo jumps (e.g., `US-EAST` -> `EU-CENTRAL`).
- **Declarative YAML RBAC (OWASP API5):** Default-deny role-to-route allowlists (`ADMIN`, `ANALYST`, `MEMBER`, `SERVICE_ACCOUNT`) defined in [`backend/app/gateway/policies.yaml`](./backend/app/gateway/policies.yaml).
- **Dark-Mode React SOC Control Plane:** Live Postgres/Redis health telemetry, attack vector distribution chart, one-click interactive threat simulator, active token-family kill-switch table, and expandable JSON forensic incident feed.

---

## Architecture Overview

```mermaid
flowchart LR
    C["API Client / Attacker"] -->|"Bearer JWT + Context Headers"| GW["AegisGate Proxy (/proxy/*)"]
    GW -->|"1. Signature + Redis Denylist"| R[("Redis 7")]
    GW -->|"2. Impossible Travel & BOLA Window"| R
    GW -->|"3. Declarative RBAC"| P["policies.yaml"]
    GW -->|"4. Session & Audit Log"| PG[("PostgreSQL 16")]
    GW -->|"5. Verified Traffic"| UP["Upstream / Mock API"]
    SOC["React SOC Dashboard (:5173)"] -->|"Telemetry, Kill-Switch & Simulator"| GW
```

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md), [docs/ADR-001-refresh-token-family-rotation.md](./docs/ADR-001-refresh-token-family-rotation.md), and [THREAT_MODEL.md](./THREAT_MODEL.md) for sequence diagrams and STRIDE/OWASP mappings.

---

## Adversarial Benchmark Suite

The [`cli/aegis_bench.py`](./cli/aegis_bench.py) benchmark tool executes **35 automated adversarial and benign scenarios** against the live gateway and exports results to [`benchmarks/latest_results.md`](./benchmarks/latest_results.md):

| Benchmark Dimension | Scenarios Tested | Target / Expected Behavior |
| --- | --- | --- |
| **Token Theft Replay** | 5 rotated-JTI replay attacks | `401 token_family_compromised` + `TokenFamily` auto-revoked |
| **BOLA / IDOR Enumeration** | 5 sequential ID sweep bursts | `403 bola_idor_enumeration_detected` + `TokenFamily` auto-revoked |
| **Impossible Travel** | 5 instant `US-EAST` -> `EU-CENTRAL` jumps | `401 impossible_travel_detected` + `TokenFamily` auto-revoked |
| **Credential Stuffing** | 5 brute-force login bursts (6 attempts/IP) | `429 credential_stuffing_detected` IP quarantine |
| **RBAC Privilege Escalation** | 5 `MEMBER` -> `/proxy/admin/*` probes | `403 rbac_policy_denied` + `RBAC_DENIED` audit row |
| **Benign Authenticated Traffic** | 10 valid `ADMIN` / `MEMBER` calls | `200 OK` (`0.0%` False Positive Rate, `< 8 ms` gateway overhead) |

---

## Quickstart (`Makefile`)

```bash
# 1. Start PostgreSQL 16, Redis 7, FastAPI backend (:8000), and React SOC dashboard (:5173)
make up

# 2. Run automated Zero-Trust pytest suite
make test

# 3. Run Ruff lint + Bandit SAST scan
make lint

# 4. Run 35-scenario adversarial benchmark against the live gateway
make bench

# 5. Full local verification (py_compile, pytest, frontend build, docker compose config)
make verify

# 6. Tear down stack and volumes
make down
```

### Demo Accounts (Seeded Idempotently on Startup)

| Role | Email | Password |
| --- | --- | --- |
| `ADMIN` | `admin@aegisgate.io` | `AdminPass2026!` |
| `ANALYST` | `analyst@aegisgate.io` | `AnalystPass2026!` |
| `MEMBER` | `member@aegisgate.io` | `MemberPass2026!` |
