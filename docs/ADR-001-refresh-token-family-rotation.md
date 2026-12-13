# ADR-001: Cryptographic Refresh-Token Family Rotation with Redis Denylist Backing

- **Status:** Accepted
- **Date:** 2026-12-14
- **Authors:** Principal Security Infrastructure Engineering

## Context

Stateless JSON Web Tokens (JWTs) cannot be revoked before their `exp` timestamp without introducing shared revocation state. Conversely, purely database-backed opaque tokens add primary-DB roundtrips to every proxied request, and unrotated long-lived refresh tokens leave a wide compromise window if exfiltrated from browser storage or memory.

## Decision

AegisGate implements **Token-Family Rotation** backed by dual-layer persistence:

1. **Short-Lived Access JWTs (`300s` TTL):** Embed `sub`, `email`, `role`, `family_id`, `jti`, and a SHA-256 `fp_hash` of the device fingerprint.
2. **Rotating Single-Use Refresh JWTs (`86400s` TTL):** Bound to a `TokenFamily` record in PostgreSQL tracking `current_jti`, `device_fingerprint`, `ip_address`, `geo_region`, and `is_revoked`.
3. **Sub-Millisecond Redis Denylist:** Every rotated `jti` (`revoked_jti:<jti>`) and revoked family (`revoked_family:<family_id>`) is written to Redis with a TTL matching the refresh lifecycle so gateway ingress checks reject compromised tokens before hitting upstream services.
4. **Automatic Compromise Detection:** If any caller presents a refresh token whose `jti` no longer matches `TokenFamily.current_jti` (or already appears in the denylist), AegisGate treats the event as a **Refresh-Token Reuse Theft** (`TOKEN_REUSE_THEFT`, `risk_score=98.5`), revokes the entire `TokenFamily`, invalidates the active `jti`, and persists a `CRITICAL` `SecurityIncident`.

## Consequences

- **Positive:** Stolen refresh tokens are neutralized on first conflicting use; attackers and compromised sessions are evicted simultaneously; gateway revocation checks execute in sub-millisecond Redis latency.
- **Negative:** Requires Redis availability for denylist caching and strict single-flight refresh discipline on client applications (concurrent refresh calls from two tabs using the same `jti` will trigger compromise detection).
