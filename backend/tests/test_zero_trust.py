from collections.abc import AsyncGenerator
import time
from typing import Any

from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.redis import get_redis
from app.db.models import Base
from app.db.seed import seed_data
from app.db.session import get_db
from app.main import app


class InMemoryAsyncRedis:
    """Deterministic in-memory async Redis double supporting strings, sets, and zsets."""

    def __init__(self) -> None:
        self._strings: dict[str, str] = {}
        self._sets: dict[str, set[str]] = {}
        self._zsets: dict[str, dict[str, float]] = {}
        self._expiry: dict[str, float] = {}

    def _evict_if_expired(self, key: str) -> None:
        exp = self._expiry.get(key)
        if exp is not None and time.time() >= exp:
            self._strings.pop(key, None)
            self._sets.pop(key, None)
            self._zsets.pop(key, None)
            self._expiry.pop(key, None)

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        self._evict_if_expired(key)
        return self._strings.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self._strings[key] = value
        if ex is not None:
            self._expiry[key] = time.time() + ex
        return True

    async def exists(self, *keys: str) -> int:
        count = 0
        for key in keys:
            self._evict_if_expired(key)
            if key in self._strings or key in self._sets or key in self._zsets:
                count += 1
        return count

    async def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            found = False
            for store in (self._strings, self._sets, self._zsets):
                if key in store:
                    store.pop(key, None)
                    found = True
            self._expiry.pop(key, None)
            if found:
                removed += 1
        return removed

    async def expire(self, key: str, seconds: int) -> bool:
        self._evict_if_expired(key)
        if key in self._strings or key in self._sets or key in self._zsets:
            self._expiry[key] = time.time() + seconds
            return True
        return False

    async def ttl(self, key: str) -> int:
        self._evict_if_expired(key)
        exp = self._expiry.get(key)
        if exp is None:
            return -1
        return max(0, int(exp - time.time()))

    async def sadd(self, key: str, *values: str) -> int:
        self._evict_if_expired(key)
        bucket = self._sets.setdefault(key, set())
        before = len(bucket)
        for val in values:
            bucket.add(str(val))
        return len(bucket) - before

    async def scard(self, key: str) -> int:
        self._evict_if_expired(key)
        return len(self._sets.get(key, set()))

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self._evict_if_expired(key)
        zset = self._zsets.setdefault(key, {})
        added = 0
        for member, score in mapping.items():
            if member not in zset:
                added += 1
            zset[member] = float(score)
        return added

    async def zremrangebyscore(
        self, key: str, min_score: float | str, max_score: float | str
    ) -> int:
        self._evict_if_expired(key)
        zset = self._zsets.get(key)
        if not zset:
            return 0
        lo = float("-inf") if min_score == "-inf" else float(min_score)
        hi = float("inf") if max_score == "+inf" else float(max_score)
        to_remove = [m for m, s in zset.items() if lo <= s <= hi]
        for m in to_remove:
            del zset[m]
        return len(to_remove)

    async def zcard(self, key: str) -> int:
        self._evict_if_expired(key)
        return len(self._zsets.get(key, {}))

    async def aclose(self) -> None:
        return None


@pytest.fixture
async def test_env() -> AsyncGenerator[dict[str, Any], None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with session_factory() as seed_session:
        await seed_data(seed_session)

    fake_redis = InMemoryAsyncRedis()

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    async def _override_get_redis() -> AsyncGenerator[InMemoryAsyncRedis, None]:
        yield fake_redis

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = _override_get_redis

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield {
            "client": client,
            "redis": fake_redis,
            "session_factory": session_factory,
        }

    app.dependency_overrides.clear()
    await engine.dispose()


async def _login(
    client: AsyncClient,
    email: str,
    password: str,
    *,
    fp: str = "fp-pytest-device",
    geo: str = "US-EAST",
    ip: str = "10.10.1.5",
) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={
            "X-Device-Fingerprint": fp,
            "X-Geo-Region": geo,
            "X-Forwarded-For": ip,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_health_and_seeded_baseline(test_env: dict[str, Any]) -> None:
    client: AsyncClient = test_env["client"]

    health = await client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "healthy"
    assert body["postgres"] == "up"
    assert body["redis"] == "up"

    incidents = await client.get("/api/v1/incidents")
    assert incidents.status_code == 200
    inc_data = incidents.json()
    assert inc_data["total"] == 5

    families = await client.get("/api/v1/token-families")
    assert families.status_code == 200
    fam_data = families.json()
    assert fam_data["total"] == 2
    assert fam_data["active_count"] == 2


@pytest.mark.asyncio
async def test_token_rotation_and_stale_reuse_revokes_family(
    test_env: dict[str, Any],
) -> None:
    client: AsyncClient = test_env["client"]

    pair_1 = await _login(client, "member@aegisgate.io", "MemberPass2026!")
    family_id = pair_1["family_id"]

    # Legitimate refresh rotation succeeds
    rotate_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair_1["refresh_token"]},
        headers={"X-Device-Fingerprint": "fp-pytest-device", "X-Geo-Region": "US-EAST"},
    )
    assert rotate_resp.status_code == 200
    pair_2 = rotate_resp.json()
    assert pair_2["jti"] != pair_1["jti"]
    assert pair_2["family_id"] == family_id

    # Stale refresh token replay triggers TOKEN_REUSE_THEFT and revokes family
    replay_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair_1["refresh_token"]},
        headers={"X-Forwarded-For": "185.220.101.50"},
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["detail"] == "token_family_compromised"

    # Even the newly rotated access token is now rejected because family is revoked
    proxy_resp = await client.get(
        "/proxy/records/101",
        headers={"Authorization": f"Bearer {pair_2['access_token']}"},
    )
    assert proxy_resp.status_code == 401

    # Verify DB TokenFamily is revoked and CRITICAL incident was recorded
    fam_resp = await client.get("/api/v1/token-families")
    target_family = next(
        f for f in fam_resp.json()["items"] if f["id"] == family_id
    )
    assert target_family["is_revoked"] is True

    inc_resp = await client.get(
        "/api/v1/incidents", params={"attack_type": "TOKEN_REUSE_THEFT"}
    )
    latest_inc = inc_resp.json()["items"][0]
    assert latest_inc["risk_score"] == 98.5
    assert latest_inc["action_taken"] == "FAMILY_REVOKED"


@pytest.mark.asyncio
async def test_bola_idor_enumeration_blocks_and_revokes_family(
    test_env: dict[str, Any],
) -> None:
    client: AsyncClient = test_env["client"]
    pair = await _login(client, "member@aegisgate.io", "MemberPass2026!")
    headers = {
        "Authorization": f"Bearer {pair['access_token']}",
        "X-Device-Fingerprint": "fp-pytest-device",
        "X-Geo-Region": "US-EAST",
    }

    # First 8 distinct record IDs are allowed
    for record_id in range(1001, 1009):
        resp = await client.get(f"/proxy/records/{record_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["decision"] == "ALLOW"

    # 9th distinct record ID crosses threshold (> 8/min) -> 403 & revokes family
    blocked = await client.get("/proxy/records/1009", headers=headers)
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "bola_idor_enumeration_detected"

    # Subsequent access with same token is denied because family was revoked
    follow_up = await client.get("/proxy/records/1001", headers=headers)
    assert follow_up.status_code == 401

    inc_resp = await client.get(
        "/api/v1/incidents", params={"attack_type": "BOLA_IDOR_ENUMERATION"}
    )
    latest = inc_resp.json()["items"][0]
    assert latest["action_taken"] == "FAMILY_REVOKED"
    assert latest["endpoint"] == "/proxy/records/1009"


@pytest.mark.asyncio
async def test_impossible_travel_revokes_session(test_env: dict[str, Any]) -> None:
    client: AsyncClient = test_env["client"]
    pair = await _login(
        client,
        "analyst@aegisgate.io",
        "AnalystPass2026!",
        fp="fp-analyst-mac",
        geo="US-EAST",
    )

    # Matching region succeeds
    ok_resp = await client.get(
        "/proxy/analytics/threats",
        headers={
            "Authorization": f"Bearer {pair['access_token']}",
            "X-Device-Fingerprint": "fp-analyst-mac",
            "X-Geo-Region": "US-EAST",
        },
    )
    assert ok_resp.status_code == 200

    # Instant jump to EU-CENTRAL triggers impossible travel revocation
    drift_resp = await client.get(
        "/proxy/analytics/threats",
        headers={
            "Authorization": f"Bearer {pair['access_token']}",
            "X-Device-Fingerprint": "fp-analyst-mac",
            "X-Geo-Region": "EU-CENTRAL",
            "X-Forwarded-For": "185.220.101.90",
        },
    )
    assert drift_resp.status_code == 401
    assert drift_resp.json()["detail"] == "impossible_travel_detected"

    inc_resp = await client.get(
        "/api/v1/incidents", params={"attack_type": "IMPOSSIBLE_TRAVEL"}
    )
    latest = inc_resp.json()["items"][0]
    assert latest["action_taken"] == "FAMILY_REVOKED"
    assert latest["risk_score"] == 94.0


@pytest.mark.asyncio
async def test_rbac_denial_on_admin_routes(test_env: dict[str, Any]) -> None:
    client: AsyncClient = test_env["client"]

    member_pair = await _login(client, "member@aegisgate.io", "MemberPass2026!")
    denied = await client.get(
        "/proxy/admin/users",
        headers={"Authorization": f"Bearer {member_pair['access_token']}"},
    )
    assert denied.status_code == 403
    assert denied.json()["detail"] == "rbac_policy_denied"

    inc_resp = await client.get(
        "/api/v1/incidents", params={"attack_type": "RBAC_DENIED"}
    )
    assert inc_resp.json()["items"][0]["endpoint"] == "/proxy/admin/users"

    admin_pair = await _login(client, "admin@aegisgate.io", "AdminPass2026!")
    allowed = await client.get(
        "/proxy/admin/users",
        headers={"Authorization": f"Bearer {admin_pair['access_token']}"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["decision"] == "ALLOW"


@pytest.mark.asyncio
async def test_credential_stuffing_blocks_ip(test_env: dict[str, Any]) -> None:
    client: AsyncClient = test_env["client"]
    attacker_ip = "198.51.100.88"

    for _ in range(5):
        fail = await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@aegisgate.io", "password": "WrongPassword!"},
            headers={"X-Forwarded-For": attacker_ip},
        )
        assert fail.status_code == 401

    # 6th failure exceeds threshold of 5/min -> 429 Too Many Requests
    blocked = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegisgate.io", "password": "WrongPassword!"},
        headers={"X-Forwarded-For": attacker_ip},
    )
    assert blocked.status_code == 429
    assert blocked.json()["detail"] == "credential_stuffing_detected"

    inc_resp = await client.get(
        "/api/v1/incidents", params={"attack_type": "CREDENTIAL_STUFFING"}
    )
    latest = inc_resp.json()["items"][0]
    assert latest["client_ip"] == attacker_ip
    assert latest["action_taken"] == "RATE_LIMITED"


@pytest.mark.asyncio
async def test_attack_simulation_and_manual_revoke(test_env: dict[str, Any]) -> None:
    client: AsyncClient = test_env["client"]

    normal = await client.post(
        "/api/v1/simulate/attack", json={"scenario": "normal_traffic"}
    )
    assert normal.status_code == 200
    assert normal.json()["outcome"] == "ALLOWED"
    assert normal.json()["family_revoked"] is False

    sim_theft = await client.post(
        "/api/v1/simulate/attack", json={"scenario": "token_theft_replay"}
    )
    assert sim_theft.status_code == 200
    assert sim_theft.json()["outcome"] == "FAMILY_REVOKED"
    assert sim_theft.json()["attack_type"] == "TOKEN_REUSE_THEFT"

    # Manual revoke of the normal traffic family
    family_id = normal.json()["family_id"]
    rev = await client.post(f"/api/v1/token-families/{family_id}/revoke")
    assert rev.status_code == 200
    assert rev.json()["is_revoked"] is True
