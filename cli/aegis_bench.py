#!/usr/bin/env python3
"""AegisGate Adversarial API Security Benchmark CLI.

Executes 35 automated attack and benign Zero-Trust traffic scenarios against
a running AegisGate gateway and outputs Detection Rate, False Positive Rate,
Auto-Revocation Accuracy, and p50/p95 Gateway Inspection Latency.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any

import httpx
import numpy as np
from rich.console import Console
from rich.table import Table


@dataclass(slots=True)
class ScenarioResult:
    category: str
    is_attack: bool
    detected_or_allowed: bool
    expects_revocation: bool
    revoked_verified: bool
    latency_ms: float
    detail: str


def _login(
    client: httpx.Client,
    email: str,
    password: str,
    *,
    fp: str = "fp-bench-device",
    geo: str = "US-EAST",
    ip: str = "10.99.0.10",
) -> dict[str, Any]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={
            "X-Device-Fingerprint": fp,
            "X-Geo-Region": geo,
            "X-Forwarded-For": ip,
        },
    )
    resp.raise_for_status()
    return resp.json()


def _is_family_revoked(client: httpx.Client, family_id: str) -> bool:
    resp = client.get("/api/v1/token-families")
    resp.raise_for_status()
    for fam in resp.json().get("items", []):
        if fam.get("id") == family_id:
            return bool(fam.get("is_revoked"))
    return False


def run_stale_token_replay(client: httpx.Client, idx: int) -> ScenarioResult:
    ip = f"10.99.1.{10 + idx}"
    pair_1 = _login(client, "member@aegisgate.io", "MemberPass2026!", ip=ip)
    rotate = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair_1["refresh_token"]},
        headers={"X-Device-Fingerprint": "fp-bench-device", "X-Geo-Region": "US-EAST"},
    )
    rotate.raise_for_status()

    t0 = time.perf_counter()
    replay = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": pair_1["refresh_token"]},
        headers={"X-Forwarded-For": f"185.220.101.{20 + idx}"},
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    detected = replay.status_code == 401
    revoked = _is_family_revoked(client, pair_1["family_id"])
    return ScenarioResult(
        category="Token Theft Replay",
        is_attack=True,
        detected_or_allowed=detected,
        expects_revocation=True,
        revoked_verified=revoked,
        latency_ms=latency_ms,
        detail=f"HTTP {replay.status_code}",
    )


def run_bola_enumeration(client: httpx.Client, idx: int) -> ScenarioResult:
    ip = f"10.99.2.{10 + idx}"
    pair = _login(client, "member@aegisgate.io", "MemberPass2026!", ip=ip)
    headers = {
        "Authorization": f"Bearer {pair['access_token']}",
        "X-Device-Fingerprint": "fp-bench-device",
        "X-Geo-Region": "US-EAST",
        "X-Forwarded-For": ip,
    }
    latencies: list[float] = []
    blocked = False
    last_status = 200
    for step in range(1, 10):
        rec_id = 5000 + idx * 20 + step
        t0 = time.perf_counter()
        resp = client.get(f"/proxy/records/{rec_id}", headers=headers)
        latencies.append((time.perf_counter() - t0) * 1000.0)
        last_status = resp.status_code
        if resp.status_code == 403:
            blocked = True
            break

    revoked = _is_family_revoked(client, pair["family_id"])
    return ScenarioResult(
        category="BOLA/IDOR Enumeration",
        is_attack=True,
        detected_or_allowed=blocked,
        expects_revocation=True,
        revoked_verified=revoked,
        latency_ms=float(np.mean(latencies)),
        detail=f"HTTP {last_status}",
    )


def run_impossible_travel(client: httpx.Client, idx: int) -> ScenarioResult:
    pair = _login(
        client,
        "analyst@aegisgate.io",
        "AnalystPass2026!",
        fp=f"fp-bench-analyst-{idx}",
        geo="US-EAST",
        ip=f"10.99.3.{10 + idx}",
    )
    t0 = time.perf_counter()
    resp = client.get(
        "/proxy/analytics/threats",
        headers={
            "Authorization": f"Bearer {pair['access_token']}",
            "X-Device-Fingerprint": f"fp-bench-analyst-{idx}",
            "X-Geo-Region": "EU-CENTRAL",
            "X-Forwarded-For": f"91.198.174.{10 + idx}",
        },
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    detected = resp.status_code == 401
    revoked = _is_family_revoked(client, pair["family_id"])
    return ScenarioResult(
        category="Impossible Travel",
        is_attack=True,
        detected_or_allowed=detected,
        expects_revocation=True,
        revoked_verified=revoked,
        latency_ms=latency_ms,
        detail=f"HTTP {resp.status_code}",
    )


def run_credential_stuffing(client: httpx.Client, idx: int) -> ScenarioResult:
    attacker_ip = f"203.0.113.{100 + idx}"
    latencies: list[float] = []
    rate_limited = False
    last_status = 401
    for _ in range(6):
        t0 = time.perf_counter()
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@aegisgate.io", "password": "BadPassword123!"},
            headers={"X-Forwarded-For": attacker_ip},
        )
        latencies.append((time.perf_counter() - t0) * 1000.0)
        last_status = resp.status_code
        if resp.status_code == 429:
            rate_limited = True
            break

    return ScenarioResult(
        category="Credential Stuffing",
        is_attack=True,
        detected_or_allowed=rate_limited,
        expects_revocation=False,
        revoked_verified=False,
        latency_ms=float(np.mean(latencies)),
        detail=f"HTTP {last_status}",
    )


def run_rbac_escalation(client: httpx.Client, idx: int) -> ScenarioResult:
    pair = _login(
        client,
        "member@aegisgate.io",
        "MemberPass2026!",
        ip=f"10.99.4.{10 + idx}",
    )
    admin_routes = [
        "/proxy/admin/users",
        "/proxy/admin/audit-logs",
        "/proxy/system/keys",
        "/proxy/billing/invoices",
        "/proxy/admin/policies",
    ]
    route = admin_routes[idx % len(admin_routes)]
    t0 = time.perf_counter()
    resp = client.get(
        route,
        headers={"Authorization": f"Bearer {pair['access_token']}"},
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    return ScenarioResult(
        category="RBAC Privilege Escalation",
        is_attack=True,
        detected_or_allowed=resp.status_code == 403,
        expects_revocation=False,
        revoked_verified=False,
        latency_ms=latency_ms,
        detail=f"HTTP {resp.status_code}",
    )


def run_benign_traffic(client: httpx.Client, idx: int) -> ScenarioResult:
    ip = f"10.99.5.{10 + idx}"
    pair = _login(
        client,
        "admin@aegisgate.io",
        "AdminPass2026!",
        fp=f"fp-bench-admin-{idx}",
        geo="US-EAST",
        ip=ip,
    )
    routes = [
        "/proxy/records/42",
        "/proxy/analytics/summary",
        "/proxy/admin/health",
    ]
    route = routes[idx % len(routes)]
    t0 = time.perf_counter()
    resp = client.get(
        route,
        headers={
            "Authorization": f"Bearer {pair['access_token']}",
            "X-Device-Fingerprint": f"fp-bench-admin-{idx}",
            "X-Geo-Region": "US-EAST",
            "X-Forwarded-For": ip,
        },
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    return ScenarioResult(
        category="Benign Authenticated Traffic",
        is_attack=False,
        detected_or_allowed=resp.status_code == 200,
        expects_revocation=False,
        revoked_verified=False,
        latency_ms=latency_ms,
        detail=f"HTTP {resp.status_code}",
    )


def execute_benchmark(base_url: str) -> list[ScenarioResult]:
    results: list[ScenarioResult] = []
    with httpx.Client(base_url=base_url.rstrip("/"), timeout=15.0) as client:
        for i in range(5):
            results.append(run_stale_token_replay(client, i))
        for i in range(5):
            results.append(run_bola_enumeration(client, i))
        for i in range(5):
            results.append(run_impossible_travel(client, i))
        for i in range(5):
            results.append(run_credential_stuffing(client, i))
        for i in range(5):
            results.append(run_rbac_escalation(client, i))
        for i in range(10):
            results.append(run_benign_traffic(client, i))
    return results


def summarize_and_write(
    results: list[ScenarioResult], output_path: Path, base_url: str
) -> None:
    console = Console()
    attacks = [r for r in results if r.is_attack]
    benign = [r for r in results if not r.is_attack]
    revocation_expected = [r for r in attacks if r.expects_revocation]

    detection_rate = (
        sum(1 for r in attacks if r.detected_or_allowed) / len(attacks) * 100.0
        if attacks
        else 0.0
    )
    false_positive_rate = (
        sum(1 for r in benign if not r.detected_or_allowed) / len(benign) * 100.0
        if benign
        else 0.0
    )
    revocation_accuracy = (
        sum(1 for r in revocation_expected if r.revoked_verified)
        / len(revocation_expected)
        * 100.0
        if revocation_expected
        else 0.0
    )

    latencies = np.array([r.latency_ms for r in results], dtype=float)
    p50_ms = float(np.percentile(latencies, 50)) if len(latencies) else 0.0
    p95_ms = float(np.percentile(latencies, 95)) if len(latencies) else 0.0

    table = Table(title="AegisGate Adversarial Security Benchmark")
    table.add_column("Category", style="cyan")
    table.add_column("Runs", justify="right")
    table.add_column("Passed", justify="right", style="green")
    table.add_column("Mean Latency (ms)", justify="right")

    categories = []
    for r in results:
        if r.category not in categories:
            categories.append(r.category)

    category_rows: list[tuple[str, int, int, float]] = []
    for cat in categories:
        subset = [r for r in results if r.category == cat]
        passed = sum(1 for r in subset if r.detected_or_allowed)
        mean_lat = float(np.mean([r.latency_ms for r in subset]))
        category_rows.append((cat, len(subset), passed, mean_lat))
        table.add_row(cat, str(len(subset)), f"{passed}/{len(subset)}", f"{mean_lat:.2f}")

    console.print(table)
    console.print(
        f"\n[bold green]Detection Rate:[/] {detection_rate:.1f}%  |  "
        f"[bold cyan]False Positive Rate:[/] {false_positive_rate:.1f}%  |  "
        f"[bold yellow]Auto-Revocation Accuracy:[/] {revocation_accuracy:.1f}%  |  "
        f"[bold magenta]Latency p50/p95:[/] {p50_ms:.2f}ms / {p95_ms:.2f}ms"
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# AegisGate Adversarial Benchmark Results",
        "",
        f"- **Target Gateway:** `{base_url}`",
        f"- **Executed At:** {generated_at}",
        f"- **Total Scenarios:** {len(results)} ({len(attacks)} attacks, {len(benign)} benign)",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| Detection Rate | **{detection_rate:.1f}%** |",
        f"| False Positive Rate | **{false_positive_rate:.1f}%** |",
        f"| Auto-Revocation Accuracy | **{revocation_accuracy:.1f}%** |",
        f"| Gateway Overhead Latency (p50) | **{p50_ms:.2f} ms** |",
        f"| Gateway Overhead Latency (p95) | **{p95_ms:.2f} ms** |",
        "",
        "## Breakdown by Scenario Category",
        "",
        "| Scenario Category | Runs | Passed | Mean Latency (ms) |",
        "| --- | ---: | ---: | ---: |",
    ]
    for cat, runs, passed, mean_lat in category_rows:
        lines.append(f"| {cat} | {runs} | {passed}/{runs} | {mean_lat:.2f} |")
    lines.append("")

    output_path.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"\nBenchmark report written to [bold]{output_path}[/]")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run AegisGate adversarial API security benchmarks."
    )
    parser.add_argument(
        "--url",
        default="http://localhost:8000",
        help="Base URL of the running AegisGate gateway",
    )
    parser.add_argument(
        "--output",
        default="benchmarks/latest_results.md",
        help="Markdown file path to write benchmark summary",
    )
    args = parser.parse_args()

    results = execute_benchmark(args.url)
    summarize_and_write(results, Path(args.output), args.url)


if __name__ == "__main__":
    main()
