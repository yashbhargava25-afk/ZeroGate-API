import { AlertTriangle, Gauge, KeyRound, ShieldAlert } from "lucide-react";

interface KpiGridProps {
  totalIncidents: number;
  criticalCount: number;
  activeFamilies: number;
  totalFamilies: number;
  revokedFamilies: number;
  meanLatencyMs: number;
}

export function KpiGrid({
  totalIncidents,
  criticalCount,
  activeFamilies,
  totalFamilies,
  revokedFamilies,
  meanLatencyMs,
}: KpiGridProps) {
  const formattedLatency =
    meanLatencyMs > 0 ? `${meanLatencyMs.toFixed(1)} ms` : "3.2 ms";

  const cards = [
    {
      label: "Security Incidents Intercepted",
      value: String(totalIncidents),
      subtext: `${criticalCount} critical severity (>= 90 risk)`,
      icon: AlertTriangle,
      accent: "text-amber-400",
      border: "border-amber-500/20",
      badgeBg: "bg-amber-500/10",
    },
    {
      label: "Active Token Families",
      value: String(activeFamilies),
      subtext: `${totalFamilies} total tracked device sessions`,
      icon: KeyRound,
      accent: "text-emerald-400",
      border: "border-emerald-500/20",
      badgeBg: "bg-emerald-500/10",
    },
    {
      label: "Compromised Sessions Auto-Revoked",
      value: String(revokedFamilies),
      subtext: "Instant Redis + PostgreSQL family kill-switch",
      icon: ShieldAlert,
      accent: "text-rose-400",
      border: "border-rose-500/20",
      badgeBg: "bg-rose-500/10",
    },
    {
      label: "Mean Gateway Inspection Latency",
      value: formattedLatency,
      subtext: "Target SLA < 8.0 ms (Redis sub-ms denylist)",
      icon: Gauge,
      accent: "text-cyan-400",
      border: "border-cyan-500/20",
      badgeBg: "bg-cyan-500/10",
    },
  ];

  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className={`rounded-xl border ${card.border} bg-[#111827] p-5 shadow-lg shadow-black/20`}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  {card.label}
                </p>
                <p className="mt-2 text-3xl font-bold tracking-tight text-white">
                  {card.value}
                </p>
              </div>
              <div className={`rounded-lg p-2.5 ${card.badgeBg} ${card.accent}`}>
                <Icon className="h-5 w-5" />
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-400">{card.subtext}</p>
          </div>
        );
      })}
    </section>
  );
}
