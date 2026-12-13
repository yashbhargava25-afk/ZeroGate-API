import { Activity, Database, RefreshCw, Server, ShieldCheck } from "lucide-react";
import type { HealthStatus } from "../types/aegis";

interface HeaderProps {
  health: HealthStatus | null;
  isOffline: boolean;
  isRefreshing: boolean;
  lastUpdated: string;
  onRefresh: () => void;
}

export function Header({
  health,
  isOffline,
  isRefreshing,
  lastUpdated,
  onRefresh,
}: HeaderProps) {
  const online = !isOffline && health?.status === "healthy";

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090D16]/95 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-3.5">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 shadow-lg shadow-emerald-500/5">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-lg font-semibold tracking-tight text-white sm:text-xl">
                AegisGate Zero-Trust Control Plane
              </h1>
              <span className="hidden rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-300 sm:inline-flex">
                v{health?.version ?? "1.0.0"}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Real-Time Behavioral Anomaly Detection, Token-Family Rotation &amp; YAML RBAC Enforcement
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#111827] px-3 py-1.5 text-xs">
            <Database className="h-3.5 w-3.5 text-slate-400" />
            <span className="text-slate-400">Postgres:</span>
            <span
              className={
                health?.postgres === "up"
                  ? "font-semibold text-emerald-400"
                  : "font-semibold text-rose-400"
              }
            >
              {health?.postgres === "up" ? "UP" : "DOWN"}
            </span>
            <span className="text-slate-700">|</span>
            <Server className="h-3.5 w-3.5 text-slate-400" />
            <span className="text-slate-400">Redis:</span>
            <span
              className={
                health?.redis === "up"
                  ? "font-semibold text-emerald-400"
                  : "font-semibold text-rose-400"
              }
            >
              {health?.redis === "up" ? "UP" : "DOWN"}
            </span>
          </div>

          <div
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold tracking-wide ${
              online
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-rose-500/40 bg-rose-500/10 text-rose-300"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                online ? "animate-pulse bg-emerald-400" : "bg-rose-400"
              }`}
            />
            <Activity className="h-3.5 w-3.5" />
            {online ? "ONLINE" : "OFFLINE"}
          </div>

          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            title={`Last synced at ${lastUpdated}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin" : ""}`} />
            Sync
          </button>
        </div>
      </div>
    </header>
  );
}
