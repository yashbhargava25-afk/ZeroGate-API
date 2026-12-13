import {
  CheckCircle2,
  Fingerprint,
  Globe2,
  KeyRound,
  Loader2,
  Radar,
  ShieldAlert,
  Zap,
} from "lucide-react";
import type { SimulateAttackResponse, SimulationScenario } from "../types/aegis";

interface ThreatSimulatorPanelProps {
  runningScenario: SimulationScenario | null;
  lastResult: SimulateAttackResponse | null;
  error: string | null;
  onSimulate: (scenario: SimulationScenario) => void;
}

const SCENARIO_BUTTONS: Array<{
  scenario: SimulationScenario;
  label: string;
  description: string;
  tone: "crimson" | "amber" | "purple" | "orange" | "emerald";
  icon: typeof KeyRound;
}> = [
  {
    scenario: "token_theft_replay",
    label: "Simulate Refresh-Token Theft Replay",
    description: "Replays a rotated JTI to trigger automatic TokenFamily kill-switch",
    tone: "crimson",
    icon: KeyRound,
  },
  {
    scenario: "bola_idor_enumeration",
    label: "Simulate BOLA/IDOR ID Enumeration",
    description: "Sweeps 9 sequential object IDs to trip Redis 60s sliding-window block",
    tone: "amber",
    icon: Radar,
  },
  {
    scenario: "impossible_travel",
    label: "Simulate Impossible Travel Jump",
    description: "Jumps US-EAST -> EU-CENTRAL in <1s to trigger context-drift revocation",
    tone: "purple",
    icon: Globe2,
  },
  {
    scenario: "credential_stuffing",
    label: "Simulate Credential Stuffing",
    description: "Bursts 6 failed logins to enforce HTTP 429 IP quarantine",
    tone: "orange",
    icon: Fingerprint,
  },
  {
    scenario: "normal_traffic",
    label: "Send Valid Zero-Trust Request",
    description: "Executes clean JWT auth, RBAC check, and refresh rotation",
    tone: "emerald",
    icon: CheckCircle2,
  },
];

const TONE_CLASSES: Record<string, string> = {
  crimson:
    "border-rose-500/30 bg-rose-500/10 text-rose-200 hover:border-rose-400/60 hover:bg-rose-500/20",
  amber:
    "border-amber-500/30 bg-amber-500/10 text-amber-200 hover:border-amber-400/60 hover:bg-amber-500/20",
  purple:
    "border-purple-500/30 bg-purple-500/10 text-purple-200 hover:border-purple-400/60 hover:bg-purple-500/20",
  orange:
    "border-orange-500/30 bg-orange-500/10 text-orange-200 hover:border-orange-400/60 hover:bg-orange-500/20",
  emerald:
    "border-emerald-500/30 bg-emerald-500/10 text-emerald-200 hover:border-emerald-400/60 hover:bg-emerald-500/20",
};

export function ThreatSimulatorPanel({
  runningScenario,
  lastResult,
  error,
  onSimulate,
}: ThreatSimulatorPanelProps) {
  return (
    <div className="flex h-full flex-col rounded-xl border border-slate-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
      <div className="mb-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-200">
          <Zap className="h-4 w-4 text-amber-400" />
          Interactive Threat Simulator Panel
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Trigger live end-to-end adversarial traffic against the Zero-Trust engine
        </p>
      </div>

      <div className="grid grid-cols-1 gap-2.5">
        {SCENARIO_BUTTONS.map((btn) => {
          const Icon = btn.icon;
          const isRunning = runningScenario === btn.scenario;
          return (
            <button
              key={btn.scenario}
              type="button"
              disabled={runningScenario !== null}
              onClick={() => onSimulate(btn.scenario)}
              className={`flex items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-left transition disabled:cursor-not-allowed disabled:opacity-60 ${TONE_CLASSES[btn.tone]}`}
            >
              <div className="flex items-start gap-2.5">
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="text-xs font-semibold">{btn.label}</div>
                  <div className="text-[11px] opacity-80">{btn.description}</div>
                </div>
              </div>
              {isRunning ? (
                <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
              ) : (
                <span className="shrink-0 rounded bg-black/25 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider">
                  Run
                </span>
              )}
            </button>
          );
        })}
      </div>

      {error && (
        <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {lastResult && (
        <div className="mt-3 rounded-lg border border-slate-800 bg-[#090D16] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              <span>{lastResult.outcome}</span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                HTTP {lastResult.http_status}
              </span>
            </div>
            {lastResult.risk_score !== null && (
              <span className="text-[11px] font-medium text-slate-400">
                Risk: <strong className="text-rose-400">{lastResult.risk_score}</strong>
              </span>
            )}
          </div>
          <p className="mt-1.5 text-xs text-slate-300">{lastResult.message}</p>
          <div className="mt-2 max-h-24 space-y-1 overflow-y-auto border-t border-slate-800/80 pt-2">
            {lastResult.steps.map((step) => (
              <div
                key={step.step}
                className="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-400"
              >
                <span className="truncate">
                  {step.step}. {step.action}
                </span>
                <span
                  className={
                    step.status_code >= 400
                      ? "shrink-0 text-rose-400"
                      : "shrink-0 text-emerald-400"
                  }
                >
                  {step.status_code}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
