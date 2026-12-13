import { Fragment, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, FileWarning, Search } from "lucide-react";
import type { SecurityIncident } from "../types/aegis";

interface IncidentFeedTableProps {
  incidents: SecurityIncident[];
  selectedFilter: string;
  onFilterChange: (attackType: string) => void;
}

const ATTACK_FILTERS = [
  { key: "ALL", label: "All Vectors" },
  { key: "TOKEN_REUSE_THEFT", label: "Token Theft" },
  { key: "BOLA_IDOR_ENUMERATION", label: "BOLA/IDOR" },
  { key: "IMPOSSIBLE_TRAVEL", label: "Impossible Travel" },
  { key: "CREDENTIAL_STUFFING", label: "Cred Stuffing" },
  { key: "RBAC_DENIED", label: "RBAC Denied" },
];

function riskBadge(score: number) {
  if (score >= 90) {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  if (score >= 75) {
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
}

export function IncidentFeedTable({
  incidents,
  selectedFilter,
  onFilterChange,
}: IncidentFeedTableProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (selectedFilter !== "ALL" && inc.attack_type !== selectedFilter) {
        return false;
      }
      if (!q) return true;
      return (
        inc.client_ip.toLowerCase().includes(q) ||
        inc.endpoint.toLowerCase().includes(q) ||
        inc.attack_type.toLowerCase().includes(q) ||
        inc.action_taken.toLowerCase().includes(q)
      );
    });
  }, [incidents, selectedFilter, searchQuery]);

  return (
    <section className="rounded-xl border border-slate-800 bg-[#111827] shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-200">
            <FileWarning className="h-4 w-4 text-rose-400" />
            Real-Time Security Incident Feed
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Click any incident row to inspect full JSON forensic telemetry
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, endpoint, action..."
              className="w-52 rounded-lg border border-slate-700 bg-[#090D16] py-1.5 pl-8 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-slate-800/80 bg-[#090D16]/40 px-5 py-2.5">
        {ATTACK_FILTERS.map((filter) => {
          const active = selectedFilter === filter.key;
          return (
            <button
              key={filter.key}
              type="button"
              onClick={() => onFilterChange(filter.key)}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                active
                  ? "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                  : "bg-slate-800/60 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
              }`}
            >
              {filter.label}
            </button>
          );
        })}
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090D16]/70 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="w-8 px-4 py-3" />
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Client IP</th>
              <th className="px-4 py-3">Endpoint</th>
              <th className="px-4 py-3">Attack Type</th>
              <th className="px-4 py-3">Risk Score</th>
              <th className="px-5 py-3">Action Taken</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filteredIncidents.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-center text-slate-400">
                  No security incidents match the current filter.
                </td>
              </tr>
            ) : (
              filteredIncidents.map((inc) => {
                const isExpanded = expandedId === inc.id;
                return (
                  <Fragment key={inc.id}>
                    <tr
                      onClick={() => setExpandedId(isExpanded ? null : inc.id)}
                      className="cursor-pointer transition hover:bg-slate-800/40"
                    >
                      <td className="px-4 py-3 text-slate-400">
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400">
                        {new Date(inc.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-200">
                        {inc.client_ip}
                      </td>
                      <td className="max-w-xs truncate px-4 py-3 font-mono text-[11px] text-cyan-300">
                        {inc.endpoint}
                      </td>
                      <td className="px-4 py-3">
                        <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-semibold text-slate-200">
                          {inc.attack_type}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${riskBadge(
                            inc.risk_score
                          )}`}
                        >
                          {inc.risk_score.toFixed(1)}
                        </span>
                      </td>
                      <td className="px-5 py-3">
                        <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-semibold text-rose-300">
                          {inc.action_taken}
                        </span>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-[#090D16]/90">
                        <td colSpan={7} className="px-6 py-4">
                          <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                            Forensic Event Payload ({inc.id})
                          </div>
                          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-black/50 p-3 font-mono text-[11px] text-emerald-300">
                            {JSON.stringify(inc.details, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
