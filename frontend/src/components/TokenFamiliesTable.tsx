import { Ban, KeyRound, Laptop, MapPin } from "lucide-react";
import type { TokenFamily } from "../types/aegis";

interface TokenFamiliesTableProps {
  families: TokenFamily[];
  revokingId: string | null;
  onRevoke: (familyId: string) => void;
}

export function TokenFamiliesTable({
  families,
  revokingId,
  onRevoke,
}: TokenFamiliesTableProps) {
  return (
    <section className="rounded-xl border border-slate-800 bg-[#111827] shadow-lg shadow-black/20">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-4">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-200">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            Active Token Families &amp; Kill-Switch Table
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Cryptographic refresh-token families anchored to device fingerprint and geo baseline
          </p>
        </div>
        <span className="rounded-full border border-slate-700 bg-[#090D16] px-3 py-1 text-xs font-medium text-slate-300">
          {families.length} Sessions
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#090D16]/70 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-5 py-3">User</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Device Fingerprint</th>
              <th className="px-4 py-3">Geo Region</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Revoked Reason</th>
              <th className="px-5 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {families.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-center text-slate-400">
                  No token families recorded yet.
                </td>
              </tr>
            ) : (
              families.map((family) => (
                <tr
                  key={family.id}
                  className="transition hover:bg-slate-800/35"
                >
                  <td className="px-5 py-3 font-medium text-slate-200">
                    <div>{family.user_email ?? family.user_id.slice(0, 8)}</div>
                    <div className="font-mono text-[10px] text-slate-500">
                      fam:{family.id.slice(0, 8)}... | jti:{family.current_jti.slice(0, 10)}...
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-semibold text-slate-200">
                      {family.user_role ?? "UNKNOWN"}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                    <span className="inline-flex items-center gap-1.5">
                      <Laptop className="h-3.5 w-3.5 text-slate-500" />
                      {family.device_fingerprint}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="inline-flex items-center gap-1 text-slate-300">
                      <MapPin className="h-3.5 w-3.5 text-cyan-400" />
                      {family.geo_region}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {family.is_revoked ? (
                      <span className="inline-flex items-center rounded-full border border-rose-500/30 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-300">
                        REVOKED
                      </span>
                    ) : (
                      <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                        ACTIVE
                      </span>
                    )}
                  </td>
                  <td className="max-w-xs truncate px-4 py-3 text-slate-400">
                    {family.revoked_reason ?? "—"}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <button
                      type="button"
                      disabled={family.is_revoked || revokingId === family.id}
                      onClick={() => onRevoke(family.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-[11px] font-semibold text-rose-200 transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900 disabled:text-slate-600"
                    >
                      <Ban className="h-3.5 w-3.5" />
                      {revokingId === family.id
                        ? "Revoking..."
                        : family.is_revoked
                          ? "Revoked"
                          : "Revoke Session Family"}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
