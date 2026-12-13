import { BarChart3 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

interface AttackVectorChartProps {
  byAttackType: Record<string, number>;
}

const VECTOR_CONFIG = [
  { key: "TOKEN_REUSE_THEFT", label: "Token Theft", color: "#f43f5e" },
  { key: "BOLA_IDOR_ENUMERATION", label: "BOLA/IDOR", color: "#f59e0b" },
  { key: "CREDENTIAL_STUFFING", label: "Cred Stuffing", color: "#fb923c" },
  { key: "IMPOSSIBLE_TRAVEL", label: "Impossible Travel", color: "#a855f7" },
  { key: "RBAC_DENIED", label: "RBAC Denied", color: "#38bdf8" },
];

export function AttackVectorChart({ byAttackType }: AttackVectorChartProps) {
  const chartData = VECTOR_CONFIG.map((item) => ({
    name: item.label,
    count: byAttackType[item.key] ?? 0,
    color: item.color,
  }));

  return (
    <div className="flex h-full flex-col rounded-xl border border-slate-800 bg-[#111827] p-5 shadow-lg shadow-black/20">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-200">
            <BarChart3 className="h-4 w-4 text-emerald-400" />
            Attack Vector Distribution
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Real-time breakdown of blocked Zero-Trust policy violations
          </p>
        </div>
      </div>

      <div className="h-72 w-full flex-1">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={chartData}
            margin={{ top: 10, right: 16, left: -12, bottom: 8 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
            <XAxis
              dataKey="name"
              tick={{ fill: "#94a3b8", fontSize: 11 }}
              axisLine={{ stroke: "#334155" }}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: "#94a3b8", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: "rgba(30, 41, 59, 0.45)" }}
              contentStyle={{
                backgroundColor: "#0f172a",
                borderColor: "#334155",
                borderRadius: "8px",
                color: "#f8fafc",
                fontSize: "12px",
              }}
            />
            <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={52}>
              {chartData.map((entry) => (
                <Cell key={entry.name} fill={entry.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div className="mt-3 grid grid-cols-2 gap-2 border-t border-slate-800/80 pt-3 sm:grid-cols-5">
        {chartData.map((item) => (
          <div key={item.name} className="rounded-lg bg-[#090D16] px-2.5 py-1.5">
            <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: item.color }}
              />
              <span className="truncate">{item.name}</span>
            </div>
            <div className="mt-0.5 text-sm font-semibold text-white">{item.count}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
