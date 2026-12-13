import {
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from "recharts";

import type { ActionDecision, StatsResponse } from "../types/security";
import { ACTION_META } from "./ActionBadge";

interface ActionDonutChartProps {
  stats: StatsResponse | null;
  height?: number;
}

interface SliceEntry {
  key: ActionDecision;
  name: string;
  value: number;
  color: string;
}

export function ActionDonutChart({ stats, height = 240 }: ActionDonutChartProps) {
  const slices: SliceEntry[] = stats
    ? (
      [
        { key: "allow", value: stats.allowed },
        { key: "sanitize_and_allow", value: stats.sanitized },
        { key: "output_redacted", value: stats.output_redacted },
        { key: "block", value: stats.blocked },
        { key: "banned", value: stats.banned },
        { key: "output_blocked", value: stats.output_blocked },
      ] as Array<{ key: ActionDecision; value: number }>
    )
      .filter((item) => item.value > 0)
      .map((item) => ({
        key: item.key,
        name: ACTION_META[item.key].label,
        value: item.value,
        color: ACTION_META[item.key].color,
      }))
    : [];

  return (
    <div className="panel-card chart-card">
      <div className="chart-header">
        <h3 className="chart-title">Policy Breakdown</h3>
        <span className="chart-subtitle">By decision</span>
      </div>

      {slices.length === 0 ? (
        <div className="chart-empty" style={{ height }}>
          No requests logged yet. Send prompts in Playground to populate telemetry.
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <PieChart>
            <Pie
              data={slices}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="46%"
              innerRadius="66%"
              outerRadius="84%"
              paddingAngle={2}
              stroke="none"
            >
              {slices.map((entry) => (
                <Cell key={entry.key} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: "#18181b",
                border: "1px solid rgba(255,255,255,0.12)",
                borderRadius: "8px",
                fontSize: "12px",
                color: "#f4f4f5",
              }}
              itemStyle={{ color: "#f4f4f5" }}
            />
            <Legend
              iconType="circle"
              iconSize={7}
              wrapperStyle={{ fontSize: "11px", color: "#a1a1aa", paddingTop: "6px" }}
            />
          </PieChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}