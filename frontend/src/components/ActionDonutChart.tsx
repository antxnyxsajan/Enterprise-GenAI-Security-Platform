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

export function ActionDonutChart({ stats, height = 250 }: ActionDonutChartProps) {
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
        <h3 className="chart-title">Policy Action Breakdown</h3>
        <span className="chart-subtitle">Distribution across decisions</span>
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
              cy="48%"
              innerRadius="54%"
              outerRadius="78%"
              paddingAngle={3}
            >
              {slices.map((entry) => (
                <Cell key={entry.key} fill={entry.color} stroke="none" />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: "#0f172a",
                border: "1px solid #253451",
                borderRadius: "8px",
                color: "#eef3fb",
              }}
            />
            <Legend wrapperStyle={{ fontSize: "12px", color: "#93a4c3" }} />
          </PieChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}
