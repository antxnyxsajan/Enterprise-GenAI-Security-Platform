import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { ThreatLogEntry } from "../types/security";

interface LatencyLineChartProps {
  logs: ThreatLogEntry[];
  height?: number;
}

function formatTime(iso: string | null, fallbackIndex: number): string {
  if (!iso) {
    return `#${fallbackIndex}`;
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return `#${fallbackIndex}`;
  }
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function LatencyLineChart({ logs, height = 240 }: LatencyLineChartProps) {
  const chronological = [...logs]
    .reverse()
    .filter((entry) => entry.latency_ms !== null)
    .slice(-40)
    .map((entry, idx) => ({
      index: idx + 1,
      time: formatTime(entry.timestamp, entry.id),
      latencyMs: Number((entry.latency_ms ?? 0).toFixed(1)),
      action: entry.action_taken,
    }));

  return (
    <div className="panel-card chart-card">
      <div className="chart-header">
        <h3 className="chart-title">Pipeline Latency</h3>
        <span className="chart-subtitle">Last 40 requests (ms)</span>
      </div>

      {chronological.length === 0 ? (
        <div className="chart-empty" style={{ height }}>
          Waiting for request latency samples…
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <LineChart
            data={chronological}
            margin={{ top: 8, right: 12, left: -8, bottom: 0 }}
          >
            <CartesianGrid
              stroke="rgba(255,255,255,0.06)"
              vertical={false}
            />
            <XAxis
              dataKey="time"
              tick={{ fill: "#71717a", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              minTickGap={28}
            />
            <YAxis
              tick={{ fill: "#71717a", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              width={48}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: "#18181b",
                border: "1px solid rgba(255,255,255,0.12)",
                borderRadius: "8px",
                fontSize: "12px",
                color: "#f4f4f5",
              }}
              formatter={(value: number) => [`${value} ms`, "Latency"]}
            />
            <Line
              type="monotone"
              dataKey="latencyMs"
              stroke="#38bdf8"
              strokeWidth={1.75}
              dot={false}
              activeDot={{ r: 4, fill: "#38bdf8", stroke: "#09090b", strokeWidth: 2 }}
            />
          </LineChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}