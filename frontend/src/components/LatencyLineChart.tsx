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

export function LatencyLineChart({ logs, height = 250 }: LatencyLineChartProps) {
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
        <h3 className="chart-title">End-to-End Pipeline Latency</h3>
        <span className="chart-subtitle">Milliseconds per request (last 40)</span>
      </div>

      {chronological.length === 0 ? (
        <div className="chart-empty" style={{ height }}>
          Waiting for request latency samples…
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <LineChart
            data={chronological}
            margin={{ top: 8, right: 16, left: 0, bottom: 4 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis
              dataKey="time"
              tick={{ fill: "#93a4c3", fontSize: 11 }}
              minTickGap={24}
            />
            <YAxis
              tick={{ fill: "#93a4c3", fontSize: 11 }}
              unit=" ms"
              width={56}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: "#0f172a",
                border: "1px solid #253451",
                borderRadius: "8px",
                color: "#eef3fb",
              }}
              formatter={(value: number) => [`${value} ms`, "Latency"]}
            />
            <Line
              type="monotone"
              dataKey="latencyMs"
              stroke="#38bdf8"
              strokeWidth={2}
              dot={{ r: 3, fill: "#38bdf8" }}
              activeDot={{ r: 5 }}
            />
          </LineChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}
