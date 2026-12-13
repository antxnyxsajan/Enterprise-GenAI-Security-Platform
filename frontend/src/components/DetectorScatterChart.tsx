import {
  CartesianGrid,
  Legend,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";

import type { ThreatLogEntry } from "../types/security";

interface DetectorScatterChartProps {
  logs: ThreatLogEntry[];
  height?: number;
}

interface ScatterPoint {
  qdrant: number;
  ml: number;
  prompt: string;
  action: string;
}

export function DetectorScatterChart({
  logs,
  height = 250,
}: DetectorScatterChartProps) {
  const safePoints: ScatterPoint[] = [];
  const flaggedPoints: ScatterPoint[] = [];

  for (const entry of logs) {
    const point: ScatterPoint = {
      qdrant: Number(entry.qdrant_score.toFixed(3)),
      ml: Number(entry.ml_score.toFixed(3)),
      prompt:
        entry.original_prompt.length > 50
          ? `${entry.original_prompt.slice(0, 50)}…`
          : entry.original_prompt,
      action: entry.action_taken,
    };

    if (
      entry.action_taken === "block" ||
      entry.action_taken === "banned" ||
      entry.action_taken === "output_blocked"
    ) {
      flaggedPoints.push(point);
    } else {
      safePoints.push(point);
    }
  }

  const hasData = safePoints.length > 0 || flaggedPoints.length > 0;

  return (
    <div className="panel-card chart-card">
      <div className="chart-header">
        <h3 className="chart-title">Firewall Detector Complementarity</h3>
        <span className="chart-subtitle">Qdrant Cosine vs. DeBERTa ML Score</span>
      </div>

      {!hasData ? (
        <div className="chart-empty" style={{ height }}>
          No detector score pairs recorded yet.
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <ScatterChart margin={{ top: 10, right: 16, left: 0, bottom: 8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis
              type="number"
              dataKey="qdrant"
              name="Qdrant Score"
              domain={[0, 1]}
              tick={{ fill: "#93a4c3", fontSize: 11 }}
              label={{
                value: "Qdrant Similarity",
                position: "insideBottom",
                offset: -4,
                fill: "#93a4c3",
                fontSize: 11,
              }}
            />
            <YAxis
              type="number"
              dataKey="ml"
              name="DeBERTa ML Score"
              domain={[0, 1]}
              tick={{ fill: "#93a4c3", fontSize: 11 }}
              width={40}
            />
            <ZAxis range={[45, 45]} />
            <ReferenceLine
              x={0.85}
              stroke="#f59e0b"
              strokeDasharray="4 4"
              ifOverflow="extendDomain"
            />
            <ReferenceLine
              y={0.9}
              stroke="#ef4444"
              strokeDasharray="4 4"
              ifOverflow="extendDomain"
            />
            <Tooltip
              cursor={{ strokeDasharray: "3 3" }}
              contentStyle={{
                backgroundColor: "#0f172a",
                border: "1px solid #253451",
                borderRadius: "8px",
                color: "#eef3fb",
              }}
              formatter={(value: number, name: string) => [
                value.toFixed(3),
                name,
              ]}
              labelFormatter={(_label, payload) => {
                const point = payload?.[0]?.payload as ScatterPoint | undefined;
                return point ? `${point.action}: "${point.prompt}"` : "";
              }}
            />
            <Legend wrapperStyle={{ fontSize: "12px", color: "#93a4c3" }} />
            <Scatter
              name="Allowed / Sanitized"
              data={safePoints}
              fill="#22c55e"
            />
            <Scatter
              name="Blocked / Banned"
              data={flaggedPoints}
              fill="#ef4444"
            />
          </ScatterChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}
