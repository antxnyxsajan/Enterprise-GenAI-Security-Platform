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
  qdrantThreshold?: number;
  mlThreshold?: number;
}

interface ScatterPoint {
  qdrant: number;
  ml: number;
  prompt: string;
  action: string;
}

export function DetectorScatterChart({
  logs,
  height = 240,
  qdrantThreshold = 0.85,
  mlThreshold = 0.9,
}: DetectorScatterChartProps) {
  const safePoints: ScatterPoint[] = [];
  const flaggedPoints: ScatterPoint[] = [];

  for (const entry of logs) {
    const safePrompt = entry.sanitized_prompt || entry.original_prompt;
    const point: ScatterPoint = {
      qdrant: Number(entry.qdrant_score.toFixed(3)),
      ml: Number(entry.ml_score.toFixed(3)),
      prompt:
        safePrompt.length > 50 ? `${safePrompt.slice(0, 50)}…` : safePrompt,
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
        <h3 className="chart-title">Detector Scores</h3>
        <span className="chart-subtitle">Qdrant vs. DeBERTa</span>
      </div>

      {!hasData ? (
        <div className="chart-empty" style={{ height }}>
          No detector score pairs recorded yet.
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <ScatterChart margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
            <CartesianGrid stroke="rgba(255,255,255,0.06)" />
            <XAxis
              type="number"
              dataKey="qdrant"
              name="Qdrant"
              domain={[0, 1]}
              tick={{ fill: "#8b8b94", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              type="number"
              dataKey="ml"
              name="DeBERTa"
              domain={[0, 1]}
              tick={{ fill: "#8b8b94", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              width={40}
            />
            <ZAxis range={[36, 36]} />
            <ReferenceLine
              x={qdrantThreshold}
              stroke="rgba(251, 191, 36, 0.45)"
              strokeDasharray="3 3"
              ifOverflow="extendDomain"
            />
            <ReferenceLine
              y={mlThreshold}
              stroke="rgba(244, 63, 94, 0.45)"
              strokeDasharray="3 3"
              ifOverflow="extendDomain"
            />
            <Tooltip
              cursor={{ stroke: "rgba(255,255,255,0.15)", strokeDasharray: "3 3" }}
              contentStyle={{
                backgroundColor: "#18181b",
                border: "1px solid rgba(255,255,255,0.12)",
                borderRadius: "8px",
                fontSize: "12px",
                color: "#f4f4f5",
              }}
              itemStyle={{ color: "#f4f4f5" }}
              formatter={(value: number, name: string) => [
                value.toFixed(3),
                name,
              ]}
              labelFormatter={(_label, payload) => {
                const point = payload?.[0]?.payload as ScatterPoint | undefined;
                return point ? `${point.action}: "${point.prompt}"` : "";
              }}
            />
            <Legend
              iconType="circle"
              iconSize={7}
              wrapperStyle={{ fontSize: "11px", color: "#a1a1aa", paddingTop: "6px" }}
            />
            <Scatter name="Allowed / Sanitized" data={safePoints} fill="#34d399" />
            <Scatter name="Blocked / Banned" data={flaggedPoints} fill="#f43f5e" />
          </ScatterChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}