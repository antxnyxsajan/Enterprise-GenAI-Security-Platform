import { DetectorScatterChart } from "../components/DetectorScatterChart";
import { LatencyLineChart } from "../components/LatencyLineChart";
import { ThreatLogTable } from "../components/ThreatLogTable";
import type { TelemetryState } from "../hooks/useTelemetry";

interface DashboardProps {
  telemetry: TelemetryState;
}

export function Dashboard({ telemetry }: DashboardProps) {
  const { stats, logs, health, loading } = telemetry;

  const deniedCount =
    (stats?.blocked ?? 0) +
    (stats?.banned ?? 0) +
    (stats?.output_blocked ?? 0);

  return (
    <section aria-label="Security Telemetry Dashboard" className="dashboard-stack">
      <div className="kpi-strip">
        <div className="kpi-cell">
          <div className="kpi-label">Total Requests</div>
          <div className="kpi-value">{stats?.total ?? (loading ? "…" : 0)}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">
            <span className="kpi-dot" style={{ backgroundColor: "var(--success)" }} />
            Allowed
          </div>
          <div className="kpi-value">{stats?.allowed ?? 0}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">
            <span className="kpi-dot" style={{ backgroundColor: "var(--accent)" }} />
            Sanitized / Redacted
          </div>
          <div className="kpi-value">
            {(stats?.sanitized ?? 0) + (stats?.output_redacted ?? 0)}
          </div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">
            <span className="kpi-dot" style={{ backgroundColor: "var(--danger)" }} />
            Blocked / Banned
          </div>
          <div className="kpi-value">{deniedCount}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Block Rate</div>
          <div className="kpi-value">
            {stats ? `${(stats.block_rate * 100).toFixed(1)}%` : "0.0%"}
          </div>
        </div>
      </div>

      <div className="charts-grid">
        <LatencyLineChart logs={logs} />
        <DetectorScatterChart
          logs={logs}
          qdrantThreshold={health?.qdrant_threshold}
          mlThreshold={health?.ml_threshold}
        />
      </div>

      <ThreatLogTable logs={logs} />
    </section>
  );
}