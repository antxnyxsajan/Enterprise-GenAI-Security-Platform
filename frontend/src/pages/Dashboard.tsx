import { ActionDonutChart } from "../components/ActionDonutChart";
import { DetectorScatterChart } from "../components/DetectorScatterChart";
import { LatencyLineChart } from "../components/LatencyLineChart";
import { ThreatLogTable } from "../components/ThreatLogTable";
import type { TelemetryState } from "../hooks/useTelemetry";

interface DashboardProps {
  telemetry: TelemetryState;
}

export function Dashboard({ telemetry }: DashboardProps) {
  const { stats, logs, loading } = telemetry;

  const deniedCount =
    (stats?.blocked ?? 0) +
    (stats?.banned ?? 0) +
    (stats?.output_blocked ?? 0);

  return (
    <section aria-label="Security Telemetry Dashboard" className="dashboard-stack">
      <div className="kpi-grid">
        <div className="panel-card">
          <div className="kpi-label">Total Requests</div>
          <div className="kpi-value">{stats?.total ?? (loading ? "…" : 0)}</div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Allowed</div>
          <div className="kpi-value" style={{ color: "var(--success)" }}>
            {stats?.allowed ?? 0}
          </div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Sanitized / Redacted</div>
          <div className="kpi-value" style={{ color: "var(--accent)" }}>
            {(stats?.sanitized ?? 0) + (stats?.output_redacted ?? 0)}
          </div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Blocked / Banned</div>
          <div className="kpi-value" style={{ color: "var(--danger)" }}>
            {deniedCount}
          </div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Block Rate</div>
          <div className="kpi-value">
            {stats ? `${(stats.block_rate * 100).toFixed(1)}%` : "0.0%"}
          </div>
        </div>
      </div>

      <div className="charts-grid">
        <ActionDonutChart stats={stats} />
        <LatencyLineChart logs={logs} />
        <DetectorScatterChart logs={logs} />
      </div>

      <ThreatLogTable logs={logs} />
    </section>
  );
}
