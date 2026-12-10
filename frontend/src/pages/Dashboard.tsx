import type { TelemetryState } from "../hooks/useTelemetry";

interface DashboardProps {
  telemetry: TelemetryState;
}

export function Dashboard({ telemetry }: DashboardProps) {
  const { stats, logs, loading } = telemetry;

  return (
    <section aria-label="Security Telemetry Dashboard">
      <div className="kpi-grid">
        <div className="panel-card">
          <div className="kpi-label">Total Requests</div>
          <div className="kpi-value">{stats?.total ?? (loading ? "…" : 0)}</div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Allowed</div>
          <div className="kpi-value">{stats?.allowed ?? 0}</div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Sanitized</div>
          <div className="kpi-value">{stats?.sanitized ?? 0}</div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Blocked / Banned</div>
          <div className="kpi-value">
            {(stats?.blocked ?? 0) + (stats?.banned ?? 0) + (stats?.output_blocked ?? 0)}
          </div>
        </div>
        <div className="panel-card">
          <div className="kpi-label">Block Rate</div>
          <div className="kpi-value">
            {stats ? `${(stats.block_rate * 100).toFixed(1)}%` : "0.0%"}
          </div>
        </div>
      </div>

      <div className="panel-card">
        <h2 style={{ marginTop: 0, fontSize: "1rem" }}>
          Telemetry Charts & Audit Log (Step 6.3)
        </h2>
        <p style={{ color: "var(--text-muted)", marginBottom: 0 }}>
          Live polling connected ({logs.length} threat log entries loaded). Action breakdown
          donut, latency curve, Qdrant vs. DeBERTa complementarity scatter plot, and log
          table will be rendered here in Step 6.3.
        </p>
      </div>
    </section>
  );
}
