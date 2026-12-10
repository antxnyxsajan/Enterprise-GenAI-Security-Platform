import type { TelemetryState } from "../hooks/useTelemetry";

interface PlaygroundProps {
  telemetry: TelemetryState;
}

export function Playground({ telemetry }: PlaygroundProps) {
  const { stats, health } = telemetry;

  return (
    <section aria-label="Split-Screen Security Playground" className="split-layout">
      <div className="panel-card">
        <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Live Analytics Snapshot</h2>
        <p style={{ color: "var(--text-muted)" }}>
          Total requests: {stats?.total ?? 0} | Block rate:{" "}
          {stats ? `${(stats.block_rate * 100).toFixed(1)}%` : "0.0%"}
        </p>
        <p style={{ color: "var(--text-muted)", marginBottom: 0 }}>
          Compact charts and live detector telemetry will render here in Step 6.4.
        </p>
      </div>

      <div className="panel-card">
        <h2 style={{ marginTop: 0, fontSize: "1rem" }}>Interactive Security Chat</h2>
        <p style={{ color: "var(--text-muted)", marginBottom: 0 }}>
          Backend target model: {health?.llm_model ?? "Not configured (.env)"}{" "}
          {health?.llm_stub_mode ? "(Stub Mode)" : ""}. Interactive prompt input,
          collapsible model/API key override drawer, and per-turn security breakdown will
          be added in Step 6.4.
        </p>
      </div>
    </section>
  );
}
