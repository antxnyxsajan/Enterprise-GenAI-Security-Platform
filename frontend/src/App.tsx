import { useState } from "react";
import { Activity, MessageSquareCode, RefreshCw, Shield } from "lucide-react";

import { useTelemetry } from "./hooks/useTelemetry";
import { Dashboard } from "./pages/Dashboard";
import { Playground } from "./pages/Playground";

type ActiveTab = "dashboard" | "playground";

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("dashboard");
  const telemetry = useTelemetry(100);
  const { health, error, lastUpdated, refresh } = telemetry;

  const isOnline = health?.status === "ok";

  return (
    <div className="app-shell">
      <header className="top-nav">
        <div className="nav-left">
          <div className="brand">
            <span className="brand-mark">
              <Shield size={15} />
            </span>
            <span className="brand-title">GenAI Security Gateway</span>
          </div>

          <span className="nav-divider" aria-hidden="true" />

          <div className="tab-group" role="tablist" aria-label="Workspace Views">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "dashboard"}
              className={`tab-btn ${activeTab === "dashboard" ? "active" : ""}`}
              onClick={() => setActiveTab("dashboard")}
            >
              <Activity size={14} />
              Dashboard
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "playground"}
              className={`tab-btn ${activeTab === "playground" ? "active" : ""}`}
              onClick={() => setActiveTab("playground")}
            >
              <MessageSquareCode size={14} />
              Playground
            </button>
          </div>
        </div>

        <div className="nav-controls">
          <div className="status-pill" title="Backend Readiness">
            <span
              className={`status-dot ${isOnline ? "online" : error ? "offline" : ""}`}
            />
            {isOnline
              ? `${health.device.toUpperCase()} · ${health.qdrant_signatures} sigs`
              : error
                ? "Offline"
                : "Connecting…"}
          </div>

          <button
            type="button"
            className="icon-btn"
            onClick={() => void refresh()}
            aria-label="Refresh telemetry"
            title={
              lastUpdated
                ? `Last updated ${lastUpdated.toLocaleTimeString()}`
                : "Refresh telemetry"
            }
          >
            <RefreshCw size={14} />
          </button>
        </div>
      </header>

      <main className="main-content">
        {error && (
          <div className="banner-error" role="alert">
            Backend unreachable ({error}). Start FastAPI with{" "}
            <code>uvicorn app.main:app --reload</code> inside <code>backend/</code>.
          </div>
        )}

        <div style={{ display: activeTab === "dashboard" ? "block" : "none" }}>
          <Dashboard telemetry={telemetry} />
        </div>
        <div style={{ display: activeTab === "playground" ? "block" : "none" }}>
          <Playground telemetry={telemetry} />
        </div>
      </main>
    </div>
  );
}

export default App;