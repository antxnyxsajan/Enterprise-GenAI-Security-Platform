import { useState } from "react";
import { Activity, MessageSquareCode, RefreshCw, ShieldCheck } from "lucide-react";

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
        <div className="brand">
          <ShieldCheck size={24} color="#38bdf8" />
          <div>
            <div className="brand-title">Enterprise GenAI Security Platform</div>
            <div className="brand-subtitle">
              Prompt Firewall • Presidio DPE • Policy Engine • Output Guard
            </div>
          </div>
        </div>

        <div className="nav-controls">
          <div className="tab-group" role="tablist" aria-label="Workspace Views">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "dashboard"}
              className={`tab-btn ${activeTab === "dashboard" ? "active" : ""}`}
              onClick={() => setActiveTab("dashboard")}
            >
              <Activity size={16} />
              Dashboard
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "playground"}
              className={`tab-btn ${activeTab === "playground" ? "active" : ""}`}
              onClick={() => setActiveTab("playground")}
            >
              <MessageSquareCode size={16} />
              Playground
            </button>
          </div>

          <div className="status-pill" title="Backend Readiness">
            <span className={`status-dot ${isOnline ? "online" : error ? "offline" : ""}`} />
            {isOnline
              ? `${health.device.toUpperCase()} • ${health.qdrant_signatures} sigs`
              : "Connecting…"}
          </div>

          <button
            type="button"
            className="tab-btn"
            style={{ border: "1px solid var(--border)" }}
            onClick={() => void refresh()}
            title={
              lastUpdated
                ? `Last updated ${lastUpdated.toLocaleTimeString()}`
                : "Refresh telemetry"
            }
          >
            <RefreshCw size={14} />
            Refresh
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

        {activeTab === "dashboard" ? (
          <Dashboard telemetry={telemetry} />
        ) : (
          <Playground telemetry={telemetry} />
        )}
      </main>
    </div>
  );
}

export default App;
