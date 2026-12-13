import { useMemo, useState } from "react";

import type { ActionDecision, ThreatLogEntry } from "../types/security";
import { ActionBadge } from "./ActionBadge";

interface ThreatLogTableProps {
  logs: ThreatLogEntry[];
}

const FILTER_OPTIONS: Array<{ value: "all" | ActionDecision; label: string }> = [
  { value: "all", label: "All Actions" },
  { value: "allow", label: "Allow" },
  { value: "sanitize_and_allow", label: "Sanitized" },
  { value: "output_redacted", label: "Output Redacted" },
  { value: "block", label: "Blocked" },
  { value: "banned", label: "Banned" },
  { value: "output_blocked", label: "Output Blocked" },
];

function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "—";
  }
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

export function ThreatLogTable({ logs }: ThreatLogTableProps) {
  const [actionFilter, setActionFilter] = useState<"all" | ActionDecision>("all");

  const filteredLogs = useMemo(() => {
    if (actionFilter === "all") {
      return logs;
    }
    return logs.filter((entry) => entry.action_taken === actionFilter);
  }, [logs, actionFilter]);

  return (
    <div className="panel-card">
      <div className="table-toolbar">
        <div className="table-heading">
          <h3 className="chart-title">Threat Audit Log</h3>
          <span className="chart-subtitle">
            {filteredLogs.length} of {logs.length} events
          </span>
        </div>

        <label className="filter-label">
          <span>Action</span>
          <select
            className="select-input"
            value={actionFilter}
            onChange={(e) =>
              setActionFilter(e.target.value as "all" | ActionDecision)
            }
          >
            {FILTER_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {filteredLogs.length === 0 ? (
        <div className="chart-empty" style={{ height: 140 }}>
          No audit log entries match the selected filter.
        </div>
      ) : (
        <div className="table-scroll">
          <table className="audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>User</th>
                <th>Prompt</th>
                <th className="num">Qdrant</th>
                <th className="num">DeBERTa</th>
                <th>PII / Flags</th>
                <th>Action</th>
                <th className="num">Latency</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono-cell">{formatTimestamp(entry.timestamp)}</td>
                  <td>
                    <span className="user-code">{entry.user_id}</span>
                  </td>
                  <td className="prompt-cell" title={entry.sanitized_prompt}>
                    {entry.original_prompt}
                  </td>
                  <td className="mono-cell num">{entry.qdrant_score.toFixed(3)}</td>
                  <td className="mono-cell num">{entry.ml_score.toFixed(3)}</td>
                  <td>
                    <div className="tag-list">
                      {entry.pii_entities.map((ent) => (
                        <span key={`pii-${ent}`} className="tag-pill pii">
                          {ent}
                        </span>
                      ))}
                      {entry.evasion_flags.map((flag) => (
                        <span key={`flag-${flag}`} className="tag-pill flag">
                          {flag}
                        </span>
                      ))}
                      {entry.pii_entities.length === 0 &&
                        entry.evasion_flags.length === 0 && (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                    </div>
                  </td>
                  <td>
                    <ActionBadge action={entry.action_taken} />
                  </td>
                  <td className="mono-cell num">
                    {entry.latency_ms !== null
                      ? `${entry.latency_ms.toFixed(1)} ms`
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}