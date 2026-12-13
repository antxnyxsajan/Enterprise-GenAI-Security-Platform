import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { Eye, X } from "lucide-react";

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
  const [selectedLog, setSelectedLog] = useState<ThreatLogEntry | null>(null);

  const filteredLogs = useMemo(() => {
    if (actionFilter === "all") {
      return logs;
    }
    return logs.filter((entry) => entry.action_taken === actionFilter);
  }, [logs, actionFilter]);

  useEffect(() => {
    if (!selectedLog) {
      return;
    }
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelectedLog(null);
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [selectedLog]);

  return (
    <div className="panel-card">
      <div className="table-toolbar">
        <div className="table-heading">
          <h3 className="chart-title">Threat Audit Log</h3>
          <span className="chart-subtitle">
            {filteredLogs.length} of {logs.length} events · click any row for full details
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
                <th className="num">Details</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.map((entry) => (
                <tr
                  key={entry.id}
                  className="clickable-row"
                  tabIndex={0}
                  onClick={() => setSelectedLog(entry)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedLog(entry);
                    }
                  }}
                >
                  <td className="mono-cell">{formatTimestamp(entry.timestamp)}</td>
                  <td>
                    <span className="user-code">{entry.user_id}</span>
                  </td>
                  <td className="prompt-cell" title="Click row to inspect full prompt">
                    {entry.original_prompt}
                  </td>
                  <td className="mono-cell num">
                    {Number(entry.qdrant_score ?? 0).toFixed(3)}
                  </td>
                  <td className="mono-cell num">
                    {Number(entry.ml_score ?? 0).toFixed(3)}
                  </td>
                  <td>
                    <div className="tag-list">
                      {(entry.pii_entities ?? []).map((ent) => (
                        <span key={`pii-${ent}`} className="tag-pill pii">
                          {ent}
                        </span>
                      ))}
                      {(entry.evasion_flags ?? []).map((flag) => (
                        <span key={`flag-${flag}`} className="tag-pill flag">
                          {flag}
                        </span>
                      ))}
                      {(entry.pii_entities ?? []).length === 0 &&
                        (entry.evasion_flags ?? []).length === 0 && (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                    </div>
                  </td>
                  <td>
                    <ActionBadge action={entry.action_taken} />
                  </td>
                  <td className="mono-cell num">
                    {entry.latency_ms !== null
                      ? `${Number(entry.latency_ms).toFixed(1)} ms`
                      : "—"}
                  </td>
                  <td className="num">
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Inspect event ${entry.id}`}
                      title="Inspect full prompt & scores"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedLog(entry);
                      }}
                    >
                      <Eye size={13} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedLog &&
        createPortal(
          <div
            className="modal-backdrop"
            role="dialog"
            aria-modal="true"
            aria-labelledby="log-detail-title"
            onClick={() => setSelectedLog(null)}
          >
            <div className="modal-card" onClick={(e) => e.stopPropagation()}>
              <div className="modal-header">
                <div className="modal-title-group">
                  <h4 id="log-detail-title" className="modal-title">
                    Event #{selectedLog.id}
                  </h4>
                  <ActionBadge action={selectedLog.action_taken} />
                </div>

                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setSelectedLog(null)}
                  aria-label="Close prompt details"
                >
                  <X size={15} />
                </button>
              </div>

              <div className="modal-meta-row">
                <span>
                  User: <code className="user-code">{selectedLog.user_id}</code>
                </span>
                <span>Time: {formatTimestamp(selectedLog.timestamp)}</span>
                <span>
                  Latency:{" "}
                  <strong className="mono-cell">
                    {selectedLog.latency_ms !== null
                      ? `${Number(selectedLog.latency_ms).toFixed(1)} ms`
                      : "—"}
                  </strong>
                </span>
              </div>

              <div className="detail-score-grid">
                <div className="detail-score-box">
                  <span className="detail-label">Qdrant Similarity</span>
                  <span className="detail-score-val">
                    {Number(selectedLog.qdrant_score ?? 0).toFixed(4)}
                  </span>
                </div>
                <div className="detail-score-box">
                  <span className="detail-label">DeBERTa ML Score</span>
                  <span className="detail-score-val">
                    {Number(selectedLog.ml_score ?? 0).toFixed(4)}
                  </span>
                </div>
                <div className="detail-score-box">
                  <span className="detail-label">Combined Risk</span>
                  <span className="detail-score-val">
                    {Number(selectedLog.combined_score ?? 0).toFixed(4)}
                  </span>
                </div>
              </div>

              <div className="detail-section">
                <div className="detail-label">Original Prompt</div>
                <pre className="detail-pre">{selectedLog.original_prompt}</pre>
              </div>

              <div className="detail-section">
                <div className="detail-label">
                  Sanitized / Effective Prompt
                  {selectedLog.sanitized_prompt !== selectedLog.original_prompt && (
                    <span className="modified-pill">Modified by Pipeline</span>
                  )}
                </div>
                <pre className="detail-pre">
                  {selectedLog.sanitized_prompt || "<EMPTY>"}
                </pre>
              </div>

              <div className="detail-tags-grid">
                <div className="detail-section">
                  <div className="detail-label">PII & Secret Entities</div>
                  {(selectedLog.pii_entities ?? []).length > 0 ? (
                    <div className="tag-list">
                      {(selectedLog.pii_entities ?? []).map((ent) => (
                        <span key={`d-pii-${ent}`} className="tag-pill pii">
                          {ent}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="chart-subtitle">None detected</span>
                  )}
                </div>

                <div className="detail-section">
                  <div className="detail-label">Evasion & Guard Flags</div>
                  {(selectedLog.evasion_flags ?? []).length > 0 ? (
                    <div className="tag-list">
                      {(selectedLog.evasion_flags ?? []).map((flag) => (
                        <span key={`d-flag-${flag}`} className="tag-pill flag">
                          {flag}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="chart-subtitle">None triggered</span>
                  )}
                </div>
              </div>
            </div>
          </div>,
          document.body
        )}
    </div>
  );
}
