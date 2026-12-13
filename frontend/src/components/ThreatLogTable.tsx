import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

import type { ActionDecision, ThreatLogEntry } from "../types/security";
import { ActionBadge } from "./ActionBadge";

interface ThreatLogTableProps {
  logs: ThreatLogEntry[];
}

const PAGE_SIZE = 15;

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

function formatCompactTime(iso: string | null): string {
  if (!iso) {
    return "—";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function getFocusableElements(container: HTMLElement | null): HTMLElement[] {
  if (!container) {
    return [];
  }
  const selector = [
    "button:not([disabled])",
    "[href]",
    "input:not([disabled])",
    "select:not([disabled])",
    "textarea:not([disabled])",
    '[tabindex]:not([tabindex="-1"])',
  ].join(", ");
  return Array.from(container.querySelectorAll<HTMLElement>(selector));
}

export function ThreatLogTable({ logs }: ThreatLogTableProps) {
  const [actionFilter, setActionFilter] = useState<"all" | ActionDecision>("all");
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);
  const [selectedLog, setSelectedLog] = useState<ThreatLogEntry | null>(null);

  const modalCardRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const filteredLogs = useMemo(() => {
    if (actionFilter === "all") {
      return logs;
    }
    return logs.filter((entry) => entry.action_taken === actionFilter);
  }, [logs, actionFilter]);

  const visibleLogs = useMemo(
    () => filteredLogs.slice(0, visibleCount),
    [filteredLogs, visibleCount]
  );

  function openModal(entry: ThreatLogEntry) {
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setSelectedLog(entry);
  }

  function closeModal() {
    setSelectedLog(null);
  }

  useEffect(() => {
    if (!selectedLog) {
      if (previousFocusRef.current && previousFocusRef.current.isConnected) {
        previousFocusRef.current.focus();
      }
      previousFocusRef.current = null;
      return;
    }

    const frameId = window.requestAnimationFrame(() => {
      if (closeButtonRef.current) {
        closeButtonRef.current.focus();
      } else {
        modalCardRef.current?.focus();
      }
    });

    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        closeModal();
        return;
      }

      if (e.key !== "Tab") {
        return;
      }

      const focusables = getFocusableElements(modalCardRef.current);
      if (focusables.length === 0) {
        e.preventDefault();
        modalCardRef.current?.focus();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;

      if (!modalCardRef.current?.contains(active)) {
        e.preventDefault();
        first.focus();
        return;
      }

      if (e.shiftKey && active === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.cancelAnimationFrame(frameId);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [selectedLog]);

  return (
    <div className="panel-card">
      <div className="table-toolbar">
        <div className="table-heading">
          <h3 className="chart-title">Threat Audit Log</h3>
          <span className="chart-subtitle">
            Showing {visibleLogs.length} of {filteredLogs.length} events · tap a row to
            inspect
          </span>
        </div>

        <label className="filter-label">
          <span>Action</span>
          <select
            className="select-input"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value as "all" | ActionDecision);
              setVisibleCount(PAGE_SIZE);
            }}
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
        <>
          <div className="table-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Prompt</th>
                  <th>Action</th>
                  <th className="num">Latency</th>
                </tr>
              </thead>
              <tbody>
                {visibleLogs.map((entry) => {
                  const displayPrompt = entry.sanitized_prompt || entry.original_prompt;
                  return (
                    <tr
                      key={entry.id}
                      className="clickable-row"
                      tabIndex={0}
                      onClick={() => openModal(entry)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          openModal(entry);
                        }
                      }}
                    >
                      <td className="mono-cell" title={formatTimestamp(entry.timestamp)}>
                        {formatCompactTime(entry.timestamp)}
                      </td>
                      <td
                        className="prompt-cell"
                        title="Click row to inspect full details"
                      >
                        {displayPrompt}
                      </td>
                      <td>
                        <ActionBadge action={entry.action_taken} />
                      </td>
                      <td className="mono-cell num">
                        {entry.latency_ms !== null
                          ? `${Number(entry.latency_ms).toFixed(1)} ms`
                          : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {filteredLogs.length > PAGE_SIZE && (
            <div className="table-footer">
              <span className="chart-subtitle">
                {visibleLogs.length} of {filteredLogs.length} rows displayed
              </span>
              <div className="table-footer-actions">
                {visibleCount < filteredLogs.length ? (
                  <>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => setVisibleCount((prev) => prev + PAGE_SIZE)}
                    >
                      Show more
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => setVisibleCount(filteredLogs.length)}
                    >
                      Show all ({filteredLogs.length})
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setVisibleCount(PAGE_SIZE)}
                  >
                    Show latest {PAGE_SIZE}
                  </button>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {selectedLog &&
        createPortal(
          <div
            className="modal-backdrop"
            role="dialog"
            aria-modal="true"
            aria-labelledby="log-detail-title"
            onClick={closeModal}
          >
            <div
              ref={modalCardRef}
              className="modal-card"
              tabIndex={-1}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="modal-header">
                <div className="modal-title-group">
                  <h4 id="log-detail-title" className="modal-title">
                    Event #{selectedLog.id}
                  </h4>
                  <ActionBadge action={selectedLog.action_taken} />
                </div>

                <button
                  ref={closeButtonRef}
                  type="button"
                  className="icon-btn"
                  onClick={closeModal}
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
                <div className="detail-label">
                  Logged Prompt (Redacted)
                  {(selectedLog.pii_entities?.length ?? 0) > 0 && (
                    <span className="modified-pill">PII / Secrets Redacted</span>
                  )}
                </div>
                <pre className="detail-pre">
                  {selectedLog.sanitized_prompt ||
                    selectedLog.original_prompt ||
                    "<EMPTY>"}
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
