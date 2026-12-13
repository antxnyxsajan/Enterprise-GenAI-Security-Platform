import type { ActionDecision } from "../types/security";

export const ACTION_META: Record<
  ActionDecision,
  { label: string; color: string; bg: string; border: string }
> = {
  allow: {
    label: "Allow",
    color: "#34d399",
    bg: "rgba(52, 211, 153, 0.1)",
    border: "rgba(52, 211, 153, 0.22)",
  },
  sanitize_and_allow: {
    label: "Sanitized",
    color: "#38bdf8",
    bg: "rgba(56, 189, 248, 0.1)",
    border: "rgba(56, 189, 248, 0.22)",
  },
  output_redacted: {
    label: "Output Redacted",
    color: "#a78bfa",
    bg: "rgba(167, 139, 250, 0.1)",
    border: "rgba(167, 139, 250, 0.22)",
  },
  block: {
    label: "Blocked",
    color: "#fbbf24",
    bg: "rgba(251, 191, 36, 0.1)",
    border: "rgba(251, 191, 36, 0.22)",
  },
  banned: {
    label: "Banned",
    color: "#f43f5e",
    bg: "rgba(244, 63, 94, 0.1)",
    border: "rgba(244, 63, 94, 0.24)",
  },
  output_blocked: {
    label: "Output Blocked",
    color: "#fb7185",
    bg: "rgba(251, 113, 133, 0.1)",
    border: "rgba(251, 113, 133, 0.22)",
  },
};

interface ActionBadgeProps {
  action: ActionDecision;
}

export function ActionBadge({ action }: ActionBadgeProps) {
  const meta = ACTION_META[action] ?? {
    label: action,
    color: "#a1a1aa",
    bg: "rgba(161, 161, 170, 0.1)",
    border: "rgba(161, 161, 170, 0.2)",
  };

  return (
    <span
      className="action-badge"
      style={{
        color: meta.color,
        backgroundColor: meta.bg,
        borderColor: meta.border,
      }}
    >
      <span
        className="action-badge-dot"
        style={{ backgroundColor: meta.color }}
      />
      {meta.label}
    </span>
  );
}