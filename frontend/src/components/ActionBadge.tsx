import type { ActionDecision } from "../types/security";

export const ACTION_META: Record<
  ActionDecision,
  { label: string; color: string; bg: string }
> = {
  allow: {
    label: "Allow",
    color: "#22c55e",
    bg: "rgba(34, 197, 94, 0.16)",
  },
  sanitize_and_allow: {
    label: "Sanitized",
    color: "#38bdf8",
    bg: "rgba(56, 189, 248, 0.16)",
  },
  output_redacted: {
    label: "Output Redacted",
    color: "#a855f7",
    bg: "rgba(168, 85, 247, 0.16)",
  },
  block: {
    label: "Blocked",
    color: "#f59e0b",
    bg: "rgba(245, 158, 11, 0.16)",
  },
  banned: {
    label: "Banned",
    color: "#ef4444",
    bg: "rgba(239, 68, 68, 0.18)",
  },
  output_blocked: {
    label: "Output Blocked",
    color: "#fb7185",
    bg: "rgba(251, 113, 133, 0.16)",
  },
};

interface ActionBadgeProps {
  action: ActionDecision;
}

export function ActionBadge({ action }: ActionBadgeProps) {
  const meta = ACTION_META[action] ?? {
    label: action,
    color: "#93a4c3",
    bg: "rgba(147, 164, 195, 0.15)",
  };

  return (
    <span
      className="action-badge"
      style={{
        color: meta.color,
        backgroundColor: meta.bg,
        borderColor: meta.color,
      }}
    >
      {meta.label}
    </span>
  );
}
