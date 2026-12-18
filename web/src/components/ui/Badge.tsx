// SPDX-License-Identifier: AGPL-3.0-only

import { SeverityBadge } from "@virca/ui/icons";
import type { ReactNode } from "react";
import { cn } from "../../lib/format";

export type BadgeTone = "neutral" | "accent" | "info" | "ok" | "warn" | "major" | "danger";

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: "bg-[var(--bg-surface-2)] text-[var(--ink-2)] border-[var(--line-default)]",
  accent: "bg-[var(--accent-soft)] text-[var(--accent-ink)] border-[var(--accent-border)]",
  info: "bg-[var(--info-soft)] text-[var(--info)] border-[var(--info-border)]",
  ok: "bg-[var(--ok-soft)] text-[var(--ok)] border-[var(--ok-border)]",
  warn: "bg-[var(--warn-soft)] text-[var(--warn-ink)] border-[var(--warn-border)]",
  major: "bg-[var(--major-orange-soft)] text-[var(--major-ink)] border-[var(--major-orange-border)]",
  danger: "bg-[var(--major-surface)] text-[var(--major-ink)] border-[var(--major-line)]",
};

export function Badge({
  tone = "neutral",
  className,
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 h-5 text-[11px] font-semibold leading-none whitespace-nowrap",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityPill({ severity }: { severity?: string | null }) {
  return <SeverityBadge severity={severity} />;
}

export function stateTone(state?: string | null) {
  const s = (state || "unknown").toLowerCase();
  return ["active", "ok", "in sync", "completed", "done", "approved", "deployed", "applied", "fulfilled", "enabled", "accepted", "resolved"].includes(s)
      ? "ok"
      : ["pending", "pending_approval", "running", "queued", "waiting", "open", "claimed", "review", "in_progress", "syncing"].includes(s)
        ? "warn"
        : ["failed", "error", "rejected", "declined", "cancelled", "canceled", "revoked", "inactive", "disabled", "dead", "mismatch"].includes(s)
          ? "major"
          : "neutral";
}

export function StatePill({ state }: { state?: string | null }) {
  const tone = stateTone(state);
  return <Badge tone={tone === "major" ? "danger" : tone}>{(state || "unknown").toLowerCase()}</Badge>;
}
