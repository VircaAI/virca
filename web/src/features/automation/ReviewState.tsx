// SPDX-License-Identifier: AGPL-3.0-only

import { Badge } from "../../components/ui/Badge";
import { ago } from "../../lib/format";

/** The review state of a flow's current version (`review_state` on the flow list and detail). */
export interface ReviewState {
  state: "needs_review" | "passed_on" | "rejected" | "reviewed";
  by?: string;
  ms?: number;
  ai_approver?: boolean | string | null;
  assignees?: string[];
  since_ms?: number;
  opened_ms?: number;
  reason?: string;
  step?: string | null;
}

export const REVIEW_STATES: { value: ReviewState["state"]; label: string }[] = [
  { value: "needs_review", label: "Needs review" },
  { value: "passed_on", label: "Passed on" },
  { value: "rejected", label: "Rejected" },
  { value: "reviewed", label: "Reviewed" },
];

const inbox = (step?: string | null) => (step ? `#approvals/review/${encodeURIComponent(step)}` : undefined);

/** One line: who it waits for (and how long), who rejected it and why, or who reviewed it. */
export function ReviewStateCell({ r }: { r?: ReviewState | null }) {
  if (!r) return <Badge tone="warn">needs review</Badge>;
  const link = inbox(r.step);
  const wrap = (node: React.ReactNode) => (link ? <a className="hover:underline" href={link}>{node}</a> : node);
  switch (r.state) {
    case "reviewed":
      return (
        <span className="text-xs" data-testid="review-state">
          <Badge tone="ok">reviewed</Badge> by <span className="font-mono">{r.by}</span>
          {r.ai_approver ? " (token over MCP)" : ""} {r.ms ? ago(r.ms) : ""}
        </span>
      );
    case "rejected":
      return (
        <span className="text-xs" data-testid="review-state" title={r.reason}>
          {wrap(<Badge tone="danger">rejected</Badge>)} by <span className="font-mono">{r.by}</span>
          {r.reason ? ` · ${r.reason.length > 60 ? `${r.reason.slice(0, 60)}…` : r.reason}` : ""}
        </span>
      );
    default: {
      const who = r.assignees?.length ? r.assignees.join(", ") : "nobody assigned";
      return (
        <span className="text-xs" data-testid="review-state" title={r.reason || undefined}>
          {wrap(<Badge tone="warn">{r.state === "passed_on" ? "passed on" : "needs review"}</Badge>)} waiting for{" "}
          <span className="font-mono">{who}</span>
          {r.assignees?.some((x) => x.startsWith("mcp:")) ? <span className="text-[var(--text-muted)]"> (a token reviews only when used over MCP)</span> : null}
          {r.since_ms ? ` · ${ago(r.since_ms)}` : ""}
        </span>
      );
    }
  }
}
