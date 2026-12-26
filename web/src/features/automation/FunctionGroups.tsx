// SPDX-License-Identifier: AGPL-3.0-only

import { ago } from "../../lib/format";
import { Tooltip } from "../../components/ui/Tooltip";

/** Where a function file stands in one action group (deploys are decided per group). */
export interface GroupStatus {
  action_group: string;
  status: "deployed" | "pending" | "rejected" | "none";
  deployed: { version: number; by: string; ms: number } | null;
  pending: { id: string; version: number; by: string; ms: number } | null;
  rejected: { id: string; version: number; by: string; ms: number; note: string } | null;
}

const MARK: Record<GroupStatus["status"], string> = { deployed: "✓", pending: "⏳", rejected: "✗", none: "—" };
const TONE: Record<GroupStatus["status"], string> = {
  deployed: "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]",
  pending: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn-ink)]",
  rejected: "border-[var(--danger)]/40 bg-[var(--danger-soft)] text-[var(--danger)]",
  none: "border-[var(--line-default)] text-[var(--ink-3)]",
};

/** One line describing the group's status, for tooltips and the one-group view. */
export function describe(g: GroupStatus): string {
  const parts: string[] = [];
  if (g.deployed) parts.push(`v${g.deployed.version} deployed by ${g.deployed.by} ${ago(g.deployed.ms)}`);
  if (g.pending) parts.push(`v${g.pending.version} requested by ${g.pending.by} ${ago(g.pending.ms)}`);
  if (g.rejected) parts.push(`v${g.rejected.version} rejected by ${g.rejected.by} ${ago(g.rejected.ms)}: ${g.rejected.note}`);
  return parts.join(" · ") || "not deployed";
}

/** Status text: "v1 deployed", "v2 pending", "v2 rejected", "none". */
export function statusText(g: GroupStatus): string {
  if (g.status === "deployed") return `v${g.deployed?.version} deployed`;
  if (g.status === "pending") return `v${g.pending?.version} pending`;
  if (g.status === "rejected") return `v${g.rejected?.version} rejected`;
  return "none";
}

export function GroupChip({ g }: { g: GroupStatus }) {
  return (
    <Tooltip label={describe(g)}>
      <span
        tabIndex={0}
        data-status={g.status}
        aria-label={`${g.action_group}: ${statusText(g)}. ${describe(g)}`}
        className={`inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${TONE[g.status]}`}
      >
        <span aria-hidden="true">{MARK[g.status]}</span>
        {g.action_group}
        {g.status !== "none" && <span className="font-mono">{statusText(g).split(" ")[0]}</span>}
      </span>
    </Tooltip>
  );
}

/**
 * The status in one group as plain text for the one-group view: "not deployed", "✓ v1",
 * "⏳ v2 pending" or "✗ v1 rejected", plus "· vN available" when a newer approved version exists.
 * The tooltip gives who, when and why.
 */
export function DeployStatus({ g, available }: { g: GroupStatus; available?: number }) {
  const base =
    g.status === "deployed"
      ? `✓ v${g.deployed?.version}`
      : g.status === "pending"
        ? `⏳ v${g.pending?.version} pending`
        : g.status === "rejected"
          ? `✗ v${g.rejected?.version} rejected`
          : "not deployed";
  const text = available ? `${base} · v${available} available` : base;
  return (
    <Tooltip label={describe(g)}>
      <span tabIndex={0} data-testid="deploy-status" aria-label={`${text}. ${describe(g)}`} className="whitespace-nowrap">
        {text}
      </span>
    </Tooltip>
  );
}
