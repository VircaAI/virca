// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { Badge, SeverityPill } from "../../components/ui/Badge";
import type { ApproversOverview } from "../users/ApproverDialog";

interface RoleRow {
  name: string;
  run_max: string;
  permissions: string[];
  group_limits?: { action_group: string; level: string }[];
}

const colors = {
  step: ["var(--bg-surface)", "var(--line-strong)"],
  ask: ["var(--accent-soft)", "var(--accent-border)"],
  ok: ["var(--ok-soft)", "var(--ok-border)"],
  bad: ["var(--major-surface)", "var(--major-line)"],
};

/** Run request → at or below the requester's level? → starts; otherwise one approver up the chain decides. */
function Diagram() {
  const nodes: [string, string, keyof typeof colors][] = [
    ["Run requested", "ActionBook, Workflow or a schedule of them", "step"],
    ["At or below the requester's level?", "For the target hosts' action groups", "ask"],
    ["Up the Approver chain", "First approver whose level covers it", "ask"],
    ["One decision", "Approve starts the exact content", "ok"],
  ];
  const arrows = ["", "no", ""];
  return (
    <div className="overflow-auto">
      <svg className="w-full h-auto max-w-[830px]" viewBox="0 0 830 330" role="img" aria-label="How a run request is approved" fontSize={12} fill="var(--ink-2)">
        <defs>
          <marker id="approval-arrow" viewBox="0 0 10 10" refX={9} refY={5} markerWidth={7} markerHeight={7} orient="auto">
            <path d="M0,0L10,5L0,10z" fill="var(--ink-3)" />
          </marker>
        </defs>
        {nodes.map(([title, subtitle, tone], row) => (
          <g key={title} transform={`translate(230,${10 + 80 * row})`}>
            <rect width={300} height={48} rx={8} fill={colors[tone][0]} stroke={colors[tone][1]} />
            <text textAnchor="middle" x={150} y={20} fontWeight={600} fontSize={14} fill="var(--ink-1)">
              {title}
            </text>
            <text textAnchor="middle" x={150} y={37}>
              {subtitle}
            </text>
          </g>
        ))}
        <g transform="translate(620,90)">
          <rect width={200} height={48} rx={8} fill={colors.ok[0]} stroke={colors.ok[1]} />
          <text textAnchor="middle" x={100} y={20} fontWeight={600} fontSize={14} fill="var(--ink-1)">
            Starts right away
          </text>
          <text textAnchor="middle" x={100} y={37}>
            No approval
          </text>
        </g>
        <g transform="translate(620,250)">
          <rect width={200} height={48} rx={8} fill={colors.bad[0]} stroke={colors.bad[1]} />
          <text textAnchor="middle" x={100} y={20} fontWeight={600} fontSize={14} fill="var(--ink-1)">
            Request ends
          </text>
          <text textAnchor="middle" x={100} y={37}>
            Rejected
          </text>
        </g>
        {arrows.map((label, i) => (
          <g key={i}>
            <path d={`M380,${58 + 80 * i} v30`} fill="none" stroke="var(--ink-3)" strokeWidth={1.5} markerEnd="url(#approval-arrow)" />
            <text x={388} y={78 + 80 * i}>
              {label}
            </text>
          </g>
        ))}
        <path d="M530,114 H618" fill="none" stroke="var(--ink-3)" strokeWidth={1.5} markerEnd="url(#approval-arrow)" />
        <text x={542} y={108}>
          yes
        </text>
        <path d="M530,274 H618" fill="none" stroke="var(--ink-3)" strokeWidth={1.5} markerEnd="url(#approval-arrow)" />
        <text x={542} y={268}>
          rejected
        </text>
      </svg>
    </div>
  );
}

export function ApprovalHelp({ username }: { username: string }) {
  const roles = useQuery({ queryKey: ["governance", "roles"], queryFn: () => api.get<{ roles: RoleRow[] }>("/api/roles") });
  const users = useQuery({
    queryKey: ["governance", "approvers"],
    queryFn: () => api.get<ApproversOverview>("/api/approvers"),
  });
  const mine = users.data?.principals?.find((p) => p.principal === username);
  const chain = [username, ...(mine?.chain ?? ["your upper approver", "their upper approver", "admin"])];
  const defaults = users.data?.default_approvers ?? ["admin"];
  const rows = roles.data?.roles ?? [];
  return (
    <section className="help-guide">
      <p>
        People and AI tokens follow the same rules. Each role has one <strong>level</strong>: a default and, where
        needed, a level per action group. A run at or below the requester&apos;s level for its target hosts starts right
        away; above it, one approver decides.
      </p>
      {roles.isError && (
        <ErrorNotice onRetry={() => void roles.refetch()}>
          Could not load the role levels: {roles.error instanceof Error ? roles.error.message : "unknown error"}.
        </ErrorNotice>
      )}
      <Diagram />
      <h3>1. Does it need approval?</h3>
      <p>
        Only viewers cannot request runs. A run at or below the requester&apos;s level starts right away; above it, it is
        sent for approval (never refused for being too severe). The level comes from the target hosts&apos; action groups:
        several groups use the strictest one, and a host outside any group uses the role default. A holder of several
        roles gets the most permissive role. A Workflow is judged once when it starts, over the hosts in its hosts
        params, and may run books only on those hosts. Levels are set in{" "}
        <a href="#roles">Admin → Roles and permissions</a>.
      </p>
      <h3>2. Who decides?</h3>
      <p>
        {mine ? "Your chain" : "Example chain"} · <a href="#chain">Admin → Approver chain</a>
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {chain.map((name, i) => (
          <span key={i}>
            {i > 0 && "→ "}
            <Badge tone="accent">{name}</Badge> {i === 0 ? "requester" : i === 1 ? "upper approver" : "next up"}
          </span>
        ))}
        <span>
          → <Badge>{defaults.join(", ") || "admin"}</Badge> default approvers
        </span>
      </div>
      <ul>
        <li>
          The first approver up the chain who holds run.approve and whose level for the run&apos;s action groups covers
          its severity decides it. Inactive approvers and those whose level is too low are passed over; when the chain
          runs out, the default approvers decide ({defaults.join(", ") || "admin"}).
        </li>
        <li>
          One decision ends it: approve starts the exact content requested, reject ends the request. A request that
          waits longer than the step timeout passes on up the chain.
        </li>
        <li>
          A delegate stands in for an approver during the specified dates. Deciding your own request requires{" "}
          <code>self.decide</code> and is audited.
        </li>
        <li>
          Schedules and incident actions run in someone&apos;s name (Run as): within that name&apos;s level on the
          targets they start, above it they are refused and stop, never sent for approval. You may set a Run as only
          when your own level covers it.
        </li>
      </ul>
      {rows.length > 0 && (
        <>
          <h3>Levels now</h3>
          <div className="overflow-x-auto" role="region" aria-label="Role levels" tabIndex={0}>
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Level</th>
                  <th>Per action group</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.name}>
                    <td>{r.name}</td>
                    <td>{r.run_max ? <SeverityPill severity={r.run_max} /> : "none"}</td>
                    <td>
                      {(r.group_limits ?? []).length === 0
                        ? "—"
                        : (r.group_limits ?? []).map((g) => `${g.action_group}: ${g.level || "none"}`).join(", ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
