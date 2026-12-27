// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { api } from "../../api/client";
import type { LinesView, OverviewResponse } from "../../api/types";
import { Badge } from "../../components/ui/Badge";
import { stepLabel, type Rule } from "../settings/core/PolicyRules";
import type { ApproversOverview } from "../users/ApproverDialog";

const colors = {
  step: ["var(--bg-surface)", "var(--line-strong)"],
  ask: ["var(--accent-soft)", "var(--accent-border)"],
  ok: ["var(--ok-soft)", "var(--ok-border)"],
  bad: ["var(--major-surface)", "var(--major-line)"],
};
function Diagram({ threshold }: { threshold: string }) {
  const nodes: [string, string, keyof typeof colors][] = [
    ["Run requested", "ActionBook, Workflow or a schedule of them", "step"],
    [`Severity at or below ${threshold}?`, "Admin → Approvals setup → Approval lines", threshold === "(unavailable)" ? "bad" : "ask"],
    ["All target hosts in one policy’s groups?", "Group policies apply to books only", "ask"],
    ["That policy’s rules", "First matching rule wins", "step"],
    ["Common rules", "First matching rule wins", "step"],
    ["Default line", "When no rule matched", "step"],
    ["Approval line", "Steps up the requester’s approver chain", "ask"],
    ["Each step needs one approval", "By the approver the step lands on", "step"],
    ["Run starts", "Exactly the approved content", "ok"],
  ];
  const arrows = ["", "no", "yes", "no rule matched", "no rule matched", "", "", "last step approved"];
  function box(row: number, [title, subtitle, tone]: (typeof nodes)[number], side = false) {
    const width = side ? 200 : 300;
    return (
      <g key={title + row} transform={`translate(${side ? 620 : 230},${10 + 80 * row})`}>
        <rect width={width} height={48} rx={8} fill={colors[tone][0]} stroke={colors[tone][1]} />
        <text textAnchor="middle" x={width / 2} y={20} fontWeight={600} fontSize={14} fill="var(--ink-1)">
          {title}
        </text>
        <text textAnchor="middle" x={width / 2} y={37}>
          {subtitle}
        </text>
      </g>
    );
  }
  function path(d: string, label: string, x: number, y: number, end = false, arrow = true) {
    return (
      <g key={d}>
        <path
          d={d}
          fill="none"
          stroke="var(--ink-3)"
          strokeWidth={1.5}
          markerEnd={arrow ? "url(#approval-arrow)" : undefined}
        />
        <text x={x} y={y} textAnchor={end ? "end" : "start"}>
          {label}
        </text>
      </g>
    );
  }
  return (
    <div className="overflow-auto">
      <svg
        className="w-full h-auto max-w-[830px]"
        viewBox="0 0 830 710"
        role="img"
        aria-label="How a run request is approved"
        fontSize={12}
        fill="var(--ink-2)"
      >
        <defs>
          <marker
            id="approval-arrow"
            viewBox="0 0 10 10"
            refX={9}
            refY={5}
            markerWidth={7}
            markerHeight={7}
            orient="auto"
          >
            <path d="M0,0L10,5L0,10z" fill="var(--ink-3)" />
          </marker>
        </defs>
        {nodes.map((node, i) => box(i, node))}
        {box(1, ["Starts right away", "No approval", "ok"], true)}
        {box(3, ["Starts right away", "Rule says none · in Audit", "ok"], true)}
        {box(7, ["Request ends", "Rejected at any step", "bad"], true)}
        {arrows.map((label, i) => path(`M380,${58 + 80 * i} v30`, label, 388, 78 + 80 * i))}
        {path("M530,114 H618", "yes", 542, 108)}
        {path("M530,264 H618", "rule: none", 542, 258)}
        {path("M530,286 H575 V514 H532", "rule: a line", 582, 320)}
        {path("M530,354 H575", "", 0, 0, false, false)}
        {path("M230,194 H120 V354 H228", "no", 218, 188, true)}
        {path("M530,594 H618", "rejected", 542, 588)}
        {path("M230,604 H150 V556 H350 V568", "approved, more steps", 145, 622, true)}
      </svg>
    </div>
  );
}

function RuleTable({ rules, defaults }: { rules: Rule[]; defaults?: string[] }) {
  return (
    <div className="overflow-auto">
      <table className="virca-table">
        <thead>
          <tr>
            <th>Familiarity</th>
            <th>Severity</th>
            <th>Steps</th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r, i) => (
            <tr key={i}>
              <td>{r.familiarity || "any"}</td>
              <td>
                {r.min_severity || r.max_severity ? `${r.min_severity || "any"} ~ ${r.max_severity || "any"}` : "any"}
              </td>
              <td>
                {r.steps[0] === "none" ? <Badge tone="ok">start right away</Badge> : r.steps.map(stepLabel).join(" → ")}
              </td>
            </tr>
          ))}
          {defaults && (
            <tr>
              <td colSpan={2}>Default line</td>
              <td>{defaults.map(stepLabel).join(" → ")}</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function ApprovalHelp({ username }: { username: string }) {
  const overview = useQuery({ queryKey: ["overview"], queryFn: () => api.get<OverviewResponse>("/api/overview") });
  const config = useQuery({
    queryKey: ["governance", "approval-lines"],
    queryFn: () => api.get<LinesView>("/api/approval-lines"),
  });
  const users = useQuery({
    queryKey: ["governance", "approvers"],
    queryFn: () => api.get<ApproversOverview>("/api/approvers"),
  });
  // Never guess the threshold: a wrong one tells people a run starts without approval.
  const threshold = overview.data?.approval_free_max ?? (overview.isError ? "(unavailable)" : "…");
  const { lines, familiar } = config.data ?? {};
  const mine = users.data?.principals?.find((p) => p.principal === username);
  const chain = [username, ...(mine?.chain ?? ["your upper approver", "their upper approver", "admin"])];
  const defaults = users.data?.default_approvers ?? ["admin"];
  return (
    <section className="help-guide">
      <p>
        People and AI tokens follow the same rules. VIRCA checks whether a run may start immediately. If it needs
        approval, VIRCA picks one line and follows the requester’s approver chain.
      </p>
      {overview.isError && (
        <ErrorNotice onRetry={() => void overview.refetch()}>
          Could not load the current approval threshold:{" "}
          {overview.error instanceof Error ? overview.error.message : "unknown error"}.
        </ErrorNotice>
      )}
      <Diagram threshold={threshold} />
      <h3>1. Does it need approval?</h3>
      <p>
        Runs at or below <strong>{threshold}</strong> start right away. Change the threshold in{" "}
        <a href="#lines">Admin → Approvals setup → Approval lines</a>. Above it, a group policy can allow immediate starts
        through major, never critical. Every target must belong to the policy’s groups. This covers ActionBooks, their
        schedules and handoffs. Workflows use common rules. Audit records each policy exemption as{" "}
        <code>run.no_approval</code>.
      </p>
      <h3>2. Which line?</h3>
      <p>
        The first rule matching familiarity and severity wins. VIRCA checks the applicable group policy, then common
        rules, then the default line.
      </p>
      <p>
        A host registered less than {familiar?.new_host_days ?? 30} days ago or a version never run in the group is a
        new target. A version becomes familiar after {familiar?.min_success ?? 10} successful runs in{" "}
        {familiar?.window_days ?? 30} days without a failure. Otherwise it is normal. People with{" "}
        <code>approval.trust</code> can mark targets from the approval screen. See{" "}
        <a href="#help/roles">Roles and permissions</a>.
      </p>
      <h3>3. Who decides each step?</h3>
      <p>
        {mine ? "Your chain" : "Example chain"} · <a href="#chain">Admin → Approvals setup → Approver chain</a>
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {chain.map((name, i) => (
          <span key={i}>
            {i > 0 && "→ "}
            <Badge tone="accent">{name}</Badge> {i === 0 ? "requester" : i === 1 ? "upper approver" : "next up"}
            {name === "admin" && i > 0 && ", ends the chain"}
          </span>
        ))}
        {(!mine || !defaults.includes(chain[chain.length - 1])) && (
          <span>
            → <Badge>{defaults.join(", ") || "admin"}</Badge> default approvers
          </span>
        )}
      </div>
      <ul>
        <li>
          Next approver moves one step up the chain. First with a role finds the first eligible holder and skips roles
          already covered.
        </li>
        <li>
          Inactive approvers and those below the severity ceiling are skipped. An admin can fill any step and ends the
          line. When the chain runs out, default approvers take over ({defaults.join(", ") || "admin"}).
        </li>
        <li>
          A delegate covers only the assigned approver’s step during the specified dates. Nobody approves two steps on a
          line. Self-approval requires <code>self.decide</code> and is audited.
        </li>
      </ul>
      <h3>4. Deciding</h3>
      <p>
        Each step needs one approval. Any rejection ends the request. The last approval starts the exact content
        requested. A changed book requires a new request. Pending steps stay fixed when rules or chains change. A
        function deploy takes one step with the next eligible approver. Decide in <a href="#approvals">Approvals</a> or
        linked Slack.
      </p>
      {lines && (
        <>
          <h3>Now set to</h3>
          {lines.group_policies?.map((policy, i) => (
            <section key={i}>
              <strong>Policy {policy.name || i + 1}</strong> for groups{" "}
              {policy.groups.map((name) => (
                <Badge key={name}>{name}</Badge>
              ))}
              <RuleTable rules={policy.rules} />
            </section>
          ))}
          <strong>Common rules</strong>
          <RuleTable rules={lines.rules} defaults={lines.default_steps} />
        </>
      )}
    </section>
  );
}
