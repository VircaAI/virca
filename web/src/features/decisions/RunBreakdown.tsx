// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { severityTone } from "../../components/common/RiskSummary";
import { Badge } from "../../components/ui/Badge";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../components/ui/Card";

/** One call in a step (`GET /api/approvals/:id/breakdown`). */
export interface BreakdownCall {
  name: string;
  line: number;
  kind: "function" | "builtin" | "unknown" | "book";
  severity?: string;
  book?: string;
  args: string[];
  in_loop: boolean;
  in_branch: boolean;
}

export interface BreakdownStep {
  name: string;
  calls: BreakdownCall[];
  rollback: BreakdownCall[];
  steps: BreakdownStep[];
}

export interface BreakdownNode {
  kind: "book" | "flow";
  name: string;
  version?: number;
  title?: string;
  error?: string;
  cycle?: boolean;
  depth_limited?: boolean;
  conditional?: boolean;
  looped?: boolean;
  top_calls?: BreakdownCall[];
  steps?: BreakdownStep[];
  children?: BreakdownNode[];
}

export interface BreakdownFunction {
  name: string;
  severity: string;
  description?: string;
  type?: string;
  count: number;
  unknown?: boolean;
}

export interface Breakdown {
  kind: string;
  name: string;
  tree: BreakdownNode;
  functions: BreakdownFunction[];
  params: { name: string; value: unknown; used_in: { in: string; step: string; line: number }[] }[];
  hosts: string[];
  errors: string[];
  summary: { functions: number; max_function_severity: string; writes: boolean | null; hosts: number; books: number; errors: number; text: string };
  /** A flow's fan-out, as of now (null for a book). */
  fan_out?: FanOut | null;
  /** For an approval request: what deciding it reviews (there is no separate review step). */
  context?: {
    author: string;
    diff: { base_version: number | null; removed?: string[]; added?: string[]; note?: string };
    references: {
      books: { name: string; exists: boolean; version: number | null; valid: boolean | null; imports_deployed: boolean }[];
      functions: { name: string; severity: string; approved: boolean; deployed: boolean }[];
      imports_deployed: boolean;
    };
  };
}

export interface FanOut {
  as_of_ms: number;
  max_hosts: number | null;
  parallel: boolean;
  batch: number | null;
  est_runs: number | null;
  est_calls: number | null;
  flags: string[];
  text: string;
  calls: { line: number; call: string; book: string | null; target: string; hosts: number | null; loops: { loop: string; count: number | null }[];
    parallel: boolean; runs: number | null; function_calls: number | null }[];
}

const FLAG_LABEL: Record<string, string> = {
  unbounded_hosts: "unbounded hosts",
  parallel_all: "parallel to many hosts",
  unbounded_loop: "unbounded loop",
};

/** "up to 120 hosts · parallel · ~360 calls", flags, and per call where it goes (as of now). */
export function FanOutView({ f }: { f: FanOut }) {
  return (
    <details className="rounded border border-[var(--line-subtle)] p-2" data-testid="bd-fanout">
      <summary className="cursor-pointer">
        <span className="font-semibold">Fan-out</span> <span data-testid="bd-fanout-line">{f.text}</span>{" "}
        <span className="text-[var(--text-muted)]">(as of now)</span>{" "}
        {f.flags.map((x) => <Badge key={x} tone="warn">{FLAG_LABEL[x] ?? x}</Badge>)}
      </summary>
      <ul className="m-0 mt-1 pl-4">
        {f.calls.map((c, i) => (
          <li key={i}>
            line {c.line}: <span className="font-mono">{c.call}</span> → <span className="font-mono">{c.book ?? "(computed)"}</span> · {c.target}
            {c.hosts !== null ? ` · ${c.hosts} host(s)` : " · hosts unknown"}
            {c.loops.length ? ` · ${c.loops.map((l) => l.loop).join(", ")}` : ""}
            {c.parallel ? " · parallel" : " · waits"}
            {c.runs !== null ? ` · ${c.runs} run(s)` : ""}
            {c.function_calls !== null ? ` · ~${c.function_calls} call(s)` : ""}
          </li>
        ))}
      </ul>
      {f.batch === null && <p className="m-0 mt-1 text-[var(--text-muted)]">ActionFlows have no batch limit: parallel runs are bounded only by the hosts.</p>}
    </details>
  );
}

function Context({ c }: { c: NonNullable<Breakdown["context"]> }) {
  const missing = c.references.books.filter((b) => !b.exists || b.valid === false || !b.imports_deployed);
  const unapproved = c.references.functions.filter((f) => !f.approved || !f.deployed);
  return (
    <div className="space-y-1 rounded border border-[var(--line-subtle)] p-2" data-testid="bd-context">
      <div><span className="font-semibold">Author</span> <span className="font-mono">{c.author || "-"}</span></div>
      <div>
        <span className="font-semibold">Changes</span>{" "}
        {c.diff.base_version ? (
          <>since v{c.diff.base_version} (last approved or successful): {c.diff.added?.length ?? 0} line(s) added, {c.diff.removed?.length ?? 0} removed</>
        ) : (
          <span className="text-[var(--text-muted)]">{c.diff.note ?? "no earlier version ran successfully or was approved"}</span>
        )}
      </div>
      {c.diff.base_version && ((c.diff.added?.length ?? 0) > 0 || (c.diff.removed?.length ?? 0) > 0) && (
        <pre className="m-0 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-subtle)] p-2 font-mono text-[11px]" data-testid="bd-diff">
          {[...(c.diff.removed ?? []), ...(c.diff.added ?? [])].join("\n")}
        </pre>
      )}
      <div>
        <span className="font-semibold">References</span>{" "}
        {missing.length === 0 && unapproved.length === 0 && c.references.imports_deployed ? (
          <Badge tone="ok">books and functions approved and deployed</Badge>
        ) : (
          <span className="text-[var(--warn-ink)]">
            {missing.map((b) => `${b.name}: ${!b.exists ? "missing" : b.valid === false ? "invalid" : "imports not deployed"}`).join("; ")}
            {missing.length && unapproved.length ? "; " : ""}
            {unapproved.map((f) => `${f.name}: ${!f.approved ? "not approved" : "not deployed"}`).join("; ")}
            {!c.references.imports_deployed ? (missing.length || unapproved.length ? "; " : "") + "imports not deployed" : ""}
          </span>
        )}
      </div>
    </div>
  );
}

export function useBreakdown(approvalId: string | null | undefined) {
  return useQuery({
    queryKey: ["approvals", approvalId, "breakdown"],
    queryFn: () => api.get<Breakdown>(`/api/approvals/${encodeURIComponent(approvalId ?? "")}/breakdown`),
    enabled: Boolean(approvalId),
  });
}

function Calls({ calls }: { calls: BreakdownCall[] }) {
  const shown = calls.filter((c) => c.kind !== "builtin");
  if (shown.length === 0) return null;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {shown.map((c, i) => (
        <Badge key={`${c.name}-${i}`} tone={c.kind === "book" ? "info" : severityTone(c.severity)} className="font-mono">
          {c.in_loop && <span title="Inside a loop">↻</span>}
          {c.in_branch && <span title="Inside a condition">?</span>}
          {c.kind === "book" ? `→ ${c.book || "(computed)"}` : c.name}
          {c.kind === "unknown" && " (unknown)"}
        </Badge>
      ))}
    </span>
  );
}

function Steps({ steps }: { steps: BreakdownStep[] }) {
  return (
    <ol className="m-0 list-decimal space-y-1 pl-5">
      {steps.map((st, i) => (
        <li key={`${st.name}-${i}`} className="text-xs">
          <span className="font-medium">{st.name}</span> <Calls calls={st.calls} />
          {st.rollback.length > 0 && <span className="ml-1 text-[var(--text-muted)]">rollback: <Calls calls={st.rollback} /></span>}
          {st.steps.length > 0 && <Steps steps={st.steps} />}
        </li>
      ))}
    </ol>
  );
}

function Node({ n }: { n: BreakdownNode }) {
  return (
    <li className="space-y-1" data-testid={`bd-node-${n.kind}-${n.name}`}>
      <div className="text-xs">
        <Badge tone="neutral">{n.kind}</Badge> <span className="font-mono font-semibold">{n.name}</span>
        {n.version ? <span className="text-[var(--text-muted)]"> v{n.version}</span> : null}
        {n.title && <span className="text-[var(--text-muted)]"> · {n.title}</span>}
        {n.conditional && <span className="text-[var(--text-muted)]"> · only inside a condition</span>}
        {n.looped && <span className="text-[var(--text-muted)]"> · inside a loop</span>}
        {n.cycle && <span className="text-[var(--danger-ink)]"> · cycle, not expanded</span>}
        {n.depth_limited && <span className="text-[var(--warn-ink)]"> · too deep, not expanded</span>}
        {n.error && <span className="text-[var(--danger-ink)]"> · {n.error}</span>}
      </div>
      {n.top_calls && n.top_calls.some((c) => c.kind !== "builtin") && <div className="pl-2"><Calls calls={n.top_calls} /></div>}
      {n.steps && n.steps.length > 0 && <div className="pl-2"><Steps steps={n.steps} /></div>}
      {n.children && n.children.length > 0 && (
        <ul className="m-0 list-none space-y-2 border-l border-[var(--line-subtle)] pl-3">
          {n.children.map((c, i) => <Node key={`${c.name}-${i}`} n={c} />)}
        </ul>
      )}
    </li>
  );
}

/** "What this run does": the expanded tree (flow → books → functions), function chips, params, hosts and the summary. */
export function RunBreakdownView({ b }: { b: Breakdown }) {
  const writes = b.summary.writes === true ? "changes something" : b.summary.writes === false ? "read-only" : "writes unknown";
  return (
    <div className="space-y-3 text-xs" data-testid="run-breakdown">
      <p className="m-0" data-testid="bd-summary">
        <strong>{b.summary.functions} function(s)</strong>, highest{" "}
        <Badge tone={severityTone(b.summary.max_function_severity)}>{b.summary.max_function_severity}</Badge>,{" "}
        <Badge tone={b.summary.writes === false ? "ok" : b.summary.writes ? "warn" : "neutral"}>{writes}</Badge>, {b.summary.hosts} host(s)
        {b.kind === "flow" && <>, {b.summary.books} book(s)</>}
      </p>
      {b.errors.length > 0 && (
        <div role="alert" className="rounded border border-[var(--danger-border)] bg-[var(--danger-soft)] px-2 py-1 text-[var(--danger-ink)]" data-testid="bd-errors">
          {b.errors.map((e) => <div key={e}>{e}</div>)}
        </div>
      )}
      {b.functions.length > 0 && (
        <div className="flex flex-wrap gap-1" data-testid="bd-functions">
          {b.functions.map((f) => (
            <span key={f.name} title={[f.description, f.type && `type ${f.type}`].filter(Boolean).join(" · ")}>
              <Badge tone={severityTone(f.severity)} className="font-mono">
                {f.name} · {f.severity}{f.count > 1 ? ` ×${f.count}` : ""}{f.unknown ? " (unknown)" : ""}
              </Badge>
            </span>
          ))}
        </div>
      )}
      <ul className="m-0 list-none space-y-2 p-0"><Node n={b.tree} /></ul>
      {b.params.length > 0 && (
        <div>
          <div className="font-semibold">Params</div>
          <ul className="m-0 pl-5">
            {b.params.map((p) => (
              <li key={p.name}>
                <span className="font-mono">{p.name} = {JSON.stringify(p.value)}</span>
                <span className="text-[var(--text-muted)]">
                  {p.used_in.length ? ` · used in ${p.used_in.map((u) => `${u.in} / ${u.step || "top"}`).join(", ")}` : " · not used by name"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {b.fan_out && <FanOutView f={b.fan_out} />}
      {b.context && <Context c={b.context} />}
      {b.hosts.length > 0 && <p className="m-0"><span className="font-semibold">Hosts</span> <span className="font-mono">{b.hosts.join(", ")}</span></p>}
    </div>
  );
}

/** The section on an approval request (Decisions Inbox and AI approver decisions). */
export function RunBreakdownCard({ approvalId }: { approvalId: string }) {
  const q = useBreakdown(approvalId);
  return (
    <Card id="what-this-run-does">
      <CardHeader><CardTitle>What this run does</CardTitle></CardHeader>
      <CardBody>
        {q.error ? <p className="m-0 text-xs text-[var(--danger-ink)]">{q.error.message}</p>
          : q.data?.summary && q.data.tree ? <RunBreakdownView b={q.data} />
          : q.data ? <p className="m-0 text-xs text-[var(--text-muted)]">No breakdown.</p>
          : <Skeleton className="h-24 w-full" />}
      </CardBody>
    </Card>
  );
}
