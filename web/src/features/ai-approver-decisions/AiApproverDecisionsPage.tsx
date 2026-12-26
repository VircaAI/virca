// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import { api } from "../../api/client";
import { severityTone } from "../../components/common/RiskSummary";
import { PageLayout } from "../../components/layout/PageLayout";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { Input, Label, Select, Textarea } from "../../components/ui/Input";
import { PagerFooter } from "../../components/ui/PagerFooter";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import type { RoutePageProps } from "../../router/routes";
import { RunBreakdownCard } from "../decisions/RunBreakdown";

export interface DecisionRow {
  approval_id: string;
  token: string;
  requester: string;
  item: string;
  severity: string;
  hosts: string;
  kind?: "book" | "flow";
  reject_category?: "" | "review_failed" | "other";
  decision: "approve" | "reject" | "defer" | "no_item";
  reason: string;
  policy_quote: string;
  policy_version: number;
  item_n?: number;
  item_title?: string;
  matched?: { n: number; title: string; applies: boolean; failed: string[] }[] | null;
  checks?: string[] | null;
  trace: string;
  decided_ms: number;
  run_id: string;
  run_status: string;
  incident_after: number;
  human_decision: string;
  human_by: string;
  flag: string;
  flag_note: string;
}

interface DecisionsResponse {
  rows: DecisionRow[];
  total: number;
  summary: { total: number; approve: number; reject: number; defer: number; disagreed: number; flagged: number; failed_outcomes: number };
}

const SIZES = [25, 50, 100, 200] as const;
const TONE: Record<string, "ok" | "danger" | "warn" | "neutral"> = { approve: "ok", reject: "danger", defer: "warn", no_item: "neutral" };

/** The initial filters from the address (`#ai-approver-decisions?token=…&decision=…`). */
function fromHash() {
  const p = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
  return {
    token: p.get("token") ?? "",
    decision: p.get("decision") ?? "",
    from: p.get("from") ?? "",
    to: p.get("to") ?? "",
    host: p.get("host") ?? "",
    requester: p.get("requester") ?? "",
    flagged: p.get("flagged") === "1",
    kind: p.get("kind") ?? "",
    category: p.get("category") ?? "",
  };
}

const dayMs = (d: string, end = false) => (d ? new Date(`${d}T00:00:00`).getTime() + (end ? 86_400_000 : 0) : 0);

/** One decision's details: the facts summary, which policy items applied and why not, and what the run does. */
function Details({ r }: { r: DecisionRow }) {
  return (
    <div className="grid gap-3 p-3 lg:grid-cols-2" data-testid={`aad-details-${r.approval_id}`}>
      <div className="space-y-2 text-xs">
        <div className="font-semibold">Facts summary</div>
        <dl className="m-0 grid grid-cols-[8rem_1fr] gap-x-2 gap-y-0.5">
          <dt className="text-[var(--text-muted)]">Request</dt><dd className="m-0 font-mono">{r.item} · {r.severity || "-"}</dd>
          <dt className="text-[var(--text-muted)]">Requester</dt><dd className="m-0 font-mono">{r.requester}</dd>
          <dt className="text-[var(--text-muted)]">Hosts</dt><dd className="m-0 font-mono">{r.hosts || "-"}</dd>
          <dt className="text-[var(--text-muted)]">Checks given</dt><dd className="m-0">{(r.checks ?? []).join(", ") || "-"}</dd>
          <dt className="text-[var(--text-muted)]">Reason</dt><dd className="m-0">{r.reason || "-"}</dd>
        </dl>
        {r.matched && r.matched.length > 0 && (
          <div>
            <div className="font-semibold">Policy items (v{r.policy_version})</div>
            <ol className="m-0 list-none space-y-0.5 p-0">
              {r.matched.map((m) => (
                <li key={m.n}>
                  <Badge tone={m.applies ? "ok" : "neutral"}>{m.applies ? "applied" : "skipped"}</Badge> [{m.n}] {m.title}
                  {!m.applies && <span className="text-[var(--text-muted)]"> · {m.failed.join("; ")}</span>}
                </li>
              ))}
            </ol>
          </div>
        )}
        <a className="text-[var(--accent)] hover:underline" href={r.trace} target="_blank" rel="noreferrer">Trace</a>
      </div>
      <RunBreakdownCard approvalId={r.approval_id} />
    </div>
  );
}

/** Admin → Logs → AI Approver Decisions: every AI approver decision with what it relied on and what followed. */
export function AiApproverDecisionsPage() {
  const toast = useToast();
  const [f, setF] = useState(fromHash);
  const [page, setPage] = useState(0);
  const [size, setSize] = useState<number>(50);
  const [open, setOpen] = useState<string | null>(null);
  const [flagging, setFlagging] = useState<{ id: string; verdict: "wrong" | "right"; note: string } | null>(null);
  const set = (patch: Partial<ReturnType<typeof fromHash>>) => {
    setF({ ...f, ...patch });
    setPage(0);
  };
  const params = new URLSearchParams({ limit: String(size), offset: String(page * size) });
  if (f.token) params.set("token", f.token);
  if (f.decision) params.set("decision", f.decision);
  if (f.from) params.set("since_ms", String(dayMs(f.from)));
  if (f.to) params.set("until_ms", String(dayMs(f.to, true)));
  if (f.host) params.set("host", f.host);
  if (f.requester) params.set("requester", f.requester);
  if (f.flagged) params.set("flagged", "1");
  if (f.kind) params.set("kind", f.kind);
  if (f.category) params.set("reject_category", f.category);
  const q = useQuery({
    queryKey: ["ai-approver-decisions", params.toString()],
    queryFn: () => api.get<DecisionsResponse>(`/api/ai-approver/decisions?${params}`),
  });
  const tokens = useQuery({
    queryKey: ["ai-approver", "who"],
    queryFn: () => api.get<{ tokens: { name: string; enabled: boolean }[] }>("/api/ai-approver/who"),
    staleTime: 60_000,
  });
  async function saveFlag() {
    if (!flagging) return;
    try {
      await api.post(`/api/ai-approver/decisions/${flagging.id}/flag`, { verdict: flagging.verdict, note: flagging.note });
      toast.push("Decision flagged.", "ok");
      setFlagging(null);
      void q.refetch();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), "error");
    }
  }
  const sm = q.data?.summary;
  const total = q.data?.total ?? 0;
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI Approver Decisions</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Every decision an AI approver token made: the policy item and version it relied on, the quote, and what followed (the
              run's outcome, an incident on its hosts within a day, who decided after a defer, operators' flags). Expand a row for
              the facts summary, which items applied, and what the run does. Policies are set up on the{" "}
              <a className="text-[var(--accent)] hover:underline" href="#ai-approver">AI approver</a> page.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          {sm && (
            <p className="m-0 text-xs" data-testid="aad-summary">
              {sm.total} decisions · {sm.approve} approved · {sm.reject} rejected · {sm.defer} deferred · {sm.disagreed} disagreed ·{" "}
              {sm.flagged} flagged · {sm.failed_outcomes} failed outcomes
            </p>
          )}
          <div className="flex flex-wrap items-end gap-3" aria-label="AI approver decision filters">
            <div>
              <Label htmlFor="aad-token">Token</Label>
              <Select id="aad-token" value={f.token} onChange={(e) => set({ token: e.target.value })}>
                <option value="">All tokens</option>
                {[...new Set([...(tokens.data?.tokens ?? []).map((t) => t.name), ...(f.token ? [f.token] : [])])].map((t) => <option key={t} value={t}>{t}</option>)}
              </Select>
            </div>
            <div>
              <Label htmlFor="aad-kind">Kind</Label>
              <Select id="aad-kind" value={f.kind} onChange={(e) => set({ kind: e.target.value })}>
                <option value="">Books and flows</option><option value="book">Book</option><option value="flow">Flow</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="aad-category">Reject category</Label>
              <Select id="aad-category" value={f.category} onChange={(e) => set({ category: e.target.value })}>
                <option value="">Any</option><option value="review_failed">review failed</option><option value="other">other</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="aad-decision">Decision</Label>
              <Select id="aad-decision" value={f.decision} onChange={(e) => set({ decision: e.target.value })}>
                <option value="">Any</option><option value="approve">approve</option><option value="reject">reject</option>
                <option value="defer">defer</option><option value="no_item">no item applied</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="aad-from">From</Label>
              <Input id="aad-from" type="date" value={f.from} onChange={(e) => set({ from: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="aad-to">To</Label>
              <Input id="aad-to" type="date" value={f.to} onChange={(e) => set({ to: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="aad-host">Host</Label>
              <Input id="aad-host" value={f.host} placeholder="web-1" onChange={(e) => set({ host: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="aad-requester">Requester</Label>
              <Input id="aad-requester" value={f.requester} placeholder="ai_op" onChange={(e) => set({ requester: e.target.value })} />
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs">
              <input type="checkbox" checked={f.flagged} onChange={(e) => set({ flagged: e.target.checked })} /> Flagged
            </label>
          </div>
        </CardBody>
      </Card>
      {q.error ? <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice> : !q.data ? <Skeleton className="h-40 w-full" /> : (
        <Card>
          <CardBody className="p-0">
            <div className="overflow-x-auto" role="region" aria-label="AI approver decisions" tabIndex={0}>
              <table className="virca-table">
                <thead>
                  <tr><th /><th>Time</th><th>Token</th><th>Kind</th><th>Request</th><th>Severity</th><th>Decision</th><th>Policy item</th><th>Outcome</th><th>Flag</th></tr>
                </thead>
                <tbody>
                  {q.data.rows.length === 0 && <tr><td colSpan={10} className="text-xs text-[var(--text-muted)]">No decisions match.</td></tr>}
                  {q.data.rows.map((r) => (
                    <Fragment key={r.approval_id}>
                      <tr>
                        <td>
                          <Button size="sm" variant="ghost" aria-expanded={open === r.approval_id} aria-label={`Details of ${r.approval_id.slice(0, 8)}`}
                            onClick={() => setOpen(open === r.approval_id ? null : r.approval_id)}>{open === r.approval_id ? "▾" : "▸"}</Button>
                        </td>
                        <td className="whitespace-nowrap text-xs">{when(r.decided_ms)}</td>
                        <td className="font-mono text-xs">{r.token}</td>
                        <td><Badge tone={r.kind === "flow" ? "info" : "neutral"}>{r.kind === "flow" ? "Flow" : "Book"}</Badge></td>
                        <td className="text-xs">
                          <a className="font-mono text-[var(--accent)] hover:underline" href={`#approvals/${r.approval_id}`}>{r.approval_id.slice(0, 8)}</a>
                          <div>{r.item}</div>
                          <div className="text-[var(--text-muted)]">{r.requester}</div>
                        </td>
                        <td>{r.severity && <Badge tone={severityTone(r.severity)}>{r.severity}</Badge>}</td>
                        <td>
                          <Badge tone={TONE[r.decision] ?? "neutral"}>{r.decision === "no_item" ? "no item" : r.decision}</Badge>
                          {r.reject_category === "review_failed" && <div><Badge tone="danger">review failed</Badge></div>}
                        </td>
                        <td className="min-w-[18rem] text-xs [overflow-wrap:anywhere]" data-testid="aad-item">
                          {r.decision === "no_item" ? <span className="text-[var(--text-muted)]">no item applied (AI not asked) · v{r.policy_version}</span>
                            : <>{r.item_n ? <strong>[{r.item_n}] {r.item_title}</strong> : <span className="text-[var(--text-muted)]">no item</span>} · v{r.policy_version}
                              {r.policy_quote && <div className="text-[var(--text-muted)]">"{r.policy_quote}"</div>}</>}
                        </td>
                        <td className="text-xs">
                          {r.run_id ? <a className="text-[var(--accent)] hover:underline" href={`#runs/${r.run_id}`}>run {r.run_status || "running"}</a> : r.decision === "approve" ? "no run yet" : "-"}
                          {r.incident_after > 0 && <div><a className="text-[var(--major-ink)] hover:underline" href={`#incidents/${r.incident_after}`}>incident #{r.incident_after} after</a></div>}
                          {r.human_decision && <div>then {r.human_decision} by {r.human_by}</div>}
                        </td>
                        <td className="text-xs">
                          {r.flag && <div><Badge tone={r.flag === "wrong" ? "danger" : "ok"}>{r.flag}</Badge>{r.flag_note && ` ${r.flag_note}`}</div>}
                          <Button size="sm" variant="ghost" onClick={() => setFlagging({ id: r.approval_id, verdict: "wrong", note: "" })}>Flag</Button>
                        </td>
                      </tr>
                      {open === r.approval_id && <tr><td colSpan={10} className="p-0"><Details r={r} /></td></tr>}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <PagerFooter page={page} pages={Math.max(1, Math.ceil(total / size))} total={total} unit="decisions" pageSize={size} sizes={SIZES}
              onPageSize={(n) => { setSize(n); setPage(0); }} onPage={setPage} />
          </CardBody>
        </Card>
      )}
      <Dialog open={flagging !== null} onOpenChange={(o) => !o && setFlagging(null)} title="Flag this decision"
        footer={<><Button onClick={() => setFlagging(null)}>Cancel</Button><Button variant="primary" onClick={() => void saveFlag()}>Save flag</Button></>}>
        {flagging && (
          <div className="space-y-2">
            <Label htmlFor="fl-verdict">The decision was</Label>
            <Select id="fl-verdict" value={flagging.verdict} onChange={(e) => setFlagging({ ...flagging, verdict: e.target.value as "wrong" | "right" })}>
              <option value="wrong">wrong</option><option value="right">right</option>
            </Select>
            <Label htmlFor="fl-note">Note</Label>
            <Textarea id="fl-note" rows={3} value={flagging.note} onChange={(e) => setFlagging({ ...flagging, note: e.target.value })} />
          </div>
        )}
      </Dialog>
    </div>
  );
}

export function AiApproverDecisionsView(_props: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <AiApproverDecisionsPage />
    </PageLayout>
  );
}
