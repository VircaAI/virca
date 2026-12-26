// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { Dialog } from "../../../components/ui/Dialog";
import { ErrorNotice } from "../../../components/ui/ErrorNotice";
import { FieldError, Input, Label, Select, Textarea } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { TabContent, Tabs } from "../../../components/ui/Tabs";
import { useToast } from "../../../components/ui/Toast";
import { OverlayEditor } from "../../ai-harness/AiHarnessPage";
import { PolicyExamples } from "./PolicyExamples";
import { when } from "../../../lib/format";
import type { SettingsSubPageProps } from "../SettingsLayout";
import { PageLayout } from "../../../components/layout/PageLayout";
import type { RoutePageProps } from "../../../router/routes";

export interface TokenRow {
  name: string;
  role: string;
  enabled: boolean;
  decide_max: string | null;
  policy_version: number;
  upper: string;
  week: { approved: number; rejected: number; escalated: number };
}

export interface AiApproverResponse {
  tokens: TokenRow[];
  /** Tokens switched on that are no longer live or no longer have the ai-supervisor role. */
  unusable_on?: string[];
  status: {
    queue_depth: number;
    queue_capacity: number;
    ai_enabled: boolean;
    consumer: { last_run_ms: number; runs: number; restarts: number; last_error: string };
  };
  recent: { approval_id: string; state: string; reason: string; updated_ms: number; trace: string; token?: string }[];
  can_edit: boolean;
}

const KEY = ["settings", "ai-approver"];

/** Whether a comma-separated role list includes ai-supervisor (the server's split_roles). */
export function hasSupervisorRole(roles: string): boolean {
  return roles.split(",").map((r) => r.trim()).includes("ai-supervisor");
}

/** Each AI approver token's policy overlay. */
export const policyScope = (token: string) => `task:approve_work:${token}`;

const TONE: Record<string, "ok" | "danger" | "warn" | "neutral"> = { approved: "ok", rejected: "danger", escalated: "warn" };

/**
 * The AI approver: every MCP token with the ai-supervisor role can decide the run approvals the
 * approval line routes to it, each switched on by itself and with its own Approval policy.
 */
export function AiApproverPage(_props: SettingsSubPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<AiApproverResponse>("/api/ai-approver"), refetchInterval: 15_000 });
  const asked = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("token") ?? "";
  // `?token=<name>` selects a token (from the MCP page); `?tab=history` opens the Decision history.
  const [selected, setSelected] = useState(asked);
  const [tab, setTab] = useState(() => (window.location.hash.includes("tab=history") ? "history" : "settings"));
  const [insert, setInsert] = useState<{ text: string; mode: "cursor" | "append" | "replace"; n: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copyFrom, setCopyFrom] = useState("");

  const d = q.data;
  const choices = (d?.tokens ?? []).filter((t) => hasSupervisorRole(t.role));
  useEffect(() => {
    if (!selected && choices.length > 0) setSelected(choices[0].name);
  }, [selected, choices]);

  async function toggle(t: TokenRow, on: boolean) {
    setBusy(true);
    setError("");
    try {
      qc.setQueryData(KEY, await api.put<AiApproverResponse>(`/api/ai-approver/tokens/${encodeURIComponent(t.name)}`, { enabled: on }));
      void qc.invalidateQueries({ queryKey: ["ai-approver", "who"] });
      toast.push(`AI approver ${t.name} turned ${on ? "on" : "off"}.`, "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyPolicy() {
    if (!copyFrom) return;
    try {
      const h = await api.get<{ versions: { content: string }[] }>(`/api/ai/prompts/overlays/${encodeURIComponent(policyScope(copyFrom))}/history`);
      const text = h.versions[0]?.content ?? "";
      if (!text.trim()) {
        toast.push(`${copyFrom} has no policy to copy.`, "error");
        return;
      }
      setInsert((p) => ({ text, mode: "replace", n: (p?.n ?? 0) + 1 }));
      toast.push(`Copied the policy of ${copyFrom} into the editor (not saved).`, "ok");
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), "error");
    }
  }

  if (q.error) return <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>;
  if (!d) return <Skeleton className="h-64 w-full" />;
  const current = choices.find((t) => t.name === selected);
  const consumer = d.status.consumer;

  return (
    <div className="virca-sections">
      <Tabs value={tab} onValueChange={setTab} items={[{ value: "settings", label: "Tokens and policies" }, { value: "history", label: "Decision history" }]}>
      <TabContent value="history" className="mt-3"><DecisionHistory canFlag={d.can_edit} tokens={choices.map((t) => t.name)} initialToken={tab === "history" ? asked : ""} /></TabContent>
      <TabContent value="settings" className="mt-3 virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>AI approver tokens</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              Every MCP token with the ai-supervisor role can decide run approvals in place of a person, under the same
              rules, on the steps where the approval line names it (for example as the upper approver of an AI token,
              mcp:ai_op → mcp:ai_sup, set in <a className="text-[var(--accent)] hover:underline" href="#settings/chain">Approver chain</a>{" "}
              and <a className="text-[var(--accent)] hover:underline" href="#settings/lines">Approval lines</a>). Each token is
              switched on by itself and decides by its own Approval policy, with one AI call on a VPILOT (prompt
              approve_work), quoting the policy line it relied on; with no policy, or when the policy does not clearly cover
              a request, it defers. It never decides its own request. Above its decide_max, when it defers or fails, or when
              AI is off, the step passes on to its upper approver; a step that waits too long is passed on by the step
              timeout like anyone's. A token that is off leaves its steps to people. Only people change the policies.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-2 p-0">
          {(d.unusable_on ?? []).length > 0 && (
            <p className="m-3 text-xs text-[var(--warn-ink)]" data-testid="aa-token-unusable">
              Switched on but no longer live or no longer ai-supervisor: {(d.unusable_on ?? []).join(", ")}. Their steps pass
              on to the next approver.
            </p>
          )}
          {choices.length === 0 ? (
            <p className="m-3 text-xs text-[var(--text-muted)]" data-testid="aa-no-tokens">
              Create an MCP token with the ai-supervisor role (view + run.approve) in{" "}
              <a className="text-[var(--accent)] hover:underline" href="#mcp">Settings → MCP</a>, then choose it here.
            </p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="AI approver tokens" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>Token</th><th>On</th><th>Policy</th><th>Last 7 days</th><th>Upper approver</th><th /></tr></thead>
                <tbody>
                  {choices.map((t) => (
                    <tr key={t.name} className={t.name === selected ? "bg-[var(--bg-subtle)]" : undefined}>
                      <td className="font-mono text-xs">{t.name}<div className="font-sans text-[var(--text-muted)]">decides up to {t.decide_max ?? "nothing"}</div></td>
                      <td><Switch label={`${t.name} AI approver`} checked={t.enabled} disabled={!d.can_edit || busy} onChange={(on) => void toggle(t, on)} /></td>
                      <td className="text-xs">{t.policy_version ? `v${t.policy_version}` : <span className="text-[var(--warn-ink)]">none (defers all)</span>}</td>
                      <td className="text-xs">{t.week.approved} approved · {t.week.rejected} rejected · {t.week.escalated} deferred or escalated</td>
                      <td className="font-mono text-xs">{t.upper || <span className="font-sans text-[var(--text-muted)]">default approvers</span>}</td>
                      <td className="text-right"><Button size="sm" variant="ghost" onClick={() => setSelected(t.name)}>{t.name === selected ? "Editing" : "Edit policy"}</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <FieldError message={error} />
        </CardBody>
      </Card>

      {current && (
        <div className="space-y-4" data-testid="aa-selected">
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <Label htmlFor="aa-copy">Copy policy from another token</Label>
              <Select id="aa-copy" value={copyFrom} onChange={(e) => setCopyFrom(e.target.value)}>
                <option value="">Choose a token</option>
                {choices.filter((t) => t.name !== current.name && t.policy_version > 0).map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
              </Select>
            </div>
            {d.can_edit && <Button size="sm" disabled={!copyFrom} onClick={() => void copyPolicy()}>Copy into the editor</Button>}
          </div>
          <OverlayEditor
            key={current.name}
            scope={policyScope(current.name)}
            title={`Approval policy of ${current.name}`}
            label="Approval policy (plain language: what may be approved, what never, what to defer)"
            canEdit={d.can_edit}
            onSaved={() => void q.refetch()}
            insert={insert}
          />
          <PolicyExamples canEdit={d.can_edit} onInsert={(text, mode) => setInsert((p) => ({ text, mode, n: (p?.n ?? 0) + 1 }))} />
          <DecisionHistory canFlag={d.can_edit} token={current.name} />
        </div>
      )}

      <Card>
        <CardHeader><CardTitle>Status</CardTitle></CardHeader>
        <CardBody className="space-y-2 text-xs">
          <p className="m-0" data-testid="aa-status">
            Queue {d.status.queue_depth}/{d.status.queue_capacity} · consumer last ran {consumer.last_run_ms ? when(consumer.last_run_ms) : "never"} ·{" "}
            {consumer.runs} decided · {consumer.restarts} restarts · AI {d.status.ai_enabled ? "on" : "off (steps pass on)"}
            {consumer.last_error && <> · last error: {consumer.last_error}</>}
          </p>
          {d.recent.length > 0 && (
            <div className="overflow-x-auto" role="region" aria-label="Recent AI approver decisions" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>When</th><th>Token</th><th>Request</th><th>Outcome</th><th>Reason</th><th /></tr></thead>
                <tbody>
                  {d.recent.map((r) => (
                    <tr key={r.approval_id}>
                      <td className="whitespace-nowrap">{when(r.updated_ms)}</td>
                      <td className="font-mono">{r.token}</td>
                      <td className="font-mono"><a className="text-[var(--accent)] hover:underline" href={`#approvals/${r.approval_id}`}>{r.approval_id.slice(0, 8)}</a></td>
                      <td><Badge tone={TONE[r.state] ?? "neutral"}>{r.state}</Badge></td>
                      <td className="[overflow-wrap:anywhere]">{r.reason}</td>
                      <td className="text-right"><a className="text-[var(--accent)] hover:underline" href={r.trace} target="_blank" rel="noreferrer">Trace</a></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
      </TabContent>
      </Tabs>
    </div>
  );
}

interface HistoryRow {
  approval_id: string;
  requester: string;
  item: string;
  decision: "approve" | "reject" | "defer";
  reason: string;
  policy_quote: string;
  policy_version: number;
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

interface HistoryResponse {
  rows: HistoryRow[];
  total: number;
  summary: { total: number; approve: number; reject: number; defer: number; disagreed: number; flagged: number; failed_outcomes: number };
}

const PERIOD: Record<string, number> = { "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000, all: 0 };

/** Decision history: what the AI decided, the policy line it relied on and what followed, for people to review. */
export function DecisionHistory({ canFlag, token, tokens, initialToken }: { canFlag: boolean; token?: string; tokens?: string[]; initialToken?: string }) {
  const toast = useToast();
  const [f, setF] = useState({ period: "7d", decision: "", requester: "", item: "", disagreed: false, failed: false, token: initialToken ?? "" });
  const [flagging, setFlagging] = useState<{ id: string; verdict: "wrong" | "right"; note: string } | null>(null);
  const params = new URLSearchParams({ limit: "100" });
  if (PERIOD[f.period]) params.set("since_ms", String(Date.now() - PERIOD[f.period]));
  if (f.decision) params.set("decision", f.decision);
  if (token ?? f.token) params.set("token", token ?? f.token);
  if (f.requester) params.set("requester", f.requester);
  if (f.item) params.set("item", f.item);
  if (f.disagreed) params.set("disagreed", "1");
  if (f.failed) params.set("failed", "1");
  const q = useQuery({
    queryKey: ["settings", "ai-approver", "history", f.decision, f.requester, f.item, f.disagreed, f.failed, f.period, token ?? f.token],
    queryFn: () => api.get<HistoryResponse>(`/api/ai-approver/decisions?${params}`),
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
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>{token ? `Decision history of ${token}` : "Decision history"}</CardTitle>
            <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
              What the AI approver decided, the policy line and version it relied on, and what followed: the run's outcome,
              an incident on its hosts within a day, who decided after a defer, and operators' flags. Use it to improve the
              Approval policy by hand; nothing here changes the policy.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          {sm && (
            <p className="m-0 text-xs" data-testid="aa-summary">
              {sm.total} decisions · {sm.approve} approved · {sm.reject} rejected · {sm.defer} deferred · disagreed{" "}
              {sm.disagreed} ({sm.total ? Math.round((sm.disagreed / sm.total) * 100) : 0}%) · {sm.flagged} flagged ·{" "}
              {sm.failed_outcomes} failed outcomes
            </p>
          )}
          <div className="flex flex-wrap items-end gap-3" aria-label="Decision history filters">
            <div>
              <Label htmlFor="dh-period">Period</Label>
              <Select id="dh-period" value={f.period} onChange={(e) => setF({ ...f, period: e.target.value })}>
                {Object.keys(PERIOD).map((k) => <option key={k} value={k}>{k}</option>)}
              </Select>
            </div>
            {!token && tokens && (
              <div>
                <Label htmlFor="dh-token">Token</Label>
                <Select id="dh-token" value={f.token} onChange={(e) => setF({ ...f, token: e.target.value })}>
                  <option value="">All tokens</option>
                  {tokens.map((t) => <option key={t} value={t}>{t}</option>)}
                </Select>
              </div>
            )}
            <div>
              <Label htmlFor="dh-decision">Decision</Label>
              <Select id="dh-decision" value={f.decision} onChange={(e) => setF({ ...f, decision: e.target.value })}>
                <option value="">Any</option><option value="approve">approve</option><option value="reject">reject</option><option value="defer">defer</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="dh-requester">Requester</Label>
              <Input id="dh-requester" value={f.requester} onChange={(e) => setF({ ...f, requester: e.target.value })} />
            </div>
            <div>
              <Label htmlFor="dh-item">Item</Label>
              <Input id="dh-item" value={f.item} onChange={(e) => setF({ ...f, item: e.target.value })} />
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs"><input type="checkbox" checked={f.disagreed} onChange={(e) => setF({ ...f, disagreed: e.target.checked })} /> A person disagreed</label>
            <label className="inline-flex items-center gap-1.5 text-xs"><input type="checkbox" checked={f.failed} onChange={(e) => setF({ ...f, failed: e.target.checked })} /> Outcome failed</label>
          </div>
        </CardBody>
      </Card>
      {q.error ? <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice> : !q.data ? <Skeleton className="h-40 w-full" /> : (
        <Card>
          <CardBody className="p-0">
            <div className="overflow-x-auto" role="region" aria-label="AI approver decision history" tabIndex={0}>
              <table className="virca-table">
                <thead><tr><th>When</th><th>Request</th><th>Decision</th><th>Reason and policy line</th><th>Outcome</th><th /></tr></thead>
                <tbody>
                  {q.data.rows.map((r) => (
                    <tr key={r.approval_id}>
                      <td className="whitespace-nowrap">{when(r.decided_ms)}</td>
                      <td className="text-xs">
                        <a className="font-mono text-[var(--accent)] hover:underline" href={`#approvals/${r.approval_id}`}>{r.approval_id.slice(0, 8)}</a>
                        <div>{r.item}</div><div className="text-[var(--text-muted)]">{r.requester}</div>
                      </td>
                      <td><Badge tone={r.decision === "approve" ? "ok" : r.decision === "reject" ? "danger" : "warn"}>{r.decision}</Badge></td>
                      <td className="min-w-[22rem] text-xs [overflow-wrap:anywhere]">
                        {r.reason}
                        {r.policy_quote && <div className="mt-1 text-[var(--text-muted)]">Policy v{r.policy_version}: "{r.policy_quote}"</div>}
                        {!r.policy_quote && <div className="mt-1 text-[var(--text-muted)]">Policy v{r.policy_version}: no line quoted</div>}
                      </td>
                      <td className="text-xs">
                        {r.run_id ? <a className="text-[var(--accent)] hover:underline" href={`#runs/${r.run_id}`}>run {r.run_status || "running"}</a> : r.decision === "approve" ? "no run yet" : "-"}
                        {r.incident_after > 0 && <div><a className="text-[var(--major-ink)] hover:underline" href={`#incidents/${r.incident_after}`}>incident #{r.incident_after} after</a></div>}
                        {r.human_decision && <div>then {r.human_decision} by {r.human_by}</div>}
                        {r.flag && <div><Badge tone={r.flag === "wrong" ? "danger" : "ok"}>flagged {r.flag}</Badge>{r.flag_note && ` ${r.flag_note}`}</div>}
                      </td>
                      <td className="text-right text-xs">
                        <div className="flex flex-col items-end gap-1">
                          <a className="text-[var(--accent)] hover:underline" href={r.trace} target="_blank" rel="noreferrer">Trace</a>
                          {canFlag && <Button size="sm" variant="ghost" onClick={() => setFlagging({ id: r.approval_id, verdict: "wrong", note: "" })}>Flag this decision</Button>}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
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

/** The AI approver as its own view (`#ai-approver`, below Approvals in the sidebar). */
export function AiApproverView({ me }: RoutePageProps) {
  // An old #settings/aiapprover link (also on a first load) shows the new address, query kept.
  useEffect(() => {
    if (window.location.hash.startsWith("#settings/aiapprover")) {
      window.history.replaceState(null, "", window.location.hash.replace("#settings/aiapprover", "#ai-approver"));
    }
  }, []);
  return (
    <PageLayout archetype="fluid">
      <AiApproverPage me={me} />
    </PageLayout>
  );
}
