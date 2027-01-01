// SPDX-License-Identifier: AGPL-3.0-only

import { Answer } from "./Answer";
import { DailyBudget, type DailyBudgetStatus } from "./DailyBudget";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Ban, RotateCcw, ScrollText } from "lucide-react";
import { Fragment, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";

export interface AskWaitingInfo {
  kind: "approval" | "deploy" | string;
  id?: string;
  what?: string;
  hosts?: string[];
  deciders?: string[];
  why?: string;
  step?: string;
  status?: string;
}

export interface AskLogEntry {
  ms: number;
  kind: string;
  text: string;
}

export interface AskItem {
  id: number;
  source: string;
  requester: string;
  text: string;
  payload: unknown;
  reply_to?: unknown;
  dedup_key?: string;
  count: number;
  status: string;
  waiting_on: string;
  waiting?: AskWaitingInfo | null;
  session?: string;
  result: string;
  log?: AskLogEntry[];
  attempts?: number;
  claimed_ms?: number;
  created_ms: number;
  last_ms: number;
}

export interface AskRunRecord {
  id: number;
  runner: string;
  started_ms: number;
  ended_ms: number;
  exit_code: number | null;
  session: string;
  output: string;
}

export interface AskDetailResponse {
  budget?: DailyBudgetStatus;
  item: AskItem;
  runs: AskRunRecord[];
  usage: {
    provider: string;
    model: string;
    calls: number;
    turns: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  } | null;
}

export const OPEN_ASK_STATUSES = new Set(["new", "claimed", "waiting"]);

export function isAskOpen(status?: string | null): boolean {
  return Boolean(status && OPEN_ASK_STATUSES.has(status.toLowerCase()));
}

export function AskWaitingIndicator({
  item,
  detailed = false,
}: {
  item: AskItem;
  detailed?: boolean;
}) {
  if (item.status !== "waiting") return null;
  const w = item.waiting;
  if (!w || !w.what) {
    if (!item.waiting_on) return null;
    return (
      <span data-testid="ask-waiting-indicator" className="text-xs font-mono text-[var(--text-secondary)]">
        waiting on {item.waiting_on}
      </span>
    );
  }
  const deciders = w.deciders && w.deciders.length > 0 ? w.deciders : [];
  const hosts = w.hosts && w.hosts.length > 0 ? w.hosts : [];
  const isDeploy = w.kind === "deploy";
  const targetLink = isDeploy
    ? w.id
      ? `requests/deploy/${encodeURIComponent(w.id)}`
      : "requests"
    : w.id
      ? `approvals/${encodeURIComponent(w.id)}`
      : "approvals";

  return (
    <div
      data-testid="ask-waiting-indicator"
      className={
        detailed
          ? "mt-2 rounded-lg border border-[var(--warn)]/35 bg-[var(--warn-soft)]/60 px-3 py-2 text-xs text-[var(--text-primary)]"
          : "mt-1 text-xs text-[var(--text-secondary)]"
      }
    >
      <span>waiting for </span>
      {deciders.length > 0 ? (
        deciders.map((u, idx) => (
          <Fragment key={u}>
            {idx > 0 ? " or " : null}
            <strong>{u}</strong>
          </Fragment>
        ))
      ) : (
        <strong>an approver</strong>
      )}
      <span>
        {" "}
        to {isDeploy ? "approve the" : "approve"} {w.what}
      </span>
      {hosts.length > 0 && <span> on {hosts.join(", ")}</span>}
      {detailed && w.step && <span> ({w.step})</span>}
      {detailed && w.why && <span className="text-[var(--text-muted)]"> · {w.why}</span>}
      <span> · </span>
      <button
        type="button"
        className="font-medium text-[var(--accent)] hover:underline cursor-pointer"
        onClick={() => navigate(targetLink)}
      >
        {isDeploy ? "Requests" : "Approvals"}
      </button>
    </div>
  );
}

export function AskDetailPage({ me, askId }: { me: MeResponse; askId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canManage = me.permissions.includes("ask.manage");

  const [rejectOpen, setRejectOpen] = useState(false);
  const [rejectNote, setRejectNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const detailQ = useQuery({
    queryKey: ["ask", askId],
    queryFn: () => api.get<AskDetailResponse>(`/api/ask/${encodeURIComponent(askId)}`),
    enabled: Boolean(askId),
    refetchInterval: (query) => (isAskOpen(query.state.data?.item?.status) ? 5000 : false),
  });

  if (detailQ.isLoading) {
    return (
      <PageLayout archetype="fluid" className="space-y-4">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-44 w-full" />
      </PageLayout>
    );
  }

  const item = detailQ.data?.item;
  const usage = detailQ.data?.usage;
  const runs = detailQ.data?.runs ?? [];

  if (detailQ.error || !item) {
    return (
      <PageLayout archetype="fluid">
        <Card>
          <CardBody className="space-y-3">
            <FieldError
              message={detailQ.error instanceof Error ? detailQ.error.message : "Ask request not found."}
            />
            <Button size="sm" onClick={() => navigate("ask")}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All requests
            </Button>
          </CardBody>
        </Card>
      </PageLayout>
    );
  }

  const open = isAskOpen(item.status);
  const canReject = open && (canManage || item.requester === me.username);
  const canReopen = canManage && ["done", "failed", "rejected", "canceled"].includes(item.status);
  const logEntries = Array.isArray(item.log) ? item.log : [];

  async function handleReject() {
    if (!item) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.post(`/api/ask/${encodeURIComponent(String(item.id))}/reject`, {
        note: rejectNote.trim(),
      });
      setRejectOpen(false);
      setRejectNote("");
      toast.push(`Rejected #${item.id}`, "ok");
      await qc.invalidateQueries({ queryKey: ["ask"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to reject request");
    } finally {
      setBusy(false);
    }
  }

  async function handleReopen() {
    if (!item) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.post(`/api/ask/${encodeURIComponent(String(item.id))}/reopen`);
      toast.push(`Reopened #${item.id}`, "ok");
      await qc.invalidateQueries({ queryKey: ["ask"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to reopen request");
    } finally {
      setBusy(false);
    }
  }

  return (
    <PageLayout archetype="fluid" className="space-y-4">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-base">Ask #{item.id}</CardTitle>
              <StatePill state={item.status} />
            </div>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              from <strong>{item.requester}</strong> via {item.source} · {when(item.created_ms)}
              {item.count > 1 ? ` · received ${item.count} times` : ""}
            </p>
            {usage && (usage.calls > 0 || usage.turns > 0 || usage.model) && (
              <p className="mt-1 text-xs text-[var(--text-secondary)]">
                LLM{(usage.provider || usage.model) && ` · ${[usage.provider, usage.model].filter(Boolean).join(" / ")}`} ·{" "}
                {usage.turns} {usage.turns === 1 ? "turn" : "turns"}
                {!usage.turns && usage.calls > 0 && ` · ${usage.calls} ${usage.calls === 1 ? "call" : "calls"}`} ·{" "}
                {(usage.input_tokens + usage.output_tokens).toLocaleString()} tokens · est. ${usage.cost_usd.toFixed(4)}
              </p>
            )}
            <DailyBudget budget={detailQ.data?.budget} remaining canConfigure={canOpenPilot(me.permissions)} />
            <AskWaitingIndicator item={item} detailed />
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {canReject && (
              <Button variant="danger" size="sm" onClick={() => setRejectOpen(true)} disabled={busy}>
                <Ban className="h-3.5 w-3.5" />
                Reject
              </Button>
            )}
            {canReopen && (
              <Button variant="secondary" size="sm" onClick={() => void handleReopen()} disabled={busy}>
                <RotateCcw className="h-3.5 w-3.5" />
                Reopen
              </Button>
            )}
            {canOpenPilot(me.permissions) && (
              <Button variant="secondary" size="sm" onClick={() => window.open(pilotHref(`#traces?ref=ask:${item.id}`), PILOT_WINDOW)}>
                <ScrollText className="h-3.5 w-3.5" />
                View trace
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={() => navigate("ask")}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All requests
            </Button>
          </div>
        </CardHeader>

        <CardBody className="space-y-4">
          <FieldError message={actionErr} />

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)] m-0 mb-1">
              Request
            </h3>
            <p className="text-sm whitespace-pre-wrap text-[var(--text-primary)] m-0">{item.text}</p>
          </div>

          {item.payload !== null && item.payload !== undefined && (
            <details className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 px-3 py-2">
              <summary className="cursor-pointer text-xs font-medium text-[var(--text-secondary)]">
                Data sent with it
              </summary>
              <pre className="mt-2 mb-0 text-xs font-mono whitespace-pre-wrap overflow-x-auto text-[var(--text-primary)]">
                {JSON.stringify(item.payload, null, 2)}
              </pre>
            </details>
          )}

          {item.result && (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)] m-0 mb-1">
                Answer
              </h3>
              <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3 text-sm whitespace-pre-wrap text-[var(--text-primary)]">
                <Answer text={item.result} />
              </div>
            </div>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>What happened ({logEntries.length})</CardTitle>
        </CardHeader>
        <CardBody>
          {logEntries.length > 0 ? (
            <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
              <table className="virca-table">
                <tbody>
                  {logEntries.map((entry, idx) => (
                    <tr key={`${entry.ms}-${idx}`}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{when(entry.ms)}</td>
                      <td>
                        <StatePill state={entry.kind} />
                      </td>
                      <td className="whitespace-pre-wrap text-[var(--text-primary)]">
                        {entry.kind === "done" && entry.text ? (
                          <details>
                            <summary className="cursor-pointer text-[var(--accent)]">View original answer</summary>
                            <div className="mt-2 [overflow-wrap:anywhere]">{entry.text}</div>
                          </details>
                        ) : entry.text}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-[var(--text-muted)] m-0">Nothing yet.</p>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Runner runs ({runs.length})</CardTitle>
        </CardHeader>
        <CardBody className="space-y-2">
          {runs.length > 0 ? (
            runs.map((r, idx) => {
              const isLast = idx === runs.length - 1;
              const statusDesc = r.ended_ms
                ? `${Math.max(0, Math.round((r.ended_ms - r.started_ms) / 1000))} s · ${
                    r.exit_code !== null && r.exit_code !== undefined
                      ? `exit ${r.exit_code}`
                      : item.status === "waiting" && isLast
                        ? "stopped to wait for a decision"
                        : "stopped"
                  }`
                : "running";
              return (
                <details
                  key={r.id}
                  className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 px-3 py-2"
                >
                  <summary className="cursor-pointer text-xs font-medium text-[var(--text-primary)]">
                    Run {r.id} · {r.runner} · {when(r.started_ms)} · {statusDesc}
                  </summary>
                  {r.session && (
                    <div className="mt-1.5 text-xs text-[var(--text-muted)]">
                      session <span className="font-mono">{r.session}</span>
                    </div>
                  )}
                  <pre className="mt-2 mb-0 max-h-72 overflow-auto rounded-md bg-[var(--bg-surface)] p-2.5 text-xs font-mono whitespace-pre-wrap text-[var(--text-primary)]">
                    {r.output || "(no output yet)"}
                  </pre>
                </details>
              );
            })
          ) : (
            <p className="text-xs text-[var(--text-muted)] m-0">Not taken yet.</p>
          )}
        </CardBody>
      </Card>

      <Dialog
        open={rejectOpen}
        onOpenChange={setRejectOpen}
        title={`Reject #${item.id}?`}
        description="Stop processing this request and mark it rejected."
        footer={
          <>
            <Button variant="secondary" onClick={() => setRejectOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => void handleReject()} disabled={busy}>
              {busy ? "Rejecting..." : "Reject"}
            </Button>
          </>
        }
      >
        <div>
          <Label htmlFor="ask-reject-note">Note (optional)</Label>
          <Input
            id="ask-reject-note"
            value={rejectNote}
            onChange={(e) => setRejectNote(e.target.value)}
            placeholder="Reason for rejecting this request"
          />
        </div>
      </Dialog>
    </PageLayout>
  );
}
