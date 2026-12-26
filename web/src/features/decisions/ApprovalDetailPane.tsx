// SPDX-License-Identifier: AGPL-3.0-only

import { AiApproverLabel, type AiApproverState } from "./AiApproverLabel";
import { RunBreakdownCard } from "./RunBreakdown";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { DetailPaneFrame, KvGrid, StickyActionBar } from "@virca/ui/components";
import { ExternalLink, Terminal } from "lucide-react";
import { useId, useState } from "react";
import { api } from "../../api/client";
import type { MeResponse } from "../../api/types";
import {
  type ApprovalStage,
  type FamiliarityFacts,
  type ReviewAnalysis,
  type ReviewCall,
  type ReviewFunction,
  type ReviewStep,
  RiskSummary,
  severityTone,
} from "../../components/common/RiskSummary";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { BUTTON_LABELS } from "../../contracts";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

export interface ApprovalRecord {
  id: string;
  kind: "book" | "flow" | string;
  name: string;
  version: number;
  host: string;
  params: Record<string, unknown>;
  severity: string;
  requester: string;
  via: string;
  status: string;
  created_ms: number;
  approver: string;
  self_approved: boolean;
  decided_ms: number;
  note: string;
  target: string;
  assignees: string[];
  assign_reason: string;
  deps: Record<string, unknown>;
  purpose: string;
  stages: ApprovalStage[];
  stage: number;
  can_decide?: boolean;
  /** The AI approver's part, when it had one. */
  ai_approver?: AiApproverState | null;
  /** A rejected request: review_failed (the content itself) or other. */
  reject_category?: "review_failed" | "other";
}

export interface ApprovalTargetHost {
  vid: string;
  hostname: string;
  group: string;
}

export interface ApprovalDetailResponse {
  approval: ApprovalRecord;
  targets: ApprovalTargetHost[];
  can_decide: boolean;
  review?: ReviewAnalysis;
  familiarity?: FamiliarityFacts;
  can_trust?: boolean;
  ai_approver?: AiApproverState | null;
  reject_category?: "review_failed" | "other" | null;
}

export interface ApprovalDetailPaneProps {
  id: string;
  me: MeResponse;
  onMutated?: () => void;
}

function CallChips({ calls }: { calls: ReviewCall[] }) {
  const hostCalls = calls.filter((c) => c.kind !== "builtin");
  const builtins = [...new Set(calls.filter((c) => c.kind === "builtin").map((c) => c.name))];

  if (hostCalls.length === 0 && builtins.length === 0) {
    return <span className="text-xs text-[var(--ink-3)]">no calls</span>;
  }

  return (
    <div className="flex flex-wrap gap-1.5">
      {hostCalls.map((c, idx) => (
        <Badge key={`${c.name}-${idx}`} tone={severityTone(c.severity)} className="font-mono">
          {c.in_loop && <span title="Inside a loop">↻</span>}
          {c.in_branch && <span title="Inside a condition">?</span>}
          {c.kind === "book" ? `${c.name} → ${c.book || "(computed)"}` : c.name}
        </Badge>
      ))}
      {builtins.length > 0 && (
        <Badge tone="neutral" className="font-mono">
          {builtins.length > 4 ? `${builtins.slice(0, 4).join(", ")} +${builtins.length - 4}` : builtins.join(", ")}
        </Badge>
      )}
    </div>
  );
}

function StepsOutline({ steps, depth = 0 }: { steps: ReviewStep[]; depth?: number }) {
  if (!steps || steps.length === 0) return null;
  return (
    <ol
      className={
        depth === 0
          ? "m-0 p-0 list-none space-y-2"
          : "mt-2 pl-4 list-none space-y-1.5 border-l border-[var(--line-default)]"
      }
    >
      {steps.map((st, idx) => (
        <li
          key={`${st.name}-${idx}`}
          className="rounded-[var(--r-md)] border border-[var(--line-subtle)] bg-[var(--bg-surface-2)]/60 p-2.5 space-y-1.5"
        >
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-[var(--ink-1)]">
              {depth === 0 ? `${idx + 1}. ` : "• "}
              {st.name}
            </span>
            {st.line !== undefined && <span className="font-mono text-xs text-[var(--ink-3)]">line {st.line}</span>}
          </div>
          <CallChips calls={st.calls || []} />
          {st.rollback && st.rollback.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1 text-xs">
              <span className="text-[var(--ink-3)]">Rollback:</span>
              <CallChips calls={st.rollback} />
            </div>
          )}
          {st.steps && st.steps.length > 0 && <StepsOutline steps={st.steps} depth={depth + 1} />}
        </li>
      ))}
    </ol>
  );
}

function FunctionsTable({ functions }: { functions: ReviewFunction[] }) {
  if (!functions || functions.length === 0) {
    return <p className="text-xs text-[var(--ink-3)] m-0">No host functions called.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="virca-table">
        <thead>
          <tr>
            <th>Function</th>
            <th>Severity</th>
            <th>Details</th>
            <th className="text-right">Calls</th>
          </tr>
        </thead>
        <tbody>
          {functions.map((fn) => (
            <tr key={fn.name}>
              <td>
                <div className="font-mono font-medium text-[var(--ink-1)]">{fn.name}</div>
                <div className="text-xs text-[var(--ink-3)]">
                  {[fn.import, fn.type, fn.user ? `as ${fn.user}` : ""].filter(Boolean).join(" · ")}
                </div>
              </td>
              <td>
                <SeverityPill severity={fn.severity || "normal"} />
              </td>
              <td className="text-[var(--ink-2)]">
                {fn.unknown ? (
                  <Badge tone="warn">not an approved function</Badge>
                ) : (
                  <div>{fn.description || "—"}</div>
                )}
                {fn.command && (
                  <details className="mt-1">
                    <summary className="cursor-pointer text-xs text-[var(--ink-3)]">Command</summary>
                    <pre className="mt-1 rounded bg-[var(--bg-surface-2)] p-2 font-mono text-xs overflow-x-auto m-0">
                      {fn.command}
                      {fn.truncated ? "\n…" : ""}
                    </pre>
                  </details>
                )}
              </td>
              <td className="text-right">{fn.uses ?? 1}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ApprovalDetailPane({ id, me, onMutated }: ApprovalDetailPaneProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const [category, setCategory] = useState<"review_failed" | "other">("other");
  const reasonId = useId();
  const categoryId = useId();

  const query = useQuery({
    queryKey: ["approval", id],
    queryFn: () => api.get<ApprovalDetailResponse>(`/api/approvals/${encodeURIComponent(id)}`),
  });

  if (query.isLoading) {
    return (
      <DetailPaneFrame>
        <Skeleton className="h-24 w-full rounded-[var(--r-lg)]" />
        <Skeleton className="h-48 w-full rounded-[var(--r-lg)]" />
      </DetailPaneFrame>
    );
  }

  if (query.isError || !query.data) {
    return (
      <DetailPaneFrame>
        <EmptyState
          title="Could not load approval request"
          description={query.error instanceof Error ? query.error.message : "Unknown error"}
          action={<Button onClick={() => void query.refetch()}>Retry</Button>}
        />
      </DetailPaneFrame>
    );
  }

  const { approval: a, targets, can_decide, review, familiarity, can_trust } = query.data;
  const isMine = a.requester === me.username;
  const canCancel = isMine || me.permissions.includes("users.manage");
  const hasMoreSteps = Boolean(a.stages && a.stage + 1 < a.stages.length);
  const approveLabel = hasMoreSteps
    ? `${BUTTON_LABELS.APPROVE_STEP_PREFIX}${a.stage + 1} of ${a.stages.length}`
    : BUTTON_LABELS.APPROVE_AND_RUN;

  const targetVids = new Set(targets.map((t) => t.vid));
  const displayParams = Object.entries(a.params || {}).filter(
    ([, val]) => !(targetVids.size > 0 && String(val).split(",").every((x) => targetVids.has(x))),
  );
  const targetRunIds = a.target
    ? a.target
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean)
    : [];

  const uniqueGroups = [...new Set(targets.map((t) => t.group).filter(Boolean))];
  const hasRollback = Boolean(review?.steps?.some((st) => st.rollback && st.rollback.length > 0));

  async function refresh() {
    await qc.invalidateQueries({ queryKey: ["approval", id] });
    await qc.invalidateQueries({ queryKey: ["decisions", "approvals"] });
    onMutated?.();
  }

  async function handleApprove() {
    setBusy(true);
    setActionError(null);
    try {
      const res = await api.post<{
        approved?: boolean;
        fw_exid?: string;
        start?: { br_exid: string } | null;
        step_approved?: number;
        steps?: number;
      }>(`/api/approvals/${encodeURIComponent(id)}/approve`, { note: note.trim() });
      setNote("");
      await refresh();
      if (res.approved === false) {
        toast.push(`Approved step ${res.step_approved ?? a.stage + 1} of ${res.steps ?? a.stages.length}`, "ok");
      } else {
        toast.push("Approved and started run", "ok");
        if (res.fw_exid) navigate(`runs/flow/${encodeURIComponent(res.fw_exid)}`);
        else if (res.start?.br_exid) navigate(`runs/exec/${encodeURIComponent(res.start.br_exid)}`);
        else navigate(`approvals/${encodeURIComponent(id)}`);
      }
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    setBusy(true);
    setActionError(null);
    try {
      await api.post(`/api/approvals/${encodeURIComponent(id)}/reject`, { note: reason.trim(), category });
      setNote("");
      setRejecting(false);
      toast.push("Approval request rejected", "info");
      await refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Rejection failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleCancel() {
    setBusy(true);
    setActionError(null);
    try {
      await api.post(`/api/approvals/${encodeURIComponent(id)}/cancel`);
      toast.push("Approval request canceled", "info");
      await refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setBusy(false);
    }
  }

  const stickyBar =
    a.status === "pending" && (can_decide || canCancel) ? (
      <div>
        {actionError && !rejecting && (
          <div className="px-6 py-1.5 bg-[var(--major-surface)] border-t border-[var(--major-line)]">
            <FieldError message={actionError} />
          </div>
        )}
        {can_decide && isMine && (
          <div className="px-6 py-1 bg-[var(--warn-surface)] border-t border-[var(--warn-border)] text-xs text-[var(--warn-ink)]">
            This is your own request. Approving it will be recorded as self-approved.
          </div>
        )}
        <StickyActionBar
          note={can_decide ? note : undefined}
          onNoteChange={can_decide ? setNote : undefined}
          notePlaceholder="Audit note (optional) — recorded in signed execution log"
          actions={
            <>
              {canCancel && (
                <Button variant="secondary" onClick={() => void handleCancel()} disabled={busy}>
                  Cancel
                </Button>
              )}
              {can_decide && (
                <>
                  <Button
                    variant="danger"
                    onClick={() => {
                      setActionError(null);
                      setReason(note);
                      setRejecting(true);
                    }}
                    disabled={busy}
                  >
                    {BUTTON_LABELS.REJECT}
                  </Button>
                  <Button variant="primary" onClick={() => void handleApprove()} disabled={busy}>
                    {approveLabel}
                  </Button>
                </>
              )}
            </>
          }
        />
        <Dialog
          open={rejecting}
          onOpenChange={(v) => {
            if (!busy) setRejecting(v);
          }}
          title="Reject"
          description={a.purpose || a.name}
          footer={
            <>
              <Button disabled={busy} onClick={() => setRejecting(false)}>
                Cancel
              </Button>
              <Button variant="danger" disabled={busy || !reason.trim()} onClick={() => void handleReject()}>
                {BUTTON_LABELS.REJECT}
              </Button>
            </>
          }
        >
          <Label htmlFor={categoryId}>Category</Label>
          <Select id={categoryId} value={category} onChange={(e) => setCategory(e.target.value as "review_failed" | "other")}>
            <option value="other">Other (wrong target, timing, purpose…)</option>
            <option value="review_failed">Review failed (the book or flow itself is unsafe or wrong)</option>
          </Select>
          <p className="m-0 text-xs text-[var(--ink-3)]">
            Deciding a run reviews its content: see "What this run does". There is no separate review step.
          </p>
          <Label htmlFor={reasonId}>Reason (sent to the requester)</Label>
          <Textarea id={reasonId} value={reason} onChange={(e) => setReason(e.target.value)} required />
          <FieldError message={actionError} />
        </Dialog>
      </div>
    ) : undefined;

  return (
    <DetailPaneFrame testId="approval-detail-pane" stickyBar={stickyBar}>
      {/* Top Header Strip (Prototype A) */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <SeverityPill severity={a.severity} />
            <Badge tone="neutral">{a.kind === "flow" ? "ActionFlow" : "Run Approval"}</Badge>
            <Badge tone="neutral">v{a.version}</Badge>
            <StatePill state={a.status} />
          </div>
          {targetRunIds.length > 0 && (
            <div className="flex items-center gap-1.5 shrink-0">
              {targetRunIds.map((rid, idx) => (
                <Button
                  key={rid}
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    navigate(
                      a.kind === "flow"
                        ? `#runs/flow/${encodeURIComponent(rid)}`
                        : `#runs/exec/${encodeURIComponent(rid)}`,
                    )
                  }
                >
                  Open run{targetRunIds.length > 1 ? ` ${idx + 1}` : ""}
                  <ExternalLink className="h-3 w-3" />
                </Button>
              ))}
            </div>
          )}
        </div>

        <AiApproverLabel ai={query.data.ai_approver ?? a.ai_approver} />
        <div>
          <h2 className="text-[length:var(--fs-page)] font-bold tracking-[-0.015em] text-[var(--ink-1)] m-0">
            {a.name} v{a.version}
          </h2>
          <p className="mt-1 text-xs text-[var(--ink-3)] m-0">
            Requested by <strong className="text-[var(--ink-2)]">{a.requester}</strong> ({a.via}) · {when(a.created_ms)}
          </p>
        </div>
      </div>

      {/* 4-column KV Summary Strip */}
      <KvGrid
        items={[
          {
            label: "Target Hosts",
            value:
              targets.length === 0
                ? a.host || "—"
                : targets.length === 1
                  ? targets[0].hostname || targets[0].vid
                  : `${targets.length} hosts (${targets[0].hostname}...)`,
          },
          {
            label: "Action Group",
            value: uniqueGroups.length > 0 ? uniqueGroups.join(", ") : "—",
          },
          {
            label: "Approval Policy",
            value:
              a.stages && a.stages.length > 0
                ? `${a.stages.length}-step chain (step ${Math.min(a.stage + 1, a.stages.length)}/${a.stages.length})`
                : a.assignees.length > 0
                  ? `${a.assignees.join(", ")}`
                  : "Standard",
          },
          {
            label: "Rollback / Scope",
            value: hasRollback
              ? "Auto-rollback defined"
              : familiarity?.label
                ? familiarity.label.replace("_", " ")
                : `${review?.steps?.length ?? 0} step(s)`,
            tone: hasRollback ? "ok" : familiarity?.label === "new_target" ? "warn" : "default",
          },
        ]}
      />

      {/* Pinned O4 Risk & Review Rationale + Stepper */}
      <RiskSummary
        severity={a.severity}
        review={review}
        familiarity={familiarity}
        canTrust={Boolean(can_trust)}
        stages={a.stages}
        currentStage={a.stage}
        stagesDone={a.status !== "pending"}
        assignReason={a.assign_reason}
        assignees={a.assignees}
        onTrustMarked={() => void refresh()}
      />

      {/* Requester Explanation & Parameters */}
      {(a.purpose || displayParams.length > 0 || targets.length > 1 || a.approver) && (
        <Card>
          <CardHeader>
            <CardTitle>Requester Context</CardTitle>
          </CardHeader>
          <CardBody className="space-y-3">
            {a.purpose && (
              <div>
                <div className="text-xs font-semibold text-[var(--ink-3)] mb-1">Explanation</div>
                <p className="m-0 whitespace-pre-wrap text-[var(--ink-1)]">{a.purpose}</p>
              </div>
            )}

            {targets.length > 0 && (
              <div>
                <div className="text-xs font-semibold text-[var(--ink-3)] mb-1">
                  Target Hosts ({targets.length})
                </div>
                <ul className="m-0 p-0 list-none space-y-1">
                  {targets.map((t) => (
                    <li key={t.vid} className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-medium text-[var(--ink-1)]">{t.hostname || "unknown"}</span>
                      {t.group && <Badge tone="neutral">{t.group}</Badge>}
                      <span className="font-mono text-xs text-[var(--ink-3)]">{t.vid}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {displayParams.length > 0 && (
              <div>
                <div className="text-xs font-semibold text-[var(--ink-3)] mb-1">Parameters</div>
                <div className="font-mono text-xs space-y-0.5 text-[var(--ink-2)]">
                  {displayParams.map(([k, v]) => (
                    <div key={k}>
                      <span className="text-[var(--ink-3)]">{k}=</span>
                      {typeof v === "string" ? v : JSON.stringify(v)}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {a.approver && (
              <div className="rounded-[var(--r-md)] border border-[var(--line-default)] bg-[var(--bg-surface-2)] px-3 py-2 flex flex-wrap items-center gap-2">
                <span className="text-[var(--ink-3)]">Decided by</span>
                <strong className="text-[var(--ink-1)]">{a.approver}</strong>
                <span className="text-[var(--ink-3)]">· {when(a.decided_ms)}</span>
                {a.self_approved && <Badge tone="accent">self approved</Badge>}
                {query.data.reject_category === "review_failed" && <Badge tone="danger">review failed</Badge>}
                {a.note && <span className="text-[var(--ink-2)]">· {a.note}</span>}
              </div>
            )}
          </CardBody>
        </Card>
      )}

      <RunBreakdownCard approvalId={a.id} />

      {/* AST Steps & Functions */}
      {review && !review.error && (
        <>
          {review.steps && review.steps.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>{review.kind === "flow" ? "ActionFlow Steps" : "Execution Steps"}</CardTitle>
                <span className="text-xs text-[var(--ink-3)]">↻ loop · ? conditional</span>
              </CardHeader>
              <CardBody className="space-y-3">
                {review.top_calls && review.top_calls.filter((c) => c.kind !== "builtin").length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="text-[var(--ink-3)]">Top-level calls:</span>
                    <CallChips calls={review.top_calls} />
                  </div>
                )}
                <StepsOutline steps={review.steps} />
              </CardBody>
            </Card>
          )}

          {review.kind !== "flow" && review.functions && (
            <Card>
              <CardHeader>
                <CardTitle>Host Functions ({review.functions.length})</CardTitle>
              </CardHeader>
              <CardBody className="p-0">
                <FunctionsTable functions={review.functions} />
              </CardBody>
            </Card>
          )}

          {review.kind === "flow" && review.books && review.books.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Dependent ActionBooks ({review.books.length})</CardTitle>
              </CardHeader>
              <CardBody className="space-y-3">
                {review.books.map((bk) => (
                  <div
                    key={bk.name}
                    className="rounded-[var(--r-md)] border border-[var(--line-default)] p-3 space-y-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="font-mono text-[var(--ink-1)]">{bk.name}</strong>
                      {bk.missing ? (
                        <Badge tone="danger">missing</Badge>
                      ) : (
                        <>
                          <SeverityPill severity={bk.severity || "normal"} />
                          <Badge tone="neutral">v{bk.version}</Badge>
                        </>
                      )}
                      {bk.conditional && <Badge tone="accent">may not run</Badge>}
                      {bk.looped && <Badge tone="accent">in a loop</Badge>}
                      {bk.changed && <Badge tone="danger">changed: now v{bk.current_version}</Badge>}
                    </div>
                    {bk.summary && <p className="m-0 text-[var(--ink-2)]">{bk.summary}</p>}
                    {bk.functions && bk.functions.length > 0 && <FunctionsTable functions={bk.functions} />}
                  </div>
                ))}
              </CardBody>
            </Card>
          )}

          {review.source && (
            <Card>
              <CardBody className="py-2.5">
                <details>
                  <summary className="cursor-pointer flex items-center gap-2 text-xs font-medium text-[var(--ink-1)]">
                    <Terminal className="h-3.5 w-3.5 text-[var(--ink-3)]" />
                    Source ({a.kind === "flow" ? "ActionFlow" : "ActionBook"} {a.name} v{a.version})
                  </summary>
                  <pre className="mt-2 rounded-[var(--r-md)] bg-[var(--bg-surface-2)] p-3 font-mono text-xs overflow-x-auto m-0">
                    {review.source}
                  </pre>
                </details>
              </CardBody>
            </Card>
          )}
        </>
      )}
    </DetailPaneFrame>
  );
}
