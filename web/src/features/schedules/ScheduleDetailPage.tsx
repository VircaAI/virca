// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Pencil, Power, Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { Badge, SeverityPill, type BadgeTone } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog } from "../../components/ui/Dialog";
import { FieldError } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { canOpenPilot, pilotHref, PILOT_WINDOW } from "../../lib/pilot";
import { AiOffHint, TextOrAiOff } from "../../components/ai/AiOffHint";

export interface ScheduleStage {
  step: string;
  assignees: string[];
  why: string;
  approver: string;
  decided_ms: number;
}

export interface ScheduleRecord {
  id: string;
  name: string;
  kind: "book" | "flow" | "ask";
  prompt: string;
  run_as: string;
  /** AI schedules: the Run-as role's run ceiling now ("" = it only inspects). */
  run_max?: string;
  ai_limits: { max_turns?: number; max_tokens?: number; max_cost_micros?: number };
  target: string;
  group: string;
  targets: string;
  params: Record<string, string>;
  cron: string;
  purpose: string;
  enabled: boolean;
  next_fire_ms: number;
  last_fire_ms: number;
  last_status: string;
  last_ref: string;
  last_detail: string;
  approval_state: string;
  assignees: string[];
  approved_by: string;
  approved_ms: number;
  approved_sha256: string;
  approved_severity: string;
  created_by: string;
  created_ms: number;
  updated_by: string;
  updated_ms: number;
  stages?: ScheduleStage[];
  stage?: number;
  severity?: string;
  reviewed?: boolean;
  approval_valid?: boolean;
  can_decide?: boolean;
  problem?: string;
}

export interface ScheduleRunRecord {
  planned_ms: number;
  fired_ms: number;
  status: string;
  ref: string;
  detail: string;
}

export interface ObservationFinding {
  key: string;
  severity: "notice" | "warning" | "critical";
  host: string;
  text: string;
}

export interface ScheduleObservation {
  id: number;
  ask_id: number;
  at_ms: number;
  status: "ok" | "notice" | "warning" | "critical";
  summary: string;
  findings: ObservationFinding[];
}

export interface ScheduleDetailResponse {
  schedule: ScheduleRecord;
  upcoming: number[];
  runs: ScheduleRunRecord[];
  observations?: ScheduleObservation[];
}

const OBSERVATION_TONE: Record<string, BadgeTone> = { ok: "ok", notice: "neutral", warning: "warn", critical: "danger" };

export function ObservationPill({ status }: { status: string }) {
  return <Badge tone={OBSERVATION_TONE[status] ?? "neutral"}>{status}</Badge>;
}

/** What an AI schedule saw: the latest observation with its findings, then earlier ones. */
export function Observations({ items, me }: {
  items: ScheduleObservation[];
  me: MeResponse;
}) {
  const [latest, ...earlier] = items;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Observations ({items.length})</CardTitle>
      </CardHeader>
      {!latest ? (
        <CardBody>
          <EmptyState title="No observation yet" description="Each run reports what it saw with report_observation." />
        </CardBody>
      ) : (
        <>
          <CardBody className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">Now</span>
              <ObservationPill status={latest.status} />
              <span className="text-xs text-[var(--text-muted)]">{when(latest.at_ms)}</span>
              <AskReference me={me} value={`ask:${latest.ask_id}`} />
            </div>
            <p className="m-0 text-sm text-[var(--text-primary)]">{latest.summary}</p>
            {latest.findings.length > 0 && (
              <ul className="m-0 pl-0 list-none space-y-1" aria-label="Findings">
                {latest.findings.map((f) => (
                  <li key={f.key} className="flex flex-wrap items-center gap-2 text-sm">
                    <ObservationPill status={f.severity} />
                    <span className="font-mono text-xs text-[var(--text-secondary)]">{f.key}</span>
                    {f.host && <span className="text-xs text-[var(--text-muted)]">on {f.host}</span>}
                    <span>{f.text}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardBody>
          {earlier.length > 0 && (
            <div className="overflow-x-auto" role="region" aria-label="Earlier observations" tabIndex={0}>
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Reported</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {earlier.map((o) => (
                    <tr key={o.id}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{when(o.at_ms)}</td>
                      <td><ObservationPill status={o.status} /></td>
                      <td className="text-xs">{o.findings.length}</td>
                      <td className="text-[var(--text-secondary)]">{o.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Card>
  );
}

export function ScheduleStatusPill({ status, isAsk }: { status?: string; isAsk?: boolean }) {
  if (isAsk && status === "started") return <Badge tone="neutral">Ask dispatched</Badge>;
  if (!status) return <span className="text-xs text-[var(--text-muted)]">not yet</span>;
  const tone: BadgeTone =
    status === "started"
      ? "ok"
      : ["failed", "approval_expired", "role_exceeded", "owner_inactive", "ai_disabled"].includes(status)
        ? "danger"
        : "warn";
  return <Badge tone={tone}>{status.replace(/_/g, " ")}</Badge>;
}

export function ScheduleApprovalPill({ schedule }: { schedule: ScheduleRecord }) {
  if (
    schedule.approval_state === "not_needed" ||
    (schedule.severity && schedule.approval_valid && schedule.approval_state !== "approved")
  ) {
    return <span className="text-xs text-[var(--text-muted)]">not needed</span>;
  }
  const tone: BadgeTone =
    schedule.approval_state === "approved" && schedule.approval_valid
      ? "ok"
      : schedule.approval_state === "pending"
        ? "warn"
        : "danger";
  const label =
    schedule.approval_state === "approved" && !schedule.approval_valid
      ? "expired"
      : schedule.approval_state;
  return <Badge tone={tone}>{label}</Badge>;
}

export function useRunnerWarning(enabled: boolean) {
  const { data, error } = useQuery({
    queryKey: ["ai", "status"],
    queryFn: () => api.get<{
      ai_enabled?: boolean;
      ask_configured?: boolean;
      configured: boolean;
      schedule_configured?: boolean;
    }>("/api/ai/status"),
    enabled,
    refetchInterval: 30_000,
  });
  return (_schedule: ScheduleRecord) => {
    if (error) return "Unable to check the AI settings.";
    if (!data) return null;
    if (data.ai_enabled === false) return AI_OFF;
    if (data.ask_configured === false) return "Cannot run until the AI API is configured.";
    return (data.schedule_configured ?? data.configured) ? null : "Cannot run until an AI provider is configured.";
  };
}

/** The warning reason while AI (LLM) is turned off in VIRCA: the schedule is skipped. */
const AI_OFF = "ai-off";

export function RunnerWarning({ reason, me }: { reason: string | null; me: MeResponse }) {
  if (!reason) return null;
  if (reason === AI_OFF) {
    return (
      <div className="my-1 w-fit max-w-md whitespace-normal rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2 py-1 text-xs text-[var(--warn-ink)]">
        Skipped while AI is off (status ai_disabled). <AiOffHint />
      </div>
    );
  }
  return (
    <div className="my-1 w-fit max-w-xs whitespace-normal rounded border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2 py-1 text-xs text-[var(--warn-ink)]">
      {reason} {canOpenPilot(me.permissions)
        ? <a className="font-medium underline" href={pilotHref("#settings")} target={PILOT_WINDOW}>AI settings</a>
        : "Contact an administrator."}
    </div>
  );
}

/** How an AI schedule's Run-as run ceiling reads. */
export function severityCapLabel(runMax: string | undefined) {
  return runMax ? `Runs up to ${runMax}` : "Inspects only";
}

export function AskReference({ value, me }: {
  value: string;
  me: MeResponse;
}) {
  const id = /^ask:(\d+)$/.exec(value)?.[1];
  if (!id) return null;
  // The Ask is requested by the schedule's MCP token, so only ask.view shows it.
  if (!me.permissions.includes("ask.view")) {
    return <span className="text-[var(--text-muted)]">Ask #{id} (restricted)</span>;
  }
  return <a className="text-[var(--accent)] hover:underline" href={`#ask/${id}`}>Ask #{id}</a>;
}

export function ScheduleWhat({ schedule }: { schedule: ScheduleRecord }) {
  if (schedule.kind === "ask") {
    return <span><Badge tone="neutral">Ask</Badge> {severityCapLabel(schedule.run_max)} · as {schedule.run_as}</span>;
  }
  if (schedule.kind === "flow") {
    return (
      <span>
        <span className="text-[var(--text-muted)] mr-1">flow</span>
        <span className="font-medium">{schedule.target}</span>
      </span>
    );
  }
  return (
    <span>
      <span className="font-medium">{schedule.target}</span>{" "}
      <span className="text-[var(--text-muted)]">
        on {schedule.group}
        {schedule.targets && schedule.targets !== "all" ? ` (${schedule.targets})` : ""}
      </span>
    </span>
  );
}

export function ScheduleDetailPage({ me, scheduleId }: { me: MeResponse; scheduleId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canView = me.permissions.includes("view");
  const canManage = me.permissions.includes("schedule.manage");

  const [approveOpen, setApproveOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const detailQ = useQuery({
    queryKey: ["schedules", scheduleId],
    queryFn: () => api.get<ScheduleDetailResponse>(`/api/schedules/${encodeURIComponent(scheduleId)}`),
    enabled: canView && Boolean(scheduleId),
  });

  const warning = useRunnerWarning(canView && detailQ.data?.schedule?.kind === "ask");

  if (!canView) {
    return <PageLayout archetype="fluid"><EmptyState title="Access denied" description="You need the view permission to inspect schedules." /></PageLayout>;
  }

  if (detailQ.isLoading) {
    return (
      <PageLayout archetype="fluid" className="virca-stack">
        <Skeleton className="h-32 w-full" />
        <Skeleton className="h-48 w-full" />
      </PageLayout>
    );
  }

  const x = detailQ.data?.schedule;
  const upcoming = detailQ.data?.upcoming ?? [];
  const runs = detailQ.data?.runs ?? [];

  if (detailQ.error || !x) {
    return (
      <PageLayout archetype="fluid">
        <Card>
          <CardBody className="space-y-3">
            <FieldError
              message={detailQ.error instanceof Error ? detailQ.error.message : "Schedule not found."}
            />
            <Button size="sm" onClick={() => navigate("schedules")}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All schedules
            </Button>
          </CardBody>
        </Card>
      </PageLayout>
    );
  }

  const isAsk = x.kind === "ask";
  const approvalTarget = isAsk ? `Ask as ${x.run_as} (${severityCapLabel(x.run_max)})` : x.target;
  const needsApproval =
    x.approval_state !== "not_needed" && !(x.approval_state === "approved" && x.approval_valid);
  const canApprove = x.can_decide ?? me.permissions.includes("run.approve");
  const stages = x.stages ?? [];
  const currentStage = x.stage ?? 0;
  const hasMoreStages = stages.length > currentStage + 1;
  const paramEntries = Object.entries(x.params || {});

  async function handleApprove() {
    if (!x) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.post(`/api/schedules/${encodeURIComponent(x.id)}/approve`);
      setApproveOpen(false);
      toast.push("Schedule approved", "ok");
      await qc.invalidateQueries({ queryKey: ["schedules"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to approve schedule");
    } finally {
      setBusy(false);
    }
  }

  async function handleToggle() {
    if (!x) return;
    setBusy(true);
    setActionErr(null);
    try {
      const action = x.enabled ? "disable" : "enable";
      await api.post(`/api/schedules/${encodeURIComponent(x.id)}/${action}`);
      toast.push(x.enabled ? "Schedule turned off" : "Schedule turned on", "ok");
      await qc.invalidateQueries({ queryKey: ["schedules"] });
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to update schedule");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (!x) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.del(`/api/schedules/${encodeURIComponent(x.id)}`);
      setDeleteOpen(false);
      toast.push("Schedule deleted", "ok");
      await qc.invalidateQueries({ queryKey: ["schedules"] });
      navigate("schedules");
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : "Failed to delete schedule");
    } finally {
      setBusy(false);
    }
  }

  return (
    <PageLayout archetype="fluid" className="virca-sections">
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-base">{x.name}</CardTitle>
              {!x.enabled && <Badge tone="neutral">off</Badge>}
              {x.severity && <SeverityPill severity={x.severity} />}
            </div>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              <ScheduleWhat schedule={x} /> · <span className="font-mono">{x.cron}</span> · by{" "}
              <strong>{x.created_by}</strong>
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={() => navigate("schedules")}>
            <ArrowLeft className="h-3.5 w-3.5" />
            All schedules
          </Button>
        </CardHeader>

        <CardBody className="virca-stack">
          {x.problem && (
            <div
              role="alert"
              className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)] px-3 py-2 text-xs text-[var(--danger)]"
            >
              {x.problem}
            </div>
          )}

          {isAsk && (
            <div className="space-y-2 text-sm">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
                <dt>Prompt</dt>
                <dd className="whitespace-pre-wrap break-words min-w-0">{x.prompt}</dd>
                <dt>Run as</dt><dd>{x.run_as}</dd>
                <dt>Run-as role runs</dt><dd>{severityCapLabel(x.run_max)}</dd>
                <dt>AI limits</dt>
                <dd>
                  {x.ai_limits?.max_turns || "Default"} turns · {x.ai_limits?.max_tokens || "Default"} tokens ·{" "}
                  {x.ai_limits?.max_cost_micros ? `$${x.ai_limits.max_cost_micros / 1_000_000}` : "Default cost"}
                </dd>
                <dt>Last dispatch</dt>
                <dd className="space-x-2">
                  <ScheduleStatusPill isAsk status={x.last_status} />
                  <AskReference me={me} value={x.last_ref} />
                  {x.last_detail && <span><TextOrAiOff text={x.last_detail} /></span>}
                </dd>
              </dl>
            </div>
          )}

          {x.purpose && <p className="text-sm text-[var(--text-primary)] m-0">{x.purpose}</p>}

          <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
            <table className="virca-table">
              <tbody>
                <tr>
                  <td className="w-36 text-xs font-medium text-[var(--text-secondary)]">Severity</td>
                  <td>{x.severity ? <SeverityPill severity={x.severity} /> : "—"}</td>
                </tr>
                <tr>
                  <td className="text-xs font-medium text-[var(--text-secondary)]">Approval</td>
                  <td className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <ScheduleApprovalPill schedule={x} />
                      {x.approved_by && (
                        <span className="text-xs text-[var(--text-muted)]">
                          by <strong>{x.approved_by}</strong> · {when(x.approved_ms)} · for {x.approved_severity}
                        </span>
                      )}
                      {needsApproval && x.assignees.length > 0 && x.approval_state !== "approved" && (
                        <span className="text-xs text-[var(--text-muted)]">
                          for {x.assignees.join(", ")}
                          {stages.length > 1 ? ` · step ${currentStage + 1}/${stages.length}` : ""}
                        </span>
                      )}
                    </div>
                    {stages.length > 1 && (
                      <ol className="m-0 pl-4 space-y-1 text-xs text-[var(--text-secondary)]">
                        {stages.map((st, idx) => (
                          <li key={idx}>
                            <span className="font-mono text-[var(--text-muted)]">{st.step}</span>{" "}
                            <strong>{st.assignees.join(" or ") || "admins"}</strong>{" "}
                            {st.approver ? (
                              <span className="text-[var(--ok)]">
                                approved by {st.approver} ({when(st.decided_ms)})
                              </span>
                            ) : idx === currentStage && x.approval_state !== "approved" ? (
                              <span className="text-[var(--warn)]">waiting</span>
                            ) : (
                              <span className="text-[var(--text-muted)]">pending</span>
                            )}
                          </li>
                        ))}
                      </ol>
                    )}
                  </td>
                </tr>
                {x.kind === "flow" && (
                  <tr>
                    <td className="text-xs font-medium text-[var(--text-secondary)]">Flow review</td>
                    <td>
                      {x.reviewed ? (
                        <Badge tone="ok">reviewed</Badge>
                      ) : (
                        <div className="flex items-center gap-2">
                          <Badge tone="warn">not reviewed</Badge>
                          <button
                            type="button"
                            className="text-[var(--accent)] hover:underline cursor-pointer"
                            onClick={() => navigate(`flows/${encodeURIComponent(x.target)}`)}
                          >
                            Review workflow
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                )}
                {paramEntries.length > 0 && (
                  <tr>
                    <td className="text-xs font-medium text-[var(--text-secondary)]">Params</td>
                    <td>
                      <pre className="m-0 text-xs font-mono whitespace-pre-wrap">
                        {paramEntries.map(([k, v]) => `${k}=${v}`).join("\n")}
                      </pre>
                    </td>
                  </tr>
                )}
                <tr>
                  <td className="text-xs font-medium text-[var(--text-secondary)]">Next fires</td>
                  <td className="text-xs text-[var(--text-secondary)]">
                    {isAsk && x.enabled && <RunnerWarning reason={warning(x)} me={me} />}
                    {upcoming.length > 0 ? (
                      <ul className="m-0 p-0 list-none space-y-0.5 font-mono">
                        {upcoming.map((ms) => (
                          <li key={ms}>{when(ms)}</li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-[var(--text-muted)]">{x.enabled ? "never" : "off"}</span>
                    )}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <FieldError message={actionErr} />

          <div className="flex flex-wrap items-center gap-2">
            {needsApproval && canApprove && x.reviewed !== false && !x.problem && (
              <Button variant="primary" size="sm" onClick={() => setApproveOpen(true)} disabled={busy}>
                <CheckCircle2 className="h-3.5 w-3.5" />
                Approve schedule
              </Button>
            )}
            {canManage && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => navigate(`schedules/${encodeURIComponent(x.id)}/edit`)}
                disabled={busy}
              >
                <Pencil className="h-3.5 w-3.5" />
                Edit
              </Button>
            )}
            {canManage && (
              <>
                <Button variant="secondary" size="sm" onClick={() => void handleToggle()} disabled={busy}>
                  <Power className="h-3.5 w-3.5" />
                  {x.enabled ? "Turn off" : "Turn on"}
                </Button>
                <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)} disabled={busy}>
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete
                </Button>
              </>
            )}
          </div>
        </CardBody>
      </Card>

      {isAsk && <Observations items={detailQ.data?.observations ?? []} me={me} />}

      <Card>
        <CardHeader>
          <CardTitle>History ({runs.length})</CardTitle>
        </CardHeader>
        <div className="overflow-x-auto">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Planned</th>
                <th>Result</th>
                <th>Runs</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {runs.length > 0 ? (
                runs.map((r) => {
                  const refs = r.ref ? r.ref.split(",").filter(Boolean) : [];
                  return (
                    <tr key={r.planned_ms}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{when(r.planned_ms)}</td>
                      <td>
                        <ScheduleStatusPill isAsk={isAsk} status={r.status} />
                      </td>
                      <td className="space-x-2">
                        {refs.length === 0
                          ? "—"
                          : isAsk
                            ? refs.map((ref) => <AskReference me={me} key={ref} value={ref} />)
                            : x.kind === "flow"
                              ? (
                              <button
                                type="button"
                                className="text-[var(--accent)] hover:underline cursor-pointer"
                                onClick={() => navigate(`runs/flow/${encodeURIComponent(refs[0])}`)}
                              >
                                flow run
                              </button>
                            )
                            : refs.map((br_exid, idx) => (
                                <button
                                  key={br_exid}
                                  type="button"
                                  className="text-[var(--accent)] hover:underline cursor-pointer"
                                  onClick={() => navigate(`runs/exec/${encodeURIComponent(br_exid)}`)}
                                >
                                  run {idx + 1}
                                </button>
                              ))}
                      </td>
                      <td className="text-[var(--text-secondary)]">{r.detail ? <TextOrAiOff text={r.detail} /> : "—"}</td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={4} className="text-xs text-[var(--text-muted)]">
                    Not fired yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <ConfirmDialog
        open={approveOpen}
        onOpenChange={setApproveOpen}
        title={`Approve ${x.name}?`}
        confirmLabel="Approve"
        confirmVariant="primary"
        busy={busy}
        onConfirm={handleApprove}
      >
        <p className="text-xs text-[var(--text-secondary)] m-0">
          {hasMoreStages
            ? `Approves step ${currentStage + 1} of ${stages.length} for ${approvalTarget} (${x.severity || "unknown"}) on ${x.cron}. It still waits for the remaining approval step(s) before it can run.`
            : `It will run ${approvalTarget} (${x.severity || "unknown"}) on ${x.cron} without asking again, as long as its content and what it calls stay the same.`}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title={`Delete ${x.name}?`}
        description={isAsk
          ? "The schedule and its history go away. Existing requests stay in Ask."
          : "The schedule and its history go away. Runs it started stay in Runs."}
        confirmLabel="Delete"
        confirmVariant="danger"
        busy={busy}
        onConfirm={handleDelete}
      />
    </PageLayout>
  );
}
