// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CalendarClock } from "lucide-react";
import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../api/client";
import { actionGroupsQueryOptions } from "../../api/queries";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import type { McpTokenRecord } from "../users/ApproverDialog";
import type { ScheduleDetailResponse, ScheduleRecord } from "./ScheduleDetailPage";

/** Allowed severity choices for an AI schedule; `none` only inspects. */
const AI_SEVERITIES: readonly { value: string; label: string }[] = [
  { value: "none", label: "Inspect only (no runs)" },
  { value: "normal", label: "Normal" },
  { value: "minor", label: "Minor" },
  { value: "warning", label: "Warning" },
  { value: "major", label: "Major" },
  { value: "critical", label: "Critical" },
];

/** A token that has not been revoked, is not past its end, and whose owner can still act. */
function tokenLive(t: McpTokenRecord, now: number): boolean {
  return !t.revoked && !t.owner_inactive && (t.expires_ms === 0 || now < t.expires_ms);
}

export const CRON_PRESETS: ReadonlyArray<readonly [string, string]> = [
  ["0 * * * *", "Every hour"],
  ["0 3 * * *", "Every day 03:00"],
  ["0 9 * * 1", "Every Monday 09:00"],
  ["0 6 1 * *", "1st of each month 06:00"],
  ["*/30 * * * *", "Every 30 minutes"],
];

export interface SchedulePreviewResponse {
  upcoming: number[];
  severity?: string;
  needs_approval?: boolean;
  reviewed?: boolean;
  hosts?: number;
  problem?: string;
}

interface ScriptOption {
  name: string;
}

function parseParamsText(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function formatParamsText(params?: Record<string, string>): string {
  if (!params) return "";
  return Object.entries(params)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

export function ScheduleEditorPage({
  me,
  scheduleId,
}: {
  me: MeResponse;
  scheduleId: string | null;
}) {
  const canManage = me.permissions.includes("schedule.manage");
  const isEdit = Boolean(scheduleId);

  const curQ = useQuery({
    queryKey: ["schedules", scheduleId],
    queryFn: () => api.get<ScheduleDetailResponse>(`/api/schedules/${encodeURIComponent(scheduleId!)}`),
    enabled: canManage && isEdit,
  });

  if (!canManage) {
    return (
      <PageLayout archetype="settings" density="form">
        <EmptyState
          title="Access denied"
          description="You need the schedule.manage permission to create or edit schedules."
        />
      </PageLayout>
    );
  }

  if (isEdit && curQ.isLoading) {
    return (
      <PageLayout archetype="settings" density="form" className="space-y-4">
        <Skeleton className="h-64 w-full" />
      </PageLayout>
    );
  }

  const existing = curQ.data?.schedule;
  if (isEdit && (!existing || curQ.error)) {
    return (
      <PageLayout archetype="settings" density="form">
        <FieldError message={curQ.error?.message || "Schedule not found."} />
      </PageLayout>
    );
  }
  return <ScheduleForm key={scheduleId} existing={existing} me={me} />;
}

function ScheduleForm({ existing, me }: { existing?: ScheduleRecord; me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const isEdit = !!existing;
  const booksQ = useQuery({
    queryKey: ["schedules", "options", "books"],
    queryFn: () => api.get<{ items: ScriptOption[] }>("/api/scripts/book"),
  });

  const flowsQ = useQuery({
    queryKey: ["schedules", "options", "flows"],
    queryFn: () => api.get<{ items: ScriptOption[] }>("/api/scripts/flow"),
  });

  const groupsQ = useQuery(actionGroupsQueryOptions);

  // MCP tokens the editor may run an AI schedule as: their own, plus admin-issued ones with tokens.manage.
  const canOwnTokens = me.permissions.includes("tokens.own");
  const canManageTokens = me.permissions.includes("tokens.manage");
  const myTokensQ = useQuery({
    queryKey: ["schedules", "options", "my-tokens"],
    queryFn: () => api.get<{ tokens: McpTokenRecord[] }>("/api/me/tokens"),
    enabled: canOwnTokens,
  });
  const allTokensQ = useQuery({
    queryKey: ["schedules", "options", "mcp-tokens"],
    queryFn: () => api.get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens"),
    enabled: canManageTokens,
  });
  const runAsTokens = useMemo(() => {
    const now = Date.now();
    const out = new Map<string, McpTokenRecord>();
    for (const t of myTokensQ.data?.tokens ?? []) if (t.owner === me.username) out.set(t.name, t);
    for (const t of allTokensQ.data?.tokens ?? []) {
      if (t.owner === me.username || t.owner === "") out.set(t.name, t);
    }
    return [...out.values()].filter((t) => tokenLive(t, now));
  }, [myTokensQ.data, allTokensQ.data, me.username]);

  const books = booksQ.data?.items ?? [];
  const flows = flowsQ.data?.items ?? [];
  const groups = groupsQ.data?.groups ?? [];
  const [name, setName] = useState(existing?.name ?? "");
  const [kind, setKind] = useState<"book" | "flow" | "ask">(existing?.kind ?? "book");
  const [prompt, setPrompt] = useState(existing?.kind === "ask" ? existing.prompt : "");
  const [runAs, setRunAs] = useState(existing?.kind === "ask" ? existing.run_as.replace(/^mcp:/, "") : "");
  const [aiMaxSeverity, setAiMaxSeverity] = useState(
    existing?.kind === "ask" && existing.ai_max_severity ? existing.ai_max_severity : "normal",
  );
  const [bookTarget, setBookTarget] = useState(existing?.kind === "book" ? existing.target : "");
  const [flowTarget, setFlowTarget] = useState(existing?.kind === "flow" ? existing.target : "");
  const [group, setGroup] = useState(existing?.group ?? "");
  const [targets, setTargets] = useState(existing?.targets ?? "");
  const [paramsText, setParamsText] = useState(() => formatParamsText(existing?.params));
  const [cron, setCron] = useState(existing?.cron || "0 3 * * *");
  const [purpose, setPurpose] = useState(existing?.purpose ?? "");

  const [preview, setPreview] = useState<SchedulePreviewResponse | null>(null);
  const [previewErr, setPreviewErr] = useState<string | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);

  const [saveBusy, setSaveBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);

  // Populate sensible defaults for dropdowns once options arrive
  useEffect(() => {
    if (!bookTarget && books.length > 0) setBookTarget(books[0].name);
  }, [bookTarget, books]);

  useEffect(() => {
    if (!flowTarget && flows.length > 0) setFlowTarget(flows[0].name);
  }, [flowTarget, flows]);

  useEffect(() => {
    if (!group && groups.length > 0) setGroup(groups[0].name);
  }, [group, groups]);

  useEffect(() => {
    if (!runAs && runAsTokens.length > 0) setRunAs(runAsTokens[0].name);
  }, [runAs, runAsTokens]);

  const requestBody = useMemo(
    () => kind === "ask"
      ? {
        name: name.trim(),
        kind,
        target: "",
        prompt: prompt.trim(),
        run_as: runAs.trim(),
        ai_max_severity: aiMaxSeverity,
        ai_limits: existing?.kind === "ask" ? existing.ai_limits : {},
        params: {},
        cron: cron.trim(),
        purpose: purpose.trim(),
      }
      : {
      name: name.trim(),
      kind,
      target: kind === "book" ? bookTarget : flowTarget,
      group: kind === "book" ? group : "",
      targets: kind === "book" ? targets.trim() : "",
      params: parseParamsText(paramsText),
      cron: cron.trim(),
      purpose: purpose.trim(),
    },
    [name, kind, bookTarget, flowTarget, group, targets, paramsText, cron, purpose, prompt, runAs, aiMaxSeverity, existing],
  );

  const previewSeqRef = useRef(0);

  useEffect(() => {
    if (!requestBody.cron) return;
    const seq = ++previewSeqRef.current;
    const timer = window.setTimeout(async () => {
      setPreviewBusy(true);
      try {
        const res = await api.post<SchedulePreviewResponse>("/api/schedules/preview", requestBody);
        if (previewSeqRef.current === seq) {
          setPreview(res);
          setPreviewErr(null);
        }
      } catch (e) {
        if (previewSeqRef.current === seq) {
          setPreview(null);
          setPreviewErr(e instanceof Error ? e.message : "Invalid schedule");
        }
      } finally {
        if (previewSeqRef.current === seq) {
          setPreviewBusy(false);
        }
      }
    }, 150);
    return () => window.clearTimeout(timer);
  }, [requestBody]);

  async function handleSubmit(ev: FormEvent) {
    ev.preventDefault();
    setSaveBusy(true);
    setSaveErr(null);
    try {
      const res = existing
        ? await api.put<{ schedule: ScheduleRecord }>(`/api/schedules/${encodeURIComponent(existing.id)}`, requestBody)
        : await api.post<{ schedule: ScheduleRecord }>("/api/schedules", requestBody);
      toast.push(isEdit ? "Schedule updated" : "Schedule created", "ok");
      await qc.invalidateQueries({ queryKey: ["schedules"] });
      navigate(`schedules/${encodeURIComponent(res.schedule.id)}`);
    } catch (e) {
      setSaveErr(e instanceof Error ? e.message : "Failed to save schedule");
    } finally {
      setSaveBusy(false);
    }
  }

  return (
    <PageLayout archetype="settings" density="form">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <CalendarClock className="h-4 w-4 text-[var(--text-muted)]" />
            <CardTitle className="text-base">{isEdit ? `Edit ${existing.name}` : "New schedule"}</CardTitle>
          </div>
          <Button variant="secondary" size="sm" onClick={() => navigate("schedules")}>
            <ArrowLeft className="h-3.5 w-3.5" />
            All schedules
          </Button>
        </CardHeader>

        <CardBody>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <Label htmlFor="sched-name">Name</Label>
              <Input
                id="sched-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="nightly_disk_check"
                pattern="[a-z0-9_-]+"
                required
              />
            </div>

            <div>
              <Label htmlFor="sched-kind">Runs</Label>
              <Select
                id="sched-kind"
                value={kind}
                onChange={(e) => setKind(e.target.value === "flow" ? "flow" : e.target.value === "ask" ? "ask" : "book")}
              >
                <option value="book">Host book on an action group</option>
                <option value="flow">Workflow</option>
                <option value="ask">AI prompt (Ask)</option>
              </Select>
            </div>

            {kind === "ask" ? (
              <div className="space-y-3 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 p-3">
                <div>
                  <Label htmlFor="sched-prompt">Prompt</Label>
                  <Textarea
                    id="sched-prompt"
                    rows={5}
                    value={prompt}
                    onChange={(e) => setPrompt(e.target.value)}
                    placeholder="Check memory and disk on the macos hosts and tell me what changed. Do not change anything."
                    required
                  />
                  <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                    Each time it fires, this prompt is sent as an Ask request, run by VPILOT. Each run reports what it
                    saw; you are notified only when that changes.
                  </p>
                </div>
                <div>
                  <Label htmlFor="sched-run-as">Run as (MCP token)</Label>
                  {runAsTokens.length === 0 && !runAs ? (
                    <p className="text-xs text-[var(--text-muted)] m-0">
                      No MCP token you may choose. Create one on the{" "}
                      <a className="font-medium underline" href={canManageTokens ? "#mcp" : "#account"}>
                        {canManageTokens ? "MCP Tokens" : "Account"}
                      </a>{" "}
                      page first.
                    </p>
                  ) : (
                    <Select id="sched-run-as" value={runAs} onChange={(e) => setRunAs(e.target.value)}>
                      {runAs && !runAsTokens.some((t) => t.name === runAs) ? (
                        <option value={runAs}>{runAs}</option>
                      ) : null}
                      {runAsTokens.map((t) => (
                        <option key={t.name} value={t.name}>
                          {t.name} ({t.role})
                        </option>
                      ))}
                    </Select>
                  )}
                </div>
                <div>
                  <Label htmlFor="sched-ai-max-severity">Allowed severity</Label>
                  <Select
                    id="sched-ai-max-severity"
                    value={aiMaxSeverity}
                    onChange={(e) => setAiMaxSeverity(e.target.value)}
                  >
                    {AI_SEVERITIES.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </Select>
                  <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                    Runs existing ActionBooks/ActionFlows up to this severity; anything above is refused. Above the
                    approval-free level the schedule needs approval once.
                  </p>
                </div>
              </div>
            ) : kind === "book" ? (
              <div className="space-y-3 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 p-3">
                <div>
                  <Label htmlFor="sched-book">Host book</Label>
                  <Select id="sched-book" value={bookTarget} onChange={(e) => setBookTarget(e.target.value)}>
                    {books.map((b) => (
                      <option key={b.name} value={b.name}>
                        {b.name}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <Label htmlFor="sched-group">Action group</Label>
                  <Select id="sched-group" value={group} onChange={(e) => setGroup(e.target.value)}>
                    {groups.map((g) => (
                      <option key={g.name} value={g.name}>
                        {g.name}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <Label htmlFor="sched-targets">Hosts</Label>
                  <Input
                    id="sched-targets"
                    value={targets}
                    onChange={(e) => setTargets(e.target.value)}
                    placeholder="all (or hostnames, vids, conditions in the group)"
                  />
                </div>
              </div>
            ) : (
              <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 p-3">
                <Label htmlFor="sched-flow">Workflow</Label>
                <Select id="sched-flow" value={flowTarget} onChange={(e) => setFlowTarget(e.target.value)}>
                  {flows.map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name}
                    </option>
                  ))}
                </Select>
              </div>
            )}

            {kind !== "ask" && <div>
              <Label htmlFor="sched-params">Params (key=value per line)</Label>
              <Textarea
                id="sched-params"
                rows={3}
                value={paramsText}
                onChange={(e) => setParamsText(e.target.value)}
                placeholder="threshold=80"
              />
            </div>}

            <div className="space-y-2">
              <Label htmlFor="sched-cron">When (cron: minute hour day month weekday, server local time)</Label>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  id="sched-cron"
                  value={cron}
                  onChange={(e) => setCron(e.target.value)}
                  className="font-mono w-52"
                  required
                />
                <Select
                  aria-label="Cron presets"
                  value=""
                  onChange={(e) => {
                    if (e.target.value) setCron(e.target.value);
                  }}
                  className="w-56"
                >
                  <option value="">Presets...</option>
                  {CRON_PRESETS.map(([expr, label]) => (
                    <option key={expr} value={expr}>
                      {label} ({expr})
                    </option>
                  ))}
                </Select>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {CRON_PRESETS.map(([expr, label]) => (
                  <button
                    key={expr}
                    type="button"
                    onClick={() => setCron(expr)}
                    className={`rounded-md border px-2 py-0.5 text-xs transition-colors cursor-pointer ${
                      cron.trim() === expr
                        ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)] font-medium"
                        : "border-[var(--border-default)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <Label htmlFor="sched-purpose">Purpose</Label>
              <Input
                id="sched-purpose"
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                placeholder="Why this runs on a schedule"
              />
            </div>

            <div
              data-testid="schedule-preview"
              className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3 text-xs space-y-1.5"
            >
              <div className="font-medium text-[var(--text-secondary)]">
                Live preview {previewBusy ? "(updating...)" : ""}
              </div>
              {previewErr ? (
                <p role="alert" className="text-[var(--danger)] m-0">
                  {previewErr}
                </p>
              ) : preview ? (
                <>
                  {preview.problem ? (
                    <p role="alert" className="text-[var(--danger)] m-0">
                      {preview.problem}
                    </p>
                  ) : (
                    <div className="flex flex-wrap items-center gap-2 text-[var(--text-secondary)]">
                      {preview.severity && <SeverityPill severity={preview.severity} />}
                      <span>
                        {preview.needs_approval ? "needs approval once saved" : "runs without approval"}
                      </span>
                      {preview.hosts !== undefined && <span>· {preview.hosts} host(s) now</span>}
                      {preview.reviewed === false && (
                        <span className="font-medium text-[var(--danger)]">· ActionFlow not reviewed</span>
                      )}
                    </div>
                  )}
                  {preview.upcoming && preview.upcoming.length > 0 && (
                    <div className="text-[var(--text-muted)]">
                      <span className="font-medium text-[var(--text-secondary)]">Next runs:</span>{" "}
                      <span className="font-mono">{preview.upcoming.map((ms) => when(ms)).join(" · ")}</span>
                    </div>
                  )}
                </>
              ) : (
                <p className="text-[var(--text-muted)] m-0">Enter a valid cron expression to preview next fire times.</p>
              )}
            </div>

            {existing?.approval_state === "approved" && (
              <p className="text-xs text-[var(--text-muted)] m-0">
                Changing what runs (ActionBook/ActionFlow, group, hosts or params; for an AI prompt the prompt, run as or mode) needs a new approval. Name, time and
                purpose do not.
              </p>
            )}

            <FieldError message={saveErr} />

            <div className="flex items-center gap-2">
              <Button type="submit" variant="primary" disabled={saveBusy}>
                {saveBusy ? "Saving..." : isEdit ? "Save" : "Create"}
              </Button>
              <Button type="button" variant="secondary" onClick={() => navigate("schedules")}>
                Cancel
              </Button>
            </div>
          </form>
        </CardBody>
      </Card>
    </PageLayout>
  );
}
