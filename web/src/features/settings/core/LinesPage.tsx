// SPDX-License-Identifier: AGPL-3.0-only

import type { RoutePageProps } from "../../../router/routes";
import { PageLayout } from "../../../components/layout/PageLayout";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { History, Play, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import type { LinesView, MeResponse } from "../../../api/types";
import { Badge, SeverityPill } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";

import type { ApproversOverview } from "../../users/ApproverDialog";

import { PolicyRules, cleanLines, stepLabel, type LinesConfig } from "./PolicyRules";

interface GeneralSettingsResponse {
  approval_free_max: string;
  approval_free_ceiling: string;
  levels: string[];
  default_approvers: string[];
  /** Minutes a run approval step may wait before it is passed to the next approver (0: never). */
  approval_step_timeout_min?: number;
  can_edit: boolean;
}

interface TrustMark {
  id: number;
  kind: string;
  name: string;
  version: number;
  group: string;
  level: string;
  note: string;
  created_by: string;
  created_ms: number;
}

interface PreviewStage {
  step: string;
  assignees: string[];
  why: string;
}

interface PreviewResult {
  severity: string;
  version: number;
  needs_approval: boolean;
  no_approval_rule: string | null;
  plan: {
    familiarity: string;
    familiarity_why: string;
    reason: string;
    stages: PreviewStage[];
  };
}

interface ConfigHistoryEntry {
  id: number;
  key: string;
  value: unknown;
  by: string;
  ms: number;
  note: string;
}

export function LinesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const [freeMax, setFreeMax] = useState("minor");
  const [freeBusy, setFreeBusy] = useState(false);
  const [freeErr, setFreeErr] = useState<string | null>(null);

  const [lines, setLines] = useState<LinesConfig>({ group_policies: [], rules: [], default_steps: ["next"] });
  const [linesBusy, setLinesBusy] = useState(false);
  const [linesErr, setLinesErr] = useState<string | null>(null);

  const [newHostDays, setNewHostDays] = useState(30);
  const [windowDays, setWindowDays] = useState(30);
  const [minSuccess, setMinSuccess] = useState(10);
  const [famBusy, setFamBusy] = useState(false);
  const [famErr, setFamErr] = useState<string | null>(null);

  // Preview state
  const [pvRequester, setPvRequester] = useState(me.username);
  const [pvKind, setPvKind] = useState("book");
  const [pvName, setPvName] = useState("");
  const [pvHosts, setPvHosts] = useState("");
  const [pvBusy, setPvBusy] = useState(false);
  const [pvErr, setPvErr] = useState<string | null>(null);
  const [pvResult, setPvResult] = useState<PreviewResult | null>(null);

  const [revertBusyId, setRevertBusyId] = useState<number | null>(null);

  const settingsQ = useQuery({
    queryKey: ["governance", "settings"],
    queryFn: () => api.get<GeneralSettingsResponse>("/api/settings"),
  });

  const linesQ = useQuery({
    queryKey: ["governance", "approval-lines"],
    queryFn: () => api.get<LinesView>("/api/approval-lines"),
  });

  const groups = linesQ.data?.groups;
  // Only approver admins may list everyone's chain; others type the preview requester.
  const approversQ = useQuery({
    queryKey: ["governance", "approvers"],
    queryFn: () => api.get<ApproversOverview>("/api/approvers"),
    enabled: me.permissions.includes("approvers.manage"),
  });

  const trustQ = useQuery({
    queryKey: ["governance", "trust"],
    queryFn: () => api.get<{ marks: TrustMark[]; can_edit: boolean }>("/api/trust"),
  });

  const historyQ = useQuery({
    queryKey: ["governance", "config-history", "approval.lines"],
    queryFn: () => api.get<{ history: ConfigHistoryEntry[] }>("/api/config-history?key=approval.lines"),
  });

  const [stepTimeout, setStepTimeout] = useState("60");
  useEffect(() => {
    if (settingsQ.data) {
      setFreeMax(settingsQ.data.approval_free_max);
      setStepTimeout(String(settingsQ.data.approval_step_timeout_min ?? 60));
    }
  }, [settingsQ.data]);

  useEffect(() => {
    if (linesQ.data) {
      setLines(structuredClone(linesQ.data.lines));
    }
  }, [linesQ.data?.lines]);
  useEffect(() => {
    if (linesQ.data) {
      setNewHostDays(linesQ.data.familiar.new_host_days);
      setWindowDays(linesQ.data.familiar.window_days);
      setMinSuccess(linesQ.data.familiar.min_success);
    }
  }, [linesQ.data?.familiar]);

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["overview"] });
    void qc.invalidateQueries({ queryKey: ["governance", "settings"] });
    void qc.invalidateQueries({ queryKey: ["governance", "approval-lines"] });
    void qc.invalidateQueries({ queryKey: ["governance", "trust"] });
    void qc.invalidateQueries({ queryKey: ["governance", "config-history"] });
  }

  async function saveFreeMax() {
    setFreeBusy(true);
    setFreeErr(null);
    try {
      await api.put("/api/settings", { approval_free_max: freeMax, approval_step_timeout_min: Number(stepTimeout) });
      toast.push("Approval-free severity saved.", "ok");
      refreshAll();
    } catch (e) {
      setFreeErr(e instanceof Error ? e.message : "Failed to save approval-free max");
    } finally {
      setFreeBusy(false);
    }
  }

  async function saveLines() {
    setLinesBusy(true);
    setLinesErr(null);
    try {
      const saved = await api.put<LinesView>("/api/approval-lines", {
        lines: cleanLines(lines, groups, levels),
      });
      if (saved.lines) setLines(structuredClone(saved.lines));
      toast.push("Approval lines saved.", "ok");
      refreshAll();
    } catch (e) {
      setLinesErr(e instanceof Error ? e.message : "Failed to save approval lines");
    } finally {
      setLinesBusy(false);
    }
  }

  async function saveFamiliar() {
    setFamBusy(true);
    setFamErr(null);
    try {
      if (
        ![newHostDays, windowDays, minSuccess].every(Number.isInteger) ||
        newHostDays < 0 ||
        newHostDays > 365 ||
        windowDays < 1 ||
        windowDays > 365 ||
        minSuccess < 1 ||
        minSuccess > 1000
      )
        throw new Error("Use 0–365 new host days, 1–365 window days and 1–1000 successful runs.");
      await api.put("/api/approval-lines", {
        familiar: {
          new_host_days: Number(newHostDays),
          window_days: Number(windowDays),
          min_success: Number(minSuccess),
        },
      });
      toast.push("Familiarity thresholds saved.", "ok");
      refreshAll();
    } catch (e) {
      setFamErr(e instanceof Error ? e.message : "Failed to save familiarity settings");
    } finally {
      setFamBusy(false);
    }
  }

  async function handleRemoveMark(id: number) {
    try {
      await api.del(`/api/trust/${id}`);
      toast.push("Trust mark removed.", "ok");
      refreshAll();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to remove mark", "error");
    }
  }

  async function handlePreview() {
    setPvBusy(true);
    setPvErr(null);
    setPvResult(null);
    try {
      const res = await api.post<PreviewResult>("/api/approval-lines/preview", {
        requester: pvRequester.trim(),
        kind: pvKind,
        name: pvName.trim(),
        hosts: pvHosts
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
      });
      setPvResult(res);
    } catch (e) {
      setPvErr(e instanceof Error ? e.message : "Failed to preview approval line");
    } finally {
      setPvBusy(false);
    }
  }

  async function handleRevert(id: number) {
    setRevertBusyId(id);
    try {
      await api.post(`/api/config-history/${id}/revert`);
      toast.push(`Reverted approval lines to #${id}.`, "ok");
      refreshAll();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revert history", "error");
    } finally {
      setRevertBusyId(null);
    }
  }

  if (linesQ.isLoading || settingsQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-32 w-full" />
        </CardBody>
      </Card>
    );
  }

  const st = settingsQ.data;
  const lv = linesQ.data;
  const editLines = Boolean(lv?.can_edit);
  const editFree = Boolean(st?.can_edit);
  const levels = st?.levels ?? lv?.levels ?? ["normal", "minor", "warning", "major", "critical"];
  const ceilingIdx = st ? levels.indexOf(st.approval_free_ceiling) : levels.length - 1;
  const allowedFreeLevels = ceilingIdx >= 0 ? levels.slice(0, ceilingIdx + 1) : levels;
  const principals = approversQ.data?.principals ?? [];
  const marks = trustQ.data?.marks ?? [];
  const history = historyQ.data?.history ?? [];

  return (
    <div className="space-y-4">
      {/* When approval is needed */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>When approval is needed</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Runs at or below this severity start right away. Higher runs follow the rules below. Ceiling:{" "}
              <strong>{st?.approval_free_ceiling ?? "warning"}</strong>.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-48">
              <Label htmlFor="lines-free-max">Run without approval up to</Label>
              <Select
                id="lines-free-max"
                value={freeMax}
                disabled={!editFree}
                onChange={(e) => setFreeMax(e.target.value)}
              >
                {allowedFreeLevels.map((l) => (
                  <option key={l} value={l}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
            <div className="w-56">
              <Label htmlFor="lines-step-timeout">Pass a step on after (minutes, 0 = never)</Label>
              <Input
                id="lines-step-timeout"
                type="number"
                min={0}
                max={10080}
                value={stepTimeout}
                disabled={!editFree}
                onChange={(e) => setStepTimeout(e.target.value)}
              />
            </div>
            {editFree && (
              <Button variant="primary" onClick={() => void saveFreeMax()} disabled={freeBusy}>
                {freeBusy ? "Saving..." : "Save"}
              </Button>
            )}
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            A step that waits longer than this with no decision passes to its approvers' upper approver (or the default
            approvers), for people and AI tokens alike, and the request records why; with nobody to pass to, it stays and
            approval.stuck is notified.
          </p>
          <FieldError message={settingsQ.error?.message || freeErr} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div className="space-y-1">
            <CardTitle>Approval lines</CardTitle>
            <p className="text-xs text-[var(--ink-2)]">
              The first matching rule wins. Group policies apply when all targets belong to the policy’s groups.
              Workflows use common rules. Each step walks the{" "}
              <a className="text-[var(--accent)]" href="#chain">
                approver chain
              </a>
              .
            </p>
            <a href="#help/approval" className="text-xs text-[var(--accent)]">
              How approval works
            </a>
          </div>
        </CardHeader>
        <CardBody className="space-y-4">
          <FieldError message={linesQ.error?.message || linesErr} />
          {lv && (
            <PolicyRules
              lines={lines}
              groups={groups ?? []}
              options={{ editable: editLines, roles: lv.roles, levels }}
              onChange={setLines}
            />
          )}
          {editLines && lv && (
            <div className="flex gap-2">
              <Button size="sm" variant="primary" disabled={linesBusy} onClick={() => void saveLines()}>
                Save lines
              </Button>
              <Button
                size="sm"
                disabled={linesBusy}
                onClick={() => {
                  setLines({ ...structuredClone(lv.defaults.lines), group_policies: [] });
                  setLinesErr(null);
                }}
              >
                <RotateCcw size={14} />
                Reset to defaults
              </Button>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Familiarity */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Familiarity</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Computed from run history per exact version and action group.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="w-36">
              <Label htmlFor="fam-new-host">New host (days)</Label>
              <Input
                id="fam-new-host"
                type="number"
                min={0}
                max={365}
                disabled={!editLines}
                value={newHostDays}
                onChange={(e) => setNewHostDays(Number(e.target.value))}
              />
            </div>
            <div className="w-36">
              <Label htmlFor="fam-window">Window (days)</Label>
              <Input
                id="fam-window"
                type="number"
                min={1}
                max={365}
                disabled={!editLines}
                value={windowDays}
                onChange={(e) => setWindowDays(Number(e.target.value))}
              />
            </div>
            <div className="w-36">
              <Label htmlFor="fam-min-ok">Successful runs</Label>
              <Input
                id="fam-min-ok"
                type="number"
                min={1}
                max={1000}
                disabled={!editLines}
                value={minSuccess}
                onChange={(e) => setMinSuccess(Number(e.target.value))}
              />
            </div>
            {editLines && (
              <Button variant="primary" onClick={() => void saveFamiliar()} disabled={famBusy}>
                {famBusy ? "Saving..." : "Save"}
              </Button>
            )}
          </div>
          <FieldError message={famErr} />
        </CardBody>
      </Card>

      {/* Live Preview */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Try it (live preview)</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Preview which approval line a run request would receive right now. Nothing is created.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-44">
              <Label htmlFor="pv-req">Requester</Label>
              {principals.length > 0 ? (
                <Select id="pv-req" value={pvRequester} onChange={(e) => setPvRequester(e.target.value)}>
                  {!principals.some((p) => p.principal === pvRequester) && <option>{pvRequester}</option>}
                  {principals.map((p) => (
                    <option key={p.principal} value={p.principal}>
                      {p.principal}
                    </option>
                  ))}
                </Select>
              ) : (
                <Input
                  id="pv-req"
                  value={pvRequester}
                  onChange={(e) => setPvRequester(e.target.value)}
                  placeholder="username or mcp:token"
                />
              )}
            </div>
            <div className="w-32">
              <Label htmlFor="pv-kind">Kind</Label>
              <Select id="pv-kind" value={pvKind} onChange={(e) => setPvKind(e.target.value)}>
                <option value="book">Host book</option>
                <option value="flow">Workflow</option>
              </Select>
            </div>
            <div className="w-44">
              <Label htmlFor="pv-name">Name</Label>
              <Input id="pv-name" value={pvName} onChange={(e) => setPvName(e.target.value)} placeholder="disk_check" />
            </div>
            <div className="w-48">
              <Label htmlFor="pv-hosts">Hosts (comma separated)</Label>
              <Input id="pv-hosts" value={pvHosts} onChange={(e) => setPvHosts(e.target.value)} placeholder="web-01" />
            </div>
            <Button variant="primary" onClick={() => void handlePreview()} disabled={pvBusy}>
              <Play className="h-3.5 w-3.5" />
              {pvBusy ? "Checking..." : "Show line"}
            </Button>
          </div>
          <FieldError message={pvErr} />

          {pvResult && (
            <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityPill severity={pvResult.severity} />
                <span className="font-mono">v{pvResult.version}</span>
                <span>·</span>
                {pvResult.needs_approval ? (
                  <Badge tone="warn">needs approval</Badge>
                ) : pvResult.no_approval_rule ? (
                  <>
                    <Badge tone="ok">starts right away</Badge> ({pvResult.no_approval_rule})
                  </>
                ) : (
                  <>
                    <Badge tone="ok">runs without approval</Badge> (at or below {st?.approval_free_max})
                  </>
                )}
                <Badge>{pvResult.plan.familiarity.replace("_", " ")}</Badge>
              </div>
              <p className="m-0 text-[var(--text-muted)]">{pvResult.plan.familiarity_why}</p>
              {!pvResult.needs_approval && (
                <p>The fallback line below applies if this exemption no longer covers the run.</p>
              )}
              <p className="m-0 text-[var(--text-secondary)]">{pvResult.plan.reason}</p>
              {pvResult.plan.stages.length > 0 && (
                <ol className="list-decimal pl-5 space-y-1 m-0">
                  {pvResult.plan.stages.map((stage, idx) => (
                    <li key={idx}>
                      <span className="font-mono">{stepLabel(stage.step)}</span> →{" "}
                      <strong>{stage.assignees.join(" or ") || "admins"}</strong>{" "}
                      <span className="text-[var(--text-muted)]">({stage.why})</span>
                    </li>
                  ))}
                </ol>
              )}
            </div>
          )}
        </CardBody>
      </Card>

      {/* Trust marks */}
      <Card>
        <CardHeader>
          <CardTitle>Marks by people</CardTitle>
        </CardHeader>
        <CardBody className="p-0">
          {marks.length === 0 ? (
            <p className="p-4 text-xs text-[var(--text-muted)] m-0">No familiarity marks recorded.</p>
          ) : (
            <table className="virca-table">
              <thead>
                <tr>
                  <th>What</th>
                  <th>Mark</th>
                  <th>By</th>
                  <th>Why</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {marks.map((m) => (
                  <tr key={m.id}>
                    <td>
                      {m.kind === "host" ? (
                        <>
                          host <strong>{m.name}</strong>
                        </>
                      ) : (
                        <>
                          {m.kind} <strong>{m.name}</strong> v{m.version}
                          {m.group ? ` in ${m.group}` : ""}
                        </>
                      )}
                    </td>
                    <td>
                      <Badge tone={m.level === "familiar" ? "ok" : "neutral"}>{m.level}</Badge>
                    </td>
                    <td className="text-xs text-[var(--text-muted)]">
                      {m.created_by} {ago(m.created_ms)}
                    </td>
                    <td>{m.note}</td>
                    <td className="text-right">
                      {trustQ.data?.can_edit && (
                        <Button size="sm" variant="secondary" onClick={() => void handleRemoveMark(m.id)}>
                          Remove
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardBody>
      </Card>

      {/* History & Revert */}
      {history.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <History className="h-4 w-4 text-[var(--text-muted)]" />
              <CardTitle>Approval lines history</CardTitle>
            </div>
          </CardHeader>
          <CardBody className="p-0">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Who</th>
                  <th>Change</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 12).map((h, i) => (
                  <tr key={h.id}>
                    <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">{when(h.ms)}</td>
                    <td>{h.by}</td>
                    <td>{h.note}</td>
                    <td className="text-right">
                      {i === 0 ? (
                        <Badge tone="ok">current</Badge>
                      ) : editLines ? (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={revertBusyId === h.id}
                          onClick={() => void handleRevert(h.id)}
                        >
                          {revertBusyId === h.id ? "Reverting..." : "Revert"}
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardBody>
        </Card>
      )}
    </div>
  );
}

/** The page on its own screen (Admin → Approvals setup). */
export function LinesView({ me }: RoutePageProps) {
  return (
    <PageLayout archetype="fluid">
      <LinesPage me={me} />
    </PageLayout>
  );
}
