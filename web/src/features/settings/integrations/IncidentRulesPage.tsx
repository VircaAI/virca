// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Eye, History, Play, RotateCcw, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import {
  LazyCodeEditor,
  parseServerDiagnostics,
  type EditorDiagnostic,
} from "../../../components/editor/LazyCodeEditor";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";
import { AllowedSeverityField, RunAsField, useRunAsTokens } from "../../schedules/AiRunFields";

interface AiApproval {
  id: number;
  rule: string;
  guide: string;
  run_as: string;
  ai_max_severity: string;
  status: "pending" | "approved" | "rejected";
  requested_by: string;
  requested_ms: number;
  decided_by: string;
}

/** The YAML of one AI action, ready to paste under a rule's `do:`. */
export function aiActionYaml(guide: string, runAs: string, cap: string): string {
  const parts = [`guide: ${JSON.stringify(guide.trim() || "What to look at and what it may do.")}`];
  if (runAs.trim()) parts.push(`run_as: ${runAs.trim()}`);
  parts.push(`ai_max_severity: ${cap}`);
  return `    - ai: {${parts.join(", ")}}`;
}

/** Builds an AI action with the same Run as and Allowed severity choices as an AI schedule. */
function AiActionBuilder({ me, onInsert }: { me: MeResponse; onInsert: (line: string) => void }) {
  const { tokens, canManageTokens } = useRunAsTokens(me);
  const [guide, setGuide] = useState("");
  const [runAs, setRunAs] = useState("");
  const [cap, setCap] = useState("normal");
  useEffect(() => {
    if (!runAs && tokens.length > 0) setRunAs(tokens[0].name);
  }, [runAs, tokens]);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>AI action</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            An <code className="font-mono">ai</code> action hands the incident to the AI agent. Like an AI schedule, it acts
            as a Run-as MCP token, with that role's rules, and may start ActionBooks and ActionFlows only up to its allowed
            severity.
          </p>
        </div>
      </CardHeader>
      <CardBody className="grid gap-3 md:grid-cols-3">
        <div>
          <Label htmlFor="ai-guide">Guide</Label>
          <Input id="ai-guide" value={guide} placeholder="Find what fills the disk; clean rotated logs only." onChange={(e) => setGuide(e.target.value)} />
        </div>
        <RunAsField id="ai-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens} />
        <AllowedSeverityField id="ai-max-severity" value={cap} onChange={setCap} what="rule's AI action" />
        <div className="md:col-span-3 flex flex-wrap items-center gap-2">
          <code className="font-mono text-xs [overflow-wrap:anywhere]" data-testid="ai-action-yaml">{aiActionYaml(guide, runAs, cap)}</code>
          <Button size="sm" onClick={() => onInsert(aiActionYaml(guide, runAs, cap))}>Add to the end of the rules</Button>
        </div>
      </CardBody>
    </Card>
  );
}

/** AI actions waiting for approval (allowed severity above the approval-free level), and the last decided. */
export function AiApprovals({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({
    queryKey: ["settings", "incident-ai-approvals"],
    queryFn: () => api.get<{ approvals: AiApproval[] }>("/api/incident-ai-approvals"),
  });
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState("");
  const canDecide = me.permissions.includes("run.approve");
  const rows = q.data?.approvals ?? [];
  if (rows.length === 0) return null;
  async function decide(id: number, approve: boolean) {
    setBusy(id);
    setError("");
    try {
      await api.post(`/api/incident-ai-approvals/${id}/decide`, { approve, note: "" });
      toast.push(approve ? "AI action approved." : "AI action rejected.", "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "incident-ai-approvals"] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>AI action approvals</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            An AI action allowed above the approval-free level runs only once a person approves it; changing its guide,
            Run as or allowed severity asks again.
          </p>
        </div>
      </CardHeader>
      <CardBody className="p-0">
        <FieldError message={error} />
        <div className="overflow-x-auto" role="region" aria-label="AI action approvals" tabIndex={0}>
          <table className="virca-table">
            <thead><tr><th>Rule</th><th>Run as</th><th>Allowed severity</th><th>Guide</th><th>Asked by</th><th>Status</th><th /></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id}>
                  <td className="font-mono text-xs">{a.rule}</td>
                  <td>{a.run_as}</td>
                  <td>{a.ai_max_severity}</td>
                  <td className="[overflow-wrap:anywhere]">{a.guide}</td>
                  <td>{a.requested_by} · {ago(a.requested_ms)}</td>
                  <td><Badge tone={a.status === "approved" ? "ok" : a.status === "rejected" ? "danger" : "warn"}>{a.status}</Badge></td>
                  <td className="whitespace-nowrap text-right">
                    {a.status === "pending" && canDecide && (
                      <>
                        <Button size="sm" variant="primary" disabled={busy === a.id} onClick={() => void decide(a.id, true)}>Approve</Button>{" "}
                        <Button size="sm" variant="danger" disabled={busy === a.id} onClick={() => void decide(a.id, false)}>Reject</Button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </CardBody>
    </Card>
  );
}

interface IncidentRulesResponse {
  version: number;
  yaml: string;
  processor: {
    enabled: boolean;
    principal: string;
  };
}

interface IncidentRulesHistoryEntry {
  version: number;
  yaml: string;
  by: string;
  ms: number;
  note: string;
}

interface IncidentPreviewRuleResult {
  name?: string;
  incidents: number;
  examples: number[];
  would: string[];
}

interface IncidentPreviewResponse {
  days: number;
  incidents_checked: number;
  rules: Array<IncidentPreviewRuleResult & { name: string }>;
  no_rule: IncidentPreviewRuleResult;
  note: string;
}

interface UserSummary {
  username: string;
  disabled?: boolean;
}

const RULE_SYNTAX_EXAMPLE = `- name: disk-full-on-db
  when:
    name: "HostDisk*|DiskUsage*"     # glob, | between alternatives
    severity: {at_least: warning}    # the incident's highest severity
    count: {at_least: 1}             # alerts in the incident, repeats included
    source: whatap                   # also host, group, service, labels: {role: db}
    status: firing                   # or resolved; leave out to match both
    time: {from: "09:00", to: "18:00"}
  do:
    - notify: {}
    - flow: {name: disk_triage, params: {mode: quick}}
    - ai: {guide: "Find what fills the disk. Clean only rotated logs older than 7 days.", run_as: ops_ai, ai_max_severity: minor}
  continue: false`;

export function IncidentRulesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("incident.rules");

  const [procEnabled, setProcEnabled] = useState(false);
  const [procPrincipal, setProcPrincipal] = useState("");
  const [procBusy, setProcBusy] = useState(false);
  const [procErr, setProcErr] = useState<string | null>(null);

  const [yaml, setYaml] = useState("");
  const [note, setNote] = useState("");
  const [diagnostics, setDiagnostics] = useState<EditorDiagnostic[]>([]);
  const [validationOk, setValidationOk] = useState<string | null>(null);
  const [rulesErr, setRulesErr] = useState<string | null>(null);
  const [validateBusy, setValidateBusy] = useState(false);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [preview, setPreview] = useState<IncidentPreviewResponse | null>(null);

  const [revertTarget, setRevertTarget] = useState<IncidentRulesHistoryEntry | null>(null);
  const [revertBusy, setRevertBusy] = useState(false);
  const [inspectEntry, setInspectEntry] = useState<IncidentRulesHistoryEntry | null>(null);

  const rulesQ = useQuery({
    queryKey: ["settings", "incident-rules"],
    queryFn: () => api.get<IncidentRulesResponse>("/api/incident-rules"),
  });

  const historyQ = useQuery({
    queryKey: ["settings", "incident-rules", "history"],
    queryFn: () =>
      api
        .get<{ history: IncidentRulesHistoryEntry[] }>("/api/incident-rules/history")
        .catch(() => ({ history: [] as IncidentRulesHistoryEntry[] })),
  });

  const usersQ = useQuery({
    queryKey: ["settings", "incident-rules", "users"],
    enabled: canEdit,
    queryFn: () =>
      api
        .get<UserSummary[] | { users: UserSummary[] }>("/api/users")
        .catch(() => [] as UserSummary[]),
  });

  useEffect(() => {
    const r = rulesQ.data;
    if (!r) return;
    setYaml(r.yaml || "");
    setProcEnabled(Boolean(r.processor?.enabled));
    setProcPrincipal(r.processor?.principal || "");
    setDiagnostics([]);
    setRulesErr(null);
    setValidationOk(null);
  }, [rulesQ.data]);

  const activeUsers = useMemo(() => {
    const raw = usersQ.data;
    const list = Array.isArray(raw) ? raw : (raw?.users ?? []);
    return list.filter((u) => !u.disabled).map((u) => u.username);
  }, [usersQ.data]);

  function refreshAll() {
    void qc.invalidateQueries({ queryKey: ["settings", "incident-rules"] });
    void qc.invalidateQueries({ queryKey: ["settings", "incident-status"] });
  }

  async function saveProcessor() {
    setProcBusy(true);
    setProcErr(null);
    try {
      await api.put("/api/incident-processor", {
        enabled: procEnabled,
        principal: procPrincipal.trim(),
      });
      toast.push("Incident processor saved.", "ok");
      refreshAll();
    } catch (e) {
      setProcErr(e instanceof Error ? e.message : "Failed to save processor settings");
    } finally {
      setProcBusy(false);
    }
  }

  async function handleValidate() {
    setValidateBusy(true);
    setRulesErr(null);
    setValidationOk(null);
    setDiagnostics([]);
    try {
      await api.post("/api/incident-rules/validate", { yaml });
      setValidationOk("Valid.");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Validation failed";
      setRulesErr(msg);
      setDiagnostics(parseServerDiagnostics([msg]));
    } finally {
      setValidateBusy(false);
    }
  }

  async function handlePreview() {
    setPreviewBusy(true);
    setRulesErr(null);
    setValidationOk(null);
    setDiagnostics([]);
    try {
      const res = await api.post<IncidentPreviewResponse>("/api/incident-rules/preview", { yaml });
      setPreview(res);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Preview failed";
      setRulesErr(msg);
      setDiagnostics(parseServerDiagnostics([msg]));
    } finally {
      setPreviewBusy(false);
    }
  }

  async function handleSaveRules() {
    setSaveBusy(true);
    setRulesErr(null);
    setValidationOk(null);
    setDiagnostics([]);
    try {
      const res = await api.put<{ version: number; approvals_requested?: { rule: string }[] }>("/api/incident-rules", {
        yaml,
        note: note.trim(),
      });
      setNote("");
      const asked = res.approvals_requested ?? [];
      toast.push(
        `Saved incident rules v${res.version}.${asked.length ? ` Approval asked for the AI action of ${asked.map((a) => a.rule).join(", ")}.` : ""}`,
        "ok",
      );
      void qc.invalidateQueries({ queryKey: ["settings", "incident-ai-approvals"] });
      refreshAll();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to save incident rules";
      setRulesErr(msg);
      setDiagnostics(parseServerDiagnostics([msg]));
    } finally {
      setSaveBusy(false);
    }
  }

  async function handleConfirmRevert() {
    if (!revertTarget) return;
    setRevertBusy(true);
    try {
      const res = await api.post<{ version: number }>(
        `/api/incident-rules/revert/${revertTarget.version}`,
      );
      toast.push(`Reverted to v${revertTarget.version} (saved as v${res.version}).`, "ok");
      setRevertTarget(null);
      refreshAll();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revert incident rules", "error");
    } finally {
      setRevertBusy(false);
    }
  }

  if (rulesQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-8 w-44" />
          <Skeleton className="h-64 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (rulesQ.isError || !rulesQ.data) {
    return (
      <Card>
        <CardBody>
          <FieldError
            message={
              rulesQ.error instanceof Error
                ? rulesQ.error.message
                : "Failed to load incident rules."
            }
          />
        </CardBody>
      </Card>
    );
  }

  const r = rulesQ.data;
  const history = historyQ.data?.history ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-4 w-4 text-[var(--accent)] shrink-0" />
            <div>
              <CardTitle>Incident processor</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                Bundles alerts per time window by group key and checks rules top-down (first match
                wins unless <code className="font-mono">continue: true</code>). Flow and AI actions
                run as the processor principal under its approval lines.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => navigate("incidents")}
            className="text-xs text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0 shrink-0"
          >
            Incidents →
          </button>
        </CardHeader>
        <CardBody className="space-y-2">
          <div className="virca-field-row">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-primary)] pb-1.5 cursor-pointer">
              <input
                type="checkbox"
                aria-label="Processor enabled"
                disabled={!canEdit}
                checked={procEnabled}
                onChange={(e) => setProcEnabled(e.target.checked)}
              />
              Processor on
            </label>
            <div className="w-80">
              <Label htmlFor="ir-proc-principal">Acts as principal</Label>
              <Input
                id="ir-proc-principal"
                list="ir-proc-users"
                disabled={!canEdit}
                value={procPrincipal}
                onChange={(e) => setProcPrincipal(e.target.value)}
                placeholder="user or mcp:token (e.g. an AI token with ai-operator)"
              />
              <datalist id="ir-proc-users">
                {activeUsers.map((u) => (
                  <option key={u} value={u} />
                ))}
              </datalist>
            </div>
            {canEdit && (
              <Button variant="primary" disabled={procBusy} onClick={() => void saveProcessor()}>
                {procBusy ? "Saving..." : "Save processor"}
              </Button>
            )}
          </div>
          <FieldError message={procErr} />
        </CardBody>
      </Card>

      <AiApprovals me={me} />
      {canEdit && <AiActionBuilder me={me} onInsert={(line) => setYaml((y) => `${y.replace(/\s*$/, "")}\n${line}\n`)} />}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <CardTitle>Incident rules (YAML)</CardTitle>
            <Badge tone="accent">{r.version ? `v${r.version}` : "default"}</Badge>
          </div>
          <div className="flex items-center gap-1.5">
            <Button size="sm" variant="secondary" disabled={validateBusy} onClick={() => void handleValidate()}>
              <CheckCircle2 className="h-3.5 w-3.5" />
              {validateBusy ? "Validating..." : "Validate"}
            </Button>
            <Button size="sm" variant="secondary" disabled={previewBusy} onClick={() => void handlePreview()}>
              <Play className="h-3.5 w-3.5" />
              {previewBusy ? "Previewing..." : "Preview"}
            </Button>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <LazyCodeEditor
            dirty={
              yaml !== (rulesQ.data?.yaml ?? "") || !!note ||
              procEnabled !== Boolean(rulesQ.data?.processor?.enabled) ||
              procPrincipal !== (rulesQ.data?.processor?.principal ?? "")
            }
            value={yaml}
            onChange={(val) => {
              setYaml(val);
              setValidationOk(null);
            }}
            language="yaml"
            readOnly={!canEdit}
            diagnostics={diagnostics}
            minHeight="320px"
            ariaLabel="Incident rules YAML"
          />

          {canEdit && (
            <div className="flex flex-wrap items-center gap-2">
              <Input
                aria-label="Change note"
                className="flex-1 min-w-[200px]"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Change note (optional)"
              />
              <Button variant="primary" size="sm" disabled={saveBusy} onClick={() => void handleSaveRules()}>
                {saveBusy ? "Saving..." : "Save rules"}
              </Button>
            </div>
          )}

          {validationOk && (
            <div
              role="status"
              className="rounded-lg border border-[var(--ok)] bg-[var(--ok-soft)] px-3 py-2 text-xs font-medium text-[var(--ok)]"
            >
              {validationOk}
            </div>
          )}
          <FieldError message={rulesErr} />

          {preview && (
            <div
              data-testid="incident-rules-preview"
              className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3 space-y-2"
            >
              <div className="text-xs font-semibold text-[var(--text-primary)]">
                Preview: last {preview.days} days, {preview.incidents_checked} incidents checked
              </div>
              <div className="overflow-x-auto">
                <table className="virca-table">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Incidents</th>
                      <th>Would run</th>
                      <th>Examples</th>
                    </tr>
                  </thead>
                  <tbody>
                    {preview.rules.map((row) => (
                      <tr key={row.name}>
                        <td className="font-mono font-medium">{row.name}</td>
                        <td>{row.incidents}</td>
                        <td className="font-mono">{(row.would || []).join(", ") || "—"}</td>
                        <td className="space-x-1.5">
                          {(row.examples || []).length > 0
                            ? row.examples.map((id) => (
                                <button
                                  key={id}
                                  type="button"
                                  onClick={() => navigate(`incidents/${id}`)}
                                  className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0 font-mono text-xs"
                                >
                                  #{id}
                                </button>
                              ))
                            : "—"}
                        </td>
                      </tr>
                    ))}
                    <tr>
                      <td className="font-mono text-xs text-[var(--text-muted)]">(no rule)</td>
                      <td>{preview.no_rule.incidents}</td>
                      <td className="font-mono">
                        {(preview.no_rule.would || []).join(", ") || "notify"}
                      </td>
                      <td className="space-x-1.5">
                        {(preview.no_rule.examples || []).length > 0
                          ? preview.no_rule.examples.map((id) => (
                              <button
                                key={id}
                                type="button"
                                onClick={() => navigate(`incidents/${id}`)}
                                className="text-[var(--accent)] hover:underline cursor-pointer bg-transparent border-0 p-0 font-mono text-xs"
                              >
                                #{id}
                              </button>
                            ))
                          : "—"}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              {preview.note && (
                <p className="m-0 text-[11px] text-[var(--text-muted)]">{preview.note}</p>
              )}
            </div>
          )}

          <details className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 p-2.5">
            <summary className="cursor-pointer text-xs font-medium text-[var(--text-secondary)]">
              Rule syntax reference
            </summary>
            <pre className="mt-2 mb-0 font-mono text-[11px] text-[var(--text-muted)] whitespace-pre-wrap">
              {RULE_SYNTAX_EXAMPLE}
            </pre>
          </details>
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-[var(--text-muted)]" />
            <CardTitle>History</CardTitle>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          {history.length === 0 ? (
            <p className="p-4 text-xs text-[var(--text-muted)] m-0">
              Not saved yet: the default rule notifies every incident.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>By</th>
                    <th>When</th>
                    <th>Note</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.version}>
                      <td className="font-mono font-semibold">
                        v{h.version}{" "}
                        {h.version === r.version && <Badge tone="ok">current</Badge>}
                      </td>
                      <td>{h.by}</td>
                      <td className="text-xs text-[var(--text-muted)]" title={when(h.ms)}>
                        {ago(h.ms)}
                      </td>
                      <td className="text-[var(--text-secondary)]">{h.note || "—"}</td>
                      <td className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setInspectEntry(h)}
                          >
                            <Eye className="h-3.5 w-3.5" />
                            View
                          </Button>
                          {canEdit && h.version !== r.version && (
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => setRevertTarget(h)}
                            >
                              <RotateCcw className="h-3.5 w-3.5" />
                              Revert
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      <Dialog
        open={Boolean(inspectEntry)}
        onOpenChange={(v) => {
          if (!v) setInspectEntry(null);
        }}
        title={inspectEntry ? `Incident rules v${inspectEntry.version}` : "Version snapshot"}
        description={inspectEntry ? `${inspectEntry.by} · ${when(inspectEntry.ms)}` : undefined}
        maxWidth="max-w-2xl"
        footer={
          <>
            {canEdit && inspectEntry && (
              <Button
                variant="secondary"
                onClick={() => {
                  setYaml(inspectEntry.yaml);
                  setInspectEntry(null);
                  toast.push(`Loaded v${inspectEntry.version} into editor (unsaved).`, "info");
                }}
              >
                Load into editor
              </Button>
            )}
            <Button variant="primary" onClick={() => setInspectEntry(null)}>
              Close
            </Button>
          </>
        }
      >
        <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre-wrap">
          {inspectEntry?.yaml || ""}
        </pre>
      </Dialog>

      <ConfirmDialog
        open={Boolean(revertTarget)}
        onOpenChange={(v) => {
          if (!v && !revertBusy) setRevertTarget(null);
        }}
        title={revertTarget ? `Revert incident rules to v${revertTarget.version}?` : "Revert rules?"}
        description="This saves the selected version's YAML as a new latest version."
        confirmLabel="Revert"
        confirmVariant="primary"
        busy={revertBusy}
        onConfirm={handleConfirmRevert}
      />
    </div>
  );
}
