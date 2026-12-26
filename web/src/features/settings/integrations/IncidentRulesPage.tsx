// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Eye, History, Play, RotateCcw, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { DiffView } from "../../../components/common/DiffView";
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
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";
import { RunAsField, useRunAsTokens } from "../../schedules/AiRunFields";

interface AiApproval {
  id: number;
  rule: string;
  kind: "ai" | "flow";
  /** The AI guide or the ActionFlow name. */
  subject: string;
  run_as: string;
  /** The Run-as role's run ceiling this approval covers. */
  run_max: string;
  status: "pending" | "approved" | "rejected";
  requested_by: string;
  requested_ms: number;
  decided_by: string;
}

/** The YAML of one AI action, ready to paste under a rule's `do:`. */
export function aiActionYaml(guide: string, runAs: string): string {
  const parts = [`guide: ${JSON.stringify(guide.trim() || "What to look at and what it may do.")}`];
  if (runAs.trim()) parts.push(`run_as: ${runAs.trim()}`);
  return `    - ai: {${parts.join(", ")}}`;
}

/** The YAML of one flow action, ready to paste under a rule's `do:`. */
export function flowActionYaml(name: string, runAs: string): string {
  const parts = [`name: ${name.trim() || "my_flow"}`];
  if (runAs.trim()) parts.push(`run_as: ${runAs.trim()}`);
  return `    - flow: {${parts.join(", ")}}`;
}

/** Names of the rules in the YAML, in order (`- name: x` at column 0). */
export function ruleNames(yaml: string): string[] {
  return yaml
    .split("\n")
    .map((l) => /^- name:\s*(.+?)\s*$/.exec(l)?.[1]?.replace(/^["']|["']$/g, ""))
    .filter((n): n is string => Boolean(n));
}

/** Where the next action of the `do:` at `doAt` goes and its indentation; null when `do` is not a list. */
function doListEnd(lines: string[], doAt: number, end: number): { index: number; indent: number } | null {
  let indent: number | null = null;
  let index = doAt + 1;
  for (let i = doAt + 1; i < end; i++) {
    const text = lines[i].trimStart();
    const col = lines[i].length - text.length;
    // A comment counts only inside an action (it may be a line of a guide written as a block).
    if (!text || (text.startsWith("#") && (indent === null || col <= indent))) continue;
    const item = /^-(\s|$)/.test(text);
    if (indent === null) {
      if (!item && col > 2) return null;
      if (!item || col < 2) break;
      indent = col;
    } else if (col < indent || (col === indent && !item)) {
      break;
    }
    index = i + 1;
  }
  return { index, indent: indent ?? 4 };
}

/**
 * Inserts one action line (`    - ai: {...}`) as valid YAML: under the `do:` list of rule `target`,
 * or, for "" (or a rule whose `do` is not a block list), as a new rule `when: {}` at the end.
 * The line goes after the last action, before any key that follows `do:` (such as `continue: true`).
 */
export function insertAction(yaml: string, target: string, line: string): string {
  const lines = yaml.replace(/\s*$/, "").split("\n");
  const start = target ? lines.findIndex((l) => /^- name:\s*(.+?)\s*$/.exec(l)?.[1]?.replace(/^["']|["']$/g, "") === target) : -1;
  if (start >= 0) {
    let end = lines.findIndex((l, i) => i > start && /^-\s/.test(l));
    if (end < 0) end = lines.length;
    const doAt = lines.findIndex((l, i) => i > start && i < end && /^ {2}do:\s*$/.test(l));
    if (doAt >= 0) {
      const at = doListEnd(lines, doAt, end);
      if (at) {
        lines.splice(at.index, 0, " ".repeat(at.indent) + line.trimStart());
        return `${lines.join("\n")}\n`;
      }
    }
  }
  const taken = new Set(ruleNames(yaml));
  let n = 1;
  while (taken.has(`rule-${n}`)) n++;
  const rule = [`- name: rule-${n}`, "  when: {}", "  do:", line];
  const base = lines.join("\n").trim();
  return `${base ? `${base}\n` : ""}${rule.join("\n")}\n`;
}

/** Builds an AI or flow action; both act as a Run-as token, the same choice as an AI schedule. */
/** POST /api/incident-rules/validate: the save parser's verdict and the rules in the fixed format. */
export interface RulesCheck {
  ok: boolean;
  errors: { line: number; msg: string }[];
  warnings: { line: number; msg: string }[];
  fixed_yaml?: string;
  /** What the fix changed: the line in the text before and a short reason. */
  fixes: { line: number; msg: string }[];
}

type Checked = RulesCheck & { before: string };

/** What Validate changed (with Undo and the diff), then errors and warnings by line. */
function RulesCheckView({ check, canEdit, onUndo }: { check: Checked; canEdit: boolean; onUndo: () => void }) {
  const list = (items: { line: number; msg: string }[], tone: string, label: string) =>
    items.length > 0 && (
      <ul className={`m-0 list-none space-y-0.5 p-0 text-xs ${tone}`} aria-label={label}>
        {items.map((e, i) => (
          <li key={i}>
            {e.line > 0 && <span className="font-mono">line {e.line}: </span>}
            {e.msg}
          </li>
        ))}
      </ul>
    );
  return (
    <div className="space-y-2" data-testid="rules-check">
      {check.fixed_yaml && (
        <div className="space-y-2 rounded-lg border border-[var(--line-subtle)] bg-[var(--bg-subtle)] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-[var(--text-primary)]">Validate fixed the format (not saved yet):</div>
            {canEdit && <Button size="sm" variant="secondary" onClick={onUndo}>Undo</Button>}
          </div>
          {list(check.fixes, "text-[var(--text-secondary)]", "Changes")}
          <details className="text-xs">
            <summary className="cursor-pointer text-[var(--text-muted)]">Show the difference</summary>
            <div className="mt-2"><DiffView oldText={check.before} newText={check.fixed_yaml} title="Before → after" /></div>
          </details>
        </div>
      )}
      {list(check.errors, "text-[var(--major-ink)]", "Errors")}
      {list(check.warnings, "text-[var(--warn-ink)]", "Warnings")}
    </div>
  );
}

function ActionBuilder({ me, rules, onInsert }: { me: MeResponse; rules: string[]; onInsert: (line: string, target: string) => void }) {
  const { tokens, canManageTokens } = useRunAsTokens(me);
  const [kind, setKind] = useState<"ai" | "flow">("ai");
  const [guide, setGuide] = useState("");
  const [flow, setFlow] = useState("");
  const [runAs, setRunAs] = useState("");
  const [target, setTarget] = useState("");
  useEffect(() => {
    if (!runAs && tokens.length > 0) setRunAs(tokens[0].name);
  }, [runAs, tokens]);
  const line = kind === "ai" ? aiActionYaml(guide, runAs) : flowActionYaml(flow, runAs);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>AI or flow action</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            An <code className="font-mono">ai</code> action hands the incident to the AI agent; a{" "}
            <code className="font-mono">flow</code> action runs a reviewed ActionFlow with the incident as data. Both act as a
            Run-as MCP token, with that role's rules, and may start ActionBooks and ActionFlows only up to that role's run
            ceiling.
          </p>
        </div>
      </CardHeader>
      <CardBody className="grid gap-3 md:grid-cols-3">
        <div>
          <Label htmlFor="act-kind">Action</Label>
          <Select id="act-kind" value={kind} onChange={(e) => setKind(e.target.value as "ai" | "flow")}>
            <option value="ai">AI agent</option>
            <option value="flow">ActionFlow</option>
          </Select>
        </div>
        {kind === "ai" ? (
          <div>
            <Label htmlFor="ai-guide">Guide</Label>
            <Input id="ai-guide" value={guide} placeholder="Find what fills the disk; clean rotated logs only." onChange={(e) => setGuide(e.target.value)} />
          </div>
        ) : (
          <div>
            <Label htmlFor="flow-name">ActionFlow</Label>
            <Input id="flow-name" value={flow} placeholder="disk_triage" onChange={(e) => setFlow(e.target.value)} />
          </div>
        )}
        <RunAsField id="ai-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens} what="rule action" />
        <div className="md:col-span-3 flex flex-wrap items-center gap-2">
          <code className="font-mono text-xs [overflow-wrap:anywhere]" data-testid="ai-action-yaml">{line}</code>
          <Label htmlFor="act-target" className="sr-only">Add to</Label>
          <Select id="act-target" aria-label="Add to" value={target} onChange={(e) => setTarget(e.target.value)} className="w-56">
            <option value="">a new rule (when: {"{}"})</option>
            {rules.map((n) => <option key={n} value={n}>rule {n}</option>)}
          </Select>
          <Button size="sm" onClick={() => onInsert(line, target)}>Add</Button>
        </div>
      </CardBody>
    </Card>
  );
}

/** AI and flow actions waiting for approval (Run-as run ceiling above the approval-free level), and the last decided. */
export function AiApprovals({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({
    queryKey: ["settings", "incident-action-approvals"],
    queryFn: () => api.get<{ approvals: AiApproval[] }>("/api/incident-action-approvals"),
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
      await api.post(`/api/incident-action-approvals/${id}/decide`, { approve, note: "" });
      toast.push(approve ? "Rule action approved." : "Rule action rejected.", "ok");
      void qc.invalidateQueries({ queryKey: ["settings", "incident-action-approvals"] });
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
          <CardTitle>Rule action approvals</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            An AI or flow action whose Run-as role runs above the approval-free level runs only once a person approves it;
            changing its guide, flow or Run as, or raising that role's run ceiling, asks again.
          </p>
        </div>
      </CardHeader>
      <CardBody className="p-0">
        <FieldError message={error} />
        <div className="overflow-x-auto" role="region" aria-label="Rule action approvals" tabIndex={0}>
          <table className="virca-table">
            <thead><tr><th>Rule</th><th>Run as</th><th>Runs up to</th><th>Action</th><th>Asked by</th><th>Status</th><th /></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id}>
                  <td className="font-mono text-xs">{a.rule}</td>
                  <td>{a.run_as}</td>
                  <td>{a.run_max}</td>
                  <td className="[overflow-wrap:anywhere]">{a.kind === "flow" ? `flow ${a.subject}` : `ai: ${a.subject}`}</td>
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
    - flow: {name: disk_triage, run_as: ops_ai, params: {mode: quick}}
    - ai: {guide: "Find what fills the disk. Clean only rotated logs older than 7 days.", run_as: ops_ai}
  continue: false`;

export function IncidentRulesPage({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("incident.rules");

  const [procEnabled, setProcEnabled] = useState(false);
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
  const [check, setCheck] = useState<Checked | null>(null);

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

  useEffect(() => {
    const r = rulesQ.data;
    if (!r) return;
    setYaml(r.yaml || "");
    setProcEnabled(Boolean(r.processor?.enabled));
    setDiagnostics([]);
    setRulesErr(null);
    setValidationOk(null);
  }, [rulesQ.data]);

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
      });
      toast.push("Incident processor saved.", "ok");
      refreshAll();
    } catch (e) {
      setProcErr(e instanceof Error ? e.message : "Failed to save processor settings");
    } finally {
      setProcBusy(false);
    }
  }

  async function handleValidate(text = yaml) {
    setValidateBusy(true);
    setRulesErr(null);
    setValidationOk(null);
    setDiagnostics([]);
    setCheck(null);
    try {
      const res = await api.post<RulesCheck>("/api/incident-rules/validate", { yaml: text });
      // Validate fixes the format at once: the editor gets the fixed text (Undo brings the old back).
      if (res.fixed_yaml && canEdit) setYaml(res.fixed_yaml);
      setCheck({ ...res, before: text });
      if (res.errors.length === 0) setValidationOk(res.warnings.length ? "Valid, with warnings." : "Valid.");
      // Errors and warnings refer to the fixed text when there is one, which is now the editor's.
      setDiagnostics([
        ...res.errors.map((e) => ({ line: Math.max(1, e.line), col: 1, severity: "error" as const, message: e.msg })),
        ...res.warnings.map((w) => ({ line: Math.max(1, w.line), col: 1, severity: "warning" as const, message: w.msg })),
      ]);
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
      void qc.invalidateQueries({ queryKey: ["settings", "incident-action-approvals"] });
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
                run as their own Run-as token: its role decides what they may do.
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
      {canEdit && (
        <ActionBuilder
          me={me}
          rules={ruleNames(yaml)}
          onInsert={(line, target) => {
            const next = insertAction(yaml, target, line);
            setYaml(next);
            void handleValidate(next);
          }}
        />
      )}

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
              procEnabled !== Boolean(rulesQ.data?.processor?.enabled)
            }
            value={yaml}
            onChange={(val) => {
              // The editor echoes text the page set itself (the fixed format); only a person's edit clears the check.
              if (val === yaml) return;
              setYaml(val);
              setValidationOk(null);
              setCheck(null);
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
          {check && <RulesCheckView check={check} canEdit={canEdit} onUndo={() => {
            setYaml(check.before);
            setCheck(null);
            setDiagnostics([]);
            setValidationOk(null);
          }} />}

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
