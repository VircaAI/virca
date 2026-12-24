// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../../api/client";
import { DiffView } from "../../components/common/DiffView";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { TabContent, Tabs } from "../../components/ui/Tabs";
import { useToast } from "../../components/ui/Toast";
import { when } from "../../lib/format";
import type { SettingsSubPageProps } from "../settings/SettingsLayout";

interface Prompt {
  id: string;
  version: number;
  task: string;
  sha256: string;
  used_by: string[];
  body: string;
}

interface OverlayVersion {
  scope: string;
  version: number;
  content: string;
  sha256: string;
  by: string;
  ms: number;
  note: string;
}

interface RunKind {
  kind: string;
  label: string;
  prompt_id: string;
  task_route: string;
  acts_as: string;
  cap: string;
  decisions: string;
}

export interface Harness {
  layer0: Prompt[];
  /** Editor assistant prompts (overlay editor, ActionPage editor): built-in only, never an overlay, never the site policy. */
  assistants?: (Omit<Prompt, "used_by"> & { used_by: string })[];
  overlays: { scope: string; active: OverlayVersion | null }[];
  run_kinds: RunKind[];
  tools: string;
  tools_by_role: { role: string; builtin: boolean; run_max?: string; decide_max?: string; categories: Record<string, { name: string; guard: Guard }[]> }[];
  context_card: {
    max_bytes: number;
    placement: string;
    always: string[];
    focus: { focus: string; used_by: string[]; adds: string }[];
    untrusted: string;
  };
  can_edit: boolean;
  transport: string;
}

type Guard = "read" | "severity" | "own_approval" | "decision" | "run" | "role_only";

const GUARD: Record<Guard, { label: string; tone: "neutral" | "ok" | "info" | "warn" | "danger" }> = {
  read: { label: "read", tone: "neutral" },
  severity: { label: "run ceiling", tone: "ok" },
  own_approval: { label: "own approval", tone: "info" },
  decision: { label: "decision (ceiling, not own)", tone: "warn" },
  run: { label: "its run only", tone: "neutral" },
  role_only: { label: "role only", tone: "danger" },
};

interface Composed {
  prompt_id: string;
  system: string;
  prompt_sha256: string;
  builtin_ver: number;
  site_policy_ver: number;
  task_ver: number;
}

interface HashLookup {
  hash: string;
  prompt_id: string;
  builtin_ver: number;
  site_policy_ver: number;
  task_ver: number;
  first_ms: number;
  last_ms: number;
  current: boolean;
}

const short = (h: string) => `${h.slice(0, 12)}…`;

function hashParam(): string {
  const m = /[?&]hash=([0-9a-fA-F]{64})/.exec(window.location.hash);
  return m ? m[1].toLowerCase() : "";
}

function HashLookupCard({ hash }: { hash: string }) {
  const q = useQuery({ queryKey: ["ai-harness", "hash", hash], queryFn: () => api.get<HashLookup>(`/api/ai/harness/hash/${hash}`) });
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Prompt hash</CardTitle>
          <p className="mt-1 text-xs font-mono text-[var(--text-muted)] m-0 [overflow-wrap:anywhere]">{hash}</p>
        </div>
      </CardHeader>
      <CardBody>
        {q.error ? (
          <ErrorNotice>{q.error.message}</ErrorNotice>
        ) : !q.data ? (
          <Skeleton className="h-10 w-full" />
        ) : (
          <p className="m-0 text-xs text-[var(--ink-2)]" data-testid="hash-result">
            Prompt <strong>{q.data.prompt_id}</strong> (built-in v{q.data.builtin_ver}), site policy{" "}
            {q.data.site_policy_ver ? `v${q.data.site_policy_ver}` : "none"}, task overlay{" "}
            {q.data.task_ver ? `v${q.data.task_ver}` : "none"} · composed {when(q.data.first_ms)} – {when(q.data.last_ms)}{" "}
            {q.data.current ? <Badge tone="ok">current</Badge> : <Badge tone="warn">no longer current</Badge>}
          </p>
        )}
      </CardBody>
    </Card>
  );
}

function PromptsTab({ h }: { h: Harness }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Run kinds</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Which prompt VIRCA sends each kind of AI run, and its model route. The agent asks for exactly that prompt.
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Run kinds" tabIndex={0}>
          <table className="virca-table">
            <thead><tr><th>Run</th><th>Prompt</th><th>Model route</th></tr></thead>
            <tbody>
              {h.run_kinds.map((k) => (
                <tr key={k.kind}>
                  <td>{k.label}</td>
                  <td className="font-mono text-xs">{k.prompt_id}</td>
                  <td className="font-mono text-xs">{k.task_route}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Built-in prompts (Layer 0)</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">Shipped with VIRCA (library/prompts). Read-only; add to them with overlays.</p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="Built-in prompts" tabIndex={0}>
          <table className="virca-table">
            <thead><tr><th>Prompt</th><th>Version</th><th>Hash</th><th>Used by</th><th /></tr></thead>
            <tbody>
              {h.layer0.map((p) => (
                <tr key={p.id}>
                  <td className="font-mono text-xs">{p.id}</td>
                  <td>v{p.version}</td>
                  <td className="font-mono text-xs" title={p.sha256}>{short(p.sha256)}</td>
                  <td>{p.id === "base" ? "every run" : p.used_by.join(", ") || "-"}</td>
                  <td className="text-right">
                    <Button size="sm" variant="ghost" aria-expanded={open === p.id} onClick={() => setOpen(open === p.id ? null : p.id)}>
                      {open === p.id ? "Hide" : "Show"}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
          {open && (
            <pre className="m-3 max-h-96 overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-surface-2)] p-3 text-xs" aria-label={`${open} prompt`}>
              {h.layer0.find((p) => p.id === open)?.body}
            </pre>
          )}
        </CardBody>
      </Card>
      {(h.assistants ?? []).length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Editor assistants</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                The prompts behind Ask AI in the editors: built-in only. They have no overlay and the site policy is never
                added to them, so a bad overlay cannot steer the tools used to write and fix things. One completion with no
                tools each; not runs.
              </p>
            </div>
          </CardHeader>
          <CardBody className="space-y-3">
            {(h.assistants ?? []).map((a) => (
              <div key={a.id} className="space-y-1">
                <p className="m-0 text-xs" data-testid={`assistant-${a.id}`}>
                  <span className="font-mono">{a.id}</span> · v{a.version} ·{" "}
                  <span className="font-mono" title={a.sha256}>{short(a.sha256)}</span> · {a.used_by}
                </p>
                <pre className="m-0 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-surface-2)] p-3 text-xs">{a.body}</pre>
              </div>
            ))}
          </CardBody>
        </Card>
      )}
    </div>
  );
}

interface AssistResult {
  mode: "draft" | "review";
  proposed: string;
  notes: string[];
}

/** Ask AI next to the overlay editor: drafts or reviews the text; applying only fills the editor. */
export function AssistPanel({ scope, text, onApply }: { scope: string; text: string; onApply: (t: string) => void }) {
  const [instruction, setInstruction] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<AssistResult | null>(null);
  async function ask(mode: "draft" | "review") {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.post<AssistResult>("/api/ai/harness/assist", { scope, mode, instruction, draft: text }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <aside className="space-y-2 rounded-lg border border-[var(--border-default)] p-3" aria-label="Ask AI">
      <h3 className="section-title m-0">Ask AI</h3>
      <p className="m-0 text-xs text-[var(--text-muted)]">
        Drafts or reviews this overlay against the built-in prompts and the role model. It never saves: apply the
        proposal to the editor, then save it as a new version with a note.
      </p>
      <div>
        <Label htmlFor="assist-ask">What you want</Label>
        <Textarea
          id="assist-ask"
          rows={3}
          maxLength={2000}
          value={instruction}
          placeholder="Make schedule runs report in Korean and always mention disk usage"
          onChange={(e) => setInstruction(e.target.value)}
        />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="primary" disabled={busy || !instruction.trim()} onClick={() => void ask("draft")}>
          {text.trim() ? "Revise" : "Draft"}
        </Button>
        <Button size="sm" disabled={busy || !text.trim()} onClick={() => void ask("review")}>Review</Button>
      </div>
      {busy && <p className="m-0 text-xs text-[var(--text-muted)]">Asking the AI...</p>}
      <FieldError message={error} />
      {result && (
        <div className="space-y-2" data-testid="assist-result">
          {result.notes.length > 0 && (
            <ul className="m-0 list-disc pl-4 text-xs">
              {result.notes.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          )}
          {result.proposed === text ? (
            <p className="m-0 text-xs text-[var(--text-muted)]">No change to the editor content.</p>
          ) : (
            <DiffView title="Proposed change" oldText={text} newText={result.proposed} />
          )}
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={result.proposed === text}
              onClick={() => {
                onApply(result.proposed);
                setResult(null);
              }}
            >
              Apply to editor
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setResult(null)}>Discard</Button>
          </div>
        </div>
      )}
    </aside>
  );
}

function OverlayEditor({ scope, canEdit, onSaved }: { scope: string; canEdit: boolean; onSaved: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const hist = useQuery({
    queryKey: ["ai-harness", "history", scope],
    queryFn: () => api.get<{ versions: OverlayVersion[] }>(`/api/ai/prompts/overlays/${encodeURIComponent(scope)}/history`),
  });
  const versions = hist.data?.versions ?? [];
  const active = versions[0];
  const [draft, setDraft] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [compare, setCompare] = useState<number | null>(null);
  useEffect(() => {
    setDraft(null);
    setCompare(null);
  }, [scope]);
  const text = draft ?? active?.content ?? "";
  const other = versions.find((v) => v.version === compare);

  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    setError("");
    try {
      await fn();
      toast.push(done, "ok");
      setDraft(null);
      setNote("");
      void qc.invalidateQueries({ queryKey: ["ai-harness"] });
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="font-mono">{scope}</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
            {scope === "site_policy" ? "Added to every run's system prompt." : `Added to the ${scope.slice(5)} prompt only.`}{" "}
            {active ? `Active: v${active.version} by ${active.by}, ${when(active.ms)}.` : "No overlay yet."}
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3">
        <div className={canEdit ? "grid gap-3 lg:grid-cols-[minmax(0,1fr)_22rem]" : undefined}>
          <div>
            <Label htmlFor="ov-text">Overlay text</Label>
            <Textarea id="ov-text" rows={8} value={text} readOnly={!canEdit} onChange={(e) => setDraft(e.target.value)} className="font-mono text-xs" />
          </div>
          {canEdit && <AssistPanel scope={scope} text={text} onApply={setDraft} />}
        </div>
        {canEdit && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex-1 min-w-48">
              <Label htmlFor="ov-note">Note</Label>
              <Input id="ov-note" value={note} placeholder="Why this change" onChange={(e) => setNote(e.target.value)} />
            </div>
            <Button
              variant="primary"
              disabled={busy || draft === null || draft === (active?.content ?? "")}
              onClick={() => void run(() => api.put(`/api/ai/prompts/overlays/${encodeURIComponent(scope)}`, { content: text, note }), "Overlay saved.")}
            >
              Save as new version
            </Button>
          </div>
        )}
        <FieldError message={error} />
        {draft !== null && draft !== (active?.content ?? "") && (
          <DiffView title="Unsaved change" oldText={active?.content ?? ""} newText={draft} />
        )}
        <div>
          <h3 className="section-title">History</h3>
          {versions.length === 0 ? (
            <p className="m-0 text-xs text-[var(--ink-3)]">No versions.</p>
          ) : (
            <div className="overflow-x-auto" role="region" aria-label="Overlay history" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>Version</th><th>By</th><th>When</th><th>Note</th><th /></tr></thead>
              <tbody>
                {versions.map((v) => (
                  <tr key={v.version}>
                    <td>v{v.version}{v === active && <Badge tone="ok" className="ml-2">active</Badge>}</td>
                    <td>{v.by}</td>
                    <td className="whitespace-nowrap">{when(v.ms)}</td>
                    <td>{v.note || "-"}</td>
                    <td className="text-right whitespace-nowrap">
                      {v !== active && (
                        <>
                          <Button size="sm" variant="ghost" onClick={() => setCompare(compare === v.version ? null : v.version)}>
                            {compare === v.version ? "Hide diff" : "Diff with active"}
                          </Button>
                          {canEdit && (
                            <Button
                              size="sm"
                              disabled={busy}
                              onClick={() =>
                                void run(
                                  () => api.post(`/api/ai/prompts/overlays/${encodeURIComponent(scope)}/revert`, { version: v.version, note: "" }),
                                  `Reverted to v${v.version}.`,
                                )
                              }
                            >
                              Revert to v{v.version}
                            </Button>
                          )}
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
          {other && active && <DiffView title={`v${other.version} → v${active.version}`} oldText={other.content} newText={active.content} />}
        </div>
      </CardBody>
    </Card>
  );
}

function OverlaysTab({ h }: { h: Harness }) {
  const [scope, setScope] = useState("site_policy");
  const tasks = h.layer0.filter((p) => p.id !== "base").map((p) => p.id);
  const [task, setTask] = useState(tasks[0] ?? "work_ask");
  const composed = useQuery({
    queryKey: ["ai-harness", "compose", task],
    queryFn: () => api.get<Composed>(`/api/ai/harness/compose/${encodeURIComponent(task)}`),
  });
  return (
    <div className="virca-sections">
      <Card>
        <CardBody className="flex flex-wrap items-end gap-3">
          <div>
            <Label htmlFor="ov-scope">Overlay</Label>
            <Select id="ov-scope" value={scope} onChange={(e) => setScope(e.target.value)}>
              {h.overlays.map((o) => (
                <option key={o.scope} value={o.scope}>
                  {o.scope}{o.active ? ` (v${o.active.version})` : ""}
                </option>
              ))}
            </Select>
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Overlays are kept in VIRCA with every version; a run composes built-in base + task prompt + language rule +
            site policy + task overlay.{!h.can_edit && " Changing them needs settings.manage."}
          </p>
        </CardBody>
      </Card>
      <OverlayEditor key={scope} scope={scope} canEdit={h.can_edit} onSaved={() => void composed.refetch()} />
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Composed system prompt</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">What prompts/get (full) returns to the agent for this task right now.</p>
          </div>
          <Select aria-label="Task prompt" value={task} onChange={(e) => setTask(e.target.value)} className="w-auto">
            {tasks.map((t) => <option key={t} value={t}>{t}</option>)}
          </Select>
        </CardHeader>
        <CardBody className="space-y-2">
          {composed.error ? (
            <ErrorNotice>{composed.error.message}</ErrorNotice>
          ) : !composed.data ? (
            <Skeleton className="h-32 w-full" />
          ) : (
            <>
              <p className="m-0 text-xs text-[var(--ink-2)]">
                Hash <span className="font-mono [overflow-wrap:anywhere]" data-testid="composed-hash">{composed.data.prompt_sha256}</span> · built-in v
                {composed.data.builtin_ver} · site policy {composed.data.site_policy_ver ? `v${composed.data.site_policy_ver}` : "none"} · task
                overlay {composed.data.task_ver ? `v${composed.data.task_ver}` : "none"}
              </p>
              <pre className="m-0 max-h-[32rem] overflow-auto whitespace-pre-wrap rounded bg-[var(--bg-surface-2)] p-3 text-xs">{composed.data.system}</pre>
            </>
          )}
        </CardBody>
      </Card>
    </div>
  );
}

function MayDoTab({ h }: { h: Harness }) {
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>What an AI run may do</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              {h.tools} One thing sets the rest: whose role the run acts with. That role's run ceiling (run_max) caps the
              ActionBooks and ActionFlows any run may start, for people and AI alike.
            </p>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          <div className="overflow-x-auto" role="region" aria-label="What each AI run may do" tabIndex={0}>
            <table className="virca-table">
              <thead><tr><th>Run</th><th>Acts with the role of</th><th>Runs it may start</th><th>Decisions</th><th>Prompt</th></tr></thead>
              <tbody>
                {h.run_kinds.map((k) => (
                  <tr key={k.kind}>
                    <td>{k.label}</td>
                    <td>{k.acts_as}</td>
                    <td>{k.cap}</td>
                    <td>{k.decisions}</td>
                    <td className="font-mono text-xs">{k.prompt_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

function ToolsByRoleTab({ h }: { h: Harness }) {
  const names = h.tools_by_role.map((r) => r.role);
  const [role, setRole] = useState(names.find((n) => n.startsWith("ai-")) ?? names[0] ?? "");
  const row = h.tools_by_role.find((r) => r.role === role);
  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Tools by role</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              The MCP tools a token of each role can call, from the same permission check the MCP handler applies. Tools
              that change something are held back by the role's run ceiling (runs), by their own approval (deploy requests,
              schedules, proposals), by the decision ceiling (approvals, reviews, trust), or by the role only.
            </p>
          </div>
          <Select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)} className="w-auto">
            {names.map((n) => <option key={n} value={n}>{n}</option>)}
          </Select>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap gap-2 text-xs">
            {(Object.keys(GUARD) as Guard[]).map((g) => <Badge key={g} tone={GUARD[g].tone}>{GUARD[g].label}</Badge>)}
          </div>
          {row && (
            <p className="m-0 text-xs" data-testid="role-ceilings">
              Runs up to <strong>{row.run_max || "nothing"}</strong> · decides up to <strong>{row.decide_max || "nothing"}</strong>
            </p>
          )}
          {row &&
            Object.entries(row.categories).map(([cat, tools]) => (
              <div key={cat}>
                <h3 className="section-title">{cat}</h3>
                <div className="flex flex-wrap gap-1.5" data-testid={`tools-${cat}`}>
                  {tools.map((t) => (
                    <span key={t.name} title={GUARD[t.guard].label}>
                      <Badge tone={GUARD[t.guard].tone}><span className="font-mono">{t.name}</span></Badge>
                    </span>
                  ))}
                </div>
              </div>
            ))}
        </CardBody>
      </Card>
    </div>
  );
}

function ContextTab({ h }: { h: Harness }) {
  const c = h.context_card;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Turn-0 context card</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">{c.placement} At most {c.max_bytes.toLocaleString()} bytes; built from VIRCA's records, never from the caller.</p>
        </div>
      </CardHeader>
      <CardBody className="space-y-3 text-xs">
        <div>
          <h3 className="section-title">Always</h3>
          <ul className="m-0 pl-5">{c.always.map((a) => <li key={a}>{a}</li>)}</ul>
        </div>
        <div>
          <h3 className="section-title">By focus</h3>
          <div className="overflow-x-auto" role="region" aria-label="Context card by focus" tabIndex={0}>
          <table className="virca-table">
            <thead><tr><th>Focus</th><th>Runs</th><th>Adds</th></tr></thead>
            <tbody>
              {c.focus.map((f) => (
                <tr key={f.focus}><td className="font-mono">{f.focus}</td><td>{f.used_by.join(", ")}</td><td>{f.adds}</td></tr>
              ))}
            </tbody>
          </table></div>
        </div>
        <p className="m-0 text-[var(--ink-2)]">{c.untrusted}</p>
      </CardBody>
    </Card>
  );
}

/**
 * The AI harness: everything VIRCA gives an AI agent (prompts with overlays, tool policies, the context
 * card). It belongs to VIRCA, not to any one agent: VPILOT or another agent receives it over MCP.
 */
export function AiHarnessPage({ me }: SettingsSubPageProps) {
  const [tab, setTab] = useState("prompts");
  const hash = hashParam();
  const q = useQuery({ queryKey: ["ai-harness"], queryFn: () => api.get<Harness>("/api/ai/harness") });
  if (!me.permissions.includes("ai.harness.view")) {
    return <EmptyState title="Access denied" description="Needs ai.harness.view." />;
  }
  return (
    <div className="virca-sections">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>AI harness</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                What VIRCA gives any AI agent that works for it: the system prompts, what each run may do (its role,
                including the role's run ceiling), and the first-turn context. VIRCA owns it; the agent (VPILOT, or another) only receives it over MCP.
              </p>
            </div>
          </CardHeader>
          {q.data && <CardBody><p className="m-0 text-xs text-[var(--ink-2)]">{q.data.transport}</p></CardBody>}
        </Card>
        {hash && <HashLookupCard hash={hash} />}
        {q.error ? (
          <ErrorNotice onRetry={() => void q.refetch()}>{q.error.message}</ErrorNotice>
        ) : !q.data ? (
          <Skeleton className="h-64 w-full" />
        ) : (
          <Tabs
            value={tab}
            onValueChange={setTab}
            items={[
              { value: "prompts", label: "Prompts" },
              { value: "overlays", label: "Overlays" },
              { value: "maydo", label: "What a run may do" },
              { value: "roles", label: "Tools by role" },
              { value: "context", label: "Context card" },
            ]}
          >
            <TabContent value="prompts" className="mt-3"><PromptsTab h={q.data} /></TabContent>
            <TabContent value="overlays" className="mt-3"><OverlaysTab h={q.data} /></TabContent>
            <TabContent value="maydo" className="mt-3"><MayDoTab h={q.data} /></TabContent>
            <TabContent value="roles" className="mt-3"><ToolsByRoleTab h={q.data} /></TabContent>
            <TabContent value="context" className="mt-3"><ContextTab h={q.data} /></TabContent>
          </Tabs>
        )}
      </div>
  );
}
