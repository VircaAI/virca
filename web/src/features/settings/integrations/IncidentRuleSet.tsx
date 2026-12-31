// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Copy, Download, Eye, History, Pencil, Play, Plus, RotateCcw, Trash2, Upload } from "lucide-react";
import { Fragment, useEffect, useRef, useState } from "react";
import { ApiError, api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { DiffView } from "../../../components/common/DiffView";
import { LazyCodeEditor } from "../../../components/editor/LazyCodeEditor";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog, Dialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { useToast } from "../../../components/ui/Toast";
import { ago, when } from "../../../lib/format";
import { navigate } from "../../../router/hashRouter";
import { RunAsField, useRunAsTokens } from "../../schedules/RunAsFields";
import { addStep as addStepTo, fixedNote, formatRule, specToYaml, type Diag, type FormatResult } from "./ruleYaml";

/** Grouping rules make incidents from alerts; response rules decide what happens to an incident. */
export type RuleKind = "grouping" | "responses";

interface RuleStats {
  hits_7d: number;
  incidents_7d: number;
  hits_30d: number;
  incidents_30d: number;
  last_hit_ms: number;
}

export interface RuleItem {
  id: number;
  name: string;
  priority: number;
  enabled: boolean;
  version: number;
  note: string;
  catch_all: boolean;
  yaml: string;
  summary: string;
  /** The stored definition (JSON); the editor writes it as YAML in one style (`specToYaml`). */
  spec?: unknown;
  stats: RuleStats;
  shadowed_by?: string | null;
  unused_30d?: boolean;
  used_by_responses?: string[];
  run_as?: string[];
  /** Responses: who each acting step runs as and where the Run as comes from. */
  runs_as?: { kind: string; run_as: string; from: "step" | "rule" | "defaults" | "" }[];
  /** Responses: where its notify steps send (read with the defaults). */
  notify_to?: string[];
  /** Responses: the incidents of the last 7 days it would be chosen for now. */
  would_choose_7d?: number;
  /** Responses: incidents of the last 7 days it matches that a rule above takes, by that rule. */
  shadowed_by_7d?: Record<string, number>;
  /** This rule's own warnings. */
  warnings?: string[];
  updated_by: string;
  updated_ms: number;
}

export interface RuleList {
  rules: RuleItem[];
  order_version: number;
  warnings: string[];
  defaults_yaml?: string;
  defaults_version?: number;
  /** Grouping, shared list: how many rules each webhook source owns. */
  source_rules?: Record<string, number>;
  /** Responses: incidents opened in the last 7 days. */
  opened_7d?: number;
  /** Responses: the grouping rule names to pick an incident from, by list ("" = shared, else a webhook source). */
  incident_names?: Record<string, string[]>;
  /** Responses: the stored defaults. */
  defaults?: DefaultsSpec;
}

interface RuleVersion {
  version: number;
  name: string;
  yaml: string;
  priority: number;
  enabled: boolean;
  note: string;
  by: string;
  ms: number;
  action: string;
}

/** What the rules pages need of an event source. */
interface SourceSummary {
  name: string;
  builtin?: boolean;
  receive?: { mode: "alerts" | "incidents"; close: string; group_default?: { by: string[]; time?: { gap?: string; max?: string; window?: string } } | null };
}

/** What a saved change answers besides the rule: things worth a second look. */
type Saved = RuleItem & { warnings?: string[] };

interface GroupingPreview {
  days: number;
  alerts: number;
  rules: { name: string; alerts: number; incidents: number; alerts_now: number; incidents_now: number }[];
  moves: { from: string; to: string; alerts: number }[];
  no_rule: { now: number; proposed: number };
  candidate: { name: string; would_match: number; taken_by_rules_above: Record<string, number> } | null;
  /** Alerts of incidents-mode sources, which skip grouping rules and are not replayed. */
  left_out?: { alerts: number; sources: string[] };
}

interface ResponsePreview {
  days: number;
  incidents: number;
  /** Of those, the ones that came back after closing automatically (chosen again then). */
  came_back?: number;
  rules: { name: string; incidents: number; examples: number[]; on_comeback?: number }[];
  moves: { from: string; to: string; incidents: number }[];
  no_rule: number;
  note: string;
  /** The rule being edited: what rules above take from it, and what it takes from rules below. */
  candidate?: { name: string; would_match: number; to_rules_above: Record<string, number>; from_rules_below: Record<string, number>; on_comeback?: number } | null;
}

type Preview = { kind: "grouping"; v: GroupingPreview } | { kind: "responses"; v: ResponsePreview };

interface ImportDiff {
  added: string[];
  changed: string[];
  removed: string[];
  order: string[];
}

const LABEL: Record<RuleKind, { one: string; perm: string; empty: string }> = {
  grouping: { one: "grouping rule", perm: "incident.grouping", empty: "No grouping rules: alerts are only recorded." },
  responses: { one: "response rule", perm: "incident.rules", empty: "No response rules: incidents only notify by the defaults." },
};

const NEW_RULE: Record<RuleKind, string> = {
  grouping: `# Which alerts (glob, | between alternatives).
# Also: source, host, service, group,
# action_group, status, labels.
when:
  name: "HostDisk*"
# One incident per value; [] = one for all.
by: [host]
# time: {gap: 10m, max: 4h}  # or {window: 1h}
# title: "{{name}} on {{host}}"
# attrs: {team: storage}
# open: {at_least: warning, count: 1}
`,
  responses: `# Which incidents: the grouping rule name
# (glob). Also: severity, count, by, attrs,
# hosts, services, action_groups, sources,
# labels, time, recurred.
when:
  incident: other
  severity:
    at_least: critical
do:
- notify: {}
# on:
#   failed:
#   - notify:
#       level: critical
#   refused:
#   - ask:
#       text: "{{incident.title}} needs a person"
# run_as: (empty = defaults: DEFAULTS_RUN_AS)
`,
};

const SYNTAX: Record<RuleKind, string> = {
  grouping: `# Sources in incidents mode (tools that send incidents with state changes) skip these rules: one incident per sender incident.
# A source's group_default comes after these rules and before the catch-all.
when:                          # alert fields; leave out what does not matter
  source: prod_monitoring
  name: "HostDisk*|DiskUsage*"
  action_group: web            # the VIRCA host's action group (empty for hosts VIRCA does not know)
  labels:
    role: db
by:                            # name, host, service, group, action_group, source, labels.<key>
- action_group
time:                          # session: quiet for gap ends it, max caps it (default incident.session.*)
  gap: 10m
  max: 4h
# time:
#   window: 1h                 # or fixed clock windows
title: "web tier: {{name}}"
attrs:                         # fixed attributes response rules can match
  tier: web
open:                          # when the session opens an incident (default incident.open_level / min_count)
  at_least: warning
  count: 1`,
  responses: `when:                          # incident attributes only; first matching rule wins
  incident: "disk-*"           # grouping rule name
  severity:
    at_least: critical
  attrs:
    tier: web
  recurred: true               # chosen again when a closed incident comes back
do:
- book:
    name: clean_logs
    host: "{{by.host}}"        # the grouping key or a fixed host, not alert.* (the sender would pick it)
- flow:
    name: disk_triage
    params:
      mode: quick
- ai:
    guide: "Find what fills the disk; clean rotated logs only."
- ask:
    text: "{{incident.title}}: please look"
    to:
      slack: "#ops"
- notify:
    level: warning
- record: {}                   # writes a step in the incident's response record, nothing else:
  if: "{{steps.1.status}} == done"     # incident.opened still goes out by the notification rules
on:                            # follow-up by outcome (one level; a failed or refused step skips the rest of do)
  resolved:                    # a book/flow returned resolved: true, the AI said recovered, or an ask's run recovered it
  - close:
      note: "cleaned on {{by.host}}"
  unchanged:                   # ended fine without saying it resolved anything
  - ai:
      guide: "Still high after cleanup. Find what grows; delete nothing."
  failed:                      # failed, timed out or canceled
  - notify:
      level: critical
  refused:                     # could not start: above the Run-as level, missing permission, inactive token
  - ask:
      text: "{{incident.title}}: cleanup was refused"
  recurred:                    # came back after it was closed automatically
  - notify:
      level: warning
run_as: ops_ai                 # unattended steps act as this token (or the defaults)`,
};

/** One step of a response rule, as Add step puts it at the end of `do:`. */
export function stepSpec(kind: string, subject: string, runAs: string, host = ""): Record<string, unknown> {
  const v: Record<string, string> = {};
  const s = subject.trim();
  if (kind === "ai") v.guide = s || "What to look at and what it may do.";
  else if (kind === "ask") v.text = s || "{{incident.title}}: please look";
  else if (kind === "book" || kind === "flow") v.name = s || `my_${kind}`;
  if (kind === "book" && host.trim()) v.host = host.trim();
  if (runAs.trim() && ["book", "flow", "ai"].includes(kind)) v.run_as = runAs.trim();
  if (runAs.trim() && kind === "ask") v.as = runAs.trim();
  return { [kind]: v };
}

function message(e: unknown, fallback: string): string {
  if (e instanceof ApiError && e.status === 409) return `${e.message} — reload to see the latest.`;
  return e instanceof Error ? e.message : fallback;
}

function base(kind: RuleKind): string {
  return `/api/incidents/${kind}`;
}

/** The rules of one kind in the order they apply, with every change one rule at a time. */
/**
 * One list of rules. Grouping: `source` absent = the shared rules (built-in sources and grouping
 * across sources), else that webhook source's own rules, which come first for its alerts.
 */
/** The template of a new rule; a response rule names the Run as its steps take from the defaults. */
function newRule(kind: RuleKind, defaultsRunAs?: string): string {
  return NEW_RULE[kind].replace("DEFAULTS_RUN_AS", defaultsRunAs?.trim() ? defaultsRunAs.replace(/^mcp:/, "") : "none");
}

/** A rule's YAML in the editor's one style: from its stored definition when it has one. */
function ruleYaml(kind: RuleKind, r: RuleItem): string {
  return r.spec !== undefined ? specToYaml(r.spec, kind) : r.yaml;
}

/**
 * Format (Shift+Alt+F) for a rule YAML editor. Shows what it fixed and its warnings (unknown keys),
 * or, when a line still cannot be read, the errors with nothing changed. The messages stay while the
 * text is the one they are about.
 */
function useFormat(yaml: string, setYaml: (v: string) => void, kind: "responses" | "grouping" | "defaults") {
  const [res, setRes] = useState<{ text: string; f: FormatResult } | null>(null);
  const show = (f: FormatResult, before: string) => {
    const text = f.ok ? f.text : before;
    if (f.ok && f.text !== before) setYaml(f.text);
    setRes({ text, f });
  };
  const run = () => show(formatRule(yaml, kind), yaml);
  const onKeyDown = (e: { shiftKey: boolean; altKey: boolean; code: string; preventDefault: () => void }) => {
    if (e.shiftKey && e.altKey && e.code === "KeyF") {
      e.preventDefault();
      run();
    }
  };
  const f = res && res.text === yaml ? res.f : null;
  const errors: Diag[] = f && !f.ok ? f.errors : [];
  const warnings: Diag[] = f && f.ok ? f.warnings : [];
  const note = f && f.ok ? fixedNote(f.fixed) : "";
  const diagnostics = [
    ...errors.map((d) => ({ line: Math.max(1, d.line), col: 1, severity: "error" as const, message: d.message })),
    ...warnings.map((d) => ({ line: Math.max(1, d.line), col: 1, severity: "warning" as const, message: d.message })),
  ];
  return { run, show, onKeyDown, errors, warnings, note, diagnostics };
}

/** What Format did: the fixes, the warnings, or the lines it could not read (nothing changed). */
function FormatMessages({ fmt }: { fmt: ReturnType<typeof useFormat> }) {
  return (
    <>
      {fmt.errors.length > 0 && (
        <div className="m-0 space-y-0.5 text-xs text-[var(--danger)]" role="alert" data-testid="format-error">
          {fmt.errors.slice(0, 5).map((d, i) => <p key={i} className="m-0">Line {d.line}: {d.message} (nothing was changed)</p>)}
        </div>
      )}
      {fmt.note && <p className="m-0 text-xs text-[var(--text-muted)]" role="status" data-testid="format-fixed">{fmt.note}</p>}
      {fmt.warnings.length > 0 && (
        <ul className="m-0 list-none space-y-0.5 p-0 text-xs text-[var(--warn-ink)]" aria-label="Format warnings" data-testid="format-warnings">
          {fmt.warnings.map((d, i) => <li key={i}>Line {d.line}: {d.message}</li>)}
        </ul>
      )}
    </>
  );
}

/** Sets `when.incident` in a rule's YAML: replaces it, or adds it under `when:` (or a new `when:`). */
export function setWhenIncident(yaml: string, name: string): string {
  if (/^\s+incident:.*$/m.test(yaml)) return yaml.replace(/^(\s+)incident:.*$/m, `$1incident: ${name}`);
  if (/^when:\s*$/m.test(yaml)) return yaml.replace(/^when:\s*$/m, `when:\n  incident: ${name}`);
  return `when:\n  incident: ${name}\n${yaml}`;
}

/** What moving a rule from `from` to `to` (1-based, in a list of `movable` rules) does to the others. */
export function shiftText(from: number, to: number, movable: number): { to: number; text: string } {
  const at = Math.min(Math.max(1, to), movable);
  const n = Math.abs(at - from);
  if (n === 0) return { to: at, text: "stays where it is" };
  return { to: at, text: `moves ${n} rule${n === 1 ? "" : "s"} ${at < from ? "down" : "up"}` };
}

/** The editable place of one rule: a number; click, type a priority, Enter moves (push-in), Escape cancels. */
function PositionField({ name, position, movable, disabled, onMove }: {
  name: string;
  position: number;
  /** How many rules can take a place (all but the catch-all). */
  movable: number;
  disabled: boolean;
  onMove: (to: number) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const badge = "mt-0.5 inline-flex h-6 min-w-6 items-center justify-center rounded-full bg-[var(--bg-subtle)] px-1.5 text-xs font-bold";
  if (draft === null) {
    return disabled ? (
      <span className={badge} aria-label={`Position ${position}`}>{position}</span>
    ) : (
      <button type="button" className={`${badge} cursor-pointer border-0 hover:bg-[var(--bg-hover)]`} aria-label={`Position ${position}: change the priority of ${name}`} title="Change the priority (the others move along)" onClick={() => setDraft(String(position))}>
        {position}
      </button>
    );
  }
  const n = Number.parseInt(draft, 10);
  const hint = Number.isFinite(n) && n >= 1 ? shiftText(position, n, movable) : null;
  return (
    <span className="inline-flex flex-col gap-0.5">
      <input
        type="number"
        min={1}
        max={movable}
        autoFocus
        value={draft}
        aria-label={`Priority of ${name}`}
        className="h-6 w-14 rounded border border-[var(--border-default)] bg-[var(--bg-surface)] px-1 text-xs"
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => setDraft(null)}
        onKeyDown={(e) => {
          if (e.key === "Escape") setDraft(null);
          if (e.key === "Enter" && hint) {
            setDraft(null);
            if (hint.to !== position) onMove(hint.to);
          }
        }}
      />
      <span className="whitespace-nowrap text-[10px] text-[var(--text-muted)]" data-testid="position-hint">
        {hint ? `to ${hint.to}: ${hint.text}` : "1 or more"}
      </span>
    </span>
  );
}

/** Splits the list's warnings: each rule's own (by its "name: " prefix), and the rest. */
export function warningsByRule(rules: RuleItem[], all: string[]): { mine: Map<number, string[]>; rest: string[] } {
  const mine = new Map<number, string[]>();
  const rest: string[] = [];
  for (const w of all) {
    const r = rules.find((x) => w.startsWith(`${x.name}: `));
    if (!r) {
      rest.push(w);
      continue;
    }
    if (r.warnings) continue; // the rule carries its own list
    mine.set(r.id, [...(mine.get(r.id) ?? []), w.slice(r.name.length + 2)]);
  }
  for (const r of rules) if (r.warnings && r.warnings.length > 0) mine.set(r.id, r.warnings);
  return { mine, rest };
}

export function RuleSet({ kind, me, source }: { kind: RuleKind; me: MeResponse; source?: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes(LABEL[kind].perm);
  const owner = kind === "grouping" ? (source ?? "") : "";
  const qs = owner ? `?source=${encodeURIComponent(owner)}` : "";
  const listQ = useQuery({ queryKey: ["incidents", kind, owner], queryFn: () => api.get<RuleList>(`${base(kind)}${qs}`) });
  const sourcesQ = useQuery({
    queryKey: ["settings", "event-sources"],
    queryFn: () => api.get<{ sources: SourceSummary[] }>("/api/event-sources"),
    enabled: kind === "grouping" && !owner,
  });
  const sourceList = (sourcesQ.data?.sources ?? []).filter((s) => !s.builtin);
  const incidentsSources = sourceList.filter((s) => s.receive?.mode === "incidents").map((s) => s.name);
  const [order, setOrder] = useState<number[] | null>(null);
  const [orderBusy, setOrderBusy] = useState(false);
  const [orderPreview, setOrderPreview] = useState<Preview | null>(null);
  const [editing, setEditing] = useState<{ rule?: RuleItem; name: string; yaml: string; before?: number } | null>(null);
  const [historyOf, setHistoryOf] = useState<RuleItem | null>(null);
  const [deleting, setDeleting] = useState<RuleItem | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [porting, setPorting] = useState<"export" | "import" | null>(null);
  const [moved, setMoved] = useState<number | null>(null);
  const dragFrom = useRef<number | null>(null);
  useEffect(() => {
    if (moved === null) return;
    const t = setTimeout(() => setMoved(null), 2500);
    return () => clearTimeout(t);
  }, [moved]);

  const refresh = () => {
    setOrder(null);
    setOrderPreview(null);
    void qc.invalidateQueries({ queryKey: ["incidents"] });
    void qc.invalidateQueries({ queryKey: ["settings", "event-sources"] });
  };
  const showWarnings = (w?: string[]) => (w ?? []).forEach((x) => toast.push(x, "info"));

  if (listQ.isLoading) {
    return <Card><CardBody className="space-y-3"><Skeleton className="h-8 w-44" /><Skeleton className="h-40 w-full" /></CardBody></Card>;
  }
  if (listQ.isError || !listQ.data) {
    return <Card><CardBody><FieldError message={message(listQ.error, `Failed to load the ${LABEL[kind].one}s.`)} /></CardBody></Card>;
  }
  const data = listQ.data;
  const byId = new Map(data.rules.map((r) => [r.id, r]));
  const rules = order ? order.map((id) => byId.get(id)).filter((r): r is RuleItem => Boolean(r)) : data.rules;
  const movable = (i: number) => canEdit && !rules[i]?.catch_all;

  function move(from: number, to: number) {
    const last = rules.length - 1;
    const catchLast = rules[last]?.catch_all;
    const max = catchLast ? last - 1 : last;
    if (!movable(from) || to < 0 || to > max || from === to) return;
    const ids = rules.map((r) => r.id);
    const [x] = ids.splice(from, 1);
    ids.splice(to, 0, x);
    setOrder(ids);
    setOrderPreview(null);
  }

  async function saveOrder() {
    if (!order) return;
    setOrderBusy(true);
    try {
      await api.put(`${base(kind)}/order`, { ids: order, version: data.order_version, ...(owner ? { source: owner } : {}) });
      toast.push("Order saved.", "ok");
      refresh();
    } catch (e) {
      toast.push(message(e, "Failed to save the order"), "error");
      if (e instanceof ApiError && e.status === 409) refresh();
    } finally {
      setOrderBusy(false);
    }
  }

  /** One rule to a priority (push-in) on the server; the others move along. */
  async function moveTo(r: RuleItem, to: number) {
    try {
      const v = await api.post<{ priority: number; shifted: { name: string }[] }>(`${base(kind)}/${r.id}/move`, { priority: to, order_version: data.order_version });
      const n = v.shifted.length;
      toast.push(`Moved ${r.name} to ${v.priority}${n ? ` (${n} rule${n === 1 ? "" : "s"} moved along)` : ""}.`, "ok");
      setMoved(r.id);
      refresh();
    } catch (e) {
      toast.push(message(e, "Failed to move the rule"), "error");
      if (e instanceof ApiError && e.status === 409) refresh();
    }
  }

  async function previewOrder() {
    setOrderBusy(true);
    try {
      const body = { rules: rules.map((r) => ({ name: r.name, spec: r.yaml, enabled: r.enabled })), ...(owner ? { source: owner } : {}) };
      const v = await api.post<GroupingPreview & ResponsePreview>(`${base(kind)}/preview`, body);
      setOrderPreview(kind === "grouping" ? { kind, v } : { kind, v });
    } catch (e) {
      toast.push(message(e, "Preview failed"), "error");
    } finally {
      setOrderBusy(false);
    }
  }

  async function toggle(r: RuleItem) {
    try {
      const v = await api.post<Saved>(`${base(kind)}/${r.id}/${r.enabled ? "disable" : "enable"}`, { version: r.version });
      toast.push(`${r.name} ${v.enabled ? "enabled" : "disabled"}.`, "ok");
      refresh();
    } catch (e) {
      toast.push(message(e, "Failed to change the rule"), "error");
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      const v = await api.del<{ deleted: string; warnings?: string[] }>(`${base(kind)}/${deleting.id}?version=${deleting.version}`);
      toast.push(`Deleted ${v.deleted}.`, "ok");
      showWarnings(v.warnings);
      setDeleting(null);
      refresh();
    } catch (e) {
      toast.push(message(e, "Failed to delete the rule"), "error");
    } finally {
      setDeleteBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <Card>
        <CardHeader className="items-start">
          <div className="min-w-0 flex-1">
            <CardTitle>{kind === "grouping" ? (owner ? `Grouping rules of ${owner}` : "Shared grouping rules") : "Response rules"}</CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              {kind === "grouping"
                ? owner
                  ? `For ${owner}'s alerts these come first (top to bottom, first match wins; the rule name is the incident's name), then the source's default grouping, then the shared rules.`
                  : "For VIRCA's built-in sources and grouping across sources; a webhook source's own rules and default grouping come before these. Top to bottom, the first rule whose when matches takes the alert; its name is the incident's name. The catch-all rule (matches every alert) stays last."
                : "When an incident opens, the first rule whose when matches runs; a rise in severity, or the incident coming back after an automatic close, chooses again among the rules that have not run (each rule once per incident). Rules apply in priority order; setting a priority pushes the others along. The catch-all rule (matches every incident) stays last."}
            </p>
            {kind === "grouping" && !owner && Object.keys(data.source_rules ?? {}).length > 0 && (
              <p className="m-0 mt-1 text-xs text-[var(--text-muted)]" data-testid="source-rule-links">
                Webhook sources have their own grouping rules:{" "}
                {Object.entries(data.source_rules ?? {}).map(([name, n], i) => (
                  <span key={name}>
                    {i > 0 && ", "}
                    <a className="text-[var(--accent)] hover:underline" href="#settings/event">{name}</a> ({n})
                  </span>
                ))}
                .
              </p>
            )}
            {kind === "grouping" && incidentsSources.length > 0 && (
              <p className="m-0 mt-1 text-xs text-[var(--text-muted)]" data-testid="incidents-mode-sources">
                Sources in incidents mode skip grouping (one incident per incident of the tool): {incidentsSources.join(", ")}.
              </p>
            )}
          </div>
          <div className="flex shrink-0 flex-nowrap items-center gap-1.5" data-testid="rule-actions">
            {canEdit && (
              <Button size="sm" onClick={() => setEditing({ name: "", yaml: newRule(kind, data.defaults?.run_as) })}>
                <Plus className="h-3.5 w-3.5" /> Add rule
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => setPorting("export")}>
              <Download className="h-3.5 w-3.5" /> Export
            </Button>
            {canEdit && (
              <Button size="sm" variant="secondary" onClick={() => setPorting("import")}>
                <Upload className="h-3.5 w-3.5" /> Import
              </Button>
            )}
          </div>
        </CardHeader>
        <CardBody className="space-y-2">
          {(() => {
            const { mine, rest } = warningsByRule(data.rules, data.warnings);
            const onRules = [...mine.entries()].filter(([id]) => byId.get(id)?.enabled).reduce((n, [, w]) => n + w.length, 0);
            return (
              <>
                {onRules > 0 && (
                  <p className="m-0 text-xs text-[var(--warn-ink)]" data-testid="warning-count">
                    {onRules} warning{onRules === 1 ? "" : "s"}, shown on {onRules === 1 ? "its rule" : "their rules"} below.
                  </p>
                )}
                {rest.length > 0 && (
                  <ul className="m-0 list-none space-y-0.5 p-0 text-xs text-[var(--warn-ink)]" aria-label="Warnings">
                    {rest.map((w) => <li key={w}>{w}</li>)}
                  </ul>
                )}
              </>
            );
          })()}
          {kind === "responses" && (
            <p className="m-0 text-[11px] text-[var(--text-muted)]" data-testid="count-legend">
              On each rule: &ldquo;ran on&rdquo; counts the incidents it actually ran for in the last 7 days; &ldquo;would be
              chosen for&rdquo; is what the current order would choose now among the {data.opened_7d ?? 0} incidents opened in
              those days (Preview counts the same way).
            </p>
          )}
          {rules.length === 0 && (
            <p className="m-0 text-xs text-[var(--text-muted)]">
              {owner ? `No rules of its own: ${owner}'s alerts go to its default grouping, then the shared rules.` : LABEL[kind].empty}
            </p>
          )}
          <ol className="m-0 list-none space-y-1.5 p-0" aria-label={kind === "grouping" ? "Grouping rules" : "Response rules"}>
            {rules.map((r, i) => (
              <Fragment key={r.id}>
              <li
                key={r.id}
                data-testid={`rule-${r.name}`}
                data-off={r.enabled ? undefined : "true"}
                data-moved={moved === r.id ? "true" : undefined}
                className={`rounded-lg border bg-[var(--bg-surface)] p-2 transition-colors ${moved === r.id ? "border-[var(--accent)] ring-2 ring-[var(--accent)]/30" : "border-[var(--line-default)]"} ${r.enabled ? "" : "opacity-60"}`}
                draggable={movable(i)}
                onDragStart={() => { dragFrom.current = i; }}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => { if (dragFrom.current !== null) move(dragFrom.current, i); dragFrom.current = null; }}
              >
                <div className="flex flex-wrap items-start gap-2">
                  <PositionField name={r.name} position={i + 1} movable={rules.filter((x) => !x.catch_all).length} disabled={!movable(i) || order !== null} onMove={(to) => void moveTo(r, to)} />
                  {movable(i) && <span className="mt-1 cursor-grab select-none text-[var(--text-muted)]" title="Drag to reorder" aria-hidden>⋮⋮</span>}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-sm font-semibold">{r.name}</span>
                      <Badge tone="neutral">v{r.version}</Badge>
                      {r.catch_all && <Badge tone="info">catch-all</Badge>}
                      {!r.enabled && <Badge tone="neutral">off</Badge>}
                      {r.shadowed_by && <Badge tone="warn">never matches: {r.shadowed_by} above takes its alerts</Badge>}
                      {r.unused_30d && <Badge tone="warn">no alert in 30 days</Badge>}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-[var(--text-secondary)] [overflow-wrap:anywhere]">{r.summary}</div>
                    <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                      {kind === "grouping"
                        ? `7 days: ${r.stats.hits_7d} alerts, ${r.stats.incidents_7d} incidents`
                        : `7 days: ran on ${r.stats.hits_7d} · would be chosen for ${r.would_choose_7d ?? 0} of ${data.opened_7d ?? 0} opened`}
                      {r.stats.last_hit_ms > 0 && ` · last ${ago(r.stats.last_hit_ms)}`}
                      {(r.used_by_responses ?? []).length > 0 && ` · used by responses: ${r.used_by_responses?.join(", ")}`}
                      {kind === "grouping" && (r.run_as ?? []).length > 0 && ` · runs as ${Array.from(new Set(r.run_as)).join(", ")}`}
                      {r.note && ` · ${r.note}`}
                    </div>
                    {kind === "responses" && (
                      <div className="mt-0.5 text-[11px] text-[var(--text-secondary)]" data-testid={`rule-detail-${r.name}`}>
                        {(r.runs_as ?? []).filter((x) => x.run_as).map((x) => `${x.kind} runs as ${x.run_as} (${x.from})`).join(" · ")}
                        {(r.runs_as ?? []).some((x) => x.run_as) && (r.notify_to ?? []).length > 0 && " · "}
                        {(r.notify_to ?? []).map((x) => `notify → ${x}`).join(" · ")}
                      </div>
                    )}
                    {Object.entries(r.shadowed_by_7d ?? {}).filter(([, n]) => n > 0).map(([by, n]) => (
                      <div key={by} className="mt-0.5 text-[11px] text-[var(--warn-ink)]">
                        shadowed by {by} in the last 7 days: {n}
                      </div>
                    ))}
                    {(() => {
                      const own = warningsByRule(data.rules, data.warnings).mine.get(r.id) ?? [];
                      if (own.length === 0) return null;
                      return (
                        <ul className={`m-0 mt-1 list-none space-y-0.5 p-0 text-[11px] ${r.enabled ? "text-[var(--warn-ink)]" : "text-[var(--text-muted)]"}`} aria-label={`Warnings of ${r.name}`}>
                          {own.map((w) => <li key={w}>{w}{r.enabled ? "" : " (rule is off)"}</li>)}
                        </ul>
                      );
                    })()}
                  </div>
                  <div className="flex flex-wrap items-center gap-1">
                    {canEdit && !r.catch_all && (
                      <>
                        <Button size="sm" variant="ghost" aria-label={`Move ${r.name} up`} disabled={i === 0} onClick={() => move(i, i - 1)}><ArrowUp className="h-3.5 w-3.5" /></Button>
                        <Button size="sm" variant="ghost" aria-label={`Move ${r.name} down`} onClick={() => move(i, i + 1)}><ArrowDown className="h-3.5 w-3.5" /></Button>
                      </>
                    )}
                    {canEdit && <Switch checked={r.enabled} label={`${r.name} enabled`} onChange={() => void toggle(r)} />}
                    <Button size="sm" variant="ghost" aria-label={`Edit ${r.name}`} onClick={() => setEditing({ rule: r, name: r.name, yaml: ruleYaml(kind, r) })}>
                      {canEdit ? <Pencil className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                    {canEdit && !r.catch_all && (
                      <Button size="sm" variant="ghost" aria-label={`Duplicate ${r.name}`} onClick={() => setEditing({ name: `${r.name}-copy`, yaml: ruleYaml(kind, r), before: r.id })}><Copy className="h-3.5 w-3.5" /></Button>
                    )}
                    <Button size="sm" variant="ghost" aria-label={`History of ${r.name}`} onClick={() => setHistoryOf(r)}><History className="h-3.5 w-3.5" /></Button>
                    {canEdit && !r.catch_all && (
                      <Button size="sm" variant="ghost" aria-label={`Delete ${r.name}`} onClick={() => setDeleting(r)}><Trash2 className="h-3.5 w-3.5" /></Button>
                    )}
                  </div>
                </div>
              </li>
              </Fragment>
            ))}
          </ol>
          {order && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[var(--line-subtle)] bg-[var(--bg-subtle)] p-2" role="status">
              <span className="text-xs text-[var(--text-secondary)]">The order changed (not saved).</span>
              <Button size="sm" variant="secondary" disabled={orderBusy} onClick={() => void previewOrder()}><Play className="h-3.5 w-3.5" /> Preview</Button>
              <Button size="sm" disabled={orderBusy} onClick={() => void saveOrder()}>Save order</Button>
              <Button size="sm" variant="ghost" onClick={() => { setOrder(null); setOrderPreview(null); }}>Cancel</Button>
            </div>
          )}
          {orderPreview && <PreviewView p={orderPreview} />}
          <details className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 p-2.5">
            <summary className="cursor-pointer text-xs font-medium text-[var(--text-secondary)]">Rule syntax</summary>
            <pre className="mb-0 mt-2 whitespace-pre-wrap font-mono text-[11px] text-[var(--text-muted)]">{SYNTAX[kind]}</pre>
            <p className="m-0 mt-2 text-[11px] text-[var(--text-muted)]">
              Full reference:{" "}
              <a href="#help/incident" className="text-[var(--accent)]">Help → Incident rules</a>
            </p>
          </details>
        </CardBody>
      </Card>

      {editing && (
        <RuleEditor
          kind={kind}
          source={owner}
          incidentNames={data.incident_names}
          me={me}
          canEdit={canEdit}
          start={editing}
          position={editing.rule ? rules.findIndex((x) => x.id === editing.rule?.id) + 1 : undefined}
          movable={rules.filter((x) => !x.catch_all).length}
          orderVersion={data.order_version}
          onClose={() => setEditing(null)}
          onSaved={(v) => {
            toast.push(`Saved ${v.name} v${v.version}.`, "ok");
            showWarnings(v.warnings);
            setEditing(null);
            refresh();
          }}
        />
      )}
      {historyOf && (
        <HistoryDialog kind={kind} rule={historyOf} canEdit={canEdit} onClose={() => setHistoryOf(null)} onReverted={(v) => {
          toast.push(`Reverted ${v.name} (now v${v.version}).`, "ok");
          showWarnings(v.warnings);
          setHistoryOf(null);
          refresh();
        }} />
      )}
      {porting && <PortDialog kind={kind} source={owner} mode={porting} onClose={() => setPorting(null)} onApplied={() => { setPorting(null); refresh(); }} />}
      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(v) => { if (!v && !deleteBusy) setDeleting(null); }}
        title={deleting ? `Delete ${deleting.name}?` : "Delete rule?"}
        description={
          deleting && (deleting.used_by_responses ?? []).length > 0
            ? `Response rules use this name: ${deleting.used_by_responses?.join(", ")}. They will match nothing.`
            : "The rule's history is kept."
        }
        confirmLabel="Delete"
        busy={deleteBusy}
        onConfirm={confirmDelete}
      />
    </div>
  );
}

/** Per rule alerts (or incidents) with the proposal, and what moves from one rule to another. */
function PreviewView({ p }: { p: Preview }) {
  const moves = p.kind === "grouping"
    ? p.v.moves.map((m) => ({ ...m, n: m.alerts }))
    : p.v.moves.map((m) => ({ ...m, n: m.incidents }));
  return (
    <div data-testid="rule-preview" className="space-y-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/50 p-3">
      <div className="text-xs font-semibold text-[var(--text-primary)]">
        {p.kind === "grouping"
          ? `Last ${p.v.days} days: ${p.v.alerts} alerts replayed`
          : `Last ${p.v.days} days: which rule would be chosen for each of the ${p.v.incidents} incidents opened (as they were when they opened)${p.v.came_back ? `, and again for the ${p.v.came_back} that came back` : ""}`}
      </div>
      <div className="overflow-x-auto" role="region" aria-label="Preview by rule" tabIndex={0}>
        <table className="virca-table">
          <thead>
            <tr>
              <th>Rule</th>
              {p.kind === "grouping" ? <><th>Alerts</th><th>Incidents</th><th>Now</th></> : <><th>Would be chosen for</th>{(p.v.came_back ?? 0) > 0 && <th>On comeback</th>}<th>Examples</th></>}
            </tr>
          </thead>
          <tbody>
            {p.kind === "grouping"
              ? p.v.rules.map((r) => (
                  <tr key={r.name}>
                    <td className="font-mono">{r.name}</td>
                    <td>{r.alerts}</td>
                    <td>{r.incidents}</td>
                    <td className="text-[var(--text-muted)]">{r.alerts_now} alerts, {r.incidents_now} incidents</td>
                  </tr>
                ))
              : p.v.rules.map((r) => (
                  <tr key={r.name}>
                    <td className="font-mono">{r.name}</td>
                    <td>{r.incidents}</td>
                    {(p.v.came_back ?? 0) > 0 && <td>{r.on_comeback ?? 0}</td>}
                    <td className="space-x-1.5">
                      {r.examples.length === 0 ? "—" : r.examples.map((id) => (
                        <button key={id} type="button" className="cursor-pointer border-0 bg-transparent p-0 font-mono text-xs text-[var(--accent)] hover:underline" onClick={() => navigate(`incidents/${id}`)}>#{id}</button>
                      ))}
                    </td>
                  </tr>
                ))}
          </tbody>
        </table>
      </div>
      {moves.length > 0 ? (
        <ul className="m-0 list-none space-y-0.5 p-0 text-xs" aria-label="Moves">
          {moves.map((m) => <li key={`${m.from}>${m.to}`}><span className="font-mono">{m.from}</span> → <span className="font-mono">{m.to}</span>: {m.n}</li>)}
        </ul>
      ) : (
        <p className="m-0 text-xs text-[var(--text-muted)]">Nothing moves to another rule.</p>
      )}
      {p.kind === "grouping" && p.v.candidate && (
        <p className="m-0 text-xs text-[var(--text-secondary)]">
          {p.v.candidate.name} would match {p.v.candidate.would_match} alerts on its own
          {Object.keys(p.v.candidate.taken_by_rules_above).length > 0 &&
            `; rules above take ${Object.entries(p.v.candidate.taken_by_rules_above).map(([n, c]) => `${c} (${n})`).join(", ")}`}
          .
        </p>
      )}
      {p.kind === "grouping" && (p.v.left_out?.alerts ?? 0) > 0 && (
        <p className="m-0 text-[11px] text-[var(--text-muted)]" data-testid="preview-left-out">
          {p.v.left_out?.alerts} alerts from incidents-mode sources ({p.v.left_out?.sources.join(", ")}) are left out: they skip the grouping rules.
        </p>
      )}
      {p.kind === "responses" && p.v.candidate && (
        <div className="space-y-0.5 text-xs text-[var(--text-secondary)]" data-testid="preview-order">
          <p className="m-0">
            {p.v.candidate.name} matches {p.v.candidate.would_match} of the {p.v.incidents} incidents opened in 7 days.
          </p>
          {(p.v.came_back ?? 0) > 0 && (
            <p className="m-0" data-testid="preview-comeback">
              Chosen again on a comeback: {p.v.candidate.on_comeback ?? 0} of the {p.v.came_back} that came back.
            </p>
          )}
          {Object.keys(p.v.candidate.to_rules_above).length > 0 && (
            <p className="m-0 text-[var(--warn-ink)]">
              {Object.values(p.v.candidate.to_rules_above).reduce((a, b) => a + b, 0)} would go to a rule above instead:{" "}
              {Object.entries(p.v.candidate.to_rules_above).map(([n, c]) => `${n} (${c})`).join(", ")}.
            </p>
          )}
          {Object.keys(p.v.candidate.from_rules_below).length > 0 && (
            <p className="m-0">
              {Object.values(p.v.candidate.from_rules_below).reduce((a, b) => a + b, 0)} taken from rules below:{" "}
              {Object.entries(p.v.candidate.from_rules_below).map(([n, c]) => `${n} (${c})`).join(", ")}.
            </p>
          )}
        </div>
      )}
      {p.kind === "responses" && <p className="m-0 text-[11px] text-[var(--text-muted)]">{p.v.note}</p>}
    </div>
  );
}

/** Builds one step of a response rule; book, flow and ai act as a Run-as token, an ask as its requester. */
function StepBuilder({ me, onAdd }: { me: MeResponse; onAdd: (step: Record<string, unknown>) => void }) {
  const { tokens, canManageTokens } = useRunAsTokens(me);
  const [kind, setKind] = useState("notify");
  const [subject, setSubject] = useState("");
  const [host, setHost] = useState("{{by.host}}");
  const [runAs, setRunAs] = useState("");
  const needsSubject = ["book", "flow", "ai", "ask"].includes(kind);
  const actsAs = ["book", "flow", "ai"].includes(kind);
  return (
    <div className="space-y-2 rounded-lg border border-[var(--line-subtle)] p-2" data-testid="step-builder">
      <div className="grid gap-2 md:grid-cols-3">
        <div>
          <Label htmlFor="step-kind">Step</Label>
          <Select id="step-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="notify">notify</option>
            <option value="record">record</option>
            <option value="book">book (one host)</option>
            <option value="flow">flow</option>
            <option value="ai">ai agent</option>
            <option value="ask">ask a person or VPILOT</option>
          </Select>
        </div>
        {needsSubject && (
          <div>
            <Label htmlFor="step-subject">{kind === "ai" ? "Guide" : kind === "ask" ? "Text" : "Name"}</Label>
            <Input id="step-subject" value={subject} onChange={(e) => setSubject(e.target.value)} />
          </div>
        )}
        {kind === "book" && (
          <div>
            <Label htmlFor="step-host">Host</Label>
            <Input id="step-host" value={host} onChange={(e) => setHost(e.target.value)} placeholder="{{by.host}}" />
          </div>
        )}
      </div>
      {kind === "book" && (
        <p className="m-0 text-[11px] text-[var(--text-muted)]">
          The host the book runs on: {"{{by.host}}"} (the incident&apos;s grouping key) or a fixed name, never a value from the
          event (the sender would pick the target). Empty: the incident&apos;s first host.
        </p>
      )}
      {actsAs && (
        <RunAsField id="step-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens}
          what="response step" noneLabel="Rule/defaults Run as" />
      )}
      <div className="flex justify-end">
        <Button size="sm" variant="secondary" onClick={() => onAdd(stepSpec(kind, subject, actsAs ? runAs : "", kind === "book" ? host : ""))}>
          Add step
        </Button>
      </div>
    </div>
  );
}

function RuleEditor({ kind, source, incidentNames, me, canEdit, start, position, movable, orderVersion, onClose, onSaved }: {
  kind: RuleKind;
  /** Responses: grouping rule names to pick when.incident from, by list ("" = shared). */
  incidentNames?: Record<string, string[]>;
  /** Grouping: the webhook source whose list a new rule goes in ("" = shared). */
  source: string;
  me: MeResponse;
  canEdit: boolean;
  start: { rule?: RuleItem; name: string; yaml: string; before?: number };
  /** The rule's place now (1-based); absent for a new rule. */
  position?: number;
  /** Rules that can take a place (all but the catch-all). */
  movable: number;
  orderVersion: number;
  onClose: () => void;
  onSaved: (v: Saved) => void;
}) {
  const [name, setName] = useState(start.name);
  // New: just above the catch-all (or last); existing: where it is. The catch-all has no priority to set.
  const startPriority = position ?? (start.before === undefined ? movable + 1 : undefined);
  const [priority, setPriority] = useState(startPriority === undefined ? "" : String(startPriority));
  const wantPriority = (() => {
    const n = Number.parseInt(priority, 10);
    return Number.isFinite(n) && n >= 1 && String(n) !== String(startPriority) ? n : undefined;
  })();
  const [yaml, setYaml] = useState(start.yaml);
  const fmt = useFormat(yaml, setYaml, kind);
  /** A step goes to the end of do: through the same writer as Format (nothing changes if the text cannot be read). */
  const addStep = (step: Record<string, unknown>) => fmt.show(addStepTo(yaml, step), yaml);
  const [note, setNote] = useState("");
  const [alsoResponses, setAlsoResponses] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const rule = start.rule;
  const renamed = rule && name.trim() !== rule.name;
  const users = rule?.used_by_responses ?? [];

  useEffect(() => setPreview(null), [yaml, name]);

  async function runPreview() {
    setBusy(true);
    setError(null);
    try {
      const v = await api.post<GroupingPreview & ResponsePreview>(`${base(kind)}/preview`, {
        candidate: { name: (rule?.name ?? name).trim(), spec: yaml, enabled: true },
        ...(wantPriority !== undefined ? { priority: wantPriority } : {}),
        ...(source ? { source } : {}),
      });
      setPreview(kind === "grouping" ? { kind, v } : { kind, v });
    } catch (e) {
      setError(message(e, "Preview failed"));
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const body = {
        name: name.trim(), spec: yaml, note: note.trim(), version: rule?.version ?? 0, before: start.before,
        update_responses: Boolean(renamed && alsoResponses), ...(source ? { source } : {}),
        ...(wantPriority !== undefined ? { priority: wantPriority, order_version: orderVersion } : {}),
      };
      const v = rule ? await api.put<Saved>(`${base(kind)}/${rule.id}`, body) : await api.post<Saved>(base(kind), body);
      onSaved(v);
    } catch (e) {
      setError(message(e, "Save failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(v) => { if (!v) onClose(); }}
      title={rule ? `${rule.name} (v${rule.version})` : `New ${LABEL[kind].one}`}
      maxWidth="max-w-3xl"
      footer={
        <>
          {canEdit && <Button variant="ghost" disabled={busy} title="Format (Shift+Alt+F)" onClick={fmt.run}>Format</Button>}
          <Button variant="secondary" disabled={busy} onClick={() => void runPreview()}><Play className="h-3.5 w-3.5" /> Preview</Button>
          {canEdit && <Button variant="primary" disabled={busy || !name.trim()} onClick={() => void save()}>{busy ? "Saving..." : "Save"}</Button>}
        </>
      }
    >
      <div className="space-y-3">
        <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_9rem]">
          <div>
            <Label htmlFor="rule-name">Name{kind === "grouping" && " (the incident's name)"}</Label>
            <Input id="rule-name" value={name} disabled={!canEdit || rule?.catch_all} onChange={(e) => setName(e.target.value)} placeholder={kind === "grouping" ? "disk-full" : "disk-clean"} />
          </div>
          {startPriority !== undefined && !rule?.catch_all && (
            <div>
              <Label htmlFor="rule-priority">Priority</Label>
              <Input id="rule-priority" type="number" min={1} value={priority} disabled={!canEdit} onChange={(e) => setPriority(e.target.value)} />
              <p className="m-0 mt-0.5 text-[11px] text-[var(--text-muted)]" data-testid="priority-hint">
                {wantPriority === undefined
                  ? position ? "where it is now" : `default: ${movable + 1}, ${source ? "last" : "just above the catch-all"}`
                  : position
                    ? `to ${shiftText(position, wantPriority, movable).to}: ${shiftText(position, wantPriority, movable).text}`
                    : wantPriority <= movable ? `the rules from ${wantPriority} on move down one` : source ? "last" : "just above the catch-all"}
              </p>
            </div>
          )}
        </div>
        {kind === "responses" && canEdit && !rule?.catch_all && Object.keys(incidentNames ?? {}).length > 0 && (
          <div>
            <Label htmlFor="rule-incident">Incident (when.incident)</Label>
            <Select id="rule-incident" value="" onChange={(e) => { if (e.target.value) setYaml(setWhenIncident(yaml, e.target.value)); }}>
              <option value="">Pick a grouping rule name…</option>
              {Object.entries(incidentNames ?? {}).map(([list, names]) => (
                <optgroup key={list || "shared"} label={list ? `${list} (source's own rules)` : "Shared grouping rules"}>
                  {names.map((n) => <option key={`${list}/${n}`} value={n}>{n}</option>)}
                </optgroup>
              ))}
            </Select>
          </div>
        )}
        {renamed && users.length > 0 && (
          <label className="flex items-start gap-2 text-xs text-[var(--warn-ink)]">
            <input type="checkbox" checked={alsoResponses} onChange={(e) => setAlsoResponses(e.target.checked)} />
            Response rules use the name {rule?.name}: {users.join(", ")}. Change them to {name.trim()} too.
          </label>
        )}
        {kind === "responses" && canEdit && <StepBuilder me={me} onAdd={addStep} />}
        <div onKeyDownCapture={fmt.onKeyDown}>
          <LazyCodeEditor value={yaml} onChange={(v) => setYaml(v)} language="yaml" readOnly={!canEdit} minHeight="260px" ariaLabel="Rule YAML" diagnostics={fmt.diagnostics} />
        </div>
        <FormatMessages fmt={fmt} />
        {canEdit && <Input aria-label="Change note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why (optional)" />}
        <FieldError message={error} />
        {preview && <PreviewView p={preview} />}
      </div>
    </Dialog>
  );
}

function HistoryDialog({ kind, rule, canEdit, onClose, onReverted }: {
  kind: RuleKind;
  rule: RuleItem;
  canEdit: boolean;
  onClose: () => void;
  onReverted: (v: Saved) => void;
}) {
  const q = useQuery({
    queryKey: ["incidents", kind, rule.id, "history"],
    queryFn: () => api.get<{ versions: RuleVersion[] }>(`${base(kind)}/${rule.id}/history`),
  });
  const [picked, setPicked] = useState<RuleVersion | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const versions = q.data?.versions ?? [];

  async function revert(v: RuleVersion) {
    setBusy(true);
    setError(null);
    try {
      onReverted(await api.post<Saved>(`${base(kind)}/${rule.id}/revert/${v.version}`));
    } catch (e) {
      setError(message(e, "Revert failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose(); }} title={`History of ${rule.name}`} maxWidth="max-w-3xl"
      footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
      <div className="space-y-3">
        {q.isLoading && <Skeleton className="h-24 w-full" />}
        <ul className="m-0 list-none space-y-1 p-0" aria-label="Versions">
          {versions.map((v, i) => (
            <li key={`${v.version}-${i}`} className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-mono font-semibold">v{v.version}</span>
              <Badge tone="neutral">{v.action}</Badge>
              <span>{v.by}</span>
              <span className="text-[var(--text-muted)]" title={when(v.ms)}>{ago(v.ms)}</span>
              {v.note && <span className="text-[var(--text-secondary)]">{v.note}</span>}
              <Button size="sm" variant="ghost" onClick={() => setPicked(v)}><Eye className="h-3.5 w-3.5" /> Diff</Button>
              {canEdit && v.version !== rule.version && v.action !== "delete" && (
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => void revert(v)}><RotateCcw className="h-3.5 w-3.5" /> Revert</Button>
              )}
            </li>
          ))}
        </ul>
        <FieldError message={error} />
        {picked && <DiffView oldText={picked.yaml} newText={rule.yaml} title={`v${picked.version} → current v${rule.version}`} />}
      </div>
    </Dialog>
  );
}

function PortDialog({ kind, source, mode, onClose, onApplied }: { kind: RuleKind; source: string; mode: "export" | "import"; onClose: () => void; onApplied: () => void }) {
  const exportQ = useQuery({
    queryKey: ["incidents", kind, source, "export"],
    queryFn: () => api.get<{ yaml: string }>(`${base(kind)}/export${source ? `?source=${encodeURIComponent(source)}` : ""}`),
    enabled: mode === "export",
  });
  const [yaml, setYaml] = useState("");
  const [diff, setDiff] = useState<ImportDiff | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();

  async function check(apply: boolean) {
    setBusy(true);
    setError(null);
    try {
      const v = await api.post<{ diff: ImportDiff; applied: boolean }>(`${base(kind)}/import`, { yaml, apply, ...(source ? { source } : {}) });
      setDiff(v.diff);
      if (v.applied) {
        toast.push("Imported.", "ok");
        onApplied();
      }
    } catch (e) {
      setError(message(e, "Import failed"));
    } finally {
      setBusy(false);
    }
  }

  function download(text: string) {
    const url = URL.createObjectURL(new Blob([text], { type: "application/yaml" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `incident-${kind}.yaml`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const line = (label: string, v: string[]) => v.length > 0 && <li><span className="font-semibold">{label}:</span> {v.join(", ")}</li>;
  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose(); }} title={mode === "export" ? `Export ${LABEL[kind].one}s` : `Import ${LABEL[kind].one}s`} maxWidth="max-w-3xl"
      footer={mode === "export" ? (
        <Button variant="primary" disabled={!exportQ.data} onClick={() => exportQ.data && download(exportQ.data.yaml)}><Download className="h-3.5 w-3.5" /> Download</Button>
      ) : (
        <>
          <Button variant="secondary" disabled={busy || !yaml.trim()} onClick={() => void check(false)}>Show changes</Button>
          <Button variant="primary" disabled={busy || !diff} onClick={() => void check(true)}>Apply</Button>
        </>
      )}>
      {mode === "export" ? (
        <pre className="m-0 max-h-[60vh] overflow-auto rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs">{exportQ.data?.yaml ?? ""}</pre>
      ) : (
        <div className="space-y-2">
          <p className="m-0 text-xs text-[var(--text-muted)]">The file replaces every rule: rules it leaves out are deleted. Each rule is checked as when saved one by one.</p>
          <LazyCodeEditor value={yaml} onChange={(v) => { setYaml(v); setDiff(null); }} language="yaml" minHeight="240px" ariaLabel="Import YAML" />
          <FieldError message={error} />
          {diff && (
            <ul className="m-0 list-none space-y-0.5 p-0 text-xs" aria-label="Import changes">
              {line("Added", diff.added)}
              {line("Changed", diff.changed)}
              {line("Removed", diff.removed)}
              <li><span className="font-semibold">Order:</span> {diff.order.join(" → ")}</li>
            </ul>
          )}
        </div>
      )}
    </Dialog>
  );
}

/** The response defaults as stored: run_as and notify for rules that set none. */
interface DefaultsSpec {
  run_as?: string;
  notify?: { to?: Record<string, string>[]; level?: string };
}

/** `kind:target` items, comma separated, as notify destinations. */
export function parseDests(text: string): Record<string, string>[] {
  return text
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => {
      const at = x.indexOf(":");
      return at > 0 ? { [x.slice(0, at).trim()]: x.slice(at + 1).trim() } : { slack: x };
    });
}

export function destsText(to?: Record<string, string>[]): string {
  return (to ?? []).flatMap((d) => Object.entries(d).map(([k, v]) => `${k}:${v}`)).join(", ");
}

/** The run_as and notify every response rule gets unless it sets its own: a form, YAML on request. */
export function ResponseDefaults({ me }: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canEdit = me.permissions.includes("incident.rules");
  const { tokens, canManageTokens } = useRunAsTokens(me);
  const listQ = useQuery({ queryKey: ["incidents", "responses"], queryFn: () => api.get<RuleList & { defaults?: DefaultsSpec }>(base("responses")) });
  const stored: DefaultsSpec = listQ.data?.defaults ?? {};
  const storedYaml = listQ.data?.defaults ? specToYaml(listQ.data.defaults, "defaults") : (listQ.data?.defaults_yaml ?? "");
  const [runAs, setRunAs] = useState("");
  const [level, setLevel] = useState("");
  const [to, setTo] = useState("");
  const [asYaml, setAsYaml] = useState(false);
  const [yaml, setYaml] = useState("");
  const dfmt = useFormat(yaml, setYaml, "defaults");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const key = JSON.stringify(stored);
  useEffect(() => {
    setRunAs((stored.run_as ?? "").replace(/^mcp:/, ""));
    setLevel(stored.notify?.level ?? "");
    setTo(destsText(stored.notify?.to));
    setYaml(storedYaml);
  }, [key, storedYaml]);
  const missing = (listQ.data?.warnings ?? []).filter((w) => w.includes("no run_as"));

  function formSpec(): DefaultsSpec {
    const dests = parseDests(to);
    const spec: DefaultsSpec = {};
    if (runAs.trim()) spec.run_as = runAs.trim();
    if (dests.length > 0 || level) spec.notify = { ...(dests.length > 0 ? { to: dests } : {}), ...(level ? { level } : {}) };
    return spec;
  }

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const v = await api.put<{ warnings?: string[] }>(`${base("responses")}/defaults`, {
        spec: asYaml ? yaml : formSpec(),
        version: listQ.data?.defaults_version ?? 0,
      });
      toast.push("Response defaults saved.", "ok");
      (v.warnings ?? []).forEach((w) => toast.push(w, "info"));
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    } catch (e) {
      setError(message(e, "Failed to save the defaults"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Response defaults</CardTitle>
          <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
            For response rules that set none: the token book, flow and AI steps act as, and where notify steps send.
          </p>
        </div>
        <label className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
          <input type="checkbox" checked={asYaml} onChange={(e) => setAsYaml(e.target.checked)} />
          YAML
        </label>
      </CardHeader>
      <CardBody className="space-y-2">
        {missing.length > 0 && (
          <ul className="m-0 list-none space-y-0.5 p-0 text-xs text-[var(--warn-ink)]" aria-label="Run as missing">
            {missing.map((w) => <li key={w}>{w}</li>)}
          </ul>
        )}
        {asYaml ? (
          <div className="space-y-1" onKeyDownCapture={dfmt.onKeyDown}>
            <LazyCodeEditor value={yaml} onChange={setYaml} language="yaml" readOnly={!canEdit} minHeight="80px" ariaLabel="Response defaults YAML" diagnostics={dfmt.diagnostics} />
            <FormatMessages fmt={dfmt} />
            {canEdit && <Button size="sm" variant="ghost" title="Format (Shift+Alt+F)" onClick={dfmt.run}>Format</Button>}
          </div>
        ) : (
          <div className="grid gap-2 md:grid-cols-3">
            <RunAsField id="defaults-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens} what="response step"
              noneLabel="None: book, flow, ai and ask steps need run_as on the rule" />
            <div>
              <Label htmlFor="defaults-notify-to">Notify to</Label>
              <Input id="defaults-notify-to" disabled={!canEdit} placeholder="slack:#ops, email:oncall@example.com" value={to} onChange={(e) => setTo(e.target.value)} />
              <p className="m-0 mt-1 text-xs text-[var(--text-muted)]" data-testid="notify-to-empty">
                Empty: a notify step with no target of its own sends no message of its own; the incident still goes out by
                the notification rules (Settings → Notifications).
              </p>
            </div>
            <div>
              <Label htmlFor="defaults-notify-level">Notify level</Label>
              <Select id="defaults-notify-level" disabled={!canEdit} value={level} onChange={(e) => setLevel(e.target.value)}>
                <option value="">by the incident&apos;s severity</option>
                <option value="info">info</option>
                <option value="warning">warning</option>
                <option value="critical">critical</option>
              </Select>
            </div>
          </div>
        )}
        {canEdit && <Button size="sm" disabled={busy} onClick={() => void save()}>{busy ? "Saving..." : "Save defaults"}</Button>}
        <FieldError message={error} />
      </CardBody>
    </Card>
  );
}
