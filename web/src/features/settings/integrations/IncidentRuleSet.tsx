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
  stats: RuleStats;
  shadowed_by?: string | null;
  unused_30d?: boolean;
  used_by_responses?: string[];
  run_as?: string[];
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
  rules: { name: string; incidents: number; examples: number[] }[];
  moves: { from: string; to: string; incidents: number }[];
  no_rule: number;
  note: string;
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
  severity: {at_least: critical}
do:
  - notify: {}
# on:
#   failed: [notify: {level: critical}]
#   refused: [ask: {text: "{{incident.title}} needs a person"}]
`,
};

const SYNTAX: Record<RuleKind, string> = {
  grouping: `# Sources in incidents mode (tools that send incidents with state changes) skip these rules: one incident per sender incident.
# A source's group_default comes after these rules and before the catch-all.
when:                          # alert fields; leave out what does not matter
  name: "HostDisk*|DiskUsage*"
  action_group: web            # the VIRCA host's action group (empty for hosts VIRCA does not know)
  source: prod_monitoring
  labels: {role: db}
by: [action_group]             # name, host, service, group, action_group, source, labels.<key>
time: {gap: 10m, max: 4h}      # session: quiet for gap ends it, max caps it (default incident.session.*)
# time: {window: 1h}           # or fixed clock windows
title: "web tier: {{name}}"
attrs: {tier: web}             # fixed attributes response rules can match
open: {at_least: warning, count: 1}   # when the session opens an incident (default incident.open_level / min_count)`,
  responses: `when:                          # incident attributes only; first matching rule wins
  incident: "disk-*"           # grouping rule name
  severity: {at_least: critical}
  attrs: {tier: web}
  recurred: true
run_as: ops_ai                 # unattended steps act as this token (or the defaults)
do:
  - book: {name: clean_logs, host: "{{by.host}}"}   # host: the grouping key or a fixed host, not alert.* (the sender would pick it)
  - flow: {name: disk_triage, params: {mode: quick}}
  - ai: {guide: "Find what fills the disk; clean rotated logs only."}
  - ask: {text: "{{incident.title}}: please look", to: {slack: "#ops"}}
  - notify: {level: warning}
  - record: {}
    if: "{{steps.1.status}} == done"
on:                            # by outcome: resolved | unchanged | failed | refused | recurred
  resolved: [close: {note: "cleaned on {{by.host}}"}]
  failed: [notify: {level: critical}]`,
};

/** The YAML of one step, ready to go under a response rule's `do:`. */
export function stepYaml(kind: string, subject: string, runAs: string): string {
  const q = (s: string) => JSON.stringify(s.trim());
  const parts: string[] = [];
  if (kind === "ai") parts.push(`guide: ${q(subject || "What to look at and what it may do.")}`);
  else if (kind === "ask") parts.push(`text: ${q(subject || "{{incident.title}}: please look")}`);
  else if (kind === "book" || kind === "flow") parts.push(`name: ${subject.trim() || `my_${kind}`}`);
  if (runAs.trim() && ["book", "flow", "ai"].includes(kind)) parts.push(`run_as: ${runAs.trim()}`);
  if (runAs.trim() && kind === "ask") parts.push(`as: ${runAs.trim()}`);
  return `  - ${kind}: {${parts.join(", ")}}`;
}

/**
 * Adds one step line at the end of the rule's top-level `do:` list, or starts the list when there is
 * none (before `on:` when that follows).
 */
export function appendStep(yaml: string, line: string): string {
  const lines = yaml.replace(/\s*$/, "").split("\n");
  const at = lines.findIndex((l) => /^do:\s*$/.test(l));
  if (at < 0) {
    const on = lines.findIndex((l) => /^on:/.test(l));
    const block = ["do:", line];
    if (on < 0) lines.push(...block);
    else lines.splice(on, 0, ...block);
    return `${lines.join("\n")}\n`;
  }
  let end = at + 1;
  for (let i = at + 1; i < lines.length; i++) {
    const l = lines[i];
    if (l.trim() === "" || l.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(l)) break;
    end = i + 1;
  }
  lines.splice(end, 0, line);
  return `${lines.join("\n")}\n`;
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
  const dragFrom = useRef<number | null>(null);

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
        <CardHeader>
          <div>
            <CardTitle>{kind === "grouping" ? (owner ? `Grouping rules of ${owner}` : "Shared grouping rules") : "Response rules"}</CardTitle>
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              {kind === "grouping"
                ? owner
                  ? `For ${owner}'s alerts these come first (top to bottom, first match wins; the rule name is the incident's name), then the source's default grouping, then the shared rules.`
                  : "For VIRCA's built-in sources and grouping across sources; a webhook source's own rules and default grouping come before these. Top to bottom, the first rule whose when matches takes the alert; its name is the incident's name. The catch-all rule (matches every alert) stays last."
                : "When an incident opens, the first rule whose when matches runs; a rise in severity chooses again (each rule once per incident). The catch-all rule (matches every incident) stays last."}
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
          <div className="flex flex-wrap items-center gap-1.5">
            {canEdit && (
              <Button size="sm" onClick={() => setEditing({ name: "", yaml: NEW_RULE[kind] })}>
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
          {data.warnings.length > 0 && (
            <ul className="m-0 list-none space-y-0.5 p-0 text-xs text-[var(--warn-ink)]" aria-label="Warnings">
              {data.warnings.map((w) => <li key={w}>{w}</li>)}
            </ul>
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
                className="rounded-lg border border-[var(--line-default)] bg-[var(--bg-surface)] p-2"
                draggable={movable(i)}
                onDragStart={() => { dragFrom.current = i; }}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => { if (dragFrom.current !== null) move(dragFrom.current, i); dragFrom.current = null; }}
              >
                <div className="flex flex-wrap items-start gap-2">
                  <span className="mt-0.5 inline-flex h-6 min-w-6 items-center justify-center rounded-full bg-[var(--bg-subtle)] px-1.5 text-xs font-bold" aria-label={`Position ${i + 1}`}>{i + 1}</span>
                  {movable(i) && <span className="mt-1 cursor-grab select-none text-[var(--text-muted)]" title="Drag to reorder" aria-hidden>⋮⋮</span>}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`font-mono text-sm font-semibold ${r.enabled ? "" : "text-[var(--text-muted)] line-through"}`}>{r.name}</span>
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
                        : `7 days: ${r.stats.hits_7d} incidents`}
                      {r.stats.last_hit_ms > 0 && ` · last ${ago(r.stats.last_hit_ms)}`}
                      {(r.used_by_responses ?? []).length > 0 && ` · used by responses: ${r.used_by_responses?.join(", ")}`}
                      {(r.run_as ?? []).length > 0 && ` · runs as ${Array.from(new Set(r.run_as)).join(", ")}`}
                      {r.note && ` · ${r.note}`}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1">
                    {canEdit && !r.catch_all && (
                      <>
                        <Button size="sm" variant="ghost" aria-label={`Move ${r.name} up`} disabled={i === 0} onClick={() => move(i, i - 1)}><ArrowUp className="h-3.5 w-3.5" /></Button>
                        <Button size="sm" variant="ghost" aria-label={`Move ${r.name} down`} onClick={() => move(i, i + 1)}><ArrowDown className="h-3.5 w-3.5" /></Button>
                      </>
                    )}
                    {canEdit && <Switch checked={r.enabled} label={`${r.name} enabled`} onChange={() => void toggle(r)} />}
                    <Button size="sm" variant="ghost" aria-label={`Edit ${r.name}`} onClick={() => setEditing({ rule: r, name: r.name, yaml: r.yaml })}>
                      {canEdit ? <Pencil className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                    </Button>
                    {canEdit && !r.catch_all && (
                      <Button size="sm" variant="ghost" aria-label={`Duplicate ${r.name}`} onClick={() => setEditing({ name: `${r.name}-copy`, yaml: r.yaml, before: r.id })}><Copy className="h-3.5 w-3.5" /></Button>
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
          </details>
        </CardBody>
      </Card>

      {editing && (
        <RuleEditor
          kind={kind}
          source={owner}
          me={me}
          canEdit={canEdit}
          start={editing}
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
          : `Last ${p.v.days} days: ${p.v.incidents} incidents as they opened`}
      </div>
      <div className="overflow-x-auto" role="region" aria-label="Preview by rule" tabIndex={0}>
        <table className="virca-table">
          <thead>
            <tr>
              <th>Rule</th>
              {p.kind === "grouping" ? <><th>Alerts</th><th>Incidents</th><th>Now</th></> : <><th>Incidents</th><th>Examples</th></>}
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
      {p.kind === "responses" && <p className="m-0 text-[11px] text-[var(--text-muted)]">{p.v.note}</p>}
    </div>
  );
}

/** Builds one step of a response rule; book, flow and ai act as a Run-as token, an ask as its requester. */
function StepBuilder({ me, onAdd }: { me: MeResponse; onAdd: (line: string) => void }) {
  const { tokens, canManageTokens } = useRunAsTokens(me);
  const [kind, setKind] = useState("notify");
  const [subject, setSubject] = useState("");
  const [runAs, setRunAs] = useState("");
  const needsSubject = ["book", "flow", "ai", "ask"].includes(kind);
  const actsAs = ["book", "flow", "ai"].includes(kind);
  return (
    <div className="grid gap-2 rounded-lg border border-[var(--line-subtle)] p-2 md:grid-cols-4">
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
      {actsAs && <RunAsField id="step-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens} what="response step" />}
      <div className="flex items-end">
        <Button size="sm" variant="secondary" onClick={() => onAdd(stepYaml(kind, subject, actsAs ? runAs : ""))}>Add step</Button>
      </div>
    </div>
  );
}

function RuleEditor({ kind, source, me, canEdit, start, onClose, onSaved }: {
  kind: RuleKind;
  /** Grouping: the webhook source whose list a new rule goes in ("" = shared). */
  source: string;
  me: MeResponse;
  canEdit: boolean;
  start: { rule?: RuleItem; name: string; yaml: string; before?: number };
  onClose: () => void;
  onSaved: (v: Saved) => void;
}) {
  const [name, setName] = useState(start.name);
  const [yaml, setYaml] = useState(start.yaml);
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
      const body = { name: name.trim(), spec: yaml, note: note.trim(), version: rule?.version ?? 0, before: start.before, update_responses: Boolean(renamed && alsoResponses), ...(source ? { source } : {}) };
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
          <Button variant="secondary" disabled={busy} onClick={() => void runPreview()}><Play className="h-3.5 w-3.5" /> Preview</Button>
          {canEdit && <Button variant="primary" disabled={busy || !name.trim()} onClick={() => void save()}>{busy ? "Saving..." : "Save"}</Button>}
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <Label htmlFor="rule-name">Name{kind === "grouping" && " (the incident's name)"}</Label>
          <Input id="rule-name" value={name} disabled={!canEdit || rule?.catch_all} onChange={(e) => setName(e.target.value)} placeholder="disk-full" />
        </div>
        {renamed && users.length > 0 && (
          <label className="flex items-start gap-2 text-xs text-[var(--warn-ink)]">
            <input type="checkbox" checked={alsoResponses} onChange={(e) => setAlsoResponses(e.target.checked)} />
            Response rules use the name {rule?.name}: {users.join(", ")}. Change them to {name.trim()} too.
          </label>
        )}
        {kind === "responses" && canEdit && <StepBuilder me={me} onAdd={(line) => setYaml(appendStep(yaml, line))} />}
        <LazyCodeEditor value={yaml} onChange={(v) => setYaml(v)} language="yaml" readOnly={!canEdit} minHeight="260px" ariaLabel="Rule YAML" />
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
  const storedYaml = listQ.data?.defaults_yaml ?? "";
  const [runAs, setRunAs] = useState("");
  const [level, setLevel] = useState("");
  const [to, setTo] = useState("");
  const [asYaml, setAsYaml] = useState(false);
  const [yaml, setYaml] = useState("");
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
          <LazyCodeEditor value={yaml} onChange={setYaml} language="yaml" readOnly={!canEdit} minHeight="80px" ariaLabel="Response defaults YAML" />
        ) : (
          <div className="grid gap-2 md:grid-cols-3">
            <RunAsField id="defaults-run-as" value={runAs} onChange={setRunAs} tokens={tokens} canManageTokens={canManageTokens} what="response step" />
            <div>
              <Label htmlFor="defaults-notify-to">Notify to</Label>
              <Input id="defaults-notify-to" disabled={!canEdit} placeholder="slack:#ops, email:oncall@example.com" value={to} onChange={(e) => setTo(e.target.value)} />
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
