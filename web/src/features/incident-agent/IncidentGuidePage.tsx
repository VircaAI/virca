// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { Input, Label, Select, Textarea } from "../../components/ui/Input";
import { Switch } from "../../components/ui/Switch";
import { useToast } from "../../components/ui/Toast";
import type { RoutePageProps } from "../../router/routes";
import { OverlayEditor } from "../ai-harness/AiHarnessPage";

export interface HardGuide {
  drop?: { sources: string[]; names: string[]; labels: Record<string, string>; severity_floor?: string | null; flap_min?: number | null };
  grouping?: { never_merge_across_groups: boolean; max_span_min?: number | null };
  plan_scope?: "verify_only" | "remediate";
  reuse?: { no_repeat_failed: boolean; max_repeats: number };
  no_action?: { hosts: string[]; services: string[] };
  freeze?: { from_ms: number; to_ms: number; note: string }[];
  must_notify?: { targets: string[]; level: string }[];
  open?: { at_least?: string | null; count?: number | null };
}

interface GuideList {
  scopes: { scope: string; guide: HardGuide; version: number; updated_by: string; updated_ms: number }[];
  defaults: HardGuide;
  effective: { group: string; guide: HardGuide }[];
  can_edit: boolean;
}

type Section = keyof HardGuide;

const SECTIONS: { key: Section; title: string; hint: string }[] = [
  { key: "drop", title: "Drop before any judgment", hint: "Alerts matching these never reach the agent (no cost); each drop is logged." },
  { key: "grouping", title: "Grouping limits", hint: "What the agent may never merge." },
  { key: "plan_scope", title: "Plan scope", hint: "verify_only: checks, notifications and questions only; remediate: fixes too." },
  { key: "reuse", title: "Reuse limits", hint: "Repeating actions within one incident." },
  { key: "no_action", title: "Never act on", hint: "Hosts and services the agent only investigates." },
  { key: "freeze", title: "Freeze windows", hint: "No actions in these windows (local time)." },
  { key: "must_notify", title: "Always notify", hint: "Destinations told about every incident in this scope, one line per level: the level, then kind:target destinations." },
  { key: "open", title: "Open without the agent", hint: "When a cluster opens an incident by itself (the agent is off or only shadows): at or above this severity, with at least this many alerts. Default: warning, one alert; a narrower scope may change one of the two." },
];

const NOTIFY_LEVELS = ["info", "warning", "critical"];
const SEVERITIES = ["normal", "minor", "warning", "major", "critical"];

/** `critical slack:#ops email:oncall@example.com` per line. */
export function parseMustNotify(text: string): { targets: string[]; level: string }[] {
  return text
    .split("\n")
    .map((l) => l.trim().split(/\s+/).filter(Boolean))
    .filter((w) => w.length > 0)
    .map((w) => (NOTIFY_LEVELS.includes(w[0]) ? { level: w[0], targets: w.slice(1) } : { level: "warning", targets: w }))
    .filter((x) => x.targets.length > 0);
}

const list = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);
const toLocal = (ms: number) => (ms ? new Date(ms - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : "");
const fromLocal = (s: string) => (s ? new Date(s).getTime() : 0);

/** One section of a scope's hard guide: either set here, or inherited from a wider scope. */
function SectionEditor({ section, value, fallback, onChange, disabled }: {
  section: Section;
  value: HardGuide;
  fallback: HardGuide;
  onChange: (g: HardGuide) => void;
  disabled: boolean;
}) {
  const info = SECTIONS.find((s) => s.key === section)!;
  const set = value[section] !== undefined;
  const v = (value[section] ?? fallback[section]) as never;
  const put = (x: unknown) => onChange({ ...value, [section]: x });
  const d = v as HardGuide["drop"];
  const g = v as HardGuide["grouping"];
  const r = v as HardGuide["reuse"];
  const n = v as HardGuide["no_action"];
  const f = (v as HardGuide["freeze"]) ?? [];
  const m = (v as HardGuide["must_notify"]) ?? [];
  const o = (v as HardGuide["open"]) ?? {};
  return (
    <div className="space-y-2 rounded-lg border border-[var(--border-default)] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Switch
          label={`Set ${info.title} here`}
          checked={set}
          disabled={disabled}
          onChange={(on) => {
            const next = { ...value };
            if (on) (next as Record<string, unknown>)[section] = fallback[section] ?? (section === "freeze" || section === "must_notify" ? [] : {});
            else delete next[section];
            onChange(next);
          }}
        />
        <span className="text-sm font-semibold">{info.title}</span>
        <span className="text-xs text-[var(--text-muted)]">{set ? "set in this scope" : "inherited"}</span>
      </div>
      <p className="m-0 text-xs text-[var(--text-muted)]">{info.hint}</p>
      {set && section === "drop" && d && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <Label htmlFor="g-drop-src">Sources</Label>
            <Input id="g-drop-src" defaultValue={d.sources?.join(", ")} disabled={disabled} onBlur={(e) => put({ ...d, sources: list(e.target.value) })} />
          </div>
          <div>
            <Label htmlFor="g-drop-names">Alert names (* matches anything)</Label>
            <Input id="g-drop-names" defaultValue={d.names?.join(", ")} disabled={disabled} onBlur={(e) => put({ ...d, names: list(e.target.value) })} />
          </div>
          <div>
            <Label htmlFor="g-drop-labels">Labels (key=value, all must match)</Label>
            <Input
              id="g-drop-labels"
              defaultValue={Object.entries(d.labels ?? {}).map(([k, x]) => `${k}=${x}`).join(", ")}
              disabled={disabled}
              onBlur={(e) => put({ ...d, labels: Object.fromEntries(list(e.target.value).map((kv) => kv.split("=").map((s) => s.trim())).filter((p) => p.length === 2 && p[0])) })}
            />
          </div>
          <div className="flex gap-2">
            <div>
              <Label htmlFor="g-drop-floor">Drop below</Label>
              <Select id="g-drop-floor" value={d.severity_floor ?? ""} disabled={disabled} onChange={(e) => put({ ...d, severity_floor: e.target.value || null })}>
                <option value="">nothing</option>
                {["minor", "warning", "major", "critical"].map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="g-drop-flap">Flaps (min)</Label>
              <Input id="g-drop-flap" type="number" min={0} defaultValue={d.flap_min ?? ""} disabled={disabled} onBlur={(e) => put({ ...d, flap_min: e.target.value ? Number(e.target.value) : null })} />
            </div>
          </div>
        </div>
      )}
      {set && section === "grouping" && g && (
        <div className="flex flex-wrap items-end gap-4">
          <label className="flex items-center gap-2 text-xs">
            <Switch label="Never merge across groups" checked={g.never_merge_across_groups} disabled={disabled} onChange={(x) => put({ ...g, never_merge_across_groups: x })} />
            Never merge across groups
          </label>
          <div>
            <Label htmlFor="g-span">Max incident span (min)</Label>
            <Input id="g-span" type="number" min={0} defaultValue={g.max_span_min ?? ""} disabled={disabled} onBlur={(e) => put({ ...g, max_span_min: e.target.value ? Number(e.target.value) : null })} />
          </div>
        </div>
      )}
      {set && section === "plan_scope" && (
        <Select aria-label="Plan scope" value={(v as string) ?? "verify_only"} disabled={disabled} onChange={(e) => put(e.target.value)} className="w-auto">
          <option value="verify_only">verify_only</option>
          <option value="remediate">remediate</option>
        </Select>
      )}
      {set && section === "reuse" && r && (
        <div className="flex flex-wrap items-end gap-4">
          <label className="flex items-center gap-2 text-xs">
            <Switch label="Never repeat a failed action" checked={r.no_repeat_failed} disabled={disabled} onChange={(x) => put({ ...r, no_repeat_failed: x })} />
            Never repeat a failed action
          </label>
          <div>
            <Label htmlFor="g-repeats">Max repeats of one action</Label>
            <Input id="g-repeats" type="number" min={1} defaultValue={r.max_repeats} disabled={disabled} onBlur={(e) => put({ ...r, max_repeats: Number(e.target.value) || 1 })} />
          </div>
        </div>
      )}
      {set && section === "no_action" && n && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <Label htmlFor="g-na-hosts">Hosts</Label>
            <Input id="g-na-hosts" defaultValue={n.hosts?.join(", ")} disabled={disabled} onBlur={(e) => put({ ...n, hosts: list(e.target.value) })} />
          </div>
          <div>
            <Label htmlFor="g-na-svc">Services</Label>
            <Input id="g-na-svc" defaultValue={n.services?.join(", ")} disabled={disabled} onBlur={(e) => put({ ...n, services: list(e.target.value) })} />
          </div>
        </div>
      )}
      {set && section === "freeze" && (
        <div className="space-y-1">
          {f.map((w, i) => (
            <div key={i} className="flex flex-wrap items-center gap-2">
              <Input aria-label={`Freeze ${i + 1} from`} type="datetime-local" defaultValue={toLocal(w.from_ms)} disabled={disabled} onBlur={(e) => put(f.map((x, j) => (j === i ? { ...x, from_ms: fromLocal(e.target.value) } : x)))} className="w-auto" />
              <Input aria-label={`Freeze ${i + 1} to`} type="datetime-local" defaultValue={toLocal(w.to_ms)} disabled={disabled} onBlur={(e) => put(f.map((x, j) => (j === i ? { ...x, to_ms: fromLocal(e.target.value) } : x)))} className="w-auto" />
              <Input aria-label={`Freeze ${i + 1} note`} defaultValue={w.note} disabled={disabled} onBlur={(e) => put(f.map((x, j) => (j === i ? { ...x, note: e.target.value } : x)))} className="w-48" />
              {!disabled && <Button size="sm" variant="secondary" onClick={() => put(f.filter((_, j) => j !== i))}>Remove</Button>}
            </div>
          ))}
          {!disabled && <Button size="sm" variant="secondary" onClick={() => put([...f, { from_ms: Date.now(), to_ms: Date.now() + 3_600_000, note: "" }])}>Add window</Button>}
        </div>
      )}
      {set && section === "must_notify" && (
        <Textarea
          aria-label="Always notify"
          rows={2}
          defaultValue={m.map((x) => `${x.level} ${x.targets.join(" ")}`).join("\n")}
          disabled={disabled}
          placeholder="critical slack:#ops email:oncall@example.com"
          onBlur={(e) => put(parseMustNotify(e.target.value))}
        />
      )}
      {set && section === "open" && (
        <div className="flex flex-wrap items-end gap-4">
          <div>
            <Label htmlFor="g-open-level">At or above</Label>
            <Select id="g-open-level" value={o.at_least ?? ""} disabled={disabled} onChange={(e) => put({ ...o, at_least: e.target.value || null })} className="w-auto">
              <option value="">{`inherited (${fallback.open?.at_least ?? "warning"})`}</option>
              {SEVERITIES.map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label htmlFor="g-open-count">With at least (alerts)</Label>
            <Input id="g-open-count" type="number" min={1} defaultValue={o.count ?? ""} disabled={disabled} onBlur={(e) => put({ ...o, count: e.target.value ? Number(e.target.value) : null })} />
          </div>
        </div>
      )}
    </div>
  );
}

/** Admin → Incident guide: the hard settings the system enforces and the soft text the agent reads, per scope. */
export function IncidentGuidePage({ me }: RoutePageProps) {
  const canView = me.permissions.includes("incident.view");
  const qc = useQueryClient();
  const toast = useToast();
  const [scope, setScope] = useState("global");
  const guideQ = useQuery({ queryKey: ["incident-guide"], queryFn: () => api.get<GuideList>("/api/incident-agent/guide"), enabled: canView });
  const sourcesQ = useQuery({
    queryKey: ["event-sources"],
    queryFn: () => api.get<{ sources?: { name: string }[] } | { name: string }[]>("/api/event-sources"),
    enabled: canView,
  });
  const [draft, setDraft] = useState<Record<string, HardGuide>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!canView) {
    return <PageLayout archetype="fluid"><EmptyState title="Access denied" description="Needs incident.view." /></PageLayout>;
  }
  const g = guideQ.data;
  const sources = Array.isArray(sourcesQ.data) ? sourcesQ.data : (sourcesQ.data?.sources ?? []);
  const scopes = ["global", ...(g?.effective.map((e) => `group:${e.group}`) ?? []), ...sources.map((s) => `source:${s.name}`)];
  const saved = g?.scopes.find((x) => x.scope === scope);
  const value = draft[scope] ?? saved?.guide ?? {};
  // What a section falls back to: the defaults, then global (for a group or source scope).
  const global = g?.scopes.find((x) => x.scope === "global")?.guide ?? {};
  const fallback: HardGuide = scope === "global" ? (g?.defaults ?? {}) : { ...(g?.defaults ?? {}), ...global };
  const canEdit = !!g?.can_edit;
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.put(`/api/incident-agent/guide/${encodeURIComponent(scope)}`, { guide: value, version: saved?.version ?? 0 });
      setDraft((d) => {
        const n = { ...d };
        delete n[scope];
        return n;
      });
      await qc.invalidateQueries({ queryKey: ["incident-guide"] });
      toast.push("Guide saved.", "ok");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <PageLayout archetype="fluid">
      <div className="virca-sections">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Incident guide</CardTitle>
              <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
                How the incident agent should judge. Hard settings are enforced by VIRCA whatever the agent thinks; the soft guide is text
                the agent reads. Scopes narrow from global to a group to a source, and the narrower one wins. The agent never changes
                either.
              </p>
            </div>
            <Select aria-label="Scope" value={scope} onChange={(e) => setScope(e.target.value)} className="w-auto">
              {scopes.map((s) => (
                <option key={s} value={s}>
                  {s}
                  {g?.scopes.some((x) => x.scope === s) ? " (set)" : ""}
                </option>
              ))}
            </Select>
          </CardHeader>
        </Card>
        {guideQ.error && <ErrorNotice onRetry={() => void guideQ.refetch()}>{guideQ.error.message}</ErrorNotice>}
        {!g ? (
          <Skeleton className="h-40" />
        ) : (
          <Card>
            <CardHeader>
              <div>
                <CardTitle className="font-mono">Hard settings: {scope}</CardTitle>
                <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                  {saved ? `v${saved.version} by ${saved.updated_by}` : "Nothing set here yet: every section is inherited."}
                  {!canEdit && " Changing it needs incident.policy."}
                </p>
              </div>
              {canEdit && (
                <Button size="sm" disabled={busy} onClick={() => void save()}>
                  Save hard settings
                </Button>
              )}
            </CardHeader>
            <CardBody className="space-y-2" key={scope}>
              {SECTIONS.map((s) => (
                <SectionEditor
                  key={s.key}
                  section={s.key}
                  value={value}
                  fallback={fallback}
                  disabled={!canEdit}
                  onChange={(next) => setDraft((d) => ({ ...d, [scope]: next }))}
                />
              ))}
              {error && <ErrorNotice>{error}</ErrorNotice>}
            </CardBody>
          </Card>
        )}
        <OverlayEditor
          key={`soft-${scope}`}
          scope={`incident_guide:${scope}`}
          canEdit={me.permissions.includes("settings.manage")}
          onSaved={() => undefined}
          title={`Soft guide: ${scope}`}
          label="Guide text"
        />
      </div>
    </PageLayout>
  );
}
