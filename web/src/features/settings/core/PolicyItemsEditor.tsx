// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../../api/client";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { FieldError, Input, Label, Select, Textarea } from "../../../components/ui/Input";
import { Switch } from "../../../components/ui/Switch";
import { useToast } from "../../../components/ui/Toast";
import { when } from "../../../lib/format";
import { PolicyExamples, STARTER_SETS } from "./PolicyExamples";
import { PolicyTestPanel } from "./PolicyTestPanel";
import {
  asText, blankItem, clean, diffItems, newId, parseItems, SEVERITIES, summary, WEEKDAYS,
  type AppliesWhen, type ItemChange, type PolicyItem,
} from "./policyItems";

export interface Suggest {
  hosts: string[];
  tags: string[];
  groups: string[];
  requesters: string[];
  roles: string[];
  functions: string[];
}

interface PolicyResponse {
  token: string;
  scope: string;
  version: number;
  items: PolicyItem[];
  by: string;
  ms: number;
}

interface OverlayVersion {
  version: number;
  content: string;
  by: string;
  ms: number;
  note: string;
}

const norm = (items: PolicyItem[]) => JSON.stringify(items.map((i) => ({ ...i, applies_when: clean(i.applies_when) })));

/**
 * Values typed into a condition but not added yet (a time or date range, chip text). The editor
 * blocks Save and collapsing a card while any is pending, naming the item.
 */
const PendingContext = createContext<{ set: (key: string, what: string | null) => void }>({ set: () => {} });

/** Reports `what` as pending under `key` while it is non-empty; clears it on unmount. */
function usePending(key: string, what: string | null) {
  const ctx = useContext(PendingContext);
  useEffect(() => {
    ctx.set(key, what);
    return () => ctx.set(key, null);
  }, [ctx, key, what]);
}

/** Chips for one list condition, with autocomplete from `options`; × clears one, Enter adds. */
function ChipList({ id, label, values, options, placeholder, onChange }: {
  id: string;
  label: string;
  values: string[];
  options?: string[];
  placeholder?: string;
  onChange: (v: string[]) => void;
}) {
  const [text, setText] = useState("");
  usePending(id, text.trim() ? `"${text.trim()}" is typed in ${label} but not added` : null);
  const add = () => {
    const v = text.trim();
    if (v && !values.includes(v)) onChange([...values, v]);
    setText("");
  };
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      <div className="flex flex-wrap items-center gap-1">
        {values.map((v) => (
          <span key={v} className="inline-flex items-center gap-1 rounded-full border border-[var(--line-default)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-xs">
            {v}
            <button type="button" aria-label={`Remove ${v}`} className="text-[var(--text-muted)] hover:text-[var(--danger-ink)]" onClick={() => onChange(values.filter((x) => x !== v))}>×</button>
          </span>
        ))}
        <Input
          id={id}
          className="h-7 w-44 text-xs"
          list={options ? `${id}-list` : undefined}
          value={text}
          placeholder={placeholder}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              add();
            }
          }}
          onBlur={add}
        />
        {options && <datalist id={`${id}-list`}>{options.map((o) => <option key={o} value={o} />)}</datalist>}
      </div>
    </div>
  );
}

function Conditions({ w, onChange, suggest, idp }: { w: AppliesWhen; onChange: (w: AppliesWhen) => void; suggest: Suggest; idp: string }) {
  const set = (patch: Partial<AppliesWhen>) => onChange({ ...w, ...patch });
  const days = w.weekdays ?? [];
  const [t, setT] = useState({ from: "", to: "" });
  const [d, setD] = useState({ from: "", to: "" });
  // A complete range is added as soon as both ends are set (leaving the field); half a range is
  // reported as pending so Save says so instead of dropping it.
  const addTime = (v = t) => {
    if (!v.from || !v.to) return;
    set({ times: [...new Set([...(w.times ?? []), `${v.from}-${v.to}`])] });
    setT({ from: "", to: "" });
  };
  const addDates = (v = d) => {
    if (!v.from) return;
    set({ dates: [...(w.dates ?? []), { from: v.from, to: v.to || v.from }] });
    setD({ from: "", to: "" });
  };
  usePending(`${idp}:time`, t.from || t.to ? "a time range is typed but not added" : null);
  usePending(`${idp}:date`, d.from || d.to ? "a date range is typed but not added" : null);
  const sev = (key: "max_severity" | "max_function_severity", label: string) => (
    <div className="space-y-1">
      <Label htmlFor={`${idp}-${key}`}>{label}</Label>
      <div className="flex items-center gap-1">
        <Select id={`${idp}-${key}`} value={w[key] ?? ""} onChange={(e) => set({ [key]: e.target.value })}>
          <option value="">Any</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        {w[key] && <Button size="sm" variant="ghost" aria-label={`Clear ${label}`} onClick={() => set({ [key]: "" })}>×</Button>}
      </div>
    </div>
  );
  return (
    <div className="grid gap-3 md:grid-cols-2" data-testid="item-conditions">
      <div className="space-y-1 md:col-span-2">
        <span className="text-xs font-medium">Weekdays</span>
        <div className="flex flex-wrap items-center gap-1">
          {WEEKDAYS.map((x) => (
            <Button key={x} size="sm" variant={days.includes(x) ? "primary" : "secondary"} aria-pressed={days.includes(x)}
              onClick={() => set({ weekdays: days.includes(x) ? days.filter((y) => y !== x) : WEEKDAYS.filter((y) => y === x || days.includes(y)) })}>
              {x[0].toUpperCase() + x.slice(1)}
            </Button>
          ))}
          <span className="mx-1 text-[var(--text-muted)]">|</span>
          <Button size="sm" variant="ghost" onClick={() => set({ weekdays: ["mon", "tue", "wed", "thu", "fri"] })}>Weekdays</Button>
          <Button size="sm" variant="ghost" onClick={() => set({ weekdays: ["sat", "sun"] })}>Weekend</Button>
          <Button size="sm" variant="ghost" onClick={() => set({ weekdays: [] })}>All</Button>
        </div>
      </div>
      <div className="space-y-1">
        <span className="text-xs font-medium">Time ranges (server time; may cross midnight)</span>
        <div className="flex flex-wrap items-center gap-1">
          {(w.times ?? []).map((r) => (
            <span key={r} className="inline-flex items-center gap-1 rounded-full border border-[var(--line-default)] px-2 py-0.5 font-mono text-xs">
              {r}<button type="button" aria-label={`Remove ${r}`} onClick={() => set({ times: (w.times ?? []).filter((x) => x !== r) })}>×</button>
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          <Input aria-label="From time" type="time" className="h-7 w-28 text-xs" value={t.from} onChange={(e) => setT({ ...t, from: e.target.value })} onBlur={() => addTime()} />
          <Input aria-label="To time" type="time" className="h-7 w-28 text-xs" value={t.to} onChange={(e) => setT({ ...t, to: e.target.value })} onBlur={() => addTime()} />
          <Button size="sm" variant="secondary" disabled={!t.from || !t.to} onClick={() => addTime()}>Add time</Button>
          <Button size="sm" variant="ghost" onClick={() => set({ times: [...new Set([...(w.times ?? []), "09:00-18:00"])] })}>Office hours</Button>
          <Button size="sm" variant="ghost" onClick={() => set({ times: [...new Set([...(w.times ?? []), "18:00-09:00"])] })}>After hours</Button>
        </div>
      </div>
      <div className="space-y-1">
        <span className="text-xs font-medium">Date ranges (maintenance windows)</span>
        <div className="flex flex-wrap items-center gap-1">
          {(w.dates ?? []).map((r) => (
            <span key={`${r.from}-${r.to}`} className="inline-flex items-center gap-1 rounded-full border border-[var(--line-default)] px-2 py-0.5 font-mono text-xs">
              {r.from} → {r.to}
              <button type="button" aria-label={`Remove ${r.from} to ${r.to}`} onClick={() => set({ dates: (w.dates ?? []).filter((x) => x !== r) })}>×</button>
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          <Input aria-label="From date" type="date" className="h-7 w-36 text-xs" value={d.from} onChange={(e) => setD({ ...d, from: e.target.value })} />
          <Input aria-label="To date" type="date" className="h-7 w-36 text-xs" value={d.to} onChange={(e) => setD({ ...d, to: e.target.value })}
            onBlur={() => d.from && d.to && addDates()} />
          <Button size="sm" variant="secondary" disabled={!d.from} onClick={() => addDates()}>Add dates</Button>
        </div>
      </div>
      <ChipList id={`${idp}-tags`} label="Host tags (every host has one of)" values={w.host_tags ?? []} options={suggest.tags} onChange={(v) => set({ host_tags: v })} />
      <ChipList id={`${idp}-groups`} label="Host groups" values={w.host_groups ?? []} options={suggest.groups} onChange={(v) => set({ host_groups: v })} />
      <ChipList id={`${idp}-hosts`} label="Host name patterns (web-*)" values={w.host_names ?? []} options={suggest.hosts} placeholder="e.g. prod-*" onChange={(v) => set({ host_names: v })} />
      <ChipList id={`${idp}-req`} label="Requesters" values={w.requesters ?? []} options={suggest.requesters} onChange={(v) => set({ requesters: v })} />
      <ChipList id={`${idp}-roles`} label="Requester roles" values={w.requester_roles ?? []} options={suggest.roles} onChange={(v) => set({ requester_roles: v })} />
      <ChipList id={`${idp}-kinds`} label="Item kind" values={w.item_kinds ?? []} options={["book", "flow"]} onChange={(v) => set({ item_kinds: v })} />
      <ChipList id={`${idp}-names`} label="Item name patterns" values={w.item_names ?? []} placeholder="e.g. fix_*" onChange={(v) => set({ item_names: v })} />
      <ChipList id={`${idp}-uses`} label="Uses any of functions" values={w.uses_any_functions ?? []} options={suggest.functions} placeholder="e.g. service_*" onChange={(v) => set({ uses_any_functions: v })} />
      <ChipList id={`${idp}-nouse`} label="Uses none of functions" values={w.uses_no_functions ?? []} options={suggest.functions} onChange={(v) => set({ uses_no_functions: v })} />
      {sev("max_severity", "Max request severity")}
      {sev("max_function_severity", "Max function severity")}
      <fieldset className="space-y-2 rounded border border-[var(--line-subtle)] p-2 md:col-span-2" data-testid="fanout-fields">
        <legend className="px-1 text-xs font-semibold">Flow fan-out (flows only)</legend>
        <div className="grid gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor={`${idp}-maxhosts`}>Max target hosts</Label>
            <div className="flex items-center gap-1">
              <Input id={`${idp}-maxhosts`} type="number" min={1} className="h-8 w-28" value={w.max_target_hosts ?? ""} placeholder="e.g. 10"
                onChange={(e) => set({ max_target_hosts: e.target.value ? Math.max(1, Number(e.target.value)) : null })} />
              {w.max_target_hosts ? <Button size="sm" variant="ghost" aria-label="Clear Max target hosts" onClick={() => set({ max_target_hosts: null })}>×</Button> : null}
            </div>
            <p className="m-0 text-[11px] text-[var(--text-muted)]">A flow: the hosts it reaches (as of now; unknown never matches). For a book: its target host count.</p>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${idp}-par`}>Parallel to many hosts (flows only)</Label>
            <Select id={`${idp}-par`} value={w.allow_parallel_all === false ? "no" : w.allow_parallel_all === true ? "yes" : ""}
              onChange={(e) => set({ allow_parallel_all: e.target.value === "" ? null : e.target.value === "yes" })}>
              <option value="">Any</option><option value="no">Not allowed</option><option value="yes">Allowed</option>
            </Select>
            <p className="m-0 text-[11px] text-[var(--text-muted)]">Ignored for a book request.</p>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${idp}-unb`}>Unbounded hosts or loops (flows only)</Label>
            <Select id={`${idp}-unb`} value={w.allow_unbounded === true ? "yes" : w.allow_unbounded === false ? "no" : ""}
              onChange={(e) => set({ allow_unbounded: e.target.value === "" ? null : e.target.value === "yes" })}>
              <option value="">Not allowed once a fan-out limit is set</option><option value="no">Not allowed</option><option value="yes">Allowed</option>
            </Select>
            <p className="m-0 text-[11px] text-[var(--text-muted)]">Ignored for a book request.</p>
          </div>
        </div>
      </fieldset>
    </div>
  );
}

function ItemCard({ it, n, count, open, canEdit, suggest, scope, onToggle, onChange, onMove, onDuplicate, onDelete, drag }: {
  it: PolicyItem;
  n: number;
  count: number;
  open: boolean;
  canEdit: boolean;
  suggest: Suggest;
  scope: string;
  onToggle: () => void;
  onChange: (it: PolicyItem) => void;
  onMove: (d: -1 | 1) => void;
  onDuplicate: () => void;
  onDelete: () => void;
  drag: { onDragStart: () => void; onDrop: () => void };
}) {
  const toast = useToast();
  const [proposed, setProposed] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  async function rewrite() {
    setAsking(true);
    try {
      const r = await api.post<{ proposed: string }>("/api/ai/harness/assist", {
        scope, mode: "draft",
        instruction: "Rewrite this one approval policy item body more clearly: plain sentences that say what to approve, reject or defer. Keep its meaning; do not add rules.",
        draft: it.body,
      });
      setProposed(r.proposed);
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), "error");
    } finally {
      setAsking(false);
    }
  }
  return (
    <li
      className="rounded-lg border border-[var(--line-default)] bg-[var(--bg-surface)]"
      data-testid={`item-${n}`}
      draggable={canEdit}
      onDragStart={drag.onDragStart}
      onDragOver={(e) => e.preventDefault()}
      onDrop={drag.onDrop}
    >
      <div className="flex flex-wrap items-start gap-2 p-2">
        <span className="mt-0.5 inline-flex h-6 min-w-6 items-center justify-center rounded-full bg-[var(--accent-soft,var(--bg-subtle))] px-1.5 text-xs font-bold" aria-label={`Item ${n}`}>{n}</span>
        {canEdit && <span className="mt-1 cursor-grab select-none text-[var(--text-muted)]" title="Drag to reorder" aria-hidden>⋮⋮</span>}
        <button type="button" className="min-w-0 flex-1 text-left" onClick={onToggle} aria-expanded={open}>
          <div className={`text-sm font-semibold ${it.enabled ? "" : "text-[var(--text-muted)] line-through"}`}>{it.title || "(no title)"}</div>
          <div className="text-xs text-[var(--text-muted)]" data-testid={`item-${n}-summary`}>{summary(it.applies_when)}</div>
          {!open && <div className="mt-0.5 line-clamp-2 text-xs text-[var(--text-secondary)]">{it.body || <em>no body yet</em>}</div>}
        </button>
        <Switch label={`Item ${n} enabled`} checked={it.enabled} disabled={!canEdit} onChange={(v) => onChange({ ...it, enabled: v })} />
        {canEdit && (
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" aria-label={`Move item ${n} up`} disabled={n === 1} onClick={() => onMove(-1)}>↑</Button>
            <Button size="sm" variant="ghost" aria-label={`Move item ${n} down`} disabled={n === count} onClick={() => onMove(1)}>↓</Button>
          </div>
        )}
      </div>
      {open && (
        <div className="space-y-3 border-t border-[var(--line-subtle)] p-3">
          <div>
            <Label htmlFor={`${it.id}-title`}>Title</Label>
            <Input id={`${it.id}-title`} value={it.title} disabled={!canEdit} onChange={(e) => onChange({ ...it, title: e.target.value })} />
          </div>
          <div className="space-y-1">
            <div className="text-xs font-semibold">Applies when <span className="font-normal text-[var(--text-muted)]">(all set conditions must hold; empty = always)</span></div>
            <Conditions idp={it.id} w={it.applies_when} suggest={suggest} onChange={(w) => onChange({ ...it, applies_when: w })} />
          </div>
          <div>
            <Label htmlFor={`${it.id}-body`}>Body</Label>
            <Textarea id={`${it.id}-body`} rows={4} value={it.body} disabled={!canEdit} onChange={(e) => onChange({ ...it, body: e.target.value })}
              placeholder="Approve log cleanup when the targets match the purpose. Reject restarts of production services." />
            <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
              Plain language: what to approve, reject or defer when this item applies. The AI quotes it and names this item's number.
            </p>
          </div>
          {proposed !== null && (
            <div className="rounded border border-[var(--line-default)] bg-[var(--bg-subtle)] p-2 text-xs" data-testid="item-proposed">
              <div className="font-semibold">Ask AI suggests</div>
              <p className="m-0 whitespace-pre-wrap">{proposed}</p>
              <div className="mt-1 flex gap-1">
                <Button size="sm" onClick={() => { onChange({ ...it, body: proposed }); setProposed(null); }}>Accept</Button>
                <Button size="sm" variant="ghost" onClick={() => setProposed(null)}>Dismiss</Button>
              </div>
            </div>
          )}
          {canEdit && (
            <div className="flex flex-wrap gap-1">
              <Button size="sm" variant="secondary" disabled={asking || !it.body.trim()} onClick={() => void rewrite()}>{asking ? "Asking…" : "Ask AI to rewrite"}</Button>
              <Button size="sm" variant="ghost" onClick={onDuplicate}>Duplicate</Button>
              <Button size="sm" variant="danger" onClick={onDelete}>Delete</Button>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

/** Per-item changes (added, removed, moved, changed), for history and Ask AI proposals. */
function DiffList({ changes, testId }: { changes: ItemChange[]; testId?: string }) {
  if (changes.length === 0) return <p className="m-0 text-xs text-[var(--text-muted)]">No item changes.</p>;
  return (
    <ul className="m-0 pl-4 text-xs" data-testid={testId}>
      {changes.map((c, i) => (
        <li key={i}><Badge tone={c.kind === "added" ? "ok" : c.kind === "removed" ? "danger" : c.kind === "moved" ? "info" : "warn"}>{c.kind}</Badge> {c.title} <span className="text-[var(--text-muted)]">{c.detail}</span></li>
      ))}
    </ul>
  );
}

interface Proposal {
  kind: "proposal" | "explain";
  summary: string;
  items?: PolicyItem[];
  problem?: string | null;
  explanation?: string;
}

/**
 * Ask AI on the whole item list: build, merge, tighten, reorder, or explain. A proposal is shown as a
 * per-item diff against the editor with Apply / Discard; Apply fills the editor only (Save still needed).
 */
function AskAiPolicy({ token, items, onApply, empty }: { token: string; items: PolicyItem[]; onApply: (items: PolicyItem[]) => void; empty: boolean }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [res, setRes] = useState<Proposal | null>(null);
  async function run() {
    setBusy(true);
    setError("");
    setRes(null);
    try {
      setRes(await api.post<Proposal>(`/api/ai-approver/tokens/${encodeURIComponent(token)}/draft`, { instruction: text, items }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const proposed = res?.kind === "proposal" ? (res.items ?? []).map((x) => ({ ...x, applies_when: x.applies_when ?? {} })) : [];
  return (
    <Card data-testid="policy-ask-ai" className="min-w-0">
      <CardHeader>
        <div>
          <CardTitle>{empty ? "Describe what this approver should do" : "Ask AI"}</CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
            Ask in plain words: build a policy, merge or reorder items, make one stricter, or ask why a request would not match.
            Ask AI proposes a full item list (checked like a save) that you review as a diff; Apply only fills the editor.
          </p>
        </div>
      </CardHeader>
      <CardBody className="space-y-2 text-xs">
        <Label htmlFor="pa-ask">Your request</Label>
        <Textarea id="pa-ask" rows={3} value={text} onChange={(e) => setText(e.target.value)}
          placeholder={empty ? "Weekends only, dev servers: approve restarts and cleanup, defer database work." : "Merge items 2 and 4 · make item 3 stricter · put prod rules first · why would request 1a2b3c not match?"} />
        <Button size="sm" disabled={busy || !text.trim()} onClick={() => void run()}>{busy ? "Asking…" : "Ask AI"}</Button>
        <FieldError message={error} />
        {res?.kind === "explain" && (
          <div className="rounded border border-[var(--line-default)] p-2" data-testid="policy-ask-explain">
            <p className="m-0 whitespace-pre-wrap">{res.explanation || res.summary}</p>
          </div>
        )}
        {res?.kind === "proposal" && (
          <div className="space-y-2 rounded border border-[var(--line-default)] p-2" data-testid="policy-ask-proposal">
            <div className="font-semibold">Proposal</div>
            {res.summary && <p className="m-0">{res.summary}</p>}
            <DiffList changes={diffItems(items, proposed)} testId="policy-ask-diff" />
            {res.problem && <p role="alert" className="m-0 text-[var(--danger-ink)]" data-testid="policy-ask-problem">Cannot apply: {res.problem}</p>}
            <div className="flex gap-1">
              <Button size="sm" disabled={Boolean(res.problem) || proposed.length === 0} onClick={() => { onApply(proposed); setRes(null); }}>Apply</Button>
              <Button size="sm" variant="ghost" onClick={() => setRes(null)}>Discard</Button>
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

/** For an empty policy: a few starter sets as quick starting points (fill the editor only). */
function StarterSets({ onFill }: { onFill: (items: PolicyItem[], from: string) => void }) {
  return (
    <Card data-testid="policy-start">
      <CardHeader>
        <div>
          <CardTitle>Or start from a starter set</CardTitle>
          <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">Fills the editor for you to adjust; nothing is saved until you Save.</p>
        </div>
      </CardHeader>
      <CardBody className="grid gap-2 text-xs md:grid-cols-3">
        {STARTER_SETS.map((set) => (
          <div key={set.id} className="flex flex-col gap-1 rounded border border-[var(--line-default)] p-2" data-testid={`starter-${set.id}`}>
            <div className="font-semibold">{set.title}</div>
            <div className="text-[var(--text-muted)]">{set.description}</div>
            <ol className="m-0 flex-1 pl-4">
              {set.items.map((it) => <li key={it.id}>{it.title} <span className="text-[var(--text-muted)]">({summary(it.applies_when)})</span></li>)}
            </ol>
            <Button size="sm" variant="secondary" onClick={() => onFill(set.items.map((it) => ({ ...structuredClone(it), id: newId(), enabled: true })), set.title)}>
              Use this set
            </Button>
          </div>
        ))}
      </CardBody>
    </Card>
  );
}

/** Version list, per-item diff against the version before, and Revert. */
function PolicyHistory({ scope, canEdit, onReverted }: { scope: string; canEdit: boolean; onReverted: () => void }) {
  const toast = useToast();
  const q = useQuery({
    queryKey: ["ai-approver", "policy-history", scope],
    queryFn: () => api.get<{ versions: OverlayVersion[] }>(`/api/ai/prompts/overlays/${encodeURIComponent(scope)}/history`),
  });
  const [sel, setSel] = useState<number | null>(null);
  const versions = q.data?.versions ?? [];
  const cur = versions.find((v) => v.version === sel) ?? versions[0];
  const prev = cur ? versions.find((v) => v.version < cur.version) : undefined;
  const changes = cur ? diffItems(parseItems(prev?.content ?? ""), parseItems(cur.content)) : [];
  async function revert(v: number) {
    if (!window.confirm(`Revert the policy to version ${v}? It is saved as a new version.`)) return;
    try {
      await api.post(`/api/ai/prompts/overlays/${encodeURIComponent(scope)}/revert`, { version: v, note: "" });
      toast.push(`Reverted to version ${v}.`, "ok");
      void q.refetch();
      onReverted();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), "error");
    }
  }
  return (
    <Card data-testid="policy-history">
      <CardHeader><CardTitle>Policy history</CardTitle></CardHeader>
      <CardBody className="grid gap-3 text-xs md:grid-cols-[14rem_1fr]">
        {versions.length === 0 ? <p className="m-0 text-[var(--text-muted)]">No versions yet.</p> : (
          <>
            <ul className="m-0 list-none space-y-1 p-0">
              {versions.map((v) => (
                <li key={v.version}>
                  <button type="button" className={`w-full rounded px-2 py-1 text-left ${cur?.version === v.version ? "bg-[var(--bg-subtle)] font-semibold" : ""}`} onClick={() => setSel(v.version)}>
                    v{v.version} · {when(v.ms)} · {v.by}{v.note ? ` · ${v.note}` : ""}
                  </button>
                </li>
              ))}
            </ul>
            <div className="space-y-1">
              <div className="font-semibold">Changes in v{cur?.version}{prev ? ` (from v${prev.version})` : ""}</div>
              <DiffList changes={changes} testId="policy-diff" />
              {canEdit && cur && cur.version !== versions[0]?.version && <Button size="sm" variant="secondary" onClick={() => void revert(cur.version)}>Revert to v{cur.version}</Button>}
            </div>
          </>
        )}
      </CardBody>
    </Card>
  );
}

/**
 * One AI approver token's Approval policy: numbered item cards (drag or Move up/down), conditions as
 * chips, Save / Discard for the whole list, history with per-item diff, a test panel and Read as text.
 */
export function PolicyItemsEditor({ token, canEdit, others, suggest, onSaved, onDirty }: {
  token: string;
  canEdit: boolean;
  /** Other AI approver tokens (Copy items from another token). */
  others: string[];
  suggest: Suggest;
  onSaved: () => void;
  onDirty?: (dirty: boolean) => void;
}) {
  const toast = useToast();
  const q = useQuery({
    queryKey: ["ai-approver", "policy", token],
    queryFn: () => api.get<PolicyResponse>(`/api/ai-approver/tokens/${encodeURIComponent(token)}/policy`),
  });
  const [items, setItems] = useState<PolicyItem[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [asText_, setAsText] = useState(false);
  const [note, setNote] = useState("");
  const [copyFrom, setCopyFrom] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dragFrom = useRef<number | null>(null);
  const pending = useRef(new Map<string, string>());
  const pendingCtx = useMemo(
    () => ({ set: (key: string, what: string | null) => (what ? pending.current.set(key, what) : pending.current.delete(key)) as unknown as void }),
    [],
  );
  const saved = useMemo(() => q.data?.items ?? [], [q.data]);
  useEffect(() => {
    if (q.data) setItems(q.data.items.map((x) => ({ ...x, applies_when: x.applies_when ?? {} })));
  }, [q.data]);
  const list = items ?? [];
  const dirty = items !== null && norm(list) !== norm(saved);
  useEffect(() => onDirty?.(dirty), [dirty, onDirty]);
  useEffect(() => {
    if (!dirty) return;
    const h = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [dirty]);

  const update = (i: number, it: PolicyItem) => setItems(list.map((x, j) => (j === i ? it : x)));
  const move = (from: number, to: number) => {
    if (to < 0 || to >= list.length || from === to) return;
    const next = [...list];
    const [x] = next.splice(from, 1);
    next.splice(to, 0, x);
    setItems(next);
  };
  const add = (it: PolicyItem) => {
    setItems([...list, it]);
    setOpen(it.id);
  };

  /** The first pending (typed but not added) value, as "Item n: …". */
  function pendingProblem(itemId?: string): string | null {
    for (const [key, what] of pending.current) {
      const n = list.findIndex((x) => key.startsWith(x.id));
      if (n >= 0 && (!itemId || list[n].id === itemId)) return `Item ${n + 1}: ${what}`;
    }
    return null;
  }

  async function save() {
    const p = pendingProblem();
    if (p) {
      setError(`${p}. Add it (or clear it) before saving.`);
      return;
    }
    setBusy(true);
    setError("");
    try {
      const body = { items: list.map((x) => ({ ...x, applies_when: clean(x.applies_when) })), note };
      await api.put(`/api/ai-approver/tokens/${encodeURIComponent(token)}/policy`, body);
      await q.refetch();
      setNote("");
      toast.push(`Policy of ${token} saved.`, "ok");
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyItems() {
    if (!copyFrom) return;
    try {
      const r = await api.get<PolicyResponse>(`/api/ai-approver/tokens/${encodeURIComponent(copyFrom)}/policy`);
      if (r.items.length === 0) {
        toast.push(`${copyFrom} has no policy items.`, "error");
        return;
      }
      setItems([...list, ...r.items.map((x) => ({ ...x, id: newId() }))]);
      toast.push(`Added ${r.items.length} item(s) from ${copyFrom} (not saved).`, "ok");
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), "error");
    }
  }

  if (q.error) return <p className="text-xs text-[var(--danger-ink)]">{q.error.message}</p>;
  if (!q.data || items === null) return <Skeleton className="h-48 w-full" />;
  const scope = q.data.scope;

  return (
    <PendingContext.Provider value={pendingCtx}>
    <div className="space-y-4" data-testid="policy-editor">
      {canEdit && list.length === 0 && (
        <>
          <AskAiPolicy token={token} items={list} empty onApply={(its) => { setItems(its); toast.push(`Ask AI: ${its.length} item(s) in the editor (not saved).`, "ok"); }} />
          <StarterSets onFill={(its, from) => { setItems(its); toast.push(`${from}: ${its.length} item(s) in the editor (not saved).`, "ok"); }} />
        </>
      )}
      <div className={canEdit && list.length > 0 ? "grid gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]" : ""}>
      <Card className="min-w-0">
        <CardHeader>
          <div className="flex w-full flex-wrap items-start justify-between gap-2">
            <div>
              <CardTitle>Approval policy of {token}</CardTitle>
              <p className="mt-1 mb-0 text-xs text-[var(--text-muted)]">
                {q.data.version ? `Saved v${q.data.version} by ${q.data.by}, ${when(q.data.ms)}.` : "Not saved yet."} The server picks the
                enabled items whose conditions hold; the AI reads only those, in order, and the first one that covers the request
                decides. When no item applies, the request passes to the upper approver without asking the AI.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {dirty && <Badge tone="warn">Unsaved changes</Badge>}
              <Button size="sm" variant="ghost" aria-pressed={asText_} onClick={() => setAsText(!asText_)}>{asText_ ? "Edit as cards" : "Read as text"}</Button>
            </div>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          {asText_ ? (
            <pre className="m-0 whitespace-pre-wrap rounded border border-[var(--line-subtle)] bg-[var(--bg-subtle)] p-3 text-xs" data-testid="policy-text">{list.length ? asText(list) : "No items."}</pre>
          ) : (
            <>
              {list.length === 0 && <p className="m-0 text-xs text-[var(--text-muted)]">No items yet: every request passes to the upper approver. Add an item, or one from the templates below.</p>}
              <ol className="m-0 list-none space-y-2 p-0">
                {list.map((it, i) => (
                  <ItemCard
                    key={it.id}
                    it={it}
                    n={i + 1}
                    count={list.length}
                    open={open === it.id}
                    canEdit={canEdit}
                    suggest={suggest}
                    scope={scope}
                    onToggle={() => {
                      const p = open === it.id ? pendingProblem(it.id) : null;
                      if (p) {
                        setError(`${p}. Add it (or clear it) before closing the item.`);
                        return;
                      }
                      setOpen(open === it.id ? null : it.id);
                    }}
                    onChange={(x) => update(i, x)}
                    onMove={(d) => move(i, i + d)}
                    onDuplicate={() => {
                      const c = { ...structuredClone(it), id: newId(), title: `${it.title} (copy)` };
                      setItems([...list.slice(0, i + 1), c, ...list.slice(i + 1)]);
                    }}
                    onDelete={() => setItems(list.filter((_, j) => j !== i))}
                    drag={{ onDragStart: () => { dragFrom.current = i; }, onDrop: () => { if (dragFrom.current !== null) move(dragFrom.current, i); dragFrom.current = null; } }}
                  />
                ))}
              </ol>
              {list.length > 0 && <p className="m-0 text-xs text-[var(--text-muted)]">Requests no item covers pass to the upper approver.</p>}
            </>
          )}
          {canEdit && (
            <div className="flex flex-wrap items-end gap-2 border-t border-[var(--line-subtle)] pt-3">
              <Button size="sm" variant="secondary" onClick={() => add(blankItem())}>Add item</Button>
              {others.length > 0 && (
                <>
                  <div>
                    <Label htmlFor="pi-copy">Copy items from another token</Label>
                    <Select id="pi-copy" value={copyFrom} onChange={(e) => setCopyFrom(e.target.value)}>
                      <option value="">Choose a token</option>
                      {others.map((t) => <option key={t} value={t}>{t}</option>)}
                    </Select>
                  </div>
                  <Button size="sm" variant="ghost" disabled={!copyFrom} onClick={() => void copyItems()}>Copy items</Button>
                </>
              )}
              <div className="ml-auto flex flex-wrap items-end gap-2">
                <div>
                  <Label htmlFor="pi-note">Note</Label>
                  <Input id="pi-note" className="w-56" value={note} placeholder="why this change" onChange={(e) => setNote(e.target.value)} />
                </div>
                <Button size="sm" variant="ghost" disabled={!dirty || busy} onClick={() => { setItems(saved.map((x) => structuredClone(x))); setError(""); }}>Discard</Button>
                <Button size="sm" disabled={!dirty || busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</Button>
              </div>
            </div>
          )}
          <FieldError message={error} />
        </CardBody>
      </Card>
      {canEdit && list.length > 0 && (
        <div><AskAiPolicy token={token} items={list} empty={false} onApply={(its) => { setItems(its); toast.push("Ask AI proposal applied to the editor (not saved).", "ok"); }} /></div>
      )}
      </div>
      <PolicyTestPanel token={token} items={list} dirty={dirty} />
      <PolicyHistory scope={scope} canEdit={canEdit} onReverted={() => { void q.refetch(); onSaved(); }} />
      <PolicyExamples canEdit={canEdit} onAdd={add} />
    </div>
    </PendingContext.Provider>
  );
}
