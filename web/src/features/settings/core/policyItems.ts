// SPDX-License-Identifier: AGPL-3.0-only

/** An AI approver token's Approval policy: ordered, numbered items (mirrors crates/vserv/src/ai_policy.rs). */

export interface AppliesWhen {
  /** run | review (a flow review). Empty: runs only. */
  request_kinds?: string[];
  weekdays?: string[];
  times?: string[];
  dates?: { from: string; to: string }[];
  host_tags?: string[];
  host_groups?: string[];
  host_names?: string[];
  requesters?: string[];
  requester_roles?: string[];
  item_kinds?: string[];
  item_names?: string[];
  max_severity?: string;
  uses_any_functions?: string[];
  uses_no_functions?: string[];
  max_function_severity?: string;
  /** A flow reaches at most this many hosts (fan-out, as of now); unknown does not match. */
  max_target_hosts?: number | null;
  /** false: parallel to many hosts does not match. */
  allow_parallel_all?: boolean | null;
  /** Whether unbounded hosts or loops may match (unset = no once a fan-out condition is set). */
  allow_unbounded?: boolean | null;
}

export interface PolicyItem {
  id: string;
  title: string;
  enabled: boolean;
  applies_when: AppliesWhen;
  body: string;
}

export const WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
export const SEVERITIES = ["normal", "minor", "warning", "major", "critical"] as const;

export function newId(): string {
  return `i${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
}

export function blankItem(): PolicyItem {
  return { id: newId(), title: "New item", enabled: true, applies_when: {}, body: "" };
}

/** Drops empty fields so an unchanged item compares equal and saves clean. */
export function clean(w: AppliesWhen): AppliesWhen {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(w)) {
    if (Array.isArray(v) ? v.length > 0 : typeof v === "boolean" ? true : Boolean(v)) out[k] = v;
  }
  return out as AppliesWhen;
}

const LIST_LABELS: [keyof AppliesWhen, string][] = [
  ["host_tags", "tags"],
  ["host_groups", "groups"],
  ["host_names", "hosts"],
  ["requesters", "requesters"],
  ["requester_roles", "roles"],
  ["item_kinds", "kind"],
  ["item_names", "names"],
  ["uses_any_functions", "uses"],
  ["uses_no_functions", "never uses"],
];

function days(d: string[]): string {
  const s = new Set(d);
  if (s.size === 7) return "Every day";
  if (s.size === 2 && s.has("sat") && s.has("sun")) return "Weekends";
  if (s.size === 5 && ["mon", "tue", "wed", "thu", "fri"].every((x) => s.has(x))) return "Weekdays";
  return WEEKDAYS.filter((x) => s.has(x)).map((x) => x[0].toUpperCase() + x.slice(1)).join(", ");
}

/** One line in plain English ("Weekends · tags dev · up to warning", or "Always"). */
export function summary(w: AppliesWhen): string {
  const p: string[] = [];
  if (w.request_kinds?.includes("review")) p.push(w.request_kinds.length > 1 ? "runs and reviews" : "reviews");
  if (w.weekdays?.length) p.push(days(w.weekdays));
  if (w.times?.length) p.push(w.times.join(", "));
  if (w.dates?.length) p.push(w.dates.map((d) => (d.from === d.to ? d.from : `${d.from} to ${d.to}`)).join(", "));
  for (const [k, label] of LIST_LABELS) {
    const v = w[k] as string[] | undefined;
    if (v?.length) p.push(`${label} ${v.join(", ")}`);
  }
  if (w.max_severity) p.push(`up to ${w.max_severity}`);
  if (w.max_function_severity) p.push(`functions up to ${w.max_function_severity}`);
  if (w.max_target_hosts) p.push(`at most ${w.max_target_hosts} hosts`);
  if (w.allow_parallel_all === false) p.push("not parallel to all");
  if (w.allow_unbounded === true) p.push("unbounded allowed");
  return p.length ? p.join(" · ") : "Always";
}

/** The whole policy as a numbered plain document. */
export function asText(items: PolicyItem[]): string {
  return items
    .map((it, i) => `${i + 1}. ${it.title.trim()}${it.enabled ? "" : " (disabled)"}\n   When: ${summary(it.applies_when)}\n   ${it.body.trim().replace(/\n/g, "\n   ")}\n`)
    .join("\n");
}

export interface ItemChange {
  kind: "added" | "removed" | "moved" | "changed";
  title: string;
  detail: string;
}

/** Per-item differences between two versions (by item id). */
export function diffItems(before: PolicyItem[], after: PolicyItem[]): ItemChange[] {
  const out: ItemChange[] = [];
  const pos = (l: PolicyItem[], id: string) => l.findIndex((x) => x.id === id);
  for (const it of after) {
    const j = pos(before, it.id);
    if (j < 0) {
      out.push({ kind: "added", title: it.title, detail: `as item ${pos(after, it.id) + 1}` });
      continue;
    }
    const old = before[j];
    const fields: string[] = [];
    if (old.title !== it.title) fields.push("title");
    if (old.enabled !== it.enabled) fields.push(it.enabled ? "enabled" : "disabled");
    if (summary(old.applies_when) !== summary(it.applies_when)) fields.push(`conditions: ${summary(old.applies_when)} → ${summary(it.applies_when)}`);
    if (old.body.trim() !== it.body.trim()) fields.push("body");
    if (fields.length) out.push({ kind: "changed", title: it.title, detail: fields.join("; ") });
  }
  // Moved: relative order of the items both versions share.
  const shared = after.filter((x) => pos(before, x.id) >= 0).map((x) => x.id);
  const sharedBefore = before.filter((x) => shared.includes(x.id)).map((x) => x.id);
  shared.forEach((id, i) => {
    if (sharedBefore[i] !== id) {
      const it = after.find((x) => x.id === id)!;
      out.push({ kind: "moved", title: it.title, detail: `${pos(before, id) + 1} → ${pos(after, id) + 1}` });
    }
  });
  for (const it of before) if (pos(after, it.id) < 0) out.push({ kind: "removed", title: it.title, detail: `was item ${pos(before, it.id) + 1}` });
  return out;
}

/** The items stored in an overlay version's content ("" = none). */
export function parseItems(content: string): PolicyItem[] {
  if (!content.trim()) return [];
  try {
    const v = JSON.parse(content) as { items?: PolicyItem[] };
    return (v.items ?? []).map((x) => ({ ...x, enabled: x.enabled !== false, applies_when: x.applies_when ?? {} }));
  } catch {
    return [];
  }
}
