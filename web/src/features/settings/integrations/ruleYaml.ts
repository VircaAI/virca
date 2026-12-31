// SPDX-License-Identifier: AGPL-3.0-only

import { Document, isMap, isScalar, isSeq, LineCounter, Pair, parseDocument, Scalar, visit, YAMLMap, YAMLSeq } from "yaml";
import SCHEMA from "./ruleSchema.json";

/**
 * Format for incident rule YAML. It knows the rule keywords (ruleSchema.json, which vserv reads and
 * checks against the keys it accepts), so it can put text back in shape, even text that is not
 * valid YAML:
 *  - `- ai: guide: text` (a nested key on one line) becomes `ai:` with `guide:` under it;
 *  - a value with ": " in it (a guide, a text) is kept whole and quoted when it needs to be;
 *  - a step key on a line of its own at the wrong place goes under the nearest step before it
 *    that takes it (`level:` under the `notify:` above);
 *  - `when` keys at the top go under `when:`, outcome names under `on:`;
 *  - one-line maps and lists become one key per line (empty ones stay `{}` / `[]`).
 * Then it writes one style: 2-space indent, lists at column 0 under their key, keys in schema order (in a
 * step: the kind's keys, then `if`, then `run_as`), unknown keys last with a warning. Comments stay
 * with the key after them; strings keep how they were written and are never folded.
 *
 * `specToYaml` writes a stored definition in the same style, and vserv's `spec_yaml` writes the
 * same text (shared fixtures pin both), so loading and saving changes nothing.
 */

export type RuleKind = "responses" | "grouping" | "defaults";
type SNode = string | { [k: string]: SNode };
type SMap = { [k: string]: SNode };

const S = SCHEMA as unknown as Record<string, SNode>;
const STEP = S.step as SMap;
export const STEP_KINDS = Object.keys(STEP).filter((k) => k !== "if");
const RUN_AS_KEYS = ["run_as", "as"];
/** The key a bare value means (`ai: text` is `ai: {guide: text}`). */
const PRIMARY: Record<string, string> = { book: "name", flow: "name", ai: "guide", ask: "text", close: "note" };

export type Diag = { line: number; message: string };
export type FormatResult =
  | { ok: true; text: string; fixed: Diag[]; warnings: Diag[] }
  | { ok: false; errors: Diag[] };

const OPTIONS = { indent: 2, indentSeq: false, lineWidth: 0, minContentWidth: 0, flowCollectionPadding: false, singleQuote: true } as const;

type Ctx = { lines: (n: unknown) => number; fixed: Diag[]; warnings: Diag[] };

function keyOf(p: Pair): string {
  return isScalar(p.key) ? String(p.key.value) : String(p.key ?? "");
}

function isObj(n: SNode | undefined): n is SMap {
  return typeof n === "object" && n !== null;
}

function isNull(v: unknown): boolean {
  return v === null || v === undefined || (isScalar(v) && (v.value === null || v.value === undefined));
}

/** Key order of a map: the schema's; in a step's action, its keys, then `if`, then run_as / as. */
function orderOf(schema: SMap, action: boolean): string[] {
  const keys = Object.keys(schema);
  if (!action) return keys;
  return [...keys.filter((k) => !RUN_AS_KEYS.includes(k)), "if", ...keys.filter((k) => RUN_AS_KEYS.includes(k))];
}

function sortPairs(map: YAMLMap, order: string[]): void {
  const rank = (p: Pair) => {
    const i = order.indexOf(keyOf(p));
    return i < 0 ? order.length : i;
  };
  map.items = (map.items as Pair[]).map((p, i) => ({ p, i })).sort((a, b) => rank(a.p) - rank(b.p) || a.i - b.i).map((x) => x.p);
}

function mapOf(p: Pair): YAMLMap {
  if (!isMap(p.value)) p.value = new YAMLMap();
  return p.value as YAMLMap;
}

function has(map: unknown, key: string): boolean {
  return isMap(map) && (map.items as Pair[]).some((p) => keyOf(p) === key);
}

/** A map by its schema: values by theirs, unknown keys warned about and kept last. */
function normMap(map: YAMLMap, schema: SMap, where: string, ctx: Ctx, action = false): void {
  for (const p of map.items as Pair[]) {
    const k = keyOf(p);
    const sn = schema[k];
    if (sn === undefined && !(action && k === "if")) {
      ctx.warnings.push({ line: ctx.lines(p.key), message: `unknown key ${k}${where ? ` in ${where}` : ""}` });
      continue;
    }
    normValue(p, sn ?? "s", k, ctx);
  }
  sortPairs(map, orderOf(schema, action));
}

function normValue(p: Pair, sn: SNode, where: string, ctx: Ctx): void {
  if (sn === "steps") {
    if (isSeq(p.value)) normSteps(p.value, ctx);
  } else if (isObj(sn)) {
    if (isMap(p.value)) normMap(p.value, sn, where, ctx);
  }
}

/** The steps before `upto` (newest first) whose kind takes `key` and does not have it yet. */
function takerOf(steps: YAMLMap[], key: string): { step: YAMLMap; kind: string } | null {
  for (let i = steps.length - 1; i >= 0; i--) {
    const kp = (steps[i].items as Pair[]).find((p) => STEP_KINDS.includes(keyOf(p)));
    if (!kp) continue;
    const kind = keyOf(kp);
    const ks = STEP[kind] as SMap;
    if (key in ks && !has(kp.value, key)) return { step: steps[i], kind };
  }
  return null;
}

function moveUnder(target: YAMLMap, kind: string, p: Pair): void {
  const kp = (target.items as Pair[]).find((x) => keyOf(x) === kind)!;
  mapOf(kp).items.push(p);
}

function normSteps(seq: YAMLSeq, ctx: Ctx, prior: YAMLMap[] = []): YAMLMap[] {
  const done: YAMLMap[] = [...prior];
  const out: unknown[] = [];
  for (let item of seq.items as unknown[]) {
    if (isScalar(item) && typeof item.value === "string" && STEP_KINDS.includes(item.value)) {
      const m = new YAMLMap();
      m.items.push(new Pair(new Scalar(item.value), new YAMLMap()));
      ctx.fixed.push({ line: ctx.lines(item), message: `${item.value} written as ${item.value}: {}` });
      item = m;
    }
    if (!isMap(item)) {
      out.push(item);
      continue;
    }
    const pairs = item.items as Pair[];
    const kinds = pairs.filter((p) => STEP_KINDS.includes(keyOf(p)));
    if (kinds.length === 0) {
      // Keys of a step on an item of their own: they go to the step above that takes them.
      const left: Pair[] = [];
      for (const p of pairs) {
        const t = takerOf(done, keyOf(p));
        if (t) {
          ctx.fixed.push({ line: ctx.lines(p.key), message: `moved '${keyOf(p)}' under ${t.kind}` });
          moveUnder(t.step, t.kind, p);
        } else left.push(p);
      }
      if (left.length === 0) continue;
      item.items = left;
      ctx.warnings.push({ line: ctx.lines(left[0].key), message: `a step is one of ${STEP_KINDS.join(", ")}` });
      out.push(item);
      continue;
    }
    if (kinds.length > 1) {
      ctx.warnings.push({ line: ctx.lines(kinds[1].key), message: `a step is exactly one of ${STEP_KINDS.join(", ")}` });
      out.push(item);
      done.push(item);
      continue;
    }
    const kp = kinds[0];
    const kind = keyOf(kp);
    const ks = STEP[kind] as SMap;
    if (isNull(kp.value)) {
      kp.value = new YAMLMap();
    } else if (isScalar(kp.value) && PRIMARY[kind]) {
      const m = new YAMLMap();
      m.items.push(new Pair(new Scalar(PRIMARY[kind]), kp.value));
      kp.value = m;
      ctx.fixed.push({ line: ctx.lines(kp.key), message: `${kind}: the value is its ${PRIMARY[kind]}` });
    }
    for (const p of [...pairs]) {
      const k = keyOf(p);
      if (p === kp || k === "if" || !(k in ks) || has(kp.value, k) || !isMap(kp.value)) continue;
      ctx.fixed.push({ line: ctx.lines(p.key), message: `moved '${k}' under ${kind}` });
      item.items = (item.items as Pair[]).filter((x) => x !== p);
      (kp.value as YAMLMap).items.push(p);
    }
    if (isMap(kp.value)) normMap(kp.value, ks, kind, ctx, true);
    for (const p of item.items as Pair[]) {
      if (p !== kp && keyOf(p) !== "if") ctx.warnings.push({ line: ctx.lines(p.key), message: `unknown key ${keyOf(p)} in a step` });
    }
    sortPairs(item, Object.keys(STEP));
    out.push(item);
    done.push(item);
  }
  seq.items = out;
  return done;
}

/** All steps of a response rule (do, then every outcome), in text order. */
function allSteps(map: YAMLMap): YAMLMap[] {
  const steps: YAMLMap[] = [];
  const add = (v: unknown) => {
    if (isSeq(v)) for (const i of v.items) if (isMap(i)) steps.push(i);
  };
  add(map.get("do", true));
  const on = map.get("on", true);
  if (isMap(on)) for (const p of on.items as Pair[]) add(p.value);
  return steps;
}

/** Whether a value has the shape a schema node takes (a list for steps, a map for keys, …). */
function fits(sn: SNode, v: unknown): boolean {
  if (sn === "steps" || sn === "list") return isSeq(v);
  if (isObj(sn) || sn === "map") return isMap(v) || isNull(v);
  return isScalar(v);
}

/** Top-level keys that belong one level down: when keys under when, outcomes under on, … */
function hoist(map: YAMLMap, kind: RuleKind, ctx: Ctx): void {
  const schema = S[kind] as SMap;
  const homes = kind === "responses" ? ["when", "on"] : kind === "grouping" ? ["when", "time", "open"] : ["notify"];
  for (const p of [...(map.items as Pair[])]) {
    const k = keyOf(p);
    if (k in schema) continue;
    const home = homes.find((h) => isObj(schema[h]) && k in (schema[h] as SMap) && fits((schema[h] as SMap)[k], p.value));
    if (home) {
      let hp = (map.items as Pair[]).find((x) => keyOf(x) === home);
      if (!hp) {
        hp = new Pair(new Scalar(home), new YAMLMap());
        map.items.push(hp);
      }
      if (isNull(hp.value)) hp.value = new YAMLMap();
      if (!isMap(hp.value) || has(hp.value, k)) continue;
      map.items = (map.items as Pair[]).filter((x) => x !== p);
      hp.value.items.push(p);
      ctx.fixed.push({ line: ctx.lines(p.key), message: `moved '${k}' under ${home}` });
      continue;
    }
    if (kind === "responses") {
      const t = takerOf(allSteps(map), k);
      if (t) {
        map.items = (map.items as Pair[]).filter((x) => x !== p);
        moveUnder(t.step, t.kind, p);
        ctx.fixed.push({ line: ctx.lines(p.key), message: `moved '${k}' under ${t.kind}` });
      }
    }
  }
}

function normDoc(doc: Document, kind: RuleKind, ctx: Ctx): void {
  const top = doc.contents;
  if (!isMap(top)) return;
  hoist(top, kind, ctx);
  normMap(top, S[kind] as SMap, "", ctx);
  // One key per line: every map and list with something in it is written as a block.
  visit(doc, {
    Map(_, n) {
      if (n.items.length > 0) n.flow = false;
    },
    Seq(_, n) {
      if (n.items.length > 0) n.flow = false;
    },
  });
}

// --- Text repairs, for text that is not valid YAML -------------------------------------------

/** Child keys each key takes anywhere in the schema ("*" = any: a free map). */
const CHILDREN: Map<string, Set<string>> = (() => {
  const m = new Map<string, Set<string>>();
  const walk = (node: SMap) => {
    for (const [k, v] of Object.entries(node)) {
      const set = m.get(k) ?? new Set<string>();
      if (isObj(v)) {
        Object.keys(v).forEach((c) => set.add(c));
        walk(v);
      } else if (v === "map") set.add("*");
      m.set(k, set);
    }
  };
  for (const k of ["responses", "grouping", "defaults"]) walk(S[k] as SMap);
  walk(STEP);
  return m;
})();

/** Keys whose value is always one value (never a map or list) wherever they appear. */
const SCALAR_KEYS: Set<string> = (() => {
  const all = new Map<string, boolean>();
  const walk = (node: SMap) => {
    for (const [k, v] of Object.entries(node)) {
      all.set(k, (all.get(k) ?? true) && v === "s");
      if (isObj(v)) walk(v);
    }
  };
  for (const k of ["responses", "grouping", "defaults"]) walk(S[k] as SMap);
  walk(STEP);
  return new Set([...all].filter(([, s]) => s).map(([k]) => k));
})();

const LINE = /^(\s*)(-\s+)?([A-Za-z_][\w]*):(?:\s+(.*))?$/;

/** `v` as a YAML value that reads back as the same string. */
function asString(v: string): string {
  const t = v.trim();
  if (/^['"]/.test(t)) return t;
  const d = parseDocument(`k: ${t}`);
  if (d.errors.length === 0 && d.get("k") === t) return t;
  return `'${t.replace(/'/g, "''")}'`;
}

/** Splits `rest` into the value and a trailing ` # comment`. */
function splitComment(rest: string): [string, string] {
  const i = rest.search(/\s#/);
  return i < 0 ? [rest, ""] : [rest.slice(0, i), rest.slice(i)];
}

type Line = { text: string; from: number };

/** `- kind: key: value` → `- kind:` + `key: value` under it; `key: a: b` → `key: 'a: b'`. */
function repairLine(text: string, from: number, fixed: Diag[]): Line[] {
  const m = LINE.exec(text);
  if (!m || m[4] === undefined) return [{ text, from }];
  const [, ind, dash = "", k1, rest] = m;
  const nested = /^([A-Za-z_][\w]*):(?:\s+(.*))?$/.exec(rest);
  const kids = CHILDREN.get(k1);
  if (nested && kids && (kids.has(nested[1]) || kids.has("*")) && !/^['"[{]/.test(rest)) {
    fixed.push({ line: from + 1, message: `${k1}: ${nested[1]} nested` });
    const pad = " ".repeat(ind.length + dash.length + 2);
    const child = nested[2] === undefined ? `${pad}${nested[1]}:` : `${pad}${nested[1]}: ${nested[2]}`;
    return [{ text: `${ind}${dash}${k1}:`, from }, ...repairLine(child, from, fixed)];
  }
  if (SCALAR_KEYS.has(k1) && !/^['"[{|>]/.test(rest)) {
    const [value, comment] = splitComment(rest);
    if (/:(\s|$)/.test(value)) {
      const q = asString(value);
      if (q !== value.trim()) {
        fixed.push({ line: from + 1, message: `${k1}: kept the whole value as text` });
        return [{ text: `${ind}${dash}${k1}: ${q}${comment}`, from }];
      }
    }
  }
  return [{ text, from }];
}

/** A step key at the wrong indent (the line YAML stops at): under the nearest step above that takes it. */
function reindent(lines: Line[], at: number, fixed: Diag[]): boolean {
  const m = LINE.exec(lines[at]?.text ?? "");
  if (!m || m[2]) return false;
  const key = m[3];
  for (let j = at - 1; j >= 0; j--) {
    const s = LINE.exec(lines[j].text);
    if (!s || !s[2] || !STEP_KINDS.includes(s[3])) continue;
    if (!(key in (STEP[s[3]] as SMap))) continue;
    const inline = (s[4] ?? "").trim();
    if (inline !== "" && inline !== "{}") return false;
    const pad = s[1].length + s[2].length + 2;
    const delta = pad - m[1].length;
    lines[j] = { ...lines[j], text: `${s[1]}${s[2]}${s[3]}:` };
    const own = m[1].length;
    lines[at] = { ...lines[at], text: " ".repeat(pad) + lines[at].text.trimStart() };
    for (let i = at + 1; i < lines.length; i++) {
      const t = lines[i].text;
      if (t.trim() === "") continue;
      const ind = t.length - t.trimStart().length;
      if (ind <= own) break;
      lines[i] = { ...lines[i], text: " ".repeat(Math.max(0, ind + delta)) + t.trimStart() };
    }
    fixed.push({ line: lines[at].from + 1, message: `moved '${key}' under ${s[3]}` });
    return true;
  }
  return false;
}

function errorsOf(doc: Document.Parsed): Diag[] {
  return doc.errors.map((e) => ({ line: e.linePos?.[0]?.line ?? 1, message: e.message.split("\n")[0] }));
}

function parse(lines: Line[]) {
  const lc = new LineCounter();
  const doc = parseDocument(lines.map((l) => l.text).join("\n"), { lineCounter: lc });
  return { doc, lc };
}

/** Formats one rule's YAML (see the top of this file). Text it cannot read is left as it is. */
export function formatRule(text: string, kind: RuleKind): FormatResult {
  if (text.trim() === "") return { ok: true, text, fixed: [], warnings: [] };
  let lines: Line[] = text.split("\n").map((t, i) => ({ text: t, from: i }));
  const fixed: Diag[] = [];
  let { doc, lc } = parse(lines);
  if (doc.errors.length > 0) {
    const first = errorsOf(doc);
    lines = lines.flatMap((l) => repairLine(l.text, l.from, fixed));
    ({ doc, lc } = parse(lines));
    for (let i = 0; i < 50 && doc.errors.length > 0; i++) {
      const at = (doc.errors[0].linePos?.[0]?.line ?? 1) - 1;
      if (!reindent(lines, at, fixed) && !reindent(lines, at - 1, fixed)) break;
      ({ doc, lc } = parse(lines));
    }
    if (doc.errors.length > 0) return { ok: false, errors: first };
  }
  if (doc.contents !== null && !isMap(doc.contents)) {
    return { ok: false, errors: [{ line: 1, message: "a rule is keys and values (when:, do:, …)" }] };
  }
  const ctx: Ctx = {
    lines: (n) => {
      const r = (n as { range?: [number, number, number] } | null)?.range;
      if (!r) return 0;
      const l = lines[lc.linePos(r[0]).line - 1];
      return l ? l.from + 1 : 0;
    },
    fixed,
    warnings: [],
  };
  normDoc(doc, kind, ctx);
  const byLine = (a: Diag, b: Diag) => a.line - b.line;
  return { ok: true, text: doc.toString(OPTIONS), fixed: fixed.sort(byLine), warnings: ctx.warnings.sort(byLine) };
}

/** A stored definition (JSON) as the YAML the editor shows: the style `formatRule` writes. */
export function specToYaml(spec: unknown, kind: RuleKind): string {
  if (spec === null || spec === undefined) return "";
  const doc = new Document(spec);
  normDoc(doc, kind, { lines: () => 0, fixed: [], warnings: [] });
  return doc.toString(OPTIONS);
}

/** Adds one step at the end of `do:` (started when missing), then formats. */
export function addStep(text: string, step: Record<string, unknown>): FormatResult {
  const f = formatRule(text, "responses");
  if (!f.ok) return f;
  const doc = parseDocument(f.text);
  if (!isMap(doc.contents)) doc.contents = new YAMLMap() as never;
  const map = doc.contents as unknown as YAMLMap;
  const found: unknown = map.get("do", true);
  let steps: YAMLSeq;
  if (isSeq(found)) steps = found;
  else {
    steps = new YAMLSeq();
    map.set("do", steps);
  }
  steps.items.push(doc.createNode(step));
  const ctx: Ctx = { lines: () => 0, fixed: [], warnings: [] };
  normDoc(doc, "responses", ctx);
  return { ok: true, text: doc.toString(OPTIONS), fixed: f.fixed, warnings: f.warnings };
}

/** "Format fixed: line 5 ai: guide nested; line 9 moved 'level' under notify". */
export function fixedNote(fixed: Diag[]): string {
  return fixed.length === 0 ? "" : `Format fixed: ${fixed.map((d) => `line ${d.line} ${d.message}`).join("; ")}`;
}
