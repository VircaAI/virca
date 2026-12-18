// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A small, safe GFM subset parser for ActionPage report documents.
 * It produces a plain AST that the renderer turns into React elements, so no HTML string is ever injected.
 * Block fragments emitted by the page runtime are recognised here:
 *   ```chart  {json}  ```   -> chart block
 *   ```value  {json}  ```   -> number card
 *   > [!NOTE] / [!WARNING] / [!CAUTION]  -> callout info / warn / error
 * Tables are plain GFM tables; the runtime already applied columns, formats and alignment.
 */

export type Inline =
  | { t: "text"; v: string }
  | { t: "code"; v: string }
  | { t: "strong"; c: Inline[] }
  | { t: "em"; c: Inline[] }
  | { t: "del"; c: Inline[] }
  | { t: "link"; href: string; c: Inline[] }
  | { t: "br" };

export type Align = "left" | "right" | "center" | null;

export type CalloutLevel = "info" | "warn" | "error";

export type Block =
  | { t: "heading"; level: number; text: string }
  | { t: "para"; text: string }
  | { t: "code"; lang: string; text: string }
  | { t: "chart"; spec: ChartSpec }
  | { t: "value"; spec: ValueSpec }
  | { t: "badBlock"; lang: string; text: string; error: string }
  | { t: "list"; ordered: boolean; start: number; tight: boolean; items: Block[][] }
  | { t: "quote"; blocks: Block[] }
  | { t: "callout"; level: CalloutLevel; blocks: Block[] }
  | { t: "table"; align: Align[]; head: string[]; rows: string[][] }
  | { t: "hr" };

export const CHART_KINDS = ["line", "area", "bar", "pie", "number", "scatter", "treemap", "status"] as const;
export type ChartKind = (typeof CHART_KINDS)[number];

/** A point: line/area/status [x, y]; bar/pie [label, y]; scatter [x, y, label, size]; treemap [label, area, color]. */
export type ChartPoint = (number | string | null)[];

export interface ChartMark {
  at: number;
  label?: string;
}

export interface ChartSpec {
  v: number;
  type: ChartKind;
  title?: string;
  unit?: string;
  height?: number;
  stack?: boolean;
  good?: "zero" | "nonzero";
  xTitle?: string;
  yTitle?: string;
  xUnit?: string;
  marksX?: ChartMark[];
  marksY?: ChartMark[];
  levels?: number[];
  series: { id: string; points: ChartPoint[] }[];
}

export interface ValueSpec {
  v: number;
  label?: string;
  value: number | string | null;
  fmt?: string;
  text: string;
  delta?: number;
}

// ---------------------------------------------------------------- block specs

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function optStr(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function optNum(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function marks(v: unknown): ChartMark[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: ChartMark[] = [];
  for (const m of v) {
    if (typeof m === "number" && Number.isFinite(m)) out.push({ at: m });
    else if (isRecord(m) && typeof m.at === "number" && Number.isFinite(m.at))
      out.push({ at: m.at, label: optStr(m.label) });
  }
  return out.length ? out : undefined;
}

/** Parse the JSON body of a ```chart fence. Throws with a readable message when it is not a chart spec. */
export function parseChartSpec(json: string): ChartSpec {
  const raw: unknown = JSON.parse(json);
  if (!isRecord(raw)) throw new Error("chart spec is not an object");
  const type = raw.type;
  if (typeof type !== "string" || !(CHART_KINDS as readonly string[]).includes(type))
    throw new Error(`unknown chart type: ${String(type)}`);
  if (!Array.isArray(raw.series)) throw new Error("chart spec has no series");
  const series: ChartSpec["series"] = [];
  for (const s of raw.series) {
    if (!isRecord(s) || !Array.isArray(s.points)) continue;
    const points: ChartPoint[] = [];
    for (const p of s.points) {
      if (!Array.isArray(p)) continue;
      points.push(p.map((x) => (typeof x === "number" || typeof x === "string" ? x : null)));
    }
    series.push({ id: String(s.id ?? ""), points });
  }
  return {
    v: optNum(raw.v) ?? 1,
    type: type as ChartKind,
    title: optStr(raw.title),
    unit: optStr(raw.unit),
    height: optNum(raw.height),
    stack: raw.stack === true,
    good: raw.good === "zero" ? "zero" : raw.good === "nonzero" ? "nonzero" : undefined,
    xTitle: optStr(raw.xTitle),
    yTitle: optStr(raw.yTitle),
    xUnit: optStr(raw.xUnit),
    marksX: marks(raw.marksX),
    marksY: marks(raw.marksY),
    levels: Array.isArray(raw.levels) ? raw.levels.filter((n): n is number => typeof n === "number") : undefined,
    series,
  };
}

/** Parse the JSON body of a ```value fence. */
export function parseValueSpec(json: string): ValueSpec {
  const raw: unknown = JSON.parse(json);
  if (!isRecord(raw)) throw new Error("value spec is not an object");
  const value = typeof raw.value === "number" || typeof raw.value === "string" ? raw.value : null;
  return {
    v: optNum(raw.v) ?? 1,
    label: optStr(raw.label),
    value,
    fmt: optStr(raw.fmt),
    text: optStr(raw.text) ?? (value === null ? "" : String(value)),
    delta: optNum(raw.delta),
  };
}

// ---------------------------------------------------------------- blocks

const FENCE = /^ {0,3}(`{3,}|~{3,})\s*([^`\s]*)[^`]*$/;
const HR = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/;
const QUOTE = /^ {0,3}>/;
const LIST_ITEM = /^( {0,3})([-*+]|\d{1,9}[.)])([ \t]+|$)(.*)$/;
const TABLE_DELIM = /^ {0,3}\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;
const CALLOUT = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\][ \t]*$/i;

function isBlank(line: string): boolean {
  return line.trim() === "";
}

function isTableStart(lines: string[], i: number): boolean {
  const head = lines[i];
  const delim = lines[i + 1];
  return head !== undefined && delim !== undefined && head.includes("|") && TABLE_DELIM.test(delim) && delim.includes("-");
}

function startsBlock(lines: string[], i: number): boolean {
  const line = lines[i] ?? "";
  return FENCE.test(line) || HR.test(line) || HEADING.test(line) || QUOTE.test(line) || LIST_ITEM.test(line) || isTableStart(lines, i);
}

/** Split a table row on unescaped pipes outside code spans; keeps backslash escapes for the inline parser. */
export function splitRow(line: string): string[] {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const cells: string[] = [];
  let cur = "";
  let tick = 0;
  for (let k = 0; k < s.length; k += 1) {
    const ch = s[k];
    if (ch === "\\" && k + 1 < s.length) {
      cur += ch + s[k + 1];
      k += 1;
    } else if (ch === "`") {
      let n = 1;
      while (s[k + n] === "`") n += 1;
      tick = tick === 0 ? n : tick === n ? 0 : tick;
      cur += "`".repeat(n);
      k += n - 1;
    } else if (ch === "|" && tick === 0) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function fenceBlock(lang: string, text: string): Block {
  if (lang === "chart" || lang === "value") {
    try {
      return lang === "chart" ? { t: "chart", spec: parseChartSpec(text) } : { t: "value", spec: parseValueSpec(text) };
    } catch (e) {
      return { t: "badBlock", lang, text, error: e instanceof Error ? e.message : String(e) };
    }
  }
  return { t: "code", lang, text };
}

function indentOf(line: string): number {
  let n = 0;
  for (const ch of line) {
    if (ch === " ") n += 1;
    else if (ch === "\t") n += 4 - (n % 4);
    else break;
  }
  return n;
}

function dedent(line: string, n: number): string {
  let removed = 0;
  let k = 0;
  while (k < line.length && removed < n && (line[k] === " " || line[k] === "\t")) {
    removed += line[k] === "\t" ? 4 - (removed % 4) : 1;
    k += 1;
  }
  return line.slice(k);
}

function parseLines(lines: string[], depth: number): Block[] {
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    if (isBlank(line)) {
      i += 1;
      continue;
    }

    const fence = FENCE.exec(line);
    if (fence) {
      const marker = fence[1] ?? "```";
      const lang = (fence[2] ?? "").toLowerCase();
      const body: string[] = [];
      i += 1;
      while (i < lines.length) {
        const l = lines[i] ?? "";
        const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(l);
        if (close && close[1]![0] === marker[0] && close[1]!.length >= marker.length) break;
        body.push(l);
        i += 1;
      }
      i += 1; // closing fence (or end of input)
      out.push(fenceBlock(lang, body.join("\n")));
      continue;
    }

    if (HR.test(line)) {
      out.push({ t: "hr" });
      i += 1;
      continue;
    }

    const heading = HEADING.exec(line);
    if (heading) {
      out.push({ t: "heading", level: heading[1]!.length, text: (heading[2] ?? "").trim() });
      i += 1;
      continue;
    }

    if (QUOTE.test(line)) {
      const inner: string[] = [];
      while (i < lines.length && QUOTE.test(lines[i] ?? "")) {
        inner.push((lines[i] ?? "").replace(/^ {0,3}> ?/, ""));
        i += 1;
      }
      const first = (inner[0] ?? "").trim();
      const callout = CALLOUT.exec(first);
      if (callout && depth < 8) {
        const tag = callout[1]!.toUpperCase();
        const level: CalloutLevel = tag === "CAUTION" ? "error" : tag === "WARNING" ? "warn" : "info";
        out.push({ t: "callout", level, blocks: parseLines(inner.slice(1), depth + 1) });
      } else {
        out.push({ t: "quote", blocks: depth < 8 ? parseLines(inner, depth + 1) : [{ t: "para", text: inner.join("\n") }] });
      }
      continue;
    }

    if (isTableStart(lines, i)) {
      const head = splitRow(line);
      const align: Align[] = splitRow(lines[i + 1] ?? "").map((c) => {
        const l = c.startsWith(":");
        const r = c.endsWith(":");
        return l && r ? "center" : r ? "right" : l ? "left" : null;
      });
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && !isBlank(lines[i] ?? "") && (lines[i] ?? "").includes("|")) {
        const cells = splitRow(lines[i] ?? "");
        // Normalise the cell count to the header like GFM does.
        rows.push(head.map((_, k) => cells[k] ?? ""));
        i += 1;
      }
      out.push({ t: "table", align: head.map((_, k) => align[k] ?? null), head, rows });
      continue;
    }

    const item = LIST_ITEM.exec(line);
    if (item && depth < 8) {
      const ordered = /\d/.test(item[2]!);
      const start = ordered ? Number.parseInt(item[2]!, 10) : 1;
      const items: Block[][] = [];
      let tight = true;
      while (i < lines.length) {
        const m = LIST_ITEM.exec(lines[i] ?? "");
        if (!m || /\d/.test(m[2]!) !== ordered) break;
        const contentIndent = m[1]!.length + m[2]!.length + Math.min(Math.max((m[3] ?? "").length, 1), 4);
        const body: string[] = [m[4] ?? ""];
        i += 1;
        while (i < lines.length) {
          const l = lines[i] ?? "";
          if (isBlank(l)) {
            // A blank line continues the item only if the next content is indented into it.
            let j = i + 1;
            while (j < lines.length && isBlank(lines[j] ?? "")) j += 1;
            if (j < lines.length && indentOf(lines[j] ?? "") >= contentIndent) {
              for (; i < j; i += 1) body.push("");
              tight = false;
              continue;
            }
            break;
          }
          if (indentOf(l) >= contentIndent) {
            body.push(dedent(l, contentIndent));
            i += 1;
            continue;
          }
          // Lazy paragraph continuation: plain text that does not start another block.
          if (!startsBlock(lines, i) && body.length > 0 && !isBlank(body[body.length - 1] ?? "")) {
            body.push(l.trim());
            i += 1;
            continue;
          }
          break;
        }
        items.push(parseLines(body, depth + 1));
        // Blank lines between items make the list loose.
        let j = i;
        while (j < lines.length && isBlank(lines[j] ?? "")) j += 1;
        if (j > i && j < lines.length && LIST_ITEM.test(lines[j] ?? "")) {
          const next = LIST_ITEM.exec(lines[j] ?? "")!;
          if (/\d/.test(next[2]!) === ordered) {
            tight = false;
            i = j;
          }
        }
      }
      out.push({ t: "list", ordered, start, tight, items });
      continue;
    }

    // Paragraph
    const para: string[] = [line.trim()];
    i += 1;
    while (i < lines.length && !isBlank(lines[i] ?? "") && !startsBlock(lines, i)) {
      // Keep trailing double-space markers for hard breaks.
      para.push((lines[i] ?? "").replace(/^[ \t]+/, ""));
      i += 1;
    }
    out.push({ t: "para", text: para.join("\n") });
  }
  return out;
}

export function parseMarkdown(src: string): Block[] {
  return parseLines(src.replace(/\r\n?/g, "\n").split("\n"), 0);
}

// ---------------------------------------------------------------- inline

const PUNCT = /[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/;

/** Only absolute http(s) links and in-app hash links are allowed; everything else renders as text. */
export function safeHref(raw: string): string | null {
  const href = raw.trim();
  if (/^https?:\/\/[^\s]+$/i.test(href)) return href;
  if (/^#[^\s]*$/.test(href)) return href;
  return null;
}

function findClose(s: string, from: number, delim: string): number {
  for (let k = from; k <= s.length - delim.length; k += 1) {
    if (s[k] === "\\") {
      k += 1;
      continue;
    }
    if (s[k] === "`") {
      // Skip code spans so delimiters inside them do not close emphasis.
      let n = 1;
      while (s[k + n] === "`") n += 1;
      const end = s.indexOf("`".repeat(n), k + n);
      if (end >= 0) {
        k = end + n - 1;
        continue;
      }
    }
    if (s.startsWith(delim, k) && k > from) {
      if (delim.length === 1 && s[k + 1] === delim) {
        k += 1; // part of a longer run, e.g. "**" when looking for "*"
        continue;
      }
      if (delim[0] === "_" && /[\p{L}\p{N}]/u.test(s[k + delim.length] ?? "")) continue;
      return k;
    }
  }
  return -1;
}

export function parseInline(s: string, depth = 0): Inline[] {
  const out: Inline[] = [];
  let text = "";
  const flush = () => {
    if (text) out.push({ t: "text", v: text });
    text = "";
  };
  let k = 0;
  while (k < s.length) {
    const ch = s[k]!;
    if (ch === "\\") {
      const next = s[k + 1];
      if (next === "\n") {
        flush();
        out.push({ t: "br" });
        k += 2;
        continue;
      }
      if (next !== undefined && PUNCT.test(next)) {
        text += next;
        k += 2;
        continue;
      }
      text += ch;
      k += 1;
      continue;
    }
    if (ch === "\n") {
      if (/ {2,}$/.test(text)) {
        text = text.replace(/ +$/, "");
        flush();
        out.push({ t: "br" });
      } else {
        text += " ";
      }
      k += 1;
      continue;
    }
    if (ch === "`") {
      let n = 1;
      while (s[k + n] === "`") n += 1;
      const ticks = "`".repeat(n);
      const end = s.indexOf(ticks, k + n);
      if (end >= 0 && s[end + n] !== "`") {
        flush();
        let code = s.slice(k + n, end).replace(/\n/g, " ");
        if (code.length > 2 && code.startsWith(" ") && code.endsWith(" ")) code = code.slice(1, -1);
        out.push({ t: "code", v: code });
        k = end + n;
        continue;
      }
      text += ticks;
      k += n;
      continue;
    }
    if (depth < 8 && (ch === "*" || ch === "_" || ch === "~")) {
      const double = s[k + 1] === ch;
      const prevWord = /[\p{L}\p{N}]/u.test(s[k - 1] ?? "");
      const nextSpace = /\s/.test(s[k + (double ? 2 : 1)] ?? " ");
      if (!(ch === "_" && prevWord) && !nextSpace && (ch !== "~" || double)) {
        const delim = double ? ch + ch : ch;
        const end = findClose(s, k + delim.length, delim);
        if (end > k + delim.length - 1 && !/\s/.test(s[end - 1] ?? " ")) {
          flush();
          const c = parseInline(s.slice(k + delim.length, end), depth + 1);
          out.push(ch === "~" ? { t: "del", c } : double ? { t: "strong", c } : { t: "em", c });
          k = end + delim.length;
          continue;
        }
      }
      text += double ? ch + ch : ch;
      k += double ? 2 : 1;
      continue;
    }
    if (ch === "[" && depth < 8) {
      const close = findBracket(s, k);
      if (close > 0 && s[close + 1] === "(") {
        // Destinations may contain balanced parentheses.
        let end = -1;
        for (let j = close + 2, open = 0; j < s.length; j += 1) {
          if (s[j] === "(") open += 1;
          else if (s[j] === ")" && open-- === 0) {
            end = j;
            break;
          }
        }
        if (end > 0) {
          const label = s.slice(k + 1, close);
          const target = s.slice(close + 2, end).trim().split(/\s+/)[0] ?? "";
          const href = safeHref(target.replace(/^<|>$/g, ""));
          flush();
          const c = parseInline(label, depth + 1);
          if (href) out.push({ t: "link", href, c });
          else out.push(...c);
          k = end + 1;
          continue;
        }
      }
    }
    if (ch === "<") {
      const auto = /^<(https?:\/\/[^\s<>]+)>/i.exec(s.slice(k));
      if (auto) {
        flush();
        out.push({ t: "link", href: auto[1]!, c: [{ t: "text", v: auto[1]! }] });
        k += auto[0].length;
        continue;
      }
    }
    text += ch;
    k += 1;
  }
  flush();
  return out;
}

function findBracket(s: string, open: number): number {
  let depth = 0;
  for (let k = open; k < s.length; k += 1) {
    const ch = s[k];
    if (ch === "\\") {
      k += 1;
    } else if (ch === "[") {
      depth += 1;
    } else if (ch === "]") {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

/** Plain text of inline markdown, used for headings ids and accessible labels. */
export function inlineText(nodes: Inline[]): string {
  return nodes
    .map((n) => (n.t === "text" || n.t === "code" ? n.v : n.t === "br" ? " " : inlineText(n.c)))
    .join("");
}
