// SPDX-License-Identifier: AGPL-3.0-only

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { resolveThemeTokens } from "@astryxdesign/core/theme";
import { parseColor, type RGBA } from "@astryxdesign/core/utils";
import { bootThemeSync, vircaTheme } from "@virca/ui/theme";

const UI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/virca-ui/src");
const TOKENS_CSS = fs.readFileSync(path.join(UI, "theme/tokens.css"), "utf8");
const BASE_CSS = fs.readFileSync(path.join(UI, "styles/base.css"), "utf8");

type Mode = "light" | "dark";
const MODES: Mode[] = ["light", "dark"];

type StyleRule = { selectors: string[]; atRules: string[]; decls: Array<[string, string]> };

/** Style rules in source order, with the at-rules around each and its custom property declarations. */
function styleRules(css: string): StyleRule[] {
  const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const out: StyleRule[] = [];
  const stack: Array<{ prelude: string; rule?: StyleRule }> = [];
  let buf = "";
  let quote = "";
  const declare = () => {
    const rule = stack.at(-1)?.rule;
    const m = /^\s*(--[\w-]+)\s*:([\s\S]*)$/.exec(buf);
    if (rule && m) rule.decls.push([m[1], m[2].trim()]);
    buf = "";
  };
  for (const ch of text) {
    if (quote) {
      if (ch === quote) quote = "";
      buf += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      buf += ch;
    } else if (ch === "{") {
      const prelude = buf.trim();
      buf = "";
      if (prelude.startsWith("@")) {
        stack.push({ prelude });
      } else {
        const atRules = stack.filter((f) => !f.rule).map((f) => f.prelude);
        const rule = { selectors: prelude.split(",").map((s) => s.trim()), atRules, decls: [] };
        out.push(rule);
        stack.push({ prelude, rule });
      }
    } else if (ch === "}") {
      declare();
      if (!stack.pop()) throw new Error("unbalanced }");
    } else if (ch === ";") {
      declare();
    } else {
      buf += ch;
    }
  }
  if (stack.length || quote) throw new Error("unclosed block or string");
  return out;
}

/**
 * The specificity (x100 for classes, attributes and pseudo-classes) with which `selector` matches the
 * document root of a page in `mode` (`<html data-theme="mode">`, plus the `dark` class in dark
 * mode), or null when it does not match it.
 */
function rootSpecificity(selector: string, mode: Mode): number | null {
  const parts = selector.match(/:root|html|\.[\w-]+|\[[^\]]*\]/g) ?? [];
  if (parts.join("") !== selector) return null;
  let spec = 0;
  for (const part of parts) {
    if (part === "html") spec += 1;
    else if (part === ":root" || (mode === "dark" && part === ".dark")) spec += 100;
    else {
      const attr = /^\[\s*data-theme\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([\w-]+))\s*)?\]$/.exec(part);
      if (!attr || (attr[1] ?? attr[2] ?? attr[3] ?? mode) !== mode) return null;
      spec += 100;
    }
  }
  return spec;
}

/**
 * The custom properties the document root gets from `css` in `mode`: every matching rule outside
 * conditional at-rules (`@media`, `@supports`, `@container`), the higher specificity winning, then
 * the later rule. All rules of one file are compared as if in one cascade layer.
 */
function rootVars(css: string, mode: Mode): Map<string, string> {
  const won = new Map<string, { value: string; spec: number }>();
  for (const rule of styleRules(css)) {
    if (rule.atRules.some((a) => !a.startsWith("@layer"))) continue;
    const specs = rule.selectors.map((s) => rootSpecificity(s, mode)).filter((s): s is number => s !== null);
    if (!specs.length) continue;
    const spec = Math.max(...specs);
    for (const [name, value] of rule.decls) {
      const prev = won.get(name);
      if (!prev || spec >= prev.spec) won.set(name, { value, spec });
    }
  }
  return new Map([...won].map(([name, { value }]) => [name, value]));
}

/** The value of `name` with local `var(--x)` aliases resolved; missing names and cycles throw. */
function resolveVar(vars: Map<string, string>, name: string, seen: string[] = []): string {
  if (seen.includes(name)) throw new Error(`var cycle: ${[...seen, name].join(" -> ")}`);
  const value = vars.get(name);
  if (value === undefined) throw new Error(`undefined custom property ${name}`);
  return value.replace(/var\(\s*(--[\w-]+)\s*\)/g, (_, inner: string) => resolveVar(vars, inner, [...seen, name]));
}

const cssVars = (mode: Mode) => rootVars(TOKENS_CSS, mode);

function rgba(value: string, what: string): RGBA {
  const c = parseColor(value);
  if (!c) throw new Error(`${what}: not a color: ${value}`);
  return { r: Math.round(c.r), g: Math.round(c.g), b: Math.round(c.b), a: Math.round(c.a * 1000) / 1000 };
}

const cssColor = (mode: Mode, name: string) => rgba(resolveVar(cssVars(mode), name), `${mode} ${name}`);

/** Astryx token (without `--color-`) -> CSS custom property (without `--`). */
const SEMANTIC_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["accent", "accent"], ["icon-accent", "accent"],
  ["accent-muted", "accent-soft"],
  ["on-accent", "accent-fg"],
  ["text-accent", "accent-ink"],
  ["background-body", "bg-window"],
  ["background-surface", "bg-surface"], ["background-card", "bg-surface"], ["background-popover", "bg-surface"],
  ["background-muted", "bg-surface-2"],
  ["background-inverted", "ink-1"], ["text-primary", "ink-1"], ["icon-primary", "ink-1"],
  ["text-secondary", "ink-2"], ["icon-secondary", "ink-2"],
  ["text-gray", "ink-3"],
  ["icon-gray", "icon-muted"],
  ["text-disabled", "ink-disabled"], ["icon-disabled", "ink-disabled"],
  ["border", "line-default"],
  ["border-emphasized", "line-strong"], ["border-control", "line-strong"],
  ["warning", "warn"],
  ["warning-muted", "warn-soft"],
  ["on-warning", "warn-cta-ink"],
  ["text-yellow", "warn-ink"], ["text-warning", "warn-ink"], ["on-warning-muted", "warn-ink"],
  ["error", "major-cta-bg"],
  ["error-muted", "major-surface"],
  ["on-error", "major-cta-ink"],
  ["text-red", "major-ink"], ["text-error", "major-ink"], ["on-error-muted", "major-ink"],
  ["text-orange", "major-orange"],
  ["text-info", "info"], ["on-info-muted", "info"],
  ["text-success", "ok"], ["on-success-muted", "ok"], ["success", "ok"],
  ["info-muted", "info-soft"],
  ["success-muted", "ok-soft"],
];

function luminance({ r, g, b }: RGBA) {
  const [red, green, blue] = [r, g, b].map((channel) => {
    const c = channel / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

function contrast(a: RGBA, b: RGBA) {
  const [x, y] = [luminance(a), luminance(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

describe("tokens.css helpers", () => {
  it("resolve aliases and refuse missing names and cycles", () => {
    const vars = new Map([["--a", "var(--b)"], ["--b", "#fff"], ["--c", "var(--d)"], ["--d", "var(--c)"], ["--e", "var(--nope)"]]);
    expect(resolveVar(vars, "--a")).toBe("#fff");
    expect(() => resolveVar(vars, "--c")).toThrow(/cycle/);
    expect(() => resolveVar(vars, "--e")).toThrow(/undefined custom property --nope/);
  });

  it("read every rule that reaches the root, in cascade order", () => {
    const css = `
      /* :root { --a: comment; } */
      :root { --a: root; --b: root; --c: root; }
      :root, [data-theme="light"] { --b: light; }
      [data-theme="dark"] { --b: dark; --c: dark; }
      @layer base { [data-theme='dark'] { --d: "a;b{c}"; } }
      @media (prefers-reduced-motion: reduce) { :root { --a: motion; } }
      :root[data-theme=dark] { --c: strong; }
      [data-theme="dark"] { --c: weaker-but-later; }
      [data-density="compact"] { --a: compact; }
      :root .x, body { --a: not-root; }
    `;
    expect(Object.fromEntries(rootVars(css, "light"))).toEqual({ "--a": "root", "--b": "light", "--c": "root" });
    expect(Object.fromEntries(rootVars(css, "dark"))).toEqual({ "--a": "root", "--b": "dark", "--c": "strong", "--d": '"a;b{c}"' });
    expect(() => styleRules(":root { --a: 1;")).toThrow(/unclosed/);
  });
});

describe("the Astryx theme and tokens.css agree", () => {
  it("maps 42 semantic colors", () => expect(SEMANTIC_PAIRS).toHaveLength(42));

  it.each(MODES)("in %s mode", (mode) => {
    const tokens = resolveThemeTokens(vircaTheme, { mode });
    const mismatches: string[] = [];
    for (const [astryx, css] of SEMANTIC_PAIRS) {
      const token = tokens[`--color-${astryx}`];
      if (token === undefined) throw new Error(`vircaTheme has no --color-${astryx}`);
      const a = rgba(token, `--color-${astryx}`);
      const b = cssColor(mode, `--${css}`);
      if (JSON.stringify(a) !== JSON.stringify(b)) {
        mismatches.push(`${mode}: --color-${astryx} ${token} != --${css} ${resolveVar(cssVars(mode), `--${css}`)}`);
      }
    }
    expect(mismatches).toEqual([]);
  });

  it.each(MODES)("draws the %s select chevron in --icon-muted", (mode) => {
    const url = rootVars(BASE_CSS, mode).get("--select-chevron") ?? "";
    const svg = decodeURIComponent(url.replace(/^url\("data:image\/svg\+xml,/, "").replace(/"\)$/, ""));
    const strokes = [...svg.matchAll(/stroke='(#[0-9a-fA-F]{3,8})'/g)].map((m) => m[1]);
    expect(strokes.length, svg).toBeGreaterThan(0);
    for (const stroke of strokes) expect(rgba(stroke, "chevron stroke")).toEqual(cssColor(mode, "--icon-muted"));
  });

  it.each(MODES)("keeps every %s semantic ink legible (WCAG AA) on each opaque surface", (mode) => {
    const failures: string[] = [];
    for (const ink of ["--ink-1", "--ink-2", "--ink-3", "--ok", "--warn-ink", "--major-ink", "--accent-ink"]) {
      for (const bg of ["--bg-window", "--bg-surface", "--bg-surface-2"]) {
        const [fg, back] = [cssColor(mode, ink), cssColor(mode, bg)];
        expect(fg.a, `${mode} ${ink}`).toBe(1);
        expect(back.a, `${mode} ${bg}`).toBe(1);
        const ratio = contrast(fg, back);
        if (ratio < 4.5) failures.push(`${mode} ${ink} on ${bg}: ${ratio.toFixed(2)}`);
      }
    }
    expect(failures).toEqual([]);
  });
});

describe("bootThemeSync", () => {
  function boot(search: string, stored: string | null, systemDark: boolean) {
    const doc = document.implementation.createHTMLDocument("boot");
    const win = {
      location: { search },
      localStorage: { getItem: () => stored, setItem: () => {} },
      matchMedia: () => ({ matches: systemDark }),
    } as unknown as Window;
    const mode = bootThemeSync(doc, win);
    const root = doc.documentElement;
    return { mode, theme: root.dataset.theme, scheme: root.style.colorScheme, dark: root.classList.contains("dark") };
  }

  it.each([
    ["?theme=dark", null, false, "dark"],
    ["?theme=light", "dark", true, "light"],
    ["", "light", true, "light"],
    ["", "dark", false, "dark"],
    ["", null, true, "dark"],
    ["?theme=nope", null, false, "light"],
  ] as const)("search %j, stored %j, system dark %j -> %s", (search, stored, systemDark, want) => {
    expect(boot(search, stored, systemDark)).toEqual({ mode: want, theme: want, scheme: want, dark: want === "dark" });
  });
});
