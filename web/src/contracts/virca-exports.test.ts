// SPDX-License-Identifier: AGPL-3.0-only

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, expectTypeOf, it } from "vitest";
import * as root from "@virca/ui";
import * as components from "@virca/ui/components";
import * as icons from "@virca/ui/icons";
import * as theme from "@virca/ui/theme";
import type * as R from "@virca/ui";
import type * as C from "@virca/ui/components";
import type * as I from "@virca/ui/icons";
import type * as T from "@virca/ui/theme";

const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/virca-ui");
const manifest = JSON.parse(fs.readFileSync(path.join(PKG, "package.json"), "utf8")) as { exports: Record<string, string> };
const target = (key: string) => {
  const t = manifest.exports[key];
  if (!t) throw new Error(`@virca/ui does not export ${key}`);
  return path.resolve(PKG, t);
};
/** The `@import`s of a stylesheet, outside comments, in either quote style. */
const cssImports = (key: string) =>
  [...fs.readFileSync(target(key), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/@import\s+["']([^"']+)["']/g)]
    .map((m) => m[1]);

const THEME = [
  "Theme", "vircaTheme", "VIRCA_FONT_SANS", "VIRCA_FONT_MONO", "DEFAULT_THEME_STORAGE_KEY", "applyThemeToDocument",
  "bootThemeSync", "isResolvedThemeMode", "readStoredTheme", "readSystemPrefersDark", "resolveInitialTheme",
  "writeStoredTheme",
];
const ICONS = ["VircaSymbol", "VircaBrand", "SeverityGlyph", "SeverityBadge", "isHighRiskSeverity", "normalizeSeverity"];
const COMPONENTS = [
  "AstryxButton", "AstryxTab", "AstryxTabList", "AstryxTextInput",
  "SplitInboxLayout", "DetailPaneFrame", "QueueItem", "StickyActionBar", "KvGrid", "ApprovalStepper", "controlPlaneStyles",
  "SurfaceSection", "MetricStrip", "StatusTag", "DisclosurePanel",
  "VircaButton", "VircaTextInput", "VircaDialog", "VircaTabs", "VircaSegmented",
];

describe("@virca/ui public paths", () => {
  it("point at files that exist", () => {
    for (const key of Object.keys(manifest.exports)) expect(fs.existsSync(target(key)), key).toBe(true);
  });

  it("keep each CSS alias on the same file", () => {
    for (const [a, b] of [
      ["./tokens.css", "./styles/tokens.css"],
      ["./reset.css", "./styles/reset.css"],
      ["./fonts.css", "./styles/fonts.css"],
      ["./styles.css", "./styles/base.css"],
    ]) {
      expect(target(a), `${a} and ${b}`).toBe(target(b));
    }
    expect(path.basename(target("./styles.css"))).toBe("base.css");
  });

  it("make base.css the full stylesheet and tokens.css tokens only", () => {
    const base = cssImports("./styles.css").map((i) => path.resolve(path.dirname(target("./styles.css")), i));
    for (const key of ["./reset.css", "./fonts.css", "./tokens.css"]) expect(base, key).toContain(target(key));
    expect(cssImports("./styles.css")).toContain("@astryxdesign/core/astryx.css");
    expect(cssImports("./tokens.css")).toEqual([]);
  });

  it.each([
    ["@virca/ui/theme", theme, THEME],
    ["@virca/ui/icons", icons, ICONS],
    ["@virca/ui/components", components, COMPONENTS],
    ["@virca/ui", root, [...THEME, ...ICONS, ...COMPONENTS]],
  ] as const)("%s exports its documented values", (_, mod, names) => {
    const missing = names.filter((n) => (mod as Record<string, unknown>)[n] === undefined);
    expect(missing).toEqual([]);
  });

  // A type missing from a path fails `tsc` (npm run check) here; the root must re-export the same type.
  it("exports its documented types from the subpath and the root", () => {
    expectTypeOf<T.ResolvedThemeMode>().toEqualTypeOf<"light" | "dark">();
    expectTypeOf<T.ThemePreference>().toEqualTypeOf<"light" | "dark" | "system">();
    expectTypeOf<T.ThemeResolveInput>().toHaveProperty("storedTheme");
    expectTypeOf<R.ResolvedThemeMode>().toEqualTypeOf<T.ResolvedThemeMode>();
    expectTypeOf<R.ThemePreference>().toEqualTypeOf<T.ThemePreference>();
    expectTypeOf<R.ThemeResolveInput>().toEqualTypeOf<T.ThemeResolveInput>();

    expectTypeOf<I.VircaSeverity>().not.toBeAny();
    expectTypeOf<R.VircaSeverity>().toEqualTypeOf<I.VircaSeverity>();
    expectTypeOf<R.VircaSymbolSize>().toEqualTypeOf<I.VircaSymbolSize>();
    expectTypeOf<R.VircaSymbolProps>().toEqualTypeOf<I.VircaSymbolProps>();
    expectTypeOf<R.VircaBrandProps>().toEqualTypeOf<I.VircaBrandProps>();
    expectTypeOf<R.SeverityGlyphProps>().toEqualTypeOf<I.SeverityGlyphProps>();
    expectTypeOf<R.SeverityBadgeProps>().toEqualTypeOf<I.SeverityBadgeProps>();

    expectTypeOf<C.SurfaceSectionProps>().not.toBeAny();
    expectTypeOf<R.SurfaceSectionProps>().toEqualTypeOf<C.SurfaceSectionProps>();
    expectTypeOf<R.MetricStripProps>().toEqualTypeOf<C.MetricStripProps>();
    expectTypeOf<R.MetricStripItem>().toEqualTypeOf<C.MetricStripItem>();
    expectTypeOf<R.StatusTagProps>().toEqualTypeOf<C.StatusTagProps>();
    expectTypeOf<R.DisclosurePanelProps>().toEqualTypeOf<C.DisclosurePanelProps>();
    expectTypeOf<R.KvItem>().toEqualTypeOf<C.KvItem>();
    expectTypeOf<R.StepperItem>().toEqualTypeOf<C.StepperItem>();
    expectTypeOf<C.VircaButtonProps>().not.toBeAny();
    expectTypeOf<R.VircaButtonProps>().toEqualTypeOf<C.VircaButtonProps>();
    expectTypeOf<R.VircaButtonVariant>().toEqualTypeOf<C.VircaButtonVariant>();
    expectTypeOf<R.VircaTextInputProps>().toEqualTypeOf<C.VircaTextInputProps>();
    expectTypeOf<R.VircaDialogProps>().toEqualTypeOf<C.VircaDialogProps>();
    expectTypeOf<R.VircaTabsProps>().toEqualTypeOf<C.VircaTabsProps>();
    expectTypeOf<R.VircaTabsRole>().toEqualTypeOf<C.VircaTabsRole>();
    expectTypeOf<R.VircaNonTablistRole>().toEqualTypeOf<C.VircaNonTablistRole>();
    expectTypeOf<R.VircaTabItem>().toEqualTypeOf<C.VircaTabItem>();
    expectTypeOf<R.VircaTabPanelItem>().toEqualTypeOf<C.VircaTabPanelItem>();
    expectTypeOf<R.VircaSegmentedProps>().toEqualTypeOf<C.VircaSegmentedProps>();
    expectTypeOf<R.VircaSegmentedItem>().toEqualTypeOf<C.VircaSegmentedItem>();
    expectTypeOf<C.VircaTabItem>().toHaveProperty("panelId");
    expectTypeOf<Extract<C.VircaTabsProps, { role: "tablist" }>["items"][number]["panelId"]>().toEqualTypeOf<string>();
  });
});
