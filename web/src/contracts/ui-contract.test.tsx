// SPDX-License-Identifier: AGPL-3.0-only

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { ToastProvider } from "../components/ui/Toast";
import { BUTTON_LABELS, canAccessSettings, getVisiblePillars, getVisibleSettingsPages, UI_CONTRACT } from "./index";
import { inviteToken, isRouteAllowed, navigate, parseHash } from "../router/hashRouter";
import { ROUTE_COMPONENTS, VIEW_TITLES } from "../router/routes";
import { ALL_SETTINGS_PAGES, SettingsLayout } from "../features/settings/SettingsLayout";
import { checkLockfileLicenses, checkSpdxAndCdn, isLicenseExprAllowed } from "../../scripts/check-web-policy.mjs";

describe("ui-contract completeness lock (PR9)", () => {
  it("preserves sidebar order and registers every navigation and utility view", () => {
    expect(UI_CONTRACT.pillars.map((p) => p.id)).toEqual(["primary", "operations", "automation", "admin"]);
    expect(UI_CONTRACT.pillars.map((p) => p.items.map((i) => i.view))).toEqual([
      ["overview", "hosts", "approvals", "requests"],
      ["ask", "incidents", "pages"],
      ["runs", "schedules", "action-logs", "groups", "functions", "books", "flows"],
      ["mcp", "users", "settings", "audit", "server-log", "vgent-log", "database"],
    ]);
    const allViews = [...UI_CONTRACT.pillars.flatMap((p) => p.items.map((i) => i.view)), ...UI_CONTRACT.utilityViews];
    expect(allViews).toHaveLength(24);
    for (const view of allViews) {
      expect(Object.hasOwn(ROUTE_COMPONENTS, view), `Missing ROUTE_COMPONENTS entry for view "${view}"`).toBe(true);
      expect(VIEW_TITLES[view], `Missing VIEW_TITLES entry for view "${view}"`).toBeTruthy();
    }
  });

  it("maps all 12 settings pages across 5 groups to real SettingsLayout page components", () => {
    expect(UI_CONTRACT.settingsPages).toHaveLength(5);
    const keys = UI_CONTRACT.settingsPages.flatMap((g) => g.items.map((i) => i.key));
    expect(keys).toHaveLength(12);
    for (const key of keys) {
      expect(ALL_SETTINGS_PAGES[key], `Missing SettingsLayout component for settings page "${key}"`).toBeDefined();
    }
  });

  it("resolves every backend deep-link alias to a registered route component", () => {
    const deepLinks: Array<[string, string, string[]]> = [
      ["#approvals/42", "approvals", ["42"]],
      ["#requests/deploy/abc", "requests", ["deploy", "abc"]],
      ["#requests/function/99", "requests", ["function", "99"]],
      ["#decisions", "decisions", []],
      ["#decisions/proposals", "decisions", ["proposals"]],
      ["#settings/proposals", "settings", ["proposals"]],
      ["#settings/notifications", "settings", ["notifications"]],
      ["#settings/llm", "settings", ["ai"]],
      ["#settings/alert", "settings", ["event"]],
      ["#runs/exec/ex-1", "runs", ["exec", "ex-1"]],
      ["#runs/flow/fl-1", "runs", ["flow", "fl-1"]],
      ["#hosts/vid-1", "hosts", ["vid-1"]],
      ["#hosts/inspect/vid-1", "hosts", ["inspect", "vid-1"]],
      ["#help/start", "help", ["start"]],
      ["#account/notifications", "account", ["notifications"]],
    ];
    for (const [hash, expectedView, expectedSegments] of deepLinks) {
      const parsed = parseHash(hash);
      expect(parsed.view, `hash ${hash}`).toBe(expectedView);
      expect(parsed.segments, `hash ${hash}`).toEqual(expectedSegments);
      expect(Object.hasOwn(ROUTE_COMPONENTS, parsed.view), `route for ${hash}`).toBe(true);
    }
  });

  it("opens every link vserv sends on a registered route", () => {
    expect(UI_CONTRACT.serverDeepLinks.length).toBeGreaterThan(0);
    for (const { link, view } of UI_CONTRACT.serverDeepLinks) {
      const hash = `#${link.replace(/\{(\w+)\}/g, "$1-1")}`;
      if (view === "invite") {
        // Invites open before sign-in, outside the routed views.
        expect(inviteToken(hash), hash).toBe("token-1");
        continue;
      }
      const parsed = parseHash(hash);
      expect(parsed.view, hash).toBe(view);
      expect(Object.hasOwn(ROUTE_COMPONENTS, parsed.view), `route for ${hash}`).toBe(true);
      expect(parsed.segments, hash).toHaveLength(link.split("/").length - 1);
    }
  });

  it("replaces the legacy LLM hash without adding a history entry", () => {
    const { href } = window.location;
    const { state } = window.history;
    const client = new QueryClient();
    const get = vi.spyOn(api, "get").mockReturnValue(new Promise(() => {}));
    let view: ReturnType<typeof render> | undefined;
    try {
      navigate("settings/llm", true);
      const length = window.history.length;
      const me = {
        username: "admin", permissions: ["settings.manage"], roles: [], role: "admin",
        decide_max: "", csrf: "", welcome_seen: true, vgent_port: 7800,
      };
      view = render(
        <QueryClientProvider client={client}>
          <ToastProvider><SettingsLayout me={me} route={parseHash(window.location.hash)} /></ToastProvider>
        </QueryClientProvider>,
      );
      expect(window.location.hash).toBe("#settings/ai");
      expect(window.history.length).toBe(length);
    } finally {
      view?.unmount();
      get.mockRestore();
      client.clear();
      window.history.replaceState(state, "", href);
    }
  });

  it("keeps Connections scoped to permitted children and exposes line proposals in Decisions", () => {
    const connections = getVisibleSettingsPages(["settings.manage"]).find((g) => g.group === "Connections");
    expect(connections?.items.map((i) => i.key)).toEqual(["chat"]);
    expect(getVisibleSettingsPages(["lines.manage"]).flatMap((g) => g.items.map((i) => i.key))).toEqual([
      "lines",
      "proposals",
    ]);
    expect(getVisiblePillars(["lines.manage"]).flatMap((p) => p.items.map((i) => i.view))).toEqual(
      expect.arrayContaining(["approvals", "settings"]),
    );
    expect(isRouteAllowed("decisions", ["lines.manage"])).toBe(true);
    expect(isRouteAllowed("requests", ["lines.manage"])).toBe(false);
    expect(isRouteAllowed("decisions", ["deploy.request"])).toBe(true);
    expect(isRouteAllowed("approvals", ["deploy.request"])).toBe(false);
    expect(UI_CONTRACT.utilityViews).not.toContain("invite");
    expect(parseHash("#settings/alert").segments).toEqual(["event"]);
    expect(parseHash("#requests/deploy/a%252Fb").segments.at(-1)).toBe("a%2Fb");
  });

  it("pushes real changes once and replaces canonical routes", () => {
    navigate("overview", true);
    const length = window.history.length;
    navigate("help");
    navigate("#help");
    navigate("help/start", true);
    expect(window.history.length).toBe(length + 1);
    for (const target of ["help/approval", "account/password", "settings/lines", "settings/limits"]) navigate(target);
    expect(window.history.length).toBe(length + 5);
  });

  it("includes all 6 backend-referenced button labels", () => {
    const labels = new Set(UI_CONTRACT.requiredButtonLabels.map((x) => x.label));
    for (const label of Object.values(BUTTON_LABELS)) {
      expect(labels.has(label)).toBe(true);
    }
  });

  it("derives settings visibility and hides empty pillars for viewer role", () => {
    const viewerPerms = ["view", "notify.self"];
    expect(canAccessSettings(viewerPerms)).toBe(false);
    expect(getVisibleSettingsPages(viewerPerms)).toHaveLength(0);
    const pillars = getVisiblePillars(viewerPerms);
    expect(pillars.map((p) => p.id)).toEqual(["primary", "operations", "automation"]);
    const views = pillars.flatMap((p) => p.items.map((i) => i.view));
    for (const view of ["approvals", "requests", "incidents", "mcp", "users", "settings", "audit", "decisions"]) {
      expect(views).not.toContain(view);
      expect(isRouteAllowed(view, viewerPerms)).toBe(false);
    }
  });

  it("rejects copyleft licenses and missing SPDX headers in policy verifier", () => {
    expect(isLicenseExprAllowed("MIT")).toBe(true);
    expect(isLicenseExprAllowed("Apache-2.0 OR MIT")).toBe(true);
    expect(isLicenseExprAllowed("OFL-1.1")).toBe(true);
    expect(isLicenseExprAllowed("GPL-3.0-only")).toBe(false);
    expect(isLicenseExprAllowed("MIT AND GPL-3.0-only")).toBe(false);
    expect(isLicenseExprAllowed("")).toBe(false);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "virca-policy-test-"));
    try {
      const fakeLock = path.join(tmp, "package-lock.json");
      fs.writeFileSync(
        fakeLock,
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "test" },
            "node_modules/good": { version: "1.0.0", license: "MIT" },
            "node_modules/bad": { version: "1.0.0", license: "GPL-3.0-only" },
          },
        }),
      );
      const lic = checkLockfileLicenses(fakeLock, tmp);
      expect(lic.violations).toHaveLength(1);
      expect(lic.violations[0]).toContain("GPL-3.0-only");

      fs.mkdirSync(path.join(tmp, "web", "src"), { recursive: true });
      fs.writeFileSync(path.join(tmp, "web", "src", "missing.ts"), "export const x = 1;\n");
      const spdx = checkSpdxAndCdn(path.join(tmp, "web"));
      expect(spdx.violations.some((v) => v.includes("missing.ts"))).toBe(true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("Radix policy gate", () => {
  // Joined from parts so this file does not match the checker's own scan.
  const RADIX_PKG = "@radix-" + "ui/react-dialog";
  const RADIX_BARE = "radix" + "-ui";
  const RADIX_VAR = "--radix" + "-popover-trigger-width";
  const TS_HEADER = "// SPDX-License-Identifier: AGPL-3.0-only\n";
  const CSS_HEADER = "/* SPDX-License-Identifier: AGPL-3.0-only */\n";
  const CHECKER = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../../scripts/check-web-policy.mjs",
  );

  /** Runs the real checker CLI in a clean fixture repo with `files` (paths from the repo root) on top. */
  function runPolicy(files: Record<string, string> = {}) {
    // The checker only runs as main when its argv path equals its real path; macOS's tmpdir is a symlink.
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "virca-radix-policy-")));
    try {
      const fixture: Record<string, string> = {
        "web/package.json": JSON.stringify({ name: "web", dependencies: { react: "^19.0.0" } }),
        "web/package-lock.json": JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "web", dependencies: { react: "^19.0.0" } },
            "node_modules/react": { version: "19.0.0", license: "MIT" },
          },
        }),
        "web/src/clean.tsx": `${TS_HEADER}export const radixFree = true;\n`,
        "web/src/clean.css": `${CSS_HEADER}.a { width: var(--trigger-width); }\n`,
        "web/index.html": '<!doctype html>\n<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n<script type="module" src="/src/main.tsx"></script>\n',
        "web/tsconfig.json": '{\n  // Comments are valid here.\n  "compilerOptions": { "strict": true }\n}\n',
        "web/public/favicon.svg": '<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n<svg xmlns="http://www.w3.org/2000/svg" />\n',
        "packages/virca-ui/package.json": JSON.stringify({ name: "@virca/ui", peerDependencies: { react: "^19.0.0" } }),
        "packages/virca-ui/src/index.ts": `${TS_HEADER}export {};\n`,
        "web/scripts/check-web-policy.mjs": fs.readFileSync(CHECKER, "utf8"),
        ...files,
      };
      for (const [rel, text] of Object.entries(fixture)) {
        const file = path.join(root, rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, text);
      }
      const run = spawnSync(process.execPath, [path.join(root, "web/scripts/check-web-policy.mjs")], { encoding: "utf8" });
      return { status: run.status, stdout: run.stdout, stderr: run.stderr };
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }

  it("passes a clean fixture and reports zero references", () => {
    const run = runPolicy();
    expect(run.stderr).toBe("");
    expect(run.status).toBe(0);
    expect(run.stdout).toContain("Radix references: 0");
  });

  it("ignores prose and other packages that only contain the unscoped name", () => {
    const run = runPolicy({
      "web/src/prose.ts": `${TS_HEADER}// Replaces ${RADIX_BARE} primitives.\nimport "my-${RADIX_BARE}-kit";\nimport "${RADIX_BARE}x";\n`,
    });
    expect(run.stderr).toBe("");
    expect(run.status).toBe(0);
    expect(run.stdout).toContain("Radix references: 0");
  });

  it.each([
    ["a direct import", "web/src/bad.tsx", `${TS_HEADER}import * as D from "${RADIX_PKG}";\n`, "src/bad.tsx:2:"],
    ["a type import", "web/src/bad.ts", `${TS_HEADER}import type { X } from "${RADIX_PKG}";\n`, "src/bad.ts:2:"],
    ["a re-export in the shared package", "packages/virca-ui/src/bad.ts", `${TS_HEADER}export * from "${RADIX_PKG}";\n`, "../packages/virca-ui/src/bad.ts:2:"],
    ["a side-effect import in a config", "web/vite.config.ts", `${TS_HEADER}import "${RADIX_PKG}";\n`, "vite.config.ts:2:"],
    ["an unscoped import in a test config", "web/vitest.config.ts", `${TS_HEADER}import "${RADIX_BARE}";\n`, "vitest.config.ts:2:"],
    ["a require in a script", "web/scripts/bad.cjs", `${TS_HEADER}require("${RADIX_PKG}");\n`, "scripts/bad.cjs:2:"],
    ["a dynamic import", "web/src/bad.ts", `${TS_HEADER}\nexport const d = () => import("${RADIX_PKG}");\n`, "src/bad.ts:3:"],
    ["a CSS variable", "web/src/bad.css", `${CSS_HEADER}.a { width: var(${RADIX_VAR}); }\n`, "src/bad.css:2:"],
    ["an unscoped import", "web/src/bad.tsx", `${TS_HEADER}import { Dialog } from "${RADIX_BARE}";\n`, "src/bad.tsx:2:"],
    ["an unscoped subpath import", "web/src/bad.ts", `${TS_HEADER}import '${RADIX_BARE}/internal';\n`, "src/bad.ts:2:"],
    ["an unscoped script URL in index.html", "web/index.html", `<!doctype html>\n<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n<script src="/vendor/${RADIX_BARE}/index.js"></script>\n`, "index.html:3:"],
    ["a CSS variable in index.html", "web/index.html", `<!doctype html>\n<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n<p style="width: var(${RADIX_VAR})"></p>\n`, "index.html:3:"],
    ["a scoped path in tsconfig.json", "web/tsconfig.json", `{\n  // Alias\n  "compilerOptions": { "paths": { "dialog": ["./node_modules/${RADIX_PKG}"] } }\n}\n`, "tsconfig.json:3:"],
    ["an unscoped type in tsconfig.json", "web/tsconfig.json", `{\n  "compilerOptions": { "types": ["${RADIX_BARE}"] }\n}\n`, "tsconfig.json:2:"],
    ["a script under public", "web/public/vendor/bad.js", `${TS_HEADER}import("${RADIX_BARE}");\n`, "public/vendor/bad.js:2:"],
  ])("rejects %s with its file and line", (_name, file, text, where) => {
    const run = runPolicy({ [file]: text });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("Web policy failed (1 violation(s)):");
    expect(run.stderr).toContain(`- ${where} forbidden Radix reference`);
  });

  it.each([
    [
      "a web package.json dependency",
      "web/package.json",
      { devDependencies: { [RADIX_PKG]: "^1.1.6" } },
      `package.json: forbidden Radix reference at $["devDependencies"]["${RADIX_PKG}"]`,
    ],
    [
      "an unscoped web package.json dependency",
      "web/package.json",
      { dependencies: { [RADIX_BARE]: "^1.4.0" } },
      `package.json: forbidden Radix reference at $["dependencies"]["${RADIX_BARE}"]`,
    ],
    [
      "an unscoped npm alias in package.json",
      "web/package.json",
      { dependencies: { dialog: `npm:${RADIX_BARE}@^1.4.0` } },
      `package.json: forbidden Radix reference at $["dependencies"]["dialog"]`,
    ],
    [
      "an unscoped package-lock.json package",
      "web/package-lock.json",
      { packages: { [`node_modules/${RADIX_BARE}`]: { version: "1.4.0", license: "MIT" } } },
      `package-lock.json: forbidden Radix reference at $["packages"]["node_modules/${RADIX_BARE}"]`,
    ],
    [
      "an npm alias in the shared package.json",
      "packages/virca-ui/package.json",
      { peerDependencies: { dialog: `npm:${RADIX_PKG}@^1.1.6` } },
      `../packages/virca-ui/package.json: forbidden Radix reference at $["peerDependencies"]["dialog"]`,
    ],
    [
      "a package-lock.json package",
      "web/package-lock.json",
      { packages: { [`node_modules/${RADIX_PKG}`]: { version: "1.1.6", license: "MIT" } } },
      `package-lock.json: forbidden Radix reference at $["packages"]["node_modules/${RADIX_PKG}"]`,
    ],
    [
      "a transitive package-lock.json dependency",
      "web/package-lock.json",
      { packages: { "node_modules/x": { version: "1.0.0", license: "MIT", dependencies: { [RADIX_PKG]: "^1.1.6" } } } },
      `package-lock.json: forbidden Radix reference at $["packages"]["node_modules/x"]["dependencies"]["${RADIX_PKG}"]`,
    ],
  ])("rejects %s with its JSON path", (_name, file, json, where) => {
    const run = runPolicy({ [file]: JSON.stringify(json) });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("Web policy failed (1 violation(s)):");
    expect(run.stderr).toContain(`- ${where}`);
  });
});
