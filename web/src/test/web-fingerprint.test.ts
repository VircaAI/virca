// SPDX-License-Identifier: AGPL-3.0-only

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { checkBinary, checkDist, inputsFingerprint, writeDistFingerprint } from "../../scripts/web-fingerprint.mjs";

const roots: string[] = [];

function write(file: string, text: string) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

// A throwaway repo layout: <root>/web and <root>/packages/virca-ui.
function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "virca-web-fp-"));
  roots.push(root);
  const web = path.join(root, "web");
  write(path.join(web, "index.html"), "<div id=root></div>");
  write(path.join(web, "package-lock.json"), "{}");
  write(path.join(web, "src", "main.tsx"), "export {};");
  write(path.join(root, "packages", "virca-ui", "src", "Button.tsx"), "export {};");
  write(path.join(web, "dist", "index.html"), '<script src="/assets/a.js"></script>');
  for (const f of ["a.js", "a.css", "font.woff2", "HelpPage.js"]) write(path.join(web, "dist", "assets", f), "1");
  const manifest = {
    "index.html": { file: "assets/a.js", isEntry: true, css: ["assets/a.css"], assets: ["assets/font.woff2"] },
    "src/HelpPage.tsx": { file: "assets/HelpPage.js", isDynamicEntry: true },
  };
  write(path.join(web, "dist", ".vite", "manifest.json"), JSON.stringify(manifest));
  return { root, web };
}

afterEach(() => {
  for (const r of roots.splice(0)) fs.rmSync(r, { recursive: true, force: true });
});

describe("web-fingerprint freshness guard", () => {
  it("accepts a dist written after the last source change", () => {
    const { web } = fixture();
    expect(checkDist(web).ok).toBe(false);
    writeDistFingerprint(web);
    expect(checkDist(web)).toMatchObject({ ok: true });
  });

  it("flags web/src, index.html, lockfile and packages/virca-ui edits as stale", () => {
    const { root, web } = fixture();
    for (const file of [
      path.join(web, "src", "main.tsx"),
      path.join(web, "index.html"),
      path.join(web, "package-lock.json"),
      path.join(root, "packages", "virca-ui", "src", "Button.tsx"),
    ]) {
      writeDistFingerprint(web);
      fs.appendFileSync(file, "\n// changed");
      const res = checkDist(web);
      expect(res.ok, file).toBe(false);
      expect(res.message).toContain("stale");
    }
  });

  it("rejects a dist that lacks a file its manifest lists, lazy chunks included", () => {
    for (const gone of ["HelpPage.js", "a.css", "font.woff2"]) {
      const { web } = fixture();
      writeDistFingerprint(web);
      expect(checkDist(web).ok).toBe(true);
      fs.rmSync(path.join(web, "dist", "assets", gone));
      const res = checkDist(web);
      expect(res.ok, gone).toBe(false);
      expect(res.message).toContain(`missing assets/${gone}`);
    }
  });

  it("rejects a dist with an empty lazy chunk", () => {
    const { web } = fixture();
    writeDistFingerprint(web);
    fs.writeFileSync(path.join(web, "dist", "assets", "HelpPage.js"), "");
    const res = checkDist(web);
    expect(res.ok).toBe(false);
    expect(res.message).toContain("empty assets/HelpPage.js");
  });

  it("rejects a dist without a usable manifest", () => {
    const { web } = fixture();
    writeDistFingerprint(web);
    const manifest = path.join(web, "dist", ".vite", "manifest.json");
    for (const text of ["{}", "not json", '{"index.html":{}}']) {
      fs.writeFileSync(manifest, text);
      expect(checkDist(web).ok, text).toBe(false);
    }
    fs.rmSync(manifest);
    expect(checkDist(web).message).toContain("manifest.json");
  });

  it("ignores tests and documentation, which never reach the bundle", () => {
    const { root, web } = fixture();
    const ui = path.join(root, "packages", "virca-ui");
    const before = inputsFingerprint(web);
    write(path.join(web, "src", "test", "setup.ts"), "1");
    write(path.join(web, "src", "features", "A.test.tsx"), "1");
    write(path.join(web, "src", "features", "a.spec.ts"), "1");
    write(path.join(ui, "src", "Button.test.tsx"), "1");
    write(path.join(ui, "DESIGN.md"), "# Design");
    expect(inputsFingerprint(web)).toBe(before);
    write(path.join(web, "src", "features", "latest.ts"), "1");
    expect(inputsFingerprint(web)).not.toBe(before);
  });

  it("ignores node_modules, dist and dotfiles", () => {
    const { root, web } = fixture();
    const before = inputsFingerprint(web);
    write(path.join(web, "node_modules", "x", "index.js"), "1");
    write(path.join(root, "packages", "virca-ui", "node_modules", "y.js"), "1");
    write(path.join(web, "dist", "assets", "a.js"), "1");
    write(path.join(web, "src", ".DS_Store"), "1");
    expect(inputsFingerprint(web)).toBe(before);
  });

  it("checks that a binary carries <version>+<fingerprint>", () => {
    const { root, web } = fixture();
    const bin = path.join(root, "vserv");
    const fp = inputsFingerprint(web);
    write(bin, `\0\0web-ui ok 0.1.0+${fp}\0`);
    expect(checkBinary(web, bin, "0.1.0").ok).toBe(true);
    expect(checkBinary(web, bin, "0.2.0").ok).toBe(false);
    fs.appendFileSync(path.join(web, "src", "main.tsx"), "\n// changed");
    expect(checkBinary(web, bin, "0.1.0").ok).toBe(false);
    expect(checkBinary(web, path.join(root, "missing"), "0.1.0").ok).toBe(false);
  });
});
