// SPDX-License-Identifier: AGPL-3.0-only

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  ALLOWED_LICENSES,
  LEGACY_COPYRIGHT,
  REQUIRED_DIRS,
  checkSpdxAndCdn,
  listSourceFiles,
  spdxProblem,
} from "../../scripts/check-web-policy.mjs";

const TS = "// SPDX-License-Identifier: AGPL-3.0-only\n";
const SVG = "<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n";

describe("check-web-policy SPDX coverage", () => {
  let root: string;
  const write = (rel: string, text: string) => {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  };
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "virca-web-policy-"));
    write("web/src/main.tsx", `${TS}export {};\n`);
    write("web/scripts/tool.mjs", `${TS}export {};\n`);
    write("web/public/favicon.svg", `${SVG}<svg xmlns="http://www.w3.org/2000/svg"/>\n`);
    write("packages/virca-ui/src/index.ts", `${TS}export {};\n`);
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  it("passes a fixture where every file carries its header", () => {
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual([]);
    expect(r.spdxChecked).toBe(4);
  });

  it("rejects a .mts declaration file without the SPDX header", () => {
    write("web/scripts/tool.d.mts", "export declare const x: number;\n");
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual(["scripts/tool.d.mts: missing AGPL-3.0-only SPDX header"]);
  });

  it("rejects public/favicon.svg without the SPDX comment", () => {
    write("web/public/favicon.svg", '<svg xmlns="http://www.w3.org/2000/svg"/>\n');
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual(["public/favicon.svg: missing AGPL-3.0-only SVG SPDX comment"]);
  });

  it("checks HTML files for the SPDX comments after an optional doctype", () => {
    write("web/public/policy-fixture.html", "<!doctype html>\n<html></html>\n");
    write("web/public/ok.html", `<!DOCTYPE html>\n${SVG}<html></html>\n`);
    write("web/public/bare.html", `${SVG}<p></p>\n`);
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual(["public/policy-fixture.html: missing AGPL-3.0-only HTML SPDX comment"]);
    expect(r.spdxChecked).toBe(7);
    expect(spdxProblem("public/late.html", `<!doctype html>\n<html>\n${SVG}`)).toContain("missing");
  });

  it("fails when a required source directory is missing instead of checking nothing", () => {
    fs.rmSync(path.join(root, "packages"), { recursive: true });
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toContain("packages/virca-ui/src: required directory is missing");
    expect(REQUIRED_DIRS).toContain("web/src");
  });

  it("inside git, lists tracked and new files but not ignored ones", () => {
    const git = (...args: string[]) => execFileSync("git", ["-C", root, ...args], { stdio: "ignore" });
    git("init", "-q");
    write(".gitignore", "web/src/generated-ignored.ts\n");
    write("web/src/generated-ignored.ts", "no header\n");
    write("web/src/new-file.mts", "no header\n");
    const { files } = listSourceFiles(path.join(root, "web"));
    expect(files).toContain("web/src/new-file.mts");
    expect(files).not.toContain("web/src/generated-ignored.ts");
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual(["src/new-file.mts: missing AGPL-3.0-only SPDX header"]);
  });

  it("accepts headers in files checked out with CRLF line endings", () => {
    const crlf = (text: string) => text.replace(/\n/g, "\r\n");
    const CSS = "/* SPDX-License-Identifier: AGPL-3.0-only */\n";
    expect(spdxProblem("src/x.tsx", crlf(`${TS}export {};\n`))).toBeNull();
    expect(spdxProblem("src/x.css", crlf(CSS))).toBeNull();
    expect(spdxProblem("public/x.svg", crlf(SVG))).toBeNull();
    expect(spdxProblem("src/x.tsx", "export {};\r\n")).toContain("missing");
  });

  it("rejects a legacy copyright line under the one-line SPDX header", () => {
    const legacy = "remove the per-file copyright line";
    expect(spdxProblem("src/x.ts", `${TS}// ${LEGACY_COPYRIGHT}\nexport {};\n`)).toContain(legacy);
    expect(spdxProblem("src/x.ts", `${TS}// ${LEGACY_COPYRIGHT}\nexport {};\n`.replace(/\n/g, "\r\n"))).toContain(legacy);
    expect(spdxProblem("src/x.css", `/* SPDX-License-Identifier: AGPL-3.0-only */\n/* ${LEGACY_COPYRIGHT} */\n`)).toContain(legacy);
    expect(spdxProblem("public/x.svg", `${SVG}<!-- ${LEGACY_COPYRIGHT} -->\n<svg/>\n`)).toContain(legacy);
    expect(spdxProblem("index.html", `<!doctype html>\n${SVG}<!-- ${LEGACY_COPYRIGHT} -->\n<html>\n`)).toContain(legacy);
    // The old two-line order, copyright first, has no SPDX line on line 1.
    expect(spdxProblem("src/x.ts", `// ${LEGACY_COPYRIGHT}\n${TS}`)).toContain("missing");
    write("web/src/old.tsx", `${TS}// ${LEGACY_COPYRIGHT}\nexport {};\n`);
    const r = checkSpdxAndCdn(path.join(root, "web"));
    expect(r.violations).toEqual([
      `src/old.tsx: remove the per-file copyright line "// ${LEGACY_COPYRIGHT}"; the SPDX line is the whole header`,
    ]);
  });

  it("reads the whole leading comment block, not a fixed number of lines", () => {
    const legacy = "remove the per-file copyright line";
    const pad = (n: number) => "//\n".repeat(n);
    // The copyright line on line 5 and on line 6 of one comment block: both are rejected.
    expect(spdxProblem("src/x.ts", `${TS}${pad(3)}// ${LEGACY_COPYRIGHT}\n`)).toContain(legacy);
    expect(spdxProblem("src/x.ts", `${TS}${pad(4)}// ${LEGACY_COPYRIGHT}\n`)).toContain(legacy);
    // A long JSDoc block after the SPDX line is still header.
    const jsdoc = `${TS}\n/**\n${" * line\n".repeat(12)} * ${LEGACY_COPYRIGHT}\n */\nexport {};\n`;
    expect(spdxProblem("src/x.ts", jsdoc)).toContain(legacy);
  });

  it("rejects conflicting or duplicate SPDX lines in the header", () => {
    expect(spdxProblem("src/x.ts", `${TS}// SPDX-License-Identifier: MIT\nexport {};\n`)).toContain("keep exactly one");
    expect(spdxProblem("src/x.ts", `${TS}\n${TS}export {};\n`)).toContain("keep exactly one");
    expect(spdxProblem("public/x.svg", `${SVG}<!-- SPDX-License-Identifier: Apache-2.0 -->\n<svg/>\n`)).toContain("keep exactly one");
  });

  it("rejects copyright variants of the project's own holder", () => {
    for (const line of [
      "// Copyright (c) 2026 Whatap Global Inc.",
      "// Copyright (c) 2026  WhaTap  Labs",
      "// COPYRIGHT 2025 WHATAP",
      "// \u00a9 2026 Whatap Global Inc. and contributors",
      "// (C) WhaTap Labs",
    ]) {
      expect(spdxProblem("src/x.ts", `${TS}${line}\nexport {};\n`), line).toContain("per-file copyright");
    }
    expect(spdxProblem("public/x.svg", `${SVG}<!-- &copy; 2026 Whatap Global Inc. -->\n<svg/>\n`)).toContain("per-file copyright");
    expect(spdxProblem("src/x.css", "/* SPDX-License-Identifier: AGPL-3.0-only */\n/*\n * Copyright Whatap\n */\n")).toContain("per-file copyright");
  });

  it("rejects a copyright statement split across lines", () => {
    for (const header of [
      "/* Copyright (c) 2026\n * WhaTap Labs */\n",
      "// Copyright (c) 2026,\n//\n// Whatap Global Inc.\n",
      "/*\n * \u00a9 2026\n *   Whatap Global Inc.\n */\n",
    ]) {
      expect(spdxProblem("src/x.ts", `${TS}${header}export {};\n`), header).toContain("per-file copyright");
    }
    expect(spdxProblem("public/x.svg", `${SVG}<!-- Copyright 2026\n     Whatap Global Inc. -->\n<svg/>\n`)).toContain("per-file copyright");
    // A third-party holder on the copyright line, or a holder-less line followed by another holder.
    expect(spdxProblem("src/x.ts", `${TS}// Copyright (c) 2013 Cole Bemis\n// Adapted by WhaTap engineers\nexport {};\n`)).toBeNull();
    expect(spdxProblem("src/x.ts", `${TS}/* Copyright (c) 2022\n * Lucide Contributors (ISC) */\nexport {};\n`)).toBeNull();
  });

  it("does not flag runtime strings, other holders or generated markers", () => {
    expect(spdxProblem("src/x.ts", `${TS}export const C = "Copyright (c) 2026 Whatap Global Inc.";\n`)).toBeNull();
    expect(spdxProblem("src/x.tsx", `${TS}\nexport const F = () => <td>\u00a9 2026 WhaTap Labs</td>;\n`)).toBeNull();
    expect(spdxProblem("src/x.ts", `${TS}// @generated by a tool. Do not edit.\nexport {};\n`)).toBeNull();
    expect(spdxProblem("src/x.ts", `${TS}// Portions copyright (c) 2013 Cole Bemis (MIT)\nexport {};\n`)).toBeNull();
  });

  it("checks index.html for its SPDX comment and a legacy copyright line", () => {
    write("web/index.html", `<!doctype html>\n${SVG}<html></html>\n`);
    expect(checkSpdxAndCdn(path.join(root, "web"))).toEqual({ spdxChecked: 5, violations: [] });
    write("web/index.html", `<!doctype html>\n<!-- ${LEGACY_COPYRIGHT} -->\n<html></html>\n`);
    expect(checkSpdxAndCdn(path.join(root, "web")).violations).toEqual([
      "index.html: missing AGPL-3.0-only HTML SPDX comment",
    ]);
    write("web/index.html", `<!doctype html>\n${SVG}<!-- ${LEGACY_COPYRIGHT} -->\n<html></html>\n`);
    expect(checkSpdxAndCdn(path.join(root, "web")).violations[0]).toContain("index.html: remove the per-file copyright line");
  });

  it("requires the SPDX comment as a whole first line", () => {
    expect(spdxProblem("src/x.ts", "// SPDX-License-Identifier: AGPL-3.0-only-or-later\n")).toContain("missing");
    expect(spdxProblem("src/x.ts", `\n${TS}`)).toContain("missing");
    expect(spdxProblem("src/x.ts", "export {};\n")).toContain("missing");
  });

  it("decides the rule by extension", () => {
    expect(spdxProblem("scripts/x.d.mts", TS)).toBeNull();
    expect(spdxProblem("scripts/x.d.mts", "x")).toContain("missing");
    expect(spdxProblem("public/robots.txt", "x")).toBeUndefined();
  });
});

describe("CONTRIBUTING.md documents the license policy that the checks enforce", () => {
  const contributing = fs.readFileSync(path.resolve(process.cwd(), "../CONTRIBUTING.md"), "utf8") // vitest runs in web/;
  it("lists every npm license the web policy allows", () => {
    for (const id of ALLOWED_LICENSES) expect(contributing, id).toContain(`\`${id}\``);
  });
  it("names the build-only npm exceptions", () => {
    expect(contributing).toContain("`MPL-2.0`");
    expect(contributing).toContain("`CC-BY-4.0`");
  });
});
