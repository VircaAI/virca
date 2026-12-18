// SPDX-License-Identifier: AGPL-3.0-only

// node --test scripts/*.test.mjs (run by scripts/check.sh)

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { buildSbom } from "./generate-sbom.mjs";
import { spdxProblems } from "./validate-spdx.mjs";
import { apacheCopyrights, cargoMetadata, collect, isApache2Text, npmPackages, renderNotices, ROOT, rustPackages, spdxExpression } from "./third-party.mjs";

const meta = cargoMetadata();
const vserv = collect("vserv", { meta });
const vgent = collect("vgent", { meta });

test("legacy slash licenses become SPDX OR expressions", () => {
  assert.equal(spdxExpression("MIT/Apache-2.0"), "MIT OR Apache-2.0");
  assert.equal(spdxExpression("MIT OR Apache-2.0"), "MIT OR Apache-2.0");
  assert.equal(spdxExpression(""), null);
  assert.equal(spdxExpression(undefined), null);
});

test("Apache-2.0 copies collapse but keep the project's own copyright lines", () => {
  const text = "                                 Apache License\n                           Version 2.0, January 2004\n\n   TERMS AND CONDITIONS FOR USE\n...\n   Copyright [yyyy] [name of copyright owner]\n\nCopyright 2019 The Example Authors\n";
  assert.ok(isApache2Text(text));
  assert.deepEqual(apacheCopyrights(text), ["Copyright 2019 The Example Authors"]);
  assert.ok(!isApache2Text("MIT License\n\nPermission is hereby granted"));
});

test("the Apache-2.0 terms themselves are not copyright statements", () => {
  const standard = fs.readFileSync(path.join(ROOT, "LICENSES/Apache-2.0.txt"), "utf8");
  assert.deepEqual(apacheCopyrights(standard), []);
  const prose = [
    "      copyright notice that is included in or attached to the work",
    "      copyright license to reproduce, prepare Derivative Works of,",
    "   Copyright License. Subject to the terms and conditions of",
    "   Copyright {yyyy} {name of copyright owner}",
  ];
  const genuine = [
    "Copyright (c) 2016 Alex Crichton",
    "Copyright (C) 2020 Upper Case",
    "Copyright © 2021 Sign Holder",
    "Copyright 2018-2022 RustCrypto Developers",
    "Copyright Individual contributors",
  ];
  assert.deepEqual(apacheCopyrights([...prose, ...genuine.map((l) => `   ${l}`)].join("\r\n")), genuine);
});

/** A repository root whose lockfile names react and @types/react, with react installed. */
function npmFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "virca-third-party-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const react = path.join(root, "web/node_modules/react");
  fs.mkdirSync(react, { recursive: true });
  const packages = {
    "": { name: "virca-web" },
    "node_modules/react": { version: "19.0.0", license: "MIT" },
    "node_modules/@types/react": { version: "19.0.1", license: "MIT", devOptional: true },
    "node_modules/vite": { version: "6.0.0", license: "MIT", dev: true },
  };
  fs.writeFileSync(path.join(root, "web/package-lock.json"), JSON.stringify({ packages }));
  fs.writeFileSync(path.join(react, "package.json"), JSON.stringify({ name: "react", version: "19.0.0" }));
  return { root, react };
}

test("npm packages: dev and devOptional entries do not ship", (t) => {
  const { root } = npmFixture(t);
  assert.deepEqual(npmPackages(root).map((p) => p.name), ["react"]);
  assert.ok(vserv.npm.length > 0 && vserv.npm.every((p) => !p.name.startsWith("@types/")), "the real lockfile too");
});

test("a missing or different npm install fails instead of shortening the notices", (t) => {
  const { root, react } = npmFixture(t);
  fs.writeFileSync(path.join(react, "package.json"), JSON.stringify({ name: "react", version: "18.0.0" }));
  assert.throws(() => npmPackages(root), /react 18\.0\.0, web\/package-lock\.json has 19\.0\.0.*npm --prefix web ci/);
  fs.rmSync(path.join(react, "package.json"));
  assert.throws(() => npmPackages(root), /react 19\.0\.0 has no package\.json/);
  fs.rmSync(react, { recursive: true });
  assert.throws(() => npmPackages(root), /npm package react 19\.0\.0 is missing.*npm --prefix web ci/);
  fs.rmSync(path.join(root, "web/node_modules"), { recursive: true });
  assert.throws(() => npmPackages(root), /web\/node_modules is missing.*npm --prefix web ci/);
});

test("a missing crate source directory fails", () => {
  const gone = structuredClone(meta);
  const axum = gone.packages.find((p) => p.name === "axum");
  axum.manifest_path = path.join(os.tmpdir(), "virca-no-such-crate", "Cargo.toml");
  assert.throws(() => rustPackages(gone, "vserv"), /source of crate axum .* is missing.*cargo fetch --locked/);
});

test("--platform leaves out crates that only other platforms link", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-sbom-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const names = (target, platform) => {
    const out = path.join(dir, `${target}-${platform}.spdx.json`);
    execFileSync(process.execPath, [path.join(ROOT, "scripts/generate-sbom.mjs"), "--target", target, "--platform", platform, "--out", out]);
    return JSON.parse(fs.readFileSync(out, "utf8")).packages.map((p) => p.name);
  };
  const windowsOnly = (n) => /^(windows|winapi)([-_]|$)/.test(n);
  for (const [target, all] of [["vserv", vserv], ["vgent", vgent]]) {
    assert.ok(all.rust.packages.some((p) => windowsOnly(p.name)), `${target}: without --platform every platform is listed`);
    for (const platform of ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]) {
      assert.deepEqual(names(target, platform).filter(windowsOnly), [], `${target} ${platform}`);
    }
    const windows = names(target, "x86_64-pc-windows-gnu");
    assert.ok(windows.some(windowsOnly), `${target}: windows crates ship in the windows archive`);
    assert.ok(windows.includes(target) && windows.includes("tokio"));
  }
});

test("targets: vgent has no Web UI packages, vserv bundles them", () => {
  assert.equal(vgent.npm.length, 0);
  assert.ok(vserv.npm.some((p) => p.name === "react"));
  assert.ok(vserv.npm.every((p) => p.name !== "vite" && p.name !== "vitest"), "dev tools never ship");
  assert.ok(vserv.rust.packages.some((p) => p.name === "axum"));
  assert.ok(!vgent.rust.packages.some((p) => p.name === "argon2"), "vgent does not link the password store");
  assert.ok(!vserv.rust.packages.some((p) => p.name === "tonic-build"), "build dependencies are not linked");
});

test("notices carry the Inter OFL text and every package", () => {
  const text = renderNotices(vserv);
  assert.match(text, /SIL OPEN FONT LICENSE Version 1\.1/);
  assert.match(text, /Lucide icons/);
  for (const p of [...vserv.rust.packages.filter((p) => !p.workspace), ...vserv.npm]) {
    assert.ok(text.includes(`\n${p.name} ${p.version}\n`), `${p.name} ${p.version} listed`);
  }
  const vgentText = renderNotices(vgent);
  assert.doesNotMatch(vgentText, /SIL OPEN FONT LICENSE/);
  assert.equal(renderNotices(vgent), vgentText, "deterministic");
});

/** The listing block of one package in rendered notices. */
function listingOf(text, name, version) {
  const start = text.indexOf(`\n${name} ${version}\n  License:`);
  assert.ok(start >= 0, `${name} ${version} listed`);
  return text.slice(start + 1, text.indexOf("\n\n", start + 1));
}

const pinned = [
  ["@astryxdesign/core", "0.7.22", "Copyright (c) 2026 Meta Platforms, Inc."],
  ["@stylexjs/stylex", "0.19.2", "Copyright (c) Meta Platforms, Inc. and affiliates."],
  ["valuable", "0.1.1", "Copyright (c) 2021 Valuable Contributors"],
];

test("packages that ship no license file get the upstream text of their exact version", () => {
  const text = renderNotices(collect("all", { meta }));
  for (const [name, version, copyright] of pinned) {
    assert.match(listingOf(text, name, version), /\n  License text: T\d{3}$/, `${name} ${version}`);
    assert.ok(text.includes(`\n${copyright}\n\nPermission is hereby granted`), copyright);
  }
});

test("another version, or a package with its own file, never gets the pinned text", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-unpinned-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const astryx = (p) => p.name === "@astryxdesign/core";
  const bumped = vserv.npm.map((p) => (astryx(p) ? { ...p, version: "0.7.23", dir } : p));
  const text = renderNotices({ ...vserv, npm: bumped });
  assert.match(listingOf(text, "@astryxdesign/core", "0.7.23"), /ships no license file/);
  assert.ok(!text.includes("Copyright (c) 2026 Meta Platforms, Inc."));

  fs.writeFileSync(path.join(dir, "LICENSE"), "Own license\n");
  const own = renderNotices({ ...vserv, npm: vserv.npm.map((p) => (astryx(p) ? { ...p, dir } : p)) });
  assert.match(own, /\nOwn license\n/);
  assert.ok(!own.includes("Copyright (c) 2026 Meta Platforms, Inc."));
});

test("a font or icon package without its license text fails the notices", (t) => {
  for (const name of ["@fontsource-variable/inter", "lucide-react"]) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-featured-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const npm = vserv.npm.map((p) => (p.name === name ? { ...p, dir } : p));
    const noText = new RegExp(`${name} .* has no license text`);
    assert.throws(() => renderNotices({ ...vserv, npm }), noText, "missing file");
    fs.writeFileSync(path.join(dir, "LICENSE"), "");
    assert.throws(() => renderNotices({ ...vserv, npm }), noText, "empty file");
    fs.writeFileSync(path.join(dir, "LICENSE"), " \n\n");
    assert.throws(() => renderNotices({ ...vserv, npm }), noText, "blank file");
    fs.writeFileSync(path.join(dir, "LICENSE"), "Some license\n");
    assert.match(renderNotices({ ...vserv, npm }), /Some license/);
  }
});

for (const [target, collected] of [["vserv", vserv], ["vgent", vgent]]) {
  test(`${target} SBOM is a consistent SPDX 2.3 document`, () => {
    const doc = buildSbom({ target, name: `virca-${target}-test`, epoch: 1_700_000_000, collected });
    assert.deepEqual(spdxProblems(doc), []);
    assert.equal(doc.creationInfo.created, "2023-11-14T22:13:20Z");
    assert.match(doc.documentNamespace, /^https:\/\/github\.com\/VircaAI\/virca\/spdx\/virca-/);
    for (const p of doc.packages) {
      assert.ok(p.versionInfo && p.licenseConcluded && p.licenseDeclared, p.SPDXID);
      assert.notEqual(p.licenseDeclared, "NOASSERTION", `${p.name} declares a license`);
      assert.match(p.externalRefs[0].referenceLocator, /^pkg:(cargo|npm|generic)\//);
    }
    assert.equal(doc.packages[0].name, target);
    assert.deepEqual(doc.documentDescribes, [doc.packages[0].SPDXID]);
    const again = buildSbom({ target, name: `virca-${target}-test`, epoch: 1_700_000_000, collected });
    assert.equal(JSON.stringify(again), JSON.stringify(doc), "same inputs, same document");
    const later = buildSbom({ target, name: `virca-${target}-test`, epoch: 1_700_000_001, collected });
    assert.notEqual(later.documentNamespace, doc.documentNamespace, "another creation time is another document");
  });
}
