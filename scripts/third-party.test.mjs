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
import { cargoMetadata, collect, copyrightLines, npmPackages, referencedLicenseFiles, renderNotices, ROOT, rustPackages, spdxExpression, standardLicense } from "./third-party.mjs";

const meta = cargoMetadata();
const vserv = collect("vserv", { meta });
const vgent = collect("vgent", { meta });

test("legacy slash licenses become SPDX OR expressions", () => {
  assert.equal(spdxExpression("MIT/Apache-2.0"), "MIT OR Apache-2.0");
  assert.equal(spdxExpression("MIT OR Apache-2.0"), "MIT OR Apache-2.0");
  assert.equal(spdxExpression(""), null);
  assert.equal(spdxExpression(undefined), null);
});

const std = (id) => fs.readFileSync(path.join(ROOT, "LICENSES", `${id}.txt`), "utf8");
const MIT_BODY = std("MIT").slice(std("MIT").indexOf("Permission is hereby granted"));

test("a file is a standard license only when every word but the copyright lines matches", () => {
  const mit = `The MIT License (MIT)\n\nCopyright (c) 2016 Alex Crichton\n\n${MIT_BODY}`;
  assert.equal(standardLicense(mit), "MIT");
  assert.equal(standardLicense(mit.replace(/\n/g, "\r\n").replace(/ {2,}/g, " ")), "MIT", "line endings and spacing aside");
  assert.equal(standardLicense(mit.replace("WITHOUT WARRANTY OF ANY KIND", "WITHOUT ANY WARRANTY")), null, "one changed phrase");
  assert.equal(standardLicense(`${mit}\nThis file also covers the vendored foo library.\n`), null, "an added sentence");
  assert.equal(standardLicense(mit.replace("Copyright (c) 2016 Alex Crichton", "Portions by Alex Crichton")), null, "an unrecognized notice line");
  assert.equal(standardLicense(""), null);
});

test("Apache-2.0 matches with or without its filled-in appendix, never with extra terms", () => {
  const apache = std("Apache-2.0");
  const terms = apache.slice(0, apache.indexOf("END OF TERMS AND CONDITIONS") + "END OF TERMS AND CONDITIONS".length);
  assert.equal(standardLicense(apache), "Apache-2.0");
  assert.equal(standardLicense(`${terms}\n`), "Apache-2.0");
  assert.equal(standardLicense(apache.replace("[yyyy] [name of copyright owner]", "2019 The Example Authors")), "Apache-2.0");
  assert.equal(standardLicense(apache.replace(/attach the following\s+boilerplate notice/, "attach this notice")), null, "a reworded appendix");
  assert.equal(standardLicense(`${terms}\n\nAdditional terms: no use in weapons.\n`), null);
});

test("copyright statements are kept; license prose that starts with the word is not one", () => {
  assert.deepEqual(copyrightLines(std("Apache-2.0")), []);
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
  assert.deepEqual(copyrightLines([...prose, ...genuine.map((l) => `   ${l}`)].join("\r\n")), genuine);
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

test("notices list every package, and every license text they name exists", () => {
  const { text, refs } = renderNotices(vserv);
  for (const p of [...vserv.rust.packages.filter((p) => !p.workspace), ...vserv.npm]) {
    assert.ok(text.includes(`\n${p.name} ${p.version}\n`), `${p.name} ${p.version} listed`);
  }
  const refNames = new Set(refs.map((r) => `LICENSES/${r.name}.txt`));
  for (const rel of referencedLicenseFiles(text)) {
    assert.ok(refNames.has(rel) || fs.existsSync(path.join(ROOT, rel)), `${rel} exists`);
  }
  const inter = refs.find((r) => r.name.startsWith("LicenseRef-fontsource-variable-inter-"));
  assert.ok(inter && /SIL OPEN FONT LICENSE Version 1\.1/.test(inter.text), "the Inter OFL file is kept verbatim");
  assert.deepEqual(renderNotices(vserv), { text, refs }, "deterministic");
  assert.ok(!renderNotices(vgent).refs.some((r) => r.name.includes("inter")), "vgent has no Web UI");
});

test("the repository LICENSES/ holds exactly the texts of the repository notice", () => {
  const { text, refs } = renderNotices(collect("all", { meta }));
  for (const r of refs) assert.equal(fs.readFileSync(path.join(ROOT, "LICENSES", `${r.name}.txt`), "utf8"), r.text, r.name);
  const named = new Set(referencedLicenseFiles(text).map((r) => path.basename(r)));
  for (const f of fs.readdirSync(path.join(ROOT, "LICENSES"))) {
    if (["AGPL-3.0-only.txt", "Apache-2.0.txt", "CC-BY-3.0.txt"].includes(f)) continue; // VIRCA's own (NOTICE)
    assert.ok(named.has(f), `LICENSES/${f} is used by a package`);
  }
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
  const { text } = renderNotices(collect("all", { meta }));
  for (const [name, version, copyright] of pinned) {
    const block = listingOf(text, name, version);
    assert.ok(block.includes(`\n  ${copyright}\n`), `${name}: ${copyright}`);
    assert.match(block, /\n  License texts: LICENSES\/MIT\.txt$/, `${name} ${version}`);
  }
});

test("another version, or a package with its own file, never gets the pinned text", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-unpinned-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const astryx = (p) => p.name === "@astryxdesign/core";
  const bumped = vserv.npm.map((p) => (astryx(p) ? { ...p, version: "0.7.23", dir } : p));
  const { text } = renderNotices({ ...vserv, npm: bumped });
  assert.match(listingOf(text, "@astryxdesign/core", "0.7.23"), /ships no license file/);
  assert.ok(!text.includes("Copyright (c) 2026 Meta Platforms, Inc."));

  fs.writeFileSync(path.join(dir, "LICENSE"), "Own license\n");
  const own = renderNotices({ ...vserv, npm: vserv.npm.map((p) => (astryx(p) ? { ...p, dir } : p)) });
  const ref = own.refs.find((r) => r.name === "LicenseRef-astryxdesign-core-0.7.22-LICENSE");
  assert.equal(ref?.text, "Own license\n", "a non-standard file is kept verbatim");
  assert.ok(!own.text.includes("Copyright (c) 2026 Meta Platforms, Inc."));
});

test("an empty license file, or none with no standard text, fails the notices", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-blank-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const inter = (p) => p.name === "@fontsource-variable/inter";
  for (const body of ["", " \n\n"]) {
    fs.writeFileSync(path.join(dir, "LICENSE"), body);
    assert.throws(() => renderNotices({ ...vserv, npm: vserv.npm.map((p) => (inter(p) ? { ...p, dir } : p)) }), /has no license text/);
  }
  fs.rmSync(path.join(dir, "LICENSE"));
  const odd = vserv.npm.map((p) => (inter(p) ? { ...p, dir, license: "LicenseRef-Unknown" } : p));
  assert.throws(() => renderNotices({ ...vserv, npm: odd }), /ships no license file and LICENSES\/ has no standard text/);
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
