// SPDX-License-Identifier: AGPL-3.0-only

// node --test scripts/*.test.mjs (run by scripts/check.sh): the release checks in packaging/lib.sh.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { embedded, libraryManifest, manifestText, missingFromBinary } from "./library-manifest.mjs";
import { ROOT } from "./third-party.mjs";

const REV = "1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd";
const OFFICIAL = { VSERV_OFFICIAL_RELEASE: "1", VSERV_SOURCE_URL: "https://github.com/VircaAI/virca", VSERV_SOURCE_REV: REV, SOURCE_DATE_EPOCH: "1797558921" };

/** Runs release_official_check from packaging/lib.sh with only `env` set. */
function officialCheck(env) {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(VSERV_|SOURCE_DATE_EPOCH$)/.test(k)));
  return spawnSync("sh", ["-c", `ROOT="$1"; . "$1/packaging/lib.sh"; release_official_check && echo passed`, "sh", ROOT], {
    env: { ...clean, ...env },
    encoding: "utf8",
  });
}

test("outside an official release the source variables stay optional (local and fork builds)", () => {
  for (const env of [{}, { VSERV_OFFICIAL_RELEASE: "0" }, { VSERV_OFFICIAL_RELEASE: "" }, { VSERV_SOURCE_URL: "https://git.example.com/fork", VSERV_SOURCE_REV: "v0.1.0" }]) {
    const r = officialCheck(env);
    assert.equal(r.status, 0, `${JSON.stringify(env)}: ${r.stderr}`);
  }
  assert.equal(officialCheck(OFFICIAL).status, 0, officialCheck(OFFICIAL).stderr);
});

// Boundary cases shared with crates/virca-proto/src/about.rs (OFFICIAL_FLAGS, OFFICIAL_URLS,
// OFFICIAL_REVS): the build and the packaging scripts accept and reject the same values.
const OFFICIAL_FLAGS = [["", true], ["0", true], ["1", true], [" ", false], ["1\n", false], [" 1", false], ["true", false], ["yes", false], ["2", false], ["01", false]];
const OFFICIAL_URLS = [
  ["https://github.com/VircaAI/virca", true],
  ["https://git.example.com/ops/virca-fork", true],
  ["https://x", true],
  ["", false],
  ["https://", false],
  ["https://#", false],
  ["https:///path", false],
  ["https://?q", false],
  ["https://user@github.com/VircaAI/virca", false],
  ["http://github.com/VircaAI/virca", false],
  ["github.com/VircaAI/virca", false],
  [" https://github.com/VircaAI/virca", false],
  ["https://github.com/VircaAI/virca\n", false],
  ["https://github.com/VircaAI/virca extra", false],
];
const OFFICIAL_REVS = [
  ["1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", true],
  ["1e05116eb7ee97f864a35a8a5bb8bab1f96cc9f\n", false],
  ["1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd\n", false],
  [" 1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false],
  ["1E05116EB7EE97F864A35A8A5BB8BAB1F96CC9FD", false],
  ["1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd0", false],
  ["e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false],
  ["ge05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false],
  ["1e05116", false],
  ["v0.1.0", false],
  ["", false],
];

test("VSERV_OFFICIAL_RELEASE is exactly 1, 0 or empty, as in the Rust build", () => {
  for (const [flag, ok] of OFFICIAL_FLAGS) {
    const r = officialCheck({ ...OFFICIAL, VSERV_OFFICIAL_RELEASE: flag });
    assert.equal(r.status, ok ? 0 : 2, `${JSON.stringify(flag)}: ${r.stderr}`);
    if (!ok) assert.match(r.stderr, /must be 1, 0 or unset/, JSON.stringify(flag));
  }
});

test("an official release takes the source URL and commit id exactly as given, as the Rust build does", () => {
  for (const [url, ok] of OFFICIAL_URLS) {
    const r = officialCheck({ ...OFFICIAL, VSERV_SOURCE_URL: url });
    assert.equal(r.status, ok ? 0 : 2, `${JSON.stringify(url)}: ${r.stderr}`);
    if (!ok) assert.match(r.stderr, /VSERV_SOURCE_URL=https/, JSON.stringify(url));
  }
  for (const [rev, ok] of OFFICIAL_REVS) {
    const r = officialCheck({ ...OFFICIAL, VSERV_SOURCE_REV: rev });
    assert.equal(r.status, ok ? 0 : 2, `${JSON.stringify(rev)}: ${r.stderr}`);
    if (!ok) assert.match(r.stderr, /40-character lowercase commit id/, JSON.stringify(rev));
  }
  const missing = (k) => {
    const env = { ...OFFICIAL };
    delete env[k];
    return officialCheck(env);
  };
  assert.match(missing("VSERV_SOURCE_URL").stderr, /VSERV_SOURCE_URL=https/);
  assert.match(missing("VSERV_SOURCE_REV").stderr, /40-character lowercase commit id/);
  assert.match(missing("SOURCE_DATE_EPOCH").stderr, /SOURCE_DATE_EPOCH/);
  for (const k of ["VSERV_SOURCE_URL", "VSERV_SOURCE_REV", "SOURCE_DATE_EPOCH"]) {
    assert.equal(missing(k).status, 2, k);
    assert.doesNotMatch(missing(k).stdout, /passed/, k);
  }
});

const VER = "9.8.7";
const FILES = ["vserv", "vgent"]
  .flatMap((prog) => ["linux-amd64", "linux-arm64", "darwin-arm64"].flatMap((plat) => [`virca-${prog}-${VER}-${plat}.tar.gz`, `virca-${prog}-${VER}-${plat}.spdx.json`]))
  .sort();

/** A directory with the 12 release files of VER, each with its own content. */
function releaseDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-release-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const f of FILES) fs.writeFileSync(path.join(dir, f), `${f}\n`);
  return dir;
}
const check = (...args) => spawnSync(path.join(ROOT, "packaging/release-check.sh"), args, { encoding: "utf8" });

test("a release is exactly the 12 files of three platforms", (t) => {
  assert.equal(FILES.length, 12);
  const dir = releaseDir(t);
  const ok = check(dir, VER);
  assert.equal(ok.status, 0, ok.stderr);
  fs.writeFileSync(path.join(dir, "virca-vserv-9.8.7-windows-amd64.zip"), "x");
  let r = check(dir, VER);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /\+ virca-vserv-9\.8\.7-windows-amd64\.zip/);
  fs.rmSync(path.join(dir, "virca-vserv-9.8.7-windows-amd64.zip"));
  fs.rmSync(path.join(dir, FILES[3]));
  r = check(dir, VER);
  assert.equal(r.status, 1);
  assert.match(r.stderr, new RegExp(`- ${FILES[3].replaceAll(".", "\\.")}`));
  assert.equal(check(dir, "9.8.6").status, 1, "another version");
  fs.writeFileSync(path.join(dir, FILES[3]), "");
  assert.match(check(dir, VER).stderr, /is not a non-empty regular file/);
  fs.rmSync(path.join(dir, FILES[3]));
  fs.symlinkSync(path.join(dir, FILES[0]), path.join(dir, FILES[3]));
  assert.match(check(dir, VER).stderr, /is not a non-empty regular file/);
  fs.rmSync(path.join(dir, FILES[3]));
  fs.writeFileSync(path.join(dir, ".hidden"), "x");
  fs.writeFileSync(path.join(dir, FILES[3]), `${FILES[3]}\n`);
  assert.match(check(dir, VER).stderr, /\+ \.hidden/);
});

test("--write-sums writes one sorted SHA256SUMS that the check verifies", (t) => {
  const dir = releaseDir(t);
  const w = check("--write-sums", dir, VER);
  assert.equal(w.status, 0, w.stderr);
  const sums = fs.readFileSync(path.join(dir, "SHA256SUMS"), "utf8");
  assert.ok(sums.endsWith("\n"));
  const lines = sums.slice(0, -1).split("\n");
  assert.ok(lines.every((l) => /^[0-9a-f]{64} {2}virca-[A-Za-z0-9._-]+$/.test(l)), sums);
  assert.deepEqual(lines.map((l) => l.slice(66)), FILES, "the order of launch-runbook G4-2");
  assert.equal(check(dir, VER, "SHA256SUMS").status, 0);
  fs.writeFileSync(path.join(dir, "SHA256SUMS.sigstore.json"), "{}");
  assert.equal(check(dir, VER, "SHA256SUMS", "SHA256SUMS.sigstore.json").status, 0, "14 files with the bundle");
  assert.equal(check(dir, VER, "SHA256SUMS").status, 1, "the bundle is not expected here");
  fs.rmSync(path.join(dir, "SHA256SUMS.sigstore.json"));

  fs.writeFileSync(path.join(dir, FILES[0]), "changed\n");
  assert.equal(check(dir, VER, "SHA256SUMS").status, 1, "a changed file fails its hash");
  fs.writeFileSync(path.join(dir, FILES[0]), `${FILES[0]}\n`);
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), `${[lines[1], lines[0], ...lines.slice(2)].join("\n")}\n`);
  assert.match(check(dir, VER, "SHA256SUMS").stderr, /must list exactly the release files/, "unsorted");
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), lines.join("\n"));
  assert.match(check(dir, VER, "SHA256SUMS").stderr, /must list exactly the release files/, "no final newline");
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), `${lines.map((l) => l.replace("  ", " *")).join("\n")}\n`);
  assert.match(check(dir, VER, "SHA256SUMS").stderr, /must list exactly the release files/, "binary mode marker");
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), `${lines.slice(1).join("\n")}\n`);
  assert.match(check(dir, VER, "SHA256SUMS").stderr, /must list exactly the release files/, "a file missing");
  assert.equal(check("--write-sums", dir, VER).status, 1, "--write-sums needs a directory of exactly the 12 files");
});

/** One directory per platform under a new temporary directory, each with that build's 4 files. */
function buildsDir(t) {
  const src = fs.mkdtempSync(path.join(os.tmpdir(), "virca-builds-"));
  t.after(() => fs.rmSync(src, { recursive: true, force: true }));
  for (const plat of ["linux-amd64", "linux-arm64", "darwin-arm64"]) {
    fs.mkdirSync(path.join(src, plat));
    for (const f of FILES.filter((f) => f.includes(`-${plat}.`))) fs.writeFileSync(path.join(src, plat, f), `${f}\n`);
  }
  return src;
}

test("--collect takes each platform's 4 files from its own build only", (t) => {
  const src = buildsDir(t);
  const dest = path.join(src, "..", `${path.basename(src)}-release`);
  t.after(() => fs.rmSync(dest, { recursive: true, force: true }));
  const ok = check("--collect", src, dest, VER);
  assert.equal(ok.status, 0, ok.stderr);
  assert.deepEqual(fs.readdirSync(dest).sort(), FILES);
  assert.equal(check("--collect", src, dest, VER).status, 1, "DEST must be new");
  fs.rmSync(dest, { recursive: true });

  const fails = (what, message) => {
    const r = check("--collect", src, dest, VER);
    assert.equal(r.status, 1, `${what}: ${r.stdout}`);
    assert.match(r.stderr, message, what);
    assert.ok(!fs.existsSync(dest), `${what}: nothing collected`);
  };
  // The same name in two builds: after a merge it would be one file and the count would hold.
  const dup = "virca-vserv-9.8.7-linux-amd64.tar.gz";
  fs.writeFileSync(path.join(src, "linux-arm64", dup), "from the arm64 build\n");
  fails("a file another build produced", new RegExp(`for linux-arm64 .*\\n  \\+ ${dup.replaceAll(".", "\\.")}`));
  fs.rmSync(path.join(src, "linux-arm64", dup));
  fs.renameSync(path.join(src, "darwin-arm64", "virca-vgent-9.8.7-darwin-arm64.spdx.json"), path.join(src, "linux-amd64", "virca-vgent-9.8.7-darwin-arm64.spdx.json"));
  fails("a file in another build's artifact", /for linux-amd64 .*\n {2}\+ virca-vgent-9\.8\.7-darwin-arm64\.spdx\.json/);
  fs.renameSync(path.join(src, "linux-amd64", "virca-vgent-9.8.7-darwin-arm64.spdx.json"), path.join(src, "darwin-arm64", "virca-vgent-9.8.7-darwin-arm64.spdx.json"));
  fs.rmSync(path.join(src, "darwin-arm64", "virca-vserv-9.8.7-darwin-arm64.tar.gz"));
  fails("a build without one of its files", /for darwin-arm64 .*\n {2}- virca-vserv-9\.8\.7-darwin-arm64\.tar\.gz/);
  fs.writeFileSync(path.join(src, "darwin-arm64", "virca-vserv-9.8.7-darwin-arm64.tar.gz"), "x\n");
  fs.mkdirSync(path.join(src, "windows-amd64"));
  fails("a fourth build", /must hold exactly one directory per platform/);
  fs.rmSync(path.join(src, "windows-amd64"), { recursive: true });
  fs.writeFileSync(path.join(src, "linux-amd64", "virca-vserv-9.8.7-linux-amd64.tar.gz"), "");
  fails("an empty file", /is not a non-empty regular file/);
  assert.equal(check("--collect", src, dest).status, 2, "usage");
});

/** A small library/ like the real one: the Apache-2.0 text and files with and without SPDX lines. */
function libraryRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "virca-library-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, "LICENSES"));
  fs.copyFileSync(path.join(ROOT, "LICENSES/Apache-2.0.txt"), path.join(root, "LICENSES/Apache-2.0.txt"));
  const files = {
    "LICENSE": fs.readFileSync(path.join(ROOT, "LICENSES/Apache-2.0.txt"), "utf8"),
    "README.md": "<!-- SPDX-License-Identifier: Apache-2.0 -->\n# Library\n",
    "base.yaml": "# SPDX-License-Identifier: Apache-2.0\nname: base\n",
    "books/disk.book": "/** Disk */\n// SPDX-License-Identifier: Apache-2.0\nstep\n",
    "pages/hosts.page": "{%@\n// SPDX-License-Identifier: Apache-2.0\n%}\n<p/>\n",
    "prompts/system.md": "---\n# SPDX-License-Identifier: Apache-2.0\n---\nYou are VIRCA.\n",
    "functions/Ünïcode.yaml": "# SPDX-License-Identifier: Apache-2.0\nname: u\n",
  };
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, "library", rel)), { recursive: true });
    fs.writeFileSync(path.join(root, "library", rel), text);
  }
  return root;
}

test("the library manifest lists every library file with its hash, license, origin and whether vserv embeds it", (t) => {
  const root = libraryRoot(t);
  const m = libraryManifest({ root, version: "9.8.7", revision: REV });
  assert.deepEqual(
    m.files.map((f) => [f.path, f.embedded]),
    [
      ["library/LICENSE", false],
      ["library/README.md", false],
      ["library/base.yaml", true],
      ["library/books/disk.book", true],
      ["library/functions/Ünïcode.yaml", true],
      ["library/pages/hosts.page", true],
      ["library/prompts/system.md", true],
    ],
    "sorted bytewise; build.rs embeds *.yaml, *.book, *.page and prompts/*.md",
  );
  const base = m.files.find((f) => f.path === "library/base.yaml");
  assert.deepEqual(base, {
    path: "library/base.yaml",
    sha256: crypto.createHash("sha256").update("# SPDX-License-Identifier: Apache-2.0\nname: base\n").digest("hex"),
    size: 49,
    license: "Apache-2.0",
    embedded: true,
    origin: `https://github.com/VircaAI/virca/blob/${REV}/library/base.yaml`,
  });
  assert.equal(manifestText(libraryManifest({ root, version: "9.8.7", revision: REV })), manifestText(m), "same files, same bytes");
  assert.throws(() => libraryManifest({ root, version: "9.8.7", revision: "HEAD" }), /40-character commit id/);

  // vserv must contain each embedded file's bytes.
  const binary = Buffer.concat(m.files.filter((f) => f.embedded).map((f) => fs.readFileSync(path.join(root, f.path))));
  assert.deepEqual(missingFromBinary(m, binary, root), []);
  assert.deepEqual(missingFromBinary(m, binary.subarray(1), root), ["library/base.yaml"]);

  fs.writeFileSync(path.join(root, "library/functions/unlicensed.yaml"), "name: x\n");
  assert.throws(() => libraryManifest({ root, version: "9.8.7", revision: REV }), /library\/functions\/unlicensed\.yaml has no Apache-2\.0/);
  fs.rmSync(path.join(root, "library/functions/unlicensed.yaml"));
  fs.appendFileSync(path.join(root, "library/LICENSE"), "\nextra terms\n");
  assert.throws(() => libraryManifest({ root, version: "9.8.7", revision: REV }), /library\/LICENSE is not LICENSES\/Apache-2\.0\.txt/);
});

test("every file of the real library/ is Apache-2.0 and vserv embeds all but LICENSE and README.md", () => {
  const m = libraryManifest({ version: "0.0.0", revision: REV });
  assert.ok(m.files.length >= 150, `${m.files.length} files`);
  assert.deepEqual(m.files.filter((f) => !f.embedded).map((f) => f.path), ["library/LICENSE", "library/README.md"]);
});

// packaging/verify-approved-release.sh against this checkout: its HEAD and Cargo.toml version.
const HEAD = spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
const CARGO_VERSION = /\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/.exec(fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8"))[1];
const RUN = { GITHUB_REPOSITORY: "VircaAI/virca", GITHUB_REF_NAME: `v${CARGO_VERSION}`, GITHUB_SHA: HEAD };
const APPROVED = `VircaAI/virca v${CARGO_VERSION} ${HEAD}`;
function approvedCheck(env, args = []) {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(GITHUB_|APPROVED_RELEASE_SPEC$)/.test(k)));
  const full = { ...clean, ...env };
  for (const k of Object.keys(full)) if (full[k] === undefined) delete full[k];
  return spawnSync(path.join(ROOT, "packaging/verify-approved-release.sh"), args, { env: full, encoding: "utf8" });
}

test("the approved release spec must name exactly this repository, tag and commit", () => {
  assert.match(HEAD, /^[0-9a-f]{40}$/);
  const ok = approvedCheck({ ...RUN, APPROVED_RELEASE_SPEC: APPROVED });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout, `approved release: ${APPROVED}\n`);

  const otherSha = HEAD.replace(/^./, (c) => (c === "0" ? "1" : "0"));
  const previous = CARGO_VERSION === "0.0.9" ? "0.0.8" : "0.0.9";
  const cases = [
    ["missing", { APPROVED_RELEASE_SPEC: undefined }, /APPROVED_RELEASE_SPEC is not set/],
    ["empty", { APPROVED_RELEASE_SPEC: "" }, /APPROVED_RELEASE_SPEC is not set/],
    ["the previous tag", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${previous} ${HEAD}` }, new RegExp(`approved tag v${previous.replaceAll(".", "\\.")} is not this run's tag`)],
    ["another commit", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${CARGO_VERSION} ${otherSha}` }, /approved commit [0-9a-f]{40} is not this run's commit/],
    ["another repository", { APPROVED_RELEASE_SPEC: `VircaAI/virca-rehearsal v${CARGO_VERSION} ${HEAD}` }, /approved repository VircaAI\/virca-rehearsal is not this repository/],
    ["a fork", { APPROVED_RELEASE_SPEC: APPROVED, GITHUB_REPOSITORY: "someone/virca" }, /is not this repository 'someone\/virca'/],
    ["a trailing newline", { APPROVED_RELEASE_SPEC: `${APPROVED}\n` }, /must be exactly/],
    ["a leading space", { APPROVED_RELEASE_SPEC: ` ${APPROVED}` }, /must be exactly/],
    ["two spaces", { APPROVED_RELEASE_SPEC: APPROVED.replace(" v", "  v") }, /must be exactly/],
    ["an uppercase commit id", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${CARGO_VERSION} ${HEAD.toUpperCase()}` }, /must be exactly/],
    ["a short commit id", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${CARGO_VERSION} ${HEAD.slice(0, 7)}` }, /must be exactly/],
    ["an rc tag", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${CARGO_VERSION}-rc.1 ${HEAD}` }, /must be exactly/],
    ["no repository", { APPROVED_RELEASE_SPEC: `v${CARGO_VERSION} ${HEAD}` }, /must be exactly/],
    ["a run of another tag", { APPROVED_RELEASE_SPEC: APPROVED, GITHUB_REF_NAME: `v${previous}` }, /is not this run's tag/],
    ["a tag that is not the Cargo.toml version", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${previous} ${HEAD}`, GITHUB_REF_NAME: `v${previous}` }, /is not the version in Cargo\.toml/],
    ["a run of another commit", { APPROVED_RELEASE_SPEC: `VircaAI/virca v${CARGO_VERSION} ${otherSha}`, GITHUB_SHA: otherSha }, /is not the HEAD of this checkout/],
    ["no run variables", { APPROVED_RELEASE_SPEC: APPROVED, GITHUB_REPOSITORY: undefined, GITHUB_REF_NAME: undefined, GITHUB_SHA: undefined }, /is not this repository ''/],
  ];
  for (const [what, change, message] of cases) {
    const r = approvedCheck({ ...RUN, ...change });
    assert.equal(r.status, 1, `${what}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, message, what);
    assert.equal(r.stdout, "", what);
  }
  const extra = approvedCheck({ ...RUN, APPROVED_RELEASE_SPEC: APPROVED }, ["--bogus"]);
  assert.equal(extra.status, 1);
  assert.match(extra.stderr, /usage: verify-approved-release\.sh \[--outside-environment\]/);
});

// validate runs without an environment, where vars.APPROVED_RELEASE_SPEC can only be a repository
// or organization variable: one that would stand in for a missing `release` environment value.
test("outside the release environment any APPROVED_RELEASE_SPEC fails, even the exact approval", () => {
  const outside = (env, args = ["--outside-environment"]) => approvedCheck({ ...RUN, ...env }, args);
  for (const [what, env] of [["unset", { APPROVED_RELEASE_SPEC: undefined }], ["empty", { APPROVED_RELEASE_SPEC: "" }]]) {
    const r = outside(env);
    assert.equal(r.status, 0, `${what}: ${r.stderr}`);
    assert.equal(r.stdout, "no repository or organization APPROVED_RELEASE_SPEC\n", what);
  }
  for (const [what, value] of [
    ["the exact approval", APPROVED],
    ["another value", "anything"],
    ["a space", " "],
  ]) {
    const r = outside({ APPROVED_RELEASE_SPEC: value });
    assert.equal(r.status, 1, `${what}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /a repository or organization variable APPROVED_RELEASE_SPEC exists/, what);
    assert.equal(r.stdout, "", what);
  }
  // In the environment (no flag) the same exact approval passes.
  assert.equal(approvedCheck({ ...RUN, APPROVED_RELEASE_SPEC: APPROVED }).status, 0);
  const twice = outside({ APPROVED_RELEASE_SPEC: undefined }, ["--outside-environment", "--outside-environment"]);
  assert.equal(twice.status, 1);
  assert.match(twice.stderr, /usage:/);

  // release.yml runs it on the official path of validate, the job without an environment.
  const yml = fs.readFileSync(path.join(ROOT, ".github/workflows/release.yml"), "utf8");
  const validate = /\n {2}validate:\n([\s\S]*?)\n {2}[a-z-]+:\n/.exec(yml)[1];
  assert.doesNotMatch(validate, /\n {4}environment:/);
  assert.match(
    validate,
    /\n {8}if: steps\.check\.outputs\.mode == 'official'\n {8}env:\n {10}APPROVED_RELEASE_SPEC: \$\{\{ vars\.APPROVED_RELEASE_SPEC \}\}\n {8}run: packaging\/verify-approved-release\.sh --outside-environment\n/,
  );
});
