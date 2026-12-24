// SPDX-License-Identifier: AGPL-3.0-only

// Collects the third-party packages that ship in each VIRCA program, for THIRD_PARTY_NOTICES and
// the SPDX SBOMs. Inputs are Cargo.lock (through `cargo metadata --locked`), the crate sources in
// the local cargo registry, web/package-lock.json and web/node_modules. No network access is needed
// once `cargo fetch --locked` and `npm --prefix web ci` have run. A package whose files are missing
// or of another version is an error, never a shorter notice.
//
// Targets:
//   vserv  Rust crates linked into vserv, plus the npm packages bundled into its embedded Web UI.
//   vgent  Rust crates linked into vgent.
//   vpilot Rust crates linked into vpilot.
//   all    Every workspace crate's dependencies plus the Web UI packages (the repository notice).

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const TARGETS = ["vserv", "vgent", "vpilot", "all"];
/** Programs whose package carries the embedded Web UI (and so its npm packages). */
const WITH_WEB = new Set(["vserv", "all"]);
const LICENSE_FILE = /^(licen[cs]e|copying|copyright|notice|unlicense)([-._].*)?$/i;

/**
 * Runs `cargo metadata` for the workspace, offline first, then online if the cache lacks a crate.
 * With `platform` (a Rust target triple) only the dependencies of that platform are resolved.
 */
export function cargoMetadata(root = ROOT, { platform = null } = {}) {
  const cargo = process.env.CARGO || "cargo";
  const base = ["metadata", "--locked", "--format-version", "1", "--manifest-path", path.join(root, "Cargo.toml")];
  if (platform) base.push("--filter-platform", platform);
  const run = (extra) =>
    execFileSync(cargo, [...base, ...extra], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  try {
    return JSON.parse(run(["--offline"]));
  } catch (offlineErr) {
    if (process.env.VIRCA_OFFLINE === "1") {
      throw new Error(`cargo metadata --offline failed (run 'cargo fetch --locked' first): ${offlineErr.stderr || offlineErr.message}`);
    }
    return JSON.parse(run([]));
  }
}

/** `name@version` -> sha256 checksum, from Cargo.lock. */
export function cargoLockChecksums(root = ROOT) {
  const out = new Map();
  let name = null;
  let version = null;
  for (const line of fs.readFileSync(path.join(root, "Cargo.lock"), "utf8").split("\n")) {
    if (line === "[[package]]") {
      name = version = null;
      continue;
    }
    const m = /^(name|version|checksum) = "(.*)"$/.exec(line);
    if (!m) continue;
    if (m[1] === "name") name = m[2];
    else if (m[1] === "version") version = m[2];
    else if (name && version) out.set(`${name}@${version}`, m[2]);
  }
  return out;
}

/** Normalizes legacy `MIT/Apache-2.0` license strings into SPDX expressions. */
export function spdxExpression(license) {
  if (typeof license !== "string" || !license.trim()) return null;
  return license
    .split("/")
    .map((s) => s.trim())
    .join(" OR ");
}

/** Throws unless `dir` is a directory; `fix` is the command that puts it there. */
function requireDir(dir, what, fix) {
  if (!fs.statSync(dir, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`${what} is missing (${dir}): run '${fix}'`);
}

const MIT_TERMS = `Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`;

// The LICENSE file of the upstream release tag, for exact versions whose published archive omits
// it. Keyed by version so that an upgrade that still ships no file never reuses another release's
// copyright notice.
const UPSTREAM_LICENSES = new Map([
  // https://github.com/meta/astryx/blob/v0.7.22/LICENSE
  ["npm:@astryxdesign/core@0.7.22", `MIT License\n\nCopyright (c) 2026 Meta Platforms, Inc.\n\n${MIT_TERMS}`],
  // https://github.com/facebook/stylex/blob/d7e6174c5384c64b87bc5fde1f57eedd7c11c5aa/LICENSE
  ["npm:@stylexjs/stylex@0.19.2", `MIT License\n\nCopyright (c) Meta Platforms, Inc. and affiliates.\n\n${MIT_TERMS}`],
  // https://github.com/tokio-rs/valuable/blob/v0.1.1/LICENSE
  [
    "cargo:valuable@0.1.1",
    `Copyright (c) 2021 Valuable Contributors

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
`,
  ],
]);

/** The package's own license files, else the upstream LICENSE pinned to its exact version. */
function readLicenseFiles(p) {
  const names = fs
    .readdirSync(p.dir, { withFileTypes: true })
    .filter((e) => e.isFile() && LICENSE_FILE.test(e.name))
    .map((e) => e.name);
  const extra = p.licenseFile;
  if (extra && !names.includes(extra) && fs.existsSync(path.join(p.dir, extra))) names.push(extra);
  if (names.length === 0) {
    const upstream = UPSTREAM_LICENSES.get(`${p.ecosystem}:${p.name}@${p.version}`);
    return upstream ? [{ name: "LICENSE", text: upstream }] : [];
  }
  return names.sort().map((name) => ({ name, text: fs.readFileSync(path.join(p.dir, name), "utf8") }));
}

/**
 * Rust packages reachable from the target's workspace crates through normal (linked) dependencies.
 * Build and dev dependencies never end up in a binary and are left out. The platforms are those
 * `meta` was resolved for (every one by default), never the machine that generates the result.
 */
export function rustPackages(meta, target) {
  const ws = new Set(meta.workspace_members);
  const byId = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const roots =
    target === "all"
      ? [...ws]
      : meta.packages.filter((p) => ws.has(p.id) && p.name === target).map((p) => p.id);
  if (roots.length === 0) throw new Error(`no workspace crate named ${target}`);
  const seen = new Set();
  const edges = [];
  const stack = [...roots];
  while (stack.length) {
    const id = stack.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    for (const d of nodes.get(id)?.deps ?? []) {
      if (!d.dep_kinds.some((k) => k.kind === null)) continue;
      edges.push([id, d.pkg]);
      stack.push(d.pkg);
    }
  }
  const pkgs = [...seen].map((id) => {
    const p = byId.get(id);
    const dir = path.dirname(p.manifest_path);
    requireDir(dir, `source of crate ${p.name} ${p.version}`, "cargo fetch --locked");
    return {
      id,
      ecosystem: "cargo",
      name: p.name,
      version: p.version,
      workspace: ws.has(id),
      license: ws.has(id) ? "AGPL-3.0-only" : spdxExpression(p.license),
      repository: p.repository || null,
      source: p.source || null,
      dir,
      licenseFile: p.license_file || null,
    };
  });
  return { roots, packages: sortPackages(pkgs), edges };
}

/**
 * npm packages that end up in web/dist: everything in the lockfile that a production install needs.
 * `devOptional` marks packages that only dev dependencies and optional peers ask for (@types/react).
 */
export function npmPackages(root = ROOT) {
  const webDir = path.join(root, "web");
  const install = "npm --prefix web ci";
  requireDir(path.join(webDir, "node_modules"), "web/node_modules", install);
  const lock = JSON.parse(fs.readFileSync(path.join(webDir, "package-lock.json"), "utf8"));
  const out = [];
  for (const [key, meta] of Object.entries(lock.packages || {})) {
    if (!key.startsWith("node_modules/") || meta.dev || meta.devOptional || meta.link) continue;
    const name = meta.name || key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    const dir = path.join(webDir, key);
    requireDir(dir, `npm package ${name} ${meta.version}`, install);
    const pj = path.join(dir, "package.json");
    if (!fs.existsSync(pj)) throw new Error(`npm package ${name} ${meta.version} has no package.json (${dir}): run '${install}'`);
    const j = JSON.parse(fs.readFileSync(pj, "utf8"));
    if (j.version !== meta.version) {
      throw new Error(`web/node_modules has ${name} ${j.version}, web/package-lock.json has ${meta.version}: run '${install}'`);
    }
    const license = meta.license || (typeof j.license === "string" ? j.license : j.license?.type);
    const author = typeof j.author === "string" ? j.author : j.author?.name || null;
    const repository = typeof j.repository === "string" ? j.repository : j.repository?.url || null;
    out.push({
      id: key,
      ecosystem: "npm",
      name,
      version: meta.version,
      workspace: false,
      license: spdxExpression(license),
      repository,
      author,
      resolved: meta.resolved || null,
      integrity: meta.integrity || null,
      dir,
    });
  }
  return sortPackages(out);
}

function sortPackages(pkgs) {
  return pkgs.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : a.version > b.version ? 1 : 0));
}

/**
 * Every package that ships in a target, with Rust dependency edges. `platform` (a Rust target
 * triple) leaves out crates that only other platforms link; by default every platform is included.
 */
export function collect(target, { root = ROOT, platform = null, meta = cargoMetadata(root, { platform }) } = {}) {
  if (!TARGETS.includes(target)) throw new Error(`unknown target ${target} (${TARGETS.join(", ")})`);
  const rust = rustPackages(meta, target);
  const npm = WITH_WEB.has(target) ? npmPackages(root) : [];
  if (WITH_WEB.has(target) && npm.length === 0) throw new Error("web/package-lock.json lists no runtime packages");
  return { target, rust, npm };
}

const norm = (t) => t.replace(/\s+/g, " ").trim();
const hash = (t) => crypto.createHash("sha256").update(norm(t)).digest("hex");

/** True for a file holding the Apache License 2.0 text (possibly with a filled-in appendix). */
export function isApache2Text(text) {
  const head = text.slice(0, 600);
  return /Apache License/i.test(head) && /Version 2\.0, January 2004/i.test(head) && /TERMS AND CONDITIONS/.test(text);
}

// A copyright statement: "Copyright" with (c), © or a year, or capitalized before a holder's name
// ("Copyright Individual contributors"). The license prose also has lines that start with the word:
// "copyright notice that is included in...", "Copyright License. Subject to...".
const COPYRIGHT_STATEMENT = /^(?:copyright|\(c\)|©)\s*(?:\(c\)|©|\d{4})/i;
const COPYRIGHT_HOLDER = /^Copyright\s+(?!License\b|Owner\b|Notice\b|notice\b|holders?\b)\p{Lu}/u;
const TEMPLATE_LINE = /\[yyyy\]|\{yyyy\}|<year>|\[name of copyright owner\]|\{name of copyright owner\}|<copyright holders?>|<owner>/i;

/** True for a line that states a copyright (not license prose that starts with the word). */
export function isCopyrightLine(line) {
  const t = line.trim().replace(/^(?:\/\/|#|\*)\s*/, "");
  return COPYRIGHT_STATEMENT.test(t) || COPYRIGHT_HOLDER.test(t) || /^all rights reserved\.?$/i.test(t);
}

/** The copyright lines a file states, template placeholders left out. */
export function copyrightLines(text) {
  return text
    .split("\n")
    .filter((l) => isCopyrightLine(l) && !TEMPLATE_LINE.test(l))
    .map((l) => l.trim().replace(/^(?:\/\/|#|\*)\s*/, ""));
}

/** Copyright lines that a project added to its copy of the Apache-2.0 text (template lines skipped). */
export function apacheCopyrights(text) {
  return copyrightLines(text);
}

// --- Matching a package's license file against the standard (SPDX) texts in LICENSES/ ----------
//
// A file counts as a standard license only when, after its copyright lines and its title lines are
// removed, every remaining word equals the SPDX reference text (URLs and punctuation aside). The
// only gaps allowed are the SPDX placeholders (<year>, <copyright holders>, ...) and, for
// Apache-2.0, leaving out the appendix. Anything else, however small, keeps the package's own text.

const STANDARD_SKIP = new Set(["AGPL-3.0-only", "CC-BY-3.0"]);
const words = (t) => t.replace(/https?:\/\/\S+/g, " ").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
const isTitleLine = (l) => {
  const t = l.trim();
  return t.length > 0 && t.length <= 80 && /\b(licen[cs]e|notice)\b/i.test(t) && !/[.;:,]$/.test(t) && t.split(/\s+/).length <= 10;
};
function licenseBody(text) {
  // Copyright lines, and the template's own unfilled one ("Copyright [yyyy] [name of copyright owner]").
  const lines = text.replace(/\r\n/g, "\n").split("\n").filter((l) => !isCopyrightLine(l) && !TEMPLATE_LINE.test(l));
  // Title lines ("MIT License", "UNICODE LICENSE V3", "COPYRIGHT AND PERMISSION NOTICE") at the top only.
  while (lines.length && (!lines[0].trim() || isTitleLine(lines[0]))) lines.shift();
  return lines.join("\n");
}
const templateCache = new Map();
function standardTemplates(root) {
  if (templateCache.has(root)) return templateCache.get(root);
  const dir = path.join(root, "LICENSES");
  const out = [];
  for (const f of fs.readdirSync(dir).sort()) {
    const id = f.replace(/\.txt$/, "");
    if (!f.endsWith(".txt") || id.startsWith("LicenseRef-") || STANDARD_SKIP.has(id)) continue;
    const w = words(licenseBody(fs.readFileSync(path.join(dir, f), "utf8")).replace(/<[^>]*>/g, " zzplaceholderzz "));
    const parts = w.split("zzplaceholderzz").map((x) => x.trim().replace(/ /g, "\\s"));
    let body = parts.filter(Boolean).join("(?:\\s\\S+){0,12}\\s");
    if (id === "Apache-2.0") {
      // The appendix (how to apply the license) is not part of the terms: a copy may leave it out,
      // but when present it must be the official one word for word.
      const end = "end\\sof\\sterms\\sand\\sconditions";
      const cut = body.indexOf(end) + end.length;
      body = `${body.slice(0, cut)}(?:${body.slice(cut)})?`;
    }
    out.push([id, new RegExp(`^${body}$`)]);
  }
  templateCache.set(root, out);
  return out;
}

/** The SPDX id whose standard text `text` is (copyright lines aside), or null for any other text. */
export function standardLicense(text, root = ROOT) {
  const w = words(licenseBody(text));
  if (!w) return null;
  for (const [id, re] of standardTemplates(root)) if (re.test(w)) return id;
  return null;
}

/** `LicenseRef-<package>-<version>-<file>`: REUSE allows letters, digits, '.' and '-'. */
function licenseRefName(p, fileName) {
  const clean = (s) => s.replace(/[^A-Za-z0-9.]+/g, "-").replace(/^-+|-+$/g, "");
  return `LicenseRef-${clean(p.name)}-${clean(p.version)}-${clean(fileName)}`;
}

/** SPDX ids named in a license expression ("MIT OR Apache-2.0", "Apache-2.0 WITH LLVM-exception"). */
function expressionIds(expr) {
  return [...new Set((expr || "").replace(/[()]/g, " ").split(/\s+/).filter((t) => t && !/^(AND|OR|WITH)$/.test(t)))];
}

function title(p) {
  return `${p.name} ${p.version}`;
}

/**
 * THIRD_PARTY_NOTICES for a collected target, and the license texts it points to. Each license
 * text is one file under LICENSES/: the SPDX text for a standard license, or the package's own
 * file, verbatim, as LicenseRef-*.txt when it differs from the standard text in any word.
 * Returns `{ text, refs }`; `refs` are the LicenseRef files ({ name, text }) to write.
 */
export function renderNotices({ target, rust, npm }, root = ROOT) {
  const refsByHash = new Map(); // hash -> { name, text }
  const describe = (p) => {
    const files = new Set();
    const copyrights = [];
    const own = readLicenseFiles(p);
    for (const f of own) {
      if (!f.text.trim()) throw new Error(`${title(p)} has no license text in ${p.dir}/${f.name} (the file is empty)`);
      copyrights.push(...copyrightLines(f.text));
      const id = standardLicense(f.text, root);
      if (id) {
        files.add(`LICENSES/${id}.txt`);
        continue;
      }
      const h = hash(f.text);
      let ref = refsByHash.get(h);
      if (!ref) {
        ref = { name: licenseRefName(p, f.name), text: f.text.replace(/\r\n/g, "\n").replace(/\s+$/, "") + "\n" };
        refsByHash.set(h, ref);
      }
      files.add(`LICENSES/${ref.name}.txt`);
    }
    let shipsNone = false;
    if (own.length === 0) {
      // No license file in the package: the standard text of every license its metadata names.
      // A choice (OR only) needs the texts of the licenses VIRCA takes it under; anything else needs all.
      const have = (id) => fs.existsSync(path.join(root, "LICENSES", `${id}.txt`));
      const all = expressionIds(p.license);
      const choice = /\bOR\b/.test(p.license || "") && !/\b(AND|WITH)\b/.test(p.license || "");
      const ids = choice ? all.filter(have) : all;
      const missing = ids.filter((id) => !have(id));
      if (ids.length === 0 || missing.length) {
        throw new Error(`${title(p)} ships no license file and LICENSES/ has no standard text for '${p.license || "no license"}'`);
      }
      for (const id of ids) files.add(`LICENSES/${id}.txt`);
      shipsNone = true;
    }
    return { files: [...files].sort(), copyrights: [...new Set(copyrights)], shipsNone };
  };

  const thirdRust = rust.packages.filter((p) => !p.workspace);
  const rustInfo = thirdRust.map((p) => [p, describe(p)]);
  const npmInfo = npm.map((p) => [p, describe(p)]);

  const programs = { vserv: "vserv (VSERV, with its embedded Web UI)", vgent: "vgent (VGENT)", vpilot: "vpilot (VPILOT)", all: "vserv, vgent, vpilot and the Web UI" };
  const lines = [
    "THIRD-PARTY SOFTWARE NOTICES",
    "",
    `VIRCA ${programs[target]} includes the third-party software listed below.`,
    "VIRCA itself is licensed under AGPL-3.0-only, or a commercial license from Whatap Global Inc. (see LICENSE,",
    "COMMERCIAL.md and NOTICE). Each component below remains under its own license.",
    "",
    "Each entry lists the component's copyright notices and the files under LICENSES/ that hold its",
    "license texts. LICENSES/<SPDX-ID>.txt is the standard text of that license (from the SPDX License",
    "List; Apache-2.0 is the text published at apache.org). It is used only where the component's own",
    "license file matches it word for word apart from its title and copyright lines; the copyright",
    "lines are kept in the entry. Where a component's file differs in any other word, it is kept",
    "verbatim as LICENSES/LicenseRef-<component>-<version>-<file>.txt.",
    "",
    `Generated by scripts/generate-third-party-notices.mjs --target ${target} from Cargo.lock and`,
    "web/package-lock.json. Do not edit by hand; regenerate it when dependencies change.",
    "",
    `Rust crates: ${thirdRust.length}`,
    ...(WITH_WEB.has(target) ? [`npm packages in the Web UI: ${npm.length}`] : []),
    "",
  ];
  const rule = "=".repeat(78);
  const section = (name) => lines.push(rule, name, rule, "");
  const listing = (info) => {
    for (const [p, d] of info) {
      lines.push(title(p));
      lines.push(`  License: ${p.license || "NOASSERTION"}`);
      if (p.repository) lines.push(`  Source: ${p.repository}`);
      for (const c of d.copyrights) lines.push(`  ${c}`);
      if (d.copyrights.length === 0) lines.push(`  Copyright: its authors${p.author ? ` (${p.author})` : ""}`);
      if (d.shipsNone) lines.push("  (The package ships no license file; the standard texts of its licenses apply.)");
      lines.push(`  License texts: ${d.files.join(", ")}`, "");
    }
  };
  section("Rust crates");
  listing(rustInfo);
  if (WITH_WEB.has(target)) {
    section("npm packages in the Web UI");
    listing(npmInfo);
  }
  const refs = [...refsByHash.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
  return { text: lines.join("\n").replace(/\n+$/, "\n"), refs };
}

/** Every file under LICENSES/ the notices point to, for a check that none is missing. */
export function referencedLicenseFiles(noticeText) {
  return [...new Set([...noticeText.matchAll(/LICENSES\/[A-Za-z0-9.-]+\.txt/g)].map((m) => m[0]))].sort();
}
