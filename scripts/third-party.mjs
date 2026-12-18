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
//   all    Every workspace crate's dependencies plus the Web UI packages (the repository notice).

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const TARGETS = ["vserv", "vgent", "all"];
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
  const npm = target === "vgent" ? [] : npmPackages(root);
  if (target !== "vgent" && npm.length === 0) throw new Error("web/package-lock.json lists no runtime packages");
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
const COPYRIGHT_STATEMENT = /^copyright\s+(?:\(c\)|©|\d{4})/i;
const COPYRIGHT_HOLDER = /^Copyright\s+(?!License\b)\p{Lu}/u;

/** Copyright lines that a project added to its copy of the Apache-2.0 text (template lines skipped). */
export function apacheCopyrights(text) {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => (COPYRIGHT_STATEMENT.test(l) || COPYRIGHT_HOLDER.test(l)) && !/\[yyyy\]|\{yyyy\}|\[name of copyright owner\]|\{name of copyright owner\}/i.test(l));
}

function title(p) {
  return `${p.name} ${p.version}`;
}

/** THIRD_PARTY_NOTICES text for a collected target. Output depends only on the inputs. */
export function renderNotices({ target, rust, npm }, root = ROOT) {
  const apacheText = fs.readFileSync(path.join(root, "LICENSES/Apache-2.0.txt"), "utf8");
  const texts = new Map(); // hash -> { id, text, users: [] }
  const order = [];
  const lines = [];
  const add = (text, user) => {
    const h = hash(text);
    let t = texts.get(h);
    if (!t) {
      t = { id: null, text: text.replace(/\r\n/g, "\n").replace(/\s+$/, ""), users: [] };
      texts.set(h, t);
      order.push(t);
    }
    if (!t.users.includes(user)) t.users.push(user);
    return t;
  };
  const describe = (p) => {
    const refs = [];
    let apache = false;
    const extraCopyrights = [];
    for (const f of readLicenseFiles(p)) {
      if (isApache2Text(f.text)) {
        apache = true;
        extraCopyrights.push(...apacheCopyrights(f.text));
      } else {
        refs.push(add(f.text, title(p)));
      }
    }
    return { refs, apache, extraCopyrights };
  };

  const thirdRust = rust.packages.filter((p) => !p.workspace);
  const rustInfo = thirdRust.map((p) => [p, describe(p)]);
  const npmInfo = npm.map((p) => [p, describe(p)]);
  const featured = [
    ["@fontsource-variable/inter", "Inter typeface, bundled in the Web UI (SIL Open Font License 1.1)"],
    ["lucide-react", "Lucide icons, bundled in the Web UI (ISC License)"],
  ];
  const featuredIds = new Set();
  for (const [name] of featured) {
    const hit = npmInfo.find(([p]) => p.name === name);
    for (const r of hit?.[1].refs ?? []) featuredIds.add(r);
  }
  let n = 0;
  for (const t of order) t.id = `T${String(++n).padStart(3, "0")}`;
  const anyApache = [...rustInfo, ...npmInfo].some(([, d]) => d.apache);

  const programs = { vserv: "vserv (VSERV, with its embedded Web UI)", vgent: "vgent (VGENT)", all: "vserv, vgent and the Web UI" };
  lines.push(
    "THIRD-PARTY SOFTWARE NOTICES",
    "",
    `VIRCA ${programs[target]} includes the third-party software listed below.`,
    "VIRCA itself is licensed under AGPL-3.0-only, or a commercial license from Whatap Global Inc. (see LICENSE,",
    "COMMERCIAL.md and NOTICE). Each component below remains under its own license.",
    "",
    `Generated by scripts/generate-third-party-notices.mjs --target ${target} from Cargo.lock and`,
    "web/package-lock.json. Do not edit by hand; regenerate it when dependencies change.",
    "",
    `Rust crates: ${thirdRust.length}`,
    ...(target === "vgent" ? [] : [`npm packages in the Web UI: ${npm.length}`]),
    "",
  );

  const rule = "=".repeat(78);
  const section = (name) => lines.push(rule, name, rule, "");
  if (target !== "vgent") {
    section("Fonts and icons");
    for (const [name, heading] of featured) {
      const hit = npmInfo.find(([p]) => p.name === name);
      if (!hit) throw new Error(`${name} is not a Web UI runtime package`);
      // The full text must appear here, so a package without one never falls back to a link.
      if (hit[1].refs.length === 0 || hit[1].refs.some((r) => !r.text.trim())) {
        throw new Error(`${title(hit[0])} has no license text in ${hit[0].dir}: run 'npm --prefix web ci'`);
      }
      lines.push(`${heading}: ${title(hit[0])}`, "");
      for (const r of hit[1].refs) lines.push(r.text, "");
    }
  }

  const listing = (info) => {
    for (const [p, d] of info) {
      const ids = d.refs.map((r) => (featuredIds.has(r) ? `${r.id} (shown above)` : r.id));
      if (d.apache) ids.push("Apache-2.0 text below");
      lines.push(`${title(p)}`);
      lines.push(`  License: ${p.license || "NOASSERTION"}`);
      if (p.repository) lines.push(`  Source: ${p.repository}`);
      for (const c of [...new Set(d.extraCopyrights)]) lines.push(`  ${c}`);
      if (ids.length) lines.push(`  License text: ${ids.join(", ")}`);
      else
        lines.push(
          `  License text: the package ships no license file; the standard ${p.license || "license"} text applies`,
          `  (https://spdx.org/licenses/), with copyright held by its authors${p.author ? ` (${p.author})` : ""}.`,
        );
      lines.push("");
    }
  };
  section("Rust crates");
  listing(rustInfo);
  if (target !== "vgent") {
    section("npm packages in the Web UI");
    listing(npmInfo);
  }

  section("License texts");
  if (anyApache) {
    lines.push("Apache License 2.0 (used by the packages marked 'Apache-2.0 text below')", "", apacheText.replace(/\s+$/, ""), "");
  }
  for (const t of order) {
    if (featuredIds.has(t)) continue;
    lines.push("-".repeat(78), `${t.id}: ${t.users.join(", ")}`, "-".repeat(78), "", t.text, "");
  }
  return lines.join("\n").replace(/\n+$/, "\n");
}
