// SPDX-License-Identifier: AGPL-3.0-only

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ALLOWED_LICENSES = new Set([
  "MIT",
  "MIT-0",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Zlib",
  "Unicode-3.0",
  "Unicode-DFS-2016",
  "CDLA-Permissive-2.0",
  "Unlicense",
  "0BSD",
  "CC0-1.0",
  "BlueOak-1.0.0",
  "Python-2.0",
  "OFL-1.1",
]);

// Build/test-only (never shipped in web/dist or vserv binary) transitive tool exceptions
// required by Tailwind CSS v4 (@tailwindcss/vite -> lightningcss) and jsdom/browserslist.
const DEV_ONLY_TOOL_EXCEPTIONS = [
  { match: /^node_modules\/lightningcss(?:$|[-/])/, license: "MPL-2.0" },
  { match: /^node_modules\/caniuse-lite$/, license: "CC-BY-4.0" },
];

function balanced(s) {
  let depth = 0;
  for (const ch of s) {
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
}

function splitTopLevel(s, sep) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; ) {
    const ch = s[i];
    if (ch === "(") {
      depth += 1;
      i += 1;
    } else if (ch === ")") {
      depth -= 1;
      i += 1;
    } else if (depth === 0 && s.startsWith(sep, i)) {
      parts.push(s.slice(start, i));
      i += sep.length;
      start = i;
    } else {
      i += 1;
    }
  }
  if (parts.length === 0) return null;
  parts.push(s.slice(start));
  return parts;
}

export function isLicenseExprAllowed(expr) {
  if (typeof expr !== "string") return false;
  let s = expr.trim();
  if (!s) return false;
  while (s.startsWith("(") && s.endsWith(")") && balanced(s.slice(1, -1))) {
    s = s.slice(1, -1).trim();
  }
  const orParts = splitTopLevel(s, " OR ");
  if (orParts) return orParts.some((p) => isLicenseExprAllowed(p));
  const andParts = splitTopLevel(s, " AND ");
  if (andParts) return andParts.every((p) => isLicenseExprAllowed(p));
  const slashParts = splitTopLevel(s, "/");
  if (slashParts) return slashParts.some((p) => isLicenseExprAllowed(p));
  return ALLOWED_LICENSES.has(s);
}

export function checkLockfileLicenses(lockfilePath, webDir) {
  const lock = JSON.parse(fs.readFileSync(lockfilePath, "utf8"));
  const packages = lock.packages || {};
  const violations = [];
  let checked = 0;

  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (pkgPath === "") continue;
    // Skip local workspace/file package entry itself (owned by this repo, AGPL-3.0-only).
    if (meta.link === true || pkgPath === "../packages/virca-ui") continue;
    checked += 1;
    let lic = meta.license;
    if (!lic && webDir) {
      const pkgJsonPath = path.join(webDir, pkgPath, "package.json");
      if (fs.existsSync(pkgJsonPath)) {
        try {
          const pj = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
          if (typeof pj.license === "string") lic = pj.license;
          else if (pj.license && typeof pj.license.type === "string") lic = pj.license.type;
          else if (Array.isArray(pj.licenses) && pj.licenses[0]?.type) {
            lic = pj.licenses.map((l) => l.type).join(" OR ");
          }
        } catch {}
      }
    }
    const isDevException =
      meta.dev === true &&
      DEV_ONLY_TOOL_EXCEPTIONS.some((ex) => ex.match.test(pkgPath) && (lic || "").trim() === ex.license);
    if (!isLicenseExprAllowed(lic || "") && !isDevException) {
      violations.push(`${pkgPath} (${meta.version || "?"}): disallowed or missing license "${lic || ""}"`);
    }
  }
  return { checked, violations };
}

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(p, out);
    else out.push(p);
  }
  return out;
}

// Directories every checkout and source archive must have; a missing one fails the check instead
// of silently checking nothing.
export const REQUIRED_DIRS = ["web/src", "web/scripts", "web/public", "packages/virca-ui/src"];
/** Checked when present: the VPILOT console sources. */
const OPTIONAL_DIRS = ["web/pilot"];
const CONFIG_FILES = ["web/vite.config.ts", "web/vite.pilot.config.ts", "web/vitest.config.ts"];

/**
 * Source files to check, relative to the repository root (webDir/..). Inside a git checkout this
 * is `git ls-files` (tracked plus untracked files that are not ignored), so stray build output is
 * never checked; outside git (e.g. an extracted `git archive`) it falls back to walking the tree.
 */
export function listSourceFiles(webDir) {
  const root = path.resolve(webDir, "..");
  const missing = REQUIRED_DIRS.filter((d) => !fs.statSync(path.join(root, d), { throwIfNoEntry: false })?.isDirectory());
  let files = null;
  try {
    const top = execFileSync("git", ["-C", root, "rev-parse", "--show-toplevel"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (fs.realpathSync(top) === fs.realpathSync(root)) {
      const out = execFileSync(
        "git",
        ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ...REQUIRED_DIRS, ...OPTIONAL_DIRS, ...CONFIG_FILES],
        { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] },
      );
      files = [...new Set(out.split("\0").filter(Boolean))].filter((f) => fs.existsSync(path.join(root, f)));
    }
  } catch {
    files = null;
  }
  if (files === null) {
    files = [];
    for (const d of [...REQUIRED_DIRS, ...OPTIONAL_DIRS]) {
      if (missing.includes(d) || !fs.existsSync(path.join(root, d))) continue;
      files.push(...walkFiles(path.join(root, d)).map((f) => path.relative(root, f)));
    }
    files.push(...CONFIG_FILES.filter((f) => fs.existsSync(path.join(root, f))));
  }
  return { root, missing, files: files.map((f) => f.split(path.sep).join("/")).sort() };
}

const CDN_PATTERNS = [
  /https?:\/\/fonts\.googleapis\.com/i,
  /https?:\/\/fonts\.gstatic\.com/i,
  /https?:\/\/cdn\.jsdelivr\.net/i,
  /https?:\/\/unpkg\.com/i,
  /https?:\/\/cdnjs\.cloudflare\.com/i,
  /https?:\/\/cdn\.tailwindcss\.com/i,
  /https?:\/\/esm\.sh/i,
];

const TS_HEADER = "// SPDX-License-Identifier: AGPL-3.0-only";
const CSS_HEADER = "/* SPDX-License-Identifier: AGPL-3.0-only */";
const SVG_HEADER = "<!-- SPDX-License-Identifier: AGPL-3.0-only -->";
/**
 * The per-file copyright line that source headers carried before the one-line SPDX header; the
 * notice now lives only in NOTICE, LICENSE and the About text. Joined from parts so this file does
 * not match its own scan.
 */
export const LEGACY_COPYRIGHT = "Copyright (c) 2026 WhaTap" + " Labs";

const SLASH = { line: ["//"], open: "/*", close: "*/" };
const MARKUP = { line: [], open: "<!--", close: "-->" };

/**
 * The leading comment block of `lines`: the comment and blank lines at the top, ending at the first
 * line of code or markup. Code further down, such as a runtime copyright string, is not part of it.
 */
export function headerBlock(lines, style) {
  const block = [];
  let closing = null;
  for (const line of lines) {
    const t = line.trim();
    if (closing) {
      block.push(line);
      if (t.includes(closing)) closing = null;
    } else if (t === "" || style.line.some((m) => t.startsWith(m))) {
      block.push(line);
    } else if (t.startsWith(style.open)) {
      block.push(line);
      if (!t.slice(style.open.length).includes(style.close)) closing = style.close;
    } else {
      break;
    }
  }
  return block;
}

const COPYRIGHT_MARKS = ["copyright", "\u00a9", "&copy;", "&#169;", "(c)"];
const squash = (line) => line.replace(/\s+/g, "").toLowerCase();
const hasCopyrightMark = (line) => COPYRIGHT_MARKS.some((m) => squash(line).includes(m));

/** A copyright line naming the project's own holder in any spelling, spacing or entity form. */
export function isSelfCopyright(line) {
  return squash(line).includes("whatap") && hasCopyrightMark(line);
}

/**
 * A copyright line that stops before naming its holder (`/* Copyright (c) 2026`), so the holder is
 * on the next line: nothing but marks, years, punctuation and comment syntax.
 */
function copyrightWithoutHolder(line) {
  const rest = COPYRIGHT_MARKS.reduce((s, m) => s.split(m).join(""), squash(line));
  return hasCopyrightMark(line) && !/\p{L}/u.test(rest);
}

/**
 * The project copyright statement in a header block, on one line or split so that the holder
 * follows a holder-less copyright line, as crates/vserv/tests/repo_policy.rs reads it.
 */
export function selfCopyrightStatement(block) {
  for (const [i, line] of block.entries()) {
    if (isSelfCopyright(line)) return line.trim();
    if (copyrightWithoutHolder(line)) {
      const next = block.slice(i + 1).find((l) => /\p{L}/u.test(l));
      if (next !== undefined && squash(next).includes("whatap")) return `${line.trim()} ${next.trim()}`;
    }
  }
  return null;
}

function headerProblem(rel, lines, want, kind, style) {
  if (lines[0]?.trimEnd() !== want) return `${rel}: missing AGPL-3.0-only ${kind}`;
  const block = headerBlock(lines, style);
  const spdx = block.filter((l) => l.includes("SPDX-License-Identifier:")).length;
  if (spdx > 1) return `${rel}: ${spdx} SPDX-License-Identifier lines in the header; keep exactly one`;
  const copyright = selfCopyrightStatement(block);
  if (copyright !== null) {
    return `${rel}: remove the per-file copyright line "${copyright}"; the SPDX line is the whole header`;
  }
  return null;
}

/** The SPDX problem with one source file, or null. `rel` decides the rule by its extension. */
export function spdxProblem(rel, source) {
  const ext = path.extname(rel);
  const lines = source.replace(/\r\n/g, "\n").split("\n"); // a checkout with CRLF line endings
  if ([".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".js"].includes(ext)) {
    return headerProblem(rel, lines, TS_HEADER, "SPDX header", SLASH);
  }
  if (ext === ".css") return headerProblem(rel, lines, CSS_HEADER, "CSS SPDX header", SLASH);
  if (ext === ".svg") return headerProblem(rel, lines, SVG_HEADER, "SVG SPDX comment", MARKUP);
  if (ext === ".html") {
    // An optional `<!doctype html>` line, then the SPDX comment on the next line, as
    // crates/vserv/tests/repo_policy.rs reads `web/index.html`.
    const start = lines[0]?.trim().toLowerCase() === "<!doctype html>" ? 1 : 0;
    return headerProblem(rel, lines.slice(start), SVG_HEADER, "HTML SPDX comment", MARKUP);
  }
  return undefined; // not a checked file type
}

export function checkSpdxAndCdn(webDir) {
  const violations = [];
  const { root, missing, files } = listSourceFiles(webDir);
  for (const d of missing) violations.push(`${d}: required directory is missing`);
  let spdxChecked = 0;

  for (const relRoot of files) {
    const file = path.join(root, relRoot);
    const rel = path.relative(webDir, file).split(path.sep).join("/");
    const text = fs.readFileSync(file, "utf8");
    const problem = spdxProblem(rel, text);
    if (problem === undefined) continue;
    spdxChecked += 1;
    if (problem) violations.push(problem);

    if (!rel.startsWith("scripts/check-web-policy.mjs") && !rel.endsWith(".test.ts") && !rel.endsWith(".test.tsx")) {
      for (const pat of CDN_PATTERNS) {
        if (pat.test(text)) {
          violations.push(`${rel}: forbidden external CDN reference matching ${pat}`);
        }
      }
    }
  }

  // The HTML entry sits outside the listed directories: check its header and CDN references here.
  const indexHtml = path.join(webDir, "index.html");
  if (fs.existsSync(indexHtml)) {
    const html = fs.readFileSync(indexHtml, "utf8");
    spdxChecked += 1;
    const problem = spdxProblem("index.html", html);
    if (problem) violations.push(problem);
    for (const pat of CDN_PATTERNS) {
      if (pat.test(html)) {
        violations.push(`index.html: forbidden external CDN reference matching ${pat}`);
      }
    }
  }

  return { spdxChecked, violations };
}

// Joined from parts so this file does not match its own scan.
const RADIX_REFERENCES = ["@radix-" + "ui/", "--radix" + "-"];
const RADIX_PACKAGE = "radix" + "-ui";
// The unscoped package only where a specifier, package path or URL segment can stand, so prose that
// mentions the library passes.
const RADIX_PACKAGE_PATTERN = new RegExp(`(?<=^|["'\`(/:])${RADIX_PACKAGE}(?=["'\`/@]|$)`);

function radixReferencesIn(text) {
  const found = RADIX_REFERENCES.filter((ref) => text.includes(ref));
  if (RADIX_PACKAGE_PATTERN.test(text)) found.push(RADIX_PACKAGE);
  return found;
}

// Reports the JSON path of every key or string value naming Radix. A matching key is reported once,
// without its contents: a lockfile entry repeats the name in its URL and dependencies.
function walkJsonForRadix(value, jsonPath, report) {
  if (typeof value === "string") {
    if (radixReferencesIn(value).length > 0) report(`${jsonPath} = ${JSON.stringify(value)}`);
  } else if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${jsonPath}[${Array.isArray(value) ? key : JSON.stringify(key)}]`;
      if (radixReferencesIn(key).length > 0) report(childPath);
      else walkJsonForRadix(child, childPath, report);
    }
  }
}

export function checkRadixReferences(webDir) {
  const violations = [];
  const sharedUiDir = path.join(webDir, "..", "packages", "virca-ui");
  const relative = (file) => path.relative(webDir, file).replaceAll("\\", "/");

  const jsonFiles = [
    path.join(webDir, "package.json"),
    path.join(sharedUiDir, "package.json"),
    path.join(webDir, "package-lock.json"),
  ].filter((p) => fs.existsSync(p));
  for (const file of jsonFiles) {
    walkJsonForRadix(JSON.parse(fs.readFileSync(file, "utf8")), "$", (where) => {
      violations.push(`${relative(file)}: forbidden Radix reference at ${where}`);
    });
  }

  // Reuse the SPDX inventory, including public assets, scripts and both Vite configs.
  // Read tsconfig as text because comments are valid there.
  const { root, files } = listSourceFiles(webDir);
  const sources = files.map((rel) => path.join(root, rel));
  for (const name of ["index.html", "tsconfig.json"]) {
    const file = path.join(webDir, name);
    if (fs.existsSync(file)) sources.push(file);
  }
  for (const file of sources) {
    const data = fs.readFileSync(file);
    if (data.includes(0)) continue; // Binary assets such as fonts.
    data.toString("utf8").split("\n").forEach((line, i) => {
      for (const ref of radixReferencesIn(line)) {
        violations.push(`${relative(file)}:${i + 1}: forbidden Radix reference "${ref}" in: ${line.trim()}`);
      }
    });
  }

  return { violations };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const lockfilePath = path.join(webDir, "package-lock.json");
  if (!fs.existsSync(lockfilePath)) {
    console.error("ERROR: web/package-lock.json is missing");
    process.exit(1);
  }
  const lic = checkLockfileLicenses(lockfilePath, webDir);
  const src = checkSpdxAndCdn(webDir);
  const radix = checkRadixReferences(webDir);
  const all = [...lic.violations, ...src.violations, ...radix.violations];
  if (all.length > 0) {
    console.error(`Web policy failed (${all.length} violation(s)):`);
    for (const v of all) console.error(`  - ${v}`);
    process.exit(1);
  }
  console.log(`check-web-policy OK: ${lic.checked} npm packages verified, ${src.spdxChecked} source files checked (SPDX + no CDN), Radix references: ${radix.violations.length}.`);
}
