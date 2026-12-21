// SPDX-License-Identifier: AGPL-3.0-only

// Web UI freshness guard. `npm run build` records a hash of every Web UI build input in
// dist/.vite/virca-web-fingerprint.json; vserv's build.rs embeds it in the `web-ui-stamp`
// (`<version>+<hash>`), and packaging and scripts/check.sh compare both against the sources.
//
//   node web/scripts/web-fingerprint.mjs write                         after vite build
//   node web/scripts/web-fingerprint.mjs check                         web/dist is complete and
//                                                                      matches the sources
//   node web/scripts/web-fingerprint.mjs check-binary <vserv> <ver>    vserv embeds this exact UI

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const FINGERPRINT_FILE = path.join(".vite", "virca-web-fingerprint.json");

const WEB_INPUTS = ["index.html", "vite.config.ts", "package.json", "package-lock.json", "tsconfig.json", "src", "public"];
const SHARED_UI = path.join("..", "packages", "virca-ui");
const SKIP_DIRS = new Set(["node_modules", "dist"]);
// Tests and documentation never reach the bundle (src/styles/tokens.css keeps Tailwind from scanning
// the tests), so editing them does not make web/dist stale.
const NOT_BUNDLED = /^src\/test\/|\.(test|spec)\.tsx?$|\.md$/;
export const MANIFEST_FILE = path.join(".vite", "manifest.json");

function collect(abs, out) {
  if (!fs.existsSync(abs)) return;
  if (!fs.statSync(abs).isDirectory()) {
    out.push(abs);
    return;
  }
  for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
    if (entry.name.startsWith(".") || (entry.isDirectory() && SKIP_DIRS.has(entry.name))) continue;
    collect(path.join(abs, entry.name), out);
  }
}

/** SHA-256 over the sorted Web UI build inputs: each file's path, length and bytes. */
export function inputsFingerprint(webDir) {
  const files = [];
  for (const p of WEB_INPUTS) collect(path.join(webDir, p), files);
  collect(path.join(webDir, SHARED_UI), files);
  const rels = files
    .map((f) => [path.relative(webDir, f).split(path.sep).join("/"), f])
    .filter(([rel]) => !NOT_BUNDLED.test(rel));
  rels.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const hash = crypto.createHash("sha256");
  for (const [rel, abs] of rels) {
    const bytes = fs.readFileSync(abs);
    hash.update(`${rel}\0${bytes.length}\0`);
    hash.update(bytes);
  }
  return hash.digest("hex");
}

export function readDistFingerprint(webDir) {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(webDir, "dist", FINGERPRINT_FILE), "utf8")).inputs;
    return typeof v === "string" ? v : null;
  } catch {
    return null;
  }
}

export function writeDistFingerprint(webDir) {
  const inputs = inputsFingerprint(webDir);
  const file = path.join(webDir, "dist", FINGERPRINT_FILE);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify({ algorithm: "sha256", inputs })}\n`);
  return inputs;
}

const REBUILD = "run `npm --prefix web ci && npm --prefix web run build`";

/** What is wrong with dist's Vite manifest or the files it lists (lazy chunks included), or null. */
function manifestProblem(distDir) {
  let chunks;
  try {
    chunks = Object.entries(JSON.parse(fs.readFileSync(path.join(distDir, MANIFEST_FILE), "utf8")));
  } catch (e) {
    return `cannot read ${MANIFEST_FILE} (${e.message})`;
  }
  if (chunks.length === 0) return `${MANIFEST_FILE} lists no files`;
  for (const [key, chunk] of chunks) {
    if (typeof chunk?.file !== "string") return `${MANIFEST_FILE} entry ${key} has no file`;
    for (const rel of [chunk.file, ...(chunk.css ?? []), ...(chunk.assets ?? [])]) {
      const stat = fs.statSync(path.join(distDir, rel), { throwIfNoEntry: false });
      if (!stat?.isFile()) return `${MANIFEST_FILE} lists missing ${rel} (from ${key})`;
      if (stat.size === 0) return `${MANIFEST_FILE} lists empty ${rel} (from ${key})`;
    }
  }
  return null;
}

export function checkDist(webDir) {
  if (!fs.existsSync(path.join(webDir, "dist", "index.html"))) {
    return { ok: false, message: `web/dist/index.html is missing: ${REBUILD}` };
  }
  const problem = manifestProblem(path.join(webDir, "dist"));
  if (problem) return { ok: false, message: `web/dist is incomplete: ${problem}: ${REBUILD}` };
  const recorded = readDistFingerprint(webDir);
  if (!recorded) {
    return { ok: false, message: `web/dist has no ${FINGERPRINT_FILE} (built without npm run build): ${REBUILD}` };
  }
  const current = inputsFingerprint(webDir);
  if (recorded !== current) {
    return { ok: false, message: `web/dist is stale: built from inputs ${recorded}, sources are now ${current}: ${REBUILD}` };
  }
  return { ok: true, message: `web/dist is fresh (${current})` };
}

export function checkBinary(webDir, binPath, version) {
  const stamp = `${version}+${inputsFingerprint(webDir)}`;
  let bytes;
  try {
    bytes = fs.readFileSync(binPath);
  } catch (e) {
    return { ok: false, message: `cannot read ${binPath}: ${e.message}` };
  }
  if (!bytes.includes(Buffer.from(stamp))) {
    return {
      ok: false,
      message:
        `${binPath} does not embed web-ui-stamp ${stamp}: it was built without the Web UI, ` +
        `from older Web UI sources or for another version; ${REBUILD} and rebuild vserv`,
    };
  }
  return { ok: true, message: `${binPath} embeds web-ui-stamp ${stamp}` };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const [cmd, ...args] = process.argv.slice(2);
  let result;
  if (cmd === "write") {
    result = { ok: true, message: `wrote web/dist/${FINGERPRINT_FILE} (${writeDistFingerprint(webDir)})` };
  } else if (cmd === "check") {
    result = checkDist(webDir);
  } else if (cmd === "check-binary" && args.length === 2) {
    result = checkBinary(webDir, args[0], args[1]);
  } else {
    console.error("usage: web-fingerprint.mjs write | check | check-binary <vserv binary> <version>");
    process.exit(2);
  }
  (result.ok ? console.log : console.error)(result.message);
  process.exit(result.ok ? 0 : 1);
}
