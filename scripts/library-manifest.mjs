// SPDX-License-Identifier: AGPL-3.0-only

// Records where the function library in library/ comes from: every file with its SHA-256, size,
// license (Apache-2.0, see library/LICENSE), its URL at the source revision, and whether vserv
// embeds it (crates/vserv/build.rs: *.yaml, *.book and *.page anywhere under library/, and
// library/prompts/**/*.md). The release workflow keeps it as a build artifact next to the 12
// release files, not as a release asset (launch-runbook G4-2 counts 14 assets).
//
//   node scripts/library-manifest.mjs [--out FILE]
//       writes the manifest (default: stdout). The source is VSERV_SOURCE_URL (default
//       https://github.com/VircaAI/virca) at VSERV_SOURCE_REV (default: HEAD); library/ must be
//       the committed state of that revision.
//   node scripts/library-manifest.mjs --check FILE [--binary VSERV...]
//       fails unless FILE is the manifest this checkout produces, byte for byte, and every
//       embedded file's bytes are in each vserv binary.
//
// The output depends only on the library files and the source, so the same commit gives the same bytes.

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ROOT } from "./third-party.mjs";

export const DEFAULT_SOURCE_URL = "https://github.com/VircaAI/virca";
const SPDX_APACHE = new Set([
  "# SPDX-License-Identifier: Apache-2.0",
  "// SPDX-License-Identifier: Apache-2.0",
  "<!-- SPDX-License-Identifier: Apache-2.0 -->",
]);

/** Whether crates/vserv/build.rs embeds the library file at `rel` (relative to library/). */
export function embedded(rel) {
  const ext = path.posix.extname(rel);
  return [".yaml", ".book", ".page"].includes(ext) || (rel.startsWith("prompts/") && ext === ".md");
}

function walk(dir, base, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    const rel = base ? `${base}/${e.name}` : e.name;
    if (e.isDirectory()) walk(abs, rel, out);
    else if (e.isFile()) out.push(rel);
    else throw new Error(`library/${rel} is not a regular file or directory`);
  }
  return out;
}

/** The manifest of `<root>/library` as an object. Throws when a file has no Apache-2.0 license. */
export function libraryManifest({ root = ROOT, version, source = DEFAULT_SOURCE_URL, revision }) {
  if (!/^[0-9a-f]{40}$/.test(revision ?? "")) throw new Error(`the revision must be a 40-character commit id, got ${revision}`);
  const lib = path.join(root, "library");
  const apache = fs.readFileSync(path.join(root, "LICENSES/Apache-2.0.txt"));
  const rels = walk(lib, "", []).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const files = rels.map((rel) => {
    const bytes = fs.readFileSync(path.join(lib, rel));
    const licensed =
      rel === "LICENSE"
        ? bytes.equals(apache)
        : bytes.toString("utf8").split("\n", 25).some((l) => SPDX_APACHE.has(l.trim()));
    if (!licensed) {
      throw new Error(rel === "LICENSE" ? "library/LICENSE is not LICENSES/Apache-2.0.txt" : `library/${rel} has no Apache-2.0 SPDX-License-Identifier line near its top`);
    }
    return {
      path: `library/${rel}`,
      sha256: crypto.createHash("sha256").update(bytes).digest("hex"),
      size: bytes.length,
      license: "Apache-2.0",
      embedded: embedded(rel),
      origin: `${source.replace(/\/+$/, "")}/blob/${revision}/library/${rel}`,
    };
  });
  return {
    manifestVersion: 1,
    description: "Every file under library/ at this revision; embedded: built into vserv (crates/vserv/build.rs).",
    version,
    source,
    revision,
    license: "Apache-2.0",
    licenseFile: "library/LICENSE",
    files,
  };
}

/** The manifest as the bytes written to a file. */
export const manifestText = (m) => `${JSON.stringify(m, null, 2)}\n`;

/** Library files in `manifest` that vserv embeds but `binary` (a Buffer) does not contain. */
export function missingFromBinary(manifest, binary, root = ROOT) {
  return manifest.files.filter((f) => f.embedded && !binary.includes(fs.readFileSync(path.join(root, f.path)))).map((f) => f.path);
}

const git = (...args) => execFileSync("git", ["-C", ROOT, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

/** The manifest of this checkout, which must be committed at the source revision. */
function checkoutManifest() {
  const head = git("rev-parse", "--verify", "HEAD").trim();
  const revision = process.env.VSERV_SOURCE_REV || head;
  if (revision !== head) throw new Error(`VSERV_SOURCE_REV ${revision} is not the checked-out commit ${head}`);
  const dirty = git("status", "--porcelain", "--untracked-files=all", "--ignored", "--", "library");
  if (dirty) throw new Error(`library/ differs from commit ${head}:\n${dirty}`);
  const version = /\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/.exec(fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8"))?.[1];
  return libraryManifest({ version, source: process.env.VSERV_SOURCE_URL || DEFAULT_SOURCE_URL, revision });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const usage = () => {
    console.error("usage: library-manifest.mjs [--out FILE] | --check FILE [--binary VSERV...]");
    process.exit(2);
  };
  try {
    if (args[0] === "--check") {
      const file = args[1];
      if (!file || (args.length > 2 && (args[2] !== "--binary" || args.length < 4))) usage();
      const want = manifestText(checkoutManifest());
      if (fs.readFileSync(file, "utf8") !== want) throw new Error(`${file} is not the library manifest of this checkout`);
      const manifest = JSON.parse(want);
      for (const bin of args.slice(3)) {
        const missing = missingFromBinary(manifest, fs.readFileSync(bin));
        if (missing.length) throw new Error(`${bin} does not embed ${missing.length} library file(s) as committed:\n  ${missing.join("\n  ")}`);
      }
      const n = manifest.files.filter((f) => f.embedded).length;
      console.log(`${file}: ${manifest.files.length} library files at ${manifest.revision}; ${n} embedded${args.length > 3 ? `, all present in ${args.length - 3} vserv binaries` : ""}`);
    } else if (args.length === 0 || (args[0] === "--out" && args.length === 2)) {
      const text = manifestText(checkoutManifest());
      if (args[0] === "--out") fs.writeFileSync(args[1], text);
      else process.stdout.write(text);
    } else usage();
  } catch (e) {
    console.error(`library-manifest: ${e.message}`);
    process.exit(1);
  }
}
