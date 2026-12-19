// SPDX-License-Identifier: AGPL-3.0-only

// Writes THIRD_PARTY_NOTICES for one VIRCA program, and the license texts it points to.
//
//   node scripts/generate-third-party-notices.mjs [--target vserv|vgent|all] [--out FILE] [--licenses DIR]
//
// The default (--target all, --out THIRD_PARTY_NOTICES, --licenses LICENSES) is the repository
// notice that vserv serves at /legal/THIRD_PARTY_NOTICES: it rewrites the LicenseRef-*.txt files in
// LICENSES/ and removes those no package uses any more; scripts/check.sh fails when either drifts
// from the lockfiles. Packages use --target vserv or vgent with --licenses <archive>/doc/LICENSES,
// which receives every license text the notice names (standard and LicenseRef) and nothing else.

import fs from "node:fs";
import path from "node:path";
import { collect, referencedLicenseFiles, renderNotices, ROOT, TARGETS } from "./third-party.mjs";

let target = "all";
let out = path.join(ROOT, "THIRD_PARTY_NOTICES");
let licenses = path.join(ROOT, "LICENSES");
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if ((a === "--target" || a === "--out" || a === "--licenses") && args[i + 1] === undefined) {
    console.error(`missing value for ${a}`);
    process.exit(2);
  }
  if (a === "--target") target = args[++i];
  else if (a === "--out") out = path.resolve(args[++i]);
  else if (a === "--licenses") licenses = path.resolve(args[++i]);
  else {
    console.error(`unknown option: ${a}`);
    process.exit(2);
  }
}
if (!TARGETS.includes(target)) {
  console.error(`unknown target ${target} (${TARGETS.join(", ")})`);
  process.exit(2);
}
const { text, refs } = renderNotices(collect(target));
const repoLicenses = path.join(ROOT, "LICENSES");
fs.mkdirSync(licenses, { recursive: true });
if (path.resolve(licenses) === repoLicenses) {
  // The repository copy: rewrite the package-specific texts, drop the ones no package uses.
  const keep = new Set(refs.map((r) => `${r.name}.txt`));
  for (const f of fs.readdirSync(licenses)) if (f.startsWith("LicenseRef-") && !keep.has(f)) fs.rmSync(path.join(licenses, f));
  for (const r of refs) fs.writeFileSync(path.join(licenses, `${r.name}.txt`), r.text);
} else {
  // An archive: exactly the texts this notice names.
  const byName = new Map(refs.map((r) => [`LICENSES/${r.name}.txt`, r.text]));
  for (const rel of referencedLicenseFiles(text)) {
    const dest = path.join(licenses, path.basename(rel));
    if (byName.has(rel)) fs.writeFileSync(dest, byName.get(rel));
    else fs.copyFileSync(path.join(ROOT, rel), dest);
  }
}
for (const rel of referencedLicenseFiles(text)) {
  if (!fs.existsSync(path.join(licenses, path.basename(rel)))) throw new Error(`${rel} is named by the notice but missing`);
}
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, text);
console.log(`${out} (${target}, ${Buffer.byteLength(text)} bytes, ${referencedLicenseFiles(text).length} license texts)`);
