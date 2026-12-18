// SPDX-License-Identifier: AGPL-3.0-only

// Writes THIRD_PARTY_NOTICES for one VIRCA program.
//
//   node scripts/generate-third-party-notices.mjs [--target vserv|vgent|all] [--out FILE]
//
// The default (--target all, --out THIRD_PARTY_NOTICES) is the repository notice that vserv serves
// at /legal/THIRD_PARTY_NOTICES; scripts/check.sh fails when it drifts from the lockfiles.
// Packages use --target vserv or vgent for the notice inside each archive.

import fs from "node:fs";
import path from "node:path";
import { collect, renderNotices, ROOT, TARGETS } from "./third-party.mjs";

let target = "all";
let out = path.join(ROOT, "THIRD_PARTY_NOTICES");
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if ((a === "--target" || a === "--out") && args[i + 1] === undefined) {
    console.error(`missing value for ${a}`);
    process.exit(2);
  }
  if (a === "--target") target = args[++i];
  else if (a === "--out") out = path.resolve(args[++i]);
  else {
    console.error(`unknown option: ${a}`);
    process.exit(2);
  }
}
if (!TARGETS.includes(target)) {
  console.error(`unknown target ${target} (${TARGETS.join(", ")})`);
  process.exit(2);
}
const text = renderNotices(collect(target));
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, text);
console.log(`${out} (${target}, ${Buffer.byteLength(text)} bytes)`);
