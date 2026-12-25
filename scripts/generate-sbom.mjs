// SPDX-License-Identifier: AGPL-3.0-only

// Writes an SPDX 2.3 JSON SBOM for vserv, vgent or vpilot from Cargo.lock and web/package-lock.json.
//
//   node scripts/generate-sbom.mjs --target vserv|vgent|vpilot [--platform TRIPLE] [--name NAME] [--out FILE]
//
// TRIPLE is the Rust target the binary is built for, e.g. aarch64-apple-darwin; crates that only
// other platforms link are left out. Without it the SBOM covers every platform. NAME defaults to virca-<target>-<version>; packaging uses the archive name, e.g.
// virca-vserv-0.1.0-darwin-arm64. The output depends only on the inputs: `created` comes from
// SOURCE_DATE_EPOCH (default: the last commit time) and the document namespace from a hash of the
// package list and creation info, so two builds of the same commit produce the same file. It writes
// only documents that scripts/validate-spdx.mjs accepts.

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cargoLockChecksums, collect, ROOT } from "./third-party.mjs";
import { spdxProblems } from "./validate-spdx.mjs";

export const DEFAULT_SOURCE_URL = "https://github.com/VircaAI/virca";

export function sourceDateEpoch(root = ROOT) {
  const env = process.env.SOURCE_DATE_EPOCH;
  if (env !== undefined && env !== "") {
    if (!/^\d+$/.test(env)) throw new Error(`SOURCE_DATE_EPOCH must be whole seconds, got ${env}`);
    return Number(env);
  }
  try {
    return Number(execFileSync("git", ["-C", root, "log", "-1", "--format=%ct"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim());
  } catch {
    return 0;
  }
}

const spdxId = (prefix, name, version) => `SPDXRef-${prefix}-${`${name}-${version}`.replace(/[^A-Za-z0-9.-]/g, "-")}`;

function purl(p, sourceUrl) {
  if (p.ecosystem === "npm") {
    const [scope, base] = p.name.startsWith("@") ? p.name.split("/") : [null, p.name];
    const ns = scope ? `${encodeURIComponent(scope)}/` : "";
    return `pkg:npm/${ns}${encodeURIComponent(base)}@${encodeURIComponent(p.version)}`;
  }
  if (p.workspace) return `pkg:generic/${p.name}@${p.version}?vcs_url=${encodeURIComponent(`git+${sourceUrl}`)}`;
  return `pkg:cargo/${p.name}@${encodeURIComponent(p.version)}`;
}

function downloadLocation(p, sourceUrl) {
  if (p.ecosystem === "npm") return p.resolved || "NOASSERTION";
  if (p.workspace) return `git+${sourceUrl}`;
  if (p.source?.startsWith("registry+https://github.com/rust-lang/crates.io-index")) {
    return `https://crates.io/api/v1/crates/${p.name}/${p.version}/download`;
  }
  return p.source || "NOASSERTION";
}

function checksums(p, cargoSums) {
  if (p.ecosystem === "npm") {
    const m = /^sha512-(.+)$/.exec(p.integrity || "");
    return m ? [{ algorithm: "SHA512", checksumValue: Buffer.from(m[1], "base64").toString("hex") }] : [];
  }
  const s = cargoSums.get(`${p.name}@${p.version}`);
  return s ? [{ algorithm: "SHA256", checksumValue: s }] : [];
}

export function buildSbom({
  target,
  name,
  epoch,
  platform = null,
  sourceUrl = DEFAULT_SOURCE_URL,
  root = ROOT,
  collected = collect(target, { root, platform }),
}) {
  if (!["vserv", "vgent", "vpilot"].includes(target)) throw new Error(`SBOMs are per program: --target vserv, vgent or vpilot, got ${target}`);
  const cargoSums = cargoLockChecksums(root);
  const { rust, npm } = collected;
  const rootPkg = rust.packages.find((p) => p.workspace && p.name === target);
  const docName = name || `virca-${target}-${rootPkg.version}`;
  const ids = new Map();
  const used = new Set();
  const idFor = (p) => {
    if (ids.has(p.id)) return ids.get(p.id);
    let id = spdxId(p.ecosystem, p.name, p.version);
    for (let n = 2; used.has(id); n++) id = `${spdxId(p.ecosystem, p.name, p.version)}-${n}`;
    used.add(id);
    ids.set(p.id, id);
    return id;
  };
  const pkg = (p) => {
    const lic = p.license || "NOASSERTION";
    const out = {
      SPDXID: idFor(p),
      name: p.name,
      versionInfo: p.version,
      downloadLocation: downloadLocation(p, sourceUrl),
      filesAnalyzed: false,
      licenseConcluded: lic,
      licenseDeclared: lic,
      copyrightText: "NOASSERTION",
      externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl(p, sourceUrl) }],
    };
    const sums = checksums(p, cargoSums);
    if (sums.length) out.checksums = sums;
    if (p === rootPkg) {
      out.primaryPackagePurpose = "APPLICATION";
      out.supplier = "Organization: Whatap Global Inc.";
      out.homepage = "https://virca.ai";
    }
    return out;
  };
  const packages = [rootPkg, ...rust.packages.filter((p) => p !== rootPkg), ...npm].map(pkg);
  const rel = new Set();
  for (const [from, to] of rust.edges) rel.add(`${ids.get(from)}\tDEPENDS_ON\t${ids.get(to)}`);
  for (const p of npm) rel.add(`${idFor(rootPkg)}\tCONTAINS\t${idFor(p)}`);
  const relationships = [
    { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: idFor(rootPkg) },
    ...[...rel].sort().map((r) => {
      const [a, t, b] = r.split("\t");
      return { spdxElementId: a, relationshipType: t, relatedSpdxElement: b };
    }),
  ];
  const creationInfo = {
    created: new Date(epoch * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    creators: ["Organization: Whatap Global Inc.", "Tool: virca scripts/generate-sbom.mjs"],
  };
  // SPDX 2.3 (6.5) wants a namespace per document, so everything that varies goes into the hash.
  // The platform, which validate-spdx.mjs --release compares with the file name.
  const comment = platform ? `Built for the Rust target ${platform}; crates only other targets link are left out.` : undefined;
  const digest = crypto.createHash("sha256").update(JSON.stringify([docName, comment, creationInfo, packages, relationships])).digest("hex").slice(0, 32);
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: docName,
    documentNamespace: `${sourceUrl.replace(/\/+$/, "")}/spdx/${docName}-${digest}`,
    ...(comment && { comment }),
    creationInfo,
    documentDescribes: [idFor(rootPkg)],
    packages,
    relationships,
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  let target = null;
  let platform = null;
  let name = null;
  let out = null;
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (["--target", "--platform", "--name", "--out"].includes(a) && args[i + 1] === undefined) {
      console.error(`missing value for ${a}`);
      process.exit(2);
    }
    if (a === "--target") target = args[++i];
    else if (a === "--platform") platform = args[++i];
    else if (a === "--name") name = args[++i];
    else if (a === "--out") out = path.resolve(args[++i]);
    else {
      console.error(`unknown option: ${a}`);
      process.exit(2);
    }
  }
  if (!["vserv", "vgent", "vpilot"].includes(target)) {
    console.error("usage: generate-sbom.mjs --target vserv|vgent|vpilot [--platform TRIPLE] [--name NAME] [--out FILE]");
    process.exit(2);
  }
  const sourceUrl = process.env.VSERV_SOURCE_URL?.trim() || DEFAULT_SOURCE_URL;
  const doc = buildSbom({ target, name, platform, epoch: sourceDateEpoch(), sourceUrl });
  const problems = spdxProblems(doc);
  if (problems.length) {
    console.error(`the ${target} SBOM is not valid SPDX 2.3:\n  ${problems.join("\n  ")}`);
    process.exit(1);
  }
  const file = out || path.resolve(`${doc.name}.spdx.json`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`${file} (${doc.packages.length} packages)`);
}
