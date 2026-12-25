// SPDX-License-Identifier: AGPL-3.0-only

// Checks SPDX 2.3 JSON documents in two steps, offline:
//   1. the official SPDX 2.3 JSON Schema, pinned by SHA-256 in scripts/vendor/spdx-spec-2.3/
//      (field names, types, enumerations, required fields);
//   2. what the schema cannot say: the document header values, SPDX ids (pattern, unique),
//      download locations, license expressions, checksum lengths, purls, and relationships and
//      documentDescribes whose ends exist.
// --release also checks that a release SBOM describes what its file name says: the document name,
// the one described package (vserv, vgent or vpilot) and its version, and the platform's Rust target.
// generate-sbom.mjs checks every document it writes; a release checks the downloaded ones again.
//
//   node scripts/validate-spdx.mjs [--release] FILE...    exit 1 and one line per problem when any is invalid

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCHEMA_FILE = fileURLToPath(new URL("./vendor/spdx-spec-2.3/spdx-schema.json", import.meta.url));
/** SHA-256 of spdx-schema.json from spdx/spdx-spec tag v2.3 (see its README.md). */
export const SCHEMA_SHA256 = "239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b";

// Hex digits per algorithm; null: any length (BLAKE3, MD6). The schema lists the algorithms.
const CHECKSUM_HEX = {
  SHA1: 40, SHA224: 56, SHA256: 64, SHA384: 96, SHA512: 128, "SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128,
  "BLAKE2b-256": 64, "BLAKE2b-384": 96, "BLAKE2b-512": 128, BLAKE3: null, MD2: 32, MD4: 32, MD5: 32, MD6: null, ADLER32: 8,
};
const SPDX_ID = /^SPDXRef-[A-Za-z0-9.-]+$/;
const DOCUMENT_REF = /^DocumentRef-[A-Za-z0-9.-]+$/;
const LICENSE_REF = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/;
const URI = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s#]+$/;
// SPDX 2.3 section 7.7: a URL, optionally with a VCS prefix, or a git@host:path location.
const DOWNLOAD = /^(?:(?:git|hg|svn|bzr)\+)?(?:https?|ftp|sftp|ssh|git|svn|svn\+ssh|svn\+http|svn\+https):\/\/\S+$|^git\+git@[A-Za-z0-9.-]+:\S+$/;
const AGENT = /^(?:Person|Organization): \S/;
// The Rust target each release platform is built for (packaging/*/package.sh).
const PLATFORM_TARGETS = {
  "linux-amd64": "x86_64-unknown-linux-gnu",
  "linux-arm64": "aarch64-unknown-linux-gnu",
  "darwin-arm64": "aarch64-apple-darwin",
  "windows-amd64": "x86_64-pc-windows-gnu",
};
const nonEmpty = (v) => typeof v === "string" && v.trim() !== "";
const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

let schema;
/** The pinned SPDX 2.3 JSON Schema. Throws when the file is not the pinned one. */
export function spdxSchema() {
  if (!schema) {
    const bytes = fs.readFileSync(SCHEMA_FILE);
    const sum = crypto.createHash("sha256").update(bytes).digest("hex");
    if (sum !== SCHEMA_SHA256) throw new Error(`${SCHEMA_FILE} has SHA-256 ${sum}, not the pinned ${SCHEMA_SHA256}`);
    schema = JSON.parse(bytes.toString("utf8"));
  }
  return schema;
}

// The JSON Schema (draft-07) keywords the pinned schema uses. Any other keyword throws, so a schema
// that needs more cannot pass documents it did not really check.
const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "title", "description"]);
const KEYWORDS = new Set(["type", "properties", "required", "additionalProperties", "items", "enum", "minItems"]);
const TYPES = {
  object: isObject,
  array: Array.isArray,
  string: (v) => typeof v === "string",
  boolean: (v) => typeof v === "boolean",
  integer: (v) => Number.isInteger(v),
  number: (v) => typeof v === "number" && Number.isFinite(v),
  null: (v) => v === null,
};
const kindOf = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : Number.isInteger(v) ? "integer" : typeof v);

/** Where `value` breaks the JSON Schema `s`, one line each with its JSON path; [] when it conforms. */
export function schemaProblems(value, s, at = "$") {
  for (const k of Object.keys(s)) {
    if (!ANNOTATIONS.has(k) && !KEYWORDS.has(k)) throw new Error(`unsupported JSON Schema keyword ${k} at ${at}`);
  }
  const problems = [];
  if (s.type !== undefined) {
    const is = TYPES[s.type];
    if (!is) throw new Error(`unsupported JSON Schema type ${JSON.stringify(s.type)} at ${at}`);
    if (!is(value)) return [`${at}: must be ${s.type}, got ${kindOf(value)}`];
  }
  if (s.enum !== undefined) {
    if (!s.enum.every((e) => e === null || typeof e !== "object")) throw new Error(`unsupported non-scalar enum at ${at}`);
    if (!s.enum.includes(value)) problems.push(`${at}: must be one of ${s.enum.map((e) => JSON.stringify(e)).join(", ")}, got ${JSON.stringify(value)}`);
  }
  if (Array.isArray(value)) {
    if (s.minItems !== undefined && value.length < s.minItems) problems.push(`${at}: needs at least ${s.minItems} item(s)`);
    if (s.items !== undefined) value.forEach((v, i) => problems.push(...schemaProblems(v, s.items, `${at}[${i}]`)));
  }
  if (isObject(value)) {
    if (![undefined, true, false].includes(s.additionalProperties)) throw new Error(`unsupported additionalProperties schema at ${at}`);
    for (const k of s.required ?? []) if (!Object.hasOwn(value, k)) problems.push(`${at}: ${k} is required`);
    const props = s.properties ?? {};
    for (const [k, v] of Object.entries(value)) {
      if (Object.hasOwn(props, k)) problems.push(...schemaProblems(v, props[k], `${at}.${k}`));
      else if (s.additionalProperties === false) problems.push(`${at}: unknown field ${k}`);
    }
  }
  return problems;
}

/** Problems with an SPDX license expression (SPDX 2.3 Annex D), or [] for a valid one. */
export function licenseExpressionProblems(expr, declaredRefs = new Set()) {
  if (expr === "NONE" || expr === "NOASSERTION") return [];
  if (!nonEmpty(expr)) return ["is empty"];
  const tokens = expr.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const problems = [];
  const simple = () => {
    const t = tokens[i++];
    if (t === undefined) throw new Error("ends early");
    if (LICENSE_REF.test(t)) {
      if (!t.includes(":") && !declaredRefs.has(t)) problems.push(`uses ${t} without hasExtractedLicensingInfos`);
    } else if (!/^[A-Za-z0-9.-]+\+?$/.test(t) || ["AND", "OR", "WITH"].includes(t)) {
      throw new Error(`has ${JSON.stringify(t)} where a license id belongs`);
    }
    if (tokens[i] === "WITH") {
      i++;
      const ex = tokens[i++];
      if (ex === undefined || !/^[A-Za-z0-9.-]+$/.test(ex) || ["AND", "OR", "WITH"].includes(ex)) {
        throw new Error(`has ${JSON.stringify(ex ?? "")} where a license exception id belongs`);
      }
    }
  };
  const term = () => {
    if (tokens[i] === "(") {
      i++;
      compound();
      if (tokens[i++] !== ")") throw new Error("has an unclosed (");
    } else {
      simple();
    }
  };
  const compound = () => {
    term();
    while (tokens[i] === "AND" || tokens[i] === "OR") {
      i++;
      term();
    }
  };
  try {
    compound();
    if (i < tokens.length) throw new Error(`has ${JSON.stringify(tokens[i])} after the expression (operators are AND, OR, WITH)`);
  } catch (e) {
    return [e.message];
  }
  return problems;
}

const checksumProblems = (c, where) => {
  const len = CHECKSUM_HEX[c.algorithm];
  return /^[0-9a-f]+$/.test(c.checksumValue) && (len === null || c.checksumValue.length === len)
    ? []
    : [`${where}: ${c.algorithm} checksumValue must be ${len ?? "some"} lowercase hex digits`];
};

// Package rules beyond the schema; `p` already conforms to it.
function checkPackage(p, where, declaredRefs, problems) {
  if (!nonEmpty(p.name)) problems.push(`${where}: name must not be empty`);
  if (p.versionInfo !== undefined && !nonEmpty(p.versionInfo)) problems.push(`${where}: versionInfo must not be empty`);
  const dl = p.downloadLocation;
  if (!(dl === "NONE" || dl === "NOASSERTION" || DOWNLOAD.test(dl))) {
    problems.push(`${where}: downloadLocation must be NONE, NOASSERTION or a download URL, got ${JSON.stringify(dl)}`);
  }
  // SPDX 2.3 7.8: filesAnalyzed defaults to true, which needs a verification code.
  if (p.filesAnalyzed !== false && !/^[0-9a-f]{40}$/.test(p.packageVerificationCode?.packageVerificationCodeValue ?? "")) {
    problems.push(`${where}: filesAnalyzed is not false, so packageVerificationCode is required`);
  }
  for (const k of ["licenseConcluded", "licenseDeclared"]) {
    if (p[k] === undefined) continue;
    for (const m of licenseExpressionProblems(p[k], declaredRefs)) problems.push(`${where}: ${k} ${JSON.stringify(p[k])} ${m}`);
  }
  for (const k of ["supplier", "originator"]) {
    if (p[k] !== undefined && p[k] !== "NOASSERTION" && !AGENT.test(p[k])) {
      problems.push(`${where}: ${k} must be NOASSERTION, "Person: ..." or "Organization: ...", got ${JSON.stringify(p[k])}`);
    }
  }
  if (p.homepage !== undefined && !["NONE", "NOASSERTION"].includes(p.homepage) && !/^https?:\/\/\S+$/.test(p.homepage)) {
    problems.push(`${where}: homepage must be NONE, NOASSERTION or an http(s) URL`);
  }
  for (const c of p.checksums ?? []) problems.push(...checksumProblems(c, where));
  for (const r of p.externalRefs ?? []) {
    if (!nonEmpty(r.referenceType) || /\s/.test(r.referenceType)) problems.push(`${where}: referenceType must be one word`);
    if (!nonEmpty(r.referenceLocator) || /\s/.test(r.referenceLocator)) problems.push(`${where}: referenceLocator must be non-empty without spaces`);
    else if (r.referenceType === "purl" && !/^pkg:[a-z][a-z0-9.+-]*\/\S+$/.test(r.referenceLocator)) {
      problems.push(`${where}: purl ${JSON.stringify(r.referenceLocator)} must look like pkg:<type>/<name>`);
    }
  }
}

/** The problems that make `doc` an invalid SPDX 2.3 JSON document, or [] when it is valid. */
export function spdxProblems(doc) {
  if (!isObject(doc)) return ["the document must be a JSON object"];
  // The checks below rely on the shapes the schema guarantees.
  const shape = schemaProblems(doc, spdxSchema());
  if (shape.length) return shape.map((p) => `SPDX 2.3 schema: ${p}`);

  const problems = [];
  if (doc.spdxVersion !== "SPDX-2.3") problems.push(`spdxVersion must be SPDX-2.3, got ${JSON.stringify(doc.spdxVersion)}`);
  if (doc.dataLicense !== "CC0-1.0") problems.push("dataLicense must be CC0-1.0");
  if (doc.SPDXID !== "SPDXRef-DOCUMENT") problems.push("SPDXID must be SPDXRef-DOCUMENT");
  if (!nonEmpty(doc.name)) problems.push("name must not be empty");
  // Required by SPDX 2.3 section 6.5, though the schema leaves it optional.
  if (!URI.test(doc.documentNamespace ?? "")) problems.push("documentNamespace must be an absolute URI without #");
  const ci = doc.creationInfo;
  const t = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(ci.created) ? Date.parse(ci.created) : NaN;
  if (Number.isNaN(t) || new Date(t).toISOString().replace(".000Z", "Z") !== ci.created) {
    problems.push("creationInfo.created must be a UTC time like 2026-01-01T00:00:00Z");
  }
  if (ci.creators.length === 0 || !ci.creators.every((c) => /^(?:Person|Organization|Tool): \S/.test(c))) {
    problems.push('creationInfo.creators must list "Person: ...", "Organization: ..." or "Tool: ..." entries');
  }

  const docRefs = new Set();
  for (const [n, r] of (doc.externalDocumentRefs ?? []).entries()) {
    if (!DOCUMENT_REF.test(r.externalDocumentId) || !URI.test(r.spdxDocument)) {
      problems.push(`externalDocumentRefs[${n}]: needs externalDocumentId DocumentRef-... and an absolute spdxDocument URI`);
    } else docRefs.add(r.externalDocumentId);
    problems.push(...checksumProblems(r.checksum, `externalDocumentRefs[${n}]`));
  }
  const declaredRefs = new Set();
  for (const [n, l] of (doc.hasExtractedLicensingInfos ?? []).entries()) {
    if (!/^LicenseRef-[A-Za-z0-9.-]+$/.test(l.licenseId)) problems.push(`hasExtractedLicensingInfos[${n}]: licenseId must be LicenseRef-...`);
    else declaredRefs.add(l.licenseId);
  }

  // Packages, files and snippets share one SPDX id space.
  const ids = new Set();
  for (const [kind, list] of [["packages", doc.packages ?? []], ["files", doc.files ?? []], ["snippets", doc.snippets ?? []]]) {
    for (const [n, e] of list.entries()) {
      const where = `${kind}[${n}] (${e.SPDXID})`;
      if (!SPDX_ID.test(e.SPDXID) || e.SPDXID === "SPDXRef-DOCUMENT") problems.push(`${where}: SPDXID must match SPDXRef-[A-Za-z0-9.-]+`);
      else if (ids.has(e.SPDXID)) problems.push(`${where}: SPDXID is not unique`);
      else ids.add(e.SPDXID);
      if (kind === "packages") checkPackage(e, where, declaredRefs, problems);
    }
  }
  if (!doc.packages?.length) problems.push("packages must list at least one package");

  // An end is an element of this document, the document itself or an element of a declared external document.
  const known = (id, extra = []) =>
    ids.has(id) || id === "SPDXRef-DOCUMENT" || extra.includes(id) || (docRefs.has(id.split(":")[0]) && SPDX_ID.test(id.split(":")[1] ?? ""));
  for (const id of doc.documentDescribes ?? []) if (!ids.has(id)) problems.push(`documentDescribes names ${JSON.stringify(id)}, which is not in this document`);
  let describes = (doc.documentDescribes ?? []).length > 0;
  for (const [n, r] of (doc.relationships ?? []).entries()) {
    const where = `relationships[${n}]`;
    if (!known(r.spdxElementId)) problems.push(`${where}: spdxElementId ${JSON.stringify(r.spdxElementId)} is not in this document`);
    if (!known(r.relatedSpdxElement, ["NONE", "NOASSERTION"])) {
      problems.push(`${where}: relatedSpdxElement ${JSON.stringify(r.relatedSpdxElement)} is not in this document`);
    }
    if (r.spdxElementId === "SPDXRef-DOCUMENT" && r.relationshipType === "DESCRIBES" && ids.has(r.relatedSpdxElement)) describes = true;
  }
  if (!describes) problems.push("the document describes nothing: add documentDescribes or a DESCRIBES relationship from SPDXRef-DOCUMENT");
  return problems;
}

/**
 * The problems that make `doc`, valid per spdxProblems, not the SBOM its release file name
 * virca-<vserv|vgent|vpilot>-<version>-<platform>.spdx.json says: the document name is the archive name,
 * the document describes exactly that program at that version (in documentDescribes and in
 * every DESCRIBES or DESCRIBED_BY relationship of the document), and it was made for the
 * platform's Rust target (generate-sbom.mjs --platform).
 */
export function releaseSbomProblems(doc, fileName) {
  const m = /^(virca-(vserv|vgent|vpilot)-(.+)-([a-z]+-[a-z0-9]+))\.spdx\.json$/.exec(fileName);
  if (!m || !PLATFORM_TARGETS[m[4]]) return [`${fileName} is not named virca-<vserv|vgent|vpilot>-<version>-<platform>.spdx.json`];
  const [, stem, prog, version, platform] = m;
  const problems = [];
  if (doc.name !== stem) problems.push(`name is ${JSON.stringify(doc.name)}, not ${stem} as the file name says`);
  if (!doc.documentNamespace.includes(`/spdx/${stem}-`)) problems.push(`documentNamespace does not name ${stem}`);
  const described = doc.documentDescribes ?? [];
  const p = described.length === 1 ? doc.packages.find((x) => x.SPDXID === described[0]) : undefined;
  if (!p) problems.push(`documentDescribes must name exactly one package, the ${prog} program`);
  else if (p.name !== prog || p.versionInfo !== version) {
    problems.push(`describes ${p.name} ${p.versionInfo}, not ${prog} ${version} as the file name says`);
  }
  // A DESCRIBES relationship from the document, or a DESCRIBED_BY one to it, says what
  // documentDescribes says, so each must name that same one package.
  for (const [n, r] of (doc.relationships ?? []).entries()) {
    let named;
    if (r.relationshipType === "DESCRIBES" && r.spdxElementId === "SPDXRef-DOCUMENT") named = r.relatedSpdxElement;
    else if (r.relationshipType === "DESCRIBED_BY" && r.relatedSpdxElement === "SPDXRef-DOCUMENT") named = r.spdxElementId;
    else continue;
    if (!p || named !== p.SPDXID) {
      problems.push(`relationships[${n}]: ${r.relationshipType} names ${named}, not the ${prog} program ${p ? p.SPDXID : "of documentDescribes"}`);
    }
  }
  const target = PLATFORM_TARGETS[platform];
  if (doc.comment !== `Built for the Rust target ${target}; crates only other targets link are left out.`) {
    problems.push(`comment does not say it was built for ${target} (${platform}), got ${JSON.stringify(doc.comment)}`);
  }
  return problems;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const release = process.argv[2] === "--release";
  const files = process.argv.slice(release ? 3 : 2);
  if (files.length === 0) {
    console.error("usage: validate-spdx.mjs [--release] FILE...");
    process.exit(2);
  }
  try {
    spdxSchema();
  } catch (e) {
    console.error(`validate-spdx: ${e.message}`);
    process.exit(1);
  }
  let bad = 0;
  for (const file of files) {
    let problems;
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (e) {
      problems = [`cannot read it as JSON: ${e.message}`];
    }
    if (!problems) {
      problems = spdxProblems(doc);
      if (release && problems.length === 0) problems = releaseSbomProblems(doc, path.basename(file));
    }
    if (problems.length) {
      bad++;
      for (const p of problems) console.error(`${file}: ${p}`);
    } else {
      const what = release ? `, ${doc.name}` : "";
      console.log(`${file}: valid SPDX 2.3 (${doc.packages.length} packages, ${doc.relationships?.length ?? 0} relationships${what})`);
    }
  }
  process.exit(bad ? 1 : 0);
}
