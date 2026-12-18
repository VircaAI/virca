// SPDX-License-Identifier: AGPL-3.0-only

// node --test scripts/*.test.mjs (run by scripts/check.sh)

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import crypto from "node:crypto";
import { buildSbom } from "./generate-sbom.mjs";
import { licenseExpressionProblems, releaseSbomProblems, SCHEMA_SHA256, schemaProblems, spdxProblems, spdxSchema } from "./validate-spdx.mjs";

const CLI = path.join(path.dirname(new URL(import.meta.url).pathname), "validate-spdx.mjs");

/** A small valid document in the shape generate-sbom.mjs writes. */
function sbom() {
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "virca-vgent-0.1.0-linux-amd64",
    documentNamespace: "https://github.com/VircaAI/virca/spdx/virca-vgent-0.1.0-linux-amd64-0123abcd",
    creationInfo: { created: "2026-12-18T00:00:00Z", creators: ["Organization: Whatap Global Inc.", "Tool: generate-sbom.mjs"] },
    documentDescribes: ["SPDXRef-cargo-vgent-0.1.0"],
    packages: [
      {
        SPDXID: "SPDXRef-cargo-vgent-0.1.0",
        name: "vgent",
        versionInfo: "0.1.0",
        downloadLocation: "git+https://github.com/VircaAI/virca",
        filesAnalyzed: false,
        licenseConcluded: "AGPL-3.0-only",
        licenseDeclared: "AGPL-3.0-only",
        copyrightText: "NOASSERTION",
        externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:generic/vgent@0.1.0" }],
        primaryPackagePurpose: "APPLICATION",
        supplier: "Organization: Whatap Global Inc.",
        homepage: "https://virca.ai",
      },
      {
        SPDXID: "SPDXRef-cargo-tokio-1.0.0",
        name: "tokio",
        versionInfo: "1.0.0",
        downloadLocation: "https://crates.io/api/v1/crates/tokio/1.0.0/download",
        filesAnalyzed: false,
        licenseConcluded: "MIT",
        licenseDeclared: "MIT",
        checksums: [{ algorithm: "SHA256", checksumValue: "a".repeat(64) }],
      },
    ],
    relationships: [
      { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-cargo-vgent-0.1.0" },
      { spdxElementId: "SPDXRef-cargo-vgent-0.1.0", relationshipType: "DEPENDS_ON", relatedSpdxElement: "SPDXRef-cargo-tokio-1.0.0" },
    ],
  };
}

test("a well-formed document has no problems", () => {
  assert.deepEqual(spdxProblems(sbom()), []);
  for (const notDocument of [[], null, "SPDX-2.3"]) assert.deepEqual(spdxProblems(notDocument), ["the document must be a JSON object"]);
});

// [what breaks, change to a valid document, the problem it must report]
const broken = [
  ["another SPDX version", (d) => (d.spdxVersion = "SPDX-2.2"), /spdxVersion must be SPDX-2.3/],
  ["another data license", (d) => (d.dataLicense = "MIT"), /dataLicense must be CC0-1.0/],
  ["document SPDXID", (d) => (d.SPDXID = "SPDXRef-DOC"), /SPDXID must be SPDXRef-DOCUMENT/],
  ["no name", (d) => delete d.name, /schema: \$: name is required/],
  ["empty name", (d) => (d.name = " "), /^name must not be empty/],
  ["namespace with #", (d) => (d.documentNamespace += "#x"), /documentNamespace/],
  ["relative namespace", (d) => (d.documentNamespace = "virca/spdx"), /documentNamespace/],
  ["no creation info", (d) => delete d.creationInfo, /creationInfo is required/],
  ["local creation time", (d) => (d.creationInfo.created = "2026-12-18T00:00:00+09:00"), /creationInfo.created/],
  ["impossible creation time", (d) => (d.creationInfo.created = "2026-13-40T00:00:00Z"), /creationInfo.created/],
  ["no creators", (d) => (d.creationInfo.creators = []), /creators/],
  ["creator without a kind", (d) => (d.creationInfo.creators = ["Whatap Global Inc."]), /creators/],
  ["unknown document field", (d) => (d.licence = "MIT"), /schema: \$: unknown field licence/],
  ["document comment not text", (d) => (d.comment = 123), /schema: \$\.comment: must be string, got integer/],
  ["no namespace", (d) => delete d.documentNamespace, /documentNamespace/],
  ["no packages", (d) => (d.packages = []), /at least one package/],
  ["duplicate SPDXID", (d) => (d.packages[1].SPDXID = d.packages[0].SPDXID), /SPDXID is not unique/],
  ["malformed SPDXID", (d) => (d.packages[1].SPDXID = "SPDXRef-tokio@1"), /SPDXID must match/],
  ["package named like the document", (d) => (d.packages[1].SPDXID = "SPDXRef-DOCUMENT"), /SPDXID must match/],
  ["package without a name", (d) => delete d.packages[1].name, /schema: \$\.packages\[1\]: name is required/],
  ["package not an object", (d) => (d.packages[1] = "tokio"), /schema: \$\.packages\[1\]: must be object, got string/],
  ["misspelled package field", (d) => (d.packages[1].licenceDeclared = "MIT"), /schema: \$\.packages\[1\]: unknown field licenceDeclared/],
  ["no download location", (d) => delete d.packages[1].downloadLocation, /downloadLocation/],
  ["local path as download location", (d) => (d.packages[1].downloadLocation = "../packages/virca-ui"), /downloadLocation/],
  ["files analyzed without verification code", (d) => delete d.packages[1].filesAnalyzed, /packageVerificationCode is required/],
  ["filesAnalyzed as text", (d) => (d.packages[1].filesAnalyzed = "false"), /schema: \$\.packages\[1\]\.filesAnalyzed: must be boolean, got string/],
  ["lowercase operator", (d) => (d.packages[1].licenseDeclared = "MIT or Apache-2.0"), /licenseDeclared .* after the expression/],
  ["slash license", (d) => (d.packages[1].licenseConcluded = "MIT/Apache-2.0"), /licenseConcluded .* license id/],
  ["undeclared LicenseRef", (d) => (d.packages[1].licenseDeclared = "LicenseRef-custom"), /without hasExtractedLicensingInfos/],
  ["unknown checksum algorithm", (d) => (d.packages[1].checksums[0].algorithm = "CRC32"), /checksums\[0\]\.algorithm: must be one of .*got "CRC32"/],
  ["short checksum", (d) => (d.packages[1].checksums[0].checksumValue = "abc"), /SHA256 checksumValue must be 64/],
  ["uppercase checksum", (d) => (d.packages[1].checksums[0].checksumValue = "A".repeat(64)), /lowercase hex/],
  ["unknown reference category", (d) => (d.packages[0].externalRefs[0].referenceCategory = "PACKAGE"), /referenceCategory: must be one of/],
  [
    "reference category spelled with _",
    (d) => (d.packages[0].externalRefs[0].referenceCategory = "PACKAGE_MANAGER"),
    /schema: \$\.packages\[0\]\.externalRefs\[0\]\.referenceCategory: must be one of .*"PACKAGE-MANAGER".*got "PACKAGE_MANAGER"/,
  ],
  ["extra field in an external reference", (d) => (d.packages[0].externalRefs[0].extra = true), /schema: \$\.packages\[0\]\.externalRefs\[0\]: unknown field extra/],
  ["malformed purl", (d) => (d.packages[0].externalRefs[0].referenceLocator = "cargo/vgent"), /purl/],
  ["unknown purpose", (d) => (d.packages[0].primaryPackagePurpose = "APP"), /primaryPackagePurpose: must be one of/],
  ["supplier without a kind", (d) => (d.packages[0].supplier = "Whatap Global Inc."), /supplier/],
  ["describes an unknown package", (d) => (d.documentDescribes = ["SPDXRef-nope"]), /documentDescribes names "SPDXRef-nope"/],
  ["relationship from nowhere", (d) => (d.relationships[1].spdxElementId = "SPDXRef-nope"), /spdxElementId "SPDXRef-nope" is not in this document/],
  ["relationship to nowhere", (d) => (d.relationships[1].relatedSpdxElement = "SPDXRef-nope"), /relatedSpdxElement "SPDXRef-nope" is not in this document/],
  ["unknown relationship type", (d) => (d.relationships[1].relationshipType = "USES"), /relationshipType: must be one of .*got "USES"/],
  ["relationship not an object", (d) => (d.relationships[1] = null), /schema: \$\.relationships\[1\]: must be object, got null/],
  [
    "describes nothing",
    (d) => {
      delete d.documentDescribes;
      d.relationships.shift();
    },
    /describes nothing/,
  ],
];
for (const [what, change, problem] of broken) {
  test(`invalid: ${what}`, () => {
    const d = sbom();
    change(d);
    const problems = spdxProblems(d);
    assert.ok(problems.some((p) => problem.test(p)), `${problem} in ${JSON.stringify(problems)}`);
  });
}

test("relationships may name NONE, NOASSERTION and declared external documents", () => {
  const d = sbom();
  d.externalDocumentRefs = [{ externalDocumentId: "DocumentRef-web", spdxDocument: "https://example.com/web.spdx", checksum: { algorithm: "SHA1", checksumValue: "b".repeat(40) } }];
  d.relationships.push(
    { spdxElementId: "SPDXRef-cargo-tokio-1.0.0", relationshipType: "DEPENDS_ON", relatedSpdxElement: "NONE" },
    { spdxElementId: "SPDXRef-cargo-vgent-0.1.0", relationshipType: "CONTAINS", relatedSpdxElement: "DocumentRef-web:SPDXRef-react" },
  );
  assert.deepEqual(spdxProblems(d), []);
  d.relationships.push({ spdxElementId: "SPDXRef-cargo-vgent-0.1.0", relationshipType: "CONTAINS", relatedSpdxElement: "DocumentRef-other:SPDXRef-x" });
  assert.match(spdxProblems(d).join("\n"), /DocumentRef-other:SPDXRef-x" is not in this document/);
});

test("license expressions follow SPDX 2.3 Annex D", () => {
  const declared = new Set(["LicenseRef-inter"]);
  for (const ok of [
    "MIT",
    "NOASSERTION",
    "NONE",
    "GPL-2.0+",
    "MIT OR Apache-2.0",
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0 WITH LLVM-exception OR MIT",
    "((MIT))",
    "LicenseRef-inter AND OFL-1.1",
    "DocumentRef-web:LicenseRef-x",
  ]) {
    assert.deepEqual(licenseExpressionProblems(ok, declared), [], ok);
  }
  for (const bad of ["", "  ", "MIT OR", "OR MIT", "MIT and Apache-2.0", "(MIT", "MIT)", "MIT WITH", "MIT WITH OR", "MIT/Apache-2.0", "AND", "MIT Apache-2.0"]) {
    assert.equal(licenseExpressionProblems(bad, declared).length, 1, JSON.stringify(bad));
  }
  assert.match(licenseExpressionProblems("LicenseRef-other", declared)[0], /without hasExtractedLicensingInfos/);
});

test("the command line names every invalid file and passes valid ones", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-spdx-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const good = path.join(dir, "good.spdx.json");
  const bad = path.join(dir, "bad.spdx.json");
  const notJson = path.join(dir, "truncated.spdx.json");
  fs.writeFileSync(good, JSON.stringify(sbom()));
  fs.writeFileSync(bad, JSON.stringify({ ...sbom(), spdxVersion: "SPDX-2.2" }));
  fs.writeFileSync(notJson, JSON.stringify(sbom()).slice(0, 40));
  const run = (...files) => spawnSync(process.execPath, [CLI, ...files], { encoding: "utf8" });
  const ok = run(good);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /good\.spdx\.json: valid SPDX 2\.3 \(2 packages, 2 relationships\)/);
  const r = run(good, bad, notJson);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /bad\.spdx\.json: spdxVersion must be SPDX-2\.3/);
  assert.match(r.stderr, /truncated\.spdx\.json: cannot read it as JSON/);
  assert.doesNotMatch(r.stderr, /good\.spdx\.json/);
  assert.equal(run().status, 2, "no files is a usage error");
});

// The review's base document: generate-sbom.mjs output for vgent 0.1.0 alone (one Cargo
// workspace package, no dependencies, created at epoch 1).
const lone = (target, version = "0.1.0") => ({
  rust: { packages: [{ id: `${target} ${version}`, name: target, version, workspace: true, ecosystem: "cargo", license: "AGPL-3.0-only" }], edges: [] },
  npm: [],
});
const TARGETS = { "linux-amd64": "x86_64-unknown-linux-gnu", "linux-arm64": "aarch64-unknown-linux-gnu", "darwin-arm64": "aarch64-apple-darwin" };
const released = (target, platform, version = "0.1.0") =>
  buildSbom({ target, name: `virca-${target}-${version}-${platform}`, epoch: 1, platform: TARGETS[platform], collected: lone(target, version) });

test("the review's counterexamples fail the official SPDX 2.3 schema", () => {
  const base = () => buildSbom({ target: "vgent", epoch: 1, collected: lone("vgent") });
  assert.deepEqual(spdxProblems(base()), []);
  const cases = [
    [(d) => (d.comment = 123), /^SPDX 2\.3 schema: \$\.comment: must be string, got integer$/],
    [(d) => (d.packages[0].externalRefs[0].referenceCategory = "PACKAGE_MANAGER"), /^SPDX 2\.3 schema: \$\.packages\[0\]\.externalRefs\[0\]\.referenceCategory: must be one of/],
    [(d) => (d.packages[0].externalRefs[0].extra = true), /^SPDX 2\.3 schema: \$\.packages\[0\]\.externalRefs\[0\]: unknown field extra$/],
  ];
  for (const [change, problem] of cases) {
    const d = base();
    change(d);
    const problems = spdxProblems(d);
    assert.equal(problems.length, 1, JSON.stringify(problems));
    assert.match(problems[0], problem);
  }
});

test("the schema is the pinned file and the validator refuses keywords it does not implement", () => {
  const file = new URL("./vendor/spdx-spec-2.3/spdx-schema.json", import.meta.url);
  assert.equal(crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex"), SCHEMA_SHA256);
  assert.equal(spdxSchema().$id, "http://spdx.org/rdf/terms/2.3");
  assert.deepEqual(schemaProblems({ a: "x" }, { type: "object", properties: { a: { type: "string" } }, additionalProperties: false }), []);
  for (const keyword of [{ pattern: "^x$" }, { format: "uri" }, { oneOf: [] }, { $ref: "#/x" }, { minLength: 1 }]) {
    assert.throws(() => schemaProblems("x", { type: "string", ...keyword }), /unsupported JSON Schema keyword/, JSON.stringify(keyword));
  }
  assert.throws(() => schemaProblems({}, { type: "object", additionalProperties: { type: "string" } }), /unsupported additionalProperties/);
  assert.throws(() => schemaProblems(1, { type: ["string", "integer"] }), /unsupported JSON Schema type/);
  assert.deepEqual(schemaProblems(1.5, { type: "integer" }), ["$: must be integer, got number"]);
  assert.deepEqual(schemaProblems([], { type: "array", minItems: 1 }), ["$: needs at least 1 item(s)"]);
});

test("a release SBOM describes the program, version and platform its file name says", () => {
  for (const platform of Object.keys(TARGETS)) {
    for (const target of ["vserv", "vgent"]) {
      const doc = released(target, platform);
      assert.deepEqual(spdxProblems(doc), [], `${target} ${platform}`);
      assert.deepEqual(releaseSbomProblems(doc, `virca-${target}-0.1.0-${platform}.spdx.json`), [], `${target} ${platform}`);
    }
  }
  const has = (problems, re) => assert.ok(problems.some((p) => re.test(p)), `${re} in ${JSON.stringify(problems)}`);
  // vserv and vgent swapped: each SBOM is valid, but under the other program's file name.
  has(releaseSbomProblems(released("vgent", "linux-amd64"), "virca-vserv-0.1.0-linux-amd64.spdx.json"), /name is "virca-vgent-0\.1\.0-linux-amd64", not virca-vserv/);
  has(releaseSbomProblems(released("vserv", "linux-amd64"), "virca-vgent-0.1.0-linux-amd64.spdx.json"), /describes vserv 0\.1\.0, not vgent 0\.1\.0/);
  // Only the document name changed (the review's example).
  const renamed = released("vgent", "linux-arm64");
  renamed.name = "virca-vserv-0.1.0-linux-arm64";
  assert.deepEqual(spdxProblems(renamed), [], "still valid SPDX");
  has(releaseSbomProblems(renamed, "virca-vgent-0.1.0-linux-arm64.spdx.json"), /name is "virca-vserv-0\.1\.0-linux-arm64", not virca-vgent/);
  has(releaseSbomProblems(renamed, "virca-vserv-0.1.0-linux-arm64.spdx.json"), /describes vgent 0\.1\.0, not vserv 0\.1\.0/);
  // Another platform's SBOM, renamed to fit: the Rust target gives it away.
  const other = released("vserv", "linux-amd64");
  other.name = "virca-vserv-0.1.0-darwin-arm64";
  other.documentNamespace = other.documentNamespace.replace("linux-amd64", "darwin-arm64");
  assert.deepEqual(releaseSbomProblems(other, "virca-vserv-0.1.0-darwin-arm64.spdx.json"), [
    'comment does not say it was built for aarch64-apple-darwin (darwin-arm64), got "Built for the Rust target x86_64-unknown-linux-gnu; crates only other targets link are left out."',
  ]);
  has(releaseSbomProblems(released("vserv", "linux-amd64", "0.0.9"), "virca-vserv-0.1.0-linux-amd64.spdx.json"), /describes vserv 0\.0\.9, not vserv 0\.1\.0/);
  const two = released("vgent", "darwin-arm64");
  two.documentDescribes.push(two.packages[0].SPDXID);
  has(releaseSbomProblems(two, "virca-vgent-0.1.0-darwin-arm64.spdx.json"), /must name exactly one package/);
  has(releaseSbomProblems(released("vgent", "darwin-arm64"), "virca-vgent-0.1.0-solaris-sparc.spdx.json"), /is not named/);
  has(releaseSbomProblems(released("vgent", "darwin-arm64"), "vgent.spdx.json"), /is not named/);
});

// The round-2 review's base: a vgent SBOM that also lists vserv 0.1.0 as a package.
const withVserv = (platform) =>
  buildSbom({
    target: "vgent",
    name: `virca-vgent-0.1.0-${platform}`,
    epoch: 1,
    platform: TARGETS[platform],
    collected: { rust: { packages: [...lone("vgent").rust.packages, ...lone("vserv").rust.packages], edges: [] }, npm: [] },
  });

test("every DESCRIBES and DESCRIBED_BY relationship of the document names the one program", () => {
  const file = "virca-vgent-0.1.0-linux-amd64.spdx.json";
  const vgent = "SPDXRef-cargo-vgent-0.1.0";
  const vserv = "SPDXRef-cargo-vserv-0.1.0";
  const base = withVserv("linux-amd64");
  assert.deepEqual(base.documentDescribes, [vgent]);
  assert.deepEqual(base.relationships, [{ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: vgent }]);
  assert.deepEqual(releaseSbomProblems(base, file), []);
  // A DESCRIBED_BY relationship that agrees is fine.
  const agrees = withVserv("linux-amd64");
  agrees.relationships.push({ spdxElementId: vgent, relationshipType: "DESCRIBED_BY", relatedSpdxElement: "SPDXRef-DOCUMENT" });
  assert.deepEqual(spdxProblems(agrees), []);
  assert.deepEqual(releaseSbomProblems(agrees, file), []);

  const cases = [
    // The review's counterexample: documentDescribes stays vgent, the relationship says vserv.
    ["the DESCRIBES target swapped to vserv", (d) => (d.relationships[0].relatedSpdxElement = vserv), [`relationships[0]: DESCRIBES names ${vserv}, not the vgent program ${vgent}`]],
    ["a second DESCRIBES target", (d) => d.relationships.push({ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: vserv }), [`relationships[1]: DESCRIBES names ${vserv}, not the vgent program ${vgent}`]],
    ["vserv DESCRIBED_BY the document", (d) => d.relationships.push({ spdxElementId: vserv, relationshipType: "DESCRIBED_BY", relatedSpdxElement: "SPDXRef-DOCUMENT" }), [`relationships[1]: DESCRIBED_BY names ${vserv}, not the vgent program ${vgent}`]],
    ["the document DESCRIBES NOASSERTION", (d) => (d.relationships[0].relatedSpdxElement = "NOASSERTION"), [`relationships[0]: DESCRIBES names NOASSERTION, not the vgent program ${vgent}`]],
  ];
  for (const [what, change, problems] of cases) {
    const doc = withVserv("linux-amd64");
    change(doc);
    assert.deepEqual(spdxProblems(doc), [], `${what}: still valid SPDX`);
    assert.deepEqual(releaseSbomProblems(doc, file), problems, what);
  }
  // documentDescribes itself naming two packages fails on both counts.
  const two = withVserv("linux-amd64");
  two.documentDescribes.push(vserv);
  assert.deepEqual(releaseSbomProblems(two, file), [
    "documentDescribes must name exactly one package, the vgent program",
    `relationships[0]: DESCRIBES names ${vgent}, not the vgent program of documentDescribes`,
  ]);
});

test("--release checks each file against its name", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "virca-spdx-release-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (file, doc) => fs.writeFileSync(path.join(dir, file), `${JSON.stringify(doc, null, 2)}\n`);
  write("virca-vserv-0.1.0-linux-amd64.spdx.json", released("vserv", "linux-amd64"));
  write("virca-vgent-0.1.0-linux-amd64.spdx.json", released("vgent", "linux-amd64"));
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  const files = ["virca-vserv-0.1.0-linux-amd64.spdx.json", "virca-vgent-0.1.0-linux-amd64.spdx.json"].map((f) => path.join(dir, f));
  const ok = run("--release", ...files);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /virca-vserv-0\.1\.0-linux-amd64\.spdx\.json: valid SPDX 2\.3 \(1 packages, 1 relationships, virca-vserv-0\.1\.0-linux-amd64\)/);
  // Swap the two files' contents.
  write("virca-vserv-0.1.0-linux-amd64.spdx.json", released("vgent", "linux-amd64"));
  write("virca-vgent-0.1.0-linux-amd64.spdx.json", released("vserv", "linux-amd64"));
  assert.equal(run(...files).status, 0, "each is still valid SPDX");
  const r = run("--release", ...files);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /virca-vserv-0\.1\.0-linux-amd64\.spdx\.json: name is "virca-vgent-0\.1\.0-linux-amd64"/);
  assert.match(r.stderr, /virca-vgent-0\.1\.0-linux-amd64\.spdx\.json: describes vserv 0\.1\.0, not vgent 0\.1\.0/);
});
