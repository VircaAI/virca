# Contributing

## Contributor License Agreement (CLA)

VIRCA is dual licensed under AGPL-3.0 and a commercial license (see [`COMMERCIAL.md`](COMMERCIAL.md)). Whatap Global Inc. can offer the commercial license because the CLA gives it the rights it needs in every outside contribution. For that reason, **every outside contribution needs a signed CLA** before it can be merged. Until the CLA service is live, we accept issues only.

- **Individual CLA (ICLA)**: you contribute on your own behalf.
- **Corporate CLA (CCLA)**: you contribute as part of your job. Your employer signs once and lists its contributors.

Both are based on the Apache Software Foundation ICLA and CCLA. Under the CLA:

- you keep the copyright in your contribution;
- Whatap Global Inc. receives a perpetual, worldwide, royalty-free license to use, modify and relicense your contribution, including under commercial terms;
- you grant a patent license as in Apache-2.0.

Pull requests from outside contributors open once the CLA signing service is live. Until then, please open an issue. Do not paste third-party code into an issue unless you state its license and source; we do not merge it before its rights are confirmed. A `Signed-off-by` line (DCO) alone is not enough.

## License of what you contribute

| Where | License of your contribution |
|---|---|
| `crates/`, `packaging/`, and everything else outside `library/` | AGPL-3.0-only, plus the CLA grant above |
| `library/` (`base.yaml`, add-ons, adapters, function files, ActionBooks, ActionPages, prompts) | Apache-2.0, plus the CLA grant above |

Every source file starts with a one-line SPDX header, such as `// SPDX-License-Identifier: AGPL-3.0-only` (`Apache-2.0` in `library/`). Do not add a per-file copyright line; the copyright notice is in [`NOTICE`](NOTICE). `crates/vserv/tests/repo_policy.rs` and `web/scripts/check-web-policy.mjs` check the exact form for each file type, including the `evals/` scenarios.

## Dependency licenses

Third-party copyleft code (GPL, LGPL, AGPL, SSPL, MPL in shipped code) and unlicensed code are not accepted, because they would block the commercial license. Copy code from other projects only if its license is on the allowed lists below, and keep its notice in [`NOTICE`](NOTICE).

- **Rust crates** ([`deny.toml`](deny.toml)): `MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `Unicode-DFS-2016`, `CDLA-Permissive-2.0`, `Unlicense`.
- **npm packages** (`web/package-lock.json`): the Rust list plus `MIT-0`, `0BSD`, `CC0-1.0`, `BlueOak-1.0.0`, `Python-2.0`, `OFL-1.1`. Build-only tools that never reach `web/dist` or a shipped binary have narrow exceptions for `lightningcss` (`MPL-2.0`) and `caniuse-lite` (`CC-BY-4.0`).
- **Vendored build-only files**: the SPDX 2.3 JSON Schema in `scripts/vendor/spdx-spec-2.3/` (`CC-BY-3.0`, unmodified, credited in [`NOTICE`](NOTICE)) is excepted the same way: it only checks SBOMs and never reaches a binary or release archive.
