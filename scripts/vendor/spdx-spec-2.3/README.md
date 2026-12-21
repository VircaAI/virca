# SPDX 2.3 JSON Schema (vendored, unmodified)

`spdx-schema.json` is the official JSON Schema of the SPDX 2.3 JSON format, copied byte for byte from the SPDX specification repository. `scripts/validate-spdx.mjs` validates every SBOM against it offline (no network access at run time) before its own checks, and refuses to run if the file's SHA-256 is not the one below.

| | |
|---|---|
| Source | <https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json> |
| Tag | `v2.3` (tag object `f7f7bce5511a23fe3c9d8a1edca0d870a7d0bea5`) |
| Commit | `aadf3b0b8dbbabdb4d880b0fc714255fea436ff7` |
| Git blob | `ee61e6686e885f8139c132647fd0b4f483b8fb81` |
| SHA-256 | `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b` |
| Size | 45312 bytes (no final newline, as upstream) |
| Schema | JSON Schema draft-07, `$id` `http://spdx.org/rdf/terms/2.3` |

## License

Copyright © 2010-2022 Linux Foundation and its Contributors. The SPDX 2.3 specification, this schema included, is licensed under the Creative Commons Attribution License 3.0 Unported (`CC-BY-3.0`, <https://creativecommons.org/licenses/by/3.0/legalcode>), as its [front matter](https://github.com/spdx/spdx-spec/blob/v2.3/chapters/index.md) states; the full text is in that repository's [`LICENSE`](https://github.com/spdx/spdx-spec/blob/v2.3/LICENSE). It is used here unmodified, only to check SBOMs in `scripts/` and in the release workflow. It is not part of any binary, release archive or `web/dist`. See `NOTICE` and the build-only exceptions in `CONTRIBUTING.md`.

## Updating

Copy the file from a new SPDX tag unmodified, then update the table above and `SCHEMA_SHA256` in `scripts/validate-spdx.mjs`. The validator supports only the JSON Schema keywords this schema uses and fails on any other keyword, so a new schema version cannot silently skip rules.
