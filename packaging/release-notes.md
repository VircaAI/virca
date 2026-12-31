VIRCA @VERSION@, built from commit [`@SHA@`](https://github.com/VircaAI/virca/tree/@SHA@) by `.github/workflows/release.yml`.

## Platforms

| Platform | VSERV (server) | VGENT (host agent) |
| --- | --- | --- |
| Linux amd64 (x86_64, glibc 2.17 or later) | `virca-vserv-@VERSION@-linux-amd64.tar.gz` | `virca-vgent-@VERSION@-linux-amd64.tar.gz` |
| Linux arm64 (aarch64, glibc 2.17 or later) | `virca-vserv-@VERSION@-linux-arm64.tar.gz` | `virca-vgent-@VERSION@-linux-arm64.tar.gz` |
| macOS arm64 (Apple silicon), not notarized | `virca-vserv-@VERSION@-darwin-arm64.tar.gz` | `virca-vgent-@VERSION@-darwin-arm64.tar.gz` |

Each archive `<stem>.tar.gz` has an SPDX 2.3 SBOM next to it named `<stem>.spdx.json`: for `virca-vserv-@VERSION@-darwin-arm64.tar.gz` it is `virca-vserv-@VERSION@-darwin-arm64.spdx.json`. Windows x64 has no binaries in this release; build it from source (`packaging/windows/`). Each archive unpacks to a directory that is the program's home; its `README.txt` and `doc/INSTALL.md` show how to start it.

## Verify before you run

`SHA256SUMS` lists the 12 archives and SBOMs; `SHA256SUMS.sigstore.json` is its keyless Sigstore signature from this workflow. Download the archives and verification files from [virca.ai/download](https://virca.ai/download) (`https://releases.virca.ai/@TAG@/` via `curl -O --fail`) or GitHub Releases (`gh release download @TAG@ -R VircaAI/virca` fetches all 14 files) into a new, empty directory, and check, in this order, that the archives exist, the signature, the hashes, and the attestations of the archives you will run. Stop if any command fails.

macOS arm64:

```sh
test -f virca-vserv-@VERSION@-darwin-arm64.tar.gz &&
test -f virca-vgent-@VERSION@-darwin-arm64.tar.gz &&
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/VircaAI/virca/.github/workflows/release.yml@refs/tags/@TAG@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS &&
shasum -a 256 -c SHA256SUMS --ignore-missing &&
gh attestation verify virca-vserv-@VERSION@-darwin-arm64.tar.gz --repo VircaAI/virca &&
gh attestation verify virca-vserv-@VERSION@-darwin-arm64.tar.gz --repo VircaAI/virca \
  --predicate-type https://spdx.dev/Document/v2.3 &&
gh attestation verify virca-vgent-@VERSION@-darwin-arm64.tar.gz --repo VircaAI/virca &&
gh attestation verify virca-vgent-@VERSION@-darwin-arm64.tar.gz --repo VircaAI/virca \
  --predicate-type https://spdx.dev/Document/v2.3
```

Linux amd64 (the same `cosign verify-blob` command first):

```sh
test -f virca-vserv-@VERSION@-linux-amd64.tar.gz &&
test -f virca-vgent-@VERSION@-linux-amd64.tar.gz &&
sha256sum -c SHA256SUMS --ignore-missing &&
gh attestation verify virca-vserv-@VERSION@-linux-amd64.tar.gz --repo VircaAI/virca &&
gh attestation verify virca-vserv-@VERSION@-linux-amd64.tar.gz --repo VircaAI/virca \
  --predicate-type https://spdx.dev/Document/v2.3
```

Use the same commands with the names of the other archives you run. Every file in `SHA256SUMS` has a SLSA build provenance attestation, and every archive an SPDX 2.3 SBOM attestation. The SBOM attestation holds the archive's `<stem>.spdx.json` as a JSON value (compare it with `jq`, not byte for byte); the file's exact bytes are covered by `SHA256SUMS` and its own provenance attestation.

## macOS: the binaries are not notarized yet

The macOS binaries are not signed with an Apple Developer ID and not notarized; that is planned for a follow-up patch release. A browser download is quarantined, so macOS blocks the first start. Only after every check above has passed:

1. Unpack the verified archives into a new, empty directory, never over an existing install (`mkdir` fails when the directory exists; then choose another name):

   ```sh
   mkdir ~/virca-@VERSION@ && cd ~/virca-@VERSION@
   tar -xzf /path/to/verified/virca-vserv-@VERSION@-darwin-arm64.tar.gz    # creates ./vserv
   tar -xzf /path/to/verified/virca-vgent-@VERSION@-darwin-arm64.tar.gz    # creates ./vgent
   ```

2. Run each program once, for example `vserv/bin/vserv version`, `vserv/bin/vpilot version` and `vgent/bin/vgent version`. When macOS blocks one, open **System Settings > Privacy & Security**, click **Open Anyway** for that program, confirm, and run it again. This allows that one program and nothing else.
3. Only if you cannot use **Open Anyway** (over SSH, or an automated install that ran the same checks), remove the quarantine flag from the three verified program files themselves, one file at a time, inside the new directory:

   ```sh
   xattr -d com.apple.quarantine vserv/bin/vserv
   xattr -d com.apple.quarantine vserv/bin/vpilot
   xattr -d com.apple.quarantine vgent/bin/vgent
   ```

   Never use `xattr -r` or `xattr -c`, never point it at a directory or an existing install, and do not turn Gatekeeper off.

Archives fetched with `gh release download` or `curl` are not quarantined, so macOS does not ask; verify them all the same.

## Upgrading

Reports now need `page.view` (and `page.run` to run one). An existing install gives neither to its roles other than admin (custom and built-in roles alike), so Reports disappears for those roles until an admin adds `page.view` (and `page.run` to run) in Admin → Roles and permissions; new installs get them in the built-in roles.

The built-in `ai-setup` role now sets up accounts, roles, tokens, approvers, settings, notification connections, Ask sources and VPILOTs directly (new permissions: `host.accept`, `host.move`, `users.manage`, `roles.manage`, `tokens.manage`, `approvers.manage`, `settings.manage`, `notify.connect`, `ask.manage`, `pilot.manage`, `vpilot.manage`). An existing install keeps its stored `ai-setup` role until an admin adds these in Admin → Roles and permissions. For everyone, nobody gives a role, permission or level beyond their own, or changes their own account, token or approver chain, an admin's, or a built-in role (admin excepted). Removing inactive hosts now needs `host.remove` (built in for operator), and deleting accounts and revoked tokens needs `users.delete` and `tokens.delete` (admin); an existing install's stored operator role gets `host.remove` only when an admin adds it. Changing where a stored secret is sent (a VPILOT address or pin, the Slack API base, a webhook URL, the mail server) clears that secret: enter it again.

## License and contact

VIRCA is licensed under AGPL-3.0-only, or a commercial license from Whatap Global Inc. (`COMMERCIAL.md`); the function library under `library/` is Apache-2.0. Questions and security reports: ask@virca.ai, or a private vulnerability report on this repository.
