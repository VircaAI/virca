# VIRCA

> AI creates. Humans approve. VIRCA executes.

VIRCA is a self-hosted platform for operations automation. Your AI tool (Claude Code, Codex or any MCP client) writes operations code and investigates problems. People review and approve on the web or in Slack, and may assign AI tokens they trust as approvers up to a severity ceiling. The VIRCA Action Agent (VGENT) on each server runs only what was approved, and the VIRCA Action Server (VSERV) records every step.

![An approval waiting for a decision: risk rationale, the approval chain and how familiar the target is](docs/images/approval-detail.png)

## Why VIRCA

AI can write a shell script for any operations task in seconds. Running it safely on production servers is the hard part: who checked it, who allowed it, what actually ran, and what happened? VIRCA puts a small, explicit pipeline between the request and the server:

```
write  →  review  →  approve   →  deploy  →  run  →  record
 AI        AI/human   approvers    VSERV      VGENT   VSERV
```

Read-only checks (`normal`) and `minor` actions run at once by default. Anything above the no-approval limit (`approval.free.max`: `minor` by default, at most `warning`) waits for its approval line: people, or tokens assigned as approvers that hold the deciding permission and ceiling. A group policy can let chosen action groups start right away (up to `major`); only a person adds or widens such a policy. `critical` always needs approval. Otherwise the rules are the same for people and AI; see [Approvals and permissions](docs/approvals.md).

## Who it's for

<a href="docs/who-is-it-for.md"><img src="docs/images/personas.svg" alt="Who VIRCA is for: a solo operator, a startup team, a small DevOps team, an ops team with monitoring (runbooks as code), a regulated organisation and a managed service provider" width="100%"></a>

Details for each profile: [Who it's for](docs/who-is-it-for.md) · scenarios: [Use cases](docs/use-cases.md)

## Highlights

- **ActionBook**: a small, reviewable language for operations. Books call only deployed functions with typed arguments and a declared severity, with steps, rollback and structured reports; ActionFlows run books across many hosts. See [ActionBook](docs/actionbook.md).
- **Approval lines**: upper-approver chains, multi-stage approvals, familiarity-aware rules, decision ceilings and deputies, decided on the web, in Slack or through MCP.
- **AI as an operator**: MCP tokens are users with roles. A guided setup lets your AI install the library, configure groups and propose settings.
- **Alerts to analysis**: webhooks from WhaTap, Alertmanager or Grafana become incidents; rules notify, run a workflow or start an AI investigation that reports back to the Slack thread.
- **Asks from anywhere**: `/virca ask` in Slack, a webhook or the Web UI starts an AI working with the requester's own permissions.
- **Schedules, notifications, audit**: cron runs approved once, permission-aware notifications to Slack, email, webhooks or an MCP feed, and a full audit log.
- **Library**: ready-made add-ons for nginx, Apache, Kong, Tomcat, MySQL, PostgreSQL, Redis, Kafka, RabbitMQ, Docker, Kubernetes nodes and more.

## Architecture

| Component | Binary | Runs on | Role |
|---|---|---|---|
| VIRCA Action Server (VSERV) | `vserv` | one server or VM | registers, reviews, approves, deploys and runs; Web UI, REST, MCP, Slack |
| VIRCA Action Agent (VGENT) | `vgent` | every managed host | runs approved functions and ActionBooks; read-only inspection |

```mermaid
flowchart LR
  AI["AI tool"] -- MCP --> S["VSERV"]
  U["Web UI / Slack"] --> S
  M["Monitoring"] -- webhook --> S
  S -- "signed, TLS" --> G1["VGENT"]
  S -- "signed, TLS" --> G2["VGENT"]
```

Single binaries, SQLite storage, no external services required.

| Platform | v0.1.0 release package |
|---|---|
| Linux amd64 (x86_64), glibc 2.17 or later | yes |
| Linux arm64 (aarch64), glibc 2.17 or later | yes |
| macOS arm64 (Apple silicon) | yes, not signed with an Apple Developer ID and not notarized; signing and notarization are planned for a follow-up patch release |
| Windows x64 | no; build from source ([Windows guide](packaging/windows/INSTALL.md)) |

Every release publishes `SHA256SUMS`, its Cosign signature (`SHA256SUMS.sigstore.json`) and GitHub build attestations. Verify them before you run anything.

**macOS:** because the v0.1.0 binaries are not notarized, Gatekeeper blocks `vserv` and `vgent` the first time they run when the package came from a browser. First verify the download (`cosign verify-blob` on `SHA256SUMS`, `shasum -a 256 -c SHA256SUMS`, `gh attestation verify`), then unpack it into its install directory (`~/virca`) and allow the program in **System Settings → Privacy & Security → Open Anyway**. If you cannot use that, remove the quarantine flag only from the verified program files, naming each one (`xattr -d com.apple.quarantine ~/virca/vserv/bin/vserv`), never recursively and never on your home or an existing install directory. The [macOS guide](packaging/macos/INSTALL.md#v010-is-not-notarized-verify-first-then-allow) has the exact commands.

## Quick start

Download the release files into their own directory (here `~/virca-download`) and verify them first. The commands show Linux amd64; use the file for your platform (`linux-arm64`, `darwin-arm64`).

```sh
# server
mkdir -p ~/virca && mkdir ~/virca/vserv && cd ~/virca &&
  tar xzf ~/virca-download/virca-vserv-0.1.0-linux-amd64.tar.gz && vserv/bin/virca.sh start
grep 'Setup code' vserv/logs/vserv.out   # one-time code for the first admin (the last line is current)
# open http://127.0.0.1:7801 on the server and create the first admin with it

# each host (the server too, if functions should run there)
mkdir -p ~/virca && mkdir ~/virca/vgent && cd ~/virca &&
  tar xzf ~/virca-download/virca-vgent-0.1.0-linux-amd64.tar.gz && vgent/bin/virca.sh start --vserv SERVER:7800   # SERVER: the VSERV host's address
```

`mkdir` without `-p` makes each program's own directory and fails when it already exists, which stops the line before anything is unpacked: a fresh install never lands on an existing one (to upgrade, follow the Upgrade section of your platform guide). VSERV and VGENT on one host share `~/virca`, each in its own new directory.

Then open **Help → Getting started**, create the setup token, add it to your AI tool and type `/mcp__virca__setup`. Details, building from source and running as a service: [Getting started](docs/getting-started.md).

## Documentation

- [Overview](docs/overview.md) · [Who it is for](docs/who-is-it-for.md) · [Concepts](docs/concepts.md) · [How it works](docs/how-it-works.md) · [Use cases](docs/use-cases.md)
- [ActionBook: the language](docs/actionbook.md) · [Functions, ActionBooks and ActionFlows](docs/functions-books-flows.md) · [Approvals and permissions](docs/approvals.md)
- [Events and incidents](docs/incidents.md) · [Asks, Slack and notifications](docs/ask-chat-notifications.md)
- [Working with AI agents](docs/ai-agents.md) · [Security model](docs/security-model.md) · [Reporting a vulnerability](SECURITY.md)

## Build

```sh
npm --prefix web ci && npm --prefix web run build   # Web UI bundle (web/dist), embedded into vserv
cargo build --release --locked
```

Requires Rust 1.99.1 (pinned in `rust-toolchain.toml`; rustup installs it), `protoc` and Node.js 22 (22.12 or later), 24, or 26 and later. A release build stops when `web/dist` is missing; set `VSERV_ALLOW_PLACEHOLDER_WEB=1` to build a `vserv` that serves a "Web UI not built" page instead.

If you distribute a build or let users interact with a modified build over a network, set `VSERV_SOURCE_URL` (and optionally `VSERV_SOURCE_REV`, a commit or tag) when building, so `vserv version`, `vgent version` and the About page show where your Corresponding Source is. This helps you make the source offer that AGPL-3.0 section 13 requires and point users at your source; on its own it does not meet the section 6 requirements for distributing binaries, such as making the Corresponding Source available from the same download location at no extra charge (see [`COMMERCIAL.md`](COMMERCIAL.md)). The default is `https://github.com/VircaAI/virca`.

Development run without packages:

```sh
VSERV_HOME=./run/srv ./target/release/vserv
VGENT_HOME=./run/act ./target/release/vgent -s 127.0.0.1:7800
```

## License

VIRCA is dual licensed: **AGPL-3.0-only** or a **commercial license** from Whatap Global Inc.

| Path | License |
|---|---|
| `library/` (base, add-ons, adapters, function files, ActionBooks, ActionPages, prompts) | Apache-2.0 (`library/LICENSE`) |
| `scripts/vendor/` (third-party files the build only checks against, such as the SPDX 2.3 JSON Schema; never in a binary or release archive) | their own licenses, credited in [`NOTICE`](NOTICE) (the schema: CC-BY-3.0) |
| everything else: the project's own source (vserv, vgent and all crates) | AGPL-3.0-only (`LICENSE`) |

- Modifying and running VIRCA inside your organization is free, including work done by employees and contractors.
- OEM, hosting and resale without the AGPL source obligations need a commercial license. See [`COMMERCIAL.md`](COMMERCIAL.md).
- Functions, ActionBooks and ActionFlows that you write are yours.
- We accept issues now. Outside pull requests open once the CLA service is live; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Third-party notices are in [`NOTICE`](NOTICE).

Copyright (c) 2026 Whatap Global Inc. and contributors · https://virca.ai · ask@virca.ai
