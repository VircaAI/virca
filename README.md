<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme-hero-light.svg">
  <img alt="VIRCA: AI creates. Humans approve. VIRCA executes." src="docs/images/readme-hero-light.svg" width="100%">
</picture>

<br>

[![Latest release](https://img.shields.io/github/v/release/VircaAI/virca?label=release&color=7C3AED)](https://github.com/VircaAI/virca/releases/latest)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-7C3AED)](#license)
[![Provenance: Cosign, SLSA, SBOM](https://img.shields.io/badge/provenance-Cosign%20%C2%B7%20SLSA%20%C2%B7%20SBOM-18181B)](#quick-start)
[![Website](https://img.shields.io/badge/web-virca.ai-18181B)](https://virca.ai)

<p>
  <a href="#how-it-works">How it works</a> ·
  <a href="#actionbook-at-a-glance">ActionBook</a> ·
  <a href="#see-it-in-action">See it in action</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#license">License</a>
</p>

</div>

VIRCA is a self-hosted operations automation platform for AI agents and operations teams. Your AI tool (Claude Code, Codex, or any MCP client) investigates problems and writes operations code. People review and approve changes on the web or in Slack, and they may assign trusted AI tokens as approvers up to a severity ceiling. The VIRCA Action Agent (VGENT) on each server runs only approved, deployed function versions, and the VIRCA Action Server (VSERV) records every step.

<p align="center">
  <img src="docs/images/approval-detail.png" alt="An approval waiting for a decision: risk rationale, the approval chain and how familiar the target is" width="100%">
  <br>
  <em>An ActionBook run waiting for a decision on the Web UI, showing the approval line, target familiarity, and requester explanation.</em>
</p>

## How it works

An AI can generate a shell script for an operations task in seconds. Running that script safely on production servers is the hard part. Teams need to know who checked the code, who allowed it, what actually ran, and what happened. VIRCA puts a six-step pipeline between the request and the server.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme-pipeline-light.svg">
  <img alt="VIRCA execution pipeline: write, review, approve, deploy, run, record" src="docs/images/readme-pipeline-light.svg" width="100%">
</picture>

Approval requirements follow each ActionBook's severity, which is the highest severity of the functions it calls:

| Severity | Default gate | Rule |
|---|---|---|
| `normal`, `minor` | Runs immediately | Covered by the no-approval limit (`approval.free.max` defaults to `minor`, at most `warning`). |
| `warning`, `major` | Waits for approval line | Decided by people, or by AI tokens assigned as approvers with the required permission and severity ceiling. A group policy can let chosen action groups start right away up to `major` when every target host is in those groups (ActionFlows always use the common rules); only a person, in the Web UI, adds or widens that policy. |
| `critical` | Always requires approval | Never starts without an approval decision. |

Otherwise the permission and approval rules are the same for people and AI tokens. See [Approvals and permissions](docs/approvals.md).

## ActionBook at a glance

Instead of giving an AI an interactive SSH shell, functions are reviewed and deployed per action group. AI tools and operators write `.book` scripts that call only those deployed functions. There is no `exec` or `shell` built-in. The illustrative example below assumes a deployed `disk` function file with `disk_usage_list` (see [Function files](docs/actionbook.md#function-files)). It is saved as `disk_report`: a book has no `@name` header, its name is the one it is saved under.

```js
/**
 * @description = Mounted filesystems above a usage threshold. Read-only.
 * @param       = threshold: number, optional, "Usage % to report"
 * @timeout     = 120
 */
import disk;

ACTION "Disk report" {
  STEP "check" {
    let rows = disk_usage_list(param("threshold", 80));
    for r in rows {
      report({mount: r.mount_point, used_pct: r.used_pct});
    }
    report({count: len(rows)});
    ok("checked");
  }
}
```

| Concern | Raw SSH shell | VIRCA ActionBook |
|---|---|---|
| Command scope | Any binary the shell user can reach | Only reviewed, deployed functions with typed and escaped arguments |
| Risk and approval | Checked informally by hand | Function severity rolls up to the book and drives the approval line |
| Multi-host changes | Ad-hoc loops over SSH | ActionBooks with rollback and structured reports, coordinated by ActionFlows |
| Traceability | Local shell history | Every deploy, decision, step, and output recorded in VSERV |

Read the language guide in [ActionBook](docs/actionbook.md). The built-in [library](library/README.md) ships 15 add-ons for Apache, Docker, JVM, Kafka, Kong, Kubernetes nodes, MinIO, MySQL, nginx, PostgreSQL, RabbitMQ, Redis, security checks, Tomcat, and ZooKeeper.

## See it in action

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/images/overview.png"><img src="docs/images/overview.png" alt="VIRCA Overview dashboard showing pending approvals, active hosts, recent runs, and guided setup" width="100%"></a>
      <br>
      <strong>Operations overview.</strong> Track pending approvals, connected hosts, recent runs, and the guided setup checklist from one self-hosted Web UI.
    </td>
    <td width="50%" valign="top">
      <a href="docs/images/incident-detail.png"><img src="docs/images/incident-detail.png" alt="VIRCA Incident view: an alert from a monitoring tool, its runs and timeline" width="100%"></a>
      <br>
      <strong>Alerts to investigation.</strong> Group webhooks from WhaTap, Alertmanager, or Grafana into incidents, trigger rules, and report AI findings back to Slack.
    </td>
  </tr>
</table>

<details>
<summary>Preview approval lines and group policies UI</summary>
<br>
<img src="docs/images/approval-lines.png" alt="VIRCA Approval lines configuration with group policies and common familiarity rules" width="100%">
</details>

### Key capabilities

| Area | What VIRCA provides |
|---|---|
| **ActionBook and ActionFlows** | A small, reviewable language for operations. Books call only deployed functions (each with typed arguments and a declared severity), with steps, rollback, and structured reports. ActionFlows run books across many hosts. See [ActionBook](docs/actionbook.md). |
| **Approval lines** | Upper-approver chains, multi-stage approvals, familiarity-aware rules, decision ceilings, and deputies. Approvers decide on the web, in Slack, or through MCP. See [Approvals and permissions](docs/approvals.md). |
| **AI as an operator** | MCP tokens are users with roles. Guided setup lets your AI install the library, configure action groups, and propose settings. See [Working with AI agents](docs/ai-agents.md). |
| **Alerts, Asks, schedules, and audit** | Webhooks from WhaTap, Alertmanager, or Grafana become incidents that notify, run workflows, or start an AI investigation in the Slack thread. `/virca ask` in Slack, webhooks, or the Web UI runs with the requester's own permissions. Cron schedules are approved once, notifications are permission-aware (Slack, email, webhooks, MCP feed), and changes, decisions, and runs are recorded in the audit log (best effort; see [Security model](docs/security-model.md#audit-log)). |

## Architecture

| Component | Binary | Runs on | Role |
|---|---|---|---|
| VIRCA Action Server (VSERV) | `vserv` | One server or VM | Registers, reviews, approves, deploys, and runs; serves Web UI, REST, MCP, and Slack |
| VIRCA Action Agent (VGENT) | `vgent` | Every managed host | Runs approved functions and ActionBooks; performs read-only inspection |
| VIRCA PILOT (VPILOT) | `vpilot` | Ships in the vserv package, next to VSERV; one or more instances | Holds the AI settings and API keys and runs every built-in AI task (Asks, AI schedules, incident AI, Web chat); reaches VSERV only over MCP. Registered in VSERV under Settings → VPILOT instances; its own console (AI settings, traces, usage, audit log) opens through VSERV at `/pilot/` |

```mermaid
flowchart LR
  AI["AI tool"] -- MCP --> S["VSERV"]
  U["Web UI / Slack"] --> S
  M["Monitoring"] -- webhook --> S
  S -- "pilot API (TLS)" --> P1["VPILOT"]
  S -- "pilot API (TLS)" --> P2["VPILOT"]
  P1 -- "MCP (run token)" --> S
  P2 -- "MCP (run token)" --> S
  P1 -- HTTPS --> LLM["AI model provider"]
  P2 -- HTTPS --> LLM
  S -- "signed (TLS by default)" --> G1["VGENT"]
  S -- "signed (TLS by default)" --> G2["VGENT"]
```

Single binaries, SQLite storage, and no external services required. VSERV holds no LLM keys and never calls a model provider: only VPILOT does, and only when an admin configures AI in the VPILOT console (`<VSERV address>/pilot/`, linked from the Web UI for `pilot.view`), which VSERV forwards to VPILOT after checking the session; keys go to VPILOT only.

- **One or more VPILOTs.** VSERV keeps the list (Settings → AI → VPILOT instances: address, pinned certificate, secret, on/off). A new conversation goes to the next enabled VPILOT in turn, skipping one that is down or busy; a conversation then stays on its VPILOT (an Ask, a Web chat thread, an incident session) and moves, with its context, only when that VPILOT is turned off, removed or unreachable.
- **One AI switch, in VSERV.** Turning AI off stops every LLM call VIRCA makes, without contacting a VPILOT. MCP stays on for AI clients with a token.
- **One change record each.** VSERV's audit log and each VPILOT's audit log record every configuration change once, with old → new; Settings history is a view of it.

## Quick start

### 1. Check platform support and verify v0.2.0 downloads

| Platform | v0.2.0 release package | Install guide |
|---|---|---|
| Linux amd64 (`x86_64`, glibc 2.17 or later) | Yes | [Linux guide](packaging/linux/INSTALL.md) |
| Linux arm64 (`aarch64`, glibc 2.17 or later) | Yes | [Linux guide](packaging/linux/INSTALL.md) |
| macOS arm64 (Apple silicon) | Yes, not signed with an Apple Developer ID and not notarized (planned for a follow-up patch release) | [macOS guide](packaging/macos/INSTALL.md#v020-is-not-notarized-verify-first-then-allow) |
| Windows x64 | No; build from source | [Windows guide](packaging/windows/INSTALL.md) |

Every release publishes `SHA256SUMS`, its Cosign signature (`SHA256SUMS.sigstore.json`), and GitHub build attestations. Get the signed packages and verification commands from [virca.ai/download](https://virca.ai/download) (served from `https://releases.virca.ai`, manifest at `https://releases.virca.ai/latest.json`) or [GitHub Releases](https://github.com/VircaAI/virca/releases), download them with `curl -O --fail` into a new directory (for example `~/virca-download`), and verify them before you run anything.

> [!IMPORTANT]
> **macOS v0.2.0 is not notarized yet.** Gatekeeper blocks `vserv` and `vgent` on first run when the archive came from a browser. Verify the download first (`cosign verify-blob` on `SHA256SUMS`, `shasum -a 256 -c SHA256SUMS --ignore-missing`, and `gh attestation verify`), unpack into `~/virca`, then allow the program in **System Settings → Privacy & Security → Open Anyway**.

<details>
<summary>macOS verification and headless Gatekeeper fallback</summary>

1. Verify `SHA256SUMS` with `cosign verify-blob`, check hashes with `shasum -a 256 -c SHA256SUMS --ignore-missing`, and run `gh attestation verify` on each archive.
2. Unpack the verified archives into `~/virca` and allow each program in **System Settings → Privacy & Security → Open Anyway**.
3. If you cannot use **Open Anyway**, remove the quarantine flag only from the verified program files, naming each one:

```sh
xattr -d com.apple.quarantine ~/virca/vserv/bin/vserv
xattr -d com.apple.quarantine ~/virca/vgent/bin/vgent
```

Never run `xattr` recursively and never run it on your home directory or an existing install directory. The [macOS guide](packaging/macos/INSTALL.md#v020-is-not-notarized-verify-first-then-allow) lists the exact commands.

</details>

### 2. Start VSERV and VGENT

The commands below use Linux amd64. Replace `linux-amd64` with `linux-arm64` or `darwin-arm64` for your platform.

```sh
# Server (VSERV)
mkdir -p ~/virca && mkdir ~/virca/vserv && cd ~/virca &&
  tar xzf ~/virca-download/virca-vserv-0.2.0-linux-amd64.tar.gz && vserv/bin/virca.sh start
grep 'Setup code' vserv/logs/vserv.out   # one-time code for the first admin (the last line is current)
# Open http://127.0.0.1:7801 on the server and create the first admin with it

# Each managed host (include the server too if functions should run there)
mkdir -p ~/virca && mkdir ~/virca/vgent && cd ~/virca &&
  tar xzf ~/virca-download/virca-vgent-0.2.0-linux-amd64.tar.gz && vgent/bin/virca.sh start --vserv SERVER:7800   # SERVER: the VSERV host's address
```

Allow port `7800` only from your managed hosts, because any VGENT that reaches it is accepted by default (`vgent.auto.register=true`). The Web UI serves plain HTTP on `127.0.0.1:7801`; put an HTTPS reverse proxy in front for remote access (see [Security model](docs/security-model.md#transport)).

<details>
<summary>Why <code>mkdir</code> runs without <code>-p</code> for the program directory</summary>

`mkdir` without `-p` creates each program's directory and fails if it already exists. That stops the command before anything unpacks, so a fresh install never lands on an existing installation. To upgrade, follow the Upgrade section in your platform guide. VSERV and VGENT on one host share `~/virca`, each in its own directory.

</details>

### 3. Connect your AI tool

Open **Help → Getting started** in the Web UI, create the setup token, add it to your AI tool, and run `/mcp__virca__setup`. For source builds and running as a system service, see [Getting started](docs/getting-started.md).

## Who it's for

<a href="docs/who-is-it-for.md"><img src="docs/images/personas.svg" alt="Who VIRCA is for: a solo operator, a startup team, a small DevOps team, an ops team with monitoring (runbooks as code), a regulated organisation and a managed service provider" width="100%"></a>

Read details for each profile in [Who it's for](docs/who-is-it-for.md) and concrete workflows in [Use cases](docs/use-cases.md).

## Documentation

| Topic | Guides |
|---|---|
| **Start here** | [Overview](docs/overview.md) · [Who it is for](docs/who-is-it-for.md) · [Concepts](docs/concepts.md) · [How it works](docs/how-it-works.md) · [Use cases](docs/use-cases.md) · [Getting started](docs/getting-started.md) |
| **Automation** | [ActionBook: the language](docs/actionbook.md) · [Functions, ActionBooks and ActionFlows](docs/functions-books-flows.md) |
| **Governance and ops** | [Approvals and permissions](docs/approvals.md) · [Events and incidents](docs/incidents.md) · [Asks, Slack and notifications](docs/ask-chat-notifications.md) |
| **AI and security** | [Working with AI agents](docs/ai-agents.md) · [Security model](docs/security-model.md) · [Reporting a vulnerability](SECURITY.md) |

## Build from source

Requires Rust 1.99.1 (pinned in [`rust-toolchain.toml`](rust-toolchain.toml); `rustup` installs it), `protoc`, and Node.js 22 (22.12 or later), 24, or 26 and later.

```sh
npm --prefix web ci && npm --prefix web run build   # Web UI bundle (web/dist), embedded into vserv
cargo build --release --locked
```

<details>
<summary>Placeholder Web UI, AGPL source offer build flags, and development run</summary>

A release build stops when `web/dist` is missing. Set `VSERV_ALLOW_PLACEHOLDER_WEB=1` to build a `vserv` binary that serves a "Web UI not built" page instead.

If you distribute a build or let users interact with a modified build over a network, set `VSERV_SOURCE_URL` (and optionally `VSERV_SOURCE_REV`, a commit or tag) at build time. Then `vserv version`, `vgent version`, and the About page show where your Corresponding Source lives. This helps satisfy the AGPL-3.0 section 13 source offer. On its own it does not meet section 6 requirements for distributing binaries, such as providing Corresponding Source from the same download location at no extra charge (see [`COMMERCIAL.md`](COMMERCIAL.md)). The default is `https://github.com/VircaAI/virca`.

Development run without packages:

```sh
VSERV_HOME=./run/srv ./target/release/vserv
VGENT_HOME=./run/act ./target/release/vgent -s 127.0.0.1:7800
```

</details>

## License

VIRCA is dual licensed under **AGPL-3.0-only** or a **commercial license** from Whatap Global Inc.

| Path | License |
|---|---|
| `library/` (base, add-ons, adapters, function files, ActionBooks, ActionPages, prompts) | Apache-2.0 ([`library/LICENSE`](library/LICENSE)) |
| `scripts/vendor/` (third-party files used only to validate build outputs, such as the SPDX 2.3 JSON Schema for SBOMs; never in a binary or release archive) | Their own licenses, credited in [`NOTICE`](NOTICE) (the schema is CC-BY-3.0) |
| Everything else: the project's own source (`vserv`, `vgent`, and all crates) | AGPL-3.0-only ([`LICENSE`](LICENSE)) |

- Modifying and running VIRCA inside your organization needs no contract, including work done by employees and contractors working exclusively for you. A modified build reachable over a network must still offer its Corresponding Source to its users (AGPL-3.0 section 13); see [`COMMERCIAL.md`](COMMERCIAL.md).
- OEM, hosting, and resale without the AGPL source obligations need a commercial license. See [`COMMERCIAL.md`](COMMERCIAL.md).
- Functions, ActionBooks, and ActionFlows that you write are yours.
- VIRCA and the VIRCA logo are trademarks or registered trademarks of Whatap Global Inc. The software licenses do not grant trademark rights; see [`NOTICE`](NOTICE).
- We accept issues now. Outside pull requests open once the CLA service is live; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Third-party notices are in [`NOTICE`](NOTICE).

Copyright (c) 2026 Whatap Global Inc. and contributors · https://virca.ai · ask@virca.ai
