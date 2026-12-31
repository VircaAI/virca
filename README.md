<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme-hero-light.svg">
  <img alt="VIRCA: AI creates. Humans approve. VIRCA executes." src="docs/images/readme-hero-light.svg" width="100%">
</picture>

<br>

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-7C3AED)](#license)
[![Provenance: Cosign, SLSA, SBOM](https://img.shields.io/badge/provenance-Cosign%20%C2%B7%20SLSA%20%C2%B7%20SBOM-18181B)](https://virca.ai/download/)
[![Website](https://img.shields.io/badge/web-virca.ai-18181B)](https://virca.ai)

<p>
  <a href="#how-it-works">How it works</a> ·
  <a href="#actionbook-at-a-glance">ActionBook</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#license">License</a>
</p>

</div>

VIRCA is a self-hosted operations automation platform for AI agents and operations teams. Your AI tool (Claude Code, Codex, or any MCP client) investigates problems and writes operations code. People review and approve changes on the web or in Slack, and they may assign trusted AI tokens as approvers up to a severity ceiling. The VIRCA Action Server (**VSERV**) reviews, approves, and records; the VIRCA Action Agent (**VGENT**) on each server runs only deployed function versions; VIRCA PILOT (**VPILOT**) runs the built-in AI work.

## How it works

An AI can generate a shell script for an operations task in seconds. Running that script safely on production servers is the hard part. Teams need to know who checked the code, who allowed it, what actually ran, and what happened. VIRCA puts a six-step pipeline between the request and the server.

| Step | What happens |
|---|---|
| 1. Write | An AI or a person writes typed functions, ActionBooks (one host), and ActionFlows (many hosts) |
| 2. Review | What will run is visible before it runs; an ActionFlow version cannot run until it is reviewed |
| 3. Approve | A run above the requester's level waits for an approver |
| 4. Deploy | A function reaches a host only after its deploy request is approved |
| 5. Run | VSERV signs the request and VGENT checks it before anything executes |
| 6. Record | Decisions, runs, and output are kept in run history and the audit log (best effort) |

Approval follows each ActionBook's severity (the highest severity of the functions it calls) and the requester's **level**. Every role has one level, with optional levels per action group:

| Run | Gate |
|---|---|
| At or below the requester's level for the target hosts' groups (the strictest group) | Runs immediately |
| Above it | Waits for one approver: the first one up the requester's approver chain whose level covers it (people, or AI tokens assigned as approvers), else the default approvers, else (when none of them covers it) the active admins |
| By a viewer | Refused: viewers cannot request runs |
| By a schedule or incident action, above its **Run as** level | Refused: unattended runs are never sent for approval |

Built-in levels: operator, ai-operator, and ai-setup `minor`; supervisor and ai-supervisor `major`; admin `critical`. A group can differ, for example operators `warning` on development groups and `normal` on production. ActionFlows are judged once over the hosts in their `hosts` params and may run books only on those hosts.

Run levels, approval routing and management rules work the same way for people and AI tokens:

- nobody gives a role, a permission or a level beyond their own, or changes their own account, token or approver chain, an admin's, or a built-in role (admin excepted);
- the `ai-setup` role sets up everything directly within those rules (hosts, groups, people, roles, tokens, approvers, settings, notifications, AI, automation, event sources and incident rules); it decides nothing, deletes nothing, and proposes what is beyond it (a role that decides, a level above its own) for an admin to confirm;
- secret values (SMTP password, webhook keys, Slack and LLM keys, VPILOT and webhook secrets) and first passwords are entered by a person in the Web UI; no MCP tool takes them;
- reading the audit and program logs, the database tools, and deleting ActionBooks and pages have no MCP tool;
- no built-in AI role can decide a function deploy, and a built-in AI run never records a flow review.

See [Concepts](docs/concepts.md#approvals).

## ActionBook at a glance

Instead of giving an AI an interactive SSH shell, functions are reviewed and deployed per action group. AI tools and operators write `.book` scripts that call only those deployed functions. There is no `exec` or `shell` built-in. The illustrative example below assumes a deployed `disk` function file with `disk_usage_list`. It is saved as `disk_report`: a book has no `@name` header, its name is the one it is saved under.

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
| Risk and approval | Checked informally by hand | Function severity rolls up to the book and drives approval against the requester's level |
| Multi-host changes | Ad-hoc loops over SSH | ActionBooks with rollback and structured reports, coordinated by ActionFlows |
| Traceability | Local shell history | Deploys, decisions, steps, and output recorded in VSERV |

Read the language guide in [ActionBook](https://virca.ai/docs/actionbook/). The built-in [library](library/README.md) ships add-ons for Apache, Docker, JVM, Kafka, Kong, Kubernetes nodes, MinIO, MySQL, nginx, PostgreSQL, RabbitMQ, Redis, security checks, Tomcat, and ZooKeeper.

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

- **One or more VPILOTs.** VSERV keeps the list (Settings → VPILOT instances: address, pinned certificate, secret, on/off). A new conversation goes to the next enabled VPILOT in turn, skipping one that is down or busy; a conversation then stays on its VPILOT (an Ask, a Web chat thread, an incident session) and moves, with its context, only when that VPILOT is turned off, removed or unreachable.
- **One AI switch, in VSERV.** Turning AI off stops every LLM call VIRCA makes, without contacting a VPILOT. MCP stays on for AI clients with a token.
- **One change record each.** VSERV's audit log and each VPILOT's audit log record every configuration change once, with old → new; Settings history is a view of it.

## Get started

- **[Download signed packages](https://virca.ai/download/)** and verify them before you run anything.
- **[Getting started guide](https://virca.ai/guide/)**: a walkthrough from install to the first run.
- **[Full documentation](https://virca.ai/docs/)**: installation, operations, and the ActionBook reference.

Install guides for each platform, also shipped inside each package as `doc/INSTALL.md`:

| Platform | Install guide |
|---|---|
| Linux amd64 and arm64 (glibc 2.17 or later) | [Linux](packaging/linux/INSTALL.md) |
| macOS arm64 (Apple silicon), not notarized yet | [macOS](packaging/macos/INSTALL.md) |
| Windows x64, build from source (no prebuilt binaries yet) | [Windows](packaging/windows/INSTALL.md) |

## Documentation

| Read | For |
|---|---|
| [virca.ai/docs](https://virca.ai/docs/) | The canonical installation, operations, and ActionBook reference |
| [Documentation index](docs/README.md) | Every topic and its canonical page |
| [Overview](docs/overview.md) | What VIRCA is, the problem, and its principles |
| [Concepts](docs/concepts.md) | The vocabulary used in this repository |
| [Security model](docs/security-model.md) | Trust boundaries, what is protected, and what is not guaranteed |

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

## Contributing and security

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before you open an issue or a pull request.
- Report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) describes.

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
