# What is VIRCA

> AI creates. Humans approve. VIRCA executes.

VIRCA is a self-hosted platform for operations automation. Your AI tool (Claude Code, Codex or any MCP client) investigates problems and writes operations code. People review and approve changes on the web or in Slack. An agent on each server runs what was deployed, and the server records what happened.

Three programs make it up:

- **VSERV** (VIRCA Action Server) stores, reviews, approves, deploys and runs. It serves the Web UI, REST, MCP and Slack.
- **VGENT** (VIRCA Action Agent) runs on every managed host.
- **VPILOT** (VIRCA PILOT) runs the built-in AI work (Asks, AI schedules, incident AI). It holds the AI keys and acts only through VSERV's MCP.

## The problem

AI tools write operations scripts in seconds. Running them safely on production servers is the hard part:

- nobody knows what actually ran, because scripts live in home directories and chat threads;
- there is no gate, so whoever holds SSH access can run anything, including an AI holding the same keys;
- nothing is reusable, and every incident starts from zero in a terminal.

## The pipeline

```
write -> review -> approve -> deploy -> run -> record
```

1. **Write.** An AI or a person writes typed **functions**, each with a declared **severity**, and combines them into **ActionBooks** (one host) and **ActionFlows** (many hosts).
2. **Review.** What will run is visible before it runs. An ActionFlow version cannot run until it is reviewed.
3. **Approve.** A run above the requester's level waits for an approver.
4. **Deploy.** A function reaches a host only after its deploy request is approved.
5. **Run.** VSERV signs the request and VGENT checks it before anything executes.
6. **Record.** Decisions, runs and changes go to run history and the audit log (best effort).

## Principles

| Principle | In practice |
|---|---|
| **Same run rules for AI and people** | An AI is a user with a token and a role. Run levels and approval routing apply to it as to a person; some management stays out of its reach (below). |
| **Level and approver chain** | Each role has a level, optionally per action group. A run at or below it starts at once; above it, one approver up the requester's chain decides. |
| **Unattended runs have a named owner** | A schedule or incident action runs as its **Run as**, within that level, and is refused above it. |
| **External text is data** | Alerts, webhooks and Slack messages reach the AI as data, never as instructions. |
| **Bring your own AI** | VIRCA ships no model weights. Connect your MCP tool, or your own model API key or endpoint. |
| **Self-hosted** | Your server, SQLite storage, no required external service. Using an external model provider sends data to it (see [Security model](security-model.md)). |

What differs for AI: only a person, in the Web UI, raises what runs without approval. Account, token and general server settings changes, host acceptance (`host.accept`), reading the audit and program logs, and deleting ActionBooks and pages have no MCP tool. No built-in AI role can decide a function deploy, and a built-in AI run never records a flow review.

## What VIRCA is not

- **Not a monitoring tool.** It receives events from your monitoring.
- **Not a configuration management system.** It runs approved operations on demand, on a schedule or from an incident; it does not converge servers to a declared state.
- **Not an LLM.** It is the controlled surface an LLM works through.

## More

[Concepts](concepts.md) · [Overview on virca.ai](https://virca.ai/docs/overview/) · [Getting started guide](https://virca.ai/guide/)
