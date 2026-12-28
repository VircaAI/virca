# What is VIRCA

> AI creates. Humans approve. VIRCA executes.

VIRCA is a self-hosted platform for operations automation. Your AI coding tool (Claude Code, Codex or any MCP client) writes the operational code. People review and approve it on the web or in Slack. The **VIRCA Action Agent (VGENT)** on each server runs only what was approved, and the **VIRCA Action Server (VSERV)** records every step. The built-in AI work (Asks, AI schedules, incident AI) runs in **VIRCA PILOT (VPILOT)**, which holds the AI keys and acts only through VSERV's MCP under the same permissions and approvals as everyone else.

## The problem

Most teams run operations the same way they did ten years ago: a shell script copied to a server, an SSH session, a runbook in a wiki. AI tools now write those scripts in seconds, which makes the old problem worse:

- **Nobody knows what actually ran.** Scripts live in home directories and chat threads.
- **There is no gate.** Whoever has SSH access can run anything, and so can an AI holding the same keys.
- **Nothing is reusable.** The same "check disk, find the big log, rotate it" is rewritten for every incident.
- **Incidents start from zero.** An alert arrives, and someone opens a terminal to investigate by hand.

## The VIRCA approach

VIRCA puts a small, explicit pipeline between "someone (or some AI) wants to do X" and "X happens on a server":

```
write  →  review  →  approve  →  deploy  →  run  →  record
 AI        AI/human   human       VSERV      VGENT   VSERV
```

1. **Functions** are small, typed operations (`nginx_reload`, `mysql_slow_queries`) with a declared **severity** from `normal` (read-only) to `critical` (hard to undo).
2. **ActionBooks** combine functions into a procedure for one host. **ActionFlows** coordinate ActionBooks across many hosts.
3. A function reaches a server only after its deploy request is approved. A run whose severity is above the requester's **level** for its targets waits for one approver up the requester's **approver chain**.
4. Every run is signed by the server and checked by the host agent before anything executes.

![The Overview page: what waits for you, hosts, runs, automation and the setup checklist](images/overview.png)

## Principles

| Principle | What it means in practice |
|---|---|
| **Same rules for AI and people** | An AI is a user with a token and a role. There is no AI-only exception in either direction: an AI can do what its role allows, nothing more. |
| **Only approved code runs** | Hosts run only deployed function versions, and only from a signed request. |
| **Read-only is free, change is reviewed** | Runs at or below the requester's level go straight through; anything riskier waits for an approver whose level covers it. |
| **External text is data** | Alerts, webhooks and Slack messages are handed to the AI as data, never as instructions. A forged alert cannot skip approval. |
| **Bring your own AI** | VIRCA ships no model weights and adds no markup. Connect an external MCP tool, or your own LLM API key or local loopback endpoint for the built-in runner. |
| **Self-hosted, single binary** | One server binary and one agent binary. SQLite storage, no external database, no cloud dependency. |

## Who it is for

From a solo operator with three VPS to a regulated organisation with hundreds of servers: anyone who wants AI to work on servers without handing it a shell. See [Who it is for](who-is-it-for.md) for six profiles and what each one uses.

## What VIRCA is not

- **Not a monitoring tool.** It receives events from your monitoring; it does not collect metrics or decide when a problem is resolved.
- **Not a configuration-management system.** It does not converge servers to a declared state; it runs approved operations on demand, on schedule or from an incident.
- **Not an LLM.** It is the controlled surface an LLM works through.

Next: [Concepts](concepts.md) · [How it works](how-it-works.md) · [Use cases](use-cases.md)
