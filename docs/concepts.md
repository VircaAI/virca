# Concepts

The vocabulary used in this repository. The full documentation is at [virca.ai/docs/concepts](https://virca.ai/docs/concepts/), and the language reference at [virca.ai/docs/actionbook](https://virca.ai/docs/actionbook/).

## Components

| Name | Binary | Runs on | Role |
|---|---|---|---|
| **VIRCA Action Server** (VSERV) | `vserv` | one server or VM | Stores functions and books; handles review, approval, deploy and runs; serves the Web UI, REST, MCP and Slack |
| **VIRCA Action Agent** (VGENT) | `vgent` | every managed host | Receives deployed function files, runs ActionBooks, inspects the host read-only, reports results |
| **VIRCA PILOT** (VPILOT) | `vpilot` | ships in the vserv package; one or more instances | Holds the AI settings and API keys, runs the built-in AI tasks and acts only through VSERV's MCP with a run token |

Default ports: `7800` (VGENT connections, gRPC), `7801` (Web UI, REST, `/mcp`) and `7802` (VPILOT, loopback).

## Operations code

| Concept | What it is | Runs on |
|---|---|---|
| **Function** | One operation with an input schema, output and severity. A function file is YAML, one per OS (linux, darwin, windows). | VGENT |
| **ActionBook** | A procedure for **one host** that imports functions and adds logic. | VGENT |
| **ActionFlow** | A procedure across **many hosts** that starts ActionBooks in order or in parallel. | VSERV coordinates, each VGENT runs its part |

Every save creates a new version. Deploys and runs name a version, so what was approved is what runs.

## Severity

| Code | Level | Meaning | Example |
|---|---|---|---|
| 0 | `normal` | Read-only, no side effects | status, lists |
| 1 | `minor` | Small, easy to undo | clear a cache, rotate logs |
| 2 | `warning` | May affect the service, recoverable | run a backup, reload config |
| 3 | `major` | May stop the service or touch data | kill a query, restart |
| 4 | `critical` | Hard to undo | restore, delete, format |

A book or flow takes the highest severity of the functions it uses.

## Action Group

A set of hosts that share an OS and a purpose, such as `prod-order-mysql-linux`. A host belongs to at most one group. Functions are deployed per group, and a run can target the whole group or part of it. Groups and hosts carry free-form tags (`env=prod`, `team=order`); a group's tags apply to all its hosts, and a host can add its own.

## Approvals

- **Level.** Each role has one level, with optional levels per action group. A run at or below the requester's level for the target hosts' groups (the strictest one) starts at once. A viewer cannot request runs.
- **Built-in levels.** `operator`, `ai-operator` and `ai-setup`: `minor`. `supervisor` and `ai-supervisor`: `major`. `admin`: `critical`. A role's level can differ per group.
- **Approver chain.** Each user and token has at most one **upper approver**. A request goes to the first one up the chain who may approve runs and whose level covers it, else to the default approvers. When none of the default approvers covers the severity, it goes to the active admins. One decision ends it. A delegate can stand in for an approver.
- **Self-decision.** Deciding your own request needs `self.decide` and is recorded as such. Among built-in roles only `admin` holds it.
- **Run as.** Schedules and incident `flow` or `ai` actions are not approved. They run in the name of their **Run as**, within its level, and are refused above it. An AI agent acting for someone (an Ask, an AI schedule, the incident agent) never decides: it gets no approval, flow review or deploy decision tools and no setup tools, whatever its role, so prefer a Run as whose role only runs.

Details: [Approvals and permissions](https://virca.ai/docs/approvals/).

## Users, roles and tokens

- **Users** sign in to the Web UI. **MCP tokens** are AI users. Both get **roles**, and roles hold permissions from a closed catalog.
- Built-in roles: `viewer`, `operator`, `ai-operator`, `supervisor`, `ai-supervisor`, `ai-setup`, `admin`.
- `ai-setup` sets up everything with an admin, directly and never beyond its own permissions and level: hosts, groups, people, roles, tokens, approvers, settings, notifications, AI, automation, event sources and incident rules. It decides and deletes nothing; a role that decides or a level above its own goes as a proposal an admin confirms. Secret values and first passwords are entered by a person on the web.
- `ai-supervisor` is for the AI approver. It holds `view`, `run.execute`, `flow.review` and `run.approve` up to `major`. As the AI approver it decides run approvals routed to it, never its own. It records a flow review only when a person drives the token from an external MCP client. It holds no permission to decide function deploys.

## Requests in, results out

| Concept | What it is |
|---|---|
| **Ask** | A request from a person or system, from the Web UI, Slack `/virca ask` or a webhook, handled with the requester's own permissions |
| **Event, Alert, Incident** | Monitoring sends events; an adapter turns them into alerts; the first matching grouping rule puts alerts with the same values into one incident, named after the rule. Each webhook source (one token per tool) has grouping rules of its own, tried before the shared rules; VIRCA's built-in sources use the shared rules. A source in incidents mode (a tool that sends incidents with state changes) skips the grouping rules: each of its own incidents is one VIRCA incident |
| **Response rule** | What to do with an incident: run an ActionBook or ActionFlow, start an AI agent, ask a person, notify, record or close it |
| **Schedule** | Runs a book, flow or AI Ask on a cron expression, as its Run as |
| **Notification** | What VIRCA sends to people, routed by rules to Slack, email, webhooks or an MCP feed |
| **Library** | Ready-made function files and ActionBooks under [`library/`](../library/README.md), Apache-2.0 |
| **Audit log** | Reviews, approvals, deploys, runs, token and settings changes, and AI calls; written best effort |
