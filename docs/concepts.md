# Concepts

## Components

| Name | Binary | Runs on | Role |
|---|---|---|---|
| **VIRCA Action Server** (VSERV) | `vserv` | one server or VM | Stores functions and books, handles review, approval, deploy and runs; serves the Web UI, the MCP endpoint and Slack |
| **VIRCA Action Agent** (VGENT) | `vgent` | every managed host | Receives approved function files, runs ActionBooks, inspects the host read-only, reports results |
| **VIRCA PILOT** (VPILOT) | `vpilot` | next to VSERV (in the vserv package); one or more instances | Holds the AI settings and API keys and runs every built-in AI task (Asks, AI schedules, incident AI, Web AI chat, `ai_ask`); acts only through VSERV's MCP with a run token. VSERV registers the instances (Settings → VPILOT instances) and spreads conversations across them |

VSERV listens on two ports by default: `7800` (gRPC for VGENT, TLS by default) and `7801` (Web UI, REST API, `/mcp`). VPILOT listens on `127.0.0.1:7802` (the pilot API and its console, reached only through VSERV).

## Operations code

| Concept | What it is | Runs on |
|---|---|---|
| **Function** | One operation with an input schema, output and severity. A function file is a YAML file per OS (linux, darwin, windows). | VGENT |
| **ActionBook** | A procedure for **one host** that imports functions and adds logic. | VGENT |
| **ActionFlow** (Workflow) | A procedure across **many hosts**: starts ActionBooks in order or in parallel and waits for them. | VSERV coordinates, each VGENT runs its part |

The language itself is described in [ActionBook](actionbook.md). Every save creates a new version. Deploys and runs always name a version, so what was approved is what runs.

```yaml
nginx_reload:
  description: "Reload nginx config"
  type: shell
  severity: warning
  command: |
    systemctl reload nginx
```

## Severity

Five levels, shared with monitoring event severities:

| Code | Level | Meaning | Example |
|---|---|---|---|
| 0 | `normal` | Read-only, no side effects | status, lists |
| 1 | `minor` | Small, easy to undo | clear a cache, rotate logs |
| 2 | `warning` | May affect the service, recoverable | run a backup, reload config |
| 3 | `major` | May stop the service or touch data | kill a query, restart |
| 4 | `critical` | Hard to undo | restore, delete, format |

A book or flow takes the highest severity of the functions it uses.

## Action Group

A set of hosts that share an OS and a purpose, such as `prod-order-mysql-linux`. A host belongs to exactly one group. Functions are deployed **per group**, and a run can target the whole group or part of it with one approval. Groups and hosts carry free-form **tags** (`env=prod, team=order`) instead of fixed fields: a group's tags apply to all its hosts, and a host can add its own (the `tag=` line of `vgent.conf`, or the Hosts page). Role levels per group, host filters and notifications use the groups and tags.

![Library → Action Groups with tags, hosts and deployed function files](images/action-groups.png)

## Approval

- **Level**: each role has one level, with optional levels per action group. A holder's own run at or below it (for the target hosts' groups, the strictest one) goes straight through; above it, it waits for approval. As an approver, a holder decides requests at or below it.
- **Approver chain**: each user's and token's **upper approver**, followed upward. A request goes to the first one whose level covers it (or their delegate); one decision ends it. When the chain runs out, the default approvers decide.
- **Self-decision**: deciding your own request needs the `self.decide` permission and is recorded as such.
- Run approvals are bound to the content hash: what was approved is what runs. Schedules and incident actions are not approved at all; they run in their **Run as**'s name, within its level, and are refused above it.

## Users, roles and tokens

- **Users** sign in to the Web UI. **MCP tokens** are AI users. Both get **roles**, and roles hold permissions from a closed catalog.
- Built-in roles include `admin`, `supervisor`, `operator`, `viewer`, and AI-oriented ones such as `ai-setup`, `ai-operator` and `ai-supervisor`. They are ordinary roles; the names only describe the usual holder. `ai-supervisor` is for the AI approver: `view`, `flow.review` and `run.approve` up to `major`, so as the AI approver it decides run approvals and it reviews flows only when a person uses the token over MCP; function deploys and function requests stay with people.
- Each AI window or bot gets its own token so its actions are attributable.

## Requests in, results out

| Concept | What it is |
|---|---|
| **Ask** | A request from a person or system ("check why disk is full on web-03") arriving from the Web UI, Slack `/virca ask` or a webhook. A VPILOT handles it with the requester's own permissions, through VSERV's MCP with a run token that VSERV issues for that Ask (or an external agent claims it over the API with a temporary token owned by the requester). |
| **Event → Alert → Incident** | Monitoring sends **events**; an **adapter** turns them into **alerts**; alerts with the same group key inside a time window form an **incident**. |
| **Incident rule** | Says what to do with an incident: notify, run an ActionFlow, start an AI agent, or just record it. |
| **Schedule** | Runs a book, flow, or AI Ask (as an MCP token, within its role's level) on a cron expression. |
| **What an AI run may do** | Its acting principal's role (requester, Run-as MCP token, or person), under the same rules as people, including the role's level on the ActionBooks and ActionFlows it may start. No other tool filter. |
| **Notification** | Everything VIRCA sends to people: failed runs, approval requests, incident results. Routed by rules to Slack, email, webhooks or an MCP feed. |
| **Library** | Base for every group, add-ons for software (nginx, MySQL, PostgreSQL, Redis, Kafka, Docker, security scans and more), function files and ActionBooks under `library/`, Apache-2.0. |
| **Audit log** | Every review, approval, deploy, run, token change and settings change; every AI tool call that changes something or inspects a host; every model API call. |
