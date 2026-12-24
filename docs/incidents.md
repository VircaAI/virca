# Events and incidents

VIRCA does not monitor anything. Your monitoring tools send it **events**, and VIRCA decides what to do with them: tell people, run a reviewed workflow, or start an AI investigation.

```
Event ──adapter──▶ Alert ──group──▶ Incident ──incident rules──▶ Action
raw input           normalized        window × group key         flow, AI agent, notify, record

                 anything people should know ──▶ Notification
```

| Term | Meaning |
|---|---|
| **Event** | the raw body a monitoring tool sent |
| **Alert** | an event normalized by an adapter; one event may hold several alerts |
| **Incident** | the alerts that arrived with the same group key in one time window |
| **Action** | what an incident rule does: notify, run an ActionFlow, start an AI agent, record |
| **Notification** | what VIRCA sends out to people |

## Principles

- **Events are data, not instructions.** An alert that says "restart the server" is text to analyze. Event tokens cannot reach the Ask (request) path.
- **Open until closed.** An incident is a window of alerts; its actions run once when it is created, and their results are recorded and notified. An incident that opened stays `open` until it is closed (`resolved`), see [Closing an incident](#closing-an-incident).
- **Grouping is an algorithm, actions are rules.** Grouping is deterministic and tuned by settings. What to do is written by people (often proposed by an AI) as rules.
- **Fast intake, batched processing.** A webhook stores the event and returns `202` at once. The incident processor handles the queue every tick (default one minute).
- **Storm-proof.** Incidents use their own database file, a bounded queue and per-source rate limits, so an alert storm cannot slow approvals, runs or the Web UI.
- **AI follows the same rules.** Actions started by an incident still go through function severity and the approval line.

## Event sources

Create a source in **Settings → Webhook - Event**: a name, an adapter and a channel (webhook today). VIRCA shows a URL and an event token once:

```
POST /api/hook/event/<source>
Authorization: Bearer <event token>
```

A source can also have an HMAC secret. For tools that cannot sign (WhaTap), put the bearer token in a custom header.

## Adapters

An adapter is a **mapping file**, not code. Every adapter turns a body into the common alert form:

| Field | Meaning |
|---|---|
| `name` | alert name, e.g. `HostDiskFull` |
| `status` | `firing` or `resolved`; a `resolved` alert closes what it resolves (it opens no incident) |
| `severity` | VIRCA's five levels |
| `host` | host name; matched to a VIRCA host when possible, adding its group |
| `service`, `group` | the sender's service and grouping, if any |
| `labels` | key-values for rules and grouping |
| `summary`, `description` | human text, given to the AI as data only |
| `fingerprint` | key for merging duplicates within a window |

```yaml
name: whatap
fields:
  name:        {first: [title, metricName]}
  status:      {path: status, map: {on: firing, off: resolved}, default: firing}
  severity:    {path: level, map: {Critical: critical, Warning: warning, Info: minor}, default: warning}
  host:        {first: [oname, onode]}
  summary:     {path: title}
  description: {path: message}
  starts_ms:   {path: time, time: auto}
fingerprint: [pcode, oid, metricName]
group_by: [group, host]
```

Built-in adapters: **WhaTap**, **Prometheus Alertmanager** (splits `alerts[]`), **Grafana** and **generic JSON**. You can copy one, override a few fields per source, and test it against a sample body before saving. An AI can write an adapter for a new product and propose it.

## Grouping

- **Window**: alerts are grouped per window (default 1 minute).
- **Group key**: default `host`; per source, e.g. `[group, host]`. Alerts from different tools with the same key land in the same incident.
- **Duplicates**: alerts with the same fingerprint in a window merge into one line with a count.
- **Threshold**: an incident opens when the top severity is at least `warning` (configurable). Smaller groups are only recorded.
- **Continuation**: the same key in a later window opens a new incident linked to the previous one, in the same Slack thread.

## Incident rules

Rules are YAML, checked top to bottom; the first match wins (`continue: true` keeps checking).

```yaml
- name: disk-full-on-db
  when:
    name: {match: "HostDisk*|DiskUsage*"}
    severity: {at_least: warning}
    labels: {role: db}
    status: firing
  do:
    - notify: {}
    - flow: {name: disk_triage, run_as: ops_ai}

- name: app-errors
  when:
    source: whatap
    severity: {at_least: critical}
    status: firing
  do:
    - notify: {}
    - ai: {guide: "Find why the app fails. Check the process, recent deploys and disk. Restart only if it is down.", run_as: ops_ai}

- name: everything-else
  when: {}
  do:
    - notify: {}
```

| Action | What it does |
|---|---|
| `notify` | sends `incident.opened`; notification rules decide who gets it |
| `flow` | runs a reviewed ActionFlow with the incident as a parameter, as its Run-as token (`run_as`, required) |
| `ai` | starts the AI agent with your guide, as its Run-as token (`run_as`, required) |
| `record` | records only |

- Conditions: source, name pattern, minimum severity, alert count, host, group, service, labels, status, time of day.
- A sender that reports recovery (Alertmanager does by default) sends the alert again as `resolved`. Such alerts do not open incidents or match rules: they close the incident they belong to, and the notification `incident.resolved` tells people it recovered.
- `flow` and `ai` actions act as their Run-as MCP token: that token's role decides what they may do, and its run ceiling (`run_max`), read at run time, caps the ActionBooks and ActionFlows they start. A ceiling above the no-approval level needs one approval, bound to the rule, the flow name or guide, `run_as` and the ceiling: changing them asks again, a raised ceiling fails with `approval_expired` until approved again, a lowered one keeps the approval. These approvals are in the Decisions Inbox (Rule actions) and on the Incident rules page. A flow's start is audited as `mcp:<token> (incident #N, flow)`. The incident processor only processes events; nothing acts as it.
- The same rule and action are not repeated for the same key within a rerun window (default 30 minutes).
- Rules are versioned with history and revert, and you can preview them against the last 7 days of incidents.

![Settings → Incident rules: processor, rules editor, validate and preview](images/incident-rules.png)

## Closing an incident

An incident that opened stays `open` until one of these closes it (`resolved`); who or what closed it is kept with it (`resolved_by`) and in its timeline, and `incident.resolved` is notified:

- **A person** with `incident.resolve` (supervisor, ai-operator, ai-setup and admin roles): Resolve on the incident page, `POST /api/incidents/<id>/resolve` with an optional `note`, or the MCP tool `resolve_incident`. Reopen (`/reopen`, `reopen_incident`) opens it again and notifies `incident.reopened`.
- **A check that found it resolved:** the AI agent finishing with outcome `recovered`, or an ActionFlow started by an incident rule that completes with `resolved: true` in its result (an ActionBook step inside it checked and found the problem gone).
- **The sender:** a `resolved` alert from the same source with the same fingerprint (a webhook, Alertmanager, WhaTap `off`, an AI schedule's `watcher` finding that is gone) marks that alert resolved; when every alert of the incident is resolved, the incident is closed by `source:<name>`. A resolved alert never closes another source's alert.

Closing stops nothing that is running. The same problem firing again after the incident closed opens a new incident, linked to the earlier one within `action.rerun.min`.

## The AI agent

When a rule says `ai`, VIRCA Action Server (VSERV) runs the AI agent. Like an AI schedule, the action names the token it acts as, and that token's role decides what it may do: `run_as` (required: an MCP token, your own or an admin-issued one with `tokens.manage`), for example `ai: {guide: "...", run_as: ops_ai}`; the Incident rules page builds this line. It may start ActionBooks and ActionFlows up to the Run-as role's run ceiling (`run_max`), read at run time. A ceiling above the no-approval level needs a person's approval once (in the Decisions Inbox under Rule actions, and on the Incident rules page; `run.approve` up to that ceiling), bound to the rule, guide, run_as and the ceiling: changing the guide or run_as asks again ("waiting for approval"), the ceiling raised fails with "approval_expired" until approved again, and a lowered ceiling keeps the approval. The run is audited as `mcp:<token> (incident #N, ai agent)`. VSERV hands the run to VPILOT (the AI runner), which uses the model of the `incident_remediate` route (VPILOT console → AI settings) and acts through VSERV's MCP with a token for this incident; without a running VPILOT the action fails with "ai unavailable". If that route has no usable AI profile, the action fails at once with "ai not configured" on the incident timeline and as an `incident.handled` warning; if an admin turned AI off (VPILOT console → AI settings), it fails the same way with "ai disabled":

1. `get_incident`: alerts (as data), matched hosts, the rule's guide, and previous incidents with the same key and how they ended.
2. Investigation with approved tools: `inspect_host`, deployed functions, and existing ActionBooks or ActionFlows. The agent has the Run-as token's tools under the same rules as people, and starts ActionBooks and ActionFlows only up to that role's run ceiling.
3. `note_incident` for progress (posted to the thread), then `complete_incident` with a summary, the actions taken, an outcome (`recovered`, `unchanged`, `unknown`) and recommendations.

Incidents with the same group key continue the same conversation for `action.ai.session.hours` (24 hours), kept by VPILOT, so the agent remembers what it found last time. The agent acts as its Run-as token only while the action runs; it fails after `action.ai.timeout` (default 15 minutes). The daily AI budget and the per-run turn, token and cost limits of VPILOT console → AI settings apply.

## The Incidents page

A read-only view to follow what happened: the timeline (alerts, rule match, actions, AI notes, outcome), linked runs and the incident chain. Results reach people through notifications.

![Incident detail: alerts as data, runs and timeline](images/incident-detail.png)
