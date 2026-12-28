# How it works

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    AI["AI tool<br/>(Claude Code, Codex…)"]
    WEB["Web UI"]
    SLACK["Slack"]
    MON["Monitoring<br/>(WhaTap, Alertmanager, Grafana)"]
  end
  subgraph VSERV["VSERV (one server)"]
    API["REST · /mcp · Slack endpoints"]
    CORE["Review · Approval · Deploy · Runs<br/>Schedules · Flows · Incidents · Notifications"]
    POOL["VPILOT pool<br/>round-robin · sticky conversations<br/>AI on/off switch"]
    DB[("SQLite (main, incidents, runlog)<br/>+ Parquet run logs")]
  end
  subgraph PILOT["VPILOT instances (same package, one or more)"]
    RUN["Asks · AI schedules · incident AI<br/>Web AI chat · ai_ask"]
    PDB[("pilot.db per instance: AI settings, keys,<br/>usage, traces, conversations, audit")]
  end
  LLM["Model provider"]
  subgraph Hosts
    G1["VGENT<br/>host A"]
    G2["VGENT<br/>host B"]
  end
  AI -- "MCP (token)" --> API
  WEB --> API
  SLACK --> API
  MON -- "webhook (event token)" --> API
  API --> CORE --> DB
  CORE -- "gRPC :7800 (TLS, signed)" --> G1
  CORE -- "gRPC :7800" --> G2
  CORE --> POOL
  POOL -- "pilot API :7802 (TLS, secret)" --> RUN
  RUN -- "MCP (run token)" --> API
  RUN --> PDB
  RUN --> LLM
```

VIRCA Action Agent (VGENT) connects out to VIRCA Action Server (VSERV). Hosts need no inbound port.

VPILOT runs every AI task and holds the model settings and API keys; VSERV holds none. VSERV starts each AI run over the pilot API with a run token it issued for that run, and VPILOT acts only through VSERV's MCP endpoint with that token, the same tools, permissions, approvals and audit as any MCP client. It ships in the vserv package (`bin/vpilot`) and `bin/virca.sh` starts it with vserv.

VSERV can use more than one VPILOT. Admins register them in Settings → VPILOT instances (address, pinned certificate, secret, on/off). A new conversation goes to the next enabled VPILOT in turn, skipping one that is down or busy. After that the conversation stays on its VPILOT (an Ask until a week after it closes, a Web chat thread or run for 30 days, an incident group for `action.ai.session.hours`); when that VPILOT is turned off, removed or unreachable, the next message moves it to another one with its context handed over, audited as `vpilot.affinity.moved`. Turning a VPILOT off has the same effect as removing it, but keeps its settings. The AI on/off switch is VSERV's (`ai.enabled`): off refuses every LLM call VIRCA makes without contacting a VPILOT; MCP clients with a token are not affected. Each VPILOT has its own console at `/pilot/<n>/`, with a picker to switch between them.

![Hosts page: three hosts, their groups and library sync state](images/hosts.png)

## 1. Writing a function (design time)

```mermaid
sequenceDiagram
  participant AI as AI tool
  participant S as VSERV
  participant P as Approver
  participant G as VGENT (group hosts)
  AI->>S: list_hosts / inspect_host / list_functions
  AI->>S: validate_function → create_function (new draft version)
  AI->>S: request_deploy (group, base version)
  S->>P: approval request (Web / Slack)
  P->>S: Deploy
  S->>G: signed manifest
  G->>S: fetch files, verify hashes
```

- Each edit creates a new version. The running version stays until a new one is deployed.
- Deploys are per (Action Group, function file). The host keeps exactly the files in the manifest and removes the rest, so undeploying is the same sync.

## 2. Running an ActionBook (run time)

```mermaid
sequenceDiagram
  participant R as Requester (person or AI)
  participant S as VSERV
  participant P as Approver (chain)
  participant G as VGENT
  R->>S: execute(book, host, purpose)
  alt severity ≤ requester's level for the host's group
    S->>G: exec.start (signed)
  else above the level
    S-->>R: pending_approval + who decides
    S->>P: first approver up the chain whose level covers it
    P->>S: approve
    S->>G: exec.start (signed)
  end
  G->>G: verify signature and library hash
  G-->>S: stream events, log, result
  R->>S: get_execution_result / report
```

**What ran.** A book or flow run records the exact version (and its sha256; a flow run also the book versions it pinned). The run page links "name vN" to that version on the book or flow screen (`#books/<name>/<N>`, `#flows/<name>/<N>`) and shows a collapsible read-only "Source (vN · sha256:…)" with the content that ran, a "newer version exists (vM)" note with the changes, or a notice when that version was deleted. A flow run lists the books it ran with their pinned or run versions, each linking to its source and book runs. Action Logs show "name vN" for each line with a small "source" link to that version.

The host refuses a run if the signature is wrong or its library does not match what the server expects (`lib_mismatch`). Results, logs and reports are stored on VSERV and searchable from the Web UI and MCP.

### Long runs, dropped connections and restarts

A book run lives on its host, not on the connection. It can run for days or weeks:

- **Connection drops.** VGENT keeps running the book and queues its events in memory (per run: at most 10,000 `log` lines / 8 MB, oldest log lines dropped first with one note counting them; steps, reports, incident events and the final outcome are never dropped). VSERV keeps the run open and shows "host offline since …" on the run page.
- **Reconnect.** VGENT first sends the runs it still has (`exec.list`). VSERV fails open runs of that host that are missing with `host_lost`, keeps the others, and answers where each run resumes (`exec.resume`). VGENT then sends what VSERV missed, then the queued events in order, then the outcome. VSERV drops events it already has (by sequence number), so no line and no incident is stored twice. The outcome (`exec.done`) is sent again on every reconnect until VSERV acknowledges it (`exec.done.ack`).
- **VSERV restart.** Open book runs stay open and wait for their hosts to reconnect (same rules). Workflow (ActionFlow) runs execute inside VSERV, so they end as failed (`server_restart`) unless the flow is durable (below); the book runs they started keep going.
- **Host never comes back.** A sweep fails the run with `host_offline` once its host has been offline longer than `run.host.offline.grace.hours` (vserv.conf, default 24), or with `timeout` once it is past the book's `@timeout` plus 10 minutes without an outcome.
- **VGENT restart or upgrade** cancels its runs; VSERV marks them `host_lost` when VGENT reconnects.
- **Log caps are per hour** (Settings → Action log limits): a busy hour drops extra lines with one note, the next hour logs again.
- A workflow run may last up to 30 days (`@timeout`, default 1 hour); `book_wait` / `book_run` accept waits up to the same bound.

### Durable flows

A flow with `@durable = true` in its header continues after a VSERV restart from where it stopped, without starting any book twice and without asking the AI again. Flows without it behave as above.

**Files.** Besides its run log (in `runlog.db`, see [Storage](#storage)), a durable run writes two files in `data/actions/flow/`:

- `<fw_exid>.journal.jsonl`: every host call in order, appended (and fsync'd) before its result is used: call index, function name, a sha256 of the arguments, and the result (or error). The first line names the flow content (sha256). Journaled calls: `book_start`, `book_run`, `book_wait`, `book_status`, `book_cancel`, `ai_ask`, `ai_struct`, `now`, `now_sec`, `sleep` and `elapsed` (which reads `now`). `book_start` is written in two phases (intent, then the `br_exid`), and the book run row remembers the call index, so a crash between the two adopts the run instead of starting another. Waits (`sleep`, `book_wait`, `book_run`) record their deadline, so a resumed wait only waits what is left.
- `<fw_exid>.vars.jsonl`: snapshots of the flow's variables (globals and the current scope) at the end of each STEP and right before each `book_wait` / `book_run`, as `{time_ms, step, call_index, vars}`. The flow run page shows them under **Variables**.

**Replay.** On boot VSERV runs each open durable flow again from the start with the same flow version, params and approved book versions. A call found in the journal returns its recorded result without running; when the journal ends the run goes on live and keeps journaling. A `book_wait` on a book that is still running simply waits (book runs survive restarts). Replayed parts are not logged again; the log gets one line `resumed after vserv restart at call N`, and the run page shows "resumed after restart". The run keeps its original `@timeout` deadline.

**Mismatch.** If a replayed call has another name or other arguments than the journal, the flow content changed (sha256), the journal cannot be read, or a rebuilt variable snapshot differs from the stored one, the run ends failed with `replay_mismatch: …` naming the call and what differed. It does not continue live.

**Limits.**

- The flow must be deterministic apart from these host calls: it may decide only from params and call results. All non-deterministic built-ins available to flows go through the journal.
- A crash during an `ai_*` call asks the AI again (the answer was never recorded); a crash during `book_cancel` sends the cancel again.
- Book runs still fail if their VGENT dies or is restarted (`host_lost`); the flow sees that as a failed book result.
- Right after a restart, a live `book_start` may be refused with `host_offline` until the host's VGENT has reconnected.
- Snapshots mask values whose name contains `password`, `passwd`, `secret`, `token`, `key` or `credential` (any depth) as `***`; masked values are not compared on replay. One snapshot is capped at 256 KB: the largest variables are replaced with `{"omitted_bytes": N}`. Journal results are not masked, so treat the journal like the run's data.

## 3. From alert to analysis

```mermaid
flowchart LR
  E["Event<br/>(webhook)"] --> A["Adapter<br/>→ Alerts"] --> I["Incident<br/>(window × group key)"] --> R{"Incident rules"}
  R --> N["notify"]
  R --> F["ActionFlow"]
  R --> AG["AI agent"]
  R --> REC["record"]
  AG --> C["complete_incident<br/>summary · actions · outcome"]
  C --> N2["Notification<br/>(Slack thread, mail, MCP feed)"]
```

- Intake is fast: the webhook stores the event and returns `202`. An incident processor batches events every tick.
- Incidents live in a separate database file so an alert storm cannot slow approvals or runs.
- Flow and AI actions work as their own Run-as token, with that token's role and its level.

![An incident from a monitoring tool: its alert, runs and timeline](images/incident-detail.png)

## 4. Requests from outside (Ask)

```
Slack /virca ask ─┐
Webhook POST ─────┼─▶ VSERV stores the Ask, replies "received"
Web UI Ask ───────┘           │
                              ▼
            runner (`builtin` API loop or an external runner) runs with the requester's permissions
                              ▼
            get_ask → investigate / build / request approval / run → complete_ask
                              ▼
            reply to the source (Slack thread, callback URL)
```

The requester's own permissions, level and approver chain apply. When the AI must wait for a decision, the Ask shows who decides and why.

## Storage

| Path under the VSERV home | Contents |
|---|---|
| `conf/vserv.conf` | settings (properties format) |
| `keys/` | signing key, password pepper, data key, gRPC certificate (created on first run) |
| `data/main.db` | users, roles, functions, books, approvals, runs, audit, AI profiles, budgets, threads, checkpoints |
| `data/incidents.db` | events, alerts, incidents |
| `data/ai/traces/` | redacted per-run AI JSONL traces (`<run_id>.jsonl`, 14-day retention) |
| `data/main.db` → `vpilot_node` | The VPILOTs VSERV sends AI work to (Settings → VPILOT instances), with sealed shared secrets; seeded once with this home's VPILOT. |
| `pilot-data/pilot.db` | VPILOT's own database (AI settings and encrypted API keys, usage, traces, conversations), apart from VSERV's `data/`; VPILOT ships in the vserv package and runs from the same home |
| `data/runlog.db` | run logs of book, flow and page runs while fresh: one row per line (`action_log_live`), plus the list of Parquet files and which lines of which run each holds |
| `data/actions/archive/YYYY/MM/DD/HH/part-<n>.parquet` | older run log lines, one file per time slice; each run in row groups of up to 2,000 lines |
| `data/actions/flow/` | durable flow journals and variable snapshots (`<id>.journal.jsonl`, `<id>.vars.jsonl`) |
| `data/actions/page/` | ActionPage results (`<id>.md`) |

### Run logs

Every log line of a run (steps, `log()` / `info()` / `warn()` / `fatal()`, reports, the outcome) is a row in `data/runlog.db`, a SQLite file of its own so a busy run never holds the main database's lock.

- **Writing.** Lines are collected and written as one multi-row insert every 2 seconds, 1,000 lines or 1 MB, whichever comes first, and at once for step ends, reports and outcomes. If VSERV stops before a write, nothing is lost for book runs: VGENT resends events from the last line stored. Up to the last 2 seconds of an ActionFlow's own lines can be lost.
- **Parquet.** Every hour, or sooner once the rows pass 128 MB, the lines of finished runs and the lines older than one hour of open runs move into one Parquet file (zstd) under `data/actions/archive/`, and their rows are deleted in the same step. A run is stored in row groups of up to 2,000 lines, so a log page reads only the group or two it needs. Run pages, Action Logs searches and the MCP tools read both the same way. The files can be read with any Parquet tool (DuckDB, pandas) with the columns `run_kind, run_id, line_no, seq, time_ms, kind, level, step, text, data`.
- **DB Explorer.** Admin → DB Explorer lists `runlog` next to `main` and `incidents`: live lines (`action_log_live`), Parquet files (`action_log_file`) and where each run's lines are (`action_log_index`), read-only.
- **Retention.** Deleting a run (Settings › General › Data retention) deletes its rows and its index entries; a Parquet file is removed once no run uses it.
- **Upgrade.** Logs written before this version as `data/actions/{book,flow,page}/<id>.jsonl` are imported once at the first start; the old files are left in place and can be deleted afterwards (VSERV logs how many it imported).
