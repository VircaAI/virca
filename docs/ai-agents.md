# Working with AI agents

VIRCA is built to be operated *through* AI tools. It ships no model weights; you connect external MCP-capable tools, or your own LLM API provider inside VIRCA Action Server (VSERV).

## Connecting an AI tool

VIRCA Action Server (VSERV) serves MCP (Streamable HTTP) at `http://<vserv>:7801/mcp`. Each AI window or bot gets its own **MCP token** with a role:

```sh
claude mcp add --transport http virca http://127.0.0.1:7801/mcp \
  --header "Authorization: Bearer <token>"
```

The token page fills in this command for you. The token is shown once and stored only as a hash.

- **One token per agent.** Actions are attributed to the token (`mcp:<name>`), so you always know which window did what.
- **Tokens are users.** They have a role, an upper approver and an expiry, and can be assigned as approvers like anyone else.
- **Personal tokens.** Each person can create their own operator token under Account → My AI tokens; they become its upper approver. The token is theirs: it stops working while they are disabled or after their end date, and it ends no later than they do.
- Keep high-privilege tokens on a different OS user or machine: processes of the same OS user can read each other's config files.

## What an AI can do

The same things a person can do with the same role, through dozens of MCP tools:

| Area | Examples |
|---|---|
| Hosts and groups | `list_hosts`, `inspect_host` (read-only usage, processes, filesystems), `create_action_group` |
| Library | `match_library`, `install_library` |
| Functions | `validate_function`, `create_function`, `request_deploy`, `request_function` |
| Books and flows | `validate_actionbook`, `create_actionbook`, `create_actionflow`, `review_actionflow` |
| Runs | `execute`, `get_execution_result`, `get_execution_report`, `search_action_logs` |
| Schedules | `preview_schedule`, `create_schedule` |
| Approvals | `list_approvals`, `approve_run`, `reject_run` (if the role allows) |
| Notifications | `put_notify_rule`, `silence`, `list_notification_feed` |
| Setup | `get_setup_status`, `get_reference`, `propose_change` |

What an AI cannot do through MCP, by design:

- **Manage users, tokens and settings directly.** It proposes; an admin applies.
- **Receive secrets** (Slack tokens, API keys, mail passwords). Anything sent through MCP ends up in conversation logs, so secrets are typed only into the Web UI. This applies to people using MCP too.

VSERV also serves its own **authoring reference** (`get_reference`), so the AI writes function files and ActionBooks in the right format instead of guessing.

## Guided setup

After installation, the admin creates an **ai-setup** token from Help → Getting started and types `/mcp__virca__setup` in their AI tool. The AI reads the setup checklist, which VSERV computes from the current state, and walks through it:

| Step | Done when |
|---|---|
| hosts | hosts are accepted and none are waiting |
| groups | groups have descriptions and tags, and every host is in one |
| deciders | at least one human supervisor exists |
| functions | functions are deployed (library first) |
| books | an ActionBook exists and has run |
| lines | the approval lines were reviewed and saved |
| notify | at least one notification rule exists |
| daily | an operator token exists and every token has an upper approver |

Optional steps cover automation (flows and schedules), adding hosts, people, incidents, security checks (vulnerability scans with the security add-on), Slack and AI settings (`Settings → AI`). Each has its own command (`/mcp__virca__setup_<step>`). Keep using the ai-setup token for later configuration work; daily operations use operator tokens.

## Runners: VIRCA starts the AI

Asks, incidents and AI schedules always run on the built-in runner against the AI API configured in Settings → AI. With no usable profile for their route, new Asks are refused, queued Asks fail and incident AI actions fail, each with "ai not configured":

- **Admin switch.** Settings → AI → "Turn AI off" (`ai.enabled`, default on, `settings.manage`, audited as `ai.enabled`) stops every AI entry point at once with "ai disabled: an admin turned AI off in Settings -> AI": Asks (web/webhook 503, Slack reply, queued Asks fail), AI schedules, incident AI actions, AI threads, and `ai_ask`/`ai_struct` in ActionBooks (through VGENT) and ActionFlows. It is checked before profiles and budgets; a model call already running finishes, and no turn or tool call runs after it.

- **Built-in runner: VPILOT.** VPILOT, the AI runner that ships in the vserv package (`bin/vpilot`, started with vserv), runs the agent loop against a configured provider (`anthropic`, `openai`, including keyless loopback endpoints such as Ollama/vLLM, or `gemini`) using `Settings → AI`; it holds the keys, profiles, routes, budgets, conversations and traces in its own database (`pilot-data/pilot.db`). VSERV starts every run over the pilot API with a run token, and VPILOT reaches VSERV only over MCP with that token, exactly like an external MCP client: its system prompt (`prompts/get` full), context card (`get_context_card`) and every tool call go through the MCP handler, with the requester's (or the incident processor's) own permissions, approval lines and audit log. A call refused by the token's policy, or made after the run ended, is audited as `mcp.call … refused`. Asks checkpoint conversation state in SQLite across `wait_ask` approvals and resume automatically.
- **AI schedules are watchers.** The scheduler runs two kinds of job: an ActionBook/ActionFlow job runs in VSERV; a prompt job (`kind = "ask"`) fires in VSERV as one Ask request (`schedule:<name>`) that VPILOT runs. Each run gets the last three observations of its schedule (`previous_observations` in `get_ask` data, untrusted) and reports what it saw once with `report_observation`: a status (`ok`, `notice`, `warning`, `critical`), a summary and findings with stable keys (`kind:target:host`). VSERV compares this with the previous run: new or worse findings send the notification `schedule.observation` "changed", fewer "improved", none left "recovered", and the same keys and severities send nothing. A run that finishes without reporting sends "no_report" once. Warning and critical changes also become alerts of the built-in event source `watcher` (fingerprint `watcher|<schedule>|<key>`, gone findings sent as resolved), so they group into incidents with other alerts of the same host. The schedule page shows the observations. A prompt schedule runs as an MCP token (`run_as = mcp:<token>`) and has an allowed severity (`ai_max_severity`): `none` only inspects; a severity lets the run start existing ActionBooks/ActionFlows up to it without a per-run approval, and refuses anything above it (the run lists those for people).
- **Audit of AI calls.** Every model API call (Ask, AI schedules, interactive AI threads, incident AI, and book/flow `ai_ask`/`ai_struct`) writes one `ai.call` audit entry: the actor is who the call runs for (`kim (ask #12, ai agent)`, `kim (ask #12, external agent)` for tool calls of an external runner, `admin (incident #3, ai agent)`, `system` for books and flows), the target is the run id, and the detail is `consumer=ask provider=anthropic model=… in=… out=… cost=$… ok` or `error=…`. Prompts, answers and keys are never recorded. Calls refused before reaching the provider (AI off, not configured, limits) are not calls and are not audited as `ai.call`.
- Incident agents continue the same conversation for the same group key for `action.ai.session.hours` (24 hours).
- **Run tokens.** Every AI run acts with a short-lived MCP token VSERV issues for that run (`vrun_…`, stored hashed in `run_token`): the built-in runner for an Ask or AI schedule, an incident handling, an interactive AI thread run, and an external runner's claim. The run never chooses who it acts as. Each use re-checks that the run still holds its work and that its principal (requester, incident processor, thread owner) can still act, so a demotion, a disabled account or a canceled run takes effect on the next call. The token carries its run's tool policy (`full`, `read_only` for inspect-only AI schedules, `watch` for AI schedules with an allowed severity, `incident`), and the MCP handler lists and calls tools only within it. A token lives 15 minutes past its last use (an external claim: the claim time) and is deleted when its run ends.
- **External runners** can still claim Asks over the API with a run token owned by the requester (`POST /api/ask/claim`).
- **For runners that drive their own model.** `get_context_card` returns the same bounded context card the built-in runner puts in its first message, built from VSERV's records for the token's own work (ask request, AI schedule, incident, or a general one). `report_ai_call` writes the `ai.call` audit entry for a model call the runner made (provider, model, tokens, cost, error; never prompts or answers); a run token may report only for its own run (`ask_<id>_…`, `sched_<id>_…`, `inc_<id>_…`). `wait_ask` with `validate_only: true` checks the target and answers `{"status": "waiting", "on": …}` without changing the request, for a runner that commits the wait together with its checkpoint. `prompts/get` with the argument `full: "true"` returns a task prompt's whole system prompt (base, task, language rule, admin overlays) with its `prompt_sha256` in `_meta`, the text the built-in runner sends.

### Providers, model profiles, routing and budgets

Configure server-side AI under **Settings → AI**:

- **Shared default provider**: Anthropic, OpenAI-compatible (HTTPS, or HTTP on loopback without an API key), or Gemini. API keys are kept by VPILOT (`pilot-data/pilot.db`), encrypted at rest and never exposed after save. The Web UI still talks only to VSERV, which checks the person's permissions and passes the change to VPILOT; only the "Turn AI off" switch and prompt overlays are kept by VSERV.
- **Named model profiles and task routing**: admins can define named profiles (`fast`, `strong`, or custom names; `default` is reserved for the shared provider) with optional fallback profiles and per-task routes (`ai.route.<task>`) across Ask tickets, interactive threads, incidents, AI schedules and ActionBooks.
- **Budgets and limits**: daily token and USD caps (`llm.daily.*`, including schedule budget share `llm.daily.schedule_share_pct`), per-Ask turn/token/USD limits (`llm.ask.*`), tool output truncation (`llm.max_tool_output_bytes`) and Ask wait timeout (`ask.wait_timeout_hours`).

### AI schedules

Schedules support `kind: "ask"` alongside `book` and `flow` (requires a configured AI profile, minimum 15-minute interval):

- **`run_as`** is an MCP token (`mcp:<name>`; the API takes the name with or without the prefix). The editor may choose their own live token, or an admin-issued one when they hold `tokens.manage`. The Ask is requested by the token and its runner acts with the token's roles (decision permissions removed). A revoked or expired token, or one whose owner can no longer act, skips the fire as `owner_inactive`.
- **`ai_max_severity`** (`none`, `normal` (default), `minor`, `warning`, `major`, `critical`): `none` runs under `TaskToolPolicy::ReadOnlyAsk`; a severity runs under `TaskToolPolicy::Watch` (read-only tools, `execute`/cancel tools and the Ask lifecycle; no authoring, deploy requests, governance or admin tools) and needs a token whose role has `run.execute`. At run time an ActionBook or ActionFlow above the cap is refused (403); at or below it runs without a per-run approval and is audited as `run.no_approval` ("AI schedule <name> approved up to <cap>").
- **Approval**: needed once when the cap is above the approval-free level, bound to the SHA-256 of `(prompt, run_as, ai_max_severity)`; changing any of them or expanding `ai_limits` needs re-approval.

### Operational AI endpoints

VSERV exposes authenticated endpoints for AI administration and runtime inspection:

- `/api/settings/llm`, `/api/settings/llm/test`, `/api/settings/llm/models`
- `/api/ai/prompts`, `/api/ai/profiles`, `/api/ai/routes`
- `/api/ai/threads`, `/api/ai/runs/:id/{stream,cancel,trace,export-eval}`

### Cost and accounts

VIRCA adds no fee for AI. Usage is billed directly by your configured provider (or runs locally on loopback), within the daily budget set in Settings → AI.

## LLM inside ActionBooks

`ai_ask` and `ai_struct` let an ActionBook or ActionFlow ask a model a question, such as "summarize this log". They are optional, go through VSERV to VPILOT using the provider and model profiles configured in **Settings → AI**, and accept `opts.tier` (`"fast"` or `"strong"`) or an admin-defined `opts.profile` while ignoring raw model IDs (`opts.model`).
