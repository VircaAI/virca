# Working with AI agents

VIRCA is built to be operated *through* AI tools. It ships no model weights; you connect external MCP-capable tools, or your own LLM API provider inside VIRCA Action Server (VSERV).

## Connecting an AI tool

VIRCA Action Server (VSERV) serves MCP (Streamable HTTP) at `http://<vserv>:7801/mcp`. Each AI window or bot gets its own **MCP token** with a role. An admin creates one in Admin → MCP → New token (`tokens.manage`): the dialog has no role chosen by default, so pick one or more roles (the line "Selected: …" shows them) before Create is enabled; the API refuses a token with no role. Revoked tokens are hidden behind "Show revoked (N)" and deleted after Settings → General → "Revoked MCP tokens (days)" (empty = the audit log days, 0 = keep); one that nothing refers to any more can be deleted by hand.

```sh
claude mcp add --transport http virca http://127.0.0.1:7801/mcp \
  --header "Authorization: Bearer <token>"
```

The token page fills in this command for you. The token is shown once and stored only as a hash.

- **One token per agent.** Actions are attributed to the token (`mcp:<name>`), so you always know which window did what.
- **Tokens are users.** They have a role, an upper approver and an expiry, and can be assigned as approvers like anyone else.
- **Personal tokens.** Each person can create their own operator token under Account → My AI tokens; they become its upper approver. It ends no later than their end date. A token is its own account: disabling the person who made it does not stop it (the token list shows "created by: inactive" as information), and since they are its upper approver, the person cannot be disabled until the token has another upper approver or is revoked.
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
| limits | role levels per action group were checked (optional) |
| notify | at least one notification rule exists |
| daily | an operator token exists and every token has an upper approver |

Optional steps cover automation (flows and schedules), adding hosts, people, incidents, security checks (vulnerability scans with the security add-on), Slack and AI settings (`VPILOT console → AI settings`). Each has its own command (`/mcp__virca__setup_<step>`). Keep using the ai-setup token for later configuration work; daily operations use operator tokens.

## Runners: VIRCA starts the AI

Asks, incidents and AI schedules always run on the built-in runner against the AI API configured in VPILOT console → AI settings. With no usable profile for their route, new Asks are refused, queued Asks fail and incident AI actions fail, each with "ai not configured":

- **AI switch.** Settings → VPILOT instances → "Turn AI off" (VSERV's setting `ai.enabled`, default on, `vpilot.manage`, with a confirm; audited as `ai.enabled`) turns off the LLM calls VIRCA makes itself through a VPILOT. Off, every such path refuses at once, before contacting any VPILOT, with "ai disabled: AI is turned off in VIRCA (Settings → VPILOT instances)": Asks (web/webhook 503, Slack reply, queued Asks fail), AI schedules (skipped with status `ai_disabled`), incident AI actions, AI chat, `ai_ask`/`ai_struct` in ActionBooks (through VGENT) and ActionFlows, and the editors' Ask AI. A model call already running finishes. MCP stays on: AI clients with an MCP token (for example Claude Desktop) keep working under their token's role; revoke or disable tokens on the MCP page to stop them. The Overview shows a banner while it is off, and the VPILOT console says so read-only (VPILOT has no switch of its own).
- **VPILOT instances.** Settings → VPILOT instances (`vpilot.manage`, admin only) lists where VSERV sends AI work: each VPILOT's name, address (`host:port` or `https://host:port`), TLS trust (a pinned SHA-256 certificate fingerprint, captured on first contact when empty, or a CA file), its shared secret (the runner's `pilot.secret`; sealed with VSERV's key, shown only as set / not set, never returned) and enabled, with its live state (reachable, version, running/max, last error) and a Test button. The enabled runners take turns (round robin; one that is down or busy is skipped), and any change applies at once without a restart. On first start the table gets one runner, `local`, from this home's `conf/vpilot.conf` (its `listen` address and `pilot.secret`); vserv.conf has no `pilot.*` keys. Kept in `main.db` (`vpilot_node`); changes are audited as `vpilot.add` / `vpilot.update` / `vpilot.delete` (names and addresses, never secrets).
  Each VPILOT has an On/Off switch. Turning it off has the same effect as removing it: no new AI work goes to it, and its conversations move to another enabled VPILOT on their next message, with their context handed over. Its address, secret and pinned certificate are kept, so turning it on again needs nothing else. Turning one off asks to confirm (it says how many conversations it holds, and when it is the last enabled one).

- **Built-in runner: VPILOT.** VPILOT, which ships in the vserv package (`bin/vpilot`, started with vserv), runs the agent loop against a configured provider (`anthropic`, `openai`, including keyless loopback endpoints such as Ollama/vLLM, or `gemini`) using `VPILOT console → AI settings`; it holds the keys, profiles, routes, budgets, conversations and traces in its own database (`pilot-data/pilot.db`). VSERV starts every run over the pilot API with a run token, and VPILOT reaches VSERV only over MCP with that token, exactly like an external MCP client: its system prompt (`prompts/get` full), context card (`get_context_card`) and every tool call go through the MCP handler, with the requester's (or the incident processor's) own permissions, approvals and audit log. A call refused by the token's policy, or made after the run ended, is audited as `mcp.call … refused`. Asks checkpoint conversation state in SQLite across `wait_ask` approvals and resume automatically.
- **AI schedules are watchers.** The scheduler runs two kinds of job: an ActionBook/ActionFlow job runs in VSERV; a prompt job (`kind = "ask"`) fires in VSERV as one Ask request (`schedule:<name>`) that VPILOT runs. Each run gets the last three observations of its schedule (`previous_observations` in `get_ask` data, untrusted) and reports what it saw once with `report_observation`: a status (`ok`, `notice`, `warning`, `critical`), a summary and findings with stable keys (`kind:target:host`). VSERV compares this with the previous run: new or worse findings send the notification `schedule.observation` "changed", fewer "improved", none left "recovered", and the same keys and severities send nothing. A run that finishes without reporting sends "no_report" once. Warning and critical changes also become alerts of the built-in event source `watcher` (fingerprint `watcher|<schedule>|<key>`, gone findings sent as resolved), so they group into incidents with other alerts of the same host. The schedule page shows the observations. A prompt schedule runs as an MCP token (`run_as = mcp:<token>`), and that token's role decides what it may do: the run starts existing ActionBooks/ActionFlows up to the role's level without a per-run approval and refuses anything above it (the run lists those for people). To have it only look, choose a Run-as token whose role has no `run.execute`.
- **Audit of AI calls.** Every model API call (Ask, AI schedules, interactive AI threads, incident AI, and book/flow `ai_ask`/`ai_struct`) writes one `ai.call` audit entry: the actor is who the call runs for (`kim (ask #12, ai agent)`, `kim (ask #12, external agent)` for tool calls of an external runner, `admin (incident #3, ai agent)`, `system` for books and flows), the target is the run id, and the detail is `consumer=ask provider=anthropic model=… in=… out=… cost=$… ok` or `error=…`. Prompts, answers and keys are never recorded. Calls refused before reaching the provider (AI off, not configured, limits) are not calls and are not audited as `ai.call`.
- Incident agents continue the same conversation for the same group key for `action.ai.session.hours` (24 hours).
- **Run tokens.** Every AI run acts with a short-lived MCP token VSERV issues for that run (`vrun_…`, stored hashed in `run_token`): the built-in runner for an Ask or AI schedule, an incident handling, an interactive AI thread run, and an external runner's claim. The run never chooses who it acts as. Each use re-checks that the run still holds its work and that its principal (requester, Run-as token, thread owner) can still act, so a demotion, a disabled account or a canceled run takes effect on the next call. What the run may do is its principal's role and nothing else filters the tools: the MCP handler lists and calls tools by that role's permissions, as for any MCP client. AI follows the same rules as people: its role's permissions decide, approvals included (up to the role's ceiling, never its own request without `self.decide`). To keep an AI from approving, give its token a role without approval permissions. Every run may start ActionBooks and ActionFlows only up to its role's level. A token lives 15 minutes past its last use (an external claim: the claim time) and is deleted when its run ends.
- **External runners** can still claim Asks over the API with a run token owned by the requester (`POST /api/ask/claim`).
- **For runners that drive their own model.** `get_context_card` returns the same bounded context card the built-in runner puts in its first message, built from VSERV's records for the token's own work (ask request, AI schedule, incident, or a general one). `report_ai_call` writes the `ai.call` audit entry for a model call the runner made (provider, model, tokens, cost, error; never prompts or answers); a run token may report only for its own run (`ask_<id>_…`, `sched_<id>_…`, `inc_<id>_…`). `wait_ask` with `validate_only: true` checks the target and answers `{"status": "waiting", "on": …}` without changing the request, for a runner that commits the wait together with its checkpoint. `prompts/get` with the argument `full: "true"` returns a task prompt's whole system prompt (base, task, language rule, admin overlays) with its `prompt_sha256` in `_meta`, the text the built-in runner sends.

### Built-in AI roles

Unattended AI gets least privilege: state changes that no level and no approval holds back (silences, notification rules and connections, event sources and adapters, role levels, host configuration, undeploying or deleting functions, incident rules and approvals) are not in the AI roles. Before and after:

| Role | Before | After |
|---|---|---|
| `ai-operator` | operator permissions (`host.tags`, `function.write`, `book.write`, `page.write`, `deploy.request`, `schedule.manage`, `notify.self`) plus `incident.view`, `incident.resolve` | `view`, `host.inspect`, `run.execute`, `flow.review`, `incident.view`, `incident.resolve`: look, inspect, run existing ActionBooks/ActionFlows (above its level, a run waits for an approver), close incidents. Ask tools come with an Ask run. |
| `ai-setup` | the above plus `host.accept`, `host.move`, `group.manage`, `audit.read`, `settings.propose`, `notify.*`, `event.manage`, `incident.rules` | `ai-operator` plus `function.write`, `book.write`, `page.write`, `deploy.request`, `schedule.manage` (a new schedule above its level needs approval), `group.manage` (setup creates action groups before adding library files; a new group's deploys still need approval), `settings.propose`, `audit.read`, `ai.harness.view`, `pilot.view`. Everything else it proposes for a person to confirm. |
| `ai-supervisor` | supervisor's decisions plus `host.tags`, `host.move`, `group.manage`, `function.undeploy`, `function.delete`, `notify.*` | `view`, `run.execute`, `flow.review`, `run.approve` with level `major`: as the AI approver it decides run approvals routed to it (people decide schedule approvals on the Schedules screen); function deploys and function requests stay with people. |

`admin` is unchanged.

**Who records reviews and decisions.** AI tokens (`ai-operator`, `ai-supervisor`) used from an external MCP client such as Claude Code can review a flow and record it (`review_actionflow`, within the token's level, never a flow the token wrote): a person drives the client. VIRCA's own AI runs (Asks, AI schedules, incident AI, AI threads) and the background AI approver cannot record a review; they read flows and give an opinion. Deploy decisions and function requests are people only: no AI role holds `deploy.decide`.

Levels of the built-in roles (one level per role: a holder's own runs at or below it start without approval, and as an approver it decides requests at or below it; action groups can have their own level):

| Role | Level |
|---|---|
| `admin` | critical (every target) |
| `supervisor` | major |
| `ai-supervisor` | major |
| `operator` | minor |
| `ai-operator` | minor |
| `ai-setup` | minor |
| `viewer` | none (cannot request runs) |

An admin may lower or raise a role's level, and set levels per action group, on the Roles page (never above their own). See [approvals.md](approvals.md#when-a-run-needs-approval).

### The AI harness belongs to VIRCA

Everything VIRCA gives an AI agent that works for it is VIRCA's, kept and edited in VIRCA, and handed to the agent only over MCP. VPILOT is today's agent; another agent could replace it and get exactly the same harness. Nothing in the harness depends on VPILOT.

- **Prompts.** The built-in prompts (`library/prompts/*.md`: `base`, `work_ask`, `work_incident`, `work_interactive`, `schedule_work` for AI schedules) are read-only. VIRCA names the prompt in every run it hands to the agent, and the agent asks for exactly that one. Admins add Layer 1 overlays (`site_policy` for every run, `task:<id>` for one prompt), each saved as a new version with a note and revertible in one click (audited as `ai.prompt_overlay.put` / `ai.prompt_overlay.revert`). `prompts/get` with `full: "true"` returns the composed system prompt (base + task + language rule + site policy + task overlay) and its `prompt_sha256`.
- **What a run may do.** Its acting principal's role, nothing more: the requester (Ask), the Run-as MCP token (AI schedule, incident AI action), or the person (Web AI chat). AI follows the same rules as people: its role's permissions decide, approvals included (up to the role's ceiling, never its own request without `self.decide`). To keep an AI from approving, give its token a role without approval permissions. Every role has one level (normal, minor, warning, major, critical, or empty: cannot run), with optional levels per action group: what it runs without approval and what it may approve. It applies to people and AI alike: a run above the requester's ceiling is refused outright, never sent for approval. AI schedules and incident AI actions have no severity of their own: within the Run-as role's ceiling, read at run time, ActionBooks and ActionFlows start without a per-run approval; above it they are refused. Looking without running is a role without `run.execute`; the context card tells the AI whether its role can run, so it does not try. The AI harness page lists, for every role, the MCP tools it can call (from the handler's own permission check) and how each change is held back: by the role's level (runs), by its own approval (deploy requests, schedules, proposals), by the level as an approver (approvals, reviews), or by the role only.
- **Context card.** `get_context_card` returns the turn-0 card VIRCA builds from its own records (caller, action groups, ActionBooks and ActionFlows, and the Ask, schedule or incident in focus), at most 4 KB.
- **The AI harness page** (Settings → AI harness, `#settings/aiharness`, needs `ai.harness.view`: admin and ai-setup): run kinds with their prompt and model route, and what each may do (whose role, its level, decisions); tools and level by role; the built-in prompts with version and hash, and for each where it is used (screens and entry points with links, its VPILOT route key, the overlays added to it; one map in VSERV, `PROMPT_USES`, served in `GET /api/ai/harness`), plus the LLM calls with no harness prompt (`ai_ask`/`ai_struct` in ActionBooks and ActionFlows, route `book_ai`); overlay editing with history, diffs and revert (`settings.manage`, the overlay API's own permission); the composed system prompt of each task with its hash;  what the context card holds per focus. `#settings/aiharness?hash=<prompt_sha256>` resolves a hash from a trace to the prompt and overlay versions that produced it (VIRCA records every composed hash, in `ai_prompt_hash`); the VPILOT console's trace detail links there. API: `GET /api/ai/harness`, `/api/ai/harness/compose/:prompt_id`, `/api/ai/harness/hash/:hash`, plus the overlay endpoints under `/api/ai/prompts`.
- **Ask AI in the overlay editor** (`settings.manage`, the same as editing): a side panel drafts or revises an overlay from what the admin asks ("make schedule runs report in Korean and always mention disk usage"), or reviews the current draft for conflicts with the built-in prompts, vague or unsafe instructions, prompt-injection risks, and rules that belong in the role or its level instead. The result shows as a diff against the editor with Apply to editor and Discard; it never saves (the admin still saves a new version with a note). VSERV builds the request itself (`POST /api/ai/harness/assist {scope, mode: draft|review, instruction, draft}`: the built-in prompts of that scope, the current overlay and draft, the run kinds that use it and each role's run and decision ceilings) and calls the model once through VPILOT's completion as consumer `harness`, so it shows in Usage and counts against the daily budget; the call is audited as `ai.call` without the prompt text. Its prompt, `harness_assist`, is a built-in harness of its own: Layer 0 only, never overlay-editable (`task:harness_assist` is refused) and the site policy is never added to it, so a bad site policy cannot steer the tool used to fix it; the harness page shows it read-only under Editor assistants with version and hash. It is not a run kind: no MCP, no run token, no tools. With AI turned off it answers 503 with the reason; with the daily budget used up, 429.
- **Ask AI in the ActionPage editor** (`page.write`, whoever may save a page; new and edited report templates): Draft or Revise a page from what the person asks ("a weekly report of failed runs per host with a chart"), Explain what a page does or why it fails, or Fix the last validation error. VSERV builds the request (`POST /api/pages/assist {mode: draft|explain|fix, instruction, source, error?}`): the .page language reference with only the `query` sources the requester may read (incidents only with `incident.view`), two library pages as examples, the current source and the last error. One completion as consumer `page` (Usage, daily budget; audited as `ai.call` without text). VSERV validates the proposal with the page validator and returns the result with it, so the panel shows "valid ✓" or the errors before the person applies it; it shows as a diff with Apply to editor and Discard and never saves or runs a page. Its prompt, `page_assist`, is an editor assistant like `harness_assist`: Layer 0 only, no overlay, no site policy, shown read-only under Editor assistants. 503 when AI is off or unavailable, 429 when the daily budget is used up, 502 otherwise.

### Providers, model profiles, routing and budgets

Configure server-side AI under **VPILOT console → AI settings**:

- **Shared default provider**: Anthropic, OpenAI-compatible (HTTPS, or HTTP on loopback without an API key), or Gemini. API keys are kept by VPILOT (`pilot-data/pilot.db`), encrypted at rest with VPILOT's own key and never exposed after save; VSERV never sees them. Only prompt overlays stay in VSERV.
- **Named model profiles and task routing**: admins can define named profiles (`fast`, `strong`, or custom names; `default` is reserved for the shared provider) with optional fallback profiles and per-task routes (`ai.route.<task>`) across Ask tickets, interactive threads, incidents, AI schedules and ActionBooks.
- **Budgets and limits**: daily token and USD caps (`llm.daily.*`, including schedule budget share `llm.daily.schedule_share_pct`), per-Ask turn/token/USD limits (`llm.ask.*`), tool output truncation (`llm.max_tool_output_bytes`), Ask wait timeout (`ask.wait_timeout_hours`) and how long run traces are kept (`trace.retention_days`, default 14).

### The VPILOT console

VPILOT (VIRCA Pilot) serves its own screens, headed "VIRCA PILOT" (browser tab title "VPILOT"), at **`<VSERV address>/pilot/`**; the Web UI links to it ("VPILOT console" in the sidebar) for people with `pilot.view`. The browser only ever talks to VSERV:

- **Who may open it.** `pilot.view` (built in for admin and ai-setup) opens the console, shows the AI settings (keys only as their last four characters) and every run's trace. `pilot.manage` (admin) changes settings: keys, profiles, routes, budgets (the AI switch is VIRCA's, under Settings → VPILOT instances). VPILOT has no accounts: VSERV checks the session, the permission and, for changes, the CSRF token, then forwards the request to the runner's port (7802) with its shared secret and the person's name and permissions (as VPILOT's `view` / `trace.all` / `settings.manage`). VPILOT checks them again and refuses any request, its static files included, without the secret. VSERV removes the browser's cookies, `Authorization` and any `x-pilot-*` headers before forwarding, and streams answers back without buffering.
- **Several VPILOTs.** Each keeps its own `pilot.db`, with its own conversations, so a conversation always goes to the same VPILOT (`vpilot_affinity` in main.db): a Web chat thread and its runs (`thread:<id>`, `run:<id>`, for 30 days after the last use), an Ask's runs, waits and resumes (`ask:<id>`, until a week after it closes) and an incident group key's AI session (`incident:<group key>`, for `action.ai.session.hours`). A new conversation goes to the next VPILOT in turn and stays there. When its VPILOT is disabled, removed, unreachable or busy, it moves to another one, which is recorded, logged and audited (`vpilot.affinity.moved`), and VSERV hands over what it knows: an Ask's request with its log (replies, notes, waits), an incident's timeline (with `get_incident` for the earlier incidents of the key), and for a chat thread a new thread on the other VPILOT under the same id whose next message says "Continued on another VPILOT: the earlier context of this conversation is not available here". The thread list asks every VPILOT; a trace is fetched from the VPILOT that has it. Settings → VPILOT instances and the console's VPILOT list show each one's sticky sessions. `/pilot/` is the first enabled VPILOT of Settings → VPILOT instances, `/pilot/<n>/` the n-th (from 0); the console header names the VPILOT it shows and switches between them.
- **Health** (`#health`, the first screen): version, build, uptime, data folder and `pilot.db` size; whether VSERV answers (its public `/api/health` next to `vserv.mcp.url`, no token) and when a run last got an MCP answer; the pilot API certificate's subject, fingerprint and expiry (warned 30 days ahead); with several VPILOTs, each one's state through VSERV; and a provider connection test per profile, run only on request (`pilot.manage`).
- **Usage** (`#usage`): settled model calls per day over a period (default the last 14 days, at most 366), by model, by kind (`ask`, `schedule`, `incident`, `interactive`, `ai_ask`…) and by requester, with input, output and cache tokens and cost; and today's usage against every budget (daily tokens and cost, the AI schedules' share of both, the largest Ask against the per-Ask limits), counted as VPILOT counts them before each call, warned from 80% and marked "exhausted, resets at 00:00" with the refusal VSERV sees.
- **Runs** (`#runs`): runs in progress on this VPILOT (kind, reference linking to VIRCA, owner, model, start, elapsed, turn, the tool running now, tokens so far), slots used against `run.max.concurrent`, work refused as busy in the last 15 minutes, and recently finished runs linking to their traces. Live over Server-Sent Events (30 minutes per stream, then it reconnects). Nothing is canceled here: an Ask is canceled on its VIRCA page.
- **Settings history** (`#history`): a view of this VPILOT's audit, its changes only (AI settings, routes, budgets, profiles), newest first, old -> new with API keys only as changed, filtered by key prefix, person and dates, 50 per page; each row links to its Audit Log entry.
- **Audit Log** (`#audit`): everything in `pilot_audit`: changes with old -> new and other events (model calls, connection tests, model lists), the same page as VSERV's Audit Log.
- **AI settings** (`#settings`): the shared provider with a connection test, profiles and routing, budgets and limits with today's usage, the Ask wait timeout and trace retention.
- **Traces** (`#traces`): runs newest first (start, kind: ask, schedule, incident, chat; source reference, model, turns, tokens, cost, result, duration), filtered by period (last hour, day, week, everything kept, or a from–to date range), kind, model, result and reference (`ask:12`), 50 per page with Older/Newer paging that keeps the filters in the address (keyset pages on start time and run id, so nothing repeats or goes missing between pages). A run shows each turn's input, answer, tool calls and results as they were recorded (masked when written). The Ask page in the Web UI links to its traces ("View trace" opens `/pilot/#traces?ref=ask:<id>`), and a trace's reference links back.
- **DB Explorer** (`#database`, `pilot.manage`): VPILOT's own `pilot.db`, read-only, paged, sortable and filterable per column, described by `crates/vpilot/src/pilot_db_schema.yaml` (a test keeps every table and column described). Sealed values (`v1:…`, such as `llm.api_key`), `secret` columns (`ai_profile.api_key_sealed`) and values under credential-like keys are masked by VPILOT before they leave it.
- **VPILOT Log** (`#logs`, `pilot.manage`): VPILOT's own `vpilot.log.<date>` files in its `log.dir`, newest first, with level and text filters, a day picker and Follow (new lines as Server-Sent Events, streamed through VSERV's forwarding; one poll a second, at most 256 KiB per poll, 30 minutes per stream). Reads are bounded by bytes, lines and time; lines are masked when written and again when read.
- **Its own tab.** The Web UI opens the console in a new tab (sidebar link, AI hints, an Ask's "View trace"); the console's Close shuts that tab, or goes to VIRCA when the browser keeps it open.
- **Audit.** Every change is one `pilot_audit` row with the VSERV person or principal, old -> new and keys only as changed (see Change records in [security-model.md](security-model.md)), and VSERV's audit log gets a `pilot.setting` line with the names of the changed keys only (never values), linked to that console's Audit Log.
- **TLS between VSERV and VPILOT.** Port 7802 always speaks TLS, for the pilot API (gRPC) and the console alike. By default VPILOT makes a self-signed certificate (`keys/pilot-grpc.*`) and VSERV pins its fingerprint on first contact (shown per runner under Settings → VPILOT instances). To use your own certificate, set `tls.cert` and `tls.key` in vpilot.conf and give the runner a CA file (a PEM CA, absolute path on the VSERV host) under Settings → VPILOT instances; its address may then be written `https://host:7802` and must match the certificate's name. For the way back (VPILOT to VSERV's MCP), `vserv.mcp.url` may be an `https://` address of a proxy in front of VSERV; `vserv.tls.ca` in vpilot.conf names a private CA to trust for it.

### The AI approver

Each MCP token with the `ai-supervisor` role, once its switch is on, can decide the run approvals the chain routes to it (as a requester's upper approver, e.g. `mcp:ai_op` -> `mcp:ai_sup`), in place of a person, under the same rules (its role's `run.approve` up to its level for the run's action groups, never its own request): the AI approver page (sidebar, below Approvals). It decides by its own Approval policy people write in plain language (the `task:approve_work:<token>` overlay, with history, diff and revert), quotes the policy line it relied on, and defers when the policy does not clearly cover a request; anything it does not decide passes to its own upper approver. VSERV keeps the queue, gathers the facts with read-only lookups and asks a VPILOT for one decision (route `approval`); the AI has no tools. The AI never changes its policy; Logs → AI Approver Decisions records what it decided and what followed so people can improve the policy. See [approvals.md](approvals.md#the-ai-approver).

### AI schedules

Schedules support `kind: "ask"` alongside `book` and `flow` (requires a configured AI profile, minimum 15-minute interval):

- **`run_as`** is an MCP token (`mcp:<name>`; the API takes the name with or without the prefix). The editor may choose their own live token, or an admin-issued one when they hold `tokens.manage`. The Ask is requested by the token and its runner acts with the token's roles, under the same rules as people. A revoked or expired token, or one whose owner can no longer act, skips the fire as `owner_inactive`.
- **No severity of its own.** What the run may start is the Run-as role's level, read at run time. A token whose role cannot run (no `run.execute` or no level) is accepted: its runs only inspect. An ActionBook or ActionFlow above the level is refused (403); at or below it runs without a per-run approval and is audited as `run.no_approval` ("AI schedule <name> approved up to <level>"). A body with `ai_max_severity` is refused.
- **Approval**: needed once whenever the Run-as role has a level; within the creator's own level, creating the schedule is that approval (recorded and audited), above it a person approves once. It is bound to the SHA-256 of `(prompt, run_as)` and to that level (kept as the approved severity). Changing the prompt or `run_as`, expanding `ai_limits`, or the role's level rising above the approved one stops the schedule with `approval_expired` until approved again; a lowered level keeps the approval and simply shrinks the cap. The approver's level must be at least that level.

### Operational AI endpoints

VSERV exposes authenticated endpoints for AI runtime inspection:

- `/api/ai/status` (the AI switch and which kinds of work can run, from VPILOT's cached summary)
- `/api/vpilots` (GET; `PUT|DELETE /api/vpilots/:name`, `POST /api/vpilots/:name/test`) and `PUT /api/ai/enabled {enabled}`: VPILOTs and the AI switch (`vpilot.manage`)
- `/api/ai/prompts`, `/api/pilot/status`, `/api/pilot/nodes`
- `/api/ai/threads`, `/api/ai/runs/:id/{stream,cancel,trace,export-eval}`

AI settings have no VSERV endpoint: the VPILOT console's own API (`/pilot/api/settings`, `/pilot/api/settings/{test,models}`, `/pilot/api/profiles[/:name]`, `/pilot/api/routes`, `/pilot/api/traces[/:id]`, `/pilot/api/admin/db[/pilot/:table/rows]`, `/pilot/api/logs[/follow]`, `/pilot/api/usage`, `/pilot/api/runs[/live]`, `/pilot/api/health`, `/pilot/api/history`, `/pilot/healthz`) is reached through VSERV's `/pilot/` forwarding with the checks above.

### Cost and accounts

VIRCA adds no fee for AI. Usage is billed directly by your configured provider (or runs locally on loopback), within the daily budget set in VPILOT console → AI settings.

## LLM inside ActionBooks

`ai_ask` and `ai_struct` let an ActionBook or ActionFlow ask a model a question, such as "summarize this log". They are optional, go through VSERV to VPILOT using the provider and model profiles configured in **VPILOT console → AI settings**, and accept `opts.tier` (`"fast"` or `"strong"`) or an admin-defined `opts.profile` while ignoring raw model IDs (`opts.model`).
