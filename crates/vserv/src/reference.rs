// SPDX-License-Identifier: AGPL-3.0-only

//! Writing references served over MCP (`get_reference`), so AI tools write function files,
//! ActionBooks and ActionFlows from what vserv accepts instead of guessing from other sources.

use std::sync::Arc;

use axum::extract::Path;
use axum::{routing, Json, Router};
use serde_json::{json, Value};

use crate::api::{ApiError, Auth};
use crate::registry::State;

const FUNCTION: &str = r#"Function file (YAML). The file name without .yaml is the import name; one file holds several functions.
Top-level keys are the function names themselves (there is no "functions:" list). Unknown keys are
ignored without an error, so check spelling.

<function_name>:            # a-z 0-9 _ ; called by this bare name from an ActionBook
  description: "What it does"     # human text in the content language
  type: shell                     # shell (runs a command on the host). sql needs a DB runtime (not yet)
  severity: normal                # normal | minor | warning | major | critical (decides run approval;
                                  #   old names none/low/medium/high are mapped; missing = normal)
  timeout: 30                     # seconds
  user: ""                        # optional OS user (runs via su - <user>; needs vgent as root). empty = vgent's user
  args:                           # positional, in this order
    - name: path
      type: path                  # see arg types
      required: true
      default: "/"
      basedir: "/var/log"         # path only: must stay under these (comma separated)
      deny: "/etc/shadow"         # optional comma separated substrings to refuse
  command: |
    df -P -k "{{path}}"           # {{arg}} is replaced by the checked, escaped value
  parser: line_separated          # how stdout becomes a value (see parsers)
  line_parser: space_separated    # line_separated only
  max_fields: 6                   # split into at most N fields (last keeps the rest)
  fields:                         # struct fields for space/colon/equals parsing
    - {name: used_pct, type: number, index: 4, transform: ""}   # transform: "/ 1024", "* 100", "+ 1"
    - {name: mount_point, type: string, index: 5}
  returns: array                  # string | number | bool | array | struct

env:                              # optional, file level: environment for every function
  LANG: C

Arg types (checked before the command runs; a rejected arg fails the call, never an empty value):
- number: unsigned number only.
- bool: true/false (also 1/0, yes/no). Anything else is refused.
- identifier: letters, digits, _ - . only (no escaping needed).
- filename: no '/', '\' or '..'. Shell characters are escaped.
- path: no '..'; with basedir it must stay inside. Shell characters are escaped.
- string (or anything else): shell characters ( $ ` " ' ; | & ( ) < > { } \ newline ) are escaped.
Still quote placeholders in the command: "{{path}}".

How a command runs:
- Unix: bash -c "<command>" (bash word splitting and quoting). Windows: PowerShell.
- stdout is trimmed and parsed; stderr is NOT part of the value (redirect 2>&1 only if you want it parsed).
- A non-zero exit fails the call with "exit status N", and the ActionBook step fails. Handle expected
  failures inside the command (e.g. `cmd || true`) when the book should go on.
- timeout kills the whole process group.
- bool args are written as true/false; number args as given; others escaped (see arg types).

Parsers:
- single_value: trimmed stdout; returns number/bool/string.
- space_separated: one struct from whitespace-split fields (fields + index). With max_fields N the line is
  split into at most N parts, so the last field keeps its spaces (good for paths and commands).
- line_separated: one item per non-empty line; with fields, each line is split by line_parser
  (space_separated | colon_separated | equals_separated) into a struct; without fields, strings.
- (none): stdout as a string.
Empty stdout gives the empty value of `returns`.

Rules:
- Read-only checks are normal; anything that changes the host should be warning or above.
- To add a function to an existing file, save a new version of that file and keep the existing
  functions unchanged (vserv classifies add / change / remove per function).
- validate_function checks a file without saving. Saving makes a draft; request_deploy asks a
  supervisor to deploy it to an action group.

Example:
disk_usage_list:
  description: "Mounted filesystems above a usage threshold"
  type: shell
  severity: normal
  timeout: 30
  args:
    - {name: threshold_pct, type: number, default: "0"}
  command: |
    df -P -k | awk -v t="{{threshold_pct}}" 'NR>1 && $5+0 > t {print $5+0, $6}'
  parser: line_separated
  line_parser: space_separated
  max_fields: 2
  fields:
    - {name: used_pct, type: number, index: 0}
    - {name: mount_point, type: string, index: 1}
  returns: array
"#;

const ACTIONBOOK: &str = r#"ActionBook (.book): runs on one host. One ACTION per file; STEP blocks inside it (a book without STEP
also works). Header tags: @description, @param, @timeout, @children (no @name: the name is the one given when
saving; no @title: the title is the ACTION string).

/**
 * @description = First line is the summary.
 *   More lines continue the description until the next @tag.
 * @param       = threshold: number, optional, "Usage % to report"
 * @timeout     = 120
 */
import disk;                                  // function files this book uses

ACTION "Disk report" {                        // title: always English
  STEP "check" {
    let rows = disk_usage_list(param("threshold", 80));   // call imported functions by bare name
    for r in rows {
      report({mount: r.mount_point, used_pct: r.used_pct});
    }
    report({count: len(rows)});
    ok("checked");                            // ok([msg]) ends the step; fail("msg") fails it
  }
}

- Imported functions are called by their bare name: disk_usage_list(...), not disk.disk_usage_list(...).
- Every import must be deployed to the action group you run in (vserv refuses to save otherwise).
- Results for people and AI come from report(...) (read with get_execution_report). ok/fail take a
  message only; there is no return value.
- log("...") / info / warn add lines to the action log (debugging).
- ai_ask(prompt, {system?, tier?, profile?, max_tokens?}) returns text; ai_struct(prompt, {system?, schema?,
  tier?, profile?, max_tokens?}) returns a struct/array (with schema the answer is validated against it).
  tier is "fast" or "strong", profile names a saved AI profile, max_tokens is 1-16000 (default 16000).
  They work only after an admin sets an LLM provider (Anthropic, OpenAI or Gemini) and its key in
  VPILOT console -> AI settings; vserv calls the model, at most llm.max_calls_per_run times per run. A failure fails the step.
- Variables: let x = ...; structs {a: 1}; arrays [1, 2]; field access r.mount_point; index rows[i];
  len(xs), str(x), arr_add(xs, v); if c {...} else {...}.
- Loops: for x in xs {...}; for i, v in xs {...}; for k, v in map {...}; for cond {...} (while);
  for xs {...} with xs.index and xs.current; break.
- Severity of a book = the highest severity of the functions it calls (decides run approval).
- A failing function call (non-zero exit, rejected arg) fails the step with its error.
- Params: param("name", default), has_param("name"); header: meta("key").
- inspect(section, {timeout?, limit?, filter?, parts?, pid?}) reads the host read-only: system, processes,
  ports, containers, mounts, accounts, network_conf, process (with pid). It returns
  {section, status, ms, count, total, truncated, error, data}; status ok | timeout | unsupported | unknown |
  error, and a section that cannot be read does not fail the step (check status).
- handoff("book", {params}) ends this book successfully and vserv runs "book" next on the same host, for the
  same requester (approval rules apply). Declare targets in the header: @children = book: "why". It must be
  the last statement of its block; at most 5 hops; not followed inside an ActionFlow.
- STEP options: STEP "restart" (lock = "nginx:" + params.site, wait = 60, timeout = 120) { ... } or
  (lock = "pkg", nowait = true). (name: value also works; = is preferred.)
  lock: one run per host holds a lock name at a time (first come, first served); wait = N waits up to N
  seconds (0..86400, default 300), nowait = true fails at once. It is held through the STEP body and its own
  rollback. Not taken: the STEP fails with lock_busy / lock_timeout, its body and rollback do not run, and
  earlier rollbacks run as for any failure.
  timeout = N (seconds, > 0, at most 86400) bounds the STEP body and works without lock: the clock starts
  at STEP start, or once the lock is taken when there is one. Past it
  the running command is killed and the STEP fails with step_timeout; its own rollback still runs (not
  under the timeout), then earlier rollbacks. The book's @timeout still applies.
- Run with execute(book, group, targets: "all" or vids/hostnames in that group, purpose).
"#;

const SETUP: &str = r#"Setting up VIRCA, step by step. get_setup_status shows where you are; this is the why.

1. Hosts. vgent runs on each server and connects to vserv (port 7800). Each new host is accepted (accept_host, after
   the person confirms it is theirs). Check: every host you expect is accepted, none is left waiting. Mistake:
   accepting hosts you do not know.
2. What the hosts are, then action groups. An action group is OS + business: hosts that do the same work for the
   business on one OS (order-api-linux, billing-db-linux). Ask the person which host to look at first;
   match_library(host) reads its processes and packages and names the software it runs (VIRCA library add-ons).
   Say what the server seems to be and ask what it does for the business. Put it in an existing group for the
   same work, or create one named from that work plus the OS (create_action_group; it asks to deploy base: OS,
   processes, disks, network) and move the host there (set_host_config). Never name a group from software alone:
   software comes as add-ons on any group. Add tags such as env=prod (update_action_group); tags show in approval
   and notifications. Check: no host without a group, no OS mismatch. Mistake: one huge group, so every deploy
   reaches every host.
3. Who decides. Each person and token has one upper approver; the chain is what requests walk up. Have at
   least one person supervisor. Typical chain: ai_operator -> ai_supervisor -> person supervisor -> admin. Setup
   tokens propose the supervisor account (propose_change: invite_user; a role that decides is beyond theirs) and an
   admin applies it in Settings -> Proposals; upper approvers they set directly (apply_change: upper_approver).
   Then the person signs in as that supervisor and decides from there; the admin account is for setup and
   administration. Requests already waiting stay with the person they went to.
4. Functions, VIRCA library first. Each group has base; add the software its hosts run as add-ons
   (install_library(addon, group): nginx, postgresql, kafka, ...), each with read-only function files; files that
   change the host (restart, cleanup) are optional and deploy only with optional: true when the person asks. A person decides each deploy request in the Web UI (Requests -> Deploy);
   calling install_library again saves the ActionBooks. Write your own function file (a severity, request_deploy)
   only for what the library lacks. Mistake: one function doing many things, so its severity is always high.
   Security scans (install_library(addon: security, group)) are added later, when the person sets up security
   checks; they are not part of the first setup. Then: security_preflight (targets, load), security_install
   (scanners, apart from scans), security_scan (skips a busy host).
5. First ActionBook. Steps on one host that call deployed functions and report() results; the library add-ons bring
   one each (os_check, nginx_check, ...). Run one once on one host as a test, with a purpose. A run above what its
   requester's role runs without approval goes to the first approver up the chain who may decide it.
6. Role levels per action group. Each role has one level, with overrides per action group: a holder's own runs at
   or below it start without approval, and as an upper approver it decides requests at or below it. Ask which
   groups differ, such as development groups where operators may run up to warning without waiting, or production
   where only normal runs start at once and supervisors decide less. Read them with get_role_limits. Raising what
   runs without approval for a custom role, up to your own level, you set directly (apply_change kind role_limits);
   a built-in role's levels or a level above your own you propose (propose_change kind role_limits) and an admin
   applies it in Settings -> Proposals or Admin -> Roles.
7. ActionFlows and schedules (optional). A flow coordinates ActionBooks across hosts and needs a review by someone
   other than its author; a schedule repeats a run and is approved for its exact content.
8. Daily tokens. Setup tokens are temporary. The people who will run VIRCA are invited: viewer (and roles within the
   setup token's own) directly with apply_change invite_user; operator, ai-operator and supervisor hold flow.review or
   run.approve, decisions a setup token does not hold, so it proposes them (propose_change) and an admin applies them
   in Settings -> Proposals. Each person sets a password from the invite link an admin sends from Users. Each person then makes their own AI token in Account -> My AI tokens (for example
   operator); its upper approver is that person. An admin can also issue shared tokens in MCP, such as an
   ai-supervisor token that decides run approvals and flow reviews as an AI approver (function deploys stay with people).
9. AI for ActionBooks (optional). ai_ask / ai_struct need an LLM provider key (Anthropic, OpenAI or Gemini)
   set by the admin in VPILOT console -> AI settings.
10. Incidents from monitoring (optional). Run the prompts setup_incident_source and setup_incident_guide in
   order. One webhook source per monitoring tool (create_event_source; later update_event_source,
   reissue_event_source_token, revoke_event_source); the person enters its URL and token in the tool and types its
   HMAC secret on the Event page (a secret never goes through MCP). VIRCA's built-in sources (actionbook, watcher)
   are switched with set_event_source_enabled. Alerts cluster by action group and host and the incident agent forms
   and handles incidents: agree its incident guide and execution rules with the person (Admin → Incident guide and
   Execution rules; the Run-as token is created by a person), then the notification rule for incident.*
   (preview_notify_rule, put_notify_rule). Turn the processor on (set_incident_processor). Check: a webhook source has
   sent events and they made the incidents you expect.

How to lead: one step at a time, say what is done and what is next, ask before changing anything, hand the
person's steps to them with the exact Web UI place, and call get_setup_status again after each step."#;

const ACTIONFLOW: &str = r#"ActionFlow (.flow): runs on vserv and sends ActionBooks to hosts. Only built-in functions,
no imports. A person reviews the flow content before it can run.

/**
 * @description = Runs os_check on each host and summarises.
 * @param = hosts: hosts, required, "Hosts"      // vids, hostnames or conditions (group:web&active:true)
 */
ACTION "Uptime on hosts" {
  STEP "run" {
    let lines = [];
    for h in params.hosts {
      let r = book_run(h, "os_check");        // book name must be a string literal
      arr_add(lines, r.hostname + ": " + (r.ok ? "ok" : "failed " + r.err_msg));
    }
    report({checked: len(lines), hosts: lines});   // structured result of the flow run
    ok();
  }
}

- book_run(host, "book", {params}) waits; book_start starts without waiting. The result has
  ok, status, hostname, vid, reports (each book's report() data), err_code, err_msg.
- report(data) records the results of the flow run, in order (get_flow_run returns them as "reports";
  the flow run page shows them). A string is shown as text, a struct as data. There is no print().
- Every ActionBook the flow names is a dependency: its severity counts and its version is pinned
  when a run needs approval.
- @durable = true (flows only): the run survives a vserv restart. Each host call (book_*, ai_*, now,
  now_sec, sleep, elapsed) is journaled; after a restart vserv replays the flow from the start with the
  recorded results (no book starts twice, the AI is not asked again) and goes on live where it stopped.
  The flow must decide only from params and these results. Variables are snapshotted at each STEP end
  and before each book_wait/book_run (names with password, secret, token, key, credential are masked).
- Cancel (the run page, or cancel_flow_run): a waiting sleep, book_wait or book_run wakes within about
  a second, nothing after it runs, the books the flow started are cancelled, and the run ends canceled.
  A cancelled @durable run is never resumed after a restart.
- At most flow.max.concurrent flow runs (vserv.conf, default 128, at most 512) run at once; a run over it
  is refused at once with max_flows_exceeded. Resumed @durable runs always resume.
- @concurrency = N (flows only, default 5, 1 up to flow.max.concurrent): at most N runs of this flow at
  once, whatever their params; use 1 for a heavy flow (a search over every server). A start over it is
  refused at once with flow_busy, naming the running runs ("running: run <id> by <requester> since
  <time>"); nothing is queued. It is checked when the run really starts (an approved run too), and
  running @durable runs count; resumed ones always resume. An incident response's flow step that meets
  it is marked busy and handled as refused.
- STEP "x" (lock = "name", wait = 60 | nowait = true, timeout = 120) { ... }: same options and messages
  as ActionBook STEPs. The lock name is shared by every flow run on this vserv. timeout stops book_wait,
  book_run and sleep inside the STEP at the deadline (books already started keep running on their hosts)
  and fails the STEP with step_timeout. Durable runs: neither is journaled; a resumed run takes the lock
  again when it re-enters the STEP, and the STEP's timeout counts again from the resume.
"#;

const PAGE: &str = r#"ActionPage (.page): a report template. Markdown with ActionBook code, run by VSERV (never on a host). It only reads: no shell or YAML functions, no STEP control (ok, done, report, handoff), no sleep, inspect or AI. Seeing templates and results needs page.view; running needs page.run (no approval; one requester may have page.max.per_user runs at once). A result is visible to everyone with page.view, except that one whose queries returned incidents needs incident.view as well. Save with save_page (page.write), check with validate_page, run with run_page, read with get_page_run.

Syntax
- {%@ ... %} header, first in the file, on its own lines (no @name: the page is named when saving): @title, @description, @timeout (seconds, 1-300, default 120), @tags = a, b, @param (one per input), // comments.
- @param = <name>: <type>[ = <default>][, required][, min N][, max N][, "<label>"]; type string | number | bool | duration (24h, 7d) | host | enum(a|b|c). Read them as params.<name>; params.ws.name and params.ws.tz are set too.
- {% code %}: ActionBook statements (let, if, for, functions). A line with only a {% %} prints no newline.
- {%= expr %}: prints the value, Markdown-escaped (fragments from table/chart/value/callout pass through).
- Everything else is Markdown, printed as is. `inline code`, ``` fences and \{% stay text.
- print(x, ...) writes without escaping; md_escape(v) escapes data you print yourself.
- fail("why") stops the page with an error at that line; log/info/warn/fatal go to the action log.

Output functions
- table(rows, {columns: "key:fmt=Label, ...", sort: "key desc", limit: N}) -> Markdown table (max 1000 rows). rows: array of structs, or a struct (key/value).
- chart(kind, rows, {x, y, series, title, unit, height, stack, keep}) -> ```chart block. kind: line area bar pie number scatter treemap status. Time charts use x "t" from bucket.
- value(v, {label, fmt, delta, column}) -> ```value number card; an array uses its first row (column picks the field).
- callout("info"|"warn"|"error", content) -> GFM alert; content may be an array of parts.
- fmt(v, spec): num0 num1 num2 pct0 pct1 bytes dur (ms) date datetime ago (epoch ms, server time zone).

Data: query(source, opts) -> array of row structs
Common opts:
- range: "24h", "7d" (back from now) | window: today yesterday this_week last_week this_month last_month (server local time) | stime/etime: epoch ms. Default range 24h; range or window cannot be mixed with stime/etime.
- the source's filter options: equality; an array means any of them.
- group_by: ["col", ...], agg: {name: "count" | "count(col=value)" | "count(col!=value)" | "sum(col)" | "avg(col)" | "min(col)" | "max(col)" | "p50(col)" | "p95(col)" | "p99(col)" | "distinct(col)"}, bucket: "1h" | "1d" (adds column t = bucket start ms; days start at local midnight). agg without group_by or bucket gives one row, also over no rows. group_by or bucket without agg counts rows (count).
- sort: "col" or "-col" (descending), or several keys in an array; limit: default 1000, max 10000 (more is cut and marked truncated); fields: ["col", "data.nested", ...].
- Columns may be dot paths into nested values ("result.size").
Limits: 50 queries and 100000 rows per page. Every query is listed with the result (source, opts, rows, truncated, filtered, ms). Source names and option names written as literals are checked when the page is saved.

Example:

{%@
  @title = Runs today
  @param = book: string, "ActionBook (empty = all)"
%}
{% let rows = query("book/runs", {window: "today", group_by: ["book"], agg: {runs: "count", failed: "count(status=failed)", p95: "p95(duration)"}, sort: "-runs"}); %}
# Runs today

{%= table(rows, {columns: "book=ActionBook, runs:num0=Runs, failed:num0=Failed, p95:dur=p95"}) %}
{%= chart("line", query("book/runs", {window: "today", bucket: "1h"}), {x: "t", y: "count", title: "Runs per hour"}) %}
{% if params.book != "" { %}
{%= table(query("book/reports", {book: params.book, window: "today", sort: "-time", limit: 20})) %}
{% } %}

- Library pages (official, saved by VIRCA at start; save a copy under another name to change one): daily_summary, book_report_digest (book, range, fields), flow_run_report (fw_exid), failures (range)."#;

const VGENT: &str = r#"VGENT (vgent) is the program on each host. It connects out to VSERV (gRPC, port 7800), runs the ActionBooks VSERV sends, answers inspections (inspect_host) and keeps the function files of its action group. It never opens a port; VSERV never connects in.

How a book runs on a host
- VSERV signs each run request; vgent verifies the signature and the hashes of the imported function files, then starts the book. A mismatch is refused (bad_signature, lib_mismatch).
- Every run is independent: a long book (hours or days) does not hold up short ones. Many books, long and short, run on the same host at once.
- At most run.max.concurrent books run at once (default 128, maximum 512). A request over the limit is not queued: it fails right away with err_code max_runs_exceeded, so retry later or spread the work over time or hosts. Inspections have their own room and keep answering when every run slot is taken.
- Functions run with the rights of the user vgent runs as (Hosts shows it in the User column).
- A book's @timeout (default 600 s) bounds the run; a timed-out run ends as timeout.

Connection loss and restarts
- A VSERV restart or a dropped connection does not stop running books. vgent keeps their log lines, reports and outcome in an outbox (up to 10,000 lines / 8 MB per run; then the oldest log lines are dropped and counted) and sends them, without duplicates, once it reconnects.
- If the host stays offline longer than run.host.offline.grace.hours on VSERV (default 24), VSERV marks its open runs failed (host_offline).
- If vgent itself stops, is restarted or upgraded, its running books end: VSERV marks them failed (host_lost). Long work that must survive this belongs in a durable ActionFlow (@durable = true) that runs several shorter books.

Logs and limits per run
- log(), report() and info/warn/fatal are capped per hour per run (defaults: 10,000 lines, 5 MB, 1,000 reports, 1 MB of reports; a line is cut at 4 KB). Over a cap, lines are dropped and counted, and the window starts again the next hour, so a book that runs for days keeps logging.
- info(), warn() and fatal() also raise one event per level per run (with the hostname) into Incidents; the book goes on either way.

Settings (vgent.conf in the vgent home; restart vgent after editing)
| Setting | Default | What it does |
| server.address | (asked at install) | VSERV ip:port (port 7800). -s / --vserv overwrites it |
| virca.id | made on first start | This host's identity. Delete it and the host shows up as a new host |
| server.sign.key | learned on first contact | VSERV's signing key. After reinstalling VSERV with new keys, remove this line |
| server.tls | true | false = plaintext gRPC (private networks, tests) |
| server.tls.fingerprint | pinned on first connection | SHA-256 of VSERV's TLS certificate; another certificate is refused |
| server.retry.interval | 5 | Seconds between connection attempts while VSERV is unreachable |
| server.keepalive.interval / server.keepalive.timeout | 15 / 10 | HTTP/2 ping; no answer closes the connection and reconnects. 0 = off |
| server.tcp.keepalive | 30 | TCP keepalive idle seconds; 0 = off |
| heartbeat.interval | 5 | Seconds between heartbeats; can be set per host from Hosts |
| action.group, tag | set from Hosts | Action group (which function files the host gets) and tags |
| run.max.concurrent | 128 | Most books running at once, 1 to 512. Over it: failed max_runs_exceeded at once |
| log.level | INFO | vgent.log level |
| log.keep.days | 14 | Days of vgent.log.<date> files and book run logs kept; 0 keeps all |
| log.runs.max | 200 | Most book run logs kept (logs/runs/book/), newest first; 0 = no limit |
| log.time | utc | Timestamps in UTC (`Z`) or local time with its offset (`local`) |
| log.dir, log.format, log.console, log.file, log.color | logs, text, true, true, true | Where and how vgent logs |

Files in the vgent home
- vgent.conf: the settings above.
- lib/: function files of the action group, as deployed by VSERV.
- logs/vgent.log.<date>: vgent's own log. logs/runs/book/<br_exid>.log: one file per book run on this host.
- bin/virca.sh status | stop | start | restart: control. A vgent started this way does not come back after a reboot or a crash.
- doc/INSTALL.md: the full guide, with how to start vgent at boot and after a crash (systemd, launchd or a scheduled task).

For AI agents
- Before sending many runs to one host, keep the number running there under run.max.concurrent; a max_runs_exceeded result means the host was full, not that the book is wrong.
- Use inspect_host to look at a host before writing or running anything; it works even while every run slot is taken."#;

const APPROVAL: &str = r#"How approval works. People and AI tokens follow the same rules: nobody sets a role's level or a
group override above their own level, nor gives a role, permission or level they do not hold. Only a person (Web UI)
moves a host into a group where a role runs more without approval; tokens and the built-in AI propose a level above
their own instead (propose_change kind role_limits).

1. Does a run need approval?
- No run.execute: the run is refused.
- Every role has one level: at or below it, a holder's run starts right away; above it, the run is sent for
  approval (never refused for being too severe). A role can override it per action group (for example warning on
  dev groups, normal on prod). See them with get_role_limits; edited in Admin -> Roles and permissions.
- The target hosts' groups decide: several groups use the strictest one; a host outside any group uses the
  role default. A holder of several roles gets the most permissive role.
- An ActionFlow is judged once when it starts, over the hosts in its hosts params; at run time book_run and
  book_start may only use those hosts.
- AI schedules running as a token need a person's approval once, bound to the Run-as role's run limit; their
  runs up to that limit then start (audited run.no_approval) and runs above it are refused. A raised limit
  expires the approval; a lowered one keeps it.
- Incident response steps book, flow and ai run unattended as the response's Run-as token: runs up to its level
  start (audited run.no_approval), runs above it are refused (never sent for approval) and the response's
  on: refused decides what next. An ask step is not unattended: its requester's level and approver chain apply,
  so work above the level waits in Approvals.

2. Who decides?
- One step. Everyone has one upper approver; following them gives the Approver chain. The first one up the
  requester's chain who holds run.approve and whose level for the target groups (the same level, with the same
  per-group overrides) covers the severity decides; inactive approvers and those whose level is too low are passed
  over. When the chain runs out, the default approvers decide, else admins.
- A delegate, named by an approver for a date range, stands in for that approver.
- A step that waits longer than the step timeout (approval.step.timeout.min, Admin -> Approver chain) passes on
  to the next approver up.
- Deciding your own request needs self.decide and is recorded as self approved.

3. Deciding
- One approval starts the run; a rejection ends the request.
- Who decides is fixed when the request is created; later changes to the chain or limits do not alter it.
- An approval holds only for the exact content requested.
- Function deploy requests use the same rule, with the deploy's action group."#;

/// Incidents and the incident agent: sources, clusters, the agent's stages, formation, plans and
/// step judgments, execution rules, the incident guide, notifications and learning, as light
/// markdown (`##` sections, tables, `inline` code). The Web UI Help topic "Incidents and the incident
/// agent" renders this same text.
const INCIDENT: &str = r##"Incidents and the incident agent: how alerts become incidents, and who handles them.

## Pipeline

An event source sends events. Built-in sources (`actionbook`: `info()`, `warn()` and `fatal()` from ActionBooks; `watcher`: AI schedule findings) are switched on or off; webhook sources each have a URL and a token. A source receives in one of two modes: `alerts` (its adapter turns each event into alerts, which are clustered) or `incidents` (the tool sends its own incidents with states; one sender incident is one VIRCA incident, no clustering). Who closes them is `sender` (its resolves close) or `manual` (only people and the incident agent close).

Event → adapter → alert → cluster → incident (formed by the incident agent, or opened by the fixed key) → the agent's plan → runs. The incident processor (Settings → Webhook - Event, permission `incident.processor`) turns the whole path on or off.

## Clusters

Every alert joins the cluster of its action group and host, a session that ends after 10 minutes without alerts. Where the agent forms incidents in a group, it judges each cluster: open a new incident, merge it into an open one, or dismiss it (recorded only), with a title and a priority from 1 to 5. Where it does not (the agent is off, the group is at stage `shadow`, or it cannot judge: no Run as, over its budget, the model failed or took too long), the cluster opens an incident by itself when it reaches the incident guide's `open` level and count (global default: warning, one alert; a group or event source may set its own). An incident VIRCA opened by the fixed key is named `cluster`; one the agent formed is named `agent`. Every such choice is in the decision log.

## The incident agent

Per action group, Admin → Execution rules sets the stage (a group without its own row uses the default row, else stage `propose`):

| Stage | What the agent does |
|---|---|
| `shadow` | Judges clusters and plans incidents, recorded only; clusters open by the fixed key and nothing acts. |
| `investigate` | Forms incidents (open, merge, dismiss) and investigates read-only. |
| `propose` | Also plans the response and runs what its auto scope allows; the rest goes to people for approval. |
| `autonomous` | As `propose`, and trusted playbooks run without a person. |

It acts as the group's Run-as MCP token (a role such as `ai-responder`): above that token's level a run is refused, never sent for approval. Its runs are named `agent:incident #N as <token>`. The execution rules also set quiet hours (notify only), actions per incident, agent runs per incident, and the auto scope (only trusted playbooks by default; ActionBooks the agent wrote and ActionFlows on several hosts need a person unless allowed).

## Plans and step judgments

A plan is a hypothesis and ordered steps (`book`, `flow`, `check`, `notify`, `ask`, `close`). Each step is judged when the plan is saved: `auto` (it runs, through `execute`, linked to the incident), `approval` (the agent asks people with `request_approval`: an Ask from its Run as through that token's approver chain), `forbidden` (the incident guide or the execution rules refuse it, with the reason) or `waiting_function` (a function is not deployed to the group; it asks for one). When an approval step ends, the plan step records the outcome and the runs, and the agent is asked back to verify and finish. It ends with `complete_incident`: `recovered` (a check confirmed it) closes the incident; `unchanged` or `unknown` leave it open for people. Stop on the incident page ends its run and withdraws its open approval requests.

## The incident guide

Admin → Incident guide holds the hard settings VIRCA enforces, per scope (global, `group:<action group>`, `source:<event source>`; the narrowest wins, field by field): what to drop before any judgment (sources, names, labels, a severity floor, alerts that resolve within the flap minutes), grouping limits (never merge across groups, a maximum incident span), the plan scope (`verify_only`: checks, notifications and questions; `remediate`: fixes too), reuse limits (never repeat a failed action, at most N repeats), hosts and services never acted on, freeze windows, must-notify, and `open` (when a cluster opens by itself). Its soft text (overlay scopes `incident_guide:*`) is read by the agent as guidance; proposals to change it go through the harness evolution gate.

## Notifications

When an incident opens, `incident.opened` goes to the notification rules, and to the scope's must-notify destinations (`kind:target`, e.g. `slack:#ops`, `email:oncall@example.com`, `webhook:pager`) at their level. A rise to critical sends `incident.escalated`; a recurrence sends `incident.reopened`; the agent finishing sends `incident.handled`; closing sends `incident.resolved`. An incident its sender reopened after VIRCA closed it is held: the agent does not act on it again.

## Learning

After an incident the agent was involved in resolves, a retrospective records its case (cause, actions, outcome, lessons) in the agent's memory; each incident gets an outcome score; ActionBooks and ActionFlows that worked become playbooks (draft, validated, trusted once a person confirms, retired when a trusted one fails). A reflection over recent cases proposes small guide changes; a proposal runs only after a live replay eval and a person with `ai.harness.approve` promotes it (or, when the default execution rules allow it, automatically for soft guides), and is rolled back when the score drops. Admin → Incident agent shows the decisions, plans, scores, playbooks and the evolution.

## Setting it up

Run the MCP prompts `setup_incident_source` (per monitoring tool: what it sends, the adapter, mode and close) and `setup_incident_guide` (with the person: the incident guide and the execution rules, including the Run-as token a person creates), then the notification rule for `incident.*`, and turn the processor on."##;

const ROLES: &str = "Two settings decide what happens to a request. \
(1) Roles: what someone may do. A role is a set of permissions plus one level, a default with optional overrides per \
action group (the strictest target group applies): a holder's own runs at or below it start without approval, above \
it they are sent for approval; as an approver it decides runs and deploys at or below it. Only viewer cannot request runs. \
People and MCP tokens hold one or more roles and follow exactly the same rules. \
(2) The Approver chain: who decides. Everyone has at most one upper approver; following them gives a chain, and the \
first one up whose level covers the request decides it, in one step. Approvers who are inactive or whose level \
is too low are passed over; when the chain runs out, the default approvers decide. \
Accounts and tokens may be temporary: they stop working at their end time and the chain passes over them; an ai-setup token is the admin's management token (temporary, usually 24 hours, extended when it ends; Getting started in the Web UI makes one): it sets up everything directly with its own permissions (hosts, groups, people, roles, tokens, approvers, settings, notifications, AI, functions, books, flows, reports, schedules and event sources), gives nothing beyond them, and proposes the rest (a role that decides, a level above its own) with propose_change; secret values and first passwords are entered by a person on the web; it decides and deletes nothing. Always: deciding your own request needs self.decide; approvals hold only \
for the exact content that was requested.";

/// The roles reference: built from the role table, so added roles and edited permissions show up.
pub fn roles(s: &State) -> Value {
    let mut roles = s.store.roles().unwrap_or_default();
    let rank = |n: &str| crate::perms::BUILTIN.iter().position(|b| b.0 == n).unwrap_or(usize::MAX);
    roles.sort_by(|a, b| rank(&a.name).cmp(&rank(&b.name)).then(a.name.cmp(&b.name)));
    let rows: Vec<Value> = crate::perms::CATALOG
        .iter()
        .map(|(key, area, desc, ceiling, no_mcp)| {
            let mut v = json!({"area": area, "permission": key, "action": desc, "mcp": if *no_mcp { "Web UI only (no MCP tool)" } else { "same" }});
            for r in &roles {
                let has = r.permissions.iter().any(|p| p == key);
                v[&r.name] = json!(match (has, ceiling, r.run_max.as_str()) {
                    (false, _, _) => String::new(),
                    (true, true, "") => "no level".to_string(),
                    (true, true, m) => format!("up to {m}"),
                    (true, false, _) => "yes".to_string(),
                });
            }
            v
        })
        .collect();
    json!({"topic": "roles", "text": ROLES, "role_names": roles.iter().map(|r| r.name.clone()).collect::<Vec<_>>(),
    "role_info": roles, "roles": rows,
    "approval": {
        "default_approvers": crate::approvers::default_approvers(s),
        "step_timeout_min": crate::approvers::step_timeout_min(s),
    }})
}

fn builtins(mode: actionbook::Mode) -> Vec<Value> {
    actionbook::builtin_docs(mode)
        .into_iter()
        .map(|d| json!({"category": d.category, "name": d.name, "args": d.args, "returns": d.returns, "description": d.desc}))
        .collect()
}

/// The reference for `topic`: function | actionbook | actionflow | page | builtins (ActionBook built-ins;
/// add `?mode=flow` style by asking for actionflow). Built-ins come with arguments and descriptions.
pub fn get(topic: &str) -> Value {
    match topic {
        "function" => json!({"topic": "function", "text": FUNCTION}),
        "actionbook" => {
            json!({"topic": "actionbook", "text": ACTIONBOOK, "builtins": builtins(actionbook::Mode::Book)})
        }
        "actionflow" => {
            json!({"topic": "actionflow", "text": ACTIONFLOW, "builtins": builtins(actionbook::Mode::Flow)})
        }
        "setup" => json!({"topic": "setup", "text": SETUP}),
        "approval" => json!({"topic": "approval", "text": APPROVAL}),
        "vgent" => json!({"topic": "vgent", "text": VGENT}),
        "incident" => json!({"topic": "incident", "format": "markdown", "text": INCIDENT}),
        "page" => json!({
            "topic": "page",
            "text": PAGE,
            "functions": actionbook::page::functions::FUNCTIONS
                .iter()
                .map(|f| json!({"name": f.0, "args": f.3, "returns": f.4, "description": f.5}))
                .chain(std::iter::once(json!({"name": "print", "args": "...", "returns": "void", "description": "Write Markdown as is"})))
                .chain(std::iter::once(json!({"name": "query", "args": "source: string, opts?: struct", "returns": "array", "description": "Rows from VSERV (see sources)"})))
                .collect::<Vec<_>>(),
            "sources": crate::page_query::SOURCES
                .iter()
                .map(|s| json!({"source": s.name, "filters": s.filters, "required": s.required, "fields": s.fields, "description": s.description}))
                .collect::<Vec<_>>(),
            "options": crate::page_query::COMMON_OPTIONS,
            "builtins": builtins(actionbook::Mode::Page),
        }),
        "builtins" => {
            json!({"topic": "builtins", "text": "Built-in functions of ActionBooks. ActionFlows have most of them plus book_* (see topic actionflow).", "builtins": builtins(actionbook::Mode::Book)})
        }
        _ => {
            json!({"topics": ["setup", "roles", "approval", "vgent", "incident", "function", "actionbook", "actionflow", "page", "builtins"], "hint": "call get_reference with one topic"})
        }
    }
}

/// `GET /api/reference` (topics) and `GET /api/reference/:topic`: the same text MCP serves, for the
/// Web UI Help screen and for agents that use the HTTP API.
pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/reference",
            routing::get(|a: Auth| async move {
                a.need("view")?;
                Ok::<_, ApiError>(Json(get("")))
            }),
        )
        .route(
            "/api/reference/:topic",
            routing::get(
                |axum::extract::State(s): axum::extract::State<Arc<State>>, a: Auth, Path(t): Path<String>| async move {
                    a.need("view")?;
                    Ok::<_, ApiError>(Json(if t == "roles" { roles(&s) } else { get(&t) }))
                },
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples in the reference must stay valid for the checks vserv runs.
    #[test]
    fn every_builtin_has_a_description() {
        for mode in [actionbook::Mode::Book, actionbook::Mode::Flow, actionbook::Mode::Page] {
            let documented: Vec<&str> = actionbook::builtin_docs(mode).iter().map(|d| d.name).collect();
            for n in actionbook::builtin_names(mode) {
                assert!(documented.contains(&n), "built-in {n} has no description");
            }
        }
    }

    #[test]
    fn examples_are_valid() {
        let fn_example = FUNCTION.split("\nExample:\n").nth(1).unwrap();
        let check = crate::content::check_function_file("disk", fn_example);
        assert!(check.valid, "{:?}", check.errors);
        let mut cat = actionbook::FunctionCatalog::new();
        cat.add_file("disk", fn_example).unwrap();
        let book = ACTIONBOOK.split("\n- Imported").next().unwrap().split_once("\n\n").unwrap().1;
        let script = actionbook::parse(book).unwrap();
        let diags = actionbook::validate(&script, &cat, actionbook::Mode::Book);
        assert!(diags.iter().all(|d| d.severity != actionbook::DiagLevel::Error), "{diags:?}");
        let flow = ACTIONFLOW.split("\n- book_run").next().unwrap().split_once("\n\n").unwrap().1;
        let script = actionbook::parse(flow).unwrap();
        let diags = actionbook::validate(&script, &actionbook::FunctionCatalog::new(), actionbook::Mode::Flow);
        assert!(diags.iter().all(|d| d.severity != actionbook::DiagLevel::Error), "{diags:?}");
        let page = PAGE.split("\nExample:\n\n").nth(1).unwrap().split("\n\n- Library pages").next().unwrap();
        let c = crate::pages::check(page, None);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
    }
}
