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
also works). Header tags: @name, @description, @param, @timeout, @children (not @title: the title is the
ACTION string).

/**
 * @name        = disk_report              (English, a-z 0-9 _ ; same as the saved name)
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

1. Hosts. vgent runs on each server and connects to vserv (port 7800). A person accepts each new host in the Web UI
   (Hosts). Check: every host you expect is accepted, none is left waiting. Mistake: accepting hosts you do not know.
2. What the hosts are, then action groups. An action group is OS + business: hosts that do the same work for the
   business on one OS (order-api-linux, billing-db-linux). Ask the person which host to look at first;
   match_library(host) reads its processes and packages and names the software it runs (VIRCA library add-ons).
   Say what the server seems to be and ask what it does for the business. Put it in an existing group for the
   same work, or create one named from that work plus the OS (create_action_group; it asks to deploy base: OS,
   processes, disks, network) and move the host there (set_host_config). Never name a group from software alone:
   software comes as add-ons on any group. Add tags such as env=prod (update_action_group); tags show in approval
   and notifications. Check: no host without a group, no OS mismatch. Mistake: one huge group, so every deploy
   reaches every host.
3. Who decides. Each person and token has one upper approver; the chain is what approval lines walk up. Have at
   least one person supervisor. Typical chain: ai_operator -> ai_supervisor -> person supervisor -> admin. Setup
   tokens propose this (propose_change: invite_user, upper_approver); an admin applies it in Settings -> Proposals.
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
   one each (os_check, nginx_check, ...). Run one once on one host as a test, with a purpose. The first run of a version is a new target, so a person approves it; they can mark it familiar.
6. Approval lines, in two parts. First group policies: ask which action groups need rules of their own, such as
   development groups whose people may run work up to major without waiting (start right away; critical always
   needs approval) or production databases that need a DBA. A group belongs to one policy, and a run uses a policy
   only when all its target hosts are in that policy's groups. Then the common rules for everything else (severity
   and familiarity): read get_reference(roles) and ask whether the defaults fit: new targets to a person, critical
   to an AI supervisor then a person, familiar work to the AI supervisor alone. Try cases with preview_approval_line,
   then save with set_approval_lines (or propose approval_lines when you cannot).
7. ActionFlows and schedules (optional). A flow coordinates ActionBooks across hosts; like a book, a run
   above the approval-free level needs an approval (deciding it reviews the content); a schedule repeats a run and
   is approved for its exact content.
8. Daily tokens. Setup tokens are temporary. The admin adds the people who will run VIRCA (Users, or apply an
   invite_user proposal). Each person then makes their own AI token in Account -> My AI tokens (for example
   operator); its upper approver is that person. An admin can also issue shared tokens in MCP, such as an
   ai-supervisor token that decides book and flow run approvals as an AI approver (function deploys stay with people).
9. AI for ActionBooks (optional). ai_ask / ai_struct need an LLM provider key (Anthropic, OpenAI or Gemini)
   set by the admin in VPILOT console -> AI settings.

How to lead: one step at a time, say what is done and what is next, ask before changing anything, hand the
person's steps to them with the exact Web UI place, and call get_setup_status again after each step."#;

const ACTIONFLOW: &str = r#"ActionFlow (.flow): runs on vserv and sends ActionBooks to hosts. Only built-in functions,
no imports. Like a book, a run above the approval-free level needs an approval; deciding it reviews the content.

/**
 * @name  = uptime_all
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
- At most flow.max.concurrent flow runs (vserv.conf, default 128, at most 512) run at once; a run over it
  is refused at once with max_flows_exceeded. Resumed @durable runs always resume.
- STEP "x" (lock = "name", wait = 60 | nowait = true, timeout = 120) { ... }: same options and messages
  as ActionBook STEPs. The lock name is shared by every flow run on this vserv. timeout stops book_wait,
  book_run and sleep inside the STEP at the deadline (books already started keep running on their hosts)
  and fails the STEP with step_timeout. Durable runs: neither is journaled; a resumed run takes the lock
  again when it re-enters the STEP, and the STEP's timeout counts again from the resume.
"#;

const PAGE: &str = r#"ActionPage (.page): a report template. Markdown with ActionBook code, run by VSERV (never on a host). It only reads: no shell or YAML functions, no STEP control (ok, done, report, handoff), no sleep, inspect or AI. A run needs only view and its result is visible to everyone with view. Save with save_page (page.write), check with validate_page, run with run_page, read with get_page_run.

Syntax
- {%@ ... %} header, first in the file, on its own lines: @name = a-z0-9_ (the page name), @title, @description, @timeout (seconds, 1-300, default 120), @tags = a, b, @param (one per input), // comments.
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
  @name  = runs_today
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

- Library pages (official, saved by VIRCA at start; save a copy under another @name to change one): daily_summary, book_report_digest (book, range, fields), flow_run_report (fw_exid), failures (range)."#;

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

const APPROVAL: &str = r#"How approval works. People and AI tokens follow the same rules, except that only a person
(Web UI) adds or widens a start-right-away policy or moves a host into its groups; tokens and the built-in AI
propose it instead.

1. Does a run need approval?
- Runs at or below the no-approval level (Settings -> Approval lines, approval.free.max) start right away.
- A group policy rule may say start right away (steps ["none"], up to major, never critical). It applies only
  when every target host is in that policy's action groups. It covers ActionBook runs, their schedules and
  handoffs; ActionFlows always use the common rules. Each such run is audited as run.no_approval.
- Anything else waits for an approval line.

2. Which line?
- If every target host is in the action groups of one group policy, its rules come first; the first match wins.
- Otherwise, or when no policy rule matches, the common rules decide (first match), then the default line.
- A rule matches on familiarity (new target, normal, familiar) and a severity range.
- Familiarity per book version and target group: new target = host registered recently (default 30 days) and
  not marked known, or this version never ran in the group; familiar = enough successful runs with no failure
  (default 10 in 30 days) or marked familiar by someone with approval.trust.

3. Who decides each step?
- Everyone has one upper approver; following them gives the approver chain. A line's steps walk up the
  requester's chain: next (the next approver up) or role:<name> (the first one up holding that role; skipped
  when an earlier step already has it).
- Inactive approvers, and approvers whose ceiling is below the severity, are passed over. An admin can fill any
  step and ends the line. When the chain runs out, the default approvers take the step.
- A delegate, named by an approver for a date range, stands in only for that approver's step.
- Nobody approves two steps of the same line. Deciding your own request needs self.decide and is recorded as
  self approved.

4. Deciding
- One approval per step; the run starts after the last step. A rejection at any step ends the request.
- Steps are fixed when the request is created; later changes to the chain or lines do not alter it.
- An approval holds only for the exact content requested.
- Function deploy requests use one step: the next approver who can decide.
- Try a case with preview_approval_line; see the current lines with get_approval_lines."#;

const ROLES: &str = "Three separate settings decide what happens to a request. \
(1) Roles: what someone may do. A role is a set of permissions plus a decision ceiling (the highest severity its \
holder may approve or deploy). People and MCP tokens hold one or more roles and follow exactly the same rules. \
(2) Approval lines: who decides, in which order. Everyone has at most one upper approver; following them gives a chain. \
Rules (severity range, familiarity) pick the steps: next (the next approver up the chain) or \
role:<name> (the first approver up the chain holding that role). Group policies come first: rules of their own for some \
action groups, used when every target host is in the policy's groups; only there a rule may start ActionBook runs right \
away (up to major, never critical), e.g. for development groups. Then the common rules, then the default line. Approvers who are inactive or below the severity \
are passed over; an admin ends the line; one approval per step; a rejection ends the request. \
(3) Familiarity: vserv judges each request from run history (new target, familiar or normal), and people with \
approval.trust can mark a host known or a version known or familiar. \
Accounts and tokens may be temporary: they stop working at their end time and approval lines pass over \
them; an ai-setup token is the admin's management token (temporary, usually 24 hours, extended when it ends; Getting started in the Web UI makes one): it sets up and manages hosts, groups, functions, automation, schedules, approval lines and notifications, and proposes other settings or account changes (propose_change) for a person to apply; it decides nothing. Always: deciding your own request needs self.decide; nobody approves two steps of one line; approvals hold only \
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
                v[&r.name] = json!(match (has, ceiling, r.decide_max.as_str()) {
                    (false, _, _) => String::new(),
                    (true, true, "") => "no ceiling".to_string(),
                    (true, true, m) => format!("up to {m}"),
                    (true, false, _) => "yes".to_string(),
                });
            }
            v
        })
        .collect();
    let lines = crate::lines::lines(s);
    json!({"topic": "roles", "text": ROLES, "role_names": roles.iter().map(|r| r.name.clone()).collect::<Vec<_>>(),
    "role_info": roles, "roles": rows,
    "approval": {
        "free_max": crate::approval::free_max(s).as_str(),
        "rules": lines.rules.iter().map(|r| json!({"when": crate::lines::describe(r), "steps": r.steps})).collect::<Vec<_>>(),
        "default_steps": lines.default_steps,
        "familiar": crate::lines::familiar_cfg(s),
        "default_approvers": crate::approvers::default_approvers(s),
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
            json!({"topics": ["setup", "roles", "approval", "vgent", "function", "actionbook", "actionflow", "page", "builtins"], "hint": "call get_reference with one topic"})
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
