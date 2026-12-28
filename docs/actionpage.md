# ActionPage

An ActionPage (`.page`) is a report template: Markdown with [ActionBook](https://virca.ai/docs/actionbook/) code in it. VSERV runs it, never a host, and it only reads. A run turns the template and its inputs into one Markdown document: tables, charts, number cards and callouts built from VIRCA's own records (runs, reports, flows, incidents, approvals, schedules).

What a page cannot do:

- run anything: no `book_run`, `book_start` or `book_wait`, no `import` and no host functions, no shell or YAML functions;
- control a run: no `ok`, `done`, `report`, `handoff` or `option`;
- wait, look at a host or call a model: no `sleep`, `inspect`, `ai_ask` or `ai_struct`.

It reads only through `query()`, with the permissions of the person or token that runs it.

## Syntax

```
{%@
  @title       = Runs today
  @description = ActionBook runs of today, per book.
  @tags        = runs, daily
  @timeout     = 60
  @param       = book: string, "ActionBook (empty = all)"
%}
{% let rows = query("book/runs", {window: "today", group_by: ["book"], agg: {runs: "count"}, sort: "-runs"}); %}
# Runs today

{%= table(rows, {columns: "book=ActionBook, runs:num0=Runs"}) %}
```

- **`{%@ ... %}`** is the header. It comes first in the file, on its own lines, and holds `//` comments and these keys:
  - `@title` and `@description`;
  - `@tags = a, b`;
  - `@timeout`: seconds, 1 to 300, default 120;
  - one `@param` per input.
- There is no `@name`: a page is named when it is saved. To change an official page, save a copy under another name.
- **`@param = <name>: <type>[ = <default>][, required][, min N][, max N][, "<label>"]`**. The types are:
  - `string`, `number`, `bool`;
  - `duration` (`24h`, `7d`);
  - `host`;
  - `enum(a|b|c)`.

  Read an input as `params.<name>`. `params.ws.name` (the server's name) and `params.ws.tz` (its time zone) are set too.
- **`{% code %}`** holds ActionBook statements: `let`, `if`, `for`, functions. A line with only a `{% %}` on it prints no newline.
- **`{%= expr %}`** prints a value, Markdown-escaped. Fragments from `table`, `chart`, `value` and `callout` pass through unescaped.
- Everything else is Markdown, printed as is. `` `inline code` ``, ```` ``` ```` fences and `\{%` stay text.
- `print(x, ...)` writes without escaping. Use `md_escape(v)` on data you print yourself.
- `fail("why")` stops the page with an error at that line. `log`, `info`, `warn` and `fatal` write to the run's log, which Action Logs searches.

## Data: `query(source, opts)`

`query` returns an array of row structs from one source.

| Source | Filters | Fields | Time column |
|---|---|---|---|
| `book/runs` | `book`, `host` (hostname or host id), `status`, `requester`, `fw_exid`, `err_code` | `br_exid`, `book`, `version`, `host`, `host_id`, `status`, `err_code`, `err_msg`, `requester`, `fw_exid`, `created`, `started`, `ended`, `duration` | `created` |
| `book/reports` | `book` (required), `host`, `status`, `step` | `br_exid`, `book`, `host`, `step`, `time`, plus the top-level keys of the `report()` data | `time` |
| `flow/runs` | `name`, `status`, `requester` | `fw_exid`, `name`, `version`, `status`, `error`, `summary`, `durable`, `books`, `requester`, `started`, `ended`, `duration` | `started` |
| `flow/run` | `fw_exid` (required), `kind` | rows tagged `kind`: `run`, `step`, `book`, `report`, `log` | none |
| `incidents` | `severity`, `opened`, `group_key` | `id`, `title`, `severity`, `count`, `opened`, `rules`, `group_key`, `created`, `actions` | `created` |
| `approvals` | `status`, `kind`, `name`, `approver`, `requester` | `id`, `kind`, `name`, `version`, `host`, `requester`, `via`, `approver`, `status`, `self_approved`, `created`, `decided`, `wait`, `target` | `created` |
| `schedules` | `name`, `kind`, `status` | `name`, `kind`, `target`, `cron`, `enabled`, `planned`, `fired`, `status`, `ref`, `detail`, `fails_in_row` | `fired` |

Notes on the sources:

- **`book/reports`** reads the `report(data)` lines of one ActionBook's runs from the run logs. It covers at most 31 days, 2,000 runs and 64 MB of logs; more is cut and marked truncated. The top-level keys of `data` become columns; use dot paths (`"result.size"`) for nested values.
- **`flow/run`** is one ActionFlow run in detail: the run row, its steps, the ActionBook runs it started, its `report()` data and its log lines. The time range does not apply.
- **`incidents`** needs `incident.view`. Without it the rows are left out and the call is marked filtered.
- **`approvals`**: `wait` is decided minus created (ms), and `target` is the `br_exid` or `fw_exid` once the run started.
- **`schedules`**: `status` is one of `started`, `skipped_overlap`, `skipped_misfire`, `flow_not_reviewed`, `owner_inactive`, `role_exceeded`, `ai_disabled`, `failed`.

Options that work on every source:

- **Time**: one of these, default `range: "24h"`; `range` or `window` cannot be mixed with `stime`/`etime`.
  - `range`: `"24h"`, `"7d"`, back from now;
  - `window`: `today`, `yesterday`, `this_week`, `last_week`, `this_month`, `last_month`, in server local time;
  - `stime`, `etime`: epoch ms.
- **Filters**: the source's filter options are equality tests; an array means any of them (`status: ["failed", "timeout"]`).
- **Grouping**:
  - `group_by: ["col", ...]`;
  - `agg: {name: "count" | "count(col=value)" | "count(col!=value)" | "sum(col)" | "avg(col)" | "min(col)" | "max(col)" | "p50(col)" | "p95(col)" | "p99(col)" | "distinct(col)"}`;
  - `bucket: "1h" | "1d"` adds a column `t`, the bucket start in ms; days start at local midnight.

  `agg` without `group_by` or `bucket` gives one row, also over no rows. `group_by` or `bucket` without `agg` counts rows.
- **Shape**:
  - `sort`: `"col"`, `"-col"` (descending), or several keys in an array;
  - `limit`: default 1,000, at most 10,000; more is cut and marked truncated;
  - `fields`: `["col", "data.nested", ...]`.

  Columns may be dot paths into nested values.

Limits:

- at most 50 queries and 100,000 rows per page;
- a document of at most 4 MB;
- at most 1,000 rows per table.

Source names and option names written as literals are checked when the page is saved. Every query is listed with the result ("Data used": source, options, rows, truncated, filtered, time).

## Output functions

- **`table(rows, {columns: "key:fmt=Label, ...", sort: "key desc", limit: N})`**: a Markdown table. `rows` is an array of structs, or one struct shown as key/value.
- **`chart(kind, rows, {x, y, series, title, unit, height, stack, keep})`**: a chart block.
  - Kinds: `line`, `area`, `bar`, `pie`, `number`, `scatter`, `treemap`, `status`.
  - Time charts use `x: "t"` from `bucket`.
- **`value(v, {label, fmt, delta, column})`**: a number card. An array uses its first row, and `column` picks the field.
- **`callout("info" | "warn" | "error", content)`**: an alert. The content may be an array of parts.
- **`fmt(v, spec)`**: formats one value with a spec, also used in `table` columns and `value`:
  - numbers: `num0`, `num1`, `num2`;
  - percentages: `pct0`, `pct1`;
  - `bytes`;
  - `dur`: from milliseconds;
  - times, from epoch ms in the server's time zone: `date`, `datetime`, `ago`.

## Permissions

| Permission | Allows |
|---|---|
| `page.view` | see templates and their results: the Reports screen, `list_pages`, `get_page`, `validate_page`, `get_page_run`, page runs in Action Logs |
| `page.run` | run a template; read-only, never sent for approval, audited `page.run` |
| `page.write` | save templates; Ask AI in the editor |
| `page.delete` | delete templates (Web UI only) |

The built-in roles hold them as follows:

- `viewer` holds `page.view`;
- `operator`, `ai-operator`, `supervisor`, `ai-supervisor` and `ai-setup` hold `page.view` and `page.run`;
- `operator` and `ai-setup` also write pages, and `operator` deletes them;
- `admin` holds everything.

See [Approvals and permissions](https://virca.ai/docs/approvals/#roles-and-permissions).

- **A run reads as its requester.** Each `query` uses the permissions of the person or token that started the run. A query on `incidents` returns rows only to a requester with `incident.view`.
- **Results that show incidents.** When one of a run's queries on `incidents` returned rows, the result shows incident data. Without `incident.view`, the run is still listed (title, status, inputs, the queries it made), but not its document, its download or its log. The screen says which permission it needs, and Action Logs skips its lines.
- **How many at once.** At most `page.max.concurrent` page runs (default 4) run at once on VSERV, refused over it with `max_pages_exceeded`. One requester may have at most `page.max.per_user` of them (default 2, at most `page.max.concurrent`), refused with `max_pages_per_user_exceeded`. Both are set in `vserv.conf`.

## Security notes

- A page reaches only what `query` serves, read with its requester's permissions. It has no host access, no shell, no files, no network and no model.
- A result is a stored document. Everyone with `page.view` can read it (incident results also need `incident.view`), and so can AI clients through MCP (`get_page_run`, `run_page` with `wait_sec`). Write templates with that audience in mind.
- `book/reports` reads what ActionBooks wrote with `report()`. Keep secrets and other sensitive values out of `report()` data, since a page can show them to everyone who reads reports.
- A run is audited as `page.run` (with the MCP call as `mcp.call`), and a cancel as `page.cancel`.

## Where pages live

- **Library pages** are official templates that VSERV saves at start: `daily_summary`, `book_report_digest` (`book`, `range`, `fields`), `flow_run_report` (`fw_exid`) and `failures` (`range`). Save a copy under another name to change one.
- **The Reports screen** (Operations → Reports) has two tabs:
  - Runs lists recent runs with their status;
  - Templates lists the pages, and you can run them.

  A report shows its inputs, the document, the queries it made (Data used) and its log, with Download .md and Print. A template opens in an editor with validation; while a run is going, Cancel stops it.
- **Ask AI in the editor** (`page.write`) drafts or revises a page from what you ask, explains a page or an error, and fixes the last validation error. It uses only the sources you may read, and VSERV validates the proposal before you apply it. See [Working with AI agents](https://virca.ai/docs/ai-agents/).
- **MCP tools**:
  - `list_pages`, `get_page`, `validate_page`, `get_page_run` (`page.view`);
  - `run_page` (`page.run`, with `wait_sec` up to 300 to wait for the result);
  - `save_page` (`page.write`).

  `get_reference` with topic `page` returns this reference with the full function and source lists.

## Example: `failures` (library)

```
{%@
  // SPDX-License-Identifier: Apache-2.0
  @title       = Failed and timed-out runs
  @description = ActionBook and ActionFlow runs that failed or timed out, by error code, ActionBook and host.
  @tags        = runs, failures
  @param       = range: duration = 24h, "Period"
%}
{%
let r = params.range;
let bad = ["failed", "timeout"];
let books = query("book/runs", {range: r, status: bad, sort: "-created", limit: 200});
let flows = query("flow/runs", {range: r, status: bad, sort: "-started", limit: 100});
%}
# Failed and timed-out runs, last {%= r %}

{%= value(len(books), {label: "ActionBook runs", fmt: "num0"}) %}
{%= value(len(flows), {label: "ActionFlow runs", fmt: "num0"}) %}

{% if len(books) == 0 && len(flows) == 0 { %}
{%= callout("info", "No run failed or timed out.") %}
{% } else { %}
## By error code

{%= table(query("book/runs", {range: r, status: bad, group_by: ["err_code"], agg: {runs: "count", books: "distinct(book)", hosts: "distinct(host)", last: "max(created)"}, sort: "-runs"}), {columns: "err_code=Code, runs:num0=Runs, books:num0=ActionBooks, hosts:num0=Hosts, last:datetime=Last"}) %}

## By ActionBook and host

{%= table(query("book/runs", {range: r, status: bad, group_by: ["book", "host"], agg: {runs: "count"}, sort: "-runs", limit: 50}), {columns: "book=ActionBook, host=Host, runs:num0=Runs"}) %}

## ActionBook runs

{%= table(books, {columns: "created:datetime=Time, book=ActionBook, host=Host, status=Status, err_code=Code, err_msg=Message, br_exid=Run", limit: 100}) %}

## ActionFlow runs

{%= table(flows, {columns: "started:datetime=Started, name=ActionFlow, status=Status, error=Error, fw_exid=Run"}) %}
{% } %}
```

The page takes one input, a period (`range`, default `24h`). It reads the failed and timed-out runs once, then:

1. shows two number cards;
2. prints a callout when there is nothing to report;
3. otherwise groups the ActionBook runs by error code and by book and host;
4. ends with the run lists.
