# ActionBook

ActionBook is the language VIRCA runs on your servers. It is a small scripting language built for one job: letting people **and AI** write operations procedures that are safe to review, safe to approve and safe to run.

Everything that VIRCA executes on a host is an ActionBook. Functions are its vocabulary, ActionFlows coordinate several of them, and approvals, schedules, incidents and Asks all end in an ActionBook run.

- [Why a language?](#why-a-language)
- [The model: functions and scripts](#the-model-functions-and-scripts)
- [A first ActionBook](#a-first-actionbook)
- [File structure](#file-structure)
- [Steps, results and rollback](#steps-results-and-rollback)
- [Values and variables](#values-and-variables)
- [Operators and truthiness](#operators-and-truthiness)
- [Control flow](#control-flow)
- [Parameters](#parameters)
- [Reports and logs](#reports-and-logs)
- [Host inspection](#host-inspection)
- [AI inside a book](#ai-inside-a-book)
- [Handing off to another book](#handing-off-to-another-book)
- [Function files](#function-files)
- [ActionFlows](#actionflows)
- [Validation, severity and approval](#validation-severity-and-approval)
- [How a run works](#how-a-run-works)
- [Patterns](#patterns)
- [Built-in function reference](#built-in-function-reference)
- [Keywords](#keywords)

## Why a language?

The obvious way to let an AI fix a server is to give it a shell. Ask it to "free up disk space" and it may well run:

```sh
rm -rf /var/log/*
kill -9 $(pgrep java)
```

| Problem | What goes wrong with raw shell |
|---|---|
| Unpredictable | Nobody can tell in advance what a generated command touches |
| Irreversible | `rm` and `kill` cannot be undone |
| Untraceable | No record of who ran what, why, and what happened |
| Over-privileged | The AI holds the same access as a root shell |
| Unreviewable | A long pipeline is hard for a person to approve with confidence |

What operations automation needs instead:

- **Safety**: only allowed operations can run.
- **Predictability**: the same script does the same thing every time.
- **Traceability**: every run, step and result is recorded.
- **Verifiability**: a script can be checked and reviewed *before* it runs.
- **AI-friendliness**: simple, familiar syntax that a model writes correctly and a person reads quickly.

ActionBook is that layer. An AI writes `.book` scripts; the interpreter only lets them call functions that people defined, reviewed and deployed.

## The model: functions and scripts

ActionBook separates **what** can be done from **how** it is combined.

| | Function file (YAML) | ActionBook (`.book`) |
|---|---|---|
| Answers | *what* can be done on a host | *how* to combine it for a task |
| Contains | a shell command, typed arguments, output parsing, a severity | steps, conditions, loops, error handling, reports |
| Written by | operators who know the system (often with AI help) | AI or people, for each task |
| Gate | reviewed and deployed per Action Group | validated on save, approved per run by severity |

This split is the core safety property:

1. **A book cannot run arbitrary commands.** There is no `exec` or `shell` built-in. The only way to touch the host is to call a deployed function.
2. **Functions are checked building blocks.** Arguments are typed (`number`, `path` with `basedir`, `identifier`, …) and escaped before the command runs, so a book cannot inject shell syntax.
3. **Risk is declared once and reused.** Each function carries a severity. A book's severity is the highest severity it calls, which is what approval uses.
4. **Reuse is natural.** One `nginx_status` function serves every book that needs it, so behaviour stays consistent.

## A first ActionBook

```js
/**
 * @description = Mounted filesystems above a usage threshold. Read-only.
 * @param       = threshold: number, optional, "Usage % to report"
 * @timeout     = 120
 */
import disk;

ACTION "Disk report" {
  STEP "check" {
    let rows = disk_usage_list(param("threshold", 80));
    for r in rows {
      report({mount: r.mount_point, used_pct: r.used_pct});
    }
    report({count: len(rows)});
    ok("checked");
  }
}
```

- The header says who the book is: name, description, parameters and time limit.
- `import disk;` makes the functions in the `disk` function file available.
- `ACTION` is the book; `STEP`s are its stages.
- `disk_usage_list` is a function from `disk`, called by its bare name.
- `report()` sends structured results back; `ok()` ends the step successfully.

## File structure

### Header

A book starts with one or more `/** ... */` blocks of `@key = value` tags.

| Tag | Meaning |
|---|---|
| `@description` | Summary on the first line; following lines continue it until the next tag. |

There is no `@name`: a book, flow or ActionPage is called by the name it is saved under (schedules, flows, handoff, incident rules and reports use that name). A leftover `@name` only gives the warning "@name is not used: the name is set when saving". To change an official page, save a copy under another name.
| `@param` | One parameter per line: `name: type[ = default][, required][, min N][, max N][, "label"]`. Types: `string`, `number`, `bool`, `duration`, `host`, `hosts`, `enum(a\|b\|c)`. |
| `@timeout` | Time limit for a run, in seconds. |
| `@durable` | ActionFlow only: `true` makes a flow run survive a VSERV restart (see [Durable flows](how-it-works.md#durable-flows)). |
| `@children` | Books this one may `handoff()` to: `name: "why", other: "why"`. |
| `@labels` | Free labels such as `test, experimental`. Books labeled `test` or `experimental`, or with `@notify = mine`, are trial work: their notifications go only to the author. |

Any other `@key` is kept and can be read with `meta("key")`. When the same key appears twice, the later one wins. There is no title tag: the title is the string after `ACTION`.

### Imports

```js
import process;
import service;
```

Each import names a function file. Every function you call must come from an imported file, and every imported file must be deployed to the Action Group the book runs in. VIRCA Action Server (VSERV) refuses to save a book that imports a file no group has.

### ACTION and STEP

```js
ACTION "Server check" {
  STEP "processes" {
    ok();
  }
  STEP "ports" {
    ok();
  }
}
```

- One `ACTION` per file. Its string is the human-readable title.
- `STEP`s run in order. A book without steps also works, for very small scripts.
- `ACTION`, `STEP` and `ROLLBACK` are case-insensitive. Statements end with `;`. Comments are `// line` and `/* block */`.

## Steps, results and rollback

### Ending a step

| Call | Effect |
|---|---|
| `ok([msg])` | The step succeeds; the next step starts. Reaching the end of a step is also success. |
| `fail([msg])` | The step fails; the whole book fails and rollbacks run. |
| `done([msg])` | The book ends successfully now; remaining steps are skipped (no rollback). |

A failing function call (non-zero exit, rejected argument) also fails the step, with that error as the message.

### Rollback

A step can carry a `rollback` block that undoes its work when the book fails:

```js
import webops;

ACTION "Change and verify" {
  STEP "reload" {
    nginx_reload();
    ok("reloaded");
  } rollback {
    warn("reload is being undone");
    nginx_reload();
  }

  STEP "verify" {
    if nginx_status() != "active" {
      fail("nginx is not active after reload");
    }
    ok("verified");
  }
}
```

### Cascade rollback

When a step fails, its own rollback runs, then the rollbacks of the steps that already **succeeded**, in **reverse order**:

```
step1 ok → step2 ok → step3 fail
                        └─ rollback3 → rollback2 → rollback1 → book ends as failed
```

Reverse order is deliberate: like a transaction, later changes usually depend on earlier ones, so they are undone first. Each rollback runs with the variables of its own step.

## Values and variables

| Type | Examples |
|---|---|
| number | `42`, `3.14` |
| string | `"web-01"`, escapes `\n` `\t` `\"` `\\` |
| bool | `true`, `false` |
| null | `null` |
| array | `[1, 2, 3]`, `["a", 1, true]` |
| struct | `{name: "web", port: 80}`, `{"Used %": 91}` (`:` or `=` between key and value) |

Multi-line text uses a text block, handy for AI prompts:

```js
let prompt = """
    You are triaging a host.
    Decide whether the alert is real.
    """;
```

The common indentation is removed, and there is no interpolation.

**Variables**

```js
let x;            // null
let y = 100;
x = 200;
let rows = [];
rows[len(rows)] = "append";   // writing past the end grows the array
let s = {};
s.disk.root = 91;             // missing levels are created: {disk: {root: 91}}
```

- A `let` at ACTION level is visible in every step and rollback. A `let` inside a STEP belongs to that step (and its rollback). `if` and `for` do not open a scope.
- **Reads never fail on missing data.** `s.a.b`, `rows[9]` and an unknown variable are `null`. This makes it safe to probe command output that may be incomplete.
- Writing into a value of the wrong type (a field on a number) fails the step with a clear message.
- Structs keep their key order, which is also the order of reports and JSON output.

## Operators and truthiness

| Kind | Operators |
|---|---|
| Arithmetic | `+ - * / %` |
| Comparison | `== != < > <= >=` |
| Logical | `&& \|\|` (short-circuit), `!` |
| Ternary | `cond ? a : b` |

- `+` adds only two numbers; anything else concatenates: `"CPU " + 94 + "%"`.
- `- * / %` and `< > <= >=` treat numeric strings as numbers (`"94" > 90` is true). Division by zero gives `0`.
- `==` across types compares text: `1 == "1"` is true.
- Comparisons do not chain: write `a < b && b < c`.

**False values**: `null`, `false`, `0`, `""`, `"false"`, `[]`, `{}`. Everything else is true.

## Control flow

```js
let cpu = 75;
if cpu > 90 {
  fatal("CPU critical: " + cpu + "%");
} else if cpu > 70 {
  warn("CPU high: " + cpu + "%");
} else {
  info("CPU normal");
}
```

```js
let items = ["a", "b", "c"];
for v in items { log(v); }                 // values
for i, v in items { log(i + ": " + v); }   // index and value
let cfg = {port: 80, tls: true};
for k, v in cfg { log(k + "=" + v); }      // struct keys and values, in order
let n = 0;
for n < 3 { n = n + 1; }                   // while-style
for v in items { if v == "b" { break; } }
```

## Parameters

Parameters come from the run request: the Web UI, `execute(..., params)` over MCP, a schedule, or an ActionFlow calling the book.

```js
/**
 * @param = service: string, required, "Service name"
 * @param = verbose: bool = false
 */
ACTION "Service check" {
  let name = param("service");
  let verbose = param("verbose", false);
  if has_param("dry_run") {
    log("dry run");
  }
  report({service: name, verbose: verbose, all: params()});
}
```

Declaring parameters in the header lets the Web UI build a form and lets VSERV check them before the run.

## Reports and logs

A run produces three things:

| Output | Made with | Read by |
|---|---|---|
| **Result** | `ok` / `fail` / `done` | everyone: did it work? |
| **Report** | `report(data)` | people and AI: the structured answer, per step |
| **Log** | `log`, `info`, `warn`, `fatal` | debugging: what happened, line by line |

```js
STEP "summary" {
  report({host: "web-01", cpu_pct: 33.3, over_threshold: ["/data"]});
  info("summary sent");
}
```

- Each `report()` call is stored with its step. Empty values (`null`, `""`, `[]`, `{}`) are not sent.
- Put what a person or an AI needs to decide into reports, not into log lines. MCP clients read them with `get_execution_report`.
- `fatal()` only logs; it does not stop the step. Use `fail()` to stop.

## Host inspection

`inspect(section, [opts])` reads the host directly, without a function file. It is read-only, needs no root, and never changes anything.

| Section | Data |
|---|---|
| `system` | `host` (hostname, uptime, boot time), `os`, `cpu` (model, cores, usage, load), `memory`, `disks`, `network`, `limits` (open files, processes), `time` (now, timezone) |
| `processes` | pid, ppid, user, cmd, args (secrets masked), start time, state, CPU time, memory % and RSS, threads, open file count (Linux) |
| `ports` | listening TCP and bound UDP sockets: proto, local address and port, pid, process |
| `containers` | Docker or Podman containers: name, image, status, ports, labels |
| `mounts` | mounted filesystems with usage %, inodes, read-only and network flags, and `/etc/fstab` entries that are not mounted |
| `accounts` | users with a login shell, uid 0 users, members of sudo / wheel / admin (Linux, macOS; `/etc/shadow` is never read) |
| `network_conf` | `/etc/hosts`, name servers and search domains, default route, interfaces |
| `process` | one process in depth (`opts.pid`): exe, args, cwd, memory, CPU, I/O, open files (Linux), listening ports, parent and children, container id (Linux), Java jar / main class and heap options |

Options (all optional): `timeout` (seconds, default 10, max 60), `limit` (list items; processes keep the 500 largest by memory, ports 1000), `filter` (case-insensitive substring: processes by command, ports by process name, containers by name or image), `parts` (system blocks to read, for example `["host", "os", "cpu", "memory"]`), `pid` (process), `mask` (default `true`: hide secrets in command lines).

Every call returns the same shape:

```
{section, status, ms, count, total, truncated, error, data}
```

`status` is `ok`, `timeout`, `unsupported` (for example no Docker on the host, or accounts on Windows), `unknown` (no such section) or `error`. **A section that cannot be read does not fail the step**, so an inspection book keeps collecting; check `status` when it matters. A list section that finds nothing returns `data: null`, and `report()` skips empty values, so `report(inspect("containers"))` reports only when there is something.

```js
STEP "listening ports" {
  report(inspect("ports"));
}
STEP "java processes" {
  let r = inspect("processes", {filter: "java", limit: 50});
  if r.status != "ok" {
    warn("processes: " + r.status + " " + r.error);
  }
  report(r);
}
```

The sections VSERV itself uses for `inspect_host` (`usage`, `filesystem`, `nic`, `process.list`, `package.list`) are accepted too, with the same result shape.

## AI inside a book

Two optional built-ins ask a language model from inside a book:

| Function | Returns |
|---|---|
| `ai_ask(prompt, [opts])` | trimmed text |
| `ai_struct(prompt, [opts])` | a parsed struct or array (JSON only) |

`opts`: `system` (system prompt), `schema` (`ai_struct` only: a JSON Schema the answer must match), `max_tokens`, `tier` (`"fast"` or `"strong"`), `profile` (name of an admin-defined model profile).

```js
STEP "classify" {
  let lines = ["OOM killer: killed java", "disk full on /data"];
  let r = ai_struct("Classify these log lines by root cause: " + json_str(lines), {
    schema: {type: "object", properties: {category: {type: "string", enum: ["oom", "disk", "network", "other"]}}, required: ["category"]}
  });
  report({category: r.category});
  if r.category == "disk" {
    warn("disk problem suspected");
  }
}
```

- The call goes **through VSERV to VPILOT** (which holds the keys), using the provider and model profiles configured in **VPILOT console → AI settings** (Anthropic, OpenAI-compatible or loopback, or Gemini). Books cannot pass arbitrary model IDs (`opts.model` is ignored), but can select an admin-configured `profile` or `tier` (`"fast"` by default).
- Each run may make at most `llm.max_calls_per_run` calls. Every call is audited.
- Any failure (no key, timeout, invalid JSON) fails the step; it never returns `null`.
- **Never pass an AI answer into a function as an argument or a command.** Compare it against values you expect and branch, as above.

## Handing off to another book

`handoff(book, [params])` ends the current book **successfully** and asks VSERV to run another book next, on the same host. Use it to split "find out" from "fix": a read-only triage book decides, and only the fix it chose runs.

```js
/**
 * @description = Find the process behind high CPU, then hand off to the fix.
 * @children    = restart_worker: "the worker is stuck", rotate_logs: "logging is spinning"
 */
ACTION "CPU triage" {
  STEP "find" {
    let r = inspect("processes", {filter: "worker", limit: 1});
    if r.count == 0 {
      done("no worker running");
    }
    handoff("restart_worker", {pid: str(r.data[0].pid)});
  }
}
```

- **Declare targets** in the header: `@children = name: "why", other: "why"`. VSERV runs only declared targets, and the validator warns when a `handoff()` names a book that is not declared.
- The next book runs for **the same requester under the same rules**: at or below the requester's level for the host's action group it starts at once; above it, an approval request is created ("handoff from cpu_triage (run …)") and the book waits for its approver like any other run. A book started by a schedule or an incident action (and the AI those start) hands off **unattended**: above the Run-as level the next book is refused and the chain stops, never sent for approval.
- `params` become the next book's parameters (values are passed as text).
- `handoff()` must be the last statement of its block, cannot be used inside `rollback`, and cannot target the book itself. Remaining steps are skipped and no rollback runs.
- A chain may hand off at most 5 times. Handoffs inside an ActionFlow are not followed: the flow calls the next book itself.
- What happened is recorded on the first run (`result.handoff.next`: `started` with the new run id, `pending_approval` with the approval id, or `refused` with the reason), the new run records `handoff_from`, and every hop is in the audit log (`exec.handoff`).

## Function files

A function file is YAML. Its name (without `.yaml`) is the import name, and it has one variant per OS (`linux`, `darwin`, `windows`).

```yaml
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
```

| Key | Meaning |
|---|---|
| `description` | what it does |
| `type` | `shell` |
| `severity` | `normal`, `minor`, `warning`, `major`, `critical` |
| `timeout` | seconds; the whole process group is killed after it |
| `user` | optional OS user to run as (VGENT must run as root for this) |
| `args` | positional arguments, each with `name`, `type`, `required`, `default` |
| `command` | the command; `{{arg}}` is replaced by the checked, escaped value |
| `parser` | how stdout becomes a value (below) |
| `returns` | `string`, `number`, `bool`, `array`, `struct` |
| `env` (file level) | environment variables for every function in the file |

**Argument types** are checked before anything runs. A rejected argument fails the call; it never becomes an empty value.

| Type | Accepts |
|---|---|
| `number` | unsigned numbers only |
| `bool` | `true`/`false` (also `1/0`, `yes/no`) |
| `identifier` | letters, digits, `_ - .` |
| `filename` | no `/`, `\` or `..`; shell characters escaped |
| `path` | no `..`; with `basedir` it must stay under those directories; `deny` refuses substrings |
| `string` | shell characters escaped |

**Parsers**

| Parser | Result |
|---|---|
| (none) | stdout as a string |
| `single_value` | one number, bool or string |
| `space_separated` | one struct from whitespace-separated fields (`fields` + `index`; `max_fields` keeps the rest in the last field) |
| `line_separated` | one item per line; with `fields`, each line is split by `line_parser` (`space_separated`, `colon_separated`, `equals_separated`) into a struct |

**How a command runs**: `bash -c` on Linux and macOS, PowerShell on Windows. Only stdout is parsed. A non-zero exit fails the call, so handle expected failures in the command (`cmd || true`).

**Severity guidance**: read-only is `normal`; anything that changes the host is `warning` or above; destructive or hard-to-undo is `critical`. Keep functions small: one function that both reads and restarts always carries the higher severity.

## ActionFlows

An ActionFlow (`.flow`) uses the same language but runs **on VSERV**, sending ActionBooks to hosts. It has no imports; instead it has `book_*` built-ins.

```js
/**
 * @description = Runs os_check on each host and summarises.
 * @param       = hosts: hosts, required, "Hosts"
 */
ACTION "Uptime on hosts" {
  STEP "run" {
    let lines = [];
    for h in params.hosts {
      let r = book_run(h, "os_check");
      arr_add(lines, r.hostname + ": " + (r.ok ? "ok" : "failed " + r.err_msg));
    }
    report({checked: len(lines), hosts: lines});
    ok();
  }
}
```

| Function | Does |
|---|---|
| `book_run(host, "book", [params], [timeout_sec])` | start a book and wait; returns `{ok, status, hostname, vid, reports, err_code, err_msg}` |
| `book_start(host, "book", [params])` | start without waiting; returns a handle |
| `book_wait(handle, [timeout_sec])` | wait for a started book |
| `book_status(handle)` | current state, without waiting |
| `book_cancel(handle)` | cancel a started book |

- Book names must be **string literals**, so VSERV always knows a flow's dependencies, its severity (the highest of its books) and which versions to pin when it is approved.
- A `hosts` parameter accepts host names, IDs or conditions such as `group:web-prod&active:true`.
- A flow needs a review bound to its content hash before it can run.
- `@durable = true` makes a flow run continue after a VSERV restart instead of failing; see [Durable flows](how-it-works.md#durable-flows).

## Validation, severity and approval

Every save runs the validator and stores its errors and warnings with the version. A book with errors is saved as **invalid** and refused when someone tries to run it; the one error that stops the save is importing a function file that no Action Group has deployed.

It checks, among other things:

- syntax, with the line and column of the first error;
- that every called function exists in an imported file, and built-ins get the right number of arguments;
- that `done()` and `handoff()` are the last statement of their block, and a book does not hand off to itself;
- in flows, that book names are literals and refer to existing books.

The result also gives the book's **severity**, the highest of the functions it calls. That severity drives approval: at or below the requester's role level for the target's action group a run starts at once; above it, the run waits for one approver up the requester's chain. See [Approvals and permissions](approvals.md).

AI tools validate before saving with `validate_actionbook` and `validate_actionflow`, and read the full reference with `get_reference("actionbook")`.

## How a run works

```
execute(book, host, purpose)
   │
   ├─ VSERV: version, severity, requester's level ──▶ wait for an approver if above it
   │
   ├─ VSERV signs exec.start (book source, params, expected library hash)
   │
   ├─ VGENT: verify the signature, compare the hashes of the imported function files
   │         └─ mismatch → refused (lib_mismatch)
   │
   ├─ VGENT runs the interpreter: steps, function calls (escaped, with timeouts), reports, logs
   │
   └─ events stream back to VSERV: result, reports per step, log
```

- The run is bound to the approved version: editing the book creates a new version and never changes a run that was already approved.
- The `@timeout` (or the run's own limit) stops the whole book; each function call has its own timeout too.
- Results and logs are stored on VSERV and searchable from the Web UI (Runs, Logs) and MCP (`search_action_logs`).

## Patterns

### Investigate, then act

Keep reading and changing in separate books. A read-only `normal` book runs at once and can be used freely, including by an AI during incidents. The book that changes something carries a higher severity and waits for approval.

```js
/**
 * @description = Why is CPU high? Read-only.
 */
ACTION "CPU investigation" {
  STEP "usage" {
    report(inspect("system", {parts: ["cpu", "memory"]}).data);
  }
  STEP "top processes" {
    report(inspect("processes", {limit: 10}));
  }
}
```

### Check, change, verify

```js
import webops;

ACTION "Safe reload" {
  STEP "pre-check" {
    if nginx_status() != "active" {
      fail("nginx is not running; not reloading");
    }
  }
  STEP "reload" {
    report({reload: nginx_reload()});
  } rollback {
    warn("reload failed verification");
  }
  STEP "verify" {
    let after = nginx_status();
    report({after: after});
    if after != "active" {
      fail("nginx is not active after reload");
    }
    ok("reloaded and verified");
  }
}
```

### Early exit

```js
import webops;

ACTION "Restart if needed" {
  STEP "check" {
    if nginx_status() == "active" {
      done("already healthy, nothing to do");
    }
  }
  STEP "fix" {
    nginx_reload();
    ok("reloaded");
  }
}
```

### Tips for AI-written books

- Read the reference first (`get_reference`), validate before saving, and fix every warning you can.
- Prefer the library's existing functions; file a function request instead of working around a missing function.
- One book, one purpose. Name steps after what they establish ("listening ports", not "step 2").
- Report decisions and evidence, not raw dumps: a person approving the next step reads the report.
- Write the `purpose` of every run in plain words; it appears on the approval card.

## Built-in function reference

Built-ins are always available, without an import. Functions marked *in place* change their first argument.

**Flow and logging**

| Function | Description |
|---|---|
| `log(...)`, `info(msg)`, `warn(msg)`, `fatal(msg)` | log lines (`fatal` does not stop the step) |
| `report(data)` | structured result for this step |
| `ok([msg])`, `fail([msg])`, `done([msg])` | end the step / the book |
| `handoff(book, [params])` | end the book and run `book` next on the same host |
| `option({timeout})` | runtime options |
| `sleep(ms)` | wait |

**Types and parameters**

| Function | Description |
|---|---|
| `len(v)`, `str(v)`, `num(v)`, `type(v)` | length, conversions, type name |
| `is_none` `is_null` `is_bool` `is_number` `is_string` `is_array` `is_struct` | type checks (`is_none`: null or empty) |
| `first(v)`, `last(v)` | first / last element |
| `param(name, [default])`, `has_param(name)`, `params()` | run parameters |
| `meta(key)` | a header tag value |

**Arrays**

| Function | Description |
|---|---|
| `arr_contains` `arr_find` `arr_find_last` `arr_filter` `arr_count` `arr_index` | substring search over items |
| `arr_add(arr, v)`, `arr_add_all(arr, other)`, `arr_remove(arr, i)` | *in place* |
| `arr_sort(arr, [key], [desc])`, `arr_reverse(arr)`, `arr_unique(arr, [key])` | *in place* |
| `arr_where(arr, key, op, value)`, `arr_find_where(...)` | filter by field: `== != > >= < <= contains in` |
| `arr_pluck(arr, key)`, `arr_slice(arr, start, [end])`, `arr_group(arr, key)` | new arrays / structs |
| `arr_max(arr, [key])`, `arr_min(arr, [key])` | largest / smallest |
| `arr_copy(arr)`, `arr_deep_copy(arr)` | copies |

**Strings**

`str_contains` `str_starts_with` `str_ends_with` `str_index_of` `str_replace` `str_replace_all` `str_split` `str_join` `str_trim` `str_lower` `str_upper` `str_substr(s, start, [len])` `str_match(s, regex)`

**Math**

`abs` `min(a, b)` `max(a, b)` `round(v, [digits])` `ceil` `floor` `clamp(v, lo, hi)` `avg(arr)` `sum(arr)` `pct(part, total)`

**Time**

`now()` (epoch ms) `now_sec()` `format_time(epoch_ms, [fmt])` `elapsed(start_ms)`

**Structs**

| Function | Description |
|---|---|
| `struct_get(s, key, [default])`, `struct_has(s, key)` | read |
| `struct_keys(s)`, `struct_values(s)` | keys / values in order |
| `struct_set(s, key, v)`, `struct_del(s, key)` | *in place* |
| `struct_merge(a, b)` | new struct, `b` wins |
| `struct_copy(s)`, `struct_deep_copy(s)` | copies |

Older names `get`, `has_key`, `set`, `merge`, `keys`, `values` still work.

**Data formats**

`json_parse` `json_str` `json_pretty` `json_get(v, "a.b.c")` `yaml_parse` `yaml_str` `properties_parse` `properties_str` `xml_parse` `xml_str` `xml_get(v, xpath)`

**Host and AI** (books only): `inspect(section, [opts])`, `ai_ask(prompt, [opts])`, `ai_struct(prompt, [opts])`

**ActionFlow only**: `book_run` `book_start` `book_wait` `book_status` `book_cancel`

The complete list with argument types is served by VSERV: Help → Built-in functions, or `get_reference("builtins")` over MCP.

## Keywords

```
ACTION  STEP  ROLLBACK  import  let  if  else  for  in  break
true  false  null  this  parent
```

Reserved words cannot be variable names or bare struct keys (`{"in": 1}` works, `{in: 1}` does not). Inside a step, `this.name` is the step title and `parent.name` is the ACTION title.
