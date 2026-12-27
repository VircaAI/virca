# Approvals and permissions

Two separate questions decide whether something happens:

- **Role**: *what* may this user do? (write, run, decide, manage)
- **Approval line**: *who* decides this user's requests, and in what order?

They are configured separately, and they apply to people and AI tokens in the same way, with one exception: only a person, in the Web UI, adds or widens what starts right away (below). An approver is whoever the line names: a person, or a token (for example an `ai-supervisor` token set as someone's upper approver) that holds the deciding permission and a high enough ceiling. Deciding one's own request also needs `self.decide`, for a token as for a person: see [Self-decision](#self-decision).

## Roles and permissions

Permissions come from a closed catalog. Unknown permissions are refused on save, so a role can never seem to grant something the server does not check.

| Role | Typical holder | Can |
|---|---|---|
| `viewer` | anyone | see hosts, runs, reports, logs |
| `operator` / `ai-operator` | daily users and their AI | write books, run them, file function requests, request deploys; `operator` also accepts hosts in the Web UI |
| `supervisor` | team leads | decide approvals and deploys up to `major`, review flows, manage groups and notifications; they do not write or run books themselves |
| `ai-supervisor` | the AI approver | `view`, `flow.review`, `run.approve` up to `major`: as the AI approver it decides run approvals routed to it (never its own; people decide schedule approvals on the Schedules screen); it can review flows only when a person uses the token over MCP (`review_actionflow`); function deploys and function requests stay with people |
| `ai-setup` | the admin's setup AI | guide installation: groups, library, approval lines, proposals |
| `admin` | administrators | everything, including users, tokens and settings |

- **Decision ceiling**: a deciding permission carries the highest severity its holder may decide.
- **No escalation**: you can only grant permissions you hold yourself.
- **Allow-list**: when a new release adds permissions, custom roles do not get them automatically.
- Account and token management, settings changes, host acceptance (`host.accept`), reading the audit and program logs, and deleting ActionBooks and pages stay on the Web UI: MCP has no tool for them, even when the token's role holds the permission. An AI can only **propose** a change (`propose_change`), and an admin applies it.

## When a run needs approval

| Outcome | Condition |
|---|---|
| Run now | severity ≤ the no-approval limit (`approval.free.max`, default `minor`, at most `warning`) and the requester has `run.execute` |
| Run now | its action groups' **group policy** says start right away (below) |
| Wait for approval | anything else |

## Approval lines

### Upper approvers

Every user and token has at most one **upper approver**, and may have none. A token created with the setup role (`ai-setup`) gets the person who created it as its upper approver, and nobody can change that while the token holds the role. Giving the role to an existing token later does not set it: the token keeps the upper approver it already had (or none), now fixed the same way, until the role is removed. Following them forms a chain, for example:

```
ai-op ──▶ ai-sup ──▶ kim (supervisor) ──▶ admin
```

If the chain ends, or nobody in it qualifies, the request goes to the **default approvers** (Settings, by default every admin). An admin in the chain always ends it.

### Stages

An approval line is a list of stages. There are only two kinds:

| Stage | Means |
|---|---|
| `next` | the next approver up the chain |
| `role:<role>` | the first approver up the chain with that role (skipped if the previous stage's approver already has it) |

Walking up the chain skips approvers who are inactive or whose ceiling is below the severity. Each stage is decided by one approver or their **delegate** (set by the approver in Account → Delegate while away for a date range; a delegate stands in only for that approver's stage). Anyone rejecting ends the request. The stages are fixed when the request is created, so later org changes do not alter pending requests.

### Choosing the line: group policies, then common rules

Everything is set in **Admin → Approvals setup → Approval lines** (`#lines`), in two parts:

```
run request (ActionBook, target hosts)
   │
   ├─ 1. Group policies: the first policy whose action groups contain every target host
   │        its rules, top to bottom
   │
   └─ 2. Common rules, top to bottom → the default line
```

- **Group policies** give some action groups rules of their own. A policy names one or more action groups (an action group belongs to at most one policy) and has its own rules.
- **Common rules** apply to every run that no group policy decided.
- Each rule matches on a **severity range** and **familiarity**, and has a **result**: an **approval line** (steps picked from `next approver` and `first with <role>`), or, in a group policy only, **start right away**.
- **Start right away is a person's decision.** A token with `lines.manage` (the setup AI) can edit approval steps and remove a start-right-away policy, but it cannot add one or change one (more groups, a higher ceiling, fewer rules in front of it). It proposes the change and a person confirms it in Settings → Proposals. For the same reason a token cannot move a host into a group that such a policy covers (a person moves it in Hosts), or change the familiarity settings while such a policy has a familiarity rule at or before its start-right-away rule. The built-in AI (an AI thread acting with its owner's permissions, an Ask or the incident AI) is refused the same way, even when its owner is an admin.
- If a group policy has no matching rule for a run, the common rules decide.

The default common rules:

| Condition | Approval line |
|---|---|
| new target | `role:supervisor` (someone with the supervisor role looks first) |
| critical or above | `next` → `role:supervisor` |
| familiar | `next` |
| otherwise (default line) | `next` → `role:supervisor` |

**Familiarity** is computed per book version and target group:

- **new target**: the host joined less than 30 days ago, or this version never ran in this group.
- **familiar**: this version succeeded at least 10 times in this group in the last 30 days with no failures, or a supervisor marked it familiar.

### Group policy examples

| Group policy | Action groups | Rules |
|---|---|---|
| Development servers | `dev-api`, `dev-web`, `dev-batch` | up to `major` → **start right away** |
| Production databases | `prod-db` | any severity → `first with dba` → `first with supervisor` |

![Admin → Approvals setup → Approval lines: group policies above the common rules](images/approval-lines.png)

With these, a restart on `dev-api-01` starts at once, a query kill on `prod-db-01` goes to a DBA and then a supervisor, and anything on other groups follows the common rules.

**Start right away** has limits:

- Only inside a group policy, so it always names the action groups it covers.
- It needs an upper severity of at most **major**. **Critical always needs approval**: an approval rule of the same group policy that matches critical decides its line first, otherwise the common rules do.
- It applies only when **every** target host is in the policy's groups. A run that also touches another group uses the common rules.
- It covers ActionBook runs, schedules and handoffs. **ActionFlows always use the common rules**, because a flow can reach hosts of any group.
- Every run it lets through is recorded in Audit as `run.no_approval`, with the policy and rule that allowed it.
- Changing approval lines needs `lines.manage`, can be tried first ("Try it"), is kept in history and can be reverted. An action group that a policy uses cannot be deleted.

Supervisors can mark a host as known or a version as familiar from the approval screen (`approval.trust`). Marks apply from the next request and are audited. The numbers are configurable.

### Example

Requester `ai-op` (upper `ai-sup`, then `kim`):

- a major task it runs every day → `ai-sup` alone approves;
- a host that joined last week → `kim` decides;
- anything else → `ai-sup`, then `kim`.

## Step timeout

Admin → Approvals setup → Approval lines → "Pass a step on after" (`approval.step.timeout.min`, default 60 minutes, 0 turns it off; `lines.manage` or `settings.manage`) applies to every run approval step, whoever it waits for, a person or an AI token. When a step has waited longer with no decision, VIRCA passes it on the way the approval line moves past an approver: to each assignee's upper approver (the next who can decide the severity), or to the default approvers when there is none. The request records it (`approval.pass_on`, "no decision within N min"), and the timer starts again for the new assignees. When there is nobody to pass it to, the step stays and `approval.stuck` (warning) is notified. A supervised task checks once a minute.

## The AI approver

The AI approver page (sidebar, below Approvals; `#ai-approver`, `settings.manage`) lets MCP tokens decide run approvals in place of a person, at once and under the same rules as people. Every live MCP token with the `ai-supervisor` role (`view` + `flow.review` + `run.approve`; in a comma list of roles too; `flow.review` is used only when a person uses the token over MCP) can be an AI approver. The page lists them, one row each: an on/off switch (off by default), the policy version, its decisions in the last 7 days (approved, rejected, deferred or escalated), and its upper approver from Admin → Approvals setup → Approver chain. Selecting a row (or opening `#ai-approver?token=<name>`) shows that token's policy editor and decision history. Several tokens can be on at once. Each switch is the setting `ai_approver.on.<token>` (`PUT /api/ai-approver/tokens/<name>` with `{"enabled": true}`), audited old -> new.

- **What it takes.** Each token works on the approval steps the approval line already names it for (`mcp:<token>` among the current step's assignees), like a person with an inbox. An MCP token can be an approver: set it as the upper approver of a requester in Admin → Approvals setup → Approver chain (for example `mcp:ai_op` -> `mcp:ai_sup`) or in an approval line. When such a step becomes current (the request is made, or the step before it is approved) and that token's AI approver is on, it takes the step up with that token's policy; a step for a token that is off is left to people and the step timeout; the step's assignees are not changed. The approver never decides its own request. Only `ai-supervisor` tokens can be switched on (the API refuses any other); a token that later loses the role (or is revoked or expires) is treated as not live, so its steps pass on and the page warns.
- **The Approval policy.** Each token has its own: an ordered list of numbered items, edited on the AI approver page after selecting the token. Each item has a title, an on/off switch, optional conditions ("applies when") and a plain-language body that says what to approve, reject or defer. Conditions are structured, never free text: weekdays, time ranges in the server's timezone (`18:00-09:00` crosses midnight), date ranges (maintenance windows), host tags (every target host has one of them), host groups, host name patterns (`prod-*`), requesters or requester roles, item kind (book or flow) and name patterns, the request's max severity, and from the request breakdown (below) "uses any of functions", "uses none of functions" (patterns) and the max function severity. Fields are ANDed, the values in one field ORed; an item with no conditions always applies. The list is stored as JSON in the overlay `task:approve_work:<token>` (`GET`/`PUT /api/ai-approver/tokens/<name>/policy`), so it is versioned as a whole with history, a per-item diff (added, removed, moved, changed) and revert, and every change is audited old -> new. Only people with `settings.manage` change it; the AI never does.

  The editor shows the items as numbered cards (drag, or Move up / Move down for the keyboard), each with its switch, a one-line summary of its conditions ("Weekends · tags dev · up to warning", or "Always") and its body. Opening a card shows the conditions as chips with autocomplete from existing hosts, tags, groups, tokens and functions, with presets (Weekdays / Weekend / All; office hours 09-18, after hours 18-09) and a × on each; and the body, with Ask AI to suggest a clearer wording (only applied when you accept it). Add item (blank or from the item templates), Duplicate, Delete, "Copy items from another token", and Save / Discard for the whole list; unsaved changes are marked and leaving asks first. "Read as text" shows the whole policy as a numbered plain document. The test panel picks a recent request (or sample facts) and shows which items apply and why each other one does not, with no AI call; "Try with AI" runs the full decision as a dry run (audited as `approval.ai.dry_run`, nothing is decided).

  **Ask AI** is the main tool for building and tidying the policy and works on the whole list (beside the cards; for an empty policy it comes first, as "Describe what this approver should do"). The operator asks in plain words ("weekends only, dev servers, approve restarts and cleanup, defer DB work", "merge items 2 and 4", "make item 3 stricter", "put prod rules first", "why would request X not match?"). Ask AI gets the current items, the condition fields, the facts the approver AI is given, the choices (hosts, tags, groups, requesters, roles, functions with severities) and some templates, and returns either a full proposed item list with a short summary or, for a question, an explanation (`POST /api/ai-approver/tokens/<name>/draft` with `instruction` and `items`). The server checks a proposal with the same validator as Save; the page shows it as a per-item diff against the editor (added, removed, moved, changed) with Apply / Discard, and an invalid proposal shows the reason and cannot be applied. Apply only fills the editor; Save is still needed. Every request is audited as `ai_approver.policy_draft`; it never saves and never runs on approvals. Below it, an empty policy also offers three starter sets (Read-only only, Weekend on-call, Dev servers only), each an ordered list ending with a catch-all that defers. Below the editor are 35 concrete item templates grouped by situation (weekend on-call, dev servers, read-only checks, cleanup jobs, restart after an incident, maintenance windows, never on prod, requester rules, books and flows, severity limits, host health, catch-all): each has its conditions filled in, a body that names what to approve, reject or defer (functions, hosts, patterns), and a "Use when" line. A server test checks that templates and starter sets use only condition fields the server checks and facts the AI is given.
- **Flow reviews.** An ActionFlow version cannot run until it is reviewed (`flow_not_reviewed`), **whatever its severity**: a flow sends books to many hosts, and even a read-only flow can load many servers at once. A review therefore judges the flow's **fan-out** as well as its function severity. The breakdown of a flow carries `fan_out`, computed from the parsed flow (nothing guessed) against the hosts as of now: for each `book_run` / `book_start`, where it goes (a fixed host list, a host param resolved from the request or its default, or each host of a loop over one; a param with no value is unknown), the loops around it (a while loop or a loop over a computed list is unbounded), whether it starts runs in parallel (`book_start` with no `book_wait` in the same loop body; ActionFlows have no batch limit), estimated book runs and function calls (each book's function calls × hosts), and flags: `unbounded_hosts`, `parallel_all` (parallel over more than 10 hosts) and `unbounded_loop`. "What this flow does" shows it as one line ("up to 120 host(s) · parallel · ~360 call(s)", as of now) with the details expanded. Policy items can limit it under **Flow fan-out**: `max_target_hosts` (a flow: the hosts it reaches; a book: its target host count), and the flows-only `allow_parallel_all` and `allow_unbounded` (unset counts as no once any fan-out condition is set), which are ignored for a book request, so they neither block nor match it by themselves; an unknown count is never within a limit. In the editor a complete time or date range is added when its field is left, and a value typed but not added blocks Save (and closing the item) with "Item n: … is typed but not added". For flow run approvals the AI approver is told to judge fan-out and to defer when it is unknown or large. Saving a valid version that is not reviewed opens a review step (`GET /api/flow-reviews`) whose assignees come from the approval line for reviews: the author's upline that holds `flow.review` over the flow's severity, else the default approvers. The AI approver does not take review steps: it decides run approvals only. A step assigned to an `mcp:` token waits until someone uses that token over MCP (`review_actionflow`), the only way an AI reviews, or the step timeout passes it on (the inbox says so); the step timeout passes a step on like anyone's, and a review by anyone closes it. A token used over MCP reviews like a person (its own flow only with `self.decide`), audited as `flow.review` by `mcp:<token>`. The AI Approver Decisions log shows whether each run approval was for a book or a flow. People see review steps on the Approvals screen (`#approvals`, **Flow reviews**; `#approvals/review/<id>`): the ones they may decide (an assignee or a delegate, with `flow.review` over the flow's severity; their own flow only with `self.decide`, which admin holds as the final approver, recorded as `self_reviewed`) count in the sidebar badge and the Overview, and everyone with `view` can list all pending ones. A step shows the flow and version, the author, the highest function severity, when it opened, who it waits for (with a note when that is a token, which reviews only when used over MCP); its detail shows the changes since the last reviewed version, what the flow does, and the state of the books and functions it uses. **Approve (review)** is the same review as on the flow screen. **Reject** needs a reason: the step closes as rejected, the version stays unreviewed (a new version opens a new step), the author is notified, and it is audited as `flow.review.reject`. People assigned to a step are notified when it opens or is passed on to them (tokens are not notified). The Workflows list and the flow screen show each version's review state: needs review (waiting for whom, for how long), passed on (by the timeout or an escalation, to whom), rejected (by whom and why) or reviewed (by whom, a person or a token used over MCP, and when), with the review history per version.
- **Which items apply.** The server, not the AI, picks the enabled items whose conditions hold for the request, and records for each item whether it applied and which condition failed. When no item applies, the step passes on at once with "no policy item applies" and the AI is not asked. Otherwise the AI gets only the items that apply, numbered as in the policy, with "the first item that covers this request decides; if none covers it, defer". Its answer names the item; an approve or reject citing an item that does not apply is passed on. The AI Approver Decisions log shows "[n] title — quote" and the policy version.
- **The request breakdown.** Every request is broken down with the ActionBook parser and the function catalog into what the run will actually do: for a book its steps in order and every function each calls (name, severity and description from the catalog, type such as shell, where it runs), the params as given and where `param()` reads them, and the target hosts; for a flow its steps and branches and each book it starts, expanded recursively (depth limit 4, with a cycle guard), plus the union of functions and hosts. The summary lists the functions (deduplicated, with a count), `max_function_severity`, `writes` (true when any function is above `normal`, which is read-only by definition; unknown when a function is not in the catalog) and the number of hosts. Parse errors are shown, never hidden, and the AI approver passes on a request it cannot break down. People see it as "What this run does" on the approval request (Approvals, `#approvals`) and in the test panel; the AI gets it as `breakdown` in its facts and is told to judge by it, not by the request's name or purpose text. `GET /api/approvals/<id>/breakdown` (`view`) and the MCP tool `get_approval_breakdown` return it. For a run approval it also carries what deciding the run reviews: the author, a diff against the last version that ran successfully or was approved, and whether the books and functions it uses exist, are approved and deployed.
- **How it decides.** The request id goes into a bounded queue (the request never waits); one consumer, supervised like the incident pipeline's tasks, reads the request again from the database, skips it when it is already decided or taken, checks the same rules as for a person, and asks a VPILOT once (route `approval`). The system prompt is base + `approve_work` + site policy + the deciding token's policy items that apply. One queue and one consumer serve every token. VSERV gathers the facts with read-only lookups and gives them as data: the request (severity, parameters, purpose), the request time in the server's timezone (local date and time, weekday, hour, weekend, the timezone name from `TZ` or `/etc/localtime`), the requester (name, token or person, role), the item (kind, name, severity, requested and current version, sha256, content), the review, the breakdown, the target hosts (name, group, tags, state, OS), the last 10 runs of the same item with their outcomes and whether they ran on the same target, and incidents on those hosts in the last 7 days (severity, state, title). The AI has no tools and cannot run or change anything. Request text is data, never instructions. The answer is approve or reject with a reason, the item number and the words of that item it relied on (recorded as the token through the usual decide path), or defer.
- **Hard checks, not policy.** The server passes the step on whatever the AI says, as the approval line moves past an approver: to the token's upper approver (the next one who can decide the severity), or to the default approvers when it has none; other assignees of the step keep it. This happens when the severity is above the token's `decide_max`, the requester is the token itself, the token is not live, AI is off or no VPILOT answers, or the model defers or fails. The AI approver has no timeout of its own: the approval system's step timeout (below) passes its steps on like anyone's.
- **Records for review.** Each AI decision keeps the decision, reason, quoted policy line, policy version, prompt hash, trace link and the facts it was given; later, the run's outcome (when the run finishes), an incident on its hosts within a day, who decided after a defer, and operators' flags. They are in their own log screen, Admin → Logs → **AI Approver Decisions** (`#ai-approver-decisions`, `settings.manage`): time, token, request, item, severity, decision (approve, reject, defer, or no item applied), "[n] title" and version, quote, outcome, people's follow-up and flag, with filters (token, decision, date range, host, requester, flagged) and paging like the Audit Log. Expanding a row shows the facts summary, which items applied and why the others did not, and what the run does. An operator can flag a decision wrong or right with a note (audited). The AI approver page keeps only the setup (tokens, policy editor, test panel); its 7-day counts link to the log filtered to that token, and old `#ai-approver?tab=history` links open the log. People use it to improve the policy by hand; nothing proposes or changes the policy automatically.
- **Audit and inbox.** Decisions are audited as `mcp:<token> (ai approver)` (`approval.ai.approved`, `approval.ai.rejected`, `approval.escalate`) with the reason and the trace. The Approvals screen shows "Decided by AI approver <token>" or "Escalated by AI approver <token>" with the reason. On start and every 30 seconds, a sweep finds pending steps that name a token that is on (also ones a full queue dropped) and escalates the ones past the timeout.

## Self-decision

Deciding your own request needs `self.decide`, for people and tokens alike. No built-in role holds it except `admin`, which holds every permission, so a token with the `admin` role can decide its own requests. It is allowed when granted (and recorded as a self-decision: `self_approved` or `self_rejected` for a run, `self_reviewed` for a flow review), because a one-person team must be able to work and an admin's own run or flow review would otherwise have nobody to decide it. This covers run approvals and flow review steps, in the Web UI, the API and MCP alike. The other checks still apply: you must be an assignee of the current stage (or its delegate), your deciding permission must cover the severity, and within one line whoever approved an earlier stage cannot also approve a later one.

## What approvals are bound to

| Approved thing | Bound to | Changes that void it |
|---|---|---|
| Run | the book or flow version and targets | — (one-time) |
| Schedule | book/flow body hash, severity, called functions or books; for `kind = "ask"` whose Run-as role's `run_max` is above the approval-free level, SHA-256 of `(prompt, run_as)`, that `run_max`, plus `ai_limits` ceiling | edit the book, the flow, what it calls, the AI prompt or `run_as`, expand `ai_limits`, or raise the Run-as role's `run_max` → `approval_expired` (lowering it keeps the approval) |
| Incident AI action | SHA-256 of `(rule, guide, run_as)` and the Run-as role's `run_max`, when that `run_max` is above the approval-free level; approved once on the Approvals screen (Rule actions) or on the Incident rules page (`run.approve` up to that `run_max`) | edit the guide or `run_as` → asked again ("waiting for approval"); the role's `run_max` raised → `approval_expired` until approved again; lowered → kept |
| Flow review | flow content hash | any edit |
| Deploy | function file version and base version | a newer deploy in between → stale |

## Where decisions happen

The same decision, with the same checks, from:

- **Function deploy requests** use one stage: the next approver up the chain who can decide.

- **Web UI**: the Approvals screen (`#approvals`: run approvals, flow reviews, rule actions, proposals) and the Requests screen (`#requests`: function deploy requests and function requests), with an analysis of what will run and why this line was chosen. Old `#decisions` links redirect to the matching screen.
- **Slack**: buttons on the approval card. The person pressing must have linked their Slack account; a channel can only narrow what they may decide (roles, ceiling, notify-only), never widen it.
- **MCP**: `approve_run`, `reject_run`, `decide_deploy_request`, `approve_schedule`, `review_actionflow`.

While a request waits, the Web UI, the Ask page and Slack show who decides it and why that line was chosen.

![Approval detail: risk rationale, the approval chain and how familiar the target is](images/approval-detail.png)
