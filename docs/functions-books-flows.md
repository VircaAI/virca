# Functions, ActionBooks and ActionFlows

VIRCA's operations code comes in three layers. Each layer has its own review gate, so a reviewer always sees one kind of change at a time.

| Layer | Scope | Format | Gate |
|---|---|---|---|
| Function | one operation | YAML file per OS | deploy request → approved = deployed to a group |
| ActionBook | one host | `.book` script | validated on save; each run checked against severity and the requester's level |
| ActionFlow | many hosts | `.flow` script with `book_*` calls | content-hash review before it can run; each run checked like a book |

## Functions

A **function file** is a YAML file named after its import name (`nginx`, `mysql`), with one variant per OS (`linux`, `darwin`, `windows`). It holds one or more functions:

```yaml
nginx_status:
  description: "Read nginx status"
  type: shell
  severity: normal
  command: |
    systemctl is-active nginx

nginx_restart:
  description: "Restart nginx"
  type: shell
  severity: major
  command: |
    systemctl restart nginx
```

Every function declares a **severity** (`normal`, `minor`, `warning`, `major`, `critical`). It is where every approval decision starts, so it cannot be omitted.

### Versions and deploy

```
edit ──▶ draft ──request_deploy──▶ review ──approve──▶ approved + deployed to the group
                                     │
                                     ├─reject (reason)──▶ refused for that group only; the file stays in review
                                     ├─reject + "the content itself is wrong"──▶ rejected (AI reads the reason, fixes, new draft)
                                     └─withdraw─────────▶ draft
```

The file state is about the content only: draft, review, approved, or rejected when a decider said the content itself is wrong. Where a file runs is decided per action group, because groups differ and can be added at any time: each group has the file deployed (vN), a pending request, a rejection (with its reason) or nothing. Rejecting a deploy request refuses its group only; the reject dialog's "The content itself is wrong: reject this file version" (API and MCP `reject_file: true`) also rejects the file version. A version that some action group runs cannot be rejected this way (reject for the group only, or undeploy it there first), and a version rejected as content deploys to no group until its deploy is requested again, which puts it back in review.

Host Functions has an action group selector (`#functions?group=<name>`). An action group is an OS plus a business area, so choosing one fixes the OS: its view lists only files of that OS (shown once next to the group) and has no OS filter; a deploy request for a group of another OS is refused ("group web is for linux; this file is for darwin"). The OS filter is in the All groups view, where it also narrows the group selector. **All groups** lists each file with its content state and one chip per group of its OS (✓ deployed, ⏳ pending, ✗ rejected, — none; the tooltip says which version, who, when and why). One group's view shows, per file, a Deploy column with that group's status as text ("not deployed", "✓ v1", "⏳ v2 pending", "✗ v1 rejected", plus "· v2 available" when an approved version is newer than the deployed one; the tooltip says who, when and why), the last rejection reason, and Request deploy / Undeploy. Under the selector, the group's hosts are summarised (`GET /api/action-groups/<group>/sync`, `view`): each accepted host's library is synced to the group's deployed files as a whole, so the line counts hosts, not files ("web · 3 of 4 hosts in sync · 1 syncing · ⚠ 1 failed · 1 offline", or "0 hosts" with a note that hosts that join get these functions automatically). Opening it lists each host with its connection, sync state (in sync, syncing, failed, mismatch, invalid, not synced yet) and last seen; VIRCA keeps no sync time or error text per host. **Resync** (one host or the whole group, `deploy.decide`, audited as `deploy.resync`) sends the group's files again to connected hosts, even ones that last reported in sync. Rows can be selected (a checkbox each, and one for all visible rows) for bulk actions in a bar above the table: **Request deploy** for the selected files whose latest version is newer than the deployed one and has no pending request (one purpose for all, sent as one bundle so the decider can deploy or reject them together), **Cancel my requests** (withdraws your own pending requests among them) and **Undeploy** (one confirm that shows which ActionBooks in the group import each file; files they import are skipped unless you confirm undeploying them anyway). Rows an action does not apply to are listed as skipped; the result reads "done N, skipped N (why), failed N (error)", and a failure does not undo the others. Each item is its own request and audited as usual. A file's page has the same per-group list under **Action groups**.

- Every edit creates a new version. The deployed version keeps running until a new one is approved.
- A deploy is a (Action Group, function file) pair. Only files whose OS matches the group's OS can be deployed there.
- A deploy request carries a **base version**. If someone else deployed a different version in the meantime, the request is rejected as stale instead of silently overwriting their change.
- Approving the request deploys it: VIRCA Action Server (VSERV) sends the group's hosts a signed manifest, and each VIRCA Action Agent (VGENT) syncs its local library to exactly that list.
- **Undeploy** removes a file from a group. It warns (and needs force) when deployed ActionBooks still import it. A file that no group has can then be deleted with all its versions.

### When a function is missing

Writing a function and needing one are separate jobs, possibly done by different people or AIs:

1. Someone writing an ActionBook finds a function missing. They file a **function request** (what it does, inputs and outputs, OS, expected severity) or add "I need this too" to an existing one, then stop.
2. Someone else claims the request, writes the function and requests deployment.
3. When it is deployed, the request becomes **fulfilled** and the requesters are notified. They start the ActionBook again from scratch, because the environment may have changed.

No half-finished book or queued run is left waiting in between. Approving a function never approves a run that uses it.

![Requests screen (`#requests`) with a pending deploy request and its diff](images/requests.png)

## ActionBooks

The full language guide is in [ActionBook](actionbook.md).

An ActionBook is a procedure for **one host**. It imports function files and adds steps, logic, parameters and a report:

```js
/**
 * @description = Kong gateway through its Admin API. Read-only.
 * @param       = admin_url: string, optional, "Admin API URL"
 * @timeout     = 120
 */
import kong;

ACTION "Kong check" {
  STEP "gateway" {
    let u = param("admin_url", "http://localhost:8001");
    if kong_is_available(u) {
      report({version: kong_version(u), services: kong_service_count(u)});
    } else {
      report({available: false});
    }
    ok("gateway");
  }
}
```

- **Severity** is the highest severity of the functions it calls.
- Saving validates the book against the catalog of approved functions. A book that imports a file deployed to no group is refused, with a hint to file a function request.
- Built-ins cover strings, JSON, time, HTTP, read-only host inspection (`inspect`) and optional LLM calls (`ai_ask`, `ai_struct`) that go through VSERV to VPILOT, which holds the admin's API key.
- Each run produces three things: a **result** (ok or failed with a message), a **log** (step by step) and a **report** (structured data the AI and the Web UI read).

## ActionFlows (Workflows)

An ActionFlow runs ActionBooks across hosts. VSERV executes the flow; each host runs its book.

```js
/**
 * @description = Runs os_check on each host
 * @param       = hosts: hosts, required, "Hosts"
 */
ACTION "Uptime on hosts" {
  STEP "run" {
    for h in params.hosts {
      let r = book_run(h, "os_check");
    }
    ok();
  }
}
```

- `book_run` waits for a book; `book_start` / `book_wait` / `book_status` / `book_cancel` run books in parallel.
- Book names must be string literals, so a flow's dependencies are always fully known.
- A flow needs a **review** bound to its content hash before it can run. Change one character and it needs a new review.
- A flow's severity is the highest of the books it calls. A flow run is judged once, against the requester's level for the action groups of the hosts in its `hosts` params; while it runs, `book_run`/`book_start` may only use those hosts.

## The library

`library/` (Apache-2.0) ships ready-made content:

| Folder | Contents |
|---|---|
| `base.yaml` | what every action group gets when it is created: OS, processes, disks, services, network |
| `addons/` | add-ons, added to any action group: web (nginx, Apache, Kong), app (Tomcat, JVM), DB (MySQL, PostgreSQL), cache (Redis), queues (Kafka, RabbitMQ, ZooKeeper), storage (MinIO), containers (Docker, Kubernetes node), security (trivy, grype, syft scans) |
| `functions/` | function files by area (OS, database, messaging, web, cloud, …) per OS |
| `books/` | read-only check ActionBooks for base and each add-on |
| `adapters/` | event adapters for WhaTap, Alertmanager, Grafana and generic JSON |
| `prompts/` | built-in system prompt templates for Ask, interactive threads, incidents and AI schedules |

An action group is OS + business (`order-api-linux`), named by people. The AI uses `match_library` to tell which add-ons a host runs from its processes and packages, then `install_library(addon, group)` to open the deploy requests on the host's group. Functions, books and flows you write yourself are yours.
