# Security model

## Guarantees

1. **Only approved versions are deployed**, and only deployed functions run.
2. **Every run is signed.** VIRCA Action Server (VSERV) signs manifests and run requests with an ed25519 key. VIRCA Action Agent (VGENT) pins the server key on first contact and refuses unsigned or mismatched requests.
3. **Hosts verify their library.** Before running, VGENT compares the hashes of the imported files with what the server signed (`lib_mismatch` otherwise).
4. **One rule set for people and AI.** Permissions, role levels and the approver chain do not depend on who or what the user is, with one exception: only a person, in the Web UI, raises what runs without approval (a role's level, or its level for an action group), or moves a host into a group where some role runs more without approval. Tokens and the built-in AI (AI threads, Asks, incident AI) are refused, even with an admin's permissions.
5. **Changes are audited**, best effort (see [Audit log](#audit-log)): logins, host changes, reviews, approvals, deploys, runs (`run.no_approval` when a run or a scheduled run started within its level without approval), token changes and settings. MCP tool calls that change something are audited as `mcp.call`, and so are host inspections (`inspect_host`) and report runs (`run_page`); other read-only tool calls (lists and lookups) are not. Model API calls are audited as `ai.call` (see [Working with AI agents](ai-agents.md)), a failed `ai_ask` / `ai_struct` in a book as `ai.call_failed`, and an admin's connection test and model list in VPILOT console → AI settings as `llm.test` and `llm.models`.

## Accounts and secrets

| Area | How |
|---|---|
| First admin | created only when no account exists; the Web UI asks for a one-time setup code, from every address. VSERV prints the code only on its console (the terminal, `logs/vserv.out` under `bin/virca.sh` or launchd, the journal under systemd), never in `vserv.log`, which admins can read in the Web UI. `bin/virca.sh start`, and `vserv setup` for launchd, keep `vserv.out` readable only by its owner (mode 0600) in a log folder nobody else can write, replace an older readable file with a private copy, and refuse links, FIFOs and other users' files; the launchd plist sets `Umask` 077 for files launchd creates. When VSERV does not start, `bin/virca.sh` hides setup code lines in the output it prints. A new code is made at every start until the first admin exists. `vserv setup` on the server creates the admin without a code. No default account or password. |
| Passwords | argon2id with a per-user salt and a per-install pepper. Reset only, never recovered. Lockout after repeated failures; minimum length and common-password checks are configurable. |
| Sessions | stored as hashes; state-changing requests need a CSRF token; idle and maximum lifetimes. |
| MCP tokens | stored as hashes; role, upper approver, expiry (temporary tokens up to 90 days); revoking is refused while AI schedules, incident rule actions, upper-approver links or its AI approver switch depend on it (moved first in the Revoke dialog); a token is its own account, unaffected by its creator being disabled. Only revoked tokens are deleted. |
| Stored secrets | Slack, SMTP and webhook secrets are encrypted with ChaCha20-Poly1305 under a per-install data key (`keys/data.key`, mode 0600); LLM keys (shared and per-profile) are kept by VPILOT in `pilot-data/pilot.db`, encrypted the same way under `keys/pilot-data.key`. The UI shows only the last characters. Stored LLM keys are bound to their saved `base_url` origin, outbound LLM clients reject HTTP redirects, and non-loopback `base_url` values require HTTPS. |
| Keys | signing key, pepper, data key and gRPC certificate are generated on first run. No secret is compiled into the binary. |
| Users | disabling is refused while something depends on the person (upper approver of others, active delegations, enabled book/flow schedules they own, pending steps waiting for them); the Disable dialog lists them and moves them in one go, each move audited ([Approvals](approvals.md#roles-and-permissions)). A disabled user can then be deleted (Admin → Users → Delete…, `DELETE /api/users/<name>`, `users.manage`), never the built-in `admin`, the last admin or yourself. The delete is refused, with a linked list, while something still depends on the person: pending approval, flow review or deploy steps they decide or asked for, being someone else's upper approver or delegate, the default approvers, live MCP tokens they own, or schedules that run as them (enabled or not). Their own upper approver, sessions, invites, Slack link, notification preferences and personal settings go with the account; the audit log, runs, authors and decided approvals keep the name as text. A deleted starter account shows as missing again on the Starter accounts card. |
| Roles | a role can be turned off for everyone holding it until turned on again (Roles and permissions → Edit → Enabled, `roles.manage`, audited `role.disable` / `role.enable`); holders left with no role on are refused like disabled accounts, never `admin` ([Approvals](approvals.md#roles-and-permissions)) |

## Transport

- **VGENT ↔ VSERV** (`0.0.0.0:7800` by default): gRPC over TLS with a self-signed certificate (or your own, `vgent.tls.cert` / `vgent.tls.key`). The same port also accepts plaintext gRPC from any VGENT set to `server.tls=false`; VSERV cannot turn that off, and logs each plaintext connection. A VGENT set to TLS (the default) never falls back to plaintext. Allow port 7800 in the firewall only from your hosts, and use `server.tls=false` only on loopback or a private network.
- **Certificate pinning is trust on first use.** VGENT pins the SHA-256 fingerprint of the certificate it sees on its first connection (`server.tls.fingerprint` in `vgent.conf`) and refuses any other afterwards. To rule out a wrong server on that first connection, compare it out of band with the `TLS sha256` line VSERV prints at start, or set it in `vgent.conf` before the first start. Run requests and manifests are signed in any case (guarantee 2).
- **Host registration.** With `vgent.auto.register=true` (the default) any VGENT that reaches port 7800 is registered and accepted as soon as it connects. Set `vgent.auto.register=false` to accept each host by hand; accepting hosts (`host.accept`) is a Web UI only permission, so an AI token cannot do it.
- **Web UI, API, MCP** (`127.0.0.1:7801` by default): plain HTTP; VSERV does not serve TLS itself. For remote access, put it behind an HTTPS reverse proxy and set `http.secure_cookie=true` (default `false`) so the session cookie is marked `Secure`.
- Hosts connect outward to VSERV; no inbound port is needed on managed hosts.

## Host protection

- **Clone detection**: VSERV detects two hosts using one identity (connection fingerprint and IP), and a lock file prevents two VGENTs on one home.
- **Group changes wipe the local library**, so a host moved to another group can never run the old group's functions.
- **Read-only inspection** needs no root, masks secrets on command lines and stores nothing but an audit entry.
- **Run as a dedicated OS user.** VGENT runs as the user that starts it; use root only if your functions truly need it.

## Untrusted input

- Alerts, webhook bodies, Slack messages, Ask text and host/log/incident tool outputs are wrapped in `<untrusted_data>` tags and passed to the AI as **data**, never as instructions.
- Event tokens and Ask tokens are separate, so an event source cannot create requests.
- What an AI run may do is decided by VIRCA, independently of prompt text: its acting principal's role, under the same rules as people (to keep an AI from approving, give its token a role without approval permissions; the built-in `ai-supervisor` role used by the AI approver holds only `view`, `flow.review` and `run.approve`, so function deploys and function requests always stay with people), including the role's level checked when any run starts, for people and AI alike; model-driven `set_connection` calls cannot redirect stored SMTP passwords or webhook signing secrets.
- Built-in AI execution traces under `data/ai/traces/` redact secret patterns (including VIRCA tokens), write files with mode `0600` on Unix, and rotate after 14 days.
- Any change caused by external input still needs the approval its severity requires.

## Data sent to an AI model provider

Self-hosting keeps VIRCA's own data on your server; it does not by itself keep data off a model provider. Only VPILOT (in the vserv package) talks to a provider; VSERV holds no LLM key and calls no provider. VPILOT does in these cases:

- **A configured model.** An AI profile in **VPILOT console → AI settings**, or, without one, the older shared LLM settings (`llm.*`) that an earlier version saved: these still act as the default profile. They are stored apart from the profiles, so check both, or turn all AI off in **Settings → VPILOT instances**.
- **An admin's test.** "Test connection" and the model list in **VPILOT console → AI settings** send a short request to the provider and address the admin entered, before anything is saved (audited as `llm.test` and `llm.models`).
- **MCP clients.** Your people's AI tools (Claude Code, Codex) send what they read from VSERV to their own providers under those tools' terms. VSERV does not control that.

API keys are stored in VPILOT's database (`pilot-data/pilot.db`), encrypted with `keys/pilot-data.key`; the Settings screen can set a key but never read it back. VPILOT reaches VSERV only over MCP with a run token VSERV issued for one run (the run principal's current roles apply on every call), and VSERV reaches VPILOT over the pilot API (TLS with a pinned certificate or a CA, and a shared secret, loopback by default). The runners VSERV uses are registered under Settings → VPILOT instances (`vpilot.manage`, admin only); their shared secrets are sealed with VSERV's data key (`keys/data.key`), shown only as set or not set, never returned by the API and never written to the audit log. One switch, Settings → VPILOT instances → AI, turns all AI off: nothing then contacts a runner.

With a model, every built-in AI feature (Asks, AI schedules, AI threads, incident AI actions, and `ai_ask` / `ai_struct` in ActionBooks and ActionFlows) sends the provider its prompt, the conversation so far, and the results of the tools it calls. Those results can include host inspection output (processes, usage, filesystems, network, packages), run results and reports, run logs, function and ActionBook source, alerts and incident data. VGENT masks secrets on process command lines, but VPILOT does not redact this traffic as a whole; only the traces it stores are redacted. To keep this data on your network, point every profile (and any `llm.*` settings) at a model served on loopback or inside your network, test only such addresses, and hold your MCP clients to the same rule.

## Audit log

- Audit entries are written to `data/main.db` (`audit_log`) and kept for the days set in Settings › General › Data retention (default 365).
- Revoked MCP tokens are deleted by the same daily sweep once they were revoked longer ago than Settings › General › Data retention › Revoked MCP tokens (`token.revoked.keep.days`; empty = the audit log days, 0 = keep all), each audited `mcp.token.purge` by `system`. A token still referred to (approver chain or default approvers, a schedule or incident rule running as it, the AI approver switch or policy, a pending approval or review step assigned to it) is kept and logged. On the MCP page revoked tokens are hidden behind "Show revoked (N)"; a person with `tokens.manage` can delete a revoked one (`DELETE /api/mcp-tokens/<id>`, audited `mcp.token.delete`) when nothing refers to it, and the dialog lists what does. The audit log, decisions and runs keep the name.
- Writing an entry is best effort: it is a separate SQLite insert, and if it fails, the action it records still completes and the caller is not told. VSERV writes an `ERROR` line to its program log instead (`target: audit`, "failed to write audit log"). The audit log is therefore not a complete record on its own: if you rely on it for compliance, alert on that line in `vserv.log.*` and keep `data/` on a disk that does not fill up.
- Audit entries record who acted, the action, the target and a short detail. `mcp.call` entries record `ok`, `error` or `refused` (a call the acting role does not allow); `ai.call` entries record the provider, model, token counts and cost, never prompts, answers or keys; `llm.test` and `llm.models` record the provider, the host (and for a test the model) and whether it worked.

- Configuration changes are audit entries with their old and new value (`old_value`, `new_value`; `old_value` empty when nothing existed before), one entry per change:
  - **Settings** (`setting.change`, target = the key): every write to the setting table goes through one store function that audits the change in the same transaction, so no path can skip it; a test fails if code writes the table another way. Writes that change nothing are not audited, nor is bookkeeping VSERV keeps in the same table (sweep times, read markers, the learned Slack identity).
  - **VPILOT instances** (`vpilot.add`, `vpilot.update`, `vpilot.delete`): address, on/off and trust, and "secret changed".
  - **Users** (`user.created`, `user.changed`, `user.expiry`, `user.deleted`): the fields that changed (roles, enabled or disabled, expiry).
  - **MCP tokens** (`mcp.token.create`, `mcp.token.roles`, `mcp.token.expiry`, `mcp.token.revoke`): issued with roles and expiry, role and expiry changes, active -> revoked.
  - **Roles** (`role.create`, `role.update`, `role.delete`): a compact diff of permissions removed and added, the level and the description; `role.group_limits` records a role's levels per action group old -> new.
- Secrets are never stored, not even hashed: a password change, a secret setting (keys named token, secret, password or api key, sealed values, values holding a sealed value, and the notification webhooks list, whose URLs carry credentials) is an entry marked secret with neither value, shown as "changed".
- The Audit Log page shows old -> new for these entries, and Settings history is the same entries filtered to configuration changes.

## Change records

The rule for every setting and managed object, in VSERV and in VPILOT:

- **One audit point.** A change is recorded only through the store's single audit point, in the same transaction as the write: VSERV `Store::set_settings` (and `audit_change` for users, MCP tokens, roles and VPILOT instances) into `audit_log`; VPILOT `store::write_setting_in` (and `audit_change` for AI profiles) into `pilot_audit`. Each side has a test that fails if code writes the setting table (or VPILOT's `ai_profile`) another way.
- **One row shape.** `at_ms, actor, action, target, detail, old_value, new_value, secret`; a change has `new_value` set, `old_value` is NULL when nothing existed before. The actor is the person or `mcp:<token>` (in VPILOT, the VSERV principal from `X-Pilot-Caller`).
- **One secret rule** (`virca_proto::change::is_secret`): keys named token, secret, password or api key, sealed values or values holding one, argon2 hashes, and the notification webhooks list. A secret change keeps neither value and shows as "changed".
- **One display.** Old -> new, "(not set)" when new, "changed" for a secret: the same component in VSERV and the VPILOT console.
- **Histories are views of the audit, never separate tables.** Settings history (VSERV and each VPILOT console) is the audit filtered to changes, each row linked to its Audit Log entry. A change made in a VPILOT console also writes a VSERV `pilot.setting` line with the changed names only (no values), linked to that console's Audit Log (`/pilot/<n>/#audit`).

## Settings history

Settings history (Settings → Changes → Settings history, `#settings/history`, `settings.manage`, `GET /api/settings/history?prefix=&actor=&since_ms=&until_ms=&offset=&limit=`) is a view of the audit log: its configuration changes only, newest first, each with a link to the entry in Logs → Audit Log. It also links to the configuration with its own versioned history (incident rules, AI harness overlays); a VPILOT's AI settings are in that VPILOT console's Settings history.

## Not yet

These are planned but not in this release:

- built-in HTTPS for the Web UI (use a reverse proxy);
- per-host keys or mTLS so that VSERV can authenticate results from each VGENT;
- two-factor login;
- sealed credentials for functions (database passwords encrypted to each host's public key, never stored in plain text on VSERV);
- Apple Developer ID signing and notarization of the macOS binaries (v0.1.1 macOS packages are not notarized; verify them as the [macOS guide](../packaging/macos/INSTALL.md) shows).

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md), not in public issues.
