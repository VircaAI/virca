// SPDX-License-Identifier: AGPL-3.0-only

//! Setup checklist computed from the live state, so an AI connected over MCP (or a person in Help)
//! knows what is set up, what is next, and who does it.

use std::sync::Arc;

use axum::extract::State as AxState;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::api::{ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

struct Step {
    key: &'static str,
    title: &'static str,
    required: bool,
    state: &'static str,
    facts: String,
    next: String,
    tools: &'static [&'static str],
    person: &'static str,
    perms: &'static [&'static str],
}

/// Function files of the library's security add-on that scan for vulnerabilities.
const SCANNERS: &[&str] = &["trivy", "grype"];
/// The library ActionBook that scans one host.
const SECURITY_BOOK: &str = "security_scan";
/// The library ActionBook that shows scan targets and whether the host can take a scan now.
const PREFLIGHT_BOOK: &str = "security_preflight";
/// The library ActionBook that installs scanners, apart from any scan.
const INSTALL_BOOK: &str = "security_install";

fn state(done: bool, started: bool) -> &'static str {
    if done {
        "done"
    } else if started {
        "partial"
    } else {
        "todo"
    }
}

fn has_role(roles: &str, r: &str) -> bool {
    crate::perms::split_roles(roles).iter().any(|x| x == r)
}

/// A step's state and facts, for tests elsewhere.
#[cfg(test)]
pub(crate) fn step_state(s: &State, key: &str) -> (String, String) {
    let st = steps(s).unwrap().into_iter().find(|x| x.key == key).unwrap();
    (st.state.to_string(), st.facts)
}

fn steps(s: &State) -> anyhow::Result<Vec<Step>> {
    let now = virca_proto::now_ms();
    let hosts = s.store.list()?;
    let accepted: Vec<_> = hosts.iter().filter(|h| h.state == "accepted").collect();
    let pending = hosts.iter().filter(|h| h.state == "pending").count();
    let groups = s.store.groups()?;
    let described = groups.iter().filter(|g| !g.description.is_empty() || !g.tags.is_empty()).count();
    let empty_groups: Vec<String> =
        groups.iter().filter(|g| !hosts.iter().any(|h| h.action_group == g.name)).map(|g| g.name.clone()).collect();
    let ungrouped = accepted.iter().filter(|h| h.action_group.is_empty()).count();
    let mismatch = accepted.iter().filter(|h| !crate::groups::host_matches(s, h)).count();
    let users = s.store.users()?;
    let live_users: Vec<_> = users.iter().filter(|u| u.live(now)).collect();
    let supervisors = live_users.iter().filter(|u| has_role(&u.role, "supervisor")).count();
    let tokens: Vec<_> = s.store.mcp_tokens()?.into_iter().filter(|t| s.store.token_live(t, now)).collect();
    let no_upper: Vec<String> = tokens
        .iter()
        .map(|t| format!("mcp:{}", t.name))
        .chain(live_users.iter().filter(|u| !has_role(&u.role, "admin")).map(|u| u.username.clone()))
        .filter(|p| crate::routing::upper(s, p).is_none())
        .collect();
    let files = s.store.function_files()?;
    let deployed = s.store.deployments(None, None)?.len();
    let books = s.store.books("book")?;
    let flows = s.store.books("flow")?;
    let completed = s.store.executions(None, 500)?.iter().filter(|e| e.status == "completed").count();
    let group_limits: i64 =
        s.store.db.lock().unwrap().query_row("SELECT COUNT(*) FROM role_group_limit", [], |r| r.get(0)).unwrap_or(0);
    let notify_rules = crate::notify::rules(s).len();
    let mail = crate::notify::mail_ready(s);
    let slack = crate::chat::configured(s);
    let schedules = s.store.schedules()?.len();
    let chat_rules = crate::chat::rules(s).len();
    let os_mix = {
        let mut m: std::collections::BTreeMap<String, usize> = Default::default();
        for h in &accepted {
            *m.entry(if h.os_type.is_empty() { "unknown".into() } else { h.os_type.clone() }).or_default() += 1;
        }
        if m.is_empty() {
            "none".to_string()
        } else {
            m.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")
        }
    };
    let chat_links = crate::chat::links(s)?.len();
    let runner = crate::ask::runner_available(s);
    let op_tok: Vec<_> = tokens.iter().filter(|t| has_role(&t.role, "operator")).collect();
    let sup_tok: Vec<_> =
        tokens.iter().filter(|t| has_role(&t.role, "ai-supervisor") || has_role(&t.role, "supervisor")).collect();
    let daily_no_upper: Vec<String> = op_tok
        .iter()
        .chain(sup_tok.iter())
        .filter(|t| crate::routing::upper(s, &format!("mcp:{}", t.name)).is_none())
        .map(|t| t.name.clone())
        .collect();

    Ok(vec![
        Step {
            key: "hosts",
            title: "Connect and accept hosts",
            required: true,
            state: state(!accepted.is_empty() && pending == 0, !hosts.is_empty()),
            facts: format!("{} accepted, {pending} waiting", accepted.len()),
            next: if hosts.is_empty() {
                format!("Install vgent on a server and start it pointing at this vserv (port {}); it then appears in Hosts.", s.settings.vgent_port)
            } else if pending > 0 {
                format!("{pending} host(s) wait to be accepted: list them (list_hosts), ask the person which are theirs, and accept those (accept_host); reject the ones they do not know.")
            } else {
                "Look at the hosts (list_hosts, get_host_info) to plan groups.".into()
            },
            tools: &["list_hosts", "get_host_info", "inspect_host", "accept_host"],
            person: "Say which waiting hosts are yours; remove unknown inactive ones in Hosts.",
            perms: &["view", "host.accept"],
        },
        Step {
            key: "groups",
            title: "Shape action groups",
            required: true,
            state: state(described > 0 && ungrouped == 0 && mismatch == 0, !groups.is_empty()),
            facts: format!(
                "{} groups ({described} described), {ungrouped} hosts without a group, {mismatch} OS mismatches; empty groups: {}",
                groups.len(),
                if empty_groups.is_empty() { "none".to_string() } else { empty_groups.join(", ") }
            ),
            next: if ungrouped > 0 || mismatch > 0 {
                "Move hosts into the right group (set_host_config) so each group holds one OS.".into()
            } else {
                "An action group is OS + business: hosts that do the same work on one OS. Ask the person which host to look at first (list_hosts), look at it with match_library(host) (inspect_host for details), tell them what software it runs (web, AP, DB, cache, queue) and ask what it does for the business. Agree on its group: an existing one for the same work, or a new one named from that work plus the OS (order-api-linux) with create_action_group, which asks to deploy base. Move the host there (set_host_config). Add tags such as env=prod (update_action_group). A group left without hosts after the move (for example the first per-OS group) holds nothing: tell the person once that it can stay or be removed in the Web UI (Action Groups), and move on.".into()
            },
            tools: &["list_hosts", "match_library", "install_library", "inspect_host", "list_action_groups", "create_action_group", "update_action_group", "set_host_config"],
            person: "",
            perms: &["group.manage"],
        },
        Step {
            key: "deciders",
            title: "Name who decides",
            required: true,
            // Upper approvers are optional: without one, requests go to the default approvers.
            state: state(supervisors > 0, false),
            facts: format!(
                "{supervisors} person supervisor(s); without an upper approver: {}",
                if no_upper.is_empty() { "none".to_string() } else { no_upper.join(", ") }
            ),
            next: if supervisors == 0 {
                "Ask who should decide - only a username: accounts have no display name or email, so do not ask for them; propose a person supervisor account (propose_change kind invite_user {username, roles: operator,supervisor}) who decides the operators' and AI tokens' requests: a role that decides is beyond your own permissions, so an admin confirms it. The upper approver of this setup token is fixed to the admin who made it; do not propose changing it. Applying it makes the confirming admin that person's upper approver. Once applied, tell the person to sign in as that supervisor for daily decisions.".into()
            } else if !no_upper.is_empty() {
                "Done. Do not propose upper approvers now: tell the person once that those listed go to the default approvers, and that an upper approver can be set later (Users -> Upper approver).".into()
            } else {
                "Done.".into()
            },
            tools: &["propose_change", "list_proposals"],
            person: "Apply proposals in Settings -> Proposals; set the first password of invited people. Then sign out and sign in as the new supervisor, and decide from there (Requests, Approvals); the admin account is for setup and administration. Requests already waiting stay with the person they went to.",
            perms: &["settings.propose"],
        },
        Step {
            key: "functions",
            title: "Deploy functions (VIRCA library first)",
            required: true,
            state: state(deployed > 0, !files.is_empty()),
            facts: format!("{} function files, {deployed} deployed", files.len()),
            next: if deployed > 0 {
                "Done; add more library add-ons (match_library, install_library) or write functions as automation needs them.".into()
            } else {
                "Start from the VIRCA library. Base was asked for when each group was created. For each group, take the software match_library found on its hosts and, once the person confirms, install_library(addon, group) for each add-on (nginx, postgresql, kafka, ...); a person decides each deploy request; call install_library again to save the ActionBooks. Leave security scans for later, when the person sets up security checks. Write your own function files (get_reference(function), create_function, request_deploy) only for what the library lacks.".into()
            },
            tools: &["list_hosts", "match_library", "list_library", "install_library", "inspect_host", "get_reference", "create_function", "request_deploy", "list_deploy_requests"],
            person: crate::requests::DEPLOY_PERSON_STEP,
            perms: &["function.write", "deploy.request"],
        },
        Step {
            key: "books",
            title: "Write and run a first ActionBook",
            required: true,
            state: state(!books.is_empty() && completed > 0, !books.is_empty()),
            facts: format!("{} ActionBooks, {completed} completed runs", books.len()),
            next: if books.is_empty() {
                "Save the library ActionBooks (install_library again once its files are deployed), or write a read-only check (get_reference(actionbook)); then execute one on one host as a test.".into()
            } else if completed == 0 {
                "Run an ActionBook on one host (execute with a purpose); a run above your level for its action group waits for one approver.".into()
            } else {
                "Done.".into()
            },
            tools: &["install_library", "get_reference", "create_actionbook", "validate_actionbook", "execute", "get_execution_report"],
            person: "Approve the first runs in Approvals (open the run, click \"Approve and run\"; they are new targets, so a person decides), then raise a role's level for an action group on Roles and permissions for work that may run without asking next time.",
            perms: &["book.write", "run.execute"],
        },
        Step {
            key: "limits",
            title: "Check role levels per action group",
            required: false,
            state: state(group_limits > 0, false),
            facts: format!("{group_limits} per-group role levels"),
            next: if group_limits > 0 {
                "Done. Revisit when groups change: a new development or production group may need its own limits.".into()
            } else {
                "Each role has one level (get_role_limits): its own runs at or below it start without approval, above it \
                 they wait for an approver, and as an approver it decides requests at or below it. List the action groups \
                 (list_action_groups) and ask which differ: development groups where operators may run up to warning without \
                 waiting, or production where only normal runs start at once and supervisors decide less. Set the levels of \
                 custom roles up to your own directly (apply_change kind role_limits, the role's whole list); the built-in \
                 roles' levels (operator, supervisor, ...) and any level above your own are a person's decision: propose \
                 them with propose_change kind role_limits."
                    .into()
            },
            tools: &["get_reference", "get_role_limits", "apply_change", "propose_change"],
            person: "Confirm levels above the setup token's own in Settings -> Proposals, or edit them in Admin -> Roles and permissions.",
            perms: &["roles.manage"],
        },
        Step {
            key: "notify",
            title: "Notifications",
            required: true,
            state: state(notify_rules > 0, mail || slack),
            facts: format!("{notify_rules} notification rules; mail {}, Slack {}", if mail { "set" } else { "not set" }, if slack { "connected" } else { "not connected" }),
            next: if notify_rules > 0 {
                "Done. People choose their own in Account -> Notifications.".into()
            } else {
                "Ask where the team wants to hear about failures, deploys and hosts (Slack channel, mail, webhook). Set mail or webhooks without secrets (set_notify_connection), write notification rules after preview_notify_rule (put_notify_rule): leave trial work out, use min_level or a summary (send: 10min, hour, day) for noisy events. Secrets (SMTP password, webhook key, Slack token) a person enters on the web.".into()
            },
            tools: &["get_notify_settings", "set_notify_connection", "preview_notify_rule", "put_notify_rule", "send_test_notification"],
            person: "Enter secret values in Settings -> Notifications or Chat; check the rules and the delivery log.",
            perms: &["notify.manage"],
        },
        Step {
            key: "automation",
            title: "ActionFlows and schedules (optional)",
            required: false,
            state: state(!flows.is_empty() && schedules > 0, !flows.is_empty() || schedules > 0),
            facts: format!("{} ActionFlows, {schedules} schedules", flows.len()),
            next: "When a task spans hosts or repeats, write an ActionFlow (get_reference(actionflow)) or create_schedule; flows need a review by someone else.".into(),
            tools: &["create_actionflow", "validate_actionflow", "create_schedule", "preview_schedule"],
            person: "Review ActionFlows (someone other than the author).",
            perms: &["book.write", "schedule.manage"],
        },
        Step {
            key: "daily",
            title: "Hand over to daily tokens",
            required: true,
            // Done: at least one live operator token, and every operator / supervisor token has an
            // upper approver. Supervisor tokens are optional.
            state: state(!op_tok.is_empty() && daily_no_upper.is_empty(), !op_tok.is_empty() || !sup_tok.is_empty()),
            facts: format!(
                "{} operator token(s), {} supervisor token(s) (optional); tokens without an upper approver: {}",
                op_tok.len(),
                sup_tok.len(),
                if daily_no_upper.is_empty() { "none".to_string() } else { daily_no_upper.join(", ") }
            ),
            next: "Done when at least one operator token exists and every operator or supervisor token has an upper approver (a token a person makes for themselves gets that person). Each person makes their own AI tokens in the Web UI (Account -> My AI tokens), for example an operator token for writing and asking; their upper approver is that person. An admin can also issue shared tokens in MCP. This ai-setup token stays the admin's management token for settings and administration, not for daily work; it is temporary on purpose, and when it ends the admin extends it in MCP -> Tokens -> Temporary (same token, nothing to re-add).".into(),
            tools: &[],
            person: "Each person: Account -> My AI tokens -> Create token, then run the shown claude mcp add command where they use the AI tool.",
            perms: &[],
        },
        Step {
            key: "add_hosts",
            title: "Add more servers: another OS or role (repeat any time)",
            required: false,
            // Never done: run it whenever servers join.
            state: if pending > 0 || ungrouped > 0 || mismatch > 0 { "partial" } else { "todo" },
            facts: format!(
                "{} accepted hosts ({}), {pending} waiting to be accepted, {ungrouped} without a group, {} groups",
                accepted.len(),
                os_mix,
                groups.len()
            ),
            next: format!("Ask which servers join and what they do (OS, role: web, AP, DB, cache, queue, container). 1) Install VGENT on each: unpack the vgent package for its OS and run bin/virca.sh start --vserv <this server's ip>:{port} (Windows: bin\\virca.ps1 start -Vserv ...) (port {port} must be reachable); 2) if auto register is off, accept it (accept_host) once the person confirms it is theirs; 3) look at it with match_library(host) (inspect_host for details) and confirm its software and what it does for the business; 4) put it in a group: an existing one for the same work, or a new OS + business group (create_action_group, which asks to deploy base), then set_host_config; add the software it runs with install_library(addon, group), so the files are asked to be deployed (a supervisor decides); 5) once deployed, run the library ActionBooks on it and explain the findings (analysis), and propose new functions or ActionBooks for what the library does not cover; 6) if the new role needs other levels, set them per action group (apply_change kind role_limits for a custom role up to your own level; a built-in role's levels or a higher level: propose it).", port = s.settings.vgent_port),
            tools: &["list_hosts", "accept_host", "match_library", "inspect_host", "install_library", "list_action_groups", "update_action_group", "set_host_config", "create_action_group", "list_actionbooks", "execute", "get_execution_report", "create_actionbook", "apply_change"],
            person: "Install VGENT on the new server (bin/virca.sh start --vserv <ip>:<server.port>); say which hosts are yours; decide the deploy requests.",
            perms: &["group.manage", "host.accept"],
        },
        Step {
            key: "people",
            title: "Manage people and AI tokens (repeat as the team grows)",
            required: false,
            // Never done: review whenever people join, move or leave.
            state: if no_upper.is_empty() { "todo" } else { "partial" },
            facts: format!(
                "{} active people ({supervisors} supervisors), {} active AI tokens; without an upper approver: {}",
                live_users.len(),
                tokens.len(),
                if no_upper.is_empty() { "none".to_string() } else { no_upper.join(", ") }
            ),
            next: "Start with list_people and summarise who can do what: roles, approval chains, gaps (no approver), temporary accounts, tokens unused for long or past their owner. Then do what the person asks, one change at a time, directly with apply_change: invite people (invite_user; the person sets their password from a one-time link an admin sends from Users), change roles, end dates or disable leavers (change_user), set who decides for whom (upper_approver; people to their lead, leads to an admin, AI tokens to their owner or an AI supervisor), the default approvers (default_approvers); make roles (save_role) and AI tokens (issue_token: the value once, for the person; revoke_token). You give nothing beyond your own permissions and level, and never change your own account, token or chain, nor an admin's. viewer and roles within your own you give directly; operator, ai-operator and supervisor hold flow.review or run.approve (decisions you do not hold), so propose them (propose_change invite_user or change_user) and an admin confirms in Settings -> Proposals.".into(),
            tools: &["list_people", "apply_change", "save_role", "issue_token", "revoke_token", "propose_change", "list_proposals", "get_role_limits"],
            person: "Send invite links and set first passwords in Users; confirm proposals for roles that decide in Settings -> Proposals.",
            perms: &["users.manage", "roles.manage", "tokens.manage", "approvers.manage"],
        },
        {
            let f = crate::incidents::setup_facts(s);
            let (sources, used, on, rules) = (f.sources, f.used, f.processor_on, f.rules);
            let builtins = if f.builtins.is_empty() {
                "none yet".to_string()
            } else {
                f.builtins.iter().map(|(n, e)| format!("{n} {}", if *e { "on" } else { "off" })).collect::<Vec<_>>().join(", ")
            };
            Step {
                key: "incidents",
                title: "Take events from monitoring and handle incidents (optional)",
                required: false,
                state: state(sources > 0 && used > 0 && on && rules > 0, sources > 0 || on || rules > 0),
                facts: format!(
                    "{sources} webhook source(s), {used} have sent events; built-in: {builtins}; incident processor {}; {rules} grouping and response rule(s) besides the starter catch-alls",
                    if on { "on" } else { "off" }
                ),
                next: "Run the three incident setup prompts in order, each with the person. setup_incident_source: per monitoring tool, what it sends, a sample payload, the adapter or incident-webhook, mode, close, group_default, then create_event_source and check the first events; change a source later with update_event_source, replace a lost token with reissue_event_source_token, remove one with revoke_event_source; the HMAC secret is typed by the person on the Event page (never sent through MCP); VIRCA's built-in sources (actionbook, watcher) are switched with set_event_source_enabled. setup_incident_grouping: grouping rules from the alerts that arrived, checked with propose_grouping against the last 7 days; rules for one tool go on its source (source param), shared rules are for the built-in sources and grouping across sources; reorder_grouping and delete_grouping (turning a rule off is the reversible choice). setup_incident_response: response rules per incident name (notify, book, flow, ai or ask and the on: outcomes, the run_as token a person creates), propose_response then save_response, then the notification rule for incident.*: preview_notify_rule, then put_notify_rule. Turn the incident processor on (set_incident_processor) and check with get_incident_status and list_incidents after the first events arrive.".into(),
                tools: &["create_event_source", "update_event_source", "reissue_event_source_token", "revoke_event_source", "set_event_source_enabled", "list_event_sources", "list_event_adapters", "put_event_adapter", "test_event_adapter", "list_alerts", "list_grouping", "propose_grouping", "save_grouping", "reorder_grouping", "delete_grouping", "list_responses", "propose_response", "save_response", "reorder_responses", "put_response_defaults", "set_incident_processor", "get_incident_status", "list_incidents", "preview_notify_rule", "put_notify_rule"],
                person: "Enter the URL and token in the monitoring system; set the HMAC secret on the Event page when the tool signs requests; create the AI tokens response steps run as (role ai-operator); open port 7801's /api/hook/ path to the monitoring system through the firewall when it is outside.",
                perms: &["event.manage", "incident.grouping", "incident.rules", "notify.manage"],
            }
        },
        {
            // Security checks: groups with a scanner's files deployed, and which of them scan on a schedule.
            let mut scan_groups: Vec<String> = s
                .store
                .deployments(None, None)?
                .into_iter()
                .filter(|d| SCANNERS.contains(&d.name.as_str()))
                .map(|d| d.action_group)
                .collect();
            scan_groups.sort();
            scan_groups.dedup();
            let scheduled: Vec<String> = s
                .store
                .schedules()?
                .into_iter()
                .filter(|x| x.enabled && x.kind == "book" && x.target == SECURITY_BOOK)
                .map(|x| x.group)
                .collect();
            let unscheduled: Vec<&String> = scan_groups.iter().filter(|g| !scheduled.contains(g)).collect();
            Step {
                key: "security",
                title: "Security checks: vulnerability scans (optional)",
                required: false,
                state: state(!scan_groups.is_empty() && unscheduled.is_empty(), !scan_groups.is_empty()),
                facts: format!(
                    "groups with scanner files: {}; scheduled scans ({SECURITY_BOOK}): {}; not scheduled: {}",
                    if scan_groups.is_empty() { "none".to_string() } else { scan_groups.join(", ") },
                    scheduled.len(),
                    if unscheduled.is_empty() { "none".to_string() } else { unscheduled.iter().map(|g| g.as_str()).collect::<Vec<_>>().join(", ") }
                ),
                next: format!(
                    "Security scans are the library add-on security; it joins any action group. Go part by part and wait for each. \
1) Which groups: ask which groups to scan (list_action_groups), usually production and internet-facing ones first. \
2) Files: install_library(addon: security, group) asks to deploy scan_scope, vuln_scan and the scanner status files; a person decides each deploy request; call install_library again to save the books. A scan reads only but is real load, so its severity grows with what it reads and every run goes through approval: security_scan (OS packages, minor), security_scan_paths (bounded application paths, warning), security_scan_full (large path or whole disk, major). \
3) Look before scanning: run {PREFLIGHT_BOOK} on one host per group (execute with a purpose). It reports installed scanners, what a scan would cover (OS packages, container images, application directories with size and JAR count; local filesystems only) and whether CPU, IO and memory are all free enough now. Explain it to the person: which paths go to security_scan_paths and which are large, and when the host is quiet. \
4) Install scanners separately, only where missing: either the person installs trivy or grype with their own package tools, or install_library(addon: security, group, optional: true) deploys the change files and {INSTALL_BOOK} installs into VGENT's lib/bin and downloads the database (severity warning, needs internet or a mirror). Installing is never part of a scan. \
5) First scan: run {SECURITY_BOOK} on one host. It starts only when the host is free enough, caps the scanner (cgroup or one Go thread, memory limit, lowest priority) and pauses it while the services need the host; for a sensitive host agree on pacing (rest_seconds) so it runs slower but lighter. Explain the counts, how long it took and how long it paused. \
6) Schedule {SECURITY_BOOK} per group at the quiet time preflight showed, for example weekly at night (create_schedule kind book, target {SECURITY_BOOK}, group, cron such as 0 3 * * 0); the schedule waits for an approver once. Agree whether critical findings fail the run (param fail_on_critical: true) so the failed-run notification reaches the security owner (put_notify_rule). Schedule {INSTALL_BOOK} with update_db only for hosts that cannot update the database during a scan."
                ),
                tools: &["list_action_groups", "inspect_host", "list_library", "install_library", "list_deploy_requests", "execute", "get_execution_report", "create_schedule", "preview_schedule", "put_notify_rule"],
                person: "Decide the deploy requests (Requests -> Deploy); approve installing scanners (or install them yourself with your package tools) and the first scan; set the schedule to run as someone whose level covers it.",
                perms: &["function.write", "deploy.request", "schedule.manage"],
            }
        },
        Step {
            key: "slack",
            title: "Work from Slack (optional)",
            required: false,
            state: state(slack && chat_rules > 0 && chat_links > 0, slack || chat_rules > 0 || chat_links > 0),
            facts: format!(
                "Slack {}, {} channel rule(s), {chat_links} linked people",
                if slack { "connected" } else { "not connected" },
                chat_rules,
            ),
            next: if !slack {
                let manifest = crate::chat::default_socket_manifest_yaml();
                format!(
                    "Guide them one part at a time and wait for each to work before the next. \
Socket Mode is the default and needs no public HTTPS tunnel or open inbound port. \
1) Open Settings -> Chat and click Create Slack App (pre-filled deep-link), or create an app at api.slack.com/apps -> Create New App -> From a manifest with this Socket Mode manifest:\n{manifest}\n\
Install the app to the workspace. \
2) In the Slack app's Basic Information -> App-Level Tokens, generate a token (`xapp-...`) with the `connections:write` scope. \
3) In Settings -> Chat, paste the Bot User OAuth Token (`xoxb-...`) and App-Level Token (`xapp-...`) and save — never paste tokens in this chat. (HTTP webhook mode is optional if vserv is already behind a public HTTPS address and uses the Signing Secret instead of `xapp-...`.) \
4) Add channel rules in Settings -> Chat using the channel picker dropdown (or channel ID `C...`) and invite the bot to each channel (`/invite @virca`). \
Then come back to this step."
                )
            } else if chat_rules == 0 {
                "Slack is connected but no channel gets anything: the admin adds channel rules in Settings -> Chat (approvals, deploys, proposals, results) using the channel picker dropdown (or channel ID `C...` from channel About) and invites the bot (`/invite @virca`). Also add Slack as a destination to existing notification rules (Settings -> Notifications), which otherwise stay inside VIRCA only.".into()
            } else if chat_links == 0 {
                "Each person links their Slack user: sign in as that person, Account -> Slack gives a code (10 minutes), then type `/virca link <code>` in Slack as a plain message - no backticks, quotes or formatting, and not in a thread, or Slack posts it as text instead of running the command. `/virca me` shows who they are. If notification rules still deliver only inside VIRCA, add Slack to them (Settings -> Notifications).".into()
            } else if !runner {
                "Done. To also run `/virca ask` requests from Slack with AI, see the optional `ask_runner` step.".into()
            } else {
                "Done.".into()
            },
            tools: &[],
            person: "Create the Slack app from Settings -> Chat (Create Slack App deep-link or Socket Mode manifest — no public HTTPS tunnel required); create an App-Level Token (xapp-...) with connections:write; enter the bot token (xoxb-...) and app token in Settings -> Chat; add channel rules and invite @virca; link each Slack user (Account -> Slack, /virca link <code>).",
            perms: &[],
        },
        Step {
            key: "ask_runner",
            title: "Run Ask requests with the AI API (optional)",
            required: false,
            state: state(runner, false),
            facts: format!("AI API for /virca ask {}", if runner { "configured" } else { "not configured" }),
            next: if !runner {
                "/virca ask needs an AI API profile: VSERV calls the AI model itself, acting with the asker's own permissions, so no personal token is needed. \
Steps for an admin, in the Web UI: VPILOT console -> AI settings: add an AI profile (provider, model, API key) and make sure the ask_ticket route resolves to it. \
Until then new requests are refused with \"ai not configured\". \
If a request fails, the Ask page shows why and logs/vserv.log has the details."
                    .into()
            } else {
                "Done. Try /virca ask <request> in Slack as a plain message: the answer comes in the thread. If it fails, open Web UI -> Ask for the reason.".into()
            },
            tools: &[],
            person: "In VPILOT console -> AI settings, add an AI profile (provider, model, API key).",
            perms: &[],
        },
        Step {
            key: "ai_key",
            title: "Let ActionBooks ask AI (optional)",
            required: false,
            state: state(crate::llm::configured(s), false),
            facts: if crate::llm::configured(s) { "set".into() } else { "not set".into() },
            next: "Only if ActionBooks should call ai_ask / ai_struct: the admin sets an LLM provider key (Anthropic, OpenAI or Gemini) in VPILOT console -> AI settings.".into(),
            tools: &[],
            person: "Set the provider and key in VPILOT console -> AI settings.",
            perms: &[],
        },
    ])
}

/// Whether every required step is done.
pub fn complete(s: &State) -> bool {
    steps(s).map(|v| v.iter().all(|x| !x.required || x.state == "done")).unwrap_or(false)
}

pub fn status(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let all = steps(s)?;
    let done = all.iter().all(|x| !x.required || x.state == "done");
    let next = all.iter().find(|x| x.required && x.state != "done").map(|x| x.key);
    let rows: Vec<Value> = all
        .iter()
        .map(|x| {
            json!({
                "key": x.key, "title": x.title, "required": x.required, "state": x.state, "facts": x.facts,
                "next": x.next, "tools": x.tools, "person": x.person,
                "can": x.perms.iter().all(|k| p.has(k)),
                "prompt": (!x.required).then(|| prompt_name(x.key)),
            })
        })
        .collect();
    let later: Vec<Value> = all
        .iter()
        .filter(|x| !x.required && x.state != "done")
        .map(|x| json!({"title": x.title, "command": format!("/mcp__virca__{}", prompt_name(x.key))}))
        .collect();
    Ok(json!({
        "complete": done,
        "next_step": next,
        "steps": rows,
        "later": later,
        "how_to_lead": LEAD,
    }))
}

/// MCP prompt that sets up one optional step on its own (Claude Code shows it as /mcp__<server>__<name>).
pub fn prompt_name(key: &str) -> String {
    format!("setup_{key}")
}

/// Optional steps, as (prompt name, title), for prompts/list.
pub fn optional_prompts(s: &State) -> Vec<(String, &'static str)> {
    steps(s)
        .map(|v| v.iter().filter(|x| !x.required).map(|x| (prompt_name(x.key), x.title)).collect())
        .unwrap_or_default()
}

/// The prompt text for one optional step, or None if `name` is not one.
pub fn optional_prompt(s: &State, name: &str) -> Option<String> {
    let step = steps(s).ok()?.into_iter().find(|x| !x.required && prompt_name(x.key) == name)?;
    Some(format!(
        "Set up \"{}\" in VIRCA with me. Call get_setup_status and work only on its step \"{}\": tell me in a few \
         lines where it stands, then take me through it one part at a time. Ask before changing anything, and tell me \
         exactly what I need to do in the Web UI or on the server when a part is mine.",
        step.title, step.key
    ))
}

pub const LEAD: &str = "Lead the user through setup one step at a time: say in two or three lines what is done and \
what comes next, ask before you change anything, do the step with the listed tools, then call get_setup_status \
again. When a step is the person's (secret values, first passwords, approvals and other decisions, roles that decide), \
say exactly where in the Web UI to do it and wait. Never try to work around a permission. The required steps \
build the base: hosts, groups, deciders, functions, books, role levels, notifications, daily tokens. Do not start \
optional steps on your own: when the required ones are done, list each item of `later` with its command (for example \
/mcp__virca__setup_slack) and say the person can run it any time later with the setup token to set that up.";

/// Extra MCP instructions: while setup is unfinished, for a principal that can propose settings;
/// once it is done, an ai-setup token (the admin's management token) gets the management menu.
pub fn mcp_instructions(s: &State, p: &Principal) -> String {
    if !p.has("settings.propose") {
        return String::new();
    }
    if !complete(s) {
        return format!(
            " SETUP IS NOT FINISHED. Before anything else, call get_setup_status and lead the user through it, even if they \
             only greet you. {LEAD} The full guide is get_reference(setup)."
        );
    }
    if !p.perms.roles.iter().any(|r| r == "ai-setup") {
        return String::new();
    }
    let menu: Vec<String> = optional_prompts(s).iter().map(|(n, t)| format!("/mcp__virca__{n} ({t})")).collect();
    format!(
        " This is the admin's management token: setup is done, and settings and administration go through it. When \
         the user greets you or asks what you can do, show this menu in a few lines: {}; /mcp__virca__setup to check \
         the whole setup again. It makes setup changes directly with its own permissions (nothing beyond them); secret values \
         and first passwords are the person's, on the web, and roles that decide are proposed for an admin. Daily work (writing \
         functions and ActionBooks, asking for runs) belongs to each person's own operator token, not this one. The \
         token is temporary on purpose: when it ends, the admin extends it in MCP -> Tokens -> Temporary (same token, \
         nothing to re-add).",
        menu.join(", ")
    )
}

pub const PROMPT: &str = "Set up VIRCA with me. Call get_setup_status, tell me in a few lines where we are and what \
comes next, and take me through the remaining steps one by one. Ask before changing anything, and tell me exactly \
what I need to do in the Web UI when a step is mine.";

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/setup-status", get(|AxState(s): S, a: Auth| async move { status(&s, &(&a).into()).map(Json) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_install_is_not_set_up_and_says_what_comes_next() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.add_mcp_token("ai_setup", "h", "ai-setup", "boss", 0).unwrap();
        s.store.add_mcp_token("ai_op", "h2", "operator", "boss", 0).unwrap();
        let ai = Principal::for_test(&s, "ai_setup", "ai-setup", true);
        let op = Principal::for_test(&s, "ai_op", "operator", true);
        let v = status(&s, &ai).unwrap_or_else(|e| panic!("{}", e.1));
        assert_eq!(v["complete"], json!(false));
        assert_eq!(v["next_step"], json!("hosts"));
        let later: Vec<_> =
            v["later"].as_array().unwrap().iter().map(|l| l["command"].as_str().unwrap().to_string()).collect();
        assert!(later.contains(&"/mcp__virca__setup_slack".to_string()), "{later:?}");
        assert!(later.contains(&"/mcp__virca__setup_add_hosts".to_string()), "{later:?}");
        assert!(later.contains(&"/mcp__virca__setup_people".to_string()), "{later:?}");
        assert!(optional_prompts(&s).iter().any(|(n, _)| n == "setup_slack"));
        assert!(optional_prompt(&s, "setup_slack").unwrap().contains("\"slack\""));
        assert!(optional_prompt(&s, "setup_hosts").is_none(), "required steps have no own prompt");
        let groups = v["steps"].as_array().unwrap().iter().find(|x| x["key"] == "groups").unwrap().clone();
        assert_eq!(groups["can"], json!(true), "ai-setup manages groups");
        let op_v = status(&s, &op).unwrap_or_else(|e| panic!("{}", e.1));
        let g2 = op_v["steps"].as_array().unwrap().iter().find(|x| x["key"] == "groups").unwrap().clone();
        assert_eq!(g2["can"], json!(false), "operator does not");
        // The setup token gets told to lead; an operator token does not.
        assert!(mcp_instructions(&s, &ai).contains("get_setup_status"));
        assert!(mcp_instructions(&s, &op).is_empty());
        // Tokens without an upper approver are listed.
        let d = v["steps"].as_array().unwrap().iter().find(|x| x["key"] == "deciders").unwrap().clone();
        assert!(d["facts"].as_str().unwrap().contains("mcp:ai_op"), "{d}");
    }

    #[test]
    fn setup_steps_reference_real_tools_and_permissions_and_match_reference() {
        let s = State::for_test();
        let mcp_names: std::collections::BTreeSet<String> =
            crate::mcp::all_tools().into_iter().filter_map(|t| t["name"].as_str().map(String::from)).collect();
        for step in steps(&s).unwrap() {
            for t in step.tools {
                assert!(mcp_names.contains(*t), "setup step `{}` references unknown MCP tool `{t}`", step.key);
            }
            for perm in step.perms {
                assert!(crate::perms::known(perm), "setup step `{}` references unknown permission `{perm}`", step.key);
            }
        }
        // When Slack is connected without channel rules, state must not report done.
        s.store.set_setting("chat.slack.bot_token", "x", "admin", 1).unwrap();
        s.store.set_setting("chat.slack.signing_secret", "y", "admin", 1).unwrap();
        let slack_step = steps(&s).unwrap().into_iter().find(|st| st.key == "slack").unwrap();
        assert_ne!(slack_step.state, "done");
        assert!(slack_step.next.contains("no channel gets anything"));

        // Reference setup guide mentions role levels and install_library.
        let guide = crate::reference::get("setup").to_string();
        assert!(guide.contains("get_role_limits"), "{guide}");
        assert!(guide.contains("install_library"));
        // ... and the incidents step the same way as the checklist.
        for t in
            ["setup_incident_source", "set_event_source_enabled", "delete_grouping", "put_notify_rule", "source param"]
        {
            assert!(guide.contains(t), "the setup reference should name {t}");
        }
        let inc = steps(&s).unwrap().into_iter().find(|st| st.key == "incidents").unwrap();
        for t in ["source param", "set_event_source_enabled", "update_event_source", "Event page", "put_notify_rule"] {
            assert!(inc.next.contains(t), "the incidents step should name {t}: {}", inc.next);
        }
        assert!(inc.perms.contains(&"notify.manage") && inc.person.contains("HMAC secret"));
    }

    #[test]
    fn slack_step_uses_socket_mode_and_splits_optional_ask_runner() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        assert!(!crate::ask::runner_available(&s));
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);

        let before = status(&s, &boss).unwrap_or_else(|e| panic!("{}", e.1));
        let slack_before = before["steps"].as_array().unwrap().iter().find(|x| x["key"] == "slack").unwrap();
        assert_eq!(slack_before["state"], json!("todo"));
        let next_text = slack_before["next"].as_str().unwrap();
        assert!(next_text.contains("Socket Mode"), "{next_text}");
        assert!(!next_text.contains("assistant_view"), "{next_text}");
        let yaml_start = next_text.find("display_information:").expect("manifest YAML embedded in guide");
        let yaml_end = next_text[yaml_start..].find("\nInstall the app").expect("manifest YAML end") + yaml_start;
        let doc: serde_yaml::Value = serde_yaml::from_str(&next_text[yaml_start..yaml_end]).expect("valid YAML");
        assert_eq!(doc["settings"]["socket_mode_enabled"].as_bool(), Some(true));

        crate::chat::update(
            &s,
            &boss,
            &crate::chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-setup-test".into()),
                app_token: Some("xapp-setup-test".into()),
                rules: Some(vec![crate::chat::Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        {
            let db = s.store.db.lock().unwrap();
            db.execute("INSERT INTO chat_link (slack_user, username, linked_ms) VALUES ('U1', 'boss', 1)", []).unwrap();
        }

        let after = status(&s, &boss).unwrap_or_else(|e| panic!("{}", e.1));
        let steps_arr = after["steps"].as_array().unwrap();
        let slack_after = steps_arr.iter().find(|x| x["key"] == "slack").unwrap();
        assert_eq!(slack_after["state"], json!("done"), "{slack_after}");
        let runner_step = steps_arr.iter().find(|x| x["key"] == "ask_runner").unwrap();
        assert_eq!(runner_step["required"], json!(false));
        assert_eq!(runner_step["state"], json!("todo"), "{runner_step}");
        let later: Vec<_> =
            after["later"].as_array().unwrap().iter().map(|l| l["command"].as_str().unwrap().to_string()).collect();
        assert!(later.contains(&"/mcp__virca__setup_ask_runner".to_string()), "{later:?}");
        assert!(!later.contains(&"/mcp__virca__setup_slack".to_string()), "{later:?}");
    }
}
