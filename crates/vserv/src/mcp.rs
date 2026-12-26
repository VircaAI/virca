// SPDX-License-Identifier: AGPL-3.0-only

//! MCP server on `POST /mcp` (Streamable HTTP, JSON responses).
//!
//! Auth is an MCP token (`Authorization: Bearer ...`) issued by an admin in the Web UI. A token acts
//! with the roles it holds (usually one operator token and one supervisor token per AI tool) and
//! follows exactly the same permission rules as a person (perms.rs).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::{self as ops, Principal};
use crate::registry::State;

const PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermRule {
    AnyAuth,
    Need(&'static str),
    Any(&'static [&'static str]),
    /// Requires the permission AND `p.perms.decide_max.is_some()`.
    Decide(&'static str),
    /// Only available when `p.ask.is_some()`.
    AskOnly,
    /// Only available when `p.incident.is_some()`.
    IncidentOnly,
}

impl PermRule {
    pub fn matches(&self, p: &Principal) -> bool {
        match self {
            PermRule::AnyAuth => true,
            PermRule::Need(perm) => p.has(perm),
            PermRule::Any(perms) => perms.iter().any(|perm| p.has(perm)),
            PermRule::Decide(perm) => p.has(perm) && p.perms.decide_max.is_some(),
            PermRule::AskOnly => p.ask.is_some(),
            PermRule::IncidentOnly => p.incident.is_some(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolCategory {
    FleetRead,
    ActionExec,
    /// Creating, changing, enabling or deleting schedules: standing work, not one incident's response.
    ScheduleAdmin,
    ActionAuthor,
    Governance,
    NotifyAdmin,
    IncidentAdmin,
    SystemAdmin,
    LifecycleAsk,
    LifecycleInc,
    #[allow(dead_code)]
    LifecycleChat,
}

#[derive(Debug, Clone, Copy)]
pub struct ToolMeta {
    pub name: &'static str,
    pub rule: PermRule,
    /// What the tool is about, and whether it only reads: descriptive (tests and docs check them);
    /// what a caller may call is decided by `rule` alone.
    #[cfg_attr(not(test), allow(dead_code))]
    pub category: ToolCategory,
    #[cfg_attr(not(test), allow(dead_code))]
    pub read_only: bool,
    /// When true, `dispatch()` records a `mcp.call` audit entry.
    /// `inspect_host` MUST have `read_only: true` and `audit_call: true`.
    pub audit_call: bool,
}

const fn ro(name: &'static str, rule: PermRule, category: ToolCategory) -> ToolMeta {
    ToolMeta { name, rule, category, read_only: true, audit_call: false }
}

const fn rw(name: &'static str, rule: PermRule, category: ToolCategory) -> ToolMeta {
    ToolMeta { name, rule, category, read_only: false, audit_call: true }
}

/// Declarative single source of truth for every MCP tool's permission rule,
/// category, read-only classification, and `mcp.call` audit behavior.
pub const TOOL_META: &[ToolMeta] = &[
    // Core tools (77)
    ro("list_hosts", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_context_card", PermRule::Need("view"), ToolCategory::FleetRead),
    // Changes no VIRCA state (it writes one `ai.call` audit entry), so every task policy allows it.
    ToolMeta {
        name: "report_ai_call",
        rule: PermRule::AnyAuth,
        category: ToolCategory::FleetRead,
        read_only: true,
        audit_call: false,
    },
    ro("get_host_info", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_action_groups", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_functions", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_function", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("create_function", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    rw("update_function", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    ro("validate_function", PermRule::Need("view"), ToolCategory::ActionAuthor),
    ro("list_function_requests", PermRule::Need("view"), ToolCategory::ActionAuthor),
    rw("request_function", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    rw("add_need", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    rw("claim_function_request", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    rw(
        "decline_function_request",
        PermRule::Any(&["function_request.decline", "function.write"]),
        ToolCategory::ActionAuthor,
    ),
    rw("request_deploy", PermRule::Need("deploy.request"), ToolCategory::ActionAuthor),
    ro("get_request", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_my_requests", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("cancel_request", PermRule::Need("deploy.request"), ToolCategory::ActionAuthor),
    ro("list_deploy_requests", PermRule::Need("view"), ToolCategory::Governance),
    rw("decide_deploy_request", PermRule::Decide("deploy.decide"), ToolCategory::Governance),
    ro("get_reference", PermRule::Need("view"), ToolCategory::FleetRead),
    ToolMeta {
        name: "inspect_host",
        rule: PermRule::Need("host.inspect"),
        category: ToolCategory::FleetRead,
        read_only: true,
        audit_call: true,
    },
    ro("list_library", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("match_library", PermRule::Need("host.inspect"), ToolCategory::FleetRead),
    rw("install_library", PermRule::Need("function.write"), ToolCategory::ActionAuthor),
    ro("list_actionbooks", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_actionbook", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("create_actionbook", PermRule::Need("book.write"), ToolCategory::ActionAuthor),
    rw("update_actionbook", PermRule::Need("book.write"), ToolCategory::ActionAuthor),
    ro("validate_actionbook", PermRule::Need("view"), ToolCategory::ActionAuthor),
    ro("list_actionflows", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_actionflow", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("create_actionflow", PermRule::Need("book.write"), ToolCategory::ActionAuthor),
    rw("update_actionflow", PermRule::Need("book.write"), ToolCategory::ActionAuthor),
    ro("validate_actionflow", PermRule::Need("view"), ToolCategory::ActionAuthor),
    rw("execute", PermRule::Need("run.execute"), ToolCategory::ActionExec),
    ro("get_execution_report", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_execution_result", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_schedules", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_schedule", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("create_schedule", PermRule::Need("schedule.manage"), ToolCategory::ScheduleAdmin),
    rw("set_schedule_enabled", PermRule::Need("schedule.manage"), ToolCategory::ScheduleAdmin),
    rw("delete_schedule", PermRule::Need("schedule.manage"), ToolCategory::ScheduleAdmin),
    ro("search_action_logs", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_flow_run", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_pages", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_page", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("save_page", PermRule::Need("page.write"), ToolCategory::ActionAuthor),
    ro("validate_page", PermRule::Need("view"), ToolCategory::ActionAuthor),
    // A page only reads, so read-only tool sets may run one; each run is still audited.
    ToolMeta {
        name: "run_page",
        rule: PermRule::Need("view"),
        category: ToolCategory::FleetRead,
        read_only: true,
        audit_call: true,
    },
    ro("get_page_run", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("cancel_execution", PermRule::Need("run.execute"), ToolCategory::ActionExec),
    rw("cancel_flow_run", PermRule::Need("run.execute"), ToolCategory::ActionExec),
    rw("review_actionflow", PermRule::Need("flow.review"), ToolCategory::Governance),
    rw("approve_run", PermRule::Decide("run.approve"), ToolCategory::Governance),
    rw("reject_run", PermRule::Decide("run.approve"), ToolCategory::Governance),
    rw("update_schedule", PermRule::Need("schedule.manage"), ToolCategory::ScheduleAdmin),
    ro("preview_schedule", PermRule::Need("view"), ToolCategory::FleetRead),
    rw("approve_schedule", PermRule::Decide("run.approve"), ToolCategory::Governance),
    rw("undeploy_function", PermRule::Need("function.undeploy"), ToolCategory::Governance),
    rw("delete_function_file", PermRule::Need("function.delete"), ToolCategory::Governance),
    rw("create_action_group", PermRule::Need("group.manage"), ToolCategory::SystemAdmin),
    rw("update_action_group", PermRule::Need("group.manage"), ToolCategory::SystemAdmin),
    rw("set_host_config", PermRule::Need("host.tags"), ToolCategory::SystemAdmin),
    ro("list_executions", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_approval", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_approval_breakdown", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("list_approvals", PermRule::Need("view"), ToolCategory::FleetRead),
    ro("get_setup_status", PermRule::Need("view"), ToolCategory::SystemAdmin),
    rw("propose_change", PermRule::Need("settings.propose"), ToolCategory::SystemAdmin),
    ro("list_people", PermRule::Need("settings.propose"), ToolCategory::SystemAdmin),
    ro("list_proposals", PermRule::Need("view"), ToolCategory::SystemAdmin),
    ro("get_approval_lines", PermRule::Need("view"), ToolCategory::Governance),
    rw("set_approval_lines", PermRule::Need("lines.manage"), ToolCategory::Governance),
    ro("preview_approval_line", PermRule::Need("view"), ToolCategory::Governance),
    ro("list_trust", PermRule::Need("view"), ToolCategory::Governance),
    rw("mark_trust", PermRule::Need("approval.trust"), ToolCategory::Governance),
    rw("unmark_trust", PermRule::Need("approval.trust"), ToolCategory::Governance),
    rw("cancel_approval", PermRule::Any(&["run.execute", "users.manage"]), ToolCategory::ActionExec),
    // Notification tools (14)
    ro("list_notification_feed", PermRule::AnyAuth, ToolCategory::NotifyAdmin),
    ro("get_notify_settings", PermRule::Any(&["notify.manage", "notify.connect"]), ToolCategory::NotifyAdmin),
    ro("preview_notify_rule", PermRule::Need("notify.manage"), ToolCategory::NotifyAdmin),
    rw("put_notify_rule", PermRule::Need("notify.manage"), ToolCategory::NotifyAdmin),
    rw("delete_notify_rule", PermRule::Need("notify.manage"), ToolCategory::NotifyAdmin),
    ro(
        "notify_history",
        PermRule::Any(&["notify.manage", "lines.manage", "settings.manage"]),
        ToolCategory::NotifyAdmin,
    ),
    rw(
        "revert_notify_rules",
        PermRule::Any(&["notify.manage", "lines.manage", "settings.manage"]),
        ToolCategory::NotifyAdmin,
    ),
    ro("list_silences", PermRule::Need("view"), ToolCategory::NotifyAdmin),
    rw("silence", PermRule::Any(&["notify.silence", "notify.self"]), ToolCategory::NotifyAdmin),
    rw("end_silence", PermRule::Any(&["notify.silence", "notify.self"]), ToolCategory::NotifyAdmin),
    ro("get_my_notifications", PermRule::AnyAuth, ToolCategory::NotifyAdmin),
    rw("set_my_notifications", PermRule::Need("notify.self"), ToolCategory::NotifyAdmin),
    rw("set_notify_connection", PermRule::Need("notify.connect"), ToolCategory::NotifyAdmin),
    rw("send_test_notification", PermRule::Any(&["notify.manage", "notify.connect"]), ToolCategory::NotifyAdmin),
    // Incident management tools (18)
    ro("list_event_sources", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("list_event_adapters", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("get_event_adapter", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    rw("put_event_adapter", PermRule::Need("event.manage"), ToolCategory::IncidentAdmin),
    ro("test_event_adapter", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("get_incident_rules", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    rw("put_incident_rules", PermRule::Need("incident.rules"), ToolCategory::IncidentAdmin),
    ro("preview_incident_rules", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("validate_incident_rules", PermRule::Need("incident.rules"), ToolCategory::IncidentAdmin),
    ro("incident_rules_history", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    rw("revert_incident_rules", PermRule::Need("incident.rules"), ToolCategory::IncidentAdmin),
    ro("get_incident_status", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("list_incidents", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("list_alerts", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    ro("get_incident_record", PermRule::Need("incident.view"), ToolCategory::IncidentAdmin),
    rw("resolve_incident", PermRule::Need("incident.resolve"), ToolCategory::IncidentAdmin),
    rw("reopen_incident", PermRule::Need("incident.resolve"), ToolCategory::IncidentAdmin),
    rw("create_event_source", PermRule::Need("event.manage"), ToolCategory::IncidentAdmin),
    rw("revoke_event_source", PermRule::Need("event.manage"), ToolCategory::IncidentAdmin),
    rw("set_incident_processor", PermRule::Need("incident.rules"), ToolCategory::IncidentAdmin),
    rw("reprocess_dead_events", PermRule::Need("event.manage"), ToolCategory::IncidentAdmin),
    // Ask lifecycle tools (4)
    ro("get_ask", PermRule::AskOnly, ToolCategory::LifecycleAsk),
    rw("reply_ask", PermRule::AskOnly, ToolCategory::LifecycleAsk),
    rw("complete_ask", PermRule::AskOnly, ToolCategory::LifecycleAsk),
    rw("wait_ask", PermRule::AskOnly, ToolCategory::LifecycleAsk),
    rw("report_observation", PermRule::AskOnly, ToolCategory::LifecycleAsk),
    // Incident handling tools (3)
    ro("get_incident", PermRule::IncidentOnly, ToolCategory::LifecycleInc),
    rw("note_incident", PermRule::IncidentOnly, ToolCategory::LifecycleInc),
    rw("complete_incident", PermRule::IncidentOnly, ToolCategory::LifecycleInc),
];

pub fn tool_meta(name: &str) -> Option<&'static ToolMeta> {
    TOOL_META.iter().find(|m| m.name == name)
}

/// The tools `p` may call: those whose permission rule its role (and run context) meets. Nothing
/// else filters them: an AI run's limits are its acting principal's role, including the role's run
/// ceiling checked when it starts a run.
pub fn tools_for(s: &State, p: &Principal) -> Vec<Value> {
    let mut all = tools(&crate::approval::language_rule(s));
    if p.ask.is_some() {
        all.extend(crate::ask::mcp_tools());
    }
    if p.incident.is_some() {
        all.extend(crate::incidents::incident_tools());
    }
    all.into_iter().filter(|t| t["name"].as_str().and_then(tool_meta).is_some_and(|m| m.rule.matches(p))).collect()
}

fn tool(name: &str, description: &str, props: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": props, "required": required },
    })
}

#[cfg(test)]
pub(crate) fn all_tools() -> Vec<Value> {
    let mut v = tools("");
    v.extend(crate::ask::mcp_tools());
    v
}

fn tools(language_rule: &str) -> Vec<Value> {
    let s = json!({"type": "string"});
    let n = json!({"type": "integer"});
    let params = json!({"type": "object", "additionalProperties": {"type": "string"}, "description": "string values"});
    let os = json!({"type": "string", "enum": ["linux", "darwin", "windows"]});
    let mut v = vec![
        tool(
            "list_hosts",
            "Hosts with vid (virca id), hostname, OS, action group, tags, state and whether they are active. Optional filters: group, tag, os (linux|darwin|windows), active. Use vid values (or conditions like group:web&tag:prod) for a flow's hosts param.",
            json!({"group": s, "tag": s, "os": s, "active": {"type": "boolean"}}),
            &[],
        ),
        tool("get_host_info", "One host by id or hostname.", json!({"host": s}), &["host"]),
        tool(
            "get_context_card",
            "A short summary (at most 4 KB) of what matters for the work this token was issued for: hosts, action groups and deployed functions, ActionBooks and ActionFlows you may use. For an ask request, AI schedule or incident it is scoped to that work. Read it first.",
            json!({}),
            &[],
        ),
        tool(
            "report_ai_call",
            "Records one model API call you made for this work in the VIRCA audit log (ai.call): provider, model, token counts, cost in micro-USD, and an error if it failed. run_id names the run (for an ask request: ask_<id>_<run>, AI schedule: sched_<id>_<run>, incident: inc_<id>_<action>). Prompts and answers are never sent.",
            json!({
                "run_id": s, "consumer": s, "provider": s, "model": s,
                "input_tokens": n, "output_tokens": n, "cost_micros": n, "error": s
            }),
            &["run_id", "provider", "model"],
        ),
        tool("list_action_groups", "Action groups: OS, description, labels (tags such as env=prod, team=order - each site splits groups its own way), hosts and deployed function files. Work happens inside one group: deploy functions to it and run ActionBooks on all or some of its hosts.", json!({}), &[]),
        tool(
            "list_functions",
            "Function files (latest version each): state, severity, functions, where deployed.",
            json!({}),
            &[],
        ),
        tool(
            "get_function",
            "A function file with its YAML content and version history.",
            json!({"name": s, "os": os, "version": n}),
            &["name", "os"],
        ),
        tool(
            "create_function",
            "Save a function YAML file as a new DRAFT version (name = import name, a-z0-9_). Also used to update. Read get_reference(topic=function) for the format.",
            json!({"name": s, "os": os, "content": s, "note": s}),
            &["name", "os", "content"],
        ),
        tool(
            "update_function",
            "Same as create_function: saves a new DRAFT version.",
            json!({"name": s, "os": os, "content": s, "note": s}),
            &["name", "os", "content"],
        ),
        tool("validate_function", "Check a function YAML file without saving.", json!({"name": s, "content": s}), &["content"]),
        tool(
            "list_function_requests",
            "Requests for functions that someone needs. status: open, claimed, fulfilled, declined (comma separated). q: words to match. Check here and in list_functions before request_function.",
            json!({"status": s, "os": os, "q": s}),
            &[],
        ),
        tool(
            "request_function",
            "Record that a function is needed when an ActionBook cannot be written with deployed functions, then END your task; someone writes and deploys it, and the ActionBook is retried from the start later. title: short name of the capability; spec: inputs, outputs, OS behaviour in detail; purpose: the ActionBook you wanted and why; action_group: where it should run. If similar functions or requests exist you get candidates instead: use them, add_need, or retry with force_new and force_reason.",
            json!({"title": s, "spec": s, "os": os, "severity": s, "purpose": s, "action_group": s, "force_new": {"type": "boolean"}, "force_reason": s}),
            &["title", "spec", "os", "purpose"],
        ),
        tool(
            "add_need",
            "Add your need (purpose, action_group) to an existing open or claimed function request instead of making a duplicate.",
            json!({"request_id": s, "purpose": s, "action_group": s}),
            &["request_id", "purpose"],
        ),
        tool("claim_function_request", "Take an open function request to write the function.", json!({"request_id": s}), &["request_id"]),
        tool(
            "decline_function_request",
            "Decide not to make a function you claimed (reason required).",
            json!({"request_id": s, "note": s}),
            &["request_id", "note"],
        ),
        tool(
            "request_deploy",
            "Ask a supervisor to deploy one function file version to one action group; approving deploys it. base_version: the version deployed to that group now (0 if none) - if the group moves on first, the request goes stale and you rebase. To add a function to an existing file, save a new version of that file (keep existing functions unchanged). function_request: the request this fulfils. Then END your task.",
            json!({"name": s, "os": os, "version": n, "base_version": n, "action_group": s, "function_request": s, "purpose": s}),
            &["name", "os", "version", "base_version", "action_group", "purpose"],
        ),
        tool(
            "get_request",
            "State of a function request or deploy request by id (no waiting).",
            json!({"request_id": s}),
            &["request_id"],
        ),
        tool("list_my_requests", "Function requests and deploy requests you made, claimed or added a need to.", json!({}), &[]),
        tool("cancel_request", "Withdraw your pending deploy request.", json!({"request_id": s}), &["request_id"]),
        tool(
            "list_deploy_requests",
            "Deploy requests. scope: pending (ones you can decide), mine, all.",
            json!({"scope": s}),
            &[],
        ),
        tool(
            "decide_deploy_request",
            "Supervisor tokens only: deploy (approve=true) or reject (note required) a pending deploy request. A reject refuses only that action group; set reject_file=true when the file content itself is wrong, to reject the file version too. Not for requests or versions your token made.",
            json!({"request_id": s, "approve": {"type": "boolean"}, "note": s, "reject_file": {"type": "boolean"}}),
            &["request_id", "approve"],
        ),
        tool(
            "get_reference",
            "How to write a function file (YAML fields, arg types, parsers), an ActionBook, an ActionFlow or an ActionPage report template (syntax, output functions, query sources and options), with a valid example, plus every built-in function with its arguments and description, and what each role (and an MCP token) may do, the setup guide, and how VGENT on each host runs books (concurrency limit, restarts, log caps, vgent.conf settings). Read it before writing. topic: setup | roles | approval | vgent | function | actionbook | actionflow | page | builtins.",
            json!({"topic": {"type": "string", "enum": ["setup", "roles", "approval", "vgent", "function", "actionbook", "actionflow", "page", "builtins"]}}),
            &["topic"],
        ),
        tool(
            "inspect_host",
            "Read-only snapshot from one connected host, collected by vgent: process.list (pid, user, cmd with secrets masked, cpu, rss), usage (cpu, load, memory, swap, network rates over ~1s), filesystem (mounts, type, size, free), nic (interfaces, MAC, IPs, traffic), package.list (installed packages). Use it to look before you write or run anything. args: {limit} for lists.",
            json!({"host": s, "kind": {"type": "string", "enum": ["process.list", "usage", "filesystem", "nic", "package.list"]}, "args": {"type": "object"}}),
            &["host", "kind"],
        ),
        tool(
            "list_library",
            "The VIRCA library: base (OS, processes, disks, network; asked to be deployed to every action group when it is created) and add-ons, one per piece of software or concern (nginx, apache, tomcat, jvm, postgresql, mysql, redis, kafka, docker, k8s-node, security, ...), each with the clues (process names, command lines, packages) that tell a host runs it, suggested tags, read-only function files, optional ones that change the host, and ActionBooks. An action group is OS + business (see naming); add-ons join any group. Use these before writing new functions. os: linux, darwin or windows to filter.",
            json!({"os": s}),
            &[],
        ),
        tool(
            "match_library",
            "Look at one host (its processes and installed packages, read-only) and list the add-ons it runs, strongest first, with the evidence. Ask the person to confirm what the server is and what it does for the business before adding anything.",
            json!({"host": s}),
            &["host"],
        ),
        tool(
            "install_library",
            "Add a library add-on to an existing action group: saves its function files and asks to deploy them to the group (a person decides each request in the Web UI), adds its suggested tags to the group, and saves its ActionBooks once those files are deployed. A group whose hosts run several pieces of software gets several add-ons. addon: base adds base's optional files with optional: true. optional: true also deploys files that change the host. The group must exist: create_action_group makes it (OS + business) and asks to deploy base. Safe to call again; it does only what is still missing and says where each item stands.",
            json!({"addon": s, "group": s, "purpose": s, "optional": {"type": "boolean"}}),
            &["addon", "group"],
        ),
        tool("list_actionbooks", "ActionBooks (.book, run on one host).", json!({}), &[]),
        tool("get_actionbook", "ActionBook source and versions.", json!({"name": s}), &["name"]),
        tool(
            "create_actionbook",
            "Save an ActionBook (.book) as a new version. Also used to update. Read get_reference(topic=actionbook) for the syntax; imported functions are called by bare name.",
            json!({"name": s, "content": s}),
            &["name", "content"],
        ),
        tool("update_actionbook", "Same as create_actionbook.", json!({"name": s, "content": s}), &["name", "content"]),
        tool(
            "validate_actionbook",
            "Check an ActionBook source against approved functions.",
            json!({"content": s}),
            &["content"],
        ),
        tool("list_actionflows", "ActionFlows (.flow, run on the server, send ActionBooks to hosts).", json!({}), &[]),
        tool("get_actionflow", "ActionFlow source, versions and review state.", json!({"name": s}), &["name"]),
        tool(
            "create_actionflow",
            "Save an ActionFlow (.flow) as a new version. A person must review it before it can run. Read get_reference(topic=actionflow) for the syntax.",
            json!({"name": s, "content": s}),
            &["name", "content"],
        ),
        tool("update_actionflow", "Same as create_actionflow.", json!({"name": s, "content": s}), &["name", "content"]),
        tool("validate_actionflow", "Check an ActionFlow source.", json!({"content": s}), &["content"]),
        tool(
            "execute",
            "Run an ActionBook inside one action group (book + group + targets: \"all\", or vids/hostnames/conditions in that group; one approval covers them all), on one host (book + host), or a reviewed ActionFlow (flow). wait_sec (book only, max 600) waits for the result. Runs above the approval-free severity return status pending_approval with an approval_id; an approver (a person, or a token whose role covers the severity via approve_run) decides it. purpose: why you want this run and what it should change, in a few plain sentences; approvers read it next to vserv's own analysis, so always give it when the run may need approval.",
            json!({"book": s, "host": s, "group": s, "targets": s, "flow": s, "params": params, "wait_sec": n, "purpose": s}),
            &[],
        ),
        tool(
            "get_execution_report",
            "What an ActionBook run reported (report() data, in order) with its status. Use this to act on a run.",
            json!({"br_exid": s}),
            &["br_exid"],
        ),
        tool(
            "get_execution_result",
            "Debug view of an ActionBook run: status and the full action log (steps, log() lines). Use get_execution_report to act on a run.",
            json!({"br_exid": s}),
            &["br_exid"],
        ),
        tool("list_schedules", "Scheduled runs (cron, server local time): what runs, next fire time, approval state, last result.", json!({}), &[]),
        tool("get_schedule", "One schedule with its next 5 fire times and recent fire history (started runs link to book run ids or a flow run id).", json!({"schedule": s}), &["schedule"]),
        tool("create_schedule", "Create a repeating run. kind book: target ActionBook, group (action group), targets ('' or all, or vids/hostnames in the group). kind flow: target ActionFlow, params incl. its hosts param. cron: 5 fields (minute hour dom month dow), at least 5 min apart. A schedule above the approval-free severity waits for an approver (approve_schedule or the Web UI); the approval holds only while the content and what it calls stay the same.", json!({"name": s, "kind": s, "target": s, "group": s, "targets": s, "params": {"type": "object"}, "cron": s, "purpose": s}), &["name", "kind", "target", "cron", "purpose"]),
        tool("set_schedule_enabled", "Turn a schedule on or off.", json!({"schedule": s, "enabled": {"type": "boolean"}}), &["schedule", "enabled"]),
        tool("delete_schedule", "Delete a schedule and its history (past runs stay in Runs).", json!({"schedule": s}), &["schedule"]),
        tool("search_action_logs", "Search log lines, steps and reports across ActionBook, ActionFlow and ActionPage (report) runs (newest first, bounded). No q and no kind = the newest lines. q: text (2+ chars); kind: problems|alerts|runtime|outcome|log|info|warn|fatal|step|report; book/host: name contains; days: 1-30 (default 7); limit up to 1000; cursor: pass next_cursor from the previous answer for the next (older) page; it is set while has_more is true.", json!({"q": s, "kind": s, "book": s, "host": s, "days": {"type": "integer"}, "limit": {"type": "integer"}, "cursor": s}), &[]),
        tool("get_flow_run", "Status, reports (the flow's report() data, in order), the ActionBook runs and the log of an ActionFlow run (newest 2000 lines; full_log=true for all).", json!({"fw_exid": s, "full_log": {"type": "boolean"}}), &["fw_exid"]),
        tool("list_pages", "ActionPage report templates (.page): name, title, description, params, official (shipped with VIRCA, saved as a copy to change).", json!({}), &[]),
        tool("get_page", "One ActionPage template with its content.", json!({"name": s}), &["name"]),
        tool("save_page", "Save an ActionPage template as a new version (needs page.write). The page is saved as name (there is no @name header); an invalid page is not saved and the errors (line:col) come back. Read get_reference(topic=page) for the syntax and the query sources first; check with validate_page.", json!({"name": s, "content": s}), &["name", "content"]),
        tool("validate_page", "Check an ActionPage template without saving: errors and warnings with template line:col, and its params.", json!({"content": s}), &["content"]),
        tool("run_page", "Run an ActionPage template (read-only, no approval) with params (string values, by its @param types). Returns pg_exid; with wait_sec (up to 300) waits and returns the finished run with its Markdown (doc). The result is visible to everyone with view.", json!({"name": s, "params": params, "wait_sec": n}), &["name"]),
        tool("get_page_run", "One ActionPage run: status, error (line:col), the Markdown result (doc), the queries it made (sources) and its params.", json!({"pg_exid": s}), &["pg_exid"]),
        tool("cancel_execution", "Stop a running ActionBook run (book run id).", json!({"br_exid": s}), &["br_exid"]),
        tool("cancel_flow_run", "Stop a running ActionFlow run and the ActionBook runs it started.", json!({"fw_exid": s}), &["fw_exid"]),
        tool("review_actionflow", "Review the current content of an ActionFlow so it can run (flow.review; your own flow needs self.decide). sha256 from get_actionflow guards against reviewing a changed flow.", json!({"name": s, "sha256": s, "note": s}), &["name", "sha256", "note"]),
        tool("approve_run", "Approve the current step of a pending run approval (get_approval / list_approvals show its approval line: stages and the current stage). Needs run.approve with a ceiling that covers the severity and being an assignee of the current step; your own request needs self.decide. The run starts when the last step is approved; earlier steps return approved=false with next_assignees.", json!({"approval_id": s, "note": s}), &["approval_id"]),
        tool("reject_run", "Reject a pending run approval with a reason (same rules as approve_run; not your own request; withdraw it with cancel_approval).", json!({"approval_id": s, "note": s}), &["approval_id", "note"]),
        tool("update_schedule", "Change a schedule (all fields as in create_schedule; enabled optional). Changing what runs (target, group, targets, params) resets the approval.", json!({"schedule": s, "name": s, "kind": s, "target": s, "group": s, "targets": s, "params": {"type": "object"}, "cron": s, "purpose": s, "enabled": {"type": "boolean"}}), &["schedule", "name", "kind", "target", "cron"]),
        tool("preview_schedule", "Check a schedule before saving: next 5 fire times, severity, whether it needs approval, host count.", json!({"kind": s, "target": s, "group": s, "targets": s, "cron": s}), &["kind", "target", "cron"]),
        tool("approve_schedule", "Approve the current step of a risky schedule's approval line for its current content (run.approve covering the severity, assignee of the current step; a schedule you set up needs self.decide). The schedule is approved when the last step is.", json!({"schedule": s}), &["schedule"]),
        tool("delete_function_file", "Delete a function file and all its versions from VSERV (supervisor or admin). Only when no group has it (undeploy first) and no deploy request waits. Refused while ActionBooks import it unless force is true; ask the person first.", json!({"name": s, "os": s, "force": {"type": "boolean"}}), &["name", "os"]),
        tool("undeploy_function", "Remove a deployed function file from an action group (supervisor or admin). Refused while ActionBooks still import it, unless force is true: then those books fail on that group's hosts, so ask the person first.", json!({"name": s, "os": s, "action_group": s, "force": {"type": "boolean"}}), &["name", "os", "action_group"]),
        tool("create_action_group", "Create an action group (group.manage: supervisor, ai-setup, admin): OS + business, named from what its hosts do (order-api-linux), not from software. It also asks to deploy base (OS, processes, disks, network) when the creator may write functions; add software with install_library(addon, group). os: linux | darwin | windows; tags like env=prod.", json!({"name": s, "os": s, "description": s, "tags": {"type": "array", "items": s}}), &["name", "os"]),
        tool("update_action_group", "Change an action group's description and tags (supervisor or admin).", json!({"name": s, "description": s, "tags": {"type": "array", "items": s}}), &["name"]),
        tool("set_host_config", "Set a host's action group and tags (host: vid or hostname). A token cannot move a host into a group whose approval policy starts runs right away; a person does that in Hosts. Needs host.tags, and host.move to move it to another group; the host's function files are replaced by the new group's.", json!({"host": s, "action_group": s, "tags": {"type": "array", "items": s}}), &["host", "action_group"]),
        tool("list_executions", "ActionBook runs, newest first, a page at a time (page 0-based, size up to 200, default 50); from_ms/to_ms limit the start time (epoch ms, to_ms exclusive); answers total.", json!({"page": {"type": "integer"}, "size": {"type": "integer"}, "from_ms": {"type": "integer"}, "to_ms": {"type": "integer"}}), &[]),
        tool(
            "get_approval",
            "State of a run approval request: pending, approved (target = book run id (br_exid) or flow run id (fw_exid)), rejected, canceled or failed.",
            json!({"approval_id": s}),
            &["approval_id"],
        ),
        tool(
            "get_approval_breakdown",
            "What a run approval request will actually do, from the parser and the function catalog: the steps, every function it calls (severity, description, type, count), the books a flow starts (expanded), params and where they are used, the hosts, parse errors, and a summary (max_function_severity, writes: any function above normal). Judge a request by this, not by its name or purpose text.",
            json!({"approval_id": s}),
            &["approval_id"],
        ),
        tool("list_approvals", "Pending run approval requests and the approval-free severity.", json!({}), &[]),
        tool("get_setup_status", "The setup checklist from the live state: each step's state (done, partial, todo), facts, what to do next, the tools to use, what a person does in the Web UI, and whether you may do it. Call it first while setting up, and again after each step.", json!({}), &[]),
        tool("propose_change", "Propose a settings change for a person to confirm in Settings -> Proposals (needs settings.propose). kind and payload: settings {approval_free_max?, language?, host_auto_remove_hours?, run_keep_days?, audit_keep_days?} (days, 0..3650, 0 = keep forever); approval_lines {lines?: {rules, default_steps}, familiar?: {new_host_days, window_days, min_success}}; default_approvers {default_approvers: [..]}; upper_approver {principal, approver}; invite_user {username, roles, expires_hours?} (the person sets the password); change_user {username, roles?, disabled?, expires_hours?} (roles, disable/enable, end date; never passwords). reason: why.", json!({"kind": s, "payload": {"type": "object"}, "reason": s}), &["kind", "payload"]),
        tool("list_people", "Everyone who can act: people and AI tokens with roles, upper approver, approval chain and gaps (no approver), plus each person's end date and each token's owner, end date and last use. For reviewing access as the team grows.", json!({}), &[]),
        tool("list_proposals", "Change proposals and their status (pending, applied, rejected, failed).", json!({}), &[]),
        tool("get_approval_lines", "Approval lines: group policies and common rules (severity, familiarity -> steps), the default steps, how each rule reads, and the familiarity settings.", json!({}), &[]),
        tool("set_approval_lines", "Change approval lines and/or familiarity directly (needs lines.manage). lines: {group_policies: [{name, groups: [action group names], rules: [...]}], rules: [{min_severity?, max_severity?, familiarity?: new_target|familiar, steps: [next | role:<name>] or [none]}], default_steps}. A run whose target hosts all belong to a group policy's groups uses that policy's rules first, then the common rules, then default_steps; a group belongs to one policy. steps [none] (start right away) only in a group policy, with max_severity up to major; never for workflows or critical. A token cannot add or change a policy that has a [none] rule (a person decides what runs without approval): send it with propose_change kind approval_lines; removing one is allowed. familiar: {new_host_days, window_days, min_success}; a token cannot change it while a [none] policy reads familiarity (propose it instead). Check with preview_approval_line first. Every change is kept in history (notify_history key approval.lines) and can be reverted (revert_notify_rules).", json!({"lines": {"type": "object"}, "familiar": {"type": "object"}}), &[]),
        tool("preview_approval_line", "Who would approve a request: requester (user or mcp:<token>), kind book|flow, name, hosts or group.", json!({"requester": s, "kind": s, "name": s, "hosts": {"type": "array", "items": s}, "group": s}), &["requester", "name"]),
        tool("list_trust", "Trust marks used by approval lines: hosts marked known, and ActionBook / ActionFlow versions marked known or familiar in a group.", json!({}), &[]),
        tool("mark_trust", "Mark a host as known (kind host, name vid or hostname), or an ActionBook / ActionFlow version as known or familiar in an action group (kind book|flow, name, version, group for a book, level known|familiar). Needs approval.trust. Applies to new requests; content changes make a new version that needs judging again. note: why.", json!({"kind": s, "name": s, "version": {"type": "integer"}, "group": s, "level": s, "note": s}), &["kind", "name"]),
        tool("unmark_trust", "Remove a trust mark by id (list_trust). Needs approval.trust.", json!({"id": {"type": "integer"}}), &["id"]),
        tool("cancel_approval", "Withdraw your own pending approval request.", json!({"approval_id": s}), &["approval_id"]),
    ];
    v.extend(crate::notify::mcp_tools());
    v.extend(crate::incidents::mcp_tools());
    // Tools that produce human-readable text carry the configured writing language.
    if !language_rule.is_empty() {
        for t in v.iter_mut() {
            let name = t["name"].as_str().unwrap_or("");
            if name.starts_with("create_") || name.starts_with("update_") || name == "execute" {
                let d = format!("{} {language_rule}", t["description"].as_str().unwrap_or(""));
                t["description"] = json!(d);
            }
        }
    }
    v
}

fn host_json(s: &State, h: &crate::store::Host) -> Value {
    let mut v = serde_json::to_value(h).unwrap_or_default();
    v["active"] = json!(s.is_active(h, now_ms()));
    v["connected"] = json!(s.connected(&h.virca_id));
    v
}

fn str_arg<'a>(a: &'a Value, k: &str) -> &'a str {
    a.get(k).and_then(Value::as_str).unwrap_or("")
}

fn params_arg(a: &Value) -> BTreeMap<String, String> {
    a.get("params")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter().map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect()
        })
        .unwrap_or_default()
}

/// `report_ai_call`: one `ai.call` audit entry for a model call the caller made, as the caller. A run
/// token may only report for its own run (`ask_<id>_`, `sched_<id>_`, `inc_<id>_`).
fn report_ai_call(s: &State, p: &Principal, a: &Value) -> ApiResult<Value> {
    let text = |k: &str, max: usize| -> ApiResult<String> {
        let v = str_arg(a, k).trim().to_string();
        if v.chars().count() > max {
            return Err(err(StatusCode::BAD_REQUEST, format!("{k} is longer than {max} characters")));
        }
        Ok(v)
    };
    let run_id = text("run_id", 128)?;
    if run_id.is_empty() || !run_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.')) {
        return Err(err(StatusCode::BAD_REQUEST, "run_id: letters, digits and _ - : . only"));
    }
    let own: Vec<String> = match (p.ask, p.incident) {
        (Some(id), _) => vec![format!("ask_{id}_"), format!("sched_{id}_")],
        (None, Some(id)) => vec![format!("inc_{id}_")],
        _ => Vec::new(),
    };
    if !own.is_empty() && !own.iter().any(|pre| run_id.starts_with(pre.as_str())) {
        return Err(err(StatusCode::FORBIDDEN, format!("run_id {run_id} is not a run of this token's work")));
    }
    let consumer = text("consumer", 32)?;
    let consumer = if consumer.is_empty() { "mcp".to_string() } else { consumer };
    if !consumer.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c == ' ') {
        return Err(err(StatusCode::BAD_REQUEST, "consumer: lowercase letters, _ and spaces only"));
    }
    let (provider, model) = (text("provider", 64)?, text("model", 128)?);
    if provider.is_empty() || model.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "provider and model are required"));
    }
    let num = |k: &str| a.get(k).and_then(Value::as_u64).unwrap_or(0);
    let error = text("error", 2000)?;
    crate::ai::trace_store::audit_ai_call(
        s,
        &p.mcp_audit_actor(),
        &consumer,
        &run_id,
        &provider,
        &model,
        num("input_tokens"),
        num("output_tokens"),
        num("cost_micros"),
        &error,
    );
    Ok(json!({"recorded": true}))
}

async fn call(s: &Arc<State>, p: &Principal, name: &str, a: &Value) -> ApiResult<Value> {
    let ver = a.get("version").and_then(Value::as_i64);
    match name {
        "get_context_card" => {
            p.need("view")?;
            Ok(json!({"card": crate::ai::context::card_for(s, p)}))
        }
        "report_ai_call" => report_ai_call(s, p, a),
        "list_hosts" => {
            p.need("view")?;
            let f = crate::exec::HostFilter {
                group: str_arg(a, "group").into(),
                tag: str_arg(a, "tag").into(),
                os: str_arg(a, "os").into(),
                active: a.get("active").and_then(Value::as_bool),
            };
            let hosts: Vec<Value> = crate::exec::select_hosts(s, &f)?
                .iter()
                .map(|h| {
                    json!({
                        "vid": h.virca_id, "hostname": h.hostname, "os": crate::content::fn_os(&h.os_type),
                        "os_name": h.os_name, "group": h.action_group, "tags": h.tags,
                        "active": s.is_active(h, now_ms()), "connected": s.connected(&h.virca_id),
                    })
                })
                .collect();
            Ok(json!({"count": hosts.len(), "hosts": hosts}))
        }
        "get_host_info" => {
            p.need("view")?;
            let h = crate::exec::resolve_host(s, str_arg(a, "host"))?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such host"))?;
            Ok(host_json(s, &h))
        }
        "list_action_groups" => crate::groups::list(s, p),
        "list_functions" => ops::list_functions(s, p),
        "get_function" => ops::get_function(s, p, str_arg(a, "name"), str_arg(a, "os"), ver),
        "create_function" | "update_function" => {
            ops::save_function(s, p, str_arg(a, "name"), str_arg(a, "os"), str_arg(a, "content"), str_arg(a, "note"))
        }
        "validate_function" => {
            p.need("view")?;
            let n = str_arg(a, "name");
            Ok(ops::validate_function(if n.is_empty() { "draft" } else { n }, str_arg(a, "content")))
        }
        "list_function_requests" => {
            crate::requests::list_function_requests(s, p, str_arg(a, "status"), str_arg(a, "os"), str_arg(a, "q"))
        }
        "request_function" => {
            let b: crate::requests::NewFunctionRequest = serde_json::from_value(a.clone()).unwrap_or_default();
            crate::requests::request_function(s, p, &b)
        }
        "add_need" => {
            crate::requests::add_need(s, p, str_arg(a, "request_id"), str_arg(a, "purpose"), str_arg(a, "action_group"))
        }
        "claim_function_request" => crate::requests::claim(s, p, str_arg(a, "request_id")),
        "decline_function_request" => crate::requests::decline(s, p, str_arg(a, "request_id"), str_arg(a, "note")),
        "request_deploy" => {
            let b: crate::requests::NewDeployRequest = serde_json::from_value(a.clone()).unwrap_or_default();
            crate::requests::request_deploy(s, p, &b)
        }
        "get_request" => crate::requests::get_request(s, p, str_arg(a, "request_id")),
        "list_my_requests" => crate::requests::my_requests(s, p),
        "cancel_request" => crate::requests::cancel(s, p, str_arg(a, "request_id")),
        "list_deploy_requests" => crate::requests::list_deploy_requests(s, p, str_arg(a, "scope")),
        "decide_deploy_request" => {
            let approve = a.get("approve").and_then(Value::as_bool).unwrap_or(false);
            let reject_file = a.get("reject_file").and_then(Value::as_bool).unwrap_or(false);
            crate::requests::decide_as(s, p, str_arg(a, "request_id"), approve, str_arg(a, "note"), reject_file).await
        }
        "get_reference" => {
            p.need("view")?;
            Ok(if str_arg(a, "topic") == "roles" {
                crate::reference::roles(s)
            } else {
                crate::reference::get(str_arg(a, "topic"))
            })
        }
        "inspect_host" => {
            crate::inspect::inspect(
                s,
                p,
                str_arg(a, "host"),
                str_arg(a, "kind"),
                a.get("args").cloned().unwrap_or(Value::Null),
            )
            .await
        }
        "list_library" => crate::library::list(p, str_arg(a, "os")),
        "match_library" => crate::library::match_host(s, p, str_arg(a, "host")).await,
        "install_library" => {
            let b: crate::library::InstallBody = serde_json::from_value(a.clone()).unwrap_or_default();
            crate::library::install(s, p, &b)
        }
        "list_actionbooks" => ops::list_books(s, p, "book"),
        "get_actionbook" => ops::get_book(s, p, "book", str_arg(a, "name"), ver),
        "create_actionbook" | "update_actionbook" => {
            ops::save_book(s, p, "book", str_arg(a, "name"), str_arg(a, "content"))
        }
        "validate_actionbook" => ops::validate_book(s, p, "book", str_arg(a, "content")),
        "list_actionflows" => ops::list_books(s, p, "flow"),
        "get_actionflow" => ops::get_book(s, p, "flow", str_arg(a, "name"), ver),
        "create_actionflow" | "update_actionflow" => {
            ops::save_book(s, p, "flow", str_arg(a, "name"), str_arg(a, "content"))
        }
        "validate_actionflow" => ops::validate_book(s, p, "flow", str_arg(a, "content")),
        "execute" => {
            let flow = str_arg(a, "flow");
            if !flow.is_empty() {
                return ops::run_flow(s, p, flow, params_arg(a), str_arg(a, "purpose"));
            }
            if !str_arg(a, "group").is_empty() {
                return ops::execute_in_group(
                    s,
                    p,
                    str_arg(a, "group"),
                    str_arg(a, "targets"),
                    str_arg(a, "book"),
                    params_arg(a),
                    str_arg(a, "purpose"),
                )
                .await;
            }
            let wait = a.get("wait_sec").and_then(Value::as_u64).unwrap_or(0);
            ops::execute_book(s, p, str_arg(a, "host"), str_arg(a, "book"), params_arg(a), wait, str_arg(a, "purpose"))
                .await
        }
        "get_execution_report" => ops::execution_report(s, p, str_arg(a, "br_exid")),
        "get_execution_result" => ops::execution(s, p, str_arg(a, "br_exid")),
        "list_pages" => crate::pages::list(s, p),
        "get_page" => crate::pages::get_one(s, p, str_arg(a, "name")),
        "save_page" => crate::pages::save(s, p, str_arg(a, "name"), str_arg(a, "content")).map_err(|e| e.api()),
        "validate_page" => {
            p.need("view")?;
            Ok(crate::pages::validate(str_arg(a, "content")))
        }
        "run_page" => {
            let params: serde_json::Map<String, Value> =
                a.get("params").and_then(Value::as_object).cloned().unwrap_or_default();
            let id = crate::pages::start(s, p, str_arg(a, "name"), &params, "mcp")?;
            match a.get("wait_sec").and_then(Value::as_u64).filter(|w| *w > 0) {
                Some(w) => crate::pages::wait(s, p, &id, w).await,
                None => Ok(json!({"pg_exid": id})),
            }
        }
        "get_page_run" => crate::pages::run_detail(s, p, str_arg(a, "pg_exid")),
        "get_flow_run" => {
            let mut v = ops::flow_run(s, p, str_arg(a, "fw_exid"))?;
            if a.get("full_log").and_then(Value::as_bool).unwrap_or(false) {
                v["log"] = json!(crate::flow::log(s, str_arg(a, "fw_exid")));
            }
            Ok(v)
        }
        "cancel_execution" => {
            p.need("run.execute")?;
            let ok = crate::exec::cancel(s, str_arg(a, "br_exid"), &p.who()).await?;
            Ok(json!({"canceled": ok}))
        }
        "cancel_flow_run" => {
            p.need("run.execute")?;
            let ok = crate::flow::cancel(s, str_arg(a, "fw_exid"), &p.who()).await?;
            Ok(json!({"canceled": ok}))
        }
        "review_actionflow" => ops::review_flow(s, p, str_arg(a, "name"), str_arg(a, "sha256"), str_arg(a, "note")),
        "approve_run" => crate::approval::approve(s, p, str_arg(a, "approval_id"), str_arg(a, "note")).await,
        "reject_run" => crate::approval::reject(s, p, str_arg(a, "approval_id"), str_arg(a, "note")),
        "update_schedule" => {
            let b: crate::schedules::Body =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::schedules::update(s, p, str_arg(a, "schedule"), &b)
        }
        "preview_schedule" => {
            let b: crate::schedules::Body =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::schedules::preview(s, p, &b)
        }
        "approve_schedule" => crate::schedules::approve(s, p, str_arg(a, "schedule")),
        "get_setup_status" => crate::setup::status(s, p),
        "propose_change" => {
            let b: crate::proposals::ProposeBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::proposals::propose(s, p, &b)
        }
        "list_proposals" => {
            p.need("view")?;
            Ok(json!({ "proposals": crate::proposals::list(s, false)? }))
        }
        "get_approval_lines" => crate::lines::view(s, p).map(|v| json!(v)),
        "set_approval_lines" => {
            let b: crate::lines::PutBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::lines::put(s, p, &b).map(|v| json!(v))
        }
        "preview_approval_line" => {
            let b: crate::lines::PreviewBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::lines::preview(s, p, &b)
        }
        "list_people" => {
            p.need("settings.propose")?;
            let now = now_ms();
            let mut v = crate::approvers::overview(s)?;
            let users = s.store.users()?;
            let tokens = s.store.mcp_tokens()?;
            if let Some(rows) = v["principals"].as_array_mut() {
                for r in rows {
                    let name = r["principal"].as_str().unwrap_or("").to_string();
                    if let Some(t) = name.strip_prefix("mcp:").and_then(|n| tokens.iter().find(|t| t.name == n)) {
                        r["owner"] = json!(if t.owner.is_empty() { &t.created_by } else { &t.owner });
                        r["expires_ms"] = json!(t.expires_ms);
                        r["last_used_ms"] = json!(t.last_used_ms);
                    } else if let Some(u) = users.iter().find(|u| u.username == name) {
                        r["expires_ms"] = json!(u.expires_ms);
                        r["locked"] = json!(u.locked_until_ms > now);
                    }
                }
            }
            v["disabled_users"] =
                json!(users.iter().filter(|u| u.is_disabled_flag()).map(|u| u.username.clone()).collect::<Vec<_>>());
            Ok(v)
        }
        "list_trust" => {
            p.need("view")?;
            Ok(json!({ "marks": crate::lines::marks(s)? }))
        }
        "mark_trust" => {
            let b: crate::lines::MarkBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::lines::mark(s, p, &b)
        }
        "unmark_trust" => crate::lines::unmark(s, p, a["id"].as_i64().unwrap_or(0)),
        "delete_function_file" => ops::delete_function(
            s,
            p,
            str_arg(a, "name"),
            str_arg(a, "os"),
            a["force"].as_bool().unwrap_or(false),
            false,
        ),
        "undeploy_function" => {
            ops::undeploy(
                s,
                p,
                str_arg(a, "action_group"),
                str_arg(a, "name"),
                str_arg(a, "os"),
                a["force"].as_bool().unwrap_or(false),
            )
            .await
        }
        "create_action_group" | "update_action_group" => {
            let b: crate::groups::GroupBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            if name == "create_action_group" {
                crate::library::create_group(s, p, &b)
            } else {
                crate::groups::update(s, p, str_arg(a, "name"), &b)
            }
        }
        "set_host_config" => {
            p.need("view")?;
            let h = crate::exec::resolve_host(s, str_arg(a, "host"))?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such host"))?;
            let tags: Vec<String> = match a.get("tags") {
                Some(t) => {
                    serde_json::from_value(t.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?
                }
                None => h.tags.clone(),
            };
            crate::api::configure_host(s, p, &h.virca_id, str_arg(a, "action_group"), tags, None).await
        }
        "list_schedules" => crate::schedules::list(s, p),
        "get_schedule" => crate::schedules::get_one(s, p, str_arg(a, "schedule")),
        "create_schedule" => {
            let b: crate::schedules::Body = serde_json::from_value(a.clone())
                .map_err(|e| crate::api::err(axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
            crate::schedules::create(s, p, &b)
        }
        "set_schedule_enabled" => crate::schedules::set_enabled(
            s,
            p,
            str_arg(a, "schedule"),
            a.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        ),
        "delete_schedule" => crate::schedules::delete(s, p, str_arg(a, "schedule")),
        "search_action_logs" => crate::action_logs::search(
            s,
            p,
            &crate::action_logs::SearchQuery {
                q: str_arg(a, "q").into(),
                kind: str_arg(a, "kind").into(),
                book: str_arg(a, "book").into(),
                host: str_arg(a, "host").into(),
                days: a.get("days").and_then(Value::as_i64).unwrap_or(0),
                limit: a.get("limit").and_then(Value::as_u64).unwrap_or(0) as usize,
                cursor: str_arg(a, "cursor").into(),
                before: a.get("before").and_then(Value::as_i64).unwrap_or(0),
            },
        ),
        "list_executions" => ops::executions(
            s,
            p,
            &ops::ListPage {
                page: a.get("page").and_then(Value::as_i64).unwrap_or(0),
                size: a.get("size").and_then(Value::as_i64).unwrap_or(0),
                from_ms: a.get("from_ms").and_then(Value::as_i64).unwrap_or(0),
                to_ms: a.get("to_ms").and_then(Value::as_i64).unwrap_or(0),
            },
        ),
        "get_approval" => crate::approval::get_one(s, p, str_arg(a, "approval_id")),
        "get_approval_breakdown" => crate::breakdown::get(s, p, str_arg(a, "approval_id")),
        "list_approvals" => {
            let mut v = crate::approval::list(s, p, true, false)?;
            v["approval_free_max"] = json!(crate::approval::free_max(s).as_str());
            Ok(v)
        }
        "cancel_approval" => crate::approval::cancel(s, p, str_arg(a, "approval_id")),
        n if n.ends_with("_ask") => crate::ask::mcp_call(s, p, n, a),
        "report_observation" => crate::watch::mcp_call(s, p, a),
        n if crate::incidents::INCIDENT_TOOLS.contains(&n) => crate::incidents::incident_call(s, p, n, a),
        n if crate::incidents::MCP_TOOLS.contains(&n) => crate::incidents::mcp_call(s, p, n, a),
        _ => crate::notify::mcp_call(s, p, name, a)
            .unwrap_or_else(|| Err(err(StatusCode::NOT_FOUND, format!("unknown tool {name}")))),
    }
}

fn rpc_ok(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_err(id: &Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
}

/// Longest life of a temporary account or token, in hours (90 days).
pub const TEMP_MAX_HOURS: i64 = 24 * 90;

/// Expiry time for a temporary account or token: `hours` from now, or 0 (no end) for None / 0.
pub fn expiry_from(hours: Option<i64>) -> ApiResult<i64> {
    match hours.unwrap_or(0) {
        0 => Ok(0),
        h if (1..=TEMP_MAX_HOURS).contains(&h) => Ok(now_ms() + h * 3_600_000),
        _ => Err(err(StatusCode::BAD_REQUEST, format!("temporary: 1 to {TEMP_MAX_HOURS} hours, or 0 for no end"))),
    }
}

pub(crate) fn principal(s: &State, headers: &HeaderMap) -> Result<Principal, String> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or("MCP token required")?;
    token_principal(s, token)
}

/// The principal an MCP token (personal, AI or run token) acts as, or why it may not.
pub(crate) fn token_principal(s: &State, token: &str) -> Result<Principal, String> {
    if token.starts_with(crate::run_token::TOKEN_PREFIX) {
        return crate::run_token::principal(s, token);
    }
    let t = s.store.mcp_token_by_hash(&crate::auth::token_hash(token)).ok().flatten().ok_or("MCP token required")?;
    let now = now_ms();
    if !t.live(now) {
        return Err(format!("token {} expired; an admin extends it or issues a new one", t.name));
    }
    if !s.store.token_live(&t, now) {
        return Err(format!("token {} belongs to {}, who is disabled or past their end date", t.name, t.owner));
    }
    let _ = s.store.touch_mcp_token(t.id, now);
    let perms = s.store.perms_of(&t.role);
    Ok(Principal::mcp_token(t.name, t.role, perms))
}

/// Whether `p` may call `name`, checked at call time (not only in `tools/list`): the tool must be
/// registered and its permission rule must match `p`. Handlers still check their own permissions.
pub fn check_tool(p: &Principal, name: &str) -> ApiResult<()> {
    let Some(m) = tool_meta(name) else {
        return Err(err(StatusCode::NOT_FOUND, format!("unknown tool {name}")));
    };
    if !m.rule.matches(p) {
        let why = match m.rule {
            PermRule::Need(perm) => format!("missing permission {perm}"),
            PermRule::Any(perms) => format!("missing permission (one of {})", perms.join(", ")),
            PermRule::Decide(perm) if p.has(perm) => {
                format!("missing permission to decide: {perm} without a severity ceiling")
            }
            PermRule::Decide(perm) => format!("missing permission {perm}"),
            PermRule::AskOnly => "only an ask request token may call this tool".into(),
            PermRule::IncidentOnly => "only the incident AI agent may call this tool".into(),
            PermRule::AnyAuth => String::new(),
        };
        return Err(err(StatusCode::FORBIDDEN, format!("tool_not_allowed: {name}: {why}")));
    }
    Ok(())
}

/// Calls a tool for `p`; every call is checked against `p`'s permissions and audited per
/// `TOOL_META`.
pub async fn dispatch(s: &Arc<State>, p: &Principal, name: &str, args: &Value) -> ApiResult<Value> {
    let res = match check_tool(p, name) {
        Ok(()) => call(s, p, name, args).await,
        Err(e) => {
            // The model may name any tool, listed or not: a refused attempt is always audited.
            s.store.audit(&p.mcp_audit_actor(), "mcp.call", name, "refused", now_ms());
            return Err(e);
        }
    };
    if let Ok(v) = &res {
        // Runs the AI agent starts for an incident go to that incident's timeline.
        if p.incident.is_some() && name == "execute" {
            crate::incidents::link_run(p, name, v);
        }
    }
    if tool_meta(name).is_none_or(|m| m.audit_call) {
        let outcome = if res.is_err() { "error" } else { "ok" };
        let actor = p.mcp_audit_actor();
        s.store.audit(&actor, "mcp.call", name, outcome, now_ms());
    }
    res
}

async fn handle(AxState(s): AxState<Arc<State>>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    let p = match principal(&s, &headers) {
        Ok(p) => p,
        Err(why) => {
            if let Some(t) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
                audit_refused_call(&s, t.trim_start_matches("Bearer ").trim(), &req);
            }
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": why}))).into_response();
        }
    };
    match rpc(&s, &p, &req).await {
        Some(body) => Json(body).into_response(),
        // Notifications (e.g. notifications/initialized) get no body.
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// Audits a tool call refused because its run token no longer acts (its run ended, was canceled, or
/// its principal can no longer act), as that run's actor.
pub(crate) fn audit_refused_call(s: &State, token: &str, req: &Value) {
    if req.get("method").and_then(Value::as_str) != Some("tools/call") {
        return;
    }
    if let Some(actor) = crate::run_token::actor_label(s, token) {
        let name = req.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
        // A late usage report is not an action: VPILOT hands it back with the run's answer instead.
        if name == "report_ai_call" {
            return;
        }
        s.store.audit(&actor, "mcp.call", name, "refused", now_ms());
    }
}

/// Answers one MCP JSON-RPC request for `p`: the one path for the HTTP endpoint and for an in-process
/// runner, so both get the same tools, policy checks and audit. None for a notification.
pub(crate) async fn rpc(s: &Arc<State>, p: &Principal, req: &Value) -> Option<Value> {
    let (s, p) = (s.clone(), p.clone());
    req.get("id")?;
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let body = match method {
        "initialize" => {
            let lang = crate::approval::language_rule(&s);
            let mut instructions = crate::ai::prompt_store::base_body().to_string();
            if !lang.is_empty() {
                instructions.push_str(&format!("\n\n<language_policy>\n{lang}\n</language_policy>"));
            }
            instructions.push_str(&crate::setup::mcp_instructions(&s, &p));
            instructions.push_str(&crate::ask::mcp_instructions(&s, &p));
            rpc_ok(
                &id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": false}, "prompts": {"listChanged": false}},
                    "serverInfo": {"name": "vserv", "version": crate::VERSION},
                    "instructions": instructions,
                }),
            )
        }
        "ping" => rpc_ok(&id, json!({})),
        "prompts/list" => {
            let mut prompts = vec![
                json!({"name": "setup", "description": "Set up VIRCA step by step from where it stands now"}),
                json!({"name": "work_ask", "description": "Handle the ask request this token was made for"}),
                json!({"name": "work_incident", "description": "Handle the incident this token was made for"}),
            ];
            for (name, title) in crate::setup::optional_prompts(&s) {
                prompts.push(json!({"name": name, "description": format!("Set up: {title}")}));
            }
            rpc_ok(&id, json!({"prompts": prompts}))
        }
        "prompts/get" => {
            let name = req.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let full = req.pointer("/params/arguments/full").and_then(Value::as_str) == Some("true");
            if let Some(r) = full.then(|| crate::ai::prompt_store::composed_task(&s, name)).flatten() {
                // The whole system prompt of a task (base, task, language rule, overlays), for a runner
                // that drives its own model: the same text the built-in runner sends.
                rpc_ok(
                    &id,
                    json!({"description": format!("System prompt for {name}"),
                           "messages": [{"role": "user", "content": {"type": "text", "text": r.system}}],
                           "_meta": {"prompt_id": r.prompt_id, "prompt_sha256": r.prompt_sha256,
                                     "builtin_ver": r.builtin_ver, "overlay_ver": r.overlay_ver}}),
                )
            } else if name == "setup" {
                rpc_ok(
                    &id,
                    json!({"description": "Set up VIRCA step by step",
                           "messages": [{"role": "user", "content": {"type": "text", "text": crate::setup::PROMPT}}]}),
                )
            } else if name == "work_ask" {
                rpc_ok(
                    &id,
                    json!({"description": "Handle an ask request",
                           "messages": [{"role": "user", "content": {"type": "text", "text": crate::ai::prompt_store::prompt_body("work_ask").unwrap_or("")}}]}),
                )
            } else if name == "work_incident" {
                rpc_ok(
                    &id,
                    json!({"description": "Handle an incident",
                           "messages": [{"role": "user", "content": {"type": "text", "text": crate::ai::prompt_store::prompt_body("work_incident").unwrap_or("")}}]}),
                )
            } else if let Some(text) = crate::setup::optional_prompt(&s, name) {
                rpc_ok(
                    &id,
                    json!({"description": "Set up one optional part of VIRCA",
                           "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}),
                )
            } else {
                rpc_err(&id, -32602, &format!("unknown prompt: {name}"))
            }
        }
        "tools/list" => rpc_ok(&id, json!({"tools": tools_for(&s, &p)})),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_default();
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (text, is_error) = match dispatch(&s, &p, &name, &args).await {
                Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), false),
                Err(e) => (e.1, true),
            };
            rpc_ok(&id, json!({"content": [{"type": "text", "text": text}], "isError": is_error}))
        }
        _ => rpc_err(&id, -32601, &format!("method not found: {method}")),
    };
    Some(body)
}

// ---- token management (Web UI, admin) --------------------------------------------

#[derive(Deserialize, Default)]
pub struct NewToken {
    #[serde(default)]
    pub name: String,
    pub role: String,
    /// Temporary token: hours until it stops working; 0 or absent = no end.
    #[serde(default)]
    pub expires_hours: Option<i64>,
}

#[derive(Deserialize)]
struct ExpiryBody {
    #[serde(default)]
    expires_hours: Option<i64>,
}

async fn list_tokens(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<Value>> {
    a.need("tokens.manage")?;
    // `owner_inactive`: a personal token whose owner is disabled or past their end date; it is
    // refused although its own row is neither revoked nor expired.
    let now = now_ms();
    let tokens: Vec<Value> = s
        .store
        .mcp_tokens()?
        .into_iter()
        .map(|t| {
            let stopped = t.live(now) && !s.store.token_live(&t, now);
            let revoked = t.is_revoked();
            let mut v = json!(t);
            v["owner_inactive"] = json!(stopped);
            if revoked {
                // What still blocks deleting it (shown on the row's Delete).
                v["refs"] = json!(token_refs(&s, &t.name));
            }
            v
        })
        .collect();
    Ok(Json(json!({"tokens": tokens})))
}

async fn create_token(AxState(s): AxState<Arc<State>>, a: Auth, Json(b): Json<NewToken>) -> ApiResult<Json<Value>> {
    issue_token(&s, &(&a).into(), &b).map(Json)
}

/// Issues an MCP token; the value is returned once (only its hash is stored).
pub fn issue_token(s: &State, p: &crate::api_ops::Principal, b: &NewToken) -> ApiResult<Value> {
    p.need("tokens.manage")?;
    let who = p.who();
    let roles = s.store.normalize_roles(&b.role).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    roles_within(s, &p.perms, &roles).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
    if !crate::content::valid_name(&b.name) {
        return Err(err(StatusCode::BAD_REQUEST, "name must be 1-64 chars of a-z 0-9 _"));
    }
    let expires = expiry_from(b.expires_hours)?;
    let token = format!("vmcp_{}", crate::auth::token(24));
    if !s.store.add_mcp_token(&b.name, &crate::auth::token_hash(&token), &roles, &who, now_ms())? {
        return Err(err(StatusCode::CONFLICT, "a token with that name exists"));
    }
    if expires != 0 {
        if let Some(t) = s.store.mcp_tokens()?.into_iter().find(|t| t.name == b.name) {
            s.store.set_token_expiry(t.id, expires)?;
        }
    }
    // An ai-setup token asks the person who made it: its deploy requests and runs go to them.
    if roles.split(',').any(|r| r.trim() == "ai-setup") {
        s.store.set_approvers(&format!("mcp:{}", b.name), std::slice::from_ref(&who), &who, now_ms())?;
    }
    let what =
        if expires == 0 { roles.clone() } else { format!("{roles}; temporary {}h", b.expires_hours.unwrap_or(0)) };
    let new = format!("issued · roles={roles} · expires={}", crate::store::fmt_end(expires));
    s.store.audit_change(&who, "mcp.token.create", &b.name, &what, None, &new, false, now_ms());
    Ok(json!({"name": b.name, "token": token}))
}

/// What still refers to MCP token `name` (a delete or retention must not leave these dangling):
/// the approver chain, default approvers, schedules and incident rules running as it, the AI
/// approver switch or policy, and pending approval or review steps assigned to it. History
/// (audit, decisions, runs) keeps the name and is no blocker.
pub fn token_refs(s: &State, name: &str) -> Vec<String> {
    let me = format!("mcp:{name}");
    let mut out = vec![];
    for (principal, approver) in s.store.approver_pairs().unwrap_or_default() {
        if principal == me {
            out.push(format!("approver chain: its upper approver is {approver}"));
        } else if approver == me {
            out.push(format!("approver chain: upper approver of {principal}"));
        }
    }
    if crate::approvers::default_approvers(s).contains(&me) {
        out.push("default approvers".into());
    }
    for sch in s.store.schedules().unwrap_or_default() {
        if sch.run_as.trim_start_matches("mcp:") == name {
            out.push(format!("schedule {} runs as it", sch.name));
        }
    }
    for r in crate::incidents::rules_running_as(name) {
        out.push(format!("incident rule {r} runs as it"));
    }
    if crate::ai_approver::is_on(s, name) {
        out.push("AI approver switch is on".into());
    }
    if crate::ai::prompt_store::latest_overlay(s, &crate::ai_approver::policy_scope(name))
        .is_some_and(|o| !o.content.trim().is_empty())
    {
        out.push("AI approver policy".into());
    }
    for a in s.store.approvals(true, 5000).unwrap_or_default() {
        if a.status == "pending" && a.assignees.contains(&me) {
            out.push(format!("pending approval {} is assigned to it", &a.id[..a.id.len().min(8)]));
        }
    }
    for r in crate::flow_reviews::pending(s) {
        if r.assignees.contains(&me) {
            out.push(format!("pending review of {} v{} is assigned to it", r.name, r.version));
        }
    }
    out
}

/// `DELETE /api/mcp-tokens/:id`: deletes a revoked token that nothing refers to any more.
pub fn delete_token(s: &State, who: &str, perms: &crate::perms::Perms, id: i64) -> ApiResult<Value> {
    if !perms.has("tokens.manage") {
        return Err(err(StatusCode::FORBIDDEN, "missing permission tokens.manage"));
    }
    let t = s
        .store
        .mcp_tokens()?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such token"))?;
    if !t.is_revoked() {
        return Err(err(StatusCode::CONFLICT, "revoke the token first; only revoked tokens can be deleted"));
    }
    let refs = token_refs(s, &t.name);
    if !refs.is_empty() {
        return Err(err(StatusCode::CONFLICT, format!("{} is still referred to: {}", t.name, refs.join("; "))));
    }
    if !s.store.delete_revoked_mcp_token(id)? {
        return Err(err(StatusCode::CONFLICT, "revoke the token first; only revoked tokens can be deleted"));
    }
    s.store.audit_change(who, "mcp.token.delete", &t.name, "", Some("revoked"), "deleted", false, now_ms());
    Ok(json!({"deleted": true}))
}

async fn revoke_token(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> ApiResult<Json<Value>> {
    a.need("tokens.manage")?;
    let name = s.store.mcp_tokens()?.into_iter().find(|t| t.id == id).map(|t| t.name);
    if !s.store.revoke_mcp_token(id)? {
        return Err(err(StatusCode::NOT_FOUND, "no active token with that id"));
    }
    if let Some(n) = &name {
        crate::approvers::on_token_revoked(&s, n, &a.user.username)?;
    }
    let target = name.unwrap_or_else(|| id.to_string());
    s.store.audit_change(&a.user.username, "mcp.token.revoke", &target, "", Some("active"), "revoked", false, now_ms());
    Ok(Json(json!({"revoked": true})))
}

// ---- my tokens (Account, tokens.own) ---------------------------------------------

fn token_prefix(username: &str) -> String {
    username.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect()
}

/// A role set fits when everything it can do, the decision ceiling included, is within `mine`.
pub(crate) fn roles_within(s: &State, mine: &crate::perms::Perms, roles: &str) -> Result<(), String> {
    let p = s.store.perms_of(roles);
    if let Some(x) = p.set.iter().find(|x| !mine.set.contains(*x)) {
        return Err(format!("these roles can do {x}, which you cannot; a token cannot have more than you"));
    }
    if p.decide_max.is_some_and(|m| mine.decide_max.is_none_or(|c| m > c)) {
        return Err("these roles decide higher severities than you can".into());
    }
    Ok(())
}

async fn my_tokens(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<Value>> {
    a.need("tokens.own")?;
    let me = &a.user.username;
    let pfx = token_prefix(me);
    let tokens: Vec<_> = s.store.mcp_tokens()?.into_iter().filter(|t| &t.owner == me).collect();
    let roles: Vec<Value> = s
        .store
        .roles()?
        .into_iter()
        .filter(|r| roles_within(&s, &a.perms, &r.name).is_ok())
        .map(|r| json!({"name": r.name, "description": r.description}))
        .collect();
    Ok(Json(json!({"tokens": tokens, "roles": roles, "prefix": format!("{pfx}_")})))
}

async fn create_my_token(AxState(s): AxState<Arc<State>>, a: Auth, Json(b): Json<NewToken>) -> ApiResult<Json<Value>> {
    a.need("tokens.own")?;
    let me = a.user.username.clone();
    let pfx = token_prefix(&me);
    let roles = s.store.normalize_roles(&b.role).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    roles_within(&s, &a.perms, &roles).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
    let name = format!("{pfx}_{}", b.name.trim());
    if b.name.trim().is_empty() || !crate::content::valid_name(&name) {
        return Err(err(StatusCode::BAD_REQUEST, "name: a-z 0-9 _, up to 64 chars with your username in front"));
    }
    // Their own token ends no later than they do (the check at use is the guard; this keeps the
    // end date shown for the token true).
    let expires = match (expiry_from(b.expires_hours)?, a.user.expires_ms) {
        (e, 0) => e,
        (0, mine) => mine,
        (e, mine) => e.min(mine),
    };
    let token = format!("vmcp_{}", crate::auth::token(24));
    if !s.store.add_mcp_token(&name, &crate::auth::token_hash(&token), &roles, &me, now_ms())? {
        return Err(err(StatusCode::CONFLICT, "a token with that name exists"));
    }
    let id = s.store.mcp_tokens()?.into_iter().find(|t| t.name == name).map(|t| t.id).unwrap_or(0);
    s.store.set_token_owner(id, &me)?;
    if expires != 0 {
        s.store.set_token_expiry(id, expires)?;
    }
    // Requests the token makes go to its owner first; the owner reviews what their AI did.
    s.store.set_approvers(&format!("mcp:{name}"), std::slice::from_ref(&me), &me, now_ms())?;
    let what =
        if expires == 0 { roles.clone() } else { format!("{roles}; temporary {}h", b.expires_hours.unwrap_or(0)) };
    let new = format!("issued · roles={roles} · expires={} · owner={me}", crate::store::fmt_end(expires));
    s.store.audit_change(&me, "mcp.token.create", &name, &format!("{what}; own token"), None, &new, false, now_ms());
    crate::notify::security(
        &s,
        "security.roles",
        &format!("mcp:{name}"),
        format!("{me} made their own MCP token {name} ({roles})"),
    );
    Ok(Json(json!({"name": name, "token": token, "upper_approver": me})))
}

async fn revoke_my_token(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> ApiResult<Json<Value>> {
    a.need("tokens.own")?;
    let me = &a.user.username;
    let t = s
        .store
        .mcp_tokens()?
        .into_iter()
        .find(|t| t.id == id && &t.owner == me)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no token of yours with that id"))?;
    if !s.store.revoke_mcp_token(id)? {
        return Err(err(StatusCode::NOT_FOUND, "already revoked"));
    }
    crate::approvers::on_token_revoked(&s, &t.name, me)?;
    s.store.audit_change(me, "mcp.token.revoke", &t.name, "own token", Some("active"), "revoked", false, now_ms());
    Ok(Json(json!({"revoked": true})))
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/mcp", post(handle).get(|| async { StatusCode::METHOD_NOT_ALLOWED }))
        .route("/api/mcp-tokens", get(list_tokens).post(create_token))
        .route("/api/mcp-tokens/:id/revoke", post(revoke_token))
        .route(
            "/api/mcp-tokens/:id",
            axum::routing::delete(
                |AxState(s): AxState<Arc<State>>, a: Auth, axum::extract::Path(id): axum::extract::Path<i64>| async move {
                    delete_token(&s, &a.user.username, &a.perms, id).map(Json)
                },
            ),
        )
        .route("/api/me/tokens", get(my_tokens).post(create_my_token))
        .route("/api/me/tokens/:id/revoke", post(revoke_my_token))
        .route(
            "/api/mcp-tokens/:id/expiry",
            axum::routing::put(
                |AxState(s): AxState<Arc<State>>,
                 a: Auth,
                 axum::extract::Path(id): axum::extract::Path<i64>,
                 Json(b): Json<ExpiryBody>| async move {
                    a.need("tokens.manage")?;
                    let t = s
                        .store
                        .mcp_tokens()?
                        .into_iter()
                        .find(|t| t.id == id && !t.is_revoked_flag())
                        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such live token"))?;
                    let e = expiry_from(b.expires_hours)?;
                    s.store.set_token_expiry(id, e)?;
                    let what = if e == 0 { "no end".to_string() } else { format!("{}h", b.expires_hours.unwrap_or(0)) };
                    let (o, n) = crate::store::field_diff(&[(
                        "expires",
                        crate::store::fmt_end(t.expires_ms),
                        crate::store::fmt_end(e),
                    )]);
                    s.store.audit_change(
                        &a.user.username,
                        "mcp.token.expiry",
                        &t.name,
                        &what,
                        Some(&o),
                        &n,
                        false,
                        now_ms(),
                    );
                    Ok::<_, crate::api::ApiError>(Json(json!({"expires_ms": e})))
                },
            ),
        )
        .route(
            "/api/mcp-tokens/:id/roles",
            axum::routing::put(
                |AxState(s): AxState<Arc<State>>,
                 a: Auth,
                 axum::extract::Path(id): axum::extract::Path<i64>,
                 Json(b): Json<NewToken>| async move {
                    a.need("tokens.manage")?;
                    let roles = s.store.normalize_roles(&b.role).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
                    roles_within(&s, &a.perms, &roles).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
                    let before = s.store.mcp_tokens()?.into_iter().find(|t| t.id == id).map(|t| t.role);
                    if !s.store.set_token_roles(id, &roles)? {
                        return Err(err(StatusCode::NOT_FOUND, "no such live token"));
                    }
                    let tok = s.store.mcp_tokens()?.into_iter().find(|t| t.id == id);
                    let target = tok.as_ref().map(|t| t.name.clone()).unwrap_or_else(|| id.to_string());
                    let old = format!("roles={}", before.unwrap_or_default());
                    s.store.audit_change(
                        &a.user.username,
                        "mcp.token.roles",
                        &target,
                        &roles,
                        Some(&old),
                        &format!("roles={roles}"),
                        false,
                        now_ms(),
                    );
                    if let Some(t) = tok {
                        crate::notify::security(
                            &s,
                            "security.roles",
                            &format!("mcp:{}", t.name),
                            format!("Roles of token {} changed by {} to {roles}", t.name, a.user.username),
                        );
                    }
                    Ok::<_, crate::api::ApiError>(Json(json!({"roles": roles})))
                },
            ),
        )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::perms::Role;

    fn tool_names(list: &[Value]) -> BTreeSet<String> {
        list.iter().map(|t| t["name"].as_str().expect("tool name").to_string()).collect()
    }

    #[test]
    fn tool_meta_covers_every_tool_exactly_once() {
        let mut defined = Vec::new();
        for t in tools("").into_iter().chain(crate::ask::mcp_tools()).chain(crate::incidents::incident_tools()) {
            defined.push(t["name"].as_str().expect("tool name").to_string());
        }
        let defined_set: BTreeSet<String> = defined.iter().cloned().collect();
        assert_eq!(defined.len(), defined_set.len(), "duplicate tool definition found");

        let meta_names: Vec<String> = TOOL_META.iter().map(|m| m.name.to_string()).collect();
        let meta_set: BTreeSet<String> = meta_names.iter().cloned().collect();
        assert_eq!(meta_names.len(), meta_set.len(), "duplicate TOOL_META entry found");

        let missing: Vec<&String> = defined_set.difference(&meta_set).collect();
        let extra: Vec<&String> = meta_set.difference(&defined_set).collect();
        assert!(missing.is_empty(), "tools missing from TOOL_META: {missing:?}");
        assert!(extra.is_empty(), "extra entries in TOOL_META: {extra:?}");
        assert_eq!(TOOL_META.len(), 123);

        // Every permission referenced in TOOL_META must exist in perms::CATALOG.
        for m in TOOL_META {
            match m.rule {
                PermRule::Need(p) | PermRule::Decide(p) => {
                    assert!(crate::perms::known(p), "{}: unknown permission {p}", m.name);
                }
                PermRule::Any(ps) => {
                    assert!(!ps.is_empty(), "{}: empty PermRule::Any", m.name);
                    for p in ps {
                        assert!(crate::perms::known(p), "{}: unknown permission {p}", m.name);
                    }
                }
                PermRule::AnyAuth | PermRule::AskOnly | PermRule::IncidentOnly => {}
            }
        }

        // inspect_host is read-only but still audited.
        let ih = tool_meta("inspect_host").expect("inspect_host in TOOL_META");
        assert!(ih.read_only && ih.audit_call);
    }

    #[test]
    fn builtin_role_filtering_and_decide_max() {
        let s = State::for_test();
        let names_for = |role: &str| {
            let p = Principal::for_test(&s, "u", role, true);
            tool_names(&tools_for(&s, &p))
        };

        // viewer
        let viewer = names_for("viewer");
        for yes in [
            "list_hosts",
            "list_notification_feed",
            "get_my_notifications",
            "set_my_notifications",
            "silence",
            "end_silence",
        ] {
            assert!(viewer.contains(yes), "viewer should see {yes}");
        }
        for no in [
            "execute",
            "create_function",
            "approve_run",
            "decide_deploy_request",
            "inspect_host",
            "list_incidents",
            "get_ask",
            "get_incident",
        ] {
            assert!(!viewer.contains(no), "viewer must not see {no}");
        }

        // operator
        let operator = names_for("operator");
        for yes in [
            "execute",
            "create_actionbook",
            "create_function",
            "inspect_host",
            "match_library",
            "install_library",
            "request_deploy",
            "cancel_request",
            "cancel_approval",
            "set_host_config",
            "decline_function_request",
        ] {
            assert!(operator.contains(yes), "operator should see {yes}");
        }
        for no in [
            "approve_run",
            "reject_run",
            "approve_schedule",
            "decide_deploy_request",
            "review_actionflow",
            "undeploy_function",
            "create_action_group",
            "list_incidents",
        ] {
            assert!(!operator.contains(no), "operator must not see {no}");
        }

        // ai-operator: least privilege for an unattended AI: look, inspect, run (capped), close incidents.
        let ai_op = names_for("ai-operator");
        for yes in ["execute", "inspect_host", "list_incidents", "resolve_incident", "cancel_execution"] {
            assert!(ai_op.contains(yes), "ai-operator should see {yes}");
        }
        for no in [
            "create_function",
            "create_actionbook",
            "request_deploy",
            "create_schedule",
            "delete_schedule",
            "put_notify_rule",
            "silence",
            "end_silence",
            "set_host_config",
            "create_action_group",
            "create_event_source",
            "put_incident_rules",
            "approve_run",
            "mark_trust",
            "undeploy_function",
        ] {
            assert!(!ai_op.contains(no), "ai-operator must not see {no}");
        }

        // supervisor: has decide_max = Some(Major)
        let supervisor = names_for("supervisor");
        for yes in [
            "approve_run",
            "reject_run",
            "approve_schedule",
            "decide_deploy_request",
            "review_actionflow",
            "undeploy_function",
            "create_action_group",
            "mark_trust",
            "unmark_trust",
            "put_notify_rule",
            "set_notify_connection",
            "send_test_notification",
            "notify_history",
            "revert_notify_rules",
            "list_incidents",
        ] {
            assert!(supervisor.contains(yes), "supervisor should see {yes}");
        }
        for no in ["execute", "create_actionbook", "create_function", "set_approval_lines", "propose_change"] {
            assert!(!supervisor.contains(no), "supervisor must not see {no}");
        }

        // ai-supervisor: run approvals and flow reviews within its ceiling; deploys and function requests stay with people.
        let ai_sup = names_for("ai-supervisor");
        assert!(
            ai_sup.contains("approve_run") && ai_sup.contains("reject_run") && ai_sup.contains("review_actionflow"),
            "{ai_sup:?}"
        );
        for no in [
            "decide_deploy_request",
            "decline_function_request",
            "inspect_host",
            "mark_trust",
            "unmark_trust",
            "list_incidents",
            "execute",
            "create_action_group",
            "put_notify_rule",
            "undeploy_function",
        ] {
            assert!(!ai_sup.contains(no), "ai-supervisor must not see {no}");
        }

        // ai-setup: setup & management, decides nothing
        let ai_setup = names_for("ai-setup");
        for yes in [
            "create_action_group",
            "propose_change",
            "list_people",
            "execute",
            "install_library",
            "create_actionbook",
            "create_function",
            "request_deploy",
            "create_schedule",
        ] {
            assert!(ai_setup.contains(yes), "ai-setup should see {yes}");
        }
        for no in [
            "approve_run",
            "decide_deploy_request",
            "review_actionflow",
            "undeploy_function",
            "delete_function_file",
            "mark_trust",
            "set_approval_lines",
            "create_event_source",
            "put_incident_rules",
            "set_incident_processor",
            "put_notify_rule",
            "silence",
            "set_host_config",
        ] {
            assert!(!ai_setup.contains(no), "ai-setup must not see {no}");
        }

        // Custom role with run.approve & deploy.decide but decide_max = None cannot see Decide tools.
        let no_ceiling = Role {
            name: "no-ceiling".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.approve".into(), "deploy.decide".into()],
            decide_max: String::new(),
            run_max: String::new(),
            builtin: false,
        };
        s.store.put_role(&no_ceiling, "t", 0).unwrap();
        let nc = names_for("no-ceiling");
        for tool in ["approve_run", "reject_run", "approve_schedule", "decide_deploy_request"] {
            assert!(!nc.contains(tool), "role without decide_max must not see {tool}");
        }

        // admin sees all non-AskOnly / non-IncidentOnly tools (122 - 5 - 3 = 114).
        let admin = names_for("admin");
        let expected_admin: BTreeSet<String> = TOOL_META
            .iter()
            .filter(|m| !matches!(m.rule, PermRule::AskOnly | PermRule::IncidentOnly))
            .map(|m| m.name.to_string())
            .collect();
        assert_eq!(admin, expected_admin);
        assert_eq!(
            (viewer.len(), operator.len(), ai_op.len(), supervisor.len(), ai_sup.len(), ai_setup.len(), admin.len()),
            (47, 72, 63, 83, 48, 85, 115)
        );
    }

    #[test]
    fn ask_only_and_incident_only_visibility() {
        let s = State::for_test();
        let perms = s.store.perms_of("operator");
        let normal = Principal::for_test(&s, "kim", "operator", true);
        let normal_names = tool_names(&tools_for(&s, &normal));
        for t in
            ["get_ask", "reply_ask", "complete_ask", "wait_ask", "get_incident", "note_incident", "complete_incident"]
        {
            assert!(!normal_names.contains(t), "normal principal must not see {t}");
        }

        let ask_p = Principal::ask_runner("kim", "operator", perms.clone(), 42);
        let ask_names = tool_names(&tools_for(&s, &ask_p));
        for t in ["get_ask", "reply_ask", "complete_ask", "wait_ask", "report_observation"] {
            assert!(ask_names.contains(t), "ask runner should see {t}");
        }
        for t in ["get_incident", "note_incident", "complete_incident"] {
            assert!(!ask_names.contains(t), "ask runner must not see {t}");
        }
        assert_eq!(ask_names.len(), normal_names.len() + 5);

        let inc_p = Principal::for_test(&s, "kim", "operator", true).for_incident(99);
        let inc_names = tool_names(&tools_for(&s, &inc_p));
        for t in ["get_incident", "note_incident", "complete_incident"] {
            assert!(inc_names.contains(t), "incident principal should see {t}");
        }
        for t in ["get_ask", "reply_ask", "complete_ask", "wait_ask"] {
            assert!(!inc_names.contains(t), "incident principal must not see {t}");
        }
        assert_eq!(inc_names.len(), normal_names.len() + 3);
    }

    #[test]
    fn an_ask_runner_sees_its_role_s_tools_plus_the_ask_tools() {
        let s = State::for_test();
        let viewer_ask = Principal::ask_runner("lee", "viewer", s.store.perms_of("viewer"), 8);
        let viewer = Principal::for_test(&s, "lee", "viewer", true);
        let v_names = tool_names(&tools_for(&s, &viewer_ask));
        let plain = tool_names(&tools_for(&s, &viewer));
        assert!(plain.iter().all(|t| v_names.contains(t)), "every tool of the role");
        for t in ["get_ask", "reply_ask", "complete_ask"] {
            assert!(v_names.contains(t), "{t}");
        }
        assert!(!v_names.contains("inspect_host") && !v_names.contains("execute"), "nothing the role lacks");
    }

    #[tokio::test]
    async fn dispatch_audits_inspect_host_not_list_hosts_and_enforces_permissions() {
        let s = Arc::new(State::for_test());
        let op = Principal::for_test(&s, "ai_op", "operator", true);
        let viewer = Principal::for_test(&s, "ai_view", "viewer", true);

        // list_hosts: read-only, not audited.
        let r = dispatch(&s, &op, "list_hosts", &json!({})).await;
        assert!(r.is_ok(), "list_hosts should succeed: {r:?}");
        let entries = s.store.audit_recent(50).unwrap();
        assert!(
            !entries.iter().any(|e| e.action == "mcp.call" && e.target == "list_hosts"),
            "list_hosts must not write mcp.call audit: {entries:?}"
        );

        // inspect_host: read_only = true, audit_call = true -> writes mcp.call audit entry.
        let r = dispatch(&s, &op, "inspect_host", &json!({"host": "no-such-host", "kind": "usage"})).await;
        assert!(r.is_err());
        let entries = s.store.audit_recent(50).unwrap();
        assert!(
            entries.iter().any(|e| e.action == "mcp.call" && e.target == "inspect_host" && e.actor == "mcp:ai_op"),
            "inspect_host must write mcp.call audit: {entries:?}"
        );

        // Calling a forbidden tool directly via dispatch still enforces handler permission checks.
        let err = dispatch(&s, &viewer, "execute", &json!({"host": "h1", "book": "b1"})).await.unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(err.1.contains("missing permission run.execute"), "got: {}", err.1);
    }

    #[test]
    fn tool_categories_match_their_permission_rules() {
        // Every AskOnly tool must be LifecycleAsk; every IncidentOnly tool must be LifecycleInc.
        for m in TOOL_META {
            if m.rule == PermRule::AskOnly {
                assert_eq!(m.category, ToolCategory::LifecycleAsk, "{}", m.name);
            }
            if m.rule == PermRule::IncidentOnly {
                assert_eq!(m.category, ToolCategory::LifecycleInc, "{}", m.name);
            }
        }

        // An incident run is its principal's role plus the incident tools: nothing is hidden.
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", true);
        let inc_names = tool_names(&tools_for(&s, &admin.clone().for_incident(77)));
        let admin_names = tool_names(&tools_for(&s, &admin));
        assert_eq!(inc_names.len(), admin_names.len() + 3);
        for t in ["get_incident", "note_incident", "complete_incident", "create_function", "execute"] {
            assert!(inc_names.contains(t), "{t}");
        }
    }

    #[test]
    fn tool_schemas_are_unique_well_formed_and_never_accept_secrets() {
        let list = all_tools();
        assert!(list.len() >= 50, "expected >=50 MCP tools, got {}", list.len());
        let mut seen = BTreeSet::new();
        let forbidden_secret_keys = ["password", "secret", "api_key", "bot_token", "signing_secret"];
        for t in &list {
            let name = t["name"].as_str().expect("tool name");
            assert!(seen.insert(name.to_string()), "duplicate MCP tool: {name}");
            let props = t["inputSchema"]["properties"].as_object().unwrap_or_else(|| panic!("{name}: properties"));
            if let Some(req) = t["inputSchema"]["required"].as_array() {
                for r in req {
                    let rk = r.as_str().expect("required key");
                    assert!(props.contains_key(rk), "tool {name} requires `{rk}` not in properties");
                }
            }
            for k in props.keys() {
                assert!(
                    !forbidden_secret_keys.contains(&k.as_str()),
                    "MCP tool {name} must not expose secret input property `{k}`"
                );
            }
        }
    }

    #[tokio::test]
    async fn every_registered_tool_dispatches_and_read_only_skips_audit() {
        let s = Arc::new(State::for_test());
        let p = Principal::for_test(&s, "mcp:bot", "admin", true);
        let empty = json!({});
        for t in tools("") {
            let name = t["name"].as_str().unwrap();
            let res = call(&s, &p, name, &empty).await;
            if let Err(crate::api::ApiError(_, msg)) = &res {
                assert!(!msg.starts_with("unknown tool"), "registered MCP tool `{name}` fell through to unknown tool");
            }
        }
        // Read-only tools are not audited when dispatched; writes are.
        let s2 = Arc::new(State::for_test());
        let p2 = Principal::for_test(&s2, "bot", "admin", true);
        for name in ["list_hosts", "preview_approval_line", "preview_notify_rule", "notify_history"] {
            let m = tool_meta(name).unwrap();
            assert!(m.read_only && !m.audit_call, "{name} must be read-only and unaudited");
        }
        let m = tool_meta("create_action_group").unwrap();
        assert!(!m.read_only && m.audit_call);
        let df = tool_meta("delete_function_file").unwrap();
        assert!(!df.read_only && df.audit_call && df.rule == PermRule::Need("function.delete"));
        let _ = dispatch(&s2, &p2, "list_hosts", &empty).await;
        assert!(s2.store.audit_recent(20).unwrap().iter().all(|a| a.action != "mcp.call"));
        let _ = dispatch(&s2, &p2, "delete_function_file", &json!({"name": "nope", "os": "linux"})).await;
        assert!(s2
            .store
            .audit_recent(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "mcp.call" && a.target == "delete_function_file"));
    }

    /// The task policy is enforced when a tool is called, not only when tools are listed: an
    /// admin's read-only ask cannot call `execute` or any other write tool by naming it.
    #[tokio::test]
    async fn a_call_the_role_does_not_allow_is_refused_and_audited() {
        let s = Arc::new(State::for_test());
        let viewer = Principal::for_test(&s, "v", "viewer", true);
        let e = check_tool(&viewer, "execute").unwrap_err();
        assert!(e.1.contains("tool_not_allowed") && e.1.contains("run.execute"), "{}", e.1);
        assert!(check_tool(&viewer, "list_hosts").is_ok());
        assert_eq!(check_tool(&viewer, "no_such_tool").unwrap_err().0, StatusCode::NOT_FOUND);
        let _ = dispatch(&s, &viewer, "execute", &json!({})).await;
        assert!(s
            .store
            .audit_recent(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "mcp.call" && a.target == "execute" && a.detail == "refused"));
    }
}
