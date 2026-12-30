// SPDX-License-Identifier: AGPL-3.0-only

//! Starting ActionBooks on hosts and following them to the end.
//!
//! The server checks what it can before sending (host, book, functions deployed to the host's group),
//! signs the request with the expected hash of every imported function file, and records progress
//! events from vgent in the run log (`runlog`). Refusals and failures are values, not errors.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::watch;
use virca_proto::msg::{ExecCancel, ExecDone, ExecEvent, ExecList, ExecResume, ExecStart, LibFile, RunResume};
use virca_proto::{kind, now_ms, sign};

use crate::deploy::lib_path;
use crate::registry::State;

/// Default whole-run limit when the book has no `@timeout`.
const DEFAULT_TIMEOUT_SEC: u64 = 600;
const TERMINAL: &[&str] = &["completed", "failed", "canceled", "timeout", "rejected"];
/// Extra time after a book's timeout before the sweep gives up on an outcome from vgent.
const TIMEOUT_MARGIN_MS: i64 = 10 * 60_000;

fn is_open(status: &str) -> bool {
    matches!(status, "sent" | "running")
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct StartResult {
    pub br_exid: String,
    pub host_id: String,
    pub hostname: String,
    pub book: String,
    pub sent: bool,
    /// sent | rejected | failed
    pub status: String,
    pub err_code: String,
    pub err_msg: String,
}

pub struct StartRequest<'a> {
    pub host: &'a str,
    pub book: &'a str,
    pub params: BTreeMap<String, String>,
    pub requester: &'a str,
    pub fw_exid: &'a str,
    /// Run this ActionBook version instead of the latest (approved runs pin what was reviewed).
    pub version: Option<i64>,
    /// Call index in the flow run that starts it (-1 = none); see [`crate::repo::Store::add_execution_at`].
    pub fw_call: i64,
}

fn refused(req: &StartRequest, host_id: &str, hostname: &str, code: &str, msg: String) -> StartResult {
    StartResult {
        br_exid: String::new(),
        host_id: host_id.into(),
        hostname: hostname.into(),
        book: req.book.into(),
        sent: false,
        status: "rejected".into(),
        err_code: code.into(),
        err_msg: msg,
    }
}

/// Finds a host by id or hostname.
pub fn resolve_host(s: &State, key: &str) -> anyhow::Result<Option<crate::store::Host>> {
    if let Some(h) = s.store.get(key)? {
        return Ok(Some(h));
    }
    s.store.get_by_hostname(key)
}

/// Conditions for picking hosts. Empty fields match everything; only accepted hosts are returned.
#[derive(Debug, Default, Clone)]
pub struct HostFilter {
    pub group: String,
    pub tag: String,
    pub os: String,
    pub active: Option<bool>,
}

impl HostFilter {
    /// Parses `group:web&tag:prod&os:linux&active:true`.
    pub fn parse(expr: &str) -> Result<HostFilter, String> {
        let mut f = HostFilter::default();
        for cond in expr.split('&').map(str::trim).filter(|c| !c.is_empty()) {
            let (k, v) = cond.split_once(':').ok_or_else(|| format!("bad condition {cond}"))?;
            let v = v.trim().to_string();
            match k.trim() {
                "group" => f.group = v,
                "tag" => f.tag = v,
                "os" => f.os = v,
                "active" => f.active = Some(matches!(v.as_str(), "true" | "1" | "yes")),
                other => return Err(format!("unknown condition {other} (use group, tag, os or active)")),
            }
        }
        Ok(f)
    }

    fn matches(&self, s: &State, h: &crate::store::Host) -> bool {
        h.state == "accepted"
            && (self.group.is_empty() || h.action_group == self.group)
            && (self.tag.is_empty() || h.tags.iter().any(|t| t == &self.tag))
            && (self.os.is_empty() || h.os_type == self.os || crate::content::fn_os(&h.os_type) == self.os)
            && self.active.is_none_or(|a| s.is_active(h, now_ms()) == a)
    }
}

pub fn select_hosts(s: &State, f: &HostFilter) -> anyhow::Result<Vec<crate::store::Host>> {
    Ok(s.store.list()?.into_iter().filter(|h| f.matches(s, h)).collect())
}

/// Expands a comma separated list of vids, hostnames and conditions (`group:web&tag:prod`) into
/// hosts, in order and without duplicates.
pub fn expand_hosts(s: &State, raw: &str) -> Result<Vec<crate::store::Host>, String> {
    expand_hosts_scoped(s, raw, None)
}

/// Like `expand_hosts`, scoping condition filters (`tag:`, `active:`, `os:`) to `group` and
/// rejecting hosts or conditions belonging to another group.
pub fn expand_hosts_in_group(s: &State, raw: &str, group: &str) -> Result<Vec<crate::store::Host>, String> {
    expand_hosts_scoped(s, raw, Some(group))
}

fn expand_hosts_scoped(s: &State, raw: &str, group: Option<&str>) -> Result<Vec<crate::store::Host>, String> {
    let mut out: Vec<crate::store::Host> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let found = if entry.contains(':') {
            let mut f = HostFilter::parse(entry)?;
            if let Some(g) = group {
                if !f.group.is_empty() && f.group != g {
                    return Err(format!("{entry} targets group {}, not {g}", f.group));
                }
                f.group = g.to_string();
            }
            let v = select_hosts(s, &f).map_err(|e| e.to_string())?;
            if v.is_empty() {
                return Err(format!("{entry} matches no accepted host"));
            }
            v
        } else {
            match resolve_host(s, entry).map_err(|e| e.to_string())? {
                Some(h) => {
                    if let Some(g) = group {
                        if h.action_group != g {
                            return Err(format!("{} is in group {}, not {g}", h.hostname, h.action_group));
                        }
                        if h.state != "accepted" {
                            return Err(format!("{} is not accepted ({})", h.hostname, h.state));
                        }
                    }
                    vec![h]
                }
                None => return Err(format!("no host {entry}")),
            }
        };
        for h in found {
            if !out.iter().any(|o| o.virca_id == h.virca_id) {
                out.push(h);
            }
        }
    }
    Ok(out)
}

pub async fn start(s: &State, req: StartRequest<'_>) -> anyhow::Result<StartResult> {
    start_linked(s, req, None).await
}

/// [`start`] for one requested host (`req.host`) of an approved request: the run record and the
/// link from the request's target row commit together before anything is sent, so a vserv that
/// stops in between still knows the run.
pub async fn start_for_approval(s: &State, req: StartRequest<'_>, approval_id: &str) -> anyhow::Result<StartResult> {
    start_linked(s, req, Some(approval_id)).await
}

async fn start_linked(s: &State, req: StartRequest<'_>, approval_id: Option<&str>) -> anyhow::Result<StartResult> {
    let Some(host) = resolve_host(s, req.host)? else {
        return Ok(refused(&req, req.host, "", "no_host", format!("no host {}", req.host)));
    };
    if host.state != "accepted" {
        return Ok(refused(&req, &host.virca_id, &host.hostname, "host_not_accepted", "host is not accepted".into()));
    }
    if !crate::groups::host_matches(s, &host) {
        return Ok(refused(
            &req,
            &host.virca_id,
            &host.hostname,
            "group_os_mismatch",
            format!("host OS does not match action group {}", host.action_group),
        ));
    }
    let Some(book) = s.store.book("book", req.book, req.version)? else {
        return Ok(refused(&req, &host.virca_id, &host.hostname, "no_book", format!("no ActionBook {}", req.book)));
    };
    if !book.valid {
        return Ok(refused(&req, &host.virca_id, &host.hostname, "invalid", book.last_error.clone()));
    }
    let script = match actionbook::parse(&book.content) {
        Ok(sc) => sc,
        Err(d) => return Ok(refused(&req, &host.virca_id, &host.hostname, "invalid", d[0].to_string())),
    };

    // Every imported function file must be deployed to this host's group and OS.
    let deployed = s.store.deployments(Some(&host.action_group), Some(crate::content::fn_os(&host.os_type)))?;
    let mut expect = Vec::new();
    for imp in script.imports() {
        match deployed.iter().find(|d| d.name == imp) {
            Some(d) => expect.push(LibFile { path: lib_path(&d.name), sha256: d.sha256.clone() }),
            None => {
                return Ok(refused(
                    &req,
                    &host.virca_id,
                    &host.hostname,
                    "function_not_deployed",
                    format!(
                        "function file {imp} is not deployed to action group '{}' ({})",
                        host.action_group,
                        crate::content::fn_os(&host.os_type)
                    ),
                ))
            }
        }
    }
    let Some(tx) = s.sender(&host.virca_id) else {
        return Ok(refused(&req, &host.virca_id, &host.hostname, "host_offline", "host is not connected".into()));
    };

    let br_exid = crate::ids::new_run_id();
    let mut start = ExecStart {
        br_exid: br_exid.clone(),
        book: book.name.clone(),
        source: book.content.clone(),
        params: req.params.clone(),
        expect,
        timeout_sec: script.header().timeout_sec.unwrap_or(DEFAULT_TIMEOUT_SEC),
        limits: crate::action_logs::limits(s),
        signature: String::new(),
    };
    start.signature = sign::sign(&s.keys.sign, &sign::exec_digest(&start));

    // Everything that can fail short of sending comes before the run is recorded.
    let env = virca_proto::envelope(kind::EXEC_START, br_exid.clone(), String::new(), &start)?;
    let params_json = serde_json::to_value(&req.params)?;
    s.store.add_execution_at(
        &br_exid,
        &book,
        &host.virca_id,
        &host.hostname,
        (req.fw_exid, req.fw_call),
        &params_json,
        req.requester,
        "sent",
        now_ms(),
        approval_id.map(|approval_id| crate::repo::TargetLink { approval_id, host_id: req.host }),
    )?;
    let (wtx, _) = watch::channel("sent".to_string());
    s.execs.lock().unwrap().insert(br_exid.clone(), wtx);

    if tx.send(Ok(env)).await.is_err() {
        // The run is on record from here: the caller gets its id, never an error that hides it.
        let link = approval_id.map(|approval_id| crate::repo::TargetLink { approval_id, host_id: req.host });
        if let Err(e) = record_send_failure(s, &br_exid, link) {
            tracing::warn!(target: "exec", %br_exid, "send failure not recorded: {e}");
        }
        return Ok(StartResult {
            br_exid,
            host_id: host.virca_id,
            hostname: host.hostname,
            book: book.name,
            sent: false,
            status: "failed".into(),
            err_code: "host_offline".into(),
            err_msg: SEND_FAILED.into(),
        });
    }
    s.store.audit(req.requester, "exec.start", &br_exid, &format!("{} on {}", book.name, host.hostname), now_ms());
    tracing::info!(target: "exec", %br_exid, book = %book.name, host = %host.hostname, "run sent");
    Ok(StartResult {
        br_exid,
        host_id: host.virca_id,
        hostname: host.hostname,
        book: book.name,
        sent: true,
        status: "sent".into(),
        err_code: String::new(),
        err_msg: String::new(),
    })
}

/// Why a run whose start could not be queued to its host failed.
const SEND_FAILED: &str = "connection closed";

/// Records that a run was never sent: it fails and, for an approved request (`link`), its target
/// row says `send_failed`, together. Only records, so it is safe to repeat.
pub(crate) fn record_send_failure(
    s: &State,
    br_exid: &str,
    link: Option<crate::repo::TargetLink<'_>>,
) -> anyhow::Result<()> {
    let ended = now_ms();
    let changed = s.store.exec_send_failed(br_exid, "host_offline", SEND_FAILED, ended, link)?;
    after_end(s, br_exid, changed, "failed", "host_offline", SEND_FAILED, ended);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish(
    s: &State,
    br_exid: &str,
    status: &str,
    result: &serde_json::Value,
    code: &str,
    msg: &str,
    started: i64,
    ended: i64,
) -> anyhow::Result<()> {
    let changed = s.store.exec_done(br_exid, status, result, code, msg, started, ended)?;
    after_end(s, br_exid, changed, status, code, msg, ended);
    Ok(())
}

/// What follows the write that ends a run (`changed`: false when it had ended already).
fn after_end(s: &State, br_exid: &str, changed: bool, status: &str, code: &str, msg: &str, ended: i64) {
    s.ai_calls.lock().unwrap().remove(br_exid);
    s.run_seq.lock().unwrap().remove(br_exid);
    s.cancel_wanted.lock().unwrap().remove(br_exid);
    if !changed {
        let _ = s.log_meters.finish(br_exid);
        s.execs.lock().unwrap().remove(br_exid);
        return;
    }
    crate::ask::wake_waiters();
    write_outcome(s, br_exid, status, code, msg, ended);
    crate::chat::run_finished(s, br_exid, status, if msg.is_empty() { code } else { msg });
    crate::notify::run_ended(s, br_exid, status, if msg.is_empty() { code } else { msg });
    if let Some(note) = s.log_meters.finish(br_exid) {
        let ev = ExecEvent {
            br_exid: br_exid.into(),
            seq: u64::MAX,
            kind: "log".into(),
            step: String::new(),
            level: "runtime".into(),
            text: note,
            data: serde_json::Value::Null,
            time_ms: now_ms(),
        };
        write_line(s, &ev);
    }
    if let Some(w) = s.execs.lock().unwrap().remove(br_exid) {
        let _ = w.send(status.to_string());
    }
}

/// The run's end as one `outcome` line in its log (level = status), and a server-log line when it
/// did not complete.
fn write_outcome(s: &State, br_exid: &str, status: &str, code: &str, msg: &str, ended: i64) {
    let text = [code, msg].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(" · ");
    let ev = ExecEvent {
        br_exid: br_exid.into(),
        seq: u64::MAX - 1,
        kind: "outcome".into(),
        step: String::new(),
        level: status.into(),
        text: text.clone(),
        data: serde_json::Value::Null,
        time_ms: if ended > 0 { ended } else { now_ms() },
    };
    write_line(s, &ev);
    if status != "completed" {
        let e = s.store.execution(br_exid).ok().flatten();
        let (book, host) = e.as_ref().map(|e| (e.book.as_str(), e.hostname.as_str())).unwrap_or(("", ""));
        tracing::warn!(target: "exec", br_exid, book, host, status, "run did not complete: {text}");
    }
}

/// One line of a book run's log.
fn write_line(s: &State, ev: &ExecEvent) {
    match serde_json::to_value(ev) {
        Ok(v) => crate::runlog::append(s, crate::runlog::RunKind::Book, &ev.br_exid, &v),
        Err(e) => tracing::warn!(target: "exec", br_exid = %ev.br_exid, "log line not written: {e}"),
    }
}

/// Seq of the newest event line in a run's log (notes written by vserv itself are skipped).
fn last_logged_seq(s: &State, br_exid: &str) -> Option<u64> {
    crate::runlog::max_seq(s, br_exid)
}

/// The first seq of an open run vserv has not stored yet. Kept in memory; after a restart it is
/// rebuilt from the run's log and the incident guard (`event_seq`), which together hold every
/// event vserv took in.
pub fn next_seq(s: &State, br_exid: &str) -> u64 {
    if let Some(n) = s.run_seq.lock().unwrap().get(br_exid) {
        return *n;
    }
    let from_log = last_logged_seq(s, br_exid).map_or(0, |q| q + 1);
    let n = from_log.max(s.store.event_seq(br_exid).unwrap_or(0));
    *s.run_seq.lock().unwrap().entry(br_exid.to_string()).or_insert(n)
}

/// Progress from vgent. Only open runs started for this host are accepted; an event whose seq
/// vserv already has (resent after a reconnect) is dropped.
pub fn on_event(s: &State, host_id: &str, ev: ExecEvent) -> anyhow::Result<()> {
    let Some(e) = s.store.execution(&ev.br_exid)? else { return Ok(()) };
    if e.host_id != host_id {
        anyhow::bail!("event for a run of another host");
    }
    if !is_open(&e.status) {
        return Ok(());
    }
    if ev.seq < next_seq(s, &ev.br_exid) {
        return Ok(());
    }
    s.run_seq.lock().unwrap().insert(ev.br_exid.clone(), ev.seq + 1);
    if ev.kind == "step_start" && e.status == "sent" {
        s.store.exec_running(&ev.br_exid, ev.time_ms)?;
        if let Some(w) = s.execs.lock().unwrap().get(&ev.br_exid) {
            let _ = w.send("running".into());
        }
    }
    // info/warn/fatal from the book (first of each level per run): an incident event, not a log line.
    if ev.kind == "event" {
        // Remembered in the database so a resend after a vserv restart is not a second incident.
        s.store.set_event_seq(&ev.br_exid, ev.seq + 1)?;
        if !crate::incidents::intake_level(&ev.level) {
            return Ok(());
        }
        let group = resolve_host(s, &e.host_id).ok().flatten().map(|h| h.action_group).unwrap_or_default();
        crate::incidents::book_event(&crate::incidents::BookLog {
            level: &ev.level,
            text: &ev.text,
            step: &ev.step,
            book: &e.book,
            version: e.version,
            br_exid: &ev.br_exid,
            vid: &e.host_id,
            hostname: &e.hostname,
            group: &group,
            time_ms: ev.time_ms,
        });
        return Ok(());
    }
    if ev.kind == "log" && ev.level == "runtime" {
        tracing::warn!(target: "exec", br_exid = %ev.br_exid, book = %e.book, host = %e.hostname, step = %ev.step, "runtime: {}", ev.text);
    }
    let (note, ev) = s.log_meters.admit(s, ev);
    if let Some(n) = note {
        write_line(s, &n);
    }
    if let Some(ev) = ev {
        write_line(s, &ev);
    }
    Ok(())
}

/// Returns true when the host's lib must be re-synced (a run was refused for `lib_mismatch`).
pub fn on_done(s: &State, host_id: &str, d: ExecDone) -> anyhow::Result<bool> {
    let Some(e) = s.store.execution(&d.br_exid)? else { return Ok(false) };
    if e.host_id != host_id {
        anyhow::bail!("outcome for a run of another host");
    }
    let status = if TERMINAL.contains(&d.status.as_str()) { d.status.as_str() } else { "failed" };
    finish(s, &d.br_exid, status, &d.result, &d.err_code, &d.err_msg, d.started_ms, d.ended_ms)?;
    let resync = d.err_code == "lib_mismatch";
    if resync {
        // Repair is a separate job; this run stays refused and needs a new run request.
        s.store.set_lib_state(host_id, "mismatch", Some(""))?;
    }
    tracing::info!(target: "exec", br_exid = %d.br_exid, status, code = %d.err_code, "run finished");
    Ok(resync)
}

/// The most books one chain of `handoff()` calls may start after the first.
pub const HANDOFF_MAX_CHAIN: usize = 5;

/// Follows `handoff(target, params)` from a finished run: the target ActionBook runs next on the
/// same host, for the same requester and under the same approval rules as any run they start.
/// What happened is recorded in the finished run's result as `handoff.next`, and audited.
pub async fn follow_handoff(s: Arc<State>, br_exid: String) {
    let next = match handoff_next(&s, &br_exid).await {
        Ok(v) => v,
        Err(why) => serde_json::json!({"status": "refused", "error": why}),
    };
    if let Ok(Some(e)) = s.store.execution(&br_exid) {
        let mut result = e.result.clone();
        result["handoff"]["next"] = next.clone();
        let _ = s.store.set_execution_result(&br_exid, &result);
        let target = e.result["handoff"]["book"].as_str().unwrap_or("").to_string();
        s.store.audit(&e.requester, "exec.handoff", &br_exid, &format!("{} -> {target}: {next}", e.book), now_ms());
    }
    tracing::info!(target: "exec", %br_exid, next = %next, "handoff");
}

async fn handoff_next(s: &State, br_exid: &str) -> Result<serde_json::Value, String> {
    let e = s.store.execution(br_exid).map_err(|e| e.to_string())?.ok_or("run not found")?;
    let spec = &e.result["handoff"];
    let target = spec["book"].as_str().unwrap_or("").trim().to_string();
    if target.is_empty() {
        return Err(
            "a handoff to a description (prescription) needs an AI to write the book; hand off to a book name".into()
        );
    }
    if !e.fw_exid.is_empty() {
        return Err("handoff is not followed inside an ActionFlow; the flow calls the next book itself".into());
    }
    // The handing-off book must declare its targets: @children = name: "why", ...
    let from =
        s.store.book("book", &e.book, Some(e.version)).map_err(|e| e.to_string())?.ok_or("source book not found")?;
    let children = actionbook::parse(&from.content)
        .map(|sc| actionbook::handoff_children(sc.header().tag("children").unwrap_or("")))
        .unwrap_or_default();
    if !children.contains(&target) {
        return Err(format!("{target} is not declared in @children of {}", e.book));
    }
    let mut depth = 1;
    let mut cur = e.handoff_from.clone();
    while !cur.is_empty() {
        depth += 1;
        if depth > HANDOFF_MAX_CHAIN {
            return Err(format!("handoff chain is longer than {HANDOFF_MAX_CHAIN} books"));
        }
        cur = s.store.execution(&cur).ok().flatten().map(|x| x.handoff_from).unwrap_or_default();
    }
    let b = s
        .store
        .book("book", &target, None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no ActionBook {target}"))?;
    let params: BTreeMap<String, String> = spec["params"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let host = resolve_host(s, &e.host_id).map_err(|e| e.to_string())?.ok_or("host not found")?;
    let sev =
        crate::content::live_book_severity(s, &b, Some((&host.action_group, crate::content::fn_os(&host.os_type))));
    // The requester's own limits decide, on the host's group; above them the handoff asks for approval.
    let p = crate::api_ops::Principal::load(s, &e.requester)
        .map_err(|why| format!("{target}: the requester cannot run it: {why}"))?;
    if !p.has("run.execute") {
        return Err(format!("{target}: the requester cannot run it: missing permission run.execute"));
    }
    let groups = vec![host.action_group.clone()];
    let gate = if b.valid {
        p.run_gate(s, &target, sev, &groups).map_err(|e| e.1)?
    } else {
        crate::api_ops::RunGate::Start(None)
    };
    match gate {
        crate::api_ops::RunGate::Approval => {
            let purpose = format!("handoff from {} (run {br_exid})", e.book);
            let r =
                crate::approval::request(s, &p, "book", &b, sev, &host.virca_id, &params, &purpose).map_err(|e| e.1)?;
            return Ok(
                serde_json::json!({"status": "pending_approval", "book": target, "approval_id": r["approval_id"]}),
            );
        }
        crate::api_ops::RunGate::Start(Some(rule)) => {
            crate::approval::record_no_approval(s, &e.requester, &target, &host.hostname, sev.as_str(), &rule)
        }
        crate::api_ops::RunGate::Start(None) => {}
    }
    let r = start(
        s,
        StartRequest {
            host: &host.virca_id,
            book: &target,
            params,
            requester: &e.requester,
            fw_exid: "",
            version: None,
            fw_call: -1,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    if !r.br_exid.is_empty() {
        let _ = s.store.set_handoff_from(&r.br_exid, br_exid);
    }
    if !r.sent {
        return Err(format!("{target} was not started: {} {}", r.err_code, r.err_msg));
    }
    Ok(serde_json::json!({"status": "started", "book": target, "br_exid": r.br_exid}))
}

/// The host's stream dropped. Its open runs keep going on the host; they wait for its run list
/// (`reconcile`) or the sweep (`run.host.offline.grace.hours`, book timeout).
pub fn on_disconnect(s: &State, host_id: &str, now: i64) {
    s.offline_since.lock().unwrap().entry(host_id.to_string()).or_insert(now);
    let open = s.store.open_executions_for_host(host_id).unwrap_or_default();
    if !open.is_empty() {
        tracing::warn!(target: "exec", host = host_id, runs = open.len(), "host disconnected; its runs wait for it to reconnect");
    }
}

/// The host's stream is up again (its runs are judged when its run list arrives).
pub fn on_connect(s: &State, host_id: &str) {
    s.offline_since.lock().unwrap().remove(host_id);
}

/// After a vserv restart: open book runs stay open. Their hosts count as offline from now until
/// they reconnect; waiters can follow the runs again. Returns how many runs are open.
pub fn restore_open_runs(s: &State, now: i64) -> usize {
    let open = s.store.open_executions().unwrap_or_default();
    for e in &open {
        if !s.connected(&e.host_id) {
            s.offline_since.lock().unwrap().entry(e.host_id.clone()).or_insert(now);
        }
        s.execs.lock().unwrap().entry(e.br_exid.clone()).or_insert_with(|| watch::channel(e.status.clone()).0);
    }
    open.len()
}

/// The host's `exec.list` against its open runs. A run vgent no longer has fails with `host_lost`;
/// a listed run stays open and resumes at the first seq vserv has not stored. Runs created after
/// `session_ms` (sent on this stream, maybe after vgent built its list) are not judged.
/// Returns the answer for vgent and the runs to cancel again (cancel asked while offline).
pub fn reconcile(s: &State, host_id: &str, list: &ExecList, session_ms: i64) -> (ExecResume, Vec<String>) {
    let now = now_ms();
    let mut out = ExecResume::default();
    let mut cancels = Vec::new();
    for br_exid in s.store.open_executions_for_host(host_id).unwrap_or_default() {
        if list.runs.iter().any(|r| r.br_exid == br_exid) {
            continue;
        }
        let created = s.store.execution(&br_exid).ok().flatten().map_or(0, |e| e.created_ms);
        if created >= session_ms {
            continue;
        }
        tracing::warn!(target: "exec", %br_exid, host = host_id, "vgent no longer has this run");
        let _ = finish(
            s,
            &br_exid,
            "failed",
            &serde_json::Value::Null,
            "host_lost",
            "vgent no longer has this run",
            0,
            now,
        );
    }
    for r in &list.runs {
        match s.store.execution(&r.br_exid).ok().flatten() {
            Some(e) if e.host_id == host_id && is_open(&e.status) => {
                if e.status == "sent" && r.started_ms > 0 && r.last_seq.is_some() {
                    let _ = s.store.exec_running(&r.br_exid, r.started_ms);
                }
                let status = if r.last_seq.is_some() && e.status == "sent" { "running" } else { e.status.as_str() };
                s.execs
                    .lock()
                    .unwrap()
                    .entry(r.br_exid.clone())
                    .or_insert_with(|| watch::channel(status.to_string()).0);
                out.runs.push(RunResume { br_exid: r.br_exid.clone(), next_seq: next_seq(s, &r.br_exid) });
                if s.cancel_wanted.lock().unwrap().contains(&r.br_exid) {
                    cancels.push(r.br_exid.clone());
                }
            }
            _ => out.closed.push(r.br_exid.clone()),
        }
    }
    on_connect(s, host_id);
    (out, cancels)
}

/// Ends open runs that can no longer be followed: the host has been offline longer than
/// `run.host.offline.grace.hours` (`host_offline`), or the run is past its book's timeout plus a
/// margin without an outcome (`timeout`), whichever comes first.
pub async fn sweep(s: &State, now: i64) {
    let mut timeouts: std::collections::HashMap<(String, i64), u64> = Default::default();
    for e in s.store.open_executions().unwrap_or_default() {
        let offline = if s.connected(&e.host_id) { None } else { s.offline_since(&e.host_id) };
        if let Some(since) = offline.filter(|t| now - t > s.settings.run_offline_grace_ms) {
            let hours = s.settings.run_offline_grace_ms / 3_600_000;
            let msg = format!("host offline since {since} (longer than {hours}h)");
            tracing::warn!(target: "exec", br_exid = %e.br_exid, host = %e.hostname, "{msg}");
            let _ = finish(s, &e.br_exid, "failed", &serde_json::Value::Null, "host_offline", &msg, 0, now);
            continue;
        }
        let limit = *timeouts.entry((e.book.clone(), e.version)).or_insert_with(|| {
            s.store
                .book("book", &e.book, Some(e.version))
                .ok()
                .flatten()
                .and_then(|b| actionbook::parse(&b.content).ok())
                .and_then(|sc| sc.header().timeout_sec)
                .unwrap_or(DEFAULT_TIMEOUT_SEC)
        });
        let base = if e.started_ms > 0 { e.started_ms } else { e.created_ms };
        if now > base + (limit as i64).saturating_mul(1000) + TIMEOUT_MARGIN_MS {
            let msg = format!("no outcome from vgent within the book timeout ({limit}s) and a margin");
            tracing::warn!(target: "exec", br_exid = %e.br_exid, host = %e.hostname, "{msg}");
            let _ = finish(s, &e.br_exid, "timeout", &serde_json::Value::Null, "timeout", &msg, 0, now);
            send_cancel(s, &e.host_id, &e.br_exid).await;
        }
    }
}

async fn send_cancel(s: &State, host_id: &str, br_exid: &str) {
    let Some(tx) = s.sender(host_id) else { return };
    let body = ExecCancel { br_exid: br_exid.into() };
    if let Ok(env) = virca_proto::envelope(kind::EXEC_CANCEL, uuid::Uuid::new_v4().to_string(), String::new(), &body) {
        let _ = tx.send(Ok(env)).await;
    }
}

/// A watch on an open run, created on first use (runs restored after a restart have none yet).
fn subscribe(s: &State, br_exid: &str) -> Option<watch::Receiver<String>> {
    if let Some(w) = s.execs.lock().unwrap().get(br_exid) {
        return Some(w.subscribe());
    }
    let e = s.store.execution(br_exid).ok().flatten().filter(|e| is_open(&e.status))?;
    let rx =
        s.execs.lock().unwrap().entry(br_exid.to_string()).or_insert_with(|| watch::channel(e.status).0).subscribe();
    // The run may have ended between the read and the insert; then nobody would wake us.
    if !s.store.execution(br_exid).ok().flatten().is_some_and(|e| is_open(&e.status)) {
        s.execs.lock().unwrap().remove(br_exid);
        return None;
    }
    Some(rx)
}

/// Waits until the run ends or `timeout` passes, then returns its record.
pub async fn wait(s: &State, br_exid: &str, timeout: Duration) -> anyhow::Result<Option<crate::repo::Execution>> {
    let rx = subscribe(s, br_exid);
    if let Some(mut rx) = rx {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                if TERMINAL.contains(&rx.borrow().as_str()) {
                    break;
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
    s.store.execution(br_exid)
}

pub async fn cancel(s: &State, br_exid: &str, by: &str) -> anyhow::Result<bool> {
    let Some(e) = s.store.execution(br_exid)? else { return Ok(false) };
    if !is_open(&e.status) {
        return Ok(false);
    }
    // Sent now if the host is connected, and again when it lists the run after a reconnect.
    s.cancel_wanted.lock().unwrap().insert(br_exid.to_string());
    send_cancel(s, &e.host_id, br_exid).await;
    s.store.audit(by, "exec.cancel", br_exid, "", now_ms());
    Ok(true)
}

/// Signs of life of a run for the UI: when its log last grew, and (open runs only) whether its
/// host is connected or since when it is offline.
pub fn alive(s: &State, e: &crate::repo::Execution) -> serde_json::Value {
    let last_event_ms =
        crate::runlog::time_range(s, crate::runlog::RunKind::Book, &e.br_exid).map_or(0, |(_, last)| last);
    let open = is_open(&e.status);
    let connected = s.connected(&e.host_id);
    let offline_since = if open && !connected { s.offline_since(&e.host_id).unwrap_or(0) } else { 0 };
    serde_json::json!({
        "last_event_ms": last_event_ms,
        "host_connected": connected,
        "host_offline_since_ms": offline_since,
        "offline_grace_ms": s.settings.run_offline_grace_ms,
    })
}

/// Recorded progress events of a run.
pub fn events(s: &State, br_exid: &str) -> Vec<serde_json::Value> {
    crate::runlog::lines(s, crate::runlog::RunKind::Book, br_exid)
}

#[cfg(test)]
mod host_filter_tests {
    use super::HostFilter;

    #[test]
    fn parses_conditions() {
        let f = HostFilter::parse("group:web & tag:prod&os:linux&active:true").unwrap();
        assert_eq!((f.group.as_str(), f.tag.as_str(), f.os.as_str(), f.active), ("web", "prod", "linux", Some(true)));
        assert!(HostFilter::parse("color:red").is_err());
        assert!(HostFilter::parse("group").is_err());
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::*;
    use crate::repo::NewBook;

    fn book(s: &State, name: &str, content: &str) -> crate::repo::Book {
        let nb = NewBook {
            kind: "book",
            name,
            content,
            sha256: name,
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        s.store.book("book", name, None).unwrap().unwrap()
    }

    fn finished_run(s: &State, br_exid: &str, b: &crate::repo::Book, handoff: serde_json::Value) {
        s.store
            .add_execution(br_exid, b, "h1", "web-01", "", &serde_json::json!({}), "admin", "sent", now_ms())
            .unwrap();
        s.store.set_execution_result(br_exid, &serde_json::json!({"handoff": handoff})).unwrap();
    }

    #[tokio::test]
    async fn handoff_needs_a_declared_child_and_a_book_name() {
        let s = Arc::new(State::for_test());
        let parent = book(&s, "triage", "/**\n * @children = fix: \"repair\"\n */\nACTION \"T\" { handoff(\"fix\"); }");
        book(&s, "other", "ACTION \"O\" { ok(); }");

        finished_run(&s, "e1", &parent, serde_json::json!({"book": "other", "params": {}}));
        follow_handoff(s.clone(), "e1".into()).await;
        let next = &s.store.execution("e1").unwrap().unwrap().result["handoff"]["next"];
        assert_eq!(next["status"], "refused");
        assert!(next["error"].as_str().unwrap().contains("not declared in @children"), "{next}");

        finished_run(&s, "e2", &parent, serde_json::json!({"book": "", "prescription": "free the disk"}));
        follow_handoff(s.clone(), "e2".into()).await;
        let next = &s.store.execution("e2").unwrap().unwrap().result["handoff"]["next"];
        assert!(next["error"].as_str().unwrap().contains("prescription"), "{next}");

        // A declared child that does not exist is refused with its name; the audit has the hop.
        finished_run(&s, "e3", &parent, serde_json::json!({"book": "fix", "params": {"pid": "42"}}));
        follow_handoff(s.clone(), "e3".into()).await;
        let next = &s.store.execution("e3").unwrap().unwrap().result["handoff"]["next"];
        assert!(next["error"].as_str().unwrap().contains("no ActionBook fix"), "{next}");
        assert!(s.store.audit_recent(20).unwrap().iter().any(|a| a.action == "exec.handoff" && a.target == "e3"));
    }

    #[tokio::test]
    async fn a_handoff_whose_requester_lacks_run_execute_is_refused() {
        let s = Arc::new(State::for_test());
        s.store.create_user("looker", "x", "viewer", 0).unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                 VALUES ('h1', 'web-01', 'linux', '', '', '', '', '', 'accepted', 0, 'ok')",
                [],
            )
            .unwrap();
        let parent = book(&s, "triage", "/**\n * @children = fix: \"repair\"\n */\nACTION \"T\" { handoff(\"fix\"); }");
        book(&s, "fix", "ACTION \"F\" { ok(); }");
        s.store
            .add_execution("e1", &parent, "h1", "web-01", "", &serde_json::json!({}), "looker", "sent", now_ms())
            .unwrap();
        s.store.set_execution_result("e1", &serde_json::json!({"handoff": {"book": "fix", "params": {}}})).unwrap();
        follow_handoff(s.clone(), "e1".into()).await;
        let next = &s.store.execution("e1").unwrap().unwrap().result["handoff"]["next"];
        assert!(next["error"].as_str().unwrap_or("").contains("run.execute"), "{next}");
        assert!(s.store.approvals(false, 10).unwrap().is_empty(), "no approval is requested for it");
    }

    #[tokio::test]
    async fn handoff_chains_are_capped() {
        let s = Arc::new(State::for_test());
        let b = book(&s, "loop", "/**\n * @children = next: \"x\"\n */\nACTION \"L\" { handoff(\"next\"); }");
        book(&s, "next", "ACTION \"N\" { ok(); }");
        let mut prev = String::new();
        // c0 is the first book; c1..c5 were handed off, so a sixth hop is refused.
        for i in 0..=HANDOFF_MAX_CHAIN {
            let id = format!("c{i}");
            finished_run(&s, &id, &b, serde_json::json!({"book": "next"}));
            if !prev.is_empty() {
                s.store.set_handoff_from(&id, &prev).unwrap();
            }
            prev = id;
        }
        follow_handoff(s.clone(), prev.clone()).await;
        let next = &s.store.execution(&prev).unwrap().unwrap().result["handoff"]["next"];
        assert!(next["error"].as_str().unwrap().contains("chain is longer"), "{next}");
    }
}

#[cfg(test)]
mod resilience_tests {
    use super::*;
    use crate::repo::NewBook;
    use virca_proto::msg::RunState;

    fn state() -> (State, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("vserv-resil-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::book_runs_dir(&dir)).unwrap();
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        let nb = NewBook {
            kind: "book",
            name: "long",
            content: "/**\n * @timeout = 60\n */\nACTION \"L\" { ok(); }",
            sha256: "x",
            title: "long",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        st.store.add_book(&nb, 0).unwrap();
        (st, dir)
    }

    fn open_run(s: &State, id: &str, host: &str, created: i64) {
        let b = s.store.book("book", "long", None).unwrap().unwrap();
        s.store.add_execution(id, &b, host, host, "", &serde_json::json!({}), "t", "sent", created).unwrap();
    }

    fn ev(id: &str, seq: u64, kind_: &str, text: &str) -> ExecEvent {
        ExecEvent {
            br_exid: id.into(),
            seq,
            kind: kind_.into(),
            step: "s".into(),
            level: if kind_ == "event" { "warn".into() } else { String::new() },
            text: text.into(),
            data: serde_json::Value::Null,
            time_ms: now_ms(),
        }
    }

    fn listed(id: &str, last: Option<u64>) -> RunState {
        RunState { br_exid: id.into(), last_seq: last, started_ms: 5, finished: false }
    }

    fn seqs(s: &State, id: &str) -> Vec<u64> {
        events(s, id).iter().filter_map(|v| v["seq"].as_u64()).filter(|q| *q < u64::MAX - 1).collect()
    }

    fn status(s: &State, id: &str) -> (String, String) {
        let e = s.store.execution(id).unwrap().unwrap();
        (e.status, e.err_code)
    }

    #[test]
    fn disconnect_keeps_runs_and_reconcile_keeps_listed_ones() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        open_run(&s, "r2", "h1", 1);
        on_event(&s, "h1", ev("r1", 0, "step_start", "")).unwrap();
        on_disconnect(&s, "h1", 1000);
        assert_eq!(status(&s, "r1").0, "running", "a dropped stream fails nothing");
        assert_eq!(s.offline_since("h1"), Some(1000));
        // vgent comes back with r1 only (and r9, which vserv does not know).
        let list = ExecList { runs: vec![listed("r1", Some(3)), listed("r9", None)] };
        let (resume, cancels) = reconcile(&s, "h1", &list, now_ms());
        assert_eq!(resume.runs, vec![RunResume { br_exid: "r1".into(), next_seq: 1 }]);
        assert_eq!(resume.closed, vec!["r9".to_string()]);
        assert!(cancels.is_empty());
        assert_eq!(status(&s, "r1").0, "running");
        assert_eq!(status(&s, "r2"), ("failed".into(), "host_lost".into()));
        assert_eq!(s.offline_since("h1"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runs_sent_on_the_new_stream_are_not_judged_by_its_list() {
        let (s, dir) = state();
        let session = now_ms();
        open_run(&s, "r1", "h1", session + 1);
        let (resume, _) = reconcile(&s, "h1", &ExecList::default(), session);
        assert!(resume.runs.is_empty());
        assert_eq!(status(&s, "r1").0, "sent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_seqs_are_dropped_and_incidents_taken_once_across_a_restart() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        for q in 0..3 {
            on_event(&s, "h1", ev("r1", q, "log", &format!("l{q}"))).unwrap();
        }
        on_event(&s, "h1", ev("r1", 3, "event", "disk full")).unwrap();
        // Resent tail after a reconnect: 1..=3 again, then new 4.
        for q in 1..5 {
            on_event(&s, "h1", ev("r1", q, if q == 3 { "event" } else { "log" }, &format!("l{q}"))).unwrap();
        }
        assert_eq!(seqs(&s, "r1"), vec![0, 1, 2, 4]);
        // vserv restarts: memory is gone; the guard comes back from the log and the database.
        s.run_seq.lock().unwrap().clear();
        assert_eq!(restore_open_runs(&s, now_ms()), 1);
        assert_eq!(next_seq(&s, "r1"), 5);
        s.run_seq.lock().unwrap().clear();
        crate::runlog::delete_run(&s, crate::runlog::RunKind::Book, "r1").unwrap();
        assert_eq!(next_seq(&s, "r1"), 4, "the incident event seq is remembered in the database");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_finished_run_wakes_the_waiters_once() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        let d = ExecDone {
            br_exid: "r1".into(),
            status: "completed".into(),
            result: serde_json::Value::Null,
            err_code: String::new(),
            err_msg: String::new(),
            started_ms: 5,
            ended_ms: now_ms(),
        };
        let before = crate::ask::WAKES.get();
        on_done(&s, "h1", d.clone()).unwrap();
        assert_eq!(crate::ask::WAKES.get(), before + 1);
        on_done(&s, "h1", d).unwrap();
        assert_eq!(crate::ask::WAKES.get(), before + 1, "an outcome vserv already has wakes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_runs_take_no_more_events() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        on_event(&s, "h1", ev("r1", 0, "log", "a")).unwrap();
        finish(&s, "r1", "canceled", &serde_json::Value::Null, "", "", 0, now_ms()).unwrap();
        on_event(&s, "h1", ev("r1", 1, "log", "late")).unwrap();
        assert_eq!(seqs(&s, "r1"), vec![0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_keeps_book_runs_and_ends_flow_runs() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        let flow = s.store.book("book", "long", None).unwrap().unwrap();
        s.store.add_flow_run("f1", &flow, &serde_json::json!({}), "t", false, None, 1).unwrap();
        s.store.add_flow_run("f2", &flow, &serde_json::json!({}), "t", true, None, 2).unwrap();
        assert_eq!(s.store.abandon_open_flow_runs(now_ms()).unwrap(), 1);
        assert_eq!(s.store.flow_run("f2").unwrap().unwrap().status, "running", "durable runs are resumed instead");
        assert_eq!(s.store.open_durable_flow_runs().unwrap().len(), 1);
        assert_eq!(restore_open_runs(&s, 777), 1);
        assert_eq!(status(&s, "r1").0, "sent");
        assert_eq!(s.store.flow_run("f1").unwrap().unwrap().status, "failed");
        assert_eq!(s.offline_since("h1"), Some(777), "the host counts as offline from boot");
        assert!(s.execs.lock().unwrap().contains_key("r1"), "waiters can follow the run again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sweep_fails_runs_of_hosts_gone_too_long_or_past_timeout() {
        let (s, dir) = state();
        let now = now_ms();
        let grace = s.settings.run_offline_grace_ms;
        open_run(&s, "gone", "h1", now - 1000);
        open_run(&s, "fresh", "h2", now - 1000);
        open_run(&s, "stuck", "h3", now - 60_000 - TIMEOUT_MARGIN_MS - 5_000);
        on_disconnect(&s, "h1", now - grace - 1);
        on_disconnect(&s, "h2", now - 1000);
        sweep(&s, now).await;
        assert_eq!(status(&s, "gone"), ("failed".into(), "host_offline".into()));
        assert_eq!(status(&s, "fresh").0, "sent");
        assert_eq!(status(&s, "stuck"), ("timeout".into(), "timeout".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole drop/reconnect cycle as vserv sees it: events, a dropped stream, the run list,
    /// a resent tail with duplicates, then the outcome. Every event is stored once.
    #[tokio::test]
    async fn run_survives_a_drop_and_completes_with_every_event_once() {
        let (s, dir) = state();
        open_run(&s, "r1", "h1", 1);
        on_event(&s, "h1", ev("r1", 0, "step_start", "")).unwrap();
        on_event(&s, "h1", ev("r1", 1, "log", "a")).unwrap();
        on_disconnect(&s, "h1", now_ms());
        let waiter = {
            let rx = subscribe(&s, "r1");
            assert!(rx.is_some());
            rx.unwrap()
        };
        let (resume, _) = reconcile(&s, "h1", &ExecList { runs: vec![listed("r1", Some(3))] }, now_ms());
        assert_eq!(resume.runs[0].next_seq, 2);
        for q in 1..6 {
            on_event(&s, "h1", ev("r1", q, "log", &format!("l{q}"))).unwrap();
        }
        let d = ExecDone {
            br_exid: "r1".into(),
            status: "completed".into(),
            result: serde_json::Value::Null,
            err_code: String::new(),
            err_msg: String::new(),
            started_ms: 5,
            ended_ms: now_ms(),
        };
        on_done(&s, "h1", d.clone()).unwrap();
        on_done(&s, "h1", d).unwrap();
        assert_eq!(status(&s, "r1").0, "completed");
        assert_eq!(seqs(&s, "r1"), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(events(&s, "r1").iter().filter(|v| v["kind"] == "outcome").count(), 1);
        assert_eq!(waiter.borrow().as_str(), "completed");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
