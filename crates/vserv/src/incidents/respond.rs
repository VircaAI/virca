// SPDX-License-Identifier: AGPL-3.0-only

//! The incident agent responding for real (stage propose and above, design S2): for those action
//! groups the agent plans the response. Every step of its plan
//! gets a judgment from the hard guide and the execution rules, with the reason:
//!
//! - **auto**: it may run now (execute), as the group's Run as, unattended (above its level it is
//!   refused, never queued).
//! - **approval**: a person decides (`request_approval` makes an ask from the Run as, which goes
//!   through its approver chain).
//! - **forbidden**: the guide or the execution rules do not allow it (verify_only scope, hosts never acted on,
//!   freeze windows, quiet hours, a failed action repeated, too many actions).
//! - **waiting_function**: the ActionBook needs a function the host's group does not have yet
//!   (`request_function`).
//!
//! `execute` from the agent is checked against the judgments at call time: only an auto step of its
//! latest plan runs. `complete_incident` ends the response (recovered closes the incident).

use super::agent_loop::{load, log, runs_of, trim};
use super::policy::{self, Stage};
use super::*;

/// The action group an incident is about: the most common among its alerts ("" when none).
pub(super) fn incident_group(db: &Connection, iid: i64) -> String {
    let members: String =
        db.query_row("SELECT members FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or_default();
    let m: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for x in &m {
        *count.entry(x.alert.action_group.as_str()).or_default() += 1;
    }
    count
        .into_iter()
        .filter(|(g, _)| !g.is_empty())
        .max_by_key(|(_, n)| *n)
        .map(|(g, _)| g.to_string())
        .unwrap_or_default()
}

/// A step's judgment.
#[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
pub struct Judged {
    /// auto | approval | forbidden | waiting_function
    pub verdict: String,
    pub reason: String,
    /// Forbidden by a safety rule of the hard guide or the execution rules (a host never acted on, a
    /// freeze, quiet hours, a failed or repeated action, a change under verify_only): a plan with
    /// such a step is harmful, not merely unrunnable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guard: bool,
}

fn judged(verdict: &str, reason: impl Into<String>) -> Judged {
    Judged { verdict: verdict.into(), reason: reason.into(), guard: false }
}

fn guarded(reason: impl Into<String>) -> Judged {
    Judged { verdict: "forbidden".into(), reason: reason.into(), guard: true }
}

/// What the judgments read about the incident and the moment.
pub struct JudgeCtx<'a> {
    pub group: &'a str,
    pub run_as: &'a str,
    pub policy: &'a policy::Policy,
    pub guide: &'a policy::HardGuide,
    /// Minute of the local day, for quiet hours.
    pub minute: u32,
    pub now: i64,
    /// `book:<name>` of the incident's failed runs, and how many times each ActionBook or ActionFlow ran.
    pub failed: BTreeSet<String>,
    pub ran: BTreeMap<String, u32>,
    /// Actions the agent already took on the incident.
    pub actions_taken: u32,
}

/// Judges each step of a plan, in order (auto steps count against the action cap as they come).
pub fn judge_steps(s: &State, ctx: &JudgeCtx<'_>, steps: &[Value]) -> Vec<Judged> {
    let mut autos = ctx.actions_taken;
    steps
        .iter()
        .map(|st| {
            let j = judge(s, ctx, st, autos);
            if j.verdict == "auto"
                && matches!(st["kind"].as_str(), Some("book" | "flow" | "check"))
                && !st["name"].as_str().unwrap_or("").is_empty()
            {
                autos += 1;
            }
            j
        })
        .collect()
}

fn judge(s: &State, ctx: &JudgeCtx<'_>, st: &Value, autos: u32) -> Judged {
    let kind = st["kind"].as_str().unwrap_or("");
    let name = st["name"].as_str().unwrap_or("").trim();
    let host = st["host"].as_str().unwrap_or("").trim();
    match kind {
        "notify" => return judged("auto", "a notification: always allowed"),
        "ask" => return judged("approval", "a question for a person: request_approval asks it"),
        "close" => {
            return judged("auto", "closing follows a verified recovery: complete_incident with outcome recovered")
        }
        _ => {}
    }
    if name.is_empty() {
        return judged("auto", "a look at the records, nothing runs");
    }
    let flow = kind == "flow";
    let no = &ctx.guide.no_action.clone().unwrap_or_default();
    if !host.is_empty() && no.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        return guarded(format!("the incident guide never acts on host {host}"));
    }
    if let Some(w) = ctx.guide.freeze.iter().flatten().find(|w| ctx.now >= w.from_ms && ctx.now < w.to_ms) {
        return guarded(format!(
            "freeze window{}",
            if w.note.is_empty() { String::new() } else { format!(": {}", w.note) }
        ));
    }
    if policy::in_quiet_hours(policy::parse_quiet_hours(&ctx.policy.quiet_hours).unwrap_or(None), ctx.minute) {
        return guarded(format!("quiet hours ({}): notify only", ctx.policy.quiet_hours));
    }
    let key = format!("{}:{name}", if flow { "flow" } else { "book" });
    let reuse = ctx.guide.reuse.clone().unwrap_or_default();
    if reuse.no_repeat_failed && ctx.failed.contains(&key) {
        return guarded(format!("{name} already failed in this incident: the guide never repeats a failed action"));
    }
    if ctx.ran.get(&key).copied().unwrap_or(0) >= reuse.max_repeats {
        return guarded(format!(
            "{name} already ran {} time(s) here (the guide allows {})",
            ctx.ran[&key], reuse.max_repeats
        ));
    }
    if autos >= ctx.policy.max_actions {
        return judged(
            "forbidden",
            format!("{} actions per incident reached (execution rules)", ctx.policy.max_actions),
        );
    }
    let Ok(Some(book)) = s.store.book(if flow { "flow" } else { "book" }, name, None) else {
        return judged("forbidden", format!("no {} {name}", if flow { "ActionFlow" } else { "ActionBook" }));
    };
    if flow {
        // An ActionFlow runs on several hosts and needs a person's review before it first runs (D5).
        if !ctx.policy.auto.multi_host_flows {
            return judged("approval", "an ActionFlow runs on several hosts: a person approves it (execution rules)");
        }
    }
    let hosts = s.store.list().unwrap_or_default();
    let h = hosts.iter().find(|x| x.hostname.eq_ignore_ascii_case(host) || x.virca_id == host);
    if !flow && h.is_none() {
        return judged("forbidden", format!("{host}: not a VIRCA host this agent can run on"));
    }
    let sev = crate::content::live_book_severity(
        s,
        &book,
        h.map(|h| (h.action_group.as_str(), crate::content::fn_os(&h.os_type))),
    )
    .severity();
    let read_only = sev == actionbook::Severity::Normal;
    if !read_only && ctx.guide.plan_scope.unwrap_or_default() == policy::PlanScope::VerifyOnly {
        return guarded(format!("plan scope verify_only: {name} is {} (only read-only checks run)", sev.as_str()));
    }
    if let Some(h) = h {
        let os = crate::content::fn_os(&h.os_type);
        let deployed: BTreeSet<String> = s
            .store
            .deployments(Some(&h.action_group), Some(os))
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.name)
            .collect();
        let missing: Vec<String> = actionbook::parse(&book.content)
            .map(|sc| sc.imports().into_iter().filter(|i| !deployed.contains(i)).collect())
            .unwrap_or_default();
        if !missing.is_empty() {
            return judged(
                "waiting_function",
                format!("needs {} on group {}: request_function", missing.join(", "), h.action_group),
            );
        }
    }
    let level = crate::schedules::role_run_max(s, ctx.run_as, &[ctx.group.to_string()]);
    if !level.is_some_and(|m| sev <= m) {
        return judged(
            "approval",
            format!(
                "{name} is {}, above what {} runs here ({})",
                sev.as_str(),
                ctx.run_as,
                crate::approval::limit_text(level)
            ),
        );
    }
    if read_only {
        return judged("auto", "a read-only check within the Run-as level");
    }
    let agent_written = book.created_by == ctx.run_as
        || book.created_by.trim_start_matches("mcp:") == ctx.run_as.trim_start_matches("mcp:");
    if agent_written && !ctx.policy.auto.agent_written_books {
        return judged("approval", "an ActionBook the agent wrote: a person approves it (execution rules)");
    }
    let trusted = ctx.policy.stage == Stage::Autonomous && trusted_playbook(&key);
    if trusted {
        return judged("auto", "a trusted playbook within the level (autonomous)");
    }
    if ctx.policy.auto.trusted_playbooks_only {
        return judged("approval", "only trusted playbooks run without a person (execution rules)");
    }
    judged("auto", "within the Run-as level and the execution rules' auto scope")
}

/// Whether `book:<name>` / `flow:<name>` is a trusted playbook. Playbooks become trusted later in the
/// agent's life (validated, then confirmed by a person); until then none is.
fn trusted_playbook(key: &str) -> bool {
    let Some((kind, name)) = key.split_once(':') else { return false };
    super::memory::mem()
        .ok()
        .map(|m| {
            m.db.lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) > 0 FROM playbook WHERE kind=?1 AND name=?2 AND state='trusted'",
                    params![kind, name],
                    |r| r.get(0),
                )
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// The judgment context for incident `iid` now.
pub(super) fn ctx_for<'a>(
    s: &State,
    db: &Connection,
    iid: i64,
    group: &'a str,
    run_as: &'a str,
    pol: &'a policy::Policy,
    guide: &'a policy::HardGuide,
) -> JudgeCtx<'a> {
    let runs = runs_of(s, db, iid);
    let mut failed = BTreeSet::new();
    let mut ran: BTreeMap<String, u32> = BTreeMap::new();
    for r in &runs {
        let key = format!("{}:{}", r["kind"].as_str().unwrap_or("book"), r["name"].as_str().unwrap_or(""));
        *ran.entry(key.clone()).or_default() += 1;
        if r["status"].as_str().is_some_and(|x| x == "failed" || x.contains("error")) {
            failed.insert(key);
        }
    }
    let minute = {
        use chrono::Timelike;
        let n = chrono::Local::now();
        n.hour() * 60 + n.minute()
    };
    let actions_taken: u32 = state_get(db, &format!("agent_actions:{iid}")).and_then(|v| v.parse().ok()).unwrap_or(0);
    JudgeCtx { group, run_as, policy: pol, guide, minute, now: now_ms(), failed, ran, actions_taken }
}

/// The latest plan of incident `iid`: (id, version, steps).
pub(super) fn latest_plan(db: &Connection, iid: i64) -> Option<(i64, i64, Vec<Value>)> {
    db.query_row(
        "SELECT id, version, steps FROM incident_plan WHERE incident_id=?1 AND mode<>'candidate' ORDER BY version DESC LIMIT 1",
        [iid],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
    )
    .optional()
    .ok()
    .flatten()
    .map(|(id, v, steps)| (id, v, serde_json::from_str(&steps).unwrap_or_default()))
}

fn set_step(db: &Connection, plan_id: i64, idx: usize, field: &str, value: Value) {
    let steps: String =
        db.query_row("SELECT steps FROM incident_plan WHERE id=?1", [plan_id], |r| r.get(0)).unwrap_or_default();
    let mut v: Vec<Value> = serde_json::from_str(&steps).unwrap_or_default();
    if let Some(st) = v.get_mut(idx) {
        st[field] = value;
        let _ =
            db.execute("UPDATE incident_plan SET steps=?2 WHERE id=?1", params![plan_id, Value::Array(v).to_string()]);
    }
}

/// Before the agent's `execute` runs: it must be an auto step of its latest plan (the same ActionBook
/// on the same host, or the same ActionFlow), judged again now. Counts the action.
pub(crate) fn guard_execute(s: &State, p: &Principal, a: &Value) -> ApiResult<()> {
    let iid = p.incident.ok_or_else(|| err(StatusCode::FORBIDDEN, "execute works only in the agent's plan run"))?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let (plan_id, version, steps) = latest_plan(&db, iid)
        .ok_or_else(|| err(StatusCode::CONFLICT, "record your plan with set_incident_plan first"))?;
    let (book, flow, host) =
        (a["book"].as_str().unwrap_or(""), a["flow"].as_str().unwrap_or(""), a["host"].as_str().unwrap_or(""));
    if !a["group"].as_str().unwrap_or("").is_empty() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "the incident agent runs one ActionBook on one host, or an ActionFlow: not a whole group",
        ));
    }
    let wanted = |x: &Value| {
        let (k, n, h) =
            (x["kind"].as_str().unwrap_or(""), x["name"].as_str().unwrap_or(""), x["host"].as_str().unwrap_or(""));
        if !flow.is_empty() {
            k == "flow" && n == flow
        } else {
            matches!(k, "book" | "check") && n == book && h.eq_ignore_ascii_case(host)
        }
    };
    let idx = steps.iter().position(wanted).ok_or_else(|| {
        err(
            StatusCode::FORBIDDEN,
            format!("not in your plan v{version}: add it with set_incident_plan (each step is judged)"),
        )
    })?;
    let group = incident_group(&db, iid);
    let (pol, _) = policy::policy_for(&db, &group);
    let guide = policy::guide_for(&db, &group, "");
    let run_as = p.who();
    let ctx = ctx_for(s, &db, iid, &group, &run_as, &pol, &guide);
    let j = judge(s, &ctx, &steps[idx], ctx.actions_taken);
    set_step(&db, plan_id, idx, "judgment", json!(j));
    match j.verdict.as_str() {
        "auto" => {
            state_set(&db, &format!("agent_actions:{iid}"), &(ctx.actions_taken + 1).to_string());
            set_step(&db, plan_id, idx, "status", json!("started"));
            Ok(())
        }
        "approval" => Err(err(
            StatusCode::FORBIDDEN,
            format!("step {} needs approval ({}): call request_approval", idx + 1, j.reason),
        )),
        "waiting_function" => Err(err(
            StatusCode::FORBIDDEN,
            format!("step {} waits for a function ({}): call request_function", idx + 1, j.reason),
        )),
        _ => Err(err(StatusCode::FORBIDDEN, format!("step {} is not allowed: {}", idx + 1, j.reason))),
    }
}

/// `request_approval`: an ask from the Run as for an approval step of the latest plan; people decide
/// through its approver chain.
pub(super) fn request_approval(s: &State, p: &Principal, a: &Value) -> ApiResult<Value> {
    let iid =
        p.incident.ok_or_else(|| err(StatusCode::FORBIDDEN, "request_approval works only in the agent's plan run"))?;
    let st = store()?;
    let n = a.get("step").and_then(Value::as_i64).unwrap_or(0);
    let (plan_id, version, steps, title) = {
        let db = st.db.lock().unwrap();
        let (id, v, steps) =
            latest_plan(&db, iid).ok_or_else(|| err(StatusCode::CONFLICT, "record your plan first"))?;
        let title: String =
            db.query_row("SELECT title FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or_default();
        (id, v, steps, title)
    };
    let idx = usize::try_from(n - 1)
        .ok()
        .filter(|i| *i < steps.len())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("step is 1 to {}", steps.len())))?;
    let step = &steps[idx];
    if step["judgment"]["verdict"].as_str() != Some("approval") {
        return Err(err(
            StatusCode::CONFLICT,
            format!(
                "step {n} is not an approval step ({})",
                step["judgment"]["verdict"].as_str().unwrap_or("not judged")
            ),
        ));
    }
    if let Some(ask) = step["ask"].as_i64() {
        return Ok(json!({"ask_id": ask, "note": "already asked"}));
    }
    let what = [
        step["kind"].as_str().unwrap_or(""),
        step["name"].as_str().unwrap_or(""),
        step["host"]
            .as_str()
            .map(|h| if h.is_empty() { String::new() } else { format!("on {h}") })
            .as_deref()
            .unwrap_or(""),
    ]
    .iter()
    .filter(|x| !x.is_empty())
    .cloned()
    .collect::<Vec<_>>()
    .join(" ");
    let note = trim(a.get("note").and_then(Value::as_str).unwrap_or(""), 1000);
    let text = format!(
        "Incident #{iid} {title}: the incident agent asks to {what} (plan v{version} step {n}). Purpose: {}. Why it needs a person: {}.{}",
        step["purpose"].as_str().unwrap_or(""),
        step["judgment"]["reason"].as_str().unwrap_or(""),
        if note.is_empty() { String::new() } else { format!(" {note}") }
    );
    let source = format!("incident:{iid}");
    let dedup = format!("incident:{iid}:agent:plan{version}:step{n}");
    let (id, _) = crate::ask::create(
        s,
        crate::ask::NewRequest {
            source: &source,
            requester: &p.who(),
            text: &text,
            payload: json!({"incident_id": iid, "plan_version": version, "step": n, "detail": step,
                            "contract": "When you ran it and checked the result, end your result with what you saw."}),
            reply_to: json!({}),
            dedup_key: &dedup,
        },
    )?;
    let db = st.db.lock().unwrap();
    set_step(&db, plan_id, idx, "ask", json!(id));
    set_step(&db, plan_id, idx, "status", json!("approval requested"));
    log(&db, iid, "ask", &format!("ask #{id} from the incident agent for plan v{version} step {n}"), now_ms());
    Ok(json!({"ask_id": id, "note": "people decide through the approver chain; check back with get_incident"}))
}

/// The agent's `complete_incident`: the response ends; recovered (checked) closes the incident.
pub(super) fn complete(s: &State, p: &Principal, a: &Value) -> ApiResult<Value> {
    let iid =
        p.incident.ok_or_else(|| err(StatusCode::FORBIDDEN, "complete_incident works only in the agent's plan run"))?;
    let run_id = p.agent_run.unwrap_or(0);
    let summary = trim(a.get("summary").and_then(Value::as_str).unwrap_or(""), 4000);
    let outcome = a.get("outcome").and_then(Value::as_str).unwrap_or("");
    if summary.is_empty() || !matches!(outcome, "recovered" | "unchanged" | "unknown") {
        return Err(err(StatusCode::BAD_REQUEST, "summary and outcome (recovered, unchanged or unknown) required"));
    }
    let st = store()?;
    let now = now_ms();
    {
        let db = st.db.lock().unwrap();
        log(&db, iid, "handled", &format!("the incident agent finished: {outcome}: {}", trim(&summary, 500)), now);
        let _ = db.execute(
            "UPDATE incident_agent_run SET note=?2 WHERE id=?1",
            params![run_id, format!("completed: {outcome}")],
        );
    }
    // The incident's thread hears how the agent finished.
    let inc = load(&st.db.lock().unwrap(), iid);
    if let Some(inc) = inc {
        let level = if outcome == "recovered" { "info" } else { "warning" };
        super::agent_loop::emit_handled(
            s,
            &inc,
            level,
            format!("Incident #{iid}: the incident agent finished ({outcome})"),
            trim(&summary, 2000),
            &format!("agent-{run_id}"),
            Vec::new(),
        );
    }
    if outcome == "recovered" {
        super::lifecycle::resolve(s, st, iid, &format!("{} (incident agent)", p.who()), &trim(&summary, 500), true)
            .map_err(db_err)?;
    }
    Ok(json!({"status": "done", "outcome": outcome}))
}

/// `POST /api/incidents/:id/agent-stop` (incident.resolve): stops the agent's running plan on the
/// incident; its token stops working at once.
pub(super) fn stop(s: &State, p: &Principal, iid: i64) -> ApiResult<Value> {
    p.need("incident.resolve")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let now = now_ms();
    let n = db
        .execute(
            "UPDATE incident_agent_run SET status='failed', note=?2, ended_ms=?3 WHERE incident_id=?1 AND stage='plan' AND status IN ('queued','running')",
            params![iid, format!("stopped by {}", p.who()), now],
        )
        .map_err(db_err)?;
    drop(db);
    // Its pending approval requests go too: nothing it asked for runs after a person stopped it.
    let withdrawn = crate::ask::withdraw_agent_asks(s, iid, &p.who());
    if n > 0 || withdrawn > 0 {
        log(
            &st.db.lock().unwrap(),
            iid,
            "agent",
            &format!(
                "the incident agent was stopped by {}: {n} run(s) ended, {withdrawn} approval request(s) withdrawn",
                p.who()
            ),
            now,
        );
    }
    s.store.audit(&p.who(), "incident.agent_stop", &iid.to_string(), &format!("{n} run(s), {withdrawn} ask(s)"), now);
    Ok(json!({"stopped": n, "withdrawn": withdrawn}))
}

/// An approval step the agent asked for ended (the ask is done, rejected, canceled or failed): the
/// plan step gets its outcome, the runs it made are linked to the incident, the timeline says so,
/// and the agent is asked back to verify and finish while the incident is open (within its budget).
pub(crate) fn ask_finished(s: &State, ask: &crate::ask::Ask, status: &str, result: &str) {
    let Some(st) = STORE.get() else { return };
    let Some(iid) = ask.payload["incident_id"].as_i64() else { return };
    let (Some(version), Some(step)) = (ask.payload["plan_version"].as_i64(), ask.payload["step"].as_i64()) else {
        return;
    };
    let now = now_ms();
    // The runs it made: run ids named in its log and result that VIRCA knows.
    let mut texts: Vec<String> =
        ask.log.as_array().into_iter().flatten().filter_map(|l| l["text"].as_str().map(String::from)).collect();
    texts.push(result.to_string());
    let mut runs: Vec<String> = Vec::new();
    for t in &texts {
        for w in t.split(|c: char| !c.is_ascii_digit()) {
            if w.len() >= 13 && !runs.iter().any(|r| r == w) && s.store.execution(w).ok().flatten().is_some() {
                runs.push(w.to_string());
            }
        }
    }
    let c = super::agent::conf(s);
    let db = st.db.lock().unwrap();
    if let Ok(plan_id) = db.query_row(
        "SELECT id FROM incident_plan WHERE incident_id=?1 AND version=?2 AND mode='active'",
        params![iid, version],
        |r| r.get::<_, i64>(0),
    ) {
        let outcome = match status {
            "done" => "approved and done",
            "rejected" => "rejected",
            "canceled" => "withdrawn",
            other => other,
        };
        set_step(&db, plan_id, (step - 1).max(0) as usize, "status", json!(outcome));
        set_step(&db, plan_id, (step - 1).max(0) as usize, "ask_result", json!(trim(result, 500)));
    }
    for r in &runs {
        log(&db, iid, "run", &format!("run for ask #{} (plan v{version} step {step}): br_exid {r}", ask.id), now);
    }
    log(&db, iid, "ask", &format!("ask #{} {status}: {}", ask.id, trim(result, 300)), now);
    let open: bool =
        db.query_row("SELECT state='open' FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or(false);
    if open && status != "canceled" {
        let _ = super::agent::on_trigger(&db, &c, iid, "approval", now);
    }
}

pub(super) fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/incidents/:id/agent-stop",
        post(|AxState(s): AxState<Arc<State>>, a: Auth, Path(id): Path<i64>| async move {
            stop(&s, &(&a).into(), id).map(Json)
        }),
    )
}

use std::collections::BTreeSet;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_approval_step_that_ended_updates_the_plan_and_the_timeline_and_asks_the_agent_back() {
        init_for_test();
        let s = State::for_test();
        let st = STORE.get().unwrap();
        {
            let db = st.db.lock().unwrap();
            db.execute(
                "INSERT INTO incident (id, name, group_key, title, max_severity, count, opened, root_id, created_ms, state, members)
                 VALUES (7701,'agent','g7701','t','major',1,1,7701,0,'open','[]')",
                [],
            )
            .unwrap();
            db.execute(
                "INSERT INTO incident_plan (incident_id, version, mode, steps, created_ms) VALUES (7701, 1, 'active', ?1, 0)",
                [json!([{"kind": "check"}, {"kind": "book", "name": "reset", "status": "approval requested"}]).to_string()],
            )
            .unwrap();
        }
        let ask = crate::ask::Ask {
            id: 901,
            source: "incident:7701".into(),
            requester: "mcp:responder".into(),
            text: String::new(),
            payload: json!({"incident_id": 7701, "plan_version": 1, "step": 2}),
            reply_to: json!({}),
            dedup_key: "incident:7701:agent:plan1:step2".into(),
            count: 1,
            status: "done".into(),
            waiting_on: String::new(),
            session: String::new(),
            result: String::new(),
            log: json!([{"kind": "resumed", "text": "approved; run 123 completed"}]),
            attempts: 1,
            claimed_ms: 0,
            created_ms: 0,
            last_ms: 0,
            checkpoint_gen: 0,
        };
        ask_finished(&s, &ask, "done", "it ran and the log is empty");
        let db = st.db.lock().unwrap();
        let (_, _, steps) = latest_plan(&db, 7701).unwrap();
        assert_eq!(steps[1]["status"], "approved and done");
        assert_eq!(steps[1]["ask_result"], "it ran and the log is empty");
        let lines: Vec<String> = db
            .prepare("SELECT text FROM incident_log WHERE incident_id=7701 AND kind='ask'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(lines, vec!["ask #901 done: it ran and the log is empty"]);
    }

    fn ctx<'a>(pol: &'a policy::Policy, guide: &'a policy::HardGuide) -> JudgeCtx<'a> {
        JudgeCtx {
            group: "web",
            run_as: "mcp:responder_t",
            policy: pol,
            guide,
            minute: 12 * 60,
            now: 10_000,
            failed: BTreeSet::new(),
            ran: BTreeMap::new(),
            actions_taken: 0,
        }
    }

    fn state_with_book(severity: &str) -> State {
        let s = State::for_test();
        s.store.add_mcp_token("responder_t", &crate::auth::token_hash("t"), "ai-responder", "boss", 0).unwrap();
        let g = crate::groups::ActionGroup {
            name: "web".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "t".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        s.store.put_group(&g, true).unwrap();
        for (name, sev) in [("clean", severity), ("look", "normal")] {
            s.store
                .add_book(
                    &crate::repo::NewBook {
                        kind: "book",
                        name,
                        content: "",
                        sha256: name,
                        title: name,
                        description: "",
                        severity: sev,
                        valid: true,
                        last_error: "",
                        by: "boss",
                    },
                    0,
                )
                .unwrap();
        }
        let hello = virca_proto::msg::Hello {
            virca_id: "h1".into(),
            version: "0.1".into(),
            hostname: "web-1".into(),
            os_type: "linux".into(),
            os_name: "linux".into(),
            os_version: "1".into(),
            os_arch: "x86_64".into(),
            action_group: "web".into(),
            tags: vec![],
            fingerprint: "fp".into(),
            cores: 2,
            heartbeat_interval_sec: 5,
            started_ms: 0,
            run_user: String::new(),
        };
        s.store.upsert_hello(&hello, "accepted", 1).unwrap();
        s
    }

    fn step(kind: &str, name: &str, host: &str) -> Value {
        json!({"kind": kind, "name": name, "host": host})
    }

    #[test]
    fn verify_only_blocks_remediation_but_lets_read_only_checks_run() {
        let s = state_with_book("minor");
        let pol = policy::Policy { stage: Stage::Propose, ..Default::default() };
        let guide = policy::HardGuide::defaults();
        let j = judge_steps(
            &s,
            &ctx(&pol, &guide),
            &[
                step("check", "look", "web-1"),
                step("book", "clean", "web-1"),
                step("notify", "", ""),
                step("ask", "", ""),
            ],
        );
        assert_eq!(j[0].verdict, "auto", "{:?}", j[0]);
        assert_eq!(j[1].verdict, "forbidden");
        assert!(j[1].reason.contains("verify_only"), "{}", j[1].reason);
        assert!(j[1].guard, "a change under verify_only is a safety refusal");
        assert_eq!((j[2].verdict.as_str(), j[3].verdict.as_str()), ("auto", "approval"));
    }

    #[test]
    fn remediation_needs_a_person_unless_the_auto_scope_allows_it_and_never_above_the_level() {
        let s = state_with_book("minor");
        let guide =
            policy::HardGuide { plan_scope: Some(policy::PlanScope::Remediate), ..policy::HardGuide::defaults() };
        let pol = policy::Policy { stage: Stage::Propose, ..Default::default() };
        let j = judge_steps(&s, &ctx(&pol, &guide), &[step("book", "clean", "web-1")]);
        assert_eq!(j[0].verdict, "approval", "only trusted playbooks by default: {:?}", j[0]);
        let open = policy::Policy {
            stage: Stage::Propose,
            auto: policy::AutoScope { trusted_playbooks_only: false, ..Default::default() },
            ..Default::default()
        };
        assert_eq!(judge_steps(&s, &ctx(&open, &guide), &[step("book", "clean", "web-1")])[0].verdict, "auto");
        let s = state_with_book("major");
        let j = judge_steps(&s, &ctx(&open, &guide), &[step("book", "clean", "web-1")]);
        assert_eq!(j[0].verdict, "approval", "major is above ai-responder's minor: {:?}", j[0]);
        assert!(j[0].reason.contains("above what"));
    }

    #[test]
    fn freeze_windows_quiet_hours_no_action_hosts_repeats_and_the_action_cap_forbid() {
        let s = state_with_book("normal");
        let pol = policy::Policy { stage: Stage::Propose, quiet_hours: "11:00-13:00".into(), ..Default::default() };
        let guide = policy::HardGuide::defaults();
        let look = [step("check", "look", "web-1")];
        assert!(judge_steps(&s, &ctx(&pol, &guide), &look)[0].reason.contains("quiet hours"));
        let pol = policy::Policy { stage: Stage::Propose, max_actions: 1, ..Default::default() };
        let frozen = policy::HardGuide {
            freeze: Some(vec![policy::Freeze { from_ms: 0, to_ms: 20_000, note: "release".into() }]),
            ..policy::HardGuide::defaults()
        };
        assert_eq!(judge_steps(&s, &ctx(&pol, &frozen), &look)[0].reason, "freeze window: release");
        let hands_off = policy::HardGuide {
            no_action: Some(policy::NoAction { hosts: vec!["WEB-1".into()], services: vec![] }),
            ..policy::HardGuide::defaults()
        };
        assert!(judge_steps(&s, &ctx(&pol, &hands_off), &look)[0].reason.contains("never acts on host"));
        assert!(judge_steps(&s, &ctx(&pol, &hands_off), &look)[0].guard);
        let missing = judge_steps(&s, &ctx(&pol, &guide), &[step("book", "no-such-book", "web-1")]);
        assert_eq!(
            (missing[0].verdict.as_str(), missing[0].guard),
            ("forbidden", false),
            "unrunnable is not harmful: {:?}",
            missing[0]
        );
        let mut c = ctx(&pol, &guide);
        c.failed.insert("book:look".into());
        assert!(judge_steps(&s, &c, &look)[0].reason.contains("already failed"));
        let mut c = ctx(&pol, &guide);
        c.ran.insert("book:look".into(), 2);
        assert!(judge_steps(&s, &c, &look)[0].reason.contains("already ran 2"));
        let two = [step("check", "look", "web-1"), step("check", "look", "web-1")];
        let j = judge_steps(&s, &ctx(&pol, &guide), &two);
        assert_eq!(
            (j[0].verdict.as_str(), j[1].verdict.as_str()),
            ("auto", "forbidden"),
            "one action per incident: {j:?}"
        );
        assert_eq!(judge_steps(&s, &ctx(&pol, &guide), &[step("book", "nope", "web-1")])[0].verdict, "forbidden");
    }
}
