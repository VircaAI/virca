// SPDX-License-Identifier: AGPL-3.0-only
//! The LLM budget for every VPILOT: the `llm_usage` ledger in main.db, one day's caps across the
//! pool. VPILOT reserves and settles each model call through [`routes`] with its pilot secret
//! (not a person's API and not an MCP tool); VSERV's screens read the same rows. The secret names
//! the VPILOT: what a request says about who it is does not count. On the day main.db takes the
//! ledger over from the VPILOTs' own, nothing is reserved until every VPILOT that is on has brought
//! its spend across; one replaced under the same name has to bring its own.

use std::sync::{Arc, Mutex};

use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use virca_ai::{BoxFuture, LlmError};
use virca_proto::now_ms;
use virca_proto::pilot::SECRET_HEADER;
use vpilot::ai::budget::{apply, today_day, BudgetLedger, LedgerOp, Limits, Role, ATTACH_AGAIN};

use crate::registry::State;
use crate::vpilots::Caller;

/// The day main.db took the ledger over (empty: it had no VPILOT then), and who has brought its
/// spend across.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS llm_ledger_cutover (id INTEGER PRIMARY KEY CHECK (id = 1), day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS llm_ledger_attached (
  node        TEXT PRIMARY KEY,
  instance_id TEXT NOT NULL,
  attached_ms INTEGER NOT NULL
);
";

/// Run once the `vpilot_node` table exists. A main.db that already had VPILOTs may have had them
/// spending on their own today; a new one cannot.
pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    db.execute(
        "INSERT OR IGNORE INTO llm_ledger_cutover (id, day)
         SELECT 1, CASE WHEN EXISTS(SELECT 1 FROM vpilot_node) THEN ?1 ELSE '' END",
        [today_day()],
    )?;
    Ok(())
}

/// Drops the record that VPILOT `node` brought its spend across: the row under that name is gone
/// or stands for another VPILOT now. Run in the transaction that changes the row.
pub(crate) fn forget(db: &Connection, node: &str) -> rusqlite::Result<()> {
    db.execute("DELETE FROM llm_ledger_attached WHERE node=?1", [node])?;
    Ok(())
}

/// The instance VPILOT `node`'s row stands for now; none without a row.
fn instance_of(db: &Connection, node: &str) -> Result<Option<String>, LlmError> {
    db.query_row("SELECT instance_id FROM vpilot_node WHERE name=?1", [node], |r| r.get(0))
        .optional()
        .map_err(|e| LlmError::Protocol(format!("llm_usage instance read failed: {e}")))
}

/// Refuses `caller`'s reservation on the cutover day while a VPILOT that is on has not brought its
/// spend across: a cap that has not counted it could be spent twice. A caller that is itself one
/// of those is told to attach again.
fn all_brought_over(db: &Connection, caller: &str) -> Result<(), LlmError> {
    let failed = |e: rusqlite::Error| LlmError::Protocol(format!("llm_usage cutover check failed: {e}"));
    let mut q = db
        .prepare(
            "SELECT name FROM vpilot_node v
             WHERE enabled != 0 AND secret_sealed != ''
               AND NOT EXISTS(SELECT 1 FROM llm_ledger_attached a
                              WHERE a.node = v.name AND a.instance_id = v.instance_id)
               AND EXISTS(SELECT 1 FROM llm_ledger_cutover WHERE day = ?1)
             ORDER BY name",
        )
        .map_err(failed)?;
    let waiting = q
        .query_map([today_day()], |r| r.get::<_, String>(0))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(failed)?;
    if waiting.is_empty() {
        return Ok(());
    }
    let message = format!(
        "the shared LLM budget waits for VPILOT {} to bring over today's spend: upgrade and start it \
         (restart it if it runs), or turn it off (Settings -> VPILOT instances)",
        waiting.join(", ")
    );
    Err(if waiting.iter().any(|name| name == caller) {
        LlmError::Http { status: ATTACH_AGAIN, message }
    } else {
        LlmError::Transport(message)
    })
}

/// One ledger step on main.db.
fn central(db: &Connection, op: &LedgerOp) -> Result<Value, LlmError> {
    match op {
        LedgerOp::Reserve(r) => all_brought_over(db, &r.node)?,
        LedgerOp::Registration { node } => return Ok(json!(instance_of(db, node)?)),
        // Without a row (a ledger in this process) there is nothing to record.
        LedgerOp::Attached { node, instance } => match instance_of(db, node)? {
            Some(current) if current == *instance => {
                db.execute(
                    "INSERT OR REPLACE INTO llm_ledger_attached (node, instance_id, attached_ms) VALUES (?1, ?2, ?3)",
                    params![node, instance, now_ms()],
                )
                .map_err(|e| LlmError::Protocol(format!("llm_usage attach failed: {e}")))?;
            }
            Some(_) => {
                return Err(LlmError::Transport(format!(
                    "VPILOT {node} was registered anew while it attached: it attaches again before its next paid call"
                )))
            }
            None => {}
        },
        _ => {}
    }
    apply(db, op, Role::Central)
}

/// The ledger on main.db, for a VPILOT in this process (tests); one elsewhere uses [`routes`].
#[cfg_attr(not(test), allow(dead_code))]
pub struct VservBudgetLedger(pub Arc<Mutex<Connection>>);

impl BudgetLedger for VservBudgetLedger {
    fn call<'a>(&'a self, op: LedgerOp) -> BoxFuture<'a, Result<Value, LlmError>> {
        Box::pin(async move { central(&self.0.lock().unwrap(), &op) })
    }
}

fn read(s: &State, op: &LedgerOp) -> Result<Value, LlmError> {
    apply(&s.store.db.lock().unwrap(), op, Role::Central)
}

/// Model calls made for one request (`consumer`, `ask:<id>` and the like): calls, tokens, cost.
pub async fn usage_for_ref(s: &State, consumer: &str, ref_id: &str) -> Value {
    let op = LedgerOp::UsageRef { consumer: consumer.into(), ref_id: ref_id.into() };
    read(s, &op).unwrap_or_else(|_| json!({"calls": 0}))
}

/// Today's usage against the daily budget (null when it cannot be read).
pub async fn daily_budget_status(s: &State) -> Value {
    read(s, &LedgerOp::Status { limits: Limits::default() }).unwrap_or(Value::Null)
}

pub fn routes() -> axum::Router<Arc<State>> {
    // The path is `virca_proto::pilot::BUDGET_PATH`, written out for the route inventory test.
    axum::Router::new().route("/api/internal/pilot/budget", axum::routing::post(step))
}

/// Refuses the call unless the row `key` names is `caller`'s own (or there is none).
fn own(db: &Connection, caller: &Caller, key: &str) -> Result<(), String> {
    let owner: Option<String> = db
        .query_row("SELECT vpilot_node FROM llm_usage WHERE idempotency_key=?1", [key], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    match owner {
        Some(owner) if owner != caller.name => Err(format!("{} did not reserve this call", caller.name)),
        _ => Ok(()),
    }
}

/// `op` as `caller` may run it: under its authenticated name, and only its own calls. One that is
/// off only finishes what it had open.
fn authorize(db: &Connection, caller: &Caller, mut op: LedgerOp) -> Result<LedgerOp, String> {
    let finishing = matches!(op, LedgerOp::Finish { .. } | LedgerOp::Recover { .. });
    if !caller.enabled && !finishing {
        return Err(format!("VPILOT {} is turned off: it only finishes the calls it had open", caller.name));
    }
    match &mut op {
        LedgerOp::Reserve(r) => r.node = caller.name.clone(),
        LedgerOp::Recover { node, .. }
        | LedgerOp::Import { node, .. }
        | LedgerOp::Registration { node }
        | LedgerOp::Attached { node, .. } => *node = caller.name.clone(),
        LedgerOp::Sent { key } | LedgerOp::Finish { key, .. } => own(db, caller, key)?,
        LedgerOp::SetLimits { by, .. } => *by = format!("{by} via {}", caller.name),
        _ => {}
    }
    Ok(op)
}

fn central_limits(db: &Connection) -> String {
    let Ok(mut q) = db.prepare("SELECT name || '=' || value FROM llm_budget_limit ORDER BY name") else {
        return String::new();
    };
    q.query_map([], |r| r.get::<_, String>(0)).map(|it| it.flatten().collect::<Vec<_>>().join(" ")).unwrap_or_default()
}

/// One ledger step for a VPILOT: the answer is the step's `Result`.
async fn step(AxState(s): AxState<Arc<State>>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let sent = headers.get(SECRET_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    let refuse = |status: StatusCode, why: String| (status, axum::Json(json!({"error": why}))).into_response();
    let Some(caller) = crate::vpilots::authenticate(&s, sent) else {
        return refuse(StatusCode::UNAUTHORIZED, "pilot.secret does not match one VPILOT".into());
    };
    let op = match serde_json::from_slice::<LedgerOp>(&body) {
        Ok(op) => op,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, format!("bad ledger step: {e}")),
    };
    let (answer, changed) = {
        let db = s.store.db.lock().unwrap();
        let op = match authorize(&db, &caller, op) {
            Ok(op) => op,
            Err(why) => {
                tracing::warn!(target: "pilot", vpilot = %caller.name, %why, "refused a budget ledger step");
                return refuse(StatusCode::FORBIDDEN, why);
            }
        };
        let limits = match &op {
            LedgerOp::SetLimits { by, only_missing, .. } => Some((by.clone(), *only_missing, central_limits(&db))),
            _ => None,
        };
        let answer = central(&db, &op);
        // A person's save is always recorded; a VPILOT bringing its own only when it changed them.
        let changed = limits.and_then(|(by, seed, before)| {
            let after = central_limits(&db);
            (answer.is_ok() && (!seed || before != after)).then(|| (by, format!("{before} -> {after}")))
        });
        (answer, changed)
    };
    if let Some((by, detail)) = changed {
        s.store.audit(&by, "ai.budget.limits", &caller.name, &detail, now_ms());
    }
    axum::Json(answer).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use virca_ai::{Provider, Usage};
    use vpilot::ai::budget::{ledger_call, LimitValues, Outcome, Reservation};
    use vpilot::ai::{Charge, PaidCall};
    use vpilot::server::Handler;

    const SECRET: &str = "pilot-secret-for-the-budget-tests";
    const SECRET_B: &str = "pilot-secret-of-the-second-vpilot";

    /// VSERV with its ledger endpoint on a loopback port and the VPILOT rows `a` ([`SECRET`]) and `b`
    /// ([`SECRET_B`]): the state, and the `vserv.mcp.url` a VPILOT reaches it at.
    async fn serving() -> (Arc<State>, String) {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO vpilot_node (name, addr, secret_sealed, enabled, created_ms, updated_by, updated_ms)
                 VALUES ('a', '127.0.0.1:1', ?1, 1, 1, 't', 1), ('b', '127.0.0.1:2', ?2, 1, 2, 't', 1)",
                [crate::secrets::seal(SECRET).unwrap(), crate::secrets::seal(SECRET_B).unwrap()],
            )
            .unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", l.local_addr().unwrap());
        let app = routes().with_state(s.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (s, url)
    }

    /// A VPILOT of its own (own pilot.db, `cap` dollars a day) on VSERV's ledger over HTTP.
    fn vpilot_at(url: &str, secret: &str, cap: &str) -> Arc<vpilot::state::State> {
        let v = Arc::new(vpilot::state::State::for_test());
        v.store.set_setting("llm.daily.max_cost_usd", cap, "t", 1).unwrap();
        v.store.set_setting("llm.daily.max_tokens", "0", "t", 1).unwrap();
        v.set_ledger(Arc::new(vpilot::ledger_http::HttpLedger::new(url, secret, None).unwrap()));
        v
    }

    fn paid(micros: u64) -> PaidCall<'static> {
        PaidCall {
            consumer: "book",
            ref_id: "br-1",
            requester: "system",
            provider: Provider::Anthropic,
            model: "claude-test",
            tokens: 0,
            micros,
        }
    }

    /// As VSERV opens a main.db that already had VPILOTs: today is the cutover day.
    fn cutover_today(s: &State) {
        let db = s.store.db.lock().unwrap();
        db.execute("DELETE FROM llm_ledger_cutover", []).unwrap();
        super::migrate(&db).unwrap();
    }

    /// `v` spent `micros` on schedules today, on its own pilot.db, before the ledger was shared.
    fn spent_before_sharing(v: &vpilot::state::State, micros: i64) {
        let db = v.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status,
               reserved_micros, actual_micros, created_ms, expires_ms)
             VALUES ('d', 'schedule', 'sch-1', 'system', 'anthropic', 'm', 'settled', ?1, ?1, ?2, ?2)",
            [micros, now_ms()],
        )
        .unwrap();
        vpilot::ai::budget::migrate(&db).unwrap();
    }

    fn column(s: &State, sql: &str) -> Vec<String> {
        let db = s.store.db.lock().unwrap();
        let mut q = db.prepare(sql).unwrap();
        q.query_map([], |r| r.get(0)).unwrap().flatten().collect()
    }

    /// INV-02: two VPILOTs share one day's cap, and VSERV's screens see one total.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_vpilots_share_one_daily_cap() {
        let (s, url) = serving().await;
        let (a, b) = (vpilot_at(&url, SECRET, "10"), vpilot_at(&url, SECRET_B, "10"));
        let spend = |v: Arc<vpilot::state::State>| async move {
            let charge = Charge::reserve(&v, paid(5_000_000)).await.unwrap();
            charge.sending().await.unwrap();
            let usage = Usage { input_tokens: 10, output_tokens: 5, cost_micros: 5_000_000, ..Default::default() };
            charge.settle(Some(&usage)).await.unwrap();
        };
        tokio::join!(spend(a.clone()), spend(b.clone()));
        for v in [&a, &b] {
            let e = Charge::reserve(v, paid(100_000)).await.err().expect("the other VPILOT spent the rest");
            assert!(e.to_string().contains("daily LLM budget exceeded"), "{e}");
        }
        let status = daily_budget_status(&s).await;
        assert_eq!((&status["used_cost_usd"], &status["daily_max_cost_usd"]), (&json!(10.0), &json!(10.0)), "{status}");
        assert_eq!(status["exhausted"], true);
        let usage = usage_for_ref(&s, "book", "br-1").await;
        assert_eq!((&usage["calls"], &usage["cost_micros"]), (&json!(2), &json!(10_000_000)), "{usage}");
        assert_eq!(column(&s, "SELECT DISTINCT vpilot_node FROM llm_usage").len(), 2, "one row set per VPILOT");
    }

    /// INV-02: reservations made at the same time are taken one at a time.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_reservations_from_two_vpilots_never_pass_the_cap() {
        let (s, url) = serving().await;
        let both = [vpilot_at(&url, SECRET, "1"), vpilot_at(&url, SECRET_B, "1")];
        let all_asked = Arc::new(tokio::sync::Barrier::new(30));
        let mut calls = tokio::task::JoinSet::new();
        for i in 0..30 {
            let (v, all_asked) = (both[i % 2].clone(), all_asked.clone());
            calls.spawn(async move {
                let charge = Charge::reserve(&v, paid(100_000)).await;
                // Keep what was reserved until every call has asked.
                all_asked.wait().await;
                charge.is_ok()
            });
        }
        let mut taken = 0;
        while let Some(ok) = calls.join_next().await {
            taken += usize::from(ok.unwrap());
        }
        assert_eq!(taken, 10, "ten times $0.10 is the $1 cap");
        assert_eq!(column(&s, "SELECT status FROM llm_usage").len(), 10);
    }

    /// INV-02: an `ai_struct` call carries no run token; an answer that does not parse was billed
    /// all the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_complete_call_whose_answer_does_not_parse_still_settles_on_the_shared_ledger() {
        use crate::test_llm::{provider_text_resp, spawn_mock_llm};
        vpilot::secrets::init_for_test();
        let (s, url) = serving().await;
        let (base, mock) =
            spawn_mock_llm(1, |_, _, _| (200, provider_text_resp(Provider::Anthropic, "not json", 100, 20)));
        let v = vpilot_at(&url, SECRET, "10");
        let key = vpilot::secrets::seal("sk-ant-test-0000000000001234").unwrap();
        v.store.set_setting("llm.api_key", &key, "t", 1).unwrap();
        v.store.set_setting("llm.base_url", &base, "t", 1).unwrap();
        let req = vpilot::wire::CompleteReq {
            kind: "struct".into(),
            prompt: "x".into(),
            opts: json!({}),
            consumer: "flow".into(),
            ref_id: "fw-9".into(),
            requester: "system".into(),
            deadline_ms: None,
        };
        let answer = tokio::task::spawn_blocking(move || vpilot::ai::call_for(&v, &req)).await.unwrap();
        assert!(answer.as_ref().is_err_and(|e| e.contains("did not return JSON")), "{answer:?}");
        mock.join().unwrap();
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["settled"]);
        let usage = usage_for_ref(&s, "flow", "fw-9").await;
        assert_eq!((&usage["calls"], &usage["total_tokens"]), (&json!(1), &json!(120)), "{usage}");
        assert_eq!(daily_budget_status(&s).await["used_tokens"], 120);
    }

    /// INV-02: limits saved in one VPILOT's console hold every VPILOT.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_limit_saved_on_one_vpilot_holds_the_others() {
        let (s, url) = serving().await;
        let (a, b) = (vpilot_at(&url, SECRET, "10"), vpilot_at(&url, SECRET_B, "10"));
        let console = vpilot::app::Pilot(Arc::new(vpilot::app::App::new(a, 4)));
        let save = json!({"caller": {"name": "ada", "perms": ["view", "settings.manage"]}, "name": "",
            "body": {"daily_max_cost_usd": 1.0}});
        let saved = console.call(virca_proto::pilot::method::SETTINGS_UPDATE, &save.to_string()).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&saved).unwrap()["status"], 200, "{saved}");
        let e = Charge::reserve(&b, paid(2_000_000)).await.err().expect("over the saved limit");
        assert!(e.to_string().contains("daily LLM budget exceeded"), "{e}");
        assert_eq!(daily_budget_status(&s).await["daily_max_cost_usd"], 1.0);
    }

    /// INV-06: a restart closes only that VPILOT's own open calls, and what was sent stays counted
    /// long after the reservation time limit.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_vpilot_leaves_sent_calls_counted_as_uncertain() {
        let (s, url) = serving().await;
        let (a, b) = (vpilot_at(&url, SECRET, "10"), vpilot_at(&url, SECRET_B, "10"));
        for (v, micros, sent) in [(&a, 3_000_000, true), (&a, 1_000_000, false), (&b, 2_000_000, true)] {
            let charge = Charge::reserve(v, paid(micros)).await.unwrap();
            if sent {
                charge.sending().await.unwrap();
            }
            std::mem::forget(charge); // the process died holding it
        }
        let restarted = vpilot_at(&url, SECRET, "10");
        restarted.store.set_setting("node.id", &a.store.node_id(), "t", 1).unwrap();
        vpilot::ai::budget::attach(&restarted).await.unwrap();
        assert_eq!(
            column(&s, "SELECT status FROM llm_usage ORDER BY id"),
            ["uncertain", "confirmed_unbilled", "in_flight"]
        );
        // Seven minutes later.
        let late = "UPDATE llm_usage SET created_ms = created_ms - 420000, expires_ms = expires_ms - 420000";
        s.store.db.lock().unwrap().execute(late, []).unwrap();
        assert_eq!(daily_budget_status(&s).await["used_cost_usd"], 5.0);
        assert!(Charge::reserve(&restarted, paid(6_000_000)).await.is_err(), "$5 of $10 is still held");
    }

    /// Without the pilot secret the ledger takes nothing, so no model call is made.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_secret_reserves_nothing() {
        let (s, url) = serving().await;
        let stranger = vpilot_at(&url, "not-the-secret", "10");
        assert!(Charge::reserve(&stranger, paid(1)).await.is_err());
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), Vec::<String>::new());
    }

    /// A ledger that does not answer the steps named in `down`, is slow with those in `slow`, takes
    /// those in `lost` but drops the reply, and passes the others on.
    struct Flaky {
        inner: vpilot::ledger_http::HttpLedger,
        down: Mutex<Vec<&'static str>>,
        slow: Mutex<Vec<&'static str>>,
        lost: Mutex<Vec<&'static str>>,
    }

    impl Flaky {
        /// Puts `v` on the ledger at `url` through one of these.
        fn attach_to(v: &vpilot::state::State, url: &str, down: &[&'static str]) -> Arc<Flaky> {
            let inner = vpilot::ledger_http::HttpLedger::new(url, SECRET, None).unwrap();
            let down = Mutex::new(down.to_vec());
            let flaky = Arc::new(Flaky { inner, down, slow: Default::default(), lost: Default::default() });
            v.set_ledger(flaky.clone());
            flaky
        }

        fn up(&self) {
            for steps in [&self.down, &self.slow, &self.lost] {
                steps.lock().unwrap().clear();
            }
        }
    }

    impl BudgetLedger for Flaky {
        fn call<'a>(&'a self, op: LedgerOp) -> BoxFuture<'a, Result<Value, LlmError>> {
            let name = serde_json::to_value(&op).unwrap()["op"].as_str().unwrap_or_default().to_string();
            let named = |steps: &Mutex<Vec<&'static str>>| steps.lock().unwrap().iter().any(|d| *d == name);
            let reset = LlmError::Transport(format!("{name}: connection reset"));
            if named(&self.down) {
                return Box::pin(async move { Err(reset) });
            }
            let (slow, lost) = (named(&self.slow), named(&self.lost));
            Box::pin(async move {
                if slow {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
                let answer = self.inner.call(op).await;
                if lost {
                    Err(reset)
                } else {
                    answer
                }
            })
        }
    }

    fn pilot_rows(v: &vpilot::state::State, sql: &str) -> i64 {
        v.store.db.lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Upgrade day: what a VPILOT spent on its pilot.db before it shared the ledger still counts,
    /// once, and it makes no paid call until that has moved over.
    #[tokio::test(flavor = "multi_thread")]
    async fn todays_spend_from_before_the_upgrade_counts_on_the_shared_ledger() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        {
            let db = v.store.db.lock().unwrap();
            let insert = "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status,
                            reserved_micros, actual_micros, created_ms, expires_ms)
                          VALUES ('d', 'ask', 'ask:1', 'kim', 'anthropic', 'm', ?1, ?2, ?3, ?4, ?4)";
            let now = now_ms();
            db.execute(insert, rusqlite::params!["settled", 4_000_000, 4_000_000, now]).unwrap();
            db.execute(insert, rusqlite::params!["reserved", 1_000_000, 0, now]).unwrap();
            // Three days old: not today's money.
            db.execute(insert, rusqlite::params!["settled", 9_000_000, 9_000_000, now - 3 * 86_400_000]).unwrap();
            // What opening an older release's pilot.db does.
            vpilot::ai::budget::migrate(&db).unwrap();
        }
        let flaky = Flaky::attach_to(&v, &url, &["import"]);
        let e = Charge::reserve(&v, paid(1)).await.err().expect("not attached yet");
        assert!(e.to_string().contains("no paid call"), "{e}");
        assert!(!v.is_attached());
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), Vec::<String>::new());

        flaky.up();
        assert!(Charge::reserve(&v, paid(5_000_001)).await.is_err(), "$5 of $10 was spent before the upgrade");
        assert_eq!(daily_budget_status(&s).await["used_cost_usd"], 5.0);
        vpilot::ai::budget::attach(&v).await.unwrap();
        assert_eq!(column(&s, "SELECT status FROM llm_usage ORDER BY id"), ["settled", "uncertain"]);
        Charge::reserve(&v, paid(5_000_000)).await.unwrap().settle(None).await.unwrap();
    }

    /// Limits VPILOTs bring along end up the same whichever attaches first: the strictest. A person's
    /// save stands against them.
    #[tokio::test(flavor = "multi_thread")]
    async fn limits_brought_by_vpilots_do_not_depend_on_who_attaches_first() {
        let cost = "SELECT CAST(value AS TEXT) FROM llm_budget_limit WHERE name='daily_max_cost_micros'";
        for order in [["10", "3"], ["3", "10"], ["0", "3"], ["3", "0"]] {
            let (s, url) = serving().await;
            for cap in order {
                vpilot::ai::budget::attach(&vpilot_at(&url, SECRET, cap)).await.unwrap();
            }
            assert_eq!(column(&s, cost), ["3000000"], "{order:?}");
            let save = LedgerOp::SetLimits {
                values: LimitValues { max_cost_micros: Some(20_000_000), ..Default::default() },
                by: "ada".into(),
                only_missing: false,
            };
            ledger_call(&vpilot_at(&url, SECRET, "10"), save).await.unwrap();
            vpilot::ai::budget::attach(&vpilot_at(&url, SECRET, "1")).await.unwrap();
            assert_eq!(column(&s, cost), ["20000000"], "{order:?}: a person's limit is kept");
        }
    }

    /// A save the ledger can only half write changes nothing: unlimited tokens never meet the old
    /// cost cap.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_save_the_ledger_cannot_finish_changes_no_limit() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        v.store.set_setting("llm.daily.max_tokens", "1000", "t", 1).unwrap();
        vpilot::ai::budget::attach(&v).await.unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_cost BEFORE UPDATE ON llm_budget_limit
                 WHEN NEW.name='daily_max_cost_micros' BEGIN SELECT RAISE(ABORT, 'disk full'); END",
            )
            .unwrap();
        let save = LedgerOp::SetLimits {
            values: LimitValues { max_tokens: Some(0), max_cost_micros: Some(1_000_000), schedule_share_pct: None },
            by: "ada".into(),
            only_missing: false,
        };
        let e = ledger_call(&v, save).await.unwrap_err();
        assert!(e.to_string().contains("disk full"), "{e}");
        assert_eq!(
            column(
                &s,
                "SELECT name || '=' || value FROM llm_budget_limit WHERE name != 'daily_schedule_share_pct'
                        ORDER BY name"
            ),
            ["daily_max_cost_micros=10000000", "daily_max_tokens=1000"]
        );
    }

    /// An outcome the ledger did not take is kept and delivered later; the model is not called again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_call_outcome_the_ledger_missed_is_delivered_later() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        let flaky = Flaky::attach_to(&v, &url, &["finish"]);
        let charge = Charge::reserve(&v, paid(8_000_000)).await.unwrap();
        charge.sending().await.unwrap();
        let usage = Usage { input_tokens: 10, output_tokens: 5, cost_micros: 3_000_000, ..Default::default() };
        charge.settle(Some(&usage)).await.unwrap();
        let outbox = "SELECT COUNT(*) FROM llm_ledger_outbox";
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["in_flight"], "the reservation is still counted");
        assert_eq!(pilot_rows(&v, outbox), 1);
        vpilot::ai::budget::flush_outbox(&v).await;
        assert_eq!(pilot_rows(&v, outbox), 1, "still down: kept");

        flaky.up();
        // The next paid call delivers it, so the cap sees what was really spent.
        let next = Charge::reserve(&v, paid(7_000_000)).await.unwrap();
        assert_eq!(pilot_rows(&v, outbox), 0);
        assert_eq!(
            column(&s, "SELECT status || ' ' || actual_micros FROM llm_usage ORDER BY id"),
            ["settled 3000000", "pre_send 0"]
        );
        next.settle(None).await.unwrap();
    }

    /// Upgrade day with two VPILOTs: the one that attaches first reserves nothing until the other
    /// has brought its spend across, or the day's cap could be passed once it does.
    #[tokio::test(flavor = "multi_thread")]
    async fn on_the_cutover_day_nothing_is_reserved_before_every_enabled_vpilot_has_attached() {
        let (s, url) = serving().await;
        cutover_today(&s);
        let (a, b) = (vpilot_at(&url, SECRET, "10"), vpilot_at(&url, SECRET_B, "10"));
        spent_before_sharing(&b, 3_000_000);
        let schedule = |micros| PaidCall { consumer: "schedule", ..paid(micros) };
        let enable = |on: bool| {
            let db = s.store.db.lock().unwrap();
            db.execute("UPDATE vpilot_node SET enabled=?1 WHERE name='b'", [on]).unwrap();
        };
        vpilot::ai::budget::attach(&a).await.unwrap();
        let e = Charge::reserve(&a, schedule(4_000_000)).await.err().expect("b has not brought its spend");
        assert!(e.to_string().contains("waits for VPILOT b "), "{e}");
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), Vec::<String>::new());

        // Turned off, it is not waited for; on again, it is.
        enable(false);
        Charge::reserve(&a, paid(1)).await.unwrap().settle(None).await.unwrap();
        enable(true);
        assert!(Charge::reserve(&a, paid(1)).await.is_err());

        // With its $3 across, $4 more would pass the $5 schedule share of the $10 cap.
        vpilot::ai::budget::attach(&b).await.unwrap();
        let e = Charge::reserve(&a, schedule(4_000_000)).await.err().expect("over the schedule share");
        assert!(e.to_string().contains("schedule LLM budget share exceeded"), "{e}");
        Charge::reserve(&a, schedule(2_000_000)).await.unwrap().settle(None).await.unwrap();
    }

    /// A VPILOT replaced under the same name has brought nothing across: it is waited for again,
    /// and what the one before attached does not count for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vpilot_replaced_under_its_name_is_waited_for_until_it_brings_its_spend() {
        const NEW_B: &str = "pilot-secret-of-the-replacement-vpilot";
        let (s, url) = serving().await;
        cutover_today(&s);
        let _ = s.store.create_user("boss", "x", "admin", 0);
        let boss = crate::api_ops::Principal::for_test(&s, "boss", "admin", false);
        let register = |addr: &str, secret: Option<&str>| {
            let body =
                crate::vpilots::VpilotBody { addr: addr.into(), secret: secret.map(Into::into), ..Default::default() };
            crate::vpilots::put_vpilot(&s, &boss, "b", &body).unwrap();
        };
        let schedule = |micros| PaidCall { consumer: "schedule", ..paid(micros) };
        let (a, old_b) = (vpilot_at(&url, SECRET, "10"), vpilot_at(&url, SECRET_B, "10"));
        vpilot::ai::budget::attach(&a).await.unwrap();
        vpilot::ai::budget::attach(&old_b).await.unwrap();
        Charge::reserve(&a, paid(1)).await.unwrap().settle(None).await.unwrap();

        // Moved, secret kept: an attach the old one began before the move does not count.
        let old_ledger = vpilot::ledger_http::HttpLedger::new(&url, SECRET_B, None).unwrap();
        let began = old_ledger.call(LedgerOp::Registration { node: String::new() }).await.unwrap();
        register("127.0.0.1:3", None);
        let late = LedgerOp::Attached { node: "b".into(), instance: began.as_str().unwrap().into() };
        let e = old_ledger.call(late).await.expect_err("a registration that is gone").to_string();
        assert!(e.contains("registered anew"), "{e}");
        let e = Charge::reserve(&a, paid(1)).await.err().expect("b has not attached since it moved");
        assert!(e.to_string().contains("waits for VPILOT b "), "{e}");
        // The one that runs under the name is told to attach again by its own next paid call.
        Charge::reserve(&old_b, paid(1)).await.unwrap().settle(None).await.unwrap();
        Charge::reserve(&a, paid(1)).await.unwrap().settle(None).await.unwrap();

        // Replaced: another VPILOT, with $3 of its own spent today.
        register("127.0.0.1:4", Some(NEW_B));
        let e = Charge::reserve(&a, schedule(4_000_000)).await.err().expect("the new b has brought nothing");
        assert!(e.to_string().contains("waits for VPILOT b "), "{e}");
        let new_b = vpilot_at(&url, NEW_B, "10");
        spent_before_sharing(&new_b, 3_000_000);
        vpilot::ai::budget::attach(&new_b).await.unwrap();
        let e = Charge::reserve(&a, schedule(4_000_000)).await.err().expect("over the schedule share");
        assert!(e.to_string().contains("schedule LLM budget share exceeded"), "{e}");
        Charge::reserve(&a, schedule(2_000_000)).await.unwrap().settle(None).await.unwrap();
    }

    /// Whether `v` is on the ledger within 5 s: less than the ledger task's idle wait.
    async fn attaches(v: &vpilot::state::State) -> bool {
        for _ in 0..500 {
            if v.is_attached() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }

    /// Told to attach again, a VPILOT whose retry at once fails still does, by itself: no other
    /// paid call has to come along.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vpilot_whose_retry_to_attach_fails_attaches_again_by_itself() {
        let (s, url) = serving().await;
        cutover_today(&s);
        s.store.db.lock().unwrap().execute("UPDATE vpilot_node SET enabled=0 WHERE name='b'", []).unwrap();
        let v = vpilot_at(&url, SECRET, "10");
        let flaky = Flaky::attach_to(&v, &url, &[]);
        let kept = v.clone();
        let ledger_task = tokio::spawn(async move { vpilot::ai::budget::keep_ledger(&kept).await });
        assert!(attaches(&v).await);

        // The ledger forgets it, and does not answer the registration asked while attaching again.
        s.store.db.lock().unwrap().execute("DELETE FROM llm_ledger_attached", []).unwrap();
        flaky.down.lock().unwrap().push("registration");
        let e = Charge::reserve(&v, paid(1)).await.err().expect("the retry to attach fails").to_string();
        assert!(e.contains("registration: connection reset"), "{e}");
        assert!(!v.is_attached());
        assert_eq!(column(&s, "SELECT node FROM llm_ledger_attached"), Vec::<String>::new());

        flaky.up();
        assert!(attaches(&v).await, "the ledger task does not attach it again");
        assert_eq!(column(&s, "SELECT node FROM llm_ledger_attached"), ["a"]);
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), Vec::<String>::new());
        ledger_task.abort();
    }

    /// INV-06: an outcome still waiting in the outbox is not recovery's to guess, and a call that
    /// was closed as uncertain takes its own final word when it arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_queued_outcome_is_not_recovered_over_and_resolves_an_uncertain_call() {
        let (s, url) = serving().await;
        let mut v = vpilot::state::State::for_test();
        v.store.set_setting("llm.daily.max_tokens", "0", "t", 1).unwrap();
        let flaky = Flaky::attach_to(&v, &url, &["finish"]);
        let usage = Usage { input_tokens: 10, output_tokens: 5, cost_micros: 1_000_000, ..Default::default() };
        let billed = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        billed.sending().await.unwrap();
        billed.settle(Some(&usage)).await.unwrap();
        let unbilled = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        unbilled.sending().await.unwrap();
        unbilled.not_billed();
        unbilled.settle(None).await.unwrap();
        let statuses = "SELECT status FROM llm_usage ORDER BY id";
        let outbox = "SELECT COUNT(*) FROM llm_ledger_outbox";

        // The next run of this VPILOT, while the ledger still takes no outcome.
        v.boot_id = "second".into();
        vpilot::ai::budget::attach(&v).await.unwrap();
        assert_eq!(column(&s, statuses), ["in_flight", "in_flight"], "left for the outbox");
        assert_eq!(pilot_rows(&v, outbox), 2);

        // A row already closed as uncertain.
        s.store.db.lock().unwrap().execute("UPDATE llm_usage SET status='uncertain'", []).unwrap();
        flaky.up();
        vpilot::ai::budget::flush_outbox(&v).await;
        assert_eq!(column(&s, statuses), ["settled", "confirmed_unbilled"]);
        assert_eq!(pilot_rows(&v, outbox), 0);
    }

    /// INV-06: attaching delivers every waiting outcome, however many, before it recovers.
    #[tokio::test(flavor = "multi_thread")]
    async fn attaching_delivers_every_queued_outcome_before_recovery() {
        let (s, url) = serving().await;
        let mut v = vpilot::state::State::for_test();
        v.store.set_setting("llm.daily.max_tokens", "0", "t", 1).unwrap();
        let flaky = Flaky::attach_to(&v, &url, &["finish"]);
        for _ in 0..105 {
            let charge = Charge::reserve(&v, paid(1)).await.unwrap();
            charge.sending().await.unwrap();
            charge.not_billed();
            charge.settle(None).await.unwrap();
        }
        let outbox = "SELECT COUNT(*) FROM llm_ledger_outbox";
        assert_eq!(pilot_rows(&v, outbox), 105);

        flaky.up();
        v.boot_id = "second".into();
        vpilot::ai::budget::attach(&v).await.unwrap();
        assert_eq!(pilot_rows(&v, outbox), 0);
        let closed = column(&s, "SELECT status FROM llm_usage");
        assert_eq!(closed.len(), 105);
        assert!(closed.iter().all(|status| status == "confirmed_unbilled"), "{closed:?}");
    }

    /// A main.db restored from before a paid call has no row for it: the outcome is set aside in
    /// pilot.db, not dropped, and reaches the row once it is back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paid_outcome_the_ledger_has_no_row_for_stays_in_the_outbox() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        let usage = Usage { input_tokens: 10, output_tokens: 5, cost_micros: 1_000_000, ..Default::default() };
        let billed = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        billed.sending().await.unwrap();
        let unknown = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        unknown.sending().await.unwrap();
        let unsent = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        let sql = |sql: &str| s.store.db.lock().unwrap().execute_batch(sql).unwrap();
        sql("CREATE TABLE later AS SELECT * FROM llm_usage; DELETE FROM llm_usage;");

        billed.settle(Some(&usage)).await.unwrap();
        unknown.settle(None).await.unwrap();
        unsent.settle(None).await.unwrap();
        let held = "SELECT COUNT(*) FROM llm_ledger_outbox WHERE held = 1";
        let outbox = "SELECT COUNT(*) FROM llm_ledger_outbox";
        // Nothing was spent on the call never sent; the two paid ones are kept.
        assert_eq!((pilot_rows(&v, outbox), pilot_rows(&v, held)), (2, 2));
        vpilot::ai::budget::flush_outbox(&v).await;
        assert_eq!(pilot_rows(&v, outbox), 2);

        sql("INSERT INTO llm_usage SELECT * FROM later;");
        vpilot::ai::budget::attach(&v).await.unwrap();
        assert_eq!(pilot_rows(&v, outbox), 0);
        assert_eq!(
            column(&s, "SELECT status || ' ' || actual_micros FROM llm_usage ORDER BY id"),
            ["settled 1000000", "uncertain 0", "pre_send 0"]
        );
    }

    /// pilot.db cannot take an outcome the ledger has not taken either: the caller is told, and the
    /// process still delivers it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_outcome_pilot_db_cannot_keep_is_reported_and_still_delivered() {
        let (s, url) = serving().await;
        let v = vpilot::state::State::for_test();
        v.store.set_setting("llm.daily.max_tokens", "0", "t", 1).unwrap();
        v.store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON llm_ledger_outbox BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        let flaky = Flaky::attach_to(&v, &url, &[]);
        let usage = Usage { input_tokens: 10, output_tokens: 5, cost_micros: 1_000_000, ..Default::default() };
        // The ledger takes it: nothing is lost.
        let taken = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        taken.sending().await.unwrap();
        taken.settle(Some(&usage)).await.unwrap();

        let slow = Charge::reserve(&v, paid(2_000_000)).await.unwrap();
        slow.sending().await.unwrap();
        flaky.slow.lock().unwrap().push("finish");
        let e = slow.settle(Some(&usage)).await.expect_err("neither has it");
        assert!(e.to_string().contains("disk full"), "{e}");
        let statuses = "SELECT status FROM llm_usage ORDER BY id";
        assert_eq!(column(&s, statuses), ["settled", "in_flight"]);

        flaky.up();
        vpilot::ai::budget::flush_outbox(&v).await;
        assert_eq!(column(&s, statuses), ["settled", "settled"]);
    }

    /// A ledger slow to record an outcome does not hold a finished answer past the caller's grace;
    /// the outbox delivers the outcome afterwards.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_ledger_does_not_hold_back_a_finished_answer() {
        use crate::test_llm::{provider_text_resp, spawn_mock_llm};
        vpilot::secrets::init_for_test();
        let (s, url) = serving().await;
        let (base, mock) = spawn_mock_llm(1, |_, _, _| (200, provider_text_resp(Provider::Anthropic, "done", 100, 20)));
        let v = vpilot_at(&url, SECRET, "10");
        let key = vpilot::secrets::seal("sk-ant-test-0000000000001234").unwrap();
        v.store.set_setting("llm.api_key", &key, "t", 1).unwrap();
        v.store.set_setting("llm.base_url", &base, "t", 1).unwrap();
        let flaky = Flaky::attach_to(&v, &url, &[]);
        vpilot::ai::budget::attach(&v).await.unwrap();
        flaky.slow.lock().unwrap().push("finish");
        let req = vpilot::wire::CompleteReq {
            kind: "text".into(),
            prompt: "x".into(),
            opts: json!({}),
            consumer: "flow".into(),
            ref_id: "fw-9".into(),
            requester: "system".into(),
            deadline_ms: None,
        };
        let started = std::time::Instant::now();
        let asked = v.clone();
        let answer = tokio::task::spawn_blocking(move || vpilot::ai::call_for(&asked, &req)).await.unwrap();
        assert!(started.elapsed() < virca_proto::pilot::DEADLINE_GRACE, "{:?}", started.elapsed());
        assert!(answer.is_ok(), "{answer:?}");
        mock.join().unwrap();
        let outbox = "SELECT COUNT(*) FROM llm_ledger_outbox";
        assert_eq!(pilot_rows(&v, outbox), 1);
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["in_flight"]);

        flaky.up();
        vpilot::ai::budget::flush_outbox(&v).await;
        assert_eq!(pilot_rows(&v, outbox), 0);
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["settled"]);
    }

    /// Saves `cost` as the daily limit in `v`'s console: the reply's status and text.
    async fn save_cost(v: &Arc<vpilot::state::State>, cost: f64) -> (u64, String) {
        let console = vpilot::app::Pilot(Arc::new(vpilot::app::App::new(v.clone(), 4)));
        let save = json!({"caller": {"name": "ada", "perms": ["view", "settings.manage"]}, "name": "",
            "body": {"daily_max_cost_usd": cost}});
        let saved = console.call(virca_proto::pilot::method::SETTINGS_UPDATE, &save.to_string()).await.unwrap();
        (serde_json::from_str::<Value>(&saved).unwrap()["status"].as_u64().unwrap(), saved)
    }

    const STORED_COST: &str = "SELECT CAST(value AS TEXT) FROM llm_budget_limit WHERE name='daily_max_cost_micros'";
    const LOCAL_COST: &str = "SELECT COUNT(*) FROM setting WHERE key='llm.daily.max_cost_usd' AND value='1'";

    /// A save the ledger took, though its reply was lost, is reported as saved and mirrored here.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_save_whose_reply_is_lost_reports_what_the_ledger_holds() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        let flaky = Flaky::attach_to(&v, &url, &[]);
        vpilot::ai::budget::attach(&v).await.unwrap();
        flaky.lost.lock().unwrap().push("set_limits");
        let (status, body) = save_cost(&v, 1.0).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(column(&s, STORED_COST), ["1000000"]);
        assert_eq!(pilot_rows(&v, LOCAL_COST), 1);
    }

    /// What the ledger holds after a lost reply may not be what the save wrote, if it was changed
    /// since: the reply calls the save unconfirmed, not refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_reply_the_ledger_does_not_bear_out_is_reported_as_unconfirmed() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        let flaky = Flaky::attach_to(&v, &url, &[]);
        vpilot::ai::budget::attach(&v).await.unwrap();
        // Another admin's $7 lands right after this $1.
        s.store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER other_admin AFTER UPDATE ON llm_budget_limit
                 WHEN NEW.name='daily_max_cost_micros' AND NEW.value=1000000
                 BEGIN UPDATE llm_budget_limit SET value=7000000 WHERE name=NEW.name; END",
            )
            .unwrap();
        flaky.lost.lock().unwrap().push("set_limits");
        let (status, body) = save_cost(&v, 1.0).await;
        assert_eq!(status, 502, "{body}");
        assert!(body.contains("is not confirmed; it holds") && body.contains("daily cost $7,"), "{body}");
        assert!(!body.contains("did not take"), "{body}");
        assert_eq!(pilot_rows(&v, LOCAL_COST), 0);
    }

    /// A save whose shared totals cannot be read back stands, and leaves them unread instead of
    /// passing this VPILOT's own off as the shared ones.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_save_whose_shared_view_cannot_be_read_marks_it_unread() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        let flaky = Flaky::attach_to(&v, &url, &[]);
        vpilot::ai::budget::attach(&v).await.unwrap();
        flaky.down.lock().unwrap().push("today");
        let (status, saved) = save_cost(&v, 1.0).await;
        assert_eq!(status, 200, "{saved}");
        assert_eq!(column(&s, STORED_COST), ["1000000"]);
        let view = serde_json::from_str::<Value>(&saved).unwrap()["body"].clone();
        // The limit this save set is confirmed by the ledger; the others were not read.
        assert_eq!(view["daily_max_cost_usd"], json!(1.0), "{view}");
        for unread in ["daily_max_tokens", "daily_schedule_share_pct", "today_usage"] {
            assert_eq!(view[unread], Value::Null, "{unread}: {view}");
        }
        assert!(view["shared_unavailable"].as_str().is_some_and(|why| why.contains("connection reset")), "{view}");
    }

    /// The shared limits are saved before this VPILOT's own settings; when those then fail, the
    /// reply says which of the two was kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_local_failure_after_the_shared_save_does_not_claim_a_rollback() {
        let (s, url) = serving().await;
        let v = vpilot_at(&url, SECRET, "10");
        vpilot::ai::budget::attach(&v).await.unwrap();
        v.store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER no_insert BEFORE INSERT ON setting WHEN NEW.key='llm.daily.max_cost_usd'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;
                 CREATE TRIGGER no_update BEFORE UPDATE ON setting WHEN NEW.key='llm.daily.max_cost_usd'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        let (status, body) = save_cost(&v, 1.0).await;
        assert_ne!(status, 200, "{body}");
        assert!(body.contains("shared daily limits are saved"), "{body}");
        assert_eq!(column(&s, STORED_COST), ["1000000"]);
    }

    /// The secret names the VPILOT, and one that is off only finishes its own open calls.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vpilot_is_who_its_secret_says_and_an_off_one_only_finishes() {
        const OFF: &str = "pilot-secret-of-the-vpilot-that-is-off";
        let (s, url) = serving().await;
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE vpilot_node SET secret_sealed=?1, enabled=0 WHERE name='b'",
                [crate::secrets::seal(OFF).unwrap()],
            )
            .unwrap();
        let ledger = |secret| vpilot::ledger_http::HttpLedger::new(&url, secret, None).unwrap();
        let (a, off) = (ledger(SECRET), ledger(OFF));
        let reserve = |key: &str, node: &str| {
            LedgerOp::Reserve(Reservation {
                key: key.into(),
                node: node.into(),
                consumer: "book".into(),
                ref_id: "br-1".into(),
                requester: "system".into(),
                provider: Provider::Anthropic,
                model: "m".into(),
                tokens: 1,
                micros: 1,
                limits: Limits::default(),
            })
        };
        // Whatever node a request names, the row is the secret's.
        a.call(reserve("boot.1", "b")).await.unwrap();
        assert_eq!(column(&s, "SELECT vpilot_node FROM llm_usage"), ["a"]);

        let raise = LedgerOp::SetLimits {
            values: LimitValues { max_cost_micros: Some(u64::MAX), ..Default::default() },
            by: "mallory".into(),
            only_missing: false,
        };
        for op in [reserve("boot.2", "a"), raise, LedgerOp::Sent { key: "boot.1".into() }] {
            let e = off.call(op).await.unwrap_err().to_string();
            assert!(e.contains("403"), "{e}");
        }
        // Nor another VPILOT's call, or its open rows through a recovery under its name.
        let finish = |key: &str| LedgerOp::Finish { key: key.into(), outcome: Outcome::Unbilled };
        assert!(off.call(finish("boot.1")).await.unwrap_err().to_string().contains("403"));
        let recover =
            LedgerOp::Recover { node: "a".into(), source: "boot".into(), boot: "new".into(), keep: Vec::new() };
        off.call(recover).await.unwrap();
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["pre_send"]);
        assert_eq!(column(&s, "SELECT name FROM llm_budget_limit"), Vec::<String>::new());

        // Its own open call: b had reserved it before it was turned off.
        s.store.db.lock().unwrap().execute("UPDATE llm_usage SET vpilot_node='b'", []).unwrap();
        off.call(finish("boot.1")).await.unwrap();
        assert_eq!(column(&s, "SELECT status FROM llm_usage"), ["confirmed_unbilled"]);
    }
}
