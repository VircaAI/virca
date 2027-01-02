// SPDX-License-Identifier: AGPL-3.0-only
//! Run tokens: the MCP credential an AI run acts with. VSERV issues one for each run it starts or
//! hands out (ask request, incident agent run, Web AI chat run); the run never chooses who it acts as.
//!
//! - **Who:** the token resolves to the principal of its run as it stands now: the ask's requester,
//!   the incident agent's principal (read-only, or its group's Run as), the chat's owner. Every use re-checks that the run still
//!   holds its work and that this principal may still act (roles, disabled accounts, AI schedule
//!   editor bounds), so a demotion or a canceled run takes effect on the next call.
//! - **What:** whatever that principal's role allows, under the same rules as people, including
//!   the role's run ceiling (`run_max`) on ActionBooks and ActionFlows. Nothing else filters the tools.
//! - **How long:** a token lives `ttl_ms` past its last use and ends with its run (kept as ended until
//!   the sweep, so a late call is still refused and audited as the run's actor).
//!
//! Tokens are stored hashed in `run_token`.

use rusqlite::{params, OptionalExtension};

use crate::api_ops::Principal;
use crate::registry::State;
use virca_proto::now_ms;

pub const TOKEN_PREFIX: &str = "vrun_";
/// Idle lifetime of a token for a run VSERV drives itself (incident agent, chat): renewed on every use.
pub const TTL_MS: i64 = 15 * 60_000;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS run_token (
  token_hash  TEXT PRIMARY KEY,
  kind        TEXT NOT NULL,                -- ask | agent | thread
  ask_id      INTEGER NOT NULL DEFAULT 0,   -- ask: the request
  run_id      INTEGER NOT NULL DEFAULT 0,   -- ask: the ask_run this token was issued for
  ref         TEXT NOT NULL DEFAULT '',     -- agent: incident_agent_run id; thread: ai_run id
  subject     INTEGER NOT NULL DEFAULT 0,   -- agent: the incident id
  username    TEXT NOT NULL,                -- requester, the agent's Run as, chat owner
  ttl_ms      INTEGER NOT NULL,
  expires_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS run_token_ask ON run_token(ask_id, run_id);
CREATE INDEX IF NOT EXISTS run_token_ref ON run_token(kind, ref);
";

/// The run a token is issued for.
pub enum RunRef<'a> {
    Ask {
        ask_id: i64,
        run_id: i64,
        requester: &'a str,
    },
    /// The incident agent: read-only, or acting within its plan's judgments as its group's Run as.
    Agent {
        run_id: i64,
        incident_id: i64,
        who: &'a str,
    },
    Thread {
        run_id: &'a str,
        owner: &'a str,
    },
}

/// Issues a token for `run`, living `ttl_ms` past its last use.
pub fn issue(s: &State, run: RunRef<'_>, ttl_ms: i64) -> anyhow::Result<String> {
    let token = format!("{TOKEN_PREFIX}{}", crate::auth::token(24));
    let (kind, ask_id, run_id, rf, subject, username) = match run {
        RunRef::Ask { ask_id, run_id, requester } => ("ask", ask_id, run_id, String::new(), 0, requester),
        RunRef::Agent { run_id, incident_id, who } => ("agent", 0, 0, run_id.to_string(), incident_id, who),
        RunRef::Thread { run_id, owner } => ("thread", 0, 0, run_id.to_string(), 0, owner),
    };
    let now = now_ms();
    s.store.db.lock().unwrap().execute(
        "INSERT INTO run_token (token_hash, kind, ask_id, run_id, ref, subject, username, ttl_ms, expires_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![crate::auth::token_hash(&token), kind, ask_id, run_id, rf, subject, username, ttl_ms, now + ttl_ms],
    )?;
    Ok(token)
}

struct Row {
    kind: String,
    ask_id: i64,
    run_id: i64,
    rf: String,
    subject: i64,
    username: String,
    ttl_ms: i64,
    expires_ms: i64,
}

/// The principal a run token acts as right now, or why it may not act.
/// A successful use renews the token.
pub fn principal(s: &State, token: &str) -> Result<Principal, String> {
    let hash = crate::auth::token_hash(token);
    let (p, ttl_ms) = resolve(s, &hash)?;
    renew(s, &hash, ttl_ms)?;
    Ok(p)
}

/// The principal and idle lifetime of the live token stored as `hash`. Changes nothing.
fn resolve(s: &State, hash: &str) -> Result<(Principal, i64), String> {
    let row: Option<Row> = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT kind, ask_id, run_id, ref, subject, username, ttl_ms, expires_ms FROM run_token WHERE token_hash=?1",
            [hash],
            |r| {
                Ok(Row {
                    kind: r.get(0)?,
                    ask_id: r.get(1)?,
                    run_id: r.get(2)?,
                    rf: r.get(3)?,
                    subject: r.get(4)?,
                    username: r.get(5)?,
                    ttl_ms: r.get(6)?,
                    expires_ms: r.get(7)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten();
    let row = row.ok_or("run token not valid (the run may be finished)")?;
    let now = now_ms();
    if row.expires_ms == 0 {
        return Err("the run this token was issued for has ended".into());
    }
    if row.expires_ms <= now {
        return Err("run token expired".into());
    }
    if !crate::ai::profiles::ai_enabled(s) {
        return Err(crate::ai::profiles::AI_DISABLED.into());
    }
    let p = match row.kind.as_str() {
        "ask" => crate::ask::run_principal(s, row.ask_id, row.run_id)?,
        "agent" => {
            let rid: i64 = row.rf.parse().map_err(|_| "run token names no incident agent run")?;
            crate::incidents::agent::agent_principal(s, rid, &row.username, row.subject)?
        }
        // A chat run: its owner while they can act (a cancel ends the token).
        "thread" => {
            let u = s
                .store
                .user(&row.username)
                .ok()
                .flatten()
                .filter(|u| u.can_act(now))
                .ok_or_else(|| format!("{} is not an active VIRCA user", row.username))?;
            let perms = s.store.perms_of(&u.role);
            Principal::user(u.username, u.role, perms).for_model()
        }
        other => return Err(format!("unknown run token kind {other}")),
    };
    Ok((p, row.ttl_ms))
}

/// Extends a token that is still live. One that was revoked or expired since [`resolve`] read it
/// stays so, and that use is refused.
fn renew(s: &State, hash: &str, ttl_ms: i64) -> Result<(), String> {
    let now = now_ms();
    let n = s
        .store
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE run_token SET expires_ms=?2 WHERE token_hash=?1 AND expires_ms>0 AND expires_ms>?3",
            params![hash, now + ttl_ms, now],
        )
        .map_err(|e| format!("could not renew the run token: {e}"))?;
    if n == 1 {
        Ok(())
    } else {
        Err("the run this token was issued for has ended".into())
    }
}

/// Ends the tokens of an ask (all its runs, or one run) on `db` (callers hold the store lock).
pub fn revoke_ask(db: &rusqlite::Connection, ask_id: i64, run_id: Option<i64>) {
    let _ = match run_id {
        Some(r) => db.execute(
            "UPDATE run_token SET expires_ms=0 WHERE kind='ask' AND ask_id=?1 AND run_id=?2",
            params![ask_id, r],
        ),
        None => db.execute("UPDATE run_token SET expires_ms=0 WHERE kind='ask' AND ask_id=?1", [ask_id]),
    };
}

/// Ends the token of an incident agent or chat run.
pub fn revoke(s: &State, token: &str) {
    let _ = s
        .store
        .db
        .lock()
        .unwrap()
        .execute("UPDATE run_token SET expires_ms=0 WHERE token_hash=?1", [crate::auth::token_hash(token)]);
}

/// Who a Web AI chat run's token acts for (the thread's owner).
pub fn thread_owner(s: &State, run_id: &str) -> Option<String> {
    s.store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT username FROM run_token WHERE kind='thread' AND ref=?1", [run_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}

/// Web AI chat runs that still hold a live token.
pub fn live_thread_runs(s: &State) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut q) = db.prepare("SELECT DISTINCT ref FROM run_token WHERE kind='thread' AND expires_ms>?1") else {
        return Vec::new();
    };
    q.query_map([now_ms()], |r| r.get(0)).map(|it| it.flatten().collect()).unwrap_or_default()
}

/// Ends the tokens of a Web AI chat run (stopped).
pub fn revoke_thread(s: &State, run_id: &str) {
    let _ = s
        .store
        .db
        .lock()
        .unwrap()
        .execute("UPDATE run_token SET expires_ms=0 WHERE kind='thread' AND ref=?1", [run_id]);
}

/// Deletes ended tokens and tokens idle past their lifetime (on `db`; callers hold the store lock).
pub fn sweep(db: &rusqlite::Connection, now: i64) {
    let _ = db.execute("DELETE FROM run_token WHERE expires_ms<?1", [now]);
}

/// The audit actor of a run token's run, also once the run ended, for refusing a late call.
pub fn actor_label(s: &State, token: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    let (kind, ask_id, run_id, subject, username): (String, i64, i64, i64, String) = db
        .query_row(
            "SELECT kind, ask_id, run_id, subject, username FROM run_token WHERE token_hash=?1",
            [crate::auth::token_hash(token)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten()?;
    Some(match kind.as_str() {
        "ask" => {
            let runner: String =
                db.query_row("SELECT runner FROM ask_run WHERE id=?1", [run_id], |r| r.get(0)).unwrap_or_default();
            let who = if runner.starts_with("external:") { "external agent" } else { "ai agent" };
            format!("{username} (ask #{ask_id}, {who})")
        }
        "agent" if subject == 0 => format!("{username} (incident formation)"),
        "agent" => format!("{username} (incident #{subject}, incident agent)"),
        _ => username,
    })
}

/// Deletes the token when dropped: a run VSERV drives itself holds one for as long as it runs.
pub struct Held {
    state: std::sync::Arc<State>,
    pub token: String,
}

impl Held {
    pub fn issue(state: &std::sync::Arc<State>, run: RunRef<'_>) -> anyhow::Result<Self> {
        let token = issue(state, run, TTL_MS)?;
        Ok(Held { state: state.clone(), token })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        revoke(&self.state, &self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn state() -> Arc<State> {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 1).unwrap();
        s
    }

    #[test]
    fn a_thread_token_acts_as_the_owner_until_its_run_is_canceled_or_the_token_dropped() {
        let s = state();
        let held = Held::issue(&s, RunRef::Thread { run_id: "run_t1", owner: "alice" }).unwrap();
        assert!(held.token.starts_with(TOKEN_PREFIX));
        let p = principal(&s, &held.token).unwrap();
        assert_eq!(p.who(), "alice");
        let tools: Vec<String> =
            crate::mcp::tools_for(&s, &p).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        let own: Vec<String> =
            crate::mcp::tools_for(&s, &Principal::user("alice", "operator", s.store.perms_of("operator")))
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .filter(|n| crate::guard::tool_allowed_in_context(&p, n))
                .collect();
        assert_eq!(tools, own, "a run token offers exactly its role's tools, less the setup tools");

        // Demoted: the next use carries the new roles.
        s.store.update_user("alice", None, Some("viewer"), None).unwrap();
        assert_eq!(principal(&s, &held.token).unwrap().role, "viewer");
        // Disabled: refused.
        s.store.update_user("alice", None, None, Some(true)).unwrap();
        assert!(principal(&s, &held.token).is_err());
        s.store.update_user("alice", None, None, Some(false)).unwrap();
        assert!(principal(&s, &held.token).is_ok());

        let token = held.token.clone();
        drop(held);
        assert!(principal(&s, &token).err().unwrap().contains("has ended"), "ended with its run");
        assert_eq!(actor_label(&s, &token).as_deref(), Some("alice"), "still known for the refusal audit");
    }

    #[test]
    fn a_renewal_after_a_concurrent_revoke_does_not_bring_the_token_back() {
        let s = state();
        let t = issue(&s, RunRef::Thread { run_id: "run_t3", owner: "alice" }, 60_000).unwrap();
        let hash = crate::auth::token_hash(&t);
        // A use read the live token; the run ends before that use renews it.
        let (_, ttl_ms) = resolve(&s, &hash).unwrap();
        revoke_thread(&s, "run_t3");
        assert!(renew(&s, &hash, ttl_ms).unwrap_err().contains("has ended"), "that use is refused");
        let exp: i64 =
            s.store.db.lock().unwrap().query_row("SELECT expires_ms FROM run_token", [], |r| r.get(0)).unwrap();
        assert_eq!(exp, 0, "still ended");
        assert!(principal(&s, &t).err().unwrap().contains("has ended"));

        // Nor does one that expired meanwhile.
        s.store.db.lock().unwrap().execute("UPDATE run_token SET expires_ms=1", []).unwrap();
        assert!(renew(&s, &hash, ttl_ms).is_err());
    }

    #[test]
    fn a_token_expires_idle_and_is_renewed_by_use() {
        let s = state();
        let t = issue(&s, RunRef::Thread { run_id: "run_t2", owner: "alice" }, 60_000).unwrap();
        assert!(principal(&s, &t).is_ok());
        let exp = |s: &State| -> i64 {
            s.store.db.lock().unwrap().query_row("SELECT expires_ms FROM run_token", [], |r| r.get(0)).unwrap()
        };
        s.store.db.lock().unwrap().execute("UPDATE run_token SET expires_ms=?1", [now_ms() + 5]).unwrap();
        principal(&s, &t).unwrap();
        assert!(exp(&s) > now_ms() + 50_000, "a use renews it for its ttl");
        s.store.db.lock().unwrap().execute("UPDATE run_token SET expires_ms=1", []).unwrap();
        assert!(principal(&s, &t).err().unwrap().contains("expired"));
        sweep(&s.store.db.lock().unwrap(), now_ms());
        assert!(principal(&s, &t).err().unwrap().contains("not valid"));
    }
}
