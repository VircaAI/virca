// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOTs: where VSERV sends AI work (VPILOTs today; the wording stays agent-agnostic), and the
//! one AI switch. Settings -> VPILOT instances (`vpilot.manage`, admin only).
//!
//! The `vpilot_node` table is the only source: name, address, TLS trust (a pinned certificate
//! fingerprint, captured on first contact when empty, or a CA file), the shared secret (sealed
//! with VSERV's key, never returned) and enabled. The enabled VPILOTs make the [`Pool`] VSERV
//! calls round robin; any change reloads it without a restart. On first start the table is seeded
//! with one VPILOT, `local`, from this home's `conf/vpilot.conf` (listen address and secret).

use std::sync::{Arc, Weak};

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::pilot_host::{remote_node, Node};
use crate::registry::State;

pub const PERM: &str = "vpilot.manage";
const SEEDED: &str = "vpilots.seeded";

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS vpilot_node (
  name          TEXT PRIMARY KEY,
  addr          TEXT NOT NULL,
  fingerprint   TEXT NOT NULL DEFAULT '',
  ca_path       TEXT NOT NULL DEFAULT '',
  secret_sealed TEXT NOT NULL DEFAULT '',
  enabled       INTEGER NOT NULL DEFAULT 1,
  created_ms    INTEGER NOT NULL DEFAULT 0,
  updated_by    TEXT NOT NULL DEFAULT '',
  updated_ms    INTEGER NOT NULL DEFAULT 0,
  instance_id   TEXT NOT NULL DEFAULT ''
);
";

#[derive(Debug, Clone)]
struct Row {
    name: String,
    addr: String,
    fingerprint: String,
    ca_path: String,
    secret_sealed: String,
    enabled: bool,
    /// Which VPILOT the row stands for: new when it is added, or given another address, secret or
    /// certificate. The budget ledger counts a VPILOT as brought over per instance.
    instance_id: String,
}

fn rows(s: &State) -> Vec<Row> {
    rows_in(&s.store.db.lock().unwrap()).unwrap_or_default()
}

fn rows_in(db: &Connection) -> rusqlite::Result<Vec<Row>> {
    let mut q = db.prepare(
        "SELECT name, addr, fingerprint, ca_path, secret_sealed, enabled, instance_id FROM vpilot_node
         ORDER BY created_ms, name",
    )?;
    let found = q.query_map([], |r| {
        Ok(Row {
            name: r.get(0)?,
            addr: r.get(1)?,
            fingerprint: r.get(2)?,
            ca_path: r.get(3)?,
            secret_sealed: r.get(4)?,
            enabled: r.get::<_, i64>(5)? != 0,
            instance_id: r.get(6)?,
        })
    })?;
    Ok(found.flatten().collect())
}

/// A VPILOT known by its shared secret.
pub(crate) struct Caller {
    pub name: String,
    /// False: it is turned off and may only finish what it had open (deleting it revokes).
    pub enabled: bool,
}

fn sealed_is(sealed: &str, secret: &str) -> bool {
    crate::secrets::open(sealed).is_ok_and(|stored| vpilot::console::same(secret, &stored))
}

/// The VPILOTs of `all` other than `but` whose stored shared secret `secret` is. Every row is
/// compared, each in constant time.
fn holders(all: Vec<Row>, secret: &str, but: &str) -> Vec<Row> {
    all.into_iter().filter(|r| sealed_is(&r.secret_sealed, secret) && r.name != but).collect()
}

/// The VPILOT in the table whose shared secret `sent` is. A secret several rows hold (saved by an
/// earlier release) names none of them: one could act as another.
pub(crate) fn authenticate(s: &State, sent: &str) -> Option<Caller> {
    if sent.is_empty() {
        return None;
    }
    match holders(rows(s), sent, "").as_slice() {
        [one] => Some(Caller { name: one.name.clone(), enabled: one.enabled }),
        [] => None,
        several => {
            let names: Vec<&str> = several.iter().map(|r| r.name.as_str()).collect();
            tracing::warn!(target: "pilot", vpilots = %names.join(", "), "several VPILOTs share one pilot.secret: give each its own");
            None
        }
    }
}

/// How one VPILOT reads in Settings history (never its secret).
fn history_line(addr: &str, enabled: bool, fingerprint: &str, ca_path: &str) -> String {
    let trust = if !ca_path.is_empty() {
        format!("CA {ca_path}")
    } else if !fingerprint.is_empty() {
        format!("pinned {}", &fingerprint[..fingerprint.len().min(16)])
    } else {
        "pin on first contact".into()
    };
    format!("{addr} · {} · {trust}", if enabled { "on" } else { "off" })
}

/// The pool node of one row, or why it cannot be one.
fn node_of(s: &Arc<State>, r: &Row) -> Result<Node, String> {
    let secret = crate::secrets::open(&r.secret_sealed).map_err(|_| "no secret set".to_string())?;
    let trust = if r.ca_path.is_empty() {
        vpilot::tls::Trust::Pin
    } else {
        vpilot::tls::load_ca(std::path::Path::new(&r.ca_path)).map_err(|e| format!("CA file: {e:#}"))?
    };
    let weak: Weak<State> = Arc::downgrade(s);
    let name = r.name.clone();
    let on_pin: vpilot::client::OnPin = Box::new(move |addr, fp| {
        if let Some(s) = weak.upgrade() {
            let n =
                s.store.db.lock().unwrap().execute(
                    "UPDATE vpilot_node SET fingerprint=?2 WHERE name=?1 AND fingerprint=''",
                    params![name, fp],
                );
            if n.is_ok() {
                tracing::info!(target: "pilot", vpilot = %name, %addr, fingerprint = %fp, "pinned the VPILOT certificate");
            }
        }
    });
    Ok(remote_node(&r.addr, &secret, Some(r.fingerprint.clone()), trust, on_pin))
}

/// Builds the pool from the enabled VPILOTs (at start and after every change).
pub fn reload(s: &Arc<State>) {
    let nodes: Vec<(String, Node)> = rows(s)
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| match node_of(s, r) {
            Ok(n) => Some((r.name.clone(), n)),
            Err(e) => {
                tracing::warn!(target: "pilot", vpilot = %r.name, error = %e, "VPILOT left out");
                None
            }
        })
        .collect();
    match s.pilot.get() {
        Some(p) => p.replace(nodes),
        None => {
            let _ = s.pilot.set(Arc::new(crate::pilot_host::Pool::of(nodes)));
        }
    }
}

/// Seeds the table once with this home's VPILOT (`conf/vpilot.conf`), when there is one.
pub fn seed_local(s: &State, home: &std::path::Path) {
    if s.store.setting(SEEDED).ok().flatten().is_some() {
        return;
    }
    let Ok(local) = virca_conf::Conf::load(home.join("conf").join("vpilot.conf")) else { return };
    let addr = local.get_or("listen", "127.0.0.1:7802").trim().to_string();
    let secret = local.get_or("pilot.secret", "").trim().to_string();
    let sealed = if secret.is_empty() { String::new() } else { crate::secrets::seal(&secret).unwrap_or_default() };
    let now = now_ms();
    let _ = s.store.db.lock().unwrap().execute(
        "INSERT OR IGNORE INTO vpilot_node (name, addr, secret_sealed, enabled, created_ms, updated_by, updated_ms) VALUES ('local', ?1, ?2, 1, ?3, 'setup', ?3)",
        params![addr, sealed, now],
    );
    let _ = s.store.set_setting(SEEDED, "1", "setup", now);
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct VpilotBody {
    pub addr: String,
    pub fingerprint: Option<String>,
    pub ca_path: Option<String>,
    /// New shared secret; omitted or empty keeps the current one.
    pub secret: Option<String>,
    pub enabled: Option<bool>,
}

fn ok_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn ok_fingerprint(f: &str) -> bool {
    f.is_empty() || (f.len() == 64 && f.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn view(s: &State, health: &[(String, Value)]) -> Value {
    let sticky = crate::vpilot_affinity::counts(s);
    let list: Vec<Value> = rows(s)
        .iter()
        .map(|r| {
            let status = health.iter().find(|(n, _)| *n == r.name).map(|(_, v)| v.clone()).unwrap_or(Value::Null);
            json!({"name": r.name, "addr": r.addr, "fingerprint": r.fingerprint, "ca_path": r.ca_path,
                   "secret_set": !r.secret_sealed.is_empty(), "enabled": r.enabled, "status": status,
                   "sticky": sticky.get(&r.name).copied().unwrap_or(0)})
        })
        .collect();
    json!({"ai_enabled": crate::ai::profiles::ai_enabled(s), "vpilots": list})
}

async fn health_of(s: &Arc<State>, r: &Row) -> Value {
    match node_of(s, r) {
        Err(e) => json!({"ok": false, "error": e}),
        Ok(node) => match crate::pilot_host::node_health(&node).await {
            Ok(h) => json!({"ok": true, "version": h.version, "running": h.running, "max_running": h.max_running,
                            "ai_configured": h.ai_configured}),
            Err(e) => json!({"ok": false, "error": e}),
        },
    }
}

/// `GET /api/vpilots`: the VPILOTs with their live status, and the AI switch.
pub async fn list(s: &Arc<State>, p: &Principal) -> ApiResult<Value> {
    p.need(PERM)?;
    let mut health = Vec::new();
    for r in rows(s).iter().filter(|r| r.enabled) {
        health.push((r.name.clone(), health_of(s, r).await));
    }
    Ok(view(s, &health))
}

/// `PUT /api/vpilots/:name`: adds or changes a VPILOT; the pool reloads.
pub fn put_vpilot(s: &Arc<State>, p: &Principal, name: &str, b: &VpilotBody) -> ApiResult<Value> {
    p.need(PERM)?;
    if !ok_name(name) {
        return Err(err(StatusCode::BAD_REQUEST, "name: a-z 0-9 - _ only, up to 40 characters"));
    }
    let addr = b.addr.trim();
    let bare = vpilot::tls::bare_addr(addr);
    if bare.is_empty() || !bare.contains(':') || addr.len() > 200 || addr.contains(char::is_whitespace) {
        return Err(err(StatusCode::BAD_REQUEST, "address: host:port or https://host:port"));
    }
    let fp = b.fingerprint.as_deref().map(|f| f.trim().to_ascii_lowercase().replace(':', ""));
    if fp.as_deref().is_some_and(|f| !ok_fingerprint(f)) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "fingerprint: 64 hex characters (SHA-256), or empty to pin on first contact",
        ));
    }
    let ca = b.ca_path.as_deref().map(str::trim);
    if let Some(c) = ca.filter(|c| !c.is_empty()) {
        if !std::path::Path::new(c).is_absolute() {
            return Err(err(StatusCode::BAD_REQUEST, "CA file: an absolute path on the VSERV host"));
        }
        vpilot::tls::load_ca(std::path::Path::new(c))
            .map_err(|e| err(StatusCode::BAD_REQUEST, format!("CA file: {e:#}")))?;
    }
    let secret = b.secret.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if secret.is_some_and(|v| v.len() < 16 || v.len() > 256) {
        return Err(err(StatusCode::BAD_REQUEST, "secret: 16 to 256 characters (the VPILOT's pilot.secret)"));
    }
    let now = now_ms();
    let failed = |e: rusqlite::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    // Read, check and write as one: two saves at once must not both find a secret free.
    let (existing, fingerprint, ca_path, enabled) = {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
        let all = rows_in(&tx).map_err(failed)?;
        let existing = all.iter().find(|r| r.name == name).cloned();
        // The secret is what names a VPILOT on the budget ledger.
        if let Some(other) = secret.and_then(|v| holders(all, v, name).into_iter().next()) {
            return Err(err(
                StatusCode::CONFLICT,
                format!("secret: VPILOT {} already uses it; give each VPILOT its own pilot.secret", other.name),
            ));
        }
        let sealed = match secret {
            Some(v) => crate::secrets::seal(v).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            None => existing.as_ref().map(|r| r.secret_sealed.clone()).unwrap_or_default(),
        };
        if sealed.is_empty() {
            return Err(err(StatusCode::BAD_REQUEST, "secret: set the VPILOT's shared secret (its pilot.secret)"));
        }
        // A new address forgets the pinned certificate unless one is given.
        let same_addr = existing.as_ref().is_some_and(|r| r.addr == addr);
        let repinned = fp.as_ref().is_some_and(|f| existing.as_ref().is_some_and(|r| r.fingerprint != *f));
        let fingerprint = match fp {
            Some(f) => f,
            None if same_addr => existing.as_ref().map(|r| r.fingerprint.clone()).unwrap_or_default(),
            None => String::new(),
        };
        let ca_path =
            ca.map(str::to_string).unwrap_or_else(|| existing.as_ref().map(|r| r.ca_path.clone()).unwrap_or_default());
        let enabled = b.enabled.unwrap_or_else(|| existing.as_ref().is_none_or(|r| r.enabled));
        // Another address, secret or certificate may be another VPILOT under the same name: what
        // the one before brought across does not count for it.
        let kept = existing
            .as_ref()
            .filter(|r| same_addr && !repinned && secret.is_none_or(|v| sealed_is(&r.secret_sealed, v)));
        let instance = kept.map_or_else(|| uuid::Uuid::new_v4().simple().to_string(), |r| r.instance_id.clone());
        if kept.is_none() {
            crate::ai::budget::forget(&tx, name).map_err(failed)?;
        }
        tx.execute(
            "INSERT INTO vpilot_node
               (name, addr, fingerprint, ca_path, secret_sealed, enabled, created_ms, updated_by, updated_ms, instance_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?7,?9)
             ON CONFLICT(name) DO UPDATE SET addr=?2, fingerprint=?3, ca_path=?4, secret_sealed=?5, enabled=?6,
               updated_by=?8, updated_ms=?7, instance_id=?9",
            params![name, addr, fingerprint, ca_path, sealed, enabled as i64, now, p.who(), instance],
        )
        .map_err(failed)?;
        tx.commit().map_err(failed)?;
        (existing, fingerprint, ca_path, enabled)
    };
    let old = existing.as_ref().map(|r| history_line(&r.addr, r.enabled, &r.fingerprint, &r.ca_path));
    let mut new = history_line(addr, enabled, &fingerprint, &ca_path);
    if secret.is_some() && existing.is_some() {
        new.push_str(" · secret changed");
    }
    let action = if existing.is_some() { "vpilot.update" } else { "vpilot.add" };
    let what = format!(
        "{addr}{}{}{}",
        if enabled { "" } else { " (disabled)" },
        if secret.is_some() { ", secret changed" } else { "" },
        if ca_path.is_empty() { "" } else { ", CA file" }
    );
    s.store.audit_change(&p.who(), action, name, &what, old.as_deref(), &new, false, now);
    reload(s);
    Ok(view(s, &[]))
}

/// `DELETE /api/vpilots/:name`.
pub fn delete_vpilot(s: &Arc<State>, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need(PERM)?;
    let old = rows(s).into_iter().find(|r| r.name == name);
    let failed = |e: rusqlite::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
        if tx.execute("DELETE FROM vpilot_node WHERE name=?1", [name]).map_err(failed)? == 0 {
            return Err(err(StatusCode::NOT_FOUND, format!("no VPILOT {name}")));
        }
        crate::ai::budget::forget(&tx, name).map_err(failed)?;
        tx.commit().map_err(failed)?;
    }
    let old = old.map(|r| history_line(&r.addr, r.enabled, &r.fingerprint, &r.ca_path));
    s.store.audit_change(&p.who(), "vpilot.delete", name, "", old.as_deref(), "(removed)", false, now_ms());
    reload(s);
    Ok(view(s, &[]))
}

/// `POST /api/vpilots/:name/test`: is it reachable now (also for a disabled one).
pub async fn test_vpilot(s: &Arc<State>, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need(PERM)?;
    let r = rows(s)
        .into_iter()
        .find(|r| r.name == name)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no VPILOT {name}")))?;
    Ok(health_of(s, &r).await)
}

/// `GET /pilot/_nodes`: the VPILOTs for the console's picker, answered by VSERV (not forwarded).
/// `index` is the n in `/pilot/<n>/` (the position in the pool, as the forwarder counts it); a
/// VPILOT that is disabled or left out of the pool has none. No secrets.
pub async fn console_nodes(s: &Arc<State>, p: &Principal) -> ApiResult<Value> {
    p.need("pilot.view")?;
    let pool_names = s.pilot.get().map(|p| p.names()).unwrap_or_default();
    let sticky = crate::vpilot_affinity::counts(s);
    let mut out = Vec::new();
    for r in rows(s) {
        let index = pool_names.iter().position(|n| *n == r.name);
        let reachable = match index {
            Some(_) => {
                let h = health_of(s, &r).await;
                Some(h["ok"].as_bool().unwrap_or(false))
            }
            None => None,
        };
        out.push(json!({"index": index, "name": r.name, "addr": r.addr, "enabled": r.enabled,
                        "in_pool": index.is_some(), "reachable": reachable,
                        "sticky": sticky.get(&r.name).copied().unwrap_or(0)}));
    }
    out.sort_by_key(|n| n["index"].as_u64().unwrap_or(u64::MAX));
    Ok(json!({"nodes": out}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchBody {
    enabled: bool,
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/vpilots", get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).await.map(Json) }))
        .route(
            "/api/vpilots/:name",
            put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<VpilotBody>| async move {
                put_vpilot(&s, &(&a).into(), &n, &b).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                delete_vpilot(&s, &(&a).into(), &n).map(Json)
            }),
        )
        .route(
            "/api/vpilots/:name/test",
            post(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                test_vpilot(&s, &(&a).into(), &n).await.map(Json)
            }),
        )
        .route(
            "/pilot/_nodes",
            get(|AxState(s): S, a: Auth| async move { console_nodes(&s, &(&a).into()).await.map(Json) }),
        )
        .route(
            "/api/ai/enabled",
            put(|AxState(s): S, a: Auth, Json(b): Json<SwitchBody>| async move {
                crate::ai::profiles::set_ai_enabled(&s, &(&a).into(), b.enabled).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin(s: &State) -> Principal {
        let _ = s.store.create_user("boss", "x", "admin", 0);
        Principal::for_test(s, "boss", "admin", false)
    }

    fn body(addr: &str, secret: Option<&str>) -> VpilotBody {
        VpilotBody { addr: addr.into(), secret: secret.map(Into::into), ..Default::default() }
    }

    #[test]
    fn the_local_vpilot_is_seeded_once_from_this_home() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let home = std::env::temp_dir().join(format!("vserv-vpilots-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(home.join("conf")).unwrap();
        std::fs::write(home.join("conf/vpilot.conf"), "listen=127.0.0.1:7999\npilot.secret=abcdefabcdefabcdef\n")
            .unwrap();
        seed_local(&s, &home);
        let r = rows(&s);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].name.as_str(), r[0].addr.as_str(), r[0].enabled), ("local", "127.0.0.1:7999", true));
        assert_eq!(crate::secrets::open(&r[0].secret_sealed).unwrap(), "abcdefabcdefabcdef", "sealed");
        // Removed by an admin: not seeded again.
        s.store.db.lock().unwrap().execute("DELETE FROM vpilot_node", []).unwrap();
        seed_local(&s, &home);
        assert!(rows(&s).is_empty());
    }

    #[test]
    fn vpilots_are_added_changed_disabled_and_removed_and_the_pool_follows() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let a = admin(&s);
        let v = put_vpilot(&s, &a, "one", &body("127.0.0.1:7901", Some("secret-one-1234567890"))).unwrap();
        assert_eq!(v["vpilots"][0]["secret_set"], json!(true));
        assert!(!v.to_string().contains("secret-one"), "the secret never comes back: {v}");
        put_vpilot(&s, &a, "two", &body("https://127.0.0.1:7902", Some("secret-two-1234567890"))).unwrap();
        let pool = s.pilot.get().unwrap();
        assert_eq!(pool.addrs(), vec!["127.0.0.1:7901".to_string(), "127.0.0.1:7902".to_string()]);
        // Disabled: left out of the pool; the secret is kept when not sent again.
        put_vpilot(
            &s,
            &a,
            "two",
            &VpilotBody { addr: "https://127.0.0.1:7902".into(), enabled: Some(false), ..Default::default() },
        )
        .unwrap();
        assert_eq!(pool.addrs(), vec!["127.0.0.1:7901".to_string()]);
        assert!(rows(&s).iter().all(|r| !r.secret_sealed.is_empty()));
        delete_vpilot(&s, &a, "one").unwrap();
        assert!(pool.is_empty());
        assert!(crate::pilot_host::pool(&s).err().unwrap().contains("no VPILOT is enabled"));
        assert_eq!(delete_vpilot(&s, &a, "one").unwrap_err().0, StatusCode::NOT_FOUND);
        let audits: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action LIKE 'vpilot.%' AND detail NOT LIKE '%secret-%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audits, 4);
        // Each change is one audit row with old -> new, never the secret.
        let rows: Vec<(String, Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db
                .prepare("SELECT action, old_value, new_value FROM audit_log WHERE action LIKE 'vpilot.%' ORDER BY id")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().flatten().collect()
        };
        let lines = rows;
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert_eq!(lines[0].1, None, "added: nothing before");
        assert_eq!(
            lines[2],
            (
                "vpilot.update".into(),
                Some("https://127.0.0.1:7902 · on · pin on first contact".into()),
                Some("https://127.0.0.1:7902 · off · pin on first contact".into())
            )
        );
        assert_eq!(lines[3].2.as_deref(), Some("(removed)"));
        assert!(!format!("{lines:?}").contains("secret-"));
    }

    /// The secret is what names a VPILOT on the budget ledger, so two rows never share one: a
    /// VPILOT turned off could otherwise act as another.
    #[test]
    fn a_pilot_secret_names_one_vpilot() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let a = admin(&s);
        let shared = "secret-one-1234567890";
        put_vpilot(&s, &a, "a", &body("127.0.0.1:7901", Some(shared))).unwrap();
        let refused = put_vpilot(&s, &a, "b", &body("127.0.0.1:7902", Some(shared))).unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT, "add: {:?}", refused.1);
        put_vpilot(&s, &a, "b", &body("127.0.0.1:7902", Some("secret-two-1234567890"))).unwrap();
        let refused = put_vpilot(&s, &a, "b", &body("127.0.0.1:7902", Some(shared))).unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT, "update: {:?}", refused.1);
        // A VPILOT keeps its own secret when it is sent again.
        put_vpilot(&s, &a, "a", &body("127.0.0.1:7901", Some(shared))).unwrap();
        assert_eq!(authenticate(&s, shared).unwrap().name, "a");

        // Rows an earlier release let share a secret: it names neither, whichever is turned off.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE vpilot_node SET secret_sealed = ?1, enabled = (name = 'b') WHERE name IN ('a', 'b')",
                [crate::secrets::seal(shared).unwrap()],
            )
            .unwrap();
        assert!(authenticate(&s, shared).is_none(), "the VPILOT turned off must not pass as the other");
    }

    /// The budget ledger's record that a VPILOT brought its spend across lasts as long as the row
    /// stands for the same VPILOT.
    #[test]
    fn an_attach_record_is_dropped_when_the_row_stands_for_another_vpilot() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let a = admin(&s);
        let secret = "secret-one-1234567890";
        let instance = || rows(&s)[0].instance_id.clone();
        let attached = || {
            let db = s.store.db.lock().unwrap();
            db.query_row("SELECT COUNT(*) FROM llm_ledger_attached WHERE node='one'", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let attach = || {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT OR REPLACE INTO llm_ledger_attached (node, instance_id, attached_ms) VALUES ('one', '', 1)",
                [],
            )
            .unwrap();
        };
        let save = |b: VpilotBody| put_vpilot(&s, &a, "one", &b).unwrap();
        let at = |addr: &str| body(addr, None);

        save(body("127.0.0.1:7901", Some(secret)));
        let first = instance();
        attach();
        // Turned off and on, or sent the secret it has: the same VPILOT.
        save(VpilotBody { enabled: Some(false), ..at("127.0.0.1:7901") });
        save(VpilotBody { enabled: Some(true), ..body("127.0.0.1:7901", Some(secret)) });
        assert_eq!((instance(), attached()), (first.clone(), 1));

        let pinned = VpilotBody { fingerprint: Some("ab".repeat(32)), ..at("127.0.0.1:7902") };
        let other_secret = body("127.0.0.1:7902", Some("secret-two-1234567890"));
        let other_certificate = VpilotBody { fingerprint: Some("cd".repeat(32)), ..at("127.0.0.1:7902") };
        for (what, change) in [("address", pinned), ("secret", other_secret), ("certificate", other_certificate)] {
            let before = instance();
            attach();
            save(change);
            assert_ne!(instance(), before, "{what}");
            assert_eq!(attached(), 0, "{what}");
        }

        attach();
        let before = instance();
        delete_vpilot(&s, &a, "one").unwrap();
        assert_eq!(attached(), 0, "removed");
        save(body("127.0.0.1:7902", Some(secret)));
        assert_ne!(instance(), before, "added again");
    }

    /// Two saves at the same moment cannot both find a pilot.secret free.
    #[test]
    fn two_saves_at_once_cannot_give_two_vpilots_one_secret() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        admin(&s);
        for round in 0..25 {
            let both_ready = Arc::new(std::sync::Barrier::new(2));
            let saves: Vec<_> = ["left", "right"]
                .into_iter()
                .map(|side| {
                    let (s, both_ready) = (s.clone(), both_ready.clone());
                    std::thread::spawn(move || {
                        let a = admin(&s);
                        let secret = format!("secret-of-round-{round:04}");
                        both_ready.wait();
                        let name = format!("{side}-{round}");
                        put_vpilot(&s, &a, &name, &body("127.0.0.1:7901", Some(&secret))).map(|_| ()).map_err(|e| e.0)
                    })
                })
                .collect();
            let mut answers: Vec<_> = saves.into_iter().map(|t| t.join().unwrap()).collect();
            answers.sort_by_key(Result::is_err);
            assert_eq!(answers, [Ok(()), Err(StatusCode::CONFLICT)], "round {round}");
        }
        assert_eq!(rows(&s).len(), 25);
    }

    #[test]
    fn bad_vpilots_and_people_without_the_permission_are_refused() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let a = admin(&s);
        let bad = |n: &str, b: VpilotBody| put_vpilot(&s, &a, n, &b).unwrap_err().0;
        assert_eq!(bad("Bad Name", body("127.0.0.1:1", Some("x".repeat(20).as_str()))), StatusCode::BAD_REQUEST);
        assert_eq!(bad("r", body("nohost", Some("x".repeat(20).as_str()))), StatusCode::BAD_REQUEST);
        assert_eq!(bad("r", body("127.0.0.1:1", None)), StatusCode::BAD_REQUEST, "a new VPILOT needs a secret");
        assert_eq!(bad("r", body("127.0.0.1:1", Some("short"))), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad(
                "r",
                VpilotBody { fingerprint: Some("zz".into()), ..body("127.0.0.1:1", Some("x".repeat(20).as_str())) }
            ),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            bad(
                "r",
                VpilotBody { ca_path: Some("rel/ca.pem".into()), ..body("127.0.0.1:1", Some("x".repeat(20).as_str())) }
            ),
            StatusCode::BAD_REQUEST
        );
        let op = Principal::for_test(&s, "kim", "operator", false);
        assert_eq!(
            put_vpilot(&s, &op, "r", &body("127.0.0.1:1", Some(&"x".repeat(20)))).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(crate::ai::profiles::set_ai_enabled(&s, &op, false).unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(crate::perms::known(PERM));
        assert!(s.store.perms_of("admin").has(PERM) && !s.store.perms_of("supervisor").has(PERM));
    }

    /// With AI off, every path that would call a model refuses before contacting a VPILOT; on
    /// again, work reaches the VPILOT.
    #[tokio::test]
    async fn with_ai_off_no_path_contacts_a_vpilot() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&s);
        let a = admin(&s);
        crate::ai::profiles::set_ai_enabled(&s, &a, false).unwrap();
        let pool = s.pilot.get().unwrap().clone();
        let calls = || pool.work_calls.load(std::sync::atomic::Ordering::SeqCst);
        let before = calls();
        let off = crate::ai::profiles::AI_DISABLED;
        // Ask: refused at intake and queued ones fail with the reason.
        assert_eq!(crate::ask::require_ai(&s).unwrap_err().1, off);
        // Book and flow ai_ask / ai_struct (COMPLETE).
        // (book_ai::answer checks the open run, then this same switch: its own test.)
        assert_eq!(crate::ai::complete(&s, "ask", "x", &Value::Null, "flow", "f", "system").await.unwrap_err(), off);
        // Web AI chat.
        assert_eq!(crate::ai::threads::post_message(&s, &a, "thr_x", json!({"text": "hi"})).await.unwrap_err().1, off);
        // Editor assistants.
        let hb = crate::ai::assist::AssistBody {
            scope: "site_policy".into(),
            mode: "review".into(),
            draft: "Be brief.".into(),
            ..Default::default()
        };
        assert_eq!(crate::ai::assist::assist(&s, &a, &hb).await.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
        let pb = crate::page_assist::AssistBody {
            mode: "draft".into(),
            instruction: "a report".into(),
            ..Default::default()
        };
        assert_eq!(crate::page_assist::assist(&s, &a, &pb).await.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
        // AI schedules and incident AI actions check the same switch first (their own tests).
        assert_eq!(crate::ai::profiles::ai_gate(&s, "ask_ticket"), Err(off));
        assert_eq!(calls(), before, "no VPILOT was contacted");
        let audited: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT new_value FROM audit_log WHERE action='setting.change' AND target='ai.enabled' ORDER BY id DESC LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(audited, "false");
        // On again: work goes to the VPILOT.
        crate::ai::profiles::set_ai_enabled(&s, &a, true).unwrap();
        let _ = crate::ai::complete(&s, "ask", "x", &Value::Null, "flow", "f", "system").await;
        assert_eq!(calls(), before + 1);
    }

    /// The console picker's list: every VPILOT with the index `/pilot/<n>/` forwards to (the pool
    /// order), disabled ones without one, no secrets, and pilot.view needed.
    #[tokio::test]
    async fn the_console_picker_lists_vpilots_in_the_forwarders_order() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let a = admin(&s);
        put_vpilot(&s, &a, "one", &body("127.0.0.1:1", Some("secret-one-1234567890"))).unwrap();
        put_vpilot(&s, &a, "two", &body("127.0.0.1:2", Some("secret-two-1234567890"))).unwrap();
        put_vpilot(
            &s,
            &a,
            "three",
            &VpilotBody { enabled: Some(false), ..body("127.0.0.1:3", Some("secret-three-1234567")) },
        )
        .unwrap();
        put_vpilot(&s, &a, "one", &VpilotBody { enabled: Some(false), ..body("127.0.0.1:1", None) }).unwrap();
        let v = console_nodes(&s, &a).await.unwrap();
        let pool = s.pilot.get().unwrap().names();
        assert_eq!(pool, vec!["two".to_string()]);
        let nodes = v["nodes"].as_array().unwrap();
        assert_eq!(nodes[0]["name"], "two");
        assert_eq!(nodes[0]["index"], json!(0), "the index /pilot/<n>/ forwards to");
        assert_eq!(nodes[0]["reachable"], json!(false), "nobody listens on 127.0.0.1:2");
        for n in &nodes[1..] {
            assert_eq!(n["index"], Value::Null, "{n}");
            assert_eq!(n["enabled"], json!(false));
        }
        assert!(!v.to_string().contains("secret-"), "no secrets: {v}");
        // The forwarder agrees: /pilot/0/ is the first VPILOT of the pool.
        assert_eq!(crate::pilot_host::console_index_for_test("/0/"), Some(0));
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(console_nodes(&s, &viewer).await.unwrap_err().0, StatusCode::FORBIDDEN);
    }
}
