// SPDX-License-Identifier: AGPL-3.0-only

//! Admin Database tool (`db.manage`, Web UI only): browse the SQLite databases vserv opens, run one
//! read-only SQL statement, and update, insert or delete rows.
//!
//! Safety rules:
//! - Identifiers (tables, columns) are checked against the live schema before they are quoted into SQL;
//!   every value is a bound parameter.
//! - Secret columns (password/token hashes, session ids, sealed keys) never leave the server: they come
//!   back as `{"masked": true, "len": n}` and cannot be edited, sorted or filtered. Values sealed with
//!   `secrets::seal` or argon2 hashes are masked wherever they appear.
//! - Account and permission tables, the audit log, token tables and settings (they hold migration
//!   markers) are read-only here; see `PROTECTED`.
//! - The SQL console runs on a separate read-only connection (`SQLITE_OPEN_READ_ONLY` + `query_only`),
//!   with an authorizer that allows reads only and reads secret columns as NULL. One statement, at most
//!   `QUERY_MAX_ROWS` rows and `QUERY_TIMEOUT_SEC` seconds.
//! - Every write and every console run goes to the audit log with secrets masked.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Map, Value as J};
use sha2::{Digest, Sha256};
use virca_proto::now_ms;

use crate::admin_db_schema::{self as schema, ColumnDesc};
use crate::api::{err, ApiError, ApiResult, Auth};
use crate::registry::State;

type S = AxState<Arc<State>>;

pub const PERM: &str = "db.manage";
/// The databases this tool can open, by the name used in the API.
pub const DATABASES: &[&str] = &["main", "incidents", "runlog"];
pub const PAGE_MAX: i64 = 500;
pub const QUERY_MAX_ROWS: usize = 1000;
pub const QUERY_TIMEOUT_SEC: u64 = 10;
const DELETE_MAX: usize = 500;

/// Credential-like column names: password, passwd, secret, csrf, sealed, credential as a word,
/// `token` or `token_*`, api key, session id.
fn is_secret_name(col: &str) -> bool {
    let c = col.to_ascii_lowercase();
    let words: Vec<&str> = c.split(|ch: char| !ch.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let has = |w: &str| words.contains(&w);
    words.iter().any(|w| {
        matches!(
            *w,
            "password"
                | "passwd"
                | "pwd"
                | "secret"
                | "secrets"
                | "csrf"
                | "sealed"
                | "credential"
                | "credentials"
                | "token"
                | "apikey"
        )
    }) || (has("api") && has("key"))
        || (has("session") && has("id"))
        || c == "session"
}

/// Secret by name pattern or by the catalog (`kind: secret`).
fn is_secret_column(db: &str, table: &str, col: &str) -> bool {
    is_secret_name(col) || schema::table(db, table).and_then(|t| t.columns.get(col)).is_some_and(|c| c.kind == "secret")
}

/// Values that are secrets whatever column they sit in.
fn is_secret_value(v: &Value) -> bool {
    match v {
        Value::Text(s) => {
            s.starts_with("$argon2")
                || s.strip_prefix("v1:").is_some_and(|h| h.len() >= 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        _ => false,
    }
}

/// Read-only tables: SQLite internals, and the ones the catalog marks `protected` (accounts, sessions,
/// roles, tokens, settings with migration markers, the audit log) because changing them by hand can
/// lock every admin out, tamper with the audit trail or undo one-time migrations.
fn protected_reason(db: &str, table: &str) -> Option<&'static str> {
    if table.to_ascii_lowercase().starts_with("sqlite_") {
        return Some("SQLite internal table");
    }
    schema::table(db, table).and_then(|t| t.protected.as_deref())
}

fn conn_of<'a>(s: &'a State, db: &str) -> ApiResult<&'a Mutex<Connection>> {
    match db {
        "main" => Ok(&s.store.db),
        "incidents" => {
            crate::incidents::admin_db().ok_or_else(|| err(StatusCode::NOT_FOUND, "incidents database is not open"))
        }
        "runlog" => s.runlog.admin_db(s).ok_or_else(|| err(StatusCode::NOT_FOUND, "run log database is not open")),
        _ => Err(err(StatusCode::NOT_FOUND, format!("unknown database {db}"))),
    }
}

fn sql_err(e: rusqlite::Error) -> ApiError {
    err(StatusCode::BAD_REQUEST, e.to_string())
}

/// Quotes an identifier that was already checked against the schema.
fn q(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}

// ---- schema -----------------------------------------------------------------

#[derive(Debug, Clone)]
struct Col {
    name: String,
    decl: String,
    notnull: bool,
    pk: i64,
    dflt: Option<String>,
    secret: bool,
    desc: ColumnDesc,
}

#[derive(Debug, Clone)]
struct Table {
    db: String,
    name: String,
    without_rowid: bool,
    cols: Vec<Col>,
}

impl Table {
    fn col(&self, name: &str) -> ApiResult<&Col> {
        self.cols
            .iter()
            .find(|c| c.name == name)
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("unknown column {name} in {}", self.name)))
    }

    /// Key columns: rowid, or the primary key of a WITHOUT ROWID table (None when it is a secret).
    fn key_cols(&self) -> Option<Vec<String>> {
        if !self.without_rowid {
            return Some(vec!["rowid".into()]);
        }
        let mut pk: Vec<&Col> = self.cols.iter().filter(|c| c.pk > 0).collect();
        pk.sort_by_key(|c| c.pk);
        if pk.is_empty() || pk.iter().any(|c| c.secret) {
            return None;
        }
        Some(pk.iter().map(|c| c.name.clone()).collect())
    }

    fn writable(&self) -> ApiResult<()> {
        if let Some(r) = protected_reason(&self.db, &self.name) {
            return Err(err(StatusCode::FORBIDDEN, format!("{} is read-only in this tool ({r})", self.name)));
        }
        if self.key_cols().is_none() {
            return Err(err(StatusCode::FORBIDDEN, format!("{} has no usable row key", self.name)));
        }
        Ok(())
    }
}

fn table_names(c: &Connection) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut st =
        c.prepare("SELECT name, wr FROM pragma_table_list WHERE schema='main' AND type='table' ORDER BY name")?;
    let v = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0)))?.collect();
    v
}

fn load_table(c: &Connection, db: &str, name: &str) -> ApiResult<Table> {
    let (name, without_rowid) = table_names(c)
        .map_err(sql_err)?
        .into_iter()
        .find(|(n, _)| n == name)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("unknown table {name}")))?;
    let mut st = c
        .prepare("SELECT name, type, \"notnull\", pk, dflt_value FROM pragma_table_info(?1) ORDER BY cid")
        .map_err(sql_err)?;
    let cols = st
        .query_map([&name], |r| {
            let n: String = r.get(0)?;
            let decl: String = r.get(1)?;
            let secret = is_secret_column(db, &name, &n);
            let mut desc = schema::column(db, &name, &n, &decl);
            if secret {
                desc.kind = "secret".into();
            }
            Ok(Col { secret, desc, name: n, decl, notnull: r.get::<_, i64>(2)? != 0, pk: r.get(3)?, dflt: r.get(4)? })
        })
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    Ok(Table { db: db.to_string(), name, without_rowid, cols })
}

fn indexes(c: &Connection, table: &str) -> rusqlite::Result<Vec<J>> {
    let mut st = c.prepare("SELECT name, \"unique\", origin FROM pragma_index_list(?1) ORDER BY name")?;
    let list = st
        .query_map([table], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, String>(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    for (name, unique, origin) in list {
        let mut ic = c.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")?;
        let cols = ic.query_map([&name], |r| r.get::<_, Option<String>>(0))?.collect::<Result<Vec<_>, _>>()?;
        out.push(json!({"name": name, "unique": unique, "origin": origin, "columns": cols}));
    }
    Ok(out)
}

fn describe(c: &Connection, db: &str) -> ApiResult<Vec<J>> {
    let mut out = Vec::new();
    for (name, _) in table_names(c).map_err(sql_err)? {
        let t = load_table(c, db, &name)?;
        let rows: i64 =
            c.query_row(&format!("SELECT COUNT(*) FROM {}", q(&t.name)), [], |r| r.get(0)).map_err(sql_err)?;
        let ro =
            protected_reason(db, &t.name).or(if t.key_cols().is_none() { Some("no usable row key") } else { None });
        out.push(json!({
            "description": schema::table(db, &t.name).map(|d| d.description.as_str()).unwrap_or(""),
            "screens": schema::table(db, &t.name).map(|d| d.screens.clone()).unwrap_or_default(),
            "group": schema::table(db, &t.name).map(|d| d.group.as_str()).unwrap_or(if t.name.starts_with("sqlite_") { "SQLite internals" } else { "Other" }),
            "name": t.name,
            "rows": rows,
            "without_rowid": t.without_rowid,
            "read_only": ro.is_some(),
            "read_only_reason": ro,
            "key": t.key_cols(),
            "columns": t.cols.iter().map(col_json).collect::<Vec<_>>(),
            "indexes": indexes(c, &t.name).map_err(sql_err)?,
        }));
    }
    Ok(out)
}

fn col_json(c: &Col) -> J {
    json!({
        "name": c.name, "type": c.decl, "notnull": c.notnull, "pk": c.pk, "default": c.dflt, "secret": c.secret,
        "kind": c.desc.kind, "label": c.desc.label, "description": c.desc.description, "values": c.desc.values,
    })
}

// ---- values -----------------------------------------------------------------

/// Value as JSON for the client, with secrets masked.
fn shown(v: &Value, secret_col: bool) -> J {
    let len = match v {
        Value::Text(s) => s.chars().count(),
        Value::Blob(b) => b.len(),
        Value::Null => 0,
        Value::Integer(i) => i.to_string().len(),
        Value::Real(f) => f.to_string().len(),
    };
    if (secret_col && !matches!(v, Value::Null)) || is_secret_value(v) {
        return json!({"masked": true, "len": len});
    }
    match v {
        Value::Null => J::Null,
        Value::Integer(i) => json!(i),
        Value::Real(f) => json!(f),
        Value::Text(s) => json!(s),
        Value::Blob(b) => json!({"blob": b.len()}),
    }
}

/// Fingerprint of the raw row, for the optimistic check (never reveals the values).
fn row_hash(vals: &[Value]) -> String {
    let mut h = Sha256::new();
    for v in vals {
        match v {
            Value::Null => h.update(b"n;"),
            Value::Integer(i) => h.update(format!("i{i};")),
            Value::Real(f) => h.update(format!("r{};", f.to_bits())),
            Value::Text(s) => h.update(format!("t{}:{s};", s.len())),
            Value::Blob(b) => {
                h.update(format!("b{}:", b.len()));
                h.update(b);
            }
        }
    }
    hex::encode(h.finalize())
}

fn from_json(v: &J) -> ApiResult<Value> {
    Ok(match v {
        J::Null => Value::Null,
        J::Bool(b) => Value::Integer(*b as i64),
        J::Number(n) => match n.as_i64() {
            Some(i) => Value::Integer(i),
            None => Value::Real(n.as_f64().unwrap_or(0.0)),
        },
        J::String(s) => Value::Text(s.clone()),
        _ => return Err(err(StatusCode::BAD_REQUEST, "values must be null, numbers or strings")),
    })
}

fn masked_map(t: &Table, vals: &[Value]) -> Map<String, J> {
    t.cols.iter().zip(vals).map(|(c, v)| (c.name.clone(), shown(v, c.secret))).collect()
}

// ---- browse -----------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct RowsQuery {
    offset: Option<i64>,
    limit: Option<i64>,
    sort: Option<String>,
    dir: Option<String>,
    filter_col: Option<String>,
    filter: Option<String>,
}

fn select_cols(t: &Table) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !t.without_rowid {
        parts.push("rowid".into());
    }
    parts.extend(t.cols.iter().map(|c| q(&c.name)));
    parts.join(", ")
}

fn rows(c: &Connection, db: &str, table: &str, qy: &RowsQuery) -> ApiResult<J> {
    let t = load_table(c, db, table)?;
    let key = t.key_cols();
    let limit = qy.limit.unwrap_or(100).clamp(1, PAGE_MAX);
    let offset = qy.offset.unwrap_or(0).max(0);
    let mut where_sql = String::new();
    let mut args: Vec<Value> = Vec::new();
    if let (Some(fc), Some(f)) =
        (qy.filter_col.as_deref().filter(|s| !s.is_empty()), qy.filter.as_deref().filter(|s| !s.is_empty()))
    {
        let col = t.col(fc)?;
        if col.secret {
            return Err(err(StatusCode::BAD_REQUEST, format!("{fc} is a secret column")));
        }
        let pat = format!("%{}%", f.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        where_sql = format!(" WHERE CAST({} AS TEXT) LIKE ?1 ESCAPE '\\'", q(&col.name));
        args.push(Value::Text(pat));
    }
    let order = match qy.sort.as_deref().filter(|s| !s.is_empty()) {
        Some(sc) => {
            let col = t.col(sc)?;
            if col.secret {
                return Err(err(StatusCode::BAD_REQUEST, format!("{sc} is a secret column")));
            }
            let dir = if qy.dir.as_deref() == Some("desc") { "DESC" } else { "ASC" };
            format!(" ORDER BY {} {dir}", q(&col.name))
        }
        None if !t.without_rowid => " ORDER BY rowid".into(),
        None => String::new(),
    };
    let total: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM {}{where_sql}", q(&t.name)),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let sql = format!("SELECT {} FROM {}{where_sql}{order} LIMIT {limit} OFFSET {offset}", select_cols(&t), q(&t.name));
    let mut st = c.prepare(&sql).map_err(sql_err)?;
    let skip = usize::from(!t.without_rowid);
    let n = t.cols.len();
    let mut out = Vec::new();
    let mut it = st.query(rusqlite::params_from_iter(args.iter())).map_err(sql_err)?;
    while let Some(r) = it.next().map_err(sql_err)? {
        let all: Vec<Value> = (0..n + skip).map(|i| r.get::<_, Value>(i)).collect::<Result<_, _>>().map_err(sql_err)?;
        let vals = &all[skip..];
        let k = key.as_ref().map(|kc| {
            let m: Map<String, J> = kc
                .iter()
                .map(|name| {
                    let v = if name == "rowid" && skip == 1 {
                        &all[0]
                    } else {
                        &vals[t.cols.iter().position(|c| &c.name == name).unwrap_or(0)]
                    };
                    (name.clone(), shown(v, false))
                })
                .collect();
            J::Object(m)
        });
        out.push(json!({
            "key": k,
            "hash": row_hash(vals),
            "values": t.cols.iter().zip(vals).map(|(c, v)| shown(v, c.secret)).collect::<Vec<_>>(),
        }));
    }
    Ok(json!({
        "table": t.name,
        "columns": t.cols.iter().map(col_json).collect::<Vec<_>>(),
        "key": key,
        "read_only": t.writable().is_err(),
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": out,
    }))
}

// ---- writes -----------------------------------------------------------------

/// WHERE clause and arguments for a client-sent key; the key must name exactly the table's key columns.
fn key_where(t: &Table, key: &Map<String, J>, first_arg: usize) -> ApiResult<(String, Vec<Value>)> {
    let kc = t.key_cols().ok_or_else(|| err(StatusCode::FORBIDDEN, "table has no usable row key"))?;
    if key.len() != kc.len() || kc.iter().any(|k| !key.contains_key(k)) {
        return Err(err(StatusCode::BAD_REQUEST, format!("key must have exactly {}", kc.join(", "))));
    }
    let mut parts = Vec::new();
    let mut args = Vec::new();
    for (i, k) in kc.iter().enumerate() {
        let ident = if k == "rowid" && !t.without_rowid { "rowid".to_string() } else { q(k) };
        parts.push(format!("{ident} = ?{}", first_arg + i));
        args.push(from_json(&key[k])?);
    }
    Ok((parts.join(" AND "), args))
}

fn read_row(c: &Connection, t: &Table, where_sql: &str, args: &[Value]) -> ApiResult<Option<Vec<Value>>> {
    let cols: Vec<String> = t.cols.iter().map(|c| q(&c.name)).collect();
    let sql = format!("SELECT {} FROM {} WHERE {where_sql}", cols.join(", "), q(&t.name));
    let mut st = c.prepare(&sql).map_err(sql_err)?;
    let mut it = st.query(rusqlite::params_from_iter(args.iter())).map_err(sql_err)?;
    match it.next().map_err(sql_err)? {
        Some(r) => {
            Ok(Some((0..t.cols.len()).map(|i| r.get::<_, Value>(i)).collect::<Result<_, _>>().map_err(sql_err)?))
        }
        None => Ok(None),
    }
}

/// Checks the values a client wants to write: known, not secret, not a masked or blob cell now.
fn check_values(t: &Table, values: &Map<String, J>, current: Option<&[Value]>) -> ApiResult<Vec<(String, Value)>> {
    let mut out = Vec::new();
    for (name, v) in values {
        let col = t.col(name)?;
        if col.secret {
            return Err(err(StatusCode::FORBIDDEN, format!("{name} is a secret column and cannot be edited here")));
        }
        if !schema::editable(&col.desc.kind, current.is_none()) {
            return Err(err(StatusCode::FORBIDDEN, format!("{name} is {} and cannot be edited here", col.desc.kind)));
        }
        let val = schema::check(&col.desc, from_json(v)?).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
        if is_secret_value(&val) {
            return Err(err(StatusCode::FORBIDDEN, format!("{name}: secret values cannot be written here")));
        }
        if let Some(cur) = current {
            let i = t.cols.iter().position(|c| c.name == *name).unwrap_or(0);
            if is_secret_value(&cur[i]) || matches!(cur[i], Value::Blob(_)) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!("{name} holds a masked or binary value and cannot be edited here"),
                ));
            }
        }
        out.push((col.name.clone(), val));
    }
    Ok(out)
}

fn audit(s: &State, a: &Auth, action: &str, db: &str, table: &str, detail: J) {
    s.store.audit(&a.user.username, action, &format!("{db}/{table}"), &detail.to_string(), now_ms());
}

#[derive(Deserialize)]
pub struct UpdateBody {
    key: Map<String, J>,
    hash: String,
    values: Map<String, J>,
}

fn update(s: &State, a: &Auth, db: &str, table: &str, b: &UpdateBody) -> ApiResult<J> {
    if b.values.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "nothing to change"));
    }
    let m = conn_of(s, db)?;
    let mut c = m.lock().unwrap();
    let t = load_table(&c, db, table)?;
    t.writable()?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql_err)?;
    let (kw, kargs) = key_where(&t, &b.key, 1)?;
    let before = read_row(&tx, &t, &kw, &kargs)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "row not found"))?;
    if row_hash(&before) != b.hash {
        return Err(err(StatusCode::CONFLICT, "the row changed since it was loaded; reload and try again"));
    }
    let sets = check_values(&t, &b.values, Some(&before))?;
    let n = sets.len();
    let set_sql: Vec<String> = sets.iter().enumerate().map(|(i, (c, _))| format!("{} = ?{}", q(c), i + 1)).collect();
    let (kw2, kargs2) = key_where(&t, &b.key, n + 1)?;
    let mut args: Vec<Value> = sets.into_iter().map(|(_, v)| v).collect();
    args.extend(kargs2);
    tx.execute(
        &format!("UPDATE {} SET {} WHERE {kw2}", q(&t.name), set_sql.join(", ")),
        rusqlite::params_from_iter(args.iter()),
    )
    .map_err(sql_err)?;
    // A changed primary key moves the row; read it back by the new key when the old one is gone.
    let after = read_row(&tx, &t, &kw, &kargs)?;
    tx.commit().map_err(sql_err)?;
    drop(c);
    let after_shown = after.as_ref().map(|v| J::Object(masked_map(&t, v)));
    audit(
        s,
        a,
        "db.update",
        db,
        &t.name,
        json!({"key": b.key, "before": masked_map(&t, &before), "after": after_shown, "changed": b.values.keys().collect::<Vec<_>>()}),
    );
    Ok(json!({"updated": 1, "hash": after.as_deref().map(row_hash)}))
}

#[derive(Deserialize)]
pub struct InsertBody {
    values: Map<String, J>,
}

fn insert(s: &State, a: &Auth, db: &str, table: &str, b: &InsertBody) -> ApiResult<J> {
    let m = conn_of(s, db)?;
    let mut c = m.lock().unwrap();
    let t = load_table(&c, db, table)?;
    t.writable()?;
    let vals = check_values(&t, &b.values, None)?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql_err)?;
    let sql = if vals.is_empty() {
        format!("INSERT INTO {} DEFAULT VALUES", q(&t.name))
    } else {
        let cols: Vec<String> = vals.iter().map(|(c, _)| q(c)).collect();
        let ph: Vec<String> = (1..=vals.len()).map(|i| format!("?{i}")).collect();
        format!("INSERT INTO {} ({}) VALUES ({})", q(&t.name), cols.join(", "), ph.join(", "))
    };
    let args: Vec<Value> = vals.iter().map(|(_, v)| v.clone()).collect();
    tx.execute(&sql, rusqlite::params_from_iter(args.iter())).map_err(sql_err)?;
    let rowid = tx.last_insert_rowid();
    let after = if t.without_rowid { None } else { read_row(&tx, &t, "rowid = ?1", &[Value::Integer(rowid)])? };
    tx.commit().map_err(sql_err)?;
    drop(c);
    let key = if t.without_rowid { J::Null } else { json!({"rowid": rowid}) };
    audit(s, a, "db.insert", db, &t.name, json!({"key": key, "after": after.as_ref().map(|v| masked_map(&t, v))}));
    Ok(json!({"inserted": 1, "key": key}))
}

#[derive(Deserialize)]
pub struct DeleteRow {
    key: Map<String, J>,
    hash: String,
}

#[derive(Deserialize)]
pub struct DeleteBody {
    rows: Vec<DeleteRow>,
}

fn delete(s: &State, a: &Auth, db: &str, table: &str, b: &DeleteBody) -> ApiResult<J> {
    if b.rows.is_empty() || b.rows.len() > DELETE_MAX {
        return Err(err(StatusCode::BAD_REQUEST, format!("delete 1 to {DELETE_MAX} rows at a time")));
    }
    let m = conn_of(s, db)?;
    let mut c = m.lock().unwrap();
    let t = load_table(&c, db, table)?;
    t.writable()?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql_err)?;
    let mut gone = Vec::new();
    for r in &b.rows {
        let (kw, kargs) = key_where(&t, &r.key, 1)?;
        let before = read_row(&tx, &t, &kw, &kargs)?
            .ok_or_else(|| err(StatusCode::CONFLICT, "a row is already gone; reload"))?;
        if row_hash(&before) != r.hash {
            return Err(err(StatusCode::CONFLICT, "a row changed since it was loaded; reload and try again"));
        }
        tx.execute(&format!("DELETE FROM {} WHERE {kw}", q(&t.name)), rusqlite::params_from_iter(kargs.iter()))
            .map_err(sql_err)?;
        gone.push(json!({"key": r.key, "before": masked_map(&t, &before)}));
    }
    tx.commit().map_err(sql_err)?;
    drop(c);
    let n = gone.len();
    for g in gone {
        audit(s, a, "db.delete", db, &t.name, g);
    }
    Ok(json!({"deleted": n}))
}

// ---- read-only console ------------------------------------------------------

/// PRAGMAs that only read and may take a table/index name.
const PRAGMA_WITH_ARG: &[&str] = &[
    "table_info",
    "table_xinfo",
    "table_list",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "foreign_key_check",
    "integrity_check",
    "quick_check",
];
/// PRAGMAs that only read when called without a value.
const PRAGMA_NO_ARG: &[&str] = &[
    "page_count",
    "page_size",
    "freelist_count",
    "user_version",
    "schema_version",
    "application_id",
    "journal_mode",
    "encoding",
    "compile_options",
    "database_list",
    "collation_list",
    "function_list",
    "pragma_list",
    "module_list",
    "foreign_keys",
    "auto_vacuum",
];

/// Removes trailing `;` and rejects a second statement (a `;` outside strings and comments).
fn one_statement(sql: &str) -> ApiResult<String> {
    let s = sql.trim().trim_end_matches(|c: char| c == ';' || c.is_whitespace()).to_string();
    if s.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "empty statement"));
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'\'' | b'"' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
            }
            b'[' => {
                while i < b.len() && b[i] != b']' {
                    i += 1;
                }
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b';' => return Err(err(StatusCode::BAD_REQUEST, "run one statement at a time")),
            _ => {}
        }
        i += 1;
    }
    Ok(s)
}

/// First keyword, after leading comments.
fn first_word(sql: &str) -> String {
    let mut s = sql.trim_start();
    loop {
        if let Some(r) = s.strip_prefix("--") {
            s = r.split_once('\n').map(|x| x.1).unwrap_or("").trim_start();
        } else if let Some(r) = s.strip_prefix("/*") {
            s = r.split_once("*/").map(|x| x.1).unwrap_or("").trim_start();
        } else {
            break;
        }
    }
    s.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_uppercase()
}

fn authorize(db: &str, hit: &AtomicBool, ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Read { table_name, column_name } => {
            if is_secret_column(db, table_name, column_name) {
                hit.store(true, Ordering::Relaxed);
                Authorization::Ignore
            } else {
                Authorization::Allow
            }
        }
        AuthAction::Select | AuthAction::Function { .. } | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma { pragma_name, pragma_value } => {
            let n = pragma_name.to_ascii_lowercase();
            if PRAGMA_WITH_ARG.contains(&n.as_str()) || (pragma_value.is_none() && PRAGMA_NO_ARG.contains(&n.as_str()))
            {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Deny,
    }
}

fn run_on(c: &mut Connection, db: &str, sql: &str) -> ApiResult<J> {
    let hit = Arc::new(AtomicBool::new(false));
    let h2 = hit.clone();
    let db2 = db.to_string();
    // Without it secret columns would be readable, so a failure stops the query.
    c.authorizer(Some(move |ctx: AuthContext<'_>| authorize(&db2, &h2, ctx))).map_err(sql_err)?;
    let res = (|| {
        let mut st = c.prepare(sql).map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, m) if f.code == rusqlite::ErrorCode::AuthorizationForStatementDenied => {
                err(StatusCode::BAD_REQUEST, format!("not allowed in the read-only console: {}", m.unwrap_or_default()))
            }
            e => sql_err(e),
        })?;
        if !st.readonly() {
            return Err(err(StatusCode::BAD_REQUEST, "only read-only statements run here"));
        }
        let names: Vec<String> = st.column_names().map(str::to_string).collect();
        let secret_names: Vec<bool> = names.iter().map(|n| is_secret_name(n)).collect();
        let handle = c.get_interrupt_handle();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let timer = std::thread::spawn(move || {
            if rx.recv_timeout(Duration::from_secs(QUERY_TIMEOUT_SEC))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                handle.interrupt();
            }
        });
        let started = std::time::Instant::now();
        let mut rows = Vec::new();
        let mut truncated = false;
        let out = (|| {
            let mut it = st.query([])?;
            while let Some(r) = it.next()? {
                if rows.len() >= QUERY_MAX_ROWS {
                    truncated = true;
                    break;
                }
                let vals: Vec<J> = (0..names.len())
                    .map(|i| r.get::<_, Value>(i).map(|v| shown(&v, secret_names[i])))
                    .collect::<Result<_, _>>()?;
                rows.push(J::Array(vals));
            }
            Ok::<_, rusqlite::Error>(())
        })();
        drop(tx);
        let _ = timer.join();
        out.map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::OperationInterrupted => err(
                StatusCode::BAD_REQUEST,
                format!("the query took longer than {QUERY_TIMEOUT_SEC} s and was stopped"),
            ),
            e => sql_err(e),
        })?;
        Ok(json!({
            "columns": names,
            "rows": rows,
            "truncated": truncated,
            "max_rows": QUERY_MAX_ROWS,
            "elapsed_ms": started.elapsed().as_millis() as i64,
            "secret_columns_hidden": hit.load(Ordering::Relaxed),
        }))
    })();
    c.authorizer(None::<fn(AuthContext<'_>) -> Authorization>).map_err(sql_err)?;
    res
}

/// Runs one read-only statement: on its own `SQLITE_OPEN_READ_ONLY` connection when the database is a
/// file, otherwise (in-memory test databases) on the shared one with `query_only` held for the call.
pub fn query(m: &Mutex<Connection>, db: &str, sql: &str) -> ApiResult<J> {
    let sql = one_statement(sql)?;
    if !matches!(first_word(&sql).as_str(), "SELECT" | "WITH" | "PRAGMA" | "EXPLAIN" | "VALUES") {
        return Err(err(StatusCode::BAD_REQUEST, "only SELECT, WITH, PRAGMA, EXPLAIN or VALUES run here"));
    }
    let path = m.lock().unwrap().path().filter(|p| !p.is_empty()).map(String::from);
    match path {
        Some(p) => {
            let mut c = Connection::open_with_flags(
                &p,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI,
            )
            .map_err(sql_err)?;
            c.busy_timeout(Duration::from_secs(QUERY_TIMEOUT_SEC)).map_err(sql_err)?;
            c.pragma_update(None, "query_only", true).map_err(sql_err)?;
            run_on(&mut c, db, &sql)
        }
        None => {
            let mut c = m.lock().unwrap();
            c.pragma_update(None, "query_only", true).map_err(sql_err)?;
            let r = run_on(&mut c, db, &sql);
            c.pragma_update(None, "query_only", false).map_err(sql_err)?;
            r
        }
    }
}

// ---- routes -----------------------------------------------------------------

#[derive(Deserialize)]
pub struct QueryBody {
    sql: String,
}

fn list(s: &State) -> ApiResult<J> {
    let mut out = Vec::new();
    for name in DATABASES {
        let Ok(m) = conn_of(s, name) else { continue };
        let c = m.lock().unwrap();
        let file = c
            .path()
            .filter(|p| !p.is_empty())
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|f| f.to_string_lossy().to_string());
        out.push(json!({"name": name, "file": file, "tables": describe(&c, name)?}));
    }
    Ok(
        json!({"databases": out, "page_max": PAGE_MAX, "query_max_rows": QUERY_MAX_ROWS, "query_timeout_sec": QUERY_TIMEOUT_SEC}),
    )
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/admin/db",
            get(|AxState(s): S, a: Auth| async move {
                a.need(PERM)?;
                list(&s).map(Json)
            }),
        )
        .route(
            "/api/admin/db/:db/query",
            post(|AxState(s): S, a: Auth, Path(db): Path<String>, Json(b): Json<QueryBody>| async move {
                a.need(PERM)?;
                let s2 = s.clone();
                let (db2, sql) = (db.clone(), b.sql.clone());
                let res = tokio::task::spawn_blocking(move || query(conn_of(&s2, &db2)?, &db2, &sql))
                    .await
                    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                let sql_shown: String = b.sql.chars().take(2000).collect();
                let outcome = match &res {
                    Ok(v) => json!({"sql": sql_shown, "rows": v["rows"].as_array().map(|r| r.len()), "truncated": v["truncated"]}),
                    Err(e) => json!({"sql": sql_shown, "error": e.1}),
                };
                s.store.audit(&a.user.username, "db.query", &db, &outcome.to_string(), now_ms());
                res.map(Json)
            }),
        )
        .route(
            "/api/admin/db/:db/:table/rows",
            get(|AxState(s): S, a: Auth, Path((db, table)): Path<(String, String)>, Query(qy): Query<RowsQuery>| async move {
                a.need(PERM)?;
                let m = conn_of(&s, &db)?;
                let c = m.lock().unwrap();
                rows(&c, &db, &table, &qy).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Path((db, table)): Path<(String, String)>, Json(b): Json<InsertBody>| async move {
                a.need(PERM)?;
                insert(&s, &a, &db, &table, &b).map(|v| (StatusCode::CREATED, Json(v)))
            })
            .put(|AxState(s): S, a: Auth, Path((db, table)): Path<(String, String)>, Json(b): Json<UpdateBody>| async move {
                a.need(PERM)?;
                update(&s, &a, &db, &table, &b).map(Json)
            }),
        )
        .route(
            "/api/admin/db/:db/:table/delete",
            post(|AxState(s): S, a: Auth, Path((db, table)): Path<(String, String)>, Json(b): Json<DeleteBody>| async move {
                a.need(PERM)?;
                delete(&s, &a, &db, &table, &b).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{header, Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    struct Client {
        app: Router,
        cookie: Option<String>,
        csrf: Option<String>,
    }

    impl Client {
        fn new(state: Arc<State>) -> Self {
            Self { app: crate::api::router(state), cookie: None, csrf: None }
        }

        async fn call(&mut self, method: &str, uri: &str, body: Option<J>) -> (StatusCode, J) {
            let mut req = Request::builder().method(method).uri(uri);
            if let Some(c) = &self.cookie {
                req = req.header(header::COOKIE, c);
            }
            if let Some(t) = &self.csrf {
                req = req.header("x-csrf-token", t);
            }
            let body = match body {
                Some(v) => {
                    req = req.header(header::CONTENT_TYPE, "application/json");
                    Body::from(v.to_string())
                }
                None => Body::empty(),
            };
            let mut req = req.body(body).unwrap();
            req.extensions_mut().insert(ConnectInfo("127.0.0.1:5000".parse::<std::net::SocketAddr>().unwrap()));
            let res = self.app.clone().oneshot(req).await.unwrap();
            let status = res.status();
            if let Some(sc) = res.headers().get(header::SET_COOKIE) {
                self.cookie = Some(sc.to_str().unwrap().split(';').next().unwrap().to_string());
            }
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
        }

        async fn login(&mut self, user: &str, pw: &str) {
            let (st, v) = self.call("POST", "/api/login", Some(json!({"username": user, "password": pw}))).await;
            assert_eq!(st, StatusCode::OK);
            self.csrf = v["csrf"].as_str().map(String::from);
        }
    }

    fn seed(s: &State) {
        s.store
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS t_demo (id INTEGER PRIMARY KEY, name TEXT, api_key TEXT, note TEXT);
                 INSERT INTO t_demo (name, api_key, note) VALUES ('a', 'k-123456', 'v1:00112233445566778899aabbccddeeff0011'), ('b', NULL, 'plain');
                 CREATE TABLE IF NOT EXISTS t_wr (k1 TEXT, k2 INTEGER, v TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID;
                 INSERT INTO t_wr VALUES ('x', 1, 'one');",
            )
            .unwrap();
    }

    async fn admin_and_viewer() -> (Arc<State>, Client, Client) {
        let state = Arc::new(State::for_test());
        seed(&state);
        // The first admin always needs the setup code, loopback clients too.
        *state.setup_code.lock().unwrap() = Some("test-setup-code".into());
        let mut admin = Client::new(state.clone());
        admin
            .call(
                "POST",
                "/api/setup",
                Some(json!({"username":"admin","password":"password","code":"test-setup-code"})),
            )
            .await;
        admin.login("admin", "password").await;
        // An operator with every permission but db.manage still gets 403.
        let op = json!({"username":"op","password":"operator1","role":"operator"});
        assert_eq!(admin.call("POST", "/api/users", Some(op)).await.0, StatusCode::CREATED);
        let mut other = Client::new(state.clone());
        other.login("op", "operator1").await;
        (state, admin, other)
    }

    fn row<'a>(v: &'a J, name: &str) -> &'a J {
        v["rows"].as_array().unwrap().iter().find(|r| r["values"][1] == name).unwrap()
    }

    // R2-S4: a saved function file version keeps its content here too; deploys and hosts check it
    // against its sha256.
    #[tokio::test]
    async fn function_file_content_cannot_be_edited() {
        let (state, mut admin, _) = admin_and_viewer().await;
        let yaml = "reload:\n  description: reload\n  type: shell\n  severity: normal\n  command: echo ok\n";
        crate::content::save_function_file(&state, "ops", "linux", yaml, "init", "admin").unwrap();
        let (_, v) = admin.call("GET", "/api/admin/db/main/function_file/rows", None).await;
        let r = &v["rows"][0];
        for values in [json!({"content": yaml.replace("echo ok", "echo changed")}), json!({"content": yaml})] {
            let body = json!({"key": r["key"], "hash": r["hash"], "values": values});
            let (st, res) = admin.call("PUT", "/api/admin/db/main/function_file/rows", Some(body)).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{res}");
        }
        assert_eq!(state.store.function_file("ops", "linux", Some(1)).unwrap().unwrap().content, yaml);
        // The rest of the row is still the tool's to edit.
        let body = json!({"key": r["key"], "hash": r["hash"], "values": {"note": "edited"}});
        assert_eq!(admin.call("PUT", "/api/admin/db/main/function_file/rows", Some(body)).await.0, StatusCode::OK);
    }

    #[test]
    fn db_manage_is_admin_only_and_web_only() {
        let c = CATALOG_ENTRY();
        assert!(c.4, "web only");
        for (name, _, perms, _) in crate::perms::BUILTIN {
            assert!(!perms.contains(&PERM), "{name} must not hold {PERM}");
        }
        let st = State::for_test();
        assert!(st.store.perms_of("admin").has(PERM));
        assert!(!st.store.perms_of("operator").has(PERM));
    }

    #[allow(non_snake_case)]
    fn CATALOG_ENTRY() -> (&'static str, &'static str, &'static str, bool, bool) {
        *crate::perms::CATALOG.iter().find(|c| c.0 == PERM).unwrap()
    }

    #[tokio::test]
    async fn non_admin_gets_403_and_anonymous_401() {
        let (state, _admin, mut op) = admin_and_viewer().await;
        assert_eq!(op.call("GET", "/api/admin/db", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(op.call("GET", "/api/admin/db/main/t_demo/rows", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            op.call("POST", "/api/admin/db/main/query", Some(json!({"sql":"SELECT 1"}))).await.0,
            StatusCode::FORBIDDEN
        );
        let del = json!({"rows":[{"key":{"rowid":1},"hash":"x"}]});
        assert_eq!(op.call("POST", "/api/admin/db/main/t_demo/delete", Some(del)).await.0, StatusCode::FORBIDDEN);
        let mut anon = Client::new(state);
        assert_eq!(anon.call("GET", "/api/admin/db", None).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn list_browse_masks_secrets() {
        let (_s, mut admin, _) = admin_and_viewer().await;
        let (st, v) = admin.call("GET", "/api/admin/db", None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let tables = v["databases"][0]["tables"].as_array().unwrap();
        let user = tables.iter().find(|t| t["name"] == "user").unwrap();
        assert_eq!(user["read_only"], true);
        assert!(user["columns"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "password_hash" && c["secret"] == true));
        let demo = tables.iter().find(|t| t["name"] == "t_demo").unwrap();
        assert_eq!(demo["rows"], 2);
        assert_eq!(demo["read_only"], false);

        let (st, v) = admin.call("GET", "/api/admin/db/main/t_demo/rows?sort=name&dir=desc&limit=9999", None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["limit"], PAGE_MAX);
        assert_eq!(v["rows"][0]["values"][1], "b");
        let a = row(&v, "a");
        assert_eq!(a["values"][2], json!({"masked": true, "len": 8}), "secret column");
        assert_eq!(a["values"][3]["masked"], true, "sealed value");
        assert!(!v.to_string().contains("k-123456"));
        let (_, v) = admin.call("GET", "/api/admin/db/main/t_demo/rows?filter_col=name&filter=b", None).await;
        assert_eq!(v["total"], 1);
        assert_eq!(
            admin.call("GET", "/api/admin/db/main/t_demo/rows?filter_col=api_key&filter=k", None).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            admin.call("GET", "/api/admin/db/main/t_demo/rows?sort=nope", None).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(admin.call("GET", "/api/admin/db/main/no_such/rows", None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(admin.call("GET", "/api/admin/db/other/t_demo/rows", None).await.0, StatusCode::NOT_FOUND);
        // The user table never shows the password hash.
        let (_, v) = admin.call("GET", "/api/admin/db/main/user/rows", None).await;
        assert!(!v.to_string().contains("$argon2"), "{v}");
    }

    #[tokio::test]
    async fn edit_insert_delete_with_409_and_audit() {
        let (state, mut admin, _) = admin_and_viewer().await;
        let (_, v) = admin.call("GET", "/api/admin/db/main/t_demo/rows", None).await;
        let b = row(&v, "b").clone();
        let upd = json!({"key": b["key"], "hash": b["hash"], "values": {"note": "changed"}});
        let (st, r) = admin.call("PUT", "/api/admin/db/main/t_demo/rows", Some(upd.clone())).await;
        assert_eq!(st, StatusCode::OK, "{r}");
        // Same old hash again: the row changed.
        assert_eq!(admin.call("PUT", "/api/admin/db/main/t_demo/rows", Some(upd)).await.0, StatusCode::CONFLICT);
        // Secret column and masked cell cannot be edited; unknown columns are refused.
        let a = row(&v, "a").clone();
        for values in [json!({"api_key": "x"}), json!({"note": "x"}), json!({"\"; DROP TABLE t_demo; --": 1})] {
            let body = json!({"key": a["key"], "hash": a["hash"], "values": values});
            let st = admin.call("PUT", "/api/admin/db/main/t_demo/rows", Some(body)).await.0;
            assert!(st == StatusCode::FORBIDDEN || st == StatusCode::BAD_REQUEST, "{values}: {st}");
        }
        // Protected tables are read-only.
        let body = json!({"values": {"key": "x", "value": "1", "updated_by": "a", "updated_ms": 0}});
        assert_eq!(admin.call("POST", "/api/admin/db/main/setting/rows", Some(body)).await.0, StatusCode::FORBIDDEN);
        let body = json!({"rows": [{"key": {"rowid": 1}, "hash": "x"}]});
        assert_eq!(admin.call("POST", "/api/admin/db/main/user/delete", Some(body)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            admin
                .call(
                    "POST",
                    "/api/admin/db/main/sqlite_schema/delete",
                    Some(json!({"rows":[{"key":{"rowid":1},"hash":"x"}]}))
                )
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // Writes are checked against the catalog kind (enum, json, timestamp).
        let ag = |os: &str, ms: J| json!({"values": {"name": "g1", "os": os, "created_by": "a", "created_ms": ms, "updated_ms": 0}});
        assert_eq!(
            admin.call("POST", "/api/admin/db/main/action_group/rows", Some(ag("solaris", json!(1)))).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            admin.call("POST", "/api/admin/db/main/action_group/rows", Some(ag("linux", json!("soon")))).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            admin.call("POST", "/api/admin/db/main/action_group/rows", Some(ag("linux", json!(1)))).await.0,
            StatusCode::CREATED
        );
        let (_, v) = admin.call("GET", "/api/admin/db", None).await;
        let book = v["databases"][0]["tables"].as_array().unwrap().iter().find(|t| t["name"] == "book").unwrap();
        assert!(!book["description"].as_str().unwrap().is_empty());
        let kind = book["columns"].as_array().unwrap().iter().find(|c| c["name"] == "kind").unwrap();
        assert_eq!(kind["kind"], "enum");
        assert_eq!(kind["values"], json!(["book", "flow", "page"]));

        let (st, r) =
            admin.call("POST", "/api/admin/db/main/t_demo/rows", Some(json!({"values": {"name": "c"}}))).await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
        // WITHOUT ROWID: addressed by its primary key.
        let (_, w) = admin.call("GET", "/api/admin/db/main/t_wr/rows", None).await;
        assert_eq!(w["rows"][0]["key"], json!({"k1": "x", "k2": 1}));
        let upd = json!({"key": w["rows"][0]["key"], "hash": w["rows"][0]["hash"], "values": {"v": "uno"}});
        assert_eq!(admin.call("PUT", "/api/admin/db/main/t_wr/rows", Some(upd)).await.0, StatusCode::OK);

        let (_, v) = admin.call("GET", "/api/admin/db/main/t_demo/rows", None).await;
        let dels: Vec<J> =
            v["rows"].as_array().unwrap().iter().map(|r| json!({"key": r["key"], "hash": r["hash"]})).collect();
        let (st, r) = admin.call("POST", "/api/admin/db/main/t_demo/delete", Some(json!({"rows": dels}))).await;
        assert_eq!(st, StatusCode::OK, "{r}");
        assert_eq!(r["deleted"], 3);

        let log = state.store.audit_recent(100).unwrap();
        let acts: Vec<&str> = log.iter().map(|e| e.action.as_str()).collect();
        assert!(acts.contains(&"db.update") && acts.contains(&"db.insert") && acts.contains(&"db.delete"), "{acts:?}");
        let upd = log.iter().find(|e| e.action == "db.update" && e.target == "main/t_demo").unwrap();
        assert!(upd.detail.contains("\"before\"") && upd.detail.contains("changed"), "{}", upd.detail);
        assert!(log.iter().all(|e| !e.detail.contains("k-123456")), "secrets never reach the audit log");
    }

    #[tokio::test]
    async fn console_is_read_only_capped_and_masked() {
        let (state, mut admin, _) = admin_and_viewer().await;
        let run = |sql: &str| json!({"sql": sql});
        let (st, v) = admin
            .call(
                "POST",
                "/api/admin/db/main/query",
                Some(run("SELECT name, api_key AS k, note FROM t_demo ORDER BY id;")),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["rows"][0][0], "a");
        assert_eq!(v["rows"][0][1], J::Null, "secret column read as NULL even under an alias");
        assert_eq!(v["rows"][0][2]["masked"], true);
        assert_eq!(v["secret_columns_hidden"], true);
        let (_, v) = admin
            .call("POST", "/api/admin/db/main/query", Some(run("SELECT substr(password_hash, 1, 3) FROM user")))
            .await;
        assert!(v["rows"].as_array().unwrap().iter().all(|r| r[0].is_null()), "{v}");
        let (st, _) = admin.call("POST", "/api/admin/db/main/query", Some(run("PRAGMA table_info(t_demo)"))).await;
        assert_eq!(st, StatusCode::OK);
        let (_, v) = admin
            .call(
                "POST",
                "/api/admin/db/main/query",
                Some(run("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n LIMIT 5000) SELECT x FROM n")),
            )
            .await;
        assert_eq!(v["rows"].as_array().unwrap().len(), QUERY_MAX_ROWS);
        assert_eq!(v["truncated"], true);

        for bad in [
            "INSERT INTO t_demo (name) VALUES ('z')",
            "UPDATE t_demo SET name='z'",
            "DELETE FROM t_demo",
            "WITH x AS (SELECT 1) DELETE FROM t_demo",
            "ATTACH DATABASE ':memory:' AS other",
            "SELECT 1; DELETE FROM t_demo",
            "SELECT 1 /* ; */; SELECT 2",
            "CREATE TABLE z (a)",
            "DROP TABLE t_demo",
            "VACUUM",
            "PRAGMA query_only=0",
            "PRAGMA journal_mode=DELETE",
            "EXPLAIN DELETE FROM t_demo",
            "",
        ] {
            let (st, v) = admin.call("POST", "/api/admin/db/main/query", Some(run(bad))).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
        }
        let n: i64 = state.store.db.lock().unwrap().query_row("SELECT COUNT(*) FROM t_demo", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "nothing changed");
        // The shared connection is writable again afterwards.
        state.store.audit("t", "t", "", "", 0);
        let log = state.store.audit_recent(100).unwrap();
        assert!(log.iter().filter(|e| e.action == "db.query").count() >= 10);
    }

    #[test]
    fn console_uses_a_read_only_connection_for_files() {
        let path = std::env::temp_dir().join(format!("vserv-dbadmin-{}.db", crate::ids::new_run_id()));
        let c = Connection::open(&path).unwrap();
        c.execute_batch("CREATE TABLE a (x); INSERT INTO a VALUES (1);").unwrap();
        let m = Mutex::new(c);
        assert_eq!(query(&m, "t", "SELECT x FROM a").unwrap()["rows"][0][0], 1);
        assert_eq!(query(&m, "t", "DELETE FROM a").unwrap_err().0, StatusCode::BAD_REQUEST);
        assert_eq!(query(&m, "t", "PRAGMA user_version").unwrap()["rows"][0][0], 0);
        drop(m);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn identifiers_and_secret_names() {
        for s in [
            "password_hash",
            "token_hash",
            "token",
            "api_key",
            "apikey",
            "secret",
            "api_key_sealed",
            "session_id",
            "csrf",
            "passwd",
        ] {
            assert!(is_secret_name(s), "{s}");
        }
        for s in ["input_tokens", "prompt_hash", "name", "key_hint", "session_count"] {
            assert!(!is_secret_name(s), "{s}");
        }
        assert!(is_secret_column("main", "chat_link_code", "code_hash"));
        assert_eq!(q("a\"b"), "\"a\"\"b\"");
        assert!(protected_reason("main", "sqlite_sequence").is_some() && protected_reason("main", "user").is_some());
        assert!(protected_reason("main", "book").is_none());
        assert!(one_statement("SELECT ';' FROM a;  ").is_ok());
        assert!(one_statement("SELECT 1; SELECT 2").is_err());
        assert_eq!(first_word("-- hi\n /* x */ select 1"), "SELECT");
    }
}
