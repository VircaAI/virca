// SPDX-License-Identifier: AGPL-3.0-only
//! DB Explorer of the VPILOT console: VPILOT's own `pilot.db`, read-only, paged and filterable,
//! described by `pilot_db_schema.yaml` (the format of vserv's `admin_db_schema.yaml`). The answers
//! have the shape of vserv's `/api/admin/db` so the Web UI's explorer shows them as they are.
//!
//! Secrets never leave VPILOT: `secret` columns (sealed API keys) are masked, and so is any value
//! sealed with VPILOT's key (`v1:...`, e.g. `llm.api_key` in `setting`) or kept under a key that
//! names a credential, whatever its table.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use rusqlite::types::Value;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value as J};

use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;
use crate::state::State;

/// The one database this explorer shows.
pub const DB: &str = "pilot";
pub const PAGE_MAX: i64 = 500;
/// Longest text value sent; the rest is cut (the explorer is for looking, not exporting).
const MAX_TEXT: usize = 16 * 1024;
const READ_ONLY: &str = "VPILOT's database is read-only in the console";

#[derive(Debug, Clone, Deserialize)]
pub struct ColumnDesc {
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TableDesc {
    pub description: String,
    pub group: String,
    #[serde(default)]
    pub screens: Vec<String>,
    pub columns: BTreeMap<String, ColumnDesc>,
}

pub type Catalog = BTreeMap<String, BTreeMap<String, TableDesc>>;

pub fn catalog() -> &'static Catalog {
    static CAT: OnceLock<Catalog> = OnceLock::new();
    CAT.get_or_init(|| {
        serde_yaml::from_str(include_str!("pilot_db_schema.yaml")).expect("pilot_db_schema.yaml is valid")
    })
}

fn desc(table: &str) -> Option<&'static TableDesc> {
    catalog().get(DB)?.get(table)
}

fn sql_err(e: rusqlite::Error) -> crate::api::ApiError {
    err(StatusCode::BAD_REQUEST, e.to_string())
}

fn q(id: &str) -> String {
    format!("\"{}\"", id.replace('"', "\"\""))
}

struct Col {
    name: String,
    decl: String,
    pk: i64,
    notnull: bool,
    default: Option<String>,
}

fn table_names(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st =
        c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?;
    let v = st.query_map([], |r| r.get(0))?.collect();
    v
}

fn columns(c: &Connection, table: &str) -> rusqlite::Result<Vec<Col>> {
    let mut st = c.prepare(&format!("PRAGMA table_info({})", q(table)))?;
    let v = st
        .query_map([], |r| {
            Ok(Col {
                name: r.get(1)?,
                decl: r.get(2)?,
                notnull: r.get::<_, i64>(3)? != 0,
                default: r.get(4)?,
                pk: r.get(5)?,
            })
        })?
        .collect();
    v
}

/// A credential by its name: api key, secret, token, password, sealed.
fn names_a_secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["api_key", "apikey", "secret", "token", "password", "passwd", "sealed", "credential"].iter().any(|w| n.contains(w))
}

fn column_desc(table: &str, c: &Col) -> ColumnDesc {
    if let Some(d) = desc(table).and_then(|t| t.columns.get(&c.name)) {
        return d.clone();
    }
    let d = c.decl.to_ascii_uppercase();
    let kind = if d.contains("INT") {
        "integer"
    } else if d.contains("REAL") {
        "number"
    } else {
        "text"
    };
    ColumnDesc { kind: kind.into(), label: c.name.replace('_', " "), description: String::new(), values: Vec::new() }
}

fn is_secret_col(table: &str, c: &Col) -> bool {
    column_desc(table, c).kind == "secret" || names_a_secret(&c.name)
}

fn col_json(table: &str, c: &Col) -> J {
    let d = column_desc(table, c);
    json!({
        "name": c.name, "type": c.decl, "pk": c.pk, "notnull": c.notnull, "secret": is_secret_col(table, c),
        "default": c.default, "kind": d.kind, "label": d.label, "description": d.description, "values": d.values,
    })
}

fn masked(v: &Value) -> J {
    let len = match v {
        Value::Text(s) => s.chars().count(),
        Value::Blob(b) => b.len(),
        _ => 0,
    };
    json!({"masked": true, "len": len})
}

/// A cell as sent: masked when the column or the value is secret, blobs as their size.
fn cell(v: &Value, secret: bool) -> J {
    if secret && !matches!(v, Value::Null) {
        return masked(v);
    }
    match v {
        Value::Null => J::Null,
        Value::Integer(i) => json!(i),
        Value::Real(f) => json!(f),
        Value::Text(s) if s.starts_with("v1:") => masked(v),
        Value::Text(s) if s.chars().count() > MAX_TEXT => json!(s.chars().take(MAX_TEXT).collect::<String>() + "…"),
        Value::Text(s) => json!(s),
        Value::Blob(b) => json!({"blob": b.len()}),
    }
}

fn need(p: &Principal) -> ApiResult<()> {
    p.need("settings.manage")
}

/// `GET /pilot/api/admin/db`: the database and its tables, described.
pub fn list(s: &State, p: &Principal) -> ApiResult<J> {
    need(p)?;
    let c = s.store.db.lock().unwrap();
    let mut tables = Vec::new();
    for name in table_names(&c).map_err(sql_err)? {
        let cols = columns(&c, &name).map_err(sql_err)?;
        let rows: i64 =
            c.query_row(&format!("SELECT COUNT(*) FROM {}", q(&name)), [], |r| r.get(0)).map_err(sql_err)?;
        let d = desc(&name);
        tables.push(json!({
            "name": name,
            "description": d.map(|d| d.description.clone()).unwrap_or_default(),
            "rows": rows,
            "without_rowid": false,
            "read_only": true,
            "read_only_reason": READ_ONLY,
            "screens": d.map(|d| d.screens.clone()).unwrap_or_default(),
            "group": d.map(|d| d.group.clone()).unwrap_or_default(),
            "key": J::Null,
            "columns": cols.iter().map(|col| col_json(&name, col)).collect::<Vec<_>>(),
            "indexes": [],
        }));
    }
    Ok(json!({
        "databases": [{"name": DB, "file": "pilot.db", "tables": tables}],
        "page_max": PAGE_MAX,
        "query_max_rows": 0,
        "query_timeout_sec": 0,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct RowsQuery {
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub filter_col: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
}

/// `GET /pilot/api/admin/db/pilot/:table/rows`: one page of rows, secrets masked.
pub fn rows(s: &State, p: &Principal, table: &str, qy: &RowsQuery) -> ApiResult<J> {
    need(p)?;
    let c = s.store.db.lock().unwrap();
    if !table_names(&c).map_err(sql_err)?.iter().any(|t| t == table) {
        return Err(err(StatusCode::NOT_FOUND, format!("no table {table}")));
    }
    let cols = columns(&c, table).map_err(sql_err)?;
    let find = |name: &str| {
        cols.iter().find(|c| c.name == name).ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("no column {name}")))
    };
    let limit = qy.limit.unwrap_or(100).clamp(1, PAGE_MAX);
    let offset = qy.offset.unwrap_or(0).max(0);
    let mut where_sql = String::new();
    let mut args: Vec<Value> = Vec::new();
    if let (Some(fc), Some(f)) =
        (qy.filter_col.as_deref().filter(|s| !s.is_empty()), qy.filter.as_deref().filter(|s| !s.is_empty()))
    {
        let col = find(fc)?;
        if is_secret_col(table, col) {
            return Err(err(StatusCode::BAD_REQUEST, format!("{fc} is a secret column")));
        }
        let pat = format!("%{}%", f.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        where_sql = format!(" WHERE CAST({} AS TEXT) LIKE ?1 ESCAPE '\\'", q(&col.name));
        args.push(Value::Text(pat));
    }
    let order = match qy.sort.as_deref().filter(|s| !s.is_empty()) {
        Some(sc) => {
            let col = find(sc)?;
            if is_secret_col(table, col) {
                return Err(err(StatusCode::BAD_REQUEST, format!("{sc} is a secret column")));
            }
            let dir = if qy.dir.as_deref() == Some("desc") { "DESC" } else { "ASC" };
            format!(" ORDER BY {} {dir}", q(&col.name))
        }
        None => " ORDER BY rowid".into(),
    };
    let total: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM {}{where_sql}", q(table)),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let names = cols.iter().map(|c| q(&c.name)).collect::<Vec<_>>().join(", ");
    let sql = format!("SELECT {names} FROM {}{where_sql}{order} LIMIT {limit} OFFSET {offset}", q(table));
    let mut st = c.prepare(&sql).map_err(sql_err)?;
    let secret: Vec<bool> = cols.iter().map(|c| is_secret_col(table, c)).collect();
    // A row whose key names a credential (`setting` and `pilot_meta`) has its value masked too.
    let key_idx = cols.iter().position(|c| c.name == "key");
    let mut it = st.query(rusqlite::params_from_iter(args.iter())).map_err(sql_err)?;
    let mut out = Vec::new();
    while let Some(r) = it.next().map_err(sql_err)? {
        let vals: Vec<Value> =
            (0..cols.len()).map(|i| r.get::<_, Value>(i)).collect::<Result<_, _>>().map_err(sql_err)?;
        let secret_row = key_idx
            .and_then(|k| if let Value::Text(t) = &vals[k] { Some(names_a_secret(t)) } else { None })
            .unwrap_or(false);
        let cells: Vec<J> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| cell(v, secret[i] || (secret_row && Some(i) != key_idx && cols[i].name == "value")))
            .collect();
        // No row key (nothing is written here); the hash only tells rows apart on screen.
        let hash = format!("row{}", offset + out.len() as i64);
        out.push(json!({"key": J::Null, "hash": hash, "values": cells}));
    }
    Ok(json!({
        "table": table,
        "columns": cols.iter().map(|col| col_json(table, col)).collect::<Vec<_>>(),
        "key": J::Null,
        "read_only": true,
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": out,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> Principal {
        Principal { name: "ada".into(), perms: vec!["view".into(), "settings.manage".into()] }
    }

    #[test]
    fn every_column_of_every_pilot_table_is_described() {
        let s = State::for_test();
        let c = s.store.db.lock().unwrap();
        let tables = table_names(&c).unwrap();
        assert!(tables.len() >= 11, "{tables:?}");
        for t in &tables {
            let d = desc(t).unwrap_or_else(|| panic!("pilot_db_schema.yaml: no entry for table {t}"));
            assert!(!d.description.is_empty() && !d.group.is_empty() && !d.screens.is_empty(), "{t}");
            for col in columns(&c, t).unwrap() {
                assert!(d.columns.contains_key(&col.name), "pilot_db_schema.yaml: no entry for {t}.{}", col.name);
            }
            for described in d.columns.keys() {
                assert!(columns(&c, t).unwrap().iter().any(|c| &c.name == described), "{t}.{described} is gone");
            }
        }
        for t in catalog()[DB].keys() {
            assert!(tables.contains(t), "pilot_db_schema.yaml describes a table pilot.db lacks: {t}");
        }
    }

    #[test]
    fn rows_are_paged_filtered_and_secrets_never_leave() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let sealed = crate::secrets::seal("sk-very-secret-1234").unwrap();
        s.store.set_setting("llm.api_key", &sealed, "ada", 1).unwrap();
        s.store.set_setting("llm.model", "m1", "ada", 2).unwrap();
        s.store.set_setting("webhook.token", "plain-but-a-token", "ada", 3).unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_profile (name, provider, model, api_key_sealed, key_hint) VALUES ('p', 'openai', 'm', ?1, '1234')",
                [&sealed],
            )
            .unwrap();
        let viewer = Principal { name: "v".into(), perms: vec!["view".into(), "trace.all".into()] };
        assert_eq!(list(&s, &viewer).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(rows(&s, &viewer, "setting", &RowsQuery::default()).unwrap_err().0, StatusCode::FORBIDDEN);

        let l = list(&s, &admin()).unwrap();
        assert!(l["databases"][0]["tables"].as_array().unwrap().iter().all(|t| t["read_only"] == true));
        let page = rows(&s, &admin(), "setting", &RowsQuery::default()).unwrap();
        let text = page.to_string();
        assert!(!text.contains("v1:") && !text.contains("plain-but-a-token"), "{text}");
        assert!(text.contains("\"m1\""), "{text}");
        let prof = rows(&s, &admin(), "ai_profile", &RowsQuery::default()).unwrap().to_string();
        assert!(!prof.contains("v1:") && prof.contains("\"masked\":true"), "{prof}");

        let q = RowsQuery { filter_col: Some("key".into()), filter: Some("model".into()), ..Default::default() };
        assert_eq!(rows(&s, &admin(), "setting", &q).unwrap()["total"], 1);
        let q =
            RowsQuery { filter_col: Some("api_key_sealed".into()), filter: Some("v1".into()), ..Default::default() };
        assert_eq!(rows(&s, &admin(), "ai_profile", &q).unwrap_err().0, StatusCode::BAD_REQUEST);
        let q = RowsQuery { limit: Some(1), offset: Some(1), sort: Some("updated_ms".into()), ..Default::default() };
        let p = rows(&s, &admin(), "setting", &q).unwrap();
        assert_eq!((p["total"].clone(), p["rows"].as_array().unwrap().len()), (json!(3), 1));
        assert_eq!(rows(&s, &admin(), "nope", &RowsQuery::default()).unwrap_err().0, StatusCode::NOT_FOUND);
    }
}
