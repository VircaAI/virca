// SPDX-License-Identifier: AGPL-3.0-only

//! What the tables and columns of main.db, incidents.db and runlog.db mean, for the admin Database tool:
//! labels, descriptions, a value `kind` per column and which tables are read-only there. The catalog
//! lives in `admin_db_schema.yaml` (embedded at build time); columns missing from it fall back to their
//! SQLite type affinity.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use rusqlite::types::Value;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ColumnDesc {
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TableDesc {
    pub description: String,
    /// Read-only in this tool, with the reason shown to the user.
    #[serde(default)]
    pub protected: Option<String>,
    /// What the table is for ("Runs", "Access", ...): DB Explorer lists database > group > table.
    pub group: String,
    /// Web screens (hash routes such as "#books") that show or change this table's data.
    #[serde(default)]
    pub screens: Vec<String>,
    pub columns: BTreeMap<String, ColumnDesc>,
}

pub type Catalog = BTreeMap<String, BTreeMap<String, TableDesc>>;

#[cfg(test)]
const KINDS: &[&str] = &[
    "text",
    "multiline",
    "json",
    "integer",
    "number",
    "bool",
    "enum",
    "timestamp_ms",
    "duration_ms",
    "duration_sec",
    "id",
    "ref",
    "secret",
    "readonly",
];

pub fn catalog() -> &'static Catalog {
    static CAT: OnceLock<Catalog> = OnceLock::new();
    CAT.get_or_init(|| {
        serde_yaml::from_str(include_str!("admin_db_schema.yaml")).expect("admin_db_schema.yaml is valid")
    })
}

pub fn table(db: &str, table: &str) -> Option<&'static TableDesc> {
    catalog().get(db)?.get(table)
}

/// The catalog entry, or one made from the declared SQLite type.
pub fn column(db: &str, tbl: &str, col: &str, decl: &str) -> ColumnDesc {
    if let Some(c) = table(db, tbl).and_then(|t| t.columns.get(col)) {
        return c.clone();
    }
    let d = decl.to_ascii_uppercase();
    let kind = if d.contains("INT") {
        "integer"
    } else if d.contains("REAL") || d.contains("FLOA") || d.contains("DOUB") {
        "number"
    } else if d.contains("BLOB") {
        "readonly"
    } else {
        "text"
    };
    ColumnDesc { kind: kind.into(), label: col.replace('_', " "), description: String::new(), values: Vec::new() }
}

/// Kinds that cannot be written through the tool (`id` only on insert).
pub fn editable(kind: &str, inserting: bool) -> bool {
    match kind {
        "secret" | "readonly" => false,
        "id" => inserting,
        _ => true,
    }
}

/// Checks a value against the column kind and returns it in the stored form.
pub fn check(c: &ColumnDesc, v: Value) -> Result<Value, String> {
    if matches!(v, Value::Null) {
        return Ok(v);
    }
    let as_int = |v: &Value| match v {
        Value::Integer(i) => Some(*i),
        Value::Real(f) if f.fract() == 0.0 => Some(*f as i64),
        Value::Text(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    match c.kind.as_str() {
        "integer" | "id" | "timestamp_ms" | "duration_ms" | "duration_sec" => {
            as_int(&v).map(Value::Integer).ok_or_else(|| format!("{} must be a whole number", c.label))
        }
        "bool" => match as_int(&v) {
            Some(i @ (0 | 1)) => Ok(Value::Integer(i)),
            _ => Err(format!("{} must be 0 or 1", c.label)),
        },
        "number" => match &v {
            Value::Integer(_) | Value::Real(_) => Ok(v),
            Value::Text(s) => {
                s.trim().parse::<f64>().map(Value::Real).map_err(|_| format!("{} must be a number", c.label))
            }
            _ => Err(format!("{} must be a number", c.label)),
        },
        "enum" => match &v {
            Value::Text(s) if c.values.iter().any(|x| x == s) => Ok(v),
            _ => Err(format!("{} must be one of: {}", c.label, c.values.join(", "))),
        },
        "json" => match &v {
            Value::Text(s) if serde_json::from_str::<serde_json::Value>(s).is_ok() => Ok(v),
            _ => Err(format!("{} must be valid JSON", c.label)),
        },
        _ => Ok(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(kind: &str, values: &[&str]) -> ColumnDesc {
        ColumnDesc {
            kind: kind.into(),
            label: "x".into(),
            description: String::new(),
            values: values.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn catalog_is_valid() {
        for (db, tables) in catalog() {
            for (t, d) in tables {
                assert!(!d.description.is_empty(), "{db}.{t}: description");
                assert!(!d.screens.is_empty(), "{db}.{t}: screens");
                assert!(!d.group.is_empty(), "{db}.{t}: group");
                for s in &d.screens {
                    assert!(
                        s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_lowercase() || c == '/' || c == '-'),
                        "{db}.{t}: screen {s}"
                    );
                }
                for (c, cd) in &d.columns {
                    assert!(KINDS.contains(&cd.kind.as_str()), "{db}.{t}.{c}: unknown kind {}", cd.kind);
                    assert_eq!(cd.kind == "enum", !cd.values.is_empty(), "{db}.{t}.{c}: enum values");
                }
            }
        }
    }

    /// Every column of every real table has an entry, so a new column cannot be forgotten.
    #[test]
    fn every_column_of_every_table_is_described() {
        let store = crate::store::Store::memory();
        let inc = rusqlite::Connection::open_in_memory().unwrap();
        inc.execute_batch(crate::incidents::SCHEMA).unwrap();
        inc.execute_batch(crate::incidents::agent::SCHEMA).unwrap();
        inc.execute_batch(crate::incidents::strategy::SCHEMA).unwrap();
        inc.execute_batch(crate::incidents::policy::SCHEMA).unwrap();
        let runlog = rusqlite::Connection::open_in_memory().unwrap();
        runlog.execute_batch(crate::runlog::SCHEMA).unwrap();
        let mut missing = Vec::new();
        let db = store.db.lock().unwrap();
        for (name, c) in [("main", &*db), ("incidents", &inc), ("runlog", &runlog)] {
            let mut st =
                c.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").unwrap();
            let tables: Vec<String> = st.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
            for t in tables {
                let mut ci = c.prepare("SELECT name FROM pragma_table_info(?1)").unwrap();
                let cols: Vec<String> = ci.query_map([&t], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
                match table(name, &t) {
                    None => missing.push(format!("{name}.{t} (table)")),
                    Some(d) => missing
                        .extend(cols.iter().filter(|c| !d.columns.contains_key(*c)).map(|c| format!("{name}.{t}.{c}"))),
                }
            }
        }
        assert!(missing.is_empty(), "describe these in admin_db_schema.yaml: {missing:?}");
    }

    #[test]
    fn conversions_and_validation() {
        assert_eq!(check(&desc("bool", &[]), Value::Integer(1)), Ok(Value::Integer(1)));
        assert!(check(&desc("bool", &[]), Value::Integer(2)).is_err());
        assert_eq!(
            check(&desc("timestamp_ms", &[]), Value::Text("1700000000000".into())),
            Ok(Value::Integer(1_700_000_000_000))
        );
        assert!(check(&desc("integer", &[]), Value::Text("1.5".into())).is_err());
        assert_eq!(check(&desc("number", &[]), Value::Text("1.5".into())), Ok(Value::Real(1.5)));
        assert!(check(&desc("enum", &["a", "b"]), Value::Text("c".into())).is_err());
        assert!(check(&desc("enum", &["a", "b"]), Value::Text("a".into())).is_ok());
        assert!(check(&desc("json", &[]), Value::Text("{bad".into())).is_err());
        assert!(check(&desc("json", &[]), Value::Text("{\"a\":[1]}".into())).is_ok());
        assert_eq!(check(&desc("enum", &["a"]), Value::Null), Ok(Value::Null));
        assert!(
            !editable("secret", true) && !editable("readonly", false) && !editable("id", false) && editable("id", true)
        );
        assert_eq!(column("main", "nope", "n", "INTEGER").kind, "integer");
        assert_eq!(column("main", "book", "kind", "TEXT").values, ["book", "flow", "page"]);
        assert_eq!(column("main", "user", "password_hash", "TEXT").kind, "secret");
    }
}
