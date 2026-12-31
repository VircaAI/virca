// SPDX-License-Identifier: AGPL-3.0-only

//! Grouping rules and response rules are kept the same way: one record per rule, applied in
//! priority order (lowest first, ties by id), each with its own version and history, turned off
//! without losing its place, and counted (hits per day).
//!
//! - The catch-all (`when: {}`) stays last: it cannot be moved, turned off or deleted, only edited,
//!   and there is at most one. A new rule goes just above it.
//! - Priorities are kept 10 apart and renumbered on every reorder; people only see the order.
//! - Every change carries the version it was made against (a rule's own version, or the order
//!   version for a reorder): a stale one is refused with 409 and the current state.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};

/// Which rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Grouping,
    Response,
}

impl Kind {
    pub fn table(self) -> &'static str {
        match self {
            Kind::Grouping => "incident_grouping",
            Kind::Response => "incident_responses",
        }
    }

    /// For messages: "grouping rule" / "response rule".
    pub fn word(self) -> &'static str {
        match self {
            Kind::Grouping => "grouping rule",
            Kind::Response => "response rule",
        }
    }

    /// Audit actions are `<prefix>.create`, `.update`, `.reorder`, `.enable`, `.disable`, `.delete`.
    pub fn audit(self) -> &'static str {
        match self {
            Kind::Grouping => "incident.grouping",
            Kind::Response => "incident.response",
        }
    }

    fn order_key(self, owner: &str) -> String {
        if owner.is_empty() {
            format!("order_version:{}", self.table())
        } else {
            format!("order_version:{}:{owner}", self.table())
        }
    }
}

/// The tables of both kinds.
pub fn schema() -> String {
    [Kind::Grouping, Kind::Response]
        .iter()
        .map(|k| {
            let t = k.table();
            format!(
                "CREATE TABLE IF NOT EXISTS {t} (
  id          INTEGER PRIMARY KEY AUTOINCREMENT, -- never reused: history is kept by id
  name        TEXT NOT NULL UNIQUE,     -- unique across owners: it names the incidents
  owner       TEXT NOT NULL DEFAULT '', -- '' shared; else the webhook source whose own list it is in
  priority    INTEGER NOT NULL,         -- order within its owner's list
  enabled     INTEGER NOT NULL DEFAULT 1,
  spec        TEXT NOT NULL,             -- JSON
  version     INTEGER NOT NULL DEFAULT 1,
  note        TEXT NOT NULL DEFAULT '',  -- why it exists
  created_by  TEXT NOT NULL DEFAULT '',
  created_ms  INTEGER NOT NULL DEFAULT 0,
  updated_by  TEXT NOT NULL DEFAULT '',
  updated_ms  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS {t}_history (
  hid         INTEGER PRIMARY KEY,
  rule_id     INTEGER NOT NULL,
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  spec        TEXT NOT NULL,
  priority    INTEGER NOT NULL,
  enabled     INTEGER NOT NULL,
  note        TEXT NOT NULL DEFAULT '',
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL,
  action      TEXT NOT NULL              -- create | update | reorder | enable | disable | delete
);
CREATE INDEX IF NOT EXISTS {t}_history_rule ON {t}_history(rule_id, hid);
CREATE TABLE IF NOT EXISTS {t}_stats (
  rule_id     INTEGER NOT NULL,
  day         INTEGER NOT NULL,          -- UTC day start, ms
  hits        INTEGER NOT NULL DEFAULT 0,
  incidents   INTEGER NOT NULL DEFAULT 0,
  last_hit_ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (rule_id, day)
);
"
            )
        })
        .collect()
}

/// The starter rules of a new database: group every alert by host, and notify every incident.
const SEED_GROUPING: &str = r#"{"when": {}, "by": ["host"]}"#;
const SEED_RESPONSE: &str = r#"{"when": {}, "do": [{"notify": {}}]}"#;

/// Puts the starter catch-alls in place once (an empty table that was never seeded).
pub fn seed(db: &Connection) -> rusqlite::Result<()> {
    for (k, name, spec, note) in [
        (Kind::Grouping, "other", SEED_GROUPING, "every alert no other rule takes, one incident per host"),
        (Kind::Response, "default", SEED_RESPONSE, "every incident no other rule takes: notify"),
    ] {
        let key = format!("seeded:{}", k.table());
        let done: bool =
            db.query_row("SELECT COUNT(*) FROM incident_state WHERE key=?1", [&key], |r| r.get::<_, i64>(0))? > 0;
        if done {
            continue;
        }
        let n: i64 = db.query_row(&format!("SELECT COUNT(*) FROM {}", k.table()), [], |r| r.get(0))?;
        if n == 0 {
            let now = virca_proto::now_ms();
            db.execute(
                &format!(
                    "INSERT INTO {} (name, priority, enabled, spec, version, note, created_by, created_ms, updated_by, updated_ms)
                     VALUES (?1, 1, 1, ?2, 1, ?3, 'vserv', ?4, 'vserv', ?4)",
                    k.table()
                ),
                params![name, spec, note, now],
            )?;
            let id = db.last_insert_rowid();
            history(db, k, id, "create", "vserv", now)?;
        }
        db.execute("INSERT OR REPLACE INTO incident_state (key, value) VALUES (?1, '1')", [&key])?;
    }
    Ok(())
}

/// One rule as stored.
#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    /// "" for a shared rule; else the webhook source that owns it.
    pub owner: String,
    pub priority: i64,
    pub enabled: bool,
    pub spec: Value,
    pub version: i64,
    pub note: String,
    pub created_by: String,
    pub created_ms: i64,
    pub updated_by: String,
    pub updated_ms: i64,
}

impl Rule {
    /// `when: {}` (or no when) in the shared list: the catch-all. A source's own rule with an empty
    /// when only takes that source's alerts first; it is not the catch-all.
    pub fn catch_all(&self) -> bool {
        self.owner.is_empty() && is_catch_all(&self.spec)
    }
}

pub fn is_catch_all(spec: &Value) -> bool {
    match spec.get("when") {
        None | Some(Value::Null) => true,
        Some(Value::Object(m)) => m.is_empty(),
        _ => false,
    }
}

const COLS: &str =
    "id, name, priority, enabled, spec, version, note, created_by, created_ms, updated_by, updated_ms, owner";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Rule> {
    Ok(Rule {
        id: r.get(0)?,
        name: r.get(1)?,
        priority: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        spec: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or(Value::Null),
        version: r.get(5)?,
        note: r.get(6)?,
        created_by: r.get(7)?,
        created_ms: r.get(8)?,
        updated_by: r.get(9)?,
        updated_ms: r.get(10)?,
        owner: r.get(11)?,
    })
}

/// Every rule of a kind: the shared ones in the order they apply (the catch-all last), then each
/// source's own list in its order.
pub fn list(db: &Connection, k: Kind) -> rusqlite::Result<Vec<Rule>> {
    let mut q = db.prepare(&format!("SELECT {COLS} FROM {}", k.table()))?;
    let mut v: Vec<Rule> = q.query_map([], row)?.collect::<Result<_, _>>()?;
    v.sort_by(|a, b| (&a.owner, a.catch_all(), a.priority, a.id).cmp(&(&b.owner, b.catch_all(), b.priority, b.id)));
    Ok(v)
}

/// One owner's list ("" = the shared rules) in the order it applies.
pub fn list_owner(db: &Connection, k: Kind, owner: &str) -> rusqlite::Result<Vec<Rule>> {
    Ok(list(db, k)?.into_iter().filter(|r| r.owner == owner).collect())
}

/// How many rules each source owns.
pub fn owned_counts(db: &Connection, k: Kind) -> std::collections::HashMap<String, i64> {
    db.prepare(&format!("SELECT owner, COUNT(*) FROM {} WHERE owner<>'' GROUP BY owner", k.table()))
        .and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()))
        .unwrap_or_default()
}

pub fn get(db: &Connection, k: Kind, id: i64) -> rusqlite::Result<Option<Rule>> {
    db.query_row(&format!("SELECT {COLS} FROM {} WHERE id=?1", k.table()), [id], row).optional()
}

pub fn by_name(db: &Connection, k: Kind, name: &str) -> rusqlite::Result<Option<Rule>> {
    db.query_row(&format!("SELECT {COLS} FROM {} WHERE name=?1", k.table()), [name], row).optional()
}

/// The version of the shared order (bumped by every reorder, create and delete).
pub fn order_version(db: &Connection, k: Kind) -> i64 {
    order_version_of(db, k, "")
}

/// The version of one owner's order.
pub fn order_version_of(db: &Connection, k: Kind, owner: &str) -> i64 {
    db.query_row("SELECT value FROM incident_state WHERE key=?1", [k.order_key(owner)], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

fn bump_order(db: &Connection, k: Kind, owner: &str) -> rusqlite::Result<i64> {
    let v = order_version_of(db, k, owner) + 1;
    db.execute(
        "INSERT OR REPLACE INTO incident_state (key, value) VALUES (?1, ?2)",
        params![k.order_key(owner), v.to_string()],
    )?;
    Ok(v)
}

fn history(db: &Connection, k: Kind, id: i64, action: &str, by: &str, now: i64) -> rusqlite::Result<()> {
    let t = k.table();
    db.execute(
        &format!(
            "INSERT INTO {t}_history (rule_id, name, version, spec, priority, enabled, note, by, ms, action)
             SELECT id, name, version, spec, priority, enabled, note, ?2, ?3, ?4 FROM {t} WHERE id=?1"
        ),
        params![id, by, now, action],
    )?;
    Ok(())
}

/// Why a change was refused: the status to answer with and the message.
#[derive(Debug)]
pub enum Refused {
    NotFound(String),
    Conflict(String),
    Bad(String),
}

impl From<rusqlite::Error> for Refused {
    fn from(e: rusqlite::Error) -> Self {
        if e.to_string().contains("UNIQUE constraint failed") {
            return Refused::Conflict("a rule with this name exists".into());
        }
        Refused::Bad(e.to_string())
    }
}

/// Where a new rule goes in its list: above another rule (its id), or at a 1-based priority.
#[derive(Debug, Clone, Copy, Default)]
pub enum Place {
    /// Last in a source's list, just above the catch-all in the shared one.
    #[default]
    End,
    Before(i64),
    /// Position N; the rules from N on move down one. Past the end (or at the catch-all) means just
    /// above the catch-all.
    At(i64),
}

/// Adds a shared rule just above the catch-all, or where `place` says. A second catch-all is refused.
#[allow(clippy::too_many_arguments)]
pub fn create(
    db: &Connection,
    k: Kind,
    name: &str,
    spec: &Value,
    note: &str,
    place: Place,
    by: &str,
    now: i64,
) -> Result<Rule, Refused> {
    create_owned(db, k, "", name, spec, note, place, by, now)
}

/// Adds a rule to `owner`'s list ("" = shared): last in a source's list, just above the catch-all
/// in the shared one, or where `place` says. One transaction: the list is never seen half-numbered.
#[allow(clippy::too_many_arguments)]
pub fn create_owned(
    db: &Connection,
    k: Kind,
    owner: &str,
    name: &str,
    spec: &Value,
    note: &str,
    place: Place,
    by: &str,
    now: i64,
) -> Result<Rule, Refused> {
    atomically(db, |db| create_in(db, k, owner, name, spec, note, place, by, now))
}

/// Runs `f` in one transaction (or in the caller's, when one is open already: an import).
fn atomically<T>(db: &Connection, f: impl FnOnce(&Connection) -> Result<T, Refused>) -> Result<T, Refused> {
    if !db.is_autocommit() {
        return f(db);
    }
    let tx = db.unchecked_transaction()?;
    let v = f(&tx)?;
    tx.commit()?;
    Ok(v)
}

#[allow(clippy::too_many_arguments)]
fn create_in(
    db: &Connection,
    k: Kind,
    owner: &str,
    name: &str,
    spec: &Value,
    note: &str,
    place: Place,
    by: &str,
    now: i64,
) -> Result<Rule, Refused> {
    let rules = list_owner(db, k, owner)?;
    if owner.is_empty() && is_catch_all(spec) && rules.iter().any(Rule::catch_all) {
        return Err(Refused::Bad(format!(
            "there is a catch-all {} already (when: {{}}); edit it, or give this rule a when",
            k.word()
        )));
    }
    let t = k.table();
    db.execute(
        &format!(
            "INSERT INTO {t} (name, owner, priority, enabled, spec, version, note, created_by, created_ms, updated_by, updated_ms)
             VALUES (?1, ?6, 0, 1, ?2, 1, ?3, ?4, ?5, ?4, ?5)"
        ),
        params![name, spec.to_string(), note, by, now, owner],
    )?;
    let id = db.last_insert_rowid();
    // Its place: above `before`, at a priority, else just above the catch-all (or last).
    let mut order: Vec<i64> = rules.iter().filter(|r| !r.catch_all()).map(|r| r.id).collect();
    let at = match place {
        Place::End => order.len(),
        Place::Before(b) => order.iter().position(|x| *x == b).unwrap_or(order.len()),
        Place::At(n) => slot(n, order.len())?,
    };
    order.insert(at, id);
    order.extend(rules.iter().filter(|r| r.catch_all()).map(|r| r.id));
    if owner.is_empty() && is_catch_all(spec) {
        order.retain(|x| *x != id);
        order.push(id);
    }
    renumber(db, k, &order)?;
    bump_order(db, k, owner)?;
    history(db, k, id, "create", by, now)?;
    Ok(get(db, k, id)?.expect("just made"))
}

/// The 0-based slot for priority `n` among `len` movable rules (past the end: the last slot).
fn slot(n: i64, len: usize) -> Result<usize, Refused> {
    if n < 1 {
        return Err(Refused::Bad(format!("priority {n}: it starts at 1")));
    }
    Ok(((n - 1) as usize).min(len))
}

/// Gives the rules of one list the priorities 1, 2, 3, ... in `order` (dense: no gaps, no ties).
fn renumber(db: &Connection, k: Kind, order: &[i64]) -> rusqlite::Result<Vec<i64>> {
    let mut moved = Vec::new();
    for (i, id) in order.iter().enumerate() {
        let p = i as i64 + 1;
        let n =
            db.execute(&format!("UPDATE {} SET priority=?2 WHERE id=?1 AND priority<>?2", k.table()), params![id, p])?;
        if n > 0 {
            moved.push(*id);
        }
    }
    Ok(moved)
}

fn current(db: &Connection, k: Kind, id: i64, version: i64) -> Result<Rule, Refused> {
    let r = get(db, k, id)?.ok_or_else(|| Refused::NotFound(format!("no such {}", k.word())))?;
    if r.version != version {
        return Err(Refused::Conflict(format!(
            "{} {} changed meanwhile (now version {}, you edited {version}); reload it",
            k.word(),
            r.name,
            r.version
        )));
    }
    Ok(r)
}

/// Saves a new version of a rule. The catch-all stays a catch-all, and no other rule becomes one.
#[allow(clippy::too_many_arguments)]
pub fn update(
    db: &Connection,
    k: Kind,
    id: i64,
    version: i64,
    name: &str,
    spec: &Value,
    note: &str,
    by: &str,
    now: i64,
) -> Result<Rule, Refused> {
    let r = current(db, k, id, version)?;
    if r.catch_all() && !is_catch_all(spec) {
        return Err(Refused::Bad(format!("{} is the catch-all (when: {{}}): it keeps an empty when", r.name)));
    }
    if r.owner.is_empty() && !r.catch_all() && is_catch_all(spec) {
        return Err(Refused::Bad(format!("there is a catch-all {} already; give this rule a when", k.word())));
    }
    db.execute(
        &format!(
            "UPDATE {} SET name=?2, spec=?3, note=?4, version=version+1, updated_by=?5, updated_ms=?6 WHERE id=?1",
            k.table()
        ),
        params![id, name, spec.to_string(), note, by, now],
    )?;
    history(db, k, id, "update", by, now)?;
    Ok(get(db, k, id)?.expect("exists"))
}

/// Turns a rule on or off; it keeps its place. The catch-all stays on. The version counts changes of
/// the definition only: on/off is kept in the history as an enable/disable event, and `version` still
/// guards it (a stale reader is refused).
pub fn set_enabled(
    db: &Connection,
    k: Kind,
    id: i64,
    version: i64,
    on: bool,
    by: &str,
    now: i64,
) -> Result<Rule, Refused> {
    let r = current(db, k, id, version)?;
    if r.catch_all() && !on {
        return Err(Refused::Bad(format!("{} is the catch-all: it stays on (edit it instead)", r.name)));
    }
    db.execute(
        &format!("UPDATE {} SET enabled=?2, updated_by=?3, updated_ms=?4 WHERE id=?1", k.table()),
        params![id, on as i64, by, now],
    )?;
    history(db, k, id, if on { "enable" } else { "disable" }, by, now)?;
    Ok(get(db, k, id)?.expect("exists"))
}

/// Deletes a rule (never the catch-all). Its history and stats stay.
pub fn delete(db: &Connection, k: Kind, id: i64, version: i64, by: &str, now: i64) -> Result<Rule, Refused> {
    let r = current(db, k, id, version)?;
    if r.catch_all() {
        return Err(Refused::Bad(format!("{} is the catch-all: it cannot be deleted", r.name)));
    }
    atomically(db, |db| {
        history(db, k, id, "delete", by, now)?;
        db.execute(&format!("DELETE FROM {} WHERE id=?1", k.table()), [id])?;
        // The rules below move up one: the list stays 1, 2, 3, ...
        let rest: Vec<i64> = list_owner(db, k, &r.owner)?.iter().map(|x| x.id).collect();
        renumber(db, k, &rest)?;
        bump_order(db, k, &r.owner)?;
        Ok(())
    })?;
    Ok(r)
}

/// Sets the whole shared order at once: `ids` must be every rule, the catch-all last. Returns the
/// new order version and the rules whose priority changed.
pub fn reorder(
    db: &Connection,
    k: Kind,
    ids: &[i64],
    version: i64,
    by: &str,
    now: i64,
) -> Result<(i64, Vec<i64>), Refused> {
    reorder_owned(db, k, "", ids, version, by, now)
}

/// Sets the whole order of `owner`'s list ("" = shared) at once.
pub fn reorder_owned(
    db: &Connection,
    k: Kind,
    owner: &str,
    ids: &[i64],
    version: i64,
    by: &str,
    now: i64,
) -> Result<(i64, Vec<i64>), Refused> {
    let cur = order_version_of(db, k, owner);
    if cur != version {
        return Err(Refused::Conflict(format!(
            "the order of the {}s changed meanwhile (now version {cur}, you had {version}); reload it",
            k.word()
        )));
    }
    let rules = list_owner(db, k, owner)?;
    let mut want: Vec<i64> = ids.to_vec();
    want.sort_unstable();
    let mut have: Vec<i64> = rules.iter().map(|r| r.id).collect();
    have.sort_unstable();
    if want != have {
        return Err(Refused::Bad("ids must list every rule exactly once".into()));
    }
    if let Some(c) = rules.iter().find(|r| r.catch_all()) {
        if ids.last() != Some(&c.id) {
            return Err(Refused::Bad(format!("{} is the catch-all: it stays last", c.name)));
        }
    }
    let moved = renumber(db, k, ids)?;
    for id in &moved {
        history(db, k, *id, "reorder", by, now)?;
    }
    Ok((bump_order(db, k, owner)?, moved))
}

/// One rule whose priority a move changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shift {
    pub name: String,
    pub from: i64,
    pub to: i64,
}

/// Moves rule `id` to priority `n` in its own list (push-in): the rules between its old and new
/// place move by one, the list stays 1, 2, 3, ... Past the end or at the catch-all means just above
/// the catch-all; the catch-all itself never moves. `version` is the list's order version (a stale
/// one is refused). Returns the new order version and every rule whose priority changed, the moved
/// one first.
#[allow(clippy::too_many_arguments)]
pub fn move_to(
    db: &Connection,
    k: Kind,
    id: i64,
    n: i64,
    version: i64,
    by: &str,
    now: i64,
) -> Result<(i64, Vec<Shift>), Refused> {
    let r = get(db, k, id)?.ok_or_else(|| Refused::NotFound(format!("no such {}", k.word())))?;
    let cur = order_version_of(db, k, &r.owner);
    if cur != version {
        return Err(Refused::Conflict(format!(
            "the order of the {}s changed meanwhile (now version {cur}, you had {version}); reload it",
            k.word()
        )));
    }
    if r.catch_all() {
        return Err(Refused::Bad(format!("{} is the catch-all: it stays last", r.name)));
    }
    let rules = list_owner(db, k, &r.owner)?;
    let mut order: Vec<i64> = rules.iter().filter(|x| !x.catch_all() && x.id != id).map(|x| x.id).collect();
    order.insert(slot(n, order.len())?, id);
    order.extend(rules.iter().filter(|x| x.catch_all()).map(|x| x.id));
    let pos = |ids: &[i64], id: i64| ids.iter().position(|x| *x == id).map(|i| i as i64 + 1).unwrap_or(0);
    let old: Vec<i64> = rules.iter().map(|x| x.id).collect();
    let mut shifts: Vec<Shift> = rules
        .iter()
        .filter(|x| pos(&old, x.id) != pos(&order, x.id))
        .map(|x| Shift { name: x.name.clone(), from: pos(&old, x.id), to: pos(&order, x.id) })
        .collect();
    shifts.sort_by_key(|s| (s.name != r.name, s.to));
    if shifts.is_empty() {
        return Ok((cur, shifts));
    }
    let v = atomically(db, |db| {
        renumber(db, k, &order)?;
        for x in rules.iter().filter(|x| pos(&old, x.id) != pos(&order, x.id)) {
            history(db, k, x.id, if x.id == id { "move" } else { "reorder" }, by, now)?;
        }
        Ok(bump_order(db, k, &r.owner)?)
    })?;
    Ok((v, shifts))
}

/// A rule's 1-based place in its own list.
pub fn position(db: &Connection, k: Kind, r: &Rule) -> i64 {
    list_owner(db, k, &r.owner)
        .ok()
        .and_then(|l| l.iter().position(|x| x.id == r.id))
        .map(|i| i as i64 + 1)
        .unwrap_or(0)
}

/// "a 3→4, b 4→5": the rules a move changed, for the audit and the answer.
pub fn shifts_text(shifts: &[Shift]) -> String {
    shifts.iter().map(|s| format!("{} {}→{}", s.name, s.from, s.to)).collect::<Vec<_>>().join(", ")
}

/// A rule's versions, newest first (deleted rules keep theirs).
pub fn versions(db: &Connection, k: Kind, id: i64) -> rusqlite::Result<Vec<Value>> {
    let t = k.table();
    let mut q = db.prepare(&format!(
        "SELECT version, name, spec, priority, enabled, note, by, ms, action FROM {t}_history WHERE rule_id=?1 ORDER BY hid DESC LIMIT 200"
    ))?;
    let v = q
        .query_map([id], |r| {
            let spec = serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(Value::Null);
            Ok(json!({"version": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                "yaml": spec_yaml(k, &spec), "spec": spec,
                "priority": r.get::<_, i64>(3)?, "enabled": r.get::<_, i64>(4)? != 0, "note": r.get::<_, String>(5)?,
                "by": r.get::<_, String>(6)?, "ms": r.get::<_, i64>(7)?, "action": r.get::<_, String>(8)?}))
        })?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

/// The rule keywords and their order, shared with the Web UI's Format (which reads the same file).
const RULE_SCHEMA: &str = include_str!("../../../../web/src/features/settings/integrations/ruleSchema.json");

fn rule_schema() -> &'static Value {
    static S: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    S.get_or_init(|| serde_json::from_str(RULE_SCHEMA).expect("ruleSchema.json"))
}

/// Which definition a YAML text is: its schema at the top.
#[derive(Debug, Clone, Copy)]
pub enum SpecKind {
    Grouping,
    Response,
    Defaults,
}

impl From<Kind> for SpecKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Grouping => SpecKind::Grouping,
            Kind::Response => SpecKind::Response,
        }
    }
}

/// A definition as YAML (API, MCP, history) in the Web UI's one style: 2-space indent, lists at
/// column 0 under their key, maps and lists one entry per line (empty ones `{}` / `[]`), keys in schema
/// order (in a step: the kind's keys, then `if`, then `run_as`/`as`), other keys after as stored.
/// web/…/ruleYaml.fixtures.json pins the same text on both sides.
pub fn spec_yaml(kind: impl Into<SpecKind>, spec: &Value) -> String {
    let top = match kind.into() {
        SpecKind::Grouping => "grouping",
        SpecKind::Response => "responses",
        SpecKind::Defaults => "defaults",
    };
    let mut out = String::new();
    match spec {
        Value::Object(m) if !m.is_empty() => emit_map(m, Node::Keys(&rule_schema()[top], false), 0, &mut out),
        Value::Object(_) => out.push_str("{}\n"),
        other => out.push_str(&format!("{}\n", yaml_scalar(other, 0))),
    }
    out
}

/// What the schema says about a value.
#[derive(Clone, Copy)]
enum Node<'a> {
    /// A map with these keys (`true`: a step's action, where `if` and run_as/as go last).
    Keys(&'a Value, bool),
    Steps,
    Step,
    Free,
}

impl<'a> Node<'a> {
    fn of(v: Option<&'a Value>) -> Node<'a> {
        match v {
            Some(Value::String(s)) if s == "steps" => Node::Steps,
            Some(o @ Value::Object(_)) => Node::Keys(o, false),
            _ => Node::Free,
        }
    }

    fn order(&self) -> Vec<&'a str> {
        let keys =
            |v: &'a Value| v.as_object().map(|m| m.keys().map(String::as_str).collect::<Vec<_>>()).unwrap_or_default();
        match *self {
            Node::Keys(v, false) => keys(v),
            Node::Keys(v, true) => {
                let all = keys(v);
                let last = |k: &&str| *k == "run_as" || *k == "as";
                let mut o: Vec<&str> = all.iter().copied().filter(|k| !last(k)).collect();
                o.push("if");
                o.extend(all.iter().copied().filter(last));
                o
            }
            Node::Step => keys(&rule_schema()["step"]),
            _ => vec![],
        }
    }

    fn child(&self, k: &str) -> Node<'a> {
        match *self {
            Node::Keys(v, _) => Node::of(v.get(k)),
            Node::Step if k == "if" => Node::Free,
            Node::Step => match rule_schema()["step"].get(k) {
                Some(o @ Value::Object(_)) => Node::Keys(o, true),
                _ => Node::Free,
            },
            _ => Node::Free,
        }
    }
}

fn emit_map(m: &serde_json::Map<String, Value>, node: Node, pad: usize, out: &mut String) {
    let order = node.order();
    let rank = |k: &str| order.iter().position(|o| *o == k).unwrap_or(order.len());
    let mut keys: Vec<(usize, usize, &String)> = m.keys().enumerate().map(|(i, k)| (rank(k), i, k)).collect();
    keys.sort();
    for (_, _, k) in keys {
        let v = &m[k];
        let key = yaml_scalar(&Value::String(k.clone()), pad);
        let child = node.child(k);
        match v {
            Value::Object(c) if !c.is_empty() => {
                out.push_str(&format!("{:pad$}{key}:\n", ""));
                emit_map(c, child, pad + 2, out);
            }
            Value::Array(a) if !a.is_empty() => {
                out.push_str(&format!("{:pad$}{key}:\n", ""));
                emit_seq(a, child, pad, out);
            }
            _ => out.push_str(&format!("{:pad$}{key}: {}\n", "", yaml_scalar(v, pad))),
        }
    }
}

fn emit_seq(a: &[Value], node: Node, pad: usize, out: &mut String) {
    let item = if matches!(node, Node::Steps) { Node::Step } else { Node::Free };
    for v in a {
        let mut s = String::new();
        match v {
            Value::Object(c) if !c.is_empty() => emit_map(c, item, pad + 2, &mut s),
            Value::Array(x) if !x.is_empty() => emit_seq(x, Node::Free, pad + 2, &mut s),
            _ => s = format!("{:w$}{}\n", "", yaml_scalar(v, pad), w = pad + 2),
        }
        // The first line's indent becomes "- ".
        out.push_str(&format!("{:pad$}- ", ""));
        out.push_str(&s[pad + 2..]);
    }
}

/// One value as YAML (serde_yaml's quoting; a multi-line string as a block indented under `pad`).
fn yaml_scalar(v: &Value, pad: usize) -> String {
    match v {
        Value::Object(_) => "{}".into(),
        Value::Array(_) => "[]".into(),
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let y = serde_yaml::to_string(s).unwrap_or_else(|_| format!("{s:?}\n"));
            let mut lines = y.trim_end_matches('\n').lines();
            let first = lines.next().unwrap_or("").to_string();
            lines.fold(first, |acc, l| format!("{acc}\n{:pad$}{l}", ""))
        }
    }
}

/// The spec a rule had at `version`.
pub fn spec_at(db: &Connection, k: Kind, id: i64, version: i64) -> rusqlite::Result<Option<(String, Value)>> {
    db.query_row(
        &format!(
            "SELECT name, spec FROM {}_history WHERE rule_id=?1 AND version=?2 ORDER BY hid DESC LIMIT 1",
            k.table()
        ),
        params![id, version],
        |r| Ok((r.get::<_, String>(0)?, serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or(Value::Null))),
    )
    .optional()
}

const DAY: i64 = 86_400_000;

/// Counts one hit (and one new incident when `made`) for a rule today.
pub fn count_hit(db: &Connection, k: Kind, id: i64, made: bool, now: i64) {
    // A source's group_default is no record (id 0): nothing to count.
    if id <= 0 {
        return;
    }
    let day = now - now.rem_euclid(DAY);
    let _ = db.execute(
        &format!(
            "INSERT INTO {}_stats (rule_id, day, hits, incidents, last_hit_ms) VALUES (?1, ?2, 1, ?3, ?4)
             ON CONFLICT(rule_id, day) DO UPDATE SET hits=hits+1, incidents=incidents+?3, last_hit_ms=MAX(last_hit_ms, ?4)",
            k.table()
        ),
        params![id, day, made as i64, now],
    );
}

/// Per rule: hits and incidents over 7 and 30 days, and the last hit.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub hits_7d: i64,
    pub incidents_7d: i64,
    pub hits_30d: i64,
    pub incidents_30d: i64,
    pub last_hit_ms: i64,
}

pub fn stats(db: &Connection, k: Kind, now: i64) -> std::collections::HashMap<i64, Stats> {
    let mut out = std::collections::HashMap::new();
    let Ok(mut q) = db.prepare(&format!(
        "SELECT rule_id, SUM(CASE WHEN day >= ?1 THEN hits ELSE 0 END), SUM(CASE WHEN day >= ?1 THEN incidents ELSE 0 END),
                SUM(hits), SUM(incidents), MAX(last_hit_ms)
         FROM {}_stats WHERE day >= ?2 GROUP BY rule_id",
        k.table()
    )) else {
        return out;
    };
    let today = now - now.rem_euclid(DAY);
    let rows = q.query_map(params![today - 6 * DAY, today - 29 * DAY], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            Stats {
                hits_7d: r.get(1)?,
                incidents_7d: r.get(2)?,
                hits_30d: r.get(3)?,
                incidents_30d: r.get(4)?,
                last_hit_ms: r.get(5)?,
            },
        ))
    });
    if let Ok(rows) = rows {
        for (id, s) in rows.flatten() {
            out.insert(id, s);
        }
    }
    out
}

/// Drops day counts older than 31 days.
pub fn purge_stats(db: &Connection, now: i64) {
    for k in [Kind::Grouping, Kind::Response] {
        let _ = db.execute(&format!("DELETE FROM {}_stats WHERE day < ?1", k.table()), [now - 31 * DAY]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE incident_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);").unwrap();
        db.execute_batch(&schema()).unwrap();
        seed(&db).unwrap();
        db
    }

    fn names(db: &Connection) -> Vec<String> {
        list(db, Kind::Grouping).unwrap().into_iter().map(|r| r.name).collect()
    }

    #[test]
    fn new_rules_go_above_the_catch_all_which_stays_last() {
        let db = db();
        assert_eq!(names(&db), ["other"]);
        let a =
            create(&db, Kind::Grouping, "disk", &json!({"when": {"name": "Disk*"}}), "", Place::End, "kim", 1).unwrap();
        let b = create(&db, Kind::Grouping, "web", &json!({"when": {"action_group": "web"}}), "", Place::End, "kim", 2)
            .unwrap();
        assert_eq!(names(&db), ["disk", "web", "other"]);
        // Above another rule.
        create(&db, Kind::Grouping, "db", &json!({"when": {"action_group": "db"}}), "", Place::Before(a.id), "kim", 3)
            .unwrap();
        assert_eq!(names(&db), ["db", "disk", "web", "other"]);
        let pr: Vec<i64> = list(&db, Kind::Grouping).unwrap().iter().map(|r| r.priority).collect();
        assert_eq!(pr, [1, 2, 3, 4], "1, 2, 3, ...: dense");
        // A second catch-all is refused; the catch-all is not deleted, moved or turned off.
        assert!(matches!(
            create(&db, Kind::Grouping, "all", &json!({"when": {}}), "", Place::End, "kim", 4),
            Err(Refused::Bad(_))
        ));
        let other = by_name(&db, Kind::Grouping, "other").unwrap().unwrap();
        assert!(matches!(delete(&db, Kind::Grouping, other.id, other.version, "kim", 5), Err(Refused::Bad(_))));
        assert!(matches!(
            set_enabled(&db, Kind::Grouping, other.id, other.version, false, "kim", 5),
            Err(Refused::Bad(_))
        ));
        let ids: Vec<i64> = list(&db, Kind::Grouping).unwrap().iter().map(|r| r.id).collect();
        let v = order_version(&db, Kind::Grouping);
        let wrong = [other.id, ids[0], ids[1], ids[2]];
        assert!(
            matches!(reorder(&db, Kind::Grouping, &wrong, v, "kim", 6), Err(Refused::Bad(m)) if m.contains("stays last"))
        );
        // A whole new order; a stale order version is refused.
        let new = [b.id, a.id, ids[0], other.id];
        let (v2, moved) = reorder(&db, Kind::Grouping, &new, v, "kim", 6).unwrap();
        assert_eq!(names(&db), ["web", "disk", "db", "other"]);
        assert_eq!(moved.len(), 2, "only rules whose place changed");
        assert!(matches!(reorder(&db, Kind::Grouping, &new, v, "kim", 7), Err(Refused::Conflict(_))));
        assert!(matches!(reorder(&db, Kind::Grouping, &new[..3], v2, "kim", 7), Err(Refused::Bad(_))));
    }

    #[test]
    fn versions_conflicts_history_and_stats() {
        let db = db();
        let a = create(
            &db,
            Kind::Response,
            "disk",
            &json!({"when": {"incident": "disk"}, "do": [{"record": {}}]}),
            "why",
            Place::End,
            "kim",
            1,
        )
        .unwrap();
        let a2 = update(
            &db,
            Kind::Response,
            a.id,
            1,
            "disk",
            &json!({"when": {"incident": "disk-*"}, "do": [{"record": {}}]}),
            "",
            "lee",
            2,
        )
        .unwrap();
        assert_eq!(a2.version, 2);
        assert!(matches!(
            update(&db, Kind::Response, a.id, 1, "disk", &json!({"when": {"incident": "x"}}), "", "kim", 3),
            Err(Refused::Conflict(m)) if m.contains("now version 2")
        ));
        // On/off keeps the version (it is an event in the history, not a new definition).
        let off = set_enabled(&db, Kind::Response, a.id, 2, false, "kim", 4).unwrap();
        assert!(!off.enabled && off.version == 2);
        let h = versions(&db, Kind::Response, a.id).unwrap();
        assert_eq!(
            h.iter().map(|x| x["action"].as_str().unwrap()).collect::<Vec<_>>(),
            ["disable", "update", "create"]
        );
        assert_eq!(spec_at(&db, Kind::Response, a.id, 1).unwrap().unwrap().1["when"]["incident"], "disk");
        // A rule cannot turn into a second catch-all.
        assert!(matches!(
            update(&db, Kind::Response, a.id, 2, "disk", &json!({"when": {}}), "", "kim", 5),
            Err(Refused::Bad(_))
        ));
        count_hit(&db, Kind::Grouping, 7, true, 10 * DAY + 5);
        count_hit(&db, Kind::Grouping, 7, false, 10 * DAY + 9);
        let s = stats(&db, Kind::Grouping, 10 * DAY + 10);
        assert_eq!((s[&7].hits_7d, s[&7].incidents_7d, s[&7].last_hit_ms), (2, 1, 10 * DAY + 9));
        assert!(stats(&db, Kind::Grouping, 50 * DAY).is_empty(), "older than 30 days");
        // Deleted: gone from the list, its history kept.
        let d = delete(&db, Kind::Response, a.id, 2, "kim", 6).unwrap();
        assert_eq!(d.name, "disk");
        assert!(get(&db, Kind::Response, a.id).unwrap().is_none());
        assert_eq!(versions(&db, Kind::Response, a.id).unwrap()[0]["action"], "delete");
    }

    #[test]
    fn a_definition_is_written_as_the_web_format_writes_it() {
        let raw = include_str!("../../../../web/src/features/settings/integrations/ruleYaml.fixtures.json");
        let fixtures: Vec<Value> = serde_json::from_str(raw).unwrap();
        assert!(fixtures.len() >= 5);
        for f in &fixtures {
            let kind = match f["kind"].as_str().unwrap() {
                "grouping" => SpecKind::Grouping,
                "responses" => SpecKind::Response,
                _ => SpecKind::Defaults,
            };
            assert_eq!(spec_yaml(kind, &f["spec"]), f["yaml"].as_str().unwrap(), "{}", f["name"]);
        }
    }

    /// The keys a struct accepts, from serde's unknown-field message.
    fn accepted<T: serde::de::DeserializeOwned>() -> Vec<String> {
        let e =
            serde_json::from_value::<T>(json!({"zz_not_a_key": 1})).err().map(|e| e.to_string()).unwrap_or_default();
        let after = e.split_once("expected").map(|x| x.1).unwrap_or_else(|| panic!("no key list in {e}"));
        let mut keys: Vec<String> = after.split('`').skip(1).step_by(2).map(String::from).collect();
        keys.sort();
        keys
    }

    fn schema_keys(path: &[&str]) -> Vec<String> {
        let mut v = rule_schema();
        for p in path {
            v = &v[*p];
        }
        let mut keys: Vec<String> = v.as_object().unwrap_or_else(|| panic!("{path:?}")).keys().cloned().collect();
        keys.sort();
        keys
    }

    #[test]
    fn the_format_schema_has_the_keys_the_server_accepts() {
        use virca_incident::{grouping as g, response as r};
        let cases: Vec<(&[&str], Vec<String>)> = vec![
            (&["responses"], accepted::<r::Spec>()),
            (&["responses", "when"], accepted::<r::IncidentWhen>()),
            (&["responses", "when", "severity"], accepted::<r::AtLeastSeverity>()),
            (&["responses", "when", "count"], accepted::<r::AtLeastCount>()),
            (&["responses", "when", "time"], accepted::<r::TimeRange>()),
            (&["responses", "on"], accepted::<r::On>()),
            (&["responses", "notify"], accepted::<r::NotifyAction>()),
            (&["defaults"], accepted::<r::Defaults>()),
            (&["defaults", "notify"], accepted::<r::NotifyAction>()),
            (&["step"], accepted::<r::Step>()),
            (&["step", "book"], accepted::<r::BookStep>()),
            (&["step", "flow"], accepted::<r::FlowStep>()),
            (&["step", "ai"], accepted::<r::AiStep>()),
            (&["step", "ask"], accepted::<r::AskStep>()),
            (&["step", "notify"], accepted::<r::NotifyAction>()),
            (&["step", "close"], accepted::<r::CloseStep>()),
            (&["grouping"], accepted::<g::Spec>()),
            (&["grouping", "when"], accepted::<g::AlertWhen>()),
            (&["grouping", "time"], accepted::<g::Time>()),
            (&["grouping", "open"], accepted::<g::Open>()),
        ];
        for (path, server) in cases {
            assert_eq!(schema_keys(path), server, "ruleSchema.json {path:?}");
        }
        let mut kinds: Vec<String> = r::STEP_KINDS.iter().map(|s| s.to_string()).collect();
        kinds.push("if".into());
        kinds.sort();
        assert_eq!(schema_keys(&["step"]), kinds);
        let outcomes: Vec<String> = r::OUTCOMES.iter().map(|o| o.as_str().to_string()).collect();
        assert_eq!(rule_schema()["responses"]["on"].as_object().unwrap().keys().cloned().collect::<Vec<_>>(), outcomes);
        // record takes no keys of its own.
        assert_eq!(schema_keys(&["step", "record"]), Vec::<String>::new());
    }

    #[test]
    fn a_new_rule_never_takes_a_deleted_rule_s_id_or_history() {
        let db = db();
        let a = create(&db, Kind::Grouping, "a", &json!({"when": {"source": "x"}}), "", Place::End, "t", 1).unwrap();
        delete(&db, Kind::Grouping, a.id, a.version, "t", 2).unwrap();
        let b = create(&db, Kind::Grouping, "b", &json!({"when": {"source": "y"}}), "", Place::End, "t", 3).unwrap();
        assert_ne!(a.id, b.id);
        let h: Vec<String> = versions(&db, Kind::Grouping, b.id)
            .unwrap()
            .iter()
            .map(|v| v["action"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(h, ["create"]);
    }

    #[test]
    fn the_starters_are_dated_when_seeded_so_they_are_not_flagged_unused() {
        let db = db();
        let other = list(&db, Kind::Grouping).unwrap().into_iter().find(|r| r.name == "other").unwrap();
        assert!(virca_proto::now_ms() - other.created_ms < 60_000, "{}", other.created_ms);
    }
}
