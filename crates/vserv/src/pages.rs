// SPDX-License-Identifier: AGPL-3.0-only

//! ActionPage (`.page`) reports on VSERV: templates (book table, kind = page), runs (page_run
//! table + `<data>/actions/page/<pg_exid>.md`), the run pool and the HTTP API.
//!
//! A page reads only: it calls `query` over VSERV's records with the requester's permissions as
//! they are when the run starts, so it needs no approval. Anyone with `view` sees every result.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use actionbook::page::{self, CompiledPage, PageIssue, PageRunOptions, PageServer, Tz};
use actionbook::{Script, Value};
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Map, Value as J};
use virca_proto::now_ms;

use crate::api::{err, ApiError, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::page_query;
use crate::registry::State;

pub const KIND: &str = "page";
/// Templates installed from the VIRCA library are saved by this author.
pub const LIBRARY_AUTHOR: &str = "library";
pub const MAX_QUERIES: usize = 50;
pub const MAX_TOTAL_ROWS: usize = 100_000;
/// page.max.concurrent: default and the highest allowed value.
pub const DEFAULT_MAX_PAGES: usize = 4;
pub const MAX_PAGES_CEILING: usize = 64;
/// page.max.per_user: how many page runs one requester may have running at once (at most
/// page.max.concurrent).
pub const DEFAULT_MAX_PAGES_PER_USER: usize = 2;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS page_run (
  pg_exid     TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  title       TEXT NOT NULL DEFAULT '',
  params      TEXT NOT NULL DEFAULT '{}',
  requester   TEXT NOT NULL,
  via         TEXT NOT NULL,              -- web | mcp
  status      TEXT NOT NULL,              -- running | completed | failed | canceled | timeout
  created_ms  INTEGER NOT NULL,
  ended_ms    INTEGER NOT NULL DEFAULT 0,
  bytes       INTEGER NOT NULL DEFAULT 0,
  sources     TEXT NOT NULL DEFAULT '[]', -- every query: {source, opts, rows, truncated, filtered, ms, error?}
  error       TEXT NOT NULL DEFAULT '',
  error_line  INTEGER NOT NULL DEFAULT 0,
  error_col   INTEGER NOT NULL DEFAULT 0,
  log         TEXT NOT NULL DEFAULT '[]'  -- log() / info() / warn() / fatal() lines
);
CREATE INDEX IF NOT EXISTS page_run_created ON page_run(created_ms);
";

// ---- pool --------------------------------------------------------------------------------------

// Page runs hold a thread from start to end (the interpreter is synchronous), so they get their own
// small runtime, like flow runs.
static PAGE_POOL: OnceLock<(tokio::runtime::Runtime, usize)> = OnceLock::new();
static PAGES_RUNNING: AtomicUsize = AtomicUsize::new(0);
static PAGES_PER_USER: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_PAGES_PER_USER);
static CANCELS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();

/// Sets page.max.concurrent and page.max.per_user and builds the page thread pool. Called once at
/// start.
pub fn init_pool(max: usize, per_user: usize) -> anyhow::Result<()> {
    let max = max.clamp(1, MAX_PAGES_CEILING);
    PAGES_PER_USER.store(per_user.clamp(1, max), Ordering::SeqCst);
    if PAGE_POOL.get().is_none() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(max)
            .thread_name("vserv-page")
            .enable_all()
            .build()?;
        let _ = PAGE_POOL.set((rt, max));
    }
    Ok(())
}

fn pool() -> &'static (tokio::runtime::Runtime, usize) {
    if PAGE_POOL.get().is_none() {
        let _ = init_pool(DEFAULT_MAX_PAGES, DEFAULT_MAX_PAGES_PER_USER);
    }
    PAGE_POOL.get().expect("page pool")
}

fn cancels() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    CANCELS.get_or_init(Default::default)
}

struct Slot;

impl Drop for Slot {
    fn drop(&mut self) {
        PAGES_RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

#[allow(deprecated)]
fn take_slot() -> Option<Slot> {
    let max = pool().1;
    PAGES_RUNNING.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| (v < max).then_some(v + 1)).ok().map(|_| Slot)
}

// ---- templates ---------------------------------------------------------------------------------

/// A template checked the way it is saved: compile, functions allowed in pages, literal query
/// sources and options. Positions are template positions.
pub struct Checked {
    pub errors: Vec<PageIssue>,
    pub warnings: Vec<PageIssue>,
    pub page: Option<CompiledPage>,
    pub script: Option<Script>,
}

pub fn check(content: &str, file_name: Option<&str>) -> Checked {
    let v = page::validate(content, file_name);
    let mut errors = v.errors;
    if let (Some(p), Some(sc)) = (&v.page, &v.script) {
        for cs in sc.call_sites("query") {
            for m in page_query::check_literal(&cs.args) {
                errors.push(p.to_page(cs.line, cs.col, m));
            }
        }
        errors.sort_by_key(|e| (e.line, e.col));
    }
    Checked { errors, warnings: v.warnings, page: v.page, script: v.script }
}

fn issues(v: &[PageIssue]) -> J {
    J::Array(v.iter().map(|e| json!({"line": e.line, "col": e.col, "message": e.message})).collect())
}

fn params_json(p: &[page::PageParam]) -> J {
    J::Array(
        p.iter()
            .map(|p| {
                json!({"name": p.name, "type": p.r#type, "default": p.default, "required": p.required, "min": p.min,
                       "max": p.max, "label": p.label, "options": p.options})
            })
            .collect(),
    )
}

fn page_json(b: &crate::repo::Book, with_content: bool) -> J {
    let compiled = page::compile(&b.content, Some(&format!("{}.page", b.name))).ok();
    let meta = compiled.as_ref().map(|c| &c.meta);
    let mut v = json!({
        "name": b.name, "version": b.version,
        "title": meta.map(|m| m.action_title().to_string()).unwrap_or_else(|| b.name.clone()),
        "description": meta.map(|m| m.description.clone()).unwrap_or_default(),
        "params": meta.map(|m| params_json(&m.params)).unwrap_or(json!([])),
        "tags": meta.map(|m| json!(m.tags)).unwrap_or(json!([])),
        "valid": b.valid, "last_error": b.last_error, "official": b.created_by == LIBRARY_AUTHOR,
        "updated_ms": b.created_ms, "updated_by": b.created_by,
    });
    if with_content {
        v["content"] = json!(b.content);
    }
    v
}

pub fn list(s: &State, p: &Principal) -> ApiResult<J> {
    p.need("page.view")?;
    let mut out = Vec::new();
    for b in s.store.books(KIND)? {
        if let Some(full) = s.store.book(KIND, &b.name, None)? {
            out.push(page_json(&full, false));
        }
    }
    Ok(J::Array(out))
}

pub fn get_one(s: &State, p: &Principal, name: &str) -> ApiResult<J> {
    p.need("page.view")?;
    let b = s.store.book(KIND, name, None)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no page {name}")))?;
    Ok(page_json(&b, true))
}

/// Why a save was refused.
pub enum SaveError {
    Invalid(Vec<PageIssue>),
    Api(ApiError),
}

impl From<ApiError> for SaveError {
    fn from(e: ApiError) -> Self {
        SaveError::Api(e)
    }
}

impl From<anyhow::Error> for SaveError {
    fn from(e: anyhow::Error) -> Self {
        SaveError::Api(e.into())
    }
}

impl SaveError {
    /// One message (MCP).
    pub fn api(self) -> ApiError {
        match self {
            SaveError::Api(e) => e,
            SaveError::Invalid(v) => err(
                StatusCode::BAD_REQUEST,
                format!("invalid page: {}", v.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")),
            ),
        }
    }
}

impl IntoResponse for SaveError {
    fn into_response(self) -> Response {
        match self {
            SaveError::Api(e) => e.into_response(),
            SaveError::Invalid(v) => {
                (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid page", "errors": issues(&v)}))).into_response()
            }
        }
    }
}

/// Saves a new version under `name` (there is no `@name` header); official pages are kept as shipped.
pub fn save(s: &State, p: &Principal, name: &str, content: &str) -> Result<J, SaveError> {
    p.need("page.write")?;
    if !page::valid_name(name) {
        return Err(err(StatusCode::BAD_REQUEST, "name must be 1-64 chars of a-z 0-9 _ and not new or run").into());
    }
    if let Some(b) = s.store.book(KIND, name, None)? {
        if b.created_by == LIBRARY_AUTHOR {
            return Err(err(StatusCode::CONFLICT, "official page: save a copy under another name").into());
        }
    }
    let c = check(content, Some(&format!("{name}.page")));
    let errors = c.errors;
    if !errors.is_empty() {
        return Err(SaveError::Invalid(errors));
    }
    let meta = &c.page.as_ref().expect("checked page").meta;
    let version = store_version(s, name, content, meta, &p.who())?;
    Ok(json!({"name": name, "version": version, "warnings": issues(&c.warnings)}))
}

fn store_version(s: &State, name: &str, content: &str, meta: &page::PageMeta, by: &str) -> anyhow::Result<i64> {
    let version = s.store.add_book(
        &crate::repo::NewBook {
            kind: KIND,
            name,
            content,
            sha256: &virca_proto::sign::sha256_hex(content.as_bytes()),
            title: meta.action_title(),
            description: &meta.description,
            severity: "none",
            valid: true,
            last_error: "",
            by,
        },
        now_ms(),
    )?;
    s.store.audit(by, "page.save", name, &format!("v{version}"), now_ms());
    Ok(version)
}

pub fn delete(s: &State, p: &Principal, name: &str) -> ApiResult<J> {
    p.need("page.delete")?;
    let b = s.store.book(KIND, name, None)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no page {name}")))?;
    if b.created_by == LIBRARY_AUTHOR {
        return Err(err(StatusCode::CONFLICT, "official pages ship with VIRCA and cannot be deleted"));
    }
    s.store.delete_book(KIND, name)?;
    s.store.audit(&p.who(), "page.delete", name, "", now_ms());
    Ok(json!({"deleted": true}))
}

pub fn validate(content: &str) -> J {
    let c = check(content, None);
    json!({
        "ok": c.errors.is_empty(),
        "errors": issues(&c.errors),
        "warnings": issues(&c.warnings),
        "params": c.page.as_ref().map(|p| params_json(&p.meta.params)).unwrap_or(json!([])),
    })
}

/// Saves the library's pages as official templates: new ones, and newer content of the ones the
/// library saved before. A page someone saved under the same name is left alone.
pub fn install_library(s: &State) -> anyhow::Result<usize> {
    let mut n = 0;
    for (name, content) in &crate::library::Library::load().pages {
        let sha = virca_proto::sign::sha256_hex(content.as_bytes());
        match s.store.book(KIND, name, None)? {
            Some(b) if b.created_by != LIBRARY_AUTHOR || b.sha256 == sha => continue,
            _ => {}
        }
        let c = check(content, Some(&format!("{name}.page")));
        let Some(pg) = c.page.filter(|_| c.errors.is_empty()) else {
            tracing::warn!(target: "page", page = %name, "library page is invalid: {:?}", c.errors);
            continue;
        };
        store_version(s, name, content, &pg.meta, LIBRARY_AUTHOR)?;
        n += 1;
    }
    Ok(n)
}

// ---- runs --------------------------------------------------------------------------------------

/// Run inputs as text: strings as they are, other values as JSON.
fn text_params(v: &Map<String, J>) -> BTreeMap<String, String> {
    v.iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| (k.clone(), if let J::String(s) = v { s.clone() } else { v.to_string() }))
        .collect()
}

/// What a page run may call on VSERV.
struct Server {
    state: Arc<State>,
    perms: crate::perms::Perms,
    cancel: Arc<AtomicBool>,
    calls: Mutex<Vec<J>>,
    rows: AtomicUsize,
}

impl Server {
    fn query(&self, args: &[Value]) -> Result<Value, String> {
        if self.calls.lock().unwrap().len() >= MAX_QUERIES {
            return Err(format!("query: at most {MAX_QUERIES} queries per page"));
        }
        let source = match args.first() {
            Some(Value::String(s)) => s.clone(),
            _ => return Err("query: the first argument is the source name, e.g. query(\"book/runs\")".into()),
        };
        let opts = match args.get(1) {
            None | Some(Value::Null) => Map::new(),
            Some(v @ Value::Struct(_)) => v.to_json().as_object().cloned().unwrap_or_default(),
            Some(_) => return Err(format!("query(\"{source}\"): opts must be a struct")),
        };
        let started = Instant::now();
        let ctx = page_query::Ctx { state: &self.state, perms: &self.perms, now_ms: now_ms(), tz: Tz::Local };
        let res = page_query::run(&ctx, &source, &opts);
        let ms = started.elapsed().as_millis() as u64;
        let mut rec =
            json!({"source": source, "opts": J::Object(opts), "rows": 0, "truncated": false, "filtered": 0, "ms": ms});
        let out = match res {
            Ok(mut o) => {
                let used = self.rows.load(Ordering::SeqCst);
                let left = MAX_TOTAL_ROWS.saturating_sub(used);
                if o.rows.len() > left {
                    o.rows.truncate(left);
                    o.truncated = true;
                }
                self.rows.fetch_add(o.rows.len(), Ordering::SeqCst);
                rec["rows"] = json!(o.rows.len());
                rec["truncated"] = json!(o.truncated);
                rec["filtered"] = json!(o.filtered);
                Ok(Value::from_json(&J::Array(o.rows)))
            }
            Err(e) => {
                rec["error"] = json!(e);
                Err(format!("query(\"{source}\"): {e}"))
            }
        };
        self.calls.lock().unwrap().push(rec);
        out
    }
}

impl PageServer for Server {
    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value, String>> {
        (name == "query").then(|| self.query(args))
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// Starts a run of the latest version of `name` in the background; returns its pg_exid.
pub fn start(s: &Arc<State>, p: &Principal, name: &str, params: &Map<String, J>, via: &str) -> ApiResult<String> {
    p.need("page.run")?;
    let b = s.store.book(KIND, name, None)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no page {name}")))?;
    let c = check(&b.content, Some(&format!("{name}.page")));
    let (Some(pg), Some(script), true) = (c.page, c.script, c.errors.is_empty()) else {
        let msg = c.errors.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
        return Err(err(StatusCode::BAD_REQUEST, format!("page {name} is not valid: {msg}")));
    };
    let inputs = text_params(params);
    for prm in &pg.meta.params {
        prm.convert(inputs.get(&prm.name).map(String::as_str)).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    }
    let slot = take_slot().ok_or_else(|| {
        err(
            StatusCode::TOO_MANY_REQUESTS,
            format!("max_pages_exceeded: VSERV is already running {} page runs (page.max.concurrent)", pool().1),
        )
    })?;
    let pg_exid = crate::ids::new_run_id();
    let who = p.who();
    {
        let db = s.store.db.lock().unwrap();
        // One requester may not take every slot: counted and recorded under the same lock.
        let per_user = PAGES_PER_USER.load(Ordering::SeqCst);
        let mine: i64 = db
            .query_row("SELECT COUNT(*) FROM page_run WHERE requester=?1 AND status='running'", [&who], |r| r.get(0))
            .map_err(anyhow::Error::from)?;
        if mine as usize >= per_user {
            return Err(err(
                StatusCode::TOO_MANY_REQUESTS,
                format!("max_pages_per_user_exceeded: you already have {mine} page runs running (page.max.per_user = {per_user})"),
            ));
        }
        db.execute(
            "INSERT INTO page_run (pg_exid, name, version, sha256, title, params, requester, via, status, created_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'running',?9)",
            params![
                pg_exid,
                name,
                b.version,
                b.sha256,
                pg.meta.action_title(),
                json!(inputs).to_string(),
                who,
                via,
                now_ms()
            ],
        )
        .map_err(anyhow::Error::from)?;
    }
    s.store.audit(&who, "page.run", &pg_exid, name, now_ms());
    let cancel = Arc::new(AtomicBool::new(false));
    cancels().lock().unwrap().insert(pg_exid.clone(), cancel.clone());
    let server = Server {
        state: s.clone(),
        perms: p.perms.clone(),
        cancel,
        calls: Mutex::new(vec![]),
        rows: AtomicUsize::new(0),
    };
    let id = pg_exid.clone();
    let state = s.clone();
    pool().0.spawn_blocking(move || {
        let _slot = slot;
        run_to_end(&state, &id, &pg, &script, &inputs, server);
    });
    Ok(pg_exid)
}

fn run_to_end(
    s: &State,
    pg_exid: &str,
    pg: &CompiledPage,
    script: &Script,
    inputs: &BTreeMap<String, String>,
    server: Server,
) {
    let opts = PageRunOptions {
        tz: Tz::Local,
        ws_name: "VIRCA".into(),
        timeout: Some(Duration::from_secs(pg.meta.timeout_sec.min(page::MAX_TIMEOUT_SEC))),
        ..Default::default()
    };
    let r = page::run(pg, script, inputs, &opts, &server);
    let dir = crate::ids::page_runs_dir(&s.data_dir);
    let _ = std::fs::create_dir_all(&dir);
    if let Err(e) = std::fs::write(crate::ids::page_run_doc(&s.data_dir, pg_exid), &r.markdown) {
        tracing::warn!(target: "page", %pg_exid, "cannot write the page: {e}");
    }
    let sources = J::Array(server.calls.into_inner().unwrap());
    let (error, line, col) = match &r.error {
        Some(e) => (e.to_string(), e.line, e.col),
        None => (String::new(), 0, 0),
    };
    // Store the sources with the finish before the log lines go out: the sources decide who may
    // read those lines (Action Logs holds back a run that shows incidents).
    {
        let db = s.store.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE page_run SET status=?2, ended_ms=?3, bytes=?4, sources=?5, error=?6, error_line=?7, error_col=?8, log=?9
             WHERE pg_exid=?1",
            params![pg_exid, r.status.as_str(), now_ms(), r.markdown.len() as i64, sources.to_string(), error, line, col, json!(r.log).to_string()],
        );
    }
    write_run_log(s, pg_exid, &r.log, r.status.as_str(), &error);
    cancels().lock().unwrap().remove(pg_exid);
}

/// Writes the run's lines to the run log, in the line shape of book and flow run logs, so Action
/// Logs searches page runs too. Page log lines carry no time of their own: they all get the end time.
pub(crate) fn write_run_log(s: &State, pg_exid: &str, log: &[String], status: &str, error: &str) {
    let t = now_ms();
    for l in log {
        let (level, text) = [("[INFO] ", "info"), ("[WARN] ", "warn"), ("[FATAL] ", "fatal")]
            .iter()
            .find_map(|(p, lv)| l.strip_prefix(p).map(|rest| (*lv, rest)))
            .unwrap_or(("log", l.as_str()));
        let line = json!({"time_ms": t, "kind": "log", "level": level, "step": "", "text": text});
        crate::runlog::append(s, crate::runlog::RunKind::Page, pg_exid, &line);
    }
    let end = json!({"time_ms": t, "kind": "outcome", "level": status, "step": "", "text": error});
    crate::runlog::append(s, crate::runlog::RunKind::Page, pg_exid, &end);
}

/// One page run in a listing: `(pg_exid, name, status, created_ms)`.
pub type RunSummary = (String, String, String, i64);

/// Page runs created in `[from, to)` (`to` = 0: no end), newest first, at most `limit`, and how
/// many there are in all.
pub fn runs_between(s: &State, from: i64, to: i64, limit: i64) -> anyhow::Result<(Vec<RunSummary>, i64)> {
    runs_between_for(s, None, from, to, limit)
}

/// [`runs_between`] as `p` may see them: none without page.view, and without incident.view neither
/// the runs whose result shows incidents nor runs still going (their sources are not known yet).
pub fn visible_runs_between(
    s: &State,
    p: &Principal,
    from: i64,
    to: i64,
    limit: i64,
) -> anyhow::Result<(Vec<RunSummary>, i64)> {
    if !p.has("page.view") {
        return Ok((vec![], 0));
    }
    runs_between_for(s, Some(p), from, to, limit)
}

fn runs_between_for(
    s: &State,
    p: Option<&Principal>,
    from: i64,
    to: i64,
    limit: i64,
) -> anyhow::Result<(Vec<RunSummary>, i64)> {
    // Without incident.view, runs whose recorded sources show incident rows are left out, and so are
    // running ones: their sources are stored only when they finish.
    let hide = if p.is_some_and(|p| !p.has("incident.view")) {
        format!("status <> 'running' AND {HIDE_INCIDENT_RUNS}")
    } else {
        "1=1".to_string()
    };
    let db = s.store.db.lock().unwrap();
    let w = format!("(?1 = 0 OR created_ms >= ?1) AND (?2 = 0 OR created_ms < ?2) AND {hide}");
    let total: i64 =
        db.query_row(&format!("SELECT COUNT(*) FROM page_run WHERE {w}"), params![from, to], |r| r.get(0))?;
    let mut st = db.prepare(&format!(
        "SELECT pg_exid, name, status, created_ms FROM page_run WHERE {w} ORDER BY created_ms DESC LIMIT ?3"
    ))?;
    let v = st
        .query_map(params![from, to, limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok((v, total))
}

/// Marks runs left open by a previous process as failed (they ended with it).
pub fn abandon_open(s: &State) -> usize {
    let db = s.store.db.lock().unwrap();
    db.execute(
        "UPDATE page_run SET status='failed', ended_ms=?1, error='VSERV stopped while the page was running' WHERE status='running'",
        [now_ms()],
    )
    .unwrap_or(0)
}

pub fn cancel(s: &State, p: &Principal, pg_exid: &str) -> ApiResult<J> {
    p.need("page.view")?;
    let run = run_row(s, pg_exid)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no page run {pg_exid}")))?;
    if !p.is_author(run["requester"].as_str().unwrap_or("")) && !p.has("run.execute") {
        return Err(err(StatusCode::FORBIDDEN, "only the requester (or run.execute) can cancel a page run"));
    }
    let Some(flag) = cancels().lock().unwrap().get(pg_exid).cloned() else { return Ok(json!({"canceled": false})) };
    flag.store(true, Ordering::Relaxed);
    s.store.audit(&p.who(), "page.cancel", pg_exid, "", now_ms());
    Ok(json!({"canceled": true}))
}

const RUN_COLS: &str =
    "pg_exid, name, version, title, status, requester, via, created_ms, ended_ms, bytes, error, error_line, error_col, params, sources, log, sha256";

fn row_json(r: &rusqlite::Row, full: bool) -> rusqlite::Result<J> {
    let mut v = json!({
        "pg_exid": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?,
        "title": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "requester": r.get::<_, String>(5)?,
        "via": r.get::<_, String>(6)?, "created_ms": r.get::<_, i64>(7)?, "ended_ms": r.get::<_, i64>(8)?,
        "bytes": r.get::<_, i64>(9)?, "error": r.get::<_, String>(10)?, "error_line": r.get::<_, i64>(11)?,
        "error_col": r.get::<_, i64>(12)?,
    });
    if full {
        let js = |s: String| serde_json::from_str::<J>(&s).unwrap_or(J::Null);
        v["params"] = js(r.get(13)?);
        v["sources"] = js(r.get(14)?);
        v["log"] = js(r.get(15)?);
        v["sha256"] = json!(r.get::<_, String>(16)?);
    }
    Ok(v)
}

fn run_row(s: &State, pg_exid: &str) -> anyhow::Result<Option<J>> {
    let db = s.store.db.lock().unwrap();
    Ok(db
        .query_row(&format!("SELECT {RUN_COLS} FROM page_run WHERE pg_exid=?1"), [pg_exid], |r| row_json(r, true))
        .optional()?)
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RunsQuery {
    pub name: String,
    pub status: String,
    pub limit: Option<i64>,
}

pub fn runs(s: &State, p: &Principal, q: &RunsQuery) -> ApiResult<J> {
    p.need("page.view")?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare(&format!(
            "SELECT {RUN_COLS} FROM page_run WHERE (?1 = '' OR name = ?1) AND (?2 = '' OR status = ?2)
             ORDER BY created_ms DESC LIMIT ?3"
        ))
        .map_err(anyhow::Error::from)?;
    let v = st
        .query_map(params![q.name, q.status, limit], |r| row_json(r, false))
        .map_err(anyhow::Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)?;
    Ok(J::Array(v))
}

/// SQL condition for runs whose recorded sources include an incidents query that returned rows.
const HIDE_INCIDENT_RUNS: &str =
    "NOT EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(sources) THEN sources ELSE '[]' END)
     WHERE json_extract(value, '$.source') = 'incidents' AND json_extract(value, '$.rows') > 0)";

/// Whether a run's result shows incident data: one of its queries read incidents and returned rows
/// (only a requester with incident.view gets any). Its result (doc and log) then needs incident.view.
pub fn shows_incidents(sources: &J) -> bool {
    sources
        .as_array()
        .is_some_and(|v| v.iter().any(|q| q["source"] == "incidents" && q["rows"].as_u64().unwrap_or(0) > 0))
}

/// One run with its result. A result that shows incidents is held back from a caller without
/// incident.view: `doc` and `log` are empty and `doc_hidden` names the permission it needs; the row
/// itself (title, status, params, sources) stays visible.
pub fn run_detail(s: &State, p: &Principal, pg_exid: &str) -> ApiResult<J> {
    p.need("page.view")?;
    let mut v = run_row(s, pg_exid)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no page run {pg_exid}")))?;
    if shows_incidents(&v["sources"]) && !p.has("incident.view") {
        v["doc"] = json!("");
        v["log"] = json!([]);
        v["doc_hidden"] = json!("incident.view");
        return Ok(v);
    }
    let doc = if v["status"] == "running" {
        String::new()
    } else {
        std::fs::read_to_string(crate::ids::page_run_doc(&s.data_dir, pg_exid)).unwrap_or_default()
    };
    v["doc"] = json!(doc);
    Ok(v)
}

fn doc_download(s: &State, p: &Principal, pg_exid: &str) -> ApiResult<Response> {
    let v = run_detail(s, p, pg_exid)?;
    if let Some(need) = v["doc_hidden"].as_str() {
        return Err(err(StatusCode::FORBIDDEN, format!("this result shows incidents: it needs {need}")));
    }
    let created = v["created_ms"].as_i64().unwrap_or(0);
    let stamp = Tz::Local.format(created, "%Y%m%d-%H%M");
    let name = format!("{}_{stamp}.md", v["name"].as_str().unwrap_or("page"));
    let body = v["doc"].as_str().unwrap_or("").to_string();
    Ok((
        [
            (header::CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response())
}

/// Waits up to `wait_sec` for a run to end (MCP `run_page`), then returns its detail.
pub async fn wait(s: &State, p: &Principal, pg_exid: &str, wait_sec: u64) -> ApiResult<J> {
    let until = Instant::now() + Duration::from_secs(wait_sec.min(page::MAX_TIMEOUT_SEC));
    loop {
        let v = run_detail(s, p, pg_exid)?;
        if v["status"] != "running" || Instant::now() >= until {
            return Ok(v);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

// ---- HTTP --------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ContentBody {
    content: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RunBody {
    params: Map<String, J>,
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/pages", get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/pages/validate",
            post(|a: Auth, Json(b): Json<ContentBody>| async move {
                Principal::from(&a).need("page.view")?;
                Ok::<_, ApiError>(Json(validate(&b.content)))
            }),
        )
        .route(
            "/api/pages/assist",
            post(|AxState(s): S, a: Auth, Json(b): Json<crate::page_assist::AssistBody>| async move {
                crate::page_assist::assist(&s, &(&a).into(), &b).await.map(Json)
            }),
        )
        .route(
            "/api/pages/:name",
            get(|AxState(s): S, a: Auth, Path(name): Path<String>| async move { get_one(&s, &(&a).into(), &name).map(Json) })
                .put(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<ContentBody>| async move {
                    save(&s, &(&a).into(), &name, &b.content).map(Json)
                })
                .delete(|AxState(s): S, a: Auth, Path(name): Path<String>| async move {
                    delete(&s, &(&a).into(), &name).map(Json)
                }),
        )
        .route(
            "/api/pages/:name/run",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<RunBody>| async move {
                let id = start(&s, &(&a).into(), &name, &b.params, "web")?;
                Ok::<_, ApiError>(Json(json!({"pg_exid": id})))
            }),
        )
        .route(
            "/api/page-runs",
            get(|AxState(s): S, a: Auth, Query(q): Query<RunsQuery>| async move { runs(&s, &(&a).into(), &q).map(Json) }),
        )
        .route(
            "/api/page-runs/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { run_detail(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/page-runs/:id/doc",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { doc_download(&s, &(&a).into(), &id) }),
        )
        .route(
            "/api/page-runs/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { cancel(&s, &(&a).into(), &id).map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin(s: &State) -> Principal {
        Principal::for_test(s, "admin", "admin", false)
    }

    async fn finish(s: &State, p: &Principal, id: &str) -> J {
        let v = wait(s, p, id, 30).await.unwrap();
        assert_ne!(v["status"], "running", "{v}");
        v
    }

    fn fake_run(s: &State, id: &str, requester: &str, status: &str, sources: J) {
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO page_run (pg_exid, name, version, sha256, title, params, requester, via, status, created_ms, sources)
                 VALUES (?1, 'failures', 1, 'x', 'T', '{}', ?2, 'web', ?3, ?4, ?5)",
                params![id, requester, status, now_ms(), sources.to_string()],
            )
            .unwrap();
    }

    fn temp_state() -> State {
        let dir = std::env::temp_dir().join(format!("vserv-page-{}", crate::ids::new_run_id()));
        std::fs::create_dir_all(crate::ids::page_runs_dir(&dir)).unwrap();
        let mut st = State::for_test();
        st.data_dir = dir;
        st
    }

    #[test]
    fn page_view_sees_and_page_run_runs() {
        let st = Arc::new(State::for_test());
        install_library(&st).unwrap();
        let looks = crate::perms::Role {
            name: "looks".into(),
            description: String::new(),
            permissions: vec!["view".into()],
            run_max: String::new(),
            builtin: false,
        };
        st.store.put_role(&looks, "admin", 0).unwrap();
        let none = Principal::for_test(&st, "nobody", "looks", false);
        let viewer = Principal::for_test(&st, "vi", "viewer", false);
        let op = Principal::for_test(&st, "op", "operator", false);
        // Without page.view: no templates, no runs, no validation, no results.
        assert_eq!(list(&st, &none).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(get_one(&st, &none, "failures").unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(runs(&st, &none, &RunsQuery::default()).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(run_detail(&st, &none, "x").unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(visible_runs_between(&st, &none, 0, 0, 10).unwrap().0.is_empty());
        // viewer: sees, does not run.
        assert!(list(&st, &viewer).is_ok());
        let e = start(&st, &viewer, "failures", &Map::new(), "web").unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        assert!(e.1.contains("page.run"), "{}", e.1);
        // operator runs.
        assert!(start(&st, &op, "failures", &Map::new(), "web").is_ok());
    }

    #[test]
    fn a_result_that_shows_incidents_needs_incident_view() {
        let st = temp_state();
        let viewer = Principal::for_test(&st, "vi", "viewer", false);
        let sup = Principal::for_test(&st, "sup", "supervisor", false);
        fake_run(&st, "inc", "sup", "done", json!([{"source": "incidents", "rows": 3, "filtered": 0}]));
        fake_run(&st, "none", "vi", "done", json!([{"source": "incidents", "rows": 0, "filtered": 2}]));
        fake_run(&st, "runs", "vi", "done", json!([{"source": "book/runs", "rows": 5, "filtered": 0}]));
        for id in ["inc", "none", "runs"] {
            std::fs::write(crate::ids::page_run_doc(&st.data_dir, id), format!("# {id} result")).unwrap();
        }
        // Without incident.view the row is listed, but its doc and log are held back.
        let listed = runs(&st, &viewer, &RunsQuery::default()).unwrap();
        assert!(listed.as_array().unwrap().iter().any(|r| r["pg_exid"] == "inc"));
        let v = run_detail(&st, &viewer, "inc").unwrap();
        assert_eq!(
            (v["doc"].as_str(), v["doc_hidden"].as_str(), v["title"].as_str()),
            (Some(""), Some("incident.view"), Some("T"))
        );
        assert_eq!(v["log"], json!([]));
        assert_eq!(doc_download(&st, &viewer, "inc").unwrap_err().0, StatusCode::FORBIDDEN);
        // With incident.view it reads as usual.
        let v = run_detail(&st, &sup, "inc").unwrap();
        assert_eq!(v["doc"], "# inc result");
        assert!(v.get("doc_hidden").is_none());
        assert!(doc_download(&st, &sup, "inc").is_ok());
        // An incidents query that returned nothing, or other sources: no incident data, open to page.view.
        for id in ["none", "runs"] {
            assert_eq!(run_detail(&st, &viewer, id).unwrap()["doc"], format!("# {id} result"));
        }
        // Action Logs search skips the run's lines without incident.view.
        let ids = |p: &Principal| -> Vec<String> {
            visible_runs_between(&st, p, 0, 0, 10).unwrap().0.into_iter().map(|r| r.0).collect()
        };
        assert!(!ids(&viewer).contains(&"inc".to_string()) && ids(&viewer).contains(&"none".to_string()));
        assert!(ids(&sup).contains(&"inc".to_string()));
    }

    #[test]
    fn a_running_page_s_log_is_held_back_without_incident_view() {
        let st = temp_state();
        let viewer = Principal::for_test(&st, "vi", "viewer", false);
        let sup = Principal::for_test(&st, "sup", "supervisor", false);
        // Still running: its sources are not stored yet, so it may yet show incidents.
        fake_run(&st, "going", "sup", "running", json!([]));
        let ids = |p: &Principal| -> Vec<String> {
            visible_runs_between(&st, p, 0, 0, 10).unwrap().0.into_iter().map(|r| r.0).collect()
        };
        assert!(!ids(&viewer).contains(&"going".to_string()), "held back while it runs");
        assert!(ids(&sup).contains(&"going".to_string()));
        // Finished without incident rows: open to page.view.
        st.store.db.lock().unwrap().execute("UPDATE page_run SET status='done' WHERE pg_exid='going'", []).unwrap();
        assert!(ids(&viewer).contains(&"going".to_string()));
    }

    #[test]
    fn one_requester_may_not_take_every_page_slot() {
        let st = Arc::new(State::for_test());
        install_library(&st).unwrap();
        let op = Principal::for_test(&st, "op", "operator", false);
        let other = Principal::for_test(&st, "op2", "operator", false);
        // op already has two runs going (page.max.per_user = 2 by default).
        fake_run(&st, "r1", "op", "running", json!([]));
        fake_run(&st, "r2", "op", "running", json!([]));
        let e = start(&st, &op, "failures", &Map::new(), "web").unwrap_err();
        assert_eq!(e.0, StatusCode::TOO_MANY_REQUESTS, "{}", e.1);
        assert!(e.1.starts_with("max_pages_per_user_exceeded"), "{}", e.1);
        // Someone else still gets a slot, and op does once a run ends.
        assert!(start(&st, &other, "failures", &Map::new(), "web").is_ok());
        st.store.db.lock().unwrap().execute("UPDATE page_run SET status='done' WHERE pg_exid='r1'", []).unwrap();
        assert!(start(&st, &op, "failures", &Map::new(), "web").is_ok());
    }

    #[test]
    fn library_pages_are_installed_official_and_valid() {
        let st = State::for_test();
        let n = install_library(&st).unwrap();
        let lib = &crate::library::Library::load().pages;
        assert!(lib.len() >= 4, "library pages: {:?}", lib.keys().collect::<Vec<_>>());
        assert_eq!(n, lib.len());
        assert_eq!(install_library(&st).unwrap(), 0, "unchanged pages are not saved again");
        let p = admin(&st);
        let all = list(&st, &p).unwrap();
        for name in ["daily_summary", "book_report_digest", "flow_run_report", "failures"] {
            let item =
                all.as_array().unwrap().iter().find(|x| x["name"] == name).unwrap_or_else(|| panic!("{name} missing"));
            assert_eq!(item["official"], true);
            assert_eq!(item["valid"], true);
        }
        // Official pages are kept as shipped.
        let content = get_one(&st, &p, "failures").unwrap()["content"].as_str().unwrap().to_string();
        assert!(matches!(save(&st, &p, "failures", &content), Err(SaveError::Api(e)) if e.0 == StatusCode::CONFLICT));
        assert_eq!(delete(&st, &p, "failures").unwrap_err().0, StatusCode::CONFLICT);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_library_page_renders_on_an_empty_server() {
        let dir = std::env::temp_dir().join(format!("vserv-page-{}", crate::ids::new_run_id()));
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        let st = Arc::new(st);
        install_library(&st).unwrap();
        let p = admin(&st);
        // flow_run_report needs a run to report on.
        let flow = crate::repo::Book {
            kind: "flow".into(),
            name: "f".into(),
            version: 1,
            content: String::new(),
            sha256: String::new(),
            title: String::new(),
            description: String::new(),
            severity: "normal".into(),
            valid: true,
            last_error: String::new(),
            created_by: "a".into(),
            created_ms: 0,
        };
        st.store.add_flow_run("900", &flow, &json!({}), "admin", false, None, now_ms()).unwrap();
        for (name, params) in [
            ("daily_summary", json!({})),
            ("book_report_digest", json!({"book": "disk_cleanup"})),
            ("flow_run_report", json!({"fw_exid": "900"})),
            ("failures", json!({})),
        ] {
            let id = start(&st, &p, name, params.as_object().unwrap(), "web").unwrap();
            let v = finish(&st, &p, &id).await;
            assert_eq!(v["status"], "completed", "{name}: {}", v["error"]);
            assert!(!v["doc"].as_str().unwrap().is_empty(), "{name}: empty doc");
            assert!(v["sources"].as_array().is_some_and(|s| !s.is_empty()), "{name}: no sources");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn save_validate_run_list_and_errors() {
        let dir = std::env::temp_dir().join(format!("vserv-page-{}", crate::ids::new_run_id()));
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        let st = Arc::new(st);
        let p = admin(&st);
        let bad = "{%@\n @title = t\n%}\n{% let r = query(\"nope\"); %}\n";
        let Err(SaveError::Invalid(errs)) = save(&st, &p, "mine", bad) else { panic!("saved an invalid page") };
        assert_eq!((errs[0].line, errs[0].col), (4, 12), "{errs:?}");
        assert!(errs[0].message.contains("unknown source"));
        assert!(matches!(save(&st, &p, "other", bad), Err(SaveError::Invalid(_))));
        let v = validate("{%@\n @title = t\n @param = n: number = 3\n%}\nhi\n");
        assert_eq!(v["ok"], true);
        assert_eq!(v["params"][0]["name"], "n");

        let good = "{%@\n @title = t\n @param = who: string = you\n%}\n# Hi {%= params.who %}\n{% let r = query(\"book/runs\", {range: \"1h\"}); %}\nruns: {%= len(r) %}\n";
        assert_eq!(save(&st, &p, "mine", good).ok().unwrap()["version"], 1);
        let id = start(&st, &p, "mine", json!({"who": "*x*"}).as_object().unwrap(), "web").unwrap();
        let v = finish(&st, &p, &id).await;
        assert_eq!(v["status"], "completed", "{v}");
        assert_eq!(v["doc"], "# Hi \\*x\\*\nruns: 0\n");
        assert_eq!(v["sources"][0]["source"], "book/runs");
        let listed = runs(&st, &p, &RunsQuery { name: "mine".into(), ..Default::default() }).unwrap();
        assert_eq!(listed[0]["pg_exid"], id);
        let r = doc_download(&st, &p, &id).unwrap();
        let cd = r.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().to_string();
        assert!(cd.starts_with("attachment; filename=\"mine_") && cd.ends_with(".md\""), "{cd}");

        // A runtime error keeps its template position.
        let failing = "{%@\n @title = t\n%}\nbefore\n{% fail(\"stop\"); %}\n";
        save(&st, &p, "boom", failing).ok().unwrap();
        let id = start(&st, &p, "boom", &Map::new(), "mcp").unwrap();
        let v = finish(&st, &p, &id).await;
        assert_eq!(v["status"], "failed");
        assert_eq!((v["error_line"].as_i64(), v["error"].as_str()), (Some(5), Some("Line 5:4 - stop")));
        assert_eq!(v["doc"], "before\n");
        assert!(start(&st, &p, "mine", json!({"who": ""}).as_object().unwrap(), "web").is_ok());
        let viewer = Principal::for_test(&st, "v", "viewer", false);
        assert_eq!(save(&st, &viewer, "x", good).err().map(|e| e.api().0), Some(StatusCode::FORBIDDEN));
        assert!(delete(&st, &p, "boom").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
