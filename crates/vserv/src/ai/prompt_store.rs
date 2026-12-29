// SPDX-License-Identifier: AGPL-3.0-only

//! 2-layer prompt management (`D3`):
//! - Layer 0: immutable built-in prompt bundle embedded from `library/prompts/*.md` at compile time.
//! - Layer 1: append-only admin overlays in SQLite (`ai_prompt_overlay`) restricted strictly to
//!   `site_policy` and `task:<id>` addenda, with full version history and 1-click revert.

use std::sync::OnceLock;

use axum::http::StatusCode;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use virca_ai::{compose_system_prompt, PromptCatalog};
use virca_proto::now_ms;

use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/prompt_files.rs"));
}

/// The embedded `(path, content)` pairs, for tests that compare them with `library/prompts/` on disk.
#[cfg(test)]
pub(crate) fn embedded_files_for_test() -> &'static [(&'static str, &'static str)] {
    embedded::PROMPTS
}

pub(crate) const MAX_OVERLAY_BYTES: usize = 8_000;

/// The overlay editor assistant's prompt.
pub const ASSIST: &str = "harness_assist";
/// The ActionPage editor assistant's prompt.
pub const PAGE_ASSIST: &str = "page_assist";
/// The AI approver's prompt; each AI approver token's policy is its `task:approve_work:<token>` overlay.
pub const APPROVE_WORK: &str = "approve_work";
/// Editor assistants: built-in harnesses of their own. Layer 0 only: no overlay scope, and the site
/// policy is never added (a bad site policy must not steer the tools used to write and fix things).
pub const ASSISTANTS: &[&str] = &[ASSIST, PAGE_ASSIST];

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_prompt_overlay (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  scope    TEXT NOT NULL,
  version  INTEGER NOT NULL,
  content  TEXT NOT NULL,
  sha256   TEXT NOT NULL,
  by       TEXT NOT NULL,
  ms       INTEGER NOT NULL,
  note     TEXT NOT NULL DEFAULT '',
  UNIQUE(scope, version)
);
CREATE INDEX IF NOT EXISTS ai_prompt_overlay_scope ON ai_prompt_overlay(scope, version DESC);
";

#[derive(Debug, Clone, Serialize)]
pub struct OverlayVersion {
    pub scope: String,
    pub version: i64,
    pub content: String,
    pub sha256: String,
    pub by: String,
    pub ms: i64,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct RenderedPrompt {
    pub system: String,
    #[allow(dead_code)]
    pub prompt_id: String,
    #[allow(dead_code)]
    pub builtin_ver: u32,
    #[allow(dead_code)]
    pub overlay_ver: i64,
    /// Versions of the `site_policy` and `task:<id>` overlays composed in (0: none).
    pub site_policy_ver: i64,
    pub task_ver: i64,
    #[allow(dead_code)]
    pub prompt_sha256: String,
}

pub fn catalog() -> &'static PromptCatalog {
    static CAT: OnceLock<PromptCatalog> = OnceLock::new();
    CAT.get_or_init(|| {
        PromptCatalog::from_embedded(embedded::PROMPTS).expect("embedded library/prompts/*.md must be valid")
    })
}

pub fn base_body() -> &'static str {
    &catalog().get("base").expect("embedded library/prompts/base.md").body
}

pub fn prompt_body(id: &str) -> Option<&'static str> {
    catalog().get(id).map(|d| d.body.as_str())
}

/// Validates that `scope` is an allowed Layer 1 addendum (`site_policy` or `task:<id>` for a known
/// non-base prompt). Layer 0 (`base` or raw prompt bodies) cannot be overwritten (`D3`).
pub fn validate_scope(scope: &str) -> ApiResult<()> {
    let s = scope.trim();
    if s == "site_policy" {
        return Ok(());
    }
    if let Some(task_id) = s.strip_prefix("task:") {
        // The AI approver's policies are per token: task:approve_work:<token>.
        if let Some(tok) = task_id.strip_prefix("approve_work:") {
            if !tok.is_empty() && tok.len() <= 64 && tok.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
            {
                return Ok(());
            }
        } else if task_id != "base"
            && task_id != APPROVE_WORK
            && !ASSISTANTS.contains(&task_id)
            && catalog().contains(task_id)
        {
            return Ok(());
        }
    }
    Err(err(
        StatusCode::BAD_REQUEST,
        "scope must be 'site_policy', 'task:<prompt_id>' or 'task:approve_work:<token>' (Layer 0 base prompt cannot be overwritten)",
    ))
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn latest_overlay(s: &State, scope: &str) -> Option<OverlayVersion> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT scope, version, content, sha256, by, ms, note
         FROM ai_prompt_overlay WHERE scope=?1 ORDER BY version DESC LIMIT 1",
        [scope],
        |r| {
            Ok(OverlayVersion {
                scope: r.get(0)?,
                version: r.get(1)?,
                content: r.get(2)?,
                sha256: r.get(3)?,
                by: r.get(4)?,
                ms: r.get(5)?,
                note: r.get(6)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

/// The full system prompt of a task prompt in the catalog (base, task, language rule, site and task
/// overlays), or None for an unknown name or the base itself.
pub fn composed_task(s: &State, prompt_id: &str) -> Option<RenderedPrompt> {
    if prompt_id == "base" || ASSISTANTS.contains(&prompt_id) || catalog().get(prompt_id).is_none() {
        return None;
    }
    Some(compose_for_task(s, prompt_id))
}

pub fn compose_for_task(s: &State, prompt_id: &str) -> RenderedPrompt {
    compose_with_task_scope(s, prompt_id, Some(&format!("task:{prompt_id}")))
}

/// Like [`compose_for_task`], with the task overlay read from `task_scope`, or none (the AI
/// approver adds its token's applying policy items itself).
pub fn compose_with_task_scope(s: &State, prompt_id: &str, task_scope: Option<&str>) -> RenderedPrompt {
    let cat = catalog();
    let base = cat.get("base").expect("embedded base prompt");
    let task = cat.get(prompt_id);
    let task_body = task.map(|d| d.body.as_str()).unwrap_or("");
    let builtin_ver = task.map(|d| d.version).unwrap_or(base.version);
    let lang = crate::approval::language_rule(s);
    let sp = latest_overlay(s, "site_policy");
    let ta = task_scope.and_then(|t| latest_overlay(s, t));
    let overlay_ver = sp.as_ref().map(|o| o.version).unwrap_or(0) + ta.as_ref().map(|o| o.version).unwrap_or(0);
    let system = compose_system_prompt(
        &base.body,
        task_body,
        &lang,
        sp.as_ref().map(|o| o.content.as_str()),
        ta.as_ref().map(|o| o.content.as_str()),
    );
    let prompt_sha256 = sha256_hex(&system);
    let site_policy_ver = sp.as_ref().map(|o| o.version).unwrap_or(0);
    let task_ver = ta.as_ref().map(|o| o.version).unwrap_or(0);
    // Traces carry only the hash; the harness page resolves it back to these versions.
    crate::ai::harness::record(s, &prompt_sha256, prompt_id, builtin_ver, site_policy_ver, task_ver);
    RenderedPrompt {
        system,
        prompt_id: prompt_id.to_string(),
        builtin_ver,
        overlay_ver,
        prompt_sha256,
        site_policy_ver,
        task_ver,
    }
}

/// Prompts and overlays are readable with `view` or with `ai.harness.view` (the AI harness page).
fn need_read(p: &Principal) -> ApiResult<()> {
    if p.has(crate::ai::harness::VIEW) {
        Ok(())
    } else {
        p.need("view")
    }
}

pub fn list_prompts(s: &State, p: &Principal) -> ApiResult<Value> {
    need_read(p)?;
    let cat = catalog();
    let builtins: Vec<Value> = cat
        .list()
        .into_iter()
        .map(|d| {
            json!({
                "id": d.id,
                "version": d.version,
                "task": d.task,
                "vars": d.vars,
                "sha256": sha256_hex(&d.body),
                "immutable": true,
            })
        })
        .collect();

    let mut scopes = vec!["site_policy".to_string()];
    for d in cat.list() {
        // approve_work's overlays are per AI approver token (on the AI approver page).
        if d.id != "base" && d.id != APPROVE_WORK && !ASSISTANTS.contains(&d.id.as_str()) {
            scopes.push(format!("task:{}", d.id));
        }
    }
    let overlays: Vec<Value> = scopes
        .into_iter()
        .map(|scope| {
            let active = latest_overlay(s, &scope);
            json!({
                "scope": scope,
                "active": active,
            })
        })
        .collect();

    Ok(json!({
        "layer0": builtins,
        "layer1_overlays": overlays,
        "can_edit": p.has("settings.manage"),
    }))
}

pub fn history(s: &State, p: &Principal, scope: &str) -> ApiResult<Value> {
    need_read(p)?;
    validate_scope(scope)?;
    let db = s.store.db.lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT scope, version, content, sha256, by, ms, note
             FROM ai_prompt_overlay WHERE scope=?1 ORDER BY version DESC LIMIT 50",
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows: Vec<OverlayVersion> = stmt
        .query_map([scope], |r| {
            Ok(OverlayVersion {
                scope: r.get(0)?,
                version: r.get(1)?,
                content: r.get(2)?,
                sha256: r.get(3)?,
                by: r.get(4)?,
                ms: r.get(5)?,
                note: r.get(6)?,
            })
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();
    Ok(json!({ "scope": scope, "versions": rows }))
}

pub fn put_overlay(s: &State, p: &Principal, scope: &str, content: &str, note: &str) -> ApiResult<OverlayVersion> {
    p.need("settings.manage")?;
    validate_scope(scope)?;
    if scope.trim().starts_with("task:approve_work") || scope.trim() == "site_policy" {
        crate::guard::may_configure_decisions(p)?;
    }
    let content = content.trim();
    // An AI approver token's policy is a JSON list of items (checked here so revert and every
    // writer store only valid ones).
    let policy = scope.trim().starts_with("task:approve_work:");
    let max = if policy { 64_000 } else { MAX_OVERLAY_BYTES };
    if content.len() > max {
        return Err(err(StatusCode::BAD_REQUEST, format!("overlay content exceeds {max} bytes")));
    }
    if policy && !content.is_empty() {
        let p: crate::ai_policy::Policy = serde_json::from_str(content)
            .map_err(|e| err(StatusCode::BAD_REQUEST, format!("the policy must be a JSON list of items: {e}")))?;
        crate::ai_policy::validate(&p).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    }
    let note = note.trim();
    let sha = sha256_hex(content);
    let now = now_ms();
    let by = p.who();
    let version: i64 = {
        let db = s.store.db.lock().unwrap();
        let next: i64 = db
            .query_row("SELECT COALESCE(MAX(version), 0) + 1 FROM ai_prompt_overlay WHERE scope=?1", [scope], |r| {
                r.get(0)
            })
            .unwrap_or(1);
        db.execute(
            "INSERT INTO ai_prompt_overlay (scope, version, content, sha256, by, ms, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![scope, next, content, sha, by, now, note],
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        next
    };
    // One audit row per change, old -> new (overlays are text people write, never secrets).
    let old = {
        let db = s.store.db.lock().unwrap();
        db.query_row(
            "SELECT content FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
            params![scope, version - 1],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
    };
    s.store.audit_change(
        &by,
        "ai.prompt_overlay.put",
        scope,
        &format!("v{version} ({note})"),
        old.as_deref(),
        content,
        false,
        now,
    );
    // Record every task's new composed hash now, so a trace's hash resolves even before a run.
    for d in catalog().list() {
        if d.id != "base" {
            compose_for_task(s, &d.id);
        }
    }
    Ok(OverlayVersion {
        scope: scope.to_string(),
        version,
        content: content.to_string(),
        sha256: sha,
        by,
        ms: now,
        note: note.to_string(),
    })
}

pub fn revert_overlay(
    s: &State,
    p: &Principal,
    scope: &str,
    target_version: i64,
    note: &str,
) -> ApiResult<OverlayVersion> {
    p.need("settings.manage")?;
    validate_scope(scope)?;
    if scope.trim().starts_with("task:approve_work") || scope.trim() == "site_policy" {
        crate::guard::may_configure_decisions(p)?;
    }
    let prev_content: String = {
        let db = s.store.db.lock().unwrap();
        db.query_row(
            "SELECT content FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
            params![scope, target_version],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("overlay {scope} v{target_version} not found")))?
    };
    let effective_note =
        if note.trim().is_empty() { format!("revert to v{target_version}") } else { note.trim().to_string() };
    // put_overlay audits the change (old -> new) with the note "revert to vN".
    put_overlay(s, p, scope, &prev_content, &effective_note)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_has_all_core_prompts() {
        let cat = catalog();
        for id in ["base", "work_ask", "work_interactive", "work_incident", "schedule_work", ASSIST, PAGE_ASSIST] {
            let doc = cat.get(id).unwrap_or_else(|| panic!("missing prompt {id}"));
            assert!(doc.version >= 1);
            assert!(!doc.body.is_empty());
        }
    }

    /// Each prompt file names itself: its file stem is its `id`, and its `task` is the expected one.
    #[test]
    fn each_prompt_file_stem_is_its_id_and_task() {
        let want: &[(&str, &str)] = &[
            ("approve_work", "approve_work"),
            ("base", "base"),
            ("harness_assist", "harness_assist"),
            ("page_assist", "page_assist"),
            ("schedule_work", "schedule_work"),
            ("setup_incident_grouping", "setup"),
            ("setup_incident_response", "setup"),
            ("setup_incident_source", "setup"),
            ("work_ask", "ask"),
            ("work_incident", "incident"),
            ("work_interactive", "ask_interactive"),
        ];
        let files = embedded_files_for_test();
        let mut stems: Vec<&str> = files.iter().map(|(p, _)| p.strip_suffix(".md").unwrap_or(p)).collect();
        stems.sort();
        assert_eq!(stems, want.iter().map(|w| w.0).collect::<Vec<_>>(), "prompt files");
        for (path, content) in files {
            let stem = path.strip_suffix(".md").unwrap_or(path);
            let one = PromptCatalog::from_embedded(&[(path, content)]).unwrap_or_else(|e| panic!("{path}: {e}"));
            let docs = one.list();
            assert_eq!(docs.len(), 1, "{path}");
            let task = want.iter().find(|w| w.0 == stem).map(|w| w.1).unwrap();
            assert_eq!((docs[0].id.as_str(), docs[0].task.as_str()), (stem, task), "{path}: id and task");
        }
    }

    #[test]
    fn overlay_crud_rollback_and_layer0_protection() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);

        // Layer 0 base cannot be overwritten.
        assert!(put_overlay(&s, &admin, "base", "hack", "").is_err());
        assert!(put_overlay(&s, &admin, "task:base", "hack", "").is_err());
        assert!(put_overlay(&s, &admin, "task:nonexistent", "hack", "").is_err());

        // Layer 1 site_policy append-only versioning and 1-click revert.
        let v1 = put_overlay(&s, &admin, "site_policy", "Always verify staging.", "initial").unwrap();
        assert_eq!(v1.version, 1);
        let v2 = put_overlay(&s, &admin, "site_policy", "No prod changes on Friday.", "policy v2").unwrap();
        assert_eq!(v2.version, 2);

        let composed_v2 = compose_for_task(&s, "work_ask");
        assert!(composed_v2.system.contains("Virca: AI creates"));
        assert!(composed_v2.system.contains("<site_policy>\nNo prod changes on Friday.\n</site_policy>"));
        assert_eq!(composed_v2.overlay_ver, 2);

        let v3 = revert_overlay(&s, &admin, "site_policy", 1, "").unwrap();
        assert_eq!(v3.version, 3);
        assert_eq!(v3.content, "Always verify staging.");

        let composed_v3 = compose_for_task(&s, "work_ask");
        assert!(composed_v3.system.contains("<site_policy>\nAlways verify staging.\n</site_policy>"));
        assert_ne!(composed_v2.prompt_sha256, composed_v3.prompt_sha256);

        let hist = history(&s, &admin, "site_policy").unwrap();
        assert_eq!(hist["versions"].as_array().unwrap().len(), 3);
    }
}
