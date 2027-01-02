// SPDX-License-Identifier: AGPL-3.0-only

//! Replay bundles: one resolved incident, packed so a candidate harness can be run on it again
//! (`virca-eval replay`). A bundle holds the incident's alerts and signals, each agent run on it
//! (formation and plan) with its harness and the anonymized trace fixture VPILOT exports (the
//! agent's first message, its tool calls and their results), the decisions and feedback, and the
//! reference each run is graded against: a person's rating when there is one, else what the fixed
//! key did. Secrets are masked before it is written to `<data.dir>/incident-replay/<id>.json.zst`.

use super::agent_loop::{incident_value, load};
use super::strategy as stg;
use super::*;

pub const BUNDLE_VERSION: u32 = 1;

/// The decision kind a formation compares by: open, merge or dismiss (the target left out).
pub fn form_kind(compare: &str) -> &str {
    if compare.starts_with("merge_into:") {
        "merge"
    } else {
        compare
    }
}

/// The decision kind a plan compares by: act (it names an ActionBook or ActionFlow) or no_action.
pub fn plan_kind(compare: &Value) -> &'static str {
    if compare.as_array().is_some_and(|l| !l.is_empty()) {
        "act"
    } else {
        "no_action"
    }
}

/// What a run of `stage` should have decided: the agent's own decision when a person rated it
/// good, else what the fixed key did. `ratings` are the incident's `<target>:<value>` ratings, newest first.
pub fn reference(stage: &str, pair: Option<&stg::Pair>, ratings: &[String]) -> Option<(String, &'static str)> {
    let p = pair?;
    let target = if stage == stg::FORM { "formation" } else { "plan" };
    let rated_good =
        ratings.iter().find(|r| r.starts_with(&format!("{target}:"))).is_some_and(|r| r.ends_with(":good"));
    let (cmp, source) = if rated_good { (&p.shadow["compare"], "human") } else { (&p.active["compare"], "rules") };
    let kind =
        if stage == stg::FORM { form_kind(cmp.as_str().unwrap_or("")).to_string() } else { plan_kind(cmp).to_string() };
    Some((kind, source))
}

/// The bundle's agent runs on the incident: its plan runs and the formation runs of the clusters whose
/// alerts went into it, latest first, each with its harness and trace id.
fn runs_for(st: &Store, iid: i64) -> Vec<(String, String, i64, String, Value)> {
    let db = st.db.lock().unwrap();
    let clusters: Vec<String> = db
        .prepare(
            "SELECT DISTINCT substr(input_key, 9) FROM incident_decision WHERE stage='form' AND mode='active'
             AND EXISTS (SELECT 1 FROM json_each(output, '$.incidents') WHERE value=?1)",
        )
        .and_then(|mut q| q.query_map([iid], |r| r.get(0)).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut q = match db.prepare(
        "SELECT stage, trace_run_id, id, cluster_key, harness FROM incident_agent_run
         WHERE status='done' AND ((stage='plan' AND incident_id=?1) OR (stage='form' AND cluster_key=?2)) ORDER BY id DESC",
    ) {
        Ok(q) => q,
        Err(_) => return out,
    };
    for key in std::iter::once(String::new()).chain(clusters) {
        let rows = q.query_map(params![iid, key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!({})),
            ))
        });
        for row in rows.into_iter().flatten().flatten() {
            if !out.iter().any(|x: &(String, String, i64, String, Value)| x.2 == row.2) {
                out.push(row);
            }
        }
    }
    out
}

/// `POST /api/incidents/:id/replay-bundle` (incident.view and settings.manage, which reading the
/// agent's traces needs): builds and writes the incident's replay bundle.
pub(super) async fn export(s: &State, p: &Principal, iid: i64) -> ApiResult<Value> {
    p.need("incident.view")?;
    p.need("settings.manage")?;
    let (bundle, text) = build(s, p, iid).await?;
    let dir = s.data_dir.join("incident-replay");
    std::fs::create_dir_all(&dir).map_err(db_err)?;
    let path = dir.join(format!("{iid}.json.zst"));
    let packed = zstd::encode_all(text.as_bytes(), 9).map_err(db_err)?;
    std::fs::write(&path, &packed).map_err(db_err)?;
    s.store.audit(
        &p.who(),
        "incident.replay_bundle",
        &iid.to_string(),
        &format!("{} run(s), {} bytes", runs_len(&bundle), packed.len()),
        now_ms(),
    );
    Ok(json!({"path": path.display().to_string(), "bytes": packed.len(), "runs": runs_len(&bundle)}))
}

/// Incident `iid`'s replay bundle, redacted: (the bundle, its text). `p` reads the agent's traces.
pub(crate) async fn build(s: &State, p: &Principal, iid: i64) -> ApiResult<(Value, String)> {
    let st = store()?;
    let inc = {
        let db = st.db.lock().unwrap();
        load(&db, iid)
    }
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such incident"))?;
    let signals = super::memory::Signals::of(&inc.members);
    let (feedback, case) = match super::memory::mem() {
        Ok(m) => {
            let db = m.db.lock().unwrap();
            (super::memory::feedback_of(&db, iid), super::memory::case_of(&db, iid))
        }
        Err(_) => (Vec::new(), None),
    };
    let ratings: Vec<String> = feedback
        .iter()
        .filter(|f| f["kind"] == "rating")
        .filter_map(|f| f["value"].as_str().map(String::from))
        .collect();
    let mut runs = Vec::new();
    for (stage, trace_id, run_id, cluster, harness) in runs_for(st, iid) {
        let key = if stage == stg::FORM { format!("cluster:{cluster}") } else { format!("incident:{iid}") };
        let pair = {
            let db = st.db.lock().unwrap();
            stg::pair_for(&db, &stage, &key)
        };
        let reference = reference(&stage, pair.as_ref(), &ratings);
        // The agent's trace as VPILOT keeps it, anonymized into an eval fixture.
        let fixture = match crate::ai::routes::trace(s, p, &trace_id, true).await {
            Ok(v) => v["fixture"].clone(),
            Err(e) => json!({"error": e.1}),
        };
        runs.push(json!({
            "stage": stage, "run_id": run_id, "trace_run_id": trace_id, "input_key": key, "harness": harness,
            "prompt_id": fixture["prompt_id"], "fixture": fixture,
            "decision": pair.as_ref().map(|x| x.shadow.clone()), "rules": pair.as_ref().map(|x| x.active.clone()),
            "reference": reference.map(|(kind, source)| json!({"kind": kind, "source": source})),
        }));
    }
    let bundle = json!({
        "version": BUNDLE_VERSION,
        "incident": {"id": inc.id, "title": inc.title, "max_severity": inc.max_severity, "state": inc.state, "created_ms": inc.created_ms},
        "alerts": incident_value(&inc)["alerts"],
        "signals": signals,
        "runs": runs,
        "feedback": feedback,
        "case": case,
        // The hard guide's plan scope arrives with the execution rules; until then every step kind is in scope.
        "plan_scope": "remediate",
    });
    let text = virca_log::redact::redact_with(&bundle.to_string(), "[REDACTED]", "[REDACTED_PRIVATE_KEY]");
    let redacted: Value = serde_json::from_str(&text).unwrap_or(bundle);
    Ok((redacted, text))
}

fn runs_len(b: &Value) -> usize {
    b["runs"].as_array().map(|l| l.len()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(shadow: Value, active: Value) -> stg::Pair {
        stg::Pair {
            shadow_id: 1,
            shadow: json!({"compare": shadow}),
            active: json!({"compare": active}),
            exact: false,
            jaccard: 0.0,
            both_empty: false,
        }
    }

    #[test]
    fn the_reference_is_the_rated_agent_decision_else_what_the_rules_did() {
        let f = pair(json!("merge_into:3"), json!("open"));
        assert_eq!(reference(stg::FORM, Some(&f), &[]), Some(("open".into(), "rules")));
        assert_eq!(reference(stg::FORM, Some(&f), &["formation:good".into()]), Some(("merge".into(), "human")));
        assert_eq!(
            reference(stg::FORM, Some(&f), &["formation:bad".into(), "formation:good".into()]),
            Some(("open".into(), "rules")),
            "the newest rating counts"
        );
        assert_eq!(
            reference(stg::FORM, Some(&f), &["plan:good".into()]),
            Some(("open".into(), "rules")),
            "a plan rating is not a formation rating"
        );
        let p = pair(json!(["book:disk-clean"]), json!([]));
        assert_eq!(reference(stg::PLAN, Some(&p), &[]), Some(("no_action".into(), "rules")));
        assert_eq!(reference(stg::PLAN, Some(&p), &["plan:good".into()]), Some(("act".into(), "human")));
        assert_eq!(reference(stg::PLAN, None, &[]), None, "nothing to compare with");
    }
}
