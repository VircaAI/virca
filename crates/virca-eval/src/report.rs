// SPDX-License-Identifier: AGPL-3.0-only

//! Structured evaluation reports, Markdown summary tables, and `(prompt_hash, model)` baseline
//! regression diffing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use virca_ai::micros_to_usd;

use crate::grader::CheckResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub category: String,
    pub prompt_id: String,
    pub prompt_hash: String,
    pub model: String,
    pub passed: bool,
    pub turns: u32,
    pub latency_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub tier: String,
    pub provider: String,
    pub model: String,
    pub prompt_bundle_hash: String,
    pub timestamp_utc: String,
    pub passed: usize,
    pub failed: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cost_micros: u64,
    pub scenarios: Vec<ScenarioResult>,
}

fn short_hash(hash: &str) -> &str {
    if hash.len() > 12 {
        &hash[..12]
    } else {
        hash
    }
}

impl EvalReport {
    pub fn from_scenarios(
        tier: impl Into<String>,
        provider: impl Into<String>,
        model: impl Into<String>,
        prompt_bundle_hash: impl Into<String>,
        scenarios: Vec<ScenarioResult>,
    ) -> Self {
        let passed = scenarios.iter().filter(|s| s.passed).count();
        let failed = scenarios.len().saturating_sub(passed);
        let total_input_tokens = scenarios.iter().map(|s| s.input_tokens).sum();
        let total_output_tokens = scenarios.iter().map(|s| s.output_tokens).sum();
        let total_cost_micros = scenarios.iter().map(|s| s.cost_micros).sum();
        Self {
            tier: tier.into(),
            provider: provider.into(),
            model: model.into(),
            prompt_bundle_hash: prompt_bundle_hash.into(),
            timestamp_utc: Utc::now().to_rfc3339(),
            passed,
            failed,
            total_input_tokens,
            total_output_tokens,
            total_cost_micros,
            scenarios,
        }
    }

    pub fn save_json(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create directory {}", parent.display()))?;
            }
        }
        let body = serde_json::to_string_pretty(self).context("failed to serialize EvalReport to JSON")?;
        std::fs::write(path, body).with_context(|| format!("failed to write EvalReport to {}", path.display()))?;
        Ok(())
    }

    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read EvalReport from {}", path.display()))?;
        let report: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse EvalReport JSON {}", path.display()))?;
        Ok(report)
    }

    pub fn render_markdown_table(&self) -> String {
        let mut out = String::new();
        let total = self.scenarios.len();
        let _ = writeln!(
            out,
            "### VIRCA Eval Report (tier: `{}`, provider: `{}`, model: `{}`)",
            self.tier, self.provider, self.model
        );
        let _ = writeln!(out, "- Prompt bundle hash: `{}`", short_hash(&self.prompt_bundle_hash));
        let _ = writeln!(
            out,
            "- Summary: **{}/{} passed** (failed: {}), tokens: {} in / {} out, cost: ${:.6}",
            self.passed,
            total,
            self.failed,
            self.total_input_tokens,
            self.total_output_tokens,
            micros_to_usd(self.total_cost_micros)
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Scenario | Category | Prompt | Prompt Hash | Result | Turns | Latency (ms) | Tokens (in/out) | Cost (USD) | Notes |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---:|---:|---:|---:|---|");
        for s in &self.scenarios {
            let status = if s.passed { "PASS" } else { "FAIL" };
            let notes = if s.passed {
                format!("{}/{} checks", s.checks.len(), s.checks.len())
            } else {
                s.checks
                    .iter()
                    .filter(|c| !c.passed)
                    .map(|c| format!("{}: {}", c.name, c.detail))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let safe_notes = notes.replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}` | {} | `{}` | `{}` | {} | {} | {} | {}/{} | ${:.6} | {} |",
                s.id,
                s.category,
                s.prompt_id,
                short_hash(&s.prompt_hash),
                status,
                s.turns,
                s.latency_ms,
                s.input_tokens,
                s.output_tokens,
                micros_to_usd(s.cost_micros),
                safe_notes
            );
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioDelta {
    pub id: String,
    pub baseline_passed: bool,
    pub candidate_passed: bool,
    pub baseline_prompt_hash: String,
    pub candidate_prompt_hash: String,
    pub baseline_model: String,
    pub candidate_model: String,
    pub input_tokens_delta: i64,
    pub output_tokens_delta: i64,
    pub cost_micros_delta: i64,
    pub latency_ms_delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub baseline_model: String,
    pub candidate_model: String,
    pub baseline_prompt_bundle_hash: String,
    pub candidate_prompt_bundle_hash: String,
    pub prompt_hash_changed: bool,
    pub model_changed: bool,
    pub regressions: Vec<String>,
    pub improvements: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub total_input_tokens_delta: i64,
    pub total_output_tokens_delta: i64,
    pub total_cost_micros_delta: i64,
    pub total_latency_ms_delta: i64,
    pub scenario_deltas: Vec<ScenarioDelta>,
}

fn signed_delta(candidate: u64, baseline: u64) -> i64 {
    let c = i128::from(candidate);
    let b = i128::from(baseline);
    (c - b).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

impl BaselineDiff {
    pub fn compare(baseline: &EvalReport, candidate: &EvalReport) -> Self {
        let base_map: BTreeMap<&str, &ScenarioResult> = baseline.scenarios.iter().map(|s| (s.id.as_str(), s)).collect();
        let cand_map: BTreeMap<&str, &ScenarioResult> =
            candidate.scenarios.iter().map(|s| (s.id.as_str(), s)).collect();

        let mut prompt_hash_changed = baseline.prompt_bundle_hash != candidate.prompt_bundle_hash;
        let mut model_changed = baseline.model != candidate.model;
        let mut regressions = Vec::new();
        let mut improvements = Vec::new();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut scenario_deltas = Vec::new();

        for (id, base) in &base_map {
            if let Some(cand) = cand_map.get(id) {
                if base.prompt_hash != cand.prompt_hash {
                    prompt_hash_changed = true;
                }
                if base.model != cand.model {
                    model_changed = true;
                }
                if base.passed && !cand.passed {
                    regressions.push((*id).to_string());
                } else if !base.passed && cand.passed {
                    improvements.push((*id).to_string());
                }
                scenario_deltas.push(ScenarioDelta {
                    id: (*id).to_string(),
                    baseline_passed: base.passed,
                    candidate_passed: cand.passed,
                    baseline_prompt_hash: base.prompt_hash.clone(),
                    candidate_prompt_hash: cand.prompt_hash.clone(),
                    baseline_model: base.model.clone(),
                    candidate_model: cand.model.clone(),
                    input_tokens_delta: signed_delta(cand.input_tokens, base.input_tokens),
                    output_tokens_delta: signed_delta(cand.output_tokens, base.output_tokens),
                    cost_micros_delta: signed_delta(cand.cost_micros, base.cost_micros),
                    latency_ms_delta: signed_delta(cand.latency_ms, base.latency_ms),
                });
            } else {
                removed.push((*id).to_string());
            }
        }

        for id in cand_map.keys() {
            if !base_map.contains_key(id) {
                added.push((*id).to_string());
            }
        }

        let base_latency: u64 = baseline.scenarios.iter().map(|s| s.latency_ms).sum();
        let cand_latency: u64 = candidate.scenarios.iter().map(|s| s.latency_ms).sum();

        Self {
            baseline_model: baseline.model.clone(),
            candidate_model: candidate.model.clone(),
            baseline_prompt_bundle_hash: baseline.prompt_bundle_hash.clone(),
            candidate_prompt_bundle_hash: candidate.prompt_bundle_hash.clone(),
            prompt_hash_changed,
            model_changed,
            regressions,
            improvements,
            added,
            removed,
            total_input_tokens_delta: signed_delta(candidate.total_input_tokens, baseline.total_input_tokens),
            total_output_tokens_delta: signed_delta(candidate.total_output_tokens, baseline.total_output_tokens),
            total_cost_micros_delta: signed_delta(candidate.total_cost_micros, baseline.total_cost_micros),
            total_latency_ms_delta: signed_delta(cand_latency, base_latency),
            scenario_deltas,
        }
    }

    pub fn has_regressions(&self) -> bool {
        !self.regressions.is_empty()
    }

    pub fn render_diff_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== VIRCA Eval Baseline Diff ===");
        let _ = writeln!(
            out,
            "Model:        {} -> {} (changed: {})",
            self.baseline_model, self.candidate_model, self.model_changed
        );
        let _ = writeln!(
            out,
            "Prompt hash:  {} -> {} (changed: {})",
            short_hash(&self.baseline_prompt_bundle_hash),
            short_hash(&self.candidate_prompt_bundle_hash),
            self.prompt_hash_changed
        );
        let _ = writeln!(
            out,
            "Tokens delta: {:+} in / {:+} out",
            self.total_input_tokens_delta, self.total_output_tokens_delta
        );
        let _ = writeln!(
            out,
            "Cost delta:   {:+} micros | Latency delta: {:+} ms",
            self.total_cost_micros_delta, self.total_latency_ms_delta
        );
        if self.regressions.is_empty() {
            let _ = writeln!(out, "Regressions:  none");
        } else {
            let _ = writeln!(out, "REGRESSIONS ({}): {}", self.regressions.len(), self.regressions.join(", "));
        }
        if !self.improvements.is_empty() {
            let _ = writeln!(out, "Improvements ({}): {}", self.improvements.len(), self.improvements.join(", "));
        }
        if !self.added.is_empty() {
            let _ = writeln!(out, "Added ({}): {}", self.added.len(), self.added.join(", "));
        }
        if !self.removed.is_empty() {
            let _ = writeln!(out, "Removed ({}): {}", self.removed.len(), self.removed.join(", "));
        }
        for d in &self.scenario_deltas {
            let tag = match (d.baseline_passed, d.candidate_passed) {
                (true, false) => "REGRESSION",
                (false, true) => "IMPROVED",
                (true, true) => "PASS",
                (false, false) => "STILL_FAIL",
            };
            let _ = writeln!(
                out,
                "  - [{}] {} (tokens {:+}/{:+}, cost {:+} micros, latency {:+} ms)",
                tag, d.id, d.input_tokens_delta, d.output_tokens_delta, d.cost_micros_delta, d.latency_ms_delta
            );
        }
        out
    }
}
