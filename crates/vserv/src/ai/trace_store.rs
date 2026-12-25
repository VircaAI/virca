// SPDX-License-Identifier: AGPL-3.0-only

//! The `ai.call` audit entry VSERV keeps for every model call. Run traces themselves (per-turn rows
//! and masked bodies) are VPILOT's; the Web UI reads them through VSERV (`trace.get`).

use virca_proto::now_ms;

use crate::registry::State;

/// One model API call in the audit log: who it ran for, the run, provider, model, tokens, cost, and
/// the error (masked, first 200 characters) when it failed. Never the prompt or the answer.
#[allow(clippy::too_many_arguments)]
pub fn audit_ai_call(
    s: &State,
    actor: &str,
    consumer: &str,
    target: &str,
    provider: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cost_micros: u64,
    error: &str,
) {
    let outcome = if error.is_empty() {
        "ok".to_string()
    } else {
        let e: String =
            virca_log::redact::redact_with(error, "[REDACTED]", "[REDACTED_PRIVATE_KEY]").chars().take(200).collect();
        format!("error={e}")
    };
    let detail = format!(
        "consumer={consumer} provider={provider} model={model} in={input_tokens} out={output_tokens} cost=${:.6} {outcome}",
        cost_micros as f64 / 1_000_000.0
    );
    s.store.audit(actor, "ai.call", target, &detail, now_ms());
}
