// SPDX-License-Identifier: AGPL-3.0-only
//! Usage and budget as shown in VSERV's screens. VPILOT reserves and settles every model call
//! against its budgets; VSERV asks it for one request's usage and today's budget.

use std::time::Duration;

use serde_json::{json, Value};
use virca_proto::pilot::method;

use crate::registry::State;

async fn ask(s: &State, m: &str, body: Value) -> Option<Value> {
    let pool = crate::pilot_host::pool(s).ok()?;
    let b = pool.call(m, body.to_string(), Some(Duration::from_secs(5))).await.ok()?;
    serde_json::from_str(&b).ok()
}

/// Model calls made for one request (`consumer`, `ask:<id>` and the like): calls, tokens, cost.
pub async fn usage_for_ref(s: &State, consumer: &str, ref_id: &str) -> Value {
    let body = json!({"caller": {"name": "system", "perms": []}, "name": ref_id, "body": {"consumer": consumer}});
    ask(s, method::USAGE_REF, body).await.unwrap_or_else(|| json!({"calls": 0}))
}

/// Today's usage against the daily budget (null while VPILOT is unreachable).
pub async fn daily_budget_status(s: &State) -> Value {
    ask(s, method::BUDGET_DAILY, json!({})).await.unwrap_or(Value::Null)
}
