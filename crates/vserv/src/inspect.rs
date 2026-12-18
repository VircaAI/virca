// SPDX-License-Identifier: AGPL-3.0-only

//! Reverse inspection: vserv asks one connected vgent for a read-only
//! snapshot (processes, usage, filesystems, NICs, packages) and waits for the answer.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::{kind, msg, now_ms};

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const KINDS: &[&str] = &["process.list", "usage", "filesystem", "nic", "package.list"];
const WAIT: Duration = Duration::from_secs(25);

/// Runs one inspection on a host (vid or hostname). Operators, supervisors and admins.
pub async fn inspect(s: &State, p: &Principal, host: &str, kind_name: &str, args: Value) -> ApiResult<Value> {
    p.need("host.inspect")?;
    if !KINDS.contains(&kind_name) {
        return Err(err(StatusCode::BAD_REQUEST, format!("kind must be one of {}", KINDS.join(", "))));
    }
    let h = crate::exec::resolve_host(s, host)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no host {host}")))?;
    if h.state != "accepted" {
        return Err(err(StatusCode::CONFLICT, "host is not accepted"));
    }
    let tx = s.sender(&h.virca_id).ok_or_else(|| err(StatusCode::CONFLICT, "host is not connected"))?;
    struct PendingGuard<'a>(&'a State, String);
    impl Drop for PendingGuard<'_> {
        fn drop(&mut self) {
            self.0.inspects.lock().unwrap().remove(&self.1);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let (done, wait) = tokio::sync::oneshot::channel();
    s.inspects.lock().unwrap().insert(id.clone(), (h.virca_id.clone(), done));
    let _guard = PendingGuard(s, id.clone());
    let req = msg::InspectRequest { kind: kind_name.into(), args };
    let env = virca_proto::envelope(kind::INSPECT_REQUEST, id.clone(), String::new(), &req)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if tx.send(Ok(env)).await.is_err() {
        return Err(err(StatusCode::CONFLICT, "host disconnected"));
    }
    let who = p.who();
    s.store.audit(&who, "host.inspect", &h.virca_id, &format!("{kind_name} on {}", h.hostname), now_ms());
    let r = match tokio::time::timeout(WAIT, wait).await {
        Ok(Ok(r)) => r,
        _ => {
            return Err(err(
                StatusCode::GATEWAY_TIMEOUT,
                format!("{} did not answer within {}s", h.hostname, WAIT.as_secs()),
            ));
        }
    };
    Ok(json!({"host": {"vid": h.virca_id, "hostname": h.hostname, "group": h.action_group}, "result": r}))
}

#[derive(Deserialize)]
struct Body {
    kind: String,
    #[serde(default)]
    args: Value,
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/hosts/:id/inspect",
        post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Body>| async move {
            inspect(&s, &(&a).into(), &id, &b.kind, b.args).await.map(Json)
        }),
    )
}
