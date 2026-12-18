// SPDX-License-Identifier: AGPL-3.0-only

//! The webhook channel: `POST /api/hook/event/<source>`.
//!
//! Everything HTTP lives here: the source token (`Authorization: Bearer vevt_…`), the optional
//! HMAC signature (`X-Virca-Signature` or `X-Hub-Signature-256: sha256=<hex>`), and the answers
//! to the sender (202, 401, 413, 429 / 503 with Retry-After). The token hash and the sealed secret
//! are this channel's config (`event_channel_webhook`), kept apart from the source itself.

use axum::body::Bytes;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use virca_proto::now_ms;

use super::{enqueue, Event, Refused};
use crate::incidents::{store, SOURCE_TOKEN_PREFIX};

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)
}

fn retry_after(code: StatusCode, secs: u64, msg: &str) -> Response {
    let mut r = (code, Json(json!({"error": msg}))).into_response();
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        r.headers_mut().insert("retry-after", v);
    }
    r
}

pub async fn hook(
    State(s): State<Arc<crate::registry::State>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let st = match store() {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let denied = || (StatusCode::UNAUTHORIZED, Json(json!({"error": "source token required"}))).into_response();
    let Some(token) = bearer(&headers) else { return denied() };
    let secret: Option<String> = {
        let db = st.db.lock().unwrap();
        db.query_row(
            "SELECT w.secret FROM event_channel_webhook w JOIN event_source s ON s.name = w.source
             WHERE w.source=?1 AND w.token_hash=?2 AND s.channel='webhook' AND s.revoked=0",
            params![name, crate::auth::token_hash(token)],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };
    let Some(secret) = secret else { return denied() };
    if !secret.is_empty() {
        let Ok(key) = crate::secrets::open(&secret) else {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "cannot open the source secret"})))
                .into_response();
        };
        let want = format!("sha256={}", hex::encode(crate::chat::hmac_sha256(key.as_bytes(), &body)));
        let got = ["x-virca-signature", "x-hub-signature-256"]
            .iter()
            .find_map(|k| headers.get(*k).and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let same = want.len() == got.len() && want.bytes().zip(got.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        if !same {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad signature"}))).into_response();
        }
    }
    let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let ev = Event {
        source: name,
        channel: "webhook".into(),
        received_ms: now_ms(),
        content_type: header("content-type"),
        // Display only; never the token or the signature.
        meta: json!({"user_agent": header("user-agent")}),
        body: body.to_vec(),
    };
    match enqueue(ev).await {
        // Queued either way; say so when nothing will read the queue, or the sender sees a 202 and no incident.
        Ok(()) if !crate::incidents::processor_on(&s) => (
            StatusCode::ACCEPTED,
            Json(json!({"queued": true, "processor": "off", "note": "the incident processor is off: events wait in the queue until it is turned on"})),
        )
            .into_response(),
        Ok(()) => (StatusCode::ACCEPTED, Json(json!({"queued": true}))).into_response(),
        Err(Refused::UnknownSource) => denied(),
        Err(Refused::TooLarge { max_kb }) => {
            (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": format!("body over {max_kb} KB")}))).into_response()
        }
        Err(Refused::Rate { retry_after: s }) => retry_after(StatusCode::TOO_MANY_REQUESTS, s, "too many events from this source"),
        Err(Refused::QueueFull) => retry_after(StatusCode::SERVICE_UNAVAILABLE, 30, "the event queue is full"),
        Err(Refused::Store(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response(),
    }
}

/// Config `{secret?}`: makes the source token (shown once; only its hash is kept) and seals the
/// optional HMAC secret.
pub(super) fn create(db: &Connection, source: &str, config: &Value) -> Result<Value, String> {
    let secret = config.get("secret").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let sealed =
        if secret.is_empty() { String::new() } else { crate::secrets::seal(&secret).map_err(|e| e.to_string())? };
    let token = format!("{SOURCE_TOKEN_PREFIX}{}", crate::auth::token(24));
    db.execute(
        "INSERT OR REPLACE INTO event_channel_webhook (source, token_hash, secret) VALUES (?1,?2,?3)",
        params![source, crate::auth::token_hash(&token), sealed],
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({"token": token, "url": url(source), "signed": !secret.is_empty()}))
}

pub(super) fn describe(db: &Connection, source: &str) -> Value {
    let signed: bool = db
        .query_row("SELECT secret != '' FROM event_channel_webhook WHERE source=?1", [source], |r| r.get(0))
        .unwrap_or(false);
    json!({"url": url(source), "signed": signed})
}

pub(super) fn drop(db: &Connection, source: &str) -> rusqlite::Result<usize> {
    db.execute("DELETE FROM event_channel_webhook WHERE source=?1", [source])
}

fn url(source: &str) -> String {
    format!("/api/hook/event/{source}")
}

/// Received now, for tests that skip HTTP.
#[cfg(test)]
pub fn event(source: &str, body: &[u8], received_ms: i64) -> Event {
    Event {
        source: source.into(),
        channel: "webhook".into(),
        received_ms,
        content_type: "application/json".into(),
        meta: json!({}),
        body: body.to_vec(),
    }
}
