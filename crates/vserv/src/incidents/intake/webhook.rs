// SPDX-License-Identifier: AGPL-3.0-only

//! The webhook channel: `POST /api/hook/event/<source>`.
//!
//! Everything HTTP lives here: the source token (`Authorization: Bearer vevt_…`), the optional
//! HMAC signature (checked when the source has a secret: the header and format its adapter or the
//! source declare, else `X-Virca-Signature` or `X-Hub-Signature-256: sha256=<hex>`), and the answers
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

use virca_incident::adapter::Signature;

use super::{enqueue, Event, Refused};
use crate::incidents::{store, SOURCE_TOKEN_PREFIX};

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)
}

/// Whether the request carries the HMAC-SHA256 signature of `body` keyed with `key`: in the declared
/// header and format, else in `X-Virca-Signature` or `X-Hub-Signature-256` as `sha256=<hex>`.
fn signed(sig: Option<&Signature>, key: &[u8], body: &[u8], headers: &HeaderMap) -> bool {
    let digest = hex::encode(crate::chat::hmac_sha256(key, body));
    let value = |h: &str| headers.get(h).and_then(|v| v.to_str().ok());
    match sig {
        Some(s) => value(&s.header.to_ascii_lowercase()).is_some_and(|v| s.matches(v, &digest)),
        None => {
            let default = Signature { header: String::new(), format: "sha256=<hex>".into(), list: false };
            ["x-virca-signature", "x-hub-signature-256"]
                .iter()
                .find_map(|h| value(h))
                .is_some_and(|v| default.matches(v, &digest))
        }
    }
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
    let found: Option<(String, Option<Signature>)> = {
        let db = st.db.lock().unwrap();
        db.query_row(
            "SELECT w.secret, s.adapter, s.overrides FROM event_channel_webhook w JOIN event_source s ON s.name = w.source
             WHERE w.source=?1 AND w.token_hash=?2 AND s.channel='webhook' AND s.revoked=0",
            params![name, crate::auth::token_hash(token)],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        )
        .optional()
        .ok()
        .flatten()
        .map(|(secret, adapter, ov)| {
            let ov: crate::incidents::SourceOverrides = serde_json::from_str(&ov).unwrap_or_default();
            (secret, crate::incidents::signature_of(&db, &adapter, &ov))
        })
    };
    let Some((secret, sig)) = found else { return denied() };
    if !secret.is_empty() {
        let Ok(key) = crate::secrets::open(&secret) else {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "cannot open the source secret"})))
                .into_response();
        };
        if !signed(sig.as_ref(), key.as_bytes(), &body, &headers) {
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
        "INSERT OR REPLACE INTO event_channel_webhook (source, token_hash, token_hint, secret) VALUES (?1,?2,?3,?4)",
        params![source, crate::auth::token_hash(&token), hint(&token), sealed],
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({"token": token, "url": url(source), "signed": !secret.is_empty(), "token_hint": hint(&token)}))
}

/// `vevt_…` and the token's last 4 characters: enough to tell tokens apart, never enough to use one.
fn hint(token: &str) -> String {
    let tail: String = token.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{SOURCE_TOKEN_PREFIX}…{tail}")
}

/// Sets or clears the source's HMAC secret (sealed at rest; no API returns it). The token stays.
pub(super) fn set_secret(db: &Connection, source: &str, secret: Option<&str>) -> Result<(), String> {
    let sealed = match secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => crate::secrets::seal(s).map_err(|e| e.to_string())?,
        None => String::new(),
    };
    let n = db
        .execute("UPDATE event_channel_webhook SET secret=?2 WHERE source=?1", params![source, sealed])
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err(format!("{source} has no webhook channel"));
    }
    Ok(())
}

/// A new token for the source (shown once); the old token is refused from now on. The secret stays.
pub(super) fn reissue(db: &Connection, source: &str) -> Result<Value, String> {
    let token = format!("{SOURCE_TOKEN_PREFIX}{}", crate::auth::token(24));
    let n = db
        .execute(
            "UPDATE event_channel_webhook SET token_hash=?2, token_hint=?3 WHERE source=?1",
            params![source, crate::auth::token_hash(&token), hint(&token)],
        )
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err(format!("{source} has no webhook channel"));
    }
    Ok(json!({"token": token, "url": url(source), "token_hint": hint(&token)}))
}

pub(super) fn describe(db: &Connection, source: &str) -> Value {
    let (signed, token_hint): (bool, String) = db
        .query_row("SELECT secret != '', token_hint FROM event_channel_webhook WHERE source=?1", [source], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap_or((false, String::new()));
    json!({"url": url(source), "signed": signed, "token_hint": token_hint})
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

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn a_signature_is_checked_in_the_declared_header_and_format_or_the_default_headers() {
        let (key, body) = (b"s3cret".as_slice(), b"{\"id\": 1}".as_slice());
        let hex = hex::encode(crate::chat::hmac_sha256(key, body));
        // Nothing declared: the default headers with sha256=<hex>.
        assert!(signed(None, key, body, &headers(&[("x-hub-signature-256", format!("sha256={hex}"))])));
        assert!(signed(None, key, body, &headers(&[("x-virca-signature", format!("sha256={hex}"))])));
        assert!(!signed(None, key, body, &headers(&[("x-virca-signature", format!("v1={hex}"))])));
        assert!(!signed(None, key, body, &HeaderMap::new()));
        // Declared: its header (any case), its format, and a list while a secret is rotated.
        let sig = Signature { header: "X-Tool-Signature".into(), format: "v1=<hex>".into(), list: true };
        assert!(signed(Some(&sig), key, body, &headers(&[("x-tool-signature", format!("v1=deadbeef,v1={hex}"))])));
        assert!(
            !signed(Some(&sig), key, body, &headers(&[("x-hub-signature-256", format!("sha256={hex}"))])),
            "only the declared header"
        );
        assert!(!signed(Some(&sig), key, b"other body", &headers(&[("x-tool-signature", format!("v1={hex}"))])));
    }
}
