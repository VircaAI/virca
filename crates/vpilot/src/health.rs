// SPDX-License-Identifier: AGPL-3.0-only
//! The console's Health screen: this VPILOT's version, build, uptime, data folder and database
//! size; whether VSERV's MCP answers (VSERV's public `/api/health`, no token, plus the time of the
//! last MCP answer a run got); and the pilot API certificate (subject, fingerprint, expiry).
//! Provider reachability is the settings connection test, run on demand from the screen.

use std::path::Path;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::ApiResult;
use crate::app::App;
use crate::caller::Principal;

/// A certificate this close to its end is a warning.
pub const CERT_WARN_DAYS: i64 = 30;

/// Subject common name and validity end (ms) of a certificate, read from its DER.
#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub subject: String,
    pub not_after_ms: i64,
}

/// One DER element at `buf[at..]`: (tag, content range, end).
fn tlv(buf: &[u8], at: usize) -> Option<(u8, std::ops::Range<usize>, usize)> {
    let tag = *buf.get(at)?;
    let first = *buf.get(at + 1)? as usize;
    let (len, start) = if first < 0x80 {
        (first, at + 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | *buf.get(at + 2 + k)? as usize;
        }
        (len, at + 2 + n)
    };
    let end = start.checked_add(len)?;
    (end <= buf.len()).then_some((tag, start..end, end))
}

fn der_time(tag: u8, s: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(s).ok()?.trim_end_matches('Z');
    let full = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSS, years 50-99 are 19xx.
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            format!("{}{}", if yy >= 50 { 19 } else { 20 }, s)
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    let t = chrono::NaiveDateTime::parse_from_str(full.get(0..14)?, "%Y%m%d%H%M%S").ok()?;
    Some(t.and_utc().timestamp_millis())
}

/// The subject CN (or "") and notAfter of an X.509 certificate.
pub fn cert_info(der: &[u8]) -> Option<CertInfo> {
    let (_, cert, _) = tlv(der, 0)?;
    let (_, tbs, _) = tlv(der, cert.start)?;
    let mut at = tbs.start;
    let (tag, _, end) = tlv(der, at)?;
    if tag == 0xa0 {
        at = end; // [0] version
    }
    let mut fields = Vec::new();
    while at < tbs.end && fields.len() < 5 {
        let (tag, body, end) = tlv(der, at)?;
        fields.push((tag, body));
        at = end;
    }
    // serial, signature algorithm, issuer, validity, subject
    let (_, validity) = fields.get(3)?.clone();
    let (_, nb, nb_end) = tlv(der, validity.start)?;
    let _ = nb;
    let (na_tag, na, _) = tlv(der, nb_end)?;
    let not_after_ms = der_time(na_tag, &der[na])?;
    let (_, subject) = fields.get(4)?.clone();
    // The value after the commonName OID (2.5.4.3) anywhere in the subject.
    let sub = &der[subject.clone()];
    let cn = sub
        .windows(5)
        .position(|w| w == [0x06, 0x03, 0x55, 0x04, 0x03])
        .and_then(|i| tlv(sub, i + 5))
        .map(|(_, r, _)| String::from_utf8_lossy(&sub[r]).to_string())
        .unwrap_or_default();
    Some(CertInfo { subject: cn, not_after_ms })
}

/// The certificate part of Health, with its warning state.
pub fn cert_status(pem: &str, fingerprint: &str, now: i64) -> Value {
    let info = CertificateDer::from_pem_slice(pem.as_bytes()).ok().and_then(|d| cert_info(d.as_ref()));
    match info {
        None => json!({"state": "unknown", "fingerprint": fingerprint}),
        Some(i) => {
            let days = (i.not_after_ms - now).div_euclid(86_400_000);
            let state = if i.not_after_ms <= now {
                "expired"
            } else if days < CERT_WARN_DAYS {
                "expiring"
            } else {
                "ok"
            };
            json!({
                "state": state, "subject": i.subject, "fingerprint": fingerprint,
                "not_after_ms": i.not_after_ms, "days_left": days,
            })
        }
    }
}

fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// VSERV's public health check next to its MCP endpoint (`…/mcp` → `…/api/health`): no token.
async fn vserv_health(mcp_url: &str) -> Value {
    let Some(base) = mcp_url.trim().strip_suffix("/mcp") else {
        return json!({"checked": false, "error": "vserv.mcp.url does not end in /mcp"});
    };
    let url = format!("{base}/api/health");
    let started = std::time::Instant::now();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(3)).build();
    let r = match http {
        Ok(h) => h.get(&url).send().await,
        Err(e) => return json!({"checked": false, "error": e.to_string()}),
    };
    match r {
        Ok(res) if res.status().is_success() => {
            json!({"checked": true, "ok": true, "latency_ms": started.elapsed().as_millis() as u64})
        }
        Ok(res) => json!({"checked": true, "ok": false, "error": format!("HTTP {}", res.status())}),
        Err(e) => json!({"checked": true, "ok": false, "error": e.to_string()}),
    }
}

/// `GET /pilot/api/health`.
pub async fn report(app: &App, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let now = now_ms();
    let meta = app.meta();
    let data = &app.state.data_dir;
    let db = file_size(&data.join("pilot.db")) + file_size(&data.join("pilot.db-wal"));
    let vserv = if meta.mcp_url.is_empty() { json!({"checked": false}) } else { vserv_health(&meta.mcp_url).await };
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build": env!("VPILOT_VERSION_LINE"),
        "started_ms": app.started_ms,
        "uptime_ms": now - app.started_ms,
        "listen": meta.listen,
        "data_dir": data.display().to_string(),
        "db_bytes": db,
        "running": app.running(),
        "max_running": app.max_running,
        "ai_enabled": crate::ai::profiles::ai_enabled(&app.state),
        "vserv": {
            "mcp_url": meta.mcp_url,
            "health": vserv,
            "last_contact": crate::mcp_http::last_contact(),
        },
        "cert": cert_status(&meta.cert_pem, &meta.cert_fingerprint, now),
        "cert_warn_days": CERT_WARN_DAYS,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(not_after: (i32, u8, u8)) -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["vpilot".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "VIRCA vpilot");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        params.self_signed(&key).unwrap().pem()
    }

    fn ms(y: i32, m: u32, d: u32) -> i64 {
        chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp_millis()
    }

    #[test]
    fn certificate_expiry_is_read_and_warned_about() {
        let now = ms(2026, 12, 24);
        let ok = cert_status(&cert((2099, 12, 31)), "ab", now);
        assert_eq!((ok["state"].clone(), ok["subject"].clone()), (json!("ok"), json!("VIRCA vpilot")));
        assert_eq!(ok["not_after_ms"], ms(2099, 12, 31));
        let soon = cert_status(&cert((2027, 1, 10)), "ab", now);
        assert_eq!((soon["state"].clone(), soon["days_left"].clone()), (json!("expiring"), json!(17)));
        let gone = cert_status(&cert((2026, 12, 1)), "ab", now);
        assert_eq!(gone["state"], "expired");
        assert_eq!(cert_status("not a cert", "ab", now)["state"], "unknown");
    }

    #[tokio::test]
    async fn health_reports_the_node_and_checks_vserv_without_a_token() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let app_v = axum::Router::new().route("/api/health", axum::routing::get(|| async { "ok" }));
        tokio::spawn(async move { axum::serve(l, app_v).await.unwrap() });
        let app = App::new(std::sync::Arc::new(crate::state::State::for_test()), 3);
        app.set_meta(crate::app::NodeMeta {
            listen: "127.0.0.1:7802".into(),
            mcp_url: format!("http://{addr}/mcp"),
            cert_pem: cert((2099, 1, 1)),
            cert_fingerprint: "ff".into(),
        });
        let viewer = Principal { name: "v".into(), perms: vec!["view".into()] };
        let h = report(&app, &viewer).await.unwrap();
        assert_eq!(h["vserv"]["health"]["ok"], true, "{h}");
        assert_eq!((h["max_running"].clone(), h["cert"]["state"].clone()), (json!(3), json!("ok")));
        assert!(h["build"].as_str().unwrap().starts_with("vpilot "));
        app.set_meta(crate::app::NodeMeta { mcp_url: "http://127.0.0.1:1/mcp".into(), ..Default::default() });
        let h = report(&app, &viewer).await.unwrap();
        assert_eq!((h["vserv"]["health"]["ok"].clone(), h["cert"]["state"].clone()), (json!(false), json!("unknown")));
        assert_eq!(report(&app, &Principal::default()).await.unwrap_err().0, crate::api::StatusCode::FORBIDDEN);
    }
}
