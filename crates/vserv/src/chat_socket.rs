// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;
use virca_proto::now_ms;

use crate::chat;
use crate::chat_client::{self, SlackError};
use crate::chat_ingest;
use crate::chat_types::{ConnectionState, SlackEnvelope, SlackMode, SlashCommandData};
use crate::registry::State;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const PONG_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_BACKOFF_SECS: u64 = 1;
const MAX_BACKOFF_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub enum SocketFrame {
    Hello,
    Disconnect { reason: String },
    EventsApi { envelope_id: String, event_id: String, payload: Value },
    Interactive { envelope_id: String, payload: Value },
    SlashCommands { envelope_id: String, cmd: SlashCommandData },
    Unknown { envelope_id: Option<String> },
}

pub fn parse_frame(text: &str) -> Option<SocketFrame> {
    let v: Value = serde_json::from_str(text).ok()?;
    let kind = v["type"].as_str()?;
    let envelope_id = v["envelope_id"].as_str().map(String::from);
    match kind {
        "hello" => Some(SocketFrame::Hello),
        "disconnect" => Some(SocketFrame::Disconnect { reason: v["reason"].as_str().unwrap_or("").to_string() }),
        "events_api" => {
            let envelope_id = envelope_id?;
            let payload = v["payload"].clone();
            let event_id = payload["event_id"].as_str().unwrap_or("").to_string();
            Some(SocketFrame::EventsApi { envelope_id, event_id, payload })
        }
        "interactive" => {
            let envelope_id = envelope_id?;
            Some(SocketFrame::Interactive { envelope_id, payload: v["payload"].clone() })
        }
        "slash_commands" => {
            let envelope_id = envelope_id?;
            let cmd = chat_ingest::parse_slash_command_json(&v["payload"]);
            Some(SocketFrame::SlashCommands { envelope_id, cmd })
        }
        _ => Some(SocketFrame::Unknown { envelope_id }),
    }
}

pub fn is_fatal_socket_error(err: &SlackError) -> bool {
    match err {
        SlackError::Permanent { code, .. } => [
            "invalid_auth",
            "not_authed",
            "account_inactive",
            "token_revoked",
            "link_disabled",
            "missing_scope",
            "no app token",
            "no bot token",
        ]
        .iter()
        .any(|x| code.contains(x)),
        _ => false,
    }
}

fn allowed_ws_url(url: &str) -> bool {
    let u = url.trim();
    if u.starts_with("wss://") {
        return true;
    }
    let Some(rest) = u.strip_prefix("ws://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(b) = authority.strip_prefix('[') {
        b.split_once(']').map(|(h, _)| h).unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn set_status(s: &State, state: ConnectionState, err: Option<&str>) {
    let mut st = s.chat.status.lock().unwrap();
    st.state = state;
    if let Some(e) = err {
        st.last_error = e.to_string();
    } else if matches!(state, ConnectionState::Connected | ConnectionState::Disconnected) {
        st.last_error.clear();
    }
}

fn touch_ping(s: &State) {
    let mut st = s.chat.status.lock().unwrap();
    st.last_ping_ms = now_ms();
}

enum SessionEnd {
    Reload,
    ImmediateReconnect,
    Fatal(String),
    Reconnect(String),
}

fn ack_json(envelope_id: &str, payload: Option<Value>) -> String {
    match payload {
        Some(p) => json!({"envelope_id": envelope_id, "payload": p}).to_string(),
        None => json!({"envelope_id": envelope_id}).to_string(),
    }
}

async fn run_session(
    s: &Arc<State>,
    ws_url: &str,
    reload_rx: &mut tokio::sync::watch::Receiver<u64>,
    backoff_secs: &mut u64,
) -> SessionEnd {
    let conn = tokio::select! {
        changed = reload_rx.changed() => {
            if changed.is_err() {
                return SessionEnd::Fatal("runtime closed".into());
            }
            return SessionEnd::Reload;
        }
        _ = tokio::time::sleep(CONNECT_TIMEOUT) => {
            return SessionEnd::Reconnect("ws connect timeout".into());
        }
        res = tokio_tungstenite::connect_async(ws_url) => match res {
            Ok((ws, _)) => ws,
            Err(e) => return SessionEnd::Reconnect(format!("ws connect: {e}")),
        }
    };
    set_status(s, ConnectionState::Connected, None);
    touch_ping(s);
    tracing::info!(target: "chat", "slack socket mode connected");

    let (mut write, mut read) = conn.split();
    let mut ping_tick = tokio::time::interval(PING_INTERVAL);
    ping_tick.tick().await;
    let mut last_pong = Instant::now();

    loop {
        tokio::select! {
            changed = reload_rx.changed() => {
                let _ = write.send(Message::Close(None)).await;
                if changed.is_err() {
                    return SessionEnd::Fatal("runtime closed".into());
                }
                return SessionEnd::Reload;
            }
            _ = ping_tick.tick() => {
                if last_pong.elapsed() > PONG_TIMEOUT {
                    let _ = write.send(Message::Close(None)).await;
                    return SessionEnd::Reconnect("pong timeout (20s)".into());
                }
                if let Err(e) = write.send(Message::Ping(Vec::new().into())).await {
                    return SessionEnd::Reconnect(format!("ping failed: {e}"));
                }
            }
            msg = read.next() => {
                let Some(msg) = msg else {
                    return SessionEnd::Reconnect("socket closed by peer".into());
                };
                match msg {
                    Ok(Message::Text(text)) => {
                        let Some(frame) = parse_frame(text.as_str()) else {
                            continue;
                        };
                        match frame {
                            SocketFrame::Hello => {
                                *backoff_secs = MIN_BACKOFF_SECS;
                                set_status(s, ConnectionState::Connected, None);
                                last_pong = Instant::now();
                                touch_ping(s);
                            }
                            SocketFrame::Disconnect { reason } => {
                                let _ = write.send(Message::Close(None)).await;
                                if reason == "refresh_requested" {
                                    tracing::info!(target: "chat", "slack requested socket refresh; reconnecting immediately");
                                    return SessionEnd::ImmediateReconnect;
                                }
                                if reason == "link_disabled" {
                                    return SessionEnd::Fatal("link_disabled".into());
                                }
                                return SessionEnd::Reconnect(format!("disconnect: {reason}"));
                            }
                            SocketFrame::EventsApi { envelope_id, event_id, payload } => {
                                *backoff_secs = MIN_BACKOFF_SECS;
                                if let Err(e) = write.send(Message::Text(ack_json(&envelope_id, None).into())).await {
                                    return SessionEnd::Reconnect(format!("ack send failed: {e}"));
                                }
                                let st = s.clone();
                                tokio::spawn(async move {
                                    let _ = chat_ingest::dispatch(&st, SlackEnvelope::Events { event_id, payload }).await;
                                });
                            }
                            SocketFrame::Interactive { envelope_id, payload } => {
                                *backoff_secs = MIN_BACKOFF_SECS;
                                if payload["type"] == "view_submission" {
                                    let resp = chat_ingest::dispatch(s, SlackEnvelope::Interactive { payload }).await;
                                    if let Err(e) = write.send(Message::Text(ack_json(&envelope_id, resp).into())).await {
                                        return SessionEnd::Reconnect(format!("ack send failed: {e}"));
                                    }
                                } else {
                                    if let Err(e) = write.send(Message::Text(ack_json(&envelope_id, None).into())).await {
                                        return SessionEnd::Reconnect(format!("ack send failed: {e}"));
                                    }
                                    let _ = chat_ingest::dispatch(s, SlackEnvelope::Interactive { payload }).await;
                                }
                            }
                            SocketFrame::SlashCommands { envelope_id, cmd } => {
                                *backoff_secs = MIN_BACKOFF_SECS;
                                let resp = chat_ingest::dispatch(s, SlackEnvelope::SlashCommand(cmd)).await;
                                if let Err(e) = write.send(Message::Text(ack_json(&envelope_id, resp).into())).await {
                                    return SessionEnd::Reconnect(format!("ack send failed: {e}"));
                                }
                            }
                            SocketFrame::Unknown { envelope_id } => {
                                if let Some(id) = envelope_id {
                                    let _ = write.send(Message::Text(ack_json(&id, None).into())).await;
                                }
                            }
                        }
                    }
                    Ok(Message::Ping(data)) => {
                        last_pong = Instant::now();
                        touch_ping(s);
                        let _ = write.send(Message::Pong(data)).await;
                    }
                    Ok(Message::Pong(_)) => {
                        last_pong = Instant::now();
                        touch_ping(s);
                    }
                    Ok(Message::Close(_)) => {
                        return SessionEnd::Reconnect("close frame received".into());
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return SessionEnd::Reconnect(format!("ws read error: {e}"));
                    }
                }
            }
        }
    }
}

pub fn spawn(s: Arc<State>) {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tokio::spawn(async move {
        let mut reload_rx = s.chat.subscribe_reload();
        let mut backoff_secs = MIN_BACKOFF_SECS;

        loop {
            if chat::mode(&s) != SlackMode::Socket || !chat::configured(&s) {
                set_status(&s, ConnectionState::Disconnected, None);
                backoff_secs = MIN_BACKOFF_SECS;
                if reload_rx.changed().await.is_err() {
                    break;
                }
                continue;
            }

            set_status(&s, ConnectionState::Reconnecting, None);

            let st_auth = s.clone();
            if let Ok(Ok(ident)) = tokio::task::spawn_blocking(move || chat_client::auth_test(&st_auth)).await {
                if reload_rx.has_changed().unwrap_or(false) {
                    let _ = reload_rx.borrow_and_update();
                    backoff_secs = MIN_BACKOFF_SECS;
                    continue;
                }
                chat::cache_identity(&s, &ident);
            }
            if reload_rx.has_changed().unwrap_or(false) {
                let _ = reload_rx.borrow_and_update();
                backoff_secs = MIN_BACKOFF_SECS;
                continue;
            }

            let st_open = s.clone();
            let open_res = tokio::task::spawn_blocking(move || chat_client::connections_open(&st_open)).await;
            let ws_url = match open_res {
                Ok(Ok(u)) if allowed_ws_url(&u) => u,
                Ok(Ok(u)) => {
                    let msg = format!("refused non-tls websocket url: {u}");
                    set_status(&s, ConnectionState::Error, Some(&msg));
                    if reload_rx.changed().await.is_err() {
                        break;
                    }
                    continue;
                }
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    if is_fatal_socket_error(&e) {
                        tracing::warn!(target: "chat", error = %msg, "fatal socket mode error; waiting for settings update");
                        set_status(&s, ConnectionState::Error, Some(&msg));
                        if reload_rx.changed().await.is_err() {
                            break;
                        }
                        backoff_secs = MIN_BACKOFF_SECS;
                        continue;
                    }
                    tracing::warn!(target: "chat", error = %msg, backoff_secs, "socket mode open failed; retrying");
                    set_status(&s, ConnectionState::Reconnecting, Some(&msg));
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                        r = reload_rx.changed() => {
                            if r.is_err() { break; }
                            backoff_secs = MIN_BACKOFF_SECS;
                            continue;
                        }
                    }
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                    continue;
                }
                Err(e) => {
                    set_status(&s, ConnectionState::Reconnecting, Some(&e.to_string()));
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                    continue;
                }
            };

            if reload_rx.has_changed().unwrap_or(false) {
                let _ = reload_rx.borrow_and_update();
                backoff_secs = MIN_BACKOFF_SECS;
                continue;
            }
            match run_session(&s, &ws_url, &mut reload_rx, &mut backoff_secs).await {
                SessionEnd::Reload => {
                    backoff_secs = MIN_BACKOFF_SECS;
                }
                SessionEnd::ImmediateReconnect => {
                    backoff_secs = MIN_BACKOFF_SECS;
                }
                SessionEnd::Fatal(msg) => {
                    tracing::warn!(target: "chat", error = %msg, "fatal socket mode disconnect; waiting for settings update");
                    set_status(&s, ConnectionState::Error, Some(&msg));
                    if reload_rx.changed().await.is_err() {
                        break;
                    }
                    backoff_secs = MIN_BACKOFF_SECS;
                }
                SessionEnd::Reconnect(msg) => {
                    tracing::warn!(target: "chat", error = %msg, backoff_secs, "socket mode disconnected; reconnecting");
                    set_status(&s, ConnectionState::Reconnecting, Some(&msg));
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                        r = reload_rx.changed() => {
                            if r.is_err() { break; }
                            backoff_secs = MIN_BACKOFF_SECS;
                            continue;
                        }
                    }
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_ops::Principal;

    #[test]
    fn parses_all_five_socket_mode_frame_types() {
        assert!(matches!(parse_frame(r#"{"type":"hello","num_connections":1}"#), Some(SocketFrame::Hello)));
        match parse_frame(r#"{"type":"disconnect","reason":"refresh_requested"}"#).unwrap() {
            SocketFrame::Disconnect { reason } => assert_eq!(reason, "refresh_requested"),
            other => panic!("unexpected {other:?}"),
        }
        match parse_frame(
            r#"{"type":"events_api","envelope_id":"env-1","payload":{"event_id":"Ev99","event":{"type":"app_mention"}}}"#,
        )
        .unwrap()
        {
            SocketFrame::EventsApi { envelope_id, event_id, .. } => {
                assert_eq!(envelope_id, "env-1");
                assert_eq!(event_id, "Ev99");
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_frame(
            r#"{"type":"interactive","envelope_id":"env-2","payload":{"type":"block_actions","actions":[]}}"#,
        )
        .unwrap()
        {
            SocketFrame::Interactive { envelope_id, payload } => {
                assert_eq!(envelope_id, "env-2");
                assert_eq!(payload["type"], json!("block_actions"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_frame(
            r#"{"type":"slash_commands","envelope_id":"env-3","payload":{"user_id":"U1","channel_id":"C1","text":"me","response_url":"https://hooks.slack.com/x"}}"#,
        )
        .unwrap()
        {
            SocketFrame::SlashCommands { envelope_id, cmd } => {
                assert_eq!(envelope_id, "env-3");
                assert_eq!((cmd.user_id.as_str(), cmd.channel_id.as_str(), cmd.text.as_str()), ("U1", "C1", "me"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn classifies_fatal_vs_transient_socket_errors() {
        assert!(is_fatal_socket_error(&SlackError::Permanent {
            method: "apps.connections.open".into(),
            code: "invalid_auth".into(),
        }));
        assert!(is_fatal_socket_error(&SlackError::Permanent {
            method: "apps.connections.open".into(),
            code: "link_disabled".into(),
        }));
        assert!(!is_fatal_socket_error(&SlackError::Transient {
            method: "apps.connections.open".into(),
            detail: "too_many_websockets".into(),
        }));
        assert!(!is_fatal_socket_error(&SlackError::RateLimited {
            method: "apps.connections.open".into(),
            retry_after_ms: 5_000,
        }));
    }

    #[test]
    fn configured_branches_by_slack_mode() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);

        assert_eq!(chat::mode(&st), SlackMode::Socket);
        assert!(!chat::configured(&st));

        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-1".into()),
                app_token: Some("xapp-1".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(chat::mode(&st), SlackMode::Socket);
        assert!(chat::configured(&st));

        chat::update(&st, &boss, &chat::SettingsBody { mode: Some("http".into()), ..Default::default() }).unwrap();
        assert_eq!(chat::mode(&st), SlackMode::Http);
        assert!(!chat::configured(&st), "http mode needs signing_secret");

        chat::update(&st, &boss, &chat::SettingsBody { signing_secret: Some("sec-1".into()), ..Default::default() })
            .unwrap();
        assert!(chat::configured(&st));

        chat::update(&st, &boss, &chat::SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();
        assert_eq!(chat::mode(&st), SlackMode::Off);
        assert!(!chat::configured(&st));
    }

    #[test]
    fn allowed_ws_url_rejects_userinfo_bypass_and_non_loopback() {
        assert!(allowed_ws_url("wss://wss-primary.slack.com/link/?ticket=abc"));
        assert!(allowed_ws_url("ws://127.0.0.1:9000/ws"));
        assert!(allowed_ws_url("ws://localhost:9000/ws"));
        assert!(allowed_ws_url("ws://[::1]:9000/ws"));
        assert!(!allowed_ws_url("ws://127.0.0.1:80@evil.invalid/ws"));
        assert!(!allowed_ws_url("ws://localhost:pass@evil.invalid/ws"));
        assert!(!allowed_ws_url("ws://[::1]@evil.invalid/ws"));
        assert!(!allowed_ws_url("ws://example.com/ws"));
        assert!(!allowed_ws_url("http://127.0.0.1/ws"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn socket_mode_backoff_increases_on_ws_failure_and_hot_reload_cancels_stalled_connect() {
        use axum::extract::Path;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::Mutex;

        crate::secrets::init_for_test();

        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);

        let open_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let ot = open_times.clone();
        let ws_url = format!("ws://{closed_addr}/link");
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>| {
                let ot = ot.clone();
                let ws_url = ws_url.clone();
                async move {
                    if m == "apps.connections.open" {
                        ot.lock().unwrap().push(Instant::now());
                        return Json(json!({"ok": true, "url": ws_url}));
                    }
                    Json(json!({"ok": true, "team_id": "T1", "team": "W1", "user_id": "U1", "bot_id": "B1"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-1".into()),
                app_token: Some("xapp-1".into()),
                api_base: Some(format!("http://{addr}/api")),
                ..Default::default()
            },
        )
        .unwrap();

        spawn(st.clone());
        tokio::time::sleep(Duration::from_millis(3400)).await;
        chat::update(&st, &boss, &chat::SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();

        let times = open_times.lock().unwrap().clone();
        assert!(times.len() >= 3, "expected at least 3 open attempts, got {}", times.len());
        let gap1 = times[1].duration_since(times[0]).as_millis();
        let gap2 = times[2].duration_since(times[1]).as_millis();
        assert!(
            gap1 >= 800 && gap2 >= 1700,
            "expected exponential backoff (1s then 2s), got gap1={gap1}ms gap2={gap2}ms"
        );

        let stall_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_l.local_addr().unwrap();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let acc = accepted.clone();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = stall_l.accept().await {
                acc.notify_one();
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let stall_ws = format!("ws://{stall_addr}/stall");
        let app2 = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>| {
                let stall_ws = stall_ws.clone();
                async move {
                    if m == "apps.connections.open" {
                        return Json(json!({"ok": true, "url": stall_ws}));
                    }
                    Json(json!({"ok": true, "team_id": "T1", "team": "W1", "user_id": "U1", "bot_id": "B1"}))
                }
            }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l2, app2).await.unwrap() });

        let st2 = Arc::new(State::for_test());
        st2.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss2 = Principal::for_test(&st2, "boss", "admin", false);
        chat::update(
            &st2,
            &boss2,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-1".into()),
                app_token: Some("xapp-1".into()),
                api_base: Some(format!("http://{addr2}/api")),
                ..Default::default()
            },
        )
        .unwrap();
        spawn(st2.clone());
        tokio::time::timeout(Duration::from_secs(3), accepted.notified())
            .await
            .expect("connect_async reached stall server");

        chat::update(&st2, &boss2, &chat::SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(st2.chat.status.lock().unwrap().state, ConnectionState::Disconnected);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn inflight_auth_test_does_not_resurrect_cleared_identity_and_update_validates_before_mutating() {
        use axum::extract::Path;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        crate::secrets::init_for_test();
        let auth_started = Arc::new(tokio::sync::Notify::new());
        let auth_release = Arc::new(tokio::sync::Notify::new());
        let as_clone = auth_started.clone();
        let ar_clone = auth_release.clone();

        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>| {
                let as_clone = as_clone.clone();
                let ar_clone = ar_clone.clone();
                async move {
                    if m == "auth.test" {
                        as_clone.notify_one();
                        ar_clone.notified().await;
                        return Json(json!({
                            "ok": true,
                            "team_id": "T_OLD_WS",
                            "team": "OldWorkspace",
                            "user_id": "U_OLD_BOT",
                            "bot_id": "B_OLD"
                        }));
                    }
                    Json(json!({"ok": false, "error": "invalid_auth"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-old".into()),
                app_token: Some("xapp-old".into()),
                api_base: Some(format!("http://{addr}/api")),
                ..Default::default()
            },
        )
        .unwrap();

        spawn(st.clone());
        tokio::time::timeout(Duration::from_secs(3), auth_started.notified()).await.unwrap();

        let bad_err = chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("off".into()),
                api_base: Some("http://non-loopback.example.com/api".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(bad_err.0, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(chat::mode(&st), SlackMode::Socket);

        chat::update(
            &st,
            &boss,
            &chat::SettingsBody { mode: Some("off".into()), remove_secrets: true, ..Default::default() },
        )
        .unwrap();
        auth_release.notify_one();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let status = chat::status_view(&st, &boss).unwrap();
        assert_eq!(status["team_id"], json!(""));
        assert_eq!(status["team_name"], json!(""));
        assert_eq!(status["bot_user_id"], json!(""));

        let open_count = Arc::new(AtomicUsize::new(0));
        let oc = open_count.clone();
        let app2 = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>| {
                let oc = oc.clone();
                async move {
                    if m == "apps.connections.open" {
                        oc.fetch_add(1, Ordering::SeqCst);
                        return Json(json!({"ok": false, "error": "missing_scope"}));
                    }
                    Json(json!({"ok": true, "team_id": "T1", "team": "W1", "user_id": "U1", "bot_id": "B1"}))
                }
            }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l2, app2).await.unwrap() });

        let st2 = Arc::new(State::for_test());
        st2.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss2 = Principal::for_test(&st2, "boss", "admin", false);
        chat::update(
            &st2,
            &boss2,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-1".into()),
                app_token: Some("xapp-no-scope".into()),
                api_base: Some(format!("http://{addr2}/api")),
                ..Default::default()
            },
        )
        .unwrap();
        spawn(st2.clone());
        tokio::time::sleep(Duration::from_millis(1400)).await;
        let state_before_off = st2.chat.status.lock().unwrap().state;
        let attempts = open_count.load(Ordering::SeqCst);
        chat::update(&st2, &boss2, &chat::SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();
        assert_eq!(state_before_off, ConnectionState::Error);
        assert_eq!(attempts, 1);
    }
}
