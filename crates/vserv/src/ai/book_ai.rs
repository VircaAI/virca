// SPDX-License-Identifier: AGPL-3.0-only

//! The `vgent` gRPC `AiRequest` bridge for ActionBook `ai_ask` / `ai_struct`: VSERV checks the run and
//! the per-run limit and audits the call; VPILOT makes it ([`crate::ai::complete`]).

use std::sync::Arc;

use serde_json::Value;
use virca_proto::now_ms;

use crate::ai::profiles::max_calls_per_run;
use crate::registry::State;

/// Answers an `ai.request` from host `vid`: only for a run of that host that is still open, within
/// the per-run call limit. Each call is audited (model and token counts, never the prompt).
pub async fn answer(s: &Arc<State>, vid: &str, req: virca_proto::msg::AiRequest) -> virca_proto::msg::AiResponse {
    use virca_proto::msg::AiResponse;
    let fail = |e: String| AiResponse { ok: false, error: e, value: Value::Null };
    let run = s.store.execution(&req.br_exid).ok().flatten();
    match &run {
        Some(e) if e.host_id == vid && matches!(e.status.as_str(), "sent" | "running") => {}
        _ => return fail("no open run of this host with that id".into()),
    }
    if !matches!(req.kind.as_str(), "ask" | "struct") {
        return fail(format!("unknown ai kind {}", req.kind));
    }
    {
        let mut calls = s.ai_calls.lock().unwrap();
        let n = calls.entry(req.br_exid.clone()).or_insert(0);
        if *n >= max_calls_per_run(s) {
            return fail(format!("more than {} AI calls in one run (llm.max_calls_per_run)", max_calls_per_run(s)));
        }
        *n += 1;
    }
    let r = crate::ai::complete_within(
        s,
        &req.kind,
        &req.prompt,
        &req.opts,
        "book",
        &req.br_exid,
        "system",
        req.deadline_ms,
    )
    .await;
    let book = run.map(|e| e.book).unwrap_or_default();
    match r {
        Ok((value, usage)) => {
            crate::ai::trace_store::audit_ai_call(
                s,
                "system",
                &format!("book {book} ai_{}", req.kind),
                &req.br_exid,
                usage["provider"].as_str().unwrap_or(""),
                usage["model"].as_str().unwrap_or(""),
                usage["input_tokens"].as_u64().unwrap_or(0),
                usage["output_tokens"].as_u64().unwrap_or(0),
                usage["cost_micros"].as_u64().unwrap_or(0),
                "",
            );
            AiResponse { ok: true, error: String::new(), value }
        }
        Err(e) => {
            s.store.audit("system", "ai.call_failed", &req.br_exid, &format!("{book} ai_{}: {e}", req.kind), now_ms());
            fail(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_book_ai_ask_through_the_vgent_bridge_fails_with_the_shared_reason_without_a_profile() {
        let s = Arc::new(State::for_test());
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "ai_book",
            content: "",
            sha256: "ai_book",
            title: "ai_book",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        let book = s.store.book("book", "ai_book", None).unwrap().unwrap();
        s.store
            .add_execution("br-ai-1", &book, "vid-1", "web-1", "", &serde_json::json!({}), "admin", "running", now_ms())
            .unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-1".into(),
            kind: "ask".into(),
            prompt: "summarize".into(),
            opts: Value::Null,
            deadline_ms: None,
        };
        let r = answer(&s, "vid-1", req).await;
        assert!(!r.ok);
        assert_eq!(r.error, crate::ai::profiles::AI_NOT_CONFIGURED, "the same reason as Ask and the incident AI");
        // With AI turned off the switch answers first, even once a profile exists.
        crate::ask::enable_builtin_for_test(&s);
        s.store.set_setting("ai.enabled", "false", "t", 1).unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-1".into(),
            kind: "struct".into(),
            prompt: "x".into(),
            opts: Value::Null,
            deadline_ms: None,
        };
        let r = answer(&s, "vid-1", req).await;
        assert_eq!((r.ok, r.error.as_str()), (false, crate::ai::profiles::AI_DISABLED));
    }

    #[tokio::test]
    async fn a_book_ai_call_is_audited_once_with_model_tokens_and_cost() {
        use std::io::{Read, Write};
        crate::secrets::init_for_test();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = Vec::new();
            loop {
                let n = c.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let txt = String::from_utf8_lossy(&got);
                if let Some(he) = txt.find("\r\n\r\n") {
                    let len = txt[..he]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if got.len() >= he + 4 + len {
                        break;
                    }
                }
            }
            let body = r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"secret answer"}],"usage":{"input_tokens":7,"output_tokens":4}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
        });
        let s = Arc::new(State::for_test());
        s.store.set_pilot_setting("llm.provider", "anthropic", "t", 1).unwrap();
        s.store.set_pilot_setting("llm.model", "claude-opus-5-5", "t", 1).unwrap();
        s.store.set_pilot_setting("llm.base_url", &base, "t", 1).unwrap();
        s.store
            .set_pilot_setting("llm.api_key", &vpilot::secrets::seal("sk-test-0000000000001234").unwrap(), "t", 1)
            .unwrap();
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "ai_book",
            content: "",
            sha256: "ai_book",
            title: "ai_book",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        let book = s.store.book("book", "ai_book", None).unwrap().unwrap();
        s.store
            .add_execution("br-ai-2", &book, "vid-1", "web-1", "", &serde_json::json!({}), "admin", "running", now_ms())
            .unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-2".into(),
            kind: "ask".into(),
            prompt: "secret prompt".into(),
            opts: Value::Null,
            deadline_ms: None,
        };
        let r = answer(&s, "vid-1", req).await;
        h.join().unwrap();
        assert!(r.ok, "{}", r.error);
        let calls: Vec<_> =
            s.store.audit_recent(50).unwrap().into_iter().filter(|a| a.action.starts_with("ai.call")).collect();
        assert_eq!(calls.len(), 1, "one audit row per book call: {calls:?}");
        let a = &calls[0];
        assert_eq!((a.actor.as_str(), a.action.as_str(), a.target.as_str()), ("system", "ai.call", "br-ai-2"));
        assert!(
            a.detail
                .starts_with("consumer=book ai_book ai_ask provider=anthropic model=claude-opus-5-5 in=7 out=4 cost=$"),
            "{a:?}"
        );
        assert!(a.detail.ends_with(" ok") && !a.detail.contains("secret"), "{a:?}");
    }

    /// INV-05: the agent's deadline reaches VPILOT through VSERV. A provider that never answers is
    /// given up then, and with no time left the model is not called.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_book_ai_call_is_given_up_at_the_agents_deadline() {
        crate::secrets::init_for_test();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (done, hold) = std::sync::mpsc::channel::<()>();
        let silent = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            crate::test_llm::read_http_req(&mut c);
            let _ = hold.recv_timeout(std::time::Duration::from_secs(30));
            l.set_nonblocking(true).unwrap();
            l.accept().is_ok()
        });
        let s = Arc::new(State::for_test());
        crate::test_llm::configure_provider(&s, crate::llm::Provider::Anthropic, &base);
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "ai_book",
            content: "",
            sha256: "ai_book",
            title: "ai_book",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        let book = s.store.book("book", "ai_book", None).unwrap().unwrap();
        s.store
            .add_execution("br-ai-3", &book, "vid-1", "web-1", "", &serde_json::json!({}), "admin", "running", now_ms())
            .unwrap();
        let ask = |deadline_ms| virca_proto::msg::AiRequest {
            br_exid: "br-ai-3".into(),
            kind: "ask".into(),
            prompt: "q".into(),
            opts: Value::Null,
            deadline_ms: Some(deadline_ms),
        };
        let started = std::time::Instant::now();
        let r = answer(&s, "vid-1", ask(now_ms() + 1_500)).await;
        assert!(!r.ok && r.error.contains("deadline exceeded"), "{}", r.error);
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
        let r = answer(&s, "vid-1", ask(now_ms() - 1)).await;
        assert!(!r.ok && r.error.contains("deadline exceeded"), "{}", r.error);
        done.send(()).unwrap();
        assert!(!silent.join().unwrap(), "the late call never reached the model");
    }
}
