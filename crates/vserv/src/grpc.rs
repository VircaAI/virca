// SPDX-License-Identifier: AGPL-3.0-only

//! vgent stream handler.

use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use virca_proto::{kind, msg, now_ms, pb::Envelope};

use crate::registry::State;

pub struct Service {
    state: Arc<State>,
}

impl Service {
    pub fn new(state: Arc<State>) -> Self {
        Self { state }
    }

    #[allow(clippy::result_large_err)]
    /// Answers a copied vgent: not registered, plus a signed order to make a new virca.id. The
    /// stream then ends; vgent reconnects with its new id and registers as a new host.
    async fn reset_id(
        &self,
        hello: msg::Hello,
        peer: String,
    ) -> Result<Response<<Self as virca_proto::pb::vserv_server::Vserv>::SessionStream>, Status> {
        let nonce = id();
        let digest = virca_proto::sign::id_reset_digest(&hello.virca_id, &nonce);
        let reset = msg::IdReset {
            old_id: hello.virca_id.clone(),
            reason: "this virca.id belongs to another host (copied image or directory)".into(),
            nonce,
            signature: virca_proto::sign::sign(&self.state.keys.sign, &digest),
        };
        let ack = msg::HelloAck {
            accepted: false,
            state: "duplicate".into(),
            message: reset.reason.clone(),
            sign_key: virca_proto::sign::public_hex(&self.state.keys.sign),
        };
        let (tx, rx) = mpsc::channel(4);
        let _ = tx.send(env(kind::HELLO_ACK, "", &ack)).await;
        let _ = tx.send(env(kind::ID_RESET, "", &reset)).await;
        drop(tx);
        tracing::warn!(target: "conn", id = %hello.virca_id, hostname = %hello.hostname, %peer, "copied vgent detected; told it to make a new virca.id");
        self.state.store.audit(
            "system",
            "host.id_reset",
            &hello.virca_id,
            &format!("copy at {} ({peer}) told to make a new id", hello.hostname),
            now_ms(),
        );
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// What a hello's fingerprint says compared with the one stored for that virca.id.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing stored yet (or an old format): store this one.
    Store,
    Same,
    /// Same host, a soft part changed (network cards, machine id not readable now): update it.
    Changed,
    /// Another host using this id.
    Clone,
}

fn parts(fp: &str) -> Option<(&str, &str, &str)> {
    let mut m = None;
    let mut h = None;
    let mut n = None;
    for p in fp.split(';') {
        match p.split_once(':') {
            Some(("m", v)) => m = Some(v),
            Some(("h", v)) => h = Some(v),
            Some(("n", v)) => n = Some(v),
            _ => {}
        }
    }
    Some((m?, h?, n?))
}

/// The home part (directory + OS user) and a readable machine id are firm: a difference means a
/// copy. Network cards can change on a real host, so a network-only difference counts as a copy
/// only while the original is connected at the same time. The client IP (what vserv sees, which a
/// copy cannot fake) catches the last case: identical fingerprints connecting from another IP
/// while the original is live. IP alone never decides: DHCP and NAT make it unreliable.
pub fn verdict(known: &str, new: &str, original_live: bool, other_ip: bool) -> Verdict {
    let (Some(k), Some(n)) = (parts(known), parts(new)) else { return Verdict::Store };
    if known == new {
        return if original_live && other_ip { Verdict::Clone } else { Verdict::Same };
    }
    if k.1 != n.1 || (k.0 != "-" && n.0 != "-" && k.0 != n.0) {
        return Verdict::Clone;
    }
    if original_live {
        Verdict::Clone
    } else {
        Verdict::Changed
    }
}

fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[allow(clippy::result_large_err)]
fn env_out<T: serde::Serialize>(k: &str, body: &T) -> Result<Envelope, Status> {
    env(k, "", body)
}

#[allow(clippy::result_large_err)]
fn env<T: serde::Serialize>(k: &str, corr: &str, body: &T) -> Result<Envelope, Status> {
    virca_proto::envelope(k, id(), corr.to_string(), body).map_err(|e| Status::internal(e.to_string()))
}

#[tonic::async_trait]
impl virca_proto::pb::vserv_server::Vserv for Service {
    type SessionStream = Pin<Box<dyn Stream<Item = Result<Envelope, Status>> + Send>>;

    async fn session(&self, req: Request<Streaming<Envelope>>) -> Result<Response<Self::SessionStream>, Status> {
        let peer = req.remote_addr().map(|a| a.to_string()).unwrap_or_default();
        let peer_ip = req.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default();
        let mut inbound = req.into_inner();

        let first = inbound.next().await.ok_or_else(|| Status::invalid_argument("empty stream"))??;
        if first.kind != kind::HELLO {
            return Err(Status::invalid_argument("first message must be hello"));
        }
        let mut hello: msg::Hello = virca_proto::decode(&first).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let host_os = crate::content::fn_os(&hello.os_type).to_string();
        let reported = (hello.action_group.clone(), hello.tags.clone());
        if hello.action_group.trim().is_empty() {
            hello.action_group = crate::groups::default_name(&host_os);
        }
        if uuid::Uuid::parse_str(&hello.virca_id).is_err() {
            return Err(Status::invalid_argument("virca_id must be a UUID"));
        }
        // A copy of another host (cloned image, copied directory) arrives with that host's id but a
        // different fingerprint. Do not let it overwrite the original: tell it to make a new id.
        let mut fp_changed = false;
        if !hello.fingerprint.is_empty() {
            let known = self.state.store.fingerprint(&hello.virca_id).map_err(|e| Status::internal(e.to_string()))?;
            // The original is live when it is connected, heartbeating, and is another process.
            let live = self.state.sender(&hello.virca_id).is_some()
                && self.state.store.get(&hello.virca_id).ok().flatten().is_some_and(|h| {
                    h.started_ms != hello.started_ms
                        && now_ms() - h.last_seen_ms < (h.hb_interval_sec.max(1) as i64 * 3 + 2) * 1000
                });
            let last_ip = self.state.store.last_ip(&hello.virca_id).unwrap_or_default();
            let other_ip = !last_ip.is_empty() && !peer_ip.is_empty() && last_ip != peer_ip;
            match verdict(&known, &hello.fingerprint, live, other_ip) {
                Verdict::Clone => return self.reset_id(hello, peer).await,
                Verdict::Changed => fp_changed = true,
                Verdict::Store | Verdict::Same => {}
            }
        }
        let initial = if self.state.settings.auto_register { "accepted" } else { "pending" };
        let is_new = self.state.store.get(&hello.virca_id).map(|h| h.is_none()).unwrap_or(false);
        let host =
            self.state.store.upsert_hello(&hello, initial, now_ms()).map_err(|e| Status::internal(e.to_string()))?;
        if !peer_ip.is_empty() {
            self.state.store.set_last_ip(&host.virca_id, &peer_ip).map_err(|e| Status::internal(e.to_string()))?;
        }
        if !hello.fingerprint.is_empty() {
            let known = self.state.store.fingerprint(&host.virca_id).unwrap_or_default();
            if known != hello.fingerprint {
                self.state
                    .store
                    .set_fingerprint(&host.virca_id, &hello.fingerprint)
                    .map_err(|e| Status::internal(e.to_string()))?;
                if fp_changed {
                    self.state.store.audit(
                        "system",
                        "host.fingerprint_changed",
                        &host.virca_id,
                        &host.hostname,
                        now_ms(),
                    );
                }
            }
        }
        crate::groups::ensure(&self.state.store, &host.action_group, &host_os, "system")
            .map_err(|e| Status::internal(e.to_string()))?;
        if host.state == "rejected" {
            return Err(Status::permission_denied("host was rejected by an administrator"));
        }

        let (tx, rx) = mpsc::channel(64);
        if !self.state.attach(&host.virca_id, tx.clone()) {
            return Err(Status::resource_exhausted("vgent.max.connections reached"));
        }
        let session_ms = now_ms();
        crate::exec::on_connect(&self.state, &host.virca_id);
        tracing::info!(target: "conn", %peer, id = %host.virca_id, hostname = %host.hostname, state = %host.state, "vgent connected");
        if is_new {
            crate::notify::host_new(&self.state, &host.hostname, &host.virca_id);
        }
        crate::notify::host_conn(&self.state, &host.virca_id, true);

        let message =
            if host.state == "accepted" { "connected" } else { "waiting for an administrator to accept this host" };
        let _ = tx
            .send(env(
                kind::HELLO_ACK,
                &first.id,
                &msg::HelloAck {
                    accepted: host.state == "accepted",
                    state: host.state.clone(),
                    message: message.into(),
                    sign_key: virca_proto::sign::public_hex(&self.state.keys.sign),
                },
            ))
            .await;
        // The server owns group and tags: resend them when vgent has not applied the latest config,
        // or when its local file says something else (edited by hand, or left empty at install).
        let hb_drift = host.hb_target_sec > 0 && host.hb_interval_sec != host.hb_target_sec;
        let drifted =
            host.state == "accepted" && (reported.0 != host.action_group || reported.1 != host.tags || hb_drift);
        if host.config_version > host.applied_version || drifted {
            if drifted && reported.0 != host.action_group {
                // vgent deletes its files when it applies a different group, so they must be sent again.
                let _ = self.state.store.set_lib_state(&host.virca_id, "invalid", Some(""));
            }
            if drifted {
                tracing::info!(target: "conn", host = %host.hostname, local = %reported.0, server = %host.action_group, "vgent config differs from the server; resending");
            }
            let _ = tx
                .send(env(
                    kind::CONFIG_SET,
                    "",
                    &msg::ConfigSet {
                        version: host.config_version,
                        action_group: host.action_group.clone(),
                        tags: host.tags.clone(),
                        heartbeat_interval_sec: host.hb_target_sec,
                    },
                ))
                .await;
        }

        let state = self.state.clone();
        let vid = host.virca_id.clone();
        let accepted = host.state == "accepted";
        tokio::spawn(async move {
            if accepted {
                if let Err(e) = crate::deploy::push(&state, &vid).await {
                    tracing::warn!(target: "deploy", id = %vid, error = %e, "lib sync failed");
                }
            }
            let mut clock = ClockOffset::default();
            clock.observe(first.time_ms, session_ms);
            while let Some(item) = inbound.next().await {
                let Ok(env) = item else { break };
                clock.observe(env.time_ms, now_ms());
                if let Err(e) = handle(&state, &vid, &env, session_ms, clock).await {
                    tracing::warn!(target: "conn", id = %vid, kind = %env.kind, error = %e, "bad message");
                }
            }
            // A newer stream of the same host may already be attached; then the host is not offline.
            if state.detach(&vid, &tx) {
                crate::exec::on_disconnect(&state, &vid, now_ms());
            }
            crate::notify::host_conn(&state, &vid, false);
            tracing::info!(target: "conn", id = %vid, "vgent disconnected");
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// How far this machine's clock is ahead of one host's, from the host's message that arrived
/// soonest after it was stamped (Hello and heartbeats keep coming). A request that was held up on
/// the way does not move it, so a host's deadline stays one instant.
#[derive(Clone, Copy, Default)]
struct ClockOffset(Option<i64>);

impl ClockOffset {
    fn observe(&mut self, sent_ms: i64, received_ms: i64) {
        if sent_ms > 0 {
            let seen = received_ms.saturating_sub(sent_ms);
            self.0 = Some(self.0.map_or(seen, |best| best.min(seen)));
        }
    }

    /// An instant of the host's clock on this one.
    fn here(&self, host_ms: i64) -> i64 {
        host_ms.saturating_add(self.0.unwrap_or(0))
    }
}

async fn handle(
    state: &Arc<State>,
    vid: &str,
    env: &Envelope,
    session_ms: i64,
    clock: ClockOffset,
) -> anyhow::Result<()> {
    match env.kind.as_str() {
        kind::HEARTBEAT => {
            let hb: msg::Heartbeat = virca_proto::decode(env)?;
            state.store.heartbeat(vid, now_ms(), hb.system_cpu_per_sec, hb.self_cpu_per_sec, hb.cores)?;
        }
        kind::CONFIG_APPLIED => {
            let a: msg::ConfigApplied = virca_proto::decode(env)?;
            state.store.config_applied(vid, a.version)?;
        }
        kind::LIB_NEED => crate::deploy::on_need(state, vid, virca_proto::decode(env)?).await?,
        kind::AI_REQUEST => {
            let mut req: msg::AiRequest = virca_proto::decode(env)?;
            req.deadline_ms = req.deadline_ms.map(|d| clock.here(d));
            let corr = env.id.clone();
            let st = state.clone();
            let vid = vid.to_string();
            tokio::spawn(async move {
                let r = crate::llm::answer(&st, &vid, req).await;
                if let (Some(tx), Ok(e)) = (st.sender(&vid), virca_proto::envelope(kind::AI_RESPONSE, id(), corr, &r)) {
                    let _ = tx.send(Ok(e)).await;
                }
            });
        }
        kind::INSPECT_RESPONSE => {
            let r: msg::InspectResponse = virca_proto::decode(env)?;
            if let Some(tx) = crate::registry::take_pending(&state.inspects, &env.correlation_id, vid) {
                let _ = tx.send(r);
            } else {
                tracing::warn!(target: "inspect", %vid, "inspection answer for a request this host was not asked");
            }
        }
        kind::LOG_RESPONSE => {
            let r: msg::LogResponse = virca_proto::decode(env)?;
            if let Some(tx) = crate::registry::take_pending(&state.log_reads, &env.correlation_id, vid) {
                let _ = tx.send(r);
            } else {
                tracing::warn!(target: "conn", %vid, "log answer for a request this host was not asked");
            }
        }
        kind::LIB_SYNCED => {
            if crate::deploy::on_synced(state, vid, virca_proto::decode(env)?)? {
                crate::deploy::push(state, vid).await?;
            }
        }
        kind::EXEC_LIST => {
            let list: msg::ExecList = virca_proto::decode(env)?;
            let (resume, cancels) = crate::exec::reconcile(state, vid, &list, session_ms);
            tracing::info!(target: "exec", id = %vid, listed = list.runs.len(), resumed = resume.runs.len(), closed = resume.closed.len(), "run list");
            if let Some(tx) = state.sender(vid) {
                let _ = tx.send(env_out(kind::EXEC_RESUME, &resume)).await;
                for br_exid in cancels {
                    let _ = tx.send(env_out(kind::EXEC_CANCEL, &msg::ExecCancel { br_exid })).await;
                }
            }
        }
        kind::EXEC_EVENT => crate::exec::on_event(state, vid, virca_proto::decode(env)?)?,
        kind::EXEC_DONE => {
            let d: msg::ExecDone = virca_proto::decode(env)?;
            let br_exid = d.br_exid.clone();
            // A resent exec.done (ack lost) must not start the handoff twice.
            let was_open =
                state.store.execution(&br_exid)?.is_some_and(|e| matches!(e.status.as_str(), "sent" | "running"));
            let handoff = was_open && d.status == "completed" && d.result.get("handoff").is_some();
            let resync = crate::exec::on_done(state, vid, d)?;
            // Stored (or already closed): vgent may forget the run. Without the ack it resends.
            if let Some(tx) = state.sender(vid) {
                let _ = tx.send(env_out(kind::EXEC_DONE_ACK, &msg::ExecDoneAck { br_exid: br_exid.clone() })).await;
            }
            if resync {
                crate::deploy::push(state, vid).await?;
            }
            if handoff {
                tokio::spawn(crate::exec::follow_handoff(state.clone(), br_exid));
            }
        }
        other => tracing::debug!(target: "conn", kind = other, "ignored message"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// INV-05: an AI request held up between a host and this server keeps the host's deadline,
    /// whichever way the two clocks differ.
    #[test]
    fn a_delayed_ai_request_is_not_given_more_time() {
        for server_ahead in [40_000, -40_000] {
            let stamped = 1_000_000_000;
            let deadline = stamped + 300_000;
            let mut clock = ClockOffset::default();
            clock.observe(stamped - 5_000, stamped - 5_000 + server_ahead + 3); // a heartbeat, 3 ms in flight
            clock.observe(stamped, stamped + server_ahead + 200_000); // the request, 200 s late
            assert_eq!(clock.here(deadline), deadline + server_ahead + 3);
        }
    }

    #[test]
    fn fingerprint_verdicts() {
        let a = "m:aaa;h:home1;n:net1";
        assert_eq!(verdict("", a, false, false), Verdict::Store);
        assert_eq!(verdict("0123abcd", a, false, false), Verdict::Store, "old single-hash format is replaced");
        assert_eq!(verdict(a, a, true, false), Verdict::Same, "restart while the old connection lingers");
        assert_eq!(verdict(a, a, false, true), Verdict::Same, "IP changed (DHCP) after the original left");
        assert_eq!(verdict(a, a, true, true), Verdict::Clone, "identical copy, another IP, original live");
        assert_eq!(verdict(a, "m:aaa;h:home2;n:net1", false, false), Verdict::Clone, "copied directory");
        assert_eq!(verdict(a, "m:bbb;h:home1;n:net1", false, false), Verdict::Clone, "other machine");
        assert_eq!(verdict(a, "m:-;h:home1;n:net1", false, false), Verdict::Changed, "machine id not readable now");
        assert_eq!(verdict(a, "m:aaa;h:home1;n:net2", false, false), Verdict::Changed, "network card changed");
        assert_eq!(
            verdict("m:-;h:home1;n:net1", "m:-;h:home1;n:net2", true, false),
            Verdict::Clone,
            "other NICs, both live"
        );
    }
}
