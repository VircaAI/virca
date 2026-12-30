// SPDX-License-Identifier: AGPL-3.0-only
//! A pilot API client for one VPILOT (VSERV side): TLS with the certificate pinned, the shared
//! secret on every call, the connection kept and re-made when it breaks.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tonic::client::Grpc;
use tonic::codec::ProstCodec;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use virca_proto::pilot::pb::PilotMsg;
use virca_proto::pilot::{ADMISSION_BUSY, ADMISSION_HEADER, SECRET_HEADER};

/// Why a call did not get an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// Not reachable (down, refused, TLS failed) and nothing was sent: try another VPILOT.
    Unavailable(String),
    /// At its run limit, so it took nothing (it says so, see [`ADMISSION_HEADER`]): try another
    /// VPILOT.
    Busy,
    /// The call was sent and no answer came back. VPILOT may still be doing the work, so a call
    /// that costs money is not sent again.
    Lost(String),
    /// Answered with an error (bad request, refused secret, failed work).
    Failed { code: tonic::Code, message: String },
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unavailable(m) => write!(f, "VPILOT unavailable: {m}"),
            CallError::Busy => write!(f, "VPILOT busy"),
            CallError::Lost(m) => write!(f, "VPILOT connection lost after the call was sent (not re-sent): {m}"),
            CallError::Failed { message, .. } => write!(f, "{message}"),
        }
    }
}

/// The methods of `pilot.proto`. Called without the generated client, whose "not ready" is only a
/// message, so that a request that never left is told from an answer worded like it.
const CALL: &str = "/virca.pilot.v1.Pilot/Call";
const STREAM: &str = "/virca.pilot.v1.Pilot/Stream";

/// Whether the request certainly never left this process: no connection could be made.
fn never_sent(s: &tonic::Status) -> bool {
    let mut source = std::error::Error::source(s);
    while let Some(e) = source {
        if e.is::<tonic::ConnectError>() {
            return true;
        }
        source = e.source();
    }
    false
}

/// What a `RESOURCE_EXHAUSTED` answer means: a refusal VPILOT marked took nothing; any other may
/// have reset a call already at work.
pub fn exhausted(s: &tonic::Status) -> CallError {
    if s.metadata().get(ADMISSION_HEADER).is_some_and(|v| v.as_bytes() == ADMISSION_BUSY.as_bytes()) {
        CallError::Busy
    } else {
        CallError::Lost(s.message().to_string())
    }
}

/// Called with (address, fingerprint) when a first connection pins a certificate.
pub type OnPin = Box<dyn Fn(&str, &str) + Send + Sync>;

pub struct Client {
    pub addr: String,
    secret: String,
    pinned: Mutex<Option<String>>,
    trust: crate::tls::Trust,
    channel: tokio::sync::Mutex<Option<Channel>>,
    /// Console HTTP client and base URL, made after the certificate is pinned.
    http: Mutex<Option<(reqwest::Client, String)>>,
    /// Called once with the fingerprint seen on the first connection when none was pinned.
    on_pin: OnPin,
}

impl Client {
    pub fn new(addr: &str, secret: &str, pinned: Option<String>, on_pin: OnPin) -> Self {
        Client {
            addr: addr.to_string(),
            secret: secret.to_string(),
            pinned: Mutex::new(pinned.filter(|p| !p.is_empty())),
            trust: crate::tls::Trust::Pin,
            channel: tokio::sync::Mutex::new(None),
            http: Mutex::new(None),
            on_pin,
        }
    }

    /// Checks VPILOT's certificate against a CA (`pilot.tls.ca`) instead of a pinned fingerprint.
    pub fn with_trust(mut self, trust: crate::tls::Trust) -> Self {
        self.trust = trust;
        self
    }

    /// Whether `other` reaches the same VPILOT the same way, so what this one said of itself still
    /// holds.
    pub fn same_target(&self, other: &Client) -> bool {
        self.addr == other.addr
            && self.secret == other.secret
            && self.pinned() == other.pinned()
            && self.trust.same(&other.trust)
    }

    /// The console HTTP client and its base URL (`https://<host>:<port>`). The first use makes a
    /// pilot API call when nothing is pinned yet, so the certificate is pinned the usual way.
    pub async fn http(&self) -> Result<(reqwest::Client, String), CallError> {
        if let Some(h) = self.http.lock().unwrap().clone() {
            return Ok(h);
        }
        if matches!(self.trust, crate::tls::Trust::Pin) && self.pinned().is_none() {
            self.grpc().await?;
        }
        let h = crate::tls::http_client(&self.addr, &self.trust, self.pinned())
            .map_err(|e| CallError::Unavailable(format!("{}: {e:#}", self.addr)))?;
        *self.http.lock().unwrap() = Some(h.clone());
        Ok(h)
    }

    /// The shared secret, for the console requests VSERV forwards.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub fn pinned(&self) -> Option<String> {
        self.pinned.lock().unwrap().clone()
    }

    async fn grpc(&self) -> Result<Grpc<Channel>, CallError> {
        let mut ch = self.channel.lock().await;
        if let Some(c) = ch.as_ref() {
            return Ok(Grpc::new(c.clone()));
        }
        let expected = self.pinned();
        let seen = crate::tls::Seen::default();
        let c = crate::tls::channel(&self.addr, &self.trust, expected.clone(), seen.clone())
            .await
            .map_err(|e| CallError::Unavailable(format!("{}: {e:#}", self.addr)))?;
        if expected.is_none() && matches!(self.trust, crate::tls::Trust::Pin) {
            if let Some(fp) = seen.lock().unwrap().clone() {
                *self.pinned.lock().unwrap() = Some(fp.clone());
                (self.on_pin)(&self.addr, &fp);
            }
        }
        *ch = Some(c.clone());
        Ok(Grpc::new(c))
    }

    /// A connection ready to take a request; failing here, nothing was sent.
    async fn ready(&self) -> Result<Grpc<Channel>, CallError> {
        let mut g = self.grpc().await?;
        if let Err(e) = g.ready().await {
            *self.channel.lock().await = None;
            return Err(CallError::Unavailable(format!("{}: {e}", self.addr)));
        }
        Ok(g)
    }

    fn request(&self, method: &str, body: String, timeout: Option<Duration>) -> tonic::Request<PilotMsg> {
        let mut req = tonic::Request::new(PilotMsg { method: method.to_string(), body });
        if let Ok(v) = MetadataValue::try_from(self.secret.as_str()) {
            req.metadata_mut().insert(SECRET_HEADER, v);
        }
        if let Some(t) = timeout {
            req.set_timeout(t);
        }
        req
    }

    async fn failed(&self, s: tonic::Status) -> CallError {
        let unsent = never_sent(&s);
        match s.code() {
            tonic::Code::ResourceExhausted => exhausted(&s),
            code if unsent
                || code == tonic::Code::Unavailable
                || (code == tonic::Code::Unknown && s.message().contains("transport")) =>
            {
                *self.channel.lock().await = None;
                let why = format!("{}: {}", self.addr, s.message());
                if unsent {
                    CallError::Unavailable(why)
                } else {
                    CallError::Lost(why)
                }
            }
            code => CallError::Failed { code, message: s.message().to_string() },
        }
    }

    /// One call; `timeout` None waits as long as the work takes (AI runs). It bounds the whole of
    /// it: connecting, sending, and the answer to its last byte. Out of time once the request may
    /// have left, the call is [`CallError::Lost`].
    pub async fn call(&self, method: &str, body: String, timeout: Option<Duration>) -> Result<String, CallError> {
        let until = timeout.map(|t| Instant::now() + t);
        let mut g = match until {
            None => self.ready().await?,
            Some(until) => tokio::time::timeout_at(until.into(), self.ready())
                .await
                .map_err(|_| CallError::Unavailable(format!("{}: not connected in time", self.addr)))??,
        };
        let left = until.map(|u| u.saturating_duration_since(Instant::now()));
        let codec = ProstCodec::<PilotMsg, PilotMsg>::default();
        let unary = g.unary(self.request(method, body, left), PathAndQuery::from_static(CALL), codec);
        let late = || CallError::Lost(format!("{}: no complete answer in time", self.addr));
        let answer = match until {
            None => unary.await,
            // tonic stops its own clock at the response headers: the body and trailers are bounded
            // here.
            Some(until) => tokio::time::timeout_at(until.into(), unary).await.map_err(|_| late())?,
        };
        match answer {
            Ok(r) => Ok(r.into_inner().body),
            // tonic's own clock ran out first.
            Err(_) if until.is_some_and(|until| Instant::now() >= until) => Err(late()),
            Err(s) => Err(self.failed(s).await),
        }
    }

    /// A streaming call: each answer's JSON body.
    pub async fn stream(&self, method: &str, body: String) -> Result<tonic::Streaming<PilotMsg>, CallError> {
        let mut g = self.ready().await?;
        let codec = ProstCodec::<PilotMsg, PilotMsg>::default();
        match g.server_streaming(self.request(method, body, None), PathAndQuery::from_static(STREAM), codec).await {
            Ok(r) => Ok(r.into_inner()),
            Err(s) => Err(self.failed(s).await),
        }
    }
}
