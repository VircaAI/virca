// SPDX-License-Identifier: AGPL-3.0-only
//! A pilot API client for one VPILOT (VSERV side): TLS with the certificate pinned, the shared
//! secret on every call, the connection kept and re-made when it breaks.

use std::sync::Mutex;
use std::time::Duration;

use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use virca_proto::pilot::pb::pilot_client::PilotClient as Grpc;
use virca_proto::pilot::pb::PilotMsg;
use virca_proto::pilot::SECRET_HEADER;

/// Why a call did not get an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// Not reachable (down, refused, TLS failed): try another VPILOT.
    Unavailable(String),
    /// At its run limit: try another VPILOT.
    Busy,
    /// Answered with an error (bad request, refused secret, failed work).
    Failed { code: tonic::Code, message: String },
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unavailable(m) => write!(f, "VPILOT unavailable: {m}"),
            CallError::Busy => write!(f, "VPILOT busy"),
            CallError::Failed { message, .. } => write!(f, "{message}"),
        }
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
        match s.code() {
            tonic::Code::ResourceExhausted => CallError::Busy,
            tonic::Code::Unavailable | tonic::Code::Unknown
                if s.message().contains("transport") || s.code() == tonic::Code::Unavailable =>
            {
                *self.channel.lock().await = None;
                CallError::Unavailable(format!("{}: {}", self.addr, s.message()))
            }
            code => CallError::Failed { code, message: s.message().to_string() },
        }
    }

    /// One call; `timeout` None waits as long as the work takes (AI runs).
    pub async fn call(&self, method: &str, body: String, timeout: Option<Duration>) -> Result<String, CallError> {
        let mut g = self.grpc().await?;
        match g.call(self.request(method, body, timeout)).await {
            Ok(r) => Ok(r.into_inner().body),
            Err(s) => Err(self.failed(s).await),
        }
    }

    /// A streaming call: each answer's JSON body.
    pub async fn stream(&self, method: &str, body: String) -> Result<tonic::Streaming<PilotMsg>, CallError> {
        let mut g = self.grpc().await?;
        match g.stream(self.request(method, body, None)).await {
            Ok(r) => Ok(r.into_inner()),
            Err(s) => Err(self.failed(s).await),
        }
    }
}
