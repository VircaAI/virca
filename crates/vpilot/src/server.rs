// SPDX-License-Identifier: AGPL-3.0-only
//! The pilot API server: checks the shared secret on every call and dispatches by method name to the
//! [`Handler`]. Requests over the run limit are answered `RESOURCE_EXHAUSTED` so VSERV tries another
//! VPILOT.

use std::pin::Pin;
use std::sync::Arc;

use tokio_stream::Stream;
use tonic::{Request, Response, Status};
use virca_ai::BoxFuture;
use virca_proto::pilot::pb::pilot_server::{Pilot, PilotServer};
use virca_proto::pilot::pb::PilotMsg;
use virca_proto::pilot::SECRET_HEADER;

pub type EventStream = Pin<Box<dyn Stream<Item = Result<PilotMsg, Status>> + Send>>;

/// What VPILOT answers per method. `body` is the request's JSON; answers are JSON.
pub trait Handler: Send + Sync + 'static {
    fn call<'a>(&'a self, method: &'a str, body: &'a str) -> BoxFuture<'a, Result<String, Status>>;
    fn stream<'a>(&'a self, method: &'a str, body: &'a str) -> BoxFuture<'a, Result<EventStream, Status>> {
        Box::pin(async move {
            let _ = body;
            Err(Status::unimplemented(format!("no streaming method {method}")))
        })
    }
}

struct Service {
    secret: String,
    handler: Arc<dyn Handler>,
}

impl Service {
    #[allow(clippy::result_large_err)] // tonic::Status is what the gRPC handlers answer
    fn check<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let sent = req.metadata().get(SECRET_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
        if self.secret.is_empty() || !crate::console::same(sent, &self.secret) {
            return Err(Status::unauthenticated("pilot.secret does not match"));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl Pilot for Service {
    async fn call(&self, req: Request<PilotMsg>) -> Result<Response<PilotMsg>, Status> {
        self.check(&req)?;
        let m = req.into_inner();
        let body = self.handler.call(&m.method, &m.body).await?;
        Ok(Response::new(PilotMsg { method: m.method, body }))
    }

    type StreamStream = EventStream;

    async fn stream(&self, req: Request<PilotMsg>) -> Result<Response<EventStream>, Status> {
        self.check(&req)?;
        let m = req.into_inner();
        Ok(Response::new(self.handler.stream(&m.method, &m.body).await?))
    }
}

/// Serves the pilot API (gRPC) and the console (`console`, plain HTTP/1.1 or HTTP/2: every request
/// that is not a pilot API call) on `listener` over TLS until `stop` resolves.
pub async fn serve(
    listener: tokio::net::TcpListener,
    cert: &crate::tls::Cert,
    secret: &str,
    handler: Arc<dyn Handler>,
    console: axum::Router,
    stop: impl std::future::Future<Output = ()> + Send,
) -> anyhow::Result<()> {
    let incoming = crate::tls::incoming(listener, cert)?;
    let svc = PilotServer::new(Service { secret: secret.to_string(), handler })
        .max_decoding_message_size(32 << 20)
        .max_encoding_message_size(32 << 20);
    // gRPC answers its own paths; everything else goes to the console, which checks the secret too.
    let routes = tonic::service::Routes::new(svc).into_axum_router().fallback_service(console);
    tonic::transport::Server::builder()
        .accept_http1(true)
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
        .add_routes(tonic::service::Routes::from(routes))
        .serve_with_incoming_shutdown(incoming, stop)
        .await?;
    Ok(())
}
