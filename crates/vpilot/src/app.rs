// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's answers to the pilot API, by method.

use std::sync::atomic::{AtomicU32, Ordering};

use tonic::Status;
use virca_ai::BoxFuture;
use virca_proto::pilot::{method, HealthResp, API_VERSION};

use crate::server::Handler;
use crate::store::Store;

pub struct App {
    pub store: Store,
    pub max_running: u32,
    running: AtomicU32,
}

impl App {
    pub fn new(store: Store, max_running: u32) -> Self {
        App { store, max_running: max_running.max(1), running: AtomicU32::new(0) }
    }

    pub fn running(&self) -> u32 {
        self.running.load(Ordering::SeqCst)
    }

    fn health(&self) -> HealthResp {
        HealthResp {
            api_version: API_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            running: self.running(),
            max_running: self.max_running,
            ai_configured: false,
        }
    }
}

#[allow(clippy::result_large_err)] // tonic::Status is what the gRPC handlers answer
fn json<T: serde::Serialize>(v: &T) -> Result<String, Status> {
    serde_json::to_string(v).map_err(|e| Status::internal(e.to_string()))
}

impl Handler for App {
    fn call<'a>(&'a self, m: &'a str, _body: &'a str) -> BoxFuture<'a, Result<String, Status>> {
        Box::pin(async move {
            match m {
                method::HEALTH => json(&self.health()),
                other => Err(Status::unimplemented(format!("unknown pilot method {other}"))),
            }
        })
    }
}
