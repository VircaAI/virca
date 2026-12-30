// SPDX-License-Identifier: AGPL-3.0-only
//! The budget ledger over HTTP: VSERV's `POST /api/internal/pilot/budget`, on the same base URL as
//! its MCP (`vserv.mcp.url`, with `vserv.tls.ca` for an HTTPS proxy), authenticated with the shared
//! `pilot.secret`. It is not an MCP tool: a model cannot reach it.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use virca_ai::{BoxFuture, LlmError};
use virca_proto::pilot::{BUDGET_PATH, SECRET_HEADER};

use crate::ai::budget::{BudgetLedger, LedgerOp};

pub struct HttpLedger {
    url: String,
    secret: String,
    http: reqwest::Client,
}

impl HttpLedger {
    pub fn new(mcp_url: &str, secret: &str, ca: Option<&Path>) -> anyhow::Result<Self> {
        let base = mcp_url.trim_end_matches('/');
        let base = base.strip_suffix("/mcp").unwrap_or(base);
        let url = format!("{base}{BUDGET_PATH}");
        anyhow::ensure!(
            virca_ai::https_or_loopback(&url),
            "vserv.mcp.url {mcp_url}: the budget ledger sends pilot.secret there, so it must be https:// \
             (http only for localhost)"
        );
        // The secret never follows a redirect.
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = ca {
            let pem = std::fs::read(path).map_err(|e| anyhow::anyhow!("vserv.tls.ca {}: {e}", path.display()))?;
            for c in reqwest::Certificate::from_pem_bundle(&pem)? {
                b = b.add_root_certificate(c);
            }
        }
        Ok(HttpLedger { url, secret: secret.to_string(), http: b.build()? })
    }
}

impl BudgetLedger for HttpLedger {
    fn call<'a>(&'a self, op: LedgerOp) -> BoxFuture<'a, Result<Value, LlmError>> {
        Box::pin(async move {
            let unreachable = |why: String| LlmError::Transport(format!("VSERV budget ledger {}: {why}", self.url));
            let res = self
                .http
                .post(&self.url)
                .header(SECRET_HEADER, &self.secret)
                .json(&op)
                .send()
                .await
                .map_err(|e| unreachable(e.to_string()))?;
            let status = res.status();
            // Refused outright: the step was not run. Any other failure leaves that open.
            if status.is_client_error() {
                let message = format!("VSERV budget ledger {}: {}", self.url, res.text().await.unwrap_or_default());
                return Err(LlmError::Http { status: status.as_u16(), message });
            }
            if !status.is_success() {
                return Err(unreachable(format!("HTTP {status}")));
            }
            res.json::<Result<Value, LlmError>>().await.map_err(|e| unreachable(e.to_string()))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pilot secret never crosses the network unencrypted.
    #[test]
    fn the_secret_only_goes_to_https_or_this_machine() {
        for url in ["http://127.0.0.1:7801/mcp", "http://localhost:7801/mcp", "https://virca.example/mcp"] {
            assert!(HttpLedger::new(url, "secret", None).is_ok(), "{url}");
        }
        for url in ["http://10.0.0.5:7801/mcp", "http://vserv:7801/mcp", "http://127.0.0.1.example/mcp"] {
            let e = HttpLedger::new(url, "secret", None).err().expect(url).to_string();
            assert!(e.contains("https://"), "{e}");
        }
    }
}
