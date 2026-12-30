// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT: runs VIRCA's AI work (Ask, incident handling, AI schedules, Web AI chat).
//!
//! The boundary this crate keeps (see the VPILOT plan, M0):
//! - **To VSERV only over MCP.** Every read and action goes through [`mcp::McpClient`] with the run
//!   token VSERV issued for the run; there is no other way into VSERV's state. In M0 the transport
//!   is in-process (VSERV implements [`mcp::McpTransport`]); in M1 it is HTTP.
//! - **No VSERV dependency.** This crate does not depend on `vserv`; it keeps its own database
//!   (`pilot.db`) and never opens VSERV's.

pub mod ai;
pub mod api;
pub mod app;
pub mod caller;
pub mod client;
pub mod console;
pub mod dbview;
pub mod executor;
pub mod health;
pub mod history;
pub mod home;
pub mod ledger_http;
pub mod live;
pub mod logview;
pub mod mcp;
pub mod mcp_http;
pub mod run;
pub mod runs;
pub mod secrets;
pub mod server;
pub mod slots;
pub mod state;
pub mod store;
pub mod stream;
pub mod threads;
pub mod tls;
pub mod ui_tools;
pub mod wire;
