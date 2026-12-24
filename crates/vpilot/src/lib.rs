// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT: VIRCA's AI runner (Ask, incident handling, AI schedules, Web AI chat).
//!
//! The boundary this crate keeps (see the VPILOT plan, M0):
//! - **To VSERV only over MCP.** Every read and action goes through [`mcp::McpClient`] with the run
//!   token VSERV issued for the run; there is no other way into VSERV's state. In M0 the transport
//!   is in-process (VSERV implements [`mcp::McpTransport`]); in M1 it is HTTP.
//! - **No VSERV dependency.** This crate does not depend on `vserv`, `axum` or `rusqlite`; cargo
//!   keeps the boundary.

pub mod executor;
pub mod mcp;
pub mod run;
pub mod ui_tools;
