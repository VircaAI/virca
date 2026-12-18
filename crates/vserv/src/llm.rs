// SPDX-License-Identifier: AGPL-3.0-only

//! Compatibility facade re-exporting `crate::ai::*` so existing `crate::llm::*` callers
//! remain 100% source-compatible after the `virca-ai` + `vserv/src/ai/` split.

pub use crate::ai::*;
