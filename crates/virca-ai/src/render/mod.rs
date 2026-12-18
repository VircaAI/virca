// SPDX-License-Identifier: AGPL-3.0-only

//! Pure platform renderers converting canonical `UiBlock` + `TaskStep` into messenger-specific
//! payloads (`slack` Block Kit and `telegram` HTML/InlineKeyboard).

pub mod slack;
pub mod telegram;
