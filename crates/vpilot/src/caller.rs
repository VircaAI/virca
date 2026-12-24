// SPDX-License-Identifier: AGPL-3.0-only
//! Who asked VSERV for a pilot API call that reads or changes AI settings: VSERV authenticates the
//! person and passes their name and permissions; VPILOT checks the permission again and records the
//! name. (VPILOT has no accounts of its own.)

use serde::{Deserialize, Serialize};

use crate::api::{err, ApiResult, StatusCode};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Principal {
    pub name: String,
    pub perms: Vec<String>,
}

impl Principal {
    pub fn who(&self) -> String {
        self.name.clone()
    }

    pub fn has(&self, perm: &str) -> bool {
        self.perms.iter().any(|p| p == perm)
    }

    pub fn need(&self, perm: &str) -> ApiResult<()> {
        if self.has(perm) {
            Ok(())
        } else {
            Err(err(StatusCode::FORBIDDEN, format!("missing permission {perm}")))
        }
    }

    /// VSERV's own calls (no person behind them).
    pub fn system() -> Self {
        Principal { name: "system".into(), perms: vec!["view".into(), "settings.manage".into()] }
    }

    /// A test caller: role "admin" may manage settings, any other role only view.
    pub fn for_test<S>(_s: &S, name: &str, role: &str, _mcp: bool) -> Self {
        let mut perms = vec!["view".to_string()];
        if role == "admin" {
            perms.push("settings.manage".into());
        }
        Principal { name: name.into(), perms }
    }
}
