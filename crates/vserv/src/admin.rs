// SPDX-License-Identifier: AGPL-3.0-only

//! `vserv admin ...` - account recovery without the Web UI (no mail server needed).

use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use anyhow::{bail, Context};
use clap::Subcommand;

use crate::auth;
use crate::registry::State;

#[derive(Subcommand)]
pub enum AdminCmd {
    /// Create an account. The password is read from the terminal or --password-file, never from arguments.
    Create {
        #[arg(long, default_value = "admin")]
        user: String,
        #[arg(long, default_value = "admin")]
        role: String,
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Set a new password and unlock the account.
    ResetPassword {
        user: String,
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// List accounts.
    List,
}

fn read_password(file: Option<PathBuf>) -> anyhow::Result<String> {
    if let Some(f) = file {
        let text = std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
        return Ok(text.lines().next().unwrap_or("").to_string());
    }
    if io::stdin().is_terminal() {
        let a = rpassword::prompt_password("Password: ")?;
        let b = rpassword::prompt_password("Again: ")?;
        if a != b {
            bail!("passwords do not match");
        }
        Ok(a)
    } else {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

pub fn run(cmd: AdminCmd, s: &State) -> anyhow::Result<()> {
    let now = virca_proto::now_ms();
    match cmd {
        AdminCmd::Create { user, role, password_file } => {
            auth::check_username(&user).map_err(anyhow::Error::msg)?;
            let role = s.store.normalize_roles(&role).map_err(anyhow::Error::msg)?;
            let pw = read_password(password_file)?;
            s.auth.policy.check(&pw).map_err(anyhow::Error::msg)?;
            if !s.store.create_user(&user, &s.keys.hash_password(&pw)?, &role, now)? {
                bail!("user {user} already exists");
            }
            s.store.audit("system", "user.created", &user, &format!("{role} (cli)"), now);
            println!("created {user} ({role})");
        }
        AdminCmd::ResetPassword { user, password_file } => {
            if s.store.user(&user)?.is_none() {
                bail!("user {user} not found");
            }
            let pw = read_password(password_file)?;
            s.auth.policy.check(&pw).map_err(anyhow::Error::msg)?;
            s.store.update_user(&user, Some(&s.keys.hash_password(&pw)?), None, None)?;
            s.store.audit_change("system", "user.password_reset", &user, "cli", Some(""), "", true, now);
            println!("password reset for {user}; the account is unlocked and its sessions were closed");
        }
        AdminCmd::List => {
            for u in s.store.users()? {
                let st = if u.is_disabled_flag() {
                    "disabled"
                } else if u.expired(now) {
                    "expired"
                } else if u.locked_until_ms > now {
                    "locked"
                } else {
                    "active"
                };
                println!("{:<24} {:<9} {}", u.username, u.role, st);
            }
        }
    }
    Ok(())
}
