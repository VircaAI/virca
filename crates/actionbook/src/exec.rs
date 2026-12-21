// SPDX-License-Identifier: AGPL-3.0-only

//! Shell execution for YAML functions (Go `executeCommand` + `exec_unix.go`).
//!
//! Unix: `bash -c` in its own process group; the whole group gets SIGKILL on timeout or cancel.
//! Windows: PowerShell (compile-only target).

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) enum ExecError {
    Timeout(u64),
    Cancelled,
    /// The run-wide deadline passed.
    Deadline,
    /// Non-zero exit or spawn failure.
    Failed(String),
}

const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

fn read_capped<R: Read>(r: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < MAX_CAPTURE_BYTES {
                    let take = n.min(MAX_CAPTURE_BYTES - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    out
}

/// Run `command`; `stop` is polled while waiting (returns Some(true) for cancel, Some(false) for
/// the run deadline). On success returns trimmed stdout.
pub(crate) fn run_shell(
    command: &str,
    env: &[(String, String)],
    timeout_sec: u64,
    stop: &dyn Fn() -> Option<bool>,
) -> Result<String, ExecError> {
    let mut cmd = shell_command(command);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| ExecError::Failed(e.to_string()))?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let b = out_pipe.as_mut().map(read_capped).unwrap_or_default();
        let _ = out_tx.send(b);
    });
    let (err_tx, err_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let b = err_pipe.as_mut().map(read_capped).unwrap_or_default();
        let _ = err_tx.send(b);
    });
    let started = Instant::now();
    let deadline = (timeout_sec > 0).then(|| started + Duration::from_secs(timeout_sec));
    let mut why: Option<ExecError> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(e) => {
                why = Some(ExecError::Failed(e.to_string()));
                break None;
            }
        }
        let kill_reason = if deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
            Some(ExecError::Timeout(timeout_sec))
        } else {
            match stop() {
                Some(true) => Some(ExecError::Cancelled),
                Some(false) => Some(ExecError::Deadline),
                None => None,
            }
        };
        if let Some(r) = kill_reason {
            kill_tree(&mut child);
            why = Some(r);
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if let Some(e) = why {
        let _ = out_rx.recv_timeout(Duration::from_millis(200));
        let _ = err_rx.recv_timeout(Duration::from_millis(50));
        return Err(e);
    }
    let out_bytes = out_rx.recv_timeout(Duration::from_secs(3)).unwrap_or_default();
    let _ = err_rx.recv_timeout(Duration::from_millis(200));
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    match status {
        Some(s) if s.success() => Ok(stdout.trim().to_string()),
        Some(s) => Err(ExecError::Failed(exit_text(s))),
        None => Err(ExecError::Failed("wait failed".into())),
    }
}

fn exit_text(s: std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = s.signal() {
            return format!("signal: {}", sig);
        }
    }
    format!("exit status {}", s.code().unwrap_or(-1))
}

#[cfg(unix)]
fn shell_command(command: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new("bash");
    c.arg("-c").arg(command).process_group(0);
    c
}

#[cfg(windows)]
fn shell_command(command: &str) -> Command {
    let mut c = Command::new("powershell");
    c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
    c
}

#[cfg(unix)]
fn kill_tree(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    // SAFETY: plain kill(2) on the process group we created with process_group(0).
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
    // Go uses WaitDelay = 3s; the group is already SIGKILLed so wait returns promptly.
    let _ = child.wait();
}

#[cfg(windows)]
fn kill_tree(child: &mut std::process::Child) {
    let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &child.id().to_string()]).output();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn runs_and_trims() {
        assert_eq!(run_shell("echo '  hi '", &[], 0, &|| None).ok().unwrap(), "hi");
        let env = vec![("ABX".to_string(), "42".to_string())];
        assert_eq!(run_shell("echo $ABX", &env, 0, &|| None).ok().unwrap(), "42");
    }

    #[test]
    fn non_zero_exit_is_error() {
        match run_shell("echo out; exit 3", &[], 0, &|| None) {
            Err(ExecError::Failed(m)) => {
                assert_eq!(m, "exit status 3");
            }
            _ => panic!("expected failure"),
        }
    }

    #[test]
    fn timeout_kills_process_group() {
        let t = Instant::now();
        let r = run_shell("sleep 5 & sleep 5; echo done", &[], 1, &|| None);
        assert!(matches!(r, Err(ExecError::Timeout(1))));
        assert!(t.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn cancel_stops() {
        let t = Instant::now();
        let r =
            run_shell("sleep 5", &[], 0, &|| if t.elapsed() > Duration::from_millis(200) { Some(true) } else { None });
        assert!(matches!(r, Err(ExecError::Cancelled)));
    }
}
