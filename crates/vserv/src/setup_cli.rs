// SPDX-License-Identifier: AGPL-3.0-only

//! `vserv setup` - set up a VSERV from the shell: addresses and ports, folders, and
//! the first admin. Asks in a terminal (Enter keeps the value shown); every question has an option
//! for scripted installs, and `--yes` takes the shown values without asking. Running it again
//! shows the current values; the file is backed up before it is changed and other lines are kept.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use clap::Args;

const NO_ADMIN_YET: &str = "\nNo account yet: create the first admin in the Web UI, with the setup code that VSERV prints on its console when it starts (vserv.out in the log folder under nohup or launchd, the journal under systemd).";

#[derive(Args, Default)]
pub struct SetupArgs {
    /// Take the shown values for everything not given as an option; never ask.
    #[arg(long, short = 'y')]
    yes: bool,
    /// Web UI address (http.host). 127.0.0.1 = this machine only.
    #[arg(long)]
    http_host: Option<String>,
    /// Web UI port (http.port).
    #[arg(long)]
    http_port: Option<u16>,
    /// Port VGENTs connect to (server.port).
    #[arg(long)]
    server_port: Option<u16>,
    /// Data folder (data.dir): databases and run logs.
    #[arg(long)]
    data_dir: Option<String>,
    /// Keys folder (keys.dir).
    #[arg(long)]
    keys_dir: Option<String>,
    /// Log folder (log.dir).
    #[arg(long)]
    log_dir: Option<String>,
    /// How VSERV runs (run.mode): nohup (background process, the default), launchd (macOS, at
    /// login), systemd-user (Linux, your user's systemd), systemd (Linux, system unit - needs sudo),
    /// task (Windows, a scheduled task at logon).
    #[arg(long)]
    run_mode: Option<String>,
    /// Create this first admin when there is no account yet.
    #[arg(long)]
    admin: Option<String>,
    /// File whose first line is the first admin's password (never on the command line).
    #[arg(long)]
    admin_password_file: Option<PathBuf>,
    /// Do not create an admin here (create it in the Web UI later).
    #[arg(long)]
    no_admin: bool,
}

/// One question: config key, label, option value, check.
struct Item<'a> {
    key: &'a str,
    label: &'a str,
    given: Option<String>,
    check: fn(&str) -> Result<(), String>,
}

fn any(_: &str) -> Result<(), String> {
    Ok(())
}

fn port(v: &str) -> Result<(), String> {
    match v.parse::<u16>() {
        Ok(p) if p > 0 => Ok(()),
        _ => Err("a port is a number from 1 to 65535".into()),
    }
}

fn host(v: &str) -> Result<(), String> {
    if v.parse::<std::net::IpAddr>().is_ok() {
        Ok(())
    } else {
        Err("an IP address, e.g. 127.0.0.1 (this machine only) or 0.0.0.0 (all interfaces)".into())
    }
}

struct Ui {
    ask: bool,
}

impl Ui {
    /// Asks with `shown` as the answer for Enter; repeats until `check` passes.
    fn value(&self, label: &str, shown: &str, check: fn(&str) -> Result<(), String>) -> anyhow::Result<String> {
        if !self.ask {
            check(shown).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
            return Ok(shown.to_string());
        }
        loop {
            print!("  {label} [{shown}]: ");
            io::stdout().flush()?;
            let mut line = String::new();
            if io::stdin().lock().read_line(&mut line)? == 0 {
                bail!("input closed");
            }
            let v = line.trim();
            let v = if v.is_empty() { shown } else { v };
            match check(v) {
                Ok(()) => return Ok(v.to_string()),
                Err(e) => println!("    {e}"),
            }
        }
    }

    fn yes(&self, label: &str, default: bool) -> anyhow::Result<bool> {
        if !self.ask {
            return Ok(default);
        }
        loop {
            print!("  {label} [{}]: ", if default { "Y/n" } else { "y/N" });
            io::stdout().flush()?;
            let mut line = String::new();
            if io::stdin().lock().read_line(&mut line)? == 0 {
                bail!("input closed");
            }
            match line.trim().to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => println!("    y or n"),
            }
        }
    }
}

/// Sets `key=value` in config text: the last line of that key is replaced (comments and other
/// lines stay); a key that is not there is added at the end.
pub fn set_key(text: &str, key: &str, value: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let is_key =
        |l: &str| l.split_once('=').map(|(k, _)| k.trim() == key).unwrap_or(false) && !l.trim_start().starts_with('#');
    match lines.iter().rposition(|l| is_key(l)) {
        Some(i) => lines[i] = format!("{key}={value}"),
        None => lines.push(format!("{key}={value}")),
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Creates a new file `<prefix>.<pid>.<time>.<n>` in `dir` that did not exist before (0600 on
/// Unix). Creating it exclusively never opens an existing file or follows a link, so a file or
/// link already there under any of these names is left as it is.
fn create_unique(dir: &Path, prefix: &str) -> io::Result<(PathBuf, std::fs::File)> {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut last = io::Error::other("no free name");
    for n in 0..100 {
        let p = dir.join(format!("{prefix}.{}.{stamp}.{n}", std::process::id()));
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        match o.open(&p) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Checks that setup can write in `dir`, creating it when it is missing. The probe is a new file
/// of its own, removed afterwards; nothing that was already in the folder is written or removed.
fn writable(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let (probe, f) =
        create_unique(dir, ".virca-setup-probe").with_context(|| format!("cannot write in {}", dir.display()))?;
    drop(f);
    let _ = std::fs::remove_file(probe);
    Ok(())
}

pub fn run(a: SetupArgs, home: &Path, conf_path: &Path) -> anyhow::Result<()> {
    let ui = Ui { ask: !a.yes && io::stdin().is_terminal() };
    let text = std::fs::read_to_string(conf_path).with_context(|| format!("reading {}", conf_path.display()))?;
    let conf = virca_conf::Conf::parse(&text, &conf_path.display().to_string())?;
    let cur = |k: &str, d: &str| conf.get(k).map(str::trim).filter(|v| !v.is_empty()).unwrap_or(d).to_string();
    println!("VSERV setup: {}", conf_path.display());
    if ui.ask {
        println!("Enter keeps the value in brackets. Relative folders are under {}.", home.display());
    }

    let mut set: Vec<(String, String)> = Vec::new();
    let mut ask_items = |title: &str, items: Vec<Item>, defaults: &[&str]| -> anyhow::Result<()> {
        if ui.ask {
            println!("\n{title}");
        }
        for (it, d) in items.into_iter().zip(defaults) {
            let shown = it.given.clone().unwrap_or_else(|| cur(it.key, d));
            let v = if it.given.is_some() {
                (it.check)(&shown).map_err(|e| anyhow::anyhow!("{}: {e}", it.label))?;
                shown
            } else {
                ui.value(it.label, &shown, it.check)?
            };
            set.push((it.key.to_string(), v));
        }
        Ok(())
    };

    ask_items(
        "Addresses and ports",
        vec![
            Item {
                key: "http.host",
                label: "Web UI address (127.0.0.1 = this machine only)",
                given: a.http_host.clone(),
                check: host,
            },
            Item { key: "http.port", label: "Web UI port", given: a.http_port.map(|p| p.to_string()), check: port },
            Item { key: "server.port", label: "VGENT port", given: a.server_port.map(|p| p.to_string()), check: port },
        ],
        &["127.0.0.1", "7801", "7800"],
    )?;
    ask_items(
        "Folders",
        vec![
            Item { key: "data.dir", label: "Data (databases, run logs)", given: a.data_dir.clone(), check: any },
            Item { key: "keys.dir", label: "Keys (back up with data)", given: a.keys_dir.clone(), check: any },
            Item { key: "log.dir", label: "Logs", given: a.log_dir.clone(), check: any },
        ],
        &["./data", "./keys", "./logs"],
    )?;

    // How it runs: nohup, or a service manager that starts it at boot/login and after a crash.
    let modes = run_modes();
    let old_mode = cur("run.mode", "nohup");
    let mode = match a.run_mode.clone() {
        Some(m) => m,
        None => {
            if ui.ask {
                println!("\nHow VSERV runs");
                for (m, what) in &modes {
                    println!("  {m:<13} {what}");
                }
            }
            let shown = if modes.iter().any(|(m, _)| *m == old_mode) { old_mode.clone() } else { "nohup".into() };
            ui.value("Run mode", &shown, any)?
        }
    };
    if !modes.iter().any(|(m, _)| *m == mode) {
        bail!(
            "run mode {mode} is not available here: {}",
            modes.iter().map(|(m, _)| *m).collect::<Vec<_>>().join(", ")
        );
    }
    set.push(("run.mode".into(), mode.clone()));

    // Folders must exist and be writable before anything is saved. Under nohup and launchd the
    // log folder gets vserv.out with the setup code, so it is checked and made private (0700 when
    // new) before any folder is created or probed (even when log.dir shares a path with data/keys).
    #[cfg(unix)]
    if matches!(mode.as_str(), "nohup" | "launchd") {
        let log_v = &set.iter().rev().find(|(x, _)| x == "log.dir").unwrap().1;
        service::private_dir(&crate::under_home(home, log_v), service::current_uid()?)?;
    }
    for k in ["data.dir", "keys.dir", "log.dir"] {
        let v = &set.iter().rev().find(|(x, _)| x == k).unwrap().1;
        writable(&crate::under_home(home, v))?;
    }

    // Save only what changed, after a backup.
    let mut new_text = text.clone();
    let mut changed = Vec::new();
    for (k, v) in &set {
        if conf.get(k).map(str::trim) != Some(v.as_str()) {
            new_text = set_key(&new_text, k, v);
            changed.push(format!("{k}={v}"));
        }
    }
    if changed.is_empty() {
        println!("\nNo change to {}.", conf_path.display());
    } else {
        let bak = conf_path.with_extension(format!("conf.bak.{}", chrono_stamp()));
        std::fs::copy(conf_path, &bak).with_context(|| format!("backing up to {}", bak.display()))?;
        std::fs::write(conf_path, &new_text)?;
        println!("\nSaved {} (backup {}):", conf_path.display(), bak.file_name().unwrap_or_default().to_string_lossy());
        for c in &changed {
            println!("  {c}");
        }
    }

    // Register the run mode with its service manager (and remove the one it replaces).
    if old_mode != mode {
        if let Err(e) = service::remove(&old_mode, home) {
            println!("  could not remove the {old_mode} registration: {e}");
        }
    }
    let log_dir = crate::under_home(home, &set.iter().rev().find(|(k, _)| k == "log.dir").unwrap().1);
    service::install(&mode, home, conf_path, &log_dir)?;

    // First admin, with the saved settings.
    let conf = virca_conf::Conf::load(conf_path)?;
    let state = crate::build_state(&conf, home, conf_path)?;
    let users = state.store.users()?;
    if !users.is_empty() {
        println!("\nAccounts: {} already; manage them in the Web UI (or bin/vserv admin).", users.len());
    } else if a.no_admin {
        println!("{NO_ADMIN_YET}");
    } else {
        if ui.ask {
            println!("\nFirst admin");
        }
        let make = a.admin.is_some()
            || a.admin_password_file.is_some()
            || ui.yes("Create the first admin now (else in the Web UI)", true)?;
        if make {
            let user = match a.admin.clone() {
                Some(u) => u,
                None => {
                    ui.value("User name", "admin", |v| crate::auth::check_username(v).map_err(|e| e.to_string()))?
                }
            };
            crate::auth::check_username(&user).map_err(anyhow::Error::msg)?;
            let pw = match &a.admin_password_file {
                Some(f) => std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string(),
                None if ui.ask => loop {
                    let p1 = rpassword::prompt_password("  Password: ")?;
                    if let Err(e) = state.auth.policy.check(&p1) {
                        println!("    {e}");
                        continue;
                    }
                    if rpassword::prompt_password("  Again: ")? == p1 {
                        break p1;
                    }
                    println!("    the passwords differ");
                },
                None => bail!("--admin-password-file is needed to create the admin without a terminal (or --no-admin)"),
            };
            state.auth.policy.check(&pw).map_err(anyhow::Error::msg)?;
            let now = virca_proto::now_ms();
            if !state.store.create_user(&user, &state.keys.hash_password(&pw)?, "admin", now)? {
                bail!("user {user} already exists");
            }
            state.store.audit("system", "user.created", &user, "admin (setup)", now);
            println!("  created {user} (admin)");
        } else {
            println!("{NO_ADMIN_YET}");
        }
    }

    let http = format!("http://{}:{}", conf.get_or("http.host", "127.0.0.1"), conf.get_or("http.port", "7801"));
    println!("\nAI (Ask requests and incident AI actions) is set up in the Web UI: VPILOT console -> AI settings.");
    // The control script by its full path, so the hint works from any folder.
    let abs_home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let script = abs_home.join("bin").join(if cfg!(windows) { "virca.ps1" } else { "virca.sh" });
    let switched = old_mode == "nohup" && mode != "nohup";
    if switched {
        println!(
            "\nIf VSERV is running with nohup now, stop it first ({} stop): it was started outside {mode}.",
            script.display()
        );
    }
    // Start it here when a person is at the terminal; the setup's own hold on the data ends first.
    drop(state);
    if ui.ask && !switched && script.exists() {
        println!("\nStart");
    }
    if ui.ask && !switched && script.exists() && ui.yes("Start VSERV now (restarts it if it is running)", true)? {
        let status = if cfg!(windows) {
            std::process::Command::new("powershell")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(&script)
                .arg("restart")
                .status()
        } else {
            std::process::Command::new("sh").arg(&script).arg("restart").status()
        };
        match status {
            Ok(st) if st.success() => {
                println!("\nOpen {http}");
                return Ok(());
            }
            _ => println!("\nStarting failed; see the lines above."),
        }
    }
    println!("\nNext: {} start (or restart if it is running), then open {http}", script.display());
    Ok(())
}

/// Local time as YYYYmmdd-HHMMSS for backup names.
fn chrono_stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

/// The run modes this system offers, with a line on each.
fn run_modes() -> Vec<(&'static str, &'static str)> {
    let mut m = vec![("nohup", "background process started by bin/virca.sh; not started at boot (default)")];
    if cfg!(target_os = "macos") {
        m.push(("launchd", "LaunchAgent for your user: starts at login, restarts after a crash (no sudo)"));
    } else if cfg!(target_os = "linux") {
        m.push((
            "systemd-user",
            "your user's systemd: starts at boot with lingering, restarts after a crash (no sudo)",
        ));
        m.push(("systemd", "system unit run as your user: starts at boot, restarts after a crash (sudo once)"));
    } else if cfg!(windows) {
        m.push(("task", "scheduled task: starts at your logon (no administrator rights)"));
    }
    m
}

/// Writing and removing service registrations. `bin/virca.sh` / `virca.ps1` start and stop
/// through the same manager when run.mode names one.
mod service {
    use std::path::Path;
    use std::process::Command;

    const LABEL: &str = "ai.virca.vserv";

    fn exe() -> anyhow::Result<String> {
        Ok(std::env::current_exe()?.canonicalize()?.display().to_string())
    }

    fn abs(p: &Path) -> String {
        p.canonicalize().unwrap_or_else(|_| p.to_path_buf()).display().to_string()
    }

    fn run(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
        let st = Command::new(cmd).args(args).status().map_err(|e| anyhow::anyhow!("{cmd}: {e}"))?;
        if !st.success() {
            anyhow::bail!("{cmd} {} failed ({st})", args.join(" "));
        }
        Ok(())
    }

    fn user() -> String {
        std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default()
    }

    fn home_dir() -> std::path::PathBuf {
        std::env::var_os("HOME").map(Into::into).unwrap_or_default()
    }

    fn unit(home: &Path, conf: &Path, system: bool) -> anyhow::Result<String> {
        let who = if system { format!("User={}\n", user()) } else { String::new() };
        let target = if system { "multi-user.target" } else { "default.target" };
        Ok(format!(
            "[Unit]\nDescription=VIRCA VSERV\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\n{who}Environment=VSERV_HOME={h}\nWorkingDirectory={h}\nExecStart={e} -c {c}\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy={target}\n",
            h = abs(home),
            e = exe()?,
            c = abs(conf),
        ))
    }

    fn plist_path() -> std::path::PathBuf {
        home_dir().join("Library/LaunchAgents").join(format!("{LABEL}.plist"))
    }

    /// The LaunchAgent for vserv, its console output (with the first-admin setup code) in `out`.
    /// `Umask` 63 is octal 077: whatever launchd and vserv create, `out` included when launchd makes
    /// it at login or after a crash without bin/virca.sh, is readable only by this user.
    pub(super) fn plist(exe: &str, conf: &str, home: &str, out: &str) -> String {
        let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;");
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>{LABEL}</string>\n  <key>ProgramArguments</key><array><string>{e}</string><string>-c</string><string>{c}</string></array>\n  <key>EnvironmentVariables</key><dict><key>VSERV_HOME</key><string>{h}</string></dict>\n  <key>WorkingDirectory</key><string>{h}</string>\n  <key>Umask</key><integer>63</integer>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n  <key>StandardOutPath</key><string>{out}</string>\n  <key>StandardErrorPath</key><string>{out}</string>\n</dict></plist>\n",
            e = esc(exe),
            c = esc(conf),
            h = esc(home),
            out = esc(out),
        )
    }

    #[cfg(unix)]
    pub(super) fn current_uid() -> anyhow::Result<u32> {
        let o = Command::new("id").arg("-u").output().map_err(|e| anyhow::anyhow!("id -u: {e}"))?;
        Ok(String::from_utf8_lossy(&o.stdout).trim().parse()?)
    }

    /// Checks and returns the log folder for vserv.out: made 0700 when new, it must be a real
    /// folder of `uid` that others cannot write (group and other write are removed), so nobody can
    /// swap the file afterwards. A trailing `/` or `/.` is dropped first: through either one the
    /// system would follow a linked folder, and a link is refused.
    #[cfg(unix)]
    pub(super) fn private_dir(log_dir: &Path, uid: u32) -> anyhow::Result<std::path::PathBuf> {
        use std::io::ErrorKind::NotFound;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let log_dir: std::path::PathBuf = log_dir.components().collect();
        match std::fs::symlink_metadata(&log_dir) {
            Err(e) if e.kind() == NotFound => {
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&log_dir)?
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let m = std::fs::symlink_metadata(&log_dir)?;
        if !m.is_dir() || m.uid() != uid {
            anyhow::bail!("{} (log.dir) must be a folder you own, not a link", log_dir.display());
        }
        if m.mode() & 0o022 != 0 {
            std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(m.mode() & 0o7755))?;
        }
        Ok(log_dir)
    }

    /// Makes `log_dir/vserv.out` private before launchd opens it, in a folder checked by
    /// [`private_dir`]. The file must be a regular file of `uid`, never a link or FIFO; one that
    /// others could read is replaced by a private copy (a new file of its own, renamed over it only
    /// when the copy is complete), so a reader that opened it earlier sees nothing new.
    #[cfg(unix)]
    pub(super) fn private_out(log_dir: &Path, uid: u32) -> anyhow::Result<std::path::PathBuf> {
        use std::io::ErrorKind::NotFound;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let log_dir = private_dir(log_dir, uid)?;
        let out = log_dir.join("vserv.out");
        match std::fs::symlink_metadata(&out) {
            Err(e) if e.kind() == NotFound => {
                drop(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&out)?)
            }
            Err(e) => return Err(e.into()),
            Ok(m) if !m.file_type().is_file() || m.uid() != uid => {
                anyhow::bail!(
                    "{} must be a regular file you own, not a link: move it away and run setup again",
                    out.display()
                )
            }
            Ok(m) if m.mode() & 0o777 != 0o600 => {
                let (tmp, mut f) = super::create_unique(&log_dir, ".vserv.out")?;
                let copied = std::fs::File::open(&out)
                    .and_then(|mut old| std::io::copy(&mut old, &mut f))
                    .and_then(|_| f.sync_all());
                drop(f);
                if let Err(e) = copied.and_then(|_| std::fs::rename(&tmp, &out)) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
            }
            Ok(_) => {}
        }
        Ok(out)
    }

    pub fn install(mode: &str, home: &Path, conf: &Path, log_dir: &Path) -> anyhow::Result<()> {
        match mode {
            "nohup" => {}
            "launchd" => {
                #[cfg(unix)]
                let out = private_out(log_dir, current_uid()?)?;
                #[cfg(not(unix))]
                let out = log_dir.join("vserv.out");
                let out = out.display().to_string();
                let p = plist_path();
                std::fs::create_dir_all(p.parent().unwrap())?;
                std::fs::write(&p, plist(&exe()?, &abs(conf), &abs(home), &out))?;
                println!("  launchd: wrote {} (bin/virca.sh start loads it; it then starts at login)", p.display());
            }
            "systemd-user" => {
                let dir = home_dir().join(".config/systemd/user");
                std::fs::create_dir_all(&dir)?;
                std::fs::write(dir.join("vserv.service"), unit(home, conf, false)?)?;
                run("systemctl", &["--user", "daemon-reload"])?;
                run("systemctl", &["--user", "enable", "vserv"])?;
                println!("  systemd: enabled ~/.config/systemd/user/vserv.service");
                println!("  To start it at boot without logging in, once: sudo loginctl enable-linger {}", user());
            }
            "systemd" => {
                let f = home.join("var").join("vserv.service");
                std::fs::create_dir_all(f.parent().unwrap())?;
                std::fs::write(&f, unit(home, conf, true)?)?;
                println!("  systemd: wrote {}. Install it once (needs sudo):", f.display());
                println!("    sudo cp {} /etc/systemd/system/vserv.service", f.display());
                println!("    sudo systemctl daemon-reload && sudo systemctl enable vserv");
                println!("  bin/virca.sh start / stop then use sudo systemctl.");
            }
            "task" => {
                let script = home.join("bin").join("virca.ps1");
                let tr = format!("powershell -NoProfile -ExecutionPolicy Bypass -File \"{}\" start", script.display());
                run("schtasks", &["/Create", "/F", "/TN", "VIRCA VSERV", "/SC", "ONLOGON", "/TR", &tr])?;
                println!("  task: \"VIRCA VSERV\" starts it at your logon");
            }
            other => anyhow::bail!("unknown run mode {other}"),
        }
        Ok(())
    }

    /// Removes a registration this setup made; nothing for nohup.
    pub fn remove(mode: &str, home: &Path) -> anyhow::Result<()> {
        match mode {
            "launchd" => {
                let uid = Command::new("id")
                    .arg("-u")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                let _ = Command::new("launchctl")
                    .args(["bootout", &format!("gui/{uid}/{LABEL}")])
                    .stderr(std::process::Stdio::null())
                    .status();
                let _ = std::fs::remove_file(plist_path());
            }
            "systemd-user" => {
                let _ = Command::new("systemctl").args(["--user", "disable", "--now", "vserv"]).status();
                let _ = std::fs::remove_file(home_dir().join(".config/systemd/user/vserv.service"));
                let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
            }
            "systemd" => {
                println!("  remove the system unit once: sudo systemctl disable --now vserv && sudo rm /etc/systemd/system/vserv.service");
                let _ = std::fs::remove_file(home.join("var").join("vserv.service"));
            }
            "task" => {
                let _ = Command::new("schtasks").args(["/Delete", "/F", "/TN", "VIRCA VSERV"]).status();
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchd_plist_keeps_its_files_private() {
        let p = service::plist("/a/bin/vserv", "/a/conf/vserv.conf", "/a", "/a/logs/vserv.out");
        assert_eq!(63, 0o077);
        assert!(p.contains("<key>Umask</key><integer>63</integer>"), "{p}");
        assert!(p.contains("<key>StandardOutPath</key><string>/a/logs/vserv.out</string>"), "{p}");
        assert!(service::plist("/a&b/vserv", "c", "h", "o").contains("/a&amp;b/vserv"), "escaped");
    }

    #[cfg(unix)]
    #[test]
    fn launchd_output_file_is_private_and_never_a_link() {
        use std::io::{Read, Write};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root =
            std::env::temp_dir().join(format!("vserv-private-out-{}-{}", std::process::id(), virca_proto::now_ms()));
        std::fs::create_dir_all(&root).unwrap();
        let uid = std::fs::metadata(&root).unwrap().uid();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().mode() & 0o777;
        let chmod = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();

        // New: a 0700 folder and an empty 0600 file.
        let logs = root.join("new/logs");
        let out = service::private_out(&logs, uid).unwrap();
        assert_eq!((mode(&logs), mode(&out)), (0o700, 0o600));

        // An older 0644 file in a group-writable folder: the folder loses group and other write,
        // and the file is replaced by a private copy with its text; a reader that opened the old
        // file never sees what is written afterwards.
        let old = root.join("old");
        std::fs::create_dir_all(&old).unwrap();
        chmod(&old, 0o775);
        std::fs::write(old.join("vserv.out"), "old line\n").unwrap();
        chmod(&old.join("vserv.out"), 0o644);
        let mut reader = std::fs::File::open(old.join("vserv.out")).unwrap();
        let out = service::private_out(&old, uid).unwrap();
        assert_eq!((mode(&old), mode(&out)), (0o755, 0o600));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "old line\n");
        let mut w = std::fs::OpenOptions::new().append(true).open(&out).unwrap();
        w.write_all(b"Setup code for the first admin: SYNTHETIC\n").unwrap();
        let mut seen = String::new();
        reader.read_to_string(&mut seen).unwrap();
        assert!(!seen.contains("SYNTHETIC"), "{seen}");
        service::private_out(&old, uid).unwrap();
        assert!(std::fs::read_to_string(&out).unwrap().contains("SYNTHETIC"), "a private file is kept as it is");

        // A link (its target keeps its mode), a linked folder, a FIFO and another owner's folder
        // are refused.
        let link = root.join("link");
        std::fs::create_dir_all(&link).unwrap();
        let target = root.join("target");
        std::fs::write(&target, "").unwrap();
        chmod(&target, 0o644);
        std::os::unix::fs::symlink(&target, link.join("vserv.out")).unwrap();
        assert!(service::private_out(&link, uid).is_err());
        assert_eq!(mode(&target), 0o644);
        std::os::unix::fs::symlink(&old, root.join("linked-logs")).unwrap();
        assert!(service::private_out(&root.join("linked-logs"), uid).is_err());
        let fifo = root.join("fifo");
        std::fs::create_dir_all(&fifo).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(fifo.join("vserv.out")).status().unwrap().success());
        assert!(service::private_out(&fifo, uid).is_err());
        assert!(service::private_out(&old, uid + 1).is_err());

        // `logs/` and `logs/.` name a linked folder through the link: both refused, and the
        // folder it points to keeps its mode and gets no vserv.out.
        let shared = root.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        chmod(&shared, 0o775);
        std::os::unix::fs::symlink(&shared, root.join("slash-logs")).unwrap();
        for given in ["slash-logs/", "slash-logs/.", "slash-logs/./", "slash-logs//"] {
            let e = service::private_out(Path::new(&format!("{}/{given}", root.display())), uid).unwrap_err();
            assert!(e.to_string().contains("not a link"), "{given}: {e}");
        }
        assert_eq!(mode(&shared), 0o775);
        assert!(!shared.join("vserv.out").exists());
        // A real folder written the same ways is accepted, under its plain name.
        let out = service::private_out(Path::new(&format!("{}/new/logs/./", root.display())), uid).unwrap();
        assert_eq!(out, logs.join("vserv.out"));

        // Replacing an older readable file never touches another file named like the copy.
        let keep = root.join("keep");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::write(keep.join("vserv.out"), "old line\n").unwrap();
        chmod(&keep.join("vserv.out"), 0o644);
        std::fs::write(keep.join(".vserv.out.new"), "someone else's\n").unwrap();
        let out = service::private_out(&keep, uid).unwrap();
        assert_eq!((mode(&out), std::fs::read_to_string(&out).unwrap().as_str()), (0o600, "old line\n"));
        assert_eq!(std::fs::read_to_string(keep.join(".vserv.out.new")).unwrap(), "someone else's\n");
        let mut left: Vec<String> =
            std::fs::read_dir(&keep).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, vec![".vserv.out.new", "vserv.out"], "no copy is left behind");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The write probe is a new file of its own: a file or link already named like it is never
    /// written, followed or removed, and nothing else is left behind.
    #[cfg(unix)]
    #[test]
    fn the_write_probe_leaves_existing_files_alone() {
        let root = std::env::temp_dir().join(format!("vserv-probe-{}-{}", std::process::id(), virca_proto::now_ms()));
        std::fs::create_dir_all(&root).unwrap();
        let elsewhere = root.join("elsewhere");
        std::fs::write(&elsewhere, "keep me\n").unwrap();
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".virca-setup-probe"), "mine\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(".virca-setup-probe.link")).unwrap();
        writable(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join(".virca-setup-probe")).unwrap(), "mine\n");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep me\n");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "only the probe it made is removed");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The whole setup, as `vserv setup --yes --no-admin` runs it: under nohup a new log folder
    /// is made 0700 before anything is written in it, and a log folder given through a link with
    /// a trailing slash stops setup before the config is saved.
    #[cfg(unix)]
    #[test]
    fn setup_makes_a_new_log_folder_private_before_writing_in_it() {
        use std::os::unix::fs::PermissionsExt;
        let home =
            std::env::temp_dir().join(format!("vserv-setup-run-{}-{}", std::process::id(), virca_proto::now_ms()));
        std::fs::create_dir_all(home.join("conf")).unwrap();
        let conf = home.join("conf/vserv.conf");
        std::fs::write(&conf, "# test\n").unwrap();
        let args = |log: &str| SetupArgs {
            yes: true,
            run_mode: Some("nohup".into()),
            no_admin: true,
            log_dir: Some(log.into()),
            ..Default::default()
        };
        run(args("./logs"), &home, &conf).unwrap();
        let m = std::fs::metadata(home.join("logs")).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o700);
        assert_eq!(std::fs::read_dir(home.join("logs")).unwrap().count(), 0, "the probe is gone");

        // Even when log.dir shares the same path as data.dir, the new folder must start 0700.
        let home_same =
            std::env::temp_dir().join(format!("vserv-setup-same-{}-{}", std::process::id(), virca_proto::now_ms()));
        std::fs::create_dir_all(home_same.join("conf")).unwrap();
        let conf_same = home_same.join("conf/vserv.conf");
        std::fs::write(&conf_same, "# test\n").unwrap();
        run(args("./data"), &home_same, &conf_same).unwrap();
        let m_same = std::fs::metadata(home_same.join("data")).unwrap().permissions().mode() & 0o777;
        assert_eq!(m_same, 0o700, "shared data.dir/log.dir must be created 0700 before probing");
        std::fs::remove_dir_all(&home_same).unwrap();

        let shared = home.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::os::unix::fs::symlink(&shared, home.join("linked")).unwrap();
        let saved = std::fs::read_to_string(&conf).unwrap();
        for given in ["./linked/", "./linked/."] {
            let e = run(args(given), &home, &conf).unwrap_err();
            assert!(e.to_string().contains("not a link"), "{given}: {e}");
        }
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), saved, "nothing saved");
        assert_eq!(std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777, 0o775);
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn set_key_replaces_the_last_line_and_keeps_comments() {
        let t = "# Web\nhttp.port=7801\n#http.port=1\nhttp.port=7802\nx=1\n";
        assert_eq!(set_key(t, "http.port", "9000"), "# Web\nhttp.port=7801\n#http.port=1\nhttp.port=9000\nx=1\n");
        assert_eq!(set_key("a=1\n", "b", "2"), "a=1\nb=2\n", "a missing key is added");
    }

    #[test]
    fn checks() {
        assert!(port("7801").is_ok() && port("0").is_err() && port("x").is_err());
        assert!(host("0.0.0.0").is_ok() && host("localhost").is_err());
    }
}
