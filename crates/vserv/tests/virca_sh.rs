// SPDX-License-Identifier: AGPL-3.0-only

//! `packaging/unix/virca.sh start` keeps `logs/vserv.out`, which holds vserv's first-admin setup
//! code, readable only by its user, refuses links, FIFOs and linked folders, and never prints a
//! setup code when the program does not start. A stand-in `vserv` prints a synthetic code.
#![cfg(unix)]

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const CODE_LINE: &str = "No accounts yet. Setup code for the first admin: SYNTHETIC";

/// A package home with `bin/virca.sh` and a stand-in `bin/vserv` that prints [`CODE_LINE`], then
/// stays up, or exits at once when `fails`.
fn home(name: &str, fails: bool) -> PathBuf {
    programs_home(name, &["vserv"], fails)
}

fn programs_home(name: &str, programs: &[&str], fails: bool) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let h = std::env::temp_dir().join(format!("virca-sh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&h);
    std::fs::create_dir_all(h.join("bin")).unwrap();
    std::fs::copy(root.join("packaging/unix/virca.sh"), h.join("bin/virca.sh")).unwrap();
    let then = if fails { "exit 1" } else { "sleep 30" };
    for program in programs {
        let exe = h.join("bin").join(program);
        std::fs::write(&exe, format!("#!/bin/sh\necho '{CODE_LINE}'\n{then}\nexit 0\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    h
}

/// Runs `bin/virca.sh <cmd>`; fails the test instead of hanging (a FIFO would block an open).
fn virca(h: &Path, cmd: &str) -> Output {
    let mut child = Command::new("sh")
        .arg(h.join("bin/virca.sh"))
        .arg(cmd)
        .env("HOME", h)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("virca.sh {cmd} hung");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o777
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn a_new_output_file_is_private() {
    let h = home("new", false);
    let o = virca(&h, "start");
    assert!(o.status.success(), "{}", text(&o));
    let out = h.join("logs/vserv.out");
    assert_eq!((mode(&h.join("logs")), mode(&out)), (0o700, 0o600));
    assert!(std::fs::read_to_string(&out).unwrap().contains("SYNTHETIC"));
    assert!(!text(&o).contains("SYNTHETIC"), "start points at the file, never prints the code");
    virca(&h, "stop");
    std::fs::remove_dir_all(&h).unwrap();
}

#[test]
fn an_older_readable_output_file_is_replaced() {
    let h = home("older", false);
    let out = h.join("logs/vserv.out");
    std::fs::create_dir_all(h.join("logs")).unwrap();
    std::fs::set_permissions(h.join("logs"), std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::write(&out, "old line\n").unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
    let inode = std::fs::metadata(&out).unwrap().ino();
    // Someone who opened the old file while it was readable.
    let mut reader = std::fs::File::open(&out).unwrap();
    let o = virca(&h, "start");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(mode(&out), 0o600);
    assert_eq!(mode(&h.join("logs")) & 0o022, 0, "nobody else may write the log folder");
    assert_ne!(std::fs::metadata(&out).unwrap().ino(), inode, "a new file, not the old one narrowed");
    let now = std::fs::read_to_string(&out).unwrap();
    assert!(now.starts_with("old line\n") && now.contains("SYNTHETIC"), "{now}");
    let mut seen = String::new();
    reader.read_to_string(&mut seen).unwrap();
    assert!(!seen.contains("SYNTHETIC"), "the earlier reader saw the code: {seen}");
    virca(&h, "stop");
    std::fs::remove_dir_all(&h).unwrap();
}

#[test]
fn links_fifos_and_linked_folders_are_refused() {
    // vserv.out links to a file elsewhere: refused, and the target keeps its mode and text.
    let h = home("link", false);
    std::fs::create_dir_all(h.join("logs")).unwrap();
    let target = h.join("elsewhere");
    std::fs::write(&target, "keep\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, h.join("logs/vserv.out")).unwrap();
    let o = virca(&h, "start");
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("not a link"), "{}", text(&o));
    assert_eq!((mode(&target), std::fs::read_to_string(&target).unwrap()), (0o644, "keep\n".to_string()));
    assert!(!h.join("var/vserv.pid").exists(), "vserv was not started");

    // The log folder is a link.
    let h2 = home("linked-dir", false);
    std::fs::create_dir_all(h2.join("real-logs")).unwrap();
    std::os::unix::fs::symlink(h2.join("real-logs"), h2.join("logs")).unwrap();
    let o = virca(&h2, "start");
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!h2.join("real-logs/vserv.out").exists());

    // vserv.out is a FIFO: refused without opening it (an open would block).
    let h3 = home("fifo", false);
    std::fs::create_dir_all(h3.join("logs")).unwrap();
    assert!(Command::new("mkfifo").arg(h3.join("logs/vserv.out")).status().unwrap().success());
    let o = virca(&h3, "start");
    assert!(!o.status.success(), "{}", text(&o));

    for d in [h, h2, h3] {
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn a_linked_log_folder_is_refused_with_a_trailing_slash_or_dot() {
    // log.dir ends in / or /. and names a link to a folder of the same user: through either the
    // system follows the link, so the check must look at the link itself.
    for (name, given) in [("slash", "./logs/"), ("dot", "logs/."), ("dot-slash", "logs/./")] {
        let h = home(&format!("trailing-{name}"), false);
        let shared = h.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::os::unix::fs::symlink(&shared, h.join("logs")).unwrap();
        std::fs::create_dir_all(h.join("conf")).unwrap();
        std::fs::write(h.join("conf/vserv.conf"), format!("log.dir={given}\n")).unwrap();
        let o = virca(&h, "start");
        assert!(!o.status.success(), "{given}: {}", text(&o));
        assert!(text(&o).contains("not a link"), "{given}: {}", text(&o));
        assert_eq!(mode(&shared), 0o775, "{given}: the linked folder keeps its mode");
        assert!(!shared.join("vserv.out").exists(), "{given}");
        assert!(!h.join("var/vserv.pid").exists(), "{given}: vserv was not started");
        std::fs::remove_dir_all(&h).unwrap();
    }
}

#[test]
fn a_failed_start_never_prints_a_setup_code() {
    let h = home("fails", true);
    let o = virca(&h, "start");
    assert!(!o.status.success(), "{}", text(&o));
    let shown = text(&o);
    assert!(shown.contains("did not start") && shown.contains("setup code line hidden"), "{shown}");
    assert!(!shown.contains("SYNTHETIC"), "{shown}");
    assert!(std::fs::read_to_string(h.join("logs/vserv.out")).unwrap().contains("SYNTHETIC"), "kept in the file");
    std::fs::remove_dir_all(&h).unwrap();
}

#[test]
fn the_boot_hint_names_only_what_the_program_has() {
    const SETUP: &str = "bin/virca.sh setup can register launchd or systemd";
    const GUIDE: &str = "see doc/INSTALL.md to register launchd or systemd";
    for (programs, hints) in [
        (&["vserv"][..], &[SETUP][..]),
        (&["vgent"], &[GUIDE]),
        (&["vpilot"], &[GUIDE]),
        (&["vserv", "vpilot"], &[GUIDE, SETUP]),
    ] {
        let h = programs_home(&format!("boot-{}", programs.join("-")), programs, false);
        let o = virca(&h, "start");
        let out = text(&o);
        virca(&h, "stop");
        std::fs::remove_dir_all(&h).unwrap();
        assert!(o.status.success(), "{programs:?}: {out}");
        let boot: Vec<&str> =
            out.lines().filter_map(|l| l.trim().strip_prefix("At boot   not started (run.mode=nohup); ")).collect();
        assert_eq!(boot, hints, "{programs:?}: {out}");
        let setup_mentions = usize::from(hints.contains(&SETUP));
        assert_eq!(out.matches("virca.sh setup").count(), setup_mentions, "{programs:?}: {out}");
    }
}
