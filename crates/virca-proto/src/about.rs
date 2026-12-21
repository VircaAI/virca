// SPDX-License-Identifier: AGPL-3.0-only

//! Product, version and license notice shared by vserv and vgent.

pub const PRODUCT: &str = "VIRCA";
pub const COPYRIGHT: &str = "Copyright (c) 2026 Whatap Global Inc.";
pub const LICENSE: &str = "AGPL-3.0-only";
pub const LICENSE_TEXT: &str = "AGPL-3.0-only, or a commercial license from Whatap Global Inc.";
pub const LIBRARY_LICENSE: &str = "Apache-2.0";
pub const HOMEPAGE: &str = "https://virca.ai";
pub use crate::source::DEFAULT_SOURCE_URL;
/// Corresponding Source URL (AGPL-3.0 section 13): `VSERV_SOURCE_URL` at build time, or
/// [`DEFAULT_SOURCE_URL`].
pub const SOURCE: &str = env!("VIRCA_SOURCE_URL");
/// `VSERV_SOURCE_REV` at build time (a commit or tag), empty when the build did not record one.
pub const SOURCE_REV_RAW: &str = env!("VIRCA_SOURCE_REV");

/// The `Source:` line of [`notice`] between its newlines. Packaging (`release_check_source` in
/// packaging/lib.sh) looks for these exact bytes in a binary, so the line must stay one constant.
const SOURCE_NOTICE_LINE: &str = concat!("\n", env!("VIRCA_SOURCE_LINE"), "\n");

/// The source revision this build was made from, if the build recorded one.
pub fn source_rev() -> Option<&'static str> {
    (!SOURCE_REV_RAW.is_empty()).then_some(SOURCE_REV_RAW)
}

/// `<os>/<arch>` of this build, e.g. `macos/aarch64`.
pub fn platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Multi-line notice for `<bin> version`. `version_line` is the binary's own
/// `<bin> <version> (<platform>)`, one constant set by its build script: packaging
/// (`release_check_version` in packaging/lib.sh) looks for these exact bytes in the binary.
pub fn notice(version_line: &str) -> String {
    format!(
        "{version_line}\n{PRODUCT} {COPYRIGHT}\nLicense: {LICENSE_TEXT} See COMMERCIAL.md or {HOMEPAGE}.{SOURCE_NOTICE_LINE}This program comes with ABSOLUTELY NO WARRANTY."
    )
}

/// VIRCA wordmark (same as the earlier virca agent), printed at startup by vserv, vgent and bin/virca.sh.
pub const BANNER_ART: [&str; 5] = [
    r" __     __ ___  ____    ____    _    ",
    r" \ \   / /|_ _||  _ \  / ___|  / \   ",
    r"  \ \ / /  | | | |_) || |     / _ \  ",
    r"   \ V /   | | |  _ < | |___ / ___ \ ",
    r"    \_/   |___||_| \_\ \____/_/   \_\",
];
pub const TAGLINE: &str = "AI creates, humans approve, VIRCA executes";

/// One color per wordmark line, top to bottom: bold cyan, blue, green, yellow, magenta.
const ART_COLORS: [&str; 5] = ["\x1b[1;36m", "\x1b[34m", "\x1b[32m", "\x1b[33m", "\x1b[35m"];
const BOLD: &str = "\x1b[1m";
const WHITE: &str = "\x1b[37m";
const RESET: &str = "\x1b[0m";

/// Startup banner: the wordmark with `role` beside it, the tagline, `title` with version and
/// platform, extra `lines`, then copyright and license. `color` paints it (terminals only).
pub fn banner(role: &str, title: &str, version: &str, lines: &[String], color: bool) -> String {
    let c = |code: &'static str| if color { code } else { "" };
    let mut out = String::new();
    for (i, l) in BANNER_ART.iter().enumerate() {
        // The role sits one space after the wordmark's second line.
        let l = if i == 1 { l.trim_end() } else { l };
        out.push_str(&format!("{}{l}{}", c(ART_COLORS[i]), c(RESET)));
        if i == 1 {
            out.push_str(&format!(" {}{role}{}", c(BOLD), c(RESET)));
        }
        out.push('\n');
    }
    if color {
        out.push_str(&format!(
            "{b}{cy}AI{r} creates, {b}{gr}humans{r} approve, {b}{ye}VIRCA{r} executes\n",
            b = BOLD,
            cy = "\x1b[36m",
            gr = "\x1b[32m",
            ye = "\x1b[33m",
            r = RESET
        ));
    } else {
        out.push_str(TAGLINE);
        out.push('\n');
    }
    out.push_str(&format!("{}{title} {version} ({}){}\n", c(BOLD), platform(), c(RESET)));
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str(&format!(
        "{w}Copyright (c) 2026 {b}{m}Whatap Global Inc.{r}\n{w}License: {LICENSE_TEXT}{r}\n{w}{HOMEPAGE}{r}\n",
        w = c(WHITE),
        b = c(BOLD),
        m = c("\x1b[35m"),
        r = c(RESET)
    ));
    out
}

/// Prints `banner` to stdout, in color only when stdout is a terminal.
pub fn print_banner(role: &str, title: &str, version: &str, lines: &[String]) {
    use std::io::IsTerminal;
    print!("{}", banner(role, title, version, lines, std::io::stdout().is_terminal()));
}

/// Resolves the program's home directory from an explicit env value or executable path.
pub fn resolve_home(env_val: Option<&str>, exe_path: Option<&std::path::Path>) -> std::path::PathBuf {
    if let Some(h) = env_val.filter(|v| !v.is_empty()) {
        return h.into();
    }
    exe_path
        .and_then(|e| {
            let bin = e.parent()?;
            (bin.file_name()? == "bin").then(|| bin.parent().map(|p| p.to_path_buf())).flatten()
        })
        .unwrap_or_else(|| ".".into())
}

/// The program's home when `env` is unset: the directory above `bin/` when the binary sits in a
/// `bin/` directory (an unpacked package), otherwise the current directory.
pub fn default_home(env: &str) -> std::path::PathBuf {
    let env_val = std::env::var(env).ok();
    let exe = std::env::current_exe().ok().and_then(|e| e.canonicalize().ok());
    resolve_home(env_val.as_deref(), exe.as_deref())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn banner_has_wordmark_role_and_copyright() {
        let b = super::banner("VSERV", "VSERV (vserv)", "1.2.3", &["Web UI x".into()], false);
        assert!(b.starts_with(super::BANNER_ART[0]));
        assert!(b.lines().nth(1).unwrap().ends_with(r"/ \ VSERV"), "role one space after the wordmark");
        assert!(b.contains("VSERV (vserv) 1.2.3 ("));
        assert!(b.contains("Web UI x\n"));
        assert!(b.contains(super::COPYRIGHT));
        assert!(b.contains(super::TAGLINE));
        assert!(!b.contains('\x1b'));
        let colored = super::banner("VSERV", "VSERV (vserv)", "1.2.3", &[], true);
        assert!(colored.contains("\x1b[1;36m") && colored.contains("\x1b[35m"));
    }

    #[test]
    fn source_defaults_to_the_public_repository() {
        use crate::source::{resolve_source, DEFAULT_SOURCE_URL};
        assert_eq!(DEFAULT_SOURCE_URL, "https://github.com/VircaAI/virca");
        assert_eq!(resolve_source(None, None, false).unwrap(), (DEFAULT_SOURCE_URL.to_string(), None));
        assert_eq!(resolve_source(Some("  "), Some(""), false).unwrap(), (DEFAULT_SOURCE_URL.to_string(), None));
    }

    #[test]
    fn source_url_and_revision_can_be_overridden() {
        use crate::source::{resolve_source, source_line};
        let (url, rev) =
            resolve_source(Some(" https://git.example.com/ops/virca-fork "), Some("v0.1.0-3-gabc1234"), false).unwrap();
        assert_eq!(url, "https://git.example.com/ops/virca-fork");
        assert_eq!(rev.as_deref(), Some("v0.1.0-3-gabc1234"));
        assert_eq!(
            source_line(&url, rev.as_deref()),
            "Source: https://git.example.com/ops/virca-fork (revision v0.1.0-3-gabc1234)"
        );
        assert_eq!(source_line(&url, None), "Source: https://git.example.com/ops/virca-fork");
        assert!(resolve_source(Some("https://x/a b"), None, false).unwrap_err().contains("VSERV_SOURCE_URL"));
        assert!(resolve_source(None, Some("abc\n123"), false).unwrap_err().contains("VSERV_SOURCE_REV"));
    }

    // Boundary cases shared with scripts/packaging.test.mjs (release_official_check in
    // packaging/lib.sh): the build and the packaging scripts accept and reject the same values.
    const OFFICIAL_FLAGS: &[(&str, Option<bool>)] = &[
        ("", Some(false)),
        ("0", Some(false)),
        ("1", Some(true)),
        (" ", None),
        ("1\n", None),
        (" 1", None),
        ("true", None),
        ("yes", None),
        ("2", None),
        ("01", None),
    ];
    const OFFICIAL_URL: &str = "https://github.com/VircaAI/virca";
    const OFFICIAL_URLS: &[(&str, bool)] = &[
        ("https://github.com/VircaAI/virca", true),
        ("https://git.example.com/ops/virca-fork", true),
        ("https://x", true),
        ("", false),
        ("https://", false),
        ("https://#", false),
        ("https:///path", false),
        ("https://?q", false),
        ("https://user@github.com/VircaAI/virca", false),
        ("http://github.com/VircaAI/virca", false),
        ("github.com/VircaAI/virca", false),
        (" https://github.com/VircaAI/virca", false),
        ("https://github.com/VircaAI/virca\n", false),
        ("https://github.com/VircaAI/virca extra", false),
    ];
    const OFFICIAL_REV: &str = "1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd";
    const OFFICIAL_REVS: &[(&str, bool)] = &[
        ("1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", true),
        ("1e05116eb7ee97f864a35a8a5bb8bab1f96cc9f\n", false),
        ("1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd\n", false),
        (" 1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false),
        ("1E05116EB7EE97F864A35A8A5BB8BAB1F96CC9FD", false),
        ("1e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd0", false),
        ("e05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false),
        ("ge05116eb7ee97f864a35a8a5bb8bab1f96cc9fd", false),
        ("1e05116", false),
        ("v0.1.0", false),
        ("", false),
    ];

    #[test]
    fn official_release_flag_is_exactly_1_or_off() {
        use crate::source::official_release;
        assert_eq!(official_release(None), Ok(false));
        for (flag, want) in OFFICIAL_FLAGS {
            match want {
                Some(on) => assert_eq!(official_release(Some(flag)), Ok(*on), "{flag:?}"),
                None => {
                    assert!(official_release(Some(flag)).unwrap_err().contains("VSERV_OFFICIAL_RELEASE"), "{flag:?}")
                }
            }
        }
    }

    #[test]
    fn official_release_needs_an_https_url_with_a_host_and_a_full_commit_id_as_given() {
        use crate::source::resolve_source;
        for (url, ok) in OFFICIAL_URLS {
            match resolve_source(Some(url), Some(OFFICIAL_REV), true) {
                Ok(got) => {
                    assert!(ok, "{url:?} must be rejected");
                    assert_eq!(got, (url.to_string(), Some(OFFICIAL_REV.to_string())), "nothing is trimmed");
                }
                Err(e) => assert!(!ok && e.contains("VSERV_SOURCE_URL=https://"), "{url:?}: {e}"),
            }
        }
        for (rev, ok) in OFFICIAL_REVS {
            match resolve_source(Some(OFFICIAL_URL), Some(rev), true) {
                Ok(got) => {
                    assert!(ok, "{rev:?} must be rejected");
                    assert_eq!(got.1.as_deref(), Some(*rev));
                }
                Err(e) => assert!(!ok && e.contains("40-character lowercase commit id"), "{rev:?}: {e}"),
            }
        }
        assert!(resolve_source(None, Some(OFFICIAL_REV), true).unwrap_err().contains("VSERV_SOURCE_URL"));
        assert!(resolve_source(Some(OFFICIAL_URL), None, true).unwrap_err().contains("VSERV_SOURCE_REV"));
        // Without VSERV_OFFICIAL_RELEASE, local and fork builds keep the default, trimming and
        // free-form revisions.
        assert_eq!(
            resolve_source(None, Some("v0.1.0"), false).unwrap(),
            (super::DEFAULT_SOURCE_URL.to_string(), Some("v0.1.0".into()))
        );
        assert_eq!(
            resolve_source(Some(" https://git.example.com/fork\n"), Some(&format!("{OFFICIAL_REV}\n")), false).unwrap(),
            ("https://git.example.com/fork".to_string(), Some(OFFICIAL_REV.to_string()))
        );
    }

    #[test]
    fn notice_names_the_source_of_this_build() {
        let n = super::notice("vgent 1.2.3 (linux/x86_64)");
        let want = crate::source::source_line(super::SOURCE, super::source_rev());
        assert_eq!(super::SOURCE_NOTICE_LINE, format!("\n{want}\n"));
        assert_eq!(
            n,
            format!(
                "vgent 1.2.3 (linux/x86_64)\nVIRCA Copyright (c) 2026 Whatap Global Inc.\nLicense: AGPL-3.0-only, or a commercial \
                 license from Whatap Global Inc. See COMMERCIAL.md or https://virca.ai.\n{want}\nThis program comes with \
                 ABSOLUTELY NO WARRANTY."
            )
        );
        assert!(!super::SOURCE.is_empty());
        assert_eq!(super::source_rev().is_some(), !super::SOURCE_REV_RAW.is_empty());
    }

    #[test]
    fn resolve_home_prefers_env_then_bin_parent_then_cwd() {
        assert_eq!(
            super::resolve_home(Some("/srv/virca"), Some(Path::new("/opt/vserv/bin/vserv"))),
            Path::new("/srv/virca")
        );
        assert_eq!(super::resolve_home(None, Some(Path::new("/opt/vserv/bin/vserv"))), Path::new("/opt/vserv"));
        assert_eq!(super::resolve_home(None, Some(Path::new("/opt/vserv/target/release/vserv"))), Path::new("."));
        assert_eq!(super::resolve_home(Some(""), None), Path::new("."));
    }
}
