// SPDX-License-Identifier: AGPL-3.0-only

// Resolves the Corresponding Source location (AGPL-3.0 section 13) from the build environment.
// build.rs includes this file to read VSERV_SOURCE_URL and VSERV_SOURCE_REV and to build the
// `Source:` line, and about.rs uses it for its tests, so both apply the same rules.

/// Where the source of an unmodified build lives.
pub const DEFAULT_SOURCE_URL: &str = "https://github.com/VircaAI/virca";

/// Whether `VSERV_OFFICIAL_RELEASE` asks for an official release build: exactly `1` does; unset,
/// empty or exactly `0` does not. Any other value, padded ones included, is rejected, so a typo
/// cannot turn the release checks off. Same rule as `release_official_check` in packaging/lib.sh.
// build.rs is the only caller outside tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn official_release(flag: Option<&str>) -> Result<bool, String> {
    match flag.unwrap_or_default() {
        "" | "0" => Ok(false),
        "1" => Ok(true),
        v => Err(format!("VSERV_OFFICIAL_RELEASE must be 1, 0 or unset, got {v:?}")),
    }
}

/// An official release's source URL, checked as given (nothing trimmed): `https://`, then a host
/// of ASCII letters, digits, dots and hyphens, then optionally a path, query or fragment, all
/// printable ASCII without spaces. Same rule as `release_official_check` in packaging/lib.sh.
fn official_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// An official release's revision, checked as given (nothing trimmed): exactly 40 lowercase hex digits.
fn official_rev(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The source URL and optional revision for `VSERV_SOURCE_URL` and `VSERV_SOURCE_REV` values.
/// Unset or blank values fall back to the default URL and no revision; other values are trimmed.
/// A value with whitespace or control characters inside is rejected, because it would break the
/// one-line `Source:` notice. An official release (`official`) has no fallback and no trimming:
/// it needs an `https://` URL with a host and the full 40-character lowercase commit id, exactly
/// as given, so every release binary names the exact source.
// build.rs is the only caller outside tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn resolve_source(
    url: Option<&str>,
    rev: Option<&str>,
    official: bool,
) -> Result<(String, Option<String>), String> {
    fn clean(name: &str, v: Option<&str>) -> Result<Option<String>, String> {
        let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
        if v.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("{name} must not contain whitespace or control characters: {v:?}"));
        }
        Ok(Some(v.to_string()))
    }
    if official {
        if !url.is_some_and(official_url) {
            return Err(format!(
                "an official release (VSERV_OFFICIAL_RELEASE=1) needs VSERV_SOURCE_URL=https://<host>[/path], got {url:?}"
            ));
        }
        if !rev.is_some_and(official_rev) {
            return Err(format!(
                "an official release (VSERV_OFFICIAL_RELEASE=1) needs VSERV_SOURCE_REV set to the full \
                 40-character lowercase commit id, got {rev:?}"
            ));
        }
    }
    let url = clean("VSERV_SOURCE_URL", url)?;
    let rev = clean("VSERV_SOURCE_REV", rev)?;
    Ok((url.unwrap_or_else(|| DEFAULT_SOURCE_URL.to_string()), rev))
}

/// The `Source:` line of the version notice, with the revision when the build recorded one.
/// build.rs bakes it into the binaries; tests call it to check that line.
#[cfg_attr(not(test), allow(dead_code))]
pub fn source_line(url: &str, rev: Option<&str>) -> String {
    match rev {
        Some(r) => format!("Source: {url} (revision {r})"),
        None => format!("Source: {url}"),
    }
}
