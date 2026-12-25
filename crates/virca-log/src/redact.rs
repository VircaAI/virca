// SPDX-License-Identifier: AGPL-3.0-only

//! Masks secrets in text: provider API keys, VIRCA tokens, bearer/basic credentials, JWTs, PEM
//! private keys and `key=value` pairs whose key names a secret. Used on every log line VSERV and
//! VGENT write (with `******`) and on AI traces (with `[REDACTED]`).

use std::sync::OnceLock;

use regex::Regex;

/// The mask written into log files and the console.
pub const LOG_MASK: &str = "******";

/// How a pattern's match is replaced.
enum Repl {
    /// The whole match becomes the mask.
    All,
    /// The whole match becomes the private-key mask.
    Key,
    /// Capture 1 stays, then the mask.
    KeepFirst,
    /// Captures 1 and 2 stay (a key and its `=`/`:`), then the mask.
    KeepTwo,
    /// Capture 1 stays, a space, then the mask (`Bearer ******`).
    KeepFirstSpace,
}

/// Colors that may sit between a key and its value in a colored log line.
const ANSI: &str = r"(?:\x1b\[[0-9;]*m)*";

fn patterns() -> &'static Vec<(Regex, Repl)> {
    static PATS: OnceLock<Vec<(Regex, Repl)>> = OnceLock::new();
    PATS.get_or_init(|| {
        let r = |p: &str| Regex::new(p).unwrap();
        vec![
            (r(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), Repl::Key),
            (r(r"sk-ant-[A-Za-z0-9_-]{8,}"), Repl::All),
            (r(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}"), Repl::All),
            (r(r"AIza[0-9A-Za-z_-]{20,}"), Repl::All),
            (r(r"AKIA[0-9A-Z]{16}"), Repl::All),
            (r(r"xox[baprs]-[A-Za-z0-9-]{10,}"), Repl::All),
            (r(r"xapp-[A-Za-z0-9-]{10,}"), Repl::All),
            (r(r"gh[pousr]_[A-Za-z0-9]{20,}"), Repl::All),
            (r(r"github_pat_[A-Za-z0-9_]{20,}"), Repl::All),
            // VIRCA's own MCP, ask, incident, event-source and run tokens. Bounded by ASCII word
            // characters only: `\b` is Unicode-aware, so a Korean particle right after the token
            // (`vmcp_...은`) would hide it from a `\b...\b` pattern.
            (r(r"(^|[^A-Za-z0-9_])(?:vmcp|vask|vinc|vsrc|vevt|vrun)_[A-Za-z0-9]{16,}"), Repl::KeepFirst),
            // Slack incoming webhook paths.
            (r(r"(hooks\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9/_-]{10,}"), Repl::KeepFirst),
            (r(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"), Repl::All),
            (r(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), Repl::All),
            (r(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"), Repl::KeepFirstSpace),
            // A key that names a secret, then `=` or `:`, then the value. The key may follow a color
            // code (`\x1b[3m` ends in a letter, so `\b` does not see a word start there).
            (
                r(&format!(
                    r#"(?i)(^|[^A-Za-z0-9_]|\x1b\[[0-9;]*m)((?:api[_-]?key|x-api-key|secret|client[_-]?secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|bot[_-]?token|app[_-]?token|signing[_-]?secret|private[_-]?key|authorization|setup[ _-]?code|invite[_-]?token){ANSI}\s*[:=]\s*{ANSI}["']?)([^\s"',;)\]}}{{\x1b]{{6,}})"#
                )),
                Repl::KeepTwo,
            ),
        ]
    })
}

/// `input` with every secret replaced by `mask` (`key_mask` for a PEM private key).
pub fn redact_with(input: &str, mask: &str, key_mask: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = input.to_string();
    for (re, how) in patterns() {
        if !re.is_match(&out) {
            continue;
        }
        out = re
            .replace_all(&out, |c: &regex::Captures| {
                let g = |i: usize| c.get(i).map_or("", |m| m.as_str());
                match how {
                    Repl::All => mask.to_string(),
                    Repl::Key => key_mask.to_string(),
                    Repl::KeepFirst => format!("{}{mask}", g(1)),
                    Repl::KeepTwo => format!("{}{}{mask}", g(1), g(2)),
                    Repl::KeepFirstSpace => format!("{} {mask}", g(1)),
                }
            })
            .into_owned();
    }
    out
}

/// `input` with every secret replaced by [`LOG_MASK`].
pub fn redact(input: &str) -> String {
    redact_with(input, LOG_MASK, LOG_MASK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secrets_in_log_lines() {
        let cases = [
            ("password=hunter2hunter", "password=******"),
            ("api_key: \"sk-abcdefghijklmnop1234\"", "api_key: \"******\""),
            ("Authorization: Bearer abcdefgh12345678", "Authorization: ****** ******"),
            ("token vmcp_0123456789abcdef0123 used", "token ****** used"),
            ("run as vrun_0123456789abcdef0123은", "run as ******은"),
            (
                "post https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX failed",
                "post https://hooks.slack.com/services/****** failed",
            ),
            ("setup code: abc", "setup code: abc"),
            ("(setup code: 0123456789abcdef)", "(setup code: ******)"),
            ("setup_code=0123456789abcdef", "setup_code=******"),
            ("input_tokens=1234 max_tokens=4096", "input_tokens=1234 max_tokens=4096"),
            ("connected addr=127.0.0.1:7800 tls=true", "connected addr=127.0.0.1:7800 tls=true"),
        ];
        for (raw, want) in cases {
            assert_eq!(redact(raw), want, "{raw}");
        }
    }

    #[test]
    fn masks_colored_key_values() {
        let raw = "\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0msuperSecret1 \x1b[3muser\x1b[0m\x1b[2m=\x1b[0mkim";
        assert_eq!(redact(raw), "\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0m****** \x1b[3muser\x1b[0m\x1b[2m=\x1b[0mkim");
    }

    #[test]
    fn keeps_the_trace_style_masks() {
        assert_eq!(redact_with("Bearer abcdefgh12345678", "[REDACTED]", "[K]"), "Bearer [REDACTED]");
        let pem = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        assert_eq!(redact_with(pem, "[REDACTED]", "[REDACTED_PRIVATE_KEY]"), "[REDACTED_PRIVATE_KEY]");
    }
}
