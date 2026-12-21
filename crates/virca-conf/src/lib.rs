// SPDX-License-Identifier: AGPL-3.0-only

//! Properties-style configuration used by `vgent.conf` and `vserv.conf`.
//!
//! Supported syntax:
//! - `key=value` or `key: value`; lines starting with `#` or `!` are comments.
//! - A trailing `\` joins the next line without a newline (Java properties).
//! - `key='''` opens a multi-line block that ends at a line holding only `'''`.
//!   Newlines are kept, nothing inside is escaped, and the common leading
//!   indentation is removed.
//!
//! [`Conf::set`] changes one key and [`Conf::save`] rewrites the file while
//! keeping comments, ordering and untouched entries byte-for-byte.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const BLOCK: &str = "'''";

#[derive(Debug, thiserror::Error)]
pub enum ConfError {
    #[error("{path}: line {line}: block for key `{key}` is not closed with '''")]
    UnclosedBlock { path: String, key: String, line: usize },
    #[error("{path}: line {line}: expected `key=value`")]
    BadLine { path: String, line: usize },
    #[error("{path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("key `{key}`: {msg}")]
    BadValue { key: String, msg: String },
}

#[derive(Debug, Clone)]
enum Line {
    Raw(String),
    Entry { key: String, value: String, raw: Vec<String> },
}

#[derive(Debug, Clone, Default)]
pub struct Conf {
    lines: Vec<Line>,
    index: HashMap<String, usize>,
}

impl Conf {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfError> {
        let p = path.as_ref();
        let text = fs::read_to_string(p).map_err(|source| ConfError::Io { path: p.display().to_string(), source })?;
        Self::parse(&text, &p.display().to_string())
    }

    pub fn load_or_empty(path: impl AsRef<Path>) -> Result<Self, ConfError> {
        let p = path.as_ref();
        if p.exists() {
            Self::load(p)
        } else {
            Ok(Self::default())
        }
    }

    pub fn parse(text: &str, source: &str) -> Result<Self, ConfError> {
        let mut conf = Conf::default();
        let raw_lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < raw_lines.len() {
            let line = raw_lines[i];
            let t = line.trim_start();
            if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
                conf.lines.push(Line::Raw(line.to_string()));
                i += 1;
                continue;
            }
            let Some((key, rest)) = split_key(t) else {
                return Err(ConfError::BadLine { path: source.to_string(), line: i + 1 });
            };
            let start = i;
            if rest.trim() == BLOCK {
                let mut body = Vec::new();
                i += 1;
                loop {
                    if i >= raw_lines.len() {
                        return Err(ConfError::UnclosedBlock {
                            path: source.to_string(),
                            key: key.to_string(),
                            line: start + 1,
                        });
                    }
                    if raw_lines[i].trim() == BLOCK {
                        break;
                    }
                    body.push(raw_lines[i]);
                    i += 1;
                }
                let raw = raw_lines[start..=i].iter().map(|s| s.to_string()).collect();
                conf.push_entry(key, dedent(&body), raw);
                i += 1;
                continue;
            }
            let mut value = rest.trim().to_string();
            while odd_trailing_backslashes(&value) && i + 1 < raw_lines.len() {
                value.pop();
                i += 1;
                value.push_str(raw_lines[i].trim());
            }
            let raw = raw_lines[start..=i].iter().map(|s| s.to_string()).collect();
            conf.push_entry(key, value, raw);
            i += 1;
        }
        Ok(conf)
    }

    fn push_entry(&mut self, key: &str, value: String, raw: Vec<String>) {
        let idx = self.lines.len();
        self.lines.push(Line::Entry { key: key.to_string(), value, raw });
        self.index.insert(key.to_string(), idx);
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        for (idx, line) in self.lines.iter().enumerate() {
            if let Line::Entry { key, .. } = line {
                self.index.insert(key.clone(), idx);
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.index.get(key).and_then(|&i| match &self.lines[i] {
            Line::Entry { value, .. } => Some(value.as_str()),
            Line::Raw(_) => None,
        })
    }

    pub fn get_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.get(key).filter(|v| !v.is_empty()).unwrap_or(default)
    }

    pub fn get_bool(&self, key: &str, default: bool) -> Result<bool, ConfError> {
        match self.get(key).map(str::trim) {
            None | Some("") => Ok(default),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => Ok(true),
                "false" | "no" | "off" | "0" => Ok(false),
                _ => Err(ConfError::BadValue { key: key.into(), msg: format!("`{v}` is not a boolean") }),
            },
        }
    }

    pub fn get_u64(&self, key: &str, default: u64) -> Result<u64, ConfError> {
        match self.get(key).map(str::trim) {
            None | Some("") => Ok(default),
            Some(v) => {
                v.parse().map_err(|_| ConfError::BadValue { key: key.into(), msg: format!("`{v}` is not a number") })
            }
        }
    }

    /// One item per line for block values (blank and `#` lines skipped),
    /// comma separated for single-line values.
    pub fn get_list(&self, key: &str) -> Vec<String> {
        let Some(v) = self.get(key) else { return Vec::new() };
        let items: Box<dyn Iterator<Item = &str>> = if v.contains('\n') {
            Box::new(v.lines().filter(|l| !l.trim_start().starts_with('#')))
        } else {
            Box::new(v.split(','))
        };
        items.map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (idx, l) in self.lines.iter().enumerate() {
            if let Line::Entry { key, .. } = l {
                if self.index.get(key) == Some(&idx) && seen.insert(key.as_str()) {
                    out.push(key.as_str());
                }
            }
        }
        out.into_iter()
    }

    /// Sets a key. An existing entry is replaced in place (dropping earlier duplicates); a new one is appended.
    pub fn set(&mut self, key: &str, value: &str) {
        let raw = render(key, value);
        if let Some(&i) = self.index.get(key) {
            let has_earlier_dup = self
                .lines
                .iter()
                .enumerate()
                .any(|(idx, l)| idx != i && matches!(l, Line::Entry { key: k, .. } if k == key));
            if !has_earlier_dup {
                if let Line::Entry { value: v, .. } = &self.lines[i] {
                    if v == value {
                        return;
                    }
                }
                self.lines[i] = Line::Entry { key: key.into(), value: value.into(), raw };
                return;
            }
            self.lines[i] = Line::Entry { key: key.into(), value: value.into(), raw };
            let mut kept = Vec::with_capacity(self.lines.len());
            for (idx, line) in self.lines.drain(..).enumerate() {
                if idx != i && matches!(&line, Line::Entry { key: k, .. } if k == key) {
                    continue;
                }
                kept.push(line);
            }
            self.lines = kept;
            self.rebuild_index();
        } else {
            self.push_entry(key, value.to_string(), raw);
        }
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for l in &self.lines {
            match l {
                Line::Raw(s) => {
                    out.push_str(s);
                    out.push('\n');
                }
                Line::Entry { raw, .. } => {
                    for s in raw {
                        out.push_str(s);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    /// Writes to a temp file and renames it over `path`, so a crash never leaves a half-written file.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), ConfError> {
        let p = path.as_ref();
        let err = |source| ConfError::Io { path: p.display().to_string(), source };
        let existing_perms = fs::metadata(p).ok().map(|m| m.permissions());
        let mut tmp_os = p.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        let write_res = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            if let Some(perms) = existing_perms {
                let _ = f.set_permissions(perms);
            }
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err(e));
        }
        if let Err(e) = fs::rename(&tmp, p) {
            let _ = fs::remove_file(&tmp);
            return Err(err(e));
        }
        Ok(())
    }
}

fn odd_trailing_backslashes(s: &str) -> bool {
    s.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fn split_key(t: &str) -> Option<(&str, &str)> {
    let pos = t.find(['=', ':'])?;
    let key = t[..pos].trim();
    if key.is_empty() {
        return None;
    }
    Some((key, &t[pos + 1..]))
}

fn is_escapable_block_fence(s: &str) -> bool {
    let t = s.trim_end();
    !t.is_empty() && t.trim_start_matches('\\') == BLOCK
}

fn dedent(body: &[&str]) -> String {
    let indent = body
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.chars().take_while(|c| c.is_whitespace()).count())
        .min()
        .unwrap_or(0);
    body.iter()
        .map(|l| {
            if l.trim().is_empty() {
                return String::new();
            }
            let skip: usize = l.chars().take_while(|c| c.is_whitespace()).take(indent).map(char::len_utf8).sum();
            let s = &l[skip..];
            let ws: usize = s.chars().take_while(|c| c.is_whitespace()).map(char::len_utf8).sum();
            if s[ws..].starts_with('\\') && is_escapable_block_fence(&s[ws + 1..]) {
                format!("{}{}", &s[..ws], &s[ws + 1..])
            } else {
                s.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn render(key: &str, value: &str) -> Vec<String> {
    if value.contains('\n') || value == BLOCK || odd_trailing_backslashes(value) || value != value.trim() {
        let mut v = vec![format!("{key}={BLOCK}")];
        v.extend(value.split('\n').map(|l| {
            if l.is_empty() {
                return String::new();
            }
            let ws: usize = l.chars().take_while(|c| c.is_whitespace()).map(char::len_utf8).sum();
            if is_escapable_block_fence(&l[ws..]) {
                format!("    {}\\{}", &l[..ws], &l[ws..])
            } else {
                format!("    {l}")
            }
        }));
        v.push(format!("    {BLOCK}"));
        v
    } else {
        vec![format!("{key}={value}")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# Virca\nserver.port=7800\nname: vserv\n\nlong=a\\\n  b\\\n  c\ntls.ca.pem='''\n    -----BEGIN-----\n    MII#x=y\\\n      indented\n    -----END-----\n    '''\nurls='''\n    https://a/health\n    # skipped\n\n    https://b/status\n    '''\n";

    #[test]
    fn parses_plain_continuation_and_blocks() {
        let c = Conf::parse(SAMPLE, "t").unwrap();
        assert_eq!(c.get("server.port"), Some("7800"));
        assert_eq!(c.get("name"), Some("vserv"));
        assert_eq!(c.get("long"), Some("abc"));
        assert_eq!(c.get("tls.ca.pem"), Some("-----BEGIN-----\nMII#x=y\\\n  indented\n-----END-----"));
        assert_eq!(c.get_list("urls"), vec!["https://a/health", "https://b/status"]);
        assert_eq!(c.get_u64("server.port", 0).unwrap(), 7800);
    }

    #[test]
    fn unclosed_block_reports_key_and_line() {
        let e = Conf::parse("a=1\nb='''\n  x\n", "f.conf").unwrap_err();
        assert_eq!(e.to_string(), "f.conf: line 2: block for key `b` is not closed with '''");
    }

    #[test]
    fn set_keeps_layout_and_round_trips() {
        let mut c = Conf::parse(SAMPLE, "t").unwrap();
        c.set("server.port", "7900");
        c.set("tag", "env:prod,team:dba");
        c.set("note", "line1\nline2");
        c.set("triple", "'''");
        c.set("slash", r"C:\virca\");
        let text = c.to_text();
        assert!(text.starts_with("# Virca\nserver.port=7900\nname: vserv\n"));
        assert!(text.contains("tls.ca.pem='''\n    -----BEGIN-----"));
        let again = Conf::parse(&text, "t").unwrap();
        assert_eq!(again.get("note"), Some("line1\nline2"));
        assert_eq!(again.get("tag"), Some("env:prod,team:dba"));
        assert_eq!(again.get("triple"), Some("'''"));
        assert_eq!(again.get("slash"), Some(r"C:\virca\"));
        assert_eq!(again.get("tls.ca.pem"), c.get("tls.ca.pem"));
    }

    #[test]
    fn dedent_handles_unicode_whitespace_and_duplicate_keys() {
        let raw = "msg='''\n    hello\n  \u{3000}\n    world\n'''\na=1\na=2\n";
        let mut c = Conf::parse(raw, "t").unwrap();
        assert_eq!(c.get("msg"), Some("hello\n\nworld"));
        assert_eq!(c.keys().filter(|k| *k == "a").count(), 1);
        c.set("a", "3");
        let again = Conf::parse(&c.to_text(), "t").unwrap();
        assert_eq!(again.get("a"), Some("3"));
        assert_eq!(c.to_text().matches("a=").count(), 1);
    }

    #[test]
    fn untouched_file_is_unchanged() {
        let c = Conf::parse(SAMPLE, "t").unwrap();
        assert_eq!(c.to_text(), SAMPLE);
    }

    #[test]
    fn bad_bool_is_an_error() {
        let c = Conf::parse("x=maybe\n", "t").unwrap();
        assert!(c.get_bool("x", false).is_err());
        assert!(c.get_bool("missing", true).unwrap());
    }
}
