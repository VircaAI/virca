// SPDX-License-Identifier: AGPL-3.0-only

//! Repo-wide policy checks:
//! - One-line SPDX headers on every Rust source file (`crates/`), library asset (`library/`), CI
//!   workflow (`.github/workflows/`) and eval scenario (`evals/`), and no legacy per-file copyright
//!   header lines anywhere in the source tree.
//! - Workspace license inheritance (`license.workspace = true`) across `crates/*/Cargo.toml`.
//! - Permissive-only third-party dependency licenses (no copyleft or unlicensed crates).
//! - `.gitignore` exclusion of local tool state (`.omc/`).
//! - Secrets and machine-local config (`.env`, keys, `vgent.conf`, ...) ignored and never tracked.

use std::path::{Path, PathBuf};
use std::process::Command;

const ALLOWED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "CDLA-Permissive-2.0",
    "Unlicense",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repo root")
}

/// Every file under `dir`, sorted. A missing or unreadable directory fails the test instead of
/// silently checking nothing.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    walk_except(dir, &[], out);
}

/// [`walk`], skipping subdirectories whose name is in `skip`.
fn walk_except(dir: &Path, skip: &[&str], out: &mut Vec<PathBuf>) {
    let rd = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    let mut entries: Vec<PathBuf> =
        rd.map(|e| e.unwrap_or_else(|err| panic!("cannot read an entry of {}: {err}", dir.display())).path()).collect();
    entries.sort();
    for p in entries {
        let meta = std::fs::symlink_metadata(&p).unwrap_or_else(|e| panic!("cannot stat {}: {e}", p.display()));
        if meta.is_dir() {
            if !p.file_name().and_then(|n| n.to_str()).is_some_and(|n| skip.contains(&n)) {
                walk_except(&p, skip, out);
            }
        } else {
            out.push(p);
        }
    }
}

const AGPL_SLASH: &str = "// SPDX-License-Identifier: AGPL-3.0-only";
const AGPL_CSS: &str = "/* SPDX-License-Identifier: AGPL-3.0-only */";
const AGPL_HTML: &str = "<!-- SPDX-License-Identifier: AGPL-3.0-only -->";
const AGPL_HASH: &str = "# SPDX-License-Identifier: AGPL-3.0-only";
const APACHE_HASH: &str = "# SPDX-License-Identifier: Apache-2.0";
const APACHE_SLASH: &str = "// SPDX-License-Identifier: Apache-2.0";
const APACHE_HTML: &str = "<!-- SPDX-License-Identifier: Apache-2.0 -->";

/// The per-file copyright line that source headers carried before the one-line SPDX header, for
/// test fixtures. Joined from parts so a text search for the old holder finds no hit here.
const LEGACY_COPYRIGHT: &str = concat!("Copyright (c) 2026 WhaTap", " Labs");

/// How a file type writes the comments of its leading header block.
#[derive(Clone, Copy)]
enum CommentStyle {
    /// `//` lines and `/* ... */` blocks.
    Slash,
    /// `#` lines.
    Hash,
    /// `#` lines and `<# ... #>` blocks (PowerShell).
    PowerShell,
    /// `<!-- ... -->` blocks.
    Markup,
}

fn comment_style(rel: &str) -> CommentStyle {
    match Path::new(rel).extension().and_then(|e| e.to_str()).unwrap_or("") {
        "rs" | "ts" | "tsx" | "mts" | "cts" | "js" | "mjs" | "cjs" | "jsx" | "proto" | "book" | "flow" | "css"
        | "json" => CommentStyle::Slash,
        "md" | "html" | "svg" | "xml" => CommentStyle::Markup,
        "ps1" | "psm1" | "psd1" => CommentStyle::PowerShell,
        _ => CommentStyle::Hash,
    }
}

/// The leading comment block of a file: the comment and blank lines at its top, after an optional
/// shebang, `<!doctype html>` or `<?xml ... ?>` line, up to the first line of code or markup. A
/// Markdown file that opens with `---` frontmatter is read as YAML from line 2, and a `.page` file's
/// block is the comments inside its opening `{%@ ... %}` tag. However long the block is, all of it
/// counts; code below it, such as a runtime copyright string, does not.
fn header_block<'a>(rel: &str, text: &'a str) -> Vec<&'a str> {
    if rel.ends_with(".page") {
        let Some(tag) = text.trim_start().strip_prefix("{%@") else { return Vec::new() };
        let tag = page_tag_close(tag).map_or(tag, |end| &tag[..end]);
        return tag
            .lines()
            .filter(|l| {
                let t = l.trim();
                t.starts_with("//") || t.starts_with("/*") || t.starts_with('*')
            })
            .collect();
    }
    let mut style = comment_style(rel);
    let mut lines = text.lines().map(|l| l.strip_suffix('\r').unwrap_or(l)).peekable();
    if let Some(first) = lines.peek().map(|l| l.trim()) {
        if first.starts_with("#!") || first.eq_ignore_ascii_case("<!doctype html>") || first.starts_with("<?xml") {
            lines.next();
        } else if first == "---" && rel.ends_with(".md") {
            // Frontmatter is YAML, whose comments start with `#`.
            style = CommentStyle::Hash;
            lines.next();
        }
    }
    let (line_marker, open, close) = match style {
        CommentStyle::Slash => (Some("//"), Some("/*"), "*/"),
        CommentStyle::Hash => (Some("#"), None, ""),
        CommentStyle::PowerShell => (Some("#"), Some("<#"), "#>"),
        CommentStyle::Markup => (None, Some("<!--"), "-->"),
    };
    let mut block = Vec::new();
    let mut in_comment = false;
    for line in lines {
        let t = line.trim();
        if in_comment {
            in_comment = !t.contains(close);
        } else if let Some(rest) = open.and_then(|o| t.strip_prefix(o)) {
            in_comment = !rest.contains(close);
        } else if !(t.is_empty() || line_marker.is_some_and(|m| t.starts_with(m))) {
            break;
        }
        block.push(line);
    }
    block
}

/// A copyright line naming the project's own holder in any spelling, spacing, case or entity form
/// (`Copyright (c) 2026 Whatap Global Inc.`, `&copy; WHATAP`, ...). Third-party copyright lines
/// do not match.
fn is_self_copyright(line: &str) -> bool {
    squashed(line).contains("whatap") && has_copyright_mark(line)
}

const COPYRIGHT_MARKS: &[&str] = &["copyright", "\u{a9}", "&copy;", "&#169;", "(c)"];

/// `line` lowercased, without whitespace.
fn squashed(line: &str) -> String {
    line.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase()
}

fn has_copyright_mark(line: &str) -> bool {
    let s = squashed(line);
    COPYRIGHT_MARKS.iter().any(|m| s.contains(m))
}

/// A copyright line that stops before naming its holder (`/* Copyright (c) 2026`), so the holder
/// is on the next line: nothing but marks, years, punctuation and comment syntax.
fn copyright_without_holder(line: &str) -> bool {
    let mut rest = squashed(line);
    for m in COPYRIGHT_MARKS {
        rest = rest.replace(m, "");
    }
    has_copyright_mark(line) && !rest.chars().any(char::is_alphabetic)
}

/// The project copyright statement in a header block, on one line or split so that the holder
/// follows a holder-less copyright line (`/* Copyright (c) 2026` then ` * WhaTap Labs */`).
fn self_copyright_statement(block: &[&str]) -> Option<String> {
    for (i, line) in block.iter().enumerate() {
        if is_self_copyright(line) {
            return Some(line.trim().to_string());
        }
        if copyright_without_holder(line) {
            let next = block[i + 1..].iter().find(|l| l.chars().any(char::is_alphabetic));
            if let Some(next) = next.filter(|l| squashed(l).contains("whatap")) {
                return Some(format!("{} {}", line.trim(), next.trim()));
            }
        }
    }
    None
}

/// What is wrong with a file's leading comment block: more than one SPDX line, or a per-file
/// copyright line for the project's own holder (the notice lives only in `NOTICE`, `LICENSE` and
/// the About text). Provenance comments and `@generated` markers are allowed.
fn header_block_problem(rel: &str, text: &str) -> Option<String> {
    let block = header_block(rel, text);
    let spdx = block.iter().filter(|l| l.contains("SPDX-License-Identifier:")).count();
    if spdx > 1 {
        return Some(format!("{rel}: {spdx} SPDX-License-Identifier lines in the header; keep exactly one"));
    }
    self_copyright_statement(&block)
        .map(|l| format!("{rel}: remove the per-file copyright line `{l}`; the SPDX line is the whole header"))
}

/// Eval scenarios, CI workflows and the YAML and TOML configs: the AGPL SPDX comment alone on line 1.
fn hash_spdx_header(rel: &str, text: &str) -> Result<(), String> {
    let text = text.replace("\r\n", "\n");
    let first = text.lines().next().map(str::trim_end);
    if first != Some(AGPL_HASH) {
        return Err(format!("{rel}: line 1 must be `{AGPL_HASH}`, found {first:?}"));
    }
    header_block_problem(rel, &text).map_or(Ok(()), Err)
}

/// The Apache-2.0 header rule for one library file (`rel` is relative to the repo root): `None` when
/// the file type is not checked.
fn library_header(rel: &str, text: &str) -> Option<Result<(), String>> {
    let ext = Path::new(rel).extension()?.to_str()?;
    let text = text.replace("\r\n", "\n");
    let first = |t: &str| t.lines().next().map(str::trim_end).unwrap_or("").to_string();
    let problem = match ext {
        "yaml" => (first(&text) != APACHE_HASH).then(|| format!("line 1 must be `{APACHE_HASH}`")),
        "md" if Path::new(rel).parent() == Some(Path::new("library/prompts")) => {
            let mut lines = text.lines().map(str::trim_end);
            (lines.next() != Some("---") || lines.next() != Some(APACHE_HASH))
                .then(|| format!("a prompt starts with `---` and has `{APACHE_HASH}` on line 2"))
        }
        "md" => (first(&text) != APACHE_HTML).then(|| format!("line 1 must be `{APACHE_HTML}`")),
        "book" | "flow" => {
            // One or more leading `/** ... */` header blocks, then the SPDX comment as the first
            // non-empty line after the last one.
            let mut rest = text.as_str();
            let mut blocks = 0;
            let mut unclosed = false;
            while let Some(body) = rest.trim_start().strip_prefix("/**") {
                match body.find("*/") {
                    Some(end) => {
                        rest = &body[end + 2..];
                        blocks += 1;
                    }
                    None => {
                        unclosed = true;
                        break;
                    }
                }
            }
            let next = rest.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            if unclosed {
                Some("the `/** ... */` header block is not closed".to_string())
            } else if blocks == 0 {
                Some("the file must open with its `/** ... */` header block".to_string())
            } else {
                (next != APACHE_SLASH)
                    .then(|| format!("the first line after the `/** ... */` header must be `{APACHE_SLASH}`"))
            }
        }
        "page" => match text.trim_start().strip_prefix("{%@").map(|h| page_tag_close(h).map(|end| &h[..end])) {
            None => Some("the file must open with its `{%@ ... %}` header".to_string()),
            Some(None) => Some("the `{%@ ... %}` header is not closed".to_string()),
            Some(Some(header)) => (!header.lines().any(|l| l.trim() == APACHE_SLASH))
                .then(|| format!("put `{APACHE_SLASH}` inside the `{{%@ ... %}}` header")),
        },
        _ => return None,
    };
    Some(match problem {
        None => header_block_problem(rel, &text).map_or(Ok(()), Err),
        Some(p) => Err(format!("{rel}: {p}")),
    })
}

/// Where a `.page` tag closes: the first `%}` outside strings, text blocks and comments, as the page
/// compiler reads it (`find_close` in crates/actionbook/src/page/compile.rs).
fn page_tag_close(s: &str) -> Option<usize> {
    let rest = |i: usize| &s[i..];
    let mut i = 0;
    while i < s.len() {
        let r = rest(i);
        if r.starts_with("\"\"\"") {
            i += 3 + rest(i + 3).find("\"\"\"")? + 3;
        } else if r.starts_with('"') {
            // A string literal: skip escaped characters up to the closing quote.
            let mut chars = rest(i + 1).char_indices();
            let mut end = None;
            while let Some((k, c)) = chars.next() {
                match c {
                    '\\' => {
                        chars.next();
                    }
                    '"' => {
                        end = Some(k);
                        break;
                    }
                    _ => {}
                }
            }
            i += 1 + end.map_or(rest(i + 1).len(), |k| k + 1);
        } else if r.starts_with("//") {
            i += r.find('\n').unwrap_or(r.len());
        } else if r.starts_with("/*") {
            i += 2 + rest(i + 2).find("*/")? + 2;
        } else if r.starts_with("%}") {
            return Some(i);
        } else {
            i += r.chars().next().map_or(1, char::len_utf8);
        }
    }
    None
}

/// The AGPL-3.0-only header rule for one file, by extension: `None` when the file type is not
/// checked, otherwise whether `text` carries it. The SPDX comment is the first line, after only an
/// optional `<!doctype html>` (HTML), `<?xml ... ?>` (SVG) or shebang (shell and PowerShell).
fn agpl_header(rel: &str, text: &str) -> Option<Result<(), String>> {
    let ext = Path::new(rel).extension()?.to_str()?;
    let want = match ext {
        "rs" | "ts" | "tsx" | "mts" | "js" | "mjs" | "proto" => AGPL_SLASH,
        "css" => AGPL_CSS,
        "html" | "svg" => AGPL_HTML,
        "sh" | "ps1" => AGPL_HASH,
        _ => return None,
    };
    let text = text.replace("\r\n", "\n"); // a checkout with CRLF line endings
    let prolog = |l: &str| match ext {
        "html" => l.trim().eq_ignore_ascii_case("<!doctype html>"),
        "svg" => l.starts_with("<?xml"),
        "sh" | "ps1" => l.starts_with("#!"),
        _ => false,
    };
    let mut lines = text.lines().map(str::trim_end).peekable();
    if lines.peek().is_some_and(|l| prolog(l)) {
        lines.next();
    }
    Some(if lines.next() != Some(want) {
        Err(format!("{rel}: missing `{want}` as the first line"))
    } else {
        header_block_problem(rel, &text).map_or(Ok(()), Err)
    })
}

/// Checks the AGPL header of every checked file type in `files`; returns (checked, problems).
fn check_agpl_headers(root: &Path, files: &[PathBuf]) -> (usize, Vec<String>) {
    let mut checked = 0usize;
    let mut problems = Vec::new();
    for p in files {
        let rel = p.strip_prefix(root).unwrap_or(p).display().to_string();
        if agpl_header(&rel, "").is_none() {
            continue; // not a checked type, possibly binary: never read
        }
        let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
        match agpl_header(&rel, &text) {
            None => {}
            Some(Ok(())) => checked += 1,
            Some(Err(problem)) => {
                checked += 1;
                problems.push(problem);
            }
        }
    }
    (checked, problems)
}

#[test]
fn spdx_headers_match_contributing_rules() {
    let root = repo_root();
    let mut problems = Vec::new();

    // 1. Every Rust file under crates/ starts with the one-line AGPL-3.0-only SPDX header.
    let mut rs_files = Vec::new();
    walk(&root.join("crates"), &mut rs_files);
    rs_files.retain(|p| p.extension().is_some_and(|e| e == "rs"));
    let (rs_count, mut found) = check_agpl_headers(&root, &rs_files);
    problems.append(&mut found);
    assert!(rs_count >= 30, "expected >=30 Rust files under crates/, found {rs_count}");

    // 2. Every library YAML/Markdown/.book/.flow/.page carries the Apache-2.0 SPDX header in its place.
    let mut lib_files = Vec::new();
    walk(&root.join("library"), &mut lib_files);
    let mut lib_count = 0usize;
    for p in lib_files {
        let rel = p.strip_prefix(&root).unwrap_or(&p).display().to_string().replace('\\', "/");
        if library_header(&rel, "").is_none() {
            continue;
        }
        let text = std::fs::read_to_string(&p).expect("read library file");
        lib_count += 1;
        if let Some(Err(problem)) = library_header(&rel, &text) {
            problems.push(problem);
        }
    }
    assert!(lib_count >= 50, "expected >=50 library files, found {lib_count}");

    // 3. AGPL-3.0-only SPDX on the Web UI HTML entry and icon, protobuf definitions, packaging
    //    scripts and repo scripts (shell, PowerShell and Node).
    let mut extra_files = vec![root.join("web/index.html"), root.join("web/public/favicon.svg")];
    walk(&root.join("crates/virca-proto/proto"), &mut extra_files);
    walk(&root.join("packaging"), &mut extra_files);
    walk(&root.join("scripts"), &mut extra_files);
    let (extra_count, mut found) = check_agpl_headers(&root, &extra_files);
    problems.append(&mut found);
    assert!(extra_count >= 14, "expected >=14 non-Rust AGPL files, found {extra_count}");

    // 3b. The AGPL SPDX comment alone on line 1 of every eval scenario and CI workflow.
    for (dir, min) in [("evals", 6), (".github/workflows", 1)] {
        let mut files = Vec::new();
        walk(&root.join(dir), &mut files);
        files.retain(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"));
        assert!(files.len() >= min, "expected >={min} YAML files under {dir}/, found {}", files.len());
        for p in &files {
            let rel = p.strip_prefix(&root).unwrap_or(p).display().to_string();
            let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
            if let Err(problem) = hash_spdx_header(&rel, &text) {
                problems.push(problem);
            }
        }
    }

    // 3c. The AGPL SPDX comment alone on line 1 of the YAML and TOML configs that carry a header.
    for rel in ["deny.toml", "crates/vserv/src/admin_db_schema.yaml"] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
        if let Err(problem) = hash_spdx_header(rel, &text) {
            problems.push(problem);
        }
    }

    // 4. Every web source file under web/src/ and packages/virca-ui/src/ starts with the AGPL-3.0-only SPDX header.
    let mut web_files = Vec::new();
    walk(&root.join("web/src"), &mut web_files);
    walk(&root.join("packages/virca-ui/src"), &mut web_files);
    let (web_count, mut found) = check_agpl_headers(&root, &web_files);
    problems.append(&mut found);
    assert!(web_count >= 5, "expected >=5 web source files under web/src/, found {web_count}");
    assert!(problems.is_empty(), "{} SPDX policy violation(s):\n{}", problems.len(), problems.join("\n"));
}

/// The checker itself rejects files without a header and refuses to walk a missing directory.
#[test]
fn spdx_checker_rejects_missing_headers_and_missing_directories() {
    let dir = std::env::temp_dir().join(format!("virca-repo-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("scripts")).unwrap();
    let files = [
        ("good.rs", format!("{AGPL_SLASH}\nfn main() {{}}\n")),
        ("bad.rs", "fn main() {}\n".to_string()),
        ("scripts/good.sh", "#!/bin/sh\n# SPDX-License-Identifier: AGPL-3.0-only\n".to_string()),
        ("scripts/bad.sh", "#!/bin/sh\necho hi\n".to_string()),
        ("scripts/bad.ps1", "Write-Host hi\n".to_string()),
        ("scripts/bad.mjs", "export {};\n".to_string()),
        ("scripts/notes.txt", "not a source file\n".to_string()),
        ("crlf.rs", format!("{AGPL_SLASH}\nfn main() {{}}\n").replace('\n', "\r\n")),
        ("crlf.tsx", format!("{AGPL_SLASH}\nexport {{}};\n").replace('\n', "\r\n")),
        ("crlf.css", format!("{AGPL_CSS}\n").replace('\n', "\r\n")),
        ("crlf-bad.ts", "export {};\r\n".to_string()),
        ("legacy.rs", format!("{AGPL_SLASH}\n// {LEGACY_COPYRIGHT}\nfn main() {{}}\n")),
        ("scripts/legacy.sh", format!("#!/bin/sh\n{AGPL_HASH}\n# {LEGACY_COPYRIGHT}\n")),
        ("scripts/late.sh", format!("#!/bin/sh\necho hi\n{AGPL_HASH}\n")),
        ("scripts/late.ps1", format!("Write-Host hi\n{AGPL_HASH}\n")),
        ("late.proto", format!("syntax = \"proto3\";\n{AGPL_SLASH}\n")),
        ("good.proto", format!("{AGPL_SLASH}\n\nsyntax = \"proto3\";\n")),
    ];
    for (rel, text) in &files {
        std::fs::write(dir.join(rel), text).unwrap();
    }
    // Not UTF-8: reading it as text would panic.
    std::fs::write(dir.join("logo.png"), [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0xff, 0xfe]).unwrap();
    let mut found = Vec::new();
    walk(&dir, &mut found);
    let (checked, mut problems) = check_agpl_headers(&dir, &found);
    problems.sort();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(checked, 16, "{problems:?}");
    let bad: Vec<&str> = problems.iter().map(|p| p.split(':').next().unwrap()).collect();
    assert_eq!(
        bad,
        [
            "bad.rs",
            "crlf-bad.ts",
            "late.proto",
            "legacy.rs",
            "scripts/bad.mjs",
            "scripts/bad.ps1",
            "scripts/bad.sh",
            "scripts/late.ps1",
            "scripts/late.sh",
            "scripts/legacy.sh",
        ]
    );

    let missing = dir.join("no-such-dir");
    let walked = std::panic::catch_unwind(|| walk(&missing, &mut Vec::new()));
    assert!(walked.is_err(), "walking a missing directory must fail loudly");
}

/// Each tightened header rule refuses the misplaced or incomplete headers it exists to catch.
#[test]
fn header_rules_reject_misplaced_and_incomplete_headers() {
    let lib = |rel: &str, text: &str| library_header(rel, text).expect("checked type");
    let ok = [
        ("library/functions/os/x/linux.yaml", "# SPDX-License-Identifier: Apache-2.0\r\nx: 1\r\n"),
        ("library/prompts/p.md", "---\n# SPDX-License-Identifier: Apache-2.0\nid: p\n---\nbody\n"),
        ("library/README.md", "<!-- SPDX-License-Identifier: Apache-2.0 -->\n# Library\n"),
        (
            "library/books/b.book",
            "/**\n * @description = b\n */\n\n// SPDX-License-Identifier: Apache-2.0\nimport x;\n",
        ),
        ("library/books/b2.book", "/** @description = b2 */\n/** more */\n// SPDX-License-Identifier: Apache-2.0\n"),
        ("library/pages/p.page", "{%@\n  // SPDX-License-Identifier: Apache-2.0\n  @name = p\n%}\nbody\n"),
        (
            "library/pages/p.page",
            "{%@\n  // was: %}\n  // SPDX-License-Identifier: Apache-2.0\n  @name = p\n%}\nbody\n",
        ),
        ("library/pages/p.page", "{%@\n  @title = \"50%}\"\n  // SPDX-License-Identifier: Apache-2.0\n%}\n"),
    ];
    for (rel, text) in ok {
        assert_eq!(lib(rel, text), Ok(()), "{rel}");
    }
    let bad = [
        ("library/functions/os/x/linux.yaml", "x: 1\n"),
        ("library/functions/os/x/linux.yaml", "# VIRCA library\n# SPDX-License-Identifier: Apache-2.0\n"),
        ("library/prompts/p.md", "<!-- SPDX-License-Identifier: Apache-2.0 -->\n---\nid: p\n---\n"),
        ("library/README.md", "---\n# SPDX-License-Identifier: Apache-2.0\n---\n"),
        (
            "library/books/b.book",
            "/**\n * @description = b\n * // SPDX-License-Identifier: Apache-2.0\n */\nimport x;\n",
        ),
        ("library/books/b.book", "/** @description = b */\nimport x;\n// SPDX-License-Identifier: Apache-2.0\n"),
        ("library/books/b.book", "// SPDX-License-Identifier: Apache-2.0\n/** @description = b */\n"),
        ("library/books/b.book", "/** @description = b\n// SPDX-License-Identifier: Apache-2.0\n"),
        ("library/pages/p.page", "{%@\n  // SPDX-License-Identifier: Apache-2.0\n  @name = p\n"),
        ("library/pages/p.page", "{%@\n  @name = p\n%}\n// SPDX-License-Identifier: Apache-2.0\n"),
        ("library/pages/p.page", "{%@\n  // SPDX-License-Identifier: Apache-2.0\n  // %}\n  @name = p\n"),
        ("library/pages/p.page", "{%@\n  /* %} */\n  @name = p\n"),
    ];
    for (rel, text) in bad {
        assert!(lib(rel, text).is_err(), "accepted {rel}: {text:?}");
    }
    assert_eq!(library_header("library/LICENSE", "x"), None);

    let yaml_ok = format!("{AGPL_HASH}\nname: CI\n");
    assert_eq!(hash_spdx_header(".github/workflows/ci.yml", &yaml_ok), Ok(()));
    assert_eq!(hash_spdx_header("evals/scenarios/a.yaml", &yaml_ok.replace('\n', "\r\n")), Ok(()));
    for text in [
        "name: CI\n".to_string(),
        format!("\n{AGPL_HASH}\nname: CI\n"),
        format!("# {LEGACY_COPYRIGHT}\n{AGPL_HASH}\n"),
        format!("{AGPL_HASH}\n# {LEGACY_COPYRIGHT}\nname: CI\n"),
        format!("{AGPL_HASH}\n# {LEGACY_COPYRIGHT}\nname: CI\n").replace('\n', "\r\n"),
    ] {
        assert!(hash_spdx_header(".github/workflows/ci.yml", &text).is_err(), "accepted {text:?}");
    }

    let html_ok = format!("<!doctype html>\n{AGPL_HTML}\n<html>\n");
    assert_eq!(agpl_header("web/index.html", &html_ok), Some(Ok(())));
    assert_eq!(agpl_header("web/index.html", &html_ok.replace("<!doctype html>\n", "")), Some(Ok(())));
    let late = format!("<!doctype html>\n<html>\n{AGPL_HTML}\n");
    assert!(agpl_header("web/index.html", &late).is_some_and(|r| r.is_err()));
    let legacy = html_ok.replace(&format!("{AGPL_HTML}\n"), &format!("{AGPL_HTML}\n<!-- {LEGACY_COPYRIGHT} -->\n"));
    assert!(agpl_header("web/index.html", &legacy).is_some_and(|r| r.is_err()));

    // The SPDX comment must be the first line by itself, not a prefix of a longer line.
    assert!(agpl_header("x.rs", &format!("{AGPL_SLASH}-or-later\n")).is_some_and(|r| r.is_err()));
    assert!(agpl_header("x.css", &format!("{AGPL_CSS}\n/* {LEGACY_COPYRIGHT} */\n")).is_some_and(|r| r.is_err()));
    assert_eq!(agpl_header("x.css", &format!("{AGPL_CSS}\n.a {{}}\n")), Some(Ok(())));

    // Shell and PowerShell: the SPDX comment right after an optional shebang, nowhere later.
    assert_eq!(agpl_header("s.sh", &format!("#!/bin/sh\n{AGPL_HASH}\necho hi\n")), Some(Ok(())));
    assert!(agpl_header("s.sh", &format!("#!/bin/sh\necho hi\n{AGPL_HASH}\n")).is_some_and(|r| r.is_err()));
    assert!(agpl_header("s.ps1", &format!("Write-Host hi\n{AGPL_HASH}\n")).is_some_and(|r| r.is_err()));
    // Protocol buffers: the SPDX comment on line 1.
    assert!(agpl_header("v.proto", &format!("\n{AGPL_SLASH}\n")).is_some_and(|r| r.is_err()));
}

/// The header block is the whole leading comment block, however long, and only that block.
#[test]
fn header_block_rules_cover_the_whole_block_and_only_the_block() {
    let err =
        |rel: &str, text: &str| header_block_problem(rel, text).unwrap_or_else(|| panic!("accepted {rel}: {text:?}"));
    let pad = |n: usize| "//\n".repeat(n);

    // A copyright line on line 5 and on line 6 of one comment block: both are rejected.
    assert!(err("x.rs", &format!("{AGPL_SLASH}\n{}// {LEGACY_COPYRIGHT}\n", pad(3))).contains("per-file copyright"));
    assert!(err("x.rs", &format!("{AGPL_SLASH}\n{}// {LEGACY_COPYRIGHT}\n", pad(4))).contains("per-file copyright"));

    // A .book whose SPDX line follows a long `/** ... */` block (as library/books/os_check.book:8).
    let book =
        format!("/**\n{} */\n\n{APACHE_SLASH}\n// {LEGACY_COPYRIGHT}\nimport x;\n", " * @tag = value\n".repeat(10));
    assert!(library_header("library/books/b.book", &book).expect("checked type").is_err());
    let book_ok = book.replace(&format!("// {LEGACY_COPYRIGHT}\n"), "");
    assert_eq!(library_header("library/books/b.book", &book_ok), Some(Ok(())));
    let page = format!("{{%@\n  {APACHE_SLASH}\n  // Copyright Whatap Global Inc.\n  @name = p\n%}}\n");
    assert!(library_header("library/pages/p.page", &page).expect("checked type").is_err());

    // Conflicting or duplicate SPDX lines.
    for text in [
        format!("{AGPL_SLASH}\n// SPDX-License-Identifier: MIT\nfn main() {{}}\n"),
        format!("{AGPL_SLASH}\n\n{AGPL_SLASH}\nfn main() {{}}\n"),
    ] {
        assert!(err("x.rs", &text).contains("keep exactly one"), "{text:?}");
    }
    assert!(hash_spdx_header("evals/a.yaml", &format!("{AGPL_HASH}\n# SPDX-License-Identifier: Apache-2.0\n")).is_err());
    let yaml = format!("{APACHE_HASH}\n# SPDX-License-Identifier: MIT\nid: x\n");
    assert!(library_header("library/functions/os/x/linux.yaml", &yaml).expect("checked type").is_err());

    // Copyright variants of the project's own holder, in any comment syntax.
    for line in [
        "// Copyright (c) 2026 Whatap Global Inc.",
        "// Copyright (c) 2026  WhaTap  Labs",
        "// COPYRIGHT 2025 WHATAP",
        "// \u{a9} 2026 Whatap Global Inc. and contributors",
        "// (C) WhaTap Labs",
    ] {
        assert!(err("x.ts", &format!("{AGPL_SLASH}\n{line}\nexport {{}};\n")).contains("per-file copyright"), "{line}");
    }
    assert!(
        err("x.svg", &format!("{AGPL_HTML}\n<!-- &copy; 2026 Whatap Global Inc. -->\n<svg/>\n")).contains("copyright")
    );
    assert!(err("x.css", &format!("{AGPL_CSS}\n/*\n * Copyright Whatap\n */\n.a {{}}\n")).contains("copyright"));
    assert!(
        err("deny.toml", &format!("{AGPL_HASH}\n# Copyright 2026 Whatap Global Inc.\n[graph]\n")).contains("copyright")
    );

    // A copyright statement split across lines, the holder on the line after the year.
    for text in [
        format!("{AGPL_SLASH}\n/* Copyright (c) 2026\n * WhaTap Labs */\nexport {{}};\n"),
        format!("{AGPL_SLASH}\n// Copyright (c) 2026,\n//\n// Whatap Global Inc.\nexport {{}};\n"),
    ] {
        assert!(err("x.ts", &text).contains("per-file copyright"), "{text:?}");
    }
    assert!(err("deny.toml", &format!("{AGPL_HASH}\n# \u{a9} 2026\n#   Whatap Global Inc.\n[graph]\n"))
        .contains("copyright"));

    // PowerShell `<# ... #>` block comments are part of the header block.
    let ps1 = format!("{AGPL_HASH}\n<#\n{LEGACY_COPYRIGHT}\n#>\nWrite-Host ok\n");
    assert!(agpl_header("v.ps1", &ps1).is_some_and(|r| r.is_err()));
    let ps1_mit = format!("{AGPL_HASH}\n<#\nSPDX-License-Identifier: MIT\n#>\nWrite-Host ok\n");
    assert!(err("v.ps1", &ps1_mit).contains("keep exactly one"));
    let ps1_split = format!("{AGPL_HASH}\n<# Copyright (c) 2026\n   Whatap Global Inc. #>\nWrite-Host ok\n");
    assert!(err("v.ps1", &ps1_split).contains("per-file copyright"));
    let ps1_ok = format!(
        "{AGPL_HASH}\n<#\n.SYNOPSIS\nStarts vserv.\n#>\nWrite-Host \"Copyright (c) 2026 Whatap Global Inc.\"\n"
    );
    assert_eq!(agpl_header("v.ps1", &ps1_ok), Some(Ok(())));

    // Not header lines, or not the project's copyright: runtime strings, JSX text below the
    // header, provenance comments, generated markers and third-party notices.
    for (rel, text) in [
        ("about.rs", format!("{AGPL_SLASH}\npub const COPYRIGHT: &str = \"Copyright (c) 2026 Whatap Global Inc.\";\n")),
        ("Login.tsx", format!("{AGPL_SLASH}\n\nexport const F = () => <td>\u{a9} 2026 Whatap Global Inc.</td>;\n")),
        ("g.ts", format!("{AGPL_SLASH}\n// @generated by a tool. Do not edit.\nexport {{}};\n")),
        (
            "f.yaml",
            format!("{APACHE_HASH}\n# Imported from actionbook deploy/functions/os/x.yaml (Apache-2.0).\nid: x\n"),
        ),
        ("v.ts", format!("{AGPL_SLASH}\n// Portions copyright (c) 2013 Cole Bemis (MIT)\nexport {{}};\n")),
        (
            "package.sh",
            format!("#!/bin/sh\n{AGPL_HASH}\nset -eu\necho \"VIRCA Copyright (c) 2026 Whatap Global Inc.\"\n"),
        ),
        ("README.md", "# Title\n\nCopyright (c) 2026 Whatap Global Inc. and contributors\n".to_string()),
        // A third-party holder on the copyright line itself; a later comment naming the company is
        // not part of that statement.
        (
            "t.ts",
            format!("{AGPL_SLASH}\n// Copyright (c) 2013 Cole Bemis\n// Adapted by WhaTap engineers\nexport {{}};\n"),
        ),
        ("u.ts", format!("{AGPL_SLASH}\n/* Copyright (c) 2022\n * Lucide Contributors (ISC) */\nexport {{}};\n")),
    ] {
        assert_eq!(header_block_problem(rel, &text), None, "{rel}: {text:?}");
    }
}

/// Directories the header scan never enters: VCS data, planning documents, build output and dependencies.
const SCAN_SKIP_DIRS: &[&str] = &[".git", "planning", "target", "dist", "node_modules"];

/// The notice files, which carry the project and third-party copyright notices on purpose. Every
/// file under `LICENSES/` is a license text too (see [`is_license_text`]).
const NOTICE_FILES: &[&str] = &["NOTICE", "THIRD_PARTY_NOTICES", "LICENSE", "library/LICENSE"];

/// A license text under `LICENSES/`: kept verbatim, so never given an SPDX header.
fn is_license_text(rel: &str) -> bool {
    rel.starts_with("LICENSES/")
}

/// Local secret files, which the scan never reads.
fn is_secret_file(name: &str) -> bool {
    name.starts_with(".env") || name.ends_with(".pem") || name.ends_with(".key")
}

/// Files the header scan reads, relative to `root` with `/` separators: in a git checkout, tracked
/// files plus untracked files that are not ignored (hidden configs such as `.gitignore` included);
/// in a source archive without `.git`, every file in the tree. Both skip [`SCAN_SKIP_DIRS`], secret
/// files and the notice files.
fn header_scan_files(root: &Path) -> Vec<String> {
    let listed = root
        .join(".git")
        .exists()
        .then(|| {
            Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
                .output()
        })
        .and_then(Result::ok)
        .filter(|out| out.status.success());
    let mut rels: Vec<String> = match listed {
        Some(out) => {
            String::from_utf8_lossy(&out.stdout).split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect()
        }
        None => {
            let mut files = Vec::new();
            walk_except(root, SCAN_SKIP_DIRS, &mut files);
            files.iter().map(|p| p.strip_prefix(root).unwrap_or(p).display().to_string().replace('\\', "/")).collect()
        }
    };
    rels.retain(|rel| {
        let mut parts: Vec<&str> = rel.split('/').collect();
        let name = parts.pop().unwrap_or("");
        !parts.iter().any(|d| SCAN_SKIP_DIRS.contains(d))
            && !is_secret_file(name)
            && !NOTICE_FILES.contains(&rel.as_str())
            && !is_license_text(rel)
            && root.join(rel).is_file()
    });
    rels.sort();
    rels
}

/// The one-line SPDX header replaced the per-file copyright line: no file in the source tree has a
/// project copyright line or more than one SPDX line in its leading comment block. Runtime
/// copyright strings in code, provenance comments, `@generated` markers and the notice files are
/// not affected.
#[test]
fn header_blocks_have_one_spdx_line_and_no_project_copyright() {
    let root = repo_root();
    let files = header_scan_files(&root);
    assert!(files.len() >= 500, "expected >=500 files to scan, found {}", files.len());
    for must in [".gitignore", "deny.toml", "docs/README.md", ".github/workflows/ci.yml"] {
        assert!(files.iter().any(|f| f == must), "the header scan must include {must}");
    }
    let problems: Vec<String> = files
        .iter()
        .filter_map(|rel| {
            let text = std::fs::read_to_string(root.join(rel)).ok()?; // not UTF-8: a binary asset
            header_block_problem(rel, &text)
        })
        .collect();
    assert!(problems.is_empty(), "{} header problem(s):\n{}", problems.len(), problems.join("\n"));
}

/// Without `.git` (a source archive) the scan walks the tree with the same exclusions.
#[test]
fn header_scan_without_git_reads_hidden_configs_and_skips_excluded_files() {
    let dir = std::env::temp_dir().join(format!("virca-header-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for rel in [
        ".gitleaks.toml",
        ".env",
        ".env.local",
        "docs/a.md",
        "planning/p.md",
        "web/node_modules/x/index.js",
        "web/dist/app.js",
        "target/debug/out.rs",
        "NOTICE",
        "library/LICENSE",
        "src/server.key",
        "src/main.rs",
    ] {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "x\n").unwrap();
    }
    let files = header_scan_files(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(files, [".gitleaks.toml", "docs/a.md", "src/main.rs"]);
}

#[test]
fn governance_license_files_and_packaging_scripts_are_valid() {
    let root = repo_root();
    for rel in [
        "LICENSE",
        "LICENSES/Apache-2.0.txt",
        "LICENSES/AGPL-3.0-only.txt",
        "library/LICENSE",
        "COMMERCIAL.md",
        "CONTRIBUTING.md",
        "NOTICE",
        "packaging/macos/INSTALL.md",
        "packaging/linux/INSTALL.md",
        "packaging/windows/INSTALL.md",
    ] {
        let p = root.join(rel);
        let body = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("missing {rel}: {e}"));
        assert!(!body.trim().is_empty(), "{rel} must not be empty");
    }
    let agpl = std::fs::read_to_string(root.join("LICENSE")).expect("LICENSE");
    assert!(agpl.contains("GNU AFFERO GENERAL PUBLIC LICENSE"), "LICENSE must contain AGPL-3.0 text");
    assert_eq!(
        std::fs::read(root.join("library/LICENSE")).expect("library/LICENSE"),
        std::fs::read(root.join("LICENSES/Apache-2.0.txt")).expect("LICENSES/Apache-2.0.txt"),
        "library/LICENSE must match LICENSES/Apache-2.0.txt"
    );
    assert_eq!(
        std::fs::read(root.join("LICENSE")).expect("LICENSE"),
        std::fs::read(root.join("LICENSES/AGPL-3.0-only.txt")).expect("LICENSES/AGPL-3.0-only.txt"),
        "LICENSES/AGPL-3.0-only.txt must match LICENSE"
    );

    // Every shell script under packaging/ and scripts/ must pass POSIX/bash syntax checks.
    let mut sh_files = Vec::new();
    walk(&root.join("packaging"), &mut sh_files);
    walk(&root.join("scripts"), &mut sh_files);
    let mut checked = 0usize;
    for p in sh_files.into_iter().filter(|p| p.extension().is_some_and(|e| e == "sh")) {
        checked += 1;
        let first = std::fs::read_to_string(&p).expect("read sh").lines().next().unwrap_or("").to_string();
        let shell = if first.contains("bash") { "bash" } else { "sh" };
        let out = Command::new(shell).args(["-n", p.to_str().unwrap()]).output().expect("syntax check shell script");
        assert!(
            out.status.success(),
            "{}: `{shell} -n` failed: {}",
            p.strip_prefix(&root).unwrap_or(&p).display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(checked >= 6, "expected >=6 shell scripts, checked {checked}");
}

#[test]
fn workspace_crates_inherit_workspace_license() {
    let root = repo_root();
    let deny_toml = std::fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let mut names = Vec::new();
    let mut checked = 0usize;
    for entry in std::fs::read_dir(root.join("crates")).expect("read crates/") {
        let path = entry.expect("read an entry of crates/").path().join("Cargo.toml");
        if !path.is_file() {
            continue;
        }
        checked += 1;
        let text = std::fs::read_to_string(&path).expect("read Cargo.toml");
        assert!(
            text.lines().any(|l| l.trim() == "license.workspace = true"),
            "{}: use `license.workspace = true` instead of duplicating license string (see Cargo.toml [workspace.package])",
            path.strip_prefix(&root).unwrap_or(&path).display()
        );
        let name = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("name = \"")?.strip_suffix('"'))
            .unwrap_or_else(|| panic!("{}: no package name", path.display()));
        names.push(name.to_string());
    }
    assert!(checked >= 5, "expected >=5 workspace crates, checked {checked}");
    // cargo-deny may accept AGPL-3.0-only only for the workspace's own crates; the other
    // exceptions are the third-party ones listed in CRATE_LICENSE_EXCEPTIONS.
    let excepted: Vec<&str> = deny_toml
        .lines()
        .filter(|l| l.contains("\"AGPL-3.0-only\""))
        .filter_map(|l| l.split("crate = \"").nth(1)?.split('"').next())
        .collect();
    for (name, lic) in CRATE_LICENSE_EXCEPTIONS {
        assert!(
            deny_toml.contains(&format!("{{ allow = [\"{lic}\"], crate = \"{name}\" }}")),
            "deny.toml must list the exception for {name} ({lic})"
        );
    }
    names.sort();
    let mut excepted_sorted = excepted.clone();
    excepted_sorted.sort();
    assert_eq!(excepted_sorted, names, "deny.toml [licenses].exceptions must name exactly the workspace crates");
}

#[test]
fn gitignore_blocks_local_agent_state() {
    let root = repo_root();
    let text = std::fs::read_to_string(root.join(".gitignore")).expect("read .gitignore");
    for required in [".omc/", "web/node_modules/", "web/dist/"] {
        assert!(
            text.lines().any(|l| l.trim() == required),
            ".gitignore must exclude `{required}` so local tool/build state is never committed"
        );
    }
}

/// Secrets and machine-local configuration: each `.gitignore` pattern, with a path it must exclude.
const FORBIDDEN_FILES: &[(&str, &str)] = &[
    (".env", "web/.env"),
    (".env.*", ".env.local"),
    ("keys/", "packaging/keys/signing"),
    ("*.pem", "conf/tls/server.pem"),
    ("*.key", "conf/tls/server.key"),
    ("*.p12", "keys.p12"),
    ("*.pfx", "keys.pfx"),
    ("vgent.conf", "conf/vgent.conf"),
    ("conf/vserv.conf", "conf/vserv.conf"),
    (".DS_Store", "web/src/.DS_Store"),
];

/// `.gitignore` excludes every forbidden pattern, and git tracks no file matching one, both
/// decided by git's own pattern rules.
#[test]
fn gitignore_blocks_secrets_and_none_are_tracked() {
    let root = repo_root();
    let git = |args: &[&str]| {
        let out = Command::new("git").current_dir(&root).args(args).output().expect("run git");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
    };
    for &(pattern, sample) in FORBIDDEN_FILES {
        match git(&["check-ignore", "--quiet", "--no-index", sample]) {
            (Some(0), _, _) => {}
            (Some(1), _, _) => panic!(".gitignore must exclude `{pattern}`, but `{sample}` is not ignored"),
            (code, _, err) => panic!("git check-ignore {sample} failed ({code:?}): {err}"),
        }
        match git(&["ls-files", "--cached", "--ignored", "--exclude", pattern]) {
            (Some(0), tracked, _) => {
                assert!(tracked.is_empty(), "files matching `{pattern}` must not be tracked:\n{tracked}")
            }
            (code, _, err) => panic!("git ls-files --exclude {pattern} failed ({code:?}): {err}"),
        }
    }
}

/// Per-crate license exceptions, the same as the `exceptions` of deny.toml.
const CRATE_LICENSE_EXCEPTIONS: &[(&str, &str)] = &[("tiny-keccak", "CC0-1.0")];

fn crate_exception_allowed(name: &str, lic: &str) -> bool {
    CRATE_LICENSE_EXCEPTIONS.iter().any(|(n, l)| *n == name && *l == lic)
}

fn license_expr_allowed(expr: &str) -> bool {
    // Evaluate simple SPDX boolean expressions: parentheses, OR (also legacy '/'), AND.
    let s = expr.trim();
    if s.is_empty() {
        return false;
    }
    // Strip balanced outer parentheses.
    let s = if s.starts_with('(') && s.ends_with(')') && balanced(&s[1..s.len() - 1]) { &s[1..s.len() - 1] } else { s };
    if let Some(parts) = split_top_level(s, " OR ") {
        return parts.iter().any(|p| license_expr_allowed(p));
    }
    if let Some(parts) = split_top_level(s, " AND ") {
        return parts.iter().all(|p| license_expr_allowed(p));
    }
    if let Some(parts) = split_top_level(s, "/") {
        return parts.iter().any(|p| license_expr_allowed(p));
    }
    ALLOWED_LICENSES.contains(&s.trim())
}

fn balanced(s: &str) -> bool {
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn split_top_level<'a>(s: &'a str, sep: &str) -> Option<Vec<&'a str>> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let sep_bytes = sep.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && bytes[i..].starts_with(sep_bytes) => {
                parts.push(&s[start..i]);
                i += sep_bytes.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if parts.is_empty() {
        None
    } else {
        parts.push(&s[start..]);
        Some(parts)
    }
}

#[test]
fn third_party_dependency_licenses_are_permissive() {
    let root = repo_root();
    // Keep ALLOWED_LICENSES synchronized with deny.toml [licenses].allow.
    let deny_toml = std::fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let deny_allow: Vec<&str> = deny_toml
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("allow = ["))
        .skip(1)
        .take_while(|l| l.trim() != "]")
        .filter_map(|l| {
            let t = l.trim().trim_end_matches(',');
            t.strip_prefix('"')?.strip_suffix('"')
        })
        .collect();
    assert_eq!(deny_allow, ALLOWED_LICENSES, "deny.toml [licenses].allow drifted from repo_policy::ALLOWED_LICENSES");
    let contributing = std::fs::read_to_string(root.join("CONTRIBUTING.md")).expect("read CONTRIBUTING.md");
    for id in ALLOWED_LICENSES {
        assert!(
            contributing.contains(&format!("`{id}`")),
            "CONTRIBUTING.md does not list the allowed Rust license `{id}` (keep it in sync with deny.toml)"
        );
    }

    // Check every target's resolved dependencies (no --filter-platform) so CI covers Windows/macOS crates too.
    let out = Command::new("cargo")
        .args([
            "metadata",
            "--manifest-path",
            root.join("Cargo.toml").to_str().unwrap(),
            "--format-version",
            "1",
            "--locked",
            "--offline",
        ])
        .output()
        .expect("run cargo metadata");
    assert!(out.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr));
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse cargo metadata json");
    let ws: std::collections::HashSet<&str> =
        meta["workspace_members"].as_array().expect("workspace_members").iter().filter_map(|v| v.as_str()).collect();

    let mut violations = Vec::new();
    let mut dep_count = 0usize;
    for pkg in meta["packages"].as_array().expect("packages") {
        let id = pkg["id"].as_str().unwrap_or("");
        if ws.contains(id) {
            continue;
        }
        dep_count += 1;
        let name = pkg["name"].as_str().unwrap_or("?");
        let version = pkg["version"].as_str().unwrap_or("?");
        let lic = pkg["license"].as_str().unwrap_or("");
        if !license_expr_allowed(lic) && !crate_exception_allowed(name, lic) {
            violations.push(format!(
                "{name} {version}: disallowed or missing license `{lic}` (see CONTRIBUTING.md and deny.toml)"
            ));
        }
    }
    assert!(dep_count >= 50, "expected >=50 third-party crates, checked {dep_count}");
    assert!(violations.is_empty(), "disallowed third-party dependency license(s):\n{}", violations.join("\n"));

    // Self-check that copyleft and unlicensed expressions are rejected.
    assert!(!license_expr_allowed("GPL-3.0-only"));
    assert!(!license_expr_allowed("AGPL-3.0-only"));
    assert!(!license_expr_allowed("MIT AND GPL-3.0-only"));
    assert!(!license_expr_allowed(""));
    assert!(license_expr_allowed("MIT OR GPL-3.0-only"));
}

/// The VPILOT boundary: AI runs reach VSERV only over MCP. `vpilot` does not depend on vserv, and
/// vserv starts AI runs only through `vpilot::run` (never `AgentRuntime` itself).
#[test]
fn vpilot_keeps_its_boundary() {
    let root = repo_root();
    let manifest = std::fs::read_to_string(root.join("crates/vpilot/Cargo.toml")).expect("read vpilot Cargo.toml");
    let keys: Vec<&str> = manifest.lines().filter_map(|l| l.split(['=', '.']).next()).map(str::trim).collect();
    assert!(!keys.contains(&"vserv"), "crates/vpilot must not depend on vserv");
    let mut offenders = Vec::new();
    let mut stack = vec![root.join("crates/vserv/src")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).expect("read dir") {
            let path = e.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&path).expect("read source");
                // AI runs start through vpilot::run, and model providers are called only by VPILOT
                // (VSERV holds no LLM key).
                if ["AgentRuntime::run", "send_provider", "list_provider_models"].iter().any(|x| text.contains(x)) {
                    offenders.push(path.strip_prefix(&root).unwrap_or(&path).display().to_string());
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "start AI runs through vpilot::run and call model providers only from VPILOT: {offenders:?}"
    );
}
