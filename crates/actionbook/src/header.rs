// SPDX-License-Identifier: AGPL-3.0-only

//! Leading `/** @key = value */` header blocks (Go `ExtractDocComment`) and ActionFlow `@param` specs.

/// One `@param` line: `<name>: <type>[ = <default>][, required][, min N][, max N][, "<label>"]`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParamSpec {
    pub name: String,
    /// `string` `number` `bool` `duration` `host` `hosts` `enum(a|b|c)` (empty when not given).
    pub ty: String,
    pub default: Option<String>,
    pub required: bool,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub label: Option<String>,
    /// Allowed values when `ty` is `enum(...)`.
    pub choices: Vec<String>,
}

/// Script header metadata.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Header {
    /// `@description`.
    pub description: Option<String>,
    /// The `ACTION "..."` string.
    pub title: String,
    pub params: Vec<ParamSpec>,
    /// `@timeout` in seconds.
    pub timeout_sec: Option<u64>,
    /// `@durable = true` (ActionFlow only): the run is journaled and resumed after a vserv restart.
    pub durable: bool,
    /// `@concurrency = N` (ActionFlow only): at most N runs of this flow at once (absent:
    /// [`DEFAULT_FLOW_CONCURRENCY`]). None also when the value is not a whole number (the validator
    /// reports it).
    pub concurrency: Option<u64>,
    /// Every `@key = value` in source order (duplicates kept; later wins in [`Header::tag`]).
    pub tags: Vec<(String, String)>,
}

/// Runs of one flow at once when it sets no `@concurrency`.
pub const DEFAULT_FLOW_CONCURRENCY: u64 = 5;

impl Header {
    /// `@concurrency`, or the default.
    pub fn concurrency_or_default(&self) -> u64 {
        self.concurrency.unwrap_or(DEFAULT_FLOW_CONCURRENCY)
    }

    /// Last value of `@key` (Go `meta(key)` semantics: later blocks/lines override).
    pub fn tag(&self, key: &str) -> Option<&str> {
        self.tags.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

fn skip_leading_ws_and_line_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start_matches([' ', '\t', '\r', '\n']);
        if s.starts_with("//") {
            match s.find('\n') {
                Some(nl) => s = &s[nl + 1..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

/// Collect `@key = value` pairs from every consecutive leading `/** ... */` block.
pub(crate) fn extract_tags(source: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut rest = skip_leading_ws_and_line_comments(source);
    while rest.starts_with("/**") {
        if rest.starts_with("/**/") {
            rest = skip_leading_ws_and_line_comments(&rest[4..]);
            continue;
        }
        let Some(rel_end) = rest[3..].find("*/") else { break };
        let end = 3 + rel_end;
        let block = &rest[3..end];
        // Only `@description` continues onto the following lines, up to the next `@tag` or the
        // end of the block. A blank `*` line is a paragraph break. One-line files read the same.
        let mut multi: Option<usize> = None;
        for line in block.split('\n') {
            let line = line.trim();
            let line = line.strip_prefix('*').unwrap_or(line).trim();
            let Some(tag) = line.strip_prefix('@') else {
                if let Some(i) = multi {
                    let v = &mut out[i].1;
                    if !v.is_empty() || !line.is_empty() {
                        v.push('\n');
                        v.push_str(line);
                    }
                }
                continue;
            };
            multi = None;
            let Some(eq) = tag.find('=') else { continue };
            let key = tag[..eq].trim().to_string();
            if key == "description" {
                multi = Some(out.len());
            }
            out.push((key, tag[eq + 1..].trim().to_string()));
        }
        for (k, v) in out.iter_mut() {
            if k == "description" {
                *v = v.trim_end().to_string();
            }
        }
        rest = skip_leading_ws_and_line_comments(&rest[end + 2..]);
    }
    out
}

/// Split on commas that are not inside double quotes or parentheses.
fn split_top(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted, mut depth) = (vec![], String::new(), false, 0i32);
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out.into_iter().map(|p| p.trim().to_string()).collect()
}

fn unquote(s: &str) -> String {
    s.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(s).to_string()
}

/// Parse an `@param` value; `None` when there is no `name`.
pub(crate) fn parse_param(spec: &str) -> Option<ParamSpec> {
    let parts = split_top(spec);
    let head = parts.first()?;
    let (name, rest) = match head.split_once(':') {
        Some((n, r)) => (n.trim(), r.trim()),
        None => (head.as_str(), ""),
    };
    if name.is_empty() {
        return None;
    }
    let mut p = ParamSpec { name: name.to_string(), ..Default::default() };
    let (ty, def) = match rest.split_once('=') {
        Some((t, d)) => (t.trim(), Some(unquote(d.trim()))),
        None => (rest, None),
    };
    p.ty = ty.to_string();
    p.default = def;
    if let Some(inner) = ty.strip_prefix("enum(").and_then(|x| x.strip_suffix(')')) {
        p.choices = inner.split('|').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    }
    for part in &parts[1..] {
        if part == "required" {
            p.required = true;
        } else if let Some(n) = part.strip_prefix("min ") {
            p.min = n.trim().parse().ok();
        } else if let Some(n) = part.strip_prefix("max ") {
            p.max = n.trim().parse().ok();
        } else if part.starts_with('"') {
            p.label = Some(unquote(part));
        }
    }
    Some(p)
}

/// Book names from `@children = a: "why", b: "why"` (names may also be listed bare: `a, b`).
pub fn children(tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_quote = false;
    let mut word = String::new();
    let mut expect_name = true;
    for c in tag.chars().chain(std::iter::once(',')) {
        match c {
            '"' => in_quote = !in_quote,
            _ if in_quote => {}
            ',' => {
                if expect_name && !word.trim().is_empty() {
                    out.push(word.trim().to_string());
                }
                word.clear();
                expect_name = true;
            }
            ':' if expect_name => {
                out.push(word.trim().to_string());
                word.clear();
                expect_name = false;
            }
            _ if expect_name => word.push(c),
            _ => {}
        }
    }
    out.retain(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    out
}

pub(crate) fn build_header(source: &str, title: &str) -> Header {
    let tags = extract_tags(source);
    let mut h = Header { title: title.to_string(), ..Default::default() };
    for (k, v) in &tags {
        match k.as_str() {
            "description" => h.description = Some(v.clone()),
            "timeout" => h.timeout_sec = v.parse().ok(),
            "durable" => h.durable = v.trim().eq_ignore_ascii_case("true"),
            "concurrency" => h.concurrency = v.trim().parse().ok().filter(|n| *n >= 1),
            "param" => h.params.extend(parse_param(v)),
            _ => {}
        }
    }
    h.tags = tags;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_concurrency() {
        let h = |src: &str| build_header(src, "x");
        assert_eq!(h("/**\n * @concurrency = 1\n */").concurrency, Some(1));
        assert_eq!(h("/**\n * @concurrency = 12\n */").concurrency_or_default(), 12);
        assert_eq!(h("/**\n * @owner = a\n */").concurrency_or_default(), DEFAULT_FLOW_CONCURRENCY);
        // Not a whole number of 1 or more: no value (the validator reports the tag).
        assert_eq!(h("/**\n * @concurrency = 0\n */").concurrency, None);
        assert_eq!(h("/**\n * @concurrency = many\n */").concurrency, None);
    }

    #[test]
    fn parses_durable() {
        assert!(build_header("/**\n * @durable = true\n */", "x").durable);
        assert!(build_header("/**\n * @durable = TRUE\n */", "x").durable);
        assert!(!build_header("/**\n * @durable = false\n */", "x").durable);
        assert!(!build_header("/**\n * @owner = a\n */", "x").durable);
    }

    #[test]
    fn extracts_tags_from_leading_blocks() {
        let src = "/**\n * @owner = a\n * @description = d = e\n */\n/** @owner = b */\nimport x;";
        let t = extract_tags(src);
        assert_eq!(t[1], ("description".into(), "d = e".into()));
        let h = build_header(src, "T");
        assert_eq!(h.tag("owner"), Some("b"));
        assert_eq!(h.title, "T");
        assert!(extract_tags("/**/ ACTION \"x\" {}").is_empty());
        let spdx_first = "// SPDX-License-Identifier: Apache-2.0\n/**\n * @owner = c\n */\nACTION \"C\" {}";
        assert_eq!(build_header(spdx_first, "C").tag("owner"), Some("c"));
    }

    #[test]
    fn description_spans_lines_until_next_tag() {
        let src = "/**\n * @owner = a\n * @description = Short summary.\n *   More detail here.\n *\n *   Second paragraph.\n * @timeout = 5\n */\nACTION \"A\" {}";
        let h = build_header(src, "A");
        assert_eq!(h.description.as_deref(), Some("Short summary.\nMore detail here.\n\nSecond paragraph."));
        assert_eq!(h.timeout_sec, Some(5));
        let one = build_header("/**\n * @description = One line\n */", "A");
        assert_eq!(one.description.as_deref(), Some("One line"));
        let last = build_header("/**\n * @description = First\n * second\n *\n */", "A");
        assert_eq!(last.description.as_deref(), Some("First\nsecond"));
    }

    #[test]
    fn parses_flow_params() {
        let p = parse_param(r#"threshold: number = 85, min 50, max 99, "Used %, full""#).unwrap();
        assert_eq!(p.name, "threshold");
        assert_eq!(p.ty, "number");
        assert_eq!(p.default.as_deref(), Some("85"));
        assert_eq!((p.min, p.max), (Some(50.0), Some(99.0)));
        assert_eq!(p.label.as_deref(), Some("Used %, full"));
        let q = parse_param("mode: enum(a|b|c) = a, required").unwrap();
        assert_eq!(q.choices, vec!["a", "b", "c"]);
        assert!(q.required);
        let h = build_header("/**\n * @param = hosts: hosts, required, \"Hosts\"\n * @timeout = 3600\n */", "x");
        assert_eq!(h.params.len(), 1);
        assert_eq!(h.timeout_sec, Some(3600));
    }
}

#[cfg(test)]
mod children_tests {
    use super::children;

    #[test]
    fn reads_named_and_bare_children() {
        assert_eq!(
            children(r#"oom_fix: "kill the hog, then verify", disk_clean: "rotate logs""#),
            vec!["oom_fix", "disk_clean"]
        );
        assert_eq!(children("a, b_2"), vec!["a", "b_2"]);
        assert!(children("").is_empty());
    }
}
