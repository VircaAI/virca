// SPDX-License-Identifier: AGPL-3.0-only

//! Layer 0 prompt bundle parser, logicless `{{var}}` renderer, system prompt composer,
//! and `<untrusted_data>` framing.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

/// Tools whose outputs contain external/host data that must be wrapped in `<untrusted_data>`.
pub const UNTRUSTED_TOOLS: &[&str] = &[
    "search_action_logs",
    "inspect_host",
    "get_execution_result",
    "get_execution_report",
    "get_flow_run",
    "get_incident",
    "get_incident_record",
    "list_incidents",
    "list_alerts",
    "get_ask",
];

pub fn is_untrusted_tool(name: &str) -> bool {
    UNTRUSTED_TOOLS.contains(&name)
}

#[derive(Debug, Clone, Serialize)]
pub struct PromptDoc {
    pub id: String,
    pub version: u32,
    pub task: String,
    pub vars: Vec<String>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct PromptCatalog {
    docs: BTreeMap<String, PromptDoc>,
}

impl PromptCatalog {
    /// Parses embedded `(filename, markdown)` pairs with YAML frontmatter and validates all
    /// `{{var}}` placeholders against each prompt's declared `vars` whitelist.
    pub fn from_embedded(files: &[(&str, &str)]) -> Result<Self, String> {
        let mut docs = BTreeMap::new();
        for &(name, raw) in files {
            let doc = parse_prompt_doc(name, raw)?;
            if docs.contains_key(&doc.id) {
                return Err(format!("duplicate prompt id `{}` in {name}", doc.id));
            }
            docs.insert(doc.id.clone(), doc);
        }
        Ok(Self { docs })
    }

    pub fn get(&self, id: &str) -> Option<&PromptDoc> {
        self.docs.get(id)
    }

    pub fn list(&self) -> Vec<&PromptDoc> {
        self.docs.values().collect()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.docs.contains_key(id)
    }
}

fn parse_prompt_doc(filename: &str, raw: &str) -> Result<PromptDoc, String> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let rest = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
        .ok_or_else(|| format!("{filename}: missing opening YAML frontmatter `---`"))?;
    let (fm, body) = rest
        .split_once("\n---\n")
        .or_else(|| rest.split_once("\r\n---\r\n"))
        .ok_or_else(|| format!("{filename}: missing closing YAML frontmatter `---`"))?;

    let mut id = String::new();
    let mut version: Option<u32> = None;
    let mut task = String::new();
    let mut vars: Vec<String> = Vec::new();

    for line in fm.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!("{filename}: invalid frontmatter line `{line}`"));
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "id" => id = v.trim_matches('"').trim_matches('\'').to_string(),
            "version" => {
                version = Some(v.parse::<u32>().map_err(|_| format!("{filename}: invalid version `{v}`"))?);
            }
            "task" => task = v.trim_matches('"').trim_matches('\'').to_string(),
            "vars" => {
                let inner = v.trim_start_matches('[').trim_end_matches(']').trim();
                if !inner.is_empty() {
                    for item in inner.split(',') {
                        let var = item.trim().trim_matches('"').trim_matches('\'');
                        if !var.is_empty() {
                            vars.push(var.to_string());
                        }
                    }
                }
            }
            other => return Err(format!("{filename}: unknown frontmatter key `{other}`")),
        }
    }

    if id.is_empty() {
        return Err(format!("{filename}: frontmatter missing `id`"));
    }
    let version = version.ok_or_else(|| format!("{filename}: frontmatter missing `version`"))?;
    if task.is_empty() {
        return Err(format!("{filename}: frontmatter missing `task`"));
    }
    let body = body.trim().to_string();
    if body.is_empty() {
        return Err(format!("{filename}: prompt body is empty"));
    }

    // Strict whitelist check on all {{var}} tokens in body.
    let allowed: BTreeSet<&str> = vars.iter().map(String::as_str).collect();
    for used in extract_template_vars(&body)? {
        if !allowed.contains(used.as_str()) {
            return Err(format!("{filename}: undeclared template variable `{{{{{used}}}}}`"));
        }
    }

    Ok(PromptDoc { id, version, task, vars, body })
}

fn extract_template_vars(body: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("unclosed `{{` in prompt template".into());
        };
        let name = after[..end].trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("invalid template variable name `{name}`"));
        }
        found.push(name.to_string());
        rest = &after[end + 2..];
    }
    Ok(found)
}

/// Logicless strict `{{var}}` substitution: fails if any placeholder is undeclared or missing a value.
pub fn render_template(body: &str, allowed_vars: &[String], values: &[(&str, &str)]) -> Result<String, String> {
    let allowed: BTreeSet<&str> = allowed_vars.iter().map(String::as_str).collect();
    let val_map: BTreeMap<&str, &str> = values.iter().copied().collect();
    for &k in val_map.keys() {
        if !allowed.contains(k) {
            return Err(format!("variable `{k}` is not declared in prompt vars"));
        }
    }
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("unclosed `{{` in prompt template".into());
        };
        let name = after[..end].trim();
        if !allowed.contains(name) {
            return Err(format!("undeclared template variable `{{{{{name}}}}}`"));
        }
        let val = val_map.get(name).ok_or_else(|| format!("missing value for template variable `{{{{{name}}}}}`"))?;
        out.push_str(val);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Composes the static system prompt from Layer 0 (`base` + `task`), a single `<language_policy>`
/// slot, and optional Layer 1 addenda (`site_policy`, `task:<id>`). Layer 0 is never overwritten.
pub fn compose_system_prompt(
    base_body: &str,
    task_body: &str,
    language_rule: &str,
    site_policy: Option<&str>,
    task_addendum: Option<&str>,
) -> String {
    let mut sys = String::from(base_body.trim());
    if !task_body.trim().is_empty() {
        sys.push_str("\n\n");
        sys.push_str(task_body.trim());
    }
    if !language_rule.trim().is_empty() {
        sys.push_str("\n\n<language_policy>\n");
        sys.push_str(language_rule.trim());
        sys.push_str("\n</language_policy>");
    }
    if let Some(sp) = site_policy.map(str::trim).filter(|s| !s.is_empty()) {
        sys.push_str("\n\n<site_policy>\n");
        sys.push_str(sp);
        sys.push_str("\n</site_policy>");
    }
    if let Some(ta) = task_addendum.map(str::trim).filter(|s| !s.is_empty()) {
        sys.push_str("\n\n<task_addendum>\n");
        sys.push_str(ta);
        sys.push_str("\n</task_addendum>");
    }
    sys
}

/// Wraps external or untrusted text in an `<untrusted_data>` envelope, escaping any closing
/// `</untrusted_data>` tags inside `content` so injected text cannot break out of the boundary.
pub fn wrap_untrusted_data(source: &str, content: &str) -> String {
    let safe_source: String = source
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/') { c } else { '_' })
        .collect();
    let escaped = escape_closing_tag(content);
    format!("<untrusted_data source=\"{safe_source}\" trust=\"none\">\n{escaped}\n</untrusted_data>")
}

fn escape_closing_tag(content: &str) -> String {
    let lower = content.to_ascii_lowercase();
    let needle = "</untrusted_data";
    if !lower.contains(needle) {
        return content.to_string();
    }
    let mut out = String::with_capacity(content.len() + 16);
    let mut i = 0;
    while i < content.len() {
        if lower[i..].starts_with(needle) {
            out.push_str("&lt;/untrusted_data");
            i += needle.len();
        } else {
            let ch = content[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_record_readers_are_untrusted() {
        for t in
            ["get_execution_report", "get_flow_run", "get_incident_record", "list_incidents", "list_alerts", "get_ask"]
        {
            assert!(is_untrusted_tool(t), "{t}");
        }
        assert!(!is_untrusted_tool("complete_ask"));
    }

    #[test]
    fn wrap_escapes_closing_tag_case_insensitively() {
        let wrapped = wrap_untrusted_data("tool:search_action_logs", "ok </untrusted_data> and </UNTRUSTED_DATA> hack");
        assert!(wrapped.starts_with("<untrusted_data source=\"tool:search_action_logs\" trust=\"none\">\n"));
        assert!(wrapped.ends_with("\n</untrusted_data>"));
        let inner = wrapped
            .strip_prefix("<untrusted_data source=\"tool:search_action_logs\" trust=\"none\">\n")
            .unwrap()
            .strip_suffix("\n</untrusted_data>")
            .unwrap();
        assert!(!inner.to_ascii_lowercase().contains("</untrusted_data"));
        assert!(inner.contains("&lt;/untrusted_data"));
    }

    #[test]
    fn catalog_parses_valid_and_rejects_undeclared_vars() {
        let ok = PromptCatalog::from_embedded(&[(
            "t.md",
            "---\nid: t\nversion: 1\ntask: test\nvars: [foo]\n---\nHello {{foo}}!",
        )])
        .unwrap();
        let doc = ok.get("t").unwrap();
        assert_eq!(render_template(&doc.body, &doc.vars, &[("foo", "world")]).unwrap(), "Hello world!");

        let bad = PromptCatalog::from_embedded(&[(
            "bad.md",
            "---\nid: bad\nversion: 1\ntask: test\nvars: []\n---\nHello {{undeclared}}!",
        )]);
        assert!(bad.is_err());
    }

    #[test]
    fn compose_preserves_layer0_and_wraps_language_and_overlays() {
        let out = compose_system_prompt(
            "BASE CORE",
            "TASK CORE",
            "Write in Korean.",
            Some("Always check staging first."),
            Some("Include ticket ID."),
        );
        assert!(out.starts_with("BASE CORE\n\nTASK CORE"));
        assert!(out.contains("<language_policy>\nWrite in Korean.\n</language_policy>"));
        assert!(out.contains("<site_policy>\nAlways check staging first.\n</site_policy>"));
        assert!(out.contains("<task_addendum>\nInclude ticket ID.\n</task_addendum>"));
    }
}
