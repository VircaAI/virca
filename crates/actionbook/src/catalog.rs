// SPDX-License-Identifier: AGPL-3.0-only

//! YAML function catalog (mirrors Go `function/loader.go`): loading, argument sanitizing,
//! command substitution and output parsing.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::value::{Struct, Value};

pub const KNOWN_PARSERS: &[&str] =
    &["", "raw", "single_value", "space_separated", "delimiter_separated", "kv_lines", "json", "line_separated"];
pub const KNOWN_LINE_PARSERS: &[&str] = &["", "space_separated", "colon_separated", "equals_separated"];
pub const KNOWN_RETURNS: &[&str] = &["", "string", "number", "bool", "array", "struct", "void"];

/// Function severity, 5 levels (codes 0-4), in the order of common monitoring event levels.
/// Go's 3 levels map as normal→Normal, warning→Warning, critical→Critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Severity {
    #[default]
    Normal,
    Minor,
    Warning,
    Major,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] =
        [Severity::Normal, Severity::Minor, Severity::Warning, Severity::Major, Severity::Critical];

    /// Parse a severity name, any case. Empty or unknown values are `None`.
    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(Severity::Normal),
            "minor" => Some(Severity::Minor),
            "warning" => Some(Severity::Warning),
            "major" => Some(Severity::Major),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Normal => "normal",
            Severity::Minor => "minor",
            Severity::Warning => "warning",
            Severity::Major => "major",
            Severity::Critical => "critical",
        }
    }
    pub fn code(&self) -> u8 {
        *self as u8
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArgDef {
    pub name: String,
    /// `string` (default), `number`, `identifier`, `filename`, `path`, ...
    pub ty: String,
    pub required: bool,
    /// Default rendered as text (Go `fmt.Sprintf("%v", default)`).
    pub default: Option<String>,
    pub basedir: String,
    pub deny: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FieldDef {
    pub name: String,
    pub ty: String,
    pub index: usize,
    pub transform: String,
    pub rest: bool,
}

/// One function from a YAML file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FunctionDef {
    pub name: String,
    /// Import (group) name = YAML file name without extension.
    pub import: String,
    /// Source file name (e.g. `system.yaml`).
    pub source_file: String,
    pub severity: Severity,
    pub description: String,
    /// `type:` (`shell`, `sql`, ...).
    pub kind: String,
    pub args: Vec<ArgDef>,
    pub command: String,
    pub query: String,
    pub connection: String,
    pub dbtype: String,
    pub method: String,
    pub parser: String,
    pub line_parser: String,
    pub delimiter: String,
    pub kv_separator: String,
    pub max_fields: usize,
    pub returns: String,
    pub fields: Vec<FieldDef>,
    /// Per-function timeout in seconds (0 = none).
    pub timeout_sec: u64,
    /// Run as this user (`su - user -c`), unix only.
    pub user: String,
    /// File-level `env:` section.
    pub env: Vec<(String, String)>,
}

/// Functions grouped by import name.
#[derive(Debug, Clone, Default)]
pub struct FunctionCatalog {
    groups: HashMap<String, HashMap<String, FunctionDef>>,
    /// Flat view: name → (group); last loaded wins.
    flat: HashMap<String, String>,
}

#[derive(Debug)]
pub struct CatalogError(pub String);

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CatalogError {}

fn strip_yaml_ext(name: &str) -> &str {
    let l = name.to_ascii_lowercase();
    if l.ends_with(".yaml") {
        &name[..name.len() - 5]
    } else if l.ends_with(".yml") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn ystr(m: &serde_yaml::Mapping, key: &str) -> String {
    m.get(key).map(crate::codec::yaml_scalar_text).unwrap_or_default()
}

fn ynum(m: &serde_yaml::Mapping, key: &str) -> u64 {
    match m.get(key) {
        Some(serde_yaml::Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)).unwrap_or(0),
        Some(serde_yaml::Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn ybool(m: &serde_yaml::Mapping, key: &str) -> bool {
    matches!(m.get(key), Some(serde_yaml::Value::Bool(true)))
}

impl FunctionCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load every `*.yaml` / `*.yml` under `dir` (recursive; the import name is the bare file name).
    pub fn load_dir(dir: &Path) -> Result<Self, CatalogError> {
        let mut files: Vec<PathBuf> = Vec::new();
        fn walk(p: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
            if p.is_file() {
                out.push(p.to_path_buf());
                return Ok(());
            }
            for e in std::fs::read_dir(p)? {
                let e = e?;
                let path = e.path();
                if e.file_type()?.is_dir() {
                    walk(&path, out)?;
                } else {
                    let l = path.to_string_lossy().to_ascii_lowercase();
                    if l.ends_with(".yaml") || l.ends_with(".yml") {
                        out.push(path);
                    }
                }
            }
            Ok(())
        }
        walk(dir, &mut files).map_err(|e| CatalogError(format!("{}: {}", dir.display(), e)))?;
        files.sort();
        let mut cat = FunctionCatalog::new();
        for f in files {
            let text = std::fs::read_to_string(&f).map_err(|e| CatalogError(format!("{}: {}", f.display(), e)))?;
            let base = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            cat.add_file(&base, &text).map_err(|e| CatalogError(format!("error loading {}: {}", f.display(), e)))?;
        }
        Ok(cat)
    }

    /// Build from in-memory files. The first element is the import name (a file name with a `.yaml`
    /// extension is accepted too). Files that fail to parse are skipped, like Go `LoadFromYamlContents`.
    pub fn from_files(files: Vec<(String, String)>) -> Self {
        let mut cat = FunctionCatalog::new();
        for (name, text) in files {
            let _ = cat.add_file(&name, &text);
        }
        cat
    }

    /// Parse one YAML file and register its functions under the file's import name.
    pub fn add_file(&mut self, file_name: &str, text: &str) -> Result<(), CatalogError> {
        if text.trim().is_empty() {
            return Ok(());
        }
        let group = strip_yaml_ext(file_name).to_string();
        let lower = file_name.to_ascii_lowercase();
        let (crit_file, warn_file) = (lower.starts_with("critical"), lower.starts_with("warning"));
        let doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| CatalogError(e.to_string()))?;
        let serde_yaml::Value::Mapping(top) = doc else {
            return Err(CatalogError("top level must be a mapping".into()));
        };
        let mut env = Vec::new();
        if let Some(serde_yaml::Value::Mapping(e)) = top.get("env") {
            for (k, v) in e {
                env.push((crate::codec::yaml_scalar_text(k), crate::codec::yaml_scalar_text(v)));
            }
        }
        for (k, v) in &top {
            let name = crate::codec::yaml_scalar_text(k);
            if name == "env" {
                continue;
            }
            let serde_yaml::Value::Mapping(m) = v else { continue };
            let mut def = FunctionDef {
                name: name.clone(),
                import: group.clone(),
                source_file: file_name.to_string(),
                description: ystr(m, "description"),
                kind: ystr(m, "type"),
                command: ystr(m, "command"),
                query: ystr(m, "query"),
                connection: ystr(m, "connection"),
                dbtype: ystr(m, "dbtype"),
                method: ystr(m, "method"),
                parser: ystr(m, "parser"),
                line_parser: ystr(m, "line_parser"),
                delimiter: ystr(m, "delimiter"),
                kv_separator: ystr(m, "kv_separator"),
                max_fields: ynum(m, "max_fields") as usize,
                returns: ystr(m, "returns"),
                timeout_sec: ynum(m, "timeout"),
                user: ystr(m, "user"),
                env: env.clone(),
                ..Default::default()
            };
            if !KNOWN_PARSERS.contains(&def.parser.as_str()) {
                return Err(CatalogError(format!(
                    "{file_name}:{name}: unknown parser '{}' (expected one of: {}; see crates/actionbook/src/catalog.rs::parse_output)",
                    def.parser,
                    KNOWN_PARSERS.iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ")
                )));
            }
            if !KNOWN_LINE_PARSERS.contains(&def.line_parser.as_str()) {
                return Err(CatalogError(format!(
                    "{file_name}:{name}: unknown line_parser '{}' (expected one of: {}; see crates/actionbook/src/catalog.rs::parse_output)",
                    def.line_parser,
                    KNOWN_LINE_PARSERS.iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ")
                )));
            }
            if !KNOWN_RETURNS.contains(&def.returns.as_str()) {
                return Err(CatalogError(format!(
                    "{file_name}:{name}: unknown returns '{}' (expected one of: {})",
                    def.returns,
                    KNOWN_RETURNS.iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ")
                )));
            }
            let raw_sev = ystr(m, "severity");
            def.severity = Severity::parse(&raw_sev).unwrap_or(Severity::Normal);
            if crit_file {
                def.severity = Severity::Critical;
            } else if warn_file && def.severity < Severity::Warning {
                def.severity = Severity::Warning;
            }
            if let Some(serde_yaml::Value::Sequence(args)) = m.get("args") {
                for a in args {
                    let serde_yaml::Value::Mapping(am) = a else { continue };
                    def.args.push(ArgDef {
                        name: ystr(am, "name"),
                        ty: ystr(am, "type"),
                        required: ybool(am, "required"),
                        default: am.get("default").filter(|d| !d.is_null()).map(crate::codec::yaml_scalar_text),
                        basedir: ystr(am, "basedir"),
                        deny: ystr(am, "deny"),
                    });
                }
            }
            if let Some(serde_yaml::Value::Sequence(fields)) = m.get("fields") {
                for f in fields {
                    let serde_yaml::Value::Mapping(fm) = f else { continue };
                    def.fields.push(FieldDef {
                        name: ystr(fm, "name"),
                        ty: ystr(fm, "type"),
                        index: ynum(fm, "index") as usize,
                        transform: ystr(fm, "transform"),
                        rest: ybool(fm, "rest"),
                    });
                }
            }
            let entry = self.groups.entry(group.clone()).or_default();
            if let Some(prev) = entry.get(&name) {
                def.severity = def.severity.max(prev.severity);
                let min_req =
                    prev.args.iter().filter(|a| a.required).count().min(def.args.iter().filter(|a| a.required).count());
                if prev.args.len() > def.args.len() {
                    def.args = prev.args.clone();
                }
                for (idx, a) in def.args.iter_mut().enumerate() {
                    if idx >= min_req {
                        a.required = false;
                    }
                }
            }
            entry.insert(name.clone(), def);
            self.flat.insert(name, group.clone());
        }
        Ok(())
    }

    /// Flat lookup by function name (last loaded wins).
    pub fn get(&self, name: &str) -> Option<&FunctionDef> {
        let g = self.flat.get(name)?;
        self.groups.get(g)?.get(name)
    }

    /// Look a function up in the given import groups (sorted, first match).
    pub fn resolve(&self, name: &str, imports: &[String]) -> Option<&FunctionDef> {
        if imports.len() <= 1 {
            return imports.first().and_then(|g| self.groups.get(g).and_then(|m| m.get(name)));
        }
        let mut best: Option<(&str, &FunctionDef)> = None;
        for g in imports {
            if let Some(d) = self.groups.get(g).and_then(|m| m.get(name)) {
                if best.is_none_or(|(bg, _)| g.as_str() < bg) {
                    best = Some((g.as_str(), d));
                }
            }
        }
        best.map(|(_, d)| d)
    }

    pub fn has_group(&self, group: &str) -> bool {
        self.groups.contains_key(group)
    }

    /// Every function (unordered).
    pub fn functions(&self) -> impl Iterator<Item = &FunctionDef> {
        self.groups.values().flat_map(|m| m.values())
    }

    pub fn len(&self) -> usize {
        self.groups.values().map(|m| m.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Argument sanitizing and substitution
// ---------------------------------------------------------------------------------------------

fn plain_number(s: &str) -> bool {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$").expect("valid regex")).is_match(s)
}

fn check_deny(value: &str, deny: &str) -> Result<(), String> {
    if deny.is_empty() {
        return Ok(());
    }
    let lower = value.to_lowercase();
    let segs: Vec<&str> = lower.split(['/', '\\']).collect();
    for kw in deny.split(',').map(str::trim).filter(|k| !k.is_empty()) {
        let k = kw.to_lowercase();
        if segs.iter().any(|s| *s == k) {
            return Err(format!("value '{}' contains denied keyword '{}'", value, kw));
        }
    }
    Ok(())
}

pub(crate) fn shell_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '`' | '$' | '"' | '|' | ';' | '&' | '(' | ')' | '<' | '>' | '\n' | '{' | '}' | '\'') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn clean_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn sanitize_arg(value: &str, ty: &str, basedir: &str, deny: &str) -> Result<String, String> {
    match ty.to_ascii_lowercase().as_str() {
        "number" => {
            if !plain_number(value) {
                return Err(format!("invalid number value: {} (a number arg takes an unsigned number)", value));
            }
            Ok(value.to_string())
        }
        // Stricter than the Go original (which escapes bool like a string): only real booleans.
        "bool" => match value.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok("true".into()),
            "false" | "0" | "no" => Ok("false".into()),
            _ => Err(format!("invalid bool value: {} (use true or false)", value)),
        },
        "identifier" => {
            if !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
                return Err(format!("invalid identifier value: {}", value));
            }
            Ok(value.to_string())
        }
        "filename" => {
            if value.contains('/') || value.contains('\\') || value.contains("..") {
                return Err(format!("invalid filename (path traversal detected): {}", value));
            }
            check_deny(value, deny)?;
            Ok(shell_escape(value))
        }
        "path" => {
            if value.contains("..") {
                return Err(format!("invalid path (parent traversal detected): {}", value));
            }
            check_deny(value, deny)?;
            if !basedir.is_empty() {
                let cwd = std::env::current_dir().unwrap_or_default();
                let v = Path::new(value);
                let abs = clean_path(&if v.is_absolute() { v.to_path_buf() } else { cwd.join(v) });
                let matched = basedir.split(',').map(str::trim).filter(|b| !b.is_empty()).any(|bd| {
                    let base = clean_path(&cwd.join(bd));
                    abs == base || abs.starts_with(&base)
                });
                if !matched {
                    return Err(format!("path '{}' is outside allowed basedirs '{}'", value, basedir));
                }
            }
            Ok(shell_escape(value))
        }
        _ => {
            check_deny(value, deny)?;
            Ok(shell_escape(value))
        }
    }
}

/// Replace `{{arg}}` placeholders; a rejected argument is an error (never an empty substitution).
pub(crate) fn substitute_args(template: &str, defs: &[ArgDef], args: &[Value]) -> Result<String, String> {
    let mut out = template.to_string();
    for (i, d) in defs.iter().enumerate() {
        let mut value = match args.get(i) {
            Some(a) if !a.is_none() => a.as_string(),
            _ => d.default.clone().unwrap_or_default(),
        };
        if !value.is_empty() {
            value = sanitize_arg(&value, &d.ty, &d.basedir, &d.deny)
                .map_err(|e| format!("arg '{}' rejected: {}", d.name, e))?;
        }
        out = out.replace(&format!("{{{{{}}}}}", d.name), &value);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Output parsing
// ---------------------------------------------------------------------------------------------

fn parse_go_float(s: &str) -> f64 {
    crate::value::parse_go_float(s).unwrap_or(0.0)
}

fn apply_transform(mut n: f64, transform: &str) -> f64 {
    let parts: Vec<&str> = transform.split_whitespace().collect();
    let mut i = 0;
    while i + 1 < parts.len() {
        if let Ok(v) = parts[i + 1].parse::<f64>() {
            match parts[i] {
                "/" if v != 0.0 => n /= v,
                "*" => n *= v,
                "+" => n += v,
                "-" => n -= v,
                _ => {}
            }
        }
        i += 2;
    }
    n
}

fn field_value(value: &str, f: &FieldDef) -> Value {
    match f.ty.as_str() {
        "number" => {
            let mut n = parse_go_float(value);
            if !f.transform.is_empty() {
                n = apply_transform(n, &f.transform);
            }
            Value::Number(n)
        }
        "bool" => Value::Bool(matches!(value, "true" | "1" | "yes")),
        _ => Value::str(value),
    }
}

fn fields_to_struct(parts: &[String], fields: &[FieldDef]) -> Value {
    // Go builds this from a map, so keys come out sorted by name.
    let mut pairs: Vec<(String, Value)> = fields
        .iter()
        .map(|f| (f.name.clone(), parts.get(f.index).map(|p| field_value(p, f)).unwrap_or(Value::Null)))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs.dedup_by(|a, b| a.0 == b.0);
    Value::Struct(Struct::from_pairs(pairs))
}

fn split_space_n(s: &str, n: usize) -> Vec<String> {
    if n == 0 {
        return s.split_whitespace().map(str::to_string).collect();
    }
    let mut rest = s.trim();
    let mut out = Vec::new();
    while !rest.is_empty() && out.len() < n - 1 {
        let Some(i) = rest.find(char::is_whitespace) else { break };
        out.push(rest[..i].to_string());
        rest = rest[i..].trim_start();
    }
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
    out
}

fn effective_max_fields(def: &FunctionDef) -> usize {
    if def.max_fields > 0 {
        def.max_fields
    } else {
        def.fields.iter().filter(|f| f.rest).map(|f| f.index + 1).max().unwrap_or(0)
    }
}

fn split_delim_n(s: &str, delim: &str, max_fields: usize) -> Vec<String> {
    if max_fields > 0 {
        s.splitn(max_fields, delim).map(|p| p.trim().to_string()).collect()
    } else {
        s.split(delim).map(|p| p.trim().to_string()).collect()
    }
}

/// Convert command output to a value per `parser` / `returns` (Go `parseOutput`).
pub(crate) fn parse_output(output: &str, def: &FunctionDef) -> Value {
    if output.is_empty() {
        return match def.returns.as_str() {
            "array" => Value::array(vec![]),
            "struct" => Value::empty_struct(),
            "number" => Value::Number(0.0),
            "bool" => Value::Bool(false),
            _ => Value::str(""),
        };
    }
    let max_fields = effective_max_fields(def);
    match def.parser.as_str() {
        "single_value" => {
            let o = output.trim();
            match def.returns.as_str() {
                "number" => Value::Number(parse_go_float(o)),
                "bool" => Value::Bool(matches!(o, "true" | "1" | "yes")),
                _ => Value::str(o),
            }
        }
        "space_separated" => fields_to_struct(&split_space_n(output, max_fields), &def.fields),
        "delimiter_separated" => {
            let delim = if def.delimiter.is_empty() { "|" } else { def.delimiter.as_str() };
            if def.returns == "array" {
                let rows = output
                    .split('\n')
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|l| fields_to_struct(&split_delim_n(l, delim, max_fields), &def.fields))
                    .collect();
                Value::array(rows)
            } else {
                fields_to_struct(&split_delim_n(output.trim(), delim, max_fields), &def.fields)
            }
        }
        "kv_lines" => {
            let sep = if def.kv_separator.is_empty() { "=" } else { def.kv_separator.as_str() };
            let mut pairs: Vec<(String, Value)> = Vec::new();
            for line in output.split('\n') {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let Some((raw_k, raw_v)) = line.split_once(sep) else { continue };
                let (k, v) = (raw_k.trim(), raw_v.trim());
                if k.is_empty() {
                    continue;
                }
                let val = match def.fields.iter().find(|f| f.name == k) {
                    Some(f) => field_value(v, f),
                    None => Value::str(v),
                };
                if let Some(existing) = pairs.iter_mut().find(|(ek, _)| ek == k) {
                    existing.1 = val;
                } else {
                    pairs.push((k.to_string(), val));
                }
            }
            Value::Struct(Struct::from_pairs(pairs))
        }
        "json" => match def.returns.as_str() {
            "struct" => match crate::codec::json_parse(output.trim()) {
                s @ Value::Struct(_) => s,
                _ => Value::empty_struct(),
            },
            "array" => match crate::codec::json_parse(output.trim()) {
                a @ Value::Array(_) => a,
                _ => Value::array(vec![]),
            },
            _ => Value::str(output),
        },
        "line_separated" => {
            let mut out = Vec::new();
            for line in output.split('\n') {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let sep = match def.line_parser.as_str() {
                    "colon_separated" => Some(":"),
                    "equals_separated" => Some("="),
                    _ => None,
                };
                out.push(if def.fields.is_empty() {
                    Value::str(line)
                } else if def.line_parser == "space_separated" {
                    fields_to_struct(&split_space_n(line, max_fields), &def.fields)
                } else if let Some(sep) = sep {
                    let parts: Vec<String> = line.splitn(2, sep).map(str::to_string).collect();
                    fields_to_struct(&parts, &def.fields)
                } else {
                    Value::str(line)
                });
            }
            Value::array(out)
        }
        _ => Value::str(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
env:
  FOO: bar
get_x:
  description: "x"
  type: shell
  args:
    - name: path
      type: path
      required: true
      basedir: "/var/log,/tmp"
    - name: n
      type: number
      default: 10
  command: echo {{path}} {{n}}
  parser: single_value
  returns: string
  timeout: 5
kill_it:
  type: shell
  severity: warning
  command: "true"
"#;

    #[test]
    fn loads_yaml_and_severity() {
        let c = FunctionCatalog::from_files(vec![
            ("proc.yaml".into(), YAML.into()),
            ("critical_ops".into(), "boom:\n  type: shell\n  command: x\n".into()),
            ("warning_ops".into(), "w:\n  type: shell\n  command: x\n".into()),
        ]);
        let d = c.get("get_x").unwrap();
        assert_eq!(d.import, "proc");
        assert_eq!(d.severity, Severity::Normal);
        assert_eq!(d.args[1].default.as_deref(), Some("10"));
        assert_eq!(d.env, vec![("FOO".into(), "bar".into())]);
        assert_eq!(d.timeout_sec, 5);
        assert_eq!(c.get("kill_it").unwrap().severity, Severity::Warning);
        assert_eq!(c.get("boom").unwrap().severity, Severity::Critical);
        assert_eq!(c.get("w").unwrap().severity, Severity::Warning);
        assert!(c.resolve("get_x", &["proc".into()]).is_some());
        assert!(c.resolve("get_x", &["other".into()]).is_none());
        assert_eq!(Severity::parse("Warning"), Some(Severity::Warning));
        assert_eq!(Severity::parse("normal"), Some(Severity::Normal));
        for other in ["info", "low", "medium", "high", "none"] {
            assert_eq!(Severity::parse(other), None, "{other} is not a severity");
        }
        assert_eq!(Severity::parse("bogus"), None);
        assert_eq!(Severity::Critical.code(), 4);
    }

    #[test]
    fn sanitizes_arguments() {
        assert!(sanitize_arg("-1", "number", "", "").is_err());
        assert_eq!(sanitize_arg("1e5", "number", "", "").unwrap(), "1e5");
        assert!(sanitize_arg("a b", "identifier", "", "").is_err());
        assert!(sanitize_arg("../x", "filename", "", "").is_err());
        assert!(sanitize_arg("/etc/shadow", "path", "", "shadow").is_err());
        assert!(sanitize_arg("/etc/hosts", "path", "/var/log", "").is_err());
        assert!(sanitize_arg("vgent.conf", "path", "/var/log", "").is_err());
        assert!(sanitize_arg(r"C:\Windows\shadow", "path", "", "shadow").is_err());
        assert!(sanitize_arg("/var/log/x", "path", "/var/log", "").is_ok());
        assert_eq!(sanitize_arg("a;b $(x)", "string", "", "").unwrap(), "a\\;b \\$\\(x\\)");
        let c = FunctionCatalog::from_files(vec![("p".into(), YAML.into())]);
        let d = c.get("get_x").unwrap();
        assert_eq!(substitute_args(&d.command, &d.args, &[Value::str("/tmp/a")]).unwrap(), "echo /tmp/a 10");
        assert!(substitute_args(&d.command, &d.args, &[Value::str("/etc")]).is_err());
    }

    #[test]
    fn parses_outputs() {
        let mut d = FunctionDef { parser: "single_value".into(), returns: "number".into(), ..Default::default() };
        assert_eq!(parse_output(" 42 \n", &d).as_number(), 42.0);
        d.returns = "array".into();
        assert!(parse_output("", &d).is_array());
        d.parser = "line_separated".into();
        assert_eq!(parse_output("a\n\nb\n", &d).len(), 2);
        d.line_parser = "space_separated".into();
        d.max_fields = 2;
        d.fields = vec![
            FieldDef { name: "pid".into(), ty: "number".into(), index: 0, transform: String::new(), rest: false },
            FieldDef { name: "cmd".into(), ty: "string".into(), index: 1, transform: String::new(), rest: false },
        ];
        let v = parse_output("1 /bin/sh -c x\n2 y", &d);
        assert_eq!(v.get_index(0).get_field("cmd").as_string(), "/bin/sh -c x");
        d.max_fields = 0;
        d.fields[1].rest = true;
        let v_rest = parse_output("1 /bin/sh -c x\n2 y", &d);
        assert_eq!(v_rest.get_index(0).get_field("cmd").as_string(), "/bin/sh -c x");
        d.line_parser = "equals_separated".into();
        assert_eq!(parse_output("1=a=b", &d).get_index(0).get_field("cmd").as_string(), "a=b");
        let s = FunctionDef {
            parser: "space_separated".into(),
            fields: vec![FieldDef {
                name: "kb".into(),
                ty: "number".into(),
                index: 1,
                transform: "/ 1024".into(),
                rest: false,
            }],
            ..Default::default()
        };
        assert_eq!(parse_output("x 2048", &s).get_field("kb").as_number(), 2.0);
        let delim = FunctionDef {
            parser: "delimiter_separated".into(),
            delimiter: "|".into(),
            returns: "struct".into(),
            fields: vec![
                FieldDef { name: "subject".into(), ty: "string".into(), index: 0, ..Default::default() },
                FieldDef { name: "days".into(), ty: "number".into(), index: 1, ..Default::default() },
            ],
            ..Default::default()
        };
        let dv = parse_output("CN=localhost|365", &delim);
        assert_eq!(dv.get_field("subject").as_string(), "CN=localhost");
        assert_eq!(dv.get_field("days").as_number(), 365.0);
        let kv = FunctionDef {
            parser: "kv_lines".into(),
            kv_separator: "=".into(),
            returns: "struct".into(),
            fields: vec![FieldDef { name: "cores".into(), ty: "number".into(), ..Default::default() }],
            ..Default::default()
        };
        let kv_out = parse_output("model=ARM64\ncores=10\n", &kv);
        assert_eq!(kv_out.get_field("model").as_string(), "ARM64");
        assert_eq!(kv_out.get_field("cores").as_number(), 10.0);
        let raw = FunctionDef { parser: "json".into(), ..Default::default() };
        assert_eq!(parse_output("{}", &raw).as_string(), "{}");
        let js = FunctionDef { parser: "json".into(), returns: "struct".into(), ..Default::default() };
        assert_eq!(parse_output(r#"{"queues": 3}"#, &js).get_field("queues").as_number(), 3.0);
    }

    #[test]
    fn rejects_unknown_parser_line_parser_and_returns() {
        let mut cat = FunctionCatalog::new();
        let bad_parser = "f:\n  type: shell\n  command: echo hi\n  parser: custom\n  returns: struct\n";
        let err = cat.add_file("sys", bad_parser).unwrap_err().0;
        assert!(err.contains("unknown parser 'custom'") && err.contains("parse_output"), "{err}");

        let bad_lp = "f:\n  type: shell\n  command: echo hi\n  parser: line_separated\n  line_parser: csv\n";
        let err = cat.add_file("sys", bad_lp).unwrap_err().0;
        assert!(err.contains("unknown line_parser 'csv'"), "{err}");

        let bad_ret = "f:\n  type: shell\n  command: echo hi\n  parser: single_value\n  returns: integer\n";
        let err = cat.add_file("sys", bad_ret).unwrap_err().0;
        assert!(err.contains("unknown returns 'integer'"), "{err}");
    }
}
