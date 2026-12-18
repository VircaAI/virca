// SPDX-License-Identifier: AGPL-3.0-only

//! Page output functions (pure; ported from ctrlbay `page.functions`):
//!
//! ```text
//! table(rows, opts?)        GFM table
//! chart(kind, rows, opts?)  ```chart + JSON
//! value(v, opts?)           ```value + JSON (number card)
//! callout(level, content)   GFM alert > [!NOTE] …
//! fmt(v, spec)              formatted text
//! md_escape(v)              data -> Markdown text
//! ```

use indexmap::IndexMap;
use serde_json::{json, Map, Value as J};

use super::md::{self, jnum};
use super::Tz;
use crate::Value;

/// (name, min args, max args, args, returns, description) of every page function.
pub const FUNCTIONS: &[(&str, usize, usize, &str, &str, &str)] = &[
    ("table", 1, 2, "rows: array|struct, opts?: struct", "fragment", "Markdown table from rows (array of structs, or a struct as key/value). opts: columns \"key:fmt=Label, …\", sort \"key [asc|desc]\", limit (max 1000)"),
    ("chart", 2, 3, "kind: string, rows: array|struct, opts?: struct", "fragment", "Chart block (```chart JSON) from rows. kind: line area bar pie number scatter treemap status. opts: x, y (column or array), series, title, unit, height, stack, keep"),
    ("value", 1, 2, "v: any, opts?: struct", "fragment", "Number card block (```value JSON). opts: label, fmt, delta, column (first row of an array)"),
    ("callout", 2, 2, "level: string, content: any", "fragment", "Alert block: info | warn | error; content is Markdown (an array is joined as paragraphs)"),
    ("fmt", 2, 2, "v: any, spec: string", "string", "Format a value: num0 num1 num2 pct0 pct1 bytes dur date datetime ago"),
    ("md_escape", 1, 1, "v: any", "string", "Escape a data value for markdown (fragments pass through)"),
];

pub const MAX_TABLE_ROWS: usize = 1000;
pub const MAX_POINTS: usize = 500;
const KINDS: &[&str] = &["line", "area", "bar", "pie", "number", "scatter", "treemap", "status"];
const SERIES_CANDIDATES: &[&str] = &["oname", "instance", "pod", "node", "host", "name"];
pub const FMT_SPECS: &[&str] = &["num0", "num1", "num2", "pct0", "pct1", "bytes", "dur", "date", "datetime", "ago"];

type Row = IndexMap<String, Value>;

/// Runs one page function; None when `name` is not one.
pub fn call(name: &str, args: &[Value], tz: Tz, now_ms: i64) -> Option<Result<Value, String>> {
    let a = |k: usize| args.get(k).cloned().unwrap_or_default();
    let f = Fmt { tz, now_ms };
    Some(match name {
        "table" => table(&f, &a(0), &a(1)).map(md::of),
        "chart" => chart(&md::plain(&a(0)), &a(1), &a(2)).map(md::of),
        "value" => value_card(&f, &a(0), &a(1)).map(md::of),
        "callout" => callout(&md::plain(&a(0)), &a(1)).map(md::of),
        "fmt" => f.format(&a(0), &md::plain(&a(1))).map(Value::str),
        "md_escape" => {
            let v = a(0);
            Ok(if md::text(&v).is_some() { v } else { Value::str(md::escape(&md::plain(&v))) })
        }
        _ => return None,
    })
}

fn opt(opts: &Value, key: &str) -> Option<Value> {
    match opts {
        Value::Struct(s) => s.get(key).filter(|v| !v.is_null()),
        _ => None,
    }
}

fn opt_str(opts: &Value, key: &str) -> Option<String> {
    opt(opts, key).map(|v| v.as_string())
}

fn opt_num(opts: &Value, key: &str, def: f64) -> f64 {
    opt(opts, key).map(|v| v.as_number()).unwrap_or(def)
}

/// The rows argument of table and chart: an array of rows (structs), or a struct (key/value rows by key name).
fn rows_of(func: &str, v: &Value) -> Result<Vec<Row>, String> {
    match v {
        Value::Null => Ok(vec![]),
        Value::Struct(s) => {
            if md::text(v).is_some() {
                return Err(format!("{func}: rows must be an array or a struct, not a markdown fragment"));
            }
            let mut e = s.entries();
            e.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(e.into_iter()
                .map(|(k, v)| IndexMap::from([("key".to_string(), Value::str(k)), ("value".to_string(), v)]))
                .collect())
        }
        Value::Array(a) => Ok(a
            .items()
            .into_iter()
            .map(|r| match r {
                Value::Struct(s) => s.entries().into_iter().collect(),
                other => IndexMap::from([("value".to_string(), other)]),
            })
            .collect()),
        _ => Err(format!("{func}: rows must be an array or a struct")),
    }
}

// ---- fmt -------------------------------------------------------------------------------------

pub(crate) struct Fmt {
    pub tz: Tz,
    pub now_ms: i64,
}

fn check_spec(func: &str, spec: &str) -> Result<(), String> {
    if FMT_SPECS.contains(&spec) {
        Ok(())
    } else {
        Err(format!("{func}: unknown format \"{spec}\" ({})", FMT_SPECS.join(" ")))
    }
}

/// Numeric formats are right-aligned in tables.
fn numeric(f: Option<&str>) -> bool {
    f.is_some_and(|f| f.starts_with("num") || f.starts_with("pct") || f == "bytes" || f == "dur")
}

fn decimal(d: f64, places: usize, grouping: bool) -> String {
    let s = format!("{d:.places$}");
    if !grouping {
        return s;
    }
    let (sign, body) = s.strip_prefix('-').map(|b| ("-", b)).unwrap_or(("", s.as_str()));
    let (int, frac) = body.split_once('.').map(|(i, f)| (i, Some(f))).unwrap_or((body, None));
    let mut g = String::new();
    for (k, ch) in int.chars().enumerate() {
        if k > 0 && (int.len() - k) % 3 == 0 {
            g.push(',');
        }
        g.push(ch);
    }
    match frac {
        Some(f) => format!("{sign}{g}.{f}"),
        None => format!("{sign}{g}"),
    }
}

impl Fmt {
    pub fn format(&self, v: &Value, spec: &str) -> Result<String, String> {
        check_spec("fmt", spec)?;
        if v.is_null() {
            return Ok(String::new());
        }
        let d = match v {
            Value::Number(n) => *n,
            _ if matches!(spec, "date" | "datetime" | "ago") => {
                let s = v.as_string();
                match s.trim().parse::<f64>() {
                    Ok(n) => n,
                    Err(_) => return Ok(s),
                }
            }
            _ => v.as_number(),
        };
        Ok(match spec {
            "num0" => decimal(d, 0, true),
            "num1" => decimal(d, 1, true),
            "num2" => decimal(d, 2, true),
            "pct0" => decimal(d, 0, false) + "%",
            "pct1" => decimal(d, 1, false) + "%",
            "bytes" => bytes(d),
            "dur" => duration(d),
            "date" => self.time(d, "%Y-%m-%d"),
            "datetime" => self.time(d, "%Y-%m-%d %H:%M"),
            _ => self.ago(d),
        })
    }

    /// Epoch ms (below 1e11 it is taken as seconds), in the page time zone.
    fn time(&self, t: f64, pattern: &str) -> String {
        let ms = if t.abs() < 1e11 { t * 1000.0 } else { t } as i64;
        self.tz.format(ms, pattern)
    }

    fn ago(&self, t: f64) -> String {
        let ms = if t.abs() < 1e11 { t * 1000.0 } else { t } as i64;
        let diff = (self.now_ms - ms) / 1000;
        match diff {
            d if d < 0 => self.time(t, "%Y-%m-%d %H:%M"),
            d if d < 60 => "just now".into(),
            d if d < 3600 => format!("{} min ago", d / 60),
            d if d < 86400 => format!("{} h ago", d / 3600),
            d => format!("{} d ago", d / 86400),
        }
    }
}

fn bytes(mut d: f64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut u = 0;
    let mut a = d.abs();
    while a >= 1024.0 && u < UNITS.len() - 1 {
        a /= 1024.0;
        d /= 1024.0;
        u += 1;
    }
    format!("{} {}", decimal(d, if u == 0 { 0 } else { 1 }, false), UNITS[u])
}

fn duration(ms: f64) -> String {
    if ms.abs() < 1000.0 {
        return format!("{} ms", decimal(ms, 0, false));
    }
    let s = ms / 1000.0;
    if s < 60.0 {
        return format!("{} s", decimal(s, 1, false));
    }
    let sec = s.round() as i64;
    if sec < 3600 {
        format!("{}m {}s", sec / 60, sec % 60)
    } else if sec < 86400 {
        format!("{}h {}m", sec / 3600, sec % 3600 / 60)
    } else {
        format!("{}d {}h", sec / 86400, sec % 86400 / 3600)
    }
}

// ---- table -----------------------------------------------------------------------------------

struct Column {
    key: String,
    fmt: Option<String>,
    label: String,
}

fn table(f: &Fmt, rows_v: &Value, opts: &Value) -> Result<String, String> {
    let mut rows = rows_of("table", rows_v)?;
    let cols = columns(opts, &rows, rows_v.is_struct())?;
    if let Some(sort) = opt_str(opts, "sort").filter(|s| !s.trim().is_empty()) {
        sort_rows(&mut rows, &sort);
    }
    let limit = opt_num(opts, "limit", MAX_TABLE_ROWS as f64).clamp(0.0, MAX_TABLE_ROWS as f64) as usize;
    if cols.is_empty() {
        return Ok("_(no data)_\n".into());
    }
    let mut sb = String::from("|");
    for c in &cols {
        sb.push_str(&format!(" {} |", md::escape(&c.label)));
    }
    sb.push_str("\n|");
    for c in &cols {
        sb.push_str(if numeric(c.fmt.as_deref()) { "---:|" } else { "---|" });
    }
    sb.push('\n');
    let shown = limit.min(rows.len());
    for r in rows.iter().take(shown) {
        sb.push('|');
        for c in &cols {
            let v = r.get(&c.key).cloned().unwrap_or_default();
            let cell = match &c.fmt {
                None => md::escape(&md::plain(&v)),
                Some(spec) => md::escape(&f.format(&v, spec)?),
            };
            sb.push_str(&format!(" {cell} |"));
        }
        sb.push('\n');
    }
    if rows.is_empty() {
        sb.push_str(&format!("| _(no rows)_ |{}\n", " |".repeat(cols.len().saturating_sub(1))));
    }
    if rows.len() > shown {
        sb.push_str(&format!("\n_{shown} of {} rows_\n", rows.len()));
    }
    Ok(sb)
}

fn columns(opts: &Value, rows: &[Row], from_struct: bool) -> Result<Vec<Column>, String> {
    let parts: Vec<String> = match opt(opts, "columns") {
        Some(Value::String(s)) => s.split(',').filter(|p| !p.trim().is_empty()).map(|p| p.trim().to_string()).collect(),
        Some(Value::Array(a)) => a.items().iter().map(|p| p.as_string().trim().to_string()).collect(),
        _ => vec![],
    };
    if !parts.is_empty() {
        let mut cols = Vec::new();
        for p in parts {
            let (rest, label) = match p.find('=') {
                Some(eq) => (p[..eq].trim().to_string(), Some(p[eq + 1..].trim().to_string())),
                None => (p.clone(), None),
            };
            let (key, fmt) = match rest.find(':') {
                Some(c) => {
                    let spec = rest[c + 1..].trim().to_string();
                    check_spec("table", &spec)?;
                    (rest[..c].trim().to_string(), Some(spec))
                }
                None => (rest, None),
            };
            let label = label.filter(|l| !l.is_empty()).unwrap_or_else(|| key.clone());
            cols.push(Column { key, fmt, label });
        }
        return Ok(cols);
    }
    if from_struct {
        return Ok(["key", "value"]
            .iter()
            .map(|k| Column { key: k.to_string(), fmt: None, label: k.to_string() })
            .collect());
    }
    // Union of the keys of the first 20 rows (each row's keys by name), at most 30 columns.
    let mut keys: Vec<String> = Vec::new();
    for r in rows.iter().take(20) {
        let mut ks: Vec<&String> = r.keys().collect();
        ks.sort();
        for k in ks {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
    }
    Ok(keys.into_iter().take(30).map(|k| Column { label: k.clone(), key: k, fmt: None }).collect())
}

fn sort_rows(rows: &mut [Row], sort: &str) {
    let p: Vec<&str> = sort.split_whitespace().collect();
    let key = p[0].to_string();
    let desc = p.get(1).is_some_and(|d| d.eq_ignore_ascii_case("desc"));
    rows.sort_by(|a, b| {
        let o = compare(a.get(&key), b.get(&key));
        if desc {
            o.reverse()
        } else {
            o
        }
    });
}

fn compare(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    let an = a.is_none_or(Value::is_null);
    let bn = b.is_none_or(Value::is_null);
    match (an, bn) {
        (true, true) => return std::cmp::Ordering::Equal,
        (true, false) => return std::cmp::Ordering::Less,
        (false, true) => return std::cmp::Ordering::Greater,
        _ => {}
    }
    match (a.unwrap(), b.unwrap()) {
        (Value::Number(x), Value::Number(y)) => x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal),
        (x, y) => x.as_string().cmp(&y.as_string()),
    }
}

// ---- chart -----------------------------------------------------------------------------------

fn chart(kind: &str, rows_v: &Value, opts: &Value) -> Result<String, String> {
    if !KINDS.contains(&kind) {
        return Err(format!("chart: kind must be one of {}: {kind}", KINDS.join("|")));
    }
    let category = kind == "bar" || kind == "pie";
    let rows = rows_of("chart", rows_v)?;
    let mut spec = Map::new();
    spec.insert("v".into(), json!(1));
    spec.insert("type".into(), json!(kind));
    spec.insert("title".into(), opt_str(opts, "title").map(J::String).unwrap_or(J::Null));
    spec.insert("unit".into(), opt_str(opts, "unit").map(J::String).unwrap_or(J::Null));
    if matches!(opts, Value::Struct(s) if s.contains("height")) {
        spec.insert("height".into(), jnum(opt_num(opts, "height", 200.0)));
    }
    if opt(opts, "stack").is_some_and(|v| v.as_bool()) {
        spec.insert("stack".into(), J::Bool(true));
    }
    if kind == "scatter" || kind == "treemap" {
        return shapes(kind, &rows, opts, spec);
    }
    // status: which value is good, and thinning that keeps the worst point.
    let mut thin = opt_str(opts, "keep");
    if kind == "status" {
        let zero_good = opt_str(opts, "good").as_deref() == Some("zero");
        spec.insert("good".into(), json!(if zero_good { "zero" } else { "nonzero" }));
        thin = Some(if zero_good { "max" } else { "min" }.into());
    }
    let x_key = match opt_str(opts, "x") {
        Some(x) => x,
        None if rows_v.is_struct() => "key".into(),
        None if category => return Err(format!("chart: opts.x (label column) is required for {kind}")),
        None => "time".into(),
    };
    let y_keys: Vec<String> = match opt(opts, "y") {
        Some(Value::Array(a)) => a.items().iter().map(Value::as_string).collect(),
        Some(y) => vec![y.as_string()],
        None => vec!["value".into()],
    };
    let mut series_key = opt_str(opts, "series");
    if series_key.is_none() && !rows_v.is_struct() {
        series_key = auto_series(&rows);
    }
    let mut series: IndexMap<String, Vec<J>> = IndexMap::new();
    for r in &rows {
        let xv = r.get(&x_key).cloned().unwrap_or_default();
        let x = if category { J::String(md::plain(&xv)) } else { x_value(&xv) };
        let sid = series_key.as_ref().map(|k| md::plain(&r.get(k).cloned().unwrap_or_default()));
        for yk in &y_keys {
            let Some(yv) = r.get(yk).filter(|v| !v.is_null()) else { continue };
            let id = match &sid {
                None => yk.clone(),
                Some(s) if y_keys.len() > 1 => format!("{s}::{yk}"),
                Some(s) => s.clone(),
            };
            series.entry(id).or_default().push(J::Array(vec![x.clone(), jnum(yv.as_number())]));
        }
    }
    let out: Vec<J> = series
        .into_iter()
        .map(|(id, pts)| {
            let pts = if category { pts } else { downsample(pts, thin.as_deref()) };
            json!({"id": id, "points": pts})
        })
        .collect();
    spec.insert("series".into(), J::Array(out));
    Ok(format!("```chart\n{}\n```\n", md::json(&J::Object(spec))))
}

/// scatter and treemap: one row is one point; not thinned, at most MAX_POINTS per series.
fn shapes(kind: &str, rows: &[Row], opts: &Value, mut spec: Map<String, J>) -> Result<String, String> {
    let scatter = kind == "scatter";
    let x_key = opt_str(opts, "x").ok_or_else(|| {
        format!("chart: opts.x is required for {kind}{}", if scatter { "" } else { " (the label column)" })
    })?;
    let y_key = opt_str(opts, "y").unwrap_or_else(|| "value".into());
    let label_key = if scatter { opt_str(opts, "label") } else { Some(x_key.clone()) };
    let extra_key = opt_str(opts, if scatter { "size" } else { "color" });
    let series_key = opt_str(opts, "series");
    let s = |k: &str| opt_str(opts, k).map(J::String).unwrap_or(J::Null);
    if scatter {
        spec.insert("xTitle".into(), s("x_title"));
        spec.insert("yTitle".into(), s("y_title"));
        spec.insert("xUnit".into(), s("x_unit"));
        spec.insert("marksX".into(), marks(opts, "marks_x"));
        spec.insert("marksY".into(), marks(opts, "marks_y"));
    } else if let Some(Value::Array(a)) = opt(opts, "levels") {
        let levels: Vec<J> = a.items().iter().filter(|v| v.is_number()).map(|v| jnum(v.as_number())).collect();
        if !levels.is_empty() {
            spec.insert("levels".into(), J::Array(levels));
        }
    }
    let mut series: IndexMap<String, Vec<J>> = IndexMap::new();
    for r in rows {
        let (Some(yv), Some(xv)) = (r.get(&y_key).filter(|v| !v.is_null()), r.get(&x_key).filter(|v| !v.is_null()))
        else {
            continue;
        };
        let id = match &series_key {
            None => y_key.clone(),
            Some(k) => md::plain(&r.get(k).cloned().unwrap_or_default()),
        };
        let pts = series.entry(id).or_default();
        if pts.len() >= MAX_POINTS {
            continue;
        }
        let extra = extra_key
            .as_ref()
            .and_then(|k| r.get(k))
            .filter(|v| !v.is_null())
            .map(|v| jnum(v.as_number()))
            .unwrap_or(J::Null);
        let label =
            label_key.as_ref().map(|k| J::String(md::plain(&r.get(k).cloned().unwrap_or_default()))).unwrap_or(J::Null);
        pts.push(if scatter {
            J::Array(vec![jnum(xv.as_number()), jnum(yv.as_number()), label, extra])
        } else {
            J::Array(vec![label, jnum(yv.as_number()), extra])
        });
    }
    let out: Vec<J> = series.into_iter().map(|(id, pts)| json!({"id": id, "points": pts})).collect();
    spec.insert("series".into(), J::Array(out));
    Ok(format!("```chart\n{}\n```\n", md::json(&J::Object(spec))))
}

/// Reference lines: numbers or {at, label}. Null (left out) when there are none.
fn marks(opts: &Value, key: &str) -> J {
    let Some(Value::Array(a)) = opt(opts, key) else { return J::Null };
    let mut out = Vec::new();
    for m in a.items() {
        match &m {
            Value::Number(n) => out.push(json!({"at": jnum(*n)})),
            Value::Struct(s) if s.get("at").is_some_and(|v| v.is_number()) => {
                let mut mk = Map::new();
                mk.insert("at".into(), jnum(s.get("at").unwrap().as_number()));
                if let Some(l) = s.get("label").filter(|l| !l.is_null()) {
                    mk.insert("label".into(), J::String(l.as_string()));
                }
                out.push(J::Object(mk));
            }
            _ => {}
        }
    }
    if out.is_empty() {
        J::Null
    } else {
        J::Array(out)
    }
}

fn auto_series(rows: &[Row]) -> Option<String> {
    let first = rows.first()?;
    for c in SERIES_CANDIDATES {
        if !first.contains_key(*c) {
            continue;
        }
        let mut seen: Vec<String> = Vec::new();
        for r in rows {
            let v = md::plain(&r.get(*c).cloned().unwrap_or_default());
            if !seen.contains(&v) {
                seen.push(v);
            }
            if seen.len() > 1 {
                return Some(c.to_string());
            }
        }
    }
    None
}

fn x_value(v: &Value) -> J {
    match v {
        Value::Null => J::Null,
        Value::Number(n) => jnum(*n),
        other => {
            let s = other.as_string();
            s.parse::<f64>().map(jnum).unwrap_or(J::String(s))
        }
    }
}

/// Thins long series to MAX_POINTS by bucket mean (or max/min with `keep`); x is the bucket's first.
fn downsample(pts: Vec<J>, keep: Option<&str>) -> Vec<J> {
    if pts.len() <= MAX_POINTS {
        return pts;
    }
    let (keep_max, keep_min) = (keep == Some("max"), keep == Some("min"));
    let per = pts.len() as f64 / MAX_POINTS as f64;
    let y = |p: &J| p[1].as_f64().unwrap_or(0.0);
    let mut out = Vec::with_capacity(MAX_POINTS);
    for b in 0..MAX_POINTS {
        let from = (b as f64 * per).floor() as usize;
        let to = (((b + 1) as f64 * per).floor() as usize).min(pts.len());
        if from >= to {
            continue;
        }
        let mut acc = if keep_max {
            f64::NEG_INFINITY
        } else if keep_min {
            f64::INFINITY
        } else {
            0.0
        };
        for p in &pts[from..to] {
            let v = y(p);
            acc = if keep_max {
                acc.max(v)
            } else if keep_min {
                acc.min(v)
            } else {
                acc + v
            };
        }
        let v = if keep_max || keep_min { acc } else { acc / (to - from) as f64 };
        out.push(J::Array(vec![pts[from][0].clone(), jnum(v)]));
    }
    out
}

// ---- value / callout -------------------------------------------------------------------------

fn value_card(f: &Fmt, v: &Value, opts: &Value) -> Result<String, String> {
    let spec_f = opt_str(opts, "fmt");
    if let Some(s) = &spec_f {
        check_spec("value", s)?;
    }
    let v = match v {
        Value::Array(a) => {
            let first = a.get(0).unwrap_or_default();
            match opt_str(opts, "column") {
                Some(col) if first.is_struct() => first.get_field(&col),
                _ => first,
            }
        }
        other => other.clone(),
    };
    let mut spec = Map::new();
    spec.insert("v".into(), json!(1));
    spec.insert("label".into(), opt_str(opts, "label").map(J::String).unwrap_or(J::Null));
    spec.insert(
        "value".into(),
        match &v {
            Value::Null => J::Null,
            Value::Number(n) => jnum(*n),
            other => J::String(other.as_string()),
        },
    );
    spec.insert("fmt".into(), spec_f.clone().map(J::String).unwrap_or(J::Null));
    let text = match &spec_f {
        Some(s) => f.format(&v, s)?,
        None => md::plain(&v),
    };
    spec.insert("text".into(), J::String(text));
    if let Some(d) = opt(opts, "delta") {
        spec.insert("delta".into(), jnum(d.as_number()));
    }
    Ok(format!("```value\n{}\n```\n", md::json(&J::Object(spec))))
}

fn callout(level: &str, content: &Value) -> Result<String, String> {
    let tag = match level {
        "info" => "NOTE",
        "warn" => "WARNING",
        "error" => "CAUTION",
        _ => return Err(format!("callout: level must be info | warn | error: {level}")),
    };
    let parts: Vec<String> = match content {
        Value::Array(a) => a.items().iter().map(md::printable).collect(),
        other => vec![md::printable(other)],
    };
    let body = parts.join("\n\n");
    let mut sb = format!("> [!{tag}]\n");
    for l in body.trim_end().split('\n') {
        sb.push_str(if l.is_empty() { ">".to_string() } else { format!("> {l}") }.as_str());
        sb.push('\n');
    }
    Ok(sb)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seoul() -> Fmt {
        Fmt { tz: Tz::Fixed(chrono::FixedOffset::east_opt(9 * 3600).unwrap()), now_ms: 1_760_000_000_000 }
    }

    fn st(pairs: Vec<(&str, Value)>) -> Value {
        Value::from_pairs(pairs)
    }

    #[test]
    fn fmt_specs() {
        let f = seoul();
        let n = Value::Number;
        assert_eq!(f.format(&n(1234567.6), "num0").unwrap(), "1,234,568");
        assert_eq!(f.format(&n(81.23), "pct1").unwrap(), "81.2%");
        assert_eq!(f.format(&n(1.5 * 1024.0 * 1024.0 * 1024.0), "bytes").unwrap(), "1.5 GB");
        assert_eq!(f.format(&n(850.0), "dur").unwrap(), "850 ms");
        assert_eq!(f.format(&n((2.0 * 3600.0 + 5.0 * 60.0) * 1000.0), "dur").unwrap(), "2h 5m");
        assert_eq!(f.format(&n(1_760_000_000_000.0), "date").unwrap(), "2025-10-09");
        assert_eq!(f.format(&n(1_760_000_000.0), "datetime").unwrap(), "2025-10-09 17:53");
        assert_eq!(f.format(&n(1_760_000_000_000.0 - 300_000.0), "ago").unwrap(), "5 min ago");
        assert_eq!(f.format(&Value::Null, "num0").unwrap(), "");
        assert!(f.format(&n(1.0), "pct9").is_err());
    }

    #[test]
    fn table_limits_rows() {
        let rows: Vec<Value> = (0..1500).map(|k| st(vec![("i", Value::Number(k as f64))])).collect();
        let t = table(&seoul(), &Value::array(rows), &Value::Null).unwrap();
        assert_eq!(t.trim_end_matches('\n').split('\n').count(), 1000 + 2 + 2);
        assert!(t.ends_with("_1000 of 1500 rows_\n"));
    }

    #[test]
    fn line_chart_series_and_downsampling() {
        let rows: Vec<Value> = (0..1200)
            .map(|k| {
                st(vec![
                    ("time", Value::Number(k as f64)),
                    ("oname", Value::str(if k % 2 == 0 { "a" } else { "b" })),
                    ("value", Value::Number(k as f64)),
                ])
            })
            .collect();
        let c = chart("line", &Value::array(rows), &st(vec![("unit", Value::str("%"))])).unwrap();
        assert!(
            c.starts_with(
                "```chart\n{\"v\":1,\"type\":\"line\",\"unit\":\"%\",\"series\":[{\"id\":\"a\",\"points\":[[0,0],"
            ),
            "{c}"
        );
        assert!(c.split("],[").count() <= 2 * MAX_POINTS);
    }

    #[test]
    fn scatter_and_treemap_keep_one_point_a_row() {
        let rows = Value::array(vec![
            st(vec![
                ("d", Value::Number(5.0)),
                ("u", Value::Number(91.0)),
                ("g", Value::str("critical")),
                ("n", Value::str("web-01 /data")),
                ("s", Value::Number(1e9)),
            ]),
            st(vec![
                ("d", Value::Number(100.0)),
                ("u", Value::Number(40.0)),
                ("g", Value::str("ok")),
                ("n", Value::str("web-02 /")),
            ]),
        ]);
        let opts = st(vec![
            ("x", Value::str("d")),
            ("y", Value::str("u")),
            ("series", Value::str("g")),
            ("label", Value::str("n")),
            ("size", Value::str("s")),
            ("unit", Value::str("%")),
            ("x_title", Value::str("Days until full")),
            ("marks_x", Value::array(vec![st(vec![("at", Value::Number(7.0)), ("label", Value::str("7 days"))])])),
            ("marks_y", Value::array(vec![Value::Number(80.0)])),
        ]);
        assert_eq!(
            chart("scatter", &rows, &opts).unwrap(),
            "```chart\n{\"v\":1,\"type\":\"scatter\",\"unit\":\"%\",\"xTitle\":\"Days until full\",\"marksX\":[{\"at\":7,\"label\":\"7 days\"}],\"marksY\":[{\"at\":80}],\"series\":[{\"id\":\"critical\",\"points\":[[5,91,\"web-01 /data\",1000000000]]},{\"id\":\"ok\",\"points\":[[100,40,\"web-02 /\",null]]}]}\n```\n"
        );
        let tm = chart(
            "treemap",
            &rows,
            &st(vec![
                ("x", Value::str("n")),
                ("y", Value::str("d")),
                ("color", Value::str("u")),
                ("levels", Value::array(vec![Value::Number(80.0), Value::Number(90.0)])),
            ]),
        )
        .unwrap();
        assert!(
            tm.contains("\"type\":\"treemap\",\"levels\":[80,90],\"series\":[{\"id\":\"d\",\"points\":[[\"web-01 /data\",5,91],[\"web-02 /\",100,40]]}]"),
            "{tm}"
        );
        assert!(chart("scatter", &rows, &Value::Null).is_err());
    }

    #[test]
    fn registry_lists_every_function() {
        let names: Vec<&str> = FUNCTIONS.iter().map(|f| f.0).collect();
        assert_eq!(names, vec!["table", "chart", "value", "callout", "fmt", "md_escape"]);
        for n in names {
            assert!(call(n, &[], Tz::Local, 0).is_some());
        }
        assert!(call("nope", &[], Tz::Local, 0).is_none());
    }
}
