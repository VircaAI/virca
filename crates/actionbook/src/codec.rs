// SPDX-License-Identifier: AGPL-3.0-only

//! Data codecs used by native functions: JSON (Go `encoding/json` output), YAML, XML, .properties
//! and Go-layout time formatting.

use crate::value::{Struct, Value};

// ---------------------------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------------------------

/// Decode JSON keeping object keys in source order; null on error or trailing data.
pub(crate) fn json_parse(s: &str) -> Value {
    match serde_json::from_str::<serde_json::Value>(s) {
        Ok(j) => Value::from_json(&j),
        Err(_) => Value::Null,
    }
}

fn go_json_number(n: f64) -> Option<String> {
    if !n.is_finite() {
        return None;
    }
    let a = n.abs();
    if a != 0.0 && !(1e-6..1e21).contains(&a) {
        let e = format!("{:e}", n);
        let (m, x) = e.split_once('e').unwrap_or((&e, "0"));
        let x: i32 = x.parse().unwrap_or(0);
        return Some(format!("{}e{}{}", m, if x < 0 { '-' } else { '+' }, x.abs()));
    }
    Some(format!("{}", n))
}

fn go_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json(v: &Value, pretty: bool, depth: usize, out: &mut String) -> Option<()> {
    if depth > crate::value::MAX_VALUE_DEPTH {
        return None;
    }
    let nl = |out: &mut String, d: usize| {
        if pretty {
            out.push('\n');
            for _ in 0..d {
                out.push_str("  ");
            }
        }
    };
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&go_json_number(*n)?),
        Value::String(s) => go_json_string(s, out),
        Value::Array(a) => {
            let items = a.items();
            out.push('[');
            for (i, e) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, depth + 1);
                write_json(e, pretty, depth + 1, out)?;
            }
            if !items.is_empty() {
                nl(out, depth);
            }
            out.push(']');
        }
        Value::Struct(s) => {
            let entries = s.entries();
            out.push('{');
            for (i, (k, e)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, depth + 1);
                go_json_string(k, out);
                out.push(':');
                if pretty {
                    out.push(' ');
                }
                write_json(e, pretty, depth + 1, out)?;
            }
            if !entries.is_empty() {
                nl(out, depth);
            }
            out.push('}');
        }
    }
    Some(())
}

/// Encode like Go `json.Marshal` / `MarshalIndent("", "  ")` keeping struct key order; "" on NaN/Inf.
pub(crate) fn json_str(v: &Value, pretty: bool) -> String {
    let mut out = String::new();
    match write_json(v, pretty, 0, &mut out) {
        Some(()) => out,
        None => String::new(),
    }
}

/// `json_get(v, "a.b.c")`: struct fields only.
pub(crate) fn json_get(v: &Value, path: &str) -> Value {
    let mut cur = v.clone();
    for part in path.split('.') {
        match &cur {
            Value::Struct(s) => match s.get(part) {
                Some(x) => cur = x,
                None => return Value::Null,
            },
            _ => return Value::Null,
        }
    }
    cur
}

// ---------------------------------------------------------------------------------------------
// YAML
// ---------------------------------------------------------------------------------------------

fn from_yaml(y: &serde_yaml::Value) -> Value {
    use serde_yaml::Value as Y;
    match y {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(*b),
        Y::Number(n) => Value::Number(n.as_f64().unwrap_or(0.0)),
        Y::String(s) => Value::String(s.clone()),
        Y::Sequence(xs) => Value::array(xs.iter().map(from_yaml).collect()),
        Y::Mapping(m) => {
            let s = Struct::new();
            for (k, v) in m {
                let key = match k {
                    Y::String(s) => s.clone(),
                    other => yaml_scalar_text(other),
                };
                if key == "<<" {
                    // Merge key: copy the anchor's keys here (sequence = several anchors).
                    let srcs: Vec<&Y> = match v {
                        Y::Sequence(xs) => xs.iter().collect(),
                        other => vec![other],
                    };
                    for src in srcs {
                        if let Value::Struct(ms) = from_yaml(src) {
                            for (mk, mv) in ms.entries() {
                                s.set(&mk, mv);
                            }
                        }
                    }
                    continue;
                }
                s.set(&key, from_yaml(v));
            }
            Value::Struct(s)
        }
        Y::Tagged(t) => from_yaml(&t.value),
    }
}

pub(crate) fn yaml_scalar_text(y: &serde_yaml::Value) -> String {
    use serde_yaml::Value as Y;
    match y {
        Y::Null => String::new(),
        Y::Bool(b) => b.to_string(),
        Y::Number(n) => n.to_string(),
        Y::String(s) => s.clone(),
        other => serde_yaml::to_string(other).unwrap_or_default().trim().to_string(),
    }
}

pub(crate) fn yaml_parse(s: &str) -> Value {
    if s.trim().is_empty() {
        return Value::Null;
    }
    match serde_yaml::from_str::<serde_yaml::Value>(s) {
        Ok(y) => from_yaml(&y),
        Err(_) => Value::Null,
    }
}

fn to_yaml(v: &Value, depth: usize) -> serde_yaml::Value {
    use serde_yaml::Value as Y;
    if depth > crate::value::MAX_VALUE_DEPTH {
        return Y::Null;
    }
    match v {
        Value::Null => Y::Null,
        Value::Bool(b) => Y::Bool(*b),
        Value::Number(n) => {
            if crate::value::is_integral(*n) {
                Y::Number((*n as i64).into())
            } else {
                Y::Number((*n).into())
            }
        }
        Value::String(s) => Y::String(s.clone()),
        Value::Array(a) => Y::Sequence(a.items().iter().map(|x| to_yaml(x, depth + 1)).collect()),
        Value::Struct(s) => {
            let mut m = serde_yaml::Mapping::new();
            for (k, x) in s.entries() {
                m.insert(Y::String(k), to_yaml(&x, depth + 1));
            }
            Y::Mapping(m)
        }
    }
}

pub(crate) fn yaml_str(v: &Value) -> String {
    serde_yaml::to_string(&to_yaml(v, 0)).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// .properties
// ---------------------------------------------------------------------------------------------

pub(crate) fn properties_parse(s: &str) -> Value {
    let out = Struct::new();
    for line in s.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let Some(sep) = line.find(['=', ':']) else { continue };
        out.set(line[..sep].trim(), Value::str(line[sep + 1..].trim()));
    }
    Value::Struct(out)
}

pub(crate) fn properties_str(v: &Value) -> String {
    let Value::Struct(s) = v else { return String::new() };
    let mut out = String::new();
    for (k, x) in s.entries() {
        out.push_str(&k);
        out.push('=');
        out.push_str(&x.as_string());
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------------------------
// XML (Go encoding/xml shaped: {_name, _attrs, children grouped by name | _text})
// ---------------------------------------------------------------------------------------------

struct XNode {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<XNode>,
}

struct XParser<'a> {
    s: &'a str,
    p: usize,
}

fn local(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

fn decode_entities(s: &str) -> Option<String> {
    if !s.contains('&') {
        return Some(s.to_string());
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let j = rest[i..].find(';')? + i;
        let ent = &rest[i + 1..j];
        let c = match ent {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ if ent.starts_with("#x") => char::from_u32(u32::from_str_radix(&ent[2..], 16).ok()?)?,
            _ if ent.starts_with('#') => char::from_u32(ent[1..].parse().ok()?)?,
            _ => return None,
        };
        out.push(c);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    Some(out)
}

impl XParser<'_> {
    fn rest(&self) -> &str {
        &self.s[self.p..]
    }
    fn skip_ws(&mut self) {
        let r = self.rest();
        self.p += r.len() - r.trim_start().len();
    }
    /// Skip prolog items: <?...?>, <!-- -->, <!DOCTYPE ...>.
    fn skip_misc(&mut self) -> Option<()> {
        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("<?") {
                self.p += r.find("?>")? + 2;
            } else if r.starts_with("<!--") {
                self.p += r.find("-->")? + 3;
            } else if r.starts_with("<!") && !r.starts_with("<![CDATA[") {
                self.p += r.find('>')? + 1;
            } else {
                return Some(());
            }
        }
    }
    fn name(&mut self) -> Option<String> {
        let r = self.rest();
        let n = r.find(|c: char| c.is_whitespace() || c == '>' || c == '/' || c == '=').unwrap_or(r.len());
        if n == 0 {
            return None;
        }
        let name = r[..n].to_string();
        self.p += n;
        Some(name)
    }
    fn element(&mut self, depth: usize) -> Option<XNode> {
        if depth > crate::value::MAX_VALUE_DEPTH || !self.rest().starts_with('<') {
            return None;
        }
        self.p += 1;
        let name = self.name()?;
        let mut node = XNode { name: local(&name), attrs: vec![], text: String::new(), children: vec![] };
        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("/>") {
                self.p += 2;
                return Some(node);
            }
            if r.starts_with('>') {
                self.p += 1;
                break;
            }
            let an = self.name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return None;
            }
            self.p += 1;
            self.skip_ws();
            let q = self.rest().chars().next()?;
            if q != '"' && q != '\'' {
                return None;
            }
            self.p += 1;
            let end = self.rest().find(q)?;
            let val = decode_entities(&self.rest()[..end])?;
            self.p += end + 1;
            if !an.starts_with("xmlns") {
                node.attrs.push((local(&an), val));
            }
        }
        loop {
            let r = self.rest();
            if r.is_empty() {
                return None;
            }
            if r.starts_with("</") {
                self.p += 2;
                let close = self.name()?;
                if close != name {
                    return None;
                }
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return None;
                }
                self.p += 1;
                return Some(node);
            }
            if r.starts_with("<!--") {
                self.p += r.find("-->")? + 3;
            } else if r.starts_with("<![CDATA[") {
                let end = r.find("]]>")?;
                node.text.push_str(&r[9..end]);
                self.p += end + 3;
            } else if r.starts_with("<?") {
                self.p += r.find("?>")? + 2;
            } else if r.starts_with('<') {
                node.children.push(self.element(depth + 1)?);
            } else {
                let end = r.find('<').unwrap_or(r.len());
                node.text.push_str(&decode_entities(&r[..end])?);
                self.p += end;
            }
        }
    }
}

fn xnode_value(n: &XNode) -> Value {
    let out = Struct::new();
    out.set("_name", Value::str(n.name.clone()));
    if !n.attrs.is_empty() {
        let a = Struct::new();
        for (k, v) in &n.attrs {
            a.set(k, Value::str(v.clone()));
        }
        out.set("_attrs", Value::Struct(a));
    }
    if !n.children.is_empty() {
        let mut order: Vec<String> = vec![];
        let mut groups: Vec<Vec<Value>> = vec![];
        for c in &n.children {
            match order.iter().position(|o| *o == c.name) {
                Some(i) => groups[i].push(xnode_value(c)),
                None => {
                    order.push(c.name.clone());
                    groups.push(vec![xnode_value(c)]);
                }
            }
        }
        for (name, mut g) in order.into_iter().zip(groups) {
            if g.len() == 1 {
                out.set(&name, g.remove(0));
            } else {
                out.set(&name, Value::array(g));
            }
        }
    } else {
        let t = n.text.trim();
        if !t.is_empty() {
            out.set("_text", Value::str(t));
        }
    }
    Value::Struct(out)
}

pub(crate) fn xml_parse(s: &str) -> Value {
    let mut p = XParser { s, p: 0 };
    if p.skip_misc().is_none() {
        return Value::Null;
    }
    match p.element(0) {
        Some(n) => xnode_value(&n),
        None => Value::Null,
    }
}

fn write_xml(out: &mut String, v: &Value, indent: usize) {
    if indent > crate::value::MAX_VALUE_DEPTH {
        return;
    }
    let Value::Struct(s) = v else { return };
    let name = s.get("_name").map(|n| n.as_string()).unwrap_or_else(|| "element".into());
    let prefix = "  ".repeat(indent);
    out.push_str(&format!("{}<{}", prefix, name));
    if let Some(Value::Struct(a)) = s.get("_attrs") {
        for (k, x) in a.entries() {
            out.push_str(&format!(" {}=\"{}\"", k, x.as_string()));
        }
    }
    if let Some(t) = s.get("_text") {
        out.push_str(&format!(">{}</{}>\n", t.as_string(), name));
        return;
    }
    let mut has_children = false;
    for (k, x) in s.entries() {
        if k == "_name" || k == "_attrs" || k == "_text" {
            continue;
        }
        if !has_children {
            out.push_str(">\n");
            has_children = true;
        }
        match &x {
            Value::Array(a) => a.items().iter().for_each(|c| write_xml(out, c, indent + 1)),
            Value::Struct(_) => write_xml(out, &x, indent + 1),
            _ => {}
        }
    }
    if has_children {
        out.push_str(&format!("{}</{}>\n", prefix, name));
    } else {
        out.push_str("/>\n");
    }
}

pub(crate) fn xml_str(v: &Value) -> String {
    if !v.is_struct() {
        return String::new();
    }
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    write_xml(&mut out, v, 0);
    out
}

pub(crate) fn xml_get(v: &Value, xpath: &str) -> Value {
    let mut cur = v.clone();
    for part in xpath.split('/') {
        let Value::Struct(s) = &cur else { return Value::Null };
        if s.get("_name").map(|n| n.as_string() == part).unwrap_or(false) {
            continue;
        }
        match s.get(part) {
            Some(c) => cur = c,
            None => return Value::Null,
        }
    }
    cur
}

// ---------------------------------------------------------------------------------------------
// Time (Go reference layout "Mon Jan 2 15:04:05 MST 2006")
// ---------------------------------------------------------------------------------------------

struct Tm {
    year: i64,
    mon: usize, // 1..12
    mday: i64,
    yday: i64, // 1..366
    wday: usize,
    hour: i64,
    min: i64,
    sec: i64,
    nanos: i64,
    off: i64, // seconds east of UTC
    zone: String,
}

#[cfg(unix)]
fn local_tm(ms: i64) -> Tm {
    let secs = ms.div_euclid(1000);
    let nanos = ms.rem_euclid(1000) * 1_000_000;
    let t: libc::time_t = secs as libc::time_t;
    // SAFETY: localtime_r writes into the zeroed struct we own; tm_zone points at static tz data.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&t, &mut tm) };
    if ptr.is_null() {
        tm.tm_year = 70;
        tm.tm_mday = 1;
        tm.tm_wday = 4;
    }
    let zone = if tm.tm_zone.is_null() {
        String::new()
    } else {
        unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }.to_string_lossy().into_owned()
    };
    Tm {
        year: tm.tm_year as i64 + 1900,
        mon: tm.tm_mon as usize + 1,
        mday: tm.tm_mday as i64,
        yday: tm.tm_yday as i64 + 1,
        wday: tm.tm_wday as usize,
        hour: tm.tm_hour as i64,
        min: tm.tm_min as i64,
        sec: tm.tm_sec as i64,
        nanos,
        off: tm.tm_gmtoff as i64,
        zone,
    }
}

#[cfg(not(unix))]
fn local_tm(ms: i64) -> Tm {
    // UTC civil time (no local zone database on this target).
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let cum = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = cum[(m - 1) as usize] + d + if leap && m > 2 { 1 } else { 0 };
    Tm {
        year: y,
        mon: m as usize,
        mday: d,
        yday,
        wday: (days + 4).rem_euclid(7) as usize,
        hour: rem / 3600,
        min: rem % 3600 / 60,
        sec: rem % 60,
        nanos: ms.rem_euclid(1000) * 1_000_000,
        off: 0,
        zone: "UTC".into(),
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

fn zone_offset(off: i64, colon: bool, secs: bool, hours_only: bool, z: bool) -> String {
    if z && off == 0 {
        return "Z".into();
    }
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.abs();
    let (h, m, s) = (a / 3600, a % 3600 / 60, a % 60);
    if hours_only {
        return format!("{}{:02}", sign, h);
    }
    let sep = if colon { ":" } else { "" };
    if secs {
        format!("{}{:02}{}{:02}{}{:02}", sign, h, sep, m, sep, s)
    } else {
        format!("{}{:02}{}{:02}", sign, h, sep, m)
    }
}

/// Format epoch milliseconds in local time with a Go reference layout.
pub(crate) fn format_time(ms: i64, layout: &str) -> String {
    let t = local_tm(ms);
    let mut out = String::new();
    let mut r = layout;
    let h12 = |h: i64| if h % 12 == 0 { 12 } else { h % 12 };
    while !r.is_empty() {
        let table: &[(&str, &dyn Fn() -> String)] = &[
            ("January", &|| MONTHS[t.mon - 1].to_string()),
            ("Jan", &|| MONTHS[t.mon - 1][..3].to_string()),
            ("Monday", &|| DAYS[t.wday].to_string()),
            ("Mon", &|| DAYS[t.wday][..3].to_string()),
            ("MST", &|| t.zone.clone()),
            ("2006", &|| format!("{:04}", t.year)),
            ("002", &|| format!("{:03}", t.yday)),
            ("__2", &|| format!("{:>3}", t.yday)),
            ("01", &|| format!("{:02}", t.mon)),
            ("02", &|| format!("{:02}", t.mday)),
            ("03", &|| format!("{:02}", h12(t.hour))),
            ("04", &|| format!("{:02}", t.min)),
            ("05", &|| format!("{:02}", t.sec)),
            ("06", &|| format!("{:02}", t.year.rem_euclid(100))),
            ("_2", &|| format!("{:>2}", t.mday)),
            ("15", &|| format!("{:02}", t.hour)),
            ("1", &|| t.mon.to_string()),
            ("2", &|| t.mday.to_string()),
            ("3", &|| h12(t.hour).to_string()),
            ("4", &|| t.min.to_string()),
            ("5", &|| t.sec.to_string()),
            ("PM", &|| if t.hour >= 12 { "PM".into() } else { "AM".into() }),
            ("pm", &|| if t.hour >= 12 { "pm".into() } else { "am".into() }),
            ("-07:00:00", &|| zone_offset(t.off, true, true, false, false)),
            ("-070000", &|| zone_offset(t.off, false, true, false, false)),
            ("-07:00", &|| zone_offset(t.off, true, false, false, false)),
            ("-0700", &|| zone_offset(t.off, false, false, false, false)),
            ("-07", &|| zone_offset(t.off, false, false, true, false)),
            ("Z07:00:00", &|| zone_offset(t.off, true, true, false, true)),
            ("Z070000", &|| zone_offset(t.off, false, true, false, true)),
            ("Z07:00", &|| zone_offset(t.off, true, false, false, true)),
            ("Z0700", &|| zone_offset(t.off, false, false, false, true)),
            ("Z07", &|| zone_offset(t.off, false, false, true, true)),
        ];
        // Fractional seconds: [.,] followed by 0s or 9s and then a non-digit.
        let b = r.as_bytes();
        if (b[0] == b'.' || b[0] == b',') && b.len() > 1 && (b[1] == b'0' || b[1] == b'9') {
            let d = b[1];
            let mut n = 1;
            while n < b.len() && b[n] == d {
                n += 1;
            }
            if n >= b.len() || !b[n].is_ascii_digit() {
                let digits = n - 1;
                let frac = format!("{:09}", t.nanos);
                let mut f = frac[..digits.min(9)].to_string();
                if d == b'9' {
                    f = f.trim_end_matches('0').to_string();
                    if !f.is_empty() {
                        out.push(b[0] as char);
                    }
                } else {
                    out.push(b[0] as char);
                }
                out.push_str(&f);
                r = &r[n..];
                continue;
            }
        }
        if let Some((tok, f)) = table.iter().find(|(tok, _)| r.starts_with(tok)) {
            out.push_str(&f());
            r = &r[tok.len()..];
        } else {
            let c = r.chars().next().unwrap_or(' ');
            out.push(c);
            r = &r[c.len_utf8()..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_like_go() {
        let v = json_parse(r#"{"b":1,"a":[1.5,"x<y",null,true],"e":1e-7}"#);
        assert_eq!(json_str(&v, false), r#"{"b":1,"a":[1.5,"x\u003cy",null,true],"e":1e-7}"#);
        assert_eq!(
            json_str(&v, true),
            "{\n  \"b\": 1,\n  \"a\": [\n    1.5,\n    \"x\\u003cy\",\n    null,\n    true\n  ],\n  \"e\": 1e-7\n}"
        );
        assert_eq!(json_str(&Value::array(vec![]), true), "[]");
        assert!(json_parse("{} x").is_null());
        assert_eq!(json_get(&v, "b").as_number(), 1.0);
        assert!(json_get(&v, "a.x").is_null());
        assert_eq!(json_str(&Value::Number(f64::NAN), false), "");
    }

    #[test]
    fn yaml_round_trip() {
        let v = yaml_parse("z: 1\na:\n  - x\n  - 2.5\nbase: &b {k: 1}\nm:\n  <<: *b\n  j: 2\n");
        let Value::Struct(s) = &v else { panic!() };
        assert_eq!(s.keys(), vec!["z", "a", "base", "m"]);
        assert_eq!(json_str(&v.get_field("m"), false), r#"{"k":1,"j":2}"#);
        let back = yaml_parse(&yaml_str(&v));
        assert!(back.equals(&v));
        assert!(yaml_parse("").is_null());
    }

    #[test]
    fn properties() {
        let v = properties_parse("# c\na = 1\nb:two\n!x\nnoeq\n");
        assert_eq!(properties_str(&v), "a=1\nb=two\n");
    }

    #[test]
    fn xml() {
        let v = xml_parse(
            r#"<?xml version="1.0"?><!-- c --><root id="1"><name>test &amp; co</name><i>a</i><i>b</i><e/></root>"#,
        );
        assert_eq!(xml_get(&v, "root/name/_text").as_string(), "test & co");
        assert_eq!(v.get_field("_attrs").get_field("id").as_string(), "1");
        assert_eq!(v.get_field("i").len(), 2);
        assert!(xml_parse("<a><b></a>").is_null());
        let s = xml_str(&v);
        assert!(s.starts_with("<?xml"));
        assert!(s.contains("<name>test & co</name>"));
    }

    #[test]
    fn go_time_layout() {
        // 2021-03-04 05:06:07.089 UTC; check only zone-independent parts by formatting the offset too.
        let s = format_time(1614834367089, "2006-01-02 15:04:05.000 -07:00");
        assert_eq!(s.len(), "2021-03-04 05:06:07.089 +00:00".len());
        assert!(s.contains(".089"));
        assert_eq!(format_time(0, "Jan"), format_time(0, "January")[..3].to_string());
    }
}
