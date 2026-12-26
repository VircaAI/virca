// SPDX-License-Identifier: AGPL-3.0-only

//! ActionPage (`.page`): a Markdown template with ActionBook code that VSERV runs to write a
//! report. The `.page` syntax: a `{%@ … %}` header, `{% code %}` and `{%= expr %}`.
//!
//! A template is compiled to a plain ActionBook script ([`compile`]), checked in [`Mode::Page`]
//! ([`validate`]) and run with the page output functions ([`run`]). Data comes from the embedder
//! through [`PageServer`] (VSERV's `query`).

mod compile;
pub mod functions;
pub mod md;
mod params;
pub mod tags;

use std::sync::Mutex;
use std::time::Duration;

pub use compile::{compile, CompiledPage, MAX_SOURCE_BYTES};
pub use params::PageParam;

use crate::{FunctionCatalog, Host, LogLevel, Mode, OutcomeStatus, RunOptions, Script, Struct, Value};

pub const DEFAULT_TIMEOUT_SEC: u64 = 120;
pub const MAX_TIMEOUT_SEC: u64 = 300;
pub const MAX_DOC_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOG_LINES: usize = 500;
pub const DEFAULT_STATEMENT_BUDGET: u64 = 2_000_000;

/// Functions the embedder must provide besides the page functions: name, min args, max args.
pub const SERVER_FUNCTIONS: &[(&str, usize, usize)] = &[("query", 1, 2)];

/// A finding at a template position. `line` and `col` are 1-based; 0 = no position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageIssue {
    pub line: u32,
    pub col: u32,
    pub message: String,
}

impl PageIssue {
    pub fn new(line: u32, col: u32, message: impl Into<String>) -> Self {
        PageIssue { line, col, message: message.into() }
    }
}

impl std::fmt::Display for PageIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line > 0 {
            write!(f, "Line {}:{} - {}", self.line, self.col, self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

/// The `{%@ … %}` header.
#[derive(Debug, Clone, PartialEq)]
pub struct PageMeta {
    pub name: String,
    pub title: Option<String>,
    pub description: String,
    pub timeout_sec: u64,
    pub params: Vec<PageParam>,
    pub tags: Vec<String>,
}

impl PageMeta {
    /// `@title`, else `@name`.
    pub fn action_title(&self) -> &str {
        self.title.as_deref().filter(|t| !t.is_empty()).unwrap_or(&self.name)
    }
}

/// Names the Web UI uses in its page routes (`#pages/new`, `#pages/run/<pg_exid>`).
pub const RESERVED_NAMES: &[&str] = &["new", "run"];

/// Template names: 1-64 of a-z, 0-9, _, and not a reserved name.
pub fn valid_name(s: &str) -> bool {
    !RESERVED_NAMES.contains(&s)
        && !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `30s`, `15m`, `24h`, `7d`, `2w` -> milliseconds.
pub fn query_duration_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    let unit = s.chars().last()?;
    let n: i64 = s[..s.len() - unit.len_utf8()].parse().ok().filter(|n| *n > 0)?;
    let ms = match unit {
        's' => 1_000,
        'm' => 60_000,
        'h' => 3_600_000,
        'd' => 86_400_000,
        'w' => 7 * 86_400_000,
        _ => return None,
    };
    n.checked_mul(ms)
}

/// The page time zone: the server's local zone, or a fixed offset (tests).
#[derive(Debug, Clone, Copy)]
pub enum Tz {
    Local,
    Fixed(chrono::FixedOffset),
}

impl Tz {
    pub fn format(&self, ms: i64, pattern: &str) -> String {
        let Some(utc) = chrono::DateTime::from_timestamp_millis(ms) else { return String::new() };
        match self {
            Tz::Local => utc.with_timezone(&chrono::Local).format(pattern).to_string(),
            Tz::Fixed(o) => utc.with_timezone(o).format(pattern).to_string(),
        }
    }

    /// Offset from UTC at `ms`, in milliseconds.
    pub fn offset_ms(&self, ms: i64) -> i64 {
        use chrono::Offset;
        let Some(utc) = chrono::DateTime::from_timestamp_millis(ms) else { return 0 };
        let secs = match self {
            Tz::Local => utc.with_timezone(&chrono::Local).offset().fix().local_minus_utc(),
            Tz::Fixed(o) => o.local_minus_utc(),
        };
        secs as i64 * 1000
    }

    /// `+09:00` style name.
    pub fn name(&self, ms: i64) -> String {
        self.format(ms, "%:z")
    }
}

/// Result of [`validate`].
#[derive(Debug, Clone)]
pub struct Validation {
    pub errors: Vec<PageIssue>,
    pub warnings: Vec<PageIssue>,
    /// None when the template did not compile.
    pub page: Option<CompiledPage>,
    /// None when the generated script did not parse.
    pub script: Option<Script>,
}

impl Validation {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

fn extra_functions() -> Vec<(&'static str, usize, usize)> {
    let mut v: Vec<(&str, usize, usize)> = functions::FUNCTIONS.iter().map(|f| (f.0, f.1, f.2)).collect();
    v.push(("print", 0, usize::MAX));
    v.extend_from_slice(SERVER_FUNCTIONS);
    v
}

/// Compiles and checks a template: header, generated syntax, and functions allowed in pages.
/// Every position is a template position.
pub fn validate(source: &str, file_name: Option<&str>) -> Validation {
    let mut out = Validation { errors: vec![], warnings: vec![], page: None, script: None };
    let page = match compile(source, file_name) {
        Ok(p) => p,
        Err(e) => {
            out.errors.push(e);
            return out;
        }
    };
    out.warnings.extend(page.warnings.iter().cloned());
    match crate::parse(&page.act) {
        Err(diags) => {
            for d in diags {
                out.errors.push(page.to_page(d.line, d.col, d.message));
            }
        }
        Ok(script) => {
            let extra = extra_functions();
            for d in crate::validator::validate_with(&script, &FunctionCatalog::new(), Mode::Page, &extra) {
                let issue = page.to_page(d.line, d.col, d.message);
                match d.severity {
                    crate::DiagLevel::Error => out.errors.push(issue),
                    crate::DiagLevel::Warning => out.warnings.push(issue),
                }
            }
            out.script = Some(script);
        }
    }
    out.page = Some(page);
    out
}

/// What the embedder adds to a page run: `query` and anything else it serves.
pub trait PageServer: Send + Sync {
    /// A server function; None = not provided.
    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value, String>>;
    /// Checked between statements.
    fn cancelled(&self) -> bool {
        false
    }
}

/// How a page run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageStatus {
    Completed,
    Failed,
    Canceled,
    Timeout,
}

impl PageStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PageStatus::Completed => "completed",
            PageStatus::Failed => "failed",
            PageStatus::Canceled => "canceled",
            PageStatus::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PageResult {
    pub status: PageStatus,
    /// The Markdown written so far (all of it when completed).
    pub markdown: String,
    pub truncated: bool,
    /// log() / info() / warn() / fatal() lines.
    pub log: Vec<String>,
    pub error: Option<PageIssue>,
}

/// Options of one run.
#[derive(Debug, Clone)]
pub struct PageRunOptions {
    pub tz: Tz,
    /// `params.ws.name`: the server's name in links and titles.
    pub ws_name: String,
    /// Whole-run limit; defaults to the header `@timeout`.
    pub timeout: Option<Duration>,
    pub statement_budget: u64,
    /// "Now" for fmt(…, "ago"); None = the clock.
    pub now_ms: Option<i64>,
}

impl Default for PageRunOptions {
    fn default() -> Self {
        PageRunOptions {
            tz: Tz::Local,
            ws_name: String::new(),
            timeout: None,
            statement_budget: DEFAULT_STATEMENT_BUDGET,
            now_ms: None,
        }
    }
}

struct Doc {
    text: String,
    truncated: bool,
}

struct PageHost<'a> {
    server: &'a dyn PageServer,
    opts: &'a PageRunOptions,
    doc: Mutex<Doc>,
    log: Mutex<Vec<String>>,
    statements: Mutex<u64>,
    /// Why the run was stopped from here (statement budget), if it was.
    stop_reason: Mutex<Option<String>>,
}

impl PageHost<'_> {
    fn print(&self, args: &[Value]) -> Result<Value, String> {
        let mut d = self.doc.lock().unwrap();
        for a in args {
            let s = md::printable(a);
            if d.text.len() + s.len() > MAX_DOC_BYTES {
                d.truncated = true;
                d.text.push_str("\n\n_… truncated at 4 MB_\n");
                return Err("report is larger than 4 MB".into());
            }
            d.text.push_str(&s);
        }
        Ok(Value::Null)
    }
}

impl Host for PageHost<'_> {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, _: &str, _: &Value) {}
    fn log(&self, level: LogLevel, _: Option<&str>, msg: &str) {
        let prefix = match level {
            LogLevel::Log => "",
            LogLevel::Info => "[INFO] ",
            LogLevel::Warn => "[WARN] ",
            LogLevel::Fatal => "[FATAL] ",
            LogLevel::Runtime => return,
        };
        let mut log = self.log.lock().unwrap();
        if log.len() < MAX_LOG_LINES {
            log.push(format!("{prefix}{msg}"));
        } else if log.len() == MAX_LOG_LINES {
            log.push(format!("… log truncated at {MAX_LOG_LINES} lines"));
        }
    }
    fn cancelled(&self) -> bool {
        let mut n = self.statements.lock().unwrap();
        *n += 1;
        if *n > self.opts.statement_budget {
            self.stop_reason
                .lock()
                .unwrap()
                .get_or_insert_with(|| format!("statement budget exceeded ({})", self.opts.statement_budget));
            return true;
        }
        self.server.cancelled()
    }
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        if name == "print" {
            return Some(self.print(&args));
        }
        let now = self.opts.now_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
        functions::call(name, &args, self.opts.tz, now).or_else(|| self.server.call(name, &args))
    }
}

/// Runs a compiled page. `params` are the run inputs as text, typed by the header `@param`s.
/// The run stops at the first error, which points at the template; the Markdown written up to
/// there comes back too.
pub fn run(
    page: &CompiledPage,
    script: &Script,
    params: &std::collections::BTreeMap<String, String>,
    opts: &PageRunOptions,
    server: &dyn PageServer,
) -> PageResult {
    let fail = |msg: String| PageResult {
        status: PageStatus::Failed,
        markdown: String::new(),
        truncated: false,
        log: vec![],
        error: Some(PageIssue::new(0, 0, msg)),
    };
    let typed = Struct::new();
    for p in &page.meta.params {
        match p.convert(params.get(&p.name).map(String::as_str)) {
            Ok(v) => typed.set(&p.name, v),
            Err(e) => return fail(e),
        }
    }
    let now = opts.now_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    typed.set(
        "ws",
        Value::from_pairs(vec![("name", Value::str(opts.ws_name.clone())), ("tz", Value::str(opts.tz.name(now)))]),
    );
    let host = PageHost {
        server,
        opts,
        doc: Mutex::new(Doc { text: String::new(), truncated: false }),
        log: Mutex::new(vec![]),
        statements: Mutex::new(0),
        stop_reason: Mutex::new(None),
    };
    let timeout = opts.timeout.unwrap_or(Duration::from_secs(page.meta.timeout_sec));
    let run_opts = RunOptions { timeout: Some(timeout), params: Some(Value::Struct(typed)), ..Default::default() };
    let out = crate::run(script, &FunctionCatalog::new(), Mode::Page, &host, run_opts);
    let doc = host.doc.into_inner().unwrap();
    let log = host.log.into_inner().unwrap();
    let reason = host.stop_reason.into_inner().unwrap();
    let (status, message) = match out.status {
        OutcomeStatus::Ok | OutcomeStatus::Done => (PageStatus::Completed, None),
        OutcomeStatus::Failed => (PageStatus::Failed, Some(out.error.clone().unwrap_or_else(|| "failed".into()))),
        OutcomeStatus::Cancelled => match reason {
            Some(r) => (PageStatus::Failed, Some(r)),
            None => (PageStatus::Canceled, Some("cancelled".into())),
        },
        OutcomeStatus::Timeout => (PageStatus::Timeout, Some("timed out".into())),
    };
    let error = message.map(|m| {
        let (l, c) = out.error_pos.unwrap_or((0, 0));
        page.to_page(l, c, m)
    });
    PageResult { status, markdown: doc.text, truncated: doc.truncated, log, error }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct NoServer;
    impl PageServer for NoServer {
        fn call(&self, _: &str, _: &[Value]) -> Option<Result<Value, String>> {
            None
        }
    }

    fn opts() -> PageRunOptions {
        PageRunOptions {
            tz: Tz::Fixed(chrono::FixedOffset::east_opt(0).unwrap()),
            ws_name: "ws1".into(),
            timeout: None,
            statement_budget: 10_000,
            now_ms: Some(1_760_000_000_000),
        }
    }

    fn run_with(src: &str, params: &[(&str, &str)], server: &dyn PageServer) -> PageResult {
        let v = validate(src, Some("t.page"));
        let (Some(page), Some(script)) = (v.page, v.script) else { panic!("{:?}", v.errors) };
        let params: BTreeMap<String, String> = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        run(&page, &script, &params, &opts(), server)
    }

    fn run_body(body: &str, params: &[(&str, &str)]) -> PageResult {
        let src = format!("{{%@\n  @name = t\n  @param = n: number = 2\n  @param = who: string\n%}}\n{body}");
        run_with(&src, params, &NoServer)
    }

    #[test]
    fn produces_markdown() {
        let r = run_body(
            "{% let rows = [{name: \"a|b\", v: 1.5}, {name: \"c\", v: 3}]; %}\n# Hello {%= params.who %}\n\n{%= table(rows, { columns: \"name=Name, v:num1=Value\", sort: \"v desc\" }) %}\n{% for x in rows { %}\n- {%= x.name %}\n{% } %}\n",
            &[("who", "*me*")],
        );
        assert_eq!(r.status, PageStatus::Completed, "{:?}", r.error);
        assert_eq!(
            r.markdown,
            "# Hello \\*me\\*\n\n| Name | Value |\n|---|---:|\n| c | 3.0 |\n| a\\|b | 1.5 |\n\n- a\\|b\n- c\n"
        );
    }

    #[test]
    fn blocks_and_log() {
        let r = run_body(
            "{% log(\"hi\", 1); %}\n{%= value(42, { label: \"Answer\", fmt: \"num0\" }) %}\n{%= chart(\"pie\", { linux: 3, win: 1 }, { title: \"OS\" }) %}\n{%= callout(\"warn\", [\"**Careful**\", table([{a: 1}])]) %}\n",
            &[],
        );
        assert_eq!(r.status, PageStatus::Completed, "{:?}", r.error);
        assert_eq!(r.log, vec!["hi 1"]);
        assert!(
            r.markdown.contains(
                "```value\n{\"v\":1,\"label\":\"Answer\",\"value\":42,\"fmt\":\"num0\",\"text\":\"42\"}\n```\n"
            ),
            "{}",
            r.markdown
        );
        assert!(
            r.markdown.contains("```chart\n{\"v\":1,\"type\":\"pie\",\"title\":\"OS\",\"series\":[{\"id\":\"value\",\"points\":[[\"linux\",3],[\"win\",1]]}]}\n```\n"),
            "{}",
            r.markdown
        );
        assert!(r.markdown.contains("> [!WARNING]\n> **Careful**\n>\n> | a |\n> |---|\n> | 1 |\n"), "{}", r.markdown);
    }

    #[test]
    fn fail_stops_with_template_location() {
        let r = run_body("before\n{%\nlet a = 1;\nfail(\"boom\");\n%}\nafter\n", &[]);
        assert_eq!(r.status, PageStatus::Failed);
        let e = r.error.unwrap();
        assert_eq!((e.message.as_str(), e.line, e.col), ("boom", 9, 1));
        assert_eq!(r.markdown, "before\n");
    }

    #[test]
    fn runtime_error_stops() {
        let src =
            "{%@\n  @name = t\n  @param = n: number = 2\n  @param = who: string\n%}\nx\n{% let a = nope(1); %}\ny\n";
        // The validator refuses unknown functions; run the generated script anyway.
        let page = compile(src, None).unwrap();
        let script = crate::parse(&page.act).unwrap();
        let r = run(&page, &script, &BTreeMap::new(), &opts(), &NoServer);
        assert_eq!(r.status, PageStatus::Failed);
        let e = r.error.unwrap();
        assert_eq!(e.line, 7);
        assert!(e.message.contains("nope"), "{}", e.message);
    }

    #[test]
    fn params_are_typed_and_checked() {
        let r = run_body("{%= params.n * 2 %} {%= type(params.n) %} {%= params.ws.name %}\n", &[("n", "21")]);
        assert_eq!(r.markdown, "42 number ws1\n");
        let r = run_body("x\n", &[("n", "abc")]);
        assert_eq!(r.status, PageStatus::Failed);
        assert!(r.error.unwrap().message.contains("must be a number"));
    }

    #[test]
    fn statement_budget_stops() {
        let r = run_body("{% let i = 0; for true { i = i + 1; } %}\n", &[]);
        assert_eq!(r.status, PageStatus::Failed);
        assert!(r.error.unwrap().message.contains("budget"));
    }

    #[test]
    fn server_functions_are_called() {
        struct Hosts;
        impl PageServer for Hosts {
            fn call(&self, name: &str, _: &[Value]) -> Option<Result<Value, String>> {
                (name == "query").then(|| Ok(Value::array(vec![Value::Number(1.0), Value::Number(2.0)])))
            }
        }
        let r = run_with("{%@\n @name = t\n%}\n{%= len(query(\"x\")) %}\n", &[], &Hosts);
        assert_eq!(r.markdown, "2\n");
    }

    #[test]
    fn disallowed_and_unknown_functions_point_at_the_template() {
        let v = validate("{%@\n @name = t\n%}\ntext\n{%\nsleep(1);\n   nope();\n%}\n", None);
        assert!(!v.ok());
        assert_eq!(v.errors.len(), 2, "{:?}", v.errors);
        assert_eq!(v.errors[0].line, 6);
        assert!(v.errors[0].message.contains("not allowed"));
        assert_eq!((v.errors[1].line, v.errors[1].col), (7, 4));
        assert!(v.errors[1].message.contains("Unknown function"));
        let ai = validate("{%@\n @name = t\n%}\n{% let a = ai_ask(\"x\"); %}\n", None);
        assert!(ai.errors[0].message.contains("not available in ActionPage yet"), "{:?}", ai.errors);
    }

    #[test]
    fn valid_template_and_syntax_errors() {
        let v = validate("{%@\n @name = t\n%}\n{% let rows = query(\"book/runs\"); %}\n{%= table(rows) %}\n", None);
        assert!(v.ok(), "{:?}", v.errors);
        let v = validate("{%@\n @name = t\n%}\n# a\n{% if true { %}\nx\n", None);
        assert!(!v.ok());
        assert!(v.errors[0].line > 0, "{:?}", v.errors);
        let v = validate("no header {% x", None);
        assert!(v.page.is_none());
        assert_eq!(v.errors[0].line, 1);
    }

    #[test]
    fn durations() {
        assert_eq!(query_duration_ms("24h"), Some(86_400_000));
        assert_eq!(query_duration_ms("7d"), Some(7 * 86_400_000));
        assert_eq!(query_duration_ms("0h"), None);
        assert_eq!(query_duration_ms("h"), None);
        assert_eq!(query_duration_ms("5x"), None);
        assert!(!valid_name("run") && !valid_name("new") && valid_name("runs"));
        assert!(validate("{%@\n @name = new\n%}\nx\n", None).warnings[0].message.contains("@name is not used"));
    }
}
