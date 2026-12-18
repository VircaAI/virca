// SPDX-License-Identifier: AGPL-3.0-only

//! Logging shared by vgent and vserv.
//!
//! Keys read from the conf file:
//! `log.level` (default INFO), `log.format` (text|json), `log.console`, `log.file`,
//! `log.dir`, `log.color` (default true: ANSI colors in the log file too; view with `less -R`;
//! never on Windows),
//! `log.time` (utc|local, default utc: `2026-12-17T07:59:54Z` or `2026-12-17T16:59:54+09:00`),
//! `log.keep.days` (default 14; daily files older than this are deleted, 0 keeps all),
//! and per-module overrides such as `log.level.exec=DEBUG`.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub mod reader;
pub mod redact;

/// Where this process writes its daily log files, and their stem, once `init` has run with
/// `log.file` on.
static FILES: OnceLock<(PathBuf, String)> = OnceLock::new();

/// The folder and stem of this process's daily log files (`<dir>/<stem>.log.<date>`); None when
/// `log.file=false`.
pub fn files() -> Option<(PathBuf, String)> {
    FILES.get().cloned()
}

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{filter::Directive, fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter, Layer};
use virca_conf::{Conf, ConfError};

/// Keep the returned guard alive for the life of the process so buffered file logs are flushed.
pub struct LogGuard {
    _file: Option<WorkerGuard>,
}

pub fn init(conf: &Conf, home: &Path, file_stem: &str) -> anyhow::Result<LogGuard> {
    let filter = build_filter(conf)?;
    let fmt_val = conf.get_or("log.format", "text").trim();
    let json = match fmt_val.to_ascii_lowercase().as_str() {
        "text" => false,
        "json" => true,
        _ => {
            return Err(ConfError::BadValue {
                key: "log.format".into(),
                msg: format!("`{fmt_val}` must be `text` or `json`"),
            }
            .into());
        }
    };
    let time = log_time(conf)?;
    let console = conf.get_bool("log.console", true)?;
    let file = conf.get_bool("log.file", true)?;
    // Colors make levels and targets easy to spot in `tail -f` / `less -R`. JSON never gets them,
    // and neither does Windows, where Notepad and most viewers would show the escape codes as text.
    let color = conf.get_bool("log.color", true)? && !json && !cfg!(windows);

    let mut layers: Vec<Box<dyn Layer<_> + Send + Sync>> = Vec::new();
    if console {
        let l = fmt::layer().with_ansi(color && std::io::stderr().is_terminal()).with_writer(Masked(std::io::stderr));
        layers.push(if json { l.json().with_timer(Seconds(time)).boxed() } else { l.event_format(Line(time)).boxed() });
    }
    let mut guard = None;
    if file {
        // Relative to the program's home; `~/` is the user's home; absolute as is.
        let v = conf.get_or("log.dir", "logs");
        let dir = match (v.trim().strip_prefix("~/"), std::env::var_os("HOME")) {
            (Some(rest), Some(h)) => std::path::PathBuf::from(h).join(rest),
            _ => home.join(v.trim()),
        };
        std::fs::create_dir_all(&dir)?;
        let _ = FILES.set((dir.clone(), file_stem.to_string()));
        let keep = keep_days(conf)?;
        if keep > 0 {
            prune_daily_logs(&dir, file_stem, keep, today());
            let (dir, stem) = (dir.clone(), file_stem.to_string());
            std::thread::Builder::new().name("log-prune".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
                prune_daily_logs(&dir, &stem, keep, today());
            })?;
        }
        let appender = tracing_appender::rolling::daily(&dir, format!("{file_stem}.log"));
        let (writer, g) = tracing_appender::non_blocking(appender);
        guard = Some(g);
        let l = fmt::layer().with_ansi(color).with_writer(Masked(writer));
        layers.push(if json { l.json().with_timer(Seconds(time)).boxed() } else { l.event_format(Line(time)).boxed() });
    }
    tracing_subscriber::registry().with(filter).with(layers).try_init()?;
    Ok(LogGuard { _file: guard })
}

/// `log.time`: which clock the log timestamps use. Daily files still roll over at UTC midnight.
fn log_time(conf: &Conf) -> Result<LogTime, ConfError> {
    let v = conf.get_or("log.time", "utc").trim();
    match v.to_ascii_lowercase().as_str() {
        "utc" => Ok(LogTime::Utc),
        "local" => Ok(LogTime::Local),
        _ => Err(ConfError::BadValue { key: "log.time".into(), msg: format!("`{v}` must be `utc` or `local`") }),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum LogTime {
    Utc,
    Local,
}

/// Now as RFC 3339 text to the second, in UTC (`Z`) or local time with its offset.
fn now_text(t: LogTime) -> String {
    match t {
        LogTime::Utc => {
            let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
            format_secs(d.as_secs() as i64)
        }
        LogTime::Local => chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
    }
}

fn build_filter(conf: &Conf) -> Result<EnvFilter, ConfError> {
    let base_raw = conf.get_or("log.level", "INFO").trim();
    let base: Directive = base_raw.to_ascii_lowercase().parse().map_err(|_| ConfError::BadValue {
        key: "log.level".into(),
        msg: format!("`{base_raw}` is not a valid log level"),
    })?;
    let mut filter = EnvFilter::default().add_directive(base);
    for key in conf.keys() {
        if let Some(module) = key.strip_prefix("log.level.") {
            let Some(level) = conf.get(key).map(str::trim).filter(|s| !s.is_empty()) else { continue };
            let dir_str = format!("{module}={}", level.to_ascii_lowercase());
            let dir: Directive = dir_str.parse().map_err(|_| ConfError::BadValue {
                key: key.to_string(),
                msg: format!("`{level}` is not a valid log level"),
            })?;
            filter = filter.add_directive(dir);
        }
    }
    Ok(filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_base_and_module_filters() {
        let c = Conf::parse("log.level=WARN\nlog.level.exec=DEBUG\nlog.level.empty=\n", "t").unwrap();
        let f = build_filter(&c).unwrap();
        let s = f.to_string();
        assert!(s.contains("warn") && s.contains("exec=debug"), "{s}");

        let bad = Conf::parse("log.level.exec=NOPE\n", "t").unwrap();
        assert!(build_filter(&bad).is_err());
    }

    #[test]
    fn writer_masks_secrets() {
        use std::io::Write;
        let mut out = MaskedWriter(Vec::new());
        out.write_all(b"2026-12-17T00:00:00Z  WARN notify: send failed password=hunter2hunter\n").unwrap();
        assert_eq!(
            String::from_utf8(out.0).unwrap(),
            "2026-12-17T00:00:00Z  WARN notify: send failed password=******\n"
        );
    }

    #[test]
    fn reads_log_time() {
        let t = |s: &str| log_time(&Conf::parse(s, "t").unwrap());
        assert_eq!(t("").unwrap(), LogTime::Utc);
        assert_eq!(t("log.time=Local\n").unwrap(), LogTime::Local);
        assert!(t("log.time=kst\n").is_err());
        let local = now_text(LogTime::Local);
        assert!(
            local.len() == 25 && (local.ends_with(":00") || local.ends_with(":30") || local.ends_with(":45")),
            "{local}"
        );
    }
}

/// Writes log output with secrets masked (`******`, see [`redact`]), so no file or console ever
/// holds them. Each event reaches the writer as one formatted line.
#[derive(Clone)]
struct Masked<M>(M);

impl<'a, M: fmt::MakeWriter<'a>> fmt::MakeWriter<'a> for Masked<M> {
    type Writer = MaskedWriter<M::Writer>;
    fn make_writer(&'a self) -> Self::Writer {
        MaskedWriter(self.0.make_writer())
    }
}

struct MaskedWriter<W>(W);

impl<W: std::io::Write> std::io::Write for MaskedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match std::str::from_utf8(buf) {
            Ok(s) => self.0.write_all(redact::redact(s).as_bytes())?,
            Err(_) => self.0.write_all(buf)?,
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Text line: `<time> <LEVEL> <target>: <message> key=value ...`. With colors the time is dim, the
/// level bold in its color (ERROR red, WARN yellow, INFO green, DEBUG blue, TRACE magenta) and the
/// target bold cyan, so what happened and where stand out in `tail -f`.
struct Line(LogTime);

impl<S, N> fmt::FormatEvent<S, N> for Line
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &fmt::FmtContext<'_, S, N>,
        mut w: fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let time = now_text(self.0);
        let meta = event.metadata();
        let level = *meta.level();
        if w.has_ansi_escapes() {
            let c = match level {
                tracing::Level::ERROR => "31",
                tracing::Level::WARN => "33",
                tracing::Level::INFO => "32",
                tracing::Level::DEBUG => "34",
                tracing::Level::TRACE => "35",
            };
            write!(w, "\x1b[2m{time}\x1b[0m \x1b[1;{c}m{level:>5}\x1b[0m \x1b[1;36m{}\x1b[0m: ", meta.target())?;
        } else {
            write!(w, "{time} {level:>5} {}: ", meta.target())?;
        }
        ctx.field_format().format_fields(w.by_ref(), event)?;
        writeln!(w)
    }
}

/// `log.keep.days` (default 14): how many days of log files to keep; 0 keeps everything. vgent uses
/// the same value for its per-run logs.
pub fn keep_days(conf: &Conf) -> Result<u64, ConfError> {
    conf.get_u64("log.keep.days", 14)
}

/// Days since the Unix epoch, today in UTC (the daily files roll over at UTC midnight).
fn today() -> i64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    d.as_secs() as i64 / 86_400
}

/// Deletes `<stem>.log.YYYY-MM-DD` files in `dir` whose date is `keep` or more days before `today`
/// (so `keep` days of files remain, today's included). Only names of that exact form are touched,
/// judged by the date in the name, and at most 10 000 entries are looked at.
fn prune_daily_logs(dir: &Path, stem: &str, keep: u64, today: i64) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let prefix = format!("{stem}.log.");
    for e in rd.flatten().take(10_000) {
        let name = e.file_name();
        let Some(date) = name.to_str().and_then(|n| n.strip_prefix(&prefix)).and_then(parse_date) else { continue };
        if today - date >= keep as i64 {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// `YYYY-MM-DD` to days since the Unix epoch.
fn parse_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d): (i64, i64, i64) = (s[0..4].parse().ok()?, s[5..7].parse().ok()?, s[8..10].parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Log timestamps to the second (2026-12-09T17:43:19Z, or with the local offset); finer precision
/// adds nothing for reading logs.
struct Seconds(LogTime);

impl fmt::time::FormatTime for Seconds {
    fn format_time(&self, w: &mut fmt::format::Writer<'_>) -> std::fmt::Result {
        w.write_str(&now_text(self.0))
    }
}

/// RFC 3339 UTC text for seconds since the Unix epoch.
fn format_secs(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}

#[cfg(test)]
mod time_tests {
    use super::{format_secs, parse_date, prune_daily_logs};

    #[test]
    fn formats_utc_seconds() {
        assert_eq!(format_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_secs(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_secs(1_796_837_399), "2026-12-09T17:29:59Z");
    }

    #[test]
    fn parses_dates_back_to_days() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-02-29"), Some(951_782_400 / 86_400));
        assert_eq!(parse_date("2026-12-09"), Some(1_796_837_399 / 86_400));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("20261209"), None);
    }

    #[test]
    fn prunes_only_old_daily_files() {
        let dir = std::env::temp_dir().join(format!("virca-log-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let today = parse_date("2026-12-09").unwrap();
        for n in [
            "vgent.log.2026-12-09",
            "vgent.log.2026-11-26",
            "vgent.log.2026-11-25",
            "vgent.log.2025-01-01",
            "vserv.log.2025-01-01",
            "vgent.out",
            "vgent.log.notadate",
        ] {
            std::fs::write(dir.join(n), "x").unwrap();
        }
        prune_daily_logs(&dir, "vgent", 14, today);
        let mut left: Vec<String> =
            std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        left.sort();
        // 14 days kept: 2026-11-26 .. 2026-12-09. Other programs' files and other names stay.
        assert_eq!(
            left,
            ["vgent.log.2026-11-26", "vgent.log.2026-12-09", "vgent.log.notadate", "vgent.out", "vserv.log.2025-01-01"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
