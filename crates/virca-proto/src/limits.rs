// SPDX-License-Identifier: AGPL-3.0-only

//! Per-run caps on `log()` and `report()` so a loop cannot flood disks, the network or the UI.
//! vgent applies them at the source; vserv applies them again on what it stores.
//!
//! The caps are per window (one hour), not per run: a run of days or weeks keeps sending after a
//! busy hour. A run that hits a cap keeps running; the extra lines of that window are dropped and
//! one note per window says how many.

use serde::{Deserialize, Serialize};

/// Length of one cap window.
pub const WINDOW_MS: i64 = 3_600_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct LogLimits {
    /// Longer log lines are cut (with a marker).
    pub max_line_bytes: usize,
    /// log() lines kept per run per hour.
    pub lines_per_hour: usize,
    /// log() bytes kept per run per hour.
    pub bytes_per_hour: usize,
    /// report() calls kept per run per hour.
    pub reports_per_hour: usize,
    /// report() bytes (JSON) kept per run per hour.
    pub report_bytes_per_hour: usize,
}

impl Default for LogLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 4096,
            lines_per_hour: 10_000,
            bytes_per_hour: 5 * 1024 * 1024,
            reports_per_hour: 1000,
            report_bytes_per_hour: 1024 * 1024,
        }
    }
}

impl LogLimits {
    /// Values outside these bounds are clamped, whatever a setting says.
    pub fn clamped(self) -> Self {
        Self {
            max_line_bytes: self.max_line_bytes.clamp(256, 64 * 1024),
            lines_per_hour: self.lines_per_hour.clamp(100, 1_000_000),
            bytes_per_hour: self.bytes_per_hour.clamp(64 * 1024, 256 * 1024 * 1024),
            reports_per_hour: self.reports_per_hour.clamp(10, 100_000),
            report_bytes_per_hour: self.report_bytes_per_hour.clamp(16 * 1024, 64 * 1024 * 1024),
        }
    }
}

/// Counts what a run has logged and reported in the current window, and decides what is kept.
#[derive(Debug, Clone, Default)]
pub struct LogMeter {
    pub limits: LogLimits,
    /// Start of the current window (epoch ms); 0 = not started.
    window_start: i64,
    lines: usize,
    bytes: usize,
    dropped_lines: usize,
    reports: usize,
    report_bytes: usize,
    dropped_reports: usize,
}

const CUT: &str = " …(truncated)";

impl LogMeter {
    pub fn new(limits: LogLimits) -> Self {
        Self { limits: limits.clamped(), ..Default::default() }
    }

    /// Moves to the window holding `now_ms`. Returns the note for the window that just closed, if
    /// it dropped anything. A clock that goes back stays in the current window.
    pub fn roll(&mut self, now_ms: i64) -> Option<String> {
        if self.window_start == 0 {
            self.window_start = now_ms;
            return None;
        }
        if now_ms < self.window_start + WINDOW_MS {
            return None;
        }
        let note = self.summary();
        let lim = self.limits;
        *self = Self { limits: lim, window_start: now_ms, ..Default::default() };
        note
    }

    /// The text to keep for one log line (cut if too long), or None when the window is over its cap.
    /// Call [`Self::roll`] first.
    pub fn log_line(&mut self, text: &str) -> Option<String> {
        if self.lines >= self.limits.lines_per_hour || self.bytes >= self.limits.bytes_per_hour {
            self.dropped_lines += 1;
            return None;
        }
        let kept = if text.len() > self.limits.max_line_bytes {
            let mut end = self.limits.max_line_bytes;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}{CUT}", &text[..end])
        } else {
            text.to_string()
        };
        self.lines += 1;
        self.bytes += kept.len();
        Some(kept)
    }

    /// Whether a report of `size` JSON bytes is kept. Call [`Self::roll`] first.
    pub fn report(&mut self, size: usize) -> bool {
        if self.reports >= self.limits.reports_per_hour
            || self.report_bytes.saturating_add(size) > self.limits.report_bytes_per_hour
        {
            self.dropped_reports += 1;
            return false;
        }
        self.reports += 1;
        self.report_bytes = self.report_bytes.saturating_add(size);
        true
    }

    /// One line describing what the current window dropped, if anything (used at the end of a run
    /// and when a window closes).
    pub fn summary(&self) -> Option<String> {
        if self.dropped_lines == 0 && self.dropped_reports == 0 {
            return None;
        }
        Some(format!(
            "log limit reached: dropped {} log line(s) and {} report(s) in this hour (limits per hour: {} lines, {} bytes, {} reports, {} report bytes)",
            self.dropped_lines,
            self.dropped_reports,
            self.limits.lines_per_hour,
            self.limits.bytes_per_hour,
            self.limits.reports_per_hour,
            self.limits.report_bytes_per_hour
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> LogLimits {
        LogLimits {
            max_line_bytes: 256,
            lines_per_hour: 100,
            bytes_per_hour: 1 << 20,
            reports_per_hour: 10,
            report_bytes_per_hour: 16 * 1024,
        }
    }

    #[test]
    fn caps_lines_bytes_and_reports_in_a_window() {
        let mut m = LogMeter::new(small());
        assert!(m.roll(1_000).is_none());
        let long = "é".repeat(300);
        let kept = m.log_line(&long).unwrap();
        assert!(kept.ends_with(CUT) && kept.len() <= 256 + CUT.len());
        for _ in 0..99 {
            assert!(m.log_line("x").is_some());
        }
        assert!(m.log_line("over").is_none());
        for _ in 0..10 {
            assert!(m.report(10));
        }
        assert!(!m.report(10));
        let s = m.summary().unwrap();
        assert!(s.contains("dropped 1 log line(s)") && s.contains("1 report(s)"), "{s}");
        assert!(LogMeter::new(LogLimits::default()).summary().is_none());
    }

    #[test]
    fn a_new_window_sends_again_with_one_note_for_the_last() {
        let mut m = LogMeter::new(small());
        let t0 = 10_000;
        assert!(m.roll(t0).is_none());
        for _ in 0..150 {
            let _ = m.log_line("x");
        }
        // Still the same hour: nothing more is kept and no note yet.
        assert!(m.roll(t0 + WINDOW_MS - 1).is_none());
        assert!(m.log_line("x").is_none());
        // Next hour: one note for the busy one, then lines flow again.
        let note = m.roll(t0 + WINDOW_MS).unwrap();
        assert!(note.contains("dropped 51 log line(s)"), "{note}");
        assert!(m.log_line("again").is_some());
        assert!(m.summary().is_none());
        // A quiet hour gives no note; a clock going back stays in the window.
        assert!(m.roll(t0 + 3 * WINDOW_MS).is_none());
        assert!(m.roll(t0).is_none());
        assert!(m.log_line("y").is_some());
    }
}
