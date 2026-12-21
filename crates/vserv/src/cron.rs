// SPDX-License-Identifier: AGPL-3.0-only

//! Five-field cron (`minute hour day-of-month month day-of-week`) in the server's local time.
//! Fields take `*`, numbers, lists `a,b`, ranges `a-b` and steps `*/n`, `a-b/n`. Day-of-week is
//! 0-7 (0 and 7 are Sunday). As in classic cron, when both day fields are restricted a day matches
//! if either matches.

use chrono::{Datelike, Duration, Local, NaiveDate, TimeZone, Timelike};

#[derive(Debug, Clone, PartialEq)]
pub struct Cron {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    dom: Vec<u32>,
    months: Vec<u32>,
    dow: Vec<u32>,
    dom_any: bool,
    dow_any: bool,
}

fn field(s: &str, lo: u32, hi: u32, name: &str) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, st)) => (r, st.parse::<u32>().map_err(|_| format!("{name}: bad step {st:?}"))?),
            None => (part, 1),
        };
        if step == 0 {
            return Err(format!("{name}: step must be 1 or more"));
        }
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((x, y)) = range.split_once('-') {
            let num = |v: &str| v.parse::<u32>().map_err(|_| format!("{name}: bad value {v:?}"));
            (num(x)?, num(y)?)
        } else {
            let v = range.parse::<u32>().map_err(|_| format!("{name}: bad value {range:?}"))?;
            (v, if part.contains('/') { hi } else { v })
        };
        if a < lo || b > hi || a > b {
            return Err(format!("{name}: {part:?} is outside {lo}-{hi}"));
        }
        out.extend((a..=b).step_by(step as usize));
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

impl Cron {
    pub fn parse(expr: &str) -> Result<Cron, String> {
        let f: Vec<&str> = expr.split_whitespace().collect();
        if f.len() != 5 {
            return Err("cron needs 5 fields: minute hour day-of-month month day-of-week".into());
        }
        let mut dow = field(f[4], 0, 7, "day-of-week")?;
        if dow.contains(&7) {
            dow.retain(|d| *d != 7);
            if !dow.contains(&0) {
                dow.insert(0, 0);
            }
        }
        Ok(Cron {
            minutes: field(f[0], 0, 59, "minute")?,
            hours: field(f[1], 0, 23, "hour")?,
            dom: field(f[2], 1, 31, "day-of-month")?,
            months: field(f[3], 1, 12, "month")?,
            dow,
            dom_any: f[2] == "*",
            dow_any: f[4] == "*",
        })
    }

    fn day_ok(&self, d: NaiveDate) -> bool {
        if !self.months.contains(&d.month()) {
            return false;
        }
        let dom = self.dom.contains(&d.day());
        let dow = self.dow.contains(&d.weekday().num_days_from_sunday());
        match (self.dom_any, self.dow_any) {
            (true, true) => true,
            (false, true) => dom,
            (true, false) => dow,
            (false, false) => dom || dow,
        }
    }

    /// The first fire time strictly after `after_ms` (epoch ms), within about 5 years.
    pub fn next_after(&self, after_ms: i64) -> Option<i64> {
        let start = Local.timestamp_millis_opt(after_ms).single()? + Duration::minutes(1);
        let start = start.with_second(0)?.with_nanosecond(0)?;
        let mut day = start.date_naive();
        for _ in 0..(366 * 5) {
            if self.day_ok(day) {
                for &h in &self.hours {
                    for &m in &self.minutes {
                        let Some(naive) = day.and_hms_opt(h, m, 0) else { continue };
                        // A time skipped by a DST change does not exist; an ambiguous one fires once.
                        let Some(t) = Local.from_local_datetime(&naive).earliest() else { continue };
                        if t >= start {
                            return Some(t.timestamp_millis());
                        }
                    }
                }
            }
            day = day.succ_opt()?;
        }
        None
    }

    /// The next `n` fire times after `after_ms`.
    pub fn upcoming(&self, after_ms: i64, n: usize) -> Vec<i64> {
        let mut out = Vec::with_capacity(n);
        let mut t = after_ms;
        while out.len() < n {
            match self.next_after(t) {
                Some(x) => {
                    out.push(x);
                    t = x;
                }
                None => break,
            }
        }
        out
    }

    /// Smallest gap between consecutive fires over the next `n` fires (minutes).
    pub fn min_gap_min(&self, after_ms: i64, n: usize) -> Option<i64> {
        let v = self.upcoming(after_ms, n);
        v.windows(2).map(|w| (w[1] - w[0]) / 60_000).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_ms(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> i64 {
        Local.with_ymd_and_hms(y, mo, d, h, mi, 0).earliest().unwrap().timestamp_millis()
    }

    #[test]
    fn parses_and_computes_next_times() {
        let c = Cron::parse("30 3 * * *").unwrap();
        assert_eq!(c.next_after(local_ms(2026, 12, 5, 2, 0)), Some(local_ms(2026, 12, 5, 3, 30)));
        assert_eq!(c.next_after(local_ms(2026, 12, 5, 3, 30)), Some(local_ms(2026, 12, 6, 3, 30)));
        // Mondays 09:00 (2026-12-07 is a Monday).
        let c = Cron::parse("0 9 * * 1").unwrap();
        assert_eq!(c.next_after(local_ms(2026, 12, 5, 10, 0)), Some(local_ms(2026, 12, 7, 9, 0)));
        let c = Cron::parse("*/15 * * * *").unwrap();
        assert_eq!(
            c.upcoming(local_ms(2026, 12, 5, 10, 7), 2),
            vec![local_ms(2026, 12, 5, 10, 15), local_ms(2026, 12, 5, 10, 30)]
        );
        assert_eq!(c.min_gap_min(local_ms(2026, 12, 5, 10, 0), 10), Some(15));
        // Sunday as 7; 1st of the month OR Sunday.
        let c = Cron::parse("0 0 1 * 7").unwrap();
        assert_eq!(c.next_after(local_ms(2026, 12, 5, 0, 0)), Some(local_ms(2026, 12, 6, 0, 0)));
        assert!(Cron::parse("0 0 31 2 *").unwrap().next_after(local_ms(2026, 1, 1, 0, 0)).is_none());
    }

    #[test]
    fn rejects_bad_expressions() {
        for bad in ["* * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5-1 * * * *", "a * * * *"] {
            assert!(Cron::parse(bad).is_err(), "{bad}");
        }
    }
}
