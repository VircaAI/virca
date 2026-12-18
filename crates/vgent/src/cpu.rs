// SPDX-License-Identifier: AGPL-3.0-only

//! CPU seconds per wall second for the whole system and for this process.

use std::time::Instant;

pub struct CpuSampler {
    last: Instant,
    last_system: Option<f64>,
    last_self: f64,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    sys: sysinfo::System,
}

#[derive(Debug, Clone, Copy)]
pub struct CpuSample {
    pub system_cpu_per_sec: f64,
    pub self_cpu_per_sec: f64,
}

pub fn cores() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

impl CpuSampler {
    pub fn new() -> Self {
        #[allow(unused_mut)]
        let mut s = Self {
            last: Instant::now(),
            last_system: None,
            last_self: self_cpu_seconds(),
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            sys: sysinfo::System::new(),
        };
        s.last_system = s.system_busy_seconds();
        s
    }

    pub fn sample(&mut self) -> CpuSample {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64().max(0.001);
        let self_now = self_cpu_seconds();
        let self_rate = ((self_now - self.last_self) / dt).max(0.0);
        let sys_now = self.system_busy_seconds();
        let sys_rate = match (sys_now, self.last_system) {
            (Some(a), Some(b)) => ((a - b) / dt).max(0.0),
            _ => self.system_rate_fallback(),
        };
        self.last = now;
        self.last_self = self_now;
        self.last_system = sys_now;
        CpuSample { system_cpu_per_sec: round6(sys_rate), self_cpu_per_sec: round6(self_rate) }
    }

    /// Linux: busy jiffies from the aggregate `cpu` line of /proc/stat, in seconds.
    #[cfg(target_os = "linux")]
    fn system_busy_seconds(&mut self) -> Option<f64> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        let line = text.lines().next()?;
        let v: Vec<f64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        if v.len() < 4 {
            return None;
        }
        let idle = v[3] + v.get(4).copied().unwrap_or(0.0);
        let total: f64 = v.iter().take(8).sum();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
        Some((total - idle) / if hz > 0.0 { hz } else { 100.0 })
    }

    /// macOS: busy ticks across all CPUs from HOST_CPU_LOAD_INFO, in seconds.
    #[cfg(target_os = "macos")]
    fn system_busy_seconds(&mut self) -> Option<f64> {
        mac::busy_seconds()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn system_busy_seconds(&mut self) -> Option<f64> {
        None
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn system_rate_fallback(&mut self) -> f64 {
        0.0
    }

    /// Other OSes: global usage % from sysinfo, converted to CPU seconds per second.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn system_rate_fallback(&mut self) -> f64 {
        self.sys.refresh_cpu_usage();
        self.sys.global_cpu_usage() as f64 / 100.0 * cores() as f64
    }
}

#[cfg(unix)]
fn self_cpu_seconds() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0.0;
    }
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

#[cfg(windows)]
fn self_cpu_seconds() -> f64 {
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetProcessTimes(
            p: isize,
            create: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }
    let (mut c, mut e, mut k, mut u) = Default::default();
    // FILETIME counts 100 ns units.
    let secs = |t: &FileTime| ((t.high as u64) << 32 | t.low as u64) as f64 / 1e7;
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) } == 0 {
        return 0.0;
    }
    secs(&k) + secs(&u)
}

#[cfg(not(any(unix, windows)))]
fn self_cpu_seconds() -> f64 {
    0.0
}

/// Six decimals keep the agent's own tiny usage visible (e.g. 0.0003 CPU s/s).
fn round6(v: f64) -> f64 {
    (v * 1e6).round() / 1e6
}

#[cfg(target_os = "macos")]
mod mac {
    use std::sync::OnceLock;

    const HOST_CPU_LOAD_INFO: i32 = 3;
    const CPU_STATE_MAX: usize = 4; // user, system, idle, nice

    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics(host: u32, flavor: i32, info: *mut i32, count: *mut u32) -> i32;
    }

    fn host_port() -> u32 {
        static PORT: OnceLock<u32> = OnceLock::new();
        *PORT.get_or_init(|| unsafe { mach_host_self() })
    }

    pub fn busy_seconds() -> Option<f64> {
        let mut ticks = [0u32; CPU_STATE_MAX];
        let mut count = CPU_STATE_MAX as u32;
        let rc = unsafe { host_statistics(host_port(), HOST_CPU_LOAD_INFO, ticks.as_mut_ptr().cast(), &mut count) };
        if rc != 0 {
            return None;
        }
        let busy = ticks[0] as f64 + ticks[1] as f64 + ticks[3] as f64;
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
        Some(busy / if hz > 0.0 { hz } else { 100.0 })
    }
}
