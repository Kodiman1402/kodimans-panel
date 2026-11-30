//! Host metrics for the dashboard: load, CPU, memory, uptime, disk.
//!
//! Everything is read from `/proc` (Linux) or `statvfs` (any Unix). A missing
//! file is a state, not an error: the dashboard of a macOS sandbox simply shows
//! "nicht verfügbar" for the parts that do not exist there.
//!
//! CPU usage needs two samples — `/proc/stat` counts ticks since boot. The
//! daemon keeps the previous [`CpuSample`] and passes it in; the first call
//! after a restart therefore reports the average since boot, not a spike.

use std::path::Path;

/// One `/proc/stat` reading of the aggregate `cpu` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSample {
    busy: u64,
    total: u64,
}

impl CpuSample {
    /// Percentage of busy ticks between `earlier` and `self`.
    ///
    /// `None` when no time passed (two calls in the same tick) or the counters
    /// went backwards (a reboot between the samples).
    pub fn usage_percent(&self, earlier: &Self) -> Option<f64> {
        let total = self.total.checked_sub(earlier.total)?;
        let busy = self.busy.checked_sub(earlier.busy)?;
        (total > 0).then(|| (busy as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub load: Option<(f64, f64, f64)>,
    pub cores: Option<u32>,
    pub cpu_percent: Option<f64>,
    pub memory_total: Option<u64>,
    pub memory_available: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub disk_total: Option<u64>,
    pub disk_available: Option<u64>,
}

/// Read everything that is available; `disk_path` is normally the panel root.
///
/// Returns the fresh sample so the caller can keep it for the next call.
pub fn read(disk_path: &Path, previous: Option<CpuSample>) -> (Stats, Option<CpuSample>) {
    let (sample, cores) = read_file("/proc/stat")
        .and_then(|body| parse_proc_stat(&body))
        .map(|(sample, cores)| (Some(sample), Some(cores)))
        .unwrap_or((None, None));

    let cpu_percent = match (sample, previous) {
        (Some(now), Some(before)) => now.usage_percent(&before),
        _ => None,
    };

    let (memory_total, memory_available) = read_file("/proc/meminfo")
        .and_then(|body| parse_meminfo(&body))
        .map(|(total, available)| (Some(total), Some(available)))
        .unwrap_or((None, None));

    let (disk_total, disk_available) = disk_usage(disk_path)
        .map(|(total, available)| (Some(total), Some(available)))
        .unwrap_or((None, None));

    let stats = Stats {
        load: read_file("/proc/loadavg").and_then(|body| parse_loadavg(&body)),
        cores,
        cpu_percent,
        memory_total,
        memory_available,
        uptime_secs: read_file("/proc/uptime").and_then(|body| parse_uptime(&body)),
        disk_total,
        disk_available,
    };

    (stats, sample)
}

fn read_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// `0.52 0.58 0.59 2/512 12345` → the three load averages.
pub fn parse_loadavg(body: &str) -> Option<(f64, f64, f64)> {
    let mut parts = body.split_whitespace();
    let one = parts.next()?.replace(',', ".").parse().ok()?;
    let five = parts.next()?.replace(',', ".").parse().ok()?;
    let fifteen = parts.next()?.replace(',', ".").parse().ok()?;
    Some((one, five, fifteen))
}

/// `MemTotal: 16315320 kB` → total and available bytes.
///
/// `MemAvailable` is the kernel's own estimate; without it (kernels before
/// 3.14) free + buffers + cached is the documented fallback.
pub fn parse_meminfo(body: &str) -> Option<(u64, u64)> {
    let mut total_kb = None;
    let mut available_kb = None;
    let mut free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;

    for line in body.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = rest.split_whitespace().next().and_then(|v| v.parse().ok()) else {
            continue;
        };
        match key {
            "MemTotal" => total_kb = Some(value),
            "MemAvailable" => available_kb = Some(value),
            "MemFree" => free_kb = value,
            "Buffers" => buffers_kb = value,
            "Cached" => cached_kb = value,
            _ => {}
        }
    }

    let total_kb: u64 = total_kb?;
    let available_kb = available_kb.unwrap_or_else(|| free_kb + buffers_kb + cached_kb);
    Some((total_kb * 1024, available_kb.min(total_kb) * 1024))
}

/// Aggregate `cpu` line → sample plus the number of `cpuN` lines (cores).
///
/// `idle` and `iowait` count as not busy; everything else (user, nice, system,
/// irq, softirq, steal) counts as busy.
pub fn parse_proc_stat(body: &str) -> Option<(CpuSample, u32)> {
    let mut sample = None;
    let mut cores = 0u32;

    for line in body.lines() {
        if line.starts_with("cpu ") {
            let values: Vec<u64> = line
                .split_whitespace()
                .skip(1)
                .filter_map(|value| value.parse().ok())
                .collect();
            if values.len() < 4 {
                return None;
            }
            let busy: u64 = values
                .iter()
                .enumerate()
                .filter(|(index, _)| !matches!(index, 3 | 4))
                .map(|(_, value)| *value)
                .sum();
            let total: u64 = values.iter().sum();
            sample = Some(CpuSample { busy, total });
        } else if line.starts_with("cpu") {
            cores += 1;
        }
    }

    sample.map(|sample| (sample, cores.max(1)))
}

/// `12345.67 98765.43` → whole seconds since boot.
pub fn parse_uptime(body: &str) -> Option<u64> {
    body.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|seconds| seconds.max(0.0) as u64)
}

/// Total and available bytes of the filesystem holding `path`.
// The casts are no-ops on 64-bit targets and widen `c_ulong` on 32-bit ones;
// clippy only sees this host.
#[allow(clippy::unnecessary_cast)]
pub fn disk_usage(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated string and `buf` points to
    // writable memory of the right type; statvfs only writes into `buf`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statvfs returned 0, so it initialised the whole struct.
    let buf = unsafe { buf.assume_init() };

    let block = buf.f_frsize as u64;
    let total = (buf.f_blocks as u64).saturating_mul(block);
    let available = (buf.f_bavail as u64).saturating_mul(block);
    Some((total, available))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_load_averages() {
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/512 12345\n"),
            Some((0.52, 0.58, 0.59))
        );
        assert_eq!(parse_loadavg("1,5 2,5 3,5"), Some((1.5, 2.5, 3.5)));
        assert_eq!(parse_loadavg(""), None);
        assert_eq!(parse_loadavg("0.1 0.2"), None);
    }

    #[test]
    fn parses_meminfo_with_mem_available() {
        let body = "MemTotal:       16315320 kB\nMemFree:          204800 kB\n\
                    MemAvailable:    8192000 kB\nBuffers:          102400 kB\nCached:          4096000 kB\n\
                    SwapTotal:       2097148 kB\n";
        assert_eq!(
            parse_meminfo(body),
            Some((16_315_320 * 1024, 8_192_000 * 1024))
        );
    }

    #[test]
    fn falls_back_to_free_buffers_cached_without_mem_available() {
        let body = "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 200 kB\n";
        assert_eq!(parse_meminfo(body), Some((1000 * 1024, 350 * 1024)));
    }

    #[test]
    fn available_memory_never_exceeds_the_total() {
        let body = "MemTotal: 1000 kB\nMemAvailable: 4000 kB\n";
        assert_eq!(parse_meminfo(body), Some((1000 * 1024, 1000 * 1024)));
    }

    #[test]
    fn parses_the_aggregate_cpu_line_and_counts_cores() {
        // user nice system idle iowait irq softirq steal
        let body = "cpu  100 0 50 800 50 0 0 0 0 0\n\
                    cpu0 50 0 25 400 25 0 0 0 0 0\n\
                    cpu1 50 0 25 400 25 0 0 0 0 0\n\
                    intr 12345\n";
        let (sample, cores) = parse_proc_stat(body).unwrap();
        assert_eq!(cores, 2);
        // busy = 100 + 50 + 0 + 0 = 150, idle + iowait = 850, total = 1000
        assert_eq!(sample.busy, 150);
        assert_eq!(sample.total, 1000);
    }

    #[test]
    fn cpu_usage_is_the_delta_between_two_samples() {
        let first = CpuSample {
            busy: 100,
            total: 1000,
        };
        let second = CpuSample {
            busy: 300,
            total: 2000,
        };
        // +200 busy of +1000 total
        assert_eq!(second.usage_percent(&first), Some(20.0));
        // Two calls in the same tick cannot produce a percentage.
        assert_eq!(second.usage_percent(&second), None);
        // A counter that went backwards (reboot) is not a negative percentage.
        assert_eq!(first.usage_percent(&second), None);
    }

    #[test]
    fn parses_uptime() {
        assert_eq!(parse_uptime("12345.67 98765.43\n"), Some(12_345));
        assert_eq!(parse_uptime("0.00 0.00"), Some(0));
        assert_eq!(parse_uptime("keine Zahl"), None);
    }

    #[test]
    fn disk_usage_reports_a_real_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let (total, available) = disk_usage(dir.path()).expect("statvfs works on a temp dir");
        assert!(total > 0);
        assert!(available <= total);
    }

    #[test]
    fn a_missing_path_has_no_disk_usage() {
        assert_eq!(
            disk_usage(Path::new("/nonexistent/definitely/not/here")),
            None
        );
    }

    #[test]
    fn read_is_total_on_any_host() {
        // macOS has no `/proc`; the function must still answer, with `None` for
        // the Linux-only parts and disk usage for the rest.
        let dir = tempfile::tempdir().unwrap();
        let (stats, sample) = read(dir.path(), None);
        assert!(stats.disk_total.is_some());
        assert_eq!(stats.cpu_percent, None, "one sample is not a percentage");
        assert_eq!(sample.is_some(), stats.cores.is_some());
    }
}
