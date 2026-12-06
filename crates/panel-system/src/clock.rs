//! Wall clock of the host, without a date crate.
//!
//! The panel stores and sorts in UTC (`panel-web/src/view.rs::utc_stamp`), which
//! is unambiguous but does not match the clock in front of the admin: a nightly
//! run at 03:15 Berlin time is `02:15 UTC`. [`local_stamp`] therefore converts a
//! Unix timestamp into the host's own zone — `2026-11-30 16:02 CET` — so the
//! backup table can show both and nobody has to subtract hours in their head.
//!
//! `localtime_r` is used instead of pulling in a date/time crate: the panel only
//! needs one formatting call, and `/etc/localtime` is exactly the source the
//! operator configured with `timedatectl`.

use std::ffi::CStr;

/// Local time of this host for `secs`, e.g. `2026-11-30 16:02 CET`.
///
/// `None` when the C library cannot convert the value (a timestamp outside its
/// range) or the zone has no abbreviation; callers then fall back to UTC.
pub fn local_stamp(secs: i64) -> Option<String> {
    let time = secs as libc::time_t;
    if time as i64 != secs {
        // 32-bit `time_t`: the value would silently wrap into another decade.
        return None;
    }

    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `localtime_r` writes into the caller-owned `tm` and returns either
    // that pointer or NULL. Every field read below is set on success.
    let filled = unsafe { libc::localtime_r(&time, &mut tm) };
    if filled.is_null() {
        return None;
    }

    // `tm_zone` points into the C library's per-thread storage; copy it before
    // anything else touches the clock.
    let zone = if tm.tm_zone.is_null() {
        return None;
    } else {
        // SAFETY: a non-null `tm_zone` is a NUL-terminated C string.
        unsafe { CStr::from_ptr(tm.tm_zone) }
            .to_string_lossy()
            .to_string()
    };
    if zone.is_empty() {
        return None;
    }

    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02} {zone}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    ))
}

/// Calendar day of `secs` in the host's zone, e.g. `2026-12-06`.
///
/// The trash groups by day, and the directory name has to sort like a
/// calendar, so this is the ISO date without time or zone — `local_stamp`
/// already starts with it. `unix-<secs>` when the C library cannot convert the
/// value; that still names the entry uniquely.
pub fn day_stamp(secs: i64) -> String {
    match local_stamp(secs) {
        // `local_stamp` always starts with `YYYY-MM-DD`, which is ASCII.
        Some(text) if text.len() >= 10 => text[..10].to_string(),
        _ => format!("unix-{secs}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact zone depends on the machine; the shape and the arithmetic do
    /// not. A fixed timestamp keeps the test independent of the wall clock.
    #[test]
    fn renders_date_time_and_zone() {
        let stamp = local_stamp(1_796_000_000).expect("a normal timestamp converts");
        let bytes = stamp.as_bytes();
        assert_eq!(bytes[4], b'-', "{stamp}");
        assert_eq!(bytes[7], b'-', "{stamp}");
        assert_eq!(bytes[10], b' ', "{stamp}");
        assert_eq!(bytes[13], b':', "{stamp}");
        assert!(bytes[16] == b' ', "{stamp}");
        assert!(stamp.len() > 17, "the zone is appended: {stamp}");
        assert!(
            bytes[..17]
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b' ' | b':')),
            "{stamp}"
        );
    }

    /// 24 hours later is the next calendar day in every zone — the test stays
    /// true across DST changes, which is why only the date is compared.
    #[test]
    fn a_day_later_is_the_next_local_date() {
        let day = local_stamp(1_796_000_000).unwrap();
        let next = local_stamp(1_796_000_000 + 86_400).unwrap();
        assert_ne!(&day[..10], &next[..10], "{day} / {next}");
        assert_eq!(day.len(), next.len(), "{day} / {next}");
    }

    /// A value the C library rejects must not end up as `1900-01-01`.
    #[test]
    fn refuses_values_outside_the_range() {
        assert_eq!(local_stamp(i64::MAX), None);
    }

    #[test]
    fn the_day_is_the_date_part_of_the_local_stamp() {
        let day = day_stamp(1_796_000_000);
        assert_eq!(day.len(), 10, "{day}");
        assert_eq!(&day[..10], &local_stamp(1_796_000_000).unwrap()[..10]);
        // Outside the C library's range the number still names the day.
        assert_eq!(day_stamp(i64::MAX), format!("unix-{}", i64::MAX));
    }
}
