//! Timestamp conversion utilities matching `archive_time.c` and
//! `archive_time_private.h`:
//! - NTFS 100-nanosecond ticks since 1601-01-01 UTC <-> Unix `(secs, nsecs)`
//! - MS-DOS packed date/time <-> Unix seconds (both local-time matching C
//!   `mktime`/`localtime_r` via [`crate::core::parse_date::LocalTimeZone`], and explicit UTC)
//! - Pure-Rust civil calendar <-> Unix timestamp conversions (Howard Hinnant's
//!   overflow-free algorithm).

use crate::core::parse_date::LocalTimeZone;

/// Seconds between NTFS epoch (1601-01-01 00:00:00 UTC) and Unix epoch (1970-01-01 00:00:00 UTC).
pub const NTFS_EPOCH_TIME: u64 = 11_644_473_600;

/// NTFS ticks (100-nanosecond intervals) per second.
pub const NTFS_TICKS: u64 = 10_000_000;

/// NTFS tick offset of the Unix epoch (`NTFS_EPOCH_TIME * NTFS_TICKS`).
pub const NTFS_EPOCH_TICKS: u64 = NTFS_EPOCH_TIME * NTFS_TICKS;

/// Minimum MS-DOS packed timestamp: 1980-01-01 00:00:00 (`0x0021_0000`).
pub const DOS_MIN_TIME: u32 = 0x0021_0000;

/// Maximum MS-DOS packed timestamp: 2107-12-31 23:59:58 (`0xff9f_bf7d`).
pub const DOS_MAX_TIME: u32 = 0xff9f_bf7d;

// ---------------------------------------------------------------------------
// Broken-down civil date/time (Gregorian calendar)
// ---------------------------------------------------------------------------

/// Gregorian calendar date and wall-clock time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CivilDateTime {
    /// Full calendar year (e.g. `2025`, `1970`, `1601`).
    pub year: i64,
    /// Month of year (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Hour of day (`0..=23`).
    pub hour: u8,
    /// Minute of hour (`0..=59`).
    pub minute: u8,
    /// Second of minute (`0..=59`).
    pub second: u8,
}

/// Convert a Gregorian calendar date `(year, month 1..=12, day 1..=31)` to days
/// since the Unix epoch (1970-01-01).
///
/// Uses Howard Hinnant's proleptic Gregorian algorithm.
#[inline]
pub fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    // Normalize month (1-based) so out-of-range months roll into years cleanly.
    let m0 = month.checked_sub(1)?;
    let y_adj = year.checked_add(m0.div_euclid(12))?;
    let m = m0.rem_euclid(12) + 1;

    let y = if m <= 2 { y_adj.checked_sub(1)? } else { y_adj };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + day.checked_sub(1)?;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Convert days since 1970-01-01 into `(year, month 1..=12, day 1..=31)`.
#[inline]
pub fn civil_from_days(days: i64) -> Option<(i64, u8, u8)> {
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y.checked_add(1)? } else { y };
    Some((year, m as u8, d as u8))
}

/// Day of week (`0` = Sunday .. `6` = Saturday) from days since 1970-01-01 (Thursday = 4).
#[inline]
pub const fn weekday_from_days(days: i64) -> u8 {
    (days.rem_euclid(7) + 4).rem_euclid(7) as u8
}

/// Returns `true` if `year` is a Gregorian leap year.
#[inline]
pub const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Days in a Gregorian month (`month` in `1..=12`).
#[inline]
pub const fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert a UTC [`CivilDateTime`] (allowing unnormalized field values like `mktime`)
/// into Unix seconds since 1970-01-01 00:00:00 UTC.
pub fn civil_to_unix_raw(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

/// Convert a UTC [`CivilDateTime`] to Unix seconds.
#[inline]
pub fn civil_to_unix(dt: CivilDateTime) -> Option<i64> {
    civil_to_unix_raw(
        dt.year,
        i64::from(dt.month),
        i64::from(dt.day),
        i64::from(dt.hour),
        i64::from(dt.minute),
        i64::from(dt.second),
    )
}

/// Convert Unix seconds since 1970-01-01 00:00:00 UTC to a UTC [`CivilDateTime`].
#[inline]
pub fn unix_to_civil(unix_secs: i64) -> Option<CivilDateTime> {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days)?;
    let hour = (secs_of_day / 3_600) as u8;
    let minute = ((secs_of_day % 3_600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;
    Some(CivilDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

// ---------------------------------------------------------------------------
// NTFS <-> Unix conversions (archive_time.c)
// ---------------------------------------------------------------------------

/// Combine Windows `FILETIME` low/high 32-bit parts into a 64-bit NTFS tick count.
///
/// Mirrors `__archive_FILETIME_to_ntfs`.
#[inline]
pub const fn filetime_to_ntfs(low_date_time: u32, high_date_time: u32) -> u64 {
    ((high_date_time as u64) << 32) | (low_date_time as u64)
}

/// Convert NTFS 100-nanosecond ticks since 1601-01-01 UTC to Unix `(secs, nsecs)`.
///
/// Mirrors `__archive_ntfs_to_unix`: `nsecs` is always in `0..1_000_000_000`
/// (floor-divided so negative timestamps fold the sign entirely into `secs`).
#[inline]
pub const fn ntfs_to_unix(ntfs: u64) -> (i64, u32) {
    if ntfs >= NTFS_EPOCH_TICKS {
        let shifted = ntfs - NTFS_EPOCH_TICKS;
        let secs = (shifted / NTFS_TICKS) as i64;
        let nsecs = ((shifted % NTFS_TICKS) * 100) as u32;
        (secs, nsecs)
    } else {
        let value = (ntfs as i64) - (NTFS_EPOCH_TICKS as i64);
        let secs = value.div_euclid(NTFS_TICKS as i64);
        let rem = value.rem_euclid(NTFS_TICKS as i64);
        let nsecs = (rem as u32) * 100;
        (secs, nsecs)
    }
}

/// Convert Unix `(secs, nsecs)` to NTFS 100-nanosecond ticks since 1601-01-01 UTC.
///
/// Mirrors `__archive_unix_to_ntfs`: saturates to `0` before 1601-01-01 and to
/// `u64::MAX` on overflow.
#[inline]
pub const fn unix_to_ntfs(secs: i64, nsecs: u32) -> u64 {
    if secs < -(NTFS_EPOCH_TIME as i64) {
        return 0;
    }

    let base = if secs >= 0 {
        match (secs as u64).checked_add(NTFS_EPOCH_TIME) {
            Some(v) => v,
            None => return u64::MAX,
        }
    } else {
        NTFS_EPOCH_TIME - secs.unsigned_abs()
    };

    let ticks = match base.checked_mul(NTFS_TICKS) {
        Some(v) => v,
        None => return u64::MAX,
    };

    match ticks.checked_add((nsecs / 100) as u64) {
        Some(v) => v,
        None => u64::MAX,
    }
}

// ---------------------------------------------------------------------------
// Local time conversion helpers (delegating to parse_date::LocalTimeZone)
// ---------------------------------------------------------------------------

/// Convert a local broken-down wall-clock time (already converted to seconds
/// since epoch as if UTC) into Unix UTC seconds under `tz`, mimicking `mktime`
/// with `tm_isdst = -1`.
fn local_wall_to_utc(tz: &LocalTimeZone, wall_secs: i64) -> i64 {
    // Probe offsets 24 hours before and after the wall time to capture both
    // standard/DST states around any transition across all UTC offsets (-12h..=+14h).
    let (off_early, _) = tz.offset_at(wall_secs.saturating_sub(86_400));
    let (off_late, _) = tz.offset_at(wall_secs.saturating_add(86_400));

    let cand_early = wall_secs.saturating_sub(i64::from(off_early));
    if tz.offset_at(cand_early).0 == off_early {
        return cand_early;
    }
    let cand_late = wall_secs.saturating_sub(i64::from(off_late));
    if tz.offset_at(cand_late).0 == off_late {
        return cand_late;
    }
    // Spring-forward gap: use the pre-transition offset (matches POSIX mktime).
    cand_early
}

/// Convert Unix seconds to a local [`CivilDateTime`] using an explicit [`LocalTimeZone`].
pub fn unix_to_local_with_tz(unix_secs: i64, tz: &LocalTimeZone) -> Option<CivilDateTime> {
    let (offset, _) = tz.offset_at(unix_secs);
    unix_to_civil(unix_secs.checked_add(i64::from(offset))?)
}

/// Convert Unix seconds to a local [`CivilDateTime`] using the current process
/// timezone (`$TZ` or `/etc/localtime`).
pub fn unix_to_local(unix_secs: i64) -> Option<CivilDateTime> {
    LocalTimeZone::with_local(|tz| unix_to_local_with_tz(unix_secs, tz))
}

/// Convert a local broken-down date/time (allowing out-of-range fields like
/// `mktime`) to Unix seconds using an explicit [`LocalTimeZone`].
pub fn local_to_unix_raw_with_tz(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    tz: &LocalTimeZone,
) -> Option<i64> {
    let wall_secs = civil_to_unix_raw(year, month, day, hour, minute, second)?;
    Some(local_wall_to_utc(tz, wall_secs))
}

/// Convert a local broken-down date/time (allowing out-of-range fields like
/// `mktime`) to Unix seconds using the current process timezone.
pub fn local_to_unix_raw(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    LocalTimeZone::with_local(|tz| {
        local_to_unix_raw_with_tz(year, month, day, hour, minute, second, tz)
    })
}

// ---------------------------------------------------------------------------
// MS-DOS <-> Unix conversions (archive_time.c)
// ---------------------------------------------------------------------------

/// Unpack an MS-DOS 32-bit packed date/time into raw `(year, month, day, hour, min, sec)`.
///
/// Mirrors the bitfields in `__archive_dos_to_unix`:
/// - `year`: `1980..=2107`
/// - `month`: `0..=15` (unnormalized; `0` means month `-1` in `struct tm`)
/// - `day`: `0..=31`
/// - `hour`: `0..=31`
/// - `minute`: `0..=63`
/// - `second`: `0..=62` (even seconds only)
#[inline]
pub const fn unpack_dos_datetime(dos_time: u32) -> (i64, i64, i64, i64, i64, i64) {
    let ms_time = (dos_time & 0xffff) as i64;
    let ms_date = (dos_time >> 16) as i64;
    let year = ((ms_date >> 9) & 0x7f) + 1980;
    let month = (ms_date >> 5) & 0x0f;
    let day = ms_date & 0x1f;
    let hour = (ms_time >> 11) & 0x1f;
    let minute = (ms_time >> 5) & 0x3f;
    let second = (ms_time << 1) & 0x3e;
    (year, month, day, hour, minute, second)
}

/// Pack a [`CivilDateTime`] into an MS-DOS 32-bit date/time, clamping to
/// [`DOS_MIN_TIME`]..=[`DOS_MAX_TIME`] identically to `__archive_unix_to_dos`.
#[inline]
pub const fn pack_dos_datetime(dt: CivilDateTime) -> u32 {
    if dt.year < 1980 {
        return DOS_MIN_TIME;
    }
    if dt.year > 2107 {
        return DOS_MAX_TIME;
    }
    let year = (dt.year - 1980) as u32;
    let date = ((year & 0x7f) << 9) | ((dt.month as u32 & 0x0f) << 5) | (dt.day as u32 & 0x1f);
    let time = ((dt.hour as u32 & 0x1f) << 11)
        | ((dt.minute as u32 & 0x3f) << 5)
        | ((dt.second as u32 & 0x3e) >> 1);
    let dt_packed = (date << 16) | time;
    if dt_packed > DOS_MAX_TIME {
        DOS_MAX_TIME
    } else if dt_packed < DOS_MIN_TIME {
        DOS_MIN_TIME
    } else {
        dt_packed
    }
}

/// Convert an MS-DOS packed date/time to Unix seconds interpreting the DOS
/// fields in `tz`.
pub fn dos_to_unix_with_tz(dos_time: u32, tz: &LocalTimeZone) -> i64 {
    let (year, month, day, hour, minute, second) = unpack_dos_datetime(dos_time);
    local_to_unix_raw_with_tz(year, month, day, hour, minute, second, tz)
        .unwrap_or(i64::from(i32::MAX))
}

/// Convert Unix seconds to an MS-DOS packed date/time in `tz`.
pub fn unix_to_dos_with_tz(unix_time: i64, tz: &LocalTimeZone) -> u32 {
    match unix_to_local_with_tz(unix_time, tz) {
        Some(dt) => pack_dos_datetime(dt),
        None if unix_time > 0 => DOS_MAX_TIME,
        None => DOS_MIN_TIME,
    }
}

/// Convert an MS-DOS packed date/time to Unix seconds interpreting the DOS
/// fields in the current local timezone (`__archive_dos_to_unix`).
pub fn dos_to_unix(dos_time: u32) -> i64 {
    LocalTimeZone::with_local(|tz| dos_to_unix_with_tz(dos_time, tz))
}

/// Convert Unix seconds to an MS-DOS packed date/time in the current local
/// timezone (`__archive_unix_to_dos`).
pub fn unix_to_dos(unix_time: i64) -> u32 {
    LocalTimeZone::with_local(|tz| unix_to_dos_with_tz(unix_time, tz))
}

/// Convert an MS-DOS packed date/time to Unix seconds in UTC (timezone-independent).
pub fn dos_to_unix_utc(dos_time: u32) -> i64 {
    let (year, month, day, hour, minute, second) = unpack_dos_datetime(dos_time);
    civil_to_unix_raw(year, month, day, hour, minute, second).unwrap_or(i64::from(i32::MAX))
}

/// Convert Unix seconds to an MS-DOS packed date/time in UTC (timezone-independent).
pub fn unix_to_dos_utc(unix_time: i64) -> u32 {
    match unix_to_civil(unix_time) {
        Some(dt) => pack_dos_datetime(dt),
        None if unix_time > 0 => DOS_MAX_TIME,
        None => DOS_MIN_TIME,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfs_unix_roundtrips_and_negative_floor_division() {
        // Unix epoch 1970-01-01 00:00:00.000000000
        assert_eq!(unix_to_ntfs(0, 0), NTFS_EPOCH_TICKS);
        assert_eq!(ntfs_to_unix(NTFS_EPOCH_TICKS), (0, 0));

        // 100 ns before Unix epoch -> (-1, 999_999_900)
        assert_eq!(ntfs_to_unix(NTFS_EPOCH_TICKS - 1), (-1, 999_999_900));
        assert_eq!(unix_to_ntfs(-1, 999_999_900), NTFS_EPOCH_TICKS - 1);

        // NTFS epoch 1601-01-01 00:00:00
        assert_eq!(ntfs_to_unix(0), (-(NTFS_EPOCH_TIME as i64), 0));
        assert_eq!(unix_to_ntfs(-(NTFS_EPOCH_TIME as i64), 0), 0);

        // Before NTFS epoch clamps to 0
        assert_eq!(unix_to_ntfs(-(NTFS_EPOCH_TIME as i64) - 1, 0), 0);
        assert_eq!(unix_to_ntfs(i64::MIN, 0), 0);

        // Overflow clamps to u64::MAX
        assert_eq!(unix_to_ntfs(i64::MAX, 0), u64::MAX);

        // High bit set (ntfs > i64::MAX)
        let (secs, nsecs) = ntfs_to_unix(u64::MAX);
        assert_eq!(secs, 1_833_029_933_770);
        assert_eq!(nsecs, 955_161_500);
        assert_eq!(unix_to_ntfs(secs, nsecs), u64::MAX);

        // Sub-100ns truncation
        assert_eq!(unix_to_ntfs(1_700_000_000, 123_456_789), {
            let (s, ns) = ntfs_to_unix(unix_to_ntfs(1_700_000_000, 123_456_789));
            assert_eq!(s, 1_700_000_000);
            assert_eq!(ns, 123_456_700);
            unix_to_ntfs(1_700_000_000, 123_456_700)
        });

        // FILETIME combination
        assert_eq!(
            filetime_to_ntfs(0x89ab_cdef, 0x0123_4567),
            0x0123_4567_89ab_cdef
        );
    }

    #[test]
    fn civil_calendar_conversions_are_exact() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(civil_from_days(0), Some((1970, 1, 1)));
        assert_eq!(weekday_from_days(0), 4); // Thursday

        assert_eq!(days_from_civil(2000, 2, 29), Some(11_016));
        assert_eq!(civil_from_days(11_016), Some((2000, 2, 29)));

        // Out-of-range month/day normalization (DOS 0x0000_0000 -> 1979-11-30)
        let d = days_from_civil(1980, 0, 0).unwrap();
        assert_eq!(civil_from_days(d), Some((1979, 11, 30)));

        let ts = civil_to_unix(CivilDateTime {
            year: 2025,
            month: 7,
            day: 4,
            hour: 15,
            minute: 30,
            second: 42,
        })
        .unwrap();
        assert_eq!(
            unix_to_civil(ts),
            Some(CivilDateTime {
                year: 2025,
                month: 7,
                day: 4,
                hour: 15,
                minute: 30,
                second: 42,
            })
        );
    }

    #[test]
    fn dos_utc_conversions_and_clamping() {
        // 1980-01-01 00:00:00 UTC = 315_532_800
        assert_eq!(dos_to_unix_utc(DOS_MIN_TIME), 315_532_800);
        assert_eq!(unix_to_dos_utc(315_532_800), DOS_MIN_TIME);

        // Before 1980 clamps to DOS_MIN_TIME
        assert_eq!(unix_to_dos_utc(0), DOS_MIN_TIME);
        assert_eq!(unix_to_dos_utc(i64::MIN), DOS_MIN_TIME);

        // 2107-12-31 23:59:58 UTC = 4_354_819_198
        assert_eq!(dos_to_unix_utc(DOS_MAX_TIME), 4_354_819_198);
        assert_eq!(unix_to_dos_utc(4_354_819_198), DOS_MAX_TIME);
        assert_eq!(unix_to_dos_utc(4_354_819_199), DOS_MAX_TIME);
        assert_eq!(unix_to_dos_utc(i64::MAX), DOS_MAX_TIME);

        // Odd seconds truncate down to even
        let dt = CivilDateTime {
            year: 2024,
            month: 6,
            day: 15,
            hour: 12,
            minute: 34,
            second: 57,
        };
        let unix = civil_to_unix(dt).unwrap();
        let dos = unix_to_dos_utc(unix);
        assert_eq!(dos_to_unix_utc(dos), unix - 1);
    }

    #[test]
    fn dos_local_roundtrip_is_consistent() {
        // Even timestamp in 2024 round-trips identically through local timezone.
        let unix = 1_718_454_896i64; // 2024-06-15 12:34:56 UTC
        let dos = unix_to_dos(unix);
        let back = dos_to_unix(dos);
        assert_eq!(back, unix);
    }

    #[test]
    fn posix_tz_parsing_handles_fixed_explicit_and_default_us_dst_rules() {
        let pst = LocalTimeZone::from_posix_tz("PST8PDT,M3.2.0,M11.1.0").unwrap();
        // 2024-01-15 12:00:00 UTC -> PST (-8h = -28800)
        let winter = civil_to_unix(CivilDateTime {
            year: 2024,
            month: 1,
            day: 15,
            hour: 12,
            minute: 0,
            second: 0,
        })
        .unwrap();
        assert_eq!(pst.offset_at(winter).0, -8 * 3_600);

        // 2024-07-15 12:00:00 UTC -> PDT (-7h = -25200)
        let summer = civil_to_unix(CivilDateTime {
            year: 2024,
            month: 7,
            day: 15,
            hour: 12,
            minute: 0,
            second: 0,
        })
        .unwrap();
        assert_eq!(pst.offset_at(summer).0, -7 * 3_600);

        let ist = LocalTimeZone::from_posix_tz("<+0530>-5:30").unwrap();
        assert_eq!(ist.offset_at(winter).0, 5 * 3_600 + 1_800);

        // Local wall-clock conversion matches DST offsets cleanly.
        let winter_wall = civil_to_unix(CivilDateTime {
            year: 2024,
            month: 1,
            day: 15,
            hour: 4,
            minute: 0,
            second: 0,
        })
        .unwrap();
        assert_eq!(local_wall_to_utc(&pst, winter_wall), winter);

        let summer_wall = civil_to_unix(CivilDateTime {
            year: 2024,
            month: 7,
            day: 15,
            hour: 5,
            minute: 0,
            second: 0,
        })
        .unwrap();
        assert_eq!(local_wall_to_utc(&pst, summer_wall), summer);

        // Default US DST rules apply when DST abbreviation has no explicit transition rules (e.g. TZ=EST5EDT).
        let est_default = LocalTimeZone::from_posix_tz("EST5EDT").unwrap();
        assert_eq!(est_default.offset_at(winter), (-5 * 3_600, false));
        assert_eq!(est_default.offset_at(summer), (-4 * 3_600, true));

        let winter_dos = unix_to_dos_with_tz(winter, &est_default);
        assert_eq!(unpack_dos_datetime(winter_dos), (2024, 1, 15, 7, 0, 0));
        assert_eq!(dos_to_unix_with_tz(winter_dos, &est_default), winter);

        let summer_dos = unix_to_dos_with_tz(summer, &est_default);
        assert_eq!(unpack_dos_datetime(summer_dos), (2024, 7, 15, 8, 0, 0));
        assert_eq!(dos_to_unix_with_tz(summer_dos, &est_default), summer);
    }

    #[test]
    fn tzif_handles_v2_v4_and_rejects_crafted_huge_counts_without_oom() {
        // Malformed / truncated inputs return None without panicking.
        assert!(LocalTimeZone::from_tzif(b"").is_none());
        assert!(LocalTimeZone::from_tzif(b"not-a-tzif-file").is_none());
        assert!(LocalTimeZone::from_tzif(&[b'T', b'Z', b'i', b'f', b'2', 0, 0, 0]).is_none());

        // Crafted TZif header with huge 32-bit timecnt/typecnt must fail cleanly without OOM/panic.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(b"TZif\0");
        crafted.extend_from_slice(&[0u8; 15]);
        for count in [0u32, 0, 0, u32::MAX, u32::MAX, 0] {
            crafted.extend_from_slice(&count.to_be_bytes());
        }
        assert!(LocalTimeZone::from_tzif(&crafted).is_none());

        // Minimal synthetic TZif v2, v3, AND RFC 9636 v4 with post-2038 64-bit transition and POSIX footer.
        for version in *b"234" {
            let mut buf = Vec::new();
            // v1 header (44 bytes): magic + version + 15 zero bytes + 6 counts (0,0,0,0,1,1)
            buf.extend_from_slice(&[b'T', b'Z', b'i', b'f', version]);
            buf.extend_from_slice(&[0u8; 15]);
            for count in [0u32, 0, 0, 0, 1, 1] {
                buf.extend_from_slice(&count.to_be_bytes());
            }
            // v1 body: 1 ttinfo (6 bytes: +7200, isdst=0, idx=0) + 1 char ('\0')
            buf.extend_from_slice(&7200i32.to_be_bytes());
            buf.extend_from_slice(&[0u8, 0u8, 0u8]);
            // v2/v4 64-bit header (44 bytes): 1 post-2038 transition, 2 types, 1 char
            buf.extend_from_slice(&[b'T', b'Z', b'i', b'f', version]);
            buf.extend_from_slice(&[0u8; 15]);
            for count in [0u32, 0, 0, 1, 2, 1] {
                buf.extend_from_slice(&count.to_be_bytes());
            }
            // 64-bit transition at 2040-01-01 00:00:00 UTC (2_208_988_800 > i32::MAX)
            let post_2038: i64 = 2_208_988_800;
            buf.extend_from_slice(&post_2038.to_be_bytes());
            // type index -> 1
            buf.push(1u8);
            // ttinfo[0]: +3600 std; ttinfo[1]: +7200 dst
            buf.extend_from_slice(&3600i32.to_be_bytes());
            buf.extend_from_slice(&[0u8, 0u8]);
            buf.extend_from_slice(&7200i32.to_be_bytes());
            buf.extend_from_slice(&[1u8, 0u8]);
            // char
            buf.push(0u8);
            // POSIX footer
            buf.extend_from_slice(b"\nCET-1CEST,M3.5.0,M10.5.0/3\n");

            let tz = LocalTimeZone::from_tzif(&buf).expect("valid synthetic TZif v2/v4");
            assert_eq!(tz.offset_at(post_2038 - 1).0, 3600);
            // After post-2038 transition, footer takes over (Jan 2045 = CET +3600, Jul 2045 = CEST +7200)
            let jan = civil_to_unix(CivilDateTime {
                year: 2045,
                month: 1,
                day: 10,
                hour: 12,
                minute: 0,
                second: 0,
            })
            .unwrap();
            let jul = civil_to_unix(CivilDateTime {
                year: 2045,
                month: 7,
                day: 10,
                hour: 12,
                minute: 0,
                second: 0,
            })
            .unwrap();
            assert_eq!(tz.offset_at(jan).0, 3600);
            assert_eq!(tz.offset_at(jul).0, 7200);
            // DOS conversion uses the post-2038 v4 footer rules accurately
            let jul_dos = unix_to_dos_with_tz(jul, &tz);
            assert_eq!(unpack_dos_datetime(jul_dos), (2045, 7, 10, 14, 0, 0));
            assert_eq!(dos_to_unix_with_tz(jul_dos, &tz), jul);
        }
    }
}
