//! Date and time string parser matching libarchive 3.8.12 (`archive_parse_date.c`).
//!
//! Supports:
//! - `@`-prefixed Unix epoch timestamps (`@0`, `@+1234567890`)
//! - ISO-8601 dates and timestamps (`2024-01-15`, `2024-01-15 12:30:00 UTC`,
//!   `2024-01-15T12:30:00Z`, `2024-01-15T12:30:00.123+05:30`)
//! - RFC 2822 / RFC 822 timestamps (`Mon, 01 Mar 2004 12:34:56 +0000 (UTC)`)
//! - Traditional `getdate` formats (`02/17/99 7:11 am est`, `June 17, 2001`,
//!   `12 Sept 1997`, `17-JUN-1992`, `2004/01/29 513 mest`, `Mon Mar 1 12:34:56 2004`)
//! - Relative offsets and weekday expressions (`now`, `today`, `tomorrow`,
//!   `yesterday`, `-3 hours`, `+2 weeks`, `1 year 2 months ago`, `last tuesday`,
//!   `3rd wednesday`)
//! - Named, DST, military, and numeric timezones, plus pure-Rust TZif (RFC 8536)
//!   and POSIX `TZ` local timezone resolution without `unsafe` or `libc`.
//!
//! All arithmetic is checked and input/token lengths are strictly bounded so
//! malformed or adversarial inputs return [`ArchiveError`] without panicking.

use std::cell::RefCell;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::Path;

use rustix::io::Errno;

use crate::core::error::{ArchiveError, ArchiveResult};

/// Maximum accepted date string length in bytes.
pub const MAX_DATE_INPUT_LEN: usize = 4096;

/// Maximum number of lexical tokens permitted in a single date string
/// (matching `tokens[256]` with terminating sentinel in `archive_parse_date.c`).
pub const MAX_DATE_TOKENS: usize = 255;

/// Maximum TZif file size read from disk (1 MiB).
const MAX_TZIF_BYTES: usize = 1024 * 1024;
/// Maximum POSIX `TZ` specification length in bytes.
const MAX_POSIX_TZ_LEN: usize = 256;
/// Maximum word buffer length in tokenizer (matching `char buff[64]` in C).
const MAX_WORD_LEN: usize = 63;

const EPOCH_YEAR: i64 = 1970;
const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a date/time string relative to `now` (Unix epoch seconds) using the
/// process's local timezone (`TZ` environment variable or `/etc/localtime`,
/// falling back to UTC).
///
/// Mirrors `archive_parse_date(time_t now, const char *datestr)` in
/// `libarchive/archive_parse_date.c`, returning structured errors instead of
/// `(time_t)-1`.
pub fn archive_parse_date(now: i64, input: &str) -> ArchiveResult<i64> {
    LocalTimeZone::with_local(|tz| parse_date_with_tz(now, input, tz))
}

/// Idiomatic alias for [`archive_parse_date`].
#[inline]
pub fn parse_date(now: i64, input: &str) -> ArchiveResult<i64> {
    archive_parse_date(now, input)
}

/// Parse a date/time string relative to `now` using UTC as the local timezone.
pub fn parse_date_utc(now: i64, input: &str) -> ArchiveResult<i64> {
    parse_date_with_tz(now, input, &LocalTimeZone::utc())
}

/// Parse a date/time string relative to `now` using an explicit [`LocalTimeZone`].
pub fn parse_date_with_tz(now: i64, input: &str, tz: &LocalTimeZone) -> ArchiveResult<i64> {
    if input.len() > MAX_DATE_INPUT_LEN {
        return Err(invalid_date("date string exceeds maximum length"));
    }

    let bytes = input.as_bytes();

    // @-prefixed Unix epoch timestamps (seconds).
    // Checked before skipping whitespace to match archive_parse_date.c.
    if bytes.first() == Some(&b'@') {
        return parse_unix_epoch(&bytes[1..]);
    }

    // Determine local broken-down time and standard-time offset (seconds west of UTC).
    let (mut local_dt, local_offset_east) = tz
        .local_datetime(now)
        .ok_or_else(|| invalid_date("reference timestamp out of range"))?;
    let mut tzone: i64 = -(local_offset_east as i64);
    if local_dt.is_dst {
        tzone = tzone
            .checked_add(HOUR)
            .ok_or_else(|| invalid_date("timezone offset overflow"))?;
    }

    // Tokenize input with strict token count bound.
    let tokens = tokenize(bytes)?;

    // Parse token stream into gdstate.
    let mut gds = GdState::new(&tokens);
    while !gds.at_end() {
        if !gds.parse_phrase()? {
            return Err(invalid_date("invalid date string"));
        }
    }

    // Use local timezone if none was specified.
    if gds.have_zone == 0 {
        gds.timezone = tzone;
        gds.dst_mode = DstMode::Maybe;
    }

    // If a timezone was specified, generate default date components in that timezone.
    if gds.have_zone > 0 {
        let shifted = now
            .checked_sub(gds.timezone)
            .ok_or_else(|| invalid_date("timestamp overflow applying timezone"))?;
        local_dt = utc_datetime(shifted)
            .ok_or_else(|| invalid_date("shifted reference timestamp out of range"))?;
    }

    if gds.have_year == 0 {
        gds.year = local_dt.year;
    }
    if gds.have_month == 0 {
        gds.month = i64::from(local_dt.month);
    }
    if gds.have_day == 0 {
        gds.day = i64::from(local_dt.day);
    }

    // Duplicate phrases are fatal parse errors.
    if gds.have_time > 1
        || gds.have_zone > 1
        || gds.have_weekday > 1
        || gds.have_year > 1
        || gds.have_month > 1
        || gds.have_day > 1
    {
        return Err(invalid_date("duplicate date or time component"));
    }

    // Compute absolute base timestamp.
    let mut start = if gds.have_year > 0
        || gds.have_month > 0
        || gds.have_day > 0
        || gds.have_time > 0
        || gds.have_weekday > 0
    {
        let converted = convert_civil(
            gds.month,
            gds.day,
            gds.year,
            gds.hour,
            gds.minutes,
            gds.seconds,
            gds.timezone,
            gds.dst_mode,
            tz,
        )
        .ok_or_else(|| invalid_date("invalid date or time value"))?;
        if converted < 0 {
            return Err(invalid_date("date precedes Unix epoch"));
        }
        converted
    } else {
        let mut s = now;
        if gds.have_rel == 0 {
            let day_secs = i64::from(local_dt.hour) * HOUR
                + i64::from(local_dt.minute) * MINUTE
                + i64::from(local_dt.second);
            s = s
                .checked_sub(day_secs)
                .ok_or_else(|| invalid_date("timestamp underflow"))?;
        }
        s
    };

    // Apply relative second offset.
    start = start
        .checked_add(gds.rel_seconds)
        .ok_or_else(|| invalid_date("relative second offset overflow"))?;

    // Apply relative month offset.
    let rel_month_delta = relative_month(start, gds.timezone, gds.rel_month, tz)
        .ok_or_else(|| invalid_date("relative month calculation failed"))?;
    start = start
        .checked_add(rel_month_delta)
        .ok_or_else(|| invalid_date("relative month offset overflow"))?;

    // Apply day-of-week offset when no explicit date was provided.
    if gds.have_weekday > 0 && gds.have_year == 0 && gds.have_month == 0 && gds.have_day == 0 {
        let tod = relative_date(
            start,
            gds.timezone,
            gds.dst_mode,
            gds.day_ordinal,
            gds.day_number,
            tz,
        )
        .ok_or_else(|| invalid_date("relative weekday calculation failed"))?;
        start = start
            .checked_add(tod)
            .ok_or_else(|| invalid_date("relative weekday offset overflow"))?;
    }

    Ok(start)
}

#[inline]
fn invalid_date(msg: &str) -> ArchiveError {
    ArchiveError::failed(Errno::INVAL.raw_os_error(), msg)
}

// ---------------------------------------------------------------------------
// Unix epoch parser (@seconds)
// ---------------------------------------------------------------------------

fn consume_unsigned_number(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *bytes.get(*pos)?;
    if !first.is_ascii_digit() {
        return None;
    }

    let mut value: u64 = 0;
    while let Some(&b) = bytes.get(*pos) {
        if !b.is_ascii_digit() {
            break;
        }
        let digit = u64::from(b - b'0');
        value = value.checked_mul(10)?.checked_add(digit)?;
        *pos += 1;
    }
    Some(value)
}

fn parse_unix_epoch(bytes: &[u8]) -> ArchiveResult<i64> {
    let mut pos = 0;
    if bytes.first() == Some(&b'+') {
        pos += 1;
    }
    let val = consume_unsigned_number(bytes, &mut pos)
        .ok_or_else(|| invalid_date("invalid Unix epoch timestamp"))?;
    if pos != bytes.len() {
        return Err(invalid_date("trailing characters in Unix epoch timestamp"));
    }
    i64::try_from(val).map_err(|_| invalid_date("Unix epoch timestamp out of range"))
}

// ---------------------------------------------------------------------------
// Lexer and TimeWords lexicon
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DstMode {
    On,
    Off,
    Maybe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meridian {
    Am,
    Pm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Ago,
    Day(i64),
    DayZone(i64),
    AmPm(Meridian),
    Month(i64),
    MonthUnit(i64),
    SecUnit(i64),
    UNumber(i64),
    Zone(i64),
    Dst,
    Char(u8),
    Error,
    End,
}

struct LexiconEntry {
    abbrev: usize,
    name: &'static str,
    token: Token,
}

const TIME_WORDS: &[LexiconEntry] = &[
    // am/pm
    LexiconEntry {
        abbrev: 0,
        name: "am",
        token: Token::AmPm(Meridian::Am),
    },
    LexiconEntry {
        abbrev: 0,
        name: "pm",
        token: Token::AmPm(Meridian::Pm),
    },
    // Month names
    LexiconEntry {
        abbrev: 3,
        name: "january",
        token: Token::Month(1),
    },
    LexiconEntry {
        abbrev: 3,
        name: "february",
        token: Token::Month(2),
    },
    LexiconEntry {
        abbrev: 3,
        name: "march",
        token: Token::Month(3),
    },
    LexiconEntry {
        abbrev: 3,
        name: "april",
        token: Token::Month(4),
    },
    LexiconEntry {
        abbrev: 3,
        name: "may",
        token: Token::Month(5),
    },
    LexiconEntry {
        abbrev: 3,
        name: "june",
        token: Token::Month(6),
    },
    LexiconEntry {
        abbrev: 3,
        name: "july",
        token: Token::Month(7),
    },
    LexiconEntry {
        abbrev: 3,
        name: "august",
        token: Token::Month(8),
    },
    LexiconEntry {
        abbrev: 3,
        name: "september",
        token: Token::Month(9),
    },
    LexiconEntry {
        abbrev: 3,
        name: "october",
        token: Token::Month(10),
    },
    LexiconEntry {
        abbrev: 3,
        name: "november",
        token: Token::Month(11),
    },
    LexiconEntry {
        abbrev: 3,
        name: "december",
        token: Token::Month(12),
    },
    // Days of the week
    LexiconEntry {
        abbrev: 2,
        name: "sunday",
        token: Token::Day(0),
    },
    LexiconEntry {
        abbrev: 3,
        name: "monday",
        token: Token::Day(1),
    },
    LexiconEntry {
        abbrev: 2,
        name: "tuesday",
        token: Token::Day(2),
    },
    LexiconEntry {
        abbrev: 3,
        name: "wednesday",
        token: Token::Day(3),
    },
    LexiconEntry {
        abbrev: 2,
        name: "thursday",
        token: Token::Day(4),
    },
    LexiconEntry {
        abbrev: 2,
        name: "friday",
        token: Token::Day(5),
    },
    LexiconEntry {
        abbrev: 2,
        name: "saturday",
        token: Token::Day(6),
    },
    // Timezones: offsets are in seconds west of GMT.
    LexiconEntry {
        abbrev: 0,
        name: "gmt",
        token: Token::Zone(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ut",
        token: Token::Zone(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "utc",
        token: Token::Zone(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "wet",
        token: Token::Zone(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "bst",
        token: Token::DayZone(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "wat",
        token: Token::Zone(HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "at",
        token: Token::Zone(2 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nft",
        token: Token::Zone(3 * HOUR + 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nst",
        token: Token::Zone(3 * HOUR + 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ndt",
        token: Token::DayZone(3 * HOUR + 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ast",
        token: Token::Zone(4 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "adt",
        token: Token::DayZone(4 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "est",
        token: Token::Zone(5 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "edt",
        token: Token::DayZone(5 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cst",
        token: Token::Zone(6 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cdt",
        token: Token::DayZone(6 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "mst",
        token: Token::Zone(7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "mdt",
        token: Token::DayZone(7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "pst",
        token: Token::Zone(8 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "pdt",
        token: Token::DayZone(8 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "yst",
        token: Token::Zone(9 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ydt",
        token: Token::DayZone(9 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "hst",
        token: Token::Zone(10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "hdt",
        token: Token::DayZone(10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cat",
        token: Token::Zone(10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ahst",
        token: Token::Zone(10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nt",
        token: Token::Zone(11 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "idlw",
        token: Token::Zone(12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cet",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "met",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "mewt",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "mest",
        token: Token::DayZone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "swt",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "sst",
        token: Token::DayZone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "fwt",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "fst",
        token: Token::DayZone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "eet",
        token: Token::Zone(-2 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "bt",
        token: Token::Zone(-3 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "it",
        token: Token::Zone(-3 * HOUR - 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "zp4",
        token: Token::Zone(-4 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "zp5",
        token: Token::Zone(-5 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ist",
        token: Token::Zone(-5 * HOUR - 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "zp6",
        token: Token::Zone(-6 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "wast",
        token: Token::Zone(-7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "wadt",
        token: Token::DayZone(-7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "jt",
        token: Token::Zone(-7 * HOUR - 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cct",
        token: Token::Zone(-8 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "jst",
        token: Token::Zone(-9 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cast",
        token: Token::Zone(-9 * HOUR - 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "cadt",
        token: Token::DayZone(-9 * HOUR - 30 * MINUTE),
    },
    LexiconEntry {
        abbrev: 0,
        name: "east",
        token: Token::Zone(-10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "eadt",
        token: Token::DayZone(-10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "gst",
        token: Token::Zone(-10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nzt",
        token: Token::Zone(-12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nzst",
        token: Token::Zone(-12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "nzdt",
        token: Token::DayZone(-12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "idle",
        token: Token::Zone(-12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "dst",
        token: Token::Dst,
    },
    // Time units
    LexiconEntry {
        abbrev: 4,
        name: "years",
        token: Token::MonthUnit(12),
    },
    LexiconEntry {
        abbrev: 5,
        name: "months",
        token: Token::MonthUnit(1),
    },
    LexiconEntry {
        abbrev: 9,
        name: "fortnights",
        token: Token::SecUnit(14 * DAY),
    },
    LexiconEntry {
        abbrev: 4,
        name: "weeks",
        token: Token::SecUnit(7 * DAY),
    },
    LexiconEntry {
        abbrev: 3,
        name: "days",
        token: Token::SecUnit(DAY),
    },
    LexiconEntry {
        abbrev: 4,
        name: "hours",
        token: Token::SecUnit(HOUR),
    },
    LexiconEntry {
        abbrev: 3,
        name: "minutes",
        token: Token::SecUnit(MINUTE),
    },
    LexiconEntry {
        abbrev: 3,
        name: "seconds",
        token: Token::SecUnit(1),
    },
    // Relative-time words
    LexiconEntry {
        abbrev: 0,
        name: "tomorrow",
        token: Token::SecUnit(DAY),
    },
    LexiconEntry {
        abbrev: 0,
        name: "yesterday",
        token: Token::SecUnit(-DAY),
    },
    LexiconEntry {
        abbrev: 0,
        name: "today",
        token: Token::SecUnit(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "now",
        token: Token::SecUnit(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "last",
        token: Token::UNumber(-1),
    },
    LexiconEntry {
        abbrev: 0,
        name: "this",
        token: Token::SecUnit(0),
    },
    LexiconEntry {
        abbrev: 0,
        name: "next",
        token: Token::UNumber(2),
    },
    LexiconEntry {
        abbrev: 0,
        name: "first",
        token: Token::UNumber(1),
    },
    LexiconEntry {
        abbrev: 0,
        name: "1st",
        token: Token::UNumber(1),
    },
    LexiconEntry {
        abbrev: 0,
        name: "2nd",
        token: Token::UNumber(2),
    },
    LexiconEntry {
        abbrev: 0,
        name: "third",
        token: Token::UNumber(3),
    },
    LexiconEntry {
        abbrev: 0,
        name: "3rd",
        token: Token::UNumber(3),
    },
    LexiconEntry {
        abbrev: 0,
        name: "fourth",
        token: Token::UNumber(4),
    },
    LexiconEntry {
        abbrev: 0,
        name: "4th",
        token: Token::UNumber(4),
    },
    LexiconEntry {
        abbrev: 0,
        name: "fifth",
        token: Token::UNumber(5),
    },
    LexiconEntry {
        abbrev: 0,
        name: "5th",
        token: Token::UNumber(5),
    },
    LexiconEntry {
        abbrev: 0,
        name: "sixth",
        token: Token::UNumber(6),
    },
    LexiconEntry {
        abbrev: 0,
        name: "seventh",
        token: Token::UNumber(7),
    },
    LexiconEntry {
        abbrev: 0,
        name: "eighth",
        token: Token::UNumber(8),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ninth",
        token: Token::UNumber(9),
    },
    LexiconEntry {
        abbrev: 0,
        name: "tenth",
        token: Token::UNumber(10),
    },
    LexiconEntry {
        abbrev: 0,
        name: "eleventh",
        token: Token::UNumber(11),
    },
    LexiconEntry {
        abbrev: 0,
        name: "twelfth",
        token: Token::UNumber(12),
    },
    LexiconEntry {
        abbrev: 0,
        name: "ago",
        token: Token::Ago,
    },
    // Military timezones
    LexiconEntry {
        abbrev: 0,
        name: "a",
        token: Token::Zone(HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "b",
        token: Token::Zone(2 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "c",
        token: Token::Zone(3 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "d",
        token: Token::Zone(4 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "e",
        token: Token::Zone(5 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "f",
        token: Token::Zone(6 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "g",
        token: Token::Zone(7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "h",
        token: Token::Zone(8 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "i",
        token: Token::Zone(9 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "k",
        token: Token::Zone(10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "l",
        token: Token::Zone(11 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "m",
        token: Token::Zone(12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "n",
        token: Token::Zone(-HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "o",
        token: Token::Zone(-2 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "p",
        token: Token::Zone(-3 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "q",
        token: Token::Zone(-4 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "r",
        token: Token::Zone(-5 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "s",
        token: Token::Zone(-6 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "t",
        token: Token::Zone(-7 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "u",
        token: Token::Zone(-8 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "v",
        token: Token::Zone(-9 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "w",
        token: Token::Zone(-10 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "x",
        token: Token::Zone(-11 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "y",
        token: Token::Zone(-12 * HOUR),
    },
    LexiconEntry {
        abbrev: 0,
        name: "z",
        token: Token::Zone(0),
    },
];

#[inline]
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn ends_with_iso_date(tokens: &[Token]) -> bool {
    matches!(
        tokens,
        [
            ..,
            Token::UNumber(_),
            Token::Char(b'-'),
            Token::UNumber(_),
            Token::Char(b'-'),
            Token::UNumber(_)
        ]
    )
}

fn ends_with_hms(tokens: &[Token]) -> bool {
    matches!(
        tokens,
        [
            ..,
            Token::UNumber(_),
            Token::Char(b':'),
            Token::UNumber(_),
            Token::Char(b':'),
            Token::UNumber(_)
        ]
    )
}

fn next_token(bytes: &[u8], pos: &mut usize, prior_tokens: &[Token]) -> Token {
    let mut skipped_sep = false;

    loop {
        while let Some(&b) = bytes.get(*pos) {
            if is_c_space(b) {
                *pos += 1;
                skipped_sep = true;
            } else {
                break;
            }
        }

        let Some(&cur) = bytes.get(*pos) else {
            return Token::End;
        };

        // Skip parenthesized comments (supports nesting, matches C behavior on EOF).
        if cur == b'(' {
            let mut depth: usize = 0;
            while let Some(&c) = bytes.get(*pos) {
                *pos += 1;
                if c == b'(' {
                    depth = depth.saturating_add(1);
                } else if c == b')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
            }
            if depth > 0 {
                return Token::End;
            }
            skipped_sep = true;
            continue;
        }

        // ISO-8601 `T`/`t` separator immediately between `YYYY-MM-DD` and time digits.
        if !skipped_sep
            && matches!(cur, b'T' | b't')
            && bytes.get(*pos + 1).is_some_and(u8::is_ascii_digit)
            && ends_with_iso_date(prior_tokens)
        {
            *pos += 1;
            skipped_sep = true;
            continue;
        }

        // ISO-8601 fractional seconds immediately after `HH:MM:SS` (truncated to seconds).
        if !skipped_sep
            && cur == b'.'
            && bytes.get(*pos + 1).is_some_and(u8::is_ascii_digit)
            && ends_with_hms(prior_tokens)
        {
            *pos += 1;
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
            skipped_sep = true;
            continue;
        }

        // Try the word table first (handles ordinals like "2nd", strips '.', lowercases).
        {
            let mut src = *pos;
            let mut buff = [0u8; MAX_WORD_LEN];
            let mut len = 0usize;
            while let Some(&b) = bytes.get(src) {
                if !(b.is_ascii_alphanumeric() || b == b'.') || len >= MAX_WORD_LEN {
                    break;
                }
                if b != b'.' {
                    buff[len] = b.to_ascii_lowercase();
                    len += 1;
                }
                src += 1;
            }

            if len > 0 {
                let word = &buff[..len];
                for entry in TIME_WORDS {
                    let min_len = if entry.abbrev == 0 {
                        entry.name.len()
                    } else {
                        entry.abbrev
                    };
                    if word.len() >= min_len && entry.name.as_bytes().starts_with(word) {
                        *pos = src;
                        return entry.token;
                    }
                }
            }
        }

        // Unsigned decimal number (capped at 9999 to match libarchive 3.8.12).
        if cur.is_ascii_digit() {
            return match consume_unsigned_number(bytes, pos) {
                Some(val) if val <= 9999 => Token::UNumber(val as i64),
                _ => Token::Error,
            };
        }

        *pos += 1;
        return Token::Char(cur);
    }
}

fn tokenize(bytes: &[u8]) -> ArchiveResult<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    loop {
        let tok = next_token(bytes, &mut pos, &tokens);
        if tok == Token::End {
            break;
        }
        if tok == Token::Error {
            return Err(invalid_date("numeric token out of range"));
        }
        if tokens.len() >= MAX_DATE_TOKENS {
            return Err(invalid_date("date string has too many tokens"));
        }
        tokens.push(tok);
    }
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Recursive-descent parser (matching archive_parse_date.c)
// ---------------------------------------------------------------------------

struct GdState<'a> {
    tokens: &'a [Token],
    pos: usize,

    have_year: u32,
    have_month: u32,
    have_day: u32,
    have_weekday: u32,
    have_time: u32,
    have_zone: u32,
    have_rel: u32,

    timezone: i64,
    day: i64,
    hour: i64,
    minutes: i64,
    month: i64,
    seconds: i64,
    year: i64,

    dst_mode: DstMode,

    day_ordinal: i64,
    day_number: i64,

    rel_month: i64,
    rel_seconds: i64,
}

impl<'a> GdState<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            have_year: 0,
            have_month: 0,
            have_day: 0,
            have_weekday: 0,
            have_time: 0,
            have_zone: 0,
            have_rel: 0,
            timezone: 0,
            day: 0,
            hour: 0,
            minutes: 0,
            month: 0,
            seconds: 0,
            year: 0,
            dst_mode: DstMode::On,
            day_ordinal: 0,
            day_number: 0,
            rel_month: 0,
            rel_seconds: 0,
        }
    }

    #[inline]
    fn at_end(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    #[inline]
    fn peek(&self, offset: usize) -> Token {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .copied()
            .unwrap_or(Token::End)
    }

    fn parse_signed_zone_offset(&mut self, sign_char: u8, negate: bool) -> ArchiveResult<bool> {
        if self.peek(0) != Token::Char(sign_char) {
            return Ok(false);
        }
        // Extended ISO-8601 offset: `+HH:MM` or `-HH:MM`.
        if let (Token::UNumber(h), Token::Char(b':'), Token::UNumber(m)) =
            (self.peek(1), self.peek(2), self.peek(3))
        {
            if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
                return Err(invalid_date("invalid numeric timezone offset"));
            }
            let mag = h
                .checked_mul(HOUR)
                .and_then(|hs| m.checked_mul(MINUTE).and_then(|ms| hs.checked_add(ms)))
                .ok_or_else(|| invalid_date("timezone offset overflow"))?;
            self.have_zone += 1;
            self.dst_mode = DstMode::Off;
            self.timezone = if negate { -mag } else { mag };
            self.pos += 4;
            return Ok(true);
        }
        // Compact numeric offset: `+HHMM` or `-HHMM` (matches archive_parse_date.c).
        if let Token::UNumber(val) = self.peek(1) {
            if val < 0 {
                return Ok(false);
            }
            let mag = (val / 100)
                .checked_mul(HOUR)
                .and_then(|hs| {
                    (val % 100)
                        .checked_mul(MINUTE)
                        .and_then(|ms| hs.checked_add(ms))
                })
                .ok_or_else(|| invalid_date("timezone offset overflow"))?;
            self.have_zone += 1;
            self.dst_mode = DstMode::Off;
            self.timezone = if negate { -mag } else { mag };
            self.pos += 2;
            return Ok(true);
        }
        Ok(false)
    }

    fn time_phrase(&mut self) -> ArchiveResult<bool> {
        match (
            self.peek(0),
            self.peek(1),
            self.peek(2),
            self.peek(3),
            self.peek(4),
        ) {
            (
                Token::UNumber(h),
                Token::Char(b':'),
                Token::UNumber(m),
                Token::Char(b':'),
                Token::UNumber(s),
            ) => {
                // "12:14:18" or "22:08:07"
                self.have_time += 1;
                self.hour = h;
                self.minutes = m;
                self.seconds = s;
                self.pos += 5;
            }
            (Token::UNumber(h), Token::Char(b':'), Token::UNumber(m), _, _) => {
                // "12:14" or "22:08"
                self.have_time += 1;
                self.hour = h;
                self.minutes = m;
                self.seconds = 0;
                self.pos += 3;
            }
            (Token::UNumber(h), Token::AmPm(_), _, _, _) => {
                // "7am" / "7 pm" (meridian consumed below)
                self.have_time += 1;
                self.hour = h;
                self.minutes = 0;
                self.seconds = 0;
                self.pos += 1;
            }
            _ => return Ok(false),
        }

        if let Token::AmPm(meridian) = self.peek(0) {
            if self.hour == 12 {
                self.hour = 0;
            }
            if meridian == Meridian::Pm {
                self.hour = self
                    .hour
                    .checked_add(12)
                    .ok_or_else(|| invalid_date("hour overflow"))?;
            }
            self.pos += 1;
        }

        // Check both '+' and '-' sequentially as in archive_parse_date.c
        // (so "+0700-0530" increments have_zone twice and is rejected).
        let _ = self.parse_signed_zone_offset(b'+', true)?;
        let _ = self.parse_signed_zone_offset(b'-', false)?;
        Ok(true)
    }

    fn zone_phrase(&mut self) -> bool {
        match (self.peek(0), self.peek(1)) {
            (Token::Zone(offset), Token::Dst) => {
                self.have_zone += 1;
                self.timezone = offset;
                self.dst_mode = DstMode::On;
                self.pos += 2;
                true
            }
            (Token::Zone(offset), _) => {
                self.have_zone += 1;
                self.timezone = offset;
                self.dst_mode = DstMode::Off;
                self.pos += 1;
                true
            }
            (Token::DayZone(offset), _) => {
                self.have_zone += 1;
                self.timezone = offset;
                self.dst_mode = DstMode::On;
                self.pos += 1;
                true
            }
            _ => false,
        }
    }

    fn date_phrase(&mut self) -> bool {
        match (
            self.peek(0),
            self.peek(1),
            self.peek(2),
            self.peek(3),
            self.peek(4),
        ) {
            (
                Token::UNumber(a),
                Token::Char(b'/'),
                Token::UNumber(b),
                Token::Char(b'/'),
                Token::UNumber(c),
            ) => {
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                if a >= 13 {
                    // 2004/01/29, 99/02/17
                    self.year = a;
                    self.month = b;
                    self.day = c;
                } else {
                    // 01/07/98, 01/29/04, 02/03/04
                    self.month = a;
                    self.day = b;
                    self.year = c;
                }
                self.pos += 5;
                true
            }
            (Token::UNumber(m), Token::Char(b'/'), Token::UNumber(d), _, _) => {
                // "1/15"
                self.have_month += 1;
                self.have_day += 1;
                self.month = m;
                self.day = d;
                self.pos += 3;
                true
            }
            (
                Token::UNumber(y),
                Token::Char(b'-'),
                Token::UNumber(m),
                Token::Char(b'-'),
                Token::UNumber(d),
            ) => {
                // ISO 8601: yyyy-mm-dd
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                self.year = y;
                self.month = m;
                self.day = d;
                self.pos += 5;
                true
            }
            (
                Token::UNumber(a),
                Token::Char(b'-'),
                Token::Month(m),
                Token::Char(b'-'),
                Token::UNumber(b),
            ) => {
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                if a > 31 {
                    // 1992-Jun-17
                    self.year = a;
                    self.month = m;
                    self.day = b;
                } else {
                    // 17-JUN-1992
                    self.day = a;
                    self.month = m;
                    self.year = b;
                }
                self.pos += 5;
                true
            }
            (Token::Month(m), Token::UNumber(d), Token::Char(b','), Token::UNumber(y), _) => {
                // "June 17, 2001"
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                self.month = m;
                self.day = d;
                self.year = y;
                self.pos += 4;
                true
            }
            (Token::Month(m), Token::UNumber(d), _, _, _) => {
                // "May 3"
                self.have_month += 1;
                self.have_day += 1;
                self.month = m;
                self.day = d;
                self.pos += 2;
                true
            }
            (Token::UNumber(d), Token::Month(m), Token::UNumber(y), _, _) => {
                // "12 Sept 1997"
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                self.day = d;
                self.month = m;
                self.year = y;
                self.pos += 3;
                true
            }
            (Token::UNumber(d), Token::Month(m), _, _, _) => {
                // "12 Sept"
                self.have_month += 1;
                self.have_day += 1;
                self.day = d;
                self.month = m;
                self.pos += 2;
                true
            }
            _ => false,
        }
    }

    fn rel_unit_phrase(&mut self) -> ArchiveResult<bool> {
        match (self.peek(0), self.peek(1), self.peek(2)) {
            (Token::Char(b'-'), Token::UNumber(n), Token::SecUnit(unit)) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.have_rel += 1;
                self.rel_seconds = self
                    .rel_seconds
                    .checked_sub(delta)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.pos += 3;
                Ok(true)
            }
            (Token::Char(b'+'), Token::UNumber(n), Token::SecUnit(unit)) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.have_rel += 1;
                self.rel_seconds = self
                    .rel_seconds
                    .checked_add(delta)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.pos += 3;
                Ok(true)
            }
            (Token::UNumber(n), Token::SecUnit(unit), _) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.have_rel += 1;
                self.rel_seconds = self
                    .rel_seconds
                    .checked_add(delta)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.pos += 2;
                Ok(true)
            }
            (Token::Char(b'-'), Token::UNumber(n), Token::MonthUnit(unit)) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.have_rel += 1;
                self.rel_month = self
                    .rel_month
                    .checked_sub(delta)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.pos += 3;
                Ok(true)
            }
            (Token::Char(b'+'), Token::UNumber(n), Token::MonthUnit(unit)) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.have_rel += 1;
                self.rel_month = self
                    .rel_month
                    .checked_add(delta)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.pos += 3;
                Ok(true)
            }
            (Token::UNumber(n), Token::MonthUnit(unit), _) => {
                let delta = n
                    .checked_mul(unit)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.have_rel += 1;
                self.rel_month = self
                    .rel_month
                    .checked_add(delta)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.pos += 2;
                Ok(true)
            }
            (Token::SecUnit(unit), _, _) => {
                self.have_rel += 1;
                self.rel_seconds = self
                    .rel_seconds
                    .checked_add(unit)
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.pos += 1;
                Ok(true)
            }
            (Token::MonthUnit(unit), _, _) => {
                self.have_rel += 1;
                self.rel_month = self
                    .rel_month
                    .checked_add(unit)
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.pos += 1;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn day_phrase(&mut self) -> bool {
        match (self.peek(0), self.peek(1)) {
            (Token::Day(d), _) => {
                self.have_weekday += 1;
                self.day_ordinal = 1;
                self.day_number = d;
                self.pos += 1;
                if self.peek(0) == Token::Char(b',') {
                    self.pos += 1;
                }
                true
            }
            (Token::UNumber(ord), Token::Day(d)) => {
                self.have_weekday += 1;
                self.day_ordinal = ord;
                self.day_number = d;
                self.pos += 2;
                true
            }
            _ => false,
        }
    }

    fn parse_phrase(&mut self) -> ArchiveResult<bool> {
        if self.time_phrase()? {
            return Ok(true);
        }
        if self.zone_phrase() {
            return Ok(true);
        }
        if self.date_phrase() {
            return Ok(true);
        }
        if self.day_phrase() {
            return Ok(true);
        }
        if self.rel_unit_phrase()? {
            if self.peek(0) == Token::Ago {
                self.rel_seconds = self
                    .rel_seconds
                    .checked_neg()
                    .ok_or_else(|| invalid_date("relative seconds overflow"))?;
                self.rel_month = self
                    .rel_month
                    .checked_neg()
                    .ok_or_else(|| invalid_date("relative months overflow"))?;
                self.pos += 1;
            }
            return Ok(true);
        }

        // Bare numbers sometimes have meaning.
        if let Token::UNumber(val) = self.peek(0) {
            if self.have_time > 0 && self.have_year == 0 && self.have_rel == 0 {
                self.have_year += 1;
                self.year = val;
                self.pos += 1;
                return Ok(true);
            }
            if val > 10_000 {
                self.have_year += 1;
                self.have_month += 1;
                self.have_day += 1;
                self.day = val % 100;
                self.month = (val / 100) % 100;
                self.year = val / 10_000;
                self.pos += 1;
                return Ok(true);
            }
            if val < 24 {
                self.have_time += 1;
                self.hour = val;
                self.minutes = 0;
                self.seconds = 0;
                self.pos += 1;
                return Ok(true);
            }
            if val >= 0 && (val / 100 < 24) && (val % 100 < 60) {
                // "513" is same as "5:13" (matches archive_parse_date.c).
                self.hour = val / 100;
                self.minutes = val % 100;
                self.seconds = 0;
                self.pos += 1;
                return Ok(true);
            }
        }

        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Calendar arithmetic & relative adjustments
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DateTime {
    year: i64,
    month: u32,  // 1..=12
    day: u32,    // 1..=31
    hour: u32,   // 0..=23
    minute: u32, // 0..=59
    second: u32, // 0..=59
    wday: u32,   // 0=Sunday..=6=Saturday
    is_dst: bool,
}

#[inline]
const fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[inline]
const fn days_in_month(year: i64, month: u32) -> u32 {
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

/// Convert Gregorian `(year, month 1..=12, day 1..=31)` to days since 1970-01-01
/// (Howard Hinnant's civil-to-days algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 }); // [0, 11]
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Convert days since 1970-01-01 to Gregorian `(year, month 1..=12, day 1..=31)`.
fn civil_from_days(days: i64) -> Option<(i64, u32, u32)> {
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y.checked_add(1)? } else { y };
    Some((y, m as u32, d as u32))
}

/// Break down a Unix timestamp (seconds since 1970-01-01T00:00:00Z) in UTC.
fn utc_datetime(unix_secs: i64) -> Option<DateTime> {
    let days = unix_secs.div_euclid(DAY);
    let secs_of_day = unix_secs.rem_euclid(DAY) as u32;
    let (year, month, day) = civil_from_days(days)?;
    let wday = days.checked_add(4)?.rem_euclid(7) as u32; // 1970-01-01 was Thursday (4)
    Some(DateTime {
        year,
        month,
        day,
        hour: secs_of_day / 3600,
        minute: (secs_of_day % 3600) / 60,
        second: secs_of_day % 60,
        wday,
        is_dst: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn convert_civil(
    month: i64,
    day: i64,
    year: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
    timezone: i64,
    dst_mode: DstMode,
    tz: &LocalTimeZone,
) -> Option<i64> {
    if year < 0 {
        return None;
    }
    let year = if year < 69 {
        year.checked_add(2000)?
    } else if year < 100 {
        year.checked_add(1900)?
    } else {
        year
    };

    if year < EPOCH_YEAR || !(1..=12).contains(&month) {
        return None;
    }
    let month_u = month as u32;
    let dim = i64::from(days_in_month(year, month_u));
    if !(1..=dim).contains(&day)
        || !(0..=23).contains(&hours)
        || !(0..=59).contains(&minutes)
        || !(0..=59).contains(&seconds)
    {
        return None;
    }

    let days = days_from_civil(year, month_u, day as u32)?;
    let mut julian = days
        .checked_mul(DAY)?
        .checked_add(timezone)?
        .checked_add(hours.checked_mul(HOUR)?)?
        .checked_add(minutes.checked_mul(MINUTE)?)?
        .checked_add(seconds)?;

    let apply_dst = match dst_mode {
        DstMode::On => true,
        DstMode::Off => false,
        DstMode::Maybe => tz.offset_at(julian).1,
    };
    if apply_dst {
        julian = julian.checked_sub(HOUR)?;
    }

    Some(julian)
}

fn dst_correct(start: i64, future: i64, tz: &LocalTimeZone) -> Option<i64> {
    let (start_dt, _) = tz.local_datetime(start)?;
    let (future_dt, _) = tz.local_datetime(future)?;
    let start_day = i64::from((start_dt.hour + 1) % 24);
    let future_day = i64::from((future_dt.hour + 1) % 24);
    let diff = future.checked_sub(start)?;
    let adjust = start_day.checked_sub(future_day)?.checked_mul(HOUR)?;
    diff.checked_add(adjust)
}

fn relative_date(
    start: i64,
    zone: i64,
    dst_mode: DstMode,
    day_ordinal: i64,
    day_number: i64,
    tz: &LocalTimeZone,
) -> Option<i64> {
    let t = start.checked_sub(zone)?;
    let tm = utc_datetime(t)?;
    let wday_diff = (day_number.checked_sub(i64::from(tm.wday))?.checked_add(7)?).rem_euclid(7);
    let weeks_ord = if day_ordinal <= 0 {
        day_ordinal
    } else {
        day_ordinal.checked_sub(1)?
    };
    let day_offset = wday_diff.checked_mul(DAY)?;
    let week_offset = weeks_ord.checked_mul(7 * DAY)?;
    let future = start.checked_add(day_offset)?.checked_add(week_offset)?;
    if dst_mode == DstMode::Maybe {
        dst_correct(start, future, tz)
    } else {
        future.checked_sub(start)
    }
}

fn relative_month(start: i64, timezone: i64, rel_month: i64, tz: &LocalTimeZone) -> Option<i64> {
    if rel_month == 0 {
        return Some(0);
    }
    let (tm, _) = tz.local_datetime(start)?;
    let total_months = tm
        .year
        .checked_mul(12)?
        .checked_add(i64::from(tm.month - 1))?
        .checked_add(rel_month)?;
    let year = total_months.div_euclid(12);
    let month = total_months.rem_euclid(12) + 1;
    let future = convert_civil(
        month,
        i64::from(tm.day),
        year,
        i64::from(tm.hour),
        i64::from(tm.minute),
        i64::from(tm.second),
        timezone,
        DstMode::Maybe,
        tz,
    )?;
    if future < 0 {
        return None;
    }
    dst_correct(start, future, tz)
}

// ---------------------------------------------------------------------------
// Pure-Rust LocalTimeZone (TZif v1/v2/v3 + POSIX TZ)
// ---------------------------------------------------------------------------

/// A pure-Rust local timezone rule set supporting TZif (RFC 8536 v1/v2/v3)
/// binary files and POSIX `TZ` strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTimeZone {
    transitions: Vec<i64>,
    type_indices: Vec<usize>,
    types: Vec<TzType>,
    initial_type: usize,
    posix_footer: Option<PosixTz>,
}

thread_local! {
    static LOCAL_TZ_CACHE: RefCell<Option<(Option<OsString>, LocalTimeZone)>> =
        const { RefCell::new(None) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TzType {
    /// Seconds east of UTC (positive east, negative west).
    utoff_east: i32,
    is_dst: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixTz {
    std_utoff_east: i32,
    dst: Option<PosixDst>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixDst {
    dst_utoff_east: i32,
    start: PosixTransition,
    end: PosixTransition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PosixTransition {
    date: PosixDateRule,
    /// Transition time in seconds from local midnight (may be negative or >= 86400 per RFC 8536 v3).
    secs_from_midnight: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixDateRule {
    /// `Mm.n.d`: month `1..=12`, week `1..=5` (5 = last), weekday `0..=6` (0 = Sunday).
    MonthWeekDay { month: u32, week: u32, weekday: u32 },
    /// `Jn`: 1-based Julian day `1..=365`, ignoring Feb 29.
    JulianNoLeap(u32),
    /// `n`: 0-based Julian day `0..=365`, counting Feb 29 in leap years.
    JulianZeroBased(u32),
}

impl LocalTimeZone {
    /// UTC timezone (offset 0, no DST).
    pub fn utc() -> Self {
        Self::fixed(0)
    }

    /// Fixed-offset timezone with `offset_east_seconds` seconds east of UTC
    /// (e.g. `-18000` for UTC-5, `+3600` for UTC+1), with no DST.
    pub fn fixed(offset_east_seconds: i32) -> Self {
        Self {
            transitions: Vec::new(),
            type_indices: Vec::new(),
            types: vec![TzType {
                utoff_east: offset_east_seconds,
                is_dst: false,
            }],
            initial_type: 0,
            posix_footer: None,
        }
    }

    /// Parse a POSIX `TZ` specification (e.g. `"EST5EDT,M3.2.0,M11.1.0"`,
    /// `"UTC0"`, `"CET-1CEST,M3.5.0,M10.5.0/3"`, `"<+0530>-5:30"`).
    pub fn from_posix_tz(spec: &str) -> Option<Self> {
        if spec.is_empty() || spec.len() > MAX_POSIX_TZ_LEN {
            return None;
        }
        let rule = parse_posix_tz(spec)?;
        let std_off = rule.std_utoff_east;
        Some(Self {
            transitions: Vec::new(),
            type_indices: Vec::new(),
            types: vec![TzType {
                utoff_east: std_off,
                is_dst: false,
            }],
            initial_type: 0,
            posix_footer: Some(rule),
        })
    }

    /// Parse an RFC 8536 TZif (v1, v2, v3, or v4) binary timezone file.
    pub fn from_tzif(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_TZIF_BYTES {
            return None;
        }
        parse_tzif(bytes)
    }

    /// Load the system's current local timezone from the `TZ` environment
    /// variable or `/etc/localtime`, falling back to UTC on any failure.
    pub fn local() -> Self {
        Self::with_local(Clone::clone)
    }

    /// Execute `f` with a shared reference to the cached local timezone for the
    /// current `TZ` environment variable, avoiding repeated `/etc/localtime`
    /// filesystem reads and TZif parsing across consecutive calls.
    pub fn with_local<R>(f: impl FnOnce(&Self) -> R) -> R {
        let tz_env = env::var_os("TZ");
        LOCAL_TZ_CACHE.with(|cache| {
            let needs_load = match cache.try_borrow() {
                Ok(guard) => match guard.as_ref() {
                    Some((cached_env, _)) => *cached_env != tz_env,
                    None => true,
                },
                Err(_) => return f(&Self::load_local_uncached(tz_env.as_ref())),
            };
            if needs_load {
                let loaded = Self::load_local_uncached(tz_env.as_ref());
                if let Ok(mut guard) = cache.try_borrow_mut() {
                    *guard = Some((tz_env, loaded));
                } else {
                    return f(&loaded);
                }
            }
            match cache.try_borrow() {
                Ok(guard) => {
                    let (_, tz) = guard.as_ref().expect("LOCAL_TZ_CACHE populated");
                    f(tz)
                }
                Err(_) => f(&Self::load_local_uncached(None)),
            }
        })
    }

    fn load_local_uncached(tz_env: Option<&OsString>) -> Self {
        match tz_env.and_then(|s| s.to_str()) {
            Some(tz_str) => {
                if tz_str.is_empty() {
                    return Self::utc();
                }
                if let Some(rest) = tz_str.strip_prefix(':') {
                    if rest.is_empty() {
                        return Self::utc();
                    }
                    return load_zoneinfo_path(rest).unwrap_or_else(Self::utc);
                }
                if tz_str.eq_ignore_ascii_case("UTC") || tz_str.eq_ignore_ascii_case("GMT") {
                    return Self::utc();
                }
                if let Some(tz) = load_zoneinfo_name(tz_str) {
                    return tz;
                }
                if let Some(tz) = Self::from_posix_tz(tz_str) {
                    return tz;
                }
                Self::utc()
            }
            None => load_tzif_file(Path::new("/etc/localtime")).unwrap_or_else(Self::utc),
        }
    }

    /// Return `(offset_east_seconds, is_dst)` at the given Unix timestamp.
    pub fn offset_at(&self, unix_secs: i64) -> (i32, bool) {
        if self.transitions.is_empty() {
            if let Some(ref posix) = self.posix_footer {
                return posix.offset_at(unix_secs);
            }
            let ty = self
                .types
                .get(self.initial_type)
                .copied()
                .unwrap_or(TzType {
                    utoff_east: 0,
                    is_dst: false,
                });
            return (ty.utoff_east, ty.is_dst);
        }

        if let Some(&last_tr) = self.transitions.last() {
            if unix_secs >= last_tr {
                if let Some(ref posix) = self.posix_footer {
                    return posix.offset_at(unix_secs);
                }
            }
        }

        let idx = self.transitions.partition_point(|&tr| tr <= unix_secs);
        let ty_idx = if idx == 0 {
            self.initial_type
        } else {
            self.type_indices
                .get(idx - 1)
                .copied()
                .unwrap_or(self.initial_type)
        };
        let ty = self.types.get(ty_idx).copied().unwrap_or(TzType {
            utoff_east: 0,
            is_dst: false,
        });
        (ty.utoff_east, ty.is_dst)
    }

    fn local_datetime(&self, unix_secs: i64) -> Option<(DateTime, i32)> {
        let (utoff_east, is_dst) = self.offset_at(unix_secs);
        let shifted = unix_secs.checked_add(i64::from(utoff_east))?;
        let mut dt = utc_datetime(shifted)?;
        dt.is_dst = is_dst;
        Some((dt, utoff_east))
    }
}

fn load_tzif_file(path: &Path) -> Option<LocalTimeZone> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take((MAX_TZIF_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_TZIF_BYTES {
        return None;
    }
    LocalTimeZone::from_tzif(&buf)
}

fn is_safe_zoneinfo_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 || name.starts_with('/') || name.contains('\0') {
        return false;
    }
    !name
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn load_zoneinfo_name(name: &str) -> Option<LocalTimeZone> {
    if !is_safe_zoneinfo_name(name) {
        return None;
    }
    for dir in [
        "/usr/share/zoneinfo",
        "/var/db/timezone/zoneinfo",
        "/etc/zoneinfo",
    ] {
        let candidate = Path::new(dir).join(name);
        if let Some(tz) = load_tzif_file(&candidate) {
            return Some(tz);
        }
    }
    None
}

fn load_zoneinfo_path(spec: &str) -> Option<LocalTimeZone> {
    if spec.starts_with('/') {
        load_tzif_file(Path::new(spec))
    } else {
        load_zoneinfo_name(spec)
    }
}

// --- TZif binary parser (RFC 8536) ---

struct TzifHeader {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(slice))
}

fn read_be_i32(bytes: &[u8], off: usize) -> Option<i32> {
    let slice: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_be_bytes(slice))
}

fn read_be_i64(bytes: &[u8], off: usize) -> Option<i64> {
    let slice: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(i64::from_be_bytes(slice))
}

fn parse_tzif_header(bytes: &[u8], off: usize) -> Option<TzifHeader> {
    if bytes.get(off..off.checked_add(4)?)? != b"TZif" {
        return None;
    }
    let version = *bytes.get(off + 4)?;
    if !matches!(version, 0 | b'2' | b'3' | b'4') {
        return None;
    }
    let isutcnt = usize::try_from(read_be_u32(bytes, off + 20)?).ok()?;
    let isstdcnt = usize::try_from(read_be_u32(bytes, off + 24)?).ok()?;
    let leapcnt = usize::try_from(read_be_u32(bytes, off + 28)?).ok()?;
    let timecnt = usize::try_from(read_be_u32(bytes, off + 32)?).ok()?;
    let typecnt = usize::try_from(read_be_u32(bytes, off + 36)?).ok()?;
    let charcnt = usize::try_from(read_be_u32(bytes, off + 40)?).ok()?;

    if typecnt == 0
        || typecnt > 4096
        || timecnt > 65_536
        || leapcnt > 4096
        || charcnt > 65_536
        || isstdcnt > typecnt
        || isutcnt > typecnt
    {
        return None;
    }

    Some(TzifHeader {
        version,
        isutcnt,
        isstdcnt,
        leapcnt,
        timecnt,
        typecnt,
        charcnt,
    })
}

fn tzif_body_len(hdr: &TzifHeader, is_64bit: bool) -> Option<usize> {
    let time_size: usize = if is_64bit { 8 } else { 4 };
    let leap_size: usize = if is_64bit { 12 } else { 8 };
    hdr.timecnt
        .checked_mul(time_size)?
        .checked_add(hdr.timecnt)?
        .checked_add(hdr.typecnt.checked_mul(6)?)?
        .checked_add(hdr.charcnt)?
        .checked_add(hdr.leapcnt.checked_mul(leap_size)?)?
        .checked_add(hdr.isstdcnt)?
        .checked_add(hdr.isutcnt)
}

struct TzifBlock {
    transitions: Vec<i64>,
    type_indices: Vec<usize>,
    types: Vec<TzType>,
    end: usize,
}

fn parse_tzif_data_block(
    bytes: &[u8],
    body_start: usize,
    hdr: &TzifHeader,
    is_64bit: bool,
) -> Option<TzifBlock> {
    let body_len = tzif_body_len(hdr, is_64bit)?;
    let body_end = body_start.checked_add(body_len)?;
    if body_end > bytes.len() {
        return None;
    }

    let mut cur = body_start;
    let mut transitions = Vec::with_capacity(hdr.timecnt);
    for _ in 0..hdr.timecnt {
        let tr = if is_64bit {
            let v = read_be_i64(bytes, cur)?;
            cur += 8;
            v
        } else {
            let v = i64::from(read_be_i32(bytes, cur)?);
            cur += 4;
            v
        };
        transitions.push(tr);
    }

    let mut type_indices = Vec::with_capacity(hdr.timecnt);
    for _ in 0..hdr.timecnt {
        let idx = usize::from(*bytes.get(cur)?);
        cur += 1;
        if idx >= hdr.typecnt {
            return None;
        }
        type_indices.push(idx);
    }

    let mut types = Vec::with_capacity(hdr.typecnt);
    for _ in 0..hdr.typecnt {
        let utoff_east = read_be_i32(bytes, cur)?;
        let is_dst = *bytes.get(cur + 4)? != 0;
        cur += 6;
        types.push(TzType { utoff_east, is_dst });
    }

    Some(TzifBlock {
        transitions,
        type_indices,
        types,
        end: body_end,
    })
}

fn parse_tzif(bytes: &[u8]) -> Option<LocalTimeZone> {
    let hdr1 = parse_tzif_header(bytes, 0)?;
    let v1_body_len = tzif_body_len(&hdr1, false)?;
    let v2_start = 44usize.checked_add(v1_body_len)?;

    let (block, posix_footer) = if hdr1.version >= b'2' {
        let hdr2 = parse_tzif_header(bytes, v2_start)?;
        let block = parse_tzif_data_block(bytes, v2_start.checked_add(44)?, &hdr2, true)?;
        let footer = bytes.get(block.end..).and_then(|tail| {
            let inner = tail.strip_prefix(b"\n")?.strip_suffix(b"\n")?;
            if inner.is_empty() || inner.len() > MAX_POSIX_TZ_LEN {
                return None;
            }
            let s = std::str::from_utf8(inner).ok()?;
            parse_posix_tz(s)
        });
        (block, footer)
    } else {
        let block = parse_tzif_data_block(bytes, 44, &hdr1, false)?;
        (block, None)
    };

    // Per RFC 8536 §3.2, times before the first transition use the first standard-time
    // record if available, otherwise type 0.
    let initial_type = block.types.iter().position(|t| !t.is_dst).unwrap_or(0);

    Some(LocalTimeZone {
        transitions: block.transitions,
        type_indices: block.type_indices,
        types: block.types,
        initial_type,
        posix_footer,
    })
}

// --- POSIX TZ string parser & evaluator ---

fn parse_tz_name(bytes: &[u8], pos: &mut usize) -> Option<()> {
    if bytes.get(*pos) == Some(&b'<') {
        *pos += 1;
        let start = *pos;
        while let Some(&b) = bytes.get(*pos) {
            if b == b'>' {
                if *pos - start < 3 {
                    return None;
                }
                *pos += 1;
                return Some(());
            }
            if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-') {
                return None;
            }
            *pos += 1;
        }
        None
    } else {
        let start = *pos;
        while let Some(&b) = bytes.get(*pos) {
            if b.is_ascii_alphabetic() {
                *pos += 1;
            } else {
                break;
            }
        }
        if *pos - start >= 3 {
            Some(())
        } else {
            None
        }
    }
}

fn parse_small_uint(bytes: &[u8], pos: &mut usize, max_digits: usize) -> Option<u32> {
    let mut val: u32 = 0;
    let mut count = 0usize;
    while count < max_digits {
        let Some(&b) = bytes.get(*pos) else {
            break;
        };
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        *pos += 1;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some(val)
    }
}

/// Parse `[+|-]hh[:mm[:ss]]` returning signed seconds (using the literal sign).
fn parse_posix_hms(bytes: &[u8], pos: &mut usize, max_hours: u32) -> Option<i64> {
    let sign: i64 = match bytes.get(*pos) {
        Some(b'+') => {
            *pos += 1;
            1
        }
        Some(b'-') => {
            *pos += 1;
            -1
        }
        _ => 1,
    };
    let hours = parse_small_uint(bytes, pos, 3)?;
    if hours > max_hours {
        return None;
    }
    let mut minutes = 0u32;
    let mut seconds = 0u32;
    if bytes.get(*pos) == Some(&b':') {
        *pos += 1;
        minutes = parse_small_uint(bytes, pos, 2)?;
        if minutes > 59 {
            return None;
        }
        if bytes.get(*pos) == Some(&b':') {
            *pos += 1;
            seconds = parse_small_uint(bytes, pos, 2)?;
            if seconds > 59 {
                return None;
            }
        }
    }
    let total = i64::from(hours) * HOUR + i64::from(minutes) * MINUTE + i64::from(seconds);
    Some(sign * total)
}

fn parse_posix_transition(bytes: &[u8], pos: &mut usize) -> Option<PosixTransition> {
    let date = match bytes.get(*pos)? {
        b'M' | b'm' => {
            *pos += 1;
            let month = parse_small_uint(bytes, pos, 2)?;
            if !(1..=12).contains(&month) || bytes.get(*pos) != Some(&b'.') {
                return None;
            }
            *pos += 1;
            let week = parse_small_uint(bytes, pos, 1)?;
            if !(1..=5).contains(&week) || bytes.get(*pos) != Some(&b'.') {
                return None;
            }
            *pos += 1;
            let weekday = parse_small_uint(bytes, pos, 1)?;
            if weekday > 6 {
                return None;
            }
            PosixDateRule::MonthWeekDay {
                month,
                week,
                weekday,
            }
        }
        b'J' | b'j' => {
            *pos += 1;
            let day = parse_small_uint(bytes, pos, 3)?;
            if !(1..=365).contains(&day) {
                return None;
            }
            PosixDateRule::JulianNoLeap(day)
        }
        _ => {
            let day = parse_small_uint(bytes, pos, 3)?;
            if day > 365 {
                return None;
            }
            PosixDateRule::JulianZeroBased(day)
        }
    };

    let secs_from_midnight = if bytes.get(*pos) == Some(&b'/') {
        *pos += 1;
        // RFC 8536 v3 permits transition hours in [-167, 167].
        parse_posix_hms(bytes, pos, 167)?
    } else {
        2 * HOUR
    };

    Some(PosixTransition {
        date,
        secs_from_midnight,
    })
}

fn parse_posix_tz(spec: &str) -> Option<PosixTz> {
    let bytes = spec.as_bytes();
    let mut pos = 0usize;

    parse_tz_name(bytes, &mut pos)?;
    // POSIX offset sign is positive west of UTC; negate to get east of UTC.
    let std_west = parse_posix_hms(bytes, &mut pos, 24)?;
    let std_utoff_east = i32::try_from(-std_west).ok()?;

    if pos == bytes.len() {
        return Some(PosixTz {
            std_utoff_east,
            dst: None,
        });
    }

    // DST name present.
    parse_tz_name(bytes, &mut pos)?;
    let dst_utoff_east = if bytes
        .get(pos)
        .is_some_and(|&b| b == b'+' || b == b'-' || b.is_ascii_digit())
    {
        let dst_west = parse_posix_hms(bytes, &mut pos, 24)?;
        i32::try_from(-dst_west).ok()?
    } else {
        std_utoff_east.checked_add(3600)?
    };

    let (start, end) = if pos == bytes.len() {
        // Default US DST rules (M3.2.0/2, M11.1.0/2).
        (
            PosixTransition {
                date: PosixDateRule::MonthWeekDay {
                    month: 3,
                    week: 2,
                    weekday: 0,
                },
                secs_from_midnight: 2 * HOUR,
            },
            PosixTransition {
                date: PosixDateRule::MonthWeekDay {
                    month: 11,
                    week: 1,
                    weekday: 0,
                },
                secs_from_midnight: 2 * HOUR,
            },
        )
    } else {
        if bytes.get(pos) != Some(&b',') {
            return None;
        }
        pos += 1;
        let start = parse_posix_transition(bytes, &mut pos)?;
        if bytes.get(pos) != Some(&b',') {
            return None;
        }
        pos += 1;
        let end = parse_posix_transition(bytes, &mut pos)?;
        if pos != bytes.len() {
            return None;
        }
        (start, end)
    };

    Some(PosixTz {
        std_utoff_east,
        dst: Some(PosixDst {
            dst_utoff_east,
            start,
            end,
        }),
    })
}

impl PosixTransition {
    fn to_utc_secs(self, year: i64, local_utoff_east: i32) -> Option<i64> {
        let day_since_epoch = match self.date {
            PosixDateRule::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let first_day = days_from_civil(year, month, 1)?;
                let first_wday = first_day.checked_add(4)?.rem_euclid(7) as u32;
                let offset_to_first = (weekday + 7 - first_wday) % 7;
                let mut dom = 1 + offset_to_first + (week - 1) * 7;
                let dim = days_in_month(year, month);
                if dom > dim {
                    dom -= 7;
                }
                days_from_civil(year, month, dom)?
            }
            PosixDateRule::JulianNoLeap(j) => {
                let jan1 = days_from_civil(year, 1, 1)?;
                let mut offset = i64::from(j - 1);
                if is_leap_year(year) && j >= 60 {
                    offset += 1;
                }
                jan1.checked_add(offset)?
            }
            PosixDateRule::JulianZeroBased(n) => {
                let jan1 = days_from_civil(year, 1, 1)?;
                jan1.checked_add(i64::from(n))?
            }
        };
        day_since_epoch
            .checked_mul(DAY)?
            .checked_add(self.secs_from_midnight)?
            .checked_sub(i64::from(local_utoff_east))
    }
}

impl PosixTz {
    fn offset_at(&self, unix_secs: i64) -> (i32, bool) {
        let Some(ref dst) = self.dst else {
            return (self.std_utoff_east, false);
        };
        let Some(local_approx) = unix_secs.checked_add(i64::from(self.std_utoff_east)) else {
            return (self.std_utoff_east, false);
        };
        let Some((year, _, _)) = civil_from_days(local_approx.div_euclid(DAY)) else {
            return (self.std_utoff_east, false);
        };
        let (Some(start_utc), Some(end_utc)) = (
            dst.start.to_utc_secs(year, self.std_utoff_east),
            dst.end.to_utc_secs(year, dst.dst_utoff_east),
        ) else {
            return (self.std_utoff_east, false);
        };

        let in_dst = if start_utc <= end_utc {
            unix_secs >= start_utc && unix_secs < end_utc
        } else {
            // Southern Hemisphere: DST wraps across Dec 31 -> Jan 1.
            unix_secs >= start_utc || unix_secs < end_utc
        };

        if in_dst {
            (dst.dst_utoff_east, true)
        } else {
            (self.std_utoff_east, false)
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const Y2004_MAR_01_UTC: i64 = 1_078_099_200; // 2004-03-01 00:00:00 UTC

    #[test]
    fn unix_epoch_timestamps() {
        assert_eq!(parse_date_utc(0, "@0").unwrap(), 0);
        assert_eq!(parse_date_utc(0, "@+0").unwrap(), 0);
        assert_eq!(parse_date_utc(0, "@1234567890").unwrap(), 1_234_567_890);
        assert_eq!(parse_date_utc(0, "@+1234567890").unwrap(), 1_234_567_890);
        assert_eq!(parse_date_utc(0, "@9223372036854775807").unwrap(), i64::MAX);

        // Invalid @ formats
        assert!(parse_date_utc(0, "@").is_err());
        assert!(parse_date_utc(0, "@+").is_err());
        assert!(parse_date_utc(0, "@-1").is_err());
        assert!(parse_date_utc(0, "@tenth").is_err());
        assert!(parse_date_utc(0, "@123abc").is_err());
        assert!(parse_date_utc(0, "@123 ").is_err());
        assert!(parse_date_utc(0, " @123").is_err());
        assert!(parse_date_utc(0, "@9223372036854775808").is_err());
        assert!(parse_date_utc(0, "@99999999999999999999999999999").is_err());
    }

    #[test]
    fn iso_8601_dates_and_timestamps() {
        assert_eq!(parse_date_utc(0, "1970-01-01 00:00:00 UTC").unwrap(), 0);
        assert_eq!(parse_date_utc(0, "1970-01-01").unwrap(), 0);
        assert_eq!(parse_date_utc(0, "2004-03-01").unwrap(), Y2004_MAR_01_UTC);
        assert_eq!(
            parse_date_utc(0, "2004-03-01 12:34:56 UTC").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01T12:34:56Z").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01t12:34:56z").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01T12:34:56.123456789Z").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01T12:34:56+05:30").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 - 5 * HOUR - 30 * MINUTE
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01T12:34:56-08:00").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 + 8 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01T12:34Z").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01 12:34:56+0700").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 - 7 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2004-03-01 12:34:56-0530").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 + 5 * HOUR + 30 * MINUTE
        );
        // Two-digit year in ISO format
        assert_eq!(parse_date_utc(0, "04-03-01").unwrap(), Y2004_MAR_01_UTC);

        // Standalone military zone 'T' (-7h, i.e. +7h east) must NOT be treated as ISO T
        assert_eq!(
            parse_date_utc(0, "2004-03-01 T 12:34:56").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 - 7 * HOUR
        );

        // Malformed ISO extensions must fail
        assert!(parse_date_utc(0, "2004-03-01T12:34:56.").is_err());
        assert!(parse_date_utc(0, "2004-03-01T12:34:56.12.34Z").is_err());
        assert!(parse_date_utc(0, "2004-03-01TT12:34:56Z").is_err());
        assert!(parse_date_utc(0, "2004-03-01T12:34:56+25:00").is_err());
        assert!(parse_date_utc(0, "2004-03-01T12:34:56+05:60").is_err());
    }

    #[test]
    fn rfc_2822_and_comments() {
        assert_eq!(
            parse_date_utc(0, "Mon, 01 Mar 2004 12:34:56 +0000").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        assert_eq!(
            parse_date_utc(0, "Mon, 01 Mar 2004 12:34:56 -0500 (EST (comment))").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56 + 5 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "Thu, 01 Jan 1970 00:00:00 GMT").unwrap(),
            0
        );
        assert_eq!(
            parse_date_utc(0, "1970-01-01 (unclosed comment").unwrap(),
            0
        );
    }

    #[test]
    fn traditional_getdate_formats() {
        // libarchive test_archive_parse_date.c style cases
        assert_eq!(parse_date_utc(0, "Jan 1, 1970 00:00:00 UTC").unwrap(), 0);
        assert_eq!(
            parse_date_utc(0, "7:12:18-0530 1970-01-01").unwrap(),
            7 * HOUR + 12 * MINUTE + 18 + 5 * HOUR + 30 * MINUTE
        );
        assert_eq!(
            parse_date_utc(0, "2004/01/29 513 mest").unwrap(),
            days_from_civil(2004, 1, 29).unwrap() * DAY + 5 * HOUR + 13 * MINUTE - 2 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "99/02/17 7pm utc").unwrap(),
            days_from_civil(1999, 2, 17).unwrap() * DAY + 19 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "02/17/99 7:11 a.m. est").unwrap(),
            days_from_civil(1999, 2, 17).unwrap() * DAY + 7 * HOUR + 11 * MINUTE + 5 * HOUR
        );
        assert_eq!(parse_date_utc(0, "12:00 am 1970-01-01 UTC").unwrap(), 0);
        assert_eq!(
            parse_date_utc(0, "12:00 p.m. 1970-01-01 UTC").unwrap(),
            12 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "12 Sept. 1997").unwrap(),
            days_from_civil(1997, 9, 12).unwrap() * DAY
        );
        assert_eq!(
            parse_date_utc(0, "17-JUN-1992").unwrap(),
            days_from_civil(1992, 6, 17).unwrap() * DAY
        );
        assert_eq!(
            parse_date_utc(0, "1992-Jun-17").unwrap(),
            days_from_civil(1992, 6, 17).unwrap() * DAY
        );
        assert_eq!(
            parse_date_utc(0, "June 17, 2001").unwrap(),
            days_from_civil(2001, 6, 17).unwrap() * DAY
        );
        // ctime format: weekday month day hh:mm:ss year
        assert_eq!(
            parse_date_utc(0, "Mon Mar 1 12:34:56 2004").unwrap(),
            Y2004_MAR_01_UTC + 12 * HOUR + 34 * MINUTE + 56
        );
        // Month/day defaulting year from `now`
        assert_eq!(
            parse_date_utc(Y2004_MAR_01_UTC, "May 3").unwrap(),
            days_from_civil(2004, 5, 3).unwrap() * DAY
        );
        assert_eq!(
            parse_date_utc(Y2004_MAR_01_UTC, "1/15").unwrap(),
            days_from_civil(2004, 1, 15).unwrap() * DAY
        );
        assert_eq!(
            parse_date_utc(Y2004_MAR_01_UTC, "15 Jan").unwrap(),
            days_from_civil(2004, 1, 15).unwrap() * DAY
        );
    }

    #[test]
    fn named_dst_and_military_timezones() {
        let base = days_from_civil(2020, 6, 15).unwrap() * DAY + 12 * HOUR;
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 EST").unwrap(),
            base + 5 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 EDT").unwrap(),
            base + 4 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 EST DST").unwrap(),
            base + 4 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 IST").unwrap(),
            base - 5 * HOUR - 30 * MINUTE
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 NFT").unwrap(),
            base + 3 * HOUR + 30 * MINUTE
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 NZDT").unwrap(),
            base - 13 * HOUR
        );
        // Military zones: A (+1h west), M (+12h west), N (-1h east), Z (0)
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 A").unwrap(),
            base + HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 M").unwrap(),
            base + 12 * HOUR
        );
        assert_eq!(
            parse_date_utc(0, "2020-06-15 12:00:00 N").unwrap(),
            base - HOUR
        );
        assert_eq!(parse_date_utc(0, "2020-06-15 12:00:00 Z").unwrap(), base);
    }

    #[test]
    fn relative_dates_and_weekdays() {
        let now = Y2004_MAR_01_UTC + 15 * HOUR + 30 * MINUTE; // Monday 2004-03-01 15:30:00 UTC
        assert_eq!(parse_date_utc(now, "now").unwrap(), now);
        assert_eq!(parse_date_utc(now, "today").unwrap(), now);
        assert_eq!(parse_date_utc(now, "tomorrow").unwrap(), now + DAY);
        assert_eq!(parse_date_utc(now, "yesterday").unwrap(), now - DAY);
        assert_eq!(parse_date_utc(now, "+3 hours").unwrap(), now + 3 * HOUR);
        assert_eq!(parse_date_utc(now, "-3 hours").unwrap(), now - 3 * HOUR);
        assert_eq!(parse_date_utc(now, "2 hours ago").unwrap(), now - 2 * HOUR);
        assert_eq!(
            parse_date_utc(now, "now - 2 hours").unwrap(),
            now - 2 * HOUR
        );
        assert_eq!(parse_date_utc(now, "1 fortnight").unwrap(), now + 14 * DAY);
        assert_eq!(parse_date_utc(now, "2 weeks ago").unwrap(), now - 14 * DAY);
        assert_eq!(
            parse_date_utc(now, "1 year 2 months 3 days ago").unwrap(),
            days_from_civil(2002, 12, 27).unwrap() * DAY + 15 * HOUR + 30 * MINUTE
        );
        assert_eq!(parse_date_utc(now, "last week").unwrap(), now - 7 * DAY);
        assert_eq!(
            parse_date_utc(now, "last month").unwrap(),
            days_from_civil(2004, 2, 1).unwrap() * DAY + 15 * HOUR + 30 * MINUTE
        );
        assert_eq!(
            parse_date_utc(now, "last year").unwrap(),
            days_from_civil(2003, 3, 1).unwrap() * DAY + 15 * HOUR + 30 * MINUTE
        );
        // Empty string defaults to midnight today
        assert_eq!(parse_date_utc(now, "").unwrap(), Y2004_MAR_01_UTC);
        assert_eq!(parse_date_utc(now, "UTC").unwrap(), Y2004_MAR_01_UTC);

        // Weekdays: 2004-03-01 is Monday (wday = 1)
        assert_eq!(parse_date_utc(now, "monday").unwrap(), Y2004_MAR_01_UTC);
        assert_eq!(
            parse_date_utc(now, "tuesday").unwrap(),
            Y2004_MAR_01_UTC + DAY
        );
        assert_eq!(
            parse_date_utc(now, "last tuesday").unwrap(),
            Y2004_MAR_01_UTC + DAY - 7 * DAY
        );
        assert_eq!(
            parse_date_utc(now, "next tuesday").unwrap(),
            Y2004_MAR_01_UTC + DAY + 7 * DAY
        );
        assert_eq!(
            parse_date_utc(now, "3rd tuesday").unwrap(),
            Y2004_MAR_01_UTC + DAY + 14 * DAY
        );
        assert_eq!(
            parse_date_utc(now, "wednesday, 10:00").unwrap(),
            Y2004_MAR_01_UTC + 2 * DAY + 10 * HOUR
        );
    }

    #[test]
    fn leap_years_and_two_digit_pivot() {
        assert!(parse_date_utc(0, "2000-02-29").is_ok());
        assert!(parse_date_utc(0, "2004-02-29").is_ok());
        assert!(parse_date_utc(0, "2400-02-29").is_ok());
        assert!(parse_date_utc(0, "2023-02-29").is_err());
        assert!(parse_date_utc(0, "2100-02-29").is_err());

        // Two-digit year pivot: < 69 -> +2000, 69..100 -> +1900
        assert_eq!(
            parse_date_utc(0, "01/01/68").unwrap(),
            days_from_civil(2068, 1, 1).unwrap() * DAY
        );
        assert!(parse_date_utc(0, "12/31/69").is_err()); // 1969 < 1970
        assert_eq!(parse_date_utc(0, "01/01/70").unwrap(), 0);
        assert_eq!(
            parse_date_utc(0, "01/01/00").unwrap(),
            days_from_civil(2000, 1, 1).unwrap() * DAY
        );
    }

    #[test]
    fn posix_tz_and_dst_transitions() {
        // US Eastern: EST = UTC-5, EDT = UTC-4, spring 2nd Sun Mar 02:00, fall 1st Sun Nov 02:00
        let eastern = LocalTimeZone::from_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2024-03-10 is 2nd Sunday of March.
        // 01:59:59 EST = 06:59:59 UTC (not DST)
        let before_spring =
            days_from_civil(2024, 3, 10).unwrap() * DAY + 6 * HOUR + 59 * MINUTE + 59;
        assert_eq!(eastern.offset_at(before_spring), (-5 * 3600, false));
        // 03:00:00 EDT = 07:00:00 UTC (DST)
        assert_eq!(eastern.offset_at(before_spring + 1), (-4 * 3600, true));

        // 2024-11-03 is 1st Sunday of November.
        // 01:59:59 EDT = 05:59:59 UTC (DST)
        let before_fall = days_from_civil(2024, 11, 3).unwrap() * DAY + 5 * HOUR + 59 * MINUTE + 59;
        assert_eq!(eastern.offset_at(before_fall), (-4 * 3600, true));
        // 01:00:00 EST = 06:00:00 UTC (not DST)
        assert_eq!(eastern.offset_at(before_fall + 1), (-5 * 3600, false));

        // Parsing local dates across seasons in US Eastern
        let winter_now = days_from_civil(2024, 1, 15).unwrap() * DAY + 12 * HOUR;
        let summer_now = days_from_civil(2024, 7, 15).unwrap() * DAY + 12 * HOUR;
        // Winter date parsed from summer `now` must still get EST (UTC-5)
        assert_eq!(
            parse_date_with_tz(summer_now, "2024-01-15 10:00:00", &eastern).unwrap(),
            days_from_civil(2024, 1, 15).unwrap() * DAY + 15 * HOUR
        );
        // Summer date parsed from winter `now` must still get EDT (UTC-4)
        assert_eq!(
            parse_date_with_tz(winter_now, "2024-07-15 10:00:00", &eastern).unwrap(),
            days_from_civil(2024, 7, 15).unwrap() * DAY + 14 * HOUR
        );

        // Southern Hemisphere (Australia Eastern): DST wraps Dec -> Jan
        let sydney = LocalTimeZone::from_posix_tz("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        let jan = days_from_civil(2024, 1, 15).unwrap() * DAY;
        let jul = days_from_civil(2024, 7, 15).unwrap() * DAY;
        assert_eq!(sydney.offset_at(jan), (11 * 3600, true));
        assert_eq!(sydney.offset_at(jul), (10 * 3600, false));

        // Quoted angle-bracket POSIX TZ
        let india = LocalTimeZone::from_posix_tz("<+0530>-5:30").unwrap();
        assert_eq!(india.offset_at(0), (5 * 3600 + 30 * 60, false));

        // Julian rules (J60 and 0-based 59)
        let j_tz = LocalTimeZone::from_posix_tz("TST0TDT,J60/0,J300/0").unwrap();
        // 2024 is leap year; J60 is still March 1!
        let feb29_2024 = days_from_civil(2024, 2, 29).unwrap() * DAY + 12 * HOUR;
        let mar1_2024 = days_from_civil(2024, 3, 1).unwrap() * DAY + 12 * HOUR;
        assert_eq!(j_tz.offset_at(feb29_2024), (0, false));
        assert_eq!(j_tz.offset_at(mar1_2024), (3600, true));
    }

    #[test]
    fn tzif_v1_and_v2_binary_parsing() {
        // Minimal synthetic TZif v2 with 1 transition at t=1_000_000 (from +0 to +3600 DST)
        // and footer "UTC0".
        fn build_header(ver: u8, timecnt: u32, typecnt: u32, charcnt: u32) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"TZif");
            v.push(ver);
            v.extend_from_slice(&[0u8; 15]);
            v.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
            v.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
            v.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
            v.extend_from_slice(&timecnt.to_be_bytes());
            v.extend_from_slice(&typecnt.to_be_bytes());
            v.extend_from_slice(&charcnt.to_be_bytes());
            v
        }

        // V1 block
        let mut tzif = build_header(b'2', 1, 2, 4);
        tzif.extend_from_slice(&1_000_000i32.to_be_bytes()); // transition
        tzif.push(1); // type index
                      // type 0: std +0
        tzif.extend_from_slice(&0i32.to_be_bytes());
        tzif.push(0);
        tzif.push(0);
        // type 1: dst +3600
        tzif.extend_from_slice(&3600i32.to_be_bytes());
        tzif.push(1);
        tzif.push(0);
        tzif.extend_from_slice(b"UTC\0");

        // V2 block
        tzif.extend_from_slice(&build_header(b'2', 1, 2, 4));
        tzif.extend_from_slice(&1_000_000i64.to_be_bytes());
        tzif.push(1);
        tzif.extend_from_slice(&0i32.to_be_bytes());
        tzif.push(0);
        tzif.push(0);
        tzif.extend_from_slice(&3600i32.to_be_bytes());
        tzif.push(1);
        tzif.push(0);
        tzif.extend_from_slice(b"UTC\0");
        tzif.extend_from_slice(b"\nCET-1\n");

        let tz = LocalTimeZone::from_tzif(&tzif).unwrap();
        assert_eq!(tz.offset_at(999_999), (0, false));
        // At/after last transition, footer POSIX rule ("CET-1" = +3600, no DST) applies.
        assert_eq!(tz.offset_at(1_000_000), (3600, false));

        // Corrupt / truncated TZif must return None cleanly.
        assert!(LocalTimeZone::from_tzif(b"not tzif").is_none());
        assert!(LocalTimeZone::from_tzif(&tzif[..20]).is_none());
    }

    #[test]
    fn error_and_security_bounds() {
        // Input length limit
        let huge = " ".repeat(MAX_DATE_INPUT_LEN + 1);
        assert!(parse_date_utc(0, &huge).is_err());

        // Token count limit
        let many_tokens = "1 day ".repeat(MAX_DATE_TOKENS);
        assert!(parse_date_utc(0, &many_tokens).is_err());

        // Numbers > 9999 rejected (libarchive 3.8.12 behavior)
        assert!(parse_date_utc(0, "10000").is_err());
        assert!(parse_date_utc(0, "20040301").is_err());
        assert!(parse_date_utc(0, "999999999999999999999999").is_err());

        // Duplicate components
        assert!(parse_date_utc(0, "12:00 13:00").is_err());
        assert!(parse_date_utc(0, "2020-01-01 2021-01-01").is_err());
        assert!(parse_date_utc(0, "12:00 UTC EST").is_err());
        assert!(parse_date_utc(0, "monday tuesday").is_err());

        // Out-of-range calendar fields
        assert!(parse_date_utc(0, "2024-00-01").is_err());
        assert!(parse_date_utc(0, "2024-13-01").is_err());
        assert!(parse_date_utc(0, "2024-01-00").is_err());
        assert!(parse_date_utc(0, "2024-01-32").is_err());
        assert!(parse_date_utc(0, "2024-04-31").is_err());
        assert!(parse_date_utc(0, "2024-01-01 24:00:00").is_err());
        assert!(parse_date_utc(0, "2024-01-01 12:60:00").is_err());
        assert!(parse_date_utc(0, "2024-01-01 12:00:60").is_err());

        // Pre-epoch absolute dates
        assert!(parse_date_utc(0, "1969-12-31 23:59:59 UTC").is_err());
        assert!(parse_date_utc(0, "1970-01-01 00:00:00 +0100").is_err());

        // Checked arithmetic on extreme `now` values (must not panic)
        assert!(parse_date_utc(i64::MAX, "+1 second").is_err());
        assert!(parse_date_utc(i64::MIN, "-1 second").is_err());
        assert!(parse_date_utc(i64::MAX, "now").is_ok());

        // Non-ASCII and garbage strings (must not panic)
        assert!(parse_date_utc(0, "not a date").is_err());
        assert!(parse_date_utc(0, "2024-01-01 \u{2603}").is_err());
        assert!(parse_date_utc(0, "Jan 1, last").is_err());

        // Relative month onto nonexistent date (Jan 31 + 1 month -> Feb 31)
        let jan31 = days_from_civil(2024, 1, 31).unwrap() * DAY;
        assert!(parse_date_utc(jan31, "+1 month").is_err());
    }

    #[test]
    fn public_entry_points_work() {
        assert_eq!(archive_parse_date(0, "1970-01-01 00:00:00 UTC").unwrap(), 0);
        assert_eq!(parse_date(0, "@42").unwrap(), 42);
    }

    #[test]
    fn dst_correct_across_relative_month_and_weekday() {
        let eastern = LocalTimeZone::from_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2024-02-15 10:00:00 EST (UTC 15:00:00) + 1 month -> 2024-03-15 10:00:00 EDT (UTC 14:00:00)
        let feb15 = days_from_civil(2024, 2, 15).unwrap() * DAY + 15 * HOUR;
        assert_eq!(
            parse_date_with_tz(feb15, "+1 month", &eastern).unwrap(),
            days_from_civil(2024, 3, 15).unwrap() * DAY + 14 * HOUR
        );

        // 2024-03-08 (Fri) -> "monday" is 2024-03-11 00:00:00 EDT (UTC 04:00:00)
        let mar08 = days_from_civil(2024, 3, 8).unwrap() * DAY + 17 * HOUR; // 12:00 EST
        assert_eq!(
            parse_date_with_tz(mar08, "monday", &eastern).unwrap(),
            days_from_civil(2024, 3, 11).unwrap() * DAY + 4 * HOUR
        );
    }

    #[test]
    fn system_zoneinfo_utc_if_present() {
        if let Some(tz) = load_zoneinfo_name("UTC") {
            assert_eq!(tz.offset_at(0), (0, false));
            assert_eq!(tz.offset_at(Y2004_MAR_01_UTC), (0, false));
        }
        assert!(!is_safe_zoneinfo_name("../etc/passwd"));
        assert!(!is_safe_zoneinfo_name("/etc/passwd"));
        assert!(!is_safe_zoneinfo_name(""));
    }
}
