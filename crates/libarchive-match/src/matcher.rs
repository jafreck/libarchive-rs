//! Entry filtering engine (`ArchiveMatch`) matching libarchive 3.8.12
//! (`libarchive/archive_match.c`).
//!
//! Provides inclusion and exclusion filtering across three orthogonal criteria:
//! 1. **Path patterns** — glob matching via [`crate::pathmatch`], with anchored
//!    inclusions (optionally recursive), unanchored exclusions taking priority,
//!    file/reader pattern loading (newline- or NUL-delimited), and unmatched
//!    inclusion tracking.
//! 2. **Timestamps** — global `mtime`/`ctime` bounds (`NEWER`, `OLDER`, `EQUAL`,
//!    or combinations) from raw `(sec, nsec)`, parsed date strings, or reference
//!    files, plus per-pathname reference entries (`exclude_entry`, used by
//!    `bsdtar -u`).
//! 3. **Ownership** — `uid`, `gid`, `uname`, and `gname` inclusion filters.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::SystemTime;

use libarchive_core::codes::{
    MatchFlags, ARCHIVE_MATCH_CTIME, ARCHIVE_MATCH_EQUAL, ARCHIVE_MATCH_MTIME, ARCHIVE_MATCH_NEWER,
    ARCHIVE_MATCH_OLDER,
};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::parse_date::{archive_parse_date, parse_date_utc};
use libarchive_core::state::{ArchiveBase, ArchiveMagic, ArchiveState};
use libarchive_entry::{system_time_to_unix, ArchiveEntry, EntryStat};

use crate::pathmatch::{entry_pathname_bytes, pathmatch_opt_bytes, PathMatchFlags};

/// Maximum byte length of a single pattern line read by
/// [`ArchiveMatch::include_pattern_from_reader`] or
/// [`ArchiveMatch::exclude_pattern_from_reader`] (1 MiB).
pub const MAX_PATTERN_LINE_LEN: usize = 1024 * 1024;

/// Streaming chunk size used when reading pattern files (matches `512 * 20` in
/// `archive_match.c`).
const PATTERN_READ_CHUNK_SIZE: usize = 512 * 20;

const PATTERN_IS_SET: u8 = 1 << 0;
const TIME_IS_SET: u8 = 1 << 1;
const ID_IS_SET: u8 = 1 << 2;

const TIME_TYPE_MASK: u32 = ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_CTIME;
const COMPARE_TYPE_MASK: u32 = ARCHIVE_MATCH_NEWER | ARCHIVE_MATCH_OLDER | ARCHIVE_MATCH_EQUAL;

/// Single inclusion/exclusion pattern entry (`struct match` in `archive_match.c`).
#[derive(Debug, Clone)]
struct PatternItem {
    pattern: Vec<u8>,
    matched: bool,
}

/// Ordered list of patterns with unmatched count and stateful iteration cursor
/// (`struct match_list` in `archive_match.c`).
#[derive(Debug, Default, Clone)]
struct MatchList {
    items: Vec<PatternItem>,
    unmatched_count: usize,
    unmatched_cursor: Option<usize>,
    unmatched_eof: bool,
}

impl MatchList {
    fn new() -> Self {
        Self::default()
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn push(&mut self, pattern: Vec<u8>) {
        self.items.push(PatternItem {
            pattern,
            matched: false,
        });
        self.unmatched_count = self.unmatched_count.saturating_add(1);
    }

    fn unmatched_next(&mut self) -> Option<&[u8]> {
        if self.unmatched_eof {
            self.unmatched_eof = false;
            return None;
        }
        let start = match self.unmatched_cursor {
            Some(idx) => idx,
            None => {
                if self.unmatched_count == 0 {
                    return None;
                }
                0
            }
        };

        for idx in start..self.items.len() {
            if self.items[idx].matched {
                continue;
            }
            let next_idx = idx + 1;
            if next_idx >= self.items.len() {
                self.unmatched_cursor = None;
                self.unmatched_eof = true;
            } else {
                self.unmatched_cursor = Some(next_idx);
            }
            return Some(&self.items[idx].pattern);
        }

        self.unmatched_cursor = None;
        None
    }

    fn unmatched_iter(&self) -> impl Iterator<Item = &[u8]> {
        self.items
            .iter()
            .filter(|item| !item.matched)
            .map(|item| item.pattern.as_slice())
    }
}

/// Global timestamp bound (`newer_*` / `older_*` fields in `struct archive_match`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TimeFilter {
    flags: MatchFlags,
    sec: i64,
    nsec: i64,
}

/// Per-pathname timestamp exclusion record (`struct match_file` in `archive_match.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MatchFile {
    flags: MatchFlags,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

/// Entry filtering engine matching `struct archive_match` in libarchive 3.8.12.
#[derive(Debug, Clone)]
pub struct ArchiveMatch {
    base: ArchiveBase,
    setflag: u8,
    recursive_include: bool,

    exclusions: MatchList,
    inclusions: MatchList,

    now: i64,
    newer_mtime: Option<TimeFilter>,
    older_mtime: Option<TimeFilter>,
    newer_ctime: Option<TimeFilter>,
    older_ctime: Option<TimeFilter>,

    exclusion_entries: BTreeMap<Vec<u8>, MatchFile>,

    inclusion_uids: Vec<i64>,
    inclusion_gids: Vec<i64>,
    inclusion_unames: MatchList,
    inclusion_gnames: MatchList,
}

impl Default for ArchiveMatch {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveMatch {
    /// Allocate a fresh [`ArchiveMatch`] initialized with the current system
    /// time (`archive_match_new`).
    ///
    /// Recursive directory inclusion is enabled by default.
    pub fn new() -> Self {
        let now = system_time_to_unix(SystemTime::now()).0;
        Self::with_now(now)
    }

    /// Allocate a fresh [`ArchiveMatch`] with an explicit reference timestamp
    /// `now` (Unix epoch seconds) for relative date parsing.
    pub fn with_now(now: i64) -> Self {
        Self {
            base: ArchiveBase::new(ArchiveMagic::Match),
            setflag: 0,
            recursive_include: true,
            exclusions: MatchList::new(),
            inclusions: MatchList::new(),
            now,
            newer_mtime: None,
            older_mtime: None,
            newer_ctime: None,
            older_ctime: None,
            exclusion_entries: BTreeMap::new(),
            inclusion_uids: Vec::new(),
            inclusion_gids: Vec::new(),
            inclusion_unames: MatchList::new(),
            inclusion_gnames: MatchList::new(),
        }
    }

    /// Return the reference timestamp (Unix seconds) used by relative date
    /// strings in [`Self::include_date`].
    #[inline]
    pub const fn now(&self) -> i64 {
        self.now
    }

    /// Override the reference timestamp (Unix seconds) used by
    /// [`Self::include_date`].
    #[inline]
    pub fn set_now(&mut self, now: i64) {
        self.now = now;
    }

    /// Return whether recursive directory inclusion is currently enabled.
    #[inline]
    pub const fn inclusion_recursion(&self) -> bool {
        self.recursive_include
    }

    /// Return the current lifecycle state of this handle.
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.base.state()
    }

    /// Returns `true` if this matcher has entered [`ArchiveState::FATAL`].
    #[inline]
    pub const fn is_fatal(&self) -> bool {
        self.base.is_fatal()
    }

    /// Return the last recorded errno (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.base.errno()
    }

    /// Return the last recorded error message (`archive_error_string`).
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.base.error_string()
    }

    /// Clear the stored error state (`archive_clear_error`).
    #[inline]
    pub fn clear_error(&mut self) {
        self.base.clear_error();
    }

    /// Borrow the underlying [`ArchiveBase`].
    #[inline]
    pub const fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    /// Mutably borrow the underlying [`ArchiveBase`].
    #[inline]
    pub fn archive_base_mut(&mut self) -> &mut ArchiveBase {
        &mut self.base
    }

    // -----------------------------------------------------------------------
    // Internal error & state validation helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn check_state(&mut self, func: &str) -> ArchiveResult<()> {
        self.base
            .check_magic(ArchiveMagic::Match, ArchiveState::NEW, func)
    }

    fn fail(&mut self, errno: i32, msg: impl Into<String>) -> ArchiveError {
        let msg = msg.into();
        self.base.set_error(errno, msg.clone());
        ArchiveError::failed(errno, msg)
    }

    fn error_pattern(&mut self) -> ArchiveError {
        let err = ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, "Failed to apply pattern");
        self.base.record_error(&err);
        err
    }

    // -----------------------------------------------------------------------
    // Combined exclusion test (`archive_match_excluded`)
    // -----------------------------------------------------------------------

    /// Perform all configured exclusion tests (path patterns, timestamps, and
    /// ownership) against `entry` (`archive_match_excluded`).
    ///
    /// Returns `Ok(true)` if the entry is excluded, `Ok(false)` if it matches
    /// (is not excluded), or `Err(...)` on fatal error (such as excessive
    /// wildcard recursion).
    pub fn excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.check_state("archive_match_excluded")?;

        if (self.setflag & PATTERN_IS_SET) != 0 {
            let pathname = entry_pathname_bytes(entry);
            if self.path_excluded_inner(pathname.as_deref())? {
                return Ok(true);
            }
        }

        if (self.setflag & TIME_IS_SET) != 0 && self.time_excluded_inner(entry) {
            return Ok(true);
        }

        if (self.setflag & ID_IS_SET) != 0 && self.owner_excluded_inner(entry) {
            return Ok(true);
        }

        Ok(false)
    }

    // -----------------------------------------------------------------------
    // Pattern management & evaluation
    // -----------------------------------------------------------------------

    /// Control whether an inclusion pattern matching a directory recursively
    /// includes everything beneath that directory
    /// (`archive_match_set_inclusion_recursion`).
    ///
    /// Enabled (`true`) by default.
    pub fn set_inclusion_recursion(&mut self, enabled: bool) -> ArchiveResult<()> {
        self.check_state("archive_match_set_inclusion_recursion")?;
        self.recursive_include = enabled;
        Ok(())
    }

    /// Add a UTF-8 exclusion glob pattern (`archive_match_exclude_pattern`).
    pub fn exclude_pattern(&mut self, pattern: &str) -> ArchiveResult<()> {
        self.exclude_pattern_bytes(pattern.as_bytes())
    }

    /// Add a raw-byte exclusion glob pattern (`archive_match_exclude_pattern`).
    pub fn exclude_pattern_bytes(&mut self, pattern: &[u8]) -> ArchiveResult<()> {
        self.check_state("archive_match_exclude_pattern")?;
        if pattern.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pattern is empty"));
        }
        self.push_exclusion_pattern(pattern);
        Ok(())
    }

    /// Add a wide-character exclusion glob pattern (`archive_match_exclude_pattern_w`).
    pub fn exclude_pattern_w(&mut self, pattern: &[char]) -> ArchiveResult<()> {
        self.check_state("archive_match_exclude_pattern_w")?;
        if pattern.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pattern is empty"));
        }
        let s: String = pattern.iter().collect();
        self.push_exclusion_pattern(s.as_bytes());
        Ok(())
    }

    /// Add a UTF-8 inclusion glob pattern (`archive_match_include_pattern`).
    pub fn include_pattern(&mut self, pattern: &str) -> ArchiveResult<()> {
        self.include_pattern_bytes(pattern.as_bytes())
    }

    /// Add a raw-byte inclusion glob pattern (`archive_match_include_pattern`).
    pub fn include_pattern_bytes(&mut self, pattern: &[u8]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_pattern")?;
        if pattern.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pattern is empty"));
        }
        self.push_inclusion_pattern(pattern);
        Ok(())
    }

    /// Add a wide-character inclusion glob pattern (`archive_match_include_pattern_w`).
    pub fn include_pattern_w(&mut self, pattern: &[char]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_pattern_w")?;
        if pattern.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pattern is empty"));
        }
        let s: String = pattern.iter().collect();
        self.push_inclusion_pattern(s.as_bytes());
        Ok(())
    }

    /// Read exclusion patterns from a file (`archive_match_exclude_pattern_from_file`).
    ///
    /// If `path` is empty, patterns are read from standard input (matching
    /// libarchive's `archive_read_open_filename` behavior). When
    /// `null_separator` is `true`, patterns are separated by NUL (`\0`) bytes;
    /// otherwise they are separated by CR (`\r`) or LF (`\n`). Empty lines are
    /// skipped.
    pub fn exclude_pattern_from_file(
        &mut self,
        path: impl AsRef<Path>,
        null_separator: bool,
    ) -> ArchiveResult<()> {
        self.check_state("archive_match_exclude_pattern_from_file")?;
        self.add_patterns_from_file(path.as_ref(), null_separator, false)
    }

    /// Read exclusion patterns from a streaming [`Read`] source.
    pub fn exclude_pattern_from_reader<R: Read>(
        &mut self,
        reader: R,
        null_separator: bool,
    ) -> ArchiveResult<()> {
        self.check_state("archive_match_exclude_pattern_from_file")?;
        self.add_patterns_from_reader(reader, null_separator, false)
    }

    /// Read inclusion patterns from a file (`archive_match_include_pattern_from_file`).
    ///
    /// If `path` is empty, patterns are read from standard input. When
    /// `null_separator` is `true`, patterns are separated by NUL (`\0`) bytes;
    /// otherwise they are separated by CR (`\r`) or LF (`\n`). Empty lines are
    /// skipped.
    pub fn include_pattern_from_file(
        &mut self,
        path: impl AsRef<Path>,
        null_separator: bool,
    ) -> ArchiveResult<()> {
        self.check_state("archive_match_include_pattern_from_file")?;
        self.add_patterns_from_file(path.as_ref(), null_separator, true)
    }

    /// Read inclusion patterns from a streaming [`Read`] source.
    pub fn include_pattern_from_reader<R: Read>(
        &mut self,
        reader: R,
        null_separator: bool,
    ) -> ArchiveResult<()> {
        self.check_state("archive_match_include_pattern_from_file")?;
        self.add_patterns_from_reader(reader, null_separator, true)
    }

    /// Test whether `entry` is excluded by path inclusion/exclusion patterns
    /// (`archive_match_path_excluded`).
    ///
    /// Also marks any matching inclusion patterns as matched.
    pub fn path_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.check_state("archive_match_path_excluded")?;
        if (self.setflag & PATTERN_IS_SET) == 0 {
            return Ok(false);
        }
        let pathname = entry_pathname_bytes(entry);
        self.path_excluded_inner(pathname.as_deref())
    }

    /// Return the number of unmatched inclusion patterns without mutating
    /// handle state.
    #[inline]
    pub const fn unmatched_inclusions_count(&self) -> usize {
        self.inclusions.unmatched_count
    }

    /// Return the number of unmatched inclusion patterns
    /// (`archive_match_path_unmatched_inclusions`).
    pub fn path_unmatched_inclusions(&mut self) -> ArchiveResult<usize> {
        self.check_state("archive_match_unmatched_inclusions")?;
        Ok(self.inclusions.unmatched_count)
    }

    /// Return an iterator over all currently unmatched inclusion patterns
    /// (raw bytes) in insertion order without advancing the stateful cursor.
    pub fn unmatched_inclusions(&self) -> impl Iterator<Item = &[u8]> {
        self.inclusions.unmatched_iter()
    }

    /// Yield the next unmatched inclusion pattern as raw bytes
    /// (`archive_match_path_unmatched_inclusions_next`).
    ///
    /// Returns `Ok(None)` (`ARCHIVE_EOF`) after the last unmatched pattern,
    /// resetting the cursor so a subsequent call restarts from the first
    /// unmatched pattern.
    pub fn path_unmatched_inclusions_next(&mut self) -> ArchiveResult<Option<&[u8]>> {
        self.check_state("archive_match_path_unmatched_inclusions_next")?;
        Ok(self.inclusions.unmatched_next())
    }

    /// Yield the next unmatched inclusion pattern as lossy UTF-8.
    pub fn path_unmatched_inclusions_next_str(&mut self) -> ArchiveResult<Option<Cow<'_, str>>> {
        self.check_state("archive_match_path_unmatched_inclusions_next")?;
        Ok(self
            .inclusions
            .unmatched_next()
            .map(String::from_utf8_lossy))
    }

    /// Yield the next unmatched inclusion pattern as wide characters
    /// (`archive_match_path_unmatched_inclusions_next_w`).
    pub fn path_unmatched_inclusions_next_w(&mut self) -> ArchiveResult<Option<Vec<char>>> {
        self.check_state("archive_match_path_unmatched_inclusions_next_w")?;
        Ok(self
            .inclusions
            .unmatched_next()
            .map(|b| String::from_utf8_lossy(b).chars().collect()))
    }

    fn push_inclusion_pattern(&mut self, pattern: &[u8]) {
        // Both "foo/" and "foo" should match "foo/bar".
        let trimmed = pattern.strip_suffix(b"/").unwrap_or(pattern);
        self.inclusions.push(trimmed.to_vec());
        self.setflag |= PATTERN_IS_SET;
    }

    fn push_exclusion_pattern(&mut self, pattern: &[u8]) {
        // Both "foo/" and "foo" should match "foo/bar".
        let trimmed = pattern.strip_suffix(b"/").unwrap_or(pattern);
        self.exclusions.push(trimmed.to_vec());
        self.setflag |= PATTERN_IS_SET;
    }

    fn add_patterns_from_file(
        &mut self,
        path: &Path,
        null_separator: bool,
        is_inclusion: bool,
    ) -> ArchiveResult<()> {
        if path.as_os_str().is_empty() {
            let stdin = io::stdin();
            return self.add_patterns_from_reader(stdin.lock(), null_separator, is_inclusion);
        }

        let file = match File::open(path) {
            Ok(f) => f,
            Err(err) => {
                let archive_err = ArchiveError::from_io_with_context(
                    ArchiveStatus::Fatal,
                    format!("Failed to open '{}'", path.display()),
                    &err,
                );
                // Matches archive_match.c: copy error from temporary reader without
                // moving the matcher handle into ARCHIVE_STATE_FATAL.
                self.base
                    .set_error(archive_err.errno(), archive_err.message());
                return Err(archive_err);
            }
        };

        self.add_patterns_from_reader(file, null_separator, is_inclusion)
    }

    fn add_patterns_from_reader<R: Read>(
        &mut self,
        mut reader: R,
        null_separator: bool,
        is_inclusion: bool,
    ) -> ArchiveResult<()> {
        let mut buf = vec![0u8; PATTERN_READ_CHUNK_SIZE];
        let mut line = Vec::new();

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let archive_err = ArchiveError::from_io(ArchiveStatus::Fatal, &err);
                    self.base
                        .set_error(archive_err.errno(), archive_err.message());
                    return Err(archive_err);
                }
            };

            let mut slice = &buf[..n];
            while !slice.is_empty() {
                let sep_pos = if null_separator {
                    slice.iter().position(|&b| b == 0)
                } else {
                    slice.iter().position(|&b| b == b'\r' || b == b'\n')
                };

                match sep_pos {
                    Some(pos) => {
                        let segment = &slice[..pos];
                        if line.len().saturating_add(segment.len()) > MAX_PATTERN_LINE_LEN {
                            return Err(self.fail(
                                ARCHIVE_ERRNO_PROGRAMMER,
                                "pattern line exceeds maximum length",
                            ));
                        }
                        line.extend_from_slice(segment);
                        slice = &slice[pos + 1..];

                        if !line.is_empty() {
                            if is_inclusion {
                                self.push_inclusion_pattern(&line);
                            } else {
                                self.push_exclusion_pattern(&line);
                            }
                            line.clear();
                        }
                    }
                    None => {
                        if line.len().saturating_add(slice.len()) > MAX_PATTERN_LINE_LEN {
                            return Err(self.fail(
                                ARCHIVE_ERRNO_PROGRAMMER,
                                "pattern line exceeds maximum length",
                            ));
                        }
                        line.extend_from_slice(slice);
                        break;
                    }
                }
            }
        }

        if !line.is_empty() {
            if is_inclusion {
                self.push_inclusion_pattern(&line);
            } else {
                self.push_exclusion_pattern(&line);
            }
        }

        Ok(())
    }

    fn path_excluded_inner(&mut self, pathname: Option<&[u8]>) -> ArchiveResult<bool> {
        let inclusion_flags = if self.recursive_include {
            PathMatchFlags::NO_ANCHOR_END
        } else {
            PathMatchFlags::NONE
        };
        let exclusion_flags = PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END;

        // Mark off any unmatched inclusions first.
        // If an entry appears in the archive and is both included and excluded,
        // it must not be reported as unmatched even though it is excluded.
        let mut matched_unmatched = false;
        for item in &mut self.inclusions.items {
            if !item.matched {
                match pathmatch_opt_bytes(Some(&item.pattern), pathname, inclusion_flags) {
                    Ok(true) => {
                        self.inclusions.unmatched_count =
                            self.inclusions.unmatched_count.saturating_sub(1);
                        item.matched = true;
                        matched_unmatched = true;
                    }
                    Ok(false) => {}
                    Err(_) => return Err(self.error_pattern()),
                }
            }
        }

        // Exclusions take priority.
        for item in &self.exclusions.items {
            match pathmatch_opt_bytes(Some(&item.pattern), pathname, exclusion_flags) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(_) => return Err(self.error_pattern()),
            }
        }

        // Not excluded and matched a previously unmatched inclusion above.
        if matched_unmatched {
            return Ok(false);
        }

        // Check previously matched inclusions.
        for item in &self.inclusions.items {
            if item.matched {
                match pathmatch_opt_bytes(Some(&item.pattern), pathname, inclusion_flags) {
                    Ok(true) => return Ok(false),
                    Ok(false) => {}
                    Err(_) => return Err(self.error_pattern()),
                }
            }
        }

        // If any inclusions were specified, default is to exclude; otherwise include.
        Ok(!self.inclusions.is_empty())
    }

    // -----------------------------------------------------------------------
    // Timestamp management & evaluation
    // -----------------------------------------------------------------------

    /// Configure a timestamp inclusion filter using raw Unix `(sec, nsec)`
    /// (`archive_match_include_time`).
    pub fn include_time(&mut self, flags: MatchFlags, sec: i64, nsec: i64) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_time")?;
        self.set_timefilter(flags, sec, nsec, sec, nsec);
        Ok(())
    }

    /// Configure a timestamp inclusion filter by parsing `datestr` relative to
    /// [`Self::now`] in the local timezone (`archive_match_include_date`).
    pub fn include_date(&mut self, flags: MatchFlags, datestr: &str) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_date")?;
        if datestr.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "date is empty"));
        }
        let sec = archive_parse_date(self.now, datestr)
            .map_err(|_| self.fail(ARCHIVE_ERRNO_PROGRAMMER, "invalid date string"))?;
        self.set_timefilter(flags, sec, 0, sec, 0);
        Ok(())
    }

    /// Configure a timestamp inclusion filter by parsing `datestr` relative to
    /// [`Self::now`] using UTC as the default timezone.
    pub fn include_date_utc(&mut self, flags: MatchFlags, datestr: &str) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_date")?;
        if datestr.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "date is empty"));
        }
        let sec = parse_date_utc(self.now, datestr)
            .map_err(|_| self.fail(ARCHIVE_ERRNO_PROGRAMMER, "invalid date string"))?;
        self.set_timefilter(flags, sec, 0, sec, 0);
        Ok(())
    }

    /// Configure a timestamp inclusion filter from a wide-character date string
    /// (`archive_match_include_date_w`).
    pub fn include_date_w(&mut self, flags: MatchFlags, datestr: &[char]) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_date_w")?;
        if datestr.is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "date is empty"));
        }
        let s: String = datestr.iter().collect();
        let sec = archive_parse_date(self.now, &s)
            .map_err(|_| self.fail(ARCHIVE_ERRNO_PROGRAMMER, "invalid date string"))?;
        self.set_timefilter(flags, sec, 0, sec, 0);
        Ok(())
    }

    /// Configure a timestamp inclusion filter using `mtime`/`ctime` from a
    /// reference file on disk via `stat` (`archive_match_include_file_time`).
    pub fn include_file_time(
        &mut self,
        flags: MatchFlags,
        path: impl AsRef<Path>,
    ) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_file_time")?;
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pathname is empty"));
        }
        let meta = fs::metadata(path).map_err(|err| {
            let errno = err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_PROGRAMMER);
            self.fail(errno, "Failed to stat()")
        })?;
        let stat = EntryStat::from_metadata(&meta);
        self.set_timefilter(
            flags,
            stat.mtime,
            i64::from(stat.mtime_nsec),
            stat.ctime,
            i64::from(stat.ctime_nsec),
        );
        Ok(())
    }

    /// Configure a timestamp inclusion filter from a pre-populated [`EntryStat`].
    pub fn include_stat_time(&mut self, flags: MatchFlags, stat: &EntryStat) -> ArchiveResult<()> {
        self.validate_time_flag(flags, "archive_match_include_file_time")?;
        self.set_timefilter(
            flags,
            stat.mtime,
            i64::from(stat.mtime_nsec),
            stat.ctime,
            i64::from(stat.ctime_nsec),
        );
        Ok(())
    }

    /// Register a per-pathname timestamp exclusion record from `entry`
    /// (`archive_match_exclude_entry`).
    ///
    /// If an exclusion record for the same pathname already exists, its
    /// comparison flags and timestamps are overwritten.
    pub fn exclude_entry(&mut self, flags: MatchFlags, entry: &ArchiveEntry) -> ArchiveResult<()> {
        self.check_state("archive_match_exclude_entry")?;
        self.validate_time_flag(flags, "archive_match_exclude_entry")?;

        let Some(pathname) = entry_pathname_bytes(entry) else {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "pathname is NULL"));
        };

        let record = MatchFile {
            flags,
            mtime_sec: entry.mtime(),
            mtime_nsec: i64::from(entry.mtime_nsec()),
            ctime_sec: entry.ctime(),
            ctime_nsec: i64::from(entry.ctime_nsec()),
        };

        self.exclusion_entries.insert(pathname.into_owned(), record);
        self.setflag |= TIME_IS_SET;
        Ok(())
    }

    /// Test whether `entry` is excluded by timestamp filters or per-entry
    /// exclusion records (`archive_match_time_excluded`).
    pub fn time_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.check_state("archive_match_time_excluded")?;
        if (self.setflag & TIME_IS_SET) == 0 {
            return Ok(false);
        }
        Ok(self.time_excluded_inner(entry))
    }

    fn validate_time_flag(&mut self, flags: MatchFlags, func: &str) -> ArchiveResult<()> {
        self.check_state(func)?;
        let bits = flags.bits();

        if (bits & !0xffff) != 0 || ((bits & 0xff00) & !TIME_TYPE_MASK) != 0 {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "Invalid time flag"));
        }
        if (bits & TIME_TYPE_MASK) == 0 {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "No time flag"));
        }

        if ((bits & 0x00ff) & !COMPARE_TYPE_MASK) != 0 {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "Invalid comparison flag"));
        }
        if (bits & COMPARE_TYPE_MASK) == 0 {
            return Err(self.fail(ARCHIVE_ERRNO_PROGRAMMER, "No comparison flag"));
        }

        Ok(())
    }

    fn set_timefilter(
        &mut self,
        flags: MatchFlags,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    ) {
        let just_equal = (flags.bits() & COMPARE_TYPE_MASK) == ARCHIVE_MATCH_EQUAL;

        if flags.contains(MatchFlags::MTIME) {
            if flags.contains(MatchFlags::NEWER) || just_equal {
                self.newer_mtime = Some(TimeFilter {
                    flags,
                    sec: mtime_sec,
                    nsec: mtime_nsec,
                });
                self.setflag |= TIME_IS_SET;
            }
            if flags.contains(MatchFlags::OLDER) || just_equal {
                self.older_mtime = Some(TimeFilter {
                    flags,
                    sec: mtime_sec,
                    nsec: mtime_nsec,
                });
                self.setflag |= TIME_IS_SET;
            }
        }

        if flags.contains(MatchFlags::CTIME) {
            if flags.contains(MatchFlags::NEWER) || just_equal {
                self.newer_ctime = Some(TimeFilter {
                    flags,
                    sec: ctime_sec,
                    nsec: ctime_nsec,
                });
                self.setflag |= TIME_IS_SET;
            }
            if flags.contains(MatchFlags::OLDER) || just_equal {
                self.older_ctime = Some(TimeFilter {
                    flags,
                    sec: ctime_sec,
                    nsec: ctime_nsec,
                });
                self.setflag |= TIME_IS_SET;
            }
        }
    }

    fn time_excluded_inner(&self, entry: &ArchiveEntry) -> bool {
        if let Some(filter) = self.newer_ctime {
            let (sec, nsec) = entry_ctime_or_mtime(entry);
            if excluded_by_newer(filter, sec, nsec) {
                return true;
            }
        }
        if let Some(filter) = self.older_ctime {
            let (sec, nsec) = entry_ctime_or_mtime(entry);
            if excluded_by_older(filter, sec, nsec) {
                return true;
            }
        }
        if let Some(filter) = self.newer_mtime {
            let (sec, nsec) = (entry.mtime(), i64::from(entry.mtime_nsec()));
            if excluded_by_newer(filter, sec, nsec) {
                return true;
            }
        }
        if let Some(filter) = self.older_mtime {
            let (sec, nsec) = (entry.mtime(), i64::from(entry.mtime_nsec()));
            if excluded_by_older(filter, sec, nsec) {
                return true;
            }
        }

        if self.exclusion_entries.is_empty() {
            return false;
        }
        let Some(pathname) = entry_pathname_bytes(entry) else {
            return false;
        };
        let Some(ref_file) = self.exclusion_entries.get(pathname.as_ref()) else {
            return false;
        };

        if ref_file.flags.contains(MatchFlags::CTIME)
            && excluded_by_ref_time(
                ref_file.flags,
                ref_file.ctime_sec,
                ref_file.ctime_nsec,
                entry.ctime(),
                i64::from(entry.ctime_nsec()),
            )
        {
            return true;
        }

        if ref_file.flags.contains(MatchFlags::MTIME)
            && excluded_by_ref_time(
                ref_file.flags,
                ref_file.mtime_sec,
                ref_file.mtime_nsec,
                entry.mtime(),
                i64::from(entry.mtime_nsec()),
            )
        {
            return true;
        }

        false
    }

    // -----------------------------------------------------------------------
    // Ownership management & evaluation
    // -----------------------------------------------------------------------

    /// Include entries owned by `uid` (`archive_match_include_uid`).
    pub fn include_uid(&mut self, uid: i64) -> ArchiveResult<()> {
        self.check_state("archive_match_include_uid")?;
        insert_sorted_unique(&mut self.inclusion_uids, uid);
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Include entries owned by `gid` (`archive_match_include_gid`).
    pub fn include_gid(&mut self, gid: i64) -> ArchiveResult<()> {
        self.check_state("archive_match_include_gid")?;
        insert_sorted_unique(&mut self.inclusion_gids, gid);
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Include entries whose owner username equals `uname`
    /// (`archive_match_include_uname`).
    pub fn include_uname(&mut self, uname: &str) -> ArchiveResult<()> {
        self.include_uname_bytes(uname.as_bytes())
    }

    /// Include entries whose owner username raw bytes equal `uname`.
    pub fn include_uname_bytes(&mut self, uname: &[u8]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_uname")?;
        self.inclusion_unames.push(uname.to_vec());
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Include entries whose owner username equals wide string `uname`
    /// (`archive_match_include_uname_w`).
    pub fn include_uname_w(&mut self, uname: &[char]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_uname_w")?;
        let s: String = uname.iter().collect();
        self.inclusion_unames.push(s.into_bytes());
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Include entries whose owner group name equals `gname`
    /// (`archive_match_include_gname`).
    pub fn include_gname(&mut self, gname: &str) -> ArchiveResult<()> {
        self.include_gname_bytes(gname.as_bytes())
    }

    /// Include entries whose owner group name raw bytes equal `gname`.
    pub fn include_gname_bytes(&mut self, gname: &[u8]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_gname")?;
        self.inclusion_gnames.push(gname.to_vec());
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Include entries whose owner group name equals wide string `gname`
    /// (`archive_match_include_gname_w`).
    pub fn include_gname_w(&mut self, gname: &[char]) -> ArchiveResult<()> {
        self.check_state("archive_match_include_gname_w")?;
        let s: String = gname.iter().collect();
        self.inclusion_gnames.push(s.into_bytes());
        self.setflag |= ID_IS_SET;
        Ok(())
    }

    /// Test whether `entry` is excluded by `uid`/`gid`/`uname`/`gname` filters
    /// (`archive_match_owner_excluded`).
    pub fn owner_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.check_state("archive_match_owner_excluded")?;
        if (self.setflag & ID_IS_SET) == 0 {
            return Ok(false);
        }
        Ok(self.owner_excluded_inner(entry))
    }

    fn owner_excluded_inner(&mut self, entry: &ArchiveEntry) -> bool {
        if !self.inclusion_uids.is_empty()
            && self.inclusion_uids.binary_search(&entry.uid()).is_err()
        {
            return true;
        }

        if !self.inclusion_gids.is_empty()
            && self.inclusion_gids.binary_search(&entry.gid()).is_err()
        {
            return true;
        }

        if !self.inclusion_unames.is_empty() {
            let uname = entry_uname_bytes(entry);
            if !match_owner_name(&mut self.inclusion_unames, uname.as_deref()) {
                return true;
            }
        }

        if !self.inclusion_gnames.is_empty() {
            let gname = entry_gname_bytes(entry);
            if !match_owner_name(&mut self.inclusion_gnames, gname.as_deref()) {
                return true;
            }
        }

        false
    }
}

/// If ctime is set on `entry`, return `(ctime, ctime_nsec)`; otherwise fall
/// back to `(mtime, mtime_nsec)` (matches `time_excluded` in `archive_match.c`).
#[inline]
fn entry_ctime_or_mtime(entry: &ArchiveEntry) -> (i64, i64) {
    if entry.ctime_is_set() {
        (entry.ctime(), i64::from(entry.ctime_nsec()))
    } else {
        (entry.mtime(), i64::from(entry.mtime_nsec()))
    }
}

#[inline]
fn excluded_by_newer(filter: TimeFilter, sec: i64, nsec: i64) -> bool {
    match (sec, nsec).cmp(&(filter.sec, filter.nsec)) {
        Ordering::Less => true,
        Ordering::Equal => !filter.flags.contains(MatchFlags::EQUAL),
        Ordering::Greater => false,
    }
}

#[inline]
fn excluded_by_older(filter: TimeFilter, sec: i64, nsec: i64) -> bool {
    match (sec, nsec).cmp(&(filter.sec, filter.nsec)) {
        Ordering::Greater => true,
        Ordering::Equal => !filter.flags.contains(MatchFlags::EQUAL),
        Ordering::Less => false,
    }
}

#[inline]
fn excluded_by_ref_time(
    flags: MatchFlags,
    ref_sec: i64,
    ref_nsec: i64,
    entry_sec: i64,
    entry_nsec: i64,
) -> bool {
    match (ref_sec, ref_nsec).cmp(&(entry_sec, entry_nsec)) {
        // ref > entry => entry is older than ref
        Ordering::Greater => flags.contains(MatchFlags::OLDER),
        // ref < entry => entry is newer than ref
        Ordering::Less => flags.contains(MatchFlags::NEWER),
        Ordering::Equal => flags.contains(MatchFlags::EQUAL),
    }
}

fn insert_sorted_unique(ids: &mut Vec<i64>, id: i64) {
    if let Err(pos) = ids.binary_search(&id) {
        ids.insert(pos, id);
    }
}

#[inline]
fn entry_uname_bytes(entry: &ArchiveEntry) -> Option<Cow<'_, [u8]>> {
    if let Some(bytes) = entry.uname_bytes() {
        Some(Cow::Borrowed(bytes))
    } else {
        entry
            .uname_lossy()
            .map(|s| Cow::Owned(s.into_owned().into_bytes()))
    }
}

#[inline]
fn entry_gname_bytes(entry: &ArchiveEntry) -> Option<Cow<'_, [u8]>> {
    if let Some(bytes) = entry.gname_bytes() {
        Some(Cow::Borrowed(bytes))
    } else {
        entry
            .gname_lossy()
            .map(|s| Cow::Owned(s.into_owned().into_bytes()))
    }
}

fn match_owner_name(list: &mut MatchList, name: Option<&[u8]>) -> bool {
    let Some(name) = name.filter(|b| !b.is_empty()) else {
        return false;
    };
    for item in &mut list.items {
        if item.pattern.as_slice() == name {
            item.matched = true;
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_entry(path: &str) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(path);
        e
    }

    #[test]
    fn empty_matcher_includes_everything() {
        let mut m = ArchiveMatch::new();
        assert!(m.inclusion_recursion());
        assert_eq!(m.state(), ArchiveState::NEW);
        assert!(!m.is_fatal());

        let e = make_entry("foo/bar.txt");
        assert_eq!(m.excluded(&e), Ok(false));
        assert_eq!(m.path_excluded(&e), Ok(false));
        assert_eq!(m.time_excluded(&e), Ok(false));
        assert_eq!(m.owner_excluded(&e), Ok(false));
        assert_eq!(m.path_unmatched_inclusions(), Ok(0));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(None));
    }

    #[test]
    fn empty_pattern_rejected_without_fatal_state() {
        let mut m = ArchiveMatch::new();
        let err = m.include_pattern("").unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(m.error_string(), Some("pattern is empty"));
        assert!(!m.is_fatal());

        let err = m.exclude_pattern("").unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(m.error_string(), Some("pattern is empty"));
        assert!(!m.is_fatal());

        let err = m.include_pattern_w(&[]).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        let err = m.exclude_pattern_w(&[]).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // Matcher remains usable after non-fatal validation errors.
        m.include_pattern("a").unwrap();
        assert_eq!(m.path_excluded(&make_entry("a")), Ok(false));
    }

    #[test]
    fn inclusion_anchoring_and_recursion_modes() {
        let mut m = ArchiveMatch::new();
        m.include_pattern("dir/").unwrap();
        m.include_pattern("file?.txt").unwrap();

        // Inclusions are anchored at start and recursive by default.
        assert_eq!(m.path_excluded(&make_entry("dir")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("dir/")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("dir/sub/file.txt")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("./dir/a")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("prefix/dir/a")), Ok(true));
        assert_eq!(m.path_excluded(&make_entry("dir2/a")), Ok(true));
        assert_eq!(m.path_excluded(&make_entry("file1.txt")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("sub/file1.txt")), Ok(true));
        assert_eq!(m.path_unmatched_inclusions(), Ok(0));

        // Non-recursive inclusion requires full path match.
        let mut nr = ArchiveMatch::new();
        nr.set_inclusion_recursion(false).unwrap();
        assert!(!nr.inclusion_recursion());
        nr.include_pattern("dir/").unwrap();
        assert_eq!(nr.path_excluded(&make_entry("dir")), Ok(false));
        assert_eq!(nr.path_excluded(&make_entry("dir/")), Ok(false));
        assert_eq!(nr.path_excluded(&make_entry("dir/child")), Ok(true));
    }

    #[test]
    fn exclusions_unanchored_and_take_priority_over_inclusions() {
        let mut m = ArchiveMatch::new();
        m.include_pattern("src/").unwrap();
        m.include_pattern("src/secret.key").unwrap();
        m.exclude_pattern("*.key").unwrap();
        m.exclude_pattern("build").unwrap();

        assert_eq!(m.path_excluded(&make_entry("src/main.rs")), Ok(false));
        // Unanchored exclusion matches nested directory name "build".
        assert_eq!(m.path_excluded(&make_entry("src/build/out.o")), Ok(true));
        // Excluded entry still marks off its matching inclusion pattern!
        assert_eq!(m.path_excluded(&make_entry("src/secret.key")), Ok(true));
        assert_eq!(m.path_unmatched_inclusions(), Ok(0));
    }

    #[test]
    fn unmatched_inclusions_tracking_and_cursor_wraparound() {
        let mut m = ArchiveMatch::new();
        m.include_pattern("a/").unwrap();
        m.include_pattern("b").unwrap();
        m.include_pattern("c*").unwrap();
        m.include_pattern("c1").unwrap();
        m.include_pattern("d/").unwrap();

        assert_eq!(m.unmatched_inclusions_count(), 5);

        // Single entry matches BOTH "c*" and "c1" — both must be marked matched.
        assert_eq!(m.path_excluded(&make_entry("c1")), Ok(false));
        assert_eq!(m.path_unmatched_inclusions(), Ok(3));

        // Non-mutating iterator reports remaining unmatched patterns (with trailing '/' stripped).
        let collected: Vec<&[u8]> = m.unmatched_inclusions().collect();
        assert_eq!(collected, vec![&b"a"[..], &b"b"[..], &b"d"[..]]);

        // Stateful cursor yields each unmatched pattern then None (EOF), then wraps around.
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"a"[..])));
        assert_eq!(
            m.path_unmatched_inclusions_next_str(),
            Ok(Some(Cow::Borrowed("b")))
        );
        assert_eq!(m.path_unmatched_inclusions_next_w(), Ok(Some(vec!['d'])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(None));

        // Second pass restarts from the first unmatched pattern.
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"a"[..])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"b"[..])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"d"[..])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(None));

        // Case where last item is matched (tests non-eof end-of-list reset).
        assert_eq!(m.path_excluded(&make_entry("d/file")), Ok(false));
        assert_eq!(m.path_unmatched_inclusions(), Ok(2));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"a"[..])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"b"[..])));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(None));
        assert_eq!(m.path_unmatched_inclusions_next(), Ok(Some(&b"a"[..])));
    }

    #[test]
    fn pattern_from_reader_newlines_and_nul_separators() {
        // Line-delimited with LF, CRLF, CR, blank lines, and no trailing newline.
        let mut m = ArchiveMatch::new();
        let data = b"\nfoo/\r\n\r\nbar.txt\rbaz/*.rs";
        m.include_pattern_from_reader(Cursor::new(data), false)
            .unwrap();
        assert_eq!(m.unmatched_inclusions_count(), 3);
        assert_eq!(m.path_excluded(&make_entry("foo/x")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("bar.txt")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("baz/lib.rs")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("other")), Ok(true));
        assert_eq!(m.unmatched_inclusions_count(), 0);

        // NUL-delimited preserving embedded newlines inside filenames.
        let mut m2 = ArchiveMatch::new();
        let nul_data = b"\0weird\nname\0\0keep.txt\0";
        m2.exclude_pattern_from_reader(Cursor::new(nul_data), true)
            .unwrap();
        assert_eq!(m2.path_excluded(&make_entry("dir/weird\nname")), Ok(true));
        assert_eq!(m2.path_excluded(&make_entry("keep.txt")), Ok(true));
        assert_eq!(m2.path_excluded(&make_entry("other.txt")), Ok(false));

        // Empty reader leaves pattern filter unset.
        let mut m3 = ArchiveMatch::new();
        m3.include_pattern_from_reader(Cursor::new(b""), false)
            .unwrap();
        assert_eq!(m3.path_excluded(&make_entry("anything")), Ok(false));
    }

    #[test]
    fn pattern_from_file_and_missing_file_error() {
        let dir = std::env::temp_dir().join(format!(
            "libarchive_match_test_{}_{}",
            std::process::id(),
            system_time_to_unix(SystemTime::now()).1
        ));
        fs::create_dir_all(&dir).unwrap();
        let pat_file = dir.join("patterns.txt");
        fs::write(&pat_file, "alpha/\n*.tmp\n").unwrap();

        let mut m = ArchiveMatch::new();
        m.exclude_pattern_from_file(&pat_file, false).unwrap();
        assert_eq!(m.path_excluded(&make_entry("alpha/1")), Ok(true));
        assert_eq!(m.path_excluded(&make_entry("x/y.tmp")), Ok(true));
        assert_eq!(m.path_excluded(&make_entry("beta/1")), Ok(false));

        // Missing file returns error without marking matcher FATAL.
        let missing = dir.join("does_not_exist.txt");
        let err = m.include_pattern_from_file(&missing, false).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert!(m.error_string().unwrap().contains("Failed to open"));
        assert!(!m.is_fatal());

        // Overlong line without separator is bounded cleanly.
        let overlong = vec![b'a'; MAX_PATTERN_LINE_LEN + 16];
        let err = m
            .include_pattern_from_reader(Cursor::new(overlong), false)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_non_utf8_and_wide_patterns() {
        let mut m = ArchiveMatch::new();
        m.include_pattern_bytes(b"dir/\xff*").unwrap();
        let mut e = ArchiveEntry::new();
        e.set_pathname_bytes(b"dir/\xffabc");
        assert_eq!(m.path_excluded(&e), Ok(false));

        let mut e2 = ArchiveEntry::new();
        e2.set_pathname_bytes(b"dir/\xfeabc");
        assert_eq!(m.path_excluded(&e2), Ok(true));

        let mut mw = ArchiveMatch::new();
        let wpat: Vec<char> = "café/*".chars().collect();
        mw.include_pattern_w(&wpat).unwrap();
        assert_eq!(mw.path_excluded(&make_entry("café/menu.txt")), Ok(false));
        assert_eq!(mw.path_excluded(&make_entry("tea/menu.txt")), Ok(true));
    }

    #[test]
    fn recursion_limit_transitions_matcher_to_fatal() {
        let mut m = ArchiveMatch::new();
        // 102 `*a` pairs exceed PATHMATCH_MAX_RECURSION (100).
        let evil = "*a".repeat(102) + "b";
        m.include_pattern(&evil).unwrap();
        let path = "a".repeat(120);

        let err = m.excluded(&make_entry(&path)).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert_eq!(m.error_string(), Some("Failed to apply pattern"));
        assert!(m.is_fatal());

        // Subsequent calls fail cleanly because state is FATAL.
        let err2 = m.include_uid(0).unwrap_err();
        assert_eq!(err2.status(), ArchiveStatus::Fatal);
    }

    #[test]
    fn time_flag_validation_errors() {
        let mut m = ArchiveMatch::new();

        // Missing time flag
        assert!(m.include_time(MatchFlags::NEWER, 100, 0).is_err());
        assert_eq!(m.error_string(), Some("No time flag"));

        // Invalid time flag bit in 0xff00
        let bad_time = MatchFlags::from_bits_retain(0x0400 | ARCHIVE_MATCH_NEWER);
        assert!(m.include_time(bad_time, 100, 0).is_err());
        assert_eq!(m.error_string(), Some("Invalid time flag"));

        // Missing comparison flag
        assert!(m.include_time(MatchFlags::MTIME, 100, 0).is_err());
        assert_eq!(m.error_string(), Some("No comparison flag"));

        // Invalid comparison flag bit in 0x00ff
        let bad_cmp = MatchFlags::from_bits_retain(ARCHIVE_MATCH_MTIME | 0x0004);
        assert!(m.include_time(bad_cmp, 100, 0).is_err());
        assert_eq!(m.error_string(), Some("Invalid comparison flag"));

        // Upper unknown bits rejected
        let bad_hi =
            MatchFlags::from_bits_retain(0x1_0000 | ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER);
        assert!(m.include_time(bad_hi, 100, 0).is_err());
        assert_eq!(m.error_string(), Some("Invalid time flag"));
    }

    #[test]
    fn global_mtime_and_ctime_comparisons_with_nanoseconds() {
        // Strict newer mtime: (1000, 500)
        let mut m = ArchiveMatch::new();
        m.include_time(MatchFlags::MTIME | MatchFlags::NEWER, 1000, 500)
            .unwrap();

        let mut e = make_entry("f");
        e.set_mtime(999, 999_999_999);
        assert_eq!(m.time_excluded(&e), Ok(true));
        e.set_mtime(1000, 499);
        assert_eq!(m.time_excluded(&e), Ok(true));
        e.set_mtime(1000, 500);
        assert_eq!(m.time_excluded(&e), Ok(true)); // strict newer excludes equal
        e.set_mtime(1000, 501);
        assert_eq!(m.time_excluded(&e), Ok(false));
        e.set_mtime(1001, 0);
        assert_eq!(m.time_excluded(&e), Ok(false));

        // Combined window: newer-or-equal 1000.500 AND older 2000.0
        m.include_time(
            MatchFlags::MTIME | MatchFlags::NEWER | MatchFlags::EQUAL,
            1000,
            500,
        )
        .unwrap();
        m.include_time(MatchFlags::MTIME | MatchFlags::OLDER, 2000, 0)
            .unwrap();
        e.set_mtime(1000, 500);
        assert_eq!(m.time_excluded(&e), Ok(false));
        e.set_mtime(1999, 999_999_999);
        assert_eq!(m.time_excluded(&e), Ok(false));
        e.set_mtime(2000, 0);
        assert_eq!(m.time_excluded(&e), Ok(true));

        // Exact equality only (JUST_EQUAL: MTIME | EQUAL)
        let mut eq = ArchiveMatch::new();
        eq.include_time(MatchFlags::MTIME | MatchFlags::EQUAL, 500, 250)
            .unwrap();
        e.set_mtime(500, 249);
        assert_eq!(eq.time_excluded(&e), Ok(true));
        e.set_mtime(500, 250);
        assert_eq!(eq.time_excluded(&e), Ok(false));
        e.set_mtime(500, 251);
        assert_eq!(eq.time_excluded(&e), Ok(true));

        // CTIME falls back to mtime when ctime is unset, uses ctime when set.
        let mut cm = ArchiveMatch::new();
        cm.include_time(MatchFlags::CTIME | MatchFlags::NEWER, 1000, 0)
            .unwrap();
        let mut ce = make_entry("c");
        ce.set_mtime(1500, 0);
        assert!(!ce.ctime_is_set());
        assert_eq!(cm.time_excluded(&ce), Ok(false)); // falls back to mtime=1500

        ce.set_ctime(500, 0);
        assert!(ce.ctime_is_set());
        assert_eq!(cm.time_excluded(&ce), Ok(true)); // uses ctime=500
    }

    #[test]
    fn include_date_and_file_time() {
        let mut m = ArchiveMatch::with_now(1_700_000_000);
        assert_eq!(m.now(), 1_700_000_000);

        // Empty and invalid date errors
        assert!(m
            .include_date(MatchFlags::MTIME | MatchFlags::NEWER, "")
            .is_err());
        assert_eq!(m.error_string(), Some("date is empty"));
        assert!(m
            .include_date(MatchFlags::MTIME | MatchFlags::NEWER, "not-a-date-xyz")
            .is_err());
        assert_eq!(m.error_string(), Some("invalid date string"));

        // Epoch timestamp and UTC ISO date
        m.include_date(MatchFlags::MTIME | MatchFlags::NEWER, "@1700000000")
            .unwrap();
        let mut e = make_entry("f");
        e.set_mtime(1_700_000_000, 0);
        assert_eq!(m.time_excluded(&e), Ok(true));
        e.set_mtime(1_700_000_001, 0);
        assert_eq!(m.time_excluded(&e), Ok(false));

        // Wide date string
        let wdate: Vec<char> = "2024-01-01 00:00:00 UTC".chars().collect();
        m.include_date_w(
            MatchFlags::MTIME | MatchFlags::OLDER | MatchFlags::EQUAL,
            &wdate,
        )
        .unwrap();
        e.set_mtime(1_704_067_200, 0); // 2024-01-01T00:00:00Z
        assert_eq!(m.time_excluded(&e), Ok(false));
        e.set_mtime(1_704_067_201, 0);
        assert_eq!(m.time_excluded(&e), Ok(true));

        // Reference file time via real temporary file
        let dir = std::env::temp_dir().join(format!(
            "libarchive_match_ft_{}_{}",
            std::process::id(),
            system_time_to_unix(SystemTime::now()).1
        ));
        fs::create_dir_all(&dir).unwrap();
        let ref_path = dir.join("ref.txt");
        fs::write(&ref_path, b"ref").unwrap();
        let meta = fs::metadata(&ref_path).unwrap();
        let st = EntryStat::from_metadata(&meta);

        let mut fm = ArchiveMatch::new();
        assert!(fm
            .include_file_time(MatchFlags::MTIME | MatchFlags::NEWER, "")
            .is_err());
        assert_eq!(fm.error_string(), Some("pathname is empty"));
        assert!(fm
            .include_file_time(MatchFlags::MTIME | MatchFlags::NEWER, dir.join("missing"))
            .is_err());

        fm.include_file_time(MatchFlags::MTIME | MatchFlags::NEWER, &ref_path)
            .unwrap();
        e.set_mtime(st.mtime, i64::from(st.mtime_nsec));
        assert_eq!(fm.time_excluded(&e), Ok(true));
        e.set_mtime(st.mtime + 1, 0);
        assert_eq!(fm.time_excluded(&e), Ok(false));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclude_entry_per_pathname_and_overwrite() {
        let mut m = ArchiveMatch::new();

        // Entry with unset pathname is rejected.
        let nameless = ArchiveEntry::new();
        assert!(m
            .exclude_entry(MatchFlags::MTIME | MatchFlags::OLDER, &nameless)
            .is_err());
        assert_eq!(m.error_string(), Some("pathname is NULL"));

        // bsdtar -u pattern: exclude if entry mtime <= recorded mtime.
        let mut archived = make_entry("foo.txt");
        archived.set_mtime(1000, 500);
        m.exclude_entry(
            MatchFlags::MTIME | MatchFlags::OLDER | MatchFlags::EQUAL,
            &archived,
        )
        .unwrap();

        let mut cand = make_entry("foo.txt");
        cand.set_mtime(999, 0);
        assert_eq!(m.time_excluded(&cand), Ok(true));
        cand.set_mtime(1000, 500);
        assert_eq!(m.time_excluded(&cand), Ok(true));
        cand.set_mtime(1000, 501);
        assert_eq!(m.time_excluded(&cand), Ok(false));

        // Different pathname is unaffected.
        let mut other = make_entry("bar.txt");
        other.set_mtime(1, 0);
        assert_eq!(m.time_excluded(&other), Ok(false));

        // Overwriting the same pathname replaces flags and timestamps.
        archived.set_mtime(2000, 0);
        m.exclude_entry(MatchFlags::MTIME | MatchFlags::NEWER, &archived)
            .unwrap();
        cand.set_mtime(1500, 0);
        assert_eq!(m.time_excluded(&cand), Ok(false));
        cand.set_mtime(2000, 0);
        assert_eq!(m.time_excluded(&cand), Ok(false));
        cand.set_mtime(2001, 0);
        assert_eq!(m.time_excluded(&cand), Ok(true));
    }

    #[test]
    fn owner_filters_uid_gid_uname_gname() {
        let mut m = ArchiveMatch::new();
        m.include_uid(1000).unwrap();
        m.include_uid(500).unwrap();
        m.include_uid(1000).unwrap(); // duplicate deduplicated
        m.include_gid(20).unwrap();
        m.include_uname("alice").unwrap();
        m.include_uname_w(&['b', 'o', 'b']).unwrap();
        m.include_gname("staff").unwrap();

        let mut e = make_entry("f");
        e.set_uid(1000);
        e.set_gid(20);
        e.set_uname("alice");
        e.set_gname("staff");
        assert_eq!(m.owner_excluded(&e), Ok(false));

        // Second uid and second uname also pass.
        e.set_uid(500);
        e.set_uname("bob");
        assert_eq!(m.owner_excluded(&e), Ok(false));

        // Failing any one active category excludes the entry.
        e.set_uid(999);
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.set_uid(500);

        e.set_gid(99);
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.set_gid(20);

        e.set_uname("mallory");
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.unset_uname();
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.set_uname("");
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.set_uname("alice");

        e.set_gname("wheel");
        assert_eq!(m.owner_excluded(&e), Ok(true));
        e.unset_gname();
        assert_eq!(m.owner_excluded(&e), Ok(true));
    }

    #[test]
    fn combined_excluded_marks_inclusion_before_time_and_owner_checks() {
        let mut m = ArchiveMatch::new();
        m.include_pattern("logs/*.log").unwrap();
        m.include_time(MatchFlags::MTIME | MatchFlags::NEWER, 1000, 0)
            .unwrap();
        m.include_uid(1000).unwrap();

        // Entry matches path pattern, fails mtime -> excluded, yet path inclusion is marked matched.
        let mut old_log = make_entry("logs/app.log");
        old_log.set_mtime(500, 0);
        old_log.set_uid(1000);
        assert_eq!(m.excluded(&old_log), Ok(true));
        assert_eq!(m.path_unmatched_inclusions(), Ok(0));

        // Entry matches path and mtime, fails uid -> excluded.
        let mut wrong_uid = make_entry("logs/app2.log");
        wrong_uid.set_mtime(2000, 0);
        wrong_uid.set_uid(2000);
        assert_eq!(m.excluded(&wrong_uid), Ok(true));

        // Entry satisfies all three -> included.
        let mut ok = make_entry("logs/app3.log");
        ok.set_mtime(2000, 0);
        ok.set_uid(1000);
        assert_eq!(m.excluded(&ok), Ok(false));
    }

    #[test]
    fn chunked_reader_and_combined_stat_ctime_edge_cases() {
        // Reader returning 1 byte at a time to exercise cross-chunk CRLF & NUL boundaries.
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }

        let mut m = ArchiveMatch::new();
        m.include_pattern_from_reader(OneByteReader(b"alpha/\r\nbeta\r\n\ngamma"), false)
            .unwrap();
        assert_eq!(m.unmatched_inclusions_count(), 3);
        assert_eq!(m.path_excluded(&make_entry("alpha/1")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("beta")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("gamma")), Ok(false));
        assert_eq!(m.path_excluded(&make_entry("delta")), Ok(true));

        // Combined MTIME | CTIME via include_stat_time uses distinct mtime and ctime.
        let stat = EntryStat {
            mtime: 1000,
            mtime_nsec: 100,
            ctime: 2000,
            ctime_nsec: 200,
            ..EntryStat::default()
        };
        let mut tm = ArchiveMatch::new();
        tm.include_stat_time(
            MatchFlags::MTIME | MatchFlags::CTIME | MatchFlags::NEWER,
            &stat,
        )
        .unwrap();

        let mut e = make_entry("f");
        e.set_mtime(1500, 0);
        e.set_ctime(1500, 0);
        assert_eq!(tm.time_excluded(&e), Ok(true)); // ctime 1500 <= 2000
        e.set_ctime(2000, 201);
        assert_eq!(tm.time_excluded(&e), Ok(false)); // both mtime and ctime strictly newer

        // exclude_entry with CTIME checks entry ctime directly.
        let mut ref_e = make_entry("tracked");
        ref_e.set_ctime(500, 10);
        let mut em = ArchiveMatch::new();
        em.exclude_entry(MatchFlags::CTIME | MatchFlags::EQUAL, &ref_e)
            .unwrap();
        let mut cand = make_entry("tracked");
        cand.set_ctime(500, 10);
        assert_eq!(em.time_excluded(&cand), Ok(true));
        cand.set_ctime(500, 11);
        assert_eq!(em.time_excluded(&cand), Ok(false));

        // include_date_utc with relative offset against fixed `now`.
        let mut dm = ArchiveMatch::with_now(1_700_000_000);
        dm.include_date_utc(MatchFlags::MTIME | MatchFlags::NEWER, "2023-11-14 22:13:20")
            .unwrap();
        let mut de = make_entry("d");
        de.set_mtime(1_700_000_000, 0);
        assert_eq!(dm.time_excluded(&de), Ok(true));
        de.set_mtime(1_700_000_001, 0);
        assert_eq!(dm.time_excluded(&de), Ok(false));
    }

    #[test]
    fn wcs_only_entry_fields_work_across_path_time_owner_and_combined() {
        fn wcs_entry(path: &str, uname: Option<&str>, gname: Option<&str>) -> ArchiveEntry {
            let mut e = ArchiveEntry::new();
            let wp: Vec<char> = path.chars().collect();
            e.copy_pathname_w(Some(&wp));
            if let Some(u) = uname {
                let wu: Vec<char> = u.chars().collect();
                e.copy_uname_w(Some(&wu));
            }
            if let Some(g) = gname {
                let wg: Vec<char> = g.chars().collect();
                e.copy_gname_w(Some(&wg));
            }
            e
        }

        // 1. Path inclusion / exclusion on WCS-only entries.
        let mut pm = ArchiveMatch::new();
        pm.include_pattern("café/*.txt").unwrap();
        pm.exclude_pattern("secret.txt").unwrap();

        let matched = wcs_entry("café/notes.txt", None, None);
        assert!(matched.pathname_bytes().is_none());
        assert_eq!(pm.path_excluded(&matched), Ok(false));
        assert_eq!(pm.path_unmatched_inclusions(), Ok(0));

        let excluded = wcs_entry("café/secret.txt", None, None);
        assert!(excluded.pathname_bytes().is_none());
        assert_eq!(pm.path_excluded(&excluded), Ok(true));

        let other = wcs_entry("tea/notes.txt", None, None);
        assert_eq!(pm.path_excluded(&other), Ok(true));

        // 2. Per-pathname timestamp exclusion (`exclude_entry` + `time_excluded`)
        //    works when either or both entries are WCS-only.
        let mut tm = ArchiveMatch::new();
        let mut ref_wcs = wcs_entry("café/report.txt", None, None);
        ref_wcs.set_mtime(1000, 500);
        tm.exclude_entry(
            MatchFlags::MTIME | MatchFlags::OLDER | MatchFlags::EQUAL,
            &ref_wcs,
        )
        .unwrap();

        let mut cand_wcs = wcs_entry("café/report.txt", None, None);
        cand_wcs.set_mtime(1000, 500);
        assert_eq!(tm.time_excluded(&cand_wcs), Ok(true));
        cand_wcs.set_mtime(1000, 501);
        assert_eq!(tm.time_excluded(&cand_wcs), Ok(false));

        // Cross-representation match: UTF-8/MBS candidate against WCS reference.
        let mut cand_utf8 = make_entry("café/report.txt");
        cand_utf8.set_mtime(900, 0);
        assert_eq!(tm.time_excluded(&cand_utf8), Ok(true));

        // And WCS candidate against UTF-8/MBS reference.
        let mut ref_utf8 = make_entry("docs/manual.txt");
        ref_utf8.set_mtime(2000, 0);
        tm.exclude_entry(MatchFlags::MTIME | MatchFlags::OLDER, &ref_utf8)
            .unwrap();
        let mut cand_wcs2 = wcs_entry("docs/manual.txt", None, None);
        cand_wcs2.set_mtime(1999, 0);
        assert_eq!(tm.time_excluded(&cand_wcs2), Ok(true));
        cand_wcs2.set_mtime(2000, 0);
        assert_eq!(tm.time_excluded(&cand_wcs2), Ok(false));

        // 3. Ownership filters (`uname` and `gname`) on WCS-only entries.
        let mut om = ArchiveMatch::new();
        om.include_uname("rené").unwrap();
        om.include_gname("équipe").unwrap();

        let ok_owner = wcs_entry("f", Some("rené"), Some("équipe"));
        assert!(ok_owner.uname_bytes().is_none());
        assert!(ok_owner.gname_bytes().is_none());
        assert_eq!(om.owner_excluded(&ok_owner), Ok(false));

        let wrong_uname = wcs_entry("f", Some("alice"), Some("équipe"));
        assert_eq!(om.owner_excluded(&wrong_uname), Ok(true));

        let wrong_gname = wcs_entry("f", Some("rené"), Some("wheel"));
        assert_eq!(om.owner_excluded(&wrong_gname), Ok(true));

        let empty_uname = wcs_entry("f", Some(""), Some("équipe"));
        assert_eq!(om.owner_excluded(&empty_uname), Ok(true));

        let unset_gname = wcs_entry("f", Some("rené"), None);
        assert_eq!(om.owner_excluded(&unset_gname), Ok(true));

        // 4. Combined `excluded()` exercises path, time, and owner on WCS-only entries.
        let mut cm = ArchiveMatch::new();
        cm.include_pattern("café/*.txt").unwrap();
        cm.exclude_entry(
            MatchFlags::MTIME | MatchFlags::OLDER | MatchFlags::EQUAL,
            &ref_wcs,
        )
        .unwrap();
        cm.include_uname("rené").unwrap();
        cm.include_gname("équipe").unwrap();

        let mut e = wcs_entry("café/report.txt", Some("rené"), Some("équipe"));
        e.set_mtime(1000, 500);
        // Excluded by per-pathname mtime record, yet path inclusion is marked matched.
        assert_eq!(cm.excluded(&e), Ok(true));
        assert_eq!(cm.path_unmatched_inclusions(), Ok(0));

        // Newer mtime passes all three filters.
        e.set_mtime(1001, 0);
        assert_eq!(cm.excluded(&e), Ok(false));

        // Wrong WCS owner fails combined check.
        let bad_owner = wcs_entry("café/report.txt", Some("mallory"), Some("équipe"));
        assert_eq!(cm.excluded(&bad_owner), Ok(true));
    }
}
