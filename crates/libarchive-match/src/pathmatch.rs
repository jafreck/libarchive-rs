//! Path glob matching compatible with libarchive 3.8.12 (`archive_pathmatch.c`
//! and `archive_pathmatch.h`).
//!
//! Supports both byte-oriented matching (`__archive_pathmatch`) and Unicode
//! scalar-value / wide-character matching (`__archive_pathmatch_w`) with exact
//! `PATHMATCH_NO_ANCHOR_START`, `PATHMATCH_NO_ANCHOR_END`, `./` and repeated
//! slash normalization, character classes (`[...]`, `[!...]`, `[^...]`),
//! backslash escapes, and bounded wildcard recursion (`MAX_RECURSION = 100`).

use std::borrow::Cow;
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Sub, SubAssign};

use libarchive_core::error::{ArchiveError, ArchiveStatus, ARCHIVE_ERRNO_PROGRAMMER};
use libarchive_entry::ArchiveEntry;

/// Don't anchor at beginning unless the pattern starts with `'^'`
/// (`PATHMATCH_NO_ANCHOR_START`).
pub const PATHMATCH_NO_ANCHOR_START: u32 = 1;

/// Don't anchor at end unless the pattern ends with `'$'`
/// (`PATHMATCH_NO_ANCHOR_END`).
pub const PATHMATCH_NO_ANCHOR_END: u32 = 2;

/// Maximum wildcard `*` recursion depth (`MAX_RECURSION` in `archive_pathmatch.c`).
pub const PATHMATCH_MAX_RECURSION: usize = 100;

/// Bitmask flags controlling path-match anchoring semantics (`PATHMATCH_*`).
///
/// Note that leading `^` and trailing `$` are only treated specially when the
/// corresponding `NO_ANCHOR_START` / `NO_ANCHOR_END` flag is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PathMatchFlags(u32);

impl PathMatchFlags {
    /// Anchor at both start and end (default).
    pub const NONE: Self = Self(0);

    /// Don't anchor at beginning unless the pattern starts with `'^'`.
    pub const NO_ANCHOR_START: Self = Self(PATHMATCH_NO_ANCHOR_START);

    /// Don't anchor at end unless the pattern ends with `'$'`.
    pub const NO_ANCHOR_END: Self = Self(PATHMATCH_NO_ANCHOR_END);

    const ALL_BITS: u32 = PATHMATCH_NO_ANCHOR_START | PATHMATCH_NO_ANCHOR_END;

    /// Returns an empty flag set (`0`, anchored at both start and end).
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns the raw `u32` bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs flags from a raw bitmask if only valid `PATHMATCH_*` bits are set.
    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_BITS) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs flags from a raw bitmask, discarding unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Returns `true` if all flags in `other` are present in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any flag in `other` is present in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Inserts the specified flags in place.
    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Removes the specified flags in place.
    #[inline]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for PathMatchFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for PathMatchFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for PathMatchFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for PathMatchFlags {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitXor for PathMatchFlags {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for PathMatchFlags {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Sub for PathMatchFlags {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 & !rhs.0)
    }
}

impl SubAssign for PathMatchFlags {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 &= !rhs.0;
    }
}

/// Error returned when path glob evaluation cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathMatchError {
    /// Wildcard recursion depth exceeded [`PATHMATCH_MAX_RECURSION`] (100),
    /// corresponding to `-1` from `__archive_pathmatch`.
    RecursionLimitExceeded,
}

impl fmt::Display for PathMatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecursionLimitExceeded => write!(
                f,
                "pathmatch recursion depth exceeded maximum ({PATHMATCH_MAX_RECURSION})"
            ),
        }
    }
}

impl std::error::Error for PathMatchError {}

impl From<PathMatchError> for ArchiveError {
    fn from(_err: PathMatchError) -> Self {
        // Matches `error_pattern()` in `archive_match.c`:
        // `archive_set_error(..., EINVAL, "Failed to apply pattern")` + `ARCHIVE_FATAL`.
        ArchiveError::new(
            ArchiveStatus::Fatal,
            ARCHIVE_ERRNO_PROGRAMMER,
            "Failed to apply pattern",
        )
    }
}

/// Sealed trait abstracting byte (`u8`) and wide-character (`char`) path units.
trait PathUnit: Copy + Eq + Ord {
    const SLASH: Self;
    const DOT: Self;
    const STAR: Self;
    const QUESTION: Self;
    const LBRACKET: Self;
    const RBRACKET: Self;
    const BACKSLASH: Self;
    const DASH: Self;
    const BANG: Self;
    const CARET: Self;
    const DOLLAR: Self;
}

impl PathUnit for u8 {
    const SLASH: Self = b'/';
    const DOT: Self = b'.';
    const STAR: Self = b'*';
    const QUESTION: Self = b'?';
    const LBRACKET: Self = b'[';
    const RBRACKET: Self = b']';
    const BACKSLASH: Self = b'\\';
    const DASH: Self = b'-';
    const BANG: Self = b'!';
    const CARET: Self = b'^';
    const DOLLAR: Self = b'$';
}

impl PathUnit for char {
    const SLASH: Self = '/';
    const DOT: Self = '.';
    const STAR: Self = '*';
    const QUESTION: Self = '?';
    const LBRACKET: Self = '[';
    const RBRACKET: Self = ']';
    const BACKSLASH: Self = '\\';
    const DASH: Self = '-';
    const BANG: Self = '!';
    const CARET: Self = '^';
    const DOLLAR: Self = '$';
}

/// Check whether a unit `c` is matched by a list specification `[...]`:
/// - Leading `!` or `^` negates the class.
/// - `<char>-<char>` is a range of characters.
/// - `\<char>` removes any special meaning for `<char>`.
/// - Initial or trailing `-` is literal (not a range).
/// - `[]` always fails; `[!]` and `[^]` always succeed.
fn pm_list<T: PathUnit>(list: &[T], c: T, _flags: PathMatchFlags) -> bool {
    let mut p = 0;
    let mut range_start: Option<T> = None;
    let (matched, nomatch) = if list.first() == Some(&T::BANG) || list.first() == Some(&T::CARET) {
        p += 1;
        (false, true)
    } else {
        (true, false)
    };

    while p < list.len() {
        let mut next_range_start = None;
        let ch = list[p];
        if ch == T::DASH {
            // Trailing or initial '-' is not special.
            if range_start.is_none() || p == list.len() - 1 {
                if ch == c {
                    return matched;
                }
            } else {
                p += 1;
                let mut range_end = list[p];
                if range_end == T::BACKSLASH && p + 1 < list.len() {
                    p += 1;
                    range_end = list[p];
                }
                if let Some(start) = range_start {
                    if start <= c && c <= range_end {
                        return matched;
                    }
                }
            }
        } else {
            let lit = if ch == T::BACKSLASH && p + 1 < list.len() {
                p += 1;
                list[p]
            } else {
                ch
            };
            if lit == c {
                return matched;
            }
            next_range_start = Some(lit);
        }
        range_start = next_range_start;
        p += 1;
    }

    nomatch
}

/// If `s` starts with `/`, `./`, `.//`, `./././`, or bare `.`, skip it.
#[inline]
fn pm_slashskip<T: PathUnit>(mut s: &[T]) -> &[T] {
    while let Some(&first) = s.first() {
        if first == T::SLASH || (first == T::DOT && (s.get(1) == Some(&T::SLASH) || s.len() == 1)) {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

fn pm<T: PathUnit>(
    mut p: &[T],
    mut s: &[T],
    flags: PathMatchFlags,
    depth: usize,
) -> Result<bool, PathMatchError> {
    if depth > PATHMATCH_MAX_RECURSION {
        return Err(PathMatchError::RecursionLimitExceeded);
    }

    // Ignore leading './', './/', '././', etc.
    if s.len() >= 2 && s[0] == T::DOT && s[1] == T::SLASH {
        s = pm_slashskip(&s[1..]);
    }
    if p.len() >= 2 && p[0] == T::DOT && p[1] == T::SLASH {
        p = pm_slashskip(&p[1..]);
    }

    loop {
        let Some(&pch) = p.first() else {
            if s.first() == Some(&T::SLASH) {
                if flags.contains(PathMatchFlags::NO_ANCHOR_END) {
                    return Ok(true);
                }
                // "dir" == "dir/" == "dir/."
                s = pm_slashskip(s);
            }
            return Ok(s.is_empty());
        };

        if pch == T::QUESTION {
            // '?' always succeeds, unless we hit end of 's'.
            if s.is_empty() {
                return Ok(false);
            }
            p = &p[1..];
            s = &s[1..];
        } else if pch == T::STAR {
            // "*" == "**" == "***" ...
            while p.first() == Some(&T::STAR) {
                p = &p[1..];
            }
            // Trailing '*' always succeeds.
            if p.is_empty() {
                return Ok(true);
            }
            while !s.is_empty() {
                if pm(p, s, flags, depth + 1)? {
                    return Ok(true);
                }
                s = &s[1..];
            }
            return Ok(false);
        } else if pch == T::LBRACKET {
            // Find the end of the [...] character class,
            // ignoring \] that might occur within the class.
            let mut end = 1;
            while end < p.len() && p[end] != T::RBRACKET {
                if p[end] == T::BACKSLASH && end + 1 < p.len() {
                    end += 1;
                }
                end += 1;
            }
            if end < p.len() && p[end] == T::RBRACKET {
                // We found [...], try to match it.
                let Some(&sch) = s.first() else {
                    return Ok(false);
                };
                if !pm_list(&p[1..end], sch, flags) {
                    return Ok(false);
                }
                p = &p[end + 1..];
                s = &s[1..];
            } else {
                // No final ']', so just match '['.
                if s.first() != Some(&pch) {
                    return Ok(false);
                }
                p = &p[1..];
                s = &s[1..];
            }
        } else if pch == T::BACKSLASH {
            // Trailing '\' matches itself.
            if p.len() == 1 {
                if s.first() != Some(&T::BACKSLASH) {
                    return Ok(false);
                }
                p = &p[1..];
                s = &s[1..];
            } else {
                if s.first() != Some(&p[1]) {
                    return Ok(false);
                }
                p = &p[2..];
                s = &s[1..];
            }
        } else if pch == T::SLASH {
            if !s.is_empty() && s[0] != T::SLASH {
                return Ok(false);
            }
            // Note: pattern "/\./" won't match "/";
            // pm_slashskip() correctly stops at backslash.
            p = pm_slashskip(p);
            s = pm_slashskip(s);
            if p.is_empty() && flags.contains(PathMatchFlags::NO_ANCHOR_END) {
                return Ok(true);
            }
        } else if pch == T::DOLLAR && p.len() == 1 && flags.contains(PathMatchFlags::NO_ANCHOR_END)
        {
            // '$' is special only at end of pattern and only
            // if PATHMATCH_NO_ANCHOR_END is specified.
            // "dir" == "dir/" == "dir/."
            return Ok(pm_slashskip(s).is_empty());
        } else {
            if s.first() != Some(&pch) {
                return Ok(false);
            }
            p = &p[1..];
            s = &s[1..];
        }
    }
}

fn pathmatch_opt_slice<T: PathUnit>(
    pattern: Option<&[T]>,
    path: Option<&[T]>,
    mut flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    // Empty pattern only matches the empty string.
    let Some(mut p) = pattern.filter(|p| !p.is_empty()) else {
        return Ok(path.is_none_or(<[T]>::is_empty));
    };
    let Some(mut s) = path else {
        return Ok(false);
    };

    // Leading '^' anchors the start of the pattern.
    if flags.contains(PathMatchFlags::NO_ANCHOR_START) && p.first() == Some(&T::CARET) {
        p = &p[1..];
        flags.remove(PathMatchFlags::NO_ANCHOR_START);
    }

    if p.first() == Some(&T::SLASH) && s.first() != Some(&T::SLASH) {
        return Ok(false);
    }

    // Certain patterns anchor implicitly.
    if p.first() == Some(&T::STAR) || p.first() == Some(&T::SLASH) {
        while p.first() == Some(&T::SLASH) {
            p = &p[1..];
        }
        while s.first() == Some(&T::SLASH) {
            s = &s[1..];
        }
        return pm(p, s, flags, 0);
    }

    // If start is unanchored, try to match start of each path element.
    if flags.contains(PathMatchFlags::NO_ANCHOR_START) {
        let mut cur = s;
        loop {
            if cur.first() == Some(&T::SLASH) {
                cur = &cur[1..];
            }
            if pm(p, cur, flags, 0)? {
                return Ok(true);
            }
            match cur.iter().position(|&c| c == T::SLASH) {
                Some(pos) => cur = &cur[pos..],
                None => break,
            }
        }
        return Ok(false);
    }

    // Default: Match from beginning.
    pm(p, s, flags, 0)
}

/// Match a byte-string `path` against glob `pattern` with optional `None`
/// values matching C's `NULL` pointer semantics in `__archive_pathmatch`.
pub fn pathmatch_opt_bytes(
    pattern: Option<&[u8]>,
    path: Option<&[u8]>,
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    pathmatch_opt_slice(pattern, path, flags)
}

/// Match a byte-string `path` against glob `pattern` (`__archive_pathmatch`).
pub fn pathmatch_bytes(
    pattern: &[u8],
    path: &[u8],
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    pathmatch_opt_slice(Some(pattern), Some(path), flags)
}

/// Match a wide-character `path` against glob `pattern` with optional `None`
/// values matching C's `NULL` pointer semantics in `__archive_pathmatch_w`.
pub fn pathmatch_opt_chars(
    pattern: Option<&[char]>,
    path: Option<&[char]>,
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    pathmatch_opt_slice(pattern, path, flags)
}

/// Match a wide-character `path` against glob `pattern` (`__archive_pathmatch_w`).
pub fn pathmatch_chars(
    pattern: &[char],
    path: &[char],
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    pathmatch_opt_slice(Some(pattern), Some(path), flags)
}

/// Match a UTF-8 `path` against glob `pattern` using byte-oriented matching
/// (matching libarchive's Unix `__archive_pathmatch` on UTF-8 strings).
pub fn pathmatch_str(
    pattern: &str,
    path: &str,
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    pathmatch_bytes(pattern.as_bytes(), path.as_bytes(), flags)
}

/// Borrow an [`ArchiveEntry`]'s raw pathname bytes when MBS or UTF-8 is
/// populated (preserving arbitrary non-UTF-8 UNIX paths), falling back to
/// UTF-8 encoding when only the wide-character representation is set.
#[inline]
pub(crate) fn entry_pathname_bytes(entry: &ArchiveEntry) -> Option<Cow<'_, [u8]>> {
    if let Some(bytes) = entry.pathname_bytes() {
        Some(Cow::Borrowed(bytes))
    } else {
        entry
            .pathname_lossy()
            .map(|s| Cow::Owned(s.into_owned().into_bytes()))
    }
}

/// Match an [`ArchiveEntry`]'s pathname bytes against glob `pattern`.
///
/// Preserves raw non-UTF-8 bytes when present and falls back to UTF-8 bytes
/// for entries populated via wide-character setters.
pub fn pathmatch_entry(
    pattern: &[u8],
    entry: &ArchiveEntry,
    flags: PathMatchFlags,
) -> Result<bool, PathMatchError> {
    let pathname = entry_pathname_bytes(entry);
    pathmatch_opt_bytes(Some(pattern), pathname.as_deref(), flags)
}

/// C-compatible wrapper around [`pathmatch_str`] accepting raw `PATHMATCH_*`
/// bitmask flags.
pub fn archive_pathmatch(pattern: &str, path: &str, flags: u32) -> Result<bool, PathMatchError> {
    pathmatch_str(pattern, path, PathMatchFlags::from_bits_truncate(flags))
}

/// C-compatible wrapper around [`pathmatch_bytes`] accepting raw `PATHMATCH_*`
/// bitmask flags.
pub fn archive_pathmatch_bytes(
    pattern: &[u8],
    path: &[u8],
    flags: u32,
) -> Result<bool, PathMatchError> {
    pathmatch_bytes(pattern, path, PathMatchFlags::from_bits_truncate(flags))
}

/// C-compatible wrapper around [`pathmatch_chars`] accepting raw `PATHMATCH_*`
/// bitmask flags (`__archive_pathmatch_w`).
pub fn archive_pathmatch_w(
    pattern: &[char],
    path: &[char],
    flags: u32,
) -> Result<bool, PathMatchError> {
    pathmatch_chars(pattern, path, PathMatchFlags::from_bits_truncate(flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_both(pattern: &str, path: &str, flags: u32, expected: bool) {
        assert_eq!(
            archive_pathmatch(pattern, path, flags),
            Ok(expected),
            "bytes mismatch: pattern={pattern:?}, path={path:?}, flags={flags}"
        );
        let p_chars: Vec<char> = pattern.chars().collect();
        let s_chars: Vec<char> = path.chars().collect();
        assert_eq!(
            archive_pathmatch_w(&p_chars, &s_chars, flags),
            Ok(expected),
            "wide mismatch: pattern={pattern:?}, path={path:?}, flags={flags}"
        );
    }

    #[test]
    fn flags_bitmask_operations() {
        assert_eq!(PATHMATCH_NO_ANCHOR_START, 1);
        assert_eq!(PATHMATCH_NO_ANCHOR_END, 2);
        assert_eq!(PathMatchFlags::empty().bits(), 0);
        assert_eq!(PathMatchFlags::NONE.bits(), 0);
        assert_eq!(
            PathMatchFlags::from_bits(3),
            Some(PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END)
        );
        assert_eq!(PathMatchFlags::from_bits(4), None);
        assert_eq!(
            PathMatchFlags::from_bits_truncate(0xFF),
            PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END
        );

        let mut f = PathMatchFlags::NONE;
        f.insert(PathMatchFlags::NO_ANCHOR_START);
        assert!(f.contains(PathMatchFlags::NO_ANCHOR_START));
        assert!(!f.contains(PathMatchFlags::NO_ANCHOR_END));
        f |= PathMatchFlags::NO_ANCHOR_END;
        assert!(f.intersects(PathMatchFlags::NO_ANCHOR_END));
        f.remove(PathMatchFlags::NO_ANCHOR_START);
        assert_eq!(f, PathMatchFlags::NO_ANCHOR_END);
        assert_eq!((f ^ PathMatchFlags::NO_ANCHOR_END), PathMatchFlags::NONE);
        assert_eq!(
            ((PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END)
                - PathMatchFlags::NO_ANCHOR_START),
            PathMatchFlags::NO_ANCHOR_END
        );
        assert_eq!(
            ((PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END)
                & PathMatchFlags::NO_ANCHOR_START),
            PathMatchFlags::NO_ANCHOR_START
        );
    }

    #[test]
    fn null_and_empty_semantics() {
        let all_flags = [
            PathMatchFlags::NONE,
            PathMatchFlags::NO_ANCHOR_START,
            PathMatchFlags::NO_ANCHOR_END,
            PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END,
        ];
        for f in all_flags {
            assert_eq!(pathmatch_opt_bytes(None, None, f), Ok(true));
            assert_eq!(pathmatch_opt_bytes(None, Some(b""), f), Ok(true));
            assert_eq!(pathmatch_opt_bytes(Some(b""), None, f), Ok(true));
            assert_eq!(pathmatch_opt_bytes(Some(b""), Some(b""), f), Ok(true));
            assert_eq!(pathmatch_opt_bytes(None, Some(b"a"), f), Ok(false));
            assert_eq!(pathmatch_opt_bytes(Some(b""), Some(b"a"), f), Ok(false));
            assert_eq!(pathmatch_opt_bytes(Some(b"a"), None, f), Ok(false));
            assert_eq!(pathmatch_opt_bytes(Some(b"*"), None, f), Ok(false));

            assert_eq!(pathmatch_opt_chars(None, None, f), Ok(true));
            assert_eq!(pathmatch_opt_chars(Some(&[]), Some(&[]), f), Ok(true));
            assert_eq!(pathmatch_opt_chars(Some(&['a']), None, f), Ok(false));
        }

        // Empty path against non-empty patterns
        assert_both("*", "", 0, true);
        assert_both("**", "", 0, true);
        assert_both("?", "", 0, false);
        assert_both("a", "", 0, false);
        assert_both("./", "", 0, true);
        assert_both("$", "", PATHMATCH_NO_ANCHOR_END, true);
        assert_both("^", "", PATHMATCH_NO_ANCHOR_START, true);
        assert_both(
            "^$",
            "",
            PATHMATCH_NO_ANCHOR_START | PATHMATCH_NO_ANCHOR_END,
            true,
        );
    }

    #[test]
    fn exact_and_basic_wildcards() {
        assert_both("a/b/c", "a/b/c", 0, true);
        assert_both("a/b/c", "a/b/d", 0, false);
        assert_both("a/b/c", "a/b/c/d", 0, false);
        assert_both("a/b/c", "x/a/b/c", 0, false);

        // '?' matches any single unit, including '/'
        assert_both("a?c", "abc", 0, true);
        assert_both("a?c", "a/c", 0, true);
        assert_both("a?c", "ac", 0, false);
        assert_both("a?c", "abbc", 0, false);
        assert_both("???", "abc", 0, true);
        assert_both("???", "ab", 0, false);

        // '*' matches zero or more units, including '/'
        assert_both("a*c", "ac", 0, true);
        assert_both("a*c", "abc", 0, true);
        assert_both("a*c", "a/b/c", 0, true);
        assert_both("a***c", "a/b/c", 0, true);
        assert_both("a*", "a", 0, true);
        assert_both("a*", "a/b/c", 0, true);
        assert_both("*c", "c", 0, true);
        assert_both("*c", "a/b/c", 0, true);
        assert_both("*c", "/a/b/c", 0, true);
        assert_both("a*b*c", "a111/b222/c", 0, true);
        assert_both("a*b*c", "a111/b222/d", 0, false);

        // '*' implicitly skips leading slashes of s
        assert_both("*/a", "/a", 0, false);
        assert_both("*/a", "b/a", 0, true);
        assert_both("*/a", "//b/a", 0, true);
        assert_both("/*", "/", 0, true);
        assert_both("/*", "/foo/bar", 0, true);
    }

    #[test]
    fn slash_and_dot_slash_normalization() {
        // Leading './', './/', '././'
        assert_both("a/b", "./a/b", 0, true);
        assert_both("./a/b", "a/b", 0, true);
        assert_both("././a/b", ".//a/b", 0, true);
        assert_both("a/b", "./././a//./b/.", 0, true);

        // Trailing '/' and '/.'
        assert_both("dir", "dir/", 0, true);
        assert_both("dir", "dir/.", 0, true);
        assert_both("dir", "dir///./.", 0, true);
        assert_both("dir/", "dir", 0, true);
        assert_both("dir/.", "dir", 0, true);
        assert_both("dir/./", "dir", 0, true);
        assert_both("dir/foo", "dir", 0, false);

        // Bare '.' vs './'
        assert_both(".", ".", 0, true);
        assert_both(".", "./", 0, false);
        assert_both("./", ".", 0, false);
        assert_both("./", "./", 0, true);

        // '..' and '.hidden' must NOT be stripped
        assert_both("../a", "a", 0, false);
        assert_both("../a", "../a", 0, true);
        assert_both(".foo", "foo", 0, false);
        assert_both(".foo", ".foo", 0, true);
        assert_both("a/..b", "a/b", 0, false);
        assert_both("a/.b", "a/b", 0, false);

        // Leading '/' requires leading '/'
        assert_both("/a", "a", 0, false);
        assert_both("/a", "a", PATHMATCH_NO_ANCHOR_START, false);
        assert_both("/a", "/a", 0, true);
        assert_both("///a", "/a", 0, true);
        assert_both("/a", "///a", 0, true);
        assert_both("/", "/", 0, true);
        assert_both("/", "/foo", PATHMATCH_NO_ANCHOR_END, false);

        // Escaped dot after slash is NOT skipped by pm_slashskip
        assert_both(r"/\./", "/", 0, false);
        assert_both(r"a/\./b", "a/b", 0, false);
        assert_both(r"a/\./b", "a/./b", 0, false); // s's /./ gets slashskipped to "b"
        assert_both(r"a\/b", "a/b", 0, true);
        assert_both(r"a\/b", "a//b", 0, false);
    }

    #[test]
    fn character_classes_and_escapes() {
        // Basic classes & ranges
        assert_both("[abc]", "a", 0, true);
        assert_both("[abc]", "d", 0, false);
        assert_both("[a-d]", "a", 0, true);
        assert_both("[a-d]", "c", 0, true);
        assert_both("[a-d]", "d", 0, true);
        assert_both("[a-d]", "e", 0, false);

        // Negation with '!' and '^'
        assert_both("[!a-d]", "a", 0, false);
        assert_both("[!a-d]", "e", 0, true);
        assert_both("[^a-d]", "a", 0, false);
        assert_both("[^a-d]", "e", 0, true);

        // Empty and negated-empty classes
        assert_both("[]", "a", 0, false);
        assert_both("[]", "]", 0, false);
        assert_both("[]", "", 0, false);
        assert_both("[!]", "a", 0, true);
        assert_both("[!]", "", 0, false);
        assert_both("[^]", "x", 0, true);

        // Boundary cases documented in archive_pathmatch.c
        // a-d-e is range (a-d) followed by literal '-' and 'e'
        assert_both("[a-d-e]", "b", 0, true);
        assert_both("[a-d-e]", "-", 0, true);
        assert_both("[a-d-e]", "e", 0, true);
        assert_both("[a-d-e]", "f", 0, false);

        // \a-\d is same as a-d
        assert_both(r"[\a-\d]", "b", 0, true);
        assert_both(r"[\a-\d]", "e", 0, false);

        // a\-d is three single characters: a, -, d
        assert_both(r"[a\-d]", "a", 0, true);
        assert_both(r"[a\-d]", "-", 0, true);
        assert_both(r"[a\-d]", "d", 0, true);
        assert_both(r"[a\-d]", "b", 0, false);

        // Initial and trailing '-' are literal
        assert_both("[a-]", "a", 0, true);
        assert_both("[a-]", "-", 0, true);
        assert_both("[a-]", "b", 0, false);
        assert_both("[-a]", "a", 0, true);
        assert_both("[-a]", "-", 0, true);
        assert_both(r"[\-a]", "-", 0, true);
        assert_both("[!-a]", "-", 0, false);
        assert_both("[!-a]", "a", 0, false);
        assert_both("[!-a]", "b", 0, true);

        // Escaped ']' and '\\' inside class
        assert_both(r"[\]]", "]", 0, true);
        assert_both(r"[\]]", "a", 0, false);
        assert_both(r"[a\]b]", "]", 0, true);
        assert_both(r"[a\]b]", "b", 0, true);
        assert_both(r"[\\]", r"\", 0, true);
        // Reversed range [a-\]] ('a' = 97 > ']' = 93): 'a' still matches on its
        // own before '-' is inspected (matching C pm_list), but ']' and 'b' do not.
        assert_both(r"[a-\]]", "a", 0, true);
        assert_both(r"[a-\]]", "]", 0, false);
        assert_both(r"[a-\]]", "b", 0, false);
        assert_both("[z-a]", "z", 0, true);
        assert_both("[z-a]", "m", 0, false);
        assert_both("[z-a]", "a", 0, false);
        assert_both(r"[A-\]]", "Z", 0, true); // 'A' (65) <= 'Z' (90) <= ']' (93)
        assert_both(r"[A-\]]", "]", 0, true);

        // Unclosed '[' matches literal '['; trailing '\]' is then parsed as escaped ']'
        assert_both("[abc", "[abc", 0, true);
        assert_both("[abc", "a", 0, false);
        assert_both("[", "[", 0, true);
        assert_both("[", "", 0, false);
        assert_both(r"[\]", "[]", 0, true);
        assert_both(r"[\]", r"[\]", 0, false);

        // Backslash outside character class
        assert_both(r"\*", "*", 0, true);
        assert_both(r"\*", "a", 0, false);
        assert_both(r"\?", "?", 0, true);
        assert_both(r"\?", "a", 0, false);
        assert_both(r"\[a\]", "[a]", 0, true);
        assert_both(r"\[a\]", "a", 0, false);
        assert_both(r"\\", r"\", 0, true);
        // Trailing single backslash matches itself
        assert_both(r"a\", r"a\", 0, true);
        assert_both(r"a\", "a", 0, false);
        assert_both(r"\", r"\", 0, true);
        assert_both(r"\", "", 0, false);
    }

    #[test]
    fn anchor_start_and_end_flags() {
        let s = PATHMATCH_NO_ANCHOR_START;
        let e = PATHMATCH_NO_ANCHOR_END;
        let se = s | e;

        // NO_ANCHOR_START matches at any path component boundary
        assert_both("foo", "foo", s, true);
        assert_both("foo", "a/foo", s, true);
        assert_both("foo", "a/b/foo", s, true);
        assert_both("foo", "/a/b/foo", s, true);
        assert_both("foo", "a//foo", s, true);
        assert_both("foo", "a/xfoo", s, false);
        assert_both("foo", "a/foo/bar", s, false);
        assert_both("a/b", "x/a/b", s, true);
        assert_both("a/b", "x/a/b/c", s, false);

        // Leading '^' anchors start ONLY when NO_ANCHOR_START is set
        assert_both("^foo", "foo", s, true);
        assert_both("^foo", "a/foo", s, false);
        assert_both("^foo", "^foo", s, false);
        assert_both("^foo", "^foo", 0, true);
        assert_both("^foo", "foo", 0, false);
        assert_both(r"\^foo", "^foo", s, true);
        assert_both(r"\^foo", "a/^foo", s, true);
        assert_both("a^b", "x/a^b", s, true);

        // NO_ANCHOR_END matches prefix up to '/' boundary
        assert_both("foo", "foo", e, true);
        assert_both("foo", "foo/", e, true);
        assert_both("foo", "foo/bar", e, true);
        assert_both("foo", "foo/bar/baz", e, true);
        assert_both("foo/", "foo/bar", e, true);
        assert_both("foo/", "foo", e, true);
        assert_both("foo", "foobar", e, false);
        assert_both("foo", "a/foo/bar", e, false);

        // Trailing '$' anchors end ONLY when NO_ANCHOR_END is set
        assert_both("foo$", "foo", e, true);
        assert_both("foo$", "foo/", e, true);
        assert_both("foo$", "foo/.", e, true);
        assert_both("foo$", "foo/bar", e, false);
        assert_both("foo$", "foo$", e, false);
        assert_both("foo$", "foo$", 0, true);
        assert_both("foo$", "foo", 0, false);
        assert_both(r"foo\$", "foo$", e, true);
        assert_both(r"foo\$", "foo$/bar", e, true);
        assert_both("a$b", "a$b/c", e, true);

        // Both NO_ANCHOR_START | NO_ANCHOR_END (exclusion mode in archive_match.c)
        assert_both("foo", "a/foo/b", se, true);
        assert_both("foo/bar", "x/foo/bar/y", se, true);
        assert_both("a*b", "foo/a1111/222b/bar", se, true);
        assert_both("^foo", "foo/bar", se, true);
        assert_both("^foo", "a/foo/bar", se, false);
        assert_both("foo$", "a/foo", se, true);
        assert_both("foo$", "a/foo/bar", se, false);
        assert_both("^foo$", "foo", se, true);
        assert_both("^foo$", "foo/", se, true);
        assert_both("^foo$", "foo/bar", se, false);
        assert_both("^foo$", "a/foo", se, false);

        // Leading './' in pattern with NO_ANCHOR_START
        assert_both("./a", "x/a", s, true);
        assert_both("./a", "x/a/b", se, true);
    }

    #[test]
    fn wide_char_vs_byte_unicode_semantics() {
        // 'é' is 2 bytes in UTF-8 (0xC3, 0xA9) but 1 Unicode scalar value.
        assert_eq!(archive_pathmatch("a?c", "a\u{00e9}c", 0), Ok(false));
        assert_eq!(archive_pathmatch("a??c", "a\u{00e9}c", 0), Ok(true));

        let pat: Vec<char> = "a?c".chars().collect();
        let path: Vec<char> = "a\u{00e9}c".chars().collect();
        assert_eq!(archive_pathmatch_w(&pat, &path, 0), Ok(true));

        // Wide-char Unicode range [α-ω]
        let pat_range: Vec<char> = "[α-ω]".chars().collect();
        assert_eq!(archive_pathmatch_w(&pat_range, &['β'], 0), Ok(true));
        assert_eq!(archive_pathmatch_w(&pat_range, &['a'], 0), Ok(false));
    }

    #[test]
    fn recursion_limit_enforced_at_max_recursion() {
        // Exact boundary: 100 '*' groups reaches depth == 100 (allowed).
        let pat_100 = "a*".repeat(PATHMATCH_MAX_RECURSION) + "z";
        let input_ok = "a".repeat(PATHMATCH_MAX_RECURSION) + "z";
        assert_eq!(archive_pathmatch(&pat_100, &input_ok, 0), Ok(true));

        // 101 '*' groups reaches depth == 101 (> MAX_RECURSION), returning error.
        let pat_101 = "a*".repeat(PATHMATCH_MAX_RECURSION + 1) + "z";
        let input_deep = "a".repeat(PATHMATCH_MAX_RECURSION + 1) + "z";
        let err = archive_pathmatch(&pat_101, &input_deep, 0).unwrap_err();
        assert_eq!(err, PathMatchError::RecursionLimitExceeded);
        assert!(err.to_string().contains("100"));

        let archive_err: ArchiveError = err.into();
        assert_eq!(archive_err.status(), ArchiveStatus::Fatal);
        assert_eq!(archive_err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
        assert_eq!(archive_err.message(), "Failed to apply pattern");

        // Same limit applies to wide-char matching.
        let p_chars: Vec<char> = pat_101.chars().collect();
        let s_chars: Vec<char> = input_deep.chars().collect();
        assert_eq!(
            archive_pathmatch_w(&p_chars, &s_chars, 0),
            Err(PathMatchError::RecursionLimitExceeded)
        );

        // Consecutive '*' collapse without consuming recursion depth.
        let many_stars = format!("{}z", "*".repeat(500));
        assert_eq!(archive_pathmatch(&many_stars, "abc/z", 0), Ok(true));
    }

    #[test]
    fn entry_helper_matches_archive_entry_pathname() {
        let mut entry = ArchiveEntry::new();
        assert_eq!(pathmatch_entry(b"", &entry, PathMatchFlags::NONE), Ok(true));
        assert_eq!(
            pathmatch_entry(b"foo", &entry, PathMatchFlags::NONE),
            Ok(false)
        );

        entry.set_pathname("src/lib/mod.rs");
        assert_eq!(
            pathmatch_entry(b"src/*.rs", &entry, PathMatchFlags::NONE),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(
                b"lib",
                &entry,
                PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END
            ),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"src", &entry, PathMatchFlags::NO_ANCHOR_END),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"src", &entry, PathMatchFlags::NONE),
            Ok(false)
        );
    }

    #[test]
    fn entry_helper_matches_wcs_only_and_raw_bytes_pathnames() {
        let mut entry = ArchiveEntry::new();
        let wpath: Vec<char> = "src/café/mod.rs".chars().collect();
        entry.copy_pathname_w(Some(&wpath));
        assert!(entry.pathname_bytes().is_none());

        assert_eq!(
            pathmatch_entry("src/café/*.rs".as_bytes(), &entry, PathMatchFlags::NONE),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(
                "café".as_bytes(),
                &entry,
                PathMatchFlags::NO_ANCHOR_START | PathMatchFlags::NO_ANCHOR_END
            ),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"src", &entry, PathMatchFlags::NO_ANCHOR_END),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"other/*", &entry, PathMatchFlags::NONE),
            Ok(false)
        );

        // Empty WCS pathname is distinct from unset (NULL): "*" matches "" but not None.
        entry.copy_pathname_w(Some(&[]));
        assert!(entry.pathname_bytes().is_none());
        assert_eq!(pathmatch_entry(b"", &entry, PathMatchFlags::NONE), Ok(true));
        assert_eq!(
            pathmatch_entry(b"*", &entry, PathMatchFlags::NONE),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"a", &entry, PathMatchFlags::NONE),
            Ok(false)
        );

        entry.copy_pathname_w(None);
        assert_eq!(pathmatch_entry(b"", &entry, PathMatchFlags::NONE), Ok(true));
        assert_eq!(
            pathmatch_entry(b"*", &entry, PathMatchFlags::NONE),
            Ok(false)
        );

        // Raw non-UTF-8 MBS bytes are preserved verbatim without lossy conversion.
        entry.set_pathname_bytes(b"dir/\xfffile");
        assert_eq!(
            pathmatch_entry(b"dir/\xff*", &entry, PathMatchFlags::NONE),
            Ok(true)
        );
        assert_eq!(
            pathmatch_entry(b"dir/\xfe*", &entry, PathMatchFlags::NONE),
            Ok(false)
        );
    }
}
