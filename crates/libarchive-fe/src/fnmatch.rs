//! POSIX `fnmatch` filename globbing.
//!
//! Mirrors `libarchive_fe/lafe_fnmatch.h` and `libarchive_fe/lafe_fnmatch.c`
//! (POSIX 1003.2-1992 section B.6 with `FNM_LEADING_DIR` and `FNM_CASEFOLD`
//! extensions).
//!
//! Matching uses single-checkpoint backtracking for `*` wildcards, guaranteeing
//! `O(pattern.len() * string.len())` worst-case time with zero recursion and
//! zero heap allocations.

/// Return code indicating that the pattern did not match.
pub const FNM_NOMATCH: i32 = 1;
/// Reserved return code matching POSIX/BSD `FNM_NOSYS`.
pub const FNM_NOSYS: i32 = -1;

/// Disable backslash escaping.
pub const FNM_NOESCAPE: u32 = 0x01;
/// Slash in string must only be matched by a literal slash in pattern.
pub const FNM_PATHNAME: u32 = 0x02;
/// Leading period in string must be matched explicitly by a period in pattern.
pub const FNM_PERIOD: u32 = 0x04;
/// Ignore a trailing `/<tail>` after a match.
pub const FNM_LEADING_DIR: u32 = 0x08;
/// Case-insensitive matching.
pub const FNM_CASEFOLD: u32 = 0x10;
/// Alias for [`FNM_CASEFOLD`].
pub const FNM_IGNORECASE: u32 = FNM_CASEFOLD;
/// Alias for [`FNM_PATHNAME`].
pub const FNM_FILE_NAME: u32 = FNM_PATHNAME;

/// Decoded unit from a byte slice: either a valid UTF-8 scalar value or a
/// single raw non-UTF-8 byte (kept disjoint from Unicode scalar values so
/// arbitrary non-UTF-8 Unix filenames can still be matched faithfully).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Char(char),
    RawByte(u8),
}

/// Decode the next UTF-8 character or raw byte from `bytes`.
fn next_token(bytes: &[u8]) -> Option<(Token, usize)> {
    let &first = bytes.first()?;
    if first < 0x80 {
        return Some((Token::Char(first as char), 1));
    }
    let window = &bytes[..bytes.len().min(4)];
    match std::str::from_utf8(window) {
        Ok(s) => {
            let c = s.chars().next()?;
            Some((Token::Char(c), c.len_utf8()))
        }
        Err(err) => {
            let valid = err.valid_up_to();
            if valid > 0 {
                if let Ok(s) = std::str::from_utf8(&window[..valid]) {
                    if let Some(c) = s.chars().next() {
                        return Some((Token::Char(c), c.len_utf8()));
                    }
                }
            }
            Some((Token::RawByte(first), 1))
        }
    }
}

/// Fold `tok` to lowercase when [`FNM_CASEFOLD`] is enabled.
#[inline]
fn fold_token(tok: Token, flags: u32) -> Token {
    if (flags & FNM_CASEFOLD) == 0 {
        return tok;
    }
    match tok {
        Token::Char(c) => {
            if c.is_ascii() {
                Token::Char(c.to_ascii_lowercase())
            } else {
                Token::Char(c.to_lowercase().next().unwrap_or(c))
            }
        }
        Token::RawByte(b) => Token::RawByte(b),
    }
}

/// Return `true` if `sc` is a leading `.` that wildcards must not match when
/// [`FNM_PERIOD`] is set.
#[inline]
fn is_leading_period(string: &[u8], s_idx: usize, sc: Token, flags: u32) -> bool {
    (flags & FNM_PERIOD) != 0
        && sc == Token::Char('.')
        && (s_idx == 0 || ((flags & FNM_PATHNAME) != 0 && string[s_idx - 1] == b'/'))
}

enum RangeOutcome {
    Match(usize),
    NoMatch,
    Error,
}

/// Match a POSIX character class name (inside `[:name:]`) against `test`.
fn match_posix_class(name: &[u8], test: Token, flags: u32) -> Option<bool> {
    let ch = match test {
        Token::Char(c) => Some(c),
        Token::RawByte(_) => None,
    };
    let casefold = (flags & FNM_CASEFOLD) != 0;
    let matched = match name {
        b"alnum" => ch.is_some_and(|c| c.is_ascii_alphanumeric()),
        b"alpha" => ch.is_some_and(|c| c.is_ascii_alphabetic()),
        b"blank" => matches!(ch, Some(' ' | '\t')),
        b"cntrl" => ch.is_some_and(|c| c.is_ascii_control()),
        b"digit" => ch.is_some_and(|c| c.is_ascii_digit()),
        b"graph" => ch.is_some_and(|c| c.is_ascii_graphic()),
        b"lower" => {
            ch.is_some_and(|c| c.is_ascii_lowercase() || (casefold && c.is_ascii_uppercase()))
        }
        b"print" => ch.is_some_and(|c| c.is_ascii_graphic() || c == ' '),
        b"punct" => ch.is_some_and(|c| c.is_ascii_punctuation()),
        b"space" => ch.is_some_and(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')),
        b"upper" => {
            ch.is_some_and(|c| c.is_ascii_uppercase() || (casefold && c.is_ascii_lowercase()))
        }
        b"xdigit" => ch.is_some_and(|c| c.is_ascii_hexdigit()),
        _ => return None,
    };
    Some(matched)
}

/// Evaluate a `[...]` bracket expression starting at `pat_idx` (immediately
/// after the opening `[`).
fn rangematch(pattern: &[u8], mut pat_idx: usize, test: Token, flags: u32) -> RangeOutcome {
    let negate = matches!(pattern.get(pat_idx), Some(b'!' | b'^'));
    if negate {
        pat_idx += 1;
    }

    let folded_test = fold_token(test, flags);
    let orig_idx = pat_idx;
    let mut ok = false;

    loop {
        let Some(&b) = pattern.get(pat_idx) else {
            return RangeOutcome::Error;
        };
        // A leading ']' right after '[' (or '[!' / '[^') is a literal member.
        if b == b']' && pat_idx > orig_idx {
            pat_idx += 1;
            break;
        }
        if b == b'/' && (flags & FNM_PATHNAME) != 0 {
            return RangeOutcome::NoMatch;
        }

        // POSIX character class: [:class:]
        if b == b'[' && pattern.get(pat_idx + 1) == Some(&b':') {
            if let Some(rel_end) = pattern[pat_idx + 2..].windows(2).position(|w| w == b":]") {
                let class_name = &pattern[pat_idx + 2..pat_idx + 2 + rel_end];
                if let Some(class_matched) = match_posix_class(class_name, test, flags) {
                    if class_matched {
                        ok = true;
                    }
                    pat_idx += 2 + rel_end + 2;
                    continue;
                }
            }
        }

        if b == b'\\' && (flags & FNM_NOESCAPE) == 0 {
            pat_idx += 1;
            if pat_idx >= pattern.len() {
                return RangeOutcome::Error;
            }
        }

        let Some((s1_raw, len1)) = next_token(&pattern[pat_idx..]) else {
            return RangeOutcome::Error;
        };
        pat_idx += len1;
        let s1 = fold_token(s1_raw, flags);

        if pattern.get(pat_idx) == Some(&b'-')
            && pattern.get(pat_idx + 1).is_some()
            && pattern.get(pat_idx + 1) != Some(&b']')
        {
            pat_idx += 1; // consume '-'
            if pattern.get(pat_idx) == Some(&b'\\') && (flags & FNM_NOESCAPE) == 0 {
                pat_idx += 1;
                if pat_idx >= pattern.len() {
                    return RangeOutcome::Error;
                }
            }
            let Some((s2_raw, len2)) = next_token(&pattern[pat_idx..]) else {
                return RangeOutcome::Error;
            };
            pat_idx += len2;
            let s2 = fold_token(s2_raw, flags);

            if s1 <= folded_test && folded_test <= s2 {
                ok = true;
            }
        } else if s1 == folded_test {
            ok = true;
        }
    }

    if ok == negate {
        RangeOutcome::NoMatch
    } else {
        RangeOutcome::Match(pat_idx)
    }
}

/// Attempt to backtrack to the most recent `*` checkpoint and have it consume
/// one additional character/byte.
#[inline]
fn backtrack(
    bt: &mut Option<(usize, usize)>,
    p_idx: &mut usize,
    s_idx: &mut usize,
    string: &[u8],
    flags: u32,
) -> bool {
    let Some((bt_p, bt_s)) = *bt else {
        return false;
    };
    let Some((sc, sclen)) = next_token(&string[bt_s..]) else {
        return false;
    };
    if sc == Token::Char('/') && (flags & FNM_PATHNAME) != 0 {
        return false;
    }
    let next_bt_s = bt_s + sclen;
    *bt = Some((bt_p, next_bt_s));
    *p_idx = bt_p;
    *s_idx = next_bt_s;
    true
}

/// Match `string` against glob `pattern` with `flags` (byte-slice variant).
///
/// Returns `true` on match and `false` on mismatch.
pub fn fnmatch_bytes(pattern: &[u8], string: &[u8], flags: u32) -> bool {
    let mut p_idx: usize = 0;
    let mut s_idx: usize = 0;
    let mut bt: Option<(usize, usize)> = None;

    loop {
        let pat_tok = next_token(&pattern[p_idx..]);
        let str_tok = next_token(&string[s_idx..]);

        let Some((mut pc, pclen)) = pat_tok else {
            match str_tok {
                None => return true,
                Some((Token::Char('/'), _)) if (flags & FNM_LEADING_DIR) != 0 => return true,
                _ => {
                    if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                        return false;
                    }
                    continue;
                }
            }
        };
        p_idx += pclen;

        match pc {
            Token::Char('?') => {
                let Some((sc, sclen)) = str_tok else {
                    return false;
                };
                if (sc == Token::Char('/') && (flags & FNM_PATHNAME) != 0)
                    || is_leading_period(string, s_idx, sc, flags)
                {
                    if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                        return false;
                    }
                    continue;
                }
                s_idx += sclen;
            }
            Token::Char('*') => {
                // Collapse consecutive stars.
                while p_idx < pattern.len() && pattern[p_idx] == b'*' {
                    p_idx += 1;
                }

                if let Some((sc, _)) = str_tok {
                    if is_leading_period(string, s_idx, sc, flags) {
                        if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                            return false;
                        }
                        continue;
                    }
                }

                // Optimize for '*' at end of pattern or immediately before '/'.
                if p_idx >= pattern.len() {
                    if (flags & FNM_PATHNAME) != 0 {
                        return (flags & FNM_LEADING_DIR) != 0 || !string[s_idx..].contains(&b'/');
                    }
                    return true;
                } else if pattern[p_idx] == b'/' && (flags & FNM_PATHNAME) != 0 {
                    match string[s_idx..].iter().position(|&b| b == b'/') {
                        Some(rel) => {
                            s_idx += rel;
                            bt = None;
                            continue;
                        }
                        None => return false,
                    }
                }

                // First try matching zero characters for '*'. Any earlier '*'
                // can be forgotten since we are already past it.
                bt = Some((p_idx, s_idx));
            }
            Token::Char('[') => {
                let Some((sc, sclen)) = str_tok else {
                    return false;
                };
                if (sc == Token::Char('/') && (flags & FNM_PATHNAME) != 0)
                    || is_leading_period(string, s_idx, sc, flags)
                {
                    if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                        return false;
                    }
                    continue;
                }

                match rangematch(pattern, p_idx, sc, flags) {
                    RangeOutcome::Match(new_p_idx) => {
                        p_idx = new_p_idx;
                        s_idx += sclen;
                    }
                    RangeOutcome::NoMatch => {
                        if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                            return false;
                        }
                    }
                    RangeOutcome::Error => {
                        // Malformed bracket expression: match '[' literally.
                        if fold_token(pc, flags) == fold_token(sc, flags) {
                            s_idx += sclen;
                        } else if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                            return false;
                        }
                    }
                }
            }
            _ => {
                if pc == Token::Char('\\') && (flags & FNM_NOESCAPE) == 0 {
                    let Some((escaped, elen)) = next_token(&pattern[p_idx..]) else {
                        return false;
                    };
                    p_idx += elen;
                    pc = escaped;
                }

                match str_tok {
                    Some((sc, sclen)) if fold_token(pc, flags) == fold_token(sc, flags) => {
                        s_idx += sclen;
                    }
                    _ => {
                        if !backtrack(&mut bt, &mut p_idx, &mut s_idx, string, flags) {
                            return false;
                        }
                    }
                }
            }
        }
    }
}

/// Match `string` against glob `pattern` with `flags`.
///
/// Returns `true` on match and `false` on mismatch.
pub fn fnmatch(pattern: &str, string: &str, flags: u32) -> bool {
    fnmatch_bytes(pattern.as_bytes(), string.as_bytes(), flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_empty_patterns() {
        assert!(fnmatch("", "", 0));
        assert!(!fnmatch("", "a", 0));
        assert!(!fnmatch("a", "", 0));
        assert!(fnmatch("hello.txt", "hello.txt", 0));
        assert!(!fnmatch("hello.txt", "hello.tx", 0));
        assert!(!fnmatch("hello.txt", "hello.txt2", 0));
    }

    #[test]
    fn star_and_question_wildcards() {
        assert!(fnmatch("*", "", 0));
        assert!(fnmatch("*", "anything/at/all", 0));
        assert!(fnmatch("***", "abc", 0));
        assert!(fnmatch("*.tar.gz", "archive.tar.gz", 0));
        assert!(!fnmatch("*.tar.gz", "archive.tar.bz2", 0));
        assert!(fnmatch("a*b*c", "axxxbyyyc", 0));
        assert!(fnmatch("a*b*c", "abc", 0));
        assert!(!fnmatch("a*b*c", "ab", 0));
        assert!(fnmatch("a?c", "abc", 0));
        assert!(!fnmatch("a?c", "ac", 0));
        assert!(!fnmatch("a?c", "abbc", 0));
        assert!(fnmatch("*a", "baa", 0));
        assert!(fnmatch("*a*a", "ababa", 0));
    }

    #[test]
    fn pathname_flag_restricts_slashes() {
        assert!(fnmatch("*", "a/b", 0));
        assert!(!fnmatch("*", "a/b", FNM_PATHNAME));
        assert!(fnmatch("*/*", "a/b", FNM_PATHNAME));
        assert!(!fnmatch("*/*", "a/b/c", FNM_PATHNAME));
        assert!(fnmatch("a?b", "a/b", 0));
        assert!(!fnmatch("a?b", "a/b", FNM_PATHNAME));
        assert!(!fnmatch("a[/]b", "a/b", FNM_PATHNAME));
        assert!(!fnmatch("a[!x]b", "a/b", FNM_PATHNAME));
        assert!(fnmatch("a/*/c", "a/b/c", FNM_PATHNAME));
        assert!(!fnmatch("a/*/c", "a/b/d/c", FNM_PATHNAME));
        assert!(fnmatch("a/*b*/c", "a/xxbxx/c", FNM_PATHNAME));
        assert!(!fnmatch("a/*b*/c", "a/xx/bxx/c", FNM_PATHNAME));
    }

    #[test]
    fn leading_dir_flag() {
        assert!(fnmatch("foo", "foo", FNM_LEADING_DIR));
        assert!(fnmatch("foo", "foo/bar", FNM_LEADING_DIR));
        assert!(fnmatch("foo", "foo/bar/baz", FNM_LEADING_DIR));
        assert!(!fnmatch("foo", "foobar", FNM_LEADING_DIR));
        assert!(!fnmatch("foo/", "foo/bar", FNM_LEADING_DIR));
        assert!(fnmatch(
            "foo*",
            "foo/bar/baz",
            FNM_PATHNAME | FNM_LEADING_DIR
        ));
        assert!(fnmatch("*.d", "conf.d/01.conf", FNM_LEADING_DIR));
        assert!(fnmatch("a/b*", "a/bc/d/e", FNM_PATHNAME | FNM_LEADING_DIR));
        assert!(!fnmatch("a/b*", "x/bc/d/e", FNM_PATHNAME | FNM_LEADING_DIR));
    }

    #[test]
    fn period_flag() {
        assert!(!fnmatch("*", ".hidden", FNM_PERIOD));
        assert!(!fnmatch("?hidden", ".hidden", FNM_PERIOD));
        assert!(!fnmatch("[.]hidden", ".hidden", FNM_PERIOD));
        assert!(fnmatch(".*", ".hidden", FNM_PERIOD));
        assert!(fnmatch("*.txt", "foo.txt", FNM_PERIOD));

        // Combined with FNM_PATHNAME, '.' after '/' is also a leading period.
        assert!(!fnmatch("a/*", "a/.hidden", FNM_PATHNAME | FNM_PERIOD));
        assert!(!fnmatch("a/?*", "a/.hidden", FNM_PATHNAME | FNM_PERIOD));
        assert!(!fnmatch("a/[.]*", "a/.hidden", FNM_PATHNAME | FNM_PERIOD));
        assert!(fnmatch("a/.*", "a/.hidden", FNM_PATHNAME | FNM_PERIOD));
        // Without FNM_PATHNAME, '/' does not start a new period context.
        assert!(fnmatch("a/*", "a/.hidden", FNM_PERIOD));
    }

    #[test]
    fn casefold_flag() {
        assert!(!fnmatch("*.TXT", "readme.txt", 0));
        assert!(fnmatch("*.TXT", "readme.txt", FNM_CASEFOLD));
        assert!(fnmatch("README.*", "readme.MD", FNM_IGNORECASE));
        assert!(fnmatch("[a-z]*", "Hello", FNM_CASEFOLD));
        assert!(fnmatch("[A-Z]*", "hello", FNM_CASEFOLD));
        assert!(fnmatch("[!a-c]", "D", FNM_CASEFOLD));
        assert!(!fnmatch("[!a-c]", "B", FNM_CASEFOLD));
        assert!(fnmatch("\\A", "a", FNM_CASEFOLD));
    }

    #[test]
    fn escaping_and_noescape() {
        assert!(fnmatch(r"\*", "*", 0));
        assert!(!fnmatch(r"\*", "abc", 0));
        assert!(fnmatch(r"\?", "?", 0));
        assert!(!fnmatch(r"\?", "a", 0));
        assert!(fnmatch(r"\[a]", "[a]", 0));
        assert!(!fnmatch(r"\[a]", "a", 0));
        assert!(fnmatch(r"\\", r"\", 0));
        // Trailing lone backslash fails when escaping is active.
        assert!(!fnmatch(r"\", r"\", 0));
        assert!(!fnmatch(r"foo\", r"foo\", 0));

        // With FNM_NOESCAPE, backslashes are matched literally.
        assert!(fnmatch(r"\", r"\", FNM_NOESCAPE));
        assert!(fnmatch(r"\*", r"\abc", FNM_NOESCAPE));
        assert!(!fnmatch(r"\*", "*", FNM_NOESCAPE));
    }

    #[test]
    fn bracket_expressions_ranges_negation_and_classes() {
        // Inclusive range endpoints (including start and end of range).
        assert!(fnmatch("[a-z]", "a", 0));
        assert!(fnmatch("[a-z]", "m", 0));
        assert!(fnmatch("[a-z]", "z", 0));
        assert!(!fnmatch("[a-z]", "A", 0));

        // Negation with '!' and '^'.
        assert!(!fnmatch("[!0-9]", "5", 0));
        assert!(fnmatch("[!0-9]", "x", 0));
        assert!(!fnmatch("[^0-9]", "0", 0));
        assert!(fnmatch("[^0-9]", "a", 0));

        // Literal ']' at start of bracket expression and literal '-' at edges.
        assert!(fnmatch("[]a]", "]", 0));
        assert!(fnmatch("[]a]", "a", 0));
        assert!(!fnmatch("[!]]", "]", 0));
        assert!(fnmatch("[!]]", "x", 0));
        assert!(fnmatch("[-a]", "-", 0));
        assert!(fnmatch("[a-]", "-", 0));
        assert!(fnmatch("[a-]", "a", 0));

        // Unclosed bracket falls back to literal '['.
        assert!(fnmatch("[abc", "[abc", 0));
        assert!(!fnmatch("[abc", "a", 0));

        // Escaped characters inside bracket expression.
        assert!(fnmatch(r"[\]]", "]", 0));
        assert!(fnmatch(r"[a\-z]", "-", 0));
        assert!(!fnmatch(r"[a\-z]", "m", 0));

        // POSIX character classes.
        assert!(fnmatch("[[:digit:]]", "7", 0));
        assert!(!fnmatch("[[:digit:]]", "a", 0));
        assert!(fnmatch("[[:alpha:]]", "Z", 0));
        assert!(fnmatch("[![:digit:]]", "x", 0));
        assert!(!fnmatch("[![:digit:]]", "3", 0));
        assert!(fnmatch("[[:upper:]]", "a", FNM_CASEFOLD));
        assert!(fnmatch("[[:xdigit:]][[:xdigit:]]", "fA", 0));
    }

    #[test]
    fn utf8_and_raw_non_utf8_bytes() {
        // '?' matches a full multi-byte UTF-8 character, not a single byte.
        assert!(fnmatch("a?c", "aé c".trim().replace(' ', "").as_str(), 0));
        assert!(fnmatch("a?c", "a\u{00e9}c", 0));
        assert!(fnmatch("?", "🦀", 0));
        assert!(!fnmatch("??", "🦀", 0));
        assert!(fnmatch("CAFÉ", "café", FNM_CASEFOLD));

        // Non-UTF-8 raw bytes work cleanly via fnmatch_bytes.
        assert!(fnmatch_bytes(b"foo\xff*", b"foo\xffbar", 0));
        assert!(!fnmatch_bytes(b"foo\xfe*", b"foo\xffbar", 0));
        assert!(fnmatch_bytes(b"foo?bar", b"foo\xffbar", 0));
        assert!(fnmatch_bytes(b"foo[!a-z]bar", b"foo\xffbar", 0));
        assert!(!fnmatch_bytes(b"foo[a-z]bar", b"foo\xffbar", 0));
    }

    #[test]
    fn pathological_many_stars_completes_quickly() {
        let pat = "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(!fnmatch(pat, s, 0));
    }
}
