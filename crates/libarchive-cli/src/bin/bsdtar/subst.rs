//! Pathname regex substitution (`-s /old/new/[flags]`).
//!
//! Mirrors `tar/subst.c` in 100% safe Rust using POSIX Basic Regular
//! Expressions (BRE) translated to linear-time `regex::bytes::Regex`, with
//! strict output-length and iteration bounds preventing CVE-2025-60753
//! exponential expansion attacks.

use std::io::{self, Write};

use regex::bytes::RegexBuilder;

use crate::config::Bsdtar;

/// Hard upper bound on a single substituted pathname/link target (64 KiB).
///
/// Prevents CVE-2025-60753 exponential memory blowup from chained `-s` rules
/// (such as repeated `-s '/a/aa/gb'` or `-s '/.*/~~~~/b'`).
pub const MAX_SUBST_OUTPUT_LEN: usize = 64 * 1024;

/// Maximum total regex match iterations across all rules for a single
/// [`apply_substitution`] call, preventing CPU exhaustion on pathological
/// global/chained rules.
pub const MAX_SUBST_MATCH_STEPS: usize = 65_536;

/// Maximum number of `-s` rules allowed on a single `bsdtar` invocation.
pub const MAX_SUBST_RULES: usize = 4_096;

/// Upper bound on POSIX BRE `\{m,n\}` repetition counts.
const MAX_BRE_REPEAT: u32 = 1_000;

/// Compiled regex NFA/DFA size cap passed to `regex::bytes::RegexBuilder`.
const MAX_REGEX_SIZE: usize = 2 * 1024 * 1024;

/// Supported POSIX character class names inside bracket expressions.
const POSIX_CHAR_CLASSES: &[&str] = &[
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

/// A single compiled `-s /old/new/[flags]` substitution rule.
#[derive(Debug)]
struct SubstRule {
    /// Compiled Unicode-aware byte regex (used for valid UTF-8 inputs).
    re_utf8: regex::bytes::Regex,
    /// Optional raw-byte regex (used for non-UTF-8 byte inputs when the
    /// pattern contains only ASCII/byte-compatible constructs).
    re_bytes: Option<regex::bytes::Regex>,
    /// Number of parenthesized capturing subexpressions (`re_nsub`).
    nsub: usize,
    /// Unescaped replacement template (with `\~`, `\\`, `\1`..`\9` intact).
    replacement: Vec<u8>,
    /// `g`/`G`: replace all non-overlapping matches.
    global: bool,
    /// `p`/`P`: print `"original >> result\n"` to stderr on match.
    print: bool,
    /// `r`/`R`: apply to regular entry pathnames (default `true`).
    regular: bool,
    /// `s`/`S`: apply to symlink targets (default `true`).
    symlink: bool,
    /// `h`/`H`: apply to hardlink targets (default `true`).
    hardlink: bool,
    /// `b`/`B`: restart matching from the beginning of the rewritten string.
    from_begin: bool,
}

/// Compiled `-s` substitution rules attached to [`Bsdtar`].
#[derive(Debug, Default)]
pub struct Substitution {
    rules: Vec<SubstRule>,
}

/// Return `true` if the delimiter at `delim_pos` inside `text[start..]` is
/// preceded by an odd number of backslashes (matching `is_escaped()` in
/// `tar/subst.c`).
fn is_escaped(text: &str, start: usize, delim_pos: usize, delim: char) -> bool {
    if delim == '\\' {
        return false;
    }
    let bytes = text.as_bytes();
    let mut pos = delim_pos;
    let mut escaped = false;
    while pos > start && bytes[pos - 1] == b'\\' {
        pos -= 1;
        escaped = !escaped;
    }
    escaped
}

/// Translate a POSIX Basic Regular Expression (BRE, `REG_BASIC`) into a
/// Rust `regex` syntax pattern.
fn translate_bre_to_regex(pattern: &str) -> Result<String, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(pattern.len().saturating_add(16));
    let mut idx = 0usize;
    let mut at_start = true;
    let mut after_caret_at_start = false;
    let mut open_groups = 0usize;

    while idx < len {
        let ch = chars[idx];
        match ch {
            '^' => {
                if at_start {
                    out.push('^');
                    at_start = false;
                    after_caret_at_start = true;
                } else {
                    out.push_str("\\^");
                    at_start = false;
                    after_caret_at_start = false;
                }
                idx += 1;
            }
            '$' => {
                let at_end = idx + 1 == len
                    || (idx + 2 < len && chars[idx + 1] == '\\' && chars[idx + 2] == ')');
                if at_end {
                    out.push('$');
                } else {
                    out.push_str("\\$");
                }
                at_start = false;
                after_caret_at_start = false;
                idx += 1;
            }
            '*' => {
                if at_start || after_caret_at_start {
                    out.push_str("\\*");
                } else {
                    out.push('*');
                }
                at_start = false;
                after_caret_at_start = false;
                idx += 1;
            }
            '.' => {
                out.push('.');
                at_start = false;
                after_caret_at_start = false;
                idx += 1;
            }
            '[' => {
                translate_bre_bracket(&chars, &mut idx, &mut out)?;
                at_start = false;
                after_caret_at_start = false;
            }
            // Ordinary characters in POSIX BRE that are metacharacters in Rust regex.
            '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                out.push('\\');
                out.push(ch);
                at_start = false;
                after_caret_at_start = false;
                idx += 1;
            }
            '\\' => {
                idx += 1;
                if idx >= len {
                    return Err("trailing backslash".to_owned());
                }
                let next = chars[idx];
                match next {
                    '(' => {
                        out.push('(');
                        open_groups = open_groups
                            .checked_add(1)
                            .ok_or_else(|| "too many capturing groups".to_owned())?;
                        at_start = true;
                        after_caret_at_start = false;
                        idx += 1;
                    }
                    ')' => {
                        if open_groups == 0 {
                            return Err("unmatched '\\)'".to_owned());
                        }
                        open_groups -= 1;
                        out.push(')');
                        at_start = false;
                        after_caret_at_start = false;
                        idx += 1;
                    }
                    '{' => {
                        if at_start || after_caret_at_start {
                            return Err("repetition-operator operand invalid".to_owned());
                        }
                        idx += 1;
                        translate_bre_interval(&chars, &mut idx, &mut out)?;
                        at_start = false;
                        after_caret_at_start = false;
                    }
                    '1'..='9' => {
                        return Err("backreferences in pattern are not supported".to_owned());
                    }
                    other => {
                        push_escaped_literal(&mut out, other);
                        at_start = false;
                        after_caret_at_start = false;
                        idx += 1;
                    }
                }
            }
            other => {
                out.push(other);
                at_start = false;
                after_caret_at_start = false;
                idx += 1;
            }
        }
    }

    if open_groups > 0 {
        return Err("unmatched '\\('".to_owned());
    }

    Ok(out)
}

/// Push a single literal character into a Rust `regex` pattern outside `[...]`,
/// escaping any Rust `regex` metacharacters.
fn push_escaped_literal(out: &mut String, ch: char) {
    if matches!(
        ch,
        '\\' | '.'
            | '+'
            | '*'
            | '?'
            | '('
            | ')'
            | '|'
            | '['
            | ']'
            | '{'
            | '}'
            | '^'
            | '$'
            | '#'
            | '&'
            | '-'
            | '~'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

/// Push a single literal character inside a Rust `regex` bracket expression
/// `[...]`, escaping characters that have special meaning to `regex-syntax`
/// (`\`, `[`, `]`, `-`, `^`, `&`, `~`, `|`).
fn push_escaped_bracket_char(out: &mut String, ch: char) {
    if matches!(ch, '\\' | '[' | ']' | '-' | '^' | '&' | '~' | '|') {
        out.push('\\');
    }
    out.push(ch);
}

/// Translate a POSIX BRE bracket expression `[...]` starting at `chars[*idx] == '['`.
fn translate_bre_bracket(chars: &[char], idx: &mut usize, out: &mut String) -> Result<(), String> {
    let len = chars.len();
    out.push('[');
    *idx += 1; // consume '['

    if *idx >= len {
        return Err("unclosed '['".to_owned());
    }

    // Optional negation '^'.
    if chars[*idx] == '^' {
        out.push('^');
        *idx += 1;
        if *idx >= len {
            return Err("unclosed '['".to_owned());
        }
    }

    let mut prev_can_start_range = false;
    let mut in_range = false;

    // A ']' immediately after '[' or '[^' is a literal member of the set.
    if chars[*idx] == ']' {
        out.push_str("\\]");
        *idx += 1;
        prev_can_start_range = true;
    }

    while *idx < len {
        let ch = chars[*idx];

        if ch == ']' {
            if in_range {
                // Should not occur because '-' before ']' is emitted as literal,
                // but guard defensively.
                out.push_str("\\-");
            }
            out.push(']');
            *idx += 1;
            return Ok(());
        }

        // POSIX sub-bracket constructs: [:class:], [.coll.], [=equiv=].
        if ch == '[' && *idx + 1 < len && matches!(chars[*idx + 1], ':' | '.' | '=') {
            let kind = chars[*idx + 1];
            let content_start = *idx + 2;
            let mut close = content_start;
            let mut found_close = false;
            while close + 1 < len {
                if chars[close] == kind && chars[close + 1] == ']' {
                    found_close = true;
                    break;
                }
                close += 1;
            }
            if !found_close {
                return Err("unclosed '['".to_owned());
            }

            if kind == ':' {
                if in_range {
                    return Err("invalid range endpoint".to_owned());
                }
                let class_name: String = chars[content_start..close].iter().collect();
                if !POSIX_CHAR_CLASSES.contains(&class_name.as_str()) {
                    return Err(format!("invalid character class '[:{class_name}:]'"));
                }
                out.push_str("[:");
                out.push_str(&class_name);
                out.push_str(":]");
                prev_can_start_range = false;
            } else {
                // Single-character collating element [.x.] or equivalence [=x=].
                let elem_len = close - content_start;
                if elem_len != 1 {
                    return Err("unsupported collating element".to_owned());
                }
                push_escaped_bracket_char(out, chars[content_start]);
                if in_range {
                    in_range = false;
                    prev_can_start_range = false;
                } else {
                    prev_can_start_range = true;
                }
            }
            *idx = close + 2;
            continue;
        }

        if ch == '-' && !in_range {
            // '-' is a range operator only if preceded by a range-capable atom
            // and not immediately followed by the closing ']'.
            if prev_can_start_range && *idx + 1 < len && chars[*idx + 1] != ']' {
                out.push('-');
                in_range = true;
                prev_can_start_range = false;
            } else {
                out.push_str("\\-");
                prev_can_start_range = true;
            }
            *idx += 1;
            continue;
        }

        push_escaped_bracket_char(out, ch);
        if in_range {
            in_range = false;
            prev_can_start_range = false;
        } else {
            prev_can_start_range = true;
        }
        *idx += 1;
    }

    Err("unclosed '['".to_owned())
}

/// Translate a POSIX BRE bounded interval `\{m\}`, `\{m,\}`, or `\{m,n\}`
/// starting right after `\{`.
fn translate_bre_interval(chars: &[char], idx: &mut usize, out: &mut String) -> Result<(), String> {
    let len = chars.len();
    let start = *idx;
    let mut end = None;
    let mut pos = start;
    while pos + 1 < len {
        if chars[pos] == '\\' && chars[pos + 1] == '}' {
            end = Some(pos);
            break;
        }
        pos += 1;
    }
    let Some(close_pos) = end else {
        return Err("missing '\\}'".to_owned());
    };

    let body: String = chars[start..close_pos].iter().collect();
    *idx = close_pos + 2;

    if body.is_empty() {
        return Err("invalid repetition count(s)".to_owned());
    }

    if let Some((min_str, max_str)) = body.split_once(',') {
        if min_str.is_empty() || !min_str.chars().all(|c| c.is_ascii_digit()) {
            return Err("invalid repetition count(s)".to_owned());
        }
        let min_val: u32 = min_str
            .parse()
            .map_err(|_| "invalid repetition count(s)".to_owned())?;
        if min_val > MAX_BRE_REPEAT {
            return Err("invalid repetition count(s)".to_owned());
        }

        if max_str.is_empty() {
            out.push('{');
            out.push_str(&min_val.to_string());
            out.push_str(",}");
        } else {
            if !max_str.chars().all(|c| c.is_ascii_digit()) {
                return Err("invalid repetition count(s)".to_owned());
            }
            let max_val: u32 = max_str
                .parse()
                .map_err(|_| "invalid repetition count(s)".to_owned())?;
            if max_val > MAX_BRE_REPEAT || min_val > max_val {
                return Err("invalid repetition count(s)".to_owned());
            }
            out.push('{');
            out.push_str(&min_val.to_string());
            out.push(',');
            out.push_str(&max_val.to_string());
            out.push('}');
        }
    } else {
        if !body.chars().all(|c| c.is_ascii_digit()) {
            return Err("invalid repetition count(s)".to_owned());
        }
        let count: u32 = body
            .parse()
            .map_err(|_| "invalid repetition count(s)".to_owned())?;
        if count > MAX_BRE_REPEAT {
            return Err("invalid repetition count(s)".to_owned());
        }
        out.push('{');
        out.push_str(&count.to_string());
        out.push('}');
    }

    Ok(())
}

/// Parse and compile a single `-s /old/new/[flags]` rule string, matching
/// `add_substitution()` in `tar/subst.c`.
fn parse_rule(rule_text: &str) -> Result<SubstRule, String> {
    let mut chars = rule_text.chars();
    let Some(delim) = chars.next() else {
        return Err("Empty replacement string".to_owned());
    };
    let delim_len = delim.len_utf8();

    // Find closing delimiter after pattern (unescaped search, matching strchr in subst.c).
    let rest_after_first = &rule_text[delim_len..];
    let Some(rel_end_pat) = rest_after_first.find(delim) else {
        return Err(format!(
            "Invalid replacement string \"{rule_text}\": missing closing delimiter '{delim}' after pattern"
        ));
    };
    let end_pattern = delim_len + rel_end_pat;
    let raw_pattern = &rule_text[delim_len..end_pattern];

    // Translate POSIX BRE and compile with bounded NFA/DFA sizes.
    let rust_pattern = translate_bre_to_regex(raw_pattern)
        .map_err(|e| format!("Invalid regular expression: {e}"))?;
    let re_utf8 = RegexBuilder::new(&rust_pattern)
        .unicode(true)
        .dot_matches_new_line(true)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .map_err(|e| format!("Invalid regular expression: {e}"))?;
    let re_bytes = RegexBuilder::new(&rust_pattern)
        .unicode(false)
        .dot_matches_new_line(true)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .ok();
    let nsub = re_utf8.captures_len().saturating_sub(1);

    // Find unescaped closing delimiter after replacement string.
    let start_subst = end_pattern + delim_len;
    let mut search_from = start_subst;
    let end_subst = loop {
        let Some(rel) = rule_text[search_from..].find(delim) else {
            return Err(format!(
                "Invalid replacement string \"{rule_text}\": missing closing delimiter '{delim}' after replacement"
            ));
        };
        let candidate = search_from + rel;
        if !is_escaped(rule_text, start_subst, candidate, delim) {
            break candidate;
        }
        search_from = candidate + delim_len;
    };

    // Unescape only escaped delimiters inside the replacement string; keep all
    // other escapes (\~, \1..\9, \\) intact for apply_substitution.
    let subst_slice = &rule_text[start_subst..end_subst];
    let mut replacement = Vec::with_capacity(subst_slice.len());
    if delim == '\\' {
        replacement.extend_from_slice(subst_slice.as_bytes());
    } else {
        let mut iter = subst_slice.chars();
        while let Some(c) = iter.next() {
            if c == '\\' {
                match iter.next() {
                    None => {
                        return Err(format!(
                            "Invalid replacement string \"{rule_text}\": missing closing delimiter '{delim}' after replacement"
                        ));
                    }
                    Some(next) if next == delim => {
                        let mut buf = [0u8; 4];
                        replacement.extend_from_slice(next.encode_utf8(&mut buf).as_bytes());
                    }
                    Some(next) => {
                        replacement.push(b'\\');
                        let mut buf = [0u8; 4];
                        replacement.extend_from_slice(next.encode_utf8(&mut buf).as_bytes());
                    }
                }
            } else {
                let mut buf = [0u8; 4];
                replacement.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }

    // Defaults matching tar/subst.c.
    let mut global = false;
    let mut print = false;
    let mut regular = true;
    let mut symlink = true;
    let mut hardlink = true;
    let mut from_begin = false;

    for flag in rule_text[end_subst + delim_len..].chars() {
        match flag {
            'b' | 'B' => from_begin = true,
            'g' | 'G' => global = true,
            'h' => hardlink = true,
            'H' => hardlink = false,
            'p' | 'P' => print = true,
            'r' => regular = true,
            'R' => regular = false,
            's' => symlink = true,
            'S' => symlink = false,
            other => return Err(format!("Invalid replacement flag {other}")),
        }
    }

    Ok(SubstRule {
        re_utf8,
        re_bytes,
        nsub,
        replacement,
        global,
        print,
        regular,
        symlink,
        hardlink,
        from_begin,
    })
}

/// Register a `-s` substitution rule string on `bsdtar`.
pub fn add_substitution(bsdtar: &mut Bsdtar, rule_text: &str) -> Result<(), String> {
    if let Some(ref subst) = bsdtar.substitution {
        if subst.rules.len() >= MAX_SUBST_RULES {
            return Err("Too many substitution rules".to_owned());
        }
    }
    let rule = parse_rule(rule_text)?;
    let subst = bsdtar
        .substitution
        .get_or_insert_with(Substitution::default);
    subst.rules.push(rule);
    Ok(())
}

/// Append `src` to `dst`, failing cleanly with `Err(())` if the combined length
/// would overflow `usize` or exceed `limit`.
#[inline]
fn append_bounded(dst: &mut Vec<u8>, src: &[u8], limit: usize) -> Result<(), ()> {
    let new_len = dst.len().checked_add(src.len()).ok_or(())?;
    if new_len > limit {
        return Err(());
    }
    dst.extend_from_slice(src);
    Ok(())
}

/// Return the byte length of the first UTF-8 character in `bytes` (or `1` if
/// `bytes` does not start with valid UTF-8).
#[inline]
fn next_step_len(bytes: &[u8], is_utf8: bool) -> usize {
    if is_utf8 {
        if let Ok(s) = std::str::from_utf8(bytes) {
            if let Some(c) = s.chars().next() {
                return c.len_utf8();
            }
        }
    }
    1
}

/// Core implementation of [`apply_substitution`] parameterized over the `p`-flag
/// diagnostic writer for deterministic unit testing.
fn apply_substitution_with_writer<W: Write + ?Sized>(
    bsdtar: &Bsdtar,
    name: &[u8],
    symlink_target: bool,
    hardlink_target: bool,
    err_out: &mut W,
) -> Result<Option<Vec<u8>>, ()> {
    let Some(ref subst) = bsdtar.substitution else {
        return Ok(None);
    };
    if subst.rules.is_empty() {
        return Ok(None);
    }

    let original_path = name;
    let mut result: Vec<u8> = Vec::new();
    let mut buffer: Vec<u8> = Vec::new();
    // Active input slice: either borrows from `original_path` or from `buffer`.
    // We represent it via `(using_buffer, offset)` so `buffer` can be mutated
    // cleanly without self-referential borrows.
    let mut using_buffer = false;
    let mut name_offset = 0usize;

    let mut got_match = false;
    let mut print_match = false;
    let mut total_steps = 0usize;

    for rule in &subst.rules {
        if symlink_target {
            if !rule.symlink {
                continue;
            }
        } else if hardlink_target {
            if !rule.hardlink {
                continue;
            }
        } else if !rule.regular {
            continue;
        }

        if rule.from_begin && got_match {
            let tail = if using_buffer {
                &buffer[name_offset..]
            } else {
                &original_path[name_offset..]
            };
            append_bounded(&mut result, tail, MAX_SUBST_OUTPUT_LEN)?;
            std::mem::swap(&mut buffer, &mut result);
            result.clear();
            using_buffer = true;
            name_offset = 0;
        }

        let mut cur_slice_utf8 = {
            let cur = if using_buffer {
                &buffer[name_offset..]
            } else {
                &original_path[name_offset..]
            };
            std::str::from_utf8(cur).is_ok()
        };

        loop {
            let cur = if using_buffer {
                &buffer[name_offset..]
            } else {
                &original_path[name_offset..]
            };
            let is_end = cur.is_empty();

            let re = if cur_slice_utf8 {
                &rule.re_utf8
            } else {
                rule.re_bytes.as_ref().unwrap_or(&rule.re_utf8)
            };

            let Some(caps) = re.captures(cur) else {
                break;
            };
            let Some(m0) = caps.get(0) else {
                break;
            };

            total_steps = total_steps.checked_add(1).ok_or(())?;
            if total_steps > MAX_SUBST_MATCH_STEPS {
                return Err(());
            }

            got_match = true;
            print_match |= rule.print;

            // Prefix before the match.
            append_bounded(&mut result, &cur[..m0.start()], MAX_SUBST_OUTPUT_LEN)?;

            // Expand replacement template (~, \~, \\, \1..\9).
            let rep = &rule.replacement;
            let mut i = 0usize;
            let mut j = 0usize;
            while i < rep.len() {
                if rep[i] == b'~' {
                    append_bounded(&mut result, &rep[j..i], MAX_SUBST_OUTPUT_LEN)?;
                    append_bounded(&mut result, m0.as_bytes(), MAX_SUBST_OUTPUT_LEN)?;
                    j = i + 1;
                    i += 1;
                    continue;
                }
                if rep[i] != b'\\' {
                    i += 1;
                    continue;
                }

                i += 1;
                if i >= rep.len() {
                    break;
                }
                match rep[i] {
                    b'~' | b'\\' => {
                        append_bounded(&mut result, &rep[j..i - 1], MAX_SUBST_OUTPUT_LEN)?;
                        j = i;
                    }
                    b'1'..=b'9' => {
                        append_bounded(&mut result, &rep[j..i - 1], MAX_SUBST_OUTPUT_LEN)?;
                        let group_idx = usize::from(rep[i] - b'0');
                        if group_idx > rule.nsub {
                            return Err(());
                        }
                        if let Some(sub) = caps.get(group_idx) {
                            append_bounded(&mut result, sub.as_bytes(), MAX_SUBST_OUTPUT_LEN)?;
                        }
                        j = i + 1;
                    }
                    _ => {
                        // Leave unknown \x sequence intact (matches tar/subst.c default case).
                    }
                }
                i += 1;
            }
            append_bounded(&mut result, &rep[j..], MAX_SUBST_OUTPUT_LEN)?;

            if m0.end() > 0 {
                name_offset = name_offset.checked_add(m0.end()).ok_or(())?;
            } else if !is_end {
                // Zero-length match on non-empty remaining input: copy one
                // character/byte to output and advance past it so global matching
                // makes progress.
                let step = next_step_len(cur, cur_slice_utf8);
                append_bounded(&mut result, &cur[..step], MAX_SUBST_OUTPUT_LEN)?;
                name_offset = name_offset.checked_add(step).ok_or(())?;
            }

            if !(rule.global && !is_end) {
                break;
            }

            if !cur_slice_utf8 {
                let next_cur = if using_buffer {
                    &buffer[name_offset..]
                } else {
                    &original_path[name_offset..]
                };
                cur_slice_utf8 = std::str::from_utf8(next_cur).is_ok();
            }
        }
    }

    if !got_match {
        return Ok(None);
    }

    let tail = if using_buffer {
        &buffer[name_offset..]
    } else {
        &original_path[name_offset..]
    };
    append_bounded(&mut result, tail, MAX_SUBST_OUTPUT_LEN)?;

    if print_match {
        let _ = err_out.write_all(original_path);
        let _ = err_out.write_all(b" >> ");
        let _ = err_out.write_all(&result);
        let _ = err_out.write_all(b"\n");
    }

    Ok(Some(result))
}

/// Apply registered `-s` substitution rules to `name`.
///
/// Returns:
/// - `Ok(Some(new_bytes))` when at least one rule matched,
/// - `Ok(None)` when no rule matched,
/// - `Err(())` when an invalid backreference or expansion-limit violation
///   occurs (mirroring `-1` in `tar/subst.c`).
#[allow(dead_code)] // Called by util::edit_pathname.
pub fn apply_substitution(
    bsdtar: &Bsdtar,
    name: &[u8],
    symlink_target: bool,
    hardlink_target: bool,
) -> Result<Option<Vec<u8>>, ()> {
    let mut stderr = io::stderr();
    apply_substitution_with_writer(bsdtar, name, symlink_target, hardlink_target, &mut stderr)
}

/// Release any compiled substitution rules stored on `bsdtar`.
pub fn cleanup_substitution(bsdtar: &mut Bsdtar) {
    bsdtar.substitution = None;
}

#[cfg(test)]
mod tests {
    use libarchive_pure::compat::{ArchiveEntry, LocalTimeZone, AE_IFLNK, AE_IFREG};

    use super::*;
    use crate::util::edit_pathname;

    fn mk_bsdtar() -> Bsdtar {
        Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false)
    }

    fn apply_str(bsdtar: &Bsdtar, input: &str) -> Result<Option<String>, ()> {
        let mut sink = Vec::new();
        apply_substitution_with_writer(bsdtar, input.as_bytes(), false, false, &mut sink)
            .map(|opt| opt.map(|b| String::from_utf8(b).expect("valid utf-8")))
    }

    #[test]
    fn no_rules_returns_none() {
        let bsdtar = mk_bsdtar();
        assert_eq!(apply_str(&bsdtar, "foo/bar"), Ok(None));
    }

    #[test]
    fn parse_errors_match_subst_c_diagnostics() {
        let mut bsdtar = mk_bsdtar();

        assert_eq!(
            add_substitution(&mut bsdtar, ""),
            Err("Empty replacement string".to_owned())
        );
        assert_eq!(
            add_substitution(&mut bsdtar, "/foo"),
            Err(
                "Invalid replacement string \"/foo\": missing closing delimiter '/' after pattern"
                    .to_owned()
            )
        );
        assert_eq!(
            add_substitution(&mut bsdtar, "/foo/bar"),
            Err("Invalid replacement string \"/foo/bar\": missing closing delimiter '/' after replacement".to_owned())
        );
        assert_eq!(
            add_substitution(&mut bsdtar, "/foo/bar\\/"),
            Err("Invalid replacement string \"/foo/bar\\/\": missing closing delimiter '/' after replacement".to_owned())
        );
        assert_eq!(
            add_substitution(&mut bsdtar, "/foo/bar/z"),
            Err("Invalid replacement flag z".to_owned())
        );
        assert!(add_substitution(&mut bsdtar, "/\\(unclosed/bar/")
            .unwrap_err()
            .starts_with("Invalid regular expression:"));
        assert!(add_substitution(&mut bsdtar, "/[unclosed/bar/")
            .unwrap_err()
            .starts_with("Invalid regular expression:"));
        assert!(add_substitution(&mut bsdtar, "/a\\{5,2\\}/bar/")
            .unwrap_err()
            .starts_with("Invalid regular expression:"));
        assert!(add_substitution(&mut bsdtar, "/a\\{1,100000\\}/bar/")
            .unwrap_err()
            .starts_with("Invalid regular expression:"));

        // Failed parses must not leave partial rules attached.
        assert!(bsdtar.substitution.is_none());
    }

    #[test]
    fn basic_replacement_and_custom_delimiters() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/foo/bar/").unwrap();
        assert_eq!(
            apply_str(&bsdtar, "foo/foo"),
            Ok(Some("bar/foo".to_owned()))
        );
        assert_eq!(apply_str(&bsdtar, "baz"), Ok(None));

        // Alternate delimiter '#' with slashes inside pattern/replacement.
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "#^a/b/#x/y/#").unwrap();
        assert_eq!(
            apply_str(&bsdtar2, "a/b/file.txt"),
            Ok(Some("x/y/file.txt".to_owned()))
        );

        // Backslash as delimiter (no escaping of backslash inside replacement).
        let mut bsdtar3 = mk_bsdtar();
        add_substitution(&mut bsdtar3, "\\foo\\bar\\").unwrap();
        assert_eq!(apply_str(&bsdtar3, "foo"), Ok(Some("bar".to_owned())));
    }

    #[test]
    fn escaped_delimiters_tilde_and_backslashes_in_replacement() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/foo/a\\/b/").unwrap();
        assert_eq!(apply_str(&bsdtar, "foo"), Ok(Some("a/b".to_owned())));

        // \\\/ in replacement -> literal '\' followed by '/'
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "/foo/a\\\\\\/b/").unwrap();
        assert_eq!(apply_str(&bsdtar2, "foo"), Ok(Some("a\\/b".to_owned())));

        // Trailing \\ before closing delimiter -> literal '\'
        let mut bsdtar3 = mk_bsdtar();
        add_substitution(&mut bsdtar3, "/foo/bar\\\\/").unwrap();
        assert_eq!(apply_str(&bsdtar3, "foo"), Ok(Some("bar\\".to_owned())));

        // ~ (whole match), \~ (literal ~), \\~ (literal \ + whole match), \\\~ (literal \~)
        let mut bsdtar4 = mk_bsdtar();
        add_substitution(&mut bsdtar4, "/foo/[~][\\~][\\\\~][\\\\\\~]/").unwrap();
        assert_eq!(
            apply_str(&bsdtar4, "foo"),
            Ok(Some("[foo][~][\\foo][\\~]".to_owned()))
        );

        // Unknown escape \x is preserved literally (including \0).
        let mut bsdtar5 = mk_bsdtar();
        add_substitution(&mut bsdtar5, "/foo/\\0\\x/").unwrap();
        assert_eq!(apply_str(&bsdtar5, "foo"), Ok(Some("\\0\\x".to_owned())));
    }

    #[test]
    fn bre_syntax_groups_intervals_brackets_and_literals() {
        // BRE capturing groups \(...\) and backreferences \1..\9.
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/\\([a-z]*\\)_\\([0-9]\\{2,3\\}\\)/\\2-\\1/").unwrap();
        assert_eq!(
            apply_str(&bsdtar, "item_42.txt"),
            Ok(Some("42-item.txt".to_owned()))
        );
        assert_eq!(apply_str(&bsdtar, "item_4.txt"), Ok(None));

        // Literal (, ), {, }, +, ?, | in BRE (not operators!).
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "/a(b)+c?d|e{2}/OK/").unwrap();
        assert_eq!(
            apply_str(&bsdtar2, "a(b)+c?d|e{2}"),
            Ok(Some("OK".to_owned()))
        );
        assert_eq!(apply_str(&bsdtar2, "abbcde"), Ok(None));

        // Leading * and ^* are literal '*' in POSIX BRE; mid-string ^ and $ are literal.
        let mut bsdtar3 = mk_bsdtar();
        add_substitution(&mut bsdtar3, "/^*a^b$c$/HIT/").unwrap();
        assert_eq!(apply_str(&bsdtar3, "*a^b$c"), Ok(Some("HIT".to_owned())));
        assert_eq!(apply_str(&bsdtar3, "x*a^b$c"), Ok(None));

        // Bracket expressions: leading ']', negated leading ']', literal '\', ranges with '-', POSIX classes.
        let mut bsdtar4 = mk_bsdtar();
        add_substitution(&mut bsdtar4, "/[]a-]/X/g").unwrap();
        assert_eq!(apply_str(&bsdtar4, "]a-b"), Ok(Some("XXXb".to_owned())));

        let mut bsdtar5 = mk_bsdtar();
        add_substitution(&mut bsdtar5, "/[\\][[:digit:]][--0][+--]/MATCH/").unwrap();
        assert_eq!(apply_str(&bsdtar5, "\\5.,"), Ok(Some("MATCH".to_owned())));

        let mut bsdtar6 = mk_bsdtar();
        add_substitution(&mut bsdtar6, "/[^]]/X/g").unwrap();
        assert_eq!(apply_str(&bsdtar6, "a]b"), Ok(Some("X]X".to_owned())));
    }

    #[test]
    fn backreference_bounds_and_unmatched_optional_group() {
        // Out-of-range backreference returns Err(()) only when rule matches.
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/\\(foo\\)/\\2/").unwrap();
        assert_eq!(apply_str(&bsdtar, "foo"), Err(()));
        assert_eq!(apply_str(&bsdtar, "bar"), Ok(None));

        // Valid optional capture group that did not participate expands safely to empty.
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "/\\(pre\\)\\{0,1\\}base/(\\1)/").unwrap();
        assert_eq!(apply_str(&bsdtar2, "base"), Ok(Some("()".to_owned())));
        assert_eq!(apply_str(&bsdtar2, "prebase"), Ok(Some("(pre)".to_owned())));
    }

    #[test]
    fn global_flag_and_zero_length_matches() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/a/X/g").unwrap();
        assert_eq!(apply_str(&bsdtar, "banana"), Ok(Some("bXnXnX".to_owned())));

        // Zero-length match with global flag runs through end and once on empty tail.
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "/^/X/g").unwrap();
        assert_eq!(apply_str(&bsdtar2, "ab"), Ok(Some("XaXbX".to_owned())));

        let mut bsdtar3 = mk_bsdtar();
        add_substitution(&mut bsdtar3, "/a*/X/g").unwrap();
        assert_eq!(apply_str(&bsdtar3, "ab"), Ok(Some("XXbX".to_owned())));

        // UTF-8 multi-byte characters are not split on zero-length global matches.
        let mut bsdtar4 = mk_bsdtar();
        add_substitution(&mut bsdtar4, "/^/./g").unwrap();
        assert_eq!(apply_str(&bsdtar4, "é日"), Ok(Some(".é.日.".to_owned())));
    }

    #[test]
    fn chained_rules_with_and_without_from_begin_flag() {
        // Without 'b', second rule matches only the unconsumed suffix after first rule.
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/foo/bar/").unwrap();
        add_substitution(&mut bsdtar, "/bar/baz/").unwrap();
        assert_eq!(apply_str(&bsdtar, "foo"), Ok(Some("bar".to_owned())));
        assert_eq!(apply_str(&bsdtar, "foobar"), Ok(Some("barbaz".to_owned())));

        // With 'b', second rule restarts from the beginning of the rewritten string.
        let mut bsdtar2 = mk_bsdtar();
        add_substitution(&mut bsdtar2, "/foo/bar/").unwrap();
        add_substitution(&mut bsdtar2, "/bar/baz/b").unwrap();
        assert_eq!(apply_str(&bsdtar2, "foo"), Ok(Some("baz".to_owned())));

        // With 'b' when second rule does NOT match, first rule's result is preserved.
        let mut bsdtar3 = mk_bsdtar();
        add_substitution(&mut bsdtar3, "/foo/FOO/").unwrap();
        add_substitution(&mut bsdtar3, "/nope/NOPE/B").unwrap();
        assert_eq!(apply_str(&bsdtar3, "foobar"), Ok(Some("FOObar".to_owned())));

        // Multi-stage chained 'b' rules with print on the first rule emit original >> final.
        let mut bsdtar4 = mk_bsdtar();
        add_substitution(&mut bsdtar4, "/a/b/p").unwrap();
        add_substitution(&mut bsdtar4, "/b/c/b").unwrap();
        add_substitution(&mut bsdtar4, "/c/d/b").unwrap();
        let mut err = Vec::new();
        assert_eq!(
            apply_substitution_with_writer(&bsdtar4, b"a", false, false, &mut err),
            Ok(Some(b"d".to_vec()))
        );
        assert_eq!(err, b"a >> d\n");
    }

    #[test]
    fn target_flags_h_r_s_and_print_flag() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/a/R/HS").unwrap(); // regular only
        add_substitution(&mut bsdtar, "/a/H/RS").unwrap(); // hardlink only
        add_substitution(&mut bsdtar, "/a/S/RHp").unwrap(); // symlink only + print

        let mut err = Vec::new();
        assert_eq!(
            apply_substitution_with_writer(&bsdtar, b"a", false, false, &mut err),
            Ok(Some(b"R".to_vec()))
        );
        assert!(err.is_empty());

        assert_eq!(
            apply_substitution_with_writer(&bsdtar, b"a", false, true, &mut err),
            Ok(Some(b"H".to_vec()))
        );
        assert!(err.is_empty());

        assert_eq!(
            apply_substitution_with_writer(&bsdtar, b"a", true, false, &mut err),
            Ok(Some(b"S".to_vec()))
        );
        assert_eq!(err, b"a >> S\n");
    }

    #[test]
    fn non_utf8_bytes_are_rewritten_safely() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "#^old/#new/#").unwrap();
        let mut err = Vec::new();
        let res = apply_substitution_with_writer(
            &bsdtar,
            b"old/file_\xff\xfe.bin",
            false,
            false,
            &mut err,
        );
        assert_eq!(res, Ok(Some(b"new/file_\xff\xfe.bin".to_vec())));

        // Escaped delimiter inside the *pattern* is not unescaped (matches strchr in subst.c).
        let mut bsdtar_bad = mk_bsdtar();
        assert!(add_substitution(&mut bsdtar_bad, "/^old\\//new\\//")
            .unwrap_err()
            .starts_with("Invalid regular expression:"));
    }

    #[test]
    fn cve_2025_60753_bounded_chained_expansion() {
        // Exponential doubling: 25 chained -s '/a/aa/gb' would produce 2^25 = 33 MiB.
        let mut bsdtar = mk_bsdtar();
        for _ in 0..25 {
            add_substitution(&mut bsdtar, "/a/aa/gb").unwrap();
        }
        assert_eq!(apply_str(&bsdtar, "a"), Err(()));

        // Exponential tilde expansion: 10 chained -s '/.*/~~~~~~~~~~/b' would produce 10^10 bytes.
        let mut bsdtar2 = mk_bsdtar();
        for _ in 0..10 {
            add_substitution(&mut bsdtar2, "/.*/~~~~~~~~~~/b").unwrap();
        }
        let mut err = Vec::new();
        assert_eq!(
            apply_substitution_with_writer(&bsdtar2, b"hello", false, false, &mut err),
            Err(())
        );
        // Must not emit print output on error.
        assert!(err.is_empty());

        // Single-rule global expansion exceeding MAX_SUBST_OUTPUT_LEN is also rejected.
        let mut bsdtar3 = mk_bsdtar();
        let big_rep = "x".repeat(1024);
        add_substitution(&mut bsdtar3, &format!("/a/{big_rep}/g")).unwrap();
        let input = "a".repeat(100); // would produce 102,400 > 65,536
        assert_eq!(apply_str(&bsdtar3, &input), Err(()));

        // Non-growing chained rules exceeding MAX_SUBST_MATCH_STEPS are rejected.
        let mut bsdtar4 = mk_bsdtar();
        for _ in 0..200 {
            add_substitution(&mut bsdtar4, "/a/a/gb").unwrap();
        }
        let input4 = "a".repeat(400); // 200 * 400 = 80,000 > 65,536 steps
        assert_eq!(apply_str(&bsdtar4, &input4), Err(()));
    }

    #[test]
    fn edit_pathname_integration_handles_rewrite_skip_and_links() {
        let mut bsdtar = mk_bsdtar();
        add_substitution(&mut bsdtar, "/^skip_me$//").unwrap();
        add_substitution(&mut bsdtar, "#^src/#dst/#").unwrap();
        add_substitution(&mut bsdtar, "/^old_target$/new_target/HR").unwrap();
        add_substitution(&mut bsdtar, "/^hl_old$/hl_new/RS").unwrap();

        // Entry rewritten to empty string is skipped with return code -1.
        let mut skipped = ArchiveEntry::new();
        skipped.set_filetype(AE_IFREG);
        skipped.set_pathname("skip_me");
        assert_eq!(edit_pathname(&mut bsdtar, &mut skipped), -1);

        // Regular pathname and symlink target are rewritten independently per flags.
        let mut link = ArchiveEntry::new();
        link.set_filetype(AE_IFLNK);
        link.set_pathname("src/link");
        link.set_symlink("old_target");
        assert_eq!(edit_pathname(&mut bsdtar, &mut link), 0);
        assert_eq!(link.pathname(), Some("dst/link"));
        assert_eq!(link.symlink(), Some("new_target"));

        // Hardlink target is rewritten by hardlink-enabled rules.
        let mut hlink = ArchiveEntry::new();
        hlink.set_filetype(AE_IFREG);
        hlink.set_pathname("src/hlink");
        hlink.set_hardlink("hl_old");
        assert_eq!(edit_pathname(&mut bsdtar, &mut hlink), 0);
        assert_eq!(hlink.pathname(), Some("dst/hlink"));
        assert_eq!(hlink.hardlink(), Some("hl_new"));

        // Invalid backreference in edit_pathname skips entry with return code 1.
        let mut bad = mk_bsdtar();
        add_substitution(&mut bad, "/foo/\\1/").unwrap();
        let mut bad_entry = ArchiveEntry::new();
        bad_entry.set_filetype(AE_IFREG);
        bad_entry.set_pathname("foo");
        assert_eq!(edit_pathname(&mut bad, &mut bad_entry), 1);

        // Cleanup clears all rules.
        cleanup_substitution(&mut bsdtar);
        assert!(bsdtar.substitution.is_none());
    }

    #[test]
    fn max_subst_rules_limit_is_enforced() {
        let mut bsdtar = mk_bsdtar();
        for _ in 0..MAX_SUBST_RULES {
            add_substitution(&mut bsdtar, "/a/b/").unwrap();
        }
        assert_eq!(
            add_substitution(&mut bsdtar, "/a/b/"),
            Err("Too many substitution rules".to_owned())
        );
    }
}
