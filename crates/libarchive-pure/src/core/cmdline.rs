//! Command-line argument tokenization matching `archive_cmdline.c` and
//! `archive_cmdline_private.h`.

use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};

/// Parsed command-line representation matching `struct archive_cmdline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveCmdline {
    /// Full program path (the first unescaped token).
    path: String,
    /// Argument vector, where `argv[0]` is the basename of `path` (substring
    /// after the last `'/'`, matching `archive_cmdline.c`).
    argv: Vec<String>,
}

impl ArchiveCmdline {
    /// Parse a command-line string into program `path` and `argv`, matching
    /// `__archive_cmdline_parse()` in `archive_cmdline.c`.
    ///
    /// - Arguments are delimited by ASCII space (`' '`).
    /// - Double quotes (`"..."`) group spaces; `\"` and `\\` (and `\X` for any
    ///   char `X`) escape the following character both inside and outside quotes.
    /// - A trailing lone `\` outside quotes is ignored; an unterminated `"`
    ///   (including `\"` at end of string inside quotes) returns `ARCHIVE_FAILED`.
    /// - An empty command path returns `ARCHIVE_FAILED`.
    pub fn parse(cmd: &str) -> ArchiveResult<Self> {
        let mut buf = String::new();

        let (al, rest) = get_argument(&mut buf, cmd)?;
        if al == 0 || buf.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Empty command line",
            ));
        }

        let path = buf.clone();
        let prog_name = match path.rfind('/') {
            Some(idx) => &path[idx + 1..],
            None => path.as_str(),
        };
        let mut argv = vec![prog_name.to_owned()];

        let mut cursor = rest;
        loop {
            let (consumed, next_rest) = get_argument(&mut buf, cursor)?;
            if consumed == 0 {
                break;
            }
            cursor = next_rest;
            if buf.is_empty() && cursor.is_empty() {
                break;
            }
            argv.push(buf.clone());
        }

        Ok(Self { path, argv })
    }

    /// Return the parsed command path (`data->path`).
    #[inline]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Return the full argument vector including `argv[0]` (`data->argv`).
    #[inline]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// Return the argument count including `argv[0]` (`data->argc`).
    #[inline]
    pub fn argc(&self) -> usize {
        self.argv.len()
    }

    /// Return the arguments following `argv[0]`.
    #[inline]
    pub fn args(&self) -> &[String] {
        self.argv.get(1..).unwrap_or(&[])
    }
}

/// Extract a double-quoted segment starting at `p` (where `p` begins with `'"'`).
/// Returns the byte length consumed (including opening and closing `'"'`).
fn extract_quotation(out: &mut String, p: &str) -> ArchiveResult<usize> {
    let mut chars = p[1..].char_indices();
    while let Some((rel_idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, escaped)) = chars.next() {
                out.push(escaped);
            } else {
                // Backslash at end of input leaves quote unterminated.
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Unterminated quotation in command line",
                ));
            }
        } else if ch == '"' {
            // Opening quote (1 byte) + rel_idx + closing quote (1 byte).
            return Ok(rel_idx + 2);
        } else {
            out.push(ch);
        }
    }
    Err(ArchiveError::failed(
        ARCHIVE_ERRNO_MISC,
        "Unterminated quotation in command line",
    ))
}

/// Parse the next space-delimited argument from `input`, writing the unescaped
/// argument into `out` and returning `(bytes_consumed, remaining_slice)`.
fn get_argument<'a>(out: &mut String, input: &'a str) -> ArchiveResult<(usize, &'a str)> {
    out.clear();

    let mut pos = 0usize;
    let bytes = input.as_bytes();

    // Skip leading ASCII spaces (' ').
    while pos < bytes.len() && bytes[pos] == b' ' {
        pos += 1;
    }

    while let Some(ch) = input[pos..].chars().next() {
        if ch == ' ' {
            break;
        }
        if ch == '\\' {
            pos += 1;
            if let Some(next_ch) = input[pos..].chars().next() {
                out.push(next_ch);
                pos += next_ch.len_utf8();
            } else {
                // Trailing lone backslash is ignored.
                break;
            }
        } else if ch == '"' {
            let consumed = extract_quotation(out, &input[pos..])?;
            pos += consumed;
        } else {
            out.push(ch);
            pos += ch.len_utf8();
        }
    }

    Ok((pos, &input[pos..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::ArchiveStatus;

    #[test]
    fn parses_simple_and_path_commands() {
        let c = ArchiveCmdline::parse("gzip -d -c").unwrap();
        assert_eq!(c.path(), "gzip");
        assert_eq!(c.argc(), 3);
        assert_eq!(c.argv(), &["gzip", "-d", "-c"]);
        assert_eq!(c.args(), &["-d", "-c"]);

        let c2 = ArchiveCmdline::parse("  /usr/local/bin/zstd   -q --rm  ").unwrap();
        assert_eq!(c2.path(), "/usr/local/bin/zstd");
        assert_eq!(c2.argv(), &["zstd", "-q", "--rm"]);
    }

    #[test]
    fn handles_quotes_escapes_and_empty_mid_arguments() {
        let c = ArchiveCmdline::parse(r#""/my dir/prog" -f "hello \"world\"" a\ b "" -x"#).unwrap();
        assert_eq!(c.path(), "/my dir/prog");
        assert_eq!(
            c.argv(),
            &["prog", "-f", r#"hello "world""#, "a b", "", "-x"]
        );

        // Adjacent quoted and unquoted segments concatenate into one argument.
        let c2 = ArchiveCmdline::parse(r#"cmd --opt="a b"c"#).unwrap();
        assert_eq!(c2.argv(), &["cmd", "--opt=a bc"]);

        // Trailing lone backslash outside quotes is ignored (matches archive_cmdline.c).
        let c3 = ArchiveCmdline::parse(r#"cmd arg\"#).unwrap();
        assert_eq!(c3.argv(), &["cmd", "arg"]);

        // Trailing empty quoted arg at end of string is dropped (matches archive_cmdline.c).
        let c4 = ArchiveCmdline::parse(r#"cmd """#).unwrap();
        assert_eq!(c4.argv(), &["cmd"]);
    }

    #[test]
    fn rejects_empty_or_unterminated_command_lines() {
        for bad in [
            "",
            "   ",
            r#""""#,
            r#"gzip "unterminated"#,
            r#"gzip "abc\""#,
        ] {
            let err = ArchiveCmdline::parse(bad).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
        }
    }
}
