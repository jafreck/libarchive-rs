//! Streaming file-list reader for `-T` / `--files-from` and `--null` / `-0`.
//!
//! Mirrors `libarchive_fe/line_reader.c` and `libarchive_fe/line_reader.h`
//! with bounded memory and zero per-line allocation.

use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::path::Path;

/// Initial internal read buffer size, matching `line_reader.c`.
const DEFAULT_INITIAL_BUF_LEN: usize = 8192;

/// Default maximum length (16 MiB) of a single line before returning an error.
pub const DEFAULT_MAX_LINE_LEN: usize = 16 * 1024 * 1024;

/// Streaming reader that yields lines separated by either CR/LF/NUL (normal
/// mode, skipping blank lines) or solely by NUL bytes (`null_separator = true`,
/// preserving empty entries and embedded newlines).
///
/// Reuses a single internal self-sizing buffer so reading arbitrarily many
/// lines uses O(max line length) memory and zero per-line allocations.
pub struct LineReader<R: Read = Box<dyn Read>> {
    reader: Option<R>,
    buf: Vec<u8>,
    buf_end: usize,
    line_start: usize,
    line_end: usize,
    null_separator: bool,
    max_line_len: usize,
    pathname: Option<String>,
}

impl LineReader<Box<dyn Read>> {
    /// Open a line reader from `pathname`.
    ///
    /// If `pathname` is `"-"`, reads from standard input without closing it
    /// when dropped. Otherwise opens the file at `pathname` for reading.
    pub fn open(pathname: impl AsRef<Path>, null_separator: bool) -> io::Result<Self> {
        let path = pathname.as_ref();
        let display_name = path.to_string_lossy().into_owned();
        let reader: Box<dyn Read> = if path == Path::new("-") {
            Box::new(io::stdin())
        } else {
            Box::new(File::open(path)?)
        };
        let mut lr = Self::from_reader(reader, null_separator);
        lr.pathname = Some(display_name);
        Ok(lr)
    }
}

impl<R: Read> LineReader<R> {
    /// Create a streaming `LineReader` over any [`Read`] implementation.
    pub fn from_reader(reader: R, null_separator: bool) -> Self {
        Self::from_reader_with_max_line_len(reader, null_separator, DEFAULT_MAX_LINE_LEN)
    }

    /// Create a streaming `LineReader` with an explicit maximum line length.
    pub fn from_reader_with_max_line_len(
        reader: R,
        null_separator: bool,
        max_line_len: usize,
    ) -> Self {
        Self {
            reader: Some(reader),
            buf: Vec::new(),
            buf_end: 0,
            line_start: 0,
            line_end: 0,
            null_separator,
            max_line_len,
            pathname: None,
        }
    }

    /// Override the maximum permitted length of a single line (in bytes).
    pub fn with_max_line_len(mut self, max_line_len: usize) -> Self {
        self.max_line_len = max_line_len;
        self
    }

    /// Return the pathname associated with this reader, if opened via [`LineReader::open`].
    pub fn pathname(&self) -> Option<&str> {
        self.pathname.as_deref()
    }

    /// Return whether this reader splits strictly on NUL (`\0`) bytes.
    pub fn is_null_separator(&self) -> bool {
        self.null_separator
    }

    /// Advance to the next line and return a borrowed byte slice referencing
    /// the internal buffer (without the terminating separator).
    ///
    /// Matches `lafe_line_reader_next` semantics:
    /// - When `null_separator` is `false`, lines are terminated by `\r`, `\n`,
    ///   or `\0`, and empty lines (including the `\n` half of `\r\n`) are skipped.
    /// - When `null_separator` is `true`, lines are terminated strictly by `\0`,
    ///   preserving embedded `\r`/`\n` and returning empty entries between
    ///   consecutive NUL bytes (but not a trailing empty entry after the final
    ///   terminating NUL).
    /// - A final non-empty line at EOF without a trailing separator is returned.
    /// - Returns `Ok(None)` at EOF.
    pub fn next_line(&mut self) -> io::Result<Option<&[u8]>> {
        match self.next_line_range()? {
            Some(range) => Ok(Some(&self.buf[range])),
            None => Ok(None),
        }
    }

    /// Convenience wrapper around [`LineReader::next_line`] that returns an owned
    /// `Vec<u8>`.
    pub fn next_line_owned(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.next_line()?.map(|slice| slice.to_vec()))
    }

    fn find_eol(&mut self) {
        let slice = &self.buf[self.line_end..self.buf_end];
        let offset = if self.null_separator {
            slice.iter().position(|&b| b == 0)
        } else {
            slice
                .iter()
                .position(|&b| b == b'\n' || b == b'\r' || b == 0)
        };
        match offset {
            Some(pos) => self.line_end += pos,
            None => self.line_end = self.buf_end,
        }
    }

    fn next_line_range(&mut self) -> io::Result<Option<Range<usize>>> {
        loop {
            // If there is already a delimited line in the buffer, return it.
            while self.line_end < self.buf_end {
                let start = self.line_start;
                let end = self.line_end;
                self.line_start = end + 1;
                self.line_end = self.line_start;
                self.find_eol();

                if self.null_separator || start < end {
                    return Ok(Some(start..end));
                }
            }

            // At EOF, flush any remaining unterminated trailing data.
            if self.reader.is_none() {
                if self.line_start == self.buf_end {
                    return Ok(None);
                }
                let start = self.line_start;
                let end = self.buf_end;
                self.line_start = end;
                return Ok(Some(start..end));
            }

            // Compact a leftover fractional line or enlarge the buffer.
            if self.line_start > 0 {
                let remaining = self.buf_end - self.line_start;
                self.buf.copy_within(self.line_start..self.buf_end, 0);
                self.buf_end = remaining;
                self.line_end -= self.line_start;
                self.line_start = 0;
            } else if self.buf_end == self.buf.len() {
                // Allow up to max_line_len bytes of line content plus 1 delimiter byte.
                let max_buf = self.max_line_len.saturating_add(1);
                if self.buf.len() >= max_buf {
                    let msg = match &self.pathname {
                        Some(p) => format!("Line too long in {p}"),
                        None => String::from("Line too long"),
                    };
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                let next_len = if self.buf.is_empty() {
                    DEFAULT_INITIAL_BUF_LEN.min(max_buf)
                } else {
                    self.buf.len().saturating_mul(2).min(max_buf)
                };
                self.buf.resize(next_len, 0);
            }

            // Read additional bytes into the free tail of the buffer.
            let n = loop {
                let Some(reader) = self.reader.as_mut() else {
                    break 0;
                };
                match reader.read(&mut self.buf[self.buf_end..]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            };

            if n == 0 {
                self.reader = None;
            } else {
                self.buf_end += n;
                self.find_eol();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct ChunkedReader<'a> {
        data: &'a [u8],
        chunk_size: usize,
        pos: usize,
        inject_eintr_every: usize,
        calls: usize,
    }

    impl<'a> ChunkedReader<'a> {
        fn new(data: &'a [u8], chunk_size: usize) -> Self {
            Self {
                data,
                chunk_size,
                pos: 0,
                inject_eintr_every: 0,
                calls: 0,
            }
        }
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.inject_eintr_every > 0 && self.calls.is_multiple_of(self.inject_eintr_every) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos)
                .min(self.chunk_size)
                .min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn collect_lines<R: Read>(mut lr: LineReader<R>) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        while let Some(line) = lr.next_line()? {
            out.push(line.to_vec());
        }
        Ok(out)
    }

    #[test]
    fn newline_mode_handles_lf_cr_crlf_and_skips_blank_lines() {
        let input = b"\n\r\nfoo\n\nbar\r\nbaz\r\rqux";
        let lines = collect_lines(LineReader::from_reader(Cursor::new(input), false)).unwrap();
        assert_eq!(
            lines,
            vec![
                b"foo".to_vec(),
                b"bar".to_vec(),
                b"baz".to_vec(),
                b"qux".to_vec()
            ]
        );
    }

    #[test]
    fn newline_mode_handles_split_crlf_and_tiny_reads() {
        let input = b"one\r\ntwo\r\n\r\nthree\r\n";
        for chunk_size in [1, 2, 3, 4, 5] {
            let mut r = ChunkedReader::new(input, chunk_size);
            r.inject_eintr_every = 3;
            let lines = collect_lines(LineReader::from_reader(r, false)).unwrap();
            assert_eq!(
                lines,
                vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()],
                "failed for chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn newline_mode_empty_and_only_newlines_return_none() {
        for input in [&b""[..], &b"\n"[..], &b"\r\n\n\r"[..]] {
            let lines = collect_lines(LineReader::from_reader(Cursor::new(input), false)).unwrap();
            assert!(lines.is_empty(), "expected empty for {input:?}");
        }
    }

    #[test]
    fn null_separator_mode_preserves_newlines_and_empty_entries() {
        let input = b"\0file with\nnewline\0\0another\r\nfile\0";
        let lines = collect_lines(LineReader::from_reader(Cursor::new(input), true)).unwrap();
        assert_eq!(
            lines,
            vec![
                b"".to_vec(),
                b"file with\nnewline".to_vec(),
                b"".to_vec(),
                b"another\r\nfile".to_vec(),
            ]
        );
    }

    #[test]
    fn null_separator_mode_handles_trailing_unterminated_and_single_nul() {
        let lines = collect_lines(LineReader::from_reader(
            Cursor::new(b"a\0b".as_slice()),
            true,
        ))
        .unwrap();
        assert_eq!(lines, vec![b"a".to_vec(), b"b".to_vec()]);

        let single_nul =
            collect_lines(LineReader::from_reader(Cursor::new(b"\0".as_slice()), true)).unwrap();
        assert_eq!(single_nul, vec![b"".to_vec()]);

        let empty =
            collect_lines(LineReader::from_reader(Cursor::new(b"".as_slice()), true)).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn long_lines_exceeding_initial_buffer_grow_cleanly() {
        let long_a = vec![b'a'; 20_000];
        let long_b = vec![b'b'; 17_500];
        let mut input = Vec::new();
        input.extend_from_slice(&long_a);
        input.push(b'\n');
        input.extend_from_slice(&long_b);

        let lines = collect_lines(LineReader::from_reader(Cursor::new(&input), false)).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], long_a);
        assert_eq!(lines[1], long_b);
    }

    #[test]
    fn max_line_len_boundary_and_rejection() {
        // Exact length 5 with newline succeeds.
        let ok_delim = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"12345\nabcde\n".as_slice()),
            false,
            5,
        ))
        .unwrap();
        assert_eq!(ok_delim, vec![b"12345".to_vec(), b"abcde".to_vec()]);

        // Exact length 5 without trailing newline succeeds.
        let ok_eof = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"12345".as_slice()),
            false,
            5,
        ))
        .unwrap();
        assert_eq!(ok_eof, vec![b"12345".to_vec()]);

        // Length 6 exceeds max_line_len = 5.
        let err_delim = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"123456\n".as_slice()),
            false,
            5,
        ))
        .unwrap_err();
        assert_eq!(err_delim.kind(), io::ErrorKind::InvalidData);

        let err_eof = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"123456".as_slice()),
            false,
            5,
        ))
        .unwrap_err();
        assert_eq!(err_eof.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn open_reads_temp_file_and_reports_missing_file() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "libarchive-fe-line-reader-test-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, b"-C\n/tmp\nfile1.txt\n\nfile2.txt\n").unwrap();

        let mut lr = LineReader::open(&path, false).unwrap();
        assert_eq!(lr.pathname(), Some(path.to_string_lossy().as_ref()));
        assert!(!lr.is_null_separator());

        let mut lines = Vec::new();
        while let Some(line) = lr.next_line_owned().unwrap() {
            lines.push(String::from_utf8(line).unwrap());
        }
        let _ = std::fs::remove_file(&path);

        assert_eq!(lines, vec!["-C", "/tmp", "file1.txt", "file2.txt"]);

        let missing = path.with_extension("definitely-does-not-exist");
        let err = LineReader::open(&missing, false).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn newline_mode_splits_on_embedded_nul_like_c_strcspn() {
        let lines = collect_lines(LineReader::from_reader(
            Cursor::new(b"alpha\0beta\0\ngamma".as_slice()),
            false,
        ))
        .unwrap();
        assert_eq!(
            lines,
            vec![b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()]
        );
    }

    #[test]
    fn max_line_len_zero_allows_empty_nul_entry_and_rejects_nonempty() {
        let empty = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"\0".as_slice()),
            true,
            0,
        ))
        .unwrap();
        assert_eq!(empty, vec![b"".to_vec()]);

        let err = collect_lines(LineReader::from_reader_with_max_line_len(
            Cursor::new(b"a\n".as_slice()),
            false,
            0,
        ))
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
