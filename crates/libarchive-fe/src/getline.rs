//! Delimited line reading with bounded allocation.
//!
//! Mirrors `libarchive_fe/lafe_getline.c` and `libarchive_fe/lafe_getline.h`.

use std::io::{self, BufRead};

/// Default upper bound (16 MiB) on a single line read by [`lafe_getdelim`] and
/// [`lafe_getline`] to prevent unbounded memory growth on hostile inputs.
pub const DEFAULT_MAX_LINE_LEN: usize = 16 * 1024 * 1024;

/// Read bytes from `reader` into `buf` up to and including `delimiter` (or
/// until EOF), enforcing a maximum line length of `max_len` bytes.
///
/// Mirrors POSIX `getdelim` / `lafe_getdelim`:
/// - `buf` is cleared before reading so previous contents are overwritten.
/// - Returns `Ok(0)` on clean EOF when no bytes were read.
/// - Returns `Ok(n)` (`n > 0`) with `n` bytes stored in `buf`, including the
///   trailing `delimiter` if one was encountered before EOF.
/// - Retries transparently on `ErrorKind::Interrupted` (`EINTR`).
/// - Returns `ErrorKind::InvalidData` if the line would exceed `max_len` bytes,
///   without allocating beyond `max_len`.
pub fn lafe_getdelim_bounded<R: BufRead + ?Sized>(
    reader: &mut R,
    delimiter: u8,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    buf.clear();
    let mut total: usize = 0;

    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        if available.is_empty() {
            return Ok(total);
        }

        let (to_take, found) = match available.iter().position(|&b| b == delimiter) {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };

        let new_total = total.checked_add(to_take).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "line exceeds maximum length")
        })?;
        if new_total > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "line exceeds maximum length",
            ));
        }

        buf.extend_from_slice(&available[..to_take]);
        reader.consume(to_take);
        total = new_total;

        if found {
            return Ok(total);
        }
    }
}

/// Read bytes from `reader` into `buf` up to and including `delimiter` (or
/// until EOF), bounded by [`DEFAULT_MAX_LINE_LEN`].
pub fn lafe_getdelim<R: BufRead + ?Sized>(
    reader: &mut R,
    delimiter: u8,
    buf: &mut Vec<u8>,
) -> io::Result<usize> {
    lafe_getdelim_bounded(reader, delimiter, buf, DEFAULT_MAX_LINE_LEN)
}

/// Read a `\n`-delimited line from `reader` into `buf`, enforcing `max_len`.
pub fn lafe_getline_bounded<R: BufRead + ?Sized>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    lafe_getdelim_bounded(reader, b'\n', buf, max_len)
}

/// Read a `\n`-delimited line from `reader` into `buf`, bounded by
/// [`DEFAULT_MAX_LINE_LEN`].
///
/// Mirrors POSIX `getline` / `lafe_getline`.
pub fn lafe_getline<R: BufRead + ?Sized>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<usize> {
    lafe_getline_bounded(reader, buf, DEFAULT_MAX_LINE_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    struct FlakyChunkReader {
        chunks: Vec<Result<Vec<u8>, io::ErrorKind>>,
        idx: usize,
    }

    impl Read for FlakyChunkReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.idx >= self.chunks.len() {
                return Ok(0);
            }
            let item = self.chunks[self.idx].clone();
            self.idx += 1;
            match item {
                Ok(bytes) => {
                    let n = bytes.len().min(out.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                Err(kind) => Err(io::Error::new(kind, "injected error")),
            }
        }
    }

    #[test]
    fn getline_reads_lines_and_overwrites_buffer() {
        let mut cursor = Cursor::new(b"first\nsecond\nlast-no-newline".as_slice());
        let mut buf = b"stale".to_vec();

        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), 6);
        assert_eq!(buf, b"first\n");

        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), 7);
        assert_eq!(buf, b"second\n");

        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), 15);
        assert_eq!(buf, b"last-no-newline");

        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), 0);
        assert!(buf.is_empty());
    }

    #[test]
    fn getline_preserves_embedded_nul_and_non_utf8_bytes() {
        let input = b"abc\0def\xff\xfe\n";
        let mut cursor = Cursor::new(input.as_slice());
        let mut buf = Vec::new();

        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), input.len());
        assert_eq!(buf, input);
    }

    #[test]
    fn getdelim_supports_custom_delimiter() {
        let mut cursor = Cursor::new(b"alpha\0beta\0gamma".as_slice());
        let mut buf = Vec::new();

        assert_eq!(lafe_getdelim(&mut cursor, 0, &mut buf).unwrap(), 6);
        assert_eq!(buf, b"alpha\0");

        assert_eq!(lafe_getdelim(&mut cursor, 0, &mut buf).unwrap(), 5);
        assert_eq!(buf, b"beta\0");

        assert_eq!(lafe_getdelim(&mut cursor, 0, &mut buf).unwrap(), 5);
        assert_eq!(buf, b"gamma");

        assert_eq!(lafe_getdelim(&mut cursor, 0, &mut buf).unwrap(), 0);
    }

    #[test]
    fn getdelim_bounded_enforces_exact_limit() {
        let mut cursor = Cursor::new(b"12345\n123456\n".as_slice());
        let mut buf = Vec::new();

        // Exactly 6 bytes including '\n' fits within max_len = 6.
        assert_eq!(lafe_getline_bounded(&mut cursor, &mut buf, 6).unwrap(), 6);
        assert_eq!(buf, b"12345\n");

        // Next line is 7 bytes including '\n', exceeding max_len = 6.
        let err = lafe_getline_bounded(&mut cursor, &mut buf, 6).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn getdelim_retries_on_eintr_and_propagates_other_errors() {
        let flaky = FlakyChunkReader {
            chunks: vec![
                Err(io::ErrorKind::Interrupted),
                Ok(b"hel".to_vec()),
                Err(io::ErrorKind::Interrupted),
                Ok(b"lo\n".to_vec()),
                Err(io::ErrorKind::BrokenPipe),
            ],
            idx: 0,
        };
        let mut reader = BufReader::with_capacity(4, flaky);
        let mut buf = Vec::new();

        assert_eq!(lafe_getline(&mut reader, &mut buf).unwrap(), 6);
        assert_eq!(buf, b"hello\n");

        let err = lafe_getline(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn getline_empty_input_returns_zero() {
        let mut cursor = Cursor::new(b"".as_slice());
        let mut buf = b"old".to_vec();
        assert_eq!(lafe_getline(&mut cursor, &mut buf).unwrap(), 0);
        assert!(buf.is_empty());
    }
}
