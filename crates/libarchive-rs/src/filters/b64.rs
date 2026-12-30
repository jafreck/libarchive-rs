//! Streaming pure-Rust `b64encode` write filter and Base64 (`begin-base64`)
//! read bidder.
//!
//! Mirrors `libarchive/archive_write_add_filter_b64encode.c` and the Base64
//! read path of `libarchive/archive_read_support_filter_uu.c` in libarchive
//! 3.8.12 (`ARCHIVE_VERSION_NUMBER < 4000000`).

use std::io::Write as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};
use crate::filters::uu::{self, UuReadFilter};

/// Number of raw bytes encoded per Base64 output line (`57 * 4 / 3 = 76` chars).
const B64_LINE_BYTES: usize = 57;

/// Maximum encoded characters produced for one line (`57 -> 76`).
const B64_ENCODED_LINE_LEN: usize = 76;

/// Flush threshold for buffered encoded output on the write path (64 KiB).
const WRITE_BUFFER_THRESHOLD: usize = 64 * 1024;

/// Bidder for POSIX Base64 (`begin-base64 <mode> <name>`) encoded streams.
///
/// Initializing this bidder returns a [`UuReadFilter`] reporting
/// `FilterCode::Uu` and `"uu"` for exact libarchive 3.8.12 compatibility.
#[derive(Debug, Default, Clone, Copy)]
pub struct B64ReadBidder;

impl B64ReadBidder {
    /// Construct a new `b64` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for B64ReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::B64
    }

    #[inline]
    fn name(&self) -> &str {
        "b64"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        uu::bid_stream(upstream, false, true)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(UuReadFilter::new(upstream)))
    }
}

/// Encode a single Base64 line (`chunk.len() <= 57`) followed by `'\n'`.
///
/// Mirrors `la_b64_encode()` in `archive_write_add_filter_b64encode.c`.
fn b64_encode_line(out: &mut Vec<u8>, chunk: &[u8]) {
    let mut line = [0u8; B64_ENCODED_LINE_LEN];
    let n = STANDARD
        .encode_slice(chunk, &mut line)
        .expect("57 input bytes always fit in 76 base64 output bytes");
    out.extend_from_slice(&line[..n]);
    out.push(b'\n');
}

/// Streaming write filter producing POSIX Base64 (`begin-base64`) output
/// (`archive_write_add_filter_b64encode.c`).
///
/// Reports `code() == FilterCode::Uu` and `name() == "b64encode"`, matching
/// libarchive 3.8.12 (`ARCHIVE_VERSION_NUMBER < 4000000`).
#[derive(Debug, Clone)]
pub struct B64WriteFilter {
    mode: u32,
    name: String,
    encoded_buf: Vec<u8>,
    hold: [u8; B64_LINE_BYTES],
    hold_len: usize,
}

impl Default for B64WriteFilter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl B64WriteFilter {
    /// Construct a `b64encode` write filter with libarchive defaults (`mode = 0644`, `name = "-"`).
    pub fn new() -> Self {
        Self {
            mode: 0o644,
            name: "-".to_owned(),
            encoded_buf: Vec::new(),
            hold: [0u8; B64_LINE_BYTES],
            hold_len: 0,
        }
    }

    /// Return the configured header permission bits (`0o000..=0o777`).
    #[inline]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Return the configured header filename.
    #[inline]
    pub fn file_name(&self) -> &str {
        &self.name
    }

    fn flush_if_full(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.encoded_buf.len() >= WRITE_BUFFER_THRESHOLD {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }
}

impl WriteFilter for B64WriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Uu
    }

    #[inline]
    fn name(&self) -> &str {
        "b64encode"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "mode" => {
                self.mode = uu::parse_octal_mode(value)?;
                Ok(OptionOutcome::Ok)
            }
            "name" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "name option requires a string",
                    ));
                };
                self.name = val.to_owned();
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        self.encoded_buf.clear();
        self.hold_len = 0;
        let _ = writeln!(
            &mut self.encoded_buf,
            "begin-base64 {:o} {}",
            self.mode, self.name
        );
        Ok(())
    }

    fn write(&mut self, mut data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        if self.hold_len > 0 {
            let need = B64_LINE_BYTES - self.hold_len;
            let take = need.min(data.len());
            self.hold[self.hold_len..self.hold_len + take].copy_from_slice(&data[..take]);
            self.hold_len += take;
            data = &data[take..];

            if self.hold_len < B64_LINE_BYTES {
                return Ok(());
            }

            let line = self.hold;
            b64_encode_line(&mut self.encoded_buf, &line);
            self.hold_len = 0;
            self.flush_if_full(next)?;
        }

        let (chunks, rem) = data.as_chunks::<B64_LINE_BYTES>();
        for chunk in chunks {
            b64_encode_line(&mut self.encoded_buf, chunk);
            self.flush_if_full(next)?;
        }

        if !rem.is_empty() {
            self.hold[..rem.len()].copy_from_slice(rem);
            self.hold_len = rem.len();
        }

        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.encoded_buf.is_empty() {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.hold_len > 0 {
            let line = self.hold;
            let len = self.hold_len;
            b64_encode_line(&mut self.encoded_buf, &line[..len]);
            self.hold_len = 0;
        }
        self.encoded_buf.extend_from_slice(b"====\n");
        // Disable final-block zero padding, matching archive_filter_b64encode_close().
        next.set_bytes_in_last_block(1);
        if !self.encoded_buf.is_empty() {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }
}

/// Construct a boxed `b64` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(B64ReadBidder::new())
}

/// Construct a boxed `b64encode` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(B64WriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use crate::core::codes::FilterCode;
    use crate::core::error::ArchiveStatus;
    use crate::core::options::OptionOutcome;

    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::none::{SliceReadSource, VecWriteSink};
    use crate::filters::traits::BlockConfig;

    use super::*;

    fn encode_b64(data: &[u8], mode: Option<&str>, name: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            chain.add_filter_by_name("b64encode").unwrap();
            if let Some(m) = mode {
                assert_eq!(
                    chain
                        .set_option(Some("b64encode"), "mode", Some(m))
                        .unwrap(),
                    OptionOutcome::Ok
                );
            }
            if let Some(n) = name {
                assert_eq!(
                    chain
                        .set_option(Some("b64encode"), "name", Some(n))
                        .unwrap(),
                    OptionOutcome::Ok
                );
            }
            chain.open().unwrap();
            for chunk in data.chunks(19) {
                chain.write(chunk).unwrap();
            }
            chain.close().unwrap();
        }
        out
    }

    #[test]
    fn b64encode_exact_wire_format_line_wrapping_and_roundtrip() {
        let encoded = encode_b64(b"Hello, World!", Some("640"), Some("hello.txt"));
        assert_eq!(
            String::from_utf8(encoded.clone()).unwrap(),
            "begin-base64 640 hello.txt\nSGVsbG8sIFdvcmxkIQ==\n====\n"
        );

        // 57-byte line wraps at exactly 76 base64 chars per line.
        let long_input = vec![b'A'; 57 * 2 + 1];
        let wrapped = String::from_utf8(encode_b64(&long_input, None, None)).unwrap();
        let lines: Vec<&str> = wrapped.lines().collect();
        assert_eq!(lines[0], "begin-base64 644 -");
        assert_eq!(lines[1].len(), 76);
        assert_eq!(lines[2].len(), 76);
        assert_eq!(lines[3], "QQ==");
        assert_eq!(lines[4], "====");

        // Auto-bidding via FilterCode::Uu / support_filter_all reports FilterCode::Uu ("uu")
        // matching libarchive 3.8.12.
        let mut b = FilterChain::builder();
        b.support_filter_all().unwrap();
        let mut chain = b.open_slice(&encoded).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Uu]);
        assert_eq!(chain.active_filter_names(), vec!["uu"]);

        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"Hello, World!");

        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"hello.txt".as_slice()));
        assert_eq!(meta.mode, Some(0o100_640));
    }

    #[test]
    fn b64_roundtrip_empty_all_remainders_large_and_chunked() {
        // Empty payload
        let empty = encode_b64(b"", None, None);
        assert_eq!(empty, b"begin-base64 644 -\n====\n");
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::B64).unwrap();
        let mut chain = b.open_slice(&empty).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Uu]);
        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert!(decoded.is_empty());

        for size in [1usize, 2, 3, 56, 57, 58, 114, 150 * 1024 + 5] {
            let payload: Vec<u8> = (0..size).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
            let encoded = encode_b64(&payload, Some("600"), Some("data.bin"));

            let mut builder = FilterChain::builder();
            builder.support_filter(read_bidder());
            let mut reader = builder.open_slice(&encoded).unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(out, payload, "mismatch for size {size}");
        }

        // Explicit append_filter_by_code(FilterCode::B64) + 1-byte chunking
        let payload = b"streaming b64 test with binary \x00\x01\xfe\xff bytes!";
        let encoded = encode_b64(payload, None, None);
        let mut builder = FilterChain::builder();
        builder.append_filter_by_code(FilterCode::B64).unwrap();
        let mut reader = builder
            .open(Box::new(SliceReadSource::new(&encoded).with_chunk_size(1)))
            .unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn b64_gnu_encoded_name_and_error_handling() {
        // GNU begin-base64-encoded header: "Zm9vL3Rlc3Q=" -> "foo/test"
        let wire = b"Preamble line\nbegin-base64-encoded 4755 Zm9vL3Rlc3Q=\nSGVsbG8=\n====\n";
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::B64).unwrap();
        let mut chain = b.open_slice(wire).unwrap();
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello");
        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"foo/test".as_slice()));
        assert_eq!(meta.mode, Some(0o100_755));

        // Truncated base64 stream without `====`
        let truncated = b"begin-base64 644 t\nSGVsbG8=\n";
        let mut b2 = FilterChain::builder();
        b2.support_filter_by_code(FilterCode::B64).unwrap();
        let res2 = b2.open_slice(truncated).and_then(|mut c| {
            let mut tmp = Vec::new();
            c.read_to_end(&mut tmp).map_err(ArchiveError::from)?;
            Ok(tmp)
        });
        assert!(res2.is_err());

        // Invalid base64 body character
        let corrupt = b"begin-base64 644 bad\nSGVsbG8=\n!!!!\n====\n";
        let mut b3 = FilterChain::builder();
        b3.support_filter_by_code(FilterCode::B64).unwrap();
        let res3 = b3.open_slice(corrupt).and_then(|mut c| {
            let mut tmp = Vec::new();
            c.read_to_end(&mut tmp).map_err(ArchiveError::from)?;
            Ok(tmp)
        });
        assert!(res3.is_err());
    }

    #[test]
    fn b64_options_and_filter_metadata() {
        let mut wchain = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        wchain.add_filter_by_code(FilterCode::B64).unwrap();
        assert_eq!(wchain.filter_name(0), Some("b64encode"));
        assert_eq!(wchain.filter_code(0), Some(FilterCode::Uu));

        assert_eq!(
            wchain
                .set_option(Some("b64encode"), "mode", Some("600"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            wchain
                .set_option(Some("b64encode"), "name", Some("out.tar"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            wchain
                .set_option(Some("b64encode"), "bogus", Some("1"))
                .unwrap(),
            OptionOutcome::UnknownOption
        );
        assert_eq!(
            wchain
                .set_option(Some("b64encode"), "mode", Some("999"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            wchain
                .set_option(Some("b64encode"), "name", None)
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
    }

    #[test]
    fn b64encode_default_blocking_disables_last_block_padding() {
        let mut out = Vec::new();
        {
            // Default BlockConfig (bytes_per_block = 10240, bytes_in_last_block = -1)
            let mut chain = WriteFilterChain::from_writer(&mut out);
            chain.add_filter_by_name("b64encode").unwrap();
            chain.open().unwrap();
            chain.write(b"Hello, World!").unwrap();
            chain.close().unwrap();
            assert_eq!(chain.bytes_in_last_block(), 1);
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "begin-base64 644 -\nSGVsbG8sIFdvcmxkIQ==\n====\n"
        );
    }
}
