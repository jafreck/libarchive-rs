//! Magic detection and structured unsupported-filter stubs for filters that
//! require external programs in upstream libarchive (`lrzip`, `grzip`, and
//! user-supplied `program` filters).
//!
//! Per the pure-Rust safety contract, this crate **never** spawns child
//! processes or shells out to external binaries. Instead:
//! - Read bidders detect exact `lrzip` / `grzip` / custom program magic bytes
//!   matching libarchive 3.8.12 (`archive_read_support_filter_lrzip.c`,
//!   `archive_read_support_filter_grzip.c`, `archive_read_support_filter_program.c`).
//! - Initializing any of these filters returns a structured
//!   [`ArchiveError::unsupported`] diagnostic.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// 4-byte `lrzip` header magic (`"LRZI"`).
pub const LRZIP_MAGIC: &[u8; 4] = b"LRZI";

/// 12-byte `grzip` header magic (`"GRZipII\0\x02\x04:)"`).
pub const GRZIP_MAGIC: &[u8; 12] = &[
    0x47, 0x52, 0x5a, 0x69, 0x70, 0x49, 0x49, 0x00, 0x02, 0x04, 0x3a, 0x29,
];

/// Read filter bidder detecting `lrzip` streams (v0.6..=v0.10) without spawning
/// an external `lrzip` binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct LrzipBidder;

impl LrzipBidder {
    /// Create a new `lrzip` bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for LrzipBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lrzip
    }

    #[inline]
    fn name(&self) -> &str {
        "lrzip"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        // Matches archive_read_support_filter_lrzip.c:
        // first 4 bytes == "LRZI", major == 0, minor in 6..=10 -> 48 verified bits.
        let Some(p) = upstream.peek_exact(6)? else {
            return Ok(0);
        };
        if &p[..4] != LRZIP_MAGIC {
            return Ok(0);
        }
        if p[4] != 0 {
            return Ok(0);
        }
        if !(6..=10).contains(&p[5]) {
            return Ok(0);
        }
        Ok(48)
    }

    fn init<'a>(&self, _upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Err(ArchiveError::unsupported(
            "lrzip decompression is not supported in safe Rust (external program execution is disabled)",
        ))
    }
}

/// Read filter bidder detecting `grzip` streams without spawning an external
/// `grzip` binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrzipBidder;

impl GrzipBidder {
    /// Create a new `grzip` bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for GrzipBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Grzip
    }

    #[inline]
    fn name(&self) -> &str {
        "grzip"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        // Matches archive_read_support_filter_grzip.c: exact 12-byte magic -> 96 bits.
        let Some(p) = upstream.peek_exact(GRZIP_MAGIC.len())? else {
            return Ok(0);
        };
        if &p[..GRZIP_MAGIC.len()] != GRZIP_MAGIC {
            return Ok(0);
        }
        Ok((GRZIP_MAGIC.len() * 8) as i32)
    }

    fn init<'a>(&self, _upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Err(ArchiveError::unsupported(
            "grzip decompression is not supported in safe Rust (external program execution is disabled)",
        ))
    }
}

/// Read filter bidder matching an optional signature for an external program
/// filter (`archive_read_support_filter_program_signature`), returning a
/// structured unsupported error on initialization without spawning a process.
#[derive(Debug)]
pub struct ProgramBidder {
    command: String,
    description: String,
    signature: Vec<u8>,
    inhibited: AtomicBool,
}

impl ProgramBidder {
    /// Create an unchecked external-program bidder (bids `i32::MAX` once, then inhibits).
    pub fn new(command: impl Into<String>) -> Self {
        let command = command.into();
        let description = format!("Program: {command}");
        Self {
            command,
            description,
            signature: Vec::new(),
            inhibited: AtomicBool::new(false),
        }
    }

    /// Create an external-program bidder gated on an exact leading `signature`.
    ///
    /// Mirrors `archive_read_support_filter_program_signature`: rejects
    /// signatures larger than `i32::MAX / 8` bytes.
    pub fn with_signature(command: impl Into<String>, signature: &[u8]) -> ArchiveResult<Self> {
        if signature.len() > (i32::MAX as usize) / 8 {
            return Err(ArchiveError::programmer("Signature too large"));
        }
        let command = command.into();
        let description = format!("Program: {command}");
        Ok(Self {
            command,
            description,
            signature: signature.to_vec(),
            inhibited: AtomicBool::new(false),
        })
    }

    /// Return the configured command string.
    #[inline]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Return the configured signature bytes (empty if unchecked).
    #[inline]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl ReadFilterBidder for ProgramBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Program
    }

    #[inline]
    fn name(&self) -> &str {
        &self.description
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        if !self.signature.is_empty() {
            let Some(p) = upstream.peek_exact(self.signature.len())? else {
                return Ok(0);
            };
            if &p[..self.signature.len()] != self.signature.as_slice() {
                return Ok(0);
            }
            return Ok((self.signature.len() * 8) as i32);
        }

        if self.inhibited.swap(true, Ordering::AcqRel) {
            return Ok(0);
        }
        Ok(i32::MAX)
    }

    fn init<'a>(&self, _upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Err(ArchiveError::unsupported(format!(
            "External read filter program '{}' is not supported in safe Rust (child process execution is disabled)",
            self.command
        )))
    }
}

/// Supported `lrzip` sub-compression option values from `archive_write_add_filter_lrzip.c`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LrzipCompression {
    #[default]
    Lzma,
    Bzip2,
    Gzip,
    Lzo,
    None,
    Zpaq,
}

/// Write filter stub for `lrzip` (`archive_write_add_filter_lrzip.c`).
///
/// Validates options identically to libarchive, then returns a structured
/// unsupported error on `open()` without spawning a child process.
#[derive(Debug, Default, Clone)]
pub struct LrzipWriteFilter {
    compression: LrzipCompression,
    compression_level: Option<u8>,
}

impl LrzipWriteFilter {
    /// Create a new `lrzip` write filter stub.
    #[inline]
    pub const fn new() -> Self {
        Self {
            compression: LrzipCompression::Lzma,
            compression_level: None,
        }
    }

    /// Return the parsed `compression` option value.
    #[inline]
    pub const fn compression(&self) -> LrzipCompression {
        self.compression
    }

    /// Return the parsed `compression-level` (`1..=9`), if configured.
    #[inline]
    pub const fn compression_level(&self) -> Option<u8> {
        self.compression_level
    }
}

impl WriteFilter for LrzipWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lrzip
    }

    #[inline]
    fn name(&self) -> &str {
        "lrzip"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression option requires an argument",
                    ));
                };
                self.compression = match val {
                    "bzip2" => LrzipCompression::Bzip2,
                    "gzip" => LrzipCompression::Gzip,
                    "lzo" => LrzipCompression::Lzo,
                    "none" => LrzipCompression::None,
                    "zpaq" => LrzipCompression::Zpaq,
                    _ => {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "compression invalid",
                        ));
                    }
                };
                Ok(OptionOutcome::Ok)
            }
            "compression-level" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                };
                let bytes = val.as_bytes();
                if bytes.len() != 1 || !(b'1'..=b'9').contains(&bytes[0]) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                }
                self.compression_level = Some(bytes[0] - b'0');
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "lrzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }

    fn write(&mut self, _data: &[u8], _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "lrzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }

    fn finish(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "lrzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }
}

/// Write filter stub for `grzip` (`archive_write_add_filter_grzip.c`).
///
/// Returns a structured unsupported error on `open()` without spawning a child
/// process.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrzipWriteFilter;

impl GrzipWriteFilter {
    /// Create a new `grzip` write filter stub.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl WriteFilter for GrzipWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Grzip
    }

    #[inline]
    fn name(&self) -> &str {
        "grzip"
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "grzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }

    fn write(&mut self, _data: &[u8], _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "grzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }

    fn finish(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(
            "grzip compression is not supported in safe Rust (external program execution is disabled)",
        ))
    }
}

/// Write filter stub for external program filters
/// (`archive_write_add_filter_program.c`).
///
/// Never spawns a child process; returns a structured unsupported error on
/// `open()`.
#[derive(Debug, Clone)]
pub struct ProgramWriteFilter {
    command: String,
    description: String,
}

impl ProgramWriteFilter {
    /// Create a new external-program write filter stub.
    pub fn new(command: impl Into<String>) -> Self {
        let command = command.into();
        let description = format!("Program: {command}");
        Self {
            command,
            description,
        }
    }

    /// Return the configured command string.
    #[inline]
    pub fn command(&self) -> &str {
        &self.command
    }
}

impl WriteFilter for ProgramWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Program
    }

    #[inline]
    fn name(&self) -> &str {
        &self.description
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(format!(
            "External write filter program '{}' is not supported in safe Rust (child process execution is disabled)",
            self.command
        )))
    }

    fn write(&mut self, _data: &[u8], _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(format!(
            "External write filter program '{}' is not supported in safe Rust (child process execution is disabled)",
            self.command
        )))
    }

    fn finish(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        Err(ArchiveError::unsupported(format!(
            "External write filter program '{}' is not supported in safe Rust (child process execution is disabled)",
            self.command
        )))
    }
}

/// Construct a boxed `lrzip` read filter bidder.
pub fn lrzip_read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(LrzipBidder::new())
}

/// Construct a boxed `grzip` read filter bidder.
pub fn grzip_read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(GrzipBidder::new())
}

/// Construct a boxed unchecked external-program read filter bidder.
pub fn program_read_bidder(command: impl Into<String>) -> Box<dyn ReadFilterBidder> {
    Box::new(ProgramBidder::new(command))
}

/// Construct a boxed signature-checked external-program read filter bidder.
pub fn program_read_bidder_with_signature(
    command: impl Into<String>,
    signature: &[u8],
) -> ArchiveResult<Box<dyn ReadFilterBidder>> {
    Ok(Box::new(ProgramBidder::with_signature(command, signature)?))
}

/// Construct a boxed `lrzip` write filter stub.
pub fn lrzip_write_filter() -> Box<dyn WriteFilter> {
    Box::new(LrzipWriteFilter::new())
}

/// Construct a boxed `grzip` write filter stub.
pub fn grzip_write_filter() -> Box<dyn WriteFilter> {
    Box::new(GrzipWriteFilter::new())
}

/// Construct a boxed external-program write filter stub.
pub fn program_write_filter(command: impl Into<String>) -> Box<dyn WriteFilter> {
    Box::new(ProgramWriteFilter::new(command))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::ArchiveStatus;
    use crate::filters::chain::FilterNode;
    use crate::filters::none::{SliceReadSource, VecWriteSink};
    use crate::filters::traits::FilterLimits;

    fn node_for(data: &[u8]) -> FilterNode<'_> {
        FilterNode::from_source(
            Box::new(SliceReadSource::new(data)),
            FilterLimits::default(),
        )
    }

    #[test]
    fn lrzip_bidder_validates_exact_header_range() {
        let bidder = LrzipBidder::new();
        assert_eq!(bidder.code(), FilterCode::Lrzip);
        assert_eq!(bidder.name(), "lrzip");

        for minor in 6u8..=10 {
            let hdr = [b'L', b'R', b'Z', b'I', 0, minor];
            assert_eq!(bidder.bid(&mut node_for(&hdr)).unwrap(), 48);
        }

        // Invalid major, minor, magic, or truncated
        assert_eq!(bidder.bid(&mut node_for(b"LRZI\x01\x06")).unwrap(), 0);
        assert_eq!(bidder.bid(&mut node_for(b"LRZI\x00\x05")).unwrap(), 0);
        assert_eq!(bidder.bid(&mut node_for(b"LRZI\x00\x0b")).unwrap(), 0);
        assert_eq!(bidder.bid(&mut node_for(b"LRZ!\x00\x06")).unwrap(), 0);
        assert_eq!(bidder.bid(&mut node_for(b"LRZI\x00")).unwrap(), 0);

        let err = match bidder.init(Box::new(node_for(b"LRZI\x00\x06"))) {
            Ok(_) => panic!("lrzip init must return unsupported error"),
            Err(e) => e,
        };
        assert_eq!(err.status(), ArchiveStatus::Failed);
    }

    #[test]
    fn grzip_bidder_validates_exact_12_byte_magic() {
        let bidder = GrzipBidder::new();
        assert_eq!(bidder.code(), FilterCode::Grzip);
        assert_eq!(bidder.name(), "grzip");

        assert_eq!(bidder.bid(&mut node_for(GRZIP_MAGIC)).unwrap(), 96);

        let mut bad = *GRZIP_MAGIC;
        bad[11] ^= 0x01;
        assert_eq!(bidder.bid(&mut node_for(&bad)).unwrap(), 0);
        assert_eq!(bidder.bid(&mut node_for(&GRZIP_MAGIC[..11])).unwrap(), 0);

        let err = match bidder.init(Box::new(node_for(GRZIP_MAGIC))) {
            Ok(_) => panic!("grzip init must return unsupported error"),
            Err(e) => e,
        };
        assert_eq!(err.status(), ArchiveStatus::Failed);
    }

    #[test]
    fn program_bidder_signature_and_inhibit_semantics() {
        let unchecked = ProgramBidder::new("cat");
        assert_eq!(unchecked.code(), FilterCode::Program);
        assert_eq!(unchecked.name(), "Program: cat");
        assert_eq!(unchecked.command(), "cat");
        assert!(unchecked.signature().is_empty());

        let mut node = node_for(b"anything");
        assert_eq!(unchecked.bid(&mut node).unwrap(), i32::MAX);
        // Second bid is inhibited to prevent infinite loops
        assert_eq!(unchecked.bid(&mut node).unwrap(), 0);

        let sig = ProgramBidder::with_signature("myfilt", b"MAGIC").unwrap();
        assert_eq!(sig.signature(), b"MAGIC");
        assert_eq!(sig.bid(&mut node_for(b"MAGIC123")).unwrap(), 40);
        assert_eq!(sig.bid(&mut node_for(b"NOPE")).unwrap(), 0);
        assert_eq!(sig.bid(&mut node_for(b"MAGI")).unwrap(), 0);
    }

    #[test]
    fn lrzip_grzip_program_write_stubs_options_and_errors() {
        let mut lrzip = LrzipWriteFilter::new();
        assert_eq!(lrzip.code(), FilterCode::Lrzip);
        assert_eq!(lrzip.compression(), LrzipCompression::Lzma);
        assert_eq!(lrzip.compression_level(), None);

        for (opt, expected) in [
            ("bzip2", LrzipCompression::Bzip2),
            ("gzip", LrzipCompression::Gzip),
            ("lzo", LrzipCompression::Lzo),
            ("none", LrzipCompression::None),
            ("zpaq", LrzipCompression::Zpaq),
        ] {
            assert_eq!(
                lrzip.set_option("compression", Some(opt)).unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(lrzip.compression(), expected);
        }
        assert!(lrzip.set_option("compression", None).is_err());
        assert!(lrzip.set_option("compression", Some("bogus")).is_err());

        for lvl in 1u8..=9 {
            let s = lvl.to_string();
            assert_eq!(
                lrzip.set_option("compression-level", Some(&s)).unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(lrzip.compression_level(), Some(lvl));
        }
        assert!(lrzip.set_option("compression-level", Some("0")).is_err());
        assert!(lrzip.set_option("compression-level", Some("10")).is_err());
        assert_eq!(
            lrzip.set_option("other", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );

        let mut sink = VecWriteSink::new();
        assert_eq!(
            lrzip.open(&mut sink).unwrap_err().status(),
            ArchiveStatus::Failed
        );

        let mut grzip = GrzipWriteFilter::new();
        assert_eq!(
            grzip.open(&mut sink).unwrap_err().status(),
            ArchiveStatus::Failed
        );

        let mut prog = ProgramWriteFilter::new("lzop");
        assert_eq!(prog.name(), "Program: lzop");
        assert_eq!(prog.command(), "lzop");
        assert_eq!(
            prog.open(&mut sink).unwrap_err().status(),
            ArchiveStatus::Failed
        );
    }
}
