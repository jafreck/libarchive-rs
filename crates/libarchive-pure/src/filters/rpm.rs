//! Streaming pure-Rust RPM read-only filter stripping the RPM lead and
//! signature/main header sections to expose the embedded payload stream.
//!
//! Mirrors `libarchive/archive_read_support_filter_rpm.c` from libarchive
//! 3.8.12 with release-safe checked integer arithmetic and O(1) memory usage.

use crate::core::codes::FilterCode;
use crate::core::endian::{be32dec, checked_add_u64, checked_mul_u64};
use crate::core::error::{ArchiveError, ArchiveResult};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream};

/// 4-byte RPM lead magic (`\xED\xAB\xEE\xDB`).
pub const RPM_LEAD_MAGIC: [u8; 4] = [0xED, 0xAB, 0xEE, 0xDB];

/// 4-byte RPM header structure magic (`\x8E\xAD\xE8\x01`).
pub const RPM_HEADER_MAGIC: [u8; 4] = [0x8E, 0xAD, 0xE8, 0x01];

/// Fixed size of the RPM Lead section (`96` bytes).
pub const RPM_LEAD_SIZE: u64 = 96;

/// Minimum size of an RPM Header intro block (`16` bytes).
pub const RPM_MIN_HEAD_SIZE: usize = 16;

/// Read filter bidder for RPM packages (`archive_read_support_filter_rpm.c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RpmReadBidder;

impl RpmReadBidder {
    /// Construct a new `rpm` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for RpmReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Rpm
    }

    #[inline]
    fn name(&self) -> &str {
        "rpm"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let Some(p) = upstream.peek_exact(8)? else {
            return Ok(0);
        };

        let mut bits_checked: i32 = 0;

        // Verify Header Magic Bytes: 0xED 0xAB 0xEE 0xDB
        if p[..4] != RPM_LEAD_MAGIC {
            return Ok(0);
        }
        bits_checked += 32;

        // Check major version (3 or 4).
        if p[4] != 3 && p[4] != 4 {
            return Ok(0);
        }
        bits_checked += 8;

        // Check package type: binary (0x0000) or source (0x0001).
        if p[6] != 0 {
            return Ok(0);
        }
        bits_checked += 8;
        if p[7] != 0 && p[7] != 1 {
            return Ok(0);
        }
        bits_checked += 8;

        Ok(bits_checked)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(RpmReadFilter::new(upstream)))
    }
}

/// Streaming read filter that skips the 96-byte RPM lead, all RPM header
/// sections (signature + main headers), and inter-section NUL padding, then
/// streams the embedded payload directly from upstream.
pub struct RpmReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    data_reached: bool,
}

impl<'a> RpmReadFilter<'a> {
    /// Wrap `upstream` in an RPM prologue-stripping filter.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            data_reached: false,
        }
    }

    /// Skip trailing NUL padding bytes after an RPM header section.
    ///
    /// Mirrors `skip_padding()` in `archive_read_support_filter_rpm.c`.
    fn skip_padding(&mut self) -> ArchiveResult<()> {
        loop {
            let buf = self.upstream.peek_available()?;
            if buf.is_empty() {
                return Err(ArchiveError::file_format("Truncated rpm file"));
            }
            let avail = buf.len();
            let count = buf.iter().take_while(|&&b| b == 0).count();
            if count > 0 {
                self.upstream.consume(count as u64)?;
            }
            if count < avail {
                return Ok(());
            }
        }
    }

    /// Skip the 96-byte RPM lead and one or more RPM header sections.
    ///
    /// Mirrors `skip_prologue()` in `archive_read_support_filter_rpm.c`.
    fn skip_prologue(&mut self) -> ArchiveResult<()> {
        // Skip 96-byte lead.
        let skipped = self.upstream.skip(RPM_LEAD_SIZE)?;
        if skipped < RPM_LEAD_SIZE {
            return Err(ArchiveError::file_format("Truncated rpm file"));
        }

        let mut seen_header = false;

        loop {
            let Some(h) = self.upstream.peek_exact(RPM_MIN_HEAD_SIZE)? else {
                return Err(ArchiveError::file_format("Truncated rpm file"));
            };

            if h[..4] != RPM_HEADER_MAGIC {
                break;
            }

            seen_header = true;

            let section = u64::from(
                be32dec(&h[8..12])
                    .ok_or_else(|| ArchiveError::file_format("Truncated rpm file"))?,
            );
            let bytes = u64::from(
                be32dec(&h[12..16])
                    .ok_or_else(|| ArchiveError::file_format("Truncated rpm file"))?,
            );

            let index_len = checked_mul_u64(section, 16, "RPM header index size")?;
            let length = checked_add_u64(RPM_MIN_HEAD_SIZE as u64, index_len, "RPM header length")?;
            let length = checked_add_u64(length, bytes, "RPM header length")?;

            let skipped = self.upstream.skip(length)?;
            if skipped < length {
                return Err(ArchiveError::file_format("Truncated rpm file"));
            }

            self.skip_padding()?;
        }

        if !seen_header {
            return Err(ArchiveError::file_format("Unrecognized rpm header"));
        }

        Ok(())
    }
}

impl ReadFilter for RpmReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Rpm
    }

    #[inline]
    fn name(&self) -> &str {
        "rpm"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if !self.data_reached {
            self.skip_prologue()?;
            self.data_reached = true;
        }
        self.upstream.read_into(dst)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

/// Construct a boxed `rpm` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(RpmReadBidder::new())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use crate::core::codes::FilterCode;
    use crate::core::error::ArchiveStatus;

    use crate::filters::chain::FilterChain;
    use crate::filters::none::SliceReadSource;

    use super::*;

    /// Build a synthetic RPM byte stream with lead, optional headers (with
    /// optional NUL padding after each header), and payload.
    fn build_rpm(
        major: u8,
        minor: u8,
        pkg_type: u16,
        headers: &[(u32, usize, usize)], // (index_entries, data_bytes, trailing_nul_pad)
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        // 96-byte Lead
        let mut lead = [0u8; 96];
        lead[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        lead[4] = major;
        lead[5] = minor;
        lead[6..8].copy_from_slice(&pkg_type.to_be_bytes());
        out.extend_from_slice(&lead);

        // Header sections
        for &(entries, data_len, pad) in headers {
            out.extend_from_slice(&RPM_HEADER_MAGIC);
            out.extend_from_slice(&0u32.to_be_bytes()); // reserved
            out.extend_from_slice(&entries.to_be_bytes());
            out.extend_from_slice(&(data_len as u32).to_be_bytes());
            // Index entries (16 bytes each)
            out.resize(out.len() + (entries as usize) * 16, 0x11);
            // Data store
            out.resize(out.len() + data_len, 0x22);
            // Inter-section NUL padding (e.g., 8-byte alignment after signature header)
            out.resize(out.len() + pad, 0x00);
        }

        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn rpm_bidding_checks_magic_version_and_type() {
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Rpm).unwrap();

        // Valid v3 binary and v4 source packages bid 56.
        for (major, pkg_type) in [(3u8, 0u16), (3, 1), (4, 0), (4, 1)] {
            let rpm = build_rpm(
                major,
                0,
                pkg_type,
                &[(1, 4, 4), (2, 10, 0)],
                b"070701payload-cpio-data-here!",
            );
            let mut node = FilterNode::from_source(
                Box::new(SliceReadSource::new(&rpm)),
                crate::filters::traits::FilterLimits::default(),
            );
            assert_eq!(RpmReadBidder::new().bid(&mut node).unwrap(), 56);
        }

        // Invalid major version (2 or 5), invalid package type (2, 0x0100), wrong magic, or short input
        for bad in [
            &[0xED, 0xAB, 0xEE, 0xDB, 2, 0, 0, 0][..],
            &[0xED, 0xAB, 0xEE, 0xDB, 5, 0, 0, 0][..],
            &[0xED, 0xAB, 0xEE, 0xDB, 3, 0, 0, 2][..],
            &[0xED, 0xAB, 0xEE, 0xDB, 3, 0, 1, 0][..],
            &[0x00, 0xAB, 0xEE, 0xDB, 3, 0, 0, 0][..],
            &[0xED, 0xAB, 0xEE, 0xDB, 3, 0, 0][..],
        ] {
            let mut node = FilterNode::from_source(
                Box::new(SliceReadSource::new(bad)),
                crate::filters::traits::FilterLimits::default(),
            );
            assert_eq!(RpmReadBidder::new().bid(&mut node).unwrap(), 0);
        }
    }

    #[test]
    fn rpm_strips_lead_signature_and_main_headers_and_exposes_payload() {
        let payload = b"07070100000001000081a4000000000000000000000001TRAILER!!!";
        // Signature header (2 entries, 13 bytes data, 3 bytes NUL pad to 8-byte boundary)
        // + Main header (5 entries, 64 bytes data, 0 pad)
        let rpm = build_rpm(3, 0, 0, &[(2, 13, 3), (5, 64, 0)], payload);

        let mut b = FilterChain::builder();
        b.support_filter_all().unwrap();
        let mut chain = b.open_slice(&rpm).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Rpm]);
        assert_eq!(chain.active_filter_names(), vec!["rpm"]);

        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);

        // Also test with tiny 3-byte upstream chunks (exercises streaming skip_padding)
        let rpm_big_pad = build_rpm(4, 0, 1, &[(1, 1, 19), (1, 2, 0)], payload);
        let mut b2 = FilterChain::builder();
        b2.support_filter_by_code(FilterCode::Rpm).unwrap();
        let mut chain2 = b2
            .open(Box::new(
                SliceReadSource::new(&rpm_big_pad)
                    .with_chunk_size(3)
                    .with_skippable(false)
                    .with_seekable(false),
            ))
            .unwrap();
        let mut out2 = Vec::new();
        chain2.read_to_end(&mut out2).unwrap();
        assert_eq!(out2, payload);
    }

    #[test]
    fn rpm_stacked_with_uu_payload_auto_bids_both_layers() {
        // Embed a UU-encoded payload inside an RPM to verify multi-layer auto-bidding.
        let uu_payload = b"begin 644 inner.txt\n#0V%T\n`\nend\n";
        let rpm = build_rpm(3, 0, 0, &[(1, 8, 8), (1, 16, 0)], uu_payload);

        let mut b = FilterChain::builder();
        b.support_filter_all().unwrap();
        let mut chain = b.open_slice(&rpm).unwrap();
        // active_filter_codes/names report innermost-to-outermost order (matching archive_filter_code).
        assert_eq!(
            chain.active_filter_codes(),
            vec![FilterCode::Uu, FilterCode::Rpm]
        );
        assert_eq!(chain.active_filter_names(), vec!["uu", "rpm"]);

        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Cat");
    }

    #[test]
    fn rpm_rejects_missing_header_truncation_and_oversized_counts() {
        // Lead followed by non-RPM header bytes -> "Unrecognized rpm header"
        let no_hdr = build_rpm(3, 0, 0, &[], b"NOT_AN_RPM_HEADER_SECTION");
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Rpm).unwrap();
        let err = match b.open_slice(&no_hdr) {
            Ok(_) => panic!("expected unrecognized rpm header error"),
            Err(e) => e,
        };
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert!(err.message().contains("Unrecognized rpm header"));

        // Truncated inside lead (only 40 bytes)
        let short_lead = build_rpm(3, 0, 0, &[], b"")[..40].to_vec();
        let mut b2 = FilterChain::builder();
        b2.support_filter_by_code(FilterCode::Rpm).unwrap();
        let err2 = match b2.open_slice(&short_lead) {
            Ok(_) => panic!("expected truncated rpm error"),
            Err(e) => e,
        };
        assert!(err2.message().contains("Truncated rpm file"));

        // Truncated inside header data (huge u32 section count 0xFFFF_FFFF, zero panic/OOM)
        let mut crafted = vec![0u8; 96];
        crafted[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        crafted[4] = 3;
        crafted.extend_from_slice(&RPM_HEADER_MAGIC);
        crafted.extend_from_slice(&0u32.to_be_bytes());
        crafted.extend_from_slice(&u32::MAX.to_be_bytes());
        crafted.extend_from_slice(&u32::MAX.to_be_bytes());
        crafted.extend_from_slice(b"short");
        let mut b3 = FilterChain::builder();
        b3.support_filter_by_code(FilterCode::Rpm).unwrap();
        let err3 = match b3.open_slice(&crafted) {
            Ok(_) => panic!("expected truncated rpm error for oversized header"),
            Err(e) => e,
        };
        assert!(err3.message().contains("Truncated rpm file"));

        // Truncated right after header (only NUL padding, no payload)
        let only_pad = build_rpm(3, 0, 0, &[(1, 4, 8)], b"");
        let mut b4 = FilterChain::builder();
        b4.support_filter_by_code(FilterCode::Rpm).unwrap();
        let err4 = match b4.open_slice(&only_pad) {
            Ok(_) => panic!("expected truncated rpm error after padding"),
            Err(e) => e,
        };
        assert!(err4.message().contains("Truncated rpm file"));
    }
}
