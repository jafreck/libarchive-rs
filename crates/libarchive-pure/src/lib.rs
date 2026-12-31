//! 100% safe-Rust (`#![forbid(unsafe_code)]`) streaming archive library
//! compatible with `libarchive 3.8.12`.
//!
//! # Quick Example
//!
//! Create a `.tar.gz` archive in memory and stream it back with [`std::io::Read`]:
//!
//! ```
//! # #[cfg(feature = "tar")]
//! # fn main() -> libarchive_pure::ArchiveResult<()> {
//! use libarchive_pure::{FilterCode, FormatCode, Reader, Writer};
//!
//! // Write an in-memory .tar.gz archive
//! let mut bytes = Vec::new();
//! {
//!     let mut writer = Writer::builder()
//!         .format(FormatCode::TAR_PAX_RESTRICTED)
//!         .filter(FilterCode::Gzip)
//!         .open_vec(&mut bytes)?;
//!     writer.append_bytes("hello.txt", b"Hello from libarchive-pure!")?;
//!     writer.finish()?;
//! }
//!
//! // Read it back with automatic format and filter detection
//! let mut reader = Reader::from_bytes(&bytes)?;
//! while let Some(mut entry) = reader.next_entry()? {
//!     assert_eq!(entry.pathname(), Some("hello.txt"));
//!     let contents = entry.read_string()?;
//!     assert_eq!(contents, "Hello from libarchive-pure!");
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "tar"))]
//! # fn main() {}
//! ```
//!
//! # API Layers
//!
//! - **Idiomatic Rust API (crate root):** [`Reader`], [`ReaderBuilder`],
//!   [`Entry`], [`Entries`], [`Writer`], [`WriterBuilder`], [`EntryWriter`],
//!   [`ArchiveEntry`], [`ErrorKind`], and safe disk extraction via
//!   [`Reader::extract_to`] / [`Reader::extract_all`].
//! - **C-parity API ([`compat`]):** Full `libarchive 3.8.12` state-machine
//!   interface (`ArchiveReader`, `ArchiveWriter`, `ARCHIVE_*` constants, custom
//!   sources/sinks, and format factories).
//!
//! # Cargo Features
//!
//! All formats are enabled by default (`default = ["all"]`). Disable defaults
//! to compile only the formats you need:
//!
//! - `tar` — PAX, USTAR, GNU tar, V7 tar (including sparse files)
//! - `cpio-ar` — CPIO (`odc`/`newc`/`bin`/`pwb`/`crc`), AR, SHAR, WARC, raw, empty
//! - `zip` — ZIP / ZIP64 (including ZipCrypto & WinZip AES)
//! - `seven-zip` — 7-Zip (`.7z`)
//! - `iso9660` — ISO 9660 (Rock Ridge, Joliet, El Torito, zisofs)
//! - `mtree` — mtree v1/v2
//! - `xar` — XAR v1
//! - `legacy` — read-only RAR4, RAR5, CAB, and LHA/LZH

#![forbid(unsafe_code)]

#[cfg(windows)]
compile_error!(
    "libarchive-pure only supports Unix platforms (Linux, macOS, and BSDs); Windows is not supported."
);

mod api;
pub mod compat;

#[allow(dead_code, unused_imports)]
pub(crate) mod core;
#[allow(dead_code, unused_imports)]
pub(crate) mod crypto;
#[allow(dead_code, unused_imports)]
pub(crate) mod disk;
#[allow(dead_code, unused_imports)]
pub(crate) mod engine;
#[allow(dead_code, unused_imports)]
pub(crate) mod entry;
#[allow(dead_code, unused_imports)]
pub(crate) mod ext;
#[allow(dead_code, unused_imports)]
pub(crate) mod filters;
#[allow(dead_code, unused_imports)]
pub(crate) mod formats;
#[allow(dead_code, unused_imports)]
#[path = "match_/mod.rs"]
pub(crate) mod r#match;
#[allow(dead_code, unused_imports)]
#[cfg(feature = "ppmd")]
pub(crate) mod ppmd;
#[allow(dead_code, unused_imports)]
pub(crate) mod read_formats;
#[allow(dead_code, unused_imports)]
pub(crate) mod write_formats;

// ---------------------------------------------------------------------------
// Idiomatic Rust public API (crate root)
// ---------------------------------------------------------------------------

pub use crate::api::{Entries, Entry, EntryWriter, Reader, ReaderBuilder, Writer, WriterBuilder};
pub use crate::core::codes::{
    EncryptionStatus, ExtractFlags, FilterCode, FormatCode, MatchFlags, ReadDiskFlags,
};
pub use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ErrorKind};
pub use crate::core::version::{
    archive_version_details, archive_version_number, archive_version_string,
};
pub use crate::disk::read_disk::{ArchiveReadDisk, SymlinkMode};
pub use crate::disk::write_disk::ArchiveWriteDisk;
pub use crate::engine::FilterLimits;
pub use crate::entry::{
    AclEntry, ArchiveAcl, ArchiveEntry, DigestType, EntryStat, FileType, LinkResolver,
    LinkStrategy, SparseEntry, SparseList, SymlinkType, XattrEntry, XattrList,
};
pub use crate::r#match::{ArchiveMatch, PathMatchFlags};

#[cfg(test)]
mod tests {
    use crate::compat::*;

    #[cfg(feature = "tar")]
    fn make_reg_entry(path: &str, payload: &[u8]) -> ArchiveEntry {
        ArchiveEntry::new_file(path, payload.len() as u64)
            .with_mtime(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
    }

    #[cfg(feature = "tar")]
    fn write_archive_with<F>(configure: F, entries: &[(&str, &[u8])]) -> ArchiveResult<Vec<u8>>
    where
        F: FnOnce(&mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus>,
    {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            configure(&mut writer)?;
            writer.open_vec(&mut out)?;
            for (path, payload) in entries {
                let entry = make_reg_entry(path, payload);
                writer.write_header(&entry)?;
                if !payload.is_empty() {
                    writer.write_data(payload)?;
                }
                writer.finish_entry()?;
            }
            writer.close()?;
        }
        Ok(out)
    }

    #[cfg(feature = "tar")]
    type AutoReadOutput = (FormatCode, Vec<FilterCode>, Vec<(String, Vec<u8>)>);

    #[cfg(feature = "tar")]
    fn read_all_entries_auto(bytes: &[u8]) -> ArchiveResult<AutoReadOutput> {
        let mut reader = ArchiveReader::new();
        support_filter_all(&mut reader)?;
        support_format_all(&mut reader)?;
        reader.open_memory(bytes)?;

        let mut results = Vec::new();
        let mut entry = ArchiveEntry::new();
        while reader.next_header_into(&mut entry)? != ArchiveStatus::Eof {
            let name = entry
                .pathname_lossy()
                .map(|c| c.into_owned())
                .unwrap_or_default();
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf)?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            results.push((name, data));
        }

        let detected_format = reader.format();
        let active_filters = reader.active_filter_codes();
        reader.close()?;
        Ok((detected_format, active_filters, results))
    }

    #[test]
    fn facade_reexports_core_version_and_types() {
        assert_eq!(archive_version_number(), 3_008_012);
        assert!(archive_version_string().contains("libarchive 3.8.12"));

        let _reader = ArchiveReader::new();
        let _writer = ArchiveWriter::new();
        let _entry = ArchiveEntry::new();
        let _matcher = ArchiveMatch::new();
        let _read_disk = ArchiveReadDisk::new();
        let _write_disk = ArchiveWriteDisk::new();
        let _resolver = LinkResolver::new();
    }

    #[cfg(all(
        feature = "tar",
        feature = "cpio-ar",
        feature = "zip",
        feature = "seven-zip",
        feature = "xar"
    ))]
    #[test]
    fn cross_format_write_by_name_and_auto_read_roundtrip() {
        let sample_entries: &[(&str, &[u8])] = &[
            ("hello.txt", b"Hello from libarchive-rs facade!\n"),
            ("nested/data.bin", b"\x00\x01\x02\x03\xfe\xff"),
        ];

        let roundtrip_formats: &[(&str, FormatCode)] = &[
            ("pax", FormatCode::TAR),
            ("posix", FormatCode::TAR),
            ("paxr", FormatCode::TAR),
            ("rpax", FormatCode::TAR),
            ("bsdtar", FormatCode::TAR),
            ("ustar", FormatCode::TAR),
            ("gnutar", FormatCode::TAR),
            ("v7tar", FormatCode::TAR),
            ("oldtar", FormatCode::TAR),
            ("v7", FormatCode::TAR),
            ("cpio", FormatCode::CPIO),
            ("odc", FormatCode::CPIO),
            ("newc", FormatCode::CPIO),
            ("bin", FormatCode::CPIO),
            ("pwb", FormatCode::CPIO),
            ("zip", FormatCode::ZIP),
            ("7zip", FormatCode::SEVEN_ZIP),
            ("xar", FormatCode::XAR),
            ("warc", FormatCode::WARC),
        ];

        for &(name, expected_family) in roundtrip_formats {
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), sample_entries)
                .unwrap_or_else(|e| panic!("write failed for format '{name}': {e}"));

            let (fmt, filters, read_back) = read_all_entries_auto(&bytes)
                .unwrap_or_else(|e| panic!("auto-read failed for format '{name}': {e}"));

            assert_eq!(fmt.base(), expected_family, "format mismatch for '{name}'");
            assert!(filters.is_empty(), "unexpected filters for '{name}'");
            assert_eq!(read_back.len(), sample_entries.len());
            for ((exp_name, exp_data), (got_name, got_data)) in
                sample_entries.iter().zip(read_back.iter())
            {
                assert_eq!(got_name, exp_name);
                assert_eq!(got_data.as_slice(), *exp_data);
            }
        }
    }

    #[cfg(all(
        feature = "tar",
        feature = "cpio-ar",
        feature = "iso9660",
        feature = "mtree"
    ))]
    #[test]
    fn cross_format_ar_iso9660_mtree_shar_raw_and_empty_roundtrip() {
        for name in ["ar", "arbsd", "argnu", "arsvr4"] {
            let ar_entries: &[(&str, &[u8])] = &[
                ("member1.o", b"object-bytes-1"),
                ("member2.txt", b"hello-ar"),
            ];
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), ar_entries)
                .unwrap_or_else(|e| panic!("ar write failed for '{name}': {e}"));
            let (fmt, _, entries) = read_all_entries_auto(&bytes).unwrap();
            assert_eq!(fmt.base(), FormatCode::AR);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].0, "member1.o");
            assert_eq!(entries[0].1, b"object-bytes-1");
            assert_eq!(entries[1].0, "member2.txt");
            assert_eq!(entries[1].1, b"hello-ar");
        }

        for name in ["iso", "iso9660", "cd9660"] {
            let iso_entries: &[(&str, &[u8])] = &[("README.TXT", b"iso9660 payload")];
            let bytes =
                write_archive_with(|w| write_set_format_by_name(w, name), iso_entries).unwrap();
            let (fmt, _, entries) = read_all_entries_auto(&bytes).unwrap();
            assert_eq!(fmt.base(), FormatCode::ISO9660);
            assert!(entries
                .iter()
                .any(|(p, d)| p.eq_ignore_ascii_case("readme.txt") && d == b"iso9660 payload"));
        }

        for name in ["mtree", "mtree-classic"] {
            let mtree_entries: &[(&str, &[u8])] = &[("alpha.txt", b"12345")];
            let bytes =
                write_archive_with(|w| write_set_format_by_name(w, name), mtree_entries).unwrap();
            let (fmt, _, entries) = read_all_entries_auto(&bytes).unwrap();
            assert_eq!(fmt.base(), FormatCode::MTREE);
            assert!(entries.iter().any(|(p, _)| p.ends_with("alpha.txt")));
        }

        for name in ["shar", "shardump"] {
            let shar_entries: &[(&str, &[u8])] = &[("note.txt", b"hello shar\n")];
            let bytes =
                write_archive_with(|w| write_set_format_by_name(w, name), shar_entries).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("#!/bin/sh"));
            assert!(text.contains("note.txt"));
        }

        let raw_payload = b"raw-unstructured-stream-bytes";
        let raw_bytes = write_archive_with(
            |w| write_set_format(w, FormatCode::RAW),
            &[("blob.bin", raw_payload)],
        )
        .unwrap();
        let mut reader = ArchiveReader::new();
        reader.support_filter_all().unwrap();
        reader.support_format_raw().unwrap();
        reader.open_memory(&raw_bytes).unwrap();
        let mut entry = ArchiveEntry::new();
        assert_eq!(
            reader.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Ok
        );
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = reader.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(reader.format(), FormatCode::RAW);
        assert_eq!(got, raw_payload);

        let (empty_fmt, _, empty_entries) = read_all_entries_auto(&[]).unwrap();
        assert_eq!(empty_fmt, FormatCode::EMPTY);
        assert!(empty_entries.is_empty());
    }

    #[cfg(all(
        feature = "tar",
        feature = "cpio-ar",
        feature = "zip",
        feature = "seven-zip"
    ))]
    #[test]
    fn ext_auto_compression_end_to_end_roundtrip() {
        let cases: &[(&str, FormatCode, Vec<FilterCode>)] = &[
            ("out.tar", FormatCode::TAR, vec![]),
            ("out.tgz", FormatCode::TAR, vec![FilterCode::Gzip]),
            ("out.tar.gz", FormatCode::TAR, vec![FilterCode::Gzip]),
            ("out.tar.bz2", FormatCode::TAR, vec![FilterCode::Bzip2]),
            ("out.tar.xz", FormatCode::TAR, vec![FilterCode::Xz]),
            ("out.tar.zst", FormatCode::TAR, vec![FilterCode::Zstd]),
            ("out.zip", FormatCode::ZIP, vec![]),
            ("out.jar", FormatCode::ZIP, vec![]),
            ("out.7z", FormatCode::SEVEN_ZIP, vec![]),
            ("out.cpio", FormatCode::CPIO, vec![]),
            ("out.a", FormatCode::AR, vec![]),
            ("out.ar", FormatCode::AR, vec![]),
        ];

        for (filename, expected_family, expected_filters) in cases {
            let entries: &[(&str, &[u8])] = &[("item.txt", b"extension auto-compress test")];
            let bytes =
                write_archive_with(|w| w.set_format_filter_by_ext(filename), entries).unwrap();

            let (fmt, filters, read_back) = read_all_entries_auto(&bytes).unwrap();
            assert_eq!(fmt.base(), *expected_family, "format for '{filename}'");
            assert_eq!(filters, *expected_filters, "filters for '{filename}'");
            assert_eq!(read_back.len(), 1);
            assert_eq!(read_back[0].0, "item.txt");
            assert_eq!(read_back[0].1, b"extension auto-compress test");
        }
    }

    #[cfg(feature = "tar")]
    #[test]
    fn multi_layer_filter_chain_and_forced_read_format() {
        let entries: &[(&str, &[u8])] = &[("doc.txt", b"multi-layer tar.gz.b64")];
        let bytes = write_archive_with(
            |w| {
                write_set_format(w, FormatCode::TAR_PAX_INTERCHANGE)?;
                write_add_filter(w, FilterCode::Gzip)?;
                write_add_filter_by_name(w, "b64encode")
            },
            entries,
        )
        .unwrap();

        let mut reader = ArchiveReader::new();
        reader.support_filter_all().unwrap();
        reader.read_set_format(FormatCode::TAR).unwrap();
        reader.open_memory(&bytes).unwrap();

        let mut entry = ArchiveEntry::new();
        assert_eq!(
            reader.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(entry.pathname(), Some("doc.txt"));
        assert_eq!(
            reader.active_filter_codes(),
            vec![FilterCode::Gzip, FilterCode::Uu]
        );
        let mut data = vec![0u8; 64];
        let n = reader.read_data(&mut data).unwrap();
        assert_eq!(&data[..n], b"multi-layer tar.gz.b64");
        assert_eq!(
            reader.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Eof
        );
        reader.close().unwrap();

        let gz_xz_bytes = write_archive_with(
            |w| {
                write_set_format(w, FormatCode::TAR_PAX_RESTRICTED)?;
                write_add_filter(w, FilterCode::Gzip)?;
                write_add_filter_by_name(w, "xz")
            },
            &[("layered.txt", b"gzip-inside-xz")],
        )
        .unwrap();
        let (fmt, filters, read_back) = read_all_entries_auto(&gz_xz_bytes).unwrap();
        assert_eq!(fmt.base(), FormatCode::TAR);
        assert_eq!(filters, vec![FilterCode::Gzip, FilterCode::Xz]);
        assert_eq!(
            read_back,
            vec![("layered.txt".to_owned(), b"gzip-inside-xz".to_vec())]
        );
    }

    #[cfg(all(feature = "tar", feature = "cpio-ar"))]
    #[test]
    fn support_format_by_code_isolates_selected_format() {
        let tar_bytes = write_archive_with(
            |w| write_set_format(w, FormatCode::TAR_USTAR),
            &[("file.txt", b"ustar")],
        )
        .unwrap();

        let mut ok_reader = ArchiveReader::new();
        ok_reader.support_filter_all().unwrap();
        ok_reader
            .support_format_by_code(FormatCode::TAR_USTAR)
            .unwrap();
        ok_reader.open_memory(&tar_bytes).unwrap();
        let mut entry = ArchiveEntry::new();
        assert_eq!(
            ok_reader.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(entry.pathname(), Some("file.txt"));

        let mut wrong_reader = ArchiveReader::new();
        wrong_reader.support_filter_all().unwrap();
        wrong_reader
            .support_format_by_code(FormatCode::CPIO)
            .unwrap();
        assert!(wrong_reader.open_memory(&tar_bytes).is_err());
    }
}
