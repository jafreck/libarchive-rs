//! Unified safe-Rust `libarchive` 3.8.12 streaming archive library facade.
//!
//! All functionality is implemented in 100% safe Rust (`#![forbid(unsafe_code)]`)
//! with zero native FFI, zero raw `libc`, and zero external child-process
//! shell-outs.
//!
//! # Key entry points
//! - Streaming reader & writer: [`ArchiveReader`], [`ArchiveWriter`]
//! - Format registration & selection:
//!   [`support_format_all`], [`support_format_by_code`], [`read_set_format`],
//!   [`write_set_format`], [`write_set_format_by_name`],
//!   [`write_set_format_filter_by_ext`], [`write_set_format_filter_by_ext_def`],
//!   plus ergonomic extension traits [`ArchiveReaderExt`] and [`ArchiveWriterExt`].
//! - Entry metadata & hardlink resolution: [`ArchiveEntry`], [`LinkResolver`]
//! - Entry filtering: [`ArchiveMatch`], [`archive_pathmatch`]
//! - Safe POSIX disk I/O: [`ArchiveReadDisk`], [`ArchiveWriteDisk`]
//! - Codes, errors, flags, and version metadata: [`FormatCode`], [`FilterCode`],
//!   [`ExtractFlags`], [`ReadDiskFlags`], [`MatchFlags`], [`ArchiveStatus`],
//!   [`ArchiveError`], [`ArchiveResult`], [`archive_version_string`].

#![forbid(unsafe_code)]

pub mod ext;
pub mod read_formats;
pub mod write_formats;

// ---------------------------------------------------------------------------
// Upstream crate namespace re-exports
// ---------------------------------------------------------------------------

pub use libarchive_core as core;
pub use libarchive_disk as disk;
pub use libarchive_engine as engine;
pub use libarchive_entry as entry;
pub use libarchive_filters as filters;
pub use libarchive_match as r#match;

/// Direct access to individual archive format crates.
pub mod formats {
    pub use libarchive_format_7zip as seven_zip;
    pub use libarchive_format_cpio_ar as cpio_ar;
    pub use libarchive_format_iso9660 as iso9660;
    pub use libarchive_format_legacy as legacy;
    pub use libarchive_format_mtree_xar as mtree_xar;
    pub use libarchive_format_tar as tar;
    pub use libarchive_format_zip as zip;
}

// ---------------------------------------------------------------------------
// Core types, codes, errors, state machine, version & date parsing
// ---------------------------------------------------------------------------

pub use libarchive_core::codes::{
    EncryptionStatus, ExtractFlags, FilterCode, FormatCode, MatchFlags, ReadDiskFlags,
    ReadFormatCaps, ARCHIVE_COMPRESSION_B64, ARCHIVE_COMPRESSION_BZIP2,
    ARCHIVE_COMPRESSION_COMPRESS, ARCHIVE_COMPRESSION_GZIP, ARCHIVE_COMPRESSION_LRZIP,
    ARCHIVE_COMPRESSION_LZIP, ARCHIVE_COMPRESSION_LZMA, ARCHIVE_COMPRESSION_NONE,
    ARCHIVE_COMPRESSION_PROGRAM, ARCHIVE_COMPRESSION_RPM, ARCHIVE_COMPRESSION_UU,
    ARCHIVE_COMPRESSION_XZ, ARCHIVE_EXTRACT_ACL, ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS,
    ARCHIVE_EXTRACT_FFLAGS, ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED, ARCHIVE_EXTRACT_MAC_METADATA,
    ARCHIVE_EXTRACT_NO_AUTODIR, ARCHIVE_EXTRACT_NO_HFS_COMPRESSION, ARCHIVE_EXTRACT_NO_OVERWRITE,
    ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER, ARCHIVE_EXTRACT_OWNER, ARCHIVE_EXTRACT_PERM,
    ARCHIVE_EXTRACT_SAFE_WRITES, ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
    ARCHIVE_EXTRACT_SECURE_NODOTDOT, ARCHIVE_EXTRACT_SECURE_SYMLINKS, ARCHIVE_EXTRACT_SPARSE,
    ARCHIVE_EXTRACT_TIME, ARCHIVE_EXTRACT_UNLINK, ARCHIVE_EXTRACT_XATTR, ARCHIVE_FILTER_B64,
    ARCHIVE_FILTER_BZIP2, ARCHIVE_FILTER_COMPRESS, ARCHIVE_FILTER_GRZIP, ARCHIVE_FILTER_GZIP,
    ARCHIVE_FILTER_LRZIP, ARCHIVE_FILTER_LZ4, ARCHIVE_FILTER_LZIP, ARCHIVE_FILTER_LZMA,
    ARCHIVE_FILTER_LZOP, ARCHIVE_FILTER_NONE, ARCHIVE_FILTER_PROGRAM, ARCHIVE_FILTER_RPM,
    ARCHIVE_FILTER_UU, ARCHIVE_FILTER_XZ, ARCHIVE_FILTER_ZSTD, ARCHIVE_FORMAT_7ZIP,
    ARCHIVE_FORMAT_AR, ARCHIVE_FORMAT_AR_BSD, ARCHIVE_FORMAT_AR_GNU, ARCHIVE_FORMAT_BASE_MASK,
    ARCHIVE_FORMAT_CAB, ARCHIVE_FORMAT_CPIO, ARCHIVE_FORMAT_CPIO_AFIO_LARGE,
    ARCHIVE_FORMAT_CPIO_BIN_BE, ARCHIVE_FORMAT_CPIO_BIN_LE, ARCHIVE_FORMAT_CPIO_POSIX,
    ARCHIVE_FORMAT_CPIO_PWB, ARCHIVE_FORMAT_CPIO_SVR4_CRC, ARCHIVE_FORMAT_CPIO_SVR4_NOCRC,
    ARCHIVE_FORMAT_EMPTY, ARCHIVE_FORMAT_ISO9660, ARCHIVE_FORMAT_ISO9660_ROCKRIDGE,
    ARCHIVE_FORMAT_LHA, ARCHIVE_FORMAT_MTREE, ARCHIVE_FORMAT_RAR, ARCHIVE_FORMAT_RAR_V5,
    ARCHIVE_FORMAT_RAW, ARCHIVE_FORMAT_SHAR, ARCHIVE_FORMAT_SHAR_BASE, ARCHIVE_FORMAT_SHAR_DUMP,
    ARCHIVE_FORMAT_TAR, ARCHIVE_FORMAT_TAR_GNUTAR, ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE,
    ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, ARCHIVE_FORMAT_TAR_USTAR, ARCHIVE_FORMAT_WARC,
    ARCHIVE_FORMAT_XAR, ARCHIVE_FORMAT_ZIP, ARCHIVE_MATCH_CTIME, ARCHIVE_MATCH_EQUAL,
    ARCHIVE_MATCH_MTIME, ARCHIVE_MATCH_NEWER, ARCHIVE_MATCH_OLDER, ARCHIVE_READDISK_HONOR_NODUMP,
    ARCHIVE_READDISK_MAC_COPYFILE, ARCHIVE_READDISK_NO_ACL, ARCHIVE_READDISK_NO_FFLAGS,
    ARCHIVE_READDISK_NO_SPARSE, ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS, ARCHIVE_READDISK_NO_XATTR,
    ARCHIVE_READDISK_RESTORE_ATIME, ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA,
    ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA, ARCHIVE_READ_FORMAT_CAPS_NONE,
    ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW, ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED,
};
pub use libarchive_core::error::{
    err_combine, err_combine_code, ArchiveError, ArchiveResult, ArchiveStatus, ErrorState,
    ARCHIVE_EOF, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
    ARCHIVE_FAILED, ARCHIVE_FATAL, ARCHIVE_OK, ARCHIVE_RETRY, ARCHIVE_WARN,
};
pub use libarchive_core::options::OptionOutcome;
pub use libarchive_core::parse_date::{
    archive_parse_date, parse_date, parse_date_utc, parse_date_with_tz, LocalTimeZone,
};
pub use libarchive_core::state::{
    utility_string_sort, ArchiveBase, ArchiveMagic, ArchiveMetadata, ArchiveState,
    ARCHIVE_MATCH_MAGIC, ARCHIVE_READ_DISK_MAGIC, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_ANY,
    ARCHIVE_STATE_CLOSED, ARCHIVE_STATE_DATA, ARCHIVE_STATE_DATA_RECOVERY, ARCHIVE_STATE_EOF,
    ARCHIVE_STATE_FATAL, ARCHIVE_STATE_HEADER, ARCHIVE_STATE_NEW, ARCHIVE_STATE_OPEN,
    ARCHIVE_WRITE_DISK_MAGIC, ARCHIVE_WRITE_MAGIC,
};
pub use libarchive_core::string::StringConv;
pub use libarchive_core::version::{
    archive_bzlib_version, archive_cng_version, archive_commoncrypto_version,
    archive_libacl_version, archive_libattr_version, archive_libbsdxml_version,
    archive_libexpat_version, archive_libiconv_version, archive_liblz4_version,
    archive_liblzma_version, archive_liblzo2_version, archive_libmd_version,
    archive_libpcre2_version, archive_libpcre_version, archive_librichacl_version,
    archive_libxml2_version, archive_libzstd_version, archive_mbedtls_version,
    archive_nettle_version, archive_openssl_version, archive_version_details,
    archive_version_number, archive_version_string, archive_wincrypt_version,
    archive_xmllite_version, archive_zlib_version, ARCHIVE_VERSION_DETAILS, ARCHIVE_VERSION_MAJOR,
    ARCHIVE_VERSION_MINOR, ARCHIVE_VERSION_NUMBER, ARCHIVE_VERSION_ONLY_STRING,
    ARCHIVE_VERSION_PATCH, ARCHIVE_VERSION_STRING,
};

// ---------------------------------------------------------------------------
// Entry metadata, ACLs, fflags, sparse maps, xattrs, LinkResolver
// ---------------------------------------------------------------------------

pub use libarchive_entry::{
    fflags_to_str, format_strmode, format_strmode_bytes, str_to_fflags, system_time_to_unix,
    AclEntry, ArchiveAcl, ArchiveEntry, DigestType, EntryStat, FileType, LinkResolver,
    LinkStrategy, ParsedFflags, SparseEntry, SparseList, SymlinkType, XattrEntry, XattrList,
    AE_ENCRYPTION_DATA, AE_ENCRYPTION_METADATA, AE_ENCRYPTION_NONE, AE_IFBLK, AE_IFCHR, AE_IFDIR,
    AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK, AE_ISGID, AE_ISUID, AE_ISVTX, AE_SET_ATIME,
    AE_SET_BIRTHTIME, AE_SET_CTIME, AE_SET_DEV, AE_SET_FILETYPE, AE_SET_GID, AE_SET_HARDLINK,
    AE_SET_INO, AE_SET_MTIME, AE_SET_PERM, AE_SET_RDEV, AE_SET_SIZE, AE_SET_SYMLINK, AE_SET_UID,
    AE_SYMLINK_TYPE_DIRECTORY, AE_SYMLINK_TYPE_FILE, AE_SYMLINK_TYPE_UNDEFINED,
    ARCHIVE_ACL_MAX_ENTRIES, ARCHIVE_ENTRY_ACL_ADD_FILE, ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY,
    ARCHIVE_ENTRY_ACL_APPEND_DATA, ARCHIVE_ENTRY_ACL_DELETE, ARCHIVE_ENTRY_ACL_DELETE_CHILD,
    ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT, ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
    ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT, ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
    ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY, ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
    ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS, ARCHIVE_ENTRY_ACL_EVERYONE,
    ARCHIVE_ENTRY_ACL_EXECUTE, ARCHIVE_ENTRY_ACL_GROUP, ARCHIVE_ENTRY_ACL_GROUP_OBJ,
    ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4, ARCHIVE_ENTRY_ACL_LIST_DIRECTORY, ARCHIVE_ENTRY_ACL_MASK,
    ARCHIVE_ENTRY_ACL_OTHER, ARCHIVE_ENTRY_ACL_PERMS_NFS4, ARCHIVE_ENTRY_ACL_PERMS_POSIX1E,
    ARCHIVE_ENTRY_ACL_READ, ARCHIVE_ENTRY_ACL_READ_ACL, ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES,
    ARCHIVE_ENTRY_ACL_READ_DATA, ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS,
    ARCHIVE_ENTRY_ACL_STYLE_COMPACT, ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
    ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT, ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
    ARCHIVE_ENTRY_ACL_STYLE_SOLARIS, ARCHIVE_ENTRY_ACL_SYNCHRONIZE, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
    ARCHIVE_ENTRY_ACL_TYPE_ALARM, ARCHIVE_ENTRY_ACL_TYPE_ALLOW, ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_DENY, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
    ARCHIVE_ENTRY_ACL_TYPE_POSIX1E, ARCHIVE_ENTRY_ACL_USER, ARCHIVE_ENTRY_ACL_USER_OBJ,
    ARCHIVE_ENTRY_ACL_WRITE, ARCHIVE_ENTRY_ACL_WRITE_ACL, ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES,
    ARCHIVE_ENTRY_ACL_WRITE_DATA, ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS,
    ARCHIVE_ENTRY_ACL_WRITE_OWNER, ARCHIVE_ENTRY_DIGEST_MD5, ARCHIVE_ENTRY_DIGEST_RMD160,
    ARCHIVE_ENTRY_DIGEST_SHA1, ARCHIVE_ENTRY_DIGEST_SHA256, ARCHIVE_ENTRY_DIGEST_SHA384,
    ARCHIVE_ENTRY_DIGEST_SHA512, DEFAULT_MAX_SPARSE_ENTRIES, STRMODE_LEN,
};

// ---------------------------------------------------------------------------
// Entry matching & path globbing
// ---------------------------------------------------------------------------

pub use libarchive_match::{
    archive_pathmatch, archive_pathmatch_bytes, archive_pathmatch_w, pathmatch_bytes,
    pathmatch_chars, pathmatch_entry, pathmatch_opt_bytes, pathmatch_opt_chars, pathmatch_str,
    ArchiveMatch, PathMatchError, PathMatchFlags, PATHMATCH_MAX_RECURSION, PATHMATCH_NO_ANCHOR_END,
    PATHMATCH_NO_ANCHOR_START,
};

// ---------------------------------------------------------------------------
// Safe-API POSIX disk reader & writer
// ---------------------------------------------------------------------------

pub use libarchive_disk::lookup::{
    current_gid, current_uid, effective_gid, effective_uid, system_lookup_gid,
    system_lookup_gid_bytes, system_lookup_gname, system_lookup_uid, system_lookup_uid_bytes,
    system_lookup_uname, IdLookup, IdLookupFn, LookupKind, NameLookup, NameLookupFn,
    ReadLookupTable, WriteLookupTable,
};
pub use libarchive_disk::read_disk::{
    ArchiveReadDisk, DiskMatcher, ExcludedCallback, MetadataFilterCallback, SymlinkMode,
};
pub use libarchive_disk::read_entry::{
    entry_from_file, entry_from_path, stat_to_entry_stat, EntryFromFileOptions,
    EntryFromFileOutcome,
};
pub use libarchive_disk::write_disk::{cleanup_pathname, cleanup_pathname_bytes, ArchiveWriteDisk};

// ---------------------------------------------------------------------------
// Streaming engine, filters, sources, sinks
// ---------------------------------------------------------------------------

pub use libarchive_engine::{
    entry_filetype_unsupported_error, option_header_charset, ArchiveReader, ArchiveWriter,
    BlockConfig, BlockingWriteSink, CallbackReadSource, CallbackWriteSink, DataBlock, FdReadSource,
    FdWriteSink, FileReadSource, FileRefReadSource, FileRefWriteSink, FileWriteSink,
    FilenameReadSource, FilenameWriteSink, FilterChain, FilterChainBuilder, FilterHeaderMetadata,
    FilterLayerInfo, FilterLimits, FilterStream, IoReadSource, IoWriteSink, MemoryReadSource,
    MemoryWriteSink, MultiVolumeReadSource, NoneWriteFilter, OpenOptions, OwnedFdReadSource,
    OwnedFdWriteSink, OwnedMemoryReadSource, PassphraseCallback, PassphraseProvider,
    PassphraseStore, ReadContext, ReadDataStatus, ReadFilter, ReadFilterBidder, ReadFormat,
    ReadFormatFactory, ReadSource, ReadStream, SeekWhence, SeekableReadSource, SliceReadSource,
    StdinReadSource, StdoutWriteSink, VecWriteSink, WriteContext, WriteFilter, WriteFilterChain,
    WriteFilterState, WriteFormat, WriteFormatFactory, WritePassphraseCallback,
    WritePassphraseProvider, WritePassphraseStore, WritePipeline, WriteSink, WriteSinkIo,
    DEFAULT_BYTES_PER_BLOCK,
};
pub use libarchive_filters::{ALL_READ_FILTER_CODES, ALL_WRITE_FILTER_NAMES};

// ---------------------------------------------------------------------------
// Complete format & filter registration facade
// ---------------------------------------------------------------------------

pub use crate::ext::{
    lookup_format_filter_by_ext, write_set_format_filter_by_ext,
    write_set_format_filter_by_ext_def, ExtFormatFilter, SUPPORTED_EXTENSIONS,
};
pub use crate::read_formats::{
    read_set_format, support_format_7zip, support_format_all, support_format_ar,
    support_format_by_code, support_format_cab, support_format_cpio, support_format_empty,
    support_format_gnutar, support_format_iso9660, support_format_lha, support_format_mtree,
    support_format_rar, support_format_rar5, support_format_raw, support_format_tar,
    support_format_warc, support_format_xar, support_format_zip, support_format_zip_seekable,
    support_format_zip_streamable, ArchiveReaderExt,
};
pub use crate::write_formats::{
    set_format_7zip, set_format_ar_bsd, set_format_ar_svr4, set_format_cpio, set_format_cpio_bin,
    set_format_cpio_newc, set_format_cpio_odc, set_format_cpio_pwb, set_format_gnutar,
    set_format_iso9660, set_format_mtree, set_format_mtree_classic, set_format_pax,
    set_format_pax_restricted, set_format_raw, set_format_shar, set_format_shar_dump,
    set_format_ustar, set_format_v7tar, set_format_warc, set_format_xar, set_format_zip,
    write_set_format, write_set_format_by_name, ArchiveWriterExt, ALL_WRITE_FORMAT_NAMES,
};

/// Enable all built-in read decompression filters (`archive_read_support_filter_all`).
#[inline]
pub fn support_filter_all(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.support_filter_all()
}

/// Enable a built-in read decompression filter by [`FilterCode`]
/// (`archive_read_support_filter_by_code`).
#[inline]
pub fn support_filter_by_code(
    reader: &mut ArchiveReader<'_>,
    code: FilterCode,
) -> ArchiveResult<ArchiveStatus> {
    reader.support_filter_by_code(code)
}

/// Add a built-in write compression filter by [`FilterCode`]
/// (`archive_write_add_filter`).
#[inline]
pub fn write_add_filter(
    writer: &mut ArchiveWriter<'_>,
    code: FilterCode,
) -> ArchiveResult<ArchiveStatus> {
    writer.add_filter_by_code(code)
}

/// Add a built-in write compression filter by canonical name
/// (`archive_write_add_filter_by_name`).
#[inline]
pub fn write_add_filter_by_name(
    writer: &mut ArchiveWriter<'_>,
    name: &str,
) -> ArchiveResult<ArchiveStatus> {
    writer.add_filter_by_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_reg_entry(path: &str, payload: &[u8]) -> ArchiveEntry {
        let mut entry = ArchiveEntry::new();
        entry.set_pathname(path);
        entry.set_filetype(AE_IFREG);
        entry.set_perm(0o644);
        entry.set_nlink(1);
        entry.set_mtime(1_700_000_000, 0);
        entry.set_size(payload.len() as i64);
        entry
    }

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

    type AutoReadOutput = (FormatCode, Vec<FilterCode>, Vec<(String, Vec<u8>)>);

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

        // Verify key re-exported types are constructible directly from crate root.
        let _reader = ArchiveReader::new();
        let _writer = ArchiveWriter::new();
        let _entry = ArchiveEntry::new();
        let _matcher = ArchiveMatch::new();
        let _read_disk = ArchiveReadDisk::new();
        let _write_disk = ArchiveWriteDisk::new();
        let _resolver = LinkResolver::new();
    }

    #[test]
    fn cross_format_write_by_name_and_auto_read_roundtrip() {
        let sample_entries: &[(&str, &[u8])] = &[
            ("hello.txt", b"Hello from libarchive-rs facade!\n"),
            ("nested/data.bin", b"\x00\x01\x02\x03\xfe\xff"),
        ];

        // Formats that support arbitrary paths & payloads and round-trip via support_format_all.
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

            assert_eq!(
                fmt.base(),
                expected_family,
                "detected format family mismatch for '{name}': got {fmt:?}"
            );
            assert!(
                filters.is_empty(),
                "expected no active filters for uncompressed '{name}', got {filters:?}"
            );
            assert_eq!(
                read_back.len(),
                sample_entries.len(),
                "entry count mismatch for '{name}'"
            );
            for ((exp_name, exp_data), (got_name, got_data)) in
                sample_entries.iter().zip(read_back.iter())
            {
                assert_eq!(got_name, exp_name, "pathname mismatch for '{name}'");
                assert_eq!(
                    got_data.as_slice(),
                    *exp_data,
                    "payload mismatch for '{name}' entry '{exp_name}'"
                );
            }
        }
    }

    #[test]
    fn cross_format_ar_iso9660_mtree_shar_raw_and_empty_roundtrip() {
        // AR (BSD and GNU/SVR4) — flat filenames without slashes.
        for name in ["ar", "arbsd", "argnu", "arsvr4"] {
            let ar_entries: &[(&str, &[u8])] = &[
                ("member1.o", b"object-bytes-1"),
                ("member2.txt", b"hello-ar"),
            ];
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), ar_entries)
                .unwrap_or_else(|e| panic!("ar write failed for '{name}': {e}"));
            let (fmt, _, entries) = read_all_entries_auto(&bytes)
                .unwrap_or_else(|e| panic!("ar read failed for '{name}': {e}"));
            assert_eq!(fmt.base(), FormatCode::AR, "format mismatch for '{name}'");
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].0, "member1.o");
            assert_eq!(entries[0].1, b"object-bytes-1");
            assert_eq!(entries[1].0, "member2.txt");
            assert_eq!(entries[1].1, b"hello-ar");
        }

        // ISO9660 (via iso, iso9660, cd9660).
        for name in ["iso", "iso9660", "cd9660"] {
            let iso_entries: &[(&str, &[u8])] = &[("README.TXT", b"iso9660 payload")];
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), iso_entries)
                .unwrap_or_else(|e| panic!("iso write failed for '{name}': {e}"));
            let (fmt, _, entries) = read_all_entries_auto(&bytes)
                .unwrap_or_else(|e| panic!("iso read failed for '{name}': {e}"));
            assert_eq!(fmt.base(), FormatCode::ISO9660);
            assert!(
                entries
                    .iter()
                    .any(|(p, d)| p.eq_ignore_ascii_case("readme.txt") && d == b"iso9660 payload"),
                "expected README.TXT in ISO9660 entries: {entries:?}"
            );
        }

        // Mtree & mtree-classic (metadata-only format).
        for name in ["mtree", "mtree-classic"] {
            let mtree_entries: &[(&str, &[u8])] = &[("alpha.txt", b"12345")];
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), mtree_entries)
                .unwrap_or_else(|e| panic!("mtree write failed for '{name}': {e}"));
            let (fmt, _, entries) = read_all_entries_auto(&bytes)
                .unwrap_or_else(|e| panic!("mtree read failed for '{name}': {e}"));
            assert_eq!(fmt.base(), FormatCode::MTREE);
            assert!(
                entries.iter().any(|(p, _)| p.ends_with("alpha.txt")),
                "expected alpha.txt in mtree entries: {entries:?}"
            );
        }

        // Shar & shardump (write-only shell archives).
        for name in ["shar", "shardump"] {
            let shar_entries: &[(&str, &[u8])] = &[("note.txt", b"hello shar\n")];
            let bytes = write_archive_with(|w| write_set_format_by_name(w, name), shar_entries)
                .unwrap_or_else(|e| panic!("shar write failed for '{name}': {e}"));
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("#!/bin/sh"), "missing shebang in {name}");
            assert!(text.contains("note.txt"), "missing entry name in {name}");
        }

        // Raw format (single entry, read back via explicit support_format_raw).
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

        // Empty archive auto-detection via support_format_all.
        let (empty_fmt, _, empty_entries) = read_all_entries_auto(&[]).unwrap();
        assert_eq!(empty_fmt, FormatCode::EMPTY);
        assert!(empty_entries.is_empty());
    }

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
            let bytes = write_archive_with(|w| w.set_format_filter_by_ext(filename), entries)
                .unwrap_or_else(|e| panic!("write failed for '{filename}': {e}"));

            let (fmt, filters, read_back) = read_all_entries_auto(&bytes)
                .unwrap_or_else(|e| panic!("read failed for '{filename}': {e}"));

            assert_eq!(fmt.base(), *expected_family, "format for '{filename}'");
            assert_eq!(filters, *expected_filters, "filters for '{filename}'");
            assert_eq!(read_back.len(), 1);
            assert_eq!(read_back[0].0, "item.txt");
            assert_eq!(read_back[0].1, b"extension auto-compress test");
        }
    }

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

        // Auto-detect filters + forced TAR read format.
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
        // Upstream libarchive's `uu` read filter handles both `begin` and
        // `begin-base64` streams produced by `b64encode`.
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

        // Also verify multi-layer binary compression (tar + gzip + xz).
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

    #[test]
    fn support_format_by_code_isolates_selected_format() {
        let tar_bytes = write_archive_with(
            |w| write_set_format(w, FormatCode::TAR_USTAR),
            &[("file.txt", b"ustar")],
        )
        .unwrap();

        // TAR enabled via subvariant code -> succeeds.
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

        // Only CPIO enabled -> fails to recognize TAR bytes.
        let mut wrong_reader = ArchiveReader::new();
        wrong_reader.support_filter_all().unwrap();
        wrong_reader
            .support_format_by_code(FormatCode::CPIO)
            .unwrap();
        assert!(wrong_reader.open_memory(&tar_bytes).is_err());
    }
}
