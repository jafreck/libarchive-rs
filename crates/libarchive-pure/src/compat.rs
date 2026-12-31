//! Full C-parity libarchive 3.8.12 API surface.
//!
//! For most Rust applications, prefer the idiomatic types at the crate root
//! ([`crate::Reader`], [`crate::Writer`], [`crate::ArchiveEntry`]).
//!
//! This module exposes the lower-level `archive_read` / `archive_write`
//! state-machine types ([`ArchiveReader`], [`ArchiveWriter`]), format
//! registration traits and free functions, raw `ARCHIVE_*` / `AE_*` constants,
//! and custom source/sink/format extension traits used by the BSD CLIs,
//! benchmarks, and C-libarchive ports.

// ---------------------------------------------------------------------------
// Core types, codes, errors, state machine, version & date parsing
// ---------------------------------------------------------------------------

pub use crate::core::codes::{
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
pub use crate::core::error::{
    err_combine, err_combine_code, ArchiveError, ArchiveResult, ArchiveStatus, ErrorKind,
    ErrorState, ARCHIVE_EOF, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
    ARCHIVE_ERRNO_PROGRAMMER, ARCHIVE_FAILED, ARCHIVE_FATAL, ARCHIVE_OK, ARCHIVE_RETRY,
    ARCHIVE_WARN,
};
pub use crate::core::options::OptionOutcome;
pub use crate::core::parse_date::{
    archive_parse_date, parse_date, parse_date_utc, parse_date_with_tz, LocalTimeZone,
};
pub use crate::core::state::{
    utility_string_sort, ArchiveBase, ArchiveMagic, ArchiveMetadata, ArchiveState,
    ARCHIVE_MATCH_MAGIC, ARCHIVE_READ_DISK_MAGIC, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_ANY,
    ARCHIVE_STATE_CLOSED, ARCHIVE_STATE_DATA, ARCHIVE_STATE_DATA_RECOVERY, ARCHIVE_STATE_EOF,
    ARCHIVE_STATE_FATAL, ARCHIVE_STATE_HEADER, ARCHIVE_STATE_NEW, ARCHIVE_STATE_OPEN,
    ARCHIVE_WRITE_DISK_MAGIC, ARCHIVE_WRITE_MAGIC,
};
pub use crate::core::string::{ArchiveMString, Charset, Normalization, StringConv};
pub use crate::core::time::{unix_to_local_with_tz, CivilDateTime};
pub use crate::core::version::{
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

pub use crate::entry::{
    fflags_to_str, format_strmode, format_strmode_bytes, str_to_fflags, system_time_to_unix,
    AclEntry, ArchiveAcl, ArchiveEntry, DigestType, EntryStat, FileType, LinkResolver,
    LinkStrategy, ParsedFflags, SparseEntry, SparseList, SparseSpan, SparseSpanIter, SymlinkType,
    XattrEntry, XattrLimits, XattrList, AE_ENCRYPTION_DATA, AE_ENCRYPTION_METADATA,
    AE_ENCRYPTION_NONE, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG,
    AE_IFSOCK, AE_ISGID, AE_ISUID, AE_ISVTX, AE_SET_ATIME, AE_SET_BIRTHTIME, AE_SET_CTIME,
    AE_SET_DEV, AE_SET_FILETYPE, AE_SET_GID, AE_SET_HARDLINK, AE_SET_INO, AE_SET_MTIME,
    AE_SET_PERM, AE_SET_RDEV, AE_SET_SIZE, AE_SET_SYMLINK, AE_SET_UID, AE_SYMLINK_TYPE_DIRECTORY,
    AE_SYMLINK_TYPE_FILE, AE_SYMLINK_TYPE_UNDEFINED, ARCHIVE_ACL_MAX_ENTRIES,
    ARCHIVE_ENTRY_ACL_ADD_FILE, ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY, ARCHIVE_ENTRY_ACL_APPEND_DATA,
    ARCHIVE_ENTRY_ACL_DELETE, ARCHIVE_ENTRY_ACL_DELETE_CHILD,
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

pub use crate::r#match::{
    archive_pathmatch, archive_pathmatch_bytes, archive_pathmatch_w, pathmatch_bytes,
    pathmatch_chars, pathmatch_entry, pathmatch_opt_bytes, pathmatch_opt_chars, pathmatch_str,
    ArchiveMatch, PathMatchError, PathMatchFlags, PATHMATCH_MAX_RECURSION, PATHMATCH_NO_ANCHOR_END,
    PATHMATCH_NO_ANCHOR_START,
};

// ---------------------------------------------------------------------------
// Safe-API POSIX disk reader & writer
// ---------------------------------------------------------------------------

pub use crate::disk::lookup::{
    current_gid, current_uid, effective_gid, effective_uid, system_lookup_gid,
    system_lookup_gid_bytes, system_lookup_gname, system_lookup_uid, system_lookup_uid_bytes,
    system_lookup_uname, IdLookup, IdLookupFn, LookupKind, NameLookup, NameLookupFn,
    ReadLookupTable, WriteLookupTable,
};
pub use crate::disk::read_disk::{
    ArchiveReadDisk, DiskMatcher, ExcludedCallback, MetadataFilterCallback, SymlinkMode,
};
pub use crate::disk::read_entry::{
    entry_from_file, entry_from_path, stat_to_entry_stat, EntryFromFileOptions,
    EntryFromFileOutcome,
};
pub use crate::disk::write_disk::{cleanup_pathname, cleanup_pathname_bytes, ArchiveWriteDisk};

// ---------------------------------------------------------------------------
// Streaming engine, filters, sources, sinks
// ---------------------------------------------------------------------------

pub use crate::engine::{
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
pub use crate::filters::{ALL_READ_FILTER_CODES, ALL_WRITE_FILTER_NAMES};

// ---------------------------------------------------------------------------
// Format & filter registration facade
// ---------------------------------------------------------------------------

pub use crate::ext::{
    lookup_format_filter_by_ext, write_set_format_filter_by_ext,
    write_set_format_filter_by_ext_def, ExtFormatFilter, SUPPORTED_EXTENSIONS,
};
#[cfg(feature = "seven-zip")]
pub use crate::read_formats::support_format_7zip;
#[cfg(feature = "iso9660")]
pub use crate::read_formats::support_format_iso9660;
#[cfg(feature = "mtree")]
pub use crate::read_formats::support_format_mtree;
#[cfg(feature = "xar")]
pub use crate::read_formats::support_format_xar;
pub use crate::read_formats::{
    read_set_format, support_format_all, support_format_by_code, ArchiveReaderExt,
};
#[cfg(feature = "cpio-ar")]
pub use crate::read_formats::{
    support_format_ar, support_format_cpio, support_format_empty, support_format_raw,
    support_format_warc,
};
#[cfg(feature = "legacy")]
pub use crate::read_formats::{
    support_format_cab, support_format_lha, support_format_rar, support_format_rar5,
};
#[cfg(feature = "tar")]
pub use crate::read_formats::{support_format_gnutar, support_format_tar};
#[cfg(feature = "zip")]
pub use crate::read_formats::{
    support_format_zip, support_format_zip_seekable, support_format_zip_streamable,
};

#[cfg(feature = "seven-zip")]
pub use crate::write_formats::set_format_7zip;
#[cfg(feature = "iso9660")]
pub use crate::write_formats::set_format_iso9660;
#[cfg(feature = "xar")]
pub use crate::write_formats::set_format_xar;
#[cfg(feature = "zip")]
pub use crate::write_formats::set_format_zip;
#[cfg(feature = "cpio-ar")]
pub use crate::write_formats::{
    set_format_ar_bsd, set_format_ar_svr4, set_format_cpio, set_format_cpio_bin,
    set_format_cpio_newc, set_format_cpio_odc, set_format_cpio_pwb, set_format_raw,
    set_format_shar, set_format_shar_dump, set_format_warc,
};
#[cfg(feature = "tar")]
pub use crate::write_formats::{
    set_format_gnutar, set_format_pax, set_format_pax_restricted, set_format_ustar,
    set_format_v7tar,
};
#[cfg(feature = "mtree")]
pub use crate::write_formats::{set_format_mtree, set_format_mtree_classic};
pub use crate::write_formats::{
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
