//! Filename-extension-based write format and filter selection.
//!
//! Mirrors `libarchive/archive_write_set_format_filter_by_ext.c`:
//! - [`write_set_format_filter_by_ext`]
//! - [`write_set_format_filter_by_ext_def`]

use crate::core::codes::{FilterCode, FormatCode};
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_PROGRAMMER};
use crate::engine::ArchiveWriter;

#[cfg(feature = "seven-zip")]
use crate::write_formats::set_format_7zip;
#[cfg(feature = "cpio-ar")]
use crate::write_formats::set_format_cpio;
#[cfg(feature = "iso9660")]
use crate::write_formats::set_format_iso9660;
#[cfg(feature = "tar")]
use crate::write_formats::set_format_pax_restricted;
#[cfg(feature = "zip")]
use crate::write_formats::set_format_zip;

#[cfg(all(
    feature = "cpio-ar",
    any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")
))]
use crate::write_formats::set_format_ar_bsd as set_format_ar_default;
#[cfg(all(
    feature = "cpio-ar",
    not(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))
))]
use crate::write_formats::set_format_ar_svr4 as set_format_ar_default;

#[cfg(all(
    feature = "cpio-ar",
    any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")
))]
const AR_DEFAULT_FORMAT_CODE: FormatCode = FormatCode::AR_BSD;
#[cfg(all(
    feature = "cpio-ar",
    not(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))
))]
const AR_DEFAULT_FORMAT_CODE: FormatCode = FormatCode::AR_GNU;

type FormatSetter = fn(&mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus>;

struct ExtEntry {
    ext: &'static str,
    format_code: FormatCode,
    filter_code: FilterCode,
    format: FormatSetter,
}

/// Resolved `(extension, format, filter)` entry from the upstream extension
/// table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtFormatFilter {
    /// Matched filename suffix (including leading `'.'`).
    pub extension: &'static str,
    /// Target archive write [`FormatCode`].
    pub format: FormatCode,
    /// Target archive write [`FilterCode`].
    pub filter: FilterCode,
}

/// All filename suffixes recognized by [`write_set_format_filter_by_ext`]
/// for the currently enabled features.
pub const SUPPORTED_EXTENSIONS: &[&str] = &[
    #[cfg(feature = "seven-zip")]
    ".7z",
    #[cfg(feature = "zip")]
    ".zip",
    #[cfg(feature = "zip")]
    ".jar",
    #[cfg(feature = "cpio-ar")]
    ".cpio",
    #[cfg(feature = "iso9660")]
    ".iso",
    #[cfg(feature = "cpio-ar")]
    ".a",
    #[cfg(feature = "cpio-ar")]
    ".ar",
    #[cfg(feature = "tar")]
    ".tar",
    #[cfg(feature = "tar")]
    ".tgz",
    #[cfg(feature = "tar")]
    ".tar.gz",
    #[cfg(feature = "tar")]
    ".tar.bz2",
    #[cfg(feature = "tar")]
    ".tar.xz",
    #[cfg(feature = "tar")]
    ".tar.zst",
];

const EXT_TABLE: &[ExtEntry] = &[
    #[cfg(feature = "seven-zip")]
    ExtEntry {
        ext: ".7z",
        format_code: FormatCode::SEVEN_ZIP,
        filter_code: FilterCode::None,
        format: set_format_7zip,
    },
    #[cfg(feature = "zip")]
    ExtEntry {
        ext: ".zip",
        format_code: FormatCode::ZIP,
        filter_code: FilterCode::None,
        format: set_format_zip,
    },
    #[cfg(feature = "zip")]
    ExtEntry {
        ext: ".jar",
        format_code: FormatCode::ZIP,
        filter_code: FilterCode::None,
        format: set_format_zip,
    },
    #[cfg(feature = "cpio-ar")]
    ExtEntry {
        ext: ".cpio",
        format_code: FormatCode::CPIO_POSIX,
        filter_code: FilterCode::None,
        format: set_format_cpio,
    },
    #[cfg(feature = "iso9660")]
    ExtEntry {
        ext: ".iso",
        format_code: FormatCode::ISO9660,
        filter_code: FilterCode::None,
        format: set_format_iso9660,
    },
    #[cfg(feature = "cpio-ar")]
    ExtEntry {
        ext: ".a",
        format_code: AR_DEFAULT_FORMAT_CODE,
        filter_code: FilterCode::None,
        format: set_format_ar_default,
    },
    #[cfg(feature = "cpio-ar")]
    ExtEntry {
        ext: ".ar",
        format_code: AR_DEFAULT_FORMAT_CODE,
        filter_code: FilterCode::None,
        format: set_format_ar_default,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tar",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::None,
        format: set_format_pax_restricted,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tgz",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::Gzip,
        format: set_format_pax_restricted,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tar.gz",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::Gzip,
        format: set_format_pax_restricted,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tar.bz2",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::Bzip2,
        format: set_format_pax_restricted,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tar.xz",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::Xz,
        format: set_format_pax_restricted,
    },
    #[cfg(feature = "tar")]
    ExtEntry {
        ext: ".tar.zst",
        format_code: FormatCode::TAR_PAX_RESTRICTED,
        filter_code: FilterCode::Zstd,
        format: set_format_pax_restricted,
    },
];

fn find_ext_entry(filename: &str) -> Option<&'static ExtEntry> {
    EXT_TABLE.iter().find(|entry| filename.ends_with(entry.ext))
}

/// Inspect the format and filter that [`write_set_format_filter_by_ext`] would
/// configure for `filename`, without mutating any writer.
pub fn lookup_format_filter_by_ext(filename: &str) -> Option<ExtFormatFilter> {
    find_ext_entry(filename).map(|entry| ExtFormatFilter {
        extension: entry.ext,
        format: entry.format_code,
        filter: entry.filter_code,
    })
}

fn apply_entry(
    writer: &mut ArchiveWriter<'_>,
    entry: &'static ExtEntry,
) -> ArchiveResult<ArchiveStatus> {
    let format_status = (entry.format)(writer)?;
    if format_status == ArchiveStatus::Ok {
        writer.add_filter_by_code(entry.filter_code)
    } else {
        Ok(format_status)
    }
}

fn no_such_format_fatal(
    writer: &mut ArchiveWriter<'_>,
    filename: &str,
) -> ArchiveResult<ArchiveStatus> {
    let msg = format!("No such format '{filename}'");
    writer.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg.clone());
    writer.fail();
    Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
}

/// Configure output format and compression filter on `writer` according to
/// `filename`'s suffix (`archive_write_set_format_filter_by_ext`).
pub fn write_set_format_filter_by_ext(
    writer: &mut ArchiveWriter<'_>,
    filename: &str,
) -> ArchiveResult<ArchiveStatus> {
    if let Some(entry) = find_ext_entry(filename) {
        return apply_entry(writer, entry);
    }
    no_such_format_fatal(writer, filename)
}

/// Configure output format and compression filter on `writer` according to
/// `filename`'s suffix, falling back to `def_ext` when `filename` does not
/// match a known suffix (`archive_write_set_format_filter_by_ext_def`).
pub fn write_set_format_filter_by_ext_def(
    writer: &mut ArchiveWriter<'_>,
    filename: &str,
    def_ext: Option<&str>,
) -> ArchiveResult<ArchiveStatus> {
    let entry = find_ext_entry(filename).or_else(|| def_ext.and_then(find_ext_entry));
    if let Some(entry) = entry {
        return apply_entry(writer, entry);
    }
    no_such_format_fatal(writer, filename)
}

#[cfg(all(
    test,
    feature = "tar",
    feature = "cpio-ar",
    feature = "zip",
    feature = "seven-zip",
    feature = "iso9660"
))]
mod tests {
    use crate::core::state::ArchiveState;

    use super::*;

    #[test]
    fn all_supported_extensions_configure_expected_format_and_filter() {
        assert_eq!(SUPPORTED_EXTENSIONS.len(), EXT_TABLE.len());

        let expected: &[(&str, FormatCode, Vec<FilterCode>)] = &[
            ("out.7z", FormatCode::SEVEN_ZIP, vec![]),
            ("out.zip", FormatCode::ZIP, vec![]),
            ("out.jar", FormatCode::ZIP, vec![]),
            ("out.cpio", FormatCode::CPIO_POSIX, vec![]),
            ("out.iso", FormatCode::ISO9660, vec![]),
            ("libfoo.a", AR_DEFAULT_FORMAT_CODE, vec![]),
            ("out.ar", AR_DEFAULT_FORMAT_CODE, vec![]),
            ("out.tar", FormatCode::TAR_PAX_RESTRICTED, vec![]),
            (
                "out.tgz",
                FormatCode::TAR_PAX_RESTRICTED,
                vec![FilterCode::Gzip],
            ),
            (
                "out.tar.gz",
                FormatCode::TAR_PAX_RESTRICTED,
                vec![FilterCode::Gzip],
            ),
            (
                "out.tar.bz2",
                FormatCode::TAR_PAX_RESTRICTED,
                vec![FilterCode::Bzip2],
            ),
            (
                "out.tar.xz",
                FormatCode::TAR_PAX_RESTRICTED,
                vec![FilterCode::Xz],
            ),
            (
                "out.tar.zst",
                FormatCode::TAR_PAX_RESTRICTED,
                vec![FilterCode::Zstd],
            ),
        ];

        for (filename, exp_fmt, exp_filters) in expected {
            let info = lookup_format_filter_by_ext(filename).expect("known extension");
            assert_eq!(info.format, *exp_fmt);

            let mut writer = ArchiveWriter::new();
            assert_eq!(
                write_set_format_filter_by_ext(&mut writer, filename).unwrap(),
                ArchiveStatus::Ok,
                "failed for {filename}"
            );
            assert_eq!(writer.format(), *exp_fmt, "format mismatch for {filename}");
            assert_eq!(
                writer.active_filter_codes(),
                *exp_filters,
                "filter mismatch for {filename}"
            );
        }
    }

    #[test]
    fn ext_def_falls_back_to_default_extension() {
        let mut writer = ArchiveWriter::new();
        assert_eq!(
            write_set_format_filter_by_ext_def(&mut writer, "archive.unknown", Some(".tar.gz"))
                .unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(writer.format(), FormatCode::TAR_PAX_RESTRICTED);
        assert_eq!(writer.active_filter_codes(), vec![FilterCode::Gzip]);

        let mut writer2 = ArchiveWriter::new();
        assert_eq!(
            write_set_format_filter_by_ext_def(&mut writer2, "bundle.zip", Some(".tar.xz"))
                .unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(writer2.format(), FormatCode::ZIP);
        assert!(writer2.active_filter_codes().is_empty());
    }

    #[test]
    fn unknown_extension_sets_error_and_fatal_state() {
        let mut writer = ArchiveWriter::new();
        let err = write_set_format_filter_by_ext(&mut writer, "output.foo").unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
        assert_eq!(writer.error_string(), Some("No such format 'output.foo'"));
        assert_eq!(writer.state(), ArchiveState::FATAL);

        let mut writer2 = ArchiveWriter::new();
        let err2 = write_set_format_filter_by_ext_def(&mut writer2, "output.foo", Some(".bar"))
            .unwrap_err();
        assert!(err2.is_fatal());
        assert_eq!(writer2.error_string(), Some("No such format 'output.foo'"));
        assert_eq!(writer2.state(), ArchiveState::FATAL);

        let mut writer3 = ArchiveWriter::new();
        let err3 =
            write_set_format_filter_by_ext_def(&mut writer3, "output.foo", None).unwrap_err();
        assert!(err3.is_fatal());
        assert_eq!(writer3.state(), ArchiveState::FATAL);
    }

    #[test]
    fn exact_extension_string_matches_even_without_prefix() {
        let mut writer = ArchiveWriter::new();
        assert_eq!(
            write_set_format_filter_by_ext(&mut writer, ".tar.zst").unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(writer.format(), FormatCode::TAR_PAX_RESTRICTED);
        assert_eq!(writer.active_filter_codes(), vec![FilterCode::Zstd]);
    }
}
