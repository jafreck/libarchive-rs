//! Read-format registration and explicit format selection for [`ArchiveReader`].
//!
//! Mirrors:
//! - `libarchive/archive_read_support_format_all.c`
//! - `libarchive/archive_read_support_format_by_code.c`
//! - `libarchive/archive_read_set_format.c`

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::state::ArchiveState;
use libarchive_engine::ArchiveReader;
use libarchive_format_7zip::SevenZipReadFactory;
use libarchive_format_cpio_ar::{
    ArReadFormatFactory, CpioReadFormatFactory, EmptyReadFormatFactory, RawReadFormatFactory,
    WarcReadFormatFactory,
};
use libarchive_format_iso9660::Iso9660ReadFormatFactory;
use libarchive_format_legacy::{
    CabReadFormatFactory, LhaReadFormatFactory, Rar4ReadFormatFactory, Rar5ReadFormatFactory,
};
use libarchive_format_mtree_xar::{MtreeReadFormatFactory, XarReadFormatFactory};
use libarchive_format_tar::TarReadFormatFactory;
use libarchive_format_zip::{ZipSeekableReadFormatFactory, ZipStreamableReadFormatFactory};

/// All standard built-in read format factories in upstream `support_format_all`
/// bidding order (cheap small-lookahead bidders first, large/seekable last).
static ALL_READ_FORMAT_FACTORIES: &[&'static dyn libarchive_engine::ReadFormatFactory] = &[
    &ArReadFormatFactory,
    &CpioReadFormatFactory,
    &EmptyReadFormatFactory,
    &LhaReadFormatFactory,
    &MtreeReadFormatFactory,
    &TarReadFormatFactory,
    &XarReadFormatFactory,
    &WarcReadFormatFactory,
    &SevenZipReadFactory,
    &CabReadFormatFactory,
    &Rar4ReadFormatFactory,
    &Rar5ReadFormatFactory,
    &Iso9660ReadFormatFactory,
    &ZipStreamableReadFormatFactory,
    &ZipSeekableReadFormatFactory,
];

fn ensure_reader_new(reader: &mut ArchiveReader<'_>, function: &str) -> ArchiveResult<()> {
    if reader.state() == ArchiveState::NEW {
        return Ok(());
    }
    let msg = format!(
        "INTERNAL ERROR: Function '{function}' invoked with archive structure in state '{}', should be in state 'new'",
        reader.state()
    );
    reader.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg.clone());
    Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
}

// ---------------------------------------------------------------------------
// Individual read-format registration functions
// ---------------------------------------------------------------------------

/// Enable the 7-Zip (`.7z`) read format (`archive_read_support_format_7zip`).
pub fn support_format_7zip(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&SevenZipReadFactory)
}

/// Enable the AR (BSD & GNU/SVR4) read format (`archive_read_support_format_ar`).
pub fn support_format_ar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_cpio_ar::ar::support_format_ar(reader)
}

/// Enable the Microsoft CAB read format (`archive_read_support_format_cab`).
pub fn support_format_cab(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_legacy::support_format_cab(reader)
}

/// Enable the CPIO (odc/newc/crc/bin/afio/pwb) read format (`archive_read_support_format_cpio`).
pub fn support_format_cpio(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_cpio_ar::support_format_cpio(reader)
}

/// Enable the empty-file read format (`archive_read_support_format_empty`).
pub fn support_format_empty(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_cpio_ar::raw_empty::support_format_empty(reader)
}

/// Enable the GNU tar read format alias (`archive_read_support_format_gnutar`).
pub fn support_format_gnutar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_tar::support_format_gnutar(reader)
}

/// Enable the ISO9660 (ECMA-119 / Rock Ridge / Joliet) read format
/// (`archive_read_support_format_iso9660`).
pub fn support_format_iso9660(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&Iso9660ReadFormatFactory)
}

/// Enable the LHA/LZH read format (`archive_read_support_format_lha`).
pub fn support_format_lha(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_legacy::support_format_lha(reader)
}

/// Enable the Mtree v1/v2 read format (`archive_read_support_format_mtree`).
pub fn support_format_mtree(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&MtreeReadFormatFactory)
}

/// Enable the RAR4 read format (`archive_read_support_format_rar`).
pub fn support_format_rar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_legacy::support_format_rar(reader)
}

/// Enable the RAR5 read format (`archive_read_support_format_rar5`).
pub fn support_format_rar5(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_legacy::support_format_rar5(reader)
}

/// Enable the raw pass-through read format (`archive_read_support_format_raw`).
///
/// Note: Intentionally excluded from [`support_format_all`], matching upstream
/// `libarchive/archive_read_support_format_all.c`.
pub fn support_format_raw(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_cpio_ar::raw_empty::support_format_raw(reader)
}

/// Enable the TAR family (v7tar/ustar/gnutar/pax/paxr) read format
/// (`archive_read_support_format_tar`).
pub fn support_format_tar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_tar::support_format_tar(reader)
}

/// Enable the WARC read format (`archive_read_support_format_warc`).
pub fn support_format_warc(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_cpio_ar::warc::support_format_warc(reader)
}

/// Enable the XAR read format (`archive_read_support_format_xar`).
pub fn support_format_xar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&XarReadFormatFactory)
}

/// Enable both streaming and seekable ZIP / ZIP64 read formats
/// (`archive_read_support_format_zip`).
pub fn support_format_zip(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_zip::support_format_zip(reader)
}

/// Enable only the streaming ZIP / ZIP64 read format
/// (`archive_read_support_format_zip_streamable`).
pub fn support_format_zip_streamable(
    reader: &mut ArchiveReader<'_>,
) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_zip::support_format_zip_streamable(reader)
}

/// Enable only the seekable ZIP / ZIP64 read format
/// (`archive_read_support_format_zip_seekable`).
pub fn support_format_zip_seekable(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    libarchive_format_zip::support_format_zip_seekable(reader)
}

// ---------------------------------------------------------------------------
// Aggregate & code-based read-format registration
// ---------------------------------------------------------------------------

/// Enable all standard archive read formats in upstream bidding order
/// (`archive_read_support_format_all`).
///
/// Mirrors `libarchive/archive_read_support_format_all.c`:
/// - Registers cheap, small-lookahead bidders first (`ar`, `cpio`, `empty`,
///   `lha`, `mtree`, `tar`, `xar`, `warc`).
/// - Registers large-lookahead and seek-based bidders last (`7zip`, `cab`,
///   `rar`, `rar5`, `iso9660`, `zip`).
/// - Excludes `raw`, which must be enabled explicitly via [`support_format_raw`].
/// - Clears any non-fatal warnings from individual registrations and returns
///   `Ok(ArchiveStatus::Ok)`.
pub fn support_format_all(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    ensure_reader_new(reader, "archive_read_support_format_all")?;
    reader.register_static_format_preset(ALL_READ_FORMAT_FACTORIES)?;
    reader.clear_error();
    Ok(ArchiveStatus::Ok)
}

/// Enable a single read format family identified by [`FormatCode`]
/// (`archive_read_support_format_by_code`).
///
/// Masks `format_code` with `ARCHIVE_FORMAT_BASE_MASK` (`format_code.base()`),
/// matching `libarchive/archive_read_support_format_by_code.c`.
pub fn support_format_by_code(
    reader: &mut ArchiveReader<'_>,
    format_code: FormatCode,
) -> ArchiveResult<ArchiveStatus> {
    ensure_reader_new(reader, "archive_read_support_format_by_code")?;

    match format_code.base() {
        FormatCode::SEVEN_ZIP => support_format_7zip(reader),
        FormatCode::AR => support_format_ar(reader),
        FormatCode::CAB => support_format_cab(reader),
        FormatCode::CPIO => support_format_cpio(reader),
        FormatCode::EMPTY => support_format_empty(reader),
        FormatCode::ISO9660 => support_format_iso9660(reader),
        FormatCode::LHA => support_format_lha(reader),
        FormatCode::MTREE => support_format_mtree(reader),
        FormatCode::RAR => support_format_rar(reader),
        FormatCode::RAR_V5 => support_format_rar5(reader),
        FormatCode::RAW => support_format_raw(reader),
        FormatCode::TAR => support_format_tar(reader),
        FormatCode::WARC => support_format_warc(reader),
        FormatCode::XAR => support_format_xar(reader),
        FormatCode::ZIP => support_format_zip(reader),
        _ => {
            let msg = "Invalid format code specified";
            reader.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg);
            Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
        }
    }
}

/// Force a specific read format family by [`FormatCode`], bypassing format
/// auto-detection across other formats (`archive_read_set_format`).
///
/// Mirrors `libarchive/archive_read_set_format.c`: masks `format_code` with
/// `ARCHIVE_FORMAT_BASE_MASK` and forces that format handler on `reader` (for
/// `FormatCode::ZIP`, selects the streaming handler, matching upstream's first
/// `"zip"` slot selection).
pub fn read_set_format(
    reader: &mut ArchiveReader<'_>,
    format_code: FormatCode,
) -> ArchiveResult<ArchiveStatus> {
    ensure_reader_new(reader, "archive_read_set_format")?;

    match format_code.base() {
        FormatCode::SEVEN_ZIP => reader.set_format_from_factory(&SevenZipReadFactory),
        FormatCode::AR => reader.set_format_from_factory(&ArReadFormatFactory),
        FormatCode::CAB => reader.set_format_from_factory(&CabReadFormatFactory),
        FormatCode::CPIO => reader.set_format_from_factory(&CpioReadFormatFactory),
        FormatCode::EMPTY => reader.set_format_from_factory(&EmptyReadFormatFactory),
        FormatCode::ISO9660 => reader.set_format_from_factory(&Iso9660ReadFormatFactory),
        FormatCode::LHA => reader.set_format_from_factory(&LhaReadFormatFactory),
        FormatCode::MTREE => reader.set_format_from_factory(&MtreeReadFormatFactory),
        FormatCode::RAR => reader.set_format_from_factory(&Rar4ReadFormatFactory),
        FormatCode::RAR_V5 => reader.set_format_from_factory(&Rar5ReadFormatFactory),
        FormatCode::RAW => reader.set_format_from_factory(&RawReadFormatFactory),
        FormatCode::TAR => reader.set_format_from_factory(&TarReadFormatFactory),
        FormatCode::WARC => reader.set_format_from_factory(&WarcReadFormatFactory),
        FormatCode::XAR => reader.set_format_from_factory(&XarReadFormatFactory),
        FormatCode::ZIP => reader.set_format_from_factory(&ZipStreamableReadFormatFactory),
        _ => {
            let msg = "Invalid format code specified";
            reader.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg);
            Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
        }
    }
}

// ---------------------------------------------------------------------------
// Ergonomic extension trait on ArchiveReader
// ---------------------------------------------------------------------------

/// Extension methods attaching all built-in read format registration and
/// selection functions directly onto [`ArchiveReader`].
pub trait ArchiveReaderExt {
    /// Enable all built-in read formats except `raw` (`archive_read_support_format_all`).
    fn support_format_all(&mut self) -> ArchiveResult<ArchiveStatus>;
    /// Enable a built-in read format by [`FormatCode`] (`archive_read_support_format_by_code`).
    fn support_format_by_code(&mut self, format_code: FormatCode) -> ArchiveResult<ArchiveStatus>;
    /// Force a specific built-in read format by [`FormatCode`] (`archive_read_set_format`).
    fn read_set_format(&mut self, format_code: FormatCode) -> ArchiveResult<ArchiveStatus>;

    fn support_format_7zip(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_ar(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_cab(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_cpio(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_empty(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_gnutar(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_iso9660(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_lha(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_mtree(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_rar(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_rar5(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_raw(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_tar(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_warc(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_xar(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_zip(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_zip_streamable(&mut self) -> ArchiveResult<ArchiveStatus>;
    fn support_format_zip_seekable(&mut self) -> ArchiveResult<ArchiveStatus>;
}

impl ArchiveReaderExt for ArchiveReader<'_> {
    fn support_format_all(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_all(self)
    }

    fn support_format_by_code(&mut self, format_code: FormatCode) -> ArchiveResult<ArchiveStatus> {
        support_format_by_code(self, format_code)
    }

    fn read_set_format(&mut self, format_code: FormatCode) -> ArchiveResult<ArchiveStatus> {
        read_set_format(self, format_code)
    }

    fn support_format_7zip(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_7zip(self)
    }

    fn support_format_ar(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_ar(self)
    }

    fn support_format_cab(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_cab(self)
    }

    fn support_format_cpio(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_cpio(self)
    }

    fn support_format_empty(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_empty(self)
    }

    fn support_format_gnutar(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_gnutar(self)
    }

    fn support_format_iso9660(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_iso9660(self)
    }

    fn support_format_lha(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_lha(self)
    }

    fn support_format_mtree(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_mtree(self)
    }

    fn support_format_rar(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_rar(self)
    }

    fn support_format_rar5(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_rar5(self)
    }

    fn support_format_raw(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_raw(self)
    }

    fn support_format_tar(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_tar(self)
    }

    fn support_format_warc(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_warc(self)
    }

    fn support_format_xar(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_xar(self)
    }

    fn support_format_zip(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_zip(self)
    }

    fn support_format_zip_streamable(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_zip_streamable(self)
    }

    fn support_format_zip_seekable(&mut self) -> ArchiveResult<ArchiveStatus> {
        support_format_zip_seekable(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_format_all_is_idempotent_and_clears_warnings() {
        let mut reader = ArchiveReader::new();
        assert_eq!(support_format_tar(&mut reader).unwrap(), ArchiveStatus::Ok);
        // Calling support_format_all after a format is already registered must
        // succeed with Ok and leave no error string set.
        assert_eq!(support_format_all(&mut reader).unwrap(), ArchiveStatus::Ok);
        assert!(reader.error_string().is_none());
    }

    #[test]
    fn support_format_by_code_accepts_all_15_families_and_subvariants() {
        let valid_codes = [
            FormatCode::SEVEN_ZIP,
            FormatCode::AR,
            FormatCode::AR_BSD,
            FormatCode::AR_GNU,
            FormatCode::CAB,
            FormatCode::CPIO,
            FormatCode::CPIO_POSIX,
            FormatCode::CPIO_SVR4_NOCRC,
            FormatCode::CPIO_BIN_LE,
            FormatCode::EMPTY,
            FormatCode::ISO9660,
            FormatCode::ISO9660_ROCKRIDGE,
            FormatCode::LHA,
            FormatCode::MTREE,
            FormatCode::RAR,
            FormatCode::RAR_V5,
            FormatCode::RAW,
            FormatCode::TAR,
            FormatCode::TAR_USTAR,
            FormatCode::TAR_PAX_INTERCHANGE,
            FormatCode::TAR_PAX_RESTRICTED,
            FormatCode::TAR_GNUTAR,
            FormatCode::WARC,
            FormatCode::XAR,
            FormatCode::ZIP,
        ];

        for code in valid_codes {
            let mut reader = ArchiveReader::new();
            assert_eq!(
                support_format_by_code(&mut reader, code).unwrap(),
                ArchiveStatus::Ok,
                "failed for {code:?}"
            );
        }
    }

    #[test]
    fn support_format_by_code_rejects_invalid_codes() {
        for invalid in [
            FormatCode::NONE,
            FormatCode::SHAR,
            FormatCode::SHAR_BASE,
            FormatCode::from_raw(0x00ff_0000),
        ] {
            let mut reader = ArchiveReader::new();
            let err = support_format_by_code(&mut reader, invalid).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
            assert_eq!(reader.error_string(), Some("Invalid format code specified"));
        }
    }

    #[test]
    fn read_set_format_accepts_all_families_and_rejects_invalid() {
        let valid_families = [
            FormatCode::SEVEN_ZIP,
            FormatCode::AR,
            FormatCode::CAB,
            FormatCode::CPIO,
            FormatCode::EMPTY,
            FormatCode::ISO9660,
            FormatCode::LHA,
            FormatCode::MTREE,
            FormatCode::RAR,
            FormatCode::RAR_V5,
            FormatCode::RAW,
            FormatCode::TAR_PAX_INTERCHANGE,
            FormatCode::WARC,
            FormatCode::XAR,
            FormatCode::ZIP,
        ];
        for code in valid_families {
            let mut reader = ArchiveReader::new();
            assert_eq!(
                read_set_format(&mut reader, code).unwrap(),
                ArchiveStatus::Ok,
                "read_set_format failed for {code:?}"
            );
        }

        let mut reader = ArchiveReader::new();
        let err = read_set_format(&mut reader, FormatCode::SHAR).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
    }

    #[test]
    fn registration_rejects_non_new_state() {
        let mut reader = ArchiveReader::new();
        support_format_empty(&mut reader).unwrap();
        reader.open_memory(&[]).unwrap();

        assert!(support_format_all(&mut reader).unwrap_err().is_fatal());
        assert!(support_format_by_code(&mut reader, FormatCode::TAR)
            .unwrap_err()
            .is_fatal());
        assert!(read_set_format(&mut reader, FormatCode::TAR)
            .unwrap_err()
            .is_fatal());
    }
}
