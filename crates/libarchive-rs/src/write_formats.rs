//! Write-format selection by code and by canonical name for [`ArchiveWriter`].
//!
//! Mirrors:
//! - `libarchive/archive_write_set_format.c`
//! - `libarchive/archive_write_set_format_by_name.c`

use crate::core::codes::FormatCode;
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_PROGRAMMER};
use crate::engine::ArchiveWriter;
#[cfg(feature = "iso9660")]
use crate::formats::iso9660::Iso9660WriteFormatFactory;
#[cfg(feature = "xar")]
use crate::formats::mtree_xar::XarWriteFormatFactory;
#[cfg(feature = "mtree")]
use crate::formats::mtree_xar::{MtreeClassicWriteFormatFactory, MtreeWriteFormatFactory};
#[cfg(feature = "seven-zip")]
use crate::formats::seven_zip::SevenZipWriteFactory;
#[cfg(feature = "tar")]
use crate::formats::tar::{
    GnutarWriteFormatFactory, PaxRestrictedWriteFormatFactory, PaxWriteFormatFactory,
    UstarWriteFormatFactory, V7tarWriteFormatFactory,
};

/// All canonical write format names accepted by [`write_set_format_by_name`]
/// for the currently enabled features.
pub const ALL_WRITE_FORMAT_NAMES: &[&str] = &[
    #[cfg(feature = "seven-zip")]
    "7zip",
    #[cfg(feature = "cpio-ar")]
    "ar",
    #[cfg(feature = "cpio-ar")]
    "arbsd",
    #[cfg(feature = "cpio-ar")]
    "argnu",
    #[cfg(feature = "cpio-ar")]
    "arsvr4",
    #[cfg(feature = "cpio-ar")]
    "bin",
    #[cfg(feature = "tar")]
    "bsdtar",
    #[cfg(feature = "iso9660")]
    "cd9660",
    #[cfg(feature = "cpio-ar")]
    "cpio",
    #[cfg(feature = "tar")]
    "gnutar",
    #[cfg(feature = "iso9660")]
    "iso",
    #[cfg(feature = "iso9660")]
    "iso9660",
    #[cfg(feature = "mtree")]
    "mtree",
    #[cfg(feature = "mtree")]
    "mtree-classic",
    #[cfg(feature = "cpio-ar")]
    "newc",
    #[cfg(feature = "cpio-ar")]
    "odc",
    #[cfg(feature = "tar")]
    "oldtar",
    #[cfg(feature = "tar")]
    "pax",
    #[cfg(feature = "tar")]
    "paxr",
    #[cfg(feature = "tar")]
    "posix",
    #[cfg(feature = "cpio-ar")]
    "pwb",
    #[cfg(feature = "cpio-ar")]
    "raw",
    #[cfg(feature = "tar")]
    "rpax",
    #[cfg(feature = "cpio-ar")]
    "shar",
    #[cfg(feature = "cpio-ar")]
    "shardump",
    #[cfg(feature = "tar")]
    "ustar",
    #[cfg(feature = "tar")]
    "v7tar",
    #[cfg(feature = "tar")]
    "v7",
    #[cfg(feature = "cpio-ar")]
    "warc",
    #[cfg(feature = "xar")]
    "xar",
    #[cfg(feature = "zip")]
    "zip",
];

// ---------------------------------------------------------------------------
// Individual write-format setter functions
// ---------------------------------------------------------------------------

/// Set output format to 7-Zip (`.7z`) (`archive_write_set_format_7zip`).
#[cfg(feature = "seven-zip")]
pub fn set_format_7zip(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&SevenZipWriteFactory)
}

/// Set output format to BSD `ar` (`archive_write_set_format_ar_bsd`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_ar_bsd(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::ar::set_format_ar_bsd(writer)
}

/// Set output format to GNU/SVR4 `ar` (`archive_write_set_format_ar_svr4`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_ar_svr4(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::ar::set_format_ar_svr4(writer)
}

/// Set output format to default CPIO (`odc`, `archive_write_set_format_cpio`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_cpio(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::cpio_write::set_format_cpio(writer)
}

/// Set output format to 7th Edition binary CPIO (`archive_write_set_format_cpio_bin`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_cpio_bin(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::cpio_write::set_format_cpio_bin(writer)
}

/// Set output format to SVR4 portable `newc` CPIO (`archive_write_set_format_cpio_newc`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_cpio_newc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::cpio_write::set_format_cpio_newc(writer)
}

/// Set output format to POSIX octet-oriented `odc` CPIO (`archive_write_set_format_cpio_odc`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_cpio_odc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::cpio_write::set_format_cpio_odc(writer)
}

/// Set output format to PWB / 6th Edition binary CPIO (`archive_write_set_format_cpio_pwb`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_cpio_pwb(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::cpio_write::set_format_cpio_pwb(writer)
}

/// Set output format to GNU tar (`archive_write_set_format_gnutar`).
#[cfg(feature = "tar")]
pub fn set_format_gnutar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&GnutarWriteFormatFactory)
}

/// Set output format to ISO9660 (`archive_write_set_format_iso9660`).
#[cfg(feature = "iso9660")]
pub fn set_format_iso9660(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&Iso9660WriteFormatFactory)
}

/// Set output format to mtree v2 (`archive_write_set_format_mtree`).
#[cfg(feature = "mtree")]
pub fn set_format_mtree(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&MtreeWriteFormatFactory)
}

/// Set output format to classic indented mtree (`archive_write_set_format_mtree_classic`).
#[cfg(feature = "mtree")]
pub fn set_format_mtree_classic(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&MtreeClassicWriteFormatFactory)
}

/// Set output format to POSIX pax interchange (`archive_write_set_format_pax`).
#[cfg(feature = "tar")]
pub fn set_format_pax(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&PaxWriteFormatFactory)
}

/// Set output format to restricted POSIX pax interchange
/// (`archive_write_set_format_pax_restricted`).
#[cfg(feature = "tar")]
pub fn set_format_pax_restricted(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&PaxRestrictedWriteFormatFactory)
}

/// Set output format to raw single-entry stream (`archive_write_set_format_raw`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_raw(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::raw_empty::set_format_raw(writer)
}

/// Set output format to POSIX shell archive (`shar`, `archive_write_set_format_shar`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_shar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::shar::set_format_shar(writer)
}

/// Set output format to binary-safe `shardump` (`archive_write_set_format_shar_dump`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_shar_dump(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::shar::set_format_shar_dump(writer)
}

/// Set output format to POSIX `ustar` (`archive_write_set_format_ustar`).
#[cfg(feature = "tar")]
pub fn set_format_ustar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&UstarWriteFormatFactory)
}

/// Set output format to historic V7 tar (`archive_write_set_format_v7tar`).
#[cfg(feature = "tar")]
pub fn set_format_v7tar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&V7tarWriteFormatFactory)
}

/// Set output format to WARC/1.0 (`archive_write_set_format_warc`).
#[cfg(feature = "cpio-ar")]
pub fn set_format_warc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::cpio_ar::warc::set_format_warc(writer)
}

/// Set output format to XAR (`archive_write_set_format_xar`).
#[cfg(feature = "xar")]
pub fn set_format_xar(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format_from_factory(&XarWriteFormatFactory)
}

/// Set output format to ZIP / ZIP64 (`archive_write_set_format_zip`).
#[cfg(feature = "zip")]
pub fn set_format_zip(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    crate::formats::zip::set_format_zip(writer)
}

// ---------------------------------------------------------------------------
// Dispatch by code and by name
// ---------------------------------------------------------------------------

/// Set the writer output format by exact [`FormatCode`]
/// (`archive_write_set_format`).
pub fn write_set_format(
    writer: &mut ArchiveWriter<'_>,
    code: FormatCode,
) -> ArchiveResult<ArchiveStatus> {
    match code {
        #[cfg(feature = "seven-zip")]
        FormatCode::SEVEN_ZIP => set_format_7zip(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::CPIO => set_format_cpio(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::CPIO_BIN_LE => set_format_cpio_bin(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::CPIO_PWB => set_format_cpio_pwb(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::CPIO_POSIX => set_format_cpio_odc(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::CPIO_SVR4_NOCRC => set_format_cpio_newc(writer),
        #[cfg(feature = "iso9660")]
        FormatCode::ISO9660 => set_format_iso9660(writer),
        #[cfg(feature = "mtree")]
        FormatCode::MTREE => set_format_mtree(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::RAW => set_format_raw(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::SHAR | FormatCode::SHAR_BASE => set_format_shar(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::SHAR_DUMP => set_format_shar_dump(writer),
        #[cfg(feature = "tar")]
        FormatCode::TAR => set_format_pax_restricted(writer),
        #[cfg(feature = "tar")]
        FormatCode::TAR_GNUTAR => set_format_gnutar(writer),
        #[cfg(feature = "tar")]
        FormatCode::TAR_PAX_INTERCHANGE => set_format_pax(writer),
        #[cfg(feature = "tar")]
        FormatCode::TAR_PAX_RESTRICTED => set_format_pax_restricted(writer),
        #[cfg(feature = "tar")]
        FormatCode::TAR_USTAR => set_format_ustar(writer),
        #[cfg(feature = "cpio-ar")]
        FormatCode::WARC => set_format_warc(writer),
        #[cfg(feature = "xar")]
        FormatCode::XAR => set_format_xar(writer),
        #[cfg(feature = "zip")]
        FormatCode::ZIP => set_format_zip(writer),
        _ => {
            let msg = "No such format";
            writer.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg);
            Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
        }
    }
}

/// Set the writer output format by canonical libarchive name
/// (`archive_write_set_format_by_name`).
pub fn write_set_format_by_name(
    writer: &mut ArchiveWriter<'_>,
    name: &str,
) -> ArchiveResult<ArchiveStatus> {
    match name {
        #[cfg(feature = "seven-zip")]
        "7zip" => set_format_7zip(writer),
        #[cfg(feature = "cpio-ar")]
        "ar" | "arbsd" => set_format_ar_bsd(writer),
        #[cfg(feature = "cpio-ar")]
        "argnu" | "arsvr4" => set_format_ar_svr4(writer),
        #[cfg(feature = "cpio-ar")]
        "bin" => set_format_cpio_bin(writer),
        #[cfg(feature = "tar")]
        "bsdtar" | "paxr" | "rpax" => set_format_pax_restricted(writer),
        #[cfg(feature = "iso9660")]
        "cd9660" | "iso" | "iso9660" => set_format_iso9660(writer),
        #[cfg(feature = "cpio-ar")]
        "cpio" => set_format_cpio(writer),
        #[cfg(feature = "tar")]
        "gnutar" => set_format_gnutar(writer),
        #[cfg(feature = "mtree")]
        "mtree" => set_format_mtree(writer),
        #[cfg(feature = "mtree")]
        "mtree-classic" => set_format_mtree_classic(writer),
        #[cfg(feature = "cpio-ar")]
        "newc" => set_format_cpio_newc(writer),
        #[cfg(feature = "cpio-ar")]
        "odc" => set_format_cpio_odc(writer),
        #[cfg(feature = "tar")]
        "oldtar" | "v7tar" | "v7" => set_format_v7tar(writer),
        #[cfg(feature = "tar")]
        "pax" | "posix" => set_format_pax(writer),
        #[cfg(feature = "cpio-ar")]
        "pwb" => set_format_cpio_pwb(writer),
        #[cfg(feature = "cpio-ar")]
        "raw" => set_format_raw(writer),
        #[cfg(feature = "cpio-ar")]
        "shar" => set_format_shar(writer),
        #[cfg(feature = "cpio-ar")]
        "shardump" => set_format_shar_dump(writer),
        #[cfg(feature = "tar")]
        "ustar" => set_format_ustar(writer),
        #[cfg(feature = "cpio-ar")]
        "warc" => set_format_warc(writer),
        #[cfg(feature = "xar")]
        "xar" => set_format_xar(writer),
        #[cfg(feature = "zip")]
        "zip" => set_format_zip(writer),
        _ => {
            let msg = format!("No such format '{name}'");
            writer.set_error(ARCHIVE_ERRNO_PROGRAMMER, msg.clone());
            writer.fail();
            Err(ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, msg))
        }
    }
}

// ---------------------------------------------------------------------------
// Extension trait on ArchiveWriter
// ---------------------------------------------------------------------------

/// Extension methods attaching all enabled built-in write format setters and
/// extension-based auto-compression directly onto [`ArchiveWriter`].
pub trait ArchiveWriterExt {
    /// Set output format by [`FormatCode`] (`archive_write_set_format`).
    fn set_format_by_code(&mut self, code: FormatCode) -> ArchiveResult<ArchiveStatus>;
    /// Set output format by canonical name (`archive_write_set_format_by_name`).
    fn set_format_by_name(&mut self, name: &str) -> ArchiveResult<ArchiveStatus>;
    /// Set output format and filter from a filename extension
    /// (`archive_write_set_format_filter_by_ext`).
    fn set_format_filter_by_ext(&mut self, filename: &str) -> ArchiveResult<ArchiveStatus>;
    /// Set output format and filter from a filename extension with a default
    /// fallback extension (`archive_write_set_format_filter_by_ext_def`).
    fn set_format_filter_by_ext_def(
        &mut self,
        filename: &str,
        def_ext: Option<&str>,
    ) -> ArchiveResult<ArchiveStatus>;

    #[cfg(feature = "seven-zip")]
    fn set_format_7zip(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_ar_bsd(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_ar_svr4(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_bin(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_newc(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_odc(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_pwb(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "tar")]
    fn set_format_gnutar(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "iso9660")]
    fn set_format_iso9660(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "mtree")]
    fn set_format_mtree(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "mtree")]
    fn set_format_mtree_classic(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "tar")]
    fn set_format_pax(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "tar")]
    fn set_format_pax_restricted(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_raw(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_shar(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_shar_dump(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "tar")]
    fn set_format_ustar(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "tar")]
    fn set_format_v7tar(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "cpio-ar")]
    fn set_format_warc(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "xar")]
    fn set_format_xar(&mut self) -> ArchiveResult<ArchiveStatus>;
    #[cfg(feature = "zip")]
    fn set_format_zip(&mut self) -> ArchiveResult<ArchiveStatus>;
}

impl ArchiveWriterExt for ArchiveWriter<'_> {
    fn set_format_by_code(&mut self, code: FormatCode) -> ArchiveResult<ArchiveStatus> {
        write_set_format(self, code)
    }

    fn set_format_by_name(&mut self, name: &str) -> ArchiveResult<ArchiveStatus> {
        write_set_format_by_name(self, name)
    }

    fn set_format_filter_by_ext(&mut self, filename: &str) -> ArchiveResult<ArchiveStatus> {
        crate::ext::write_set_format_filter_by_ext(self, filename)
    }

    fn set_format_filter_by_ext_def(
        &mut self,
        filename: &str,
        def_ext: Option<&str>,
    ) -> ArchiveResult<ArchiveStatus> {
        crate::ext::write_set_format_filter_by_ext_def(self, filename, def_ext)
    }

    #[cfg(feature = "seven-zip")]
    fn set_format_7zip(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_7zip(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_ar_bsd(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_ar_bsd(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_ar_svr4(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_ar_svr4(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_cpio(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_bin(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_cpio_bin(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_newc(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_cpio_newc(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_odc(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_cpio_odc(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_cpio_pwb(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_cpio_pwb(self)
    }

    #[cfg(feature = "tar")]
    fn set_format_gnutar(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_gnutar(self)
    }

    #[cfg(feature = "iso9660")]
    fn set_format_iso9660(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_iso9660(self)
    }

    #[cfg(feature = "mtree")]
    fn set_format_mtree(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_mtree(self)
    }

    #[cfg(feature = "mtree")]
    fn set_format_mtree_classic(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_mtree_classic(self)
    }

    #[cfg(feature = "tar")]
    fn set_format_pax(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_pax(self)
    }

    #[cfg(feature = "tar")]
    fn set_format_pax_restricted(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_pax_restricted(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_raw(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_raw(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_shar(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_shar(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_shar_dump(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_shar_dump(self)
    }

    #[cfg(feature = "tar")]
    fn set_format_ustar(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_ustar(self)
    }

    #[cfg(feature = "tar")]
    fn set_format_v7tar(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_v7tar(self)
    }

    #[cfg(feature = "cpio-ar")]
    fn set_format_warc(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_warc(self)
    }

    #[cfg(feature = "xar")]
    fn set_format_xar(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_xar(self)
    }

    #[cfg(feature = "zip")]
    fn set_format_zip(&mut self) -> ArchiveResult<ArchiveStatus> {
        set_format_zip(self)
    }
}

#[cfg(all(
    test,
    feature = "tar",
    feature = "cpio-ar",
    feature = "zip",
    feature = "seven-zip",
    feature = "iso9660",
    feature = "mtree",
    feature = "xar"
))]
mod tests {
    use crate::core::state::ArchiveState;

    use super::*;

    #[test]
    fn write_set_format_supports_all_upstream_codes() {
        let cases = [
            (FormatCode::SEVEN_ZIP, FormatCode::SEVEN_ZIP),
            (FormatCode::CPIO, FormatCode::CPIO_POSIX),
            (FormatCode::CPIO_BIN_LE, FormatCode::CPIO_BIN_LE),
            (FormatCode::CPIO_PWB, FormatCode::CPIO_PWB),
            (FormatCode::CPIO_POSIX, FormatCode::CPIO_POSIX),
            (FormatCode::CPIO_SVR4_NOCRC, FormatCode::CPIO_SVR4_NOCRC),
            (FormatCode::ISO9660, FormatCode::ISO9660),
            (FormatCode::MTREE, FormatCode::MTREE),
            (FormatCode::RAW, FormatCode::RAW),
            (FormatCode::SHAR, FormatCode::SHAR_BASE),
            (FormatCode::SHAR_BASE, FormatCode::SHAR_BASE),
            (FormatCode::SHAR_DUMP, FormatCode::SHAR_DUMP),
            (FormatCode::TAR, FormatCode::TAR_PAX_RESTRICTED),
            (FormatCode::TAR_GNUTAR, FormatCode::TAR_GNUTAR),
            (
                FormatCode::TAR_PAX_INTERCHANGE,
                FormatCode::TAR_PAX_INTERCHANGE,
            ),
            (
                FormatCode::TAR_PAX_RESTRICTED,
                FormatCode::TAR_PAX_RESTRICTED,
            ),
            (FormatCode::TAR_USTAR, FormatCode::TAR_USTAR),
            (FormatCode::WARC, FormatCode::WARC),
            (FormatCode::XAR, FormatCode::XAR),
            (FormatCode::ZIP, FormatCode::ZIP),
        ];

        for (input, expected_code) in cases {
            let mut writer = ArchiveWriter::new();
            assert_eq!(
                write_set_format(&mut writer, input).unwrap(),
                ArchiveStatus::Ok,
                "write_set_format failed for {input:?}"
            );
            assert_eq!(
                writer.format(),
                expected_code,
                "unexpected format code for input {input:?}"
            );
        }
    }

    #[test]
    fn write_set_format_rejects_unknown_or_readonly_codes() {
        for invalid in [
            FormatCode::NONE,
            FormatCode::EMPTY,
            FormatCode::RAR,
            FormatCode::RAR_V5,
            FormatCode::CAB,
            FormatCode::LHA,
            FormatCode::from_raw(0x00ff_1234),
        ] {
            let mut writer = ArchiveWriter::new();
            let err = write_set_format(&mut writer, invalid).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
            assert_eq!(writer.error_string(), Some("No such format"));
            assert_eq!(writer.state(), ArchiveState::NEW);
        }
    }

    #[test]
    fn write_set_format_by_name_supports_all_31_names() {
        assert_eq!(ALL_WRITE_FORMAT_NAMES.len(), 31);
        for &name in ALL_WRITE_FORMAT_NAMES {
            let mut writer = ArchiveWriter::new();
            assert_eq!(
                write_set_format_by_name(&mut writer, name).unwrap(),
                ArchiveStatus::Ok,
                "write_set_format_by_name failed for '{name}'"
            );
            assert!(!writer.format().is_none(), "format not set for '{name}'");
        }
    }

    #[test]
    fn write_set_format_by_name_unknown_marks_writer_fatal() {
        let mut writer = ArchiveWriter::new();
        let err = write_set_format_by_name(&mut writer, "bogus-fmt").unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
        assert_eq!(writer.error_string(), Some("No such format 'bogus-fmt'"));
        assert_eq!(writer.state(), ArchiveState::FATAL);
    }
}
