//! Read-only archive format readers for legacy/proprietary formats in 100% safe Rust
//! (`#![forbid(unsafe_code)]`):
//! - Microsoft CAB (`cab`: store, MSZIP, LZX, Quantum)
//! - LHA/LZH (`lha`)
//! - RAR4 (`rar4`)
//! - RAR5 (`rar5`)

#![forbid(unsafe_code)]

pub mod cab;
pub mod lha;
pub mod rar4;
pub mod rar5;

use libarchive_core::error::{ArchiveResult, ArchiveStatus};
use libarchive_engine::ArchiveReader;

pub use cab::{cab_read_factory, CabReadFormat, CabReadFormatFactory};
pub use lha::{lha_read_factory, LhaReadFormat, LhaReadFormatFactory};
pub use rar4::{rar4_read_factory, Rar4ReadFormat, Rar4ReadFormatFactory};
pub use rar5::{rar5_read_factory, Rar5ReadFormat, Rar5ReadFormatFactory};

/// Register the Microsoft CAB read format on an [`ArchiveReader`]
/// (`archive_read_support_format_cab`).
pub fn support_format_cab(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&CabReadFormatFactory)
}

/// Register the LHA/LZH read format on an [`ArchiveReader`]
/// (`archive_read_support_format_lha`).
pub fn support_format_lha(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&LhaReadFormatFactory)
}

/// Register the RAR4 read format on an [`ArchiveReader`]
/// (`archive_read_support_format_rar`).
pub fn support_format_rar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&Rar4ReadFormatFactory)
}

/// Register the RAR5 read format on an [`ArchiveReader`]
/// (`archive_read_support_format_rar5`).
pub fn support_format_rar5(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format_factory(&Rar5ReadFormatFactory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::codes::FormatCode;
    use libarchive_engine::ReadFormatFactory;

    #[test]
    fn factories_and_stubs_expose_expected_metadata() {
        assert_eq!(CabReadFormatFactory.name(), "cab");
        assert_eq!(CabReadFormatFactory.format_code(), FormatCode::CAB);

        assert_eq!(LhaReadFormatFactory.name(), "lha");
        assert_eq!(LhaReadFormatFactory.format_code(), FormatCode::LHA);

        assert_eq!(Rar4ReadFormatFactory.name(), "rar");
        assert_eq!(Rar4ReadFormatFactory.format_code(), FormatCode::RAR);

        assert_eq!(Rar5ReadFormatFactory.name(), "rar5");
        assert_eq!(Rar5ReadFormatFactory.format_code(), FormatCode::RAR_V5);

        let mut reader = ArchiveReader::new();
        support_format_cab(&mut reader).unwrap();
        support_format_lha(&mut reader).unwrap();
        support_format_rar(&mut reader).unwrap();
        support_format_rar5(&mut reader).unwrap();
    }
}
