//! TAR family (`tar`, `v7tar`, `ustar`, `gnutar`, `pax`, `paxr`) streaming
//! [`ReadFormat`](libarchive_engine::ReadFormat) and
//! [`WriteFormat`](libarchive_engine::WriteFormat) implementations in 100% safe
//! Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod read;
pub mod write_gnutar;
pub mod write_pax;
pub mod write_ustar;
pub mod write_v7tar;

pub use read::{
    support_format_gnutar, support_format_tar, TarReadFormat, TarReadFormatFactory,
    TAR_READ_FORMAT_FACTORY,
};
pub use write_gnutar::{GnutarWriteFormat, GnutarWriteFormatFactory};
pub use write_pax::{PaxRestrictedWriteFormatFactory, PaxWriteFormat, PaxWriteFormatFactory};
pub use write_ustar::{UstarWriteFormat, UstarWriteFormatFactory};
pub use write_v7tar::{V7tarWriteFormat, V7tarWriteFormatFactory};
