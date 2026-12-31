//! Exact libarchive 3.8.12 format codes, filter codes, capability bitmasks,
//! extraction flags, read-disk flags, and match flags from `archive.h`.

use std::fmt;
use std::ops::{
    BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not, Sub, SubAssign,
};

// ---------------------------------------------------------------------------
// Stream filter codes (archive.h)
// ---------------------------------------------------------------------------

pub const ARCHIVE_FILTER_NONE: u32 = 0;
pub const ARCHIVE_FILTER_GZIP: u32 = 1;
pub const ARCHIVE_FILTER_BZIP2: u32 = 2;
pub const ARCHIVE_FILTER_COMPRESS: u32 = 3;
pub const ARCHIVE_FILTER_PROGRAM: u32 = 4;
pub const ARCHIVE_FILTER_LZMA: u32 = 5;
pub const ARCHIVE_FILTER_XZ: u32 = 6;
pub const ARCHIVE_FILTER_UU: u32 = 7;
pub const ARCHIVE_FILTER_RPM: u32 = 8;
pub const ARCHIVE_FILTER_LZIP: u32 = 9;
pub const ARCHIVE_FILTER_LRZIP: u32 = 10;
pub const ARCHIVE_FILTER_LZOP: u32 = 11;
pub const ARCHIVE_FILTER_GRZIP: u32 = 12;
pub const ARCHIVE_FILTER_LZ4: u32 = 13;
pub const ARCHIVE_FILTER_ZSTD: u32 = 14;
pub const ARCHIVE_FILTER_B64: u32 = 15;

// Legacy compression aliases (< 4.0)
pub const ARCHIVE_COMPRESSION_NONE: u32 = ARCHIVE_FILTER_NONE;
pub const ARCHIVE_COMPRESSION_GZIP: u32 = ARCHIVE_FILTER_GZIP;
pub const ARCHIVE_COMPRESSION_BZIP2: u32 = ARCHIVE_FILTER_BZIP2;
pub const ARCHIVE_COMPRESSION_COMPRESS: u32 = ARCHIVE_FILTER_COMPRESS;
pub const ARCHIVE_COMPRESSION_PROGRAM: u32 = ARCHIVE_FILTER_PROGRAM;
pub const ARCHIVE_COMPRESSION_LZMA: u32 = ARCHIVE_FILTER_LZMA;
pub const ARCHIVE_COMPRESSION_XZ: u32 = ARCHIVE_FILTER_XZ;
pub const ARCHIVE_COMPRESSION_UU: u32 = ARCHIVE_FILTER_UU;
pub const ARCHIVE_COMPRESSION_RPM: u32 = ARCHIVE_FILTER_RPM;
pub const ARCHIVE_COMPRESSION_LZIP: u32 = ARCHIVE_FILTER_LZIP;
pub const ARCHIVE_COMPRESSION_LRZIP: u32 = ARCHIVE_FILTER_LRZIP;
pub const ARCHIVE_COMPRESSION_B64: u32 = ARCHIVE_FILTER_B64;

/// Stream filter identifier matching `ARCHIVE_FILTER_*` in `archive.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u32)]
#[non_exhaustive]
pub enum FilterCode {
    #[default]
    None = ARCHIVE_FILTER_NONE,
    Gzip = ARCHIVE_FILTER_GZIP,
    Bzip2 = ARCHIVE_FILTER_BZIP2,
    Compress = ARCHIVE_FILTER_COMPRESS,
    Program = ARCHIVE_FILTER_PROGRAM,
    Lzma = ARCHIVE_FILTER_LZMA,
    Xz = ARCHIVE_FILTER_XZ,
    Uu = ARCHIVE_FILTER_UU,
    Rpm = ARCHIVE_FILTER_RPM,
    Lzip = ARCHIVE_FILTER_LZIP,
    Lrzip = ARCHIVE_FILTER_LRZIP,
    Lzop = ARCHIVE_FILTER_LZOP,
    Grzip = ARCHIVE_FILTER_GRZIP,
    Lz4 = ARCHIVE_FILTER_LZ4,
    Zstd = ARCHIVE_FILTER_ZSTD,
    B64 = ARCHIVE_FILTER_B64,
}

impl FilterCode {
    /// Return the exact `archive.h` numeric code as `u32`.
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Return the exact `archive.h` numeric code as `i32`.
    #[inline]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Convert a `u32` filter code into a [`FilterCode`].
    #[inline]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            ARCHIVE_FILTER_NONE => Some(Self::None),
            ARCHIVE_FILTER_GZIP => Some(Self::Gzip),
            ARCHIVE_FILTER_BZIP2 => Some(Self::Bzip2),
            ARCHIVE_FILTER_COMPRESS => Some(Self::Compress),
            ARCHIVE_FILTER_PROGRAM => Some(Self::Program),
            ARCHIVE_FILTER_LZMA => Some(Self::Lzma),
            ARCHIVE_FILTER_XZ => Some(Self::Xz),
            ARCHIVE_FILTER_UU => Some(Self::Uu),
            ARCHIVE_FILTER_RPM => Some(Self::Rpm),
            ARCHIVE_FILTER_LZIP => Some(Self::Lzip),
            ARCHIVE_FILTER_LRZIP => Some(Self::Lrzip),
            ARCHIVE_FILTER_LZOP => Some(Self::Lzop),
            ARCHIVE_FILTER_GRZIP => Some(Self::Grzip),
            ARCHIVE_FILTER_LZ4 => Some(Self::Lz4),
            ARCHIVE_FILTER_ZSTD => Some(Self::Zstd),
            ARCHIVE_FILTER_B64 => Some(Self::B64),
            _ => None,
        }
    }

    /// Convert an `i32` filter code into a [`FilterCode`].
    #[inline]
    pub const fn from_i32(code: i32) -> Option<Self> {
        if code < 0 {
            None
        } else {
            Self::from_code(code as u32)
        }
    }

    /// Canonical read-side filter name matching `archive_read_support_filter_*.c`.
    #[inline]
    pub const fn read_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Compress => "compress (.Z)",
            Self::Program => "program",
            Self::Lzma => "lzma",
            Self::Xz => "xz",
            Self::Uu => "uu",
            Self::Rpm => "rpm",
            Self::Lzip => "lzip",
            Self::Lrzip => "lrzip",
            Self::Lzop => "lzop",
            Self::Grzip => "grzip",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::B64 => "b64",
        }
    }

    /// Canonical write-side filter name matching `archive_write_add_filter_*.c`.
    #[inline]
    pub const fn write_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Compress => "compress",
            Self::Program => "program",
            Self::Lzma => "lzma",
            Self::Xz => "xz",
            Self::Uu => "uuencode",
            Self::Rpm => "rpm",
            Self::Lzip => "lzip",
            Self::Lrzip => "lrzip",
            Self::Lzop => "lzop",
            Self::Grzip => "grzip",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::B64 => "b64encode",
        }
    }

    /// Resolve a filter by exact `archive_write_add_filter_by_name` string.
    pub fn from_write_name(name: &str) -> Option<Self> {
        match name {
            "b64encode" => Some(Self::B64),
            "bzip2" => Some(Self::Bzip2),
            "compress" => Some(Self::Compress),
            "grzip" => Some(Self::Grzip),
            "gzip" => Some(Self::Gzip),
            "lrzip" => Some(Self::Lrzip),
            "lz4" => Some(Self::Lz4),
            "lzip" => Some(Self::Lzip),
            "lzma" => Some(Self::Lzma),
            "lzop" => Some(Self::Lzop),
            "uuencode" => Some(Self::Uu),
            "xz" => Some(Self::Xz),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }

    /// Resolve a filter by canonical read or write name (including `"none"`, `"uu"`, `"b64"`, `"rpm"`).
    pub fn from_name(name: &str) -> Option<Self> {
        if let Some(code) = Self::from_write_name(name) {
            return Some(code);
        }
        match name {
            "none" => Some(Self::None),
            "compress (.Z)" => Some(Self::Compress),
            "program" => Some(Self::Program),
            "uu" => Some(Self::Uu),
            "rpm" => Some(Self::Rpm),
            "b64" => Some(Self::B64),
            _ => None,
        }
    }
}

impl From<FilterCode> for u32 {
    #[inline]
    fn from(code: FilterCode) -> Self {
        code.code()
    }
}

impl From<FilterCode> for i32 {
    #[inline]
    fn from(code: FilterCode) -> Self {
        code.as_i32()
    }
}

impl TryFrom<u32> for FilterCode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_code(value).ok_or(value)
    }
}

impl TryFrom<i32> for FilterCode {
    type Error = i32;

    #[inline]
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Self::from_i32(value).ok_or(value)
    }
}

impl fmt::Display for FilterCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.read_name())
    }
}

// ---------------------------------------------------------------------------
// Archive format codes (archive.h)
// ---------------------------------------------------------------------------

pub const ARCHIVE_FORMAT_BASE_MASK: u32 = 0x00ff_0000;
pub const ARCHIVE_FORMAT_CPIO: u32 = 0x0001_0000;
pub const ARCHIVE_FORMAT_CPIO_POSIX: u32 = ARCHIVE_FORMAT_CPIO | 1;
pub const ARCHIVE_FORMAT_CPIO_BIN_LE: u32 = ARCHIVE_FORMAT_CPIO | 2;
pub const ARCHIVE_FORMAT_CPIO_BIN_BE: u32 = ARCHIVE_FORMAT_CPIO | 3;
pub const ARCHIVE_FORMAT_CPIO_SVR4_NOCRC: u32 = ARCHIVE_FORMAT_CPIO | 4;
pub const ARCHIVE_FORMAT_CPIO_SVR4_CRC: u32 = ARCHIVE_FORMAT_CPIO | 5;
pub const ARCHIVE_FORMAT_CPIO_AFIO_LARGE: u32 = ARCHIVE_FORMAT_CPIO | 6;
pub const ARCHIVE_FORMAT_CPIO_PWB: u32 = ARCHIVE_FORMAT_CPIO | 7;
pub const ARCHIVE_FORMAT_SHAR: u32 = 0x0002_0000;
pub const ARCHIVE_FORMAT_SHAR_BASE: u32 = ARCHIVE_FORMAT_SHAR | 1;
pub const ARCHIVE_FORMAT_SHAR_DUMP: u32 = ARCHIVE_FORMAT_SHAR | 2;
pub const ARCHIVE_FORMAT_TAR: u32 = 0x0003_0000;
pub const ARCHIVE_FORMAT_TAR_USTAR: u32 = ARCHIVE_FORMAT_TAR | 1;
pub const ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE: u32 = ARCHIVE_FORMAT_TAR | 2;
pub const ARCHIVE_FORMAT_TAR_PAX_RESTRICTED: u32 = ARCHIVE_FORMAT_TAR | 3;
pub const ARCHIVE_FORMAT_TAR_GNUTAR: u32 = ARCHIVE_FORMAT_TAR | 4;
pub const ARCHIVE_FORMAT_ISO9660: u32 = 0x0004_0000;
pub const ARCHIVE_FORMAT_ISO9660_ROCKRIDGE: u32 = ARCHIVE_FORMAT_ISO9660 | 1;
pub const ARCHIVE_FORMAT_ZIP: u32 = 0x0005_0000;
pub const ARCHIVE_FORMAT_EMPTY: u32 = 0x0006_0000;
pub const ARCHIVE_FORMAT_AR: u32 = 0x0007_0000;
pub const ARCHIVE_FORMAT_AR_GNU: u32 = ARCHIVE_FORMAT_AR | 1;
pub const ARCHIVE_FORMAT_AR_BSD: u32 = ARCHIVE_FORMAT_AR | 2;
pub const ARCHIVE_FORMAT_MTREE: u32 = 0x0008_0000;
pub const ARCHIVE_FORMAT_RAW: u32 = 0x0009_0000;
pub const ARCHIVE_FORMAT_XAR: u32 = 0x000A_0000;
pub const ARCHIVE_FORMAT_LHA: u32 = 0x000B_0000;
pub const ARCHIVE_FORMAT_CAB: u32 = 0x000C_0000;
pub const ARCHIVE_FORMAT_RAR: u32 = 0x000D_0000;
pub const ARCHIVE_FORMAT_7ZIP: u32 = 0x000E_0000;
pub const ARCHIVE_FORMAT_WARC: u32 = 0x000F_0000;
pub const ARCHIVE_FORMAT_RAR_V5: u32 = 0x0010_0000;

/// Archive format identifier matching `ARCHIVE_FORMAT_*` in `archive.h`.
///
/// The upper bits masked by [`ARCHIVE_FORMAT_BASE_MASK`] identify the format
/// family (e.g. `TAR`, `CPIO`), while the lower 16 bits identify the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct FormatCode(pub u32);

impl FormatCode {
    pub const NONE: Self = Self(0);
    pub const BASE_MASK: u32 = ARCHIVE_FORMAT_BASE_MASK;

    pub const CPIO: Self = Self(ARCHIVE_FORMAT_CPIO);
    pub const CPIO_POSIX: Self = Self(ARCHIVE_FORMAT_CPIO_POSIX);
    pub const CPIO_BIN_LE: Self = Self(ARCHIVE_FORMAT_CPIO_BIN_LE);
    pub const CPIO_BIN_BE: Self = Self(ARCHIVE_FORMAT_CPIO_BIN_BE);
    pub const CPIO_SVR4_NOCRC: Self = Self(ARCHIVE_FORMAT_CPIO_SVR4_NOCRC);
    pub const CPIO_SVR4_CRC: Self = Self(ARCHIVE_FORMAT_CPIO_SVR4_CRC);
    pub const CPIO_AFIO_LARGE: Self = Self(ARCHIVE_FORMAT_CPIO_AFIO_LARGE);
    pub const CPIO_PWB: Self = Self(ARCHIVE_FORMAT_CPIO_PWB);

    pub const SHAR: Self = Self(ARCHIVE_FORMAT_SHAR);
    pub const SHAR_BASE: Self = Self(ARCHIVE_FORMAT_SHAR_BASE);
    pub const SHAR_DUMP: Self = Self(ARCHIVE_FORMAT_SHAR_DUMP);

    pub const TAR: Self = Self(ARCHIVE_FORMAT_TAR);
    pub const TAR_USTAR: Self = Self(ARCHIVE_FORMAT_TAR_USTAR);
    pub const TAR_PAX_INTERCHANGE: Self = Self(ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE);
    pub const TAR_PAX_RESTRICTED: Self = Self(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED);
    pub const TAR_GNUTAR: Self = Self(ARCHIVE_FORMAT_TAR_GNUTAR);

    pub const ISO9660: Self = Self(ARCHIVE_FORMAT_ISO9660);
    pub const ISO9660_ROCKRIDGE: Self = Self(ARCHIVE_FORMAT_ISO9660_ROCKRIDGE);

    pub const ZIP: Self = Self(ARCHIVE_FORMAT_ZIP);
    pub const EMPTY: Self = Self(ARCHIVE_FORMAT_EMPTY);

    pub const AR: Self = Self(ARCHIVE_FORMAT_AR);
    pub const AR_GNU: Self = Self(ARCHIVE_FORMAT_AR_GNU);
    pub const AR_BSD: Self = Self(ARCHIVE_FORMAT_AR_BSD);

    pub const MTREE: Self = Self(ARCHIVE_FORMAT_MTREE);
    pub const RAW: Self = Self(ARCHIVE_FORMAT_RAW);
    pub const XAR: Self = Self(ARCHIVE_FORMAT_XAR);
    pub const LHA: Self = Self(ARCHIVE_FORMAT_LHA);
    pub const CAB: Self = Self(ARCHIVE_FORMAT_CAB);
    pub const RAR: Self = Self(ARCHIVE_FORMAT_RAR);
    pub const SEVEN_ZIP: Self = Self(ARCHIVE_FORMAT_7ZIP);
    pub const WARC: Self = Self(ARCHIVE_FORMAT_WARC);
    pub const RAR_V5: Self = Self(ARCHIVE_FORMAT_RAR_V5);

    /// Construct from a raw `u32` code.
    #[inline]
    pub const fn from_raw(code: u32) -> Self {
        Self(code)
    }

    /// Construct from an `i32` code if non-negative.
    #[inline]
    pub const fn from_i32(code: i32) -> Option<Self> {
        if code < 0 {
            None
        } else {
            Some(Self(code as u32))
        }
    }

    /// Return the raw `u32` code.
    #[inline]
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Return the code as `i32`.
    #[inline]
    pub const fn as_i32(self) -> i32 {
        self.0 as i32
    }

    /// Return the base format family (`self.0 & ARCHIVE_FORMAT_BASE_MASK`).
    #[inline]
    pub const fn base(self) -> Self {
        Self(self.0 & ARCHIVE_FORMAT_BASE_MASK)
    }

    /// Return the lower 16-bit subvariant code.
    #[inline]
    pub const fn subvariant(self) -> u16 {
        (self.0 & 0xffff) as u16
    }

    /// Returns `true` if this format belongs to `family`.
    #[inline]
    pub const fn is_family(self, family: Self) -> bool {
        (self.0 & ARCHIVE_FORMAT_BASE_MASK) == (family.0 & ARCHIVE_FORMAT_BASE_MASK)
    }

    /// Returns `true` if this format code is unset (`0`).
    #[inline]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    /// Default human-readable format name matching libarchive conventions.
    pub const fn default_name(self) -> Option<&'static str> {
        match self.0 {
            ARCHIVE_FORMAT_CPIO => Some("cpio"),
            ARCHIVE_FORMAT_CPIO_POSIX => Some("POSIX octet-oriented cpio"),
            ARCHIVE_FORMAT_CPIO_BIN_LE => Some("cpio (little-endian binary)"),
            ARCHIVE_FORMAT_CPIO_BIN_BE => Some("cpio (big-endian binary)"),
            ARCHIVE_FORMAT_CPIO_SVR4_NOCRC => Some("ASCII cpio (SVR4 with no CRC)"),
            ARCHIVE_FORMAT_CPIO_SVR4_CRC => Some("ASCII cpio (SVR4 with CRC)"),
            ARCHIVE_FORMAT_CPIO_AFIO_LARGE => Some("afio large ASCII"),
            ARCHIVE_FORMAT_CPIO_PWB => Some("PWB cpio"),
            ARCHIVE_FORMAT_SHAR | ARCHIVE_FORMAT_SHAR_BASE => Some("shar"),
            ARCHIVE_FORMAT_SHAR_DUMP => Some("shar dump"),
            ARCHIVE_FORMAT_TAR => Some("tar"),
            ARCHIVE_FORMAT_TAR_USTAR => Some("POSIX ustar format"),
            ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE => Some("POSIX pax interchange format"),
            ARCHIVE_FORMAT_TAR_PAX_RESTRICTED => Some("restricted POSIX pax interchange"),
            ARCHIVE_FORMAT_TAR_GNUTAR => Some("GNU tar format"),
            ARCHIVE_FORMAT_ISO9660 => Some("ISO9660"),
            ARCHIVE_FORMAT_ISO9660_ROCKRIDGE => Some("ISO9660 with Rockridge extensions"),
            ARCHIVE_FORMAT_ZIP => Some("ZIP"),
            ARCHIVE_FORMAT_EMPTY => Some("Empty file"),
            ARCHIVE_FORMAT_AR => Some("ar"),
            ARCHIVE_FORMAT_AR_GNU => Some("ar (GNU/SVR4)"),
            ARCHIVE_FORMAT_AR_BSD => Some("ar (BSD)"),
            ARCHIVE_FORMAT_MTREE => Some("mtree"),
            ARCHIVE_FORMAT_RAW => Some("raw"),
            ARCHIVE_FORMAT_XAR => Some("xar"),
            ARCHIVE_FORMAT_LHA => Some("lha"),
            ARCHIVE_FORMAT_CAB => Some("CAB"),
            ARCHIVE_FORMAT_RAR => Some("RAR"),
            ARCHIVE_FORMAT_7ZIP => Some("7-Zip"),
            ARCHIVE_FORMAT_WARC => Some("WARC/1.0"),
            ARCHIVE_FORMAT_RAR_V5 => Some("RAR5"),
            _ => None,
        }
    }

    /// Resolve a format name from `archive_write_set_format_by_name.c`.
    pub fn from_write_name(name: &str) -> Option<Self> {
        match name {
            "7zip" => Some(Self::SEVEN_ZIP),
            "ar" | "arbsd" => Some(Self::AR_BSD),
            "argnu" | "arsvr4" => Some(Self::AR_GNU),
            "bin" => Some(Self::CPIO_BIN_LE),
            "bsdtar" | "paxr" | "rpax" => Some(Self::TAR_PAX_RESTRICTED),
            "cd9660" | "iso" | "iso9660" => Some(Self::ISO9660),
            "cpio" | "odc" => Some(Self::CPIO_POSIX),
            "gnutar" => Some(Self::TAR_GNUTAR),
            "mtree" | "mtree-classic" => Some(Self::MTREE),
            "newc" => Some(Self::CPIO_SVR4_NOCRC),
            "oldtar" | "v7tar" | "v7" => Some(Self::TAR),
            "pax" | "posix" => Some(Self::TAR_PAX_INTERCHANGE),
            "pwb" => Some(Self::CPIO_PWB),
            "raw" => Some(Self::RAW),
            "shar" => Some(Self::SHAR_BASE),
            "shardump" => Some(Self::SHAR_DUMP),
            "ustar" => Some(Self::TAR_USTAR),
            "warc" => Some(Self::WARC),
            "xar" => Some(Self::XAR),
            "zip" => Some(Self::ZIP),
            _ => None,
        }
    }
}

impl From<FormatCode> for u32 {
    #[inline]
    fn from(code: FormatCode) -> Self {
        code.0
    }
}

impl From<u32> for FormatCode {
    #[inline]
    fn from(code: u32) -> Self {
        Self(code)
    }
}

impl fmt::Display for FormatCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.default_name() {
            f.write_str(name)
        } else {
            write!(f, "0x{:x}", self.0)
        }
    }
}

// ---------------------------------------------------------------------------
// Read format capabilities & encryption detection (archive.h)
// ---------------------------------------------------------------------------

pub const ARCHIVE_READ_FORMAT_CAPS_NONE: u32 = 0;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA: u32 = 1 << 0;
pub const ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA: u32 = 1 << 1;

pub const ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED: i32 = -2;
pub const ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW: i32 = -1;

/// Result of `archive_read_has_encrypted_entries()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
#[non_exhaustive]
pub enum EncryptionStatus {
    /// Reader does not support encryption detection (`-2`).
    Unsupported = ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED,
    /// Reader cannot yet determine whether encrypted entries exist (`-1`).
    DontKnow = ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
    /// Reader supports encryption detection and no encrypted entries were seen (`0`).
    Unencrypted = 0,
    /// At least one encrypted entry was detected (`1`).
    Encrypted = 1,
}

impl EncryptionStatus {
    /// Return the exact `archive.h` return value.
    #[inline]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Convert a raw `i32` return value into [`EncryptionStatus`].
    #[inline]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            ARCHIVE_READ_FORMAT_ENCRYPTION_UNSUPPORTED => Some(Self::Unsupported),
            ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW => Some(Self::DontKnow),
            0 => Some(Self::Unencrypted),
            1 => Some(Self::Encrypted),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Bitflags helper macro (zero external dependencies, 100% safe)
// ---------------------------------------------------------------------------

macro_rules! define_bitflags {
    (
        $(#[$meta:meta])*
        $vis:vis struct $Name:ident($ty:ty) {
            $(
                $(#[$fmeta:meta])*
                const $FLAG:ident = $val:expr;
            )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        #[repr(transparent)]
        $vis struct $Name($ty);

        impl $Name {
            $(
                $(#[$fmeta])*
                pub const $FLAG: Self = Self($val);
            )*

            /// Mask of all known defined flags.
            pub const ALL: Self = Self(0 $(| $val)*);

            /// Empty flag set (`0`).
            #[inline]
            pub const fn empty() -> Self {
                Self(0)
            }

            /// Return raw bit representation.
            #[inline]
            pub const fn bits(self) -> $ty {
                self.0
            }

            /// Construct from raw bits if only known bits are set.
            #[inline]
            pub const fn from_bits(bits: $ty) -> Option<Self> {
                if (bits & !Self::ALL.0) == 0 {
                    Some(Self(bits))
                } else {
                    None
                }
            }

            /// Construct from raw bits, truncating unknown bits.
            #[inline]
            pub const fn from_bits_truncate(bits: $ty) -> Self {
                Self(bits & Self::ALL.0)
            }

            /// Construct preserving all raw bits (including unknown bits).
            #[inline]
            pub const fn from_bits_retain(bits: $ty) -> Self {
                Self(bits)
            }

            /// Returns `true` if no flags are set.
            #[inline]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Returns `true` if all bits in `other` are set in `self`.
            #[inline]
            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns `true` if any bit in `other` is set in `self`.
            #[inline]
            pub const fn intersects(self, other: Self) -> bool {
                (self.0 & other.0) != 0
            }

            /// Return the union of `self` and `other`.
            #[inline]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// Return the intersection of `self` and `other`.
            #[inline]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }

            /// Return the flags in `self` that are not in `other`.
            #[inline]
            pub const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Set all bits in `other`.
            #[inline]
            pub fn insert(&mut self, other: Self) {
                self.0 |= other.0;
            }

            /// Clear all bits in `other`.
            #[inline]
            pub fn remove(&mut self, other: Self) {
                self.0 &= !other.0;
            }

            /// Conditionally insert or remove `other`.
            #[inline]
            pub fn set(&mut self, other: Self, value: bool) {
                if value {
                    self.insert(other);
                } else {
                    self.remove(other);
                }
            }
        }

        impl BitOr for $Name {
            type Output = Self;
            #[inline]
            fn bitor(self, rhs: Self) -> Self::Output {
                Self(self.0 | rhs.0)
            }
        }

        impl BitOrAssign for $Name {
            #[inline]
            fn bitor_assign(&mut self, rhs: Self) {
                self.0 |= rhs.0;
            }
        }

        impl BitAnd for $Name {
            type Output = Self;
            #[inline]
            fn bitand(self, rhs: Self) -> Self::Output {
                Self(self.0 & rhs.0)
            }
        }

        impl BitAndAssign for $Name {
            #[inline]
            fn bitand_assign(&mut self, rhs: Self) {
                self.0 &= rhs.0;
            }
        }

        impl BitXor for $Name {
            type Output = Self;
            #[inline]
            fn bitxor(self, rhs: Self) -> Self::Output {
                Self(self.0 ^ rhs.0)
            }
        }

        impl BitXorAssign for $Name {
            #[inline]
            fn bitxor_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl Sub for $Name {
            type Output = Self;
            #[inline]
            fn sub(self, rhs: Self) -> Self::Output {
                Self(self.0 & !rhs.0)
            }
        }

        impl SubAssign for $Name {
            #[inline]
            fn sub_assign(&mut self, rhs: Self) {
                self.0 &= !rhs.0;
            }
        }

        impl Not for $Name {
            type Output = Self;
            #[inline]
            fn not(self) -> Self::Output {
                Self(!self.0 & Self::ALL.0)
            }
        }

        impl From<$Name> for $ty {
            #[inline]
            fn from(flags: $Name) -> Self {
                flags.0
            }
        }
    };
}

pub(crate) use define_bitflags;

define_bitflags! {
    /// Reader format capabilities bitmask (`ARCHIVE_READ_FORMAT_CAPS_*`).
    pub struct ReadFormatCaps(u32) {
        /// Reader can detect encrypted data.
        const ENCRYPT_DATA = ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA;
        /// Reader can detect encryptable metadata (pathname, mtime, etc.).
        const ENCRYPT_METADATA = ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA;
    }
}

impl ReadFormatCaps {
    /// No special capabilities (`ARCHIVE_READ_FORMAT_CAPS_NONE`).
    pub const NONE: Self = Self::empty();
}

// ---------------------------------------------------------------------------
// Extraction flags (archive.h: ARCHIVE_EXTRACT_*)
// ---------------------------------------------------------------------------

pub const ARCHIVE_EXTRACT_OWNER: u32 = 0x0001;
pub const ARCHIVE_EXTRACT_PERM: u32 = 0x0002;
pub const ARCHIVE_EXTRACT_TIME: u32 = 0x0004;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE: u32 = 0x0008;
pub const ARCHIVE_EXTRACT_UNLINK: u32 = 0x0010;
pub const ARCHIVE_EXTRACT_ACL: u32 = 0x0020;
pub const ARCHIVE_EXTRACT_FFLAGS: u32 = 0x0040;
pub const ARCHIVE_EXTRACT_XATTR: u32 = 0x0080;
pub const ARCHIVE_EXTRACT_SECURE_SYMLINKS: u32 = 0x0100;
pub const ARCHIVE_EXTRACT_SECURE_NODOTDOT: u32 = 0x0200;
pub const ARCHIVE_EXTRACT_NO_AUTODIR: u32 = 0x0400;
pub const ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER: u32 = 0x0800;
pub const ARCHIVE_EXTRACT_SPARSE: u32 = 0x1000;
pub const ARCHIVE_EXTRACT_MAC_METADATA: u32 = 0x2000;
pub const ARCHIVE_EXTRACT_NO_HFS_COMPRESSION: u32 = 0x4000;
pub const ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED: u32 = 0x8000;
pub const ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS: u32 = 0x1_0000;
pub const ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS: u32 = 0x2_0000;
pub const ARCHIVE_EXTRACT_SAFE_WRITES: u32 = 0x4_0000;

define_bitflags! {
    /// Extraction behavior bitmask matching `ARCHIVE_EXTRACT_*` in `archive.h`.
    pub struct ExtractFlags(u32) {
        const OWNER = ARCHIVE_EXTRACT_OWNER;
        const PERM = ARCHIVE_EXTRACT_PERM;
        const TIME = ARCHIVE_EXTRACT_TIME;
        const NO_OVERWRITE = ARCHIVE_EXTRACT_NO_OVERWRITE;
        const UNLINK = ARCHIVE_EXTRACT_UNLINK;
        const ACL = ARCHIVE_EXTRACT_ACL;
        const FFLAGS = ARCHIVE_EXTRACT_FFLAGS;
        const XATTR = ARCHIVE_EXTRACT_XATTR;
        const SECURE_SYMLINKS = ARCHIVE_EXTRACT_SECURE_SYMLINKS;
        const SECURE_NODOTDOT = ARCHIVE_EXTRACT_SECURE_NODOTDOT;
        const NO_AUTODIR = ARCHIVE_EXTRACT_NO_AUTODIR;
        const NO_OVERWRITE_NEWER = ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER;
        const SPARSE = ARCHIVE_EXTRACT_SPARSE;
        const MAC_METADATA = ARCHIVE_EXTRACT_MAC_METADATA;
        const NO_HFS_COMPRESSION = ARCHIVE_EXTRACT_NO_HFS_COMPRESSION;
        const HFS_COMPRESSION_FORCED = ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED;
        const SECURE_NOABSOLUTEPATHS = ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
        const CLEAR_NOCHANGE_FFLAGS = ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS;
        const SAFE_WRITES = ARCHIVE_EXTRACT_SAFE_WRITES;
    }
}

impl ExtractFlags {
    /// Recommended safe extraction flags: preserves permissions and timestamps
    /// while blocking `..` traversal, symlink escapes, and absolute paths.
    pub const SECURE_DEFAULT: Self = Self(
        ARCHIVE_EXTRACT_PERM
            | ARCHIVE_EXTRACT_TIME
            | ARCHIVE_EXTRACT_SECURE_NODOTDOT
            | ARCHIVE_EXTRACT_SECURE_SYMLINKS
            | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
    );
}

// ---------------------------------------------------------------------------
// Read-disk behavior flags (archive.h: ARCHIVE_READDISK_*)
// ---------------------------------------------------------------------------

pub const ARCHIVE_READDISK_RESTORE_ATIME: u32 = 0x0001;
pub const ARCHIVE_READDISK_HONOR_NODUMP: u32 = 0x0002;
pub const ARCHIVE_READDISK_MAC_COPYFILE: u32 = 0x0004;
pub const ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS: u32 = 0x0008;
pub const ARCHIVE_READDISK_NO_XATTR: u32 = 0x0010;
pub const ARCHIVE_READDISK_NO_ACL: u32 = 0x0020;
pub const ARCHIVE_READDISK_NO_FFLAGS: u32 = 0x0040;
pub const ARCHIVE_READDISK_NO_SPARSE: u32 = 0x0080;

define_bitflags! {
    /// Disk-traversal behavior bitmask matching `ARCHIVE_READDISK_*` in `archive.h`.
    pub struct ReadDiskFlags(u32) {
        const RESTORE_ATIME = ARCHIVE_READDISK_RESTORE_ATIME;
        const HONOR_NODUMP = ARCHIVE_READDISK_HONOR_NODUMP;
        const MAC_COPYFILE = ARCHIVE_READDISK_MAC_COPYFILE;
        const NO_TRAVERSE_MOUNTS = ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS;
        const NO_XATTR = ARCHIVE_READDISK_NO_XATTR;
        const NO_ACL = ARCHIVE_READDISK_NO_ACL;
        const NO_FFLAGS = ARCHIVE_READDISK_NO_FFLAGS;
        const NO_SPARSE = ARCHIVE_READDISK_NO_SPARSE;
    }
}

// ---------------------------------------------------------------------------
// Match flags (archive.h: ARCHIVE_MATCH_*)
// ---------------------------------------------------------------------------

pub const ARCHIVE_MATCH_NEWER: u32 = 0x0001;
pub const ARCHIVE_MATCH_OLDER: u32 = 0x0002;
pub const ARCHIVE_MATCH_EQUAL: u32 = 0x0010;
pub const ARCHIVE_MATCH_MTIME: u32 = 0x0100;
pub const ARCHIVE_MATCH_CTIME: u32 = 0x0200;

define_bitflags! {
    /// Timestamp comparison bitmask matching `ARCHIVE_MATCH_*` in `archive.h`.
    pub struct MatchFlags(u32) {
        const NEWER = ARCHIVE_MATCH_NEWER;
        const OLDER = ARCHIVE_MATCH_OLDER;
        const EQUAL = ARCHIVE_MATCH_EQUAL;
        const MTIME = ARCHIVE_MATCH_MTIME;
        const CTIME = ARCHIVE_MATCH_CTIME;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_codes_match_archive_h() {
        assert_eq!(ARCHIVE_FORMAT_BASE_MASK, 0x00ff_0000);
        assert_eq!(FormatCode::CPIO.code(), 0x10000);
        assert_eq!(FormatCode::CPIO_POSIX.code(), 0x10001);
        assert_eq!(FormatCode::CPIO_BIN_LE.code(), 0x10002);
        assert_eq!(FormatCode::CPIO_BIN_BE.code(), 0x10003);
        assert_eq!(FormatCode::CPIO_SVR4_NOCRC.code(), 0x10004);
        assert_eq!(FormatCode::CPIO_SVR4_CRC.code(), 0x10005);
        assert_eq!(FormatCode::CPIO_AFIO_LARGE.code(), 0x10006);
        assert_eq!(FormatCode::CPIO_PWB.code(), 0x10007);
        assert_eq!(FormatCode::SHAR.code(), 0x20000);
        assert_eq!(FormatCode::SHAR_BASE.code(), 0x20001);
        assert_eq!(FormatCode::SHAR_DUMP.code(), 0x20002);
        assert_eq!(FormatCode::TAR.code(), 0x30000);
        assert_eq!(FormatCode::TAR_USTAR.code(), 0x30001);
        assert_eq!(FormatCode::TAR_PAX_INTERCHANGE.code(), 0x30002);
        assert_eq!(FormatCode::TAR_PAX_RESTRICTED.code(), 0x30003);
        assert_eq!(FormatCode::TAR_GNUTAR.code(), 0x30004);
        assert_eq!(FormatCode::ISO9660.code(), 0x40000);
        assert_eq!(FormatCode::ISO9660_ROCKRIDGE.code(), 0x40001);
        assert_eq!(FormatCode::ZIP.code(), 0x50000);
        assert_eq!(FormatCode::EMPTY.code(), 0x60000);
        assert_eq!(FormatCode::AR.code(), 0x70000);
        assert_eq!(FormatCode::AR_GNU.code(), 0x70001);
        assert_eq!(FormatCode::AR_BSD.code(), 0x70002);
        assert_eq!(FormatCode::MTREE.code(), 0x80000);
        assert_eq!(FormatCode::RAW.code(), 0x90000);
        assert_eq!(FormatCode::XAR.code(), 0xA0000);
        assert_eq!(FormatCode::LHA.code(), 0xB0000);
        assert_eq!(FormatCode::CAB.code(), 0xC0000);
        assert_eq!(FormatCode::RAR.code(), 0xD0000);
        assert_eq!(FormatCode::SEVEN_ZIP.code(), 0xE0000);
        assert_eq!(FormatCode::WARC.code(), 0xF0000);
        assert_eq!(FormatCode::RAR_V5.code(), 0x100000);

        assert_eq!(FormatCode::TAR_PAX_INTERCHANGE.base(), FormatCode::TAR);
        assert_eq!(FormatCode::TAR_PAX_INTERCHANGE.subvariant(), 2);
        assert!(FormatCode::TAR_GNUTAR.is_family(FormatCode::TAR));
        assert!(!FormatCode::TAR_GNUTAR.is_family(FormatCode::CPIO));
        assert_eq!(
            FormatCode::from_write_name("paxr"),
            Some(FormatCode::TAR_PAX_RESTRICTED)
        );
        assert_eq!(
            FormatCode::from_write_name("newc"),
            Some(FormatCode::CPIO_SVR4_NOCRC)
        );
        assert_eq!(FormatCode::from_write_name("nonexistent"), None);
    }

    #[test]
    fn filter_codes_match_archive_h() {
        let all = [
            (FilterCode::None, 0, "none", "none"),
            (FilterCode::Gzip, 1, "gzip", "gzip"),
            (FilterCode::Bzip2, 2, "bzip2", "bzip2"),
            (FilterCode::Compress, 3, "compress (.Z)", "compress"),
            (FilterCode::Program, 4, "program", "program"),
            (FilterCode::Lzma, 5, "lzma", "lzma"),
            (FilterCode::Xz, 6, "xz", "xz"),
            (FilterCode::Uu, 7, "uu", "uuencode"),
            (FilterCode::Rpm, 8, "rpm", "rpm"),
            (FilterCode::Lzip, 9, "lzip", "lzip"),
            (FilterCode::Lrzip, 10, "lrzip", "lrzip"),
            (FilterCode::Lzop, 11, "lzop", "lzop"),
            (FilterCode::Grzip, 12, "grzip", "grzip"),
            (FilterCode::Lz4, 13, "lz4", "lz4"),
            (FilterCode::Zstd, 14, "zstd", "zstd"),
            (FilterCode::B64, 15, "b64", "b64encode"),
        ];

        for (variant, raw, rname, wname) in all {
            assert_eq!(variant.code(), raw);
            assert_eq!(FilterCode::from_code(raw), Some(variant));
            assert_eq!(variant.read_name(), rname);
            assert_eq!(variant.write_name(), wname);
            assert_eq!(FilterCode::from_name(rname), Some(variant));
            assert_eq!(FilterCode::from_name(wname), Some(variant));
        }

        assert_eq!(FilterCode::from_code(16), None);
        assert_eq!(FilterCode::from_i32(-1), None);
        assert_eq!(FilterCode::from_write_name("none"), None);
        assert_eq!(
            FilterCode::from_write_name("b64encode"),
            Some(FilterCode::B64)
        );
    }

    #[test]
    fn bitflags_match_archive_h_values_and_ops() {
        assert_eq!(ExtractFlags::OWNER.bits(), 0x0001);
        assert_eq!(ExtractFlags::SAFE_WRITES.bits(), 0x40000);
        assert_eq!(ExtractFlags::SECURE_NOABSOLUTEPATHS.bits(), 0x10000);

        let mut flags = ExtractFlags::PERM | ExtractFlags::TIME;
        assert!(flags.contains(ExtractFlags::PERM));
        assert!(flags.intersects(ExtractFlags::TIME | ExtractFlags::OWNER));
        assert!(!flags.contains(ExtractFlags::OWNER));
        flags.insert(ExtractFlags::SPARSE);
        assert!(flags.contains(ExtractFlags::SPARSE));
        flags.remove(ExtractFlags::TIME);
        assert!(!flags.contains(ExtractFlags::TIME));
        assert_eq!(ExtractFlags::from_bits(0x8000_0000), None);
        assert_eq!(
            ExtractFlags::from_bits_truncate(0x8000_0001),
            ExtractFlags::OWNER
        );

        assert_eq!(ReadDiskFlags::RESTORE_ATIME.bits(), 0x0001);
        assert_eq!(ReadDiskFlags::NO_SPARSE.bits(), 0x0080);

        assert_eq!(MatchFlags::NEWER.bits(), 0x0001);
        assert_eq!(MatchFlags::OLDER.bits(), 0x0002);
        assert_eq!(MatchFlags::EQUAL.bits(), 0x0010);
        assert_eq!(MatchFlags::MTIME.bits(), 0x0100);
        assert_eq!(MatchFlags::CTIME.bits(), 0x0200);

        assert_eq!(ReadFormatCaps::NONE.bits(), 0);
        assert_eq!(ReadFormatCaps::ENCRYPT_DATA.bits(), 1);
        assert_eq!(ReadFormatCaps::ENCRYPT_METADATA.bits(), 2);

        assert_eq!(EncryptionStatus::Unsupported.code(), -2);
        assert_eq!(EncryptionStatus::DontKnow.code(), -1);
        assert_eq!(EncryptionStatus::Unencrypted.code(), 0);
        assert_eq!(EncryptionStatus::Encrypted.code(), 1);
    }
}
