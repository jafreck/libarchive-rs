//! OS-specific device major/minor number packing and unpacking matching
//! `archive_pack_dev.c` and `archive_pack_dev.h` (originally from NetBSD
//! `mknod(8)`).

use std::fmt;

use crate::core::error::{ArchiveError, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT};

/// Error returned when packing device numbers fails validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackDevError {
    /// Device format name is unrecognized.
    UnknownFormat,
    /// Major number does not fit in the format's major bitfield.
    InvalidMajor,
    /// Minor number does not fit in the format's minor bitfield.
    InvalidMinor,
    /// Unit number does not fit in the `bsdos` 3-field unit bitfield.
    InvalidUnit,
    /// Subunit number does not fit in the `bsdos` 3-field subunit bitfield.
    InvalidSubunit,
    /// Field count does not match what the format expects.
    TooManyFields,
}

impl PackDevError {
    /// Exact diagnostic message matching `archive_pack_dev.c`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownFormat => "unknown format",
            Self::InvalidMajor => "invalid major number",
            Self::InvalidMinor => "invalid minor number",
            Self::InvalidUnit => "invalid unit number",
            Self::InvalidSubunit => "invalid subunit number",
            Self::TooManyFields => "too many fields for format",
        }
    }
}

impl fmt::Display for PackDevError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for PackDevError {}

impl From<PackDevError> for ArchiveError {
    fn from(err: PackDevError) -> Self {
        ArchiveError::new(
            ArchiveStatus::Warn,
            ARCHIVE_ERRNO_FILE_FORMAT,
            err.to_string(),
        )
    }
}

// ---------------------------------------------------------------------------
// NetBSD device packing helpers (archive_pack_dev.h)
// ---------------------------------------------------------------------------

/// Extract the 12-bit major number from a NetBSD `dev_t` (`major_netbsd`).
#[inline]
pub const fn major_netbsd(dev: u64) -> u32 {
    ((dev & 0x000f_ff00) >> 8) as u32
}

/// Extract the 20-bit minor number from a NetBSD `dev_t` (`minor_netbsd`).
#[inline]
pub const fn minor_netbsd(dev: u64) -> u32 {
    (((dev & 0xfff0_0000) >> 12) | (dev & 0x0000_00ff)) as u32
}

/// Pack a NetBSD `dev_t` from 12-bit major and 20-bit minor numbers (`makedev_netbsd`).
#[inline]
pub const fn makedev_netbsd(major: u64, minor: u64) -> u64 {
    ((major << 8) & 0x000f_ff00) | ((minor << 12) & 0xfff0_0000) | (minor & 0x0000_00ff)
}

// ---------------------------------------------------------------------------
// Native OS device packing helpers via rustix
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[inline]
#[allow(clippy::unnecessary_cast)]
fn dev_to_u64(dev: rustix::fs::Dev) -> u64 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        u64::from(dev as u32)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        dev as u64
    }
}

#[cfg(unix)]
#[inline]
fn u64_to_dev(dev: u64) -> rustix::fs::Dev {
    dev as rustix::fs::Dev
}

/// Construct a host-native `dev_t` (widened cleanly to `u64`) from `major` and `minor`.
#[inline]
pub fn native_makedev(major: u32, minor: u32) -> u64 {
    #[cfg(unix)]
    {
        dev_to_u64(rustix::fs::makedev(major, minor))
    }
    #[cfg(not(unix))]
    {
        ((u64::from(major) << 8) & 0xff00) | (u64::from(minor) & 0xffff_00ff)
    }
}

/// Extract the host-native major number from a `dev_t` encoded as `u64`.
#[inline]
pub fn native_major(dev: u64) -> u32 {
    #[cfg(unix)]
    {
        rustix::fs::major(u64_to_dev(dev))
    }
    #[cfg(not(unix))]
    {
        ((dev >> 8) & 0x00ff) as u32
    }
}

/// Extract the host-native minor number from a `dev_t` encoded as `u64`.
#[inline]
pub fn native_minor(dev: u64) -> u32 {
    #[cfg(unix)]
    {
        rustix::fs::minor(u64_to_dev(dev))
    }
    #[cfg(not(unix))]
    {
        (dev & 0xffff_00ff) as u32
    }
}

// ---------------------------------------------------------------------------
// OS-specific device packing formats (archive_pack_dev.c)
// ---------------------------------------------------------------------------

/// Supported device number packing formats in `archive_pack_dev.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceFormat {
    /// Host native `makedev(major, minor)` (`"native"`).
    Native,
    /// NetBSD 12-bit major / 20-bit split minor (`"netbsd"`).
    NetBsd,
    /// FreeBSD 8-bit major / 24-bit split minor (`"freebsd"`).
    FreeBsd,
    /// Traditional 8-bit major / 8-bit minor (`"386bsd"`, `"4bsd"`, `"isc"`, `"linux"`,
    /// `"sco"`, `"sunos"`, `"svr3"`, `"ultrix"`).
    Bits8_8,
    /// 12-bit major / 20-bit minor (`"osf1"`).
    Bits12_20,
    /// 14-bit major / 18-bit minor (`"solaris"`, `"svr4"`).
    Bits14_18,
    /// 8-bit major / 24-bit minor (`"hpux"`).
    Bits8_24,
    /// BSD/OS 2-field (12/20) or 3-field (12/12/8) format (`"bsdos"`).
    BsdOs,
}

/// Sorted format lookup table matching `formats[]` in `archive_pack_dev.c`.
const FORMATS: &[(&str, DeviceFormat)] = &[
    ("386bsd", DeviceFormat::Bits8_8),
    ("4bsd", DeviceFormat::Bits8_8),
    ("bsdos", DeviceFormat::BsdOs),
    ("freebsd", DeviceFormat::FreeBsd),
    ("hpux", DeviceFormat::Bits8_24),
    ("isc", DeviceFormat::Bits8_8),
    ("linux", DeviceFormat::Bits8_8),
    ("native", DeviceFormat::Native),
    ("netbsd", DeviceFormat::NetBsd),
    ("osf1", DeviceFormat::Bits12_20),
    ("sco", DeviceFormat::Bits8_8),
    ("solaris", DeviceFormat::Bits14_18),
    ("sunos", DeviceFormat::Bits8_8),
    ("svr3", DeviceFormat::Bits8_8),
    ("svr4", DeviceFormat::Bits14_18),
    ("ultrix", DeviceFormat::Bits8_8),
];

/// Look up a device packing format by name (`__archive_pack_find`).
pub fn pack_find(name: &str) -> Option<DeviceFormat> {
    FORMATS
        .binary_search_by_key(&name, |&(fmt_name, _)| fmt_name)
        .ok()
        .map(|idx| FORMATS[idx].1)
}

/// Pack `numbers` using the format named `format_name`.
pub fn pack_dev_by_name(format_name: &str, numbers: &[u64]) -> Result<u64, PackDevError> {
    let format = pack_find(format_name).ok_or(PackDevError::UnknownFormat)?;
    format.pack(numbers)
}

impl DeviceFormat {
    /// Pack a slice of device components (`[major, minor]` or `[major, unit, subunit]`
    /// for `BsdOs`) into a `dev_t` value represented as `u64`.
    pub fn pack(self, numbers: &[u64]) -> Result<u64, PackDevError> {
        match self {
            Self::Native => pack_native(numbers),
            Self::NetBsd => pack_netbsd(numbers),
            Self::FreeBsd => pack_freebsd(numbers),
            Self::Bits8_8 => pack_8_8(numbers),
            Self::Bits12_20 => pack_12_20(numbers),
            Self::Bits14_18 => pack_14_18(numbers),
            Self::Bits8_24 => pack_8_24(numbers),
            Self::BsdOs => pack_bsdos(numbers),
        }
    }
}

fn pack_native(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let maj = u32::try_from(numbers[0]).map_err(|_| PackDevError::InvalidMajor)?;
    let min = u32::try_from(numbers[1]).map_err(|_| PackDevError::InvalidMinor)?;
    let dev = native_makedev(maj, min);
    if u64::from(native_major(dev)) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if u64::from(native_minor(dev)) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_netbsd(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = makedev_netbsd(numbers[0], numbers[1]);
    if u64::from(major_netbsd(dev)) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if u64::from(minor_netbsd(dev)) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_freebsd(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = ((numbers[0].wrapping_shl(8)) & 0x0000_ff00) | (numbers[1] & 0xffff_00ff);
    let maj = (dev & 0x0000_ff00) >> 8;
    let min = dev & 0xffff_00ff;
    if maj != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if min != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_8_8(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = ((numbers[0].wrapping_shl(8)) & 0x0000_ff00) | (numbers[1] & 0x0000_00ff);
    if ((dev & 0x0000_ff00) >> 8) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if (dev & 0x0000_00ff) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_12_20(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = ((numbers[0].wrapping_shl(20)) & 0xfff0_0000) | (numbers[1] & 0x000f_ffff);
    if ((dev & 0xfff0_0000) >> 20) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if (dev & 0x000f_ffff) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_14_18(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = ((numbers[0].wrapping_shl(18)) & 0xfffc_0000) | (numbers[1] & 0x0003_ffff);
    if ((dev & 0xfffc_0000) >> 18) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if (dev & 0x0003_ffff) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_8_24(numbers: &[u64]) -> Result<u64, PackDevError> {
    if numbers.len() != 2 {
        return Err(PackDevError::TooManyFields);
    }
    let dev = ((numbers[0].wrapping_shl(24)) & 0xff00_0000) | (numbers[1] & 0x00ff_ffff);
    if ((dev & 0xff00_0000) >> 24) != numbers[0] {
        return Err(PackDevError::InvalidMajor);
    }
    if (dev & 0x00ff_ffff) != numbers[1] {
        return Err(PackDevError::InvalidMinor);
    }
    Ok(dev)
}

fn pack_bsdos(numbers: &[u64]) -> Result<u64, PackDevError> {
    match numbers.len() {
        2 => pack_12_20(numbers),
        3 => {
            let dev = ((numbers[0].wrapping_shl(20)) & 0xfff0_0000)
                | ((numbers[1].wrapping_shl(8)) & 0x000f_ff00)
                | (numbers[2] & 0x0000_00ff);
            if ((dev & 0xfff0_0000) >> 20) != numbers[0] {
                return Err(PackDevError::InvalidMajor);
            }
            if ((dev & 0x000f_ff00) >> 8) != numbers[1] {
                return Err(PackDevError::InvalidUnit);
            }
            if (dev & 0x0000_00ff) != numbers[2] {
                return Err(PackDevError::InvalidSubunit);
            }
            Ok(dev)
        }
        _ => Err(PackDevError::TooManyFields),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_lookup_table_is_sorted_and_complete() {
        for pair in FORMATS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "FORMATS must be strictly sorted");
        }
        for &(name, expected) in FORMATS {
            assert_eq!(pack_find(name), Some(expected));
        }
        assert_eq!(pack_find("unknown"), None);
        assert_eq!(pack_find(""), None);
    }

    #[test]
    fn pack_all_formats_and_validate_bounds() {
        // 8/8
        assert_eq!(pack_dev_by_name("linux", &[1, 3]), Ok(0x0103));
        assert_eq!(
            pack_dev_by_name("4bsd", &[256, 0]),
            Err(PackDevError::InvalidMajor)
        );
        assert_eq!(
            pack_dev_by_name("sunos", &[1, 256]),
            Err(PackDevError::InvalidMinor)
        );

        // NetBSD 12/20 split
        let nb = pack_dev_by_name("netbsd", &[0x123, 0x4_5678]).unwrap();
        assert_eq!(major_netbsd(nb), 0x123);
        assert_eq!(minor_netbsd(nb), 0x4_5678);
        assert_eq!(nb, 0x4561_2378);
        assert_eq!(
            pack_dev_by_name("netbsd", &[0x1000, 0]),
            Err(PackDevError::InvalidMajor)
        );
        assert_eq!(
            pack_dev_by_name("netbsd", &[0, 0x10_0000]),
            Err(PackDevError::InvalidMinor)
        );

        // FreeBSD 8/(16+8) split
        assert_eq!(
            pack_dev_by_name("freebsd", &[0x12, 0x00ab_00cd]),
            Ok(0x00ab_12cd)
        );
        assert_eq!(
            pack_dev_by_name("freebsd", &[1, 0x0100]),
            Err(PackDevError::InvalidMinor)
        );

        // 12/20 (osf1)
        assert_eq!(
            pack_dev_by_name("osf1", &[0xabc, 0xd_ef01]),
            Ok(0xabcd_ef01)
        );
        assert_eq!(
            pack_dev_by_name("osf1", &[0x1000, 0]),
            Err(PackDevError::InvalidMajor)
        );

        // 14/18 (solaris / svr4)
        assert_eq!(
            pack_dev_by_name("solaris", &[0x3fff, 0x3_ffff]),
            Ok(0xffff_ffff)
        );
        assert_eq!(
            pack_dev_by_name("svr4", &[0x4000, 0]),
            Err(PackDevError::InvalidMajor)
        );
        assert_eq!(
            pack_dev_by_name("svr4", &[0, 0x4_0000]),
            Err(PackDevError::InvalidMinor)
        );

        // 8/24 (hpux)
        assert_eq!(
            pack_dev_by_name("hpux", &[0xab, 0xcd_ef01]),
            Ok(0xabcd_ef01)
        );
        assert_eq!(
            pack_dev_by_name("hpux", &[0x100, 0]),
            Err(PackDevError::InvalidMajor)
        );

        // bsdos 2-field and 3-field
        assert_eq!(pack_dev_by_name("bsdos", &[12, 34]), Ok((12 << 20) | 34));
        assert_eq!(
            pack_dev_by_name("bsdos", &[0x123, 0x456, 0x78]),
            Ok(0x1234_5678)
        );
        assert_eq!(
            pack_dev_by_name("bsdos", &[1, 0x1000, 0]),
            Err(PackDevError::InvalidUnit)
        );
        assert_eq!(
            pack_dev_by_name("bsdos", &[1, 2, 0x100]),
            Err(PackDevError::InvalidSubunit)
        );
        assert_eq!(
            pack_dev_by_name("bsdos", &[1, 2, 3, 4]),
            Err(PackDevError::TooManyFields)
        );
        assert_eq!(
            pack_dev_by_name("linux", &[1, 2, 3]),
            Err(PackDevError::TooManyFields)
        );
    }

    #[test]
    fn native_pack_roundtrips_small_and_high_major_numbers() {
        let dev = pack_dev_by_name("native", &[3, 7]).unwrap();
        assert_eq!(native_major(dev), 3);
        assert_eq!(native_minor(dev), 7);

        let dev2 = pack_dev_by_name("native", &[200, 1234]).unwrap();
        assert_eq!(native_major(dev2), 200);
        assert_eq!(native_minor(dev2), 1234);

        assert_eq!(
            pack_dev_by_name("native", &[u64::MAX, 0]),
            Err(PackDevError::InvalidMajor)
        );
    }
}
