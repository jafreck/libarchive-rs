//! BSD/macOS and Linux file flags text parsing and serialization matching
//! `archive_entry.c` (`ae_fflagstostr`, `ae_strtofflags`, `ae_wcstofflags`).

/// A single file-flag table entry matching `struct flag` in `archive_entry.c`.
///
/// Every `no_name` starts with `"no"`:
/// - Matching `no_name` ("noXXXX") reverses the sense: adds `set` to `clear` and `clear` to `set`.
/// - Matching `&no_name[2..]` ("XXXX") uses the direct sense: adds `set` to `set` and `clear` to `clear`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagDef {
    /// Flag name with `"no"` prefix (e.g. `"nosappnd"`, `"nodump"`).
    pub no_name: &'static str,
    /// Bit mask set when the positive name (`&no_name[2..]`) is parsed.
    pub set: u64,
    /// Bit mask cleared when the positive name (`&no_name[2..]`) is parsed
    /// (and set when `no_name` is parsed, e.g. `"nodump"` -> `UF_NODUMP`).
    pub clear: u64,
}

// ---------------------------------------------------------------------------
// BSD / macOS file flag constants (`<sys/stat.h>`)
// ---------------------------------------------------------------------------

/// Do not dump file (`UF_NODUMP`).
pub const UF_NODUMP: u64 = 0x0000_0001;
/// User immutable (`UF_IMMUTABLE`).
pub const UF_IMMUTABLE: u64 = 0x0000_0002;
/// User append-only (`UF_APPEND`).
pub const UF_APPEND: u64 = 0x0000_0004;
/// Directory is opaque in union mount (`UF_OPAQUE`).
pub const UF_OPAQUE: u64 = 0x0000_0008;
/// User undeletable / nounlink (FreeBSD `UF_NOUNLINK`).
pub const UF_NOUNLINK: u64 = 0x0000_0010;
/// File is compressed (macOS `UF_COMPRESSED`).
pub const UF_COMPRESSED: u64 = 0x0000_0020;
/// System file attribute (FreeBSD `UF_SYSTEM`).
pub const UF_SYSTEM: u64 = 0x0000_0080;
/// Sparse file attribute (FreeBSD `UF_SPARSE`).
pub const UF_SPARSE: u64 = 0x0000_0100;
/// Offline file attribute (FreeBSD `UF_OFFLINE`).
pub const UF_OFFLINE: u64 = 0x0000_0200;
/// Reparse point attribute (FreeBSD `UF_REPARSE`).
pub const UF_REPARSE: u64 = 0x0000_0400;
/// Read-only file attribute (FreeBSD `UF_READONLY`).
pub const UF_READONLY: u64 = 0x0000_1000;
/// Hidden file (`UF_HIDDEN`).
pub const UF_HIDDEN: u64 = 0x0000_8000;

/// Superuser archived (`SF_ARCHIVED`).
pub const SF_ARCHIVED: u64 = 0x0001_0000;
/// Superuser immutable (`SF_IMMUTABLE`).
pub const SF_IMMUTABLE: u64 = 0x0002_0000;
/// Superuser append-only (`SF_APPEND`).
pub const SF_APPEND: u64 = 0x0004_0000;
/// Superuser undeletable / nounlink (`SF_NOUNLINK`).
pub const SF_NOUNLINK: u64 = 0x0010_0000;

// ---------------------------------------------------------------------------
// Linux ext2/ext3/ext4/btrfs/xfs inode flag constants (`<linux/fs.h>`)
// ---------------------------------------------------------------------------

/// Secure deletion (`FS_SECRM_FL`, `'s'`).
pub const FS_SECRM_FL: u64 = 0x0000_0001;
/// Undelete (`FS_UNRM_FL`, `'u'`).
pub const FS_UNRM_FL: u64 = 0x0000_0002;
/// Compress file (`FS_COMPR_FL`, `'c'`).
pub const FS_COMPR_FL: u64 = 0x0000_0004;
/// Synchronous updates (`FS_SYNC_FL`, `'S'`).
pub const FS_SYNC_FL: u64 = 0x0000_0008;
/// Immutable file (`FS_IMMUTABLE_FL`, `'i'`).
pub const FS_IMMUTABLE_FL: u64 = 0x0000_0010;
/// Append-only (`FS_APPEND_FL`, `'a'`).
pub const FS_APPEND_FL: u64 = 0x0000_0020;
/// Do not dump file (`FS_NODUMP_FL`, `'d'`).
pub const FS_NODUMP_FL: u64 = 0x0000_0040;
/// Do not update atime (`FS_NOATIME_FL`, `'A'`).
pub const FS_NOATIME_FL: u64 = 0x0000_0080;
/// File data should be journaled (`FS_JOURNAL_DATA_FL`, `'j'`).
pub const FS_JOURNAL_DATA_FL: u64 = 0x0000_4000;
/// File tail should not be merged (`FS_NOTAIL_FL`, `'t'`).
pub const FS_NOTAIL_FL: u64 = 0x0000_8000;
/// Synchronous directory updates (`FS_DIRSYNC_FL`, `'D'`).
pub const FS_DIRSYNC_FL: u64 = 0x0001_0000;
/// Top of directory hierarchies (`FS_TOPDIR_FL`, `'T'`).
pub const FS_TOPDIR_FL: u64 = 0x0002_0000;
/// Do not copy on write (`FS_NOCOW_FL`, `'C'`).
pub const FS_NOCOW_FL: u64 = 0x0080_0000;
/// Create with parents projid (`FS_PROJINHERIT_FL`, `'P'`).
pub const FS_PROJINHERIT_FL: u64 = 0x2000_0000;

/// macOS flag definition table in exact `archive_entry.c` order.
pub const MACOS_FILEFLAGS: &[FlagDef] = &[
    FlagDef {
        no_name: "nosappnd",
        set: SF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nosappend",
        set: SF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "noarch",
        set: SF_ARCHIVED,
        clear: 0,
    },
    FlagDef {
        no_name: "noarchived",
        set: SF_ARCHIVED,
        clear: 0,
    },
    FlagDef {
        no_name: "noschg",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "noschange",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nosimmutable",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nosunlnk",
        set: SF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nosunlink",
        set: SF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nouappnd",
        set: UF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nouappend",
        set: UF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nouchg",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouchange",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouimmutable",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nodump",
        set: 0,
        clear: UF_NODUMP,
    },
    FlagDef {
        no_name: "noopaque",
        set: UF_OPAQUE,
        clear: 0,
    },
    FlagDef {
        no_name: "nocompressed",
        set: UF_COMPRESSED,
        clear: 0,
    },
    FlagDef {
        no_name: "nohidden",
        set: UF_HIDDEN,
        clear: 0,
    },
    FlagDef {
        no_name: "nouhidden",
        set: UF_HIDDEN,
        clear: 0,
    },
];

/// FreeBSD flag definition table in exact `archive_entry.c` order.
pub const FREEBSD_FILEFLAGS: &[FlagDef] = &[
    FlagDef {
        no_name: "nosappnd",
        set: SF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nosappend",
        set: SF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "noarch",
        set: SF_ARCHIVED,
        clear: 0,
    },
    FlagDef {
        no_name: "noarchived",
        set: SF_ARCHIVED,
        clear: 0,
    },
    FlagDef {
        no_name: "noschg",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "noschange",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nosimmutable",
        set: SF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nosunlnk",
        set: SF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nosunlink",
        set: SF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nouappnd",
        set: UF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nouappend",
        set: UF_APPEND,
        clear: 0,
    },
    FlagDef {
        no_name: "nouchg",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouchange",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouimmutable",
        set: UF_IMMUTABLE,
        clear: 0,
    },
    FlagDef {
        no_name: "nodump",
        set: 0,
        clear: UF_NODUMP,
    },
    FlagDef {
        no_name: "noopaque",
        set: UF_OPAQUE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouunlnk",
        set: UF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nouunlink",
        set: UF_NOUNLINK,
        clear: 0,
    },
    FlagDef {
        no_name: "nohidden",
        set: UF_HIDDEN,
        clear: 0,
    },
    FlagDef {
        no_name: "nouhidden",
        set: UF_HIDDEN,
        clear: 0,
    },
    FlagDef {
        no_name: "nooffline",
        set: UF_OFFLINE,
        clear: 0,
    },
    FlagDef {
        no_name: "nouoffline",
        set: UF_OFFLINE,
        clear: 0,
    },
    FlagDef {
        no_name: "nordonly",
        set: UF_READONLY,
        clear: 0,
    },
    FlagDef {
        no_name: "nourdonly",
        set: UF_READONLY,
        clear: 0,
    },
    FlagDef {
        no_name: "noreadonly",
        set: UF_READONLY,
        clear: 0,
    },
    FlagDef {
        no_name: "nosparse",
        set: UF_SPARSE,
        clear: 0,
    },
    FlagDef {
        no_name: "nousparse",
        set: UF_SPARSE,
        clear: 0,
    },
    FlagDef {
        no_name: "noreparse",
        set: UF_REPARSE,
        clear: 0,
    },
    FlagDef {
        no_name: "noureparse",
        set: UF_REPARSE,
        clear: 0,
    },
    FlagDef {
        no_name: "nosystem",
        set: UF_SYSTEM,
        clear: 0,
    },
    FlagDef {
        no_name: "nousystem",
        set: UF_SYSTEM,
        clear: 0,
    },
];

/// Linux flag definition table in exact `archive_entry.c` order.
pub const LINUX_FILEFLAGS: &[FlagDef] = &[
    FlagDef {
        no_name: "nosappnd",
        set: FS_APPEND_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nosappend",
        set: FS_APPEND_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "noschg",
        set: FS_IMMUTABLE_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "noschange",
        set: FS_IMMUTABLE_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nosimmutable",
        set: FS_IMMUTABLE_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nodump",
        set: 0,
        clear: FS_NODUMP_FL,
    },
    FlagDef {
        no_name: "noundel",
        set: FS_UNRM_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nocompress",
        set: FS_COMPR_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "noatime",
        set: 0,
        clear: FS_NOATIME_FL,
    },
    FlagDef {
        no_name: "nodirsync",
        set: FS_DIRSYNC_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nojournal-data",
        set: FS_JOURNAL_DATA_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nojournal",
        set: FS_JOURNAL_DATA_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nosecdel",
        set: FS_SECRM_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nosecuredeletion",
        set: FS_SECRM_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nosync",
        set: FS_SYNC_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "notail",
        set: 0,
        clear: FS_NOTAIL_FL,
    },
    FlagDef {
        no_name: "notopdir",
        set: FS_TOPDIR_FL,
        clear: 0,
    },
    FlagDef {
        no_name: "nocow",
        set: 0,
        clear: FS_NOCOW_FL,
    },
    FlagDef {
        no_name: "noprojinherit",
        set: FS_PROJINHERIT_FL,
        clear: 0,
    },
];

/// Return the host platform's active file-flag definition table.
#[inline]
pub const fn platform_fileflags() -> &'static [FlagDef] {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        MACOS_FILEFLAGS
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        FREEBSD_FILEFLAGS
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        LINUX_FILEFLAGS
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
    )))]
    {
        MACOS_FILEFLAGS
    }
}

/// Format `(bitset, bitclear)` into a comma-separated canonical fflags string using
/// an explicit flag table (`ae_fflagstostr`).
///
/// Returns `None` if no bits match any flag in `table`.
pub fn fflags_to_str_with_table(
    mut bitset: u64,
    mut bitclear: u64,
    table: &[FlagDef],
) -> Option<String> {
    let mut out = String::new();
    for flag in table {
        let name = if (bitset & flag.set) != 0 || (bitclear & flag.clear) != 0 {
            &flag.no_name[2..]
        } else if (bitset & flag.clear) != 0 || (bitclear & flag.set) != 0 {
            flag.no_name
        } else {
            continue;
        };
        let mask = flag.set | flag.clear;
        bitset &= !mask;
        bitclear &= !mask;
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(name);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Format `(bitset, bitclear)` into a comma-separated canonical fflags string using
/// the host platform's flag table (`ae_fflagstostr`).
#[inline]
pub fn fflags_to_str(bitset: u64, bitclear: u64) -> Option<String> {
    fflags_to_str_with_table(bitset, bitclear, platform_fileflags())
}

/// Result of parsing a file-flags text string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedFflags<'a> {
    /// Bitmask of flags to set.
    pub set: u64,
    /// Bitmask of flags to clear.
    pub clear: u64,
    /// Slice starting at the first unrecognized token in the input (mirrors the
    /// `const char *` return value of `archive_entry_copy_fflags_text`), or `None`
    /// if every token was recognized.
    pub first_invalid: Option<&'a str>,
}

/// Parse a comma/space/tab-delimited fflags string using an explicit flag table
/// (`ae_strtofflags`).
///
/// All recognized tokens are processed regardless of unrecognized tokens.
/// `first_invalid` points to the slice starting at the first unrecognized token
/// (to the end of `input`), matching libarchive's `const char *` return contract.
pub fn str_to_fflags_with_table<'a>(input: &'a str, table: &[FlagDef]) -> ParsedFflags<'a> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut set = 0u64;
    let mut clear = 0u64;
    let mut first_invalid: Option<&'a str> = None;

    let mut pos = 0usize;
    while pos < len && is_delim(bytes[pos]) {
        pos += 1;
    }

    while pos < len {
        let start = pos;
        while pos < len && !is_delim(bytes[pos]) {
            pos += 1;
        }
        let token = &input[start..pos];

        let mut matched = false;
        for flag in table {
            if token == flag.no_name {
                // Matched "noXXXX", reverse sense.
                clear |= flag.set;
                set |= flag.clear;
                matched = true;
                break;
            } else if token == &flag.no_name[2..] {
                // Matched "XXXX", direct sense.
                set |= flag.set;
                clear |= flag.clear;
                matched = true;
                break;
            }
        }

        if !matched && first_invalid.is_none() {
            first_invalid = Some(&input[start..]);
        }

        while pos < len && is_delim(bytes[pos]) {
            pos += 1;
        }
    }

    ParsedFflags {
        set,
        clear,
        first_invalid,
    }
}

/// Parse a comma/space/tab-delimited fflags string using the host platform's flag table.
#[inline]
pub fn str_to_fflags(input: &str) -> ParsedFflags<'_> {
    str_to_fflags_with_table(input, platform_fileflags())
}

/// Parse wide-character fflags text (`ae_wcstofflags`), returning `(set, clear, first_invalid_index)`.
pub fn wcs_to_fflags_with_table(chars: &[char], table: &[FlagDef]) -> (u64, u64, Option<usize>) {
    let end_nul = chars.iter().position(|&c| c == '\0').unwrap_or(chars.len());
    let slice = &chars[..end_nul];
    let mut set = 0u64;
    let mut clear = 0u64;
    let mut first_invalid: Option<usize> = None;

    let mut pos = 0usize;
    while pos < slice.len() && is_delim_char(slice[pos]) {
        pos += 1;
    }

    while pos < slice.len() {
        let start = pos;
        while pos < slice.len() && !is_delim_char(slice[pos]) {
            pos += 1;
        }
        let token = &slice[start..pos];

        let mut matched = false;
        for flag in table {
            if chars_eq_ascii(token, flag.no_name) {
                clear |= flag.set;
                set |= flag.clear;
                matched = true;
                break;
            } else if chars_eq_ascii(token, &flag.no_name[2..]) {
                set |= flag.set;
                clear |= flag.clear;
                matched = true;
                break;
            }
        }

        if !matched && first_invalid.is_none() {
            first_invalid = Some(start);
        }

        while pos < slice.len() && is_delim_char(slice[pos]) {
            pos += 1;
        }
    }

    (set, clear, first_invalid)
}

/// Parse wide-character fflags text using the host platform's flag table.
#[inline]
pub fn wcs_to_fflags(chars: &[char]) -> (u64, u64, Option<usize>) {
    wcs_to_fflags_with_table(chars, platform_fileflags())
}

#[inline]
const fn is_delim(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | b',')
}

#[inline]
const fn is_delim_char(c: char) -> bool {
    matches!(c, '\t' | ' ' | ',')
}

#[inline]
fn chars_eq_ascii(chars: &[char], ascii: &str) -> bool {
    if chars.len() != ascii.len() {
        return false;
    }
    chars
        .iter()
        .zip(ascii.bytes())
        .all(|(&c, b)| c == char::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_fflags_parse_format_and_aliases() {
        // Test aliases, inverted polarity (nodump/dump), and mixed delimiters.
        let p = str_to_fflags_with_table(
            " ,sappend\tsimmutable,nodump,uimmutable,hidden,compressed ",
            MACOS_FILEFLAGS,
        );
        assert_eq!(p.first_invalid, None);
        assert_eq!(
            p.set,
            SF_APPEND | SF_IMMUTABLE | UF_NODUMP | UF_IMMUTABLE | UF_HIDDEN | UF_COMPRESSED
        );
        assert_eq!(p.clear, 0);

        // Canonical output uses shorter preferred names in table order.
        let text = fflags_to_str_with_table(p.set, p.clear, MACOS_FILEFLAGS).unwrap();
        assert_eq!(text, "sappnd,schg,uchg,nodump,compressed,hidden");

        // Negated flags + positive "dump" (which sets clear=UF_NODUMP).
        let p2 = str_to_fflags_with_table("nosappnd dump archive,,,,,,,", MACOS_FILEFLAGS);
        assert_eq!(p2.first_invalid, Some("archive,,,,,,,"));
        assert_eq!(p2.set, 0);
        assert_eq!(p2.clear, SF_APPEND | UF_NODUMP);
        assert_eq!(
            fflags_to_str_with_table(p2.set, p2.clear, MACOS_FILEFLAGS).as_deref(),
            Some("nosappnd,dump")
        );

        // Valid tokens after an invalid token are still processed.
        let p3 = str_to_fflags_with_table("bad1,uchg,bad2,opaque", MACOS_FILEFLAGS);
        assert_eq!(p3.first_invalid, Some("bad1,uchg,bad2,opaque"));
        assert_eq!(p3.set, UF_IMMUTABLE | UF_OPAQUE);
        assert_eq!(p3.clear, 0);

        // Empty / unknown-only bitmasks return None.
        assert_eq!(fflags_to_str_with_table(0, 0, MACOS_FILEFLAGS), None);
        assert_eq!(
            fflags_to_str_with_table(1u64 << 60, 0, MACOS_FILEFLAGS),
            None
        );
    }

    #[test]
    fn freebsd_and_linux_fflags_roundtrip() {
        let fb = str_to_fflags_with_table(
            "sunlnk,uunlnk,offline,readonly,sparse,reparse,system",
            FREEBSD_FILEFLAGS,
        );
        assert_eq!(fb.first_invalid, None);
        assert_eq!(
            fb.set,
            SF_NOUNLINK
                | UF_NOUNLINK
                | UF_OFFLINE
                | UF_READONLY
                | UF_SPARSE
                | UF_REPARSE
                | UF_SYSTEM
        );
        assert_eq!(
            fflags_to_str_with_table(fb.set, fb.clear, FREEBSD_FILEFLAGS).as_deref(),
            Some("sunlnk,uunlnk,offline,rdonly,sparse,reparse,system")
        );

        let lx = str_to_fflags_with_table(
            "sappnd,simmutable,nodump,noatime,notail,nocow,journal,securedeletion,dirsync,sync,topdir,undel,compress,projinherit",
            LINUX_FILEFLAGS,
        );
        assert_eq!(lx.first_invalid, None);
        assert_eq!(
            lx.set,
            FS_APPEND_FL
                | FS_IMMUTABLE_FL
                | FS_NODUMP_FL
                | FS_NOATIME_FL
                | FS_NOTAIL_FL
                | FS_NOCOW_FL
                | FS_JOURNAL_DATA_FL
                | FS_SECRM_FL
                | FS_DIRSYNC_FL
                | FS_SYNC_FL
                | FS_TOPDIR_FL
                | FS_UNRM_FL
                | FS_COMPR_FL
                | FS_PROJINHERIT_FL
        );
        assert_eq!(lx.clear, 0);
        assert_eq!(
            fflags_to_str_with_table(lx.set, lx.clear, LINUX_FILEFLAGS).as_deref(),
            Some("sappnd,schg,nodump,undel,compress,noatime,dirsync,journal-data,secdel,sync,notail,topdir,nocow,projinherit")
        );

        // Positive sense for inverted Linux flags clears those bits.
        let lx_clr = str_to_fflags_with_table("dump,atime,tail,cow", LINUX_FILEFLAGS);
        assert_eq!(lx_clr.first_invalid, None);
        assert_eq!(lx_clr.set, 0);
        assert_eq!(
            lx_clr.clear,
            FS_NODUMP_FL | FS_NOATIME_FL | FS_NOTAIL_FL | FS_NOCOW_FL
        );
        assert_eq!(
            fflags_to_str_with_table(lx_clr.set, lx_clr.clear, LINUX_FILEFLAGS).as_deref(),
            Some("dump,atime,tail,cow")
        );
    }

    #[test]
    fn wide_fflags_parsing_respects_nul_and_reports_index() {
        let chars: Vec<char> = "sappnd,bad,nodump\0ignored".chars().collect();
        let (set, clear, invalid) = wcs_to_fflags_with_table(&chars, MACOS_FILEFLAGS);
        assert_eq!(set, SF_APPEND | UF_NODUMP);
        assert_eq!(clear, 0);
        assert_eq!(invalid, Some(7));
    }
}
