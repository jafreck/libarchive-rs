//! `ls -l`-style symbolic mode string formatting matching `archive_entry_strmode.c`.

use crate::entry::entry::{
    AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK, AE_ISGID,
    AE_ISUID, AE_ISVTX,
};

/// Length in bytes of a formatted libarchive strmode string (10 mode chars + trailing `' '` or `'+'`).
pub const STRMODE_LEN: usize = 11;

/// Format a file mode into the 11-byte ASCII representation produced by
/// `archive_entry_strmode` (e.g. `b"drwxr-xr-x "` or `b"-rw-r--r--+"`).
///
/// - Byte 0: file type (`-`, `b`, `c`, `d`, `l`, `s`, `p`, or `h` when `is_hardlink` is true
///   and filetype is unset/unknown, otherwise `?`).
/// - Bytes 1..=9: `rwx` permission bits with setuid (`s`/`S`), setgid (`s`/`S`), and sticky
///   (`t`/`T`) handling.
/// - Byte 10: `'+'` if the entry carries any ACL entries, otherwise `' '`.
pub const fn format_strmode_bytes(
    mode: u32,
    is_hardlink: bool,
    has_acl: bool,
) -> [u8; STRMODE_LEN] {
    let mut bp = [b'-'; STRMODE_LEN];

    bp[0] = match mode & AE_IFMT {
        AE_IFREG => b'-',
        AE_IFBLK => b'b',
        AE_IFCHR => b'c',
        AE_IFDIR => b'd',
        AE_IFLNK => b'l',
        AE_IFSOCK => b's',
        AE_IFIFO => b'p',
        _ => {
            if is_hardlink {
                b'h'
            } else {
                b'?'
            }
        }
    };

    const RWX: [u8; 3] = *b"rwx";
    let mut i = 0usize;
    let mut mask = 0o400u32;
    while i < 9 {
        bp[i + 1] = if (mode & mask) != 0 { RWX[i % 3] } else { b'-' };
        i += 1;
        mask >>= 1;
    }

    if (mode & AE_ISUID) != 0 {
        bp[3] = if (mode & 0o100) != 0 { b's' } else { b'S' };
    }
    if (mode & AE_ISGID) != 0 {
        bp[6] = if (mode & 0o010) != 0 { b's' } else { b'S' };
    }
    if (mode & AE_ISVTX) != 0 {
        bp[9] = if (mode & 0o001) != 0 { b't' } else { b'T' };
    }

    bp[10] = if has_acl { b'+' } else { b' ' };
    bp
}

/// Format a file mode into an owned 11-character `String` matching `archive_entry_strmode`.
pub fn format_strmode(mode: u32, is_hardlink: bool, has_acl: bool) -> String {
    let bytes = format_strmode_bytes(mode, is_hardlink, has_acl);
    // All bytes written by `format_strmode_bytes` are strictly ASCII.
    String::from_utf8(bytes.to_vec()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strmode_filetypes_permissions_and_special_bits() {
        assert_eq!(
            format_strmode(AE_IFREG | 0o644, false, false),
            "-rw-r--r-- "
        );
        assert_eq!(
            format_strmode(AE_IFDIR | 0o755, false, false),
            "drwxr-xr-x "
        );
        assert_eq!(
            format_strmode(AE_IFLNK | 0o777, false, false),
            "lrwxrwxrwx "
        );
        assert_eq!(
            format_strmode(AE_IFBLK | 0o660, false, false),
            "brw-rw---- "
        );
        assert_eq!(
            format_strmode(AE_IFCHR | 0o620, false, false),
            "crw--w---- "
        );
        assert_eq!(
            format_strmode(AE_IFSOCK | 0o700, false, false),
            "srwx------ "
        );
        assert_eq!(
            format_strmode(AE_IFIFO | 0o600, false, false),
            "prw------- "
        );
        assert_eq!(format_strmode(0o644, false, false), "?rw-r--r-- ");
        assert_eq!(format_strmode(0o644, true, false), "hrw-r--r-- ");

        // Special mode bits with and without execute bits.
        assert_eq!(
            format_strmode(
                AE_IFREG | AE_ISUID | AE_ISGID | AE_ISVTX | 0o755,
                false,
                false
            ),
            "-rwsr-sr-t "
        );
        assert_eq!(
            format_strmode(
                AE_IFREG | AE_ISUID | AE_ISGID | AE_ISVTX | 0o644,
                false,
                false
            ),
            "-rwSr-Sr-T "
        );

        // ACL presence changes trailing space to '+'.
        assert_eq!(format_strmode(AE_IFDIR | 0o755, false, true), "drwxr-xr-x+");
    }
}
