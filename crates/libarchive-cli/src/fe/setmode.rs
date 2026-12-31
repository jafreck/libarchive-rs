//! BSD symbolic and octal file mode parsing (`setmode` / `getmode`).
//!
//! Mirrors `libarchive_fe/lafe_setmode.h` and `libarchive_fe/lafe_setmode.c`
//! for `bsdtar --mode`.

use std::fmt;

// POSIX mode bit constants (standard across Unix and libarchive entry modes).
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_ISUID: u32 = 0o004000;
const S_ISGID: u32 = 0o002000;
const S_ISVTX: u32 = 0o001000;
const S_IRUSR: u32 = 0o000400;
const S_IWUSR: u32 = 0o000200;
const S_IXUSR: u32 = 0o000100;
const S_IRWXU: u32 = 0o000700;
const S_IRGRP: u32 = 0o000040;
const S_IWGRP: u32 = 0o000020;
const S_IXGRP: u32 = 0o000010;
const S_IRWXG: u32 = 0o000070;
const S_IROTH: u32 = 0o000004;
const S_IWOTH: u32 = 0o000002;
const S_IXOTH: u32 = 0o000001;
const S_IRWXO: u32 = 0o000007;

const STANDARD_BITS: u32 = S_ISUID | S_ISGID | S_IRWXU | S_IRWXG | S_IRWXO;
const ALL_PERM_BITS: u32 = STANDARD_BITS | S_ISVTX;

const CMD2_CLR: u8 = 0x01;
const CMD2_SET: u8 = 0x02;
const CMD2_GBITS: u8 = 0x04;
const CMD2_OBITS: u8 = 0x08;
const CMD2_UBITS: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BitCmd {
    cmd: u8,
    cmd2: u8,
    bits: u32,
}

/// Parsed BSD mode specification returned by [`lafe_setmode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeSpec {
    cmds: Vec<BitCmd>,
}

/// Error returned when a mode specification string cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetModeError {
    message: String,
}

impl SetModeError {
    /// Construct a new `SetModeError` with a descriptive message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SetModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SetModeError {}

/// Query the process file creation mask safely without introducing a race
/// between concurrent callers of [`lafe_setmode`] within the same process.
#[cfg(unix)]
fn current_umask() -> u32 {
    use std::sync::Mutex;

    static UMASK_LOCK: Mutex<()> = Mutex::new(());
    let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = rustix::process::umask(rustix::fs::Mode::empty());
    let _ = rustix::process::umask(old);
    #[allow(clippy::unnecessary_cast)]
    let bits = old.bits() as u32;
    bits
}

#[cfg(not(unix))]
fn current_umask() -> u32 {
    0o022
}

/// Append one or two [`BitCmd`] instructions corresponding to a single mode
/// operation, mirroring `addcmd()` in `lafe_setmode.c`.
fn addcmd(cmds: &mut Vec<BitCmd>, mut op: u8, who: u32, oparg: u32, mask: u32) {
    match op {
        b'=' => {
            cmds.push(BitCmd {
                cmd: b'-',
                cmd2: 0,
                bits: if who != 0 { who } else { STANDARD_BITS },
            });
            op = b'+';
            cmds.push(BitCmd {
                cmd: op,
                cmd2: 0,
                bits: (if who != 0 { who } else { mask }) & oparg,
            });
        }
        b'+' | b'-' | b'X' => {
            cmds.push(BitCmd {
                cmd: op,
                cmd2: 0,
                bits: (if who != 0 { who } else { mask }) & oparg,
            });
        }
        b'u' | b'g' | b'o' => {
            let (mut cmd2, bits) = if who != 0 {
                let target_bits = if (who & S_IRUSR) != 0 { CMD2_UBITS } else { 0 }
                    | if (who & S_IRGRP) != 0 { CMD2_GBITS } else { 0 }
                    | if (who & S_IROTH) != 0 { CMD2_OBITS } else { 0 };
                (target_bits, !0u32)
            } else {
                (CMD2_UBITS | CMD2_GBITS | CMD2_OBITS, mask)
            };

            if oparg == u32::from(b'+') {
                cmd2 |= CMD2_SET;
            } else if oparg == u32::from(b'-') {
                cmd2 |= CMD2_CLR;
            } else if oparg == u32::from(b'=') {
                cmd2 |= CMD2_SET | CMD2_CLR;
            }

            cmds.push(BitCmd {
                cmd: op,
                cmd2,
                bits,
            });
        }
        _ => {}
    }
}

/// Compact consecutive `+`, `-`, and `X` commands into at most three commands
/// (`-`, `+`, `X`), mirroring `compress_mode()` in `lafe_setmode.c`.
fn compress_mode(cmds: &[BitCmd]) -> Vec<BitCmd> {
    let mut out = Vec::with_capacity(cmds.len());
    let mut idx = 0;

    while idx < cmds.len() {
        let op = cmds[idx].cmd;
        if op != b'+' && op != b'-' && op != b'X' {
            out.push(cmds[idx]);
            idx += 1;
            continue;
        }

        let mut setbits: u32 = 0;
        let mut clrbits: u32 = 0;
        let mut xbits: u32 = 0;

        while idx < cmds.len() {
            match cmds[idx].cmd {
                b'-' => {
                    clrbits |= cmds[idx].bits;
                    setbits &= !cmds[idx].bits;
                    xbits &= !cmds[idx].bits;
                    idx += 1;
                }
                b'+' => {
                    setbits |= cmds[idx].bits;
                    clrbits &= !cmds[idx].bits;
                    xbits &= !cmds[idx].bits;
                    idx += 1;
                }
                b'X' => {
                    xbits |= cmds[idx].bits & !setbits;
                    idx += 1;
                }
                _ => break,
            }
        }

        if clrbits != 0 {
            out.push(BitCmd {
                cmd: b'-',
                cmd2: 0,
                bits: clrbits,
            });
        }
        if setbits != 0 {
            out.push(BitCmd {
                cmd: b'+',
                cmd2: 0,
                bits: setbits,
            });
        }
        if xbits != 0 {
            out.push(BitCmd {
                cmd: b'X',
                cmd2: 0,
                bits: xbits,
            });
        }
    }

    out
}

/// Compile a symbolic or octal mode string (such as `"u+rwX,go-w"` or `"0755"`)
/// into a reusable [`ModeSpec`] using an explicit `umask` for mask-relative
/// clauses (those that omit `u`/`g`/`o`/`a`).
pub fn lafe_setmode_with_umask(mode_str: &str, umask: u32) -> Result<ModeSpec, SetModeError> {
    let bytes = mode_str.as_bytes();
    if bytes.is_empty() {
        return Err(SetModeError::new("empty mode specification"));
    }

    let mask = !umask;
    let mut cmds = Vec::with_capacity(8);

    // Absolute octal mode (e.g. "0755", "644", "4755", "1777").
    if bytes[0].is_ascii_digit() {
        let mut perm: u32 = 0;
        for &b in bytes {
            if !(b'0'..=b'7').contains(&b) {
                return Err(SetModeError::new(format!(
                    "invalid octal mode specification: {mode_str}"
                )));
            }
            let digit = u32::from(b - b'0');
            perm = perm
                .checked_mul(8)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| SetModeError::new(format!("octal mode out of range: {mode_str}")))?;
            if (perm & !ALL_PERM_BITS) != 0 {
                return Err(SetModeError::new(format!(
                    "octal mode out of range: {mode_str}"
                )));
            }
        }
        addcmd(&mut cmds, b'=', ALL_PERM_BITS, perm, mask);
        return Ok(ModeSpec { cmds });
    }

    // Symbolic mode: one or more comma-separated clauses, each with an optional
    // `who` list followed by one or more `<op><perm>` actions.
    let mut pos = 0;
    loop {
        let mut who: u32 = 0;
        while pos < bytes.len() {
            match bytes[pos] {
                b'a' => who |= STANDARD_BITS,
                b'u' => who |= S_ISUID | S_IRWXU,
                b'g' => who |= S_ISGID | S_IRWXG,
                b'o' => who |= S_IRWXO,
                _ => break,
            }
            pos += 1;
        }

        // Parse one or more chained operators sharing the same `who` mask.
        loop {
            let Some(&op) = bytes.get(pos) else {
                return Err(SetModeError::new(format!(
                    "missing operator in mode specification: {mode_str}"
                )));
            };
            if op != b'+' && op != b'-' && op != b'=' {
                return Err(SetModeError::new(format!(
                    "invalid operator '{}' in mode specification: {mode_str}",
                    op as char
                )));
            }
            pos += 1;

            let mut equalopdone = false;
            who &= !S_ISVTX;
            let mut perm: u32 = 0;
            let mut perm_x_bits: u32 = 0;

            while let Some(&ch) = bytes.get(pos) {
                match ch {
                    b'r' => perm |= S_IRUSR | S_IRGRP | S_IROTH,
                    b'w' => perm |= S_IWUSR | S_IWGRP | S_IWOTH,
                    b'x' => perm |= S_IXUSR | S_IXGRP | S_IXOTH,
                    b'X' => {
                        if op == b'-' {
                            perm |= S_IXUSR | S_IXGRP | S_IXOTH;
                        } else {
                            perm_x_bits = S_IXUSR | S_IXGRP | S_IXOTH;
                        }
                    }
                    b's' => {
                        // Ignore set-id if only "other" bits were selected.
                        if who == 0 || (who & !S_IRWXO) != 0 {
                            perm |= S_ISUID | S_ISGID;
                        }
                    }
                    b't' => {
                        // Ignore sticky if only "other" bits were selected.
                        // When `who == 0`, keep `who` zero so `mask` applies
                        // to other permissions in the same clause (e.g. "+rt").
                        if who == 0 {
                            perm |= S_ISVTX;
                        } else if (who & !S_IRWXO) != 0 {
                            who |= S_ISVTX;
                            perm |= S_ISVTX;
                        }
                    }
                    b'u' | b'g' | b'o' => {
                        if perm != 0 {
                            addcmd(&mut cmds, op, who, perm, mask);
                            perm = 0;
                        }
                        if op == b'=' {
                            equalopdone = true;
                        }
                        if op == b'+' && perm_x_bits != 0 {
                            addcmd(&mut cmds, b'X', who, perm_x_bits, mask);
                            perm_x_bits = 0;
                        }
                        addcmd(&mut cmds, ch, who, u32::from(op), mask);
                    }
                    _ => break,
                }
                pos += 1;
            }

            if perm != 0 || (op == b'=' && !equalopdone) {
                addcmd(&mut cmds, op, who, perm, mask);
            }
            if perm_x_bits != 0 {
                addcmd(&mut cmds, b'X', who, perm_x_bits, mask);
            }

            match bytes.get(pos) {
                None => {
                    return Ok(ModeSpec {
                        cmds: compress_mode(&cmds),
                    });
                }
                Some(&b',') => {
                    pos += 1;
                    break;
                }
                Some(_) => {
                    // Chained operator for the same `who`, e.g. "u+rw-x".
                    continue;
                }
            }
        }
    }
}

/// Compile a symbolic or octal mode string (such as `"u+rwX,go-w"` or `"0755"`)
/// into a reusable [`ModeSpec`], using the current process `umask` for
/// mask-relative clauses.
pub fn lafe_setmode(mode_str: &str) -> Result<ModeSpec, SetModeError> {
    lafe_setmode_with_umask(mode_str, current_umask())
}

/// Apply a compiled [`ModeSpec`] to an existing POSIX file `mode` and return
/// the resulting mode bits. File type bits (`S_IFMT`) are preserved.
pub fn lafe_getmode(set: &ModeSpec, omode: u32) -> u32 {
    let mut newmode = omode;

    for cmd in &set.cmds {
        match cmd.cmd {
            b'u' | b'g' | b'o' => {
                let value = match cmd.cmd {
                    b'u' => (newmode & S_IRWXU) >> 6,
                    b'g' => (newmode & S_IRWXG) >> 3,
                    _ => newmode & S_IRWXO,
                };
                if (cmd.cmd2 & CMD2_CLR) != 0 {
                    let clrval = if (cmd.cmd2 & CMD2_SET) != 0 {
                        S_IRWXO
                    } else {
                        value
                    };
                    if (cmd.cmd2 & CMD2_UBITS) != 0 {
                        newmode &= !((clrval << 6) & cmd.bits);
                    }
                    if (cmd.cmd2 & CMD2_GBITS) != 0 {
                        newmode &= !((clrval << 3) & cmd.bits);
                    }
                    if (cmd.cmd2 & CMD2_OBITS) != 0 {
                        newmode &= !(clrval & cmd.bits);
                    }
                }
                if (cmd.cmd2 & CMD2_SET) != 0 {
                    if (cmd.cmd2 & CMD2_UBITS) != 0 {
                        newmode |= (value << 6) & cmd.bits;
                    }
                    if (cmd.cmd2 & CMD2_GBITS) != 0 {
                        newmode |= (value << 3) & cmd.bits;
                    }
                    if (cmd.cmd2 & CMD2_OBITS) != 0 {
                        newmode |= value & cmd.bits;
                    }
                }
            }
            b'+' => newmode |= cmd.bits,
            b'-' => newmode &= !cmd.bits,
            b'X' => {
                let is_dir = (omode & S_IFMT) == S_IFDIR;
                let has_exec = (omode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
                if is_dir || has_exec {
                    newmode |= cmd.bits;
                }
            }
            _ => {}
        }
    }

    newmode
}

#[cfg(test)]
mod tests {
    use super::*;

    const S_IFREG: u32 = 0o100000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFSOCK: u32 = 0o140000;

    #[test]
    fn octal_modes_replace_all_perm_bits_and_preserve_filetype() {
        let spec = lafe_setmode_with_umask("0755", 0o022).unwrap();
        assert_eq!(lafe_getmode(&spec, S_IFREG | 0o1644), S_IFREG | 0o0755);
        assert_eq!(lafe_getmode(&spec, 0o7777), 0o0755);

        let spec_suid = lafe_setmode_with_umask("4750", 0o022).unwrap();
        assert_eq!(lafe_getmode(&spec_suid, S_IFREG | 0o0644), S_IFREG | 0o4750);

        let spec_sticky = lafe_setmode_with_umask("1777", 0o022).unwrap();
        assert_eq!(
            lafe_getmode(&spec_sticky, S_IFDIR | 0o0755),
            S_IFDIR | 0o1777
        );

        let spec_zero = lafe_setmode_with_umask("0", 0o022).unwrap();
        assert_eq!(lafe_getmode(&spec_zero, S_IFREG | 0o7777), S_IFREG);
    }

    #[test]
    fn invalid_mode_strings_are_rejected() {
        for bad in [
            "", "8", "0788", "0755x", "10000", "77777", "u", "u+r,", ",u+r", "u+z", "u*r", "+0755",
            "x+r", "u+r,,g+w",
        ] {
            assert!(
                lafe_setmode_with_umask(bad, 0o022).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn symbolic_basic_add_remove_assign_and_clauses() {
        let spec = lafe_setmode_with_umask("u+rwx,g+rx,o-rwx", 0o022).unwrap();
        assert_eq!(lafe_getmode(&spec, S_IFREG | 0o0644), S_IFREG | 0o0750);

        // Chained operators on the same `who` without comma.
        let chained = lafe_setmode_with_umask("u=rwx-w,go=r", 0o022).unwrap();
        assert_eq!(lafe_getmode(&chained, S_IFREG | 0o0666), S_IFREG | 0o0544);

        // Empty assignment clears the target bits.
        let clear_g = lafe_setmode_with_umask("g=", 0o022).unwrap();
        assert_eq!(lafe_getmode(&clear_g, 0o2777), 0o0707);

        // Empty + or - is a valid no-op in BSD setmode.
        let noop = lafe_setmode_with_umask("u+", 0o022).unwrap();
        assert_eq!(lafe_getmode(&noop, 0o0644), 0o0644);
    }

    #[test]
    fn conditional_execute_x_semantics() {
        let spec = lafe_setmode_with_umask("a+rX", 0o022).unwrap();
        // Regular file without execute bits: does not gain x.
        assert_eq!(lafe_getmode(&spec, S_IFREG | 0o0600), S_IFREG | 0o0644);
        // Regular file with any execute bit: gains x for all.
        assert_eq!(lafe_getmode(&spec, S_IFREG | 0o0700), S_IFREG | 0o0755);
        // Directory without execute bits: gains x for all.
        assert_eq!(lafe_getmode(&spec, S_IFDIR | 0o0600), S_IFDIR | 0o0755);
        // Non-directory special files with S_IFDIR bit overlapping (block/socket)
        // must NOT be mistaken for directories.
        assert_eq!(lafe_getmode(&spec, S_IFBLK | 0o0600), S_IFBLK | 0o0644);
        assert_eq!(lafe_getmode(&spec, S_IFSOCK | 0o0600), S_IFSOCK | 0o0644);

        // a=rX clears then conditionally sets X based on original mode.
        let assign_x = lafe_setmode_with_umask("a=rX", 0o022).unwrap();
        assert_eq!(lafe_getmode(&assign_x, S_IFDIR | 0o0700), S_IFDIR | 0o0555);
        assert_eq!(lafe_getmode(&assign_x, S_IFREG | 0o0644), S_IFREG | 0o0444);
        assert_eq!(lafe_getmode(&assign_x, S_IFREG | 0o0700), S_IFREG | 0o0555);

        // a-x,a+X restores execute bits if original mode had them or is a dir.
        let strip_then_x = lafe_setmode_with_umask("a-x,a+X", 0o022).unwrap();
        assert_eq!(
            lafe_getmode(&strip_then_x, S_IFREG | 0o0755),
            S_IFREG | 0o0755
        );
        assert_eq!(
            lafe_getmode(&strip_then_x, S_IFREG | 0o0644),
            S_IFREG | 0o0644
        );

        // a-X clears execute bits.
        let remove_x = lafe_setmode_with_umask("a-X", 0o022).unwrap();
        assert_eq!(lafe_getmode(&remove_x, S_IFDIR | 0o0755), S_IFDIR | 0o0644);
        assert_eq!(lafe_getmode(&remove_x, S_IFREG | 0o0755), S_IFREG | 0o0644);
    }

    #[test]
    fn special_bits_suid_sgid_and_sticky() {
        // u+s sets S_ISUID; g+s sets S_ISGID; o+s is ignored.
        let us = lafe_setmode_with_umask("u+s", 0o022).unwrap();
        assert_eq!(lafe_getmode(&us, 0o0755), 0o4755);

        let gs = lafe_setmode_with_umask("g+s", 0o022).unwrap();
        assert_eq!(lafe_getmode(&gs, 0o0755), 0o2755);

        let os = lafe_setmode_with_umask("o+s", 0o022).unwrap();
        assert_eq!(lafe_getmode(&os, 0o0755), 0o0755);

        // Sticky bit: a+t / +t / u+t set sticky; o+t is ignored.
        let at = lafe_setmode_with_umask("a+t", 0o022).unwrap();
        assert_eq!(lafe_getmode(&at, 0o0755), 0o1755);

        let ot = lafe_setmode_with_umask("o+t", 0o022).unwrap();
        assert_eq!(lafe_getmode(&ot, 0o0755), 0o0755);

        // +rt sets both read (umask-relative) and sticky.
        let rt = lafe_setmode_with_umask("+rt", 0o022).unwrap();
        assert_eq!(lafe_getmode(&rt, 0o0000), 0o1444);

        // a=rwx preserves S_ISVTX unless 't' is also specified.
        let a_rwx = lafe_setmode_with_umask("a=rwx", 0o022).unwrap();
        assert_eq!(lafe_getmode(&a_rwx, 0o1644), 0o1777);

        let a_minus_t = lafe_setmode_with_umask("a-t", 0o022).unwrap();
        assert_eq!(lafe_getmode(&a_minus_t, 0o1777), 0o0777);
    }

    #[test]
    fn copy_permissions_u_g_o() {
        let g_eq_u = lafe_setmode_with_umask("g=u", 0o022).unwrap();
        assert_eq!(lafe_getmode(&g_eq_u, 0o4750), 0o4770);

        let go_eq_u_minus_w = lafe_setmode_with_umask("go=u-w", 0o022).unwrap();
        assert_eq!(lafe_getmode(&go_eq_u_minus_w, 0o0700), 0o0755);

        let g_minus_u = lafe_setmode_with_umask("g-u", 0o022).unwrap();
        assert_eq!(lafe_getmode(&g_minus_u, 0o0670), 0o0610);

        let o_plus_g = lafe_setmode_with_umask("o+g", 0o022).unwrap();
        assert_eq!(lafe_getmode(&o_plus_g, 0o0751), 0o0755);
    }

    #[test]
    fn umask_relative_modes() {
        // With umask 0022, +w only adds user write, and =rw sets 0644.
        let plus_w = lafe_setmode_with_umask("+w", 0o022).unwrap();
        assert_eq!(lafe_getmode(&plus_w, 0o0444), 0o0644);

        let eq_rw = lafe_setmode_with_umask("=rw", 0o022).unwrap();
        assert_eq!(lafe_getmode(&eq_rw, 0o0777), 0o0644);

        // With umask 0077, +rwx only affects user bits.
        let plus_rwx = lafe_setmode_with_umask("+rwx", 0o077).unwrap();
        assert_eq!(lafe_getmode(&plus_rwx, 0o0000), 0o0700);

        // Explicit 'a' ignores umask.
        let a_plus_w = lafe_setmode_with_umask("a+w", 0o077).unwrap();
        assert_eq!(lafe_getmode(&a_plus_w, 0o0444), 0o0666);

        // Mask-relative copy `=u` respects umask.
        let eq_u = lafe_setmode_with_umask("=u", 0o022).unwrap();
        assert_eq!(lafe_getmode(&eq_u, 0o0700), 0o0755);
    }

    #[test]
    fn lafe_setmode_reads_process_umask_without_error() {
        let spec = lafe_setmode("u=rw,go=r").unwrap();
        assert_eq!(lafe_getmode(&spec, S_IFREG | 0o0777), S_IFREG | 0o0644);
    }
}
