//! Safe formatting, escaping, path rewriting, directory changing, interactive
//! confirmation, passphrase prompting, and verbose `ls -l` listing utilities.
//!
//! Mirrors `tar/util.c` in 100% safe Rust.

use std::cmp::Ordering;
use std::env;
use std::io::{self, Read, Write};

use libarchive_cli::fe::{lafe_errc, lafe_readpassphrase, lafe_warnc, Zeroizing};
use libarchive_pure::compat::{ArchiveEntry, LocalTimeZone, AE_IFBLK, AE_IFCHR};

use crate::config::{Bsdtar, OPTFLAG_ABSOLUTE_PATHS};
use crate::subst;

/// Maximum passphrase buffer size matching `PPBUFF_SIZE` in `tar/util.c`.
#[allow(dead_code)] // Used by read/write modules.
pub const PPBUFF_SIZE: usize = 1024;

// ---------------------------------------------------------------------------
// Safe string escaping (`safe_fputs` / `bsdtar_expand_char`)
// ---------------------------------------------------------------------------

/// Render a single byte into printable ASCII escape representation matching
/// `bsdtar_expand_char()` in `tar/util.c`.
fn expand_byte(b: u8, out: &mut Vec<u8>) {
    if (0x20..=0x7e).contains(&b) && b != b'\\' {
        out.push(b);
    } else {
        out.push(b'\\');
        match b {
            0x07 => out.push(b'a'),
            0x08 => out.push(b'b'),
            0x0c => out.push(b'f'),
            b'\n' => out.push(b'n'),
            b'\r' => out.push(b'r'),
            b'\t' => out.push(b't'),
            0x0b => out.push(b'v'),
            b'\\' => out.push(b'\\'),
            other => {
                let d0 = b'0' + ((other >> 6) & 0x7);
                let d1 = b'0' + ((other >> 3) & 0x7);
                let d2 = b'0' + (other & 0x7);
                out.push(d0);
                out.push(d1);
                out.push(d2);
            }
        }
    }
}

/// Return whether a decoded Unicode scalar value is safe to emit directly
/// without escaping (matching `iswprint(wc) && wc != L'\\'` under a UTF-8
/// locale).
fn is_safe_printable_char(c: char) -> bool {
    if c == '\\' {
        return false;
    }
    if c.is_ascii() {
        (0x20..=0x7e).contains(&(c as u32))
    } else {
        !c.is_control()
    }
}

/// Write arbitrary bytes to `out`, escaping backslashes, control characters,
/// and invalid UTF-8 bytes as C/octal escapes (`safe_fputs` in `tar/util.c`).
#[allow(dead_code)] // Used by read/write modules and tests.
pub fn safe_fputs<W: Write + ?Sized>(bytes: &[u8], out: &mut W) -> io::Result<()> {
    // Fast path: directly write leading printable ASCII bytes (except '\\').
    let fast_end = bytes
        .iter()
        .position(|&b| !(0x20..=0x7e).contains(&b) || b == b'\\')
        .unwrap_or(bytes.len());
    if fast_end > 0 {
        out.write_all(&bytes[..fast_end])?;
    }

    let mut rest = &bytes[fast_end..];
    if rest.is_empty() {
        return Ok(());
    }

    let mut buf = Vec::with_capacity(256);
    let mut try_utf8 = true;

    while !rest.is_empty() {
        if try_utf8 {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    for c in valid.chars() {
                        if is_safe_printable_char(c) {
                            let mut enc = [0u8; 4];
                            buf.extend_from_slice(c.encode_utf8(&mut enc).as_bytes());
                        } else {
                            let mut enc = [0u8; 4];
                            for &b in c.encode_utf8(&mut enc).as_bytes() {
                                expand_byte(b, &mut buf);
                            }
                        }
                        if buf.len() >= 128 {
                            out.write_all(&buf)?;
                            buf.clear();
                        }
                    }
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        let valid_prefix = &rest[..valid_len];
                        if let Ok(valid_str) = std::str::from_utf8(valid_prefix) {
                            for c in valid_str.chars() {
                                if is_safe_printable_char(c) {
                                    let mut enc = [0u8; 4];
                                    buf.extend_from_slice(c.encode_utf8(&mut enc).as_bytes());
                                } else {
                                    let mut enc = [0u8; 4];
                                    for &b in c.encode_utf8(&mut enc).as_bytes() {
                                        expand_byte(b, &mut buf);
                                    }
                                }
                                if buf.len() >= 128 {
                                    out.write_all(&buf)?;
                                    buf.clear();
                                }
                            }
                        }
                        rest = &rest[valid_len..];
                    }
                    // After a multibyte decoding failure, escape remaining bytes
                    // individually, matching `try_wc = 0` in `tar/util.c`.
                    try_utf8 = false;
                }
            }
        } else {
            expand_byte(rest[0], &mut buf);
            rest = &rest[1..];
            if buf.len() >= 128 {
                out.write_all(&buf)?;
                buf.clear();
            }
        }
    }

    if !buf.is_empty() {
        out.write_all(&buf)?;
    }
    Ok(())
}

/// Convenience wrapper around [`safe_fputs`] for UTF-8 `&str` slices.
#[allow(dead_code)] // Used by read/write modules.
pub fn safe_fputs_str<W: Write + ?Sized>(s: &str, out: &mut W) -> io::Result<()> {
    safe_fputs(s.as_bytes(), out)
}

/// Escape arbitrary bytes using [`safe_fputs`] and return them as a `Vec<u8>`.
#[allow(dead_code)] // Used by tests and diagnostics.
pub fn format_safe_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let _ = safe_fputs(bytes, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Interactive confirmation (`yes`)
// ---------------------------------------------------------------------------

/// Parse a confirmation reply buffer (mirroring `yes()` in `tar/util.c`).
fn parse_yes_response(buf: &[u8]) -> bool {
    for &b in buf {
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0b || b == 0x0c {
            continue;
        }
        return matches!(b, b'y' | b'Y');
    }
    false
}

/// Prompt `"{prompt} (y/N)? "` on `output` and read a single response chunk
/// from `input`.
#[allow(dead_code)] // Used by yes() and tests.
pub fn yes_from_io<R: Read + ?Sized, W: Write + ?Sized>(
    prompt: &str,
    input: &mut R,
    output: &mut W,
) -> io::Result<bool> {
    write!(output, "{prompt} (y/N)? ")?;
    output.flush()?;

    let mut buff = [0u8; 31];
    let n = input.read(&mut buff)?;
    if n == 0 {
        return Ok(false);
    }
    Ok(parse_yes_response(&buff[..n]))
}

/// Interactive confirmation prompt matching `yes()` in `tar/util.c`.
///
/// Writes `"{prompt} (y/N)? "` to stderr and reads from stderr (fd 2) on Unix
/// so interactive mode works even when stdin is a pipe.
#[allow(dead_code)] // Used by read/write modules.
pub fn yes(prompt: &str) -> bool {
    let mut stderr = io::stderr().lock();
    let _ = write!(stderr, "{prompt} (y/N)? ");
    let _ = stderr.flush();
    drop(stderr);

    #[cfg(unix)]
    {
        let mut buff = [0u8; 31];
        match rustix::io::read(rustix::stdio::stderr(), &mut buff) {
            Ok(0) => false,
            Ok(n) => parse_yes_response(&buff[..n]),
            Err(_) => {
                let _ = writeln!(io::stderr(), "Keyboard read failed");
                std::process::exit(1);
            }
        }
    }

    #[cfg(not(unix))]
    {
        let mut stdin = io::stdin().lock();
        let mut buff = [0u8; 31];
        match stdin.read(&mut buff) {
            Ok(0) => false,
            Ok(n) => parse_yes_response(&buff[..n]),
            Err(_) => {
                let _ = writeln!(io::stderr(), "Keyboard read failed");
                std::process::exit(1);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Deferred directory change (`set_chdir` / `do_chdir`)
// ---------------------------------------------------------------------------

/// Record a deferred `-C <dir>` request on `bsdtar`, combining consecutive
/// relative paths and discarding prior pending dirs when `newdir` is absolute
/// (mirrors `set_chdir()` in `tar/util.c`).
pub fn set_chdir(bsdtar: &mut Bsdtar, newdir: &str) {
    if newdir.starts_with('/') {
        bsdtar.pending_chdir = Some(newdir.to_owned());
        return;
    }

    match bsdtar.pending_chdir.take() {
        None => {
            bsdtar.pending_chdir = Some(newdir.to_owned());
        }
        Some(old_pending) => {
            let trimmed = old_pending.strip_suffix('/').unwrap_or(&old_pending);
            let mut combined = String::with_capacity(trimmed.len() + 1 + newdir.len());
            combined.push_str(trimmed);
            combined.push('/');
            combined.push_str(newdir);
            bsdtar.pending_chdir = Some(combined);
        }
    }
}

/// Execute any pending `-C` directory change, returning `Err(message)` if
/// `chdir` fails (mirrors `do_chdir()` in `tar/util.c`).
#[allow(dead_code)] // Used by read/write modules and tests.
pub fn try_do_chdir(bsdtar: &mut Bsdtar) -> Result<(), String> {
    let Some(dir) = bsdtar.pending_chdir.take() else {
        return Ok(());
    };
    env::set_current_dir(&dir).map_err(|_| format!("could not chdir to '{dir}'"))
}

/// Execute any pending `-C` directory change, exiting with code 1 on failure
/// (mirrors `do_chdir()` in `tar/util.c`).
#[allow(dead_code)] // Used by read/write modules.
pub fn do_chdir(bsdtar: &mut Bsdtar) {
    if let Err(msg) = try_do_chdir(bsdtar) {
        lafe_errc(1, 0, msg);
    }
}

// ---------------------------------------------------------------------------
// Path rewriting (`strip_components`, `strip_absolute_path`, `edit_pathname`)
// ---------------------------------------------------------------------------

/// Strip `elements` leading slash-delimited components from `path`, matching
/// `strip_components()` in `tar/util.c`.
///
/// Returns `None` if `path` does not contain enough components.
pub fn strip_components_bytes(path: &[u8], mut elements: usize) -> Option<&[u8]> {
    let mut idx = 0;

    while elements > 0 {
        let b = *path.get(idx)?;
        idx += 1;
        if b == b'/' {
            elements -= 1;
        }
    }

    while let Some(&b) = path.get(idx) {
        if b == b'/' {
            idx += 1;
        } else {
            return Some(&path[idx..]);
        }
    }

    None
}

/// String wrapper around [`strip_components_bytes`].
#[allow(dead_code)] // Convenience API and tests.
pub fn strip_components(path: &str, elements: usize) -> Option<&str> {
    let bytes = strip_components_bytes(path.as_bytes(), elements)?;
    std::str::from_utf8(bytes).ok()
}

fn warn_strip_leading_char(bsdtar: &mut Bsdtar, ch: u8) {
    if !bsdtar.warned_lead_slash {
        lafe_warnc(
            0,
            format_args!("Removing leading '{}' from member names", ch as char),
        );
        bsdtar.warned_lead_slash = true;
    }
}

fn warn_strip_drive_letter(bsdtar: &mut Bsdtar) {
    if !bsdtar.warned_lead_slash {
        lafe_warnc(0, "Removing leading drive letter from member names");
        bsdtar.warned_lead_slash = true;
    }
}

#[inline]
fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Strip leading slashes, `/../`, `/./`, Windows UNC/device prefixes (`//./`,
/// `//?/`, `//?/UNC/`), and drive letters (`C:`) from `path`, matching
/// `strip_absolute_path()` in `tar/util.c`.
pub fn strip_absolute_path_bytes<'a>(bsdtar: &mut Bsdtar, mut p: &'a [u8]) -> &'a [u8] {
    // Remove leading "//./" or "//?/" or "//?/UNC/" (Windows API prefixes).
    if p.len() >= 4
        && is_sep(p[0])
        && is_sep(p[1])
        && (p[2] == b'.' || p[2] == b'?')
        && is_sep(p[3])
    {
        if p[2] == b'?'
            && p.len() >= 8
            && p[4].eq_ignore_ascii_case(&b'u')
            && p[5].eq_ignore_ascii_case(&b'n')
            && p[6].eq_ignore_ascii_case(&b'c')
            && is_sep(p[7])
        {
            p = &p[8..];
        } else {
            p = &p[4..];
        }
        warn_strip_drive_letter(bsdtar);
    }

    // Repeatedly strip drive letters and leading '/', '/../', '/./', '\\'.
    loop {
        let start = p;
        if p.len() >= 2 && p[0].is_ascii_alphabetic() && p[1] == b':' {
            p = &p[2..];
            warn_strip_drive_letter(bsdtar);
        }

        while !p.is_empty() && is_sep(p[0]) {
            let leading = start[0];
            if p.len() >= 4 && p[1] == b'.' && p[2] == b'.' && is_sep(p[3]) {
                p = &p[3..];
            } else if p.len() >= 3 && p[1] == b'.' && is_sep(p[2]) {
                p = &p[2..];
            } else {
                p = &p[1..];
            }
            warn_strip_leading_char(bsdtar, leading);
        }

        if p.len() == start.len() {
            break;
        }
    }

    p
}

/// Apply `-s` substitutions, `--strip-components`, and leading-slash stripping
/// to `entry`, matching `edit_pathname()` in `tar/util.c`.
///
/// Returns:
/// - `0`: entry pathname is valid and should be processed,
/// - `1`: entry should be skipped (empty/unreadable, stripped out, invalid `-s`),
/// - `-1`: entry should be skipped because `-s` rewrote pathname to `""`.
#[allow(dead_code)] // Used by read/write modules and tests.
pub fn edit_pathname(bsdtar: &mut Bsdtar, entry: &mut ArchiveEntry) -> i32 {
    let Some(initial_name) = entry.pathname_bytes().map(|b| b.to_vec()) else {
        lafe_warnc(
            0,
            "Archive entry has empty or unreadable filename ... skipping",
        );
        return 1;
    };

    let mut name = initial_name;
    let mut name_changed = false;

    // Apply -s substitution to pathname.
    match subst::apply_substitution(bsdtar, &name, false, false) {
        Err(()) => {
            lafe_warnc(0, "Invalid substitution, skipping entry");
            return 1;
        }
        Ok(Some(subst_name)) => {
            entry.set_pathname_bytes(&subst_name);
            if subst_name.is_empty() {
                return -1;
            }
            name = subst_name;
        }
        Ok(None) => {}
    }

    // Apply -s substitution to hardlink target.
    let mut hardlink = entry.hardlink_bytes().map(|b| b.to_vec());
    let mut hardlink_changed = false;
    if let Some(ref hl) = hardlink {
        match subst::apply_substitution(bsdtar, hl, false, true) {
            Err(()) => {
                lafe_warnc(0, "Invalid substitution, skipping entry");
                return 1;
            }
            Ok(Some(subst_hl)) => {
                entry.set_hardlink_bytes(&subst_hl);
                hardlink = Some(subst_hl);
            }
            Ok(None) => {}
        }
    }

    // Apply -s substitution to symlink body.
    if let Some(sl) = entry.symlink_bytes().map(|b| b.to_vec()) {
        match subst::apply_substitution(bsdtar, &sl, true, false) {
            Err(()) => {
                lafe_warnc(0, "Invalid substitution, skipping entry");
                return 1;
            }
            Ok(Some(subst_sl)) => {
                entry.set_symlink_bytes(&subst_sl);
            }
            Ok(None) => {}
        }
    }

    let original_name = name.clone();

    // --strip-components
    if bsdtar.strip_components > 0 {
        let Some(stripped) = strip_components_bytes(&name, bsdtar.strip_components) else {
            return 1;
        };
        name = stripped.to_vec();
        name_changed = true;

        if let Some(ref hl) = hardlink {
            let Some(stripped_hl) = strip_components_bytes(hl, bsdtar.strip_components) else {
                return 1;
            };
            hardlink = Some(stripped_hl.to_vec());
            hardlink_changed = true;
        }
    }

    // Leading slash / drive letter stripping unless -P.
    if !bsdtar.has_flag(OPTFLAG_ABSOLUTE_PATHS) {
        let stripped = strip_absolute_path_bytes(bsdtar, &name);
        if stripped.len() != name.len() {
            name = if stripped.is_empty() {
                b".".to_vec()
            } else {
                stripped.to_vec()
            };
            name_changed = true;
        } else if name.is_empty() {
            name = b".".to_vec();
            name_changed = true;
        }

        if let Some(ref hl) = hardlink {
            let stripped_hl = strip_absolute_path_bytes(bsdtar, hl);
            if stripped_hl.is_empty() {
                lafe_warnc(
                    0,
                    format_args!(
                        "Skipping {}: hardlink target becomes empty after removing leading '/'",
                        String::from_utf8_lossy(&original_name)
                    ),
                );
                bsdtar.return_value = 1;
                return 1;
            }
            if stripped_hl.len() != hl.len() {
                hardlink = Some(stripped_hl.to_vec());
                hardlink_changed = true;
            }
        }
    } else {
        // Strip redundant leading '/' characters (leaving one '/').
        let mut idx = 0;
        while idx + 1 < name.len() && name[idx] == b'/' && name[idx + 1] == b'/' {
            idx += 1;
        }
        if idx > 0 {
            name = name[idx..].to_vec();
            name_changed = true;
        }
    }

    if name_changed {
        entry.set_pathname_bytes(&name);
    }
    if hardlink_changed {
        if let Some(hl) = hardlink {
            entry.set_hardlink_bytes(&hl);
        }
    }

    0
}

// ---------------------------------------------------------------------------
// Timestamp rewriting (`edit_mtime`) and path comparison (`pathcmp`)
// ---------------------------------------------------------------------------

/// Apply `--mtime` and `--clamp-mtime` overrides to `entry` (`edit_mtime` in
/// `tar/util.c`).
#[allow(dead_code)] // Used by write module and tests.
pub fn edit_mtime(bsdtar: &Bsdtar, entry: &mut ArchiveEntry) {
    if !bsdtar.has_mtime {
        return;
    }
    let entry_mtime = entry.mtime();
    if !bsdtar.clamp_mtime || entry_mtime > bsdtar.mtime {
        entry.set_mtime(bsdtar.mtime, 0);
    }
}

/// Compare two paths ignoring a leading `"./"` (when non-empty after `"./"`)
/// and a single trailing `'/'`, matching `pathcmp()` in `tar/util.c`.
#[allow(dead_code)] // Used by write module and tests.
pub fn pathcmp_bytes(mut a: &[u8], mut b: &[u8]) -> Ordering {
    if a.len() > 2 && a.starts_with(b"./") {
        a = &a[2..];
    }
    if b.len() > 2 && b.starts_with(b"./") {
        b = &b[2..];
    }

    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }

    let rem_a = &a[min_len..];
    let rem_b = &b[min_len..];

    if rem_a == b"/" && rem_b.is_empty() {
        return Ordering::Equal;
    }
    if rem_a.is_empty() && rem_b == b"/" {
        return Ordering::Equal;
    }

    let next_a = rem_a.first().copied().unwrap_or(0);
    let next_b = rem_b.first().copied().unwrap_or(0);
    next_a.cmp(&next_b)
}

/// UTF-8 convenience wrapper around [`pathcmp_bytes`].
#[allow(dead_code)] // Used by write module and tests.
pub fn pathcmp(a: &str, b: &str) -> Ordering {
    pathcmp_bytes(a.as_bytes(), b.as_bytes())
}

// ---------------------------------------------------------------------------
// Passphrase prompting (`passphrase_callback` / `passphrase_free`)
// ---------------------------------------------------------------------------

/// Prompt interactively for an archive encryption passphrase using
/// `libarchive_cli::fe::lafe_readpassphrase`, caching it in a zeroizing buffer on
/// `bsdtar` (mirrors `passphrase_callback()` in `tar/util.c`).
#[allow(dead_code)] // Used by read/write modules.
pub fn prompt_passphrase(bsdtar: &mut Bsdtar) -> Option<&str> {
    match lafe_readpassphrase("Enter passphrase:", PPBUFF_SIZE) {
        Ok(pw) => {
            bsdtar.ppbuff = Some(pw);
            bsdtar.ppbuff.as_deref().map(String::as_str)
        }
        Err(_) => None,
    }
}

/// Explicitly zeroize and release the interactive passphrase buffer (mirrors
/// `passphrase_free()` in `tar/util.c`).
pub fn passphrase_free(bsdtar: &mut Bsdtar) {
    // Dropping `Zeroizing<String>` explicitly wipes its backing buffer.
    bsdtar.ppbuff = None;
}

/// Create a `Zeroizing<String>` passphrase buffer (helper for tests/callers).
#[allow(dead_code)]
pub fn zeroizing_passphrase(s: impl Into<String>) -> Zeroizing<String> {
    Zeroizing::new(s.into())
}

// ---------------------------------------------------------------------------
// Verbose `ls -l`-style entry listing (`list_item_verbose`)
// ---------------------------------------------------------------------------

const MONTH_ABBREVS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Convert Unix epoch seconds into local `(year, month 1..=12, day 1..=31,
/// hour 0..=23, minute 0..=59)` using `tz`, with overflow-safe checked
/// arithmetic.
fn local_ymd_hm(unix_secs: i64, tz: &LocalTimeZone) -> Option<(i64, u32, u32, u32, u32)> {
    let (offset_east, _) = tz.offset_at(unix_secs);
    let local_secs = unix_secs.checked_add(i64::from(offset_east))?;
    let days = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;

    // Howard Hinnant's Gregorian civil-from-days algorithm.
    let z = days.checked_add(719_468)?;
    let era = if z >= 0 {
        z / 146_097
    } else {
        z.checked_sub(146_096)? / 146_097
    };
    let doe = (z.checked_sub(era.checked_mul(146_097)?)?) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64).checked_add(era.checked_mul(400)?)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y.checked_add(if month <= 2 { 1 } else { 0 })?;

    Some((year, month, day, hour, minute))
}

/// Format an `ls -l`-style verbose listing line (without trailing newline),
/// matching `list_item_verbose()` in `tar/util.c`.
#[allow(dead_code)] // Used by read module and tests.
pub fn list_item_verbose<W: Write + ?Sized>(
    bsdtar: &mut Bsdtar,
    out: &mut W,
    entry: &mut ArchiveEntry,
) -> io::Result<()> {
    if bsdtar.u_width == 0 {
        bsdtar.u_width = 6;
        bsdtar.gs_width = 13;
    }

    let strmode = entry.strmode().to_owned();
    let nlink = entry.nlink();
    write!(out, "{strmode} {nlink} ")?;

    // Owner: uname if non-empty, else "<uid> ".
    let owner_owned: String;
    let owner: &str = match entry.uname() {
        Some(u) if !u.is_empty() => u,
        _ => {
            owner_owned = format!("{} ", entry.uid());
            &owner_owned
        }
    };
    if owner.len() > bsdtar.u_width {
        bsdtar.u_width = owner.len();
    }
    write!(out, "{:<width$} ", owner, width = bsdtar.u_width)?;

    // Group: gname if non-empty, else "<gid>".
    let group_owned: String;
    let group: &str = match entry.gname() {
        Some(g) if !g.is_empty() => g,
        _ => {
            group_owned = format!("{}", entry.gid());
            &group_owned
        }
    };
    out.write_all(group.as_bytes())?;
    let g_width = group.len();

    // Device numbers for char/block devices, else file size, right-aligned
    // inside gs_width.
    let size_or_dev = if entry.filetype() == AE_IFCHR || entry.filetype() == AE_IFBLK {
        format!("{},{}", entry.rdevmajor(), entry.rdevminor())
    } else {
        format!("{}", entry.size())
    };
    if g_width + size_or_dev.len() >= bsdtar.gs_width {
        bsdtar.gs_width = g_width + size_or_dev.len() + 1;
    }
    let pad_width = bsdtar.gs_width.saturating_sub(g_width);
    write!(out, "{size_or_dev:>pad_width$}")?;

    // Timestamp using `ls -l` half-year rule.
    const HALF_YEAR: f64 = 365.0 * 86_400.0 / 2.0;
    let tim = entry.mtime();
    let age = (tim as f64) - (bsdtar.now as f64);
    let time_str = match local_ymd_hm(tim, &bsdtar.tz) {
        Some((year, month, day, hour, minute)) if (1..=12).contains(&month) => {
            let mon = MONTH_ABBREVS[(month - 1) as usize];
            if !(-HALF_YEAR..=HALF_YEAR).contains(&age) {
                if bsdtar.day_first {
                    format!("{day:2} {mon}  {year:04}")
                } else {
                    format!("{mon} {day:2}  {year:04}")
                }
            } else if bsdtar.day_first {
                format!("{day:2} {mon} {hour:02}:{minute:02}")
            } else {
                format!("{mon} {day:2} {hour:02}:{minute:02}")
            }
        }
        _ => "-- -- ----".to_owned(),
    };
    write!(out, " {time_str} ")?;

    if let Some(pathname) = entry.pathname_bytes() {
        safe_fputs(pathname, out)?;
    }

    if let Some(hl) = entry.hardlink_bytes() {
        out.write_all(b" link to ")?;
        safe_fputs(hl, out)?;
    } else if let Some(sl) = entry.symlink_bytes() {
        out.write_all(b" -> ")?;
        safe_fputs(sl, out)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use libarchive_pure::compat::{AE_IFDIR, AE_IFLNK, AE_IFREG};

    use super::*;

    fn mk_bsdtar() -> Bsdtar {
        Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false)
    }

    #[test]
    fn safe_fputs_escapes_control_backslash_and_invalid_utf8() {
        // Plain printable ASCII passes through unchanged.
        assert_eq!(format_safe_bytes(b"hello/world.txt"), b"hello/world.txt");

        // Control chars and backslash use C escapes.
        assert_eq!(
            format_safe_bytes(b"a\\b\nc\rd\te\x07\x08\x0c\x0b"),
            b"a\\\\b\\nc\\rd\\te\\a\\b\\f\\v"
        );

        // Other control bytes and DEL use 3-digit octal escapes.
        assert_eq!(format_safe_bytes(b"\x01\x1b\x7f"), b"\\001\\033\\177");

        // Valid printable UTF-8 passes through unchanged.
        assert_eq!(
            format_safe_bytes("café/日本語".as_bytes()),
            "café/日本語".as_bytes()
        );

        // Invalid UTF-8 bytes are escaped in octal without panicking.
        assert_eq!(format_safe_bytes(b"pre\xff\xfe!"), b"pre\\377\\376!");
    }

    #[test]
    fn yes_from_io_parses_affirmative_and_negative_answers() {
        for (input, expected) in [
            (&b"y\n"[..], true),
            (&b"  YES\n"[..], true),
            (&b"n\n"[..], false),
            (&b"\n"[..], false),
            (&b""[..], false),
            (&b"maybe\n"[..], false),
        ] {
            let mut cursor = Cursor::new(input);
            let mut out = Vec::new();
            let got = yes_from_io("extract foo", &mut cursor, &mut out).unwrap();
            assert_eq!(got, expected, "input={input:?}");
            assert_eq!(out, b"extract foo (y/N)? ");
        }
    }

    #[test]
    fn set_chdir_combines_relative_and_resets_on_absolute() {
        let mut b = mk_bsdtar();
        set_chdir(&mut b, "/foo");
        assert_eq!(b.pending_chdir.as_deref(), Some("/foo"));

        set_chdir(&mut b, "bar");
        assert_eq!(b.pending_chdir.as_deref(), Some("/foo/bar"));

        // Trailing slash on previous dir is not doubled.
        set_chdir(&mut b, "/baz/");
        set_chdir(&mut b, "qux");
        assert_eq!(b.pending_chdir.as_deref(), Some("/baz/qux"));

        // Root "/" + relative "etc" => "/etc".
        set_chdir(&mut b, "/");
        set_chdir(&mut b, "etc");
        assert_eq!(b.pending_chdir.as_deref(), Some("/etc"));

        // Absolute path discards prior pending dir.
        set_chdir(&mut b, "/reset");
        assert_eq!(b.pending_chdir.as_deref(), Some("/reset"));
    }

    #[test]
    fn strip_components_handles_normal_duplicate_and_short_paths() {
        assert_eq!(strip_components("a/b/c", 1), Some("b/c"));
        assert_eq!(strip_components("a/b/c", 2), Some("c"));
        assert_eq!(strip_components("a/b/c", 3), None);
        assert_eq!(strip_components("a//b/c", 1), Some("b/c"));
        assert_eq!(strip_components("/a/b", 1), Some("a/b"));
        assert_eq!(strip_components("///a/b", 1), Some("a/b"));
        assert_eq!(strip_components("a/b/", 2), None);
    }

    #[test]
    fn strip_absolute_path_removes_slashes_dotdots_and_drive_prefixes() {
        let mut b = mk_bsdtar();
        assert_eq!(
            strip_absolute_path_bytes(&mut b, b"/etc/passwd"),
            b"etc/passwd"
        );
        assert!(b.warned_lead_slash);

        assert_eq!(strip_absolute_path_bytes(&mut b, b"///a/b"), b"a/b");
        assert_eq!(
            strip_absolute_path_bytes(&mut b, b"/../foo/bar"),
            b"foo/bar"
        );
        assert_eq!(strip_absolute_path_bytes(&mut b, b"/./foo"), b"foo");
        assert_eq!(
            strip_absolute_path_bytes(&mut b, b"C:/Windows/file"),
            b"Windows/file"
        );
        assert_eq!(
            strip_absolute_path_bytes(&mut b, b"//?/UNC/server/share"),
            b"server/share"
        );
        assert_eq!(strip_absolute_path_bytes(&mut b, b"//./C:/temp"), b"temp");
        assert_eq!(strip_absolute_path_bytes(&mut b, b"///"), b"");
    }

    #[test]
    fn edit_pathname_applies_strip_components_and_absolute_path_rules() {
        let mut b = mk_bsdtar();
        b.strip_components = 1;

        let mut entry = ArchiveEntry::new();
        entry.set_pathname("top/sub/file.txt");
        entry.set_hardlink("top/sub/orig.txt");
        assert_eq!(edit_pathname(&mut b, &mut entry), 0);
        assert_eq!(entry.pathname(), Some("sub/file.txt"));
        assert_eq!(entry.hardlink(), Some("sub/orig.txt"));

        // Entry with too few components is skipped.
        let mut short = ArchiveEntry::new();
        short.set_pathname("onlyone");
        assert_eq!(edit_pathname(&mut b, &mut short), 1);

        // Leading slash stripped to "." when path is just "/".
        let mut b2 = mk_bsdtar();
        let mut root = ArchiveEntry::new();
        root.set_pathname("///");
        assert_eq!(edit_pathname(&mut b2, &mut root), 0);
        assert_eq!(root.pathname(), Some("."));

        // With -P, leading slash is kept but redundant '//' is collapsed to '/'.
        let mut b3 = mk_bsdtar();
        b3.set_flag(OPTFLAG_ABSOLUTE_PATHS);
        let mut abs = ArchiveEntry::new();
        abs.set_pathname("///var/log");
        assert_eq!(edit_pathname(&mut b3, &mut abs), 0);
        assert_eq!(abs.pathname(), Some("/var/log"));
    }

    #[test]
    fn edit_mtime_respects_clamp_mtime() {
        let mut b = mk_bsdtar();
        b.has_mtime = true;
        b.mtime = 1_700_000_000;

        // Without clamp: always overrides.
        let mut e1 = ArchiveEntry::new();
        e1.set_mtime(1_600_000_000, 500);
        edit_mtime(&b, &mut e1);
        assert_eq!(e1.mtime(), 1_700_000_000);
        assert_eq!(e1.mtime_nsec(), 0);

        // With clamp: older mtime is preserved, newer mtime is clamped.
        b.clamp_mtime = true;
        let mut e_old = ArchiveEntry::new();
        e_old.set_mtime(1_600_000_000, 123);
        edit_mtime(&b, &mut e_old);
        assert_eq!(e_old.mtime(), 1_600_000_000);
        assert_eq!(e_old.mtime_nsec(), 123);

        let mut e_new = ArchiveEntry::new();
        e_new.set_mtime(1_800_000_000, 999);
        edit_mtime(&b, &mut e_new);
        assert_eq!(e_new.mtime(), 1_700_000_000);
        assert_eq!(e_new.mtime_nsec(), 0);
    }

    #[test]
    fn pathcmp_handles_dot_slash_and_trailing_slash() {
        assert_eq!(pathcmp("a/b/", "./a/b"), Ordering::Equal);
        assert_eq!(pathcmp("./a/b", "a/b"), Ordering::Equal);
        assert_eq!(pathcmp("a/b", "a/b/"), Ordering::Equal);
        assert_eq!(pathcmp("./", "./"), Ordering::Equal);
        assert_eq!(pathcmp("a/b", "a/c"), Ordering::Less);
        assert_eq!(pathcmp("b", "a"), Ordering::Greater);
    }

    #[test]
    fn list_item_verbose_formats_regular_device_symlink_and_hardlink() {
        // 2023-11-14 22:13:20 UTC = 1_700_000_000
        let mut b = Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false);

        // Recent regular file (within 6 months -> HH:MM format).
        let mut reg = ArchiveEntry::new();
        reg.set_pathname("dir/hello.txt");
        reg.set_filetype(AE_IFREG);
        reg.set_perm(0o644);
        reg.set_nlink(1);
        reg.set_uname("alice");
        reg.set_gname("staff");
        reg.set_size(42);
        reg.set_mtime(1_700_000_000, 0);

        let mut out = Vec::new();
        list_item_verbose(&mut b, &mut out, &mut reg).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert_eq!(
            line,
            "-rw-r--r--  1 alice  staff      42 Nov 14 22:13 dir/hello.txt"
        );

        // Old symlink (more than 6 months old -> YYYY format).
        let mut link = ArchiveEntry::new();
        link.set_pathname("sym");
        link.set_filetype(AE_IFLNK);
        link.set_perm(0o777);
        link.set_nlink(1);
        link.set_uname("root");
        link.set_gname("wheel");
        link.set_size(0);
        link.set_symlink("target\nname");
        link.set_mtime(946_684_800, 0); // 2000-01-01 00:00:00 UTC

        let mut out2 = Vec::new();
        list_item_verbose(&mut b, &mut out2, &mut link).unwrap();
        let line2 = String::from_utf8(out2).unwrap();
        assert_eq!(
            line2,
            "lrwxrwxrwx  1 root   wheel       0 Jan  1  2000 sym -> target\\nname"
        );

        // Character device with major,minor and day_first formatting.
        b.day_first = true;
        let mut dev = ArchiveEntry::new();
        dev.set_pathname("null");
        dev.set_filetype(AE_IFCHR);
        dev.set_perm(0o666);
        dev.set_nlink(1);
        dev.set_uid(0);
        dev.set_gid(0);
        dev.set_rdevmajor(1);
        dev.set_rdevminor(3);
        dev.set_mtime(1_700_000_000, 0);

        let mut out3 = Vec::new();
        list_item_verbose(&mut b, &mut out3, &mut dev).unwrap();
        let line3 = String::from_utf8(out3).unwrap();
        assert_eq!(
            line3,
            "crw-rw-rw-  1 0      0         1,3 14 Nov 22:13 null"
        );

        // Hardlink formatting.
        b.day_first = false;
        let mut hl = ArchiveEntry::new();
        hl.set_pathname("copy");
        hl.set_filetype(AE_IFDIR);
        hl.set_perm(0o755);
        hl.set_nlink(2);
        hl.set_uname("bob");
        hl.set_gname("users");
        hl.set_hardlink("orig");
        hl.set_mtime(1_700_000_000, 0);

        let mut out4 = Vec::new();
        list_item_verbose(&mut b, &mut out4, &mut hl).unwrap();
        let line4 = String::from_utf8(out4).unwrap();
        assert!(line4.ends_with("copy link to orig"), "got: {line4}");
    }
}
