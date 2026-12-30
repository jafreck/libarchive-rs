//! Safe TTY passphrase prompting via `rustix::termios`.
//!
//! Mirrors `libarchive_fe/passphrase.h` and `libarchive_fe/passphrase.c`.
//! Terminal echo settings are restored unconditionally via an RAII guard, and
//! all sensitive intermediate and returned buffers are explicitly zeroized on
//! drop.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use crate::fe::bzero::{explicit_bzero, explicit_bzero_vec};

/// Turn off echo (default).
pub const RPP_ECHO_OFF: u32 = 0x00;
/// Leave echo on.
pub const RPP_ECHO_ON: u32 = 0x01;
/// Fail if there is no controlling TTY.
pub const RPP_REQUIRE_TTY: u32 = 0x02;
/// Force input to lowercase.
pub const RPP_FORCELOWER: u32 = 0x04;
/// Force input to uppercase.
pub const RPP_FORCEUPPER: u32 = 0x08;
/// Strip the high bit from input bytes.
pub const RPP_SEVENBIT: u32 = 0x10;
/// Read from stdin rather than `/dev/tty`.
pub const RPP_STDIN: u32 = 0x20;

/// Initial capacity cap so passing a very large `max_len` never pre-allocates
/// excessive memory up front.
const INITIAL_BUF_CAP: usize = 128;

#[cfg(unix)]
struct TermiosGuard<'a> {
    fd: rustix::fd::BorrowedFd<'a>,
    original: rustix::termios::Termios,
    restore: bool,
}

#[cfg(unix)]
impl<'a> TermiosGuard<'a> {
    /// Save `fd`'s current terminal attributes and disable echo (and BSD
    /// `VSTATUS`) unless [`RPP_ECHO_ON`] is set. Returns `(guard, echo_is_off)`.
    fn enter(fd: rustix::fd::BorrowedFd<'a>, flags: u32) -> Option<(Self, bool)> {
        let original = rustix::termios::tcgetattr(fd).ok()?;
        let mut modified = original.clone();
        let mut changed = false;

        if (flags & RPP_ECHO_ON) == 0 {
            let echo_flags =
                rustix::termios::LocalModes::ECHO | rustix::termios::LocalModes::ECHONL;
            if modified.local_modes.intersects(echo_flags) {
                modified.local_modes.remove(echo_flags);
                changed = true;
            }
        }

        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        {
            const POSIX_VDISABLE: u8 = 0xff;
            let idx = rustix::termios::SpecialCodeIndex::VSTATUS;
            if modified.special_codes[idx] != POSIX_VDISABLE {
                modified.special_codes[idx] = POSIX_VDISABLE;
                changed = true;
            }
        }

        let echo_is_off = !modified
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO);

        if changed {
            let _ =
                rustix::termios::tcsetattr(fd, rustix::termios::OptionalActions::Flush, &modified);
        }

        Some((
            Self {
                fd,
                original,
                restore: changed,
            },
            echo_is_off,
        ))
    }
}

#[cfg(unix)]
impl Drop for TermiosGuard<'_> {
    fn drop(&mut self) {
        if self.restore {
            while let Err(rustix::io::Errno::INTR) = rustix::termios::tcsetattr(
                self.fd,
                rustix::termios::OptionalActions::Flush,
                &self.original,
            ) {}
        }
    }
}

/// Core passphrase reader operating over arbitrary `Read` and `Write` streams.
///
/// - Writes `prompt` to `output` unless [`RPP_STDIN`] is set.
/// - Reads unbuffered one byte at a time until `\n`, `\r`, or EOF so bytes
///   following the passphrase are never consumed prematurely.
/// - Stores at most `max_len` bytes, discarding any overflow bytes up to the
///   line terminator (matching OpenBSD / libarchive `readpassphrase`).
/// - Applies [`RPP_SEVENBIT`], [`RPP_FORCELOWER`], and [`RPP_FORCEUPPER`].
/// - Writes a trailing `\n` to `output` when `write_newline` is `true` (used
///   when TTY echo was disabled).
/// - Zeroizes all sensitive temporary buffers on every exit path.
pub fn readpassphrase_from_io<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
    max_len: usize,
    flags: u32,
    write_newline: bool,
) -> io::Result<Zeroizing<String>> {
    if max_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase max_len must be greater than zero",
        ));
    }

    if (flags & RPP_STDIN) == 0 && !prompt.is_empty() {
        let _ = output.write_all(prompt.as_bytes());
        let _ = output.flush();
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(max_len.min(INITIAL_BUF_CAP)));
    let mut byte = [0u8; 1];
    let mut read_err: Option<io::Error> = None;

    loop {
        match input.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                let mut ch = byte[0];
                if ch == b'\n' || ch == b'\r' {
                    break;
                }
                if raw.len() < max_len {
                    if (flags & RPP_SEVENBIT) != 0 {
                        ch &= 0x7f;
                    }
                    if ch.is_ascii_alphabetic() {
                        if (flags & RPP_FORCELOWER) != 0 {
                            ch = ch.to_ascii_lowercase();
                        }
                        if (flags & RPP_FORCEUPPER) != 0 {
                            ch = ch.to_ascii_uppercase();
                        }
                    }
                    raw.push(ch);
                }
            }
            Err(err) => {
                read_err = Some(err);
                break;
            }
        }
    }

    explicit_bzero(&mut byte);

    if write_newline {
        let _ = output.write_all(b"\n");
        let _ = output.flush();
    }

    if let Some(err) = read_err {
        return Err(err);
    }

    let owned = std::mem::take(&mut *raw);
    match String::from_utf8(owned) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            let mut bad_bytes = err.into_bytes();
            explicit_bzero_vec(&mut bad_bytes);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "passphrase contains invalid UTF-8",
            ))
        }
    }
}

/// Read a passphrase from `/dev/tty` (or stdin) with flags controlling echo
/// and character normalization.
pub fn readpassphrase(prompt: &str, max_len: usize, flags: u32) -> io::Result<Zeroizing<String>> {
    if max_len == 0 {
        #[cfg(unix)]
        {
            return Err(io::Error::from(rustix::io::Errno::INVAL));
        }
        #[cfg(not(unix))]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passphrase max_len must be greater than zero",
            ));
        }
    }

    #[cfg(unix)]
    {
        use std::os::fd::AsFd;

        if (flags & RPP_STDIN) == 0 {
            if let Ok(owned_fd) = rustix::fs::open(
                "/dev/tty",
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ) {
                let tty = std::fs::File::from(owned_fd);

                let (guard, echo_is_off) = match TermiosGuard::enter(tty.as_fd(), flags) {
                    Some((g, off)) => (Some(g), off),
                    None => (None, false),
                };

                let mut tty_in = &tty;
                let mut tty_out = &tty;
                let result = readpassphrase_from_io(
                    &mut tty_in,
                    &mut tty_out,
                    prompt,
                    max_len,
                    flags,
                    echo_is_off,
                );
                // Explicitly restore terminal attributes before closing the TTY fd.
                drop(guard);
                return result;
            }
        }

        if (flags & RPP_REQUIRE_TTY) != 0 {
            return Err(io::Error::from(rustix::io::Errno::NOTTY));
        }

        let mut stdin = io::stdin().lock();
        let mut stderr = io::stderr().lock();
        readpassphrase_from_io(&mut stdin, &mut stderr, prompt, max_len, flags, false)
    }

    #[cfg(not(unix))]
    {
        if (flags & RPP_REQUIRE_TTY) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "controlling TTY is not available on this platform",
            ));
        }
        let mut stdin = io::stdin().lock();
        let mut stderr = io::stderr().lock();
        readpassphrase_from_io(&mut stdin, &mut stderr, prompt, max_len, flags, false)
    }
}

/// Prompt for a passphrase with echo disabled, returning a zeroizing string
/// buffer of at most `max_len` bytes.
///
/// Mirrors C `lafe_readpassphrase`.
pub fn lafe_readpassphrase(prompt: &str, max_len: usize) -> io::Result<Zeroizing<String>> {
    readpassphrase(prompt, max_len, RPP_ECHO_OFF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FailingReader {
        prefix: Vec<u8>,
        pos: usize,
        kind: io::ErrorKind,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos < self.prefix.len() {
                let n = buf.len().min(self.prefix.len() - self.pos);
                buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            } else {
                Err(io::Error::new(self.kind, "simulated read error"))
            }
        }
    }

    #[test]
    fn reads_until_newline_or_cr_without_overreading() {
        let mut input = Cursor::new(b"s3cr3t\nnext-line\n".as_slice());
        let mut output = Vec::new();

        let pw = readpassphrase_from_io(
            &mut input,
            &mut output,
            "Enter passphrase:",
            64,
            RPP_ECHO_OFF,
            true,
        )
        .unwrap();
        assert_eq!(pw.as_str(), "s3cr3t");
        assert_eq!(output, b"Enter passphrase:\n");

        // Remaining input after '\n' must remain untouched.
        let mut rest = String::new();
        input.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "next-line\n");

        // Carriage return also terminates the passphrase.
        let mut cr_input = Cursor::new(b"hunter2\rrest".as_slice());
        let mut cr_out = Vec::new();
        let pw2 =
            readpassphrase_from_io(&mut cr_input, &mut cr_out, "PW: ", 64, RPP_ECHO_OFF, false)
                .unwrap();
        assert_eq!(pw2.as_str(), "hunter2");
        assert_eq!(cr_out, b"PW: ");
    }

    #[test]
    fn rpp_stdin_suppresses_prompt_and_handles_eof() {
        let mut input = Cursor::new(b"from-pipe-no-nl".as_slice());
        let mut output = Vec::new();

        let pw = readpassphrase_from_io(&mut input, &mut output, "Prompt: ", 64, RPP_STDIN, false)
            .unwrap();
        assert_eq!(pw.as_str(), "from-pipe-no-nl");
        assert!(output.is_empty());
    }

    #[test]
    fn truncates_at_max_len_and_drains_rest_of_line() {
        let mut input = Cursor::new(b"abcdefghij\nsecond".as_slice());
        let mut output = Vec::new();

        let pw = readpassphrase_from_io(&mut input, &mut output, "", 4, RPP_STDIN, false).unwrap();
        assert_eq!(pw.as_str(), "abcd");

        // Bytes after max_len up to '\n' were drained; "second" remains.
        let mut rest = String::new();
        input.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "second");
    }

    #[test]
    fn character_normalization_flags() {
        let mut input = Cursor::new(b"AbC-123\n".as_slice());
        let mut output = Vec::new();
        let lower = readpassphrase_from_io(
            &mut input,
            &mut output,
            "",
            32,
            RPP_STDIN | RPP_FORCELOWER,
            false,
        )
        .unwrap();
        assert_eq!(lower.as_str(), "abc-123");

        let mut input = Cursor::new(b"AbC-123\n".as_slice());
        let upper = readpassphrase_from_io(
            &mut input,
            &mut output,
            "",
            32,
            RPP_STDIN | RPP_FORCEUPPER,
            false,
        )
        .unwrap();
        assert_eq!(upper.as_str(), "ABC-123");

        // RPP_SEVENBIT strips bit 7 (0xe1 = 0x61 | 0x80 -> 'a', 0xc2 -> 'B').
        let mut input = Cursor::new([0xe1, 0xc2, b'\n'].as_slice());
        let seven = readpassphrase_from_io(
            &mut input,
            &mut output,
            "",
            32,
            RPP_STDIN | RPP_SEVENBIT,
            false,
        )
        .unwrap();
        assert_eq!(seven.as_str(), "aB");
    }

    #[test]
    fn rejects_zero_max_len_and_invalid_utf8() {
        let mut input = Cursor::new(b"secret\n".as_slice());
        let mut output = Vec::new();
        let err = readpassphrase_from_io(&mut input, &mut output, "PW: ", 0, RPP_ECHO_OFF, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err2 = readpassphrase("PW: ", 0, RPP_STDIN).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);

        // Invalid UTF-8 bytes without RPP_SEVENBIT produce InvalidData.
        let mut bad_utf8 = Cursor::new([0xff, 0xfe, b'\n'].as_slice());
        let err3 = readpassphrase_from_io(&mut bad_utf8, &mut output, "", 16, RPP_STDIN, false)
            .unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn propagates_eintr_and_writes_newline_when_echo_off() {
        let mut reader = FailingReader {
            prefix: b"part".to_vec(),
            pos: 0,
            kind: io::ErrorKind::Interrupted,
        };
        let mut output = Vec::new();
        let err = readpassphrase_from_io(&mut reader, &mut output, "PW: ", 32, RPP_ECHO_OFF, true)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(output, b"PW: \n");
    }

    #[test]
    fn require_tty_with_rpp_stdin_returns_enotty() {
        let err = readpassphrase("PW: ", 32, RPP_STDIN | RPP_REQUIRE_TTY).unwrap_err();
        #[cfg(unix)]
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::NOTTY.raw_os_error())
        );
        #[cfg(not(unix))]
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
