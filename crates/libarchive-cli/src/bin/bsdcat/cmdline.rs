//! Command line parser for `bsdcat`.
//!
//! Mirrors `cat/cmdline.c` and `cat/bsdcat.h` from libarchive 3.8.12 in 100%
//! safe Rust.

use std::ffi::{OsStr, OsString};
use std::io::Write;

use libarchive_cli::fe::lafe_warnc_to;

/// Parsed command-line option returned by [`BsdCat::getopt_with_err`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BsdCatOption {
    /// `-h` or `--help`.
    Help,
    /// `--version`.
    Version,
    /// Unrecognized, ambiguous, or malformed option (`'?'` in C).
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetoptState {
    Start,
    NextWord,
    Short,
    Long,
}

struct LongOption {
    name: &'static str,
    required: bool,
    equivalent: BsdCatOption,
}

/// Long options for `bsdcat` (sorted, matching `bsdcat_longopts` in
/// `cat/cmdline.c`).
const LONG_OPTIONS: &[LongOption] = &[
    LongOption {
        name: "help",
        required: false,
        equivalent: BsdCatOption::Help,
    },
    LongOption {
        name: "version",
        required: false,
        equivalent: BsdCatOption::Version,
    },
];

/// Command-line option parser state for `bsdcat` (mirrors `struct bsdcat` in
/// `cat/bsdcat.h`).
#[derive(Debug)]
pub struct BsdCat {
    getopt_state: GetoptState,
    args: Vec<OsString>,
    index: usize,
    current_word: Vec<u8>,
    word_pos: usize,
    argument: Option<OsString>,
}

impl BsdCat {
    /// Create a new parser from raw command-line arguments (including `argv[0]`).
    pub fn new<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            getopt_state: GetoptState::Start,
            args: args.into_iter().map(Into::into).collect(),
            index: 0,
            current_word: Vec::new(),
            word_pos: 0,
            argument: None,
        }
    }

    /// Return the option argument captured by the most recent option, if any.
    #[cfg(test)]
    pub fn argument(&self) -> Option<&OsStr> {
        self.argument.as_deref()
    }

    /// Return the remaining unparsed positional operands after option parsing
    /// finishes.
    pub fn remaining_args(&self) -> &[OsString] {
        let pos = self.index.min(self.args.len());
        &self.args[pos..]
    }

    /// Parse the next option, writing any long-option diagnostics to
    /// `err_writer` (mirrors `bsdcat_getopt` in `cat/cmdline.c`).
    ///
    /// Returns `None` once option parsing is complete (`-1` in C).
    pub fn getopt_with_err<W: Write>(&mut self, err_writer: &mut W) -> Option<BsdCatOption> {
        loop {
            self.argument = None;

            // First time through: skip argv[0] (program name).
            if self.getopt_state == GetoptState::Start {
                if self.index >= self.args.len() {
                    return None;
                }
                self.index += 1;
                if self.index >= self.args.len() {
                    return None;
                }
                self.getopt_state = GetoptState::NextWord;
            }

            // Look at the next word in argv.
            if self.getopt_state == GetoptState::NextWord {
                let word = self.args.get(self.index)?;
                let bytes = os_str_bytes(word);

                // Doesn't start with '-', so no more options.
                if !bytes.starts_with(b"-") {
                    return None;
                }

                // "--" marks end of options; consume it and return.
                if bytes == b"--" {
                    self.index += 1;
                    return None;
                }

                // Consume next word for option parsing.
                self.index += 1;
                if bytes.len() >= 2 && bytes[1] == b'-' {
                    self.getopt_state = GetoptState::Long;
                    self.current_word = bytes[2..].to_vec();
                } else {
                    self.getopt_state = GetoptState::Short;
                    self.current_word = bytes[1..].to_vec();
                }
                self.word_pos = 0;
            }

            // Parse a group of POSIX-style single-character short options.
            if self.getopt_state == GetoptState::Short {
                if self.word_pos >= self.current_word.len() {
                    // End of this short-option group (or bare "-"); move on.
                    self.getopt_state = GetoptState::NextWord;
                    continue;
                }

                let opt = self.current_word[self.word_pos];
                self.word_pos += 1;

                // Matches `short_options = "h"` in `cat/cmdline.c`.
                return Some(match opt {
                    b'h' => BsdCatOption::Help,
                    _ => BsdCatOption::Unknown,
                });
            }

            // Parse a long option (`--name` or `--name=arg`).
            if self.getopt_state == GetoptState::Long {
                // After this long option, we will start a new word.
                self.getopt_state = GetoptState::NextWord;

                let (opt_bytes, arg_bytes) = match self.current_word.iter().position(|&b| b == b'=')
                {
                    Some(eq_pos) => (
                        &self.current_word[..eq_pos],
                        Some(&self.current_word[eq_pos + 1..]),
                    ),
                    None => (self.current_word.as_slice(), None),
                };

                // Search LONG_OPTIONS for an unambiguous prefix match.
                let mut match1: Option<&LongOption> = None;
                let mut match2: Option<&LongOption> = None;
                if let Some(&first_byte) = opt_bytes.first() {
                    for candidate in LONG_OPTIONS {
                        let name_bytes = candidate.name.as_bytes();
                        if name_bytes[0] != first_byte {
                            continue;
                        }
                        if name_bytes.starts_with(opt_bytes) {
                            match2 = match1;
                            match1 = Some(candidate);
                            if name_bytes.len() == opt_bytes.len() {
                                match2 = None;
                                break;
                            }
                        }
                    }
                }

                let Some(matched) = match1 else {
                    let word_display = String::from_utf8_lossy(&self.current_word);
                    let _ = lafe_warnc_to(
                        err_writer,
                        0,
                        format_args!("Option --{word_display} is not supported"),
                    );
                    return Some(BsdCatOption::Unknown);
                };

                if let Some(other) = match2 {
                    let word_display = String::from_utf8_lossy(&self.current_word);
                    let _ = lafe_warnc_to(
                        err_writer,
                        0,
                        format_args!(
                            "Ambiguous option --{word_display} (matches --{} and --{})",
                            matched.name, other.name
                        ),
                    );
                    return Some(BsdCatOption::Unknown);
                }

                if matched.required {
                    if let Some(arg) = arg_bytes {
                        self.argument = Some(bytes_to_os_string(arg));
                    } else if let Some(next_word) = self.args.get(self.index) {
                        self.argument = Some(next_word.clone());
                        self.index += 1;
                    } else {
                        let _ = lafe_warnc_to(
                            err_writer,
                            0,
                            format_args!("Option --{} requires an argument", matched.name),
                        );
                        return Some(BsdCatOption::Unknown);
                    }
                } else if arg_bytes.is_some() {
                    let _ = lafe_warnc_to(
                        err_writer,
                        0,
                        format_args!("Option --{} does not allow an argument", matched.name),
                    );
                    return Some(BsdCatOption::Unknown);
                }

                return Some(matched.equivalent);
            }
        }
    }
}

#[cfg(unix)]
fn os_str_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_str_bytes(s: &OsStr) -> Vec<u8> {
    s.to_string_lossy().as_bytes().to_vec()
}

#[cfg(unix)]
fn bytes_to_os_string(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn bytes_to_os_string(bytes: &[u8]) -> OsString {
    OsString::from(String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_cli::fe::lafe_setprogname;

    fn parse_all(args: &[&str]) -> (Vec<BsdCatOption>, Vec<String>, String) {
        lafe_setprogname(Some("bsdcat"), "bsdcat");
        let mut parser = BsdCat::new(args.iter().copied());
        let mut err = Vec::new();
        let mut opts = Vec::new();
        while let Some(opt) = parser.getopt_with_err(&mut err) {
            opts.push(opt);
        }
        let rem = parser
            .remaining_args()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let err_text = String::from_utf8(err).unwrap();
        (opts, rem, err_text)
    }

    #[test]
    fn no_arguments_yields_no_options_or_operands() {
        let (opts, rem, err) = parse_all(&["bsdcat"]);
        assert!(opts.is_empty());
        assert!(rem.is_empty());
        assert!(err.is_empty());

        let (opts_empty, rem_empty, err_empty) = parse_all(&[]);
        assert!(opts_empty.is_empty());
        assert!(rem_empty.is_empty());
        assert!(err_empty.is_empty());
    }

    #[test]
    fn short_and_long_help_and_version_options() {
        let (opts, rem, err) = parse_all(&["bsdcat", "-h"]);
        assert_eq!(opts, vec![BsdCatOption::Help]);
        assert!(rem.is_empty());
        assert!(err.is_empty());

        for help_flag in ["--h", "--he", "--hel", "--help"] {
            let (opts, rem, err) = parse_all(&["bsdcat", help_flag]);
            assert_eq!(opts, vec![BsdCatOption::Help], "flag {help_flag}");
            assert!(rem.is_empty());
            assert!(err.is_empty());
        }

        for ver_flag in ["--v", "--ve", "--ver", "--vers", "--versi", "--version"] {
            let (opts, rem, err) = parse_all(&["bsdcat", ver_flag]);
            assert_eq!(opts, vec![BsdCatOption::Version], "flag {ver_flag}");
            assert!(rem.is_empty());
            assert!(err.is_empty());
        }
    }

    #[test]
    fn bundled_short_options_and_unknown_short_option() {
        let (opts, rem, err) = parse_all(&["bsdcat", "-hh"]);
        assert_eq!(opts, vec![BsdCatOption::Help, BsdCatOption::Help]);
        assert!(rem.is_empty());
        assert!(err.is_empty());

        let (opts, rem, err) = parse_all(&["bsdcat", "-x"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert!(
            err.is_empty(),
            "unknown short option should not call lafe_warnc"
        );

        let (opts, rem, err) = parse_all(&["bsdcat", "-W", "help"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert_eq!(rem, vec!["help"]);
        assert!(err.is_empty());
    }

    #[test]
    fn unknown_long_option_and_disallowed_argument_emit_diagnostics() {
        let (opts, rem, err) = parse_all(&["bsdcat", "--bogus"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert_eq!(err, "bsdcat: Option --bogus is not supported\n");

        let (opts, rem, err) = parse_all(&["bsdcat", "--=value"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert_eq!(err, "bsdcat: Option --=value is not supported\n");

        let (opts, rem, err) = parse_all(&["bsdcat", "--helpx"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert_eq!(err, "bsdcat: Option --helpx is not supported\n");

        let (opts, rem, err) = parse_all(&["bsdcat", "--help=1"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert_eq!(err, "bsdcat: Option --help does not allow an argument\n");

        let (opts, rem, err) = parse_all(&["bsdcat", "--version=foo"]);
        assert_eq!(opts, vec![BsdCatOption::Unknown]);
        assert!(rem.is_empty());
        assert_eq!(err, "bsdcat: Option --version does not allow an argument\n");
    }

    #[test]
    fn double_dash_and_positional_stop_option_parsing() {
        let (opts, rem, err) = parse_all(&["bsdcat", "--", "-h", "--version", "a.gz"]);
        assert!(opts.is_empty());
        assert_eq!(rem, vec!["-h", "--version", "a.gz"]);
        assert!(err.is_empty());

        let (opts, rem, err) = parse_all(&["bsdcat", "first.gz", "-h", "--version"]);
        assert!(opts.is_empty());
        assert_eq!(rem, vec!["first.gz", "-h", "--version"]);
        assert!(err.is_empty());

        // Bare "-" before operands is treated as an empty short-option group,
        // matching `cat/cmdline.c` so `bsdcat -` falls back to stdin.
        let (opts, rem, err) = parse_all(&["bsdcat", "-"]);
        assert!(opts.is_empty());
        assert!(rem.is_empty());
        assert!(err.is_empty());
    }

    #[test]
    fn argument_accessor_starts_empty() {
        let mut parser = BsdCat::new(["bsdcat", "--version"]);
        let mut err = Vec::new();
        assert_eq!(
            parser.getopt_with_err(&mut err),
            Some(BsdCatOption::Version)
        );
        assert!(parser.argument().is_none());
    }
}
