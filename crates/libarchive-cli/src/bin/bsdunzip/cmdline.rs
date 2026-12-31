//! Command-line option state and parser for `bsdunzip`.
//!
//! Mirrors `unzip/bsdunzip.h`, `unzip/cmdline.c`, and the option-parsing
//! passes in `unzip/bsdunzip.c` (`getopts`, `zipinfo_getopts`, and `main`) in
//! 100% safe Rust.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};

use libarchive_cli::fe::{lafe_warnc_to, Zeroizing};

/// `bsdunzip` version string matching `BSDUNZIP_VERSION_STRING` in upstream
/// `CMakeLists.txt`.
pub const BSDUNZIP_VERSION_STRING: &str = libarchive_pure::compat::ARCHIVE_VERSION_ONLY_STRING;

/// Usage text matching `usage()` in `unzip/bsdunzip.c`.
pub const USAGE_TEXT: &str = concat!(
    "Usage: unzip [-aCcfjLlnopqtuvy] [{-O|-I} encoding] [-d dir] [-x pattern] [-P password] zipfile\n",
    "             [member ...]\n",
    "       unzip -Z [-1] zipfile [member ...]\n",
);

/// Format the `--version` line matching `version()` in `unzip/bsdunzip.c`.
pub fn format_version() -> String {
    format!(
        "bsdunzip {} - {} ",
        BSDUNZIP_VERSION_STRING,
        libarchive_pure::compat::archive_version_details()
    )
}

/// Option tokens returned by [`BsdUnzipGetopt::next_option`], mirroring the
/// `enum { OPTION_NONE, OPTION_VERSION }` and `int` return codes of
/// `bsdunzip_getopt()` in `unzip/bsdunzip.h` and `unzip/cmdline.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BsdUnzipOption {
    /// Sentinel `OPTION_NONE`.
    #[allow(dead_code)]
    None,
    /// Long option `--version` (`OPTION_VERSION`).
    Version,
    /// Valid short option character from `short_options`.
    Short(char),
    /// Unrecognized, ambiguous, or malformed option (`'?'`).
    Unknown,
}

/// Long-option table entry matching `struct bsdunzip_option` in
/// `unzip/cmdline.c`.
#[derive(Debug, Clone, Copy)]
struct LongOption {
    name: &'static str,
    required: bool,
    equivalent: BsdUnzipOption,
}

/// Long options accepted by `bsdunzip` (kept sorted, matching
/// `bsdunzip_longopts` in `unzip/cmdline.c`).
const LONG_OPTIONS: &[LongOption] = &[LongOption {
    name: "version",
    required: false,
    equivalent: BsdUnzipOption::Version,
}];

/// Look up a short-option byte in `short_options = "aCcd:fI:jLlnO:opP:qtuvx:y"`.
///
/// Returns `Some(required_arg)` for recognized short options and `None`
/// otherwise.
fn lookup_short_option(opt: u8) -> Option<bool> {
    match opt {
        b'a' | b'C' | b'c' | b'f' | b'j' | b'L' | b'l' | b'n' | b'o' | b'p' | b'q' | b't'
        | b'u' | b'v' | b'y' => Some(false),
        b'd' | b'I' | b'O' | b'P' | b'x' => Some(true),
        _ => None,
    }
}

#[cfg(unix)]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(s.as_bytes())
}

#[cfg(not(unix))]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    match s.to_string_lossy() {
        Cow::Borrowed(v) => Cow::Borrowed(v.as_bytes()),
        Cow::Owned(v) => Cow::Owned(v.into_bytes()),
    }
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

/// Internal state machine for [`BsdUnzipGetopt`], mirroring
/// `enum { state_start = 0, state_next_word, state_short, state_long }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetoptState {
    Start,
    NextWord,
    Short,
    Long,
}

/// Incremental command-line option parser mirroring `struct bsdunzip`,
/// `bsdunzip_optind`, and `bsdunzip_getopt()` from `unzip/bsdunzip.h` and
/// `unzip/cmdline.c`.
#[derive(Debug)]
pub struct BsdUnzipGetopt<'a> {
    state: GetoptState,
    args: &'a [OsString],
    pos: usize,
    optind: usize,
    word: Vec<u8>,
    word_pos: usize,
    argument: Option<OsString>,
    long_options: &'static [LongOption],
}

impl<'a> BsdUnzipGetopt<'a> {
    /// Create a new parser over `args` (where `args[0]` is the program name,
    /// matching C `argc`/`argv` passed to `bsdunzip_getopt`).
    pub fn new(args: &'a [OsString]) -> Self {
        Self::with_long_options(args, LONG_OPTIONS)
    }

    fn with_long_options(args: &'a [OsString], long_options: &'static [LongOption]) -> Self {
        Self {
            state: GetoptState::Start,
            args,
            pos: 0,
            optind: 1,
            word: Vec::new(),
            word_pos: 0,
            argument: None,
            long_options,
        }
    }

    /// Return the current option index (`bsdunzip_optind`), pointing to the
    /// next unconsumed entry in `args`.
    pub fn optind(&self) -> usize {
        self.optind
    }

    /// Return the argument attached to the most recently returned option
    /// (`bsdunzip->argument`), if any.
    #[allow(dead_code)]
    pub fn argument(&self) -> Option<&OsStr> {
        self.argument.as_deref()
    }

    /// Take the owned argument attached to the most recently returned option.
    pub fn take_argument(&mut self) -> Option<OsString> {
        self.argument.take()
    }

    /// Parse the next option, writing any diagnostic warnings via `lafe_warnc`
    /// to `stderr`.
    #[allow(dead_code)]
    pub fn next_option(&mut self) -> Option<BsdUnzipOption> {
        let mut stderr = io::stderr().lock();
        self.next_option_with_writer(&mut stderr)
    }

    /// Parse the next option, writing any diagnostic warnings to `warn_out`.
    pub fn next_option_with_writer<W: Write>(
        &mut self,
        warn_out: &mut W,
    ) -> Option<BsdUnzipOption> {
        loop {
            self.argument = None;

            // First time through, skip program name (`argv[0]`).
            if self.state == GetoptState::Start {
                if self.args.len() <= 1 {
                    self.pos = self.args.len();
                    return None;
                }
                self.pos = 1;
                self.state = GetoptState::NextWord;
            }

            // Examine the next word in argv.
            if self.state == GetoptState::NextWord {
                if self.pos >= self.args.len() {
                    return None;
                }
                let word_bytes = os_str_to_bytes(&self.args[self.pos]);
                // Doesn't start with '-', so no more options.
                if !word_bytes.starts_with(b"-") {
                    return None;
                }
                // A lone "-" is the archive name (stdin), not an option.
                if word_bytes.as_ref() == b"-" {
                    return None;
                }
                // "--" marks end of options; consume it and return.
                if word_bytes.as_ref() == b"--" {
                    self.pos += 1;
                    self.optind += 1;
                    return None;
                }

                // Consume next word for option parsing.
                self.pos += 1;
                self.optind += 1;
                if word_bytes.starts_with(b"--") {
                    self.state = GetoptState::Long;
                    self.word = word_bytes[2..].to_vec();
                    self.word_pos = 0;
                } else {
                    self.state = GetoptState::Short;
                    self.word = word_bytes[1..].to_vec();
                    self.word_pos = 0;
                }
            }

            // Parse a group of POSIX-style single-character options.
            if self.state == GetoptState::Short {
                if self.word_pos >= self.word.len() {
                    self.state = GetoptState::NextWord;
                    continue;
                }
                let opt = self.word[self.word_pos];
                self.word_pos += 1;

                let Some(required) = lookup_short_option(opt) else {
                    return Some(BsdUnzipOption::Unknown);
                };

                if required {
                    if self.word_pos < self.word.len() {
                        // Run-in argument: remainder of current word.
                        self.argument = Some(bytes_to_os_string(&self.word[self.word_pos..]));
                    } else {
                        // Pick up the next argv word.
                        if self.pos >= self.args.len() {
                            self.state = GetoptState::NextWord;
                            let _ = lafe_warnc_to(
                                warn_out,
                                0,
                                format_args!("Option -{} requires an argument", opt as char),
                            );
                            return Some(BsdUnzipOption::Unknown);
                        }
                        self.argument = Some(self.args[self.pos].clone());
                        self.pos += 1;
                        self.optind += 1;
                    }
                    self.state = GetoptState::NextWord;
                }

                return Some(BsdUnzipOption::Short(opt as char));
            }

            // Parse a long option (`--name` or `--name=arg`).
            if self.state == GetoptState::Long {
                self.state = GetoptState::NextWord;

                let (opt_name, eq_arg) = match self.word.iter().position(|&b| b == b'=') {
                    Some(eq_idx) => (
                        &self.word[..eq_idx],
                        Some(bytes_to_os_string(&self.word[eq_idx + 1..])),
                    ),
                    None => (self.word.as_slice(), None),
                };
                self.argument = eq_arg;

                let mut matched: Option<&LongOption> = None;
                let mut matched2: Option<&LongOption> = None;

                if let Some(&first_byte) = self.word.first() {
                    for candidate in self.long_options {
                        let cand_bytes = candidate.name.as_bytes();
                        if cand_bytes.first() != Some(&first_byte) {
                            continue;
                        }
                        if cand_bytes.starts_with(opt_name) {
                            matched2 = matched;
                            matched = Some(candidate);
                            if cand_bytes.len() == opt_name.len() {
                                matched2 = None;
                                break;
                            }
                        }
                    }
                }

                let word_display = String::from_utf8_lossy(&self.word);
                let Some(entry) = matched else {
                    let _ = lafe_warnc_to(
                        warn_out,
                        0,
                        format_args!("Option --{word_display} is not supported"),
                    );
                    return Some(BsdUnzipOption::Unknown);
                };

                if let Some(other) = matched2 {
                    let _ = lafe_warnc_to(
                        warn_out,
                        0,
                        format_args!(
                            "Ambiguous option --{word_display} (matches --{} and --{})",
                            entry.name, other.name
                        ),
                    );
                    return Some(BsdUnzipOption::Unknown);
                }

                if entry.required {
                    if self.argument.is_none() {
                        if self.pos >= self.args.len() {
                            let _ = lafe_warnc_to(
                                warn_out,
                                0,
                                format_args!("Option --{} requires an argument", entry.name),
                            );
                            return Some(BsdUnzipOption::Unknown);
                        }
                        self.argument = Some(self.args[self.pos].clone());
                        self.pos += 1;
                        self.optind += 1;
                    }
                } else if self.argument.is_some() {
                    let _ = lafe_warnc_to(
                        warn_out,
                        0,
                        format_args!("Option --{} does not allow an argument", entry.name),
                    );
                    return Some(BsdUnzipOption::Unknown);
                }

                return Some(entry.equivalent);
            }
        }
    }
}

/// Complete parsed command-line option and runtime state for `bsdunzip`,
/// mirroring the static option variables and pattern lists in `unzip/bsdunzip.c`.
#[derive(Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct BsdUnzipOptions {
    /// `-a`: convert DOS-style line endings in text files.
    pub a_opt: bool,
    /// `-C`: match filenames case-insensitively.
    pub c_upper_opt: bool,
    /// `-c`: extract files to stdout with informational output.
    pub c_opt: bool,
    /// `-d dir`: destination directory for extraction.
    pub d_arg: Option<OsString>,
    /// `-f`: freshen (update existing files only).
    pub f_opt: bool,
    /// `-O encoding` / `-I encoding`: filename character encoding (`hdrcharset`).
    pub o_encoding_arg: Option<String>,
    /// `-j`: junk paths (ignore stored directories).
    pub j_opt: bool,
    /// `-L`: convert extracted filenames to lowercase.
    pub l_upper_opt: bool,
    /// `-n`: never overwrite existing files.
    pub n_opt: bool,
    /// `-o`: always overwrite existing files (also implies `-q`).
    pub o_opt: bool,
    /// `-p`: extract files to stdout quietly.
    pub p_opt: bool,
    /// `-P password`: archive decryption passphrase (zeroized on drop).
    pub p_upper_arg: Option<Zeroizing<String>>,
    /// `-q`: quiet mode (suppresses normal output unless `unzip_debug` is set).
    pub q_opt: bool,
    /// `-t`: test archive integrity without extracting.
    pub t_opt: bool,
    /// `-u`: update existing files if newer, and create new files.
    pub u_opt: bool,
    /// Listing verbosity: `0` = none, `1` = short (`-l`), `2` = verbose (`-v`).
    pub v_opt: u8,
    /// `-y`: print 4-digit years in listings instead of 2-digit years.
    pub y_opt: bool,
    /// `-Z1` / `-Z -1`: zipinfo mode, list filenames only (one per line).
    pub z1_opt: bool,
    /// `--version`: print version information and exit.
    pub version_opt: bool,
    /// `-Z`: zipinfo emulation mode is active.
    pub zipinfo_mode: bool,
    /// `UNZIP_DEBUG` environment variable was set.
    pub unzip_debug: bool,
    /// Whether stdout is attached to a TTY.
    pub tty: bool,
    /// Archive path (or `"-"` to read from stdin).
    pub zipfile: OsString,
    /// Include filename/glob patterns.
    pub include: Vec<OsString>,
    /// Exclude filename/glob patterns (`-x`).
    pub exclude: Vec<OsString>,
}

/// Successful outcome of parsing `bsdunzip` command-line arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseResult {
    /// Proceed with archive operation using the parsed options.
    Run(BsdUnzipOptions),
    /// `--version` was requested before the zipfile argument.
    Version,
}

/// Failure outcome of parsing `bsdunzip` command-line arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Print [`USAGE_TEXT`] to stderr and exit with failure.
    Usage,
    /// `-Z` was given without any zipinfo sub-options.
    ZipinfoNeedsOptions,
    /// More than one of `-n`, `-o`, and `-u` was specified.
    ContradictoryOverwriteFlags,
}

impl BsdUnzipOptions {
    /// Return the column padding string for `-y` listings (`"  "` when `-y` is
    /// enabled, `""` otherwise), matching `y_str` in `unzip/bsdunzip.c`.
    #[allow(dead_code)]
    pub fn y_str(&self) -> &'static str {
        if self.y_opt {
            "  "
        } else {
            ""
        }
    }

    /// Return `true` if the archive should be read from standard input (`"-"`).
    #[allow(dead_code)]
    pub fn is_stdin(&self) -> bool {
        os_str_to_bytes(&self.zipfile).as_ref() == b"-"
    }

    /// Return the configured `-P` passphrase as `&str`, if provided.
    #[allow(dead_code)]
    pub fn passphrase(&self) -> Option<&str> {
        self.p_upper_arg.as_deref().map(String::as_str)
    }

    /// Parse full `bsdunzip` command-line arguments, writing getopt warnings
    /// to `stderr`.
    pub fn parse_args(
        args: &[OsString],
        tty: bool,
        unzip_debug: bool,
    ) -> Result<ParseResult, ParseError> {
        let mut stderr = io::stderr().lock();
        Self::parse_args_with_writer(args, tty, unzip_debug, &mut stderr)
    }

    /// Parse full `bsdunzip` command-line arguments, writing getopt warnings
    /// and `UNZIP_DEBUG` diagnostics to `warn_out`.
    ///
    /// Implements the two-pass scanning semantics of `main()`, `getopts()`,
    /// and `zipinfo_getopts()` from `unzip/bsdunzip.c`.
    pub fn parse_args_with_writer<W: Write>(
        args: &[OsString],
        tty: bool,
        unzip_debug: bool,
        warn_out: &mut W,
    ) -> Result<ParseResult, ParseError> {
        let mut opts = Self {
            tty,
            unzip_debug,
            ..Self::default()
        };

        if unzip_debug {
            for (i, arg) in args.iter().enumerate() {
                let sep = if i + 1 < args.len() { ' ' } else { '\n' };
                let _ = write!(warn_out, "{}{sep}", arg.to_string_lossy());
            }
            let _ = warn_out.flush();
        }

        let mut exclude_mode = false;

        // `-Z` (zipinfo mode) is only valid as the first option; the options
        // that follow it are parsed as zipinfo options only.
        let mut nopts = if args.len() > 1 && os_str_to_bytes(&args[1]).starts_with(b"-Z") {
            let arg1 = os_str_to_bytes(&args[1]);
            if arg1.as_ref() == b"-Z1" {
                opts.z1_opt = true;
            } else if arg1.as_ref() != b"-Z" {
                return Err(ParseError::Usage);
            }
            opts.zipinfo_mode = true;
            opts.parse_zipinfo_options(args, 2)?
        } else {
            opts.parse_options_pass(args, &mut exclude_mode, warn_out)?
        };

        if opts.version_opt {
            return Ok(ParseResult::Version);
        }

        if opts.zipinfo_mode && !opts.z1_opt {
            return Err(ParseError::ZipinfoNeedsOptions);
        }

        if nopts >= args.len() {
            return Err(ParseError::Usage);
        }

        opts.zipfile = args[nopts].clone();
        nopts += 1;

        exclude_mode = false;

        // Collect include patterns following the zipfile up to the first
        // option-like word starting with '-'.
        while nopts < args.len() && !os_str_to_bytes(&args[nopts]).starts_with(b"-") {
            opts.add_include(args[nopts].clone(), warn_out);
            nopts += 1;
        }

        if opts.zipinfo_mode {
            nopts = opts.parse_zipinfo_options(args, nopts)?;
        } else {
            // Re-scan options after the zipfile using `args[nopts - 1]` as
            // fake `argv[0]`, matching `nopts--; nopts += getopts(...)`.
            let pass_base = nopts - 1;
            nopts = pass_base
                + opts.parse_options_pass(&args[pass_base..], &mut exclude_mode, warn_out)?;

            // Info-ZIP compatibility: non-option arguments immediately
            // following `-x` after the zipfile belong to the exclude list.
            if exclude_mode {
                while nopts < args.len() && !os_str_to_bytes(&args[nopts]).starts_with(b"-") {
                    opts.add_exclude(args[nopts].clone(), warn_out);
                    nopts += 1;
                }
                let pass_base = nopts - 1;
                nopts = pass_base
                    + opts.parse_options_pass(&args[pass_base..], &mut exclude_mode, warn_out)?;
            }
        }

        // Residual arguments after a `--` separator are include patterns.
        while nopts < args.len() {
            opts.add_include(args[nopts].clone(), warn_out);
            nopts += 1;
        }

        let overwrite_count =
            usize::from(opts.n_opt) + usize::from(opts.o_opt) + usize::from(opts.u_opt);
        if overwrite_count > 1 {
            return Err(ParseError::ContradictoryOverwriteFlags);
        }

        Ok(ParseResult::Run(opts))
    }

    fn add_include<W: Write>(&mut self, pattern: OsString, warn_out: &mut W) {
        if self.unzip_debug {
            let _ = writeln!(warn_out, "adding pattern '{}'", pattern.to_string_lossy());
            let _ = warn_out.flush();
        }
        self.include.push(pattern);
    }

    fn add_exclude<W: Write>(&mut self, pattern: OsString, warn_out: &mut W) {
        if self.unzip_debug {
            let _ = writeln!(warn_out, "adding pattern '{}'", pattern.to_string_lossy());
            let _ = warn_out.flush();
        }
        self.exclude.push(pattern);
    }

    /// Run a single `getopts()` pass over `slice` (where `slice[0]` is `argv[0]`).
    fn parse_options_pass<W: Write>(
        &mut self,
        slice: &[OsString],
        exclude_mode: &mut bool,
        warn_out: &mut W,
    ) -> Result<usize, ParseError> {
        let mut parser = BsdUnzipGetopt::new(slice);
        while let Some(opt) = parser.next_option_with_writer(warn_out) {
            *exclude_mode = false;
            match opt {
                BsdUnzipOption::Short('a') => self.a_opt = true,
                BsdUnzipOption::Short('C') => self.c_upper_opt = true,
                BsdUnzipOption::Short('c') => self.c_opt = true,
                BsdUnzipOption::Short('d') => self.d_arg = parser.take_argument(),
                BsdUnzipOption::Short('f') => self.f_opt = true,
                BsdUnzipOption::Short('I') | BsdUnzipOption::Short('O') => {
                    self.o_encoding_arg = parser
                        .take_argument()
                        .map(|s| s.to_string_lossy().into_owned());
                }
                BsdUnzipOption::Short('j') => self.j_opt = true,
                BsdUnzipOption::Short('L') => self.l_upper_opt = true,
                BsdUnzipOption::Short('l') => {
                    if self.v_opt == 0 {
                        self.v_opt = 1;
                    }
                }
                BsdUnzipOption::Short('n') => self.n_opt = true,
                BsdUnzipOption::Short('o') => {
                    self.o_opt = true;
                    self.q_opt = true;
                }
                BsdUnzipOption::Short('p') => self.p_opt = true,
                BsdUnzipOption::Short('P') => {
                    self.p_upper_arg = parser
                        .take_argument()
                        .map(|s| Zeroizing::new(s.to_string_lossy().into_owned()));
                }
                BsdUnzipOption::Short('q') => self.q_opt = true,
                BsdUnzipOption::Short('t') => self.t_opt = true,
                BsdUnzipOption::Short('u') => self.u_opt = true,
                BsdUnzipOption::Short('v') => self.v_opt = 2,
                BsdUnzipOption::Short('x') => {
                    if let Some(arg) = parser.take_argument() {
                        self.add_exclude(arg, warn_out);
                    }
                    *exclude_mode = true;
                }
                BsdUnzipOption::Short('y') => self.y_opt = true,
                BsdUnzipOption::Version => self.version_opt = true,
                BsdUnzipOption::None => break,
                BsdUnzipOption::Short(_) | BsdUnzipOption::Unknown => {
                    return Err(ParseError::Usage);
                }
            }
        }
        Ok(parser.optind())
    }

    /// Parse zipinfo-mode options starting at `args[start]`, matching
    /// `zipinfo_getopts()` in `unzip/bsdunzip.c`.
    fn parse_zipinfo_options(
        &mut self,
        args: &[OsString],
        mut idx: usize,
    ) -> Result<usize, ParseError> {
        while idx < args.len() {
            let word = os_str_to_bytes(&args[idx]);
            if !word.starts_with(b"-") || word.len() == 1 {
                break;
            }
            if word.as_ref() == b"--" {
                return Ok(idx + 1);
            }
            for &b in &word[1..] {
                if b == b'1' {
                    self.z1_opt = true;
                } else {
                    return Err(ParseError::Usage);
                }
            }
            idx += 1;
        }
        Ok(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static PROGNAME_LOCK: Mutex<()> = Mutex::new(());

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    fn set_test_progname() {
        libarchive_cli::fe::lafe_setprogname(Some("bsdunzip"), "bsdunzip");
    }

    #[test]
    fn getopt_parses_all_short_flags_and_clusters() {
        let args = argv(&["bsdunzip", "-aCcfjLlnopqtuvy", "archive.zip"]);
        let mut parser = BsdUnzipGetopt::new(&args);
        let mut warn = Vec::new();
        let mut seen = Vec::new();

        while let Some(opt) = parser.next_option_with_writer(&mut warn) {
            seen.push(opt);
            assert!(parser.argument().is_none());
        }

        let expected: Vec<BsdUnzipOption> = "aCcfjLlnopqtuvy"
            .chars()
            .map(BsdUnzipOption::Short)
            .collect();
        assert_eq!(seen, expected);
        assert_eq!(parser.optind(), 2);
        assert!(warn.is_empty());
    }

    #[test]
    fn getopt_parses_short_options_with_run_in_and_separate_arguments() {
        let args = argv(&[
            "bsdunzip",
            "-d/tmp/out",
            "-I",
            "CP437",
            "-OUTF-8",
            "-P",
            "s3cr3t",
            "-qx*.log",
            "file.zip",
        ]);
        let mut parser = BsdUnzipGetopt::new(&args);
        let mut warn = Vec::new();
        let mut parsed = Vec::new();

        while let Some(opt) = parser.next_option_with_writer(&mut warn) {
            parsed.push((opt, parser.argument().map(OsStr::to_os_string)));
        }

        assert_eq!(
            parsed,
            vec![
                (BsdUnzipOption::Short('d'), Some(OsString::from("/tmp/out"))),
                (BsdUnzipOption::Short('I'), Some(OsString::from("CP437"))),
                (BsdUnzipOption::Short('O'), Some(OsString::from("UTF-8"))),
                (BsdUnzipOption::Short('P'), Some(OsString::from("s3cr3t"))),
                (BsdUnzipOption::Short('q'), None),
                (BsdUnzipOption::Short('x'), Some(OsString::from("*.log"))),
            ]
        );
        assert_eq!(parser.optind(), 8);
        assert!(warn.is_empty());
    }

    #[test]
    fn getopt_reports_missing_short_option_argument() {
        let _lock = PROGNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_test_progname();

        for flag in ['d', 'I', 'O', 'P', 'x'] {
            let opt_str = format!("-{flag}");
            let args = argv(&["bsdunzip", &opt_str]);
            let mut parser = BsdUnzipGetopt::new(&args);
            let mut warn = Vec::new();

            assert_eq!(
                parser.next_option_with_writer(&mut warn),
                Some(BsdUnzipOption::Unknown)
            );
            assert_eq!(
                String::from_utf8(warn).unwrap(),
                format!("bsdunzip: Option -{flag} requires an argument\n")
            );
            // Subsequent call terminates cleanly.
            assert_eq!(parser.next_option_with_writer(&mut Vec::new()), None);
        }
    }

    #[test]
    fn getopt_rejects_unknown_short_options_including_colon() {
        for bad in ["-z", "-Z", "-:", "-?"] {
            let args = argv(&["bsdunzip", bad]);
            let mut parser = BsdUnzipGetopt::new(&args);
            let mut warn = Vec::new();
            assert_eq!(
                parser.next_option_with_writer(&mut warn),
                Some(BsdUnzipOption::Unknown)
            );
            assert!(warn.is_empty());
        }
    }

    #[test]
    fn getopt_handles_end_of_options_markers() {
        // Lone "-" is stdin, not consumed.
        let args_stdin = argv(&["bsdunzip", "-"]);
        let mut p1 = BsdUnzipGetopt::new(&args_stdin);
        assert_eq!(p1.next_option_with_writer(&mut Vec::new()), None);
        assert_eq!(p1.optind(), 1);

        // "--" is consumed and terminates options.
        let args_dd = argv(&["bsdunzip", "-q", "--", "-file.zip"]);
        let mut p2 = BsdUnzipGetopt::new(&args_dd);
        assert_eq!(
            p2.next_option_with_writer(&mut Vec::new()),
            Some(BsdUnzipOption::Short('q'))
        );
        assert_eq!(p2.next_option_with_writer(&mut Vec::new()), None);
        assert_eq!(p2.optind(), 3);

        // Empty or argv[0]-only inputs terminate cleanly.
        let empty: Vec<OsString> = Vec::new();
        let mut p3 = BsdUnzipGetopt::new(&empty);
        assert_eq!(p3.next_option_with_writer(&mut Vec::new()), None);

        let prog_only = argv(&["bsdunzip"]);
        let mut p4 = BsdUnzipGetopt::new(&prog_only);
        assert_eq!(p4.next_option_with_writer(&mut Vec::new()), None);
        assert_eq!(p4.optind(), 1);
    }

    #[test]
    fn getopt_handles_long_version_prefixes_and_errors() {
        let _lock = PROGNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_test_progname();

        for ok_opt in ["--version", "--ver", "--v"] {
            let args = argv(&["bsdunzip", ok_opt]);
            let mut parser = BsdUnzipGetopt::new(&args);
            let mut warn = Vec::new();
            assert_eq!(
                parser.next_option_with_writer(&mut warn),
                Some(BsdUnzipOption::Version)
            );
            assert!(parser.argument().is_none());
            assert!(warn.is_empty());
        }

        // Unsupported long options.
        for bad in ["--unknown", "--versions", "--=val"] {
            let args = argv(&["bsdunzip", bad]);
            let mut parser = BsdUnzipGetopt::new(&args);
            let mut warn = Vec::new();
            assert_eq!(
                parser.next_option_with_writer(&mut warn),
                Some(BsdUnzipOption::Unknown)
            );
            assert_eq!(
                String::from_utf8(warn).unwrap(),
                format!("bsdunzip: Option {bad} is not supported\n")
            );
        }

        // Forbidden argument on `--version`.
        for bad in ["--version=1", "--version=", "--ver=yes"] {
            let args = argv(&["bsdunzip", bad]);
            let mut parser = BsdUnzipGetopt::new(&args);
            let mut warn = Vec::new();
            assert_eq!(
                parser.next_option_with_writer(&mut warn),
                Some(BsdUnzipOption::Unknown)
            );
            assert_eq!(
                String::from_utf8(warn).unwrap(),
                "bsdunzip: Option --version does not allow an argument\n"
            );
        }
    }

    #[test]
    fn getopt_long_option_table_handles_ambiguity_and_required_arguments() {
        let _lock = PROGNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_test_progname();

        const TEST_LONG_OPTS: &[LongOption] = &[
            LongOption {
                name: "alpha",
                required: false,
                equivalent: BsdUnzipOption::Short('a'),
            },
            LongOption {
                name: "alphanumeric",
                required: true,
                equivalent: BsdUnzipOption::Short('d'),
            },
        ];

        // Ambiguous prefix `--alp` matches both.
        let args = argv(&["bsdunzip", "--alp"]);
        let mut p = BsdUnzipGetopt::with_long_options(&args, TEST_LONG_OPTS);
        let mut warn = Vec::new();
        assert_eq!(
            p.next_option_with_writer(&mut warn),
            Some(BsdUnzipOption::Unknown)
        );
        assert_eq!(
            String::from_utf8(warn).unwrap(),
            "bsdunzip: Ambiguous option --alp (matches --alphanumeric and --alpha)\n"
        );

        // Exact match `--alpha` disambiguates despite being a prefix of `--alphanumeric`.
        let args = argv(&["bsdunzip", "--alpha"]);
        let mut p = BsdUnzipGetopt::with_long_options(&args, TEST_LONG_OPTS);
        let mut warn = Vec::new();
        assert_eq!(
            p.next_option_with_writer(&mut warn),
            Some(BsdUnzipOption::Short('a'))
        );
        assert!(warn.is_empty());

        // Required argument via `=value`.
        let args = argv(&["bsdunzip", "--alphanum=xyz"]);
        let mut p = BsdUnzipGetopt::with_long_options(&args, TEST_LONG_OPTS);
        let mut warn = Vec::new();
        assert_eq!(
            p.next_option_with_writer(&mut warn),
            Some(BsdUnzipOption::Short('d'))
        );
        assert_eq!(p.argument(), Some(OsStr::new("xyz")));
        assert!(warn.is_empty());

        // Required argument from next word.
        let args = argv(&["bsdunzip", "--alphanum", "nextword"]);
        let mut p = BsdUnzipGetopt::with_long_options(&args, TEST_LONG_OPTS);
        let mut warn = Vec::new();
        assert_eq!(
            p.next_option_with_writer(&mut warn),
            Some(BsdUnzipOption::Short('d'))
        );
        assert_eq!(p.argument(), Some(OsStr::new("nextword")));
        assert_eq!(p.optind(), 3);
        assert!(warn.is_empty());

        // Missing required argument.
        let args = argv(&["bsdunzip", "--alphanum"]);
        let mut p = BsdUnzipGetopt::with_long_options(&args, TEST_LONG_OPTS);
        let mut warn = Vec::new();
        assert_eq!(
            p.next_option_with_writer(&mut warn),
            Some(BsdUnzipOption::Unknown)
        );
        assert_eq!(
            String::from_utf8(warn).unwrap(),
            "bsdunzip: Option --alphanumeric requires an argument\n"
        );
    }

    #[test]
    fn parse_args_version_and_missing_zipfile() {
        let mut warn = Vec::new();
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(
                &argv(&["bsdunzip", "--version"]),
                false,
                false,
                &mut warn
            ),
            Ok(ParseResult::Version)
        );
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(
                &argv(&["bsdunzip", "--ver"]),
                false,
                false,
                &mut warn
            ),
            Ok(ParseResult::Version)
        );
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(&argv(&["bsdunzip"]), false, false, &mut warn),
            Err(ParseError::Usage)
        );
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(
                &argv(&["bsdunzip", "-q"]),
                false,
                false,
                &mut warn
            ),
            Err(ParseError::Usage)
        );
    }

    #[test]
    fn parse_args_options_before_and_after_zipfile_and_exclude_mode() {
        let mut warn = Vec::new();
        let res = BsdUnzipOptions::parse_args_with_writer(
            &argv(&[
                "bsdunzip",
                "-aC",
                "-I",
                "CP437",
                "-P",
                "pw123",
                "-x",
                "pre.tmp",
                "archive.zip",
                "*.txt",
                "docs/*",
                "-x",
                "a.txt",
                "b.txt",
                "-d",
                "/tmp/dest",
                "-O",
                "UTF-8",
                "-jLy",
            ]),
            true,
            false,
            &mut warn,
        )
        .unwrap();

        let ParseResult::Run(opts) = res else {
            panic!("expected Run");
        };
        assert!(opts.a_opt);
        assert!(opts.c_upper_opt);
        assert!(!opts.c_opt);
        assert_eq!(opts.d_arg.as_deref(), Some(OsStr::new("/tmp/dest")));
        assert_eq!(opts.o_encoding_arg.as_deref(), Some("UTF-8"));
        assert_eq!(opts.passphrase(), Some("pw123"));
        assert!(opts.j_opt);
        assert!(opts.l_upper_opt);
        assert!(opts.y_opt);
        assert_eq!(opts.y_str(), "  ");
        assert!(opts.tty);
        assert!(!opts.unzip_debug);
        assert!(!opts.is_stdin());
        assert_eq!(opts.zipfile, OsString::from("archive.zip"));
        assert_eq!(opts.include, argv(&["*.txt", "docs/*"]));
        assert_eq!(opts.exclude, argv(&["pre.tmp", "a.txt", "b.txt"]));
        assert!(warn.is_empty());
    }

    #[test]
    fn parse_args_double_dash_caveat_and_stdin() {
        let mut warn = Vec::new();
        // From bsdunzip(1) CAVEATS:
        // bsdunzip -o -- -a.zip -- -b.jpg
        let ParseResult::Run(opts) = BsdUnzipOptions::parse_args_with_writer(
            &argv(&["bsdunzip", "-o", "--", "-a.zip", "--", "-b.jpg"]),
            false,
            false,
            &mut warn,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(opts.o_opt);
        assert!(opts.q_opt); // `-o` implies `-q` in upstream bsdunzip.c
        assert_eq!(opts.zipfile, OsString::from("-a.zip"));
        assert_eq!(opts.include, argv(&["-b.jpg"]));

        // Stdin archive `-` with post-archive option `-l`.
        let ParseResult::Run(stdin_opts) = BsdUnzipOptions::parse_args_with_writer(
            &argv(&["bsdunzip", "-", "-l"]),
            false,
            false,
            &mut warn,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(stdin_opts.is_stdin());
        assert_eq!(stdin_opts.v_opt, 1);
        assert_eq!(stdin_opts.y_str(), "");
    }

    #[test]
    fn parse_args_verbosity_precedence_and_overwrite_contradictions() {
        let mut warn = Vec::new();

        // `-l` sets v_opt=1, `-v` sets v_opt=2 regardless of order.
        for (flags, expected_v) in [
            (&["-l"][..], 1u8),
            (&["-v"][..], 2u8),
            (&["-l", "-v"][..], 2u8),
            (&["-v", "-l"][..], 2u8),
        ] {
            let mut full = vec!["bsdunzip"];
            full.extend_from_slice(flags);
            full.push("a.zip");
            let ParseResult::Run(opts) =
                BsdUnzipOptions::parse_args_with_writer(&argv(&full), false, false, &mut warn)
                    .unwrap()
            else {
                panic!("expected Run");
            };
            assert_eq!(opts.v_opt, expected_v, "flags: {flags:?}");
        }

        // Contradictory combinations of -n, -o, -u fail.
        for bad_flags in [
            &["-n", "-o"][..],
            &["-n", "-u"][..],
            &["-o", "-u"][..],
            &["-n", "-o", "-u"][..],
        ] {
            let mut full = vec!["bsdunzip"];
            full.extend_from_slice(bad_flags);
            full.push("a.zip");
            assert_eq!(
                BsdUnzipOptions::parse_args_with_writer(&argv(&full), false, false, &mut warn),
                Err(ParseError::ContradictoryOverwriteFlags),
                "flags: {bad_flags:?}"
            );
        }

        // Repeated identical overwrite flag and `-f` combinations are allowed.
        for ok_flags in [
            &["-o", "-o"][..],
            &["-n", "-n"][..],
            &["-u", "-u"][..],
            &["-f", "-o"][..],
            &["-f", "-u"][..],
            &["-f", "-n"][..],
        ] {
            let mut full = vec!["bsdunzip"];
            full.extend_from_slice(ok_flags);
            full.push("a.zip");
            assert!(
                BsdUnzipOptions::parse_args_with_writer(&argv(&full), false, false, &mut warn)
                    .is_ok(),
                "flags: {ok_flags:?}"
            );
        }
    }

    #[test]
    fn parse_args_zipinfo_mode_valid_and_invalid() {
        let mut warn = Vec::new();

        // `-Z1 archive.zip`
        let ParseResult::Run(opts) = BsdUnzipOptions::parse_args_with_writer(
            &argv(&["bsdunzip", "-Z1", "archive.zip", "dir/*"]),
            false,
            false,
            &mut warn,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(opts.zipinfo_mode);
        assert!(opts.z1_opt);
        assert_eq!(opts.zipfile, OsString::from("archive.zip"));
        assert_eq!(opts.include, argv(&["dir/*"]));

        // `-Z -1 -- -archive.zip -- -member`
        let ParseResult::Run(opts2) = BsdUnzipOptions::parse_args_with_writer(
            &argv(&[
                "bsdunzip",
                "-Z",
                "-1",
                "--",
                "-archive.zip",
                "--",
                "-member",
            ]),
            false,
            false,
            &mut warn,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(opts2.zipinfo_mode);
        assert!(opts2.z1_opt);
        assert_eq!(opts2.zipfile, OsString::from("-archive.zip"));
        assert_eq!(opts2.include, argv(&["-member"]));

        // `-Z` without `-1`
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(
                &argv(&["bsdunzip", "-Z", "archive.zip"]),
                false,
                false,
                &mut warn
            ),
            Err(ParseError::ZipinfoNeedsOptions)
        );
        assert_eq!(
            BsdUnzipOptions::parse_args_with_writer(
                &argv(&["bsdunzip", "-Z"]),
                false,
                false,
                &mut warn
            ),
            Err(ParseError::ZipinfoNeedsOptions)
        );

        // Invalid zipinfo options or missing zipfile.
        for bad in [
            &["bsdunzip", "-Z2", "archive.zip"][..],
            &["bsdunzip", "-Z", "-2", "archive.zip"][..],
            &["bsdunzip", "-Z1"][..],
            &["bsdunzip", "-l", "-Z1", "archive.zip"][..],
        ] {
            assert_eq!(
                BsdUnzipOptions::parse_args_with_writer(&argv(bad), false, false, &mut warn),
                Err(ParseError::Usage),
                "bad args: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_args_debug_output_logs_argv_and_patterns() {
        let mut warn = Vec::new();
        let ParseResult::Run(opts) = BsdUnzipOptions::parse_args_with_writer(
            &argv(&["bsdunzip", "a.zip", "inc*", "-x", "exc*"]),
            false,
            true,
            &mut warn,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(opts.unzip_debug);
        let log = String::from_utf8(warn).unwrap();
        assert!(log.contains("bsdunzip a.zip inc* -x exc*\n"));
        assert!(log.contains("adding pattern 'inc*'\n"));
        assert!(log.contains("adding pattern 'exc*'\n"));
    }

    #[cfg(unix)]
    #[test]
    fn getopt_preserves_non_utf8_unix_bytes_in_paths_and_arguments() {
        use std::os::unix::ffi::OsStringExt;

        let raw_dir = OsString::from_vec(b"/tmp/dir_\xff_out".to_vec());
        let raw_run_in = OsString::from_vec(b"-d/tmp/dir_\xfe_in".to_vec());
        let raw_zip = OsString::from_vec(b"arch_\x80.zip".to_vec());
        let raw_pat = OsString::from_vec(b"pat_\xfe*".to_vec());

        // Separate argument.
        let args_sep = vec![
            OsString::from("bsdunzip"),
            OsString::from("-d"),
            raw_dir.clone(),
            raw_zip.clone(),
            raw_pat.clone(),
        ];
        let ParseResult::Run(opts_sep) =
            BsdUnzipOptions::parse_args_with_writer(&args_sep, false, false, &mut Vec::new())
                .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(opts_sep.d_arg.as_ref(), Some(&raw_dir));
        assert_eq!(opts_sep.zipfile, raw_zip);
        assert_eq!(opts_sep.include, vec![raw_pat]);

        // Run-in argument.
        let args_runin = vec![OsString::from("bsdunzip"), raw_run_in, raw_zip];
        let ParseResult::Run(opts_runin) =
            BsdUnzipOptions::parse_args_with_writer(&args_runin, false, false, &mut Vec::new())
                .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(
            opts_runin.d_arg,
            Some(OsString::from_vec(b"/tmp/dir_\xfe_in".to_vec()))
        );
    }
}
