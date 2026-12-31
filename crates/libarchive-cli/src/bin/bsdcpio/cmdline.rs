//! Command-line option state, `cpio_getopt` parser, and `-R`/`--owner` parser.
//!
//! Mirrors `cpio/cpio.h` and `cpio/cmdline.c` from libarchive 3.8.12 in 100%
//! safe Rust (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;

use libarchive_cli::fe::{lafe_warnc, Zeroizing};
use libarchive_pure::compat::{ArchiveMatch, ExtractFlags};

/// Maximum username/groupname length passed to OS database lookups.
const MAX_OWNER_NAME_LEN: usize = 4_096;

/// Short options for `bsdcpio`, kept sorted to match `cpio/cmdline.c`.
///
/// A trailing `:` indicates that the preceding short option requires an
/// argument.
const SHORT_OPTIONS: &str = "067AaBC:cdE:F:f:H:hI:iJjLlmnO:opR:rtuVvW:yZz";

/// Parsed option token returned by [`Cpio::getopt`].
///
/// Combines single-character short options with the synthetic option codes
/// defined in `cpio/cpio.h` (`OPTION_*`) and [`CpioOption::Unknown`] (`'?'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioOption {
    /// A recognized short option byte (e.g. `b'i'`, `b'o'`, `b'p'`, `b'F'`).
    Short(u8),
    /// `--b64encode` (`OPTION_B64ENCODE`).
    B64Encode,
    /// `--grzip` (`OPTION_GRZIP`).
    Grzip,
    /// `--insecure` (`OPTION_INSECURE`).
    Insecure,
    /// `--lrzip` (`OPTION_LRZIP`).
    Lrzip,
    /// `--lz4` (`OPTION_LZ4`).
    Lz4,
    /// `--lzma` (`OPTION_LZMA`).
    Lzma,
    /// `--lzop` (`OPTION_LZOP`).
    Lzop,
    /// `--passphrase` (`OPTION_PASSPHRASE`).
    Passphrase,
    /// `--no-preserve-owner` (`OPTION_NO_PRESERVE_OWNER`).
    NoPreserveOwner,
    /// `--preserve-owner` (`OPTION_PRESERVE_OWNER`).
    PreserveOwner,
    /// `--quiet` (`OPTION_QUIET`).
    Quiet,
    /// `--uuencode` (`OPTION_UUENCODE`).
    Uuencode,
    /// `--version` (`OPTION_VERSION`).
    Version,
    /// `--zstd` (`OPTION_ZSTD`).
    Zstd,
    /// Unrecognized, ambiguous, or malformed option (mirrors `'?'`).
    Unknown,
}

/// Long option table entry matching `cpio_longopts[]` in `cpio/cmdline.c`.
#[derive(Debug, Clone, Copy)]
struct LongOpt {
    name: &'static str,
    required: bool,
    equivalent: CpioOption,
}

/// Long options for `bsdcpio`, kept in exact `cpio/cmdline.c` order so
/// ambiguous prefix diagnostics report the exact same pair of candidates.
const CPIO_LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "b64encode",
        required: false,
        equivalent: CpioOption::B64Encode,
    },
    LongOpt {
        name: "binary",
        required: false,
        equivalent: CpioOption::Short(b'7'),
    },
    LongOpt {
        name: "create",
        required: false,
        equivalent: CpioOption::Short(b'o'),
    },
    LongOpt {
        name: "dereference",
        required: false,
        equivalent: CpioOption::Short(b'L'),
    },
    LongOpt {
        name: "dot",
        required: false,
        equivalent: CpioOption::Short(b'V'),
    },
    LongOpt {
        name: "extract",
        required: false,
        equivalent: CpioOption::Short(b'i'),
    },
    LongOpt {
        name: "file",
        required: true,
        equivalent: CpioOption::Short(b'F'),
    },
    LongOpt {
        name: "format",
        required: true,
        equivalent: CpioOption::Short(b'H'),
    },
    LongOpt {
        name: "grzip",
        required: false,
        equivalent: CpioOption::Grzip,
    },
    LongOpt {
        name: "help",
        required: false,
        equivalent: CpioOption::Short(b'h'),
    },
    LongOpt {
        name: "insecure",
        required: false,
        equivalent: CpioOption::Insecure,
    },
    LongOpt {
        name: "link",
        required: false,
        equivalent: CpioOption::Short(b'l'),
    },
    LongOpt {
        name: "list",
        required: false,
        equivalent: CpioOption::Short(b't'),
    },
    LongOpt {
        name: "lrzip",
        required: false,
        equivalent: CpioOption::Lrzip,
    },
    LongOpt {
        name: "lz4",
        required: false,
        equivalent: CpioOption::Lz4,
    },
    LongOpt {
        name: "lzma",
        required: false,
        equivalent: CpioOption::Lzma,
    },
    LongOpt {
        name: "lzop",
        required: false,
        equivalent: CpioOption::Lzop,
    },
    LongOpt {
        name: "make-directories",
        required: false,
        equivalent: CpioOption::Short(b'd'),
    },
    LongOpt {
        name: "no-preserve-owner",
        required: false,
        equivalent: CpioOption::NoPreserveOwner,
    },
    LongOpt {
        name: "null",
        required: false,
        equivalent: CpioOption::Short(b'0'),
    },
    LongOpt {
        name: "numeric-uid-gid",
        required: false,
        equivalent: CpioOption::Short(b'n'),
    },
    LongOpt {
        name: "owner",
        required: true,
        equivalent: CpioOption::Short(b'R'),
    },
    LongOpt {
        name: "passphrase",
        required: true,
        equivalent: CpioOption::Passphrase,
    },
    LongOpt {
        name: "pass-through",
        required: false,
        equivalent: CpioOption::Short(b'p'),
    },
    LongOpt {
        name: "preserve-modification-time",
        required: false,
        equivalent: CpioOption::Short(b'm'),
    },
    LongOpt {
        name: "preserve-owner",
        required: false,
        equivalent: CpioOption::PreserveOwner,
    },
    LongOpt {
        name: "pwb",
        required: false,
        equivalent: CpioOption::Short(b'6'),
    },
    LongOpt {
        name: "quiet",
        required: false,
        equivalent: CpioOption::Quiet,
    },
    LongOpt {
        name: "unconditional",
        required: false,
        equivalent: CpioOption::Short(b'u'),
    },
    LongOpt {
        name: "uuencode",
        required: false,
        equivalent: CpioOption::Uuencode,
    },
    LongOpt {
        name: "verbose",
        required: false,
        equivalent: CpioOption::Short(b'v'),
    },
    LongOpt {
        name: "version",
        required: false,
        equivalent: CpioOption::Version,
    },
    LongOpt {
        name: "xz",
        required: false,
        equivalent: CpioOption::Short(b'J'),
    },
    LongOpt {
        name: "zstd",
        required: false,
        equivalent: CpioOption::Zstd,
    },
];

/// Operating mode selected by `-i`, `-o`, or `-p`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioMode {
    /// Copy-in (`-i` / `--extract`, or `-t` / `--list`).
    In,
    /// Copy-out (`-o` / `--create`).
    Out,
    /// Copy-pass (`-p` / `--pass-through`).
    Pass,
}

impl CpioMode {
    /// Return the single-letter flag character (`'i'`, `'o'`, or `'p'`).
    #[inline]
    pub const fn flag_char(self) -> char {
        match self {
            Self::In => 'i',
            Self::Out => 'o',
            Self::Pass => 'p',
        }
    }
}

/// Output compression filter selected in `-o` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioCompress {
    Grzip,
    Xz,
    Lrzip,
    Lz4,
    Lzma,
    Lzop,
    Zstd,
    Bzip2,
    Gzip,
    Compress,
}

/// Additional output encoding filter selected by `--b64encode` or `--uuencode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioAddFilter {
    B64Encode,
    Uuencode,
}

/// Internal parser state machine mirroring `cpio_getopt()` in `cpio/cmdline.c`.
#[derive(Debug, Clone)]
enum GetoptPhase {
    Start,
    NextWord,
    Short { word: Vec<u8>, pos: usize },
    Long { word: Vec<u8>, prefix: &'static str },
}

/// Re-entrant getopt cursor stored inside [`Cpio`].
#[derive(Debug, Clone)]
struct GetoptState {
    args: Vec<OsString>,
    index: usize,
    phase: GetoptPhase,
}

impl GetoptState {
    fn new(args: Vec<OsString>) -> Self {
        Self {
            args,
            index: 0,
            phase: GetoptPhase::Start,
        }
    }

    #[inline]
    fn remaining(&self) -> &[OsString] {
        &self.args[self.index..]
    }

    #[inline]
    fn pop_arg(&mut self) -> Option<OsString> {
        if self.index < self.args.len() {
            let arg = self.args[self.index].clone();
            self.index += 1;
            Some(arg)
        } else {
            None
        }
    }
}

/// Internal state for the `bsdcpio` program, mirroring `struct cpio` in
/// `cpio/cpio.h`.
#[allow(dead_code)]
#[derive(Debug)]
pub struct Cpio {
    // Option parsing
    pub argument: Option<OsString>,
    getopt: GetoptState,

    // Options
    pub add_filter: Option<CpioAddFilter>,
    pub filename: Option<OsString>,
    pub mode: Option<CpioMode>,
    pub compress: Option<CpioCompress>,
    pub format: Option<String>,
    pub bytes_per_block: usize,
    pub verbose: u32,
    pub dot: u32,
    pub quiet: bool,
    pub extract_flags: ExtractFlags,
    pub option_append: bool,
    pub option_atime_restore: bool,
    pub option_follow_links: bool,
    pub option_link: bool,
    pub option_list: bool,
    pub option_null: bool,
    pub option_numeric_uid_gid: bool,
    pub option_pwb: bool,
    pub option_rename: bool,
    pub destdir: Option<OsString>,
    pub uid_override: Option<i64>,
    pub uname_override: Option<String>,
    pub gid_override: Option<i64>,
    pub gname_override: Option<String>,
    pub day_first: bool,
    pub passphrase: Option<Zeroizing<String>>,

    // Miscellaneous state information
    pub return_value: i32,
    pub matching: ArchiveMatch,
}

impl Cpio {
    /// Construct a fresh [`Cpio`] initialized with `bsdcpio` defaults matching
    /// `main()` in `cpio/cpio.c`.
    ///
    /// `args` should include `argv[0]` (the program name) as its first element,
    /// matching `argc`/`argv` in C.
    pub fn new<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        #[cfg(unix)]
        let is_root = rustix::process::geteuid().is_root();
        #[cfg(not(unix))]
        let is_root = false;
        Self::with_root_flag(args, is_root)
    }

    /// Construct a fresh [`Cpio`] with an explicit `is_root` flag (primarily
    /// for deterministic unit testing of default `ARCHIVE_EXTRACT_OWNER`).
    pub fn with_root_flag<I, S>(args: I, is_root: bool) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let mut extract_flags = ExtractFlags::NO_AUTODIR
            | ExtractFlags::NO_OVERWRITE_NEWER
            | ExtractFlags::SECURE_SYMLINKS
            | ExtractFlags::SECURE_NODOTDOT
            | ExtractFlags::SECURE_NOABSOLUTEPATHS
            | ExtractFlags::PERM
            | ExtractFlags::FFLAGS
            | ExtractFlags::ACL;
        if is_root {
            extract_flags.insert(ExtractFlags::OWNER);
        }

        Self {
            argument: None,
            getopt: GetoptState::new(args.into_iter().map(Into::into).collect()),
            add_filter: None,
            filename: None,
            mode: None,
            compress: None,
            format: None,
            bytes_per_block: 512,
            verbose: 0,
            dot: 0,
            quiet: false,
            extract_flags,
            option_append: false,
            option_atime_restore: false,
            option_follow_links: false,
            option_link: false,
            option_list: false,
            option_null: false,
            option_numeric_uid_gid: false,
            option_pwb: false,
            option_rename: false,
            destdir: None,
            uid_override: None,
            uname_override: None,
            gid_override: None,
            gname_override: None,
            day_first: false,
            passphrase: None,
            return_value: 0,
            matching: ArchiveMatch::new(),
        }
    }

    /// Return the slice of remaining unparsed positional arguments (`argv`).
    #[inline]
    pub fn remaining_args(&self) -> &[OsString] {
        self.getopt.remaining()
    }

    /// Return the number of remaining unparsed positional arguments (`argc`).
    #[inline]
    #[allow(dead_code)]
    pub fn argc(&self) -> usize {
        self.getopt.remaining().len()
    }

    /// Consume and return the next positional argument, if any.
    #[inline]
    #[allow(dead_code)]
    pub fn pop_arg(&mut self) -> Option<OsString> {
        self.getopt.pop_arg()
    }

    /// Apply a parsed [`CpioOwner`] from `-R` / `--owner` onto this state,
    /// preserving any previously set fields not overridden by `owner`.
    pub fn apply_owner(&mut self, owner: CpioOwner) {
        if let Some(uid) = owner.uid {
            self.uid_override = Some(uid);
        }
        if let Some(uname) = owner.uname {
            self.uname_override = Some(uname);
        }
        if let Some(gid) = owner.gid {
            self.gid_override = Some(gid);
        }
        if let Some(gname) = owner.gname {
            self.gname_override = Some(gname);
        }
    }

    /// Parse the next command-line option, writing any diagnostics via
    /// [`lafe_warnc`].
    ///
    /// Returns `None` when option parsing is complete (`-1` in C), or
    /// `Some(CpioOption)` for each option (including [`CpioOption::Unknown`]
    /// on parse errors). Any option argument is stored in `self.argument`.
    pub fn getopt(&mut self) -> Option<CpioOption> {
        self.getopt_with_warn(|msg| lafe_warnc(0, msg))
    }

    /// Parse the next command-line option, routing warning diagnostics to
    /// `warn`.
    ///
    /// Mirrors `cpio_getopt(struct cpio *cpio)` in `cpio/cmdline.c`, including
    /// POSIX short-option clustering, run-in arguments, `--` termination,
    /// unambiguous long-option prefix matching, `--opt=arg`, and `-W long=arg`.
    pub fn getopt_with_warn<F>(&mut self, mut warn: F) -> Option<CpioOption>
    where
        F: FnMut(fmt::Arguments<'_>),
    {
        loop {
            self.argument = None;

            match std::mem::replace(&mut self.getopt.phase, GetoptPhase::NextWord) {
                GetoptPhase::Start => {
                    // First time through, skip argv[0] (program name).
                    if self.getopt.index < self.getopt.args.len() {
                        self.getopt.index += 1;
                    }
                    self.getopt.phase = GetoptPhase::NextWord;
                }
                GetoptPhase::NextWord => {
                    let next = self.getopt.args.get(self.getopt.index)?;
                    let bytes = os_str_to_bytes(next);
                    if bytes.first() != Some(&b'-') {
                        return None;
                    }
                    if bytes.as_ref() == b"--" {
                        self.getopt.index += 1;
                        return None;
                    }
                    let owned = bytes.to_vec();
                    self.getopt.index += 1;
                    if owned.get(1) == Some(&b'-') {
                        self.getopt.phase = GetoptPhase::Long {
                            word: owned[2..].to_vec(),
                            prefix: "--",
                        };
                    } else {
                        self.getopt.phase = GetoptPhase::Short {
                            word: owned[1..].to_vec(),
                            pos: 0,
                        };
                    }
                }
                GetoptPhase::Short { mut word, mut pos } => {
                    if pos >= word.len() {
                        self.getopt.phase = GetoptPhase::NextWord;
                        continue;
                    }
                    let opt = word[pos];
                    pos += 1;

                    let Some(required) = lookup_short_option(opt) else {
                        self.getopt.phase = GetoptPhase::Short { word, pos };
                        return Some(CpioOption::Unknown);
                    };

                    if !required {
                        self.getopt.phase = GetoptPhase::Short { word, pos };
                        return Some(CpioOption::Short(opt));
                    }

                    // Option requires an argument: either run-in or next argv word.
                    let arg_bytes: Vec<u8> = if pos < word.len() {
                        word.split_off(pos)
                    } else if let Some(next_arg) = self.getopt.pop_arg() {
                        os_str_to_bytes(&next_arg).to_vec()
                    } else {
                        warn(format_args!("Option -{} requires an argument", opt as char));
                        self.getopt.phase = GetoptPhase::Short { word, pos };
                        return Some(CpioOption::Unknown);
                    };

                    if opt == b'W' {
                        self.getopt.phase = GetoptPhase::Long {
                            word: arg_bytes,
                            prefix: "-W ",
                        };
                    } else {
                        self.getopt.phase = GetoptPhase::NextWord;
                        self.argument = Some(bytes_to_os_string(arg_bytes));
                        return Some(CpioOption::Short(opt));
                    }
                }
                GetoptPhase::Long { word, prefix } => {
                    self.getopt.phase = GetoptPhase::NextWord;

                    let (opt_name, inline_arg) = match word.iter().position(|&b| b == b'=') {
                        Some(eq_idx) => (&word[..eq_idx], Some(&word[eq_idx + 1..])),
                        None => (word.as_slice(), None),
                    };

                    let mut match1: Option<&LongOpt> = None;
                    let mut match2: Option<&LongOpt> = None;

                    if let Some(&first) = opt_name.first() {
                        for popt in CPIO_LONGOPTS {
                            let pname = popt.name.as_bytes();
                            if pname[0] != first {
                                continue;
                            }
                            if pname.starts_with(opt_name) {
                                match2 = match1;
                                match1 = Some(popt);
                                if pname.len() == opt_name.len() {
                                    match2 = None;
                                    break;
                                }
                            }
                        }
                    }

                    let Some(matched) = match1 else {
                        warn(format_args!(
                            "Option {prefix}{} is not supported",
                            String::from_utf8_lossy(&word)
                        ));
                        return Some(CpioOption::Unknown);
                    };

                    if let Some(other) = match2 {
                        warn(format_args!(
                            "Ambiguous option {prefix}{} (matches --{} and --{})",
                            String::from_utf8_lossy(&word),
                            matched.name,
                            other.name
                        ));
                        return Some(CpioOption::Unknown);
                    }

                    if matched.required {
                        if let Some(val) = inline_arg {
                            self.argument = Some(bytes_to_os_string(val.to_vec()));
                        } else if let Some(next_arg) = self.getopt.pop_arg() {
                            self.argument = Some(next_arg);
                        } else {
                            warn(format_args!(
                                "Option {prefix}{} requires an argument",
                                matched.name
                            ));
                            return Some(CpioOption::Unknown);
                        }
                    } else if inline_arg.is_some() {
                        warn(format_args!(
                            "Option {prefix}{} does not allow an argument",
                            matched.name
                        ));
                        return Some(CpioOption::Unknown);
                    }

                    return Some(matched.equivalent);
                }
            }
        }
    }
}

/// Look up `opt` in [`SHORT_OPTIONS`], returning `Some(requires_arg)` if valid.
fn lookup_short_option(opt: u8) -> Option<bool> {
    if opt == b':' {
        return None;
    }
    let bytes = SHORT_OPTIONS.as_bytes();
    let idx = bytes.iter().position(|&b| b == opt)?;
    let required = bytes.get(idx + 1) == Some(&b':');
    Some(required)
}

/// Parse the argument to `-C` (`bytes_per_block`), matching `cpio/cpio.c`.
///
/// Requires a strictly positive decimal integer fitting in `i32` (`1..=i32::MAX`).
pub fn parse_blocksize(arg: &str) -> Result<usize, String> {
    if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid blocksize: {arg}"));
    }
    let val: i64 = arg
        .parse()
        .map_err(|_| format!("Invalid blocksize: {arg}"))?;
    if val <= 0 || val > i64::from(i32::MAX) {
        return Err(format!("Invalid blocksize: {arg}"));
    }
    usize::try_from(val).map_err(|_| format!("Invalid blocksize: {arg}"))
}

// ---------------------------------------------------------------------------
// -R / --owner parser (owner_parse in cpio/cmdline.c)
// ---------------------------------------------------------------------------

/// Parsed owner/group specification returned by [`owner_parse`], mirroring
/// `struct cpio_owner` in `cpio/cpio.h`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpioOwner {
    /// Resolved numeric user ID, or `None` if user was not specified.
    pub uid: Option<i64>,
    /// Resolved numeric group ID, or `None` if group was not specified.
    pub gid: Option<i64>,
    /// Canonical username when resolved from the system user database.
    pub uname: Option<String>,
    /// Canonical group name when resolved from the system group database.
    pub gname: Option<String>,
}

/// User database record returned by a user lookup provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub uid: i64,
    pub gid: i64,
    pub name: String,
}

/// Group database record returned by a group lookup provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    pub gid: i64,
    pub name: String,
}

/// Look up a user by name in the system password database via `uzers`.
pub fn system_lookup_user(name: &str) -> Option<UserRecord> {
    if name.is_empty() || name.len() > MAX_OWNER_NAME_LEN || name.as_bytes().contains(&0) {
        return None;
    }
    let user = uzers::get_user_by_name(name)?;
    Some(UserRecord {
        uid: i64::from(user.uid()),
        gid: i64::from(user.primary_group_id()),
        name: user.name().to_string_lossy().into_owned(),
    })
}

/// Look up a group by name in the system group database via `uzers`.
pub fn system_lookup_group(name: &str) -> Option<GroupRecord> {
    if name.is_empty() || name.len() > MAX_OWNER_NAME_LEN || name.as_bytes().contains(&0) {
        return None;
    }
    let group = uzers::get_group_by_name(name)?;
    Some(GroupRecord {
        gid: i64::from(group.gid()),
        name: group.name().to_string_lossy().into_owned(),
    })
}

/// Parse an unsigned base-10 UID/GID in `0..=i32::MAX`, matching the numeric
/// fallback in `owner_parse()` (`strtoul` checked against `INT_MAX`).
fn parse_decimal_id(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: u64 = s.parse().ok()?;
    if val > i32::MAX as u64 {
        return None;
    }
    Some(val as i64)
}

/// Parse the argument to `-R` or `--owner` using the system user/group
/// databases (`uzers`).
///
/// Supported formats (a `.` may be used anywhere in place of `:`):
/// - `<username|uid>`: override user only
/// - `<username>:`: override user and set group to user's primary group
/// - `<uid>:`: override user only
/// - `<username|uid>:<groupname|gid>`: override both user and group
/// - `:<groupname|gid>`: override group only
/// - `:` or `.`: valid no-op (both user and group unset)
///
/// Names are looked up in the system database before falling back to base-10
/// numeric parsing.
pub fn owner_parse(spec: &str) -> Result<CpioOwner, String> {
    owner_parse_with(spec, system_lookup_user, system_lookup_group)
}

/// Parse an `-R` / `--owner` specification using caller-supplied user and
/// group lookup functions.
pub fn owner_parse_with<FU, FG>(
    spec: &str,
    lookup_user: FU,
    lookup_group: FG,
) -> Result<CpioOwner, String>
where
    FU: FnOnce(&str) -> Option<UserRecord>,
    FG: FnOnce(&str) -> Option<GroupRecord>,
{
    let mut owner = CpioOwner::default();

    if spec.is_empty() {
        return Err("Invalid empty user/group spec".to_owned());
    }

    // Split spec into [user][:.][group].
    let (user_part, has_sep, group_part) =
        if let Some(rest) = spec.strip_prefix(':').or_else(|| spec.strip_prefix('.')) {
            (None, true, rest)
        } else if let Some(sep_idx) = spec.find([':', '.']) {
            (Some(&spec[..sep_idx]), true, &spec[sep_idx + 1..])
        } else {
            (Some(spec), false, "")
        };

    if let Some(user) = user_part {
        if let Some(pw) = lookup_user(user) {
            owner.uid = Some(pw.uid);
            owner.uname = Some(pw.name);
            if has_sep {
                owner.gid = Some(pw.gid);
            }
        } else if let Some(uid) = parse_decimal_id(user) {
            owner.uid = Some(uid);
        } else {
            return Err(format!("Couldn't lookup user ``{user}''"));
        }
    }

    if !group_part.is_empty() {
        if let Some(gr) = lookup_group(group_part) {
            owner.gid = Some(gr.gid);
            owner.gname = Some(gr.name);
        } else if let Some(gid) = parse_decimal_id(group_part) {
            owner.gid = Some(gid);
        } else {
            return Err(format!("Couldn't lookup group ``{group_part}''"));
        }
    }

    Ok(owner)
}

// ---------------------------------------------------------------------------
// Portable OsStr <-> byte helpers (100% safe)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(s.as_bytes())
}

#[cfg(not(unix))]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    match s.to_string_lossy() {
        Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

#[cfg(unix)]
fn bytes_to_os_string(bytes: Vec<u8>) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes)
}

#[cfg(not(unix))]
fn bytes_to_os_string(bytes: Vec<u8>) -> OsString {
    OsString::from(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    type CollectedOpts = (Vec<(CpioOption, Option<String>)>, Vec<String>, Vec<String>);

    fn collect_opts(args: &[&str]) -> CollectedOpts {
        let mut cpio = Cpio::with_root_flag(args.iter().copied(), false);
        let mut opts = Vec::new();
        let mut warnings = Vec::new();
        while let Some(opt) = cpio.getopt_with_warn(|m| warnings.push(m.to_string())) {
            let arg = cpio
                .argument
                .as_ref()
                .map(|a| a.to_string_lossy().into_owned());
            opts.push((opt, arg));
        }
        let rest = cpio
            .remaining_args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        (opts, rest, warnings)
    }

    #[test]
    fn default_cpio_state_matches_cpio_c() {
        let non_root = Cpio::with_root_flag(["bsdcpio"], false);
        assert_eq!(non_root.bytes_per_block, 512);
        assert!(non_root.mode.is_none());
        assert!(non_root.filename.is_none());
        assert!(non_root.format.is_none());
        assert!(non_root.uid_override.is_none());
        assert!(non_root.gid_override.is_none());
        assert!(non_root.extract_flags.contains(ExtractFlags::NO_AUTODIR));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::NO_OVERWRITE_NEWER));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::SECURE_SYMLINKS));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::SECURE_NODOTDOT));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::SECURE_NOABSOLUTEPATHS));
        assert!(non_root.extract_flags.contains(ExtractFlags::PERM));
        assert!(non_root.extract_flags.contains(ExtractFlags::FFLAGS));
        assert!(non_root.extract_flags.contains(ExtractFlags::ACL));
        assert!(!non_root.extract_flags.contains(ExtractFlags::OWNER));

        let as_root = Cpio::with_root_flag(["bsdcpio"], true);
        assert!(as_root.extract_flags.contains(ExtractFlags::OWNER));
    }

    #[test]
    fn getopt_handles_empty_and_no_option_args() {
        let (opts, rest, warnings) = collect_opts(&[]);
        assert!(opts.is_empty());
        assert!(rest.is_empty());
        assert!(warnings.is_empty());

        let (opts, rest, warnings) = collect_opts(&["bsdcpio"]);
        assert!(opts.is_empty());
        assert!(rest.is_empty());
        assert!(warnings.is_empty());

        let (opts, rest, warnings) = collect_opts(&["bsdcpio", "dest", "-i"]);
        assert!(opts.is_empty());
        assert_eq!(rest, vec!["dest", "-i"]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn getopt_short_clusters_and_double_dash() {
        let (opts, rest, warnings) =
            collect_opts(&["bsdcpio", "-idmuv", "-F", "out.cpio", "--", "-pattern"]);
        assert!(warnings.is_empty());
        assert_eq!(
            opts,
            vec![
                (CpioOption::Short(b'i'), None),
                (CpioOption::Short(b'd'), None),
                (CpioOption::Short(b'm'), None),
                (CpioOption::Short(b'u'), None),
                (CpioOption::Short(b'v'), None),
                (CpioOption::Short(b'F'), Some("out.cpio".to_owned())),
            ]
        );
        assert_eq!(rest, vec!["-pattern"]);
    }

    #[test]
    fn getopt_run_in_short_arguments_and_bare_dash() {
        let (opts, rest, warnings) = collect_opts(&[
            "bsdcpio",
            "-oHnewc",
            "-",
            "-C4096",
            "-Rroot:wheel",
            "-Fout.cpio",
        ]);
        assert!(warnings.is_empty());
        assert_eq!(
            opts,
            vec![
                (CpioOption::Short(b'o'), None),
                (CpioOption::Short(b'H'), Some("newc".to_owned())),
                (CpioOption::Short(b'C'), Some("4096".to_owned())),
                (CpioOption::Short(b'R'), Some("root:wheel".to_owned())),
                (CpioOption::Short(b'F'), Some("out.cpio".to_owned())),
            ]
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn getopt_all_short_options_recognized() {
        let no_arg = b"067AaBcdhiJjLlmnoprtuVvyZz";
        for &ch in no_arg {
            let flag = format!("-{}", ch as char);
            let (opts, rest, warnings) = collect_opts(&["bsdcpio", &flag]);
            assert!(warnings.is_empty(), "flag {flag}: {warnings:?}");
            assert_eq!(opts, vec![(CpioOption::Short(ch), None)], "flag {flag}");
            assert!(rest.is_empty());
        }

        let with_arg = b"CEFfHIOR";
        for &ch in with_arg {
            let flag = format!("-{}", ch as char);
            let (opts, rest, warnings) = collect_opts(&["bsdcpio", &flag, "val"]);
            assert!(warnings.is_empty(), "flag {flag}: {warnings:?}");
            assert_eq!(
                opts,
                vec![(CpioOption::Short(ch), Some("val".to_owned()))],
                "flag {flag}"
            );
            assert!(rest.is_empty());

            // Missing argument emits warning and returns Unknown.
            let (opts, _, warnings) = collect_opts(&["bsdcpio", &flag]);
            assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
            assert_eq!(
                warnings,
                vec![format!("Option -{} requires an argument", ch as char)]
            );
        }
    }

    #[test]
    fn getopt_unknown_and_colon_short_options() {
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-x", "-:", "-?"]);
        assert!(warnings.is_empty());
        assert_eq!(
            opts,
            vec![
                (CpioOption::Unknown, None),
                (CpioOption::Unknown, None),
                (CpioOption::Unknown, None),
            ]
        );
    }

    #[test]
    fn getopt_all_long_options_and_prefixes() {
        let cases: &[(&str, Option<&str>, CpioOption)] = &[
            ("--b64encode", None, CpioOption::B64Encode),
            ("--binary", None, CpioOption::Short(b'7')),
            ("--create", None, CpioOption::Short(b'o')),
            ("--dereference", None, CpioOption::Short(b'L')),
            ("--dot", None, CpioOption::Short(b'V')),
            ("--extract", None, CpioOption::Short(b'i')),
            ("--file", Some("a.cpio"), CpioOption::Short(b'F')),
            ("--format", Some("ustar"), CpioOption::Short(b'H')),
            ("--grzip", None, CpioOption::Grzip),
            ("--help", None, CpioOption::Short(b'h')),
            ("--insecure", None, CpioOption::Insecure),
            ("--link", None, CpioOption::Short(b'l')),
            ("--list", None, CpioOption::Short(b't')),
            ("--lrzip", None, CpioOption::Lrzip),
            ("--lz4", None, CpioOption::Lz4),
            ("--lzma", None, CpioOption::Lzma),
            ("--lzop", None, CpioOption::Lzop),
            ("--make-directories", None, CpioOption::Short(b'd')),
            ("--no-preserve-owner", None, CpioOption::NoPreserveOwner),
            ("--null", None, CpioOption::Short(b'0')),
            ("--numeric-uid-gid", None, CpioOption::Short(b'n')),
            ("--owner", Some("1000:1000"), CpioOption::Short(b'R')),
            ("--passphrase", Some("secret"), CpioOption::Passphrase),
            ("--pass-through", None, CpioOption::Short(b'p')),
            (
                "--preserve-modification-time",
                None,
                CpioOption::Short(b'm'),
            ),
            ("--preserve-owner", None, CpioOption::PreserveOwner),
            ("--pwb", None, CpioOption::Short(b'6')),
            ("--quiet", None, CpioOption::Quiet),
            ("--unconditional", None, CpioOption::Short(b'u')),
            ("--uuencode", None, CpioOption::Uuencode),
            ("--verbose", None, CpioOption::Short(b'v')),
            ("--version", None, CpioOption::Version),
            ("--xz", None, CpioOption::Short(b'J')),
            ("--zstd", None, CpioOption::Zstd),
        ];

        for &(flag, arg, expected) in cases {
            let argv: Vec<&str> = match arg {
                Some(v) => vec!["bsdcpio", flag, v],
                None => vec!["bsdcpio", flag],
            };
            let (opts, rest, warnings) = collect_opts(&argv);
            assert!(warnings.is_empty(), "{flag}: {warnings:?}");
            assert_eq!(opts, vec![(expected, arg.map(ToOwned::to_owned))], "{flag}");
            assert!(rest.is_empty());
        }

        // Unambiguous prefixes and inline `=arg` (including empty value).
        let (opts, _, warnings) = collect_opts(&[
            "bsdcpio",
            "--form=odc",
            "--verb",
            "--vers",
            "--passp=pw",
            "--pass-",
            "--file=",
        ]);
        assert!(warnings.is_empty());
        assert_eq!(
            opts,
            vec![
                (CpioOption::Short(b'H'), Some("odc".to_owned())),
                (CpioOption::Short(b'v'), None),
                (CpioOption::Version, None),
                (CpioOption::Passphrase, Some("pw".to_owned())),
                (CpioOption::Short(b'p'), None),
                (CpioOption::Short(b'F'), Some(String::new())),
            ]
        );
    }

    #[test]
    fn getopt_long_option_errors_match_c_messages() {
        // Unsupported option
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "--bogus"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option --bogus is not supported"]);

        // Empty name with '='
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "--=foo"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option --=foo is not supported"]);

        // Ambiguous prefix
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "--ver"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(
            warnings,
            vec!["Ambiguous option --ver (matches --version and --verbose)"]
        );

        // Missing required argument
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "--format"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option --format requires an argument"]);

        // Forbidden argument on flag
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "--verbose=1"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(
            warnings,
            vec!["Option --verbose does not allow an argument"]
        );
    }

    #[test]
    fn getopt_dash_w_long_option_convention() {
        let (opts, rest, warnings) = collect_opts(&[
            "bsdcpio",
            "-W",
            "format=newc",
            "-Wfile=out.cpio",
            "-iW",
            "quiet",
            "-W",
            "owner",
            "100:200",
            "dest",
        ]);
        assert!(warnings.is_empty());
        assert_eq!(
            opts,
            vec![
                (CpioOption::Short(b'H'), Some("newc".to_owned())),
                (CpioOption::Short(b'F'), Some("out.cpio".to_owned())),
                (CpioOption::Short(b'i'), None),
                (CpioOption::Quiet, None),
                (CpioOption::Short(b'R'), Some("100:200".to_owned())),
            ]
        );
        assert_eq!(rest, vec!["dest"]);

        // -W error prefixes
        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-W"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option -W requires an argument"]);

        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-W", "ver"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(
            warnings,
            vec!["Ambiguous option -W ver (matches --version and --verbose)"]
        );

        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-W", "verbose=yes"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(
            warnings,
            vec!["Option -W verbose does not allow an argument"]
        );

        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-W", "format"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option -W format requires an argument"]);

        let (opts, _, warnings) = collect_opts(&["bsdcpio", "-W", "nope"]);
        assert_eq!(opts, vec![(CpioOption::Unknown, None)]);
        assert_eq!(warnings, vec!["Option -W nope is not supported"]);
    }

    #[test]
    fn parse_blocksize_valid_and_invalid() {
        assert_eq!(parse_blocksize("512"), Ok(512));
        assert_eq!(parse_blocksize("1"), Ok(1));
        assert_eq!(parse_blocksize("2147483647"), Ok(i32::MAX as usize));
        assert_eq!(parse_blocksize("0"), Err("Invalid blocksize: 0".to_owned()));
        assert_eq!(
            parse_blocksize("-10"),
            Err("Invalid blocksize: -10".to_owned())
        );
        assert_eq!(
            parse_blocksize("2147483648"),
            Err("Invalid blocksize: 2147483648".to_owned())
        );
        assert_eq!(parse_blocksize(""), Err("Invalid blocksize: ".to_owned()));
        assert_eq!(
            parse_blocksize("512k"),
            Err("Invalid blocksize: 512k".to_owned())
        );
    }

    fn mock_user(name: &str) -> Option<UserRecord> {
        match name {
            "root" => Some(UserRecord {
                uid: 0,
                gid: 0,
                name: "root".to_owned(),
            }),
            "alice" => Some(UserRecord {
                uid: 1001,
                gid: 100,
                name: "alice".to_owned(),
            }),
            "42" => Some(UserRecord {
                uid: 4242,
                gid: 4200,
                name: "42".to_owned(),
            }),
            _ => None,
        }
    }

    fn mock_group(name: &str) -> Option<GroupRecord> {
        match name {
            "wheel" => Some(GroupRecord {
                gid: 0,
                name: "wheel".to_owned(),
            }),
            "staff" => Some(GroupRecord {
                gid: 20,
                name: "staff".to_owned(),
            }),
            "99" => Some(GroupRecord {
                gid: 9999,
                name: "99".to_owned(),
            }),
            _ => None,
        }
    }

    #[test]
    fn owner_parse_with_named_and_numeric_variants() {
        // Empty spec is an error.
        assert_eq!(
            owner_parse_with("", mock_user, mock_group),
            Err("Invalid empty user/group spec".to_owned())
        );

        // Bare separator is a valid no-op matching C cpio.
        for bare in [":", "."] {
            assert_eq!(
                owner_parse_with(bare, mock_user, mock_group),
                Ok(CpioOwner::default())
            );
        }

        // <username> -> user only, gid remains None.
        assert_eq!(
            owner_parse_with("alice", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(1001),
                gid: None,
                uname: Some("alice".to_owned()),
                gname: None,
            })
        );

        // <username>: and <username>. -> user + user's primary gid, gname None.
        for spec in ["alice:", "alice."] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: Some(1001),
                    gid: Some(100),
                    uname: Some("alice".to_owned()),
                    gname: None,
                })
            );
        }

        // <username>:<groupname> and <username>.<groupname>.
        for spec in ["alice:staff", "alice.staff"] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: Some(1001),
                    gid: Some(20),
                    uname: Some("alice".to_owned()),
                    gname: Some("staff".to_owned()),
                })
            );
        }

        // :<groupname> and .<groupname>.
        for spec in [":wheel", ".wheel"] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: None,
                    gid: Some(0),
                    uname: None,
                    gname: Some("wheel".to_owned()),
                })
            );
        }

        // Numeric uid, numeric uid with trailing separator (gid stays None),
        // numeric gid, numeric uid:gid.
        assert_eq!(
            owner_parse_with("111", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(111),
                gid: None,
                uname: None,
                gname: None,
            })
        );
        for spec in ["111:", "111."] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: Some(111),
                    gid: None,
                    uname: None,
                    gname: None,
                })
            );
        }
        for spec in [":222", ".222"] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: None,
                    gid: Some(222),
                    uname: None,
                    gname: None,
                })
            );
        }
        for spec in ["111:222", "111.222"] {
            assert_eq!(
                owner_parse_with(spec, mock_user, mock_group),
                Ok(CpioOwner {
                    uid: Some(111),
                    gid: Some(222),
                    uname: None,
                    gname: None,
                })
            );
        }

        // Mixed named + numeric.
        assert_eq!(
            owner_parse_with("alice:222", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(1001),
                gid: Some(222),
                uname: Some("alice".to_owned()),
                gname: None,
            })
        );
        assert_eq!(
            owner_parse_with("111:staff", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(111),
                gid: Some(20),
                uname: None,
                gname: Some("staff".to_owned()),
            })
        );

        // Database lookup takes precedence over numeric parsing.
        assert_eq!(
            owner_parse_with("42:99", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(4242),
                gid: Some(9999),
                uname: Some("42".to_owned()),
                gname: Some("99".to_owned()),
            })
        );

        // Boundary IDs: 0 and INT_MAX succeed; INT_MAX+1 and negative/alpha fail.
        assert_eq!(
            owner_parse_with("0:2147483647", mock_user, mock_group),
            Ok(CpioOwner {
                uid: Some(0),
                gid: Some(i64::from(i32::MAX)),
                uname: None,
                gname: None,
            })
        );
        assert_eq!(
            owner_parse_with("2147483648", mock_user, mock_group),
            Err("Couldn't lookup user ``2147483648''".to_owned())
        );
        assert_eq!(
            owner_parse_with("-1", mock_user, mock_group),
            Err("Couldn't lookup user ``-1''".to_owned())
        );
        assert_eq!(
            owner_parse_with("111a", mock_user, mock_group),
            Err("Couldn't lookup user ``111a''".to_owned())
        );
        assert_eq!(
            owner_parse_with("alice:badgroup", mock_user, mock_group),
            Err("Couldn't lookup group ``badgroup''".to_owned())
        );
        assert_eq!(
            owner_parse_with(":2147483648", mock_user, mock_group),
            Err("Couldn't lookup group ``2147483648''".to_owned())
        );
        assert_eq!(
            owner_parse_with(":111a", mock_user, mock_group),
            Err("Couldn't lookup group ``111a''".to_owned())
        );
    }

    #[test]
    fn owner_parse_system_roundtrip() {
        // Numeric-only specs work on every system without relying on fixed names.
        assert_eq!(
            owner_parse("12345:54321"),
            Ok(CpioOwner {
                uid: Some(12345),
                gid: Some(54321),
                uname: None,
                gname: None,
            })
        );

        // If the current process UID resolves to a system user, verify name lookup
        // and trailing-colon primary group resolution via `uzers`.
        let uid = uzers::get_current_uid();
        if let Some(user) = uzers::get_user_by_uid(uid) {
            if let Some(uname) = user.name().to_str() {
                if !uname.contains([':', '.']) {
                    let parsed = owner_parse(&format!("{uname}:")).expect("current user lookup");
                    assert_eq!(parsed.uid, Some(i64::from(user.uid())));
                    assert_eq!(parsed.gid, Some(i64::from(user.primary_group_id())));
                    assert_eq!(parsed.uname.as_deref(), Some(uname));
                    assert!(parsed.gname.is_none());
                }
            }
        }

        let gid = uzers::get_current_gid();
        if let Some(group) = uzers::get_group_by_gid(gid) {
            if let Some(gname) = group.name().to_str() {
                if !gname.contains([':', '.']) {
                    let parsed = owner_parse(&format!(":{gname}")).expect("current group lookup");
                    assert!(parsed.uid.is_none());
                    assert_eq!(parsed.gid, Some(i64::from(group.gid())));
                    assert_eq!(parsed.gname.as_deref(), Some(gname));
                }
            }
        }
    }
}
