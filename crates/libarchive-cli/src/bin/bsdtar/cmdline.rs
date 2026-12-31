//! Command-line option parser and validator for `bsdtar`.
//!
//! Mirrors `tar/cmdline.c` (including old-style bundled tar options, `-W` long
//! options, short option clustering, and unambiguous long-option prefix
//! matching) and the option-dispatch & mode-validation logic of `tar/bsdtar.c`.

use std::fmt;
use std::path::Path;

use libarchive_cli::fe::{lafe_setmode, lafe_warnc, Zeroizing};
use libarchive_pure::compat::{archive_parse_date, ExtractFlags, MatchFlags, ReadDiskFlags};

use crate::config::{
    Bsdtar, GetoptState, TarOption, OPTFLAG_ABSOLUTE_PATHS, OPTFLAG_ACLS, OPTFLAG_AUTO_COMPRESS,
    OPTFLAG_CHROOT, OPTFLAG_FAST_READ, OPTFLAG_FFLAGS, OPTFLAG_IGNORE_ZEROS, OPTFLAG_INTERACTIVE,
    OPTFLAG_MAC_METADATA, OPTFLAG_NO_ACLS, OPTFLAG_NO_FFLAGS, OPTFLAG_NO_MAC_METADATA,
    OPTFLAG_NO_OWNER, OPTFLAG_NO_READ_SPARSE, OPTFLAG_NO_SUBDIRS, OPTFLAG_NO_XATTRS, OPTFLAG_NULL,
    OPTFLAG_NUMERIC_OWNER, OPTFLAG_O, OPTFLAG_READ_SPARSE, OPTFLAG_STDOUT, OPTFLAG_TOTALS,
    OPTFLAG_UNLINK_FIRST, OPTFLAG_WARN_LINKS, OPTFLAG_XATTRS, PATH_STDIO, SECURITY_EXTRACT_FLAGS,
    VCS_FILES,
};
use crate::subst;
use crate::util;

/// Long option table entry matching `struct bsdtar_option` in `tar/cmdline.c`.
struct LongOption {
    name: &'static str,
    required: bool,
    equivalent: TarOption,
}

/// Complete long-option table matching `tar_longopts[]` in `tar/cmdline.c`.
const TAR_LONGOPTS: &[LongOption] = &[
    LongOption {
        name: "absolute-paths",
        required: false,
        equivalent: TarOption::Short('P'),
    },
    LongOption {
        name: "append",
        required: false,
        equivalent: TarOption::Short('r'),
    },
    LongOption {
        name: "acls",
        required: false,
        equivalent: TarOption::Acls,
    },
    LongOption {
        name: "auto-compress",
        required: false,
        equivalent: TarOption::Short('a'),
    },
    LongOption {
        name: "b64encode",
        required: false,
        equivalent: TarOption::B64Encode,
    },
    LongOption {
        name: "block-size",
        required: true,
        equivalent: TarOption::Short('b'),
    },
    LongOption {
        name: "blocking-factor",
        required: true,
        equivalent: TarOption::Short('b'),
    },
    LongOption {
        name: "bunzip2",
        required: false,
        equivalent: TarOption::Short('j'),
    },
    LongOption {
        name: "bzip",
        required: false,
        equivalent: TarOption::Short('j'),
    },
    LongOption {
        name: "bzip2",
        required: false,
        equivalent: TarOption::Short('j'),
    },
    LongOption {
        name: "cd",
        required: true,
        equivalent: TarOption::Short('C'),
    },
    LongOption {
        name: "check-links",
        required: false,
        equivalent: TarOption::CheckLinks,
    },
    LongOption {
        name: "chroot",
        required: false,
        equivalent: TarOption::Chroot,
    },
    LongOption {
        name: "clamp-mtime",
        required: false,
        equivalent: TarOption::ClampMtime,
    },
    LongOption {
        name: "clear-nochange-fflags",
        required: false,
        equivalent: TarOption::ClearNochangeFflags,
    },
    LongOption {
        name: "compress",
        required: false,
        equivalent: TarOption::Short('Z'),
    },
    LongOption {
        name: "confirmation",
        required: false,
        equivalent: TarOption::Short('w'),
    },
    LongOption {
        name: "create",
        required: false,
        equivalent: TarOption::Short('c'),
    },
    LongOption {
        name: "dereference",
        required: false,
        equivalent: TarOption::Short('L'),
    },
    LongOption {
        name: "directory",
        required: true,
        equivalent: TarOption::Short('C'),
    },
    LongOption {
        name: "disable-copyfile",
        required: false,
        equivalent: TarOption::NoMacMetadata,
    },
    LongOption {
        name: "exclude",
        required: true,
        equivalent: TarOption::Exclude,
    },
    LongOption {
        name: "exclude-from",
        required: true,
        equivalent: TarOption::Short('X'),
    },
    LongOption {
        name: "exclude-vcs",
        required: false,
        equivalent: TarOption::ExcludeVcs,
    },
    LongOption {
        name: "extract",
        required: false,
        equivalent: TarOption::Short('x'),
    },
    LongOption {
        name: "fast-read",
        required: false,
        equivalent: TarOption::Short('q'),
    },
    LongOption {
        name: "fflags",
        required: false,
        equivalent: TarOption::Fflags,
    },
    LongOption {
        name: "file",
        required: true,
        equivalent: TarOption::Short('f'),
    },
    LongOption {
        name: "files-from",
        required: true,
        equivalent: TarOption::Short('T'),
    },
    LongOption {
        name: "format",
        required: true,
        equivalent: TarOption::Format,
    },
    LongOption {
        name: "gid",
        required: true,
        equivalent: TarOption::Gid,
    },
    LongOption {
        name: "gname",
        required: true,
        equivalent: TarOption::Gname,
    },
    LongOption {
        name: "group",
        required: true,
        equivalent: TarOption::Group,
    },
    LongOption {
        name: "grzip",
        required: false,
        equivalent: TarOption::Grzip,
    },
    LongOption {
        name: "gunzip",
        required: false,
        equivalent: TarOption::Short('z'),
    },
    LongOption {
        name: "gzip",
        required: false,
        equivalent: TarOption::Short('z'),
    },
    LongOption {
        name: "help",
        required: false,
        equivalent: TarOption::Help,
    },
    LongOption {
        name: "hfsCompression",
        required: false,
        equivalent: TarOption::HfsCompression,
    },
    LongOption {
        name: "ignore-zeros",
        required: false,
        equivalent: TarOption::IgnoreZeros,
    },
    LongOption {
        name: "include",
        required: true,
        equivalent: TarOption::Include,
    },
    LongOption {
        name: "insecure",
        required: false,
        equivalent: TarOption::Short('P'),
    },
    LongOption {
        name: "interactive",
        required: false,
        equivalent: TarOption::Short('w'),
    },
    LongOption {
        name: "keep-newer-files",
        required: false,
        equivalent: TarOption::KeepNewerFiles,
    },
    LongOption {
        name: "keep-old-files",
        required: false,
        equivalent: TarOption::Short('k'),
    },
    LongOption {
        name: "list",
        required: false,
        equivalent: TarOption::Short('t'),
    },
    LongOption {
        name: "lrzip",
        required: false,
        equivalent: TarOption::Lrzip,
    },
    LongOption {
        name: "lz4",
        required: false,
        equivalent: TarOption::Lz4,
    },
    LongOption {
        name: "lzip",
        required: false,
        equivalent: TarOption::Lzip,
    },
    LongOption {
        name: "lzma",
        required: false,
        equivalent: TarOption::Lzma,
    },
    LongOption {
        name: "lzop",
        required: false,
        equivalent: TarOption::Lzop,
    },
    LongOption {
        name: "mac-metadata",
        required: false,
        equivalent: TarOption::MacMetadata,
    },
    LongOption {
        name: "mode",
        required: true,
        equivalent: TarOption::Mode,
    },
    LongOption {
        name: "modification-time",
        required: false,
        equivalent: TarOption::Short('m'),
    },
    LongOption {
        name: "mtime",
        required: true,
        equivalent: TarOption::Mtime,
    },
    LongOption {
        name: "newer",
        required: true,
        equivalent: TarOption::NewerCtime,
    },
    LongOption {
        name: "newer-ctime",
        required: true,
        equivalent: TarOption::NewerCtime,
    },
    LongOption {
        name: "newer-ctime-than",
        required: true,
        equivalent: TarOption::NewerCtimeThan,
    },
    LongOption {
        name: "newer-mtime",
        required: true,
        equivalent: TarOption::NewerMtime,
    },
    LongOption {
        name: "newer-mtime-than",
        required: true,
        equivalent: TarOption::NewerMtimeThan,
    },
    LongOption {
        name: "newer-than",
        required: true,
        equivalent: TarOption::NewerCtimeThan,
    },
    LongOption {
        name: "no-acls",
        required: false,
        equivalent: TarOption::NoAcls,
    },
    LongOption {
        name: "no-fflags",
        required: false,
        equivalent: TarOption::NoFflags,
    },
    LongOption {
        name: "no-mac-metadata",
        required: false,
        equivalent: TarOption::NoMacMetadata,
    },
    LongOption {
        name: "no-read-sparse",
        required: false,
        equivalent: TarOption::NoReadSparse,
    },
    LongOption {
        name: "no-recursion",
        required: false,
        equivalent: TarOption::Short('n'),
    },
    LongOption {
        name: "no-safe-writes",
        required: false,
        equivalent: TarOption::NoSafeWrites,
    },
    LongOption {
        name: "no-same-owner",
        required: false,
        equivalent: TarOption::NoSameOwner,
    },
    LongOption {
        name: "no-same-permissions",
        required: false,
        equivalent: TarOption::NoSamePermissions,
    },
    LongOption {
        name: "no-xattr",
        required: false,
        equivalent: TarOption::NoXattrs,
    },
    LongOption {
        name: "no-xattrs",
        required: false,
        equivalent: TarOption::NoXattrs,
    },
    LongOption {
        name: "nodump",
        required: false,
        equivalent: TarOption::Nodump,
    },
    LongOption {
        name: "nopreserveHFSCompression",
        required: false,
        equivalent: TarOption::NoPreserveHfsCompression,
    },
    LongOption {
        name: "norecurse",
        required: false,
        equivalent: TarOption::Short('n'),
    },
    LongOption {
        name: "null",
        required: false,
        equivalent: TarOption::Null,
    },
    LongOption {
        name: "numeric-owner",
        required: false,
        equivalent: TarOption::NumericOwner,
    },
    LongOption {
        name: "older",
        required: true,
        equivalent: TarOption::OlderCtime,
    },
    LongOption {
        name: "older-ctime",
        required: true,
        equivalent: TarOption::OlderCtime,
    },
    LongOption {
        name: "older-ctime-than",
        required: true,
        equivalent: TarOption::OlderCtimeThan,
    },
    LongOption {
        name: "older-mtime",
        required: true,
        equivalent: TarOption::OlderMtime,
    },
    LongOption {
        name: "older-mtime-than",
        required: true,
        equivalent: TarOption::OlderMtimeThan,
    },
    LongOption {
        name: "older-than",
        required: true,
        equivalent: TarOption::OlderCtimeThan,
    },
    LongOption {
        name: "one-file-system",
        required: false,
        equivalent: TarOption::OneFileSystem,
    },
    LongOption {
        name: "options",
        required: true,
        equivalent: TarOption::Options,
    },
    LongOption {
        name: "owner",
        required: true,
        equivalent: TarOption::Owner,
    },
    LongOption {
        name: "passphrase",
        required: true,
        equivalent: TarOption::Passphrase,
    },
    LongOption {
        name: "posix",
        required: false,
        equivalent: TarOption::Posix,
    },
    LongOption {
        name: "preserve-permissions",
        required: false,
        equivalent: TarOption::Short('p'),
    },
    LongOption {
        name: "read-full-blocks",
        required: false,
        equivalent: TarOption::Short('B'),
    },
    LongOption {
        name: "read-sparse",
        required: false,
        equivalent: TarOption::ReadSparse,
    },
    LongOption {
        name: "safe-writes",
        required: false,
        equivalent: TarOption::SafeWrites,
    },
    LongOption {
        name: "same-owner",
        required: false,
        equivalent: TarOption::SameOwner,
    },
    LongOption {
        name: "same-permissions",
        required: false,
        equivalent: TarOption::Short('p'),
    },
    LongOption {
        name: "strip-components",
        required: true,
        equivalent: TarOption::StripComponents,
    },
    LongOption {
        name: "to-stdout",
        required: false,
        equivalent: TarOption::Short('O'),
    },
    LongOption {
        name: "totals",
        required: false,
        equivalent: TarOption::Totals,
    },
    LongOption {
        name: "uid",
        required: true,
        equivalent: TarOption::Uid,
    },
    LongOption {
        name: "uname",
        required: true,
        equivalent: TarOption::Uname,
    },
    LongOption {
        name: "uncompress",
        required: false,
        equivalent: TarOption::Short('Z'),
    },
    LongOption {
        name: "unlink",
        required: false,
        equivalent: TarOption::Short('U'),
    },
    LongOption {
        name: "unlink-first",
        required: false,
        equivalent: TarOption::Short('U'),
    },
    LongOption {
        name: "update",
        required: false,
        equivalent: TarOption::Short('u'),
    },
    LongOption {
        name: "use-compress-program",
        required: true,
        equivalent: TarOption::UseCompressProgram,
    },
    LongOption {
        name: "uuencode",
        required: false,
        equivalent: TarOption::Uuencode,
    },
    LongOption {
        name: "verbose",
        required: false,
        equivalent: TarOption::Short('v'),
    },
    LongOption {
        name: "version",
        required: false,
        equivalent: TarOption::Version,
    },
    LongOption {
        name: "xattrs",
        required: false,
        equivalent: TarOption::Xattrs,
    },
    LongOption {
        name: "xz",
        required: false,
        equivalent: TarOption::Short('J'),
    },
    LongOption {
        name: "zstd",
        required: false,
        equivalent: TarOption::Zstd,
    },
];

/// Look up a short option character, returning `Some(requires_arg)` if valid.
///
/// Mirrors `short_options = "aBb:C:cf:HhI:JjkLlmnOoPpqrSs:T:tUuvW:wX:xyZz"` in
/// `tar/cmdline.c`.
fn lookup_short_option(ch: char) -> Option<bool> {
    match ch {
        'a' | 'B' | 'c' | 'H' | 'h' | 'J' | 'j' | 'k' | 'L' | 'l' | 'm' | 'n' | 'O' | 'o' | 'P'
        | 'p' | 'q' | 'r' | 'S' | 't' | 'U' | 'u' | 'v' | 'w' | 'x' | 'y' | 'Z' | 'z' => {
            Some(false)
        }
        'b' | 'C' | 'f' | 'I' | 's' | 'T' | 'W' | 'X' => Some(true),
        _ => None,
    }
}

/// Low-level option tokenizer mirroring `bsdtar_getopt()` in `tar/cmdline.c`.
///
/// Supports:
/// - Old-style tar bundled flags (`tar xbf 32 /dev/tape -P --format=pax`),
/// - POSIX short options (`-cf archive.tar`, `-farchive.tar`),
/// - GNU `-W longopt=arg` / `-W longopt arg`,
/// - Long options with unambiguous prefix matching (`--form=pax`),
/// - `--` end-of-options sentinel.
///
/// Returns `None` when no more options remain (leaving positional arguments at
/// `bsdtar.remaining_args()`), or `Some(TarOption)` (with `bsdtar.argument`
/// populated for options taking arguments).
pub fn bsdtar_getopt(bsdtar: &mut Bsdtar) -> Option<TarOption> {
    let mut long_prefix: &str;

    loop {
        long_prefix = "--";
        bsdtar.argument = None;

        // First call: skip argv[0] and select old-style vs new-style parsing.
        if bsdtar.getopt_state == GetoptState::Start {
            if bsdtar.arg_index < bsdtar.args.len() {
                bsdtar.arg_index += 1;
            }
            let first = bsdtar.args.get(bsdtar.arg_index)?;
            if first.starts_with('-') {
                bsdtar.getopt_state = GetoptState::NextWord;
            } else {
                bsdtar.getopt_state = GetoptState::OldTar;
                bsdtar.getopt_word = first.clone();
                bsdtar.getopt_pos = 0;
                bsdtar.arg_index += 1;
            }
        }

        // Old-style tar bundled option characters in the first argument.
        if bsdtar.getopt_state == GetoptState::OldTar {
            let rest = &bsdtar.getopt_word[bsdtar.getopt_pos..];
            if let Some(ch) = rest.chars().next() {
                bsdtar.getopt_pos += ch.len_utf8();
                let Some(required) = lookup_short_option(ch) else {
                    return Some(TarOption::Unknown);
                };
                if required {
                    let Some(arg) = bsdtar.args.get(bsdtar.arg_index) else {
                        lafe_warnc(0, format_args!("Option {ch} requires an argument"));
                        return Some(TarOption::Unknown);
                    };
                    bsdtar.argument = Some(arg.clone());
                    bsdtar.arg_index += 1;
                }
                return Some(TarOption::Short(ch));
            } else {
                // New-style options may follow old-style arguments.
                bsdtar.getopt_state = GetoptState::NextWord;
            }
        }

        // Inspect next word in argv.
        if bsdtar.getopt_state == GetoptState::NextWord {
            let next = bsdtar.args.get(bsdtar.arg_index)?;
            if !next.starts_with('-') {
                return None;
            }
            if next == "--" {
                bsdtar.arg_index += 1;
                return None;
            }
            let word = next.clone();
            bsdtar.arg_index += 1;
            if word.starts_with("--") {
                bsdtar.getopt_state = GetoptState::Long;
                bsdtar.getopt_word = word;
                bsdtar.getopt_pos = 2;
            } else {
                bsdtar.getopt_state = GetoptState::Short;
                bsdtar.getopt_word = word;
                bsdtar.getopt_pos = 1;
            }
        }

        // POSIX short option group.
        if bsdtar.getopt_state == GetoptState::Short {
            let rest = &bsdtar.getopt_word[bsdtar.getopt_pos..];
            let Some(ch) = rest.chars().next() else {
                bsdtar.getopt_state = GetoptState::NextWord;
                continue;
            };
            bsdtar.getopt_pos += ch.len_utf8();

            let Some(required) = lookup_short_option(ch) else {
                return Some(TarOption::Unknown);
            };

            if required {
                if bsdtar.getopt_pos >= bsdtar.getopt_word.len() {
                    let Some(arg) = bsdtar.args.get(bsdtar.arg_index) else {
                        lafe_warnc(0, format_args!("Option -{ch} requires an argument"));
                        return Some(TarOption::Unknown);
                    };
                    bsdtar.getopt_word = arg.clone();
                    bsdtar.getopt_pos = 0;
                    bsdtar.arg_index += 1;
                }

                if ch == 'W' {
                    bsdtar.getopt_state = GetoptState::Long;
                    long_prefix = "-W ";
                } else {
                    bsdtar.getopt_state = GetoptState::NextWord;
                    bsdtar.argument = Some(bsdtar.getopt_word[bsdtar.getopt_pos..].to_owned());
                    return Some(TarOption::Short(ch));
                }
            } else {
                return Some(TarOption::Short(ch));
            }
        }

        // Long option (either `--opt` or `-W opt`).
        if bsdtar.getopt_state == GetoptState::Long {
            bsdtar.getopt_state = GetoptState::NextWord;
            let raw_word = &bsdtar.getopt_word[bsdtar.getopt_pos..];

            let (opt_name, inline_arg) = match raw_word.find('=') {
                Some(eq_idx) => (&raw_word[..eq_idx], Some(&raw_word[eq_idx + 1..])),
                None => (raw_word, None),
            };
            if let Some(arg) = inline_arg {
                bsdtar.argument = Some(arg.to_owned());
            }

            let mut matched: Option<&LongOption> = None;
            let mut matched2: Option<&LongOption> = None;

            if let Some(first_byte) = opt_name.as_bytes().first().copied() {
                for entry in TAR_LONGOPTS {
                    if entry.name.as_bytes()[0] != first_byte {
                        continue;
                    }
                    if entry.name.starts_with(opt_name) {
                        matched2 = matched;
                        matched = Some(entry);
                        if entry.name.len() == opt_name.len() {
                            matched2 = None;
                            break;
                        }
                    }
                }
            }

            let Some(found) = matched else {
                lafe_warnc(
                    0,
                    format_args!("Option {long_prefix}{raw_word} is not supported"),
                );
                return Some(TarOption::Unknown);
            };
            if let Some(prev) = matched2 {
                lafe_warnc(
                    0,
                    format_args!(
                        "Ambiguous option {long_prefix}{raw_word} (matches --{} and --{})",
                        found.name, prev.name
                    ),
                );
                return Some(TarOption::Unknown);
            }

            if found.required {
                if bsdtar.argument.is_none() {
                    let Some(arg) = bsdtar.args.get(bsdtar.arg_index) else {
                        lafe_warnc(
                            0,
                            format_args!("Option {long_prefix}{} requires an argument", found.name),
                        );
                        return Some(TarOption::Unknown);
                    };
                    bsdtar.argument = Some(arg.clone());
                    bsdtar.arg_index += 1;
                }
            } else if bsdtar.argument.is_some() {
                lafe_warnc(
                    0,
                    format_args!(
                        "Option {long_prefix}{} does not allow an argument",
                        found.name
                    ),
                );
                return Some(TarOption::Unknown);
            }

            return Some(found.equivalent);
        }
    }
}

/// Result of full command-line parsing and option validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineOutcome {
    /// Proceed with the mode stored in `bsdtar.mode`.
    Run(char),
    /// `--help` or standalone `-h` requested.
    Help,
    /// `--version` requested.
    Version,
}

/// Fatal option-parsing or validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineError {
    /// Print short usage banner and exit 1 (invalid option / syntax).
    Usage,
    /// Emit `lafe_warnc(0, message)` and exit 1.
    Message(String),
}

impl fmt::Display for CmdlineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => f.write_str("usage error"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrimaryCompression {
    opt_display: &'static str,
    filter_name: &'static str,
}

fn parse_nonneg_i32(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let val: i64 = s.parse().ok()?;
    if (0..i64::from(i32::MAX)).contains(&val) {
        Some(val)
    } else {
        None
    }
}

fn set_mode(bsdtar: &mut Bsdtar, opt: char) -> Result<(), CmdlineError> {
    if let Some(prev) = bsdtar.mode {
        if prev != opt {
            return Err(CmdlineError::Message(format!(
                "Can't specify both -{opt} and -{prev}"
            )));
        }
    }
    bsdtar.mode = Some(opt);
    Ok(())
}

fn only_mode(bsdtar: &Bsdtar, opt: &str, valid_modes: &str) -> Result<(), CmdlineError> {
    let mode = bsdtar.mode.unwrap_or('\0');
    if !valid_modes.contains(mode) {
        return Err(CmdlineError::Message(format!(
            "Option {opt} is not permitted in mode -{mode}"
        )));
    }
    Ok(())
}

fn set_primary_compression(
    slot: &mut Option<PrimaryCompression>,
    opt_display: &'static str,
    filter_name: &'static str,
) -> Result<(), CmdlineError> {
    if let Some(prev) = *slot {
        return Err(CmdlineError::Message(format!(
            "Can't specify both {opt_display} and {}",
            prev.opt_display
        )));
    }
    *slot = Some(PrimaryCompression {
        opt_display,
        filter_name,
    });
    Ok(())
}

/// Parse and validate all command-line options from `args` (including `argv[0]`)
/// into `bsdtar`, mirroring `main()` in `tar/bsdtar.c`.
pub fn parse_args(bsdtar: &mut Bsdtar, args: Vec<String>) -> Result<CmdlineOutcome, CmdlineError> {
    bsdtar.args = args;
    bsdtar.arg_index = 0;
    bsdtar.getopt_state = GetoptState::Start;
    bsdtar.getopt_word.clear();
    bsdtar.getopt_pos = 0;
    bsdtar.argument = None;

    let mut compression: Option<PrimaryCompression> = None;
    let mut compression2: Option<&'static str> = None;
    let mut compress_program: Option<String> = None;
    let mut possible_help_request = false;

    while let Some(opt) = bsdtar_getopt(bsdtar) {
        let arg = bsdtar.argument.clone().unwrap_or_default();
        match opt {
            TarOption::Short('a') => {
                bsdtar.set_flag(OPTFLAG_AUTO_COMPRESS);
            }
            TarOption::Acls => {
                bsdtar.extract_flags |= ExtractFlags::ACL;
                bsdtar.readdisk_flags -= ReadDiskFlags::NO_ACL;
                bsdtar.set_flag(OPTFLAG_ACLS);
            }
            TarOption::Short('B') => {
                // --read-full-blocks: libarchive handles blocking transparently.
            }
            TarOption::Short('b') => {
                let parsed: Option<i64> = if arg.is_empty() {
                    None
                } else {
                    arg.parse::<i64>().ok().filter(|&v| (1..=8192).contains(&v))
                };
                let Some(blocks) = parsed else {
                    return Err(CmdlineError::Message(
                        "Invalid or out of range (1..8192) argument to -b".to_owned(),
                    ));
                };
                let bytes = (blocks as usize)
                    .checked_mul(512)
                    .ok_or_else(|| CmdlineError::Message("Block size overflow".to_owned()))?;
                bsdtar.bytes_per_block = bytes;
                bsdtar.bytes_in_last_block = Some(bytes);
            }
            TarOption::B64Encode => {
                if compression2.is_some() {
                    return Err(CmdlineError::Message(
                        "Can't specify both --uuencode and --b64encode".to_owned(),
                    ));
                }
                compression2 = Some("b64encode");
            }
            TarOption::Short('C') => {
                if arg.is_empty() {
                    return Err(CmdlineError::Message(
                        "Meaningless option: -C ''".to_owned(),
                    ));
                }
                util::set_chdir(bsdtar, &arg);
            }
            TarOption::Short('c') => set_mode(bsdtar, 'c')?,
            TarOption::CheckLinks => bsdtar.set_flag(OPTFLAG_WARN_LINKS),
            TarOption::Chroot => bsdtar.set_flag(OPTFLAG_CHROOT),
            TarOption::ClearNochangeFflags => {
                bsdtar.extract_flags |= ExtractFlags::CLEAR_NOCHANGE_FFLAGS;
            }
            TarOption::Exclude => {
                if bsdtar.matching.exclude_pattern(&arg).is_err() {
                    return Err(CmdlineError::Message(format!("Couldn't exclude {arg}")));
                }
            }
            TarOption::ExcludeVcs => {
                for &pattern in VCS_FILES {
                    if bsdtar.matching.exclude_pattern(pattern).is_err() {
                        return Err(CmdlineError::Message(format!("Couldn't exclude {pattern}")));
                    }
                }
            }
            TarOption::Fflags => {
                bsdtar.extract_flags |= ExtractFlags::FFLAGS;
                bsdtar.readdisk_flags -= ReadDiskFlags::NO_FFLAGS;
                bsdtar.set_flag(OPTFLAG_FFLAGS);
            }
            TarOption::Format => {
                bsdtar.cset.set_format(arg);
            }
            TarOption::Short('f') => {
                bsdtar.filename = Some(arg);
            }
            TarOption::Gid => {
                let Some(val) = parse_nonneg_i32(&arg) else {
                    return Err(CmdlineError::Message(
                        "Invalid argument to --gid".to_owned(),
                    ));
                };
                bsdtar.gid = Some(val);
            }
            TarOption::Gname => {
                bsdtar.gname = Some(arg);
            }
            TarOption::Group => {
                if let Some((name, id_str)) = arg.split_once(':') {
                    if id_str.is_empty() {
                        return Err(CmdlineError::Message(
                            "Invalid argument to --group (missing id after :)".to_owned(),
                        ));
                    }
                    let Some(val) = parse_nonneg_i32(id_str) else {
                        return Err(CmdlineError::Message(format!(
                            "Invalid argument to --group ({id_str} is not a number)"
                        )));
                    };
                    bsdtar.gid = Some(val);
                    bsdtar.gname = Some(name.to_owned());
                } else if let Some(val) = parse_nonneg_i32(&arg) {
                    bsdtar.gid = Some(val);
                    bsdtar.gname = Some(String::new());
                } else {
                    bsdtar.gname = Some(arg);
                }
            }
            TarOption::Grzip => set_primary_compression(&mut compression, "--grzip", "grzip")?,
            TarOption::Short('H') => {
                bsdtar.symlink_mode = Some('H');
            }
            TarOption::Short('h') => {
                bsdtar.symlink_mode = Some('L');
                possible_help_request = true;
            }
            TarOption::Help => return Ok(CmdlineOutcome::Help),
            TarOption::HfsCompression => {
                bsdtar.extract_flags |= ExtractFlags::HFS_COMPRESSION_FORCED;
            }
            TarOption::IgnoreZeros => bsdtar.set_flag(OPTFLAG_IGNORE_ZEROS),
            TarOption::Short('I') => {
                bsdtar.names_from_file = Some(arg);
            }
            TarOption::Include => {
                if bsdtar.matching.include_pattern(&arg).is_err() {
                    return Err(CmdlineError::Message(format!(
                        "Failed to add {arg} to inclusion list"
                    )));
                }
            }
            TarOption::Short('j') => set_primary_compression(&mut compression, "-j", "bzip2")?,
            TarOption::Short('J') => set_primary_compression(&mut compression, "-J", "xz")?,
            TarOption::Short('k') => {
                bsdtar.extract_flags |= ExtractFlags::NO_OVERWRITE;
            }
            TarOption::KeepNewerFiles => {
                bsdtar.extract_flags |= ExtractFlags::NO_OVERWRITE_NEWER;
            }
            TarOption::Short('L') => {
                bsdtar.symlink_mode = Some('L');
            }
            TarOption::Short('l') => {
                bsdtar.set_flag(OPTFLAG_WARN_LINKS);
            }
            TarOption::Lrzip => set_primary_compression(&mut compression, "--lrzip", "lrzip")?,
            TarOption::Lz4 => set_primary_compression(&mut compression, "--lz4", "lz4")?,
            TarOption::Lzip => set_primary_compression(&mut compression, "--lzip", "lzip")?,
            TarOption::Lzma => set_primary_compression(&mut compression, "--lzma", "lzma")?,
            TarOption::Lzop => set_primary_compression(&mut compression, "--lzop", "lzop")?,
            TarOption::Zstd => set_primary_compression(&mut compression, "--zstd", "zstd")?,
            TarOption::Short('m') => {
                bsdtar.extract_flags -= ExtractFlags::TIME;
            }
            TarOption::MacMetadata => {
                bsdtar.readdisk_flags |= ReadDiskFlags::MAC_COPYFILE;
                bsdtar.extract_flags |= ExtractFlags::MAC_METADATA;
                bsdtar.set_flag(OPTFLAG_MAC_METADATA);
            }
            TarOption::Mode => match lafe_setmode(&arg) {
                Ok(spec) => bsdtar.file_mode = Some(spec),
                Err(_) => {
                    return Err(CmdlineError::Message(format!("Invalid file mode: {arg}")));
                }
            },
            TarOption::Short('n') => {
                bsdtar.set_flag(OPTFLAG_NO_SUBDIRS);
            }
            TarOption::NewerCtime => {
                bsdtar
                    .matching
                    .include_date(MatchFlags::CTIME | MatchFlags::NEWER, &arg)
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::NewerCtimeThan => {
                bsdtar
                    .matching
                    .include_file_time(MatchFlags::CTIME | MatchFlags::NEWER, Path::new(&arg))
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::NewerMtime => {
                bsdtar
                    .matching
                    .include_date(MatchFlags::MTIME | MatchFlags::NEWER, &arg)
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::NewerMtimeThan => {
                bsdtar
                    .matching
                    .include_file_time(MatchFlags::MTIME | MatchFlags::NEWER, Path::new(&arg))
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::Nodump => {
                bsdtar.readdisk_flags |= ReadDiskFlags::HONOR_NODUMP;
            }
            TarOption::NoPreserveHfsCompression => {
                bsdtar.extract_flags |= ExtractFlags::NO_HFS_COMPRESSION;
            }
            TarOption::NoAcls => {
                bsdtar.extract_flags -= ExtractFlags::ACL;
                bsdtar.readdisk_flags |= ReadDiskFlags::NO_ACL;
                bsdtar.set_flag(OPTFLAG_NO_ACLS);
            }
            TarOption::NoFflags => {
                bsdtar.extract_flags -= ExtractFlags::FFLAGS;
                bsdtar.readdisk_flags |= ReadDiskFlags::NO_FFLAGS;
                bsdtar.set_flag(OPTFLAG_NO_FFLAGS);
            }
            TarOption::NoMacMetadata => {
                bsdtar.readdisk_flags -= ReadDiskFlags::MAC_COPYFILE;
                bsdtar.extract_flags -= ExtractFlags::MAC_METADATA;
                bsdtar.set_flag(OPTFLAG_NO_MAC_METADATA);
            }
            TarOption::NoReadSparse => {
                bsdtar.readdisk_flags |= ReadDiskFlags::NO_SPARSE;
                bsdtar.set_flag(OPTFLAG_NO_READ_SPARSE);
            }
            TarOption::NoSafeWrites => {
                bsdtar.extract_flags -= ExtractFlags::SAFE_WRITES;
            }
            TarOption::NoSameOwner => {
                bsdtar.extract_flags -= ExtractFlags::OWNER;
            }
            TarOption::NoSamePermissions => {
                bsdtar.extract_flags -= ExtractFlags::PERM
                    | ExtractFlags::ACL
                    | ExtractFlags::XATTR
                    | ExtractFlags::FFLAGS
                    | ExtractFlags::MAC_METADATA;
            }
            TarOption::NoXattrs => {
                bsdtar.extract_flags -= ExtractFlags::XATTR;
                bsdtar.readdisk_flags |= ReadDiskFlags::NO_XATTR;
                bsdtar.set_flag(OPTFLAG_NO_XATTRS);
            }
            TarOption::Null => bsdtar.set_flag(OPTFLAG_NULL),
            TarOption::NumericOwner => {
                bsdtar.uname = Some(String::new());
                bsdtar.gname = Some(String::new());
                bsdtar.set_flag(OPTFLAG_NUMERIC_OWNER);
            }
            TarOption::Short('O') => bsdtar.set_flag(OPTFLAG_STDOUT),
            TarOption::Short('o') => bsdtar.set_flag(OPTFLAG_O),
            TarOption::OlderCtime => {
                bsdtar
                    .matching
                    .include_date(MatchFlags::CTIME | MatchFlags::OLDER, &arg)
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::OlderCtimeThan => {
                bsdtar
                    .matching
                    .include_file_time(MatchFlags::CTIME | MatchFlags::OLDER, Path::new(&arg))
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::OlderMtime => {
                bsdtar
                    .matching
                    .include_date(MatchFlags::MTIME | MatchFlags::OLDER, &arg)
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::OlderMtimeThan => {
                bsdtar
                    .matching
                    .include_file_time(MatchFlags::MTIME | MatchFlags::OLDER, Path::new(&arg))
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::OneFileSystem => {
                bsdtar.readdisk_flags |= ReadDiskFlags::NO_TRAVERSE_MOUNTS;
            }
            TarOption::Options => {
                if let Some(prev) = bsdtar.option_options.as_deref() {
                    lafe_warnc(
                        0,
                        format_args!(
                            "Ignoring previous option '{prev}', separate multiple options with commas"
                        ),
                    );
                }
                bsdtar.option_options = Some(arg);
            }
            TarOption::Owner => {
                if let Some((name, id_str)) = arg.split_once(':') {
                    if id_str.is_empty() {
                        return Err(CmdlineError::Message(
                            "Invalid argument to --owner (missing id after :)".to_owned(),
                        ));
                    }
                    let Some(val) = parse_nonneg_i32(id_str) else {
                        return Err(CmdlineError::Message(format!(
                            "Invalid argument to --owner ({id_str} is not a number)"
                        )));
                    };
                    bsdtar.uid = Some(val);
                    bsdtar.uname = Some(name.to_owned());
                } else if let Some(val) = parse_nonneg_i32(&arg) {
                    bsdtar.uid = Some(val);
                    bsdtar.uname = Some(String::new());
                } else {
                    bsdtar.uname = Some(arg);
                }
            }
            TarOption::Mtime => {
                bsdtar.has_mtime = true;
                let parsed = archive_parse_date(bsdtar.now, &arg).map_err(|_| {
                    CmdlineError::Message(
                        "Invalid argument to --mtime (bad date string)".to_owned(),
                    )
                })?;
                bsdtar.mtime = parsed;
            }
            TarOption::ClampMtime => {
                bsdtar.clamp_mtime = true;
            }
            TarOption::Short('P') => {
                bsdtar.extract_flags -= SECURITY_EXTRACT_FLAGS;
                bsdtar.set_flag(OPTFLAG_ABSOLUTE_PATHS);
            }
            TarOption::Short('p') => {
                bsdtar.extract_flags |= ExtractFlags::PERM
                    | ExtractFlags::ACL
                    | ExtractFlags::XATTR
                    | ExtractFlags::FFLAGS
                    | ExtractFlags::MAC_METADATA;
            }
            TarOption::Passphrase => {
                bsdtar.passphrase = Some(Zeroizing::new(arg));
            }
            TarOption::Posix => {
                bsdtar.cset.set_format("pax");
            }
            TarOption::Short('q') => bsdtar.set_flag(OPTFLAG_FAST_READ),
            TarOption::Short('r') => set_mode(bsdtar, 'r')?,
            TarOption::ReadSparse => {
                bsdtar.readdisk_flags -= ReadDiskFlags::NO_SPARSE;
                bsdtar.set_flag(OPTFLAG_READ_SPARSE);
            }
            TarOption::Short('S') => {
                bsdtar.extract_flags |= ExtractFlags::SPARSE;
            }
            TarOption::Short('s') => {
                subst::add_substitution(bsdtar, &arg).map_err(CmdlineError::Message)?;
            }
            TarOption::SafeWrites => {
                bsdtar.extract_flags |= ExtractFlags::SAFE_WRITES;
            }
            TarOption::SameOwner => {
                bsdtar.extract_flags |= ExtractFlags::OWNER;
            }
            TarOption::StripComponents => {
                let parsed: Option<i64> = if arg.is_empty() {
                    None
                } else {
                    arg.parse::<i64>()
                        .ok()
                        .filter(|&v| (0..=100_000).contains(&v))
                };
                let Some(n) = parsed else {
                    return Err(CmdlineError::Message(
                        "Invalid argument to --strip-components".to_owned(),
                    ));
                };
                bsdtar.strip_components = n as usize;
            }
            TarOption::Short('T') => {
                if bsdtar.names_from_file.is_some() {
                    return Err(CmdlineError::Message(
                        "Multiple --files-from/-T options are not supported".to_owned(),
                    ));
                }
                bsdtar.names_from_file = Some(arg);
            }
            TarOption::Short('t') => {
                set_mode(bsdtar, 't')?;
                bsdtar.verbose = bsdtar.verbose.saturating_add(1);
            }
            TarOption::Totals => bsdtar.set_flag(OPTFLAG_TOTALS),
            TarOption::Short('U') => {
                bsdtar.extract_flags |= ExtractFlags::UNLINK;
                bsdtar.set_flag(OPTFLAG_UNLINK_FIRST);
            }
            TarOption::Short('u') => set_mode(bsdtar, 'u')?,
            TarOption::Uid => {
                let Some(val) = parse_nonneg_i32(&arg) else {
                    return Err(CmdlineError::Message(
                        "Invalid argument to --uid".to_owned(),
                    ));
                };
                bsdtar.uid = Some(val);
            }
            TarOption::Uname => {
                bsdtar.uname = Some(arg);
            }
            TarOption::Uuencode => {
                if compression2.is_some() {
                    return Err(CmdlineError::Message(
                        "Can't specify both --uuencode and --b64encode".to_owned(),
                    ));
                }
                compression2 = Some("uuencode");
            }
            TarOption::Short('v') => {
                bsdtar.verbose = bsdtar.verbose.saturating_add(1);
            }
            TarOption::Version => return Ok(CmdlineOutcome::Version),
            TarOption::Short('w') => bsdtar.set_flag(OPTFLAG_INTERACTIVE),
            TarOption::Short('X') => {
                bsdtar
                    .matching
                    .exclude_pattern_from_file(Path::new(&arg), false)
                    .map_err(|e| CmdlineError::Message(e.to_string()))?;
            }
            TarOption::Short('x') => set_mode(bsdtar, 'x')?,
            TarOption::Xattrs => {
                bsdtar.extract_flags |= ExtractFlags::XATTR;
                bsdtar.readdisk_flags -= ReadDiskFlags::NO_XATTR;
                bsdtar.set_flag(OPTFLAG_XATTRS);
            }
            TarOption::Short('y') => set_primary_compression(&mut compression, "-y", "bzip2")?,
            TarOption::Short('Z') => set_primary_compression(&mut compression, "-Z", "compress")?,
            TarOption::Short('z') => set_primary_compression(&mut compression, "-z", "gzip")?,
            TarOption::UseCompressProgram => {
                compress_program = Some(arg);
            }
            TarOption::Short(_) | TarOption::Unknown => {
                return Err(CmdlineError::Usage);
            }
        }
    }

    // Sanity-check mode & option combinations (matching tar/bsdtar.c).
    if bsdtar.mode.is_none() && possible_help_request {
        return Ok(CmdlineOutcome::Help);
    }

    let mode = bsdtar.mode.ok_or_else(|| {
        CmdlineError::Message("Must specify one of -c, -r, -t, -u, -x".to_owned())
    })?;

    if bsdtar.has_flag(OPTFLAG_AUTO_COMPRESS) {
        only_mode(bsdtar, "-a", "cx")?;
        if mode == 'x' {
            bsdtar.clear_flag(OPTFLAG_AUTO_COMPRESS);
            lafe_warnc(0, "Ignoring option -a in mode -x");
        }
    }
    if bsdtar
        .readdisk_flags
        .contains(ReadDiskFlags::NO_TRAVERSE_MOUNTS)
    {
        only_mode(bsdtar, "--one-file-system", "cru")?;
    }
    if bsdtar.has_flag(OPTFLAG_FAST_READ) {
        only_mode(bsdtar, "--fast-read", "xt")?;
    }
    if bsdtar
        .extract_flags
        .contains(ExtractFlags::HFS_COMPRESSION_FORCED)
    {
        only_mode(bsdtar, "--hfsCompression", "x")?;
    }
    if bsdtar
        .extract_flags
        .contains(ExtractFlags::NO_HFS_COMPRESSION)
    {
        only_mode(bsdtar, "--nopreserveHFSCompression", "x")?;
    }
    if bsdtar.readdisk_flags.contains(ReadDiskFlags::HONOR_NODUMP) {
        only_mode(bsdtar, "--nodump", "cru")?;
    }
    if bsdtar.has_flag(OPTFLAG_ACLS) {
        only_mode(bsdtar, "--acls", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_NO_ACLS) {
        only_mode(bsdtar, "--no-acls", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_XATTRS) {
        only_mode(bsdtar, "--xattrs", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_NO_XATTRS) {
        only_mode(bsdtar, "--no-xattrs", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_FFLAGS) {
        only_mode(bsdtar, "--fflags", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_NO_FFLAGS) {
        only_mode(bsdtar, "--no-fflags", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_MAC_METADATA) {
        only_mode(bsdtar, "--mac-metadata", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_NO_MAC_METADATA) {
        only_mode(bsdtar, "--no-mac-metadata", "crux")?;
    }
    if bsdtar.has_flag(OPTFLAG_O) {
        match mode {
            'c' => bsdtar.cset.set_format("ustar"),
            'x' => {
                bsdtar.set_flag(OPTFLAG_NO_OWNER);
                bsdtar.extract_flags -= ExtractFlags::OWNER;
            }
            _ => only_mode(bsdtar, "-o", "xc")?,
        }
    }
    if bsdtar.has_flag(OPTFLAG_STDOUT) {
        only_mode(bsdtar, "-O", "xt")?;
    }
    if bsdtar.has_flag(OPTFLAG_UNLINK_FIRST) {
        only_mode(bsdtar, "-U", "x")?;
    }
    if bsdtar.has_flag(OPTFLAG_WARN_LINKS) {
        only_mode(bsdtar, "--check-links", "cr")?;
    }

    if bsdtar.has_flag(OPTFLAG_AUTO_COMPRESS) {
        let fname = bsdtar.filename.as_deref().unwrap_or(PATH_STDIO);
        if bsdtar.cset.auto_compress(fname) {
            // Auto-compress resolved filters: ignore explicit compressions.
            compression = None;
            compression2 = None;
        }
    }

    if let Some(prog) = compress_program {
        only_mode(bsdtar, "--use-compress-program", "cxt")?;
        bsdtar.cset.add_filter_program(prog);
        compression = None;
        compression2 = None;
    }

    if let Some(comp) = compression {
        only_mode(bsdtar, comp.opt_display, "cxt")?;
        bsdtar.cset.add_filter(comp.filter_name);
    }

    if let Some(comp2) = compression2 {
        let display = format!("--{comp2}");
        only_mode(bsdtar, &display, "cxt")?;
        bsdtar.cset.add_filter(comp2);
    }

    if bsdtar.cset.get_format().is_some() {
        only_mode(bsdtar, "--format", "cru")?;
    }

    if let Some(sym) = bsdtar.symlink_mode {
        let display = format!("-{sym}");
        only_mode(bsdtar, &display, "cru")?;
    }

    if !bsdtar.has_mtime && bsdtar.clamp_mtime {
        return Err(CmdlineError::Message(
            "--clamp-mtime is not valid without --mtime <date>".to_owned(),
        ));
    }

    let _ = bsdtar
        .matching
        .set_inclusion_recursion(!bsdtar.has_flag(OPTFLAG_NO_SUBDIRS));

    // Filename "-" implies stdio (`None`).
    if bsdtar.filename.as_deref() == Some(PATH_STDIO) {
        bsdtar.filename = None;
    }

    Ok(CmdlineOutcome::Run(mode))
}

#[cfg(test)]
mod tests {
    use libarchive_cli::fe::lafe_getmode;
    use libarchive_pure::compat::{LocalTimeZone, AE_IFREG};

    use super::*;

    fn mk_bsdtar() -> Bsdtar {
        Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false)
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|&s| s.to_owned()).collect()
    }

    #[test]
    fn old_style_bundled_options_and_following_gnu_options() {
        let mut b = mk_bsdtar();
        let outcome = parse_args(
            &mut b,
            argv(&[
                "bsdtar",
                "xbf",
                "32",
                "/dev/tape",
                "-P",
                "--strip-components=2",
                "dir/file",
            ]),
        )
        .unwrap();

        assert_eq!(outcome, CmdlineOutcome::Run('x'));
        assert_eq!(b.bytes_per_block, 32 * 512);
        assert_eq!(b.bytes_in_last_block, Some(32 * 512));
        assert_eq!(b.filename.as_deref(), Some("/dev/tape"));
        assert!(b.has_flag(OPTFLAG_ABSOLUTE_PATHS));
        assert!(!b.extract_flags.contains(ExtractFlags::SECURE_SYMLINKS));
        assert_eq!(b.strip_components, 2);
        assert_eq!(b.remaining_args(), &["dir/file".to_owned()]);
    }

    #[test]
    fn dash_w_long_options_and_prefix_matching() {
        let mut b = mk_bsdtar();
        let outcome = parse_args(
            &mut b,
            argv(&[
                "bsdtar",
                "-c",
                "-W",
                "format=gnutar",
                "-Wtotals",
                "--opt=compression-level=9",
                "-f",
                "out.tar",
                "src",
            ]),
        )
        .unwrap();

        assert_eq!(outcome, CmdlineOutcome::Run('c'));
        assert_eq!(b.cset.get_format(), Some("gnutar"));
        assert!(b.has_flag(OPTFLAG_TOTALS));
        assert_eq!(b.option_options.as_deref(), Some("compression-level=9"));
        assert_eq!(b.filename.as_deref(), Some("out.tar"));
        assert_eq!(b.remaining_args(), &["src".to_owned()]);
    }

    #[test]
    fn double_dash_stops_option_parsing() {
        let mut b = mk_bsdtar();
        let outcome =
            parse_args(&mut b, argv(&["bsdtar", "-cf", "out.tar", "--", "-weird"])).unwrap();
        assert_eq!(outcome, CmdlineOutcome::Run('c'));
        assert_eq!(b.remaining_args(), &["-weird".to_owned()]);
    }

    #[test]
    fn auto_compress_mode_flag_symlink_and_block_options() {
        let mut b = mk_bsdtar();
        let outcome = parse_args(
            &mut b,
            argv(&[
                "bsdtar",
                "-acf",
                "archive.tar.zst",
                "-H",
                "-b",
                "40",
                "--mode",
                "u+rwX,go=rX",
                "--mtime",
                "@1700000123",
                "--clamp-mtime",
                "--options",
                "zstd:compression-level=3",
                "input",
            ]),
        )
        .unwrap();

        assert_eq!(outcome, CmdlineOutcome::Run('c'));
        assert_eq!(b.filename.as_deref(), Some("archive.tar.zst"));
        assert_eq!(b.cset.get_format(), Some("paxr"));
        assert_eq!(b.cset.filters().len(), 1);
        assert_eq!(b.cset.filters()[0].filter_name, "zstd");
        assert_eq!(b.symlink_mode, Some('H'));
        assert_eq!(b.bytes_per_block, 40 * 512);
        assert_eq!(b.bytes_in_last_block, Some(40 * 512));
        assert!(b.has_mtime);
        assert!(b.clamp_mtime);
        assert_eq!(b.mtime, 1_700_000_123);
        assert_eq!(
            b.option_options.as_deref(),
            Some("zstd:compression-level=3")
        );

        let mode_spec = b.file_mode.as_ref().expect("--mode should be compiled");
        assert_eq!(
            lafe_getmode(mode_spec, AE_IFREG | 0o0600),
            AE_IFREG | 0o0644
        );
    }

    #[test]
    fn owner_group_uid_gid_and_numeric_owner() {
        let mut b = mk_bsdtar();
        parse_args(
            &mut b,
            argv(&[
                "bsdtar",
                "-cf",
                "a.tar",
                "--owner",
                "alice:1001",
                "--group",
                "staff:2002",
            ]),
        )
        .unwrap();
        assert_eq!(b.uname.as_deref(), Some("alice"));
        assert_eq!(b.uid, Some(1001));
        assert_eq!(b.gname.as_deref(), Some("staff"));
        assert_eq!(b.gid, Some(2002));

        let mut b2 = mk_bsdtar();
        parse_args(
            &mut b2,
            argv(&[
                "bsdtar", "-cf", "a.tar", "--owner", "500", "--group", "wheel",
            ]),
        )
        .unwrap();
        assert_eq!(b2.uid, Some(500));
        assert_eq!(b2.uname.as_deref(), Some(""));
        assert_eq!(b2.gid, None);
        assert_eq!(b2.gname.as_deref(), Some("wheel"));

        let mut b3 = mk_bsdtar();
        parse_args(&mut b3, argv(&["bsdtar", "-cf", "-", "--numeric-owner"])).unwrap();
        assert_eq!(b3.filename, None);
        assert!(b3.has_flag(OPTFLAG_NUMERIC_OWNER));
        assert_eq!(b3.uname.as_deref(), Some(""));
        assert_eq!(b3.gname.as_deref(), Some(""));
    }

    #[test]
    fn version_help_and_standalone_h() {
        let mut b1 = mk_bsdtar();
        assert_eq!(
            parse_args(&mut b1, argv(&["bsdtar", "--version"])).unwrap(),
            CmdlineOutcome::Version
        );

        let mut b2 = mk_bsdtar();
        assert_eq!(
            parse_args(&mut b2, argv(&["bsdtar", "--help"])).unwrap(),
            CmdlineOutcome::Help
        );

        let mut b3 = mk_bsdtar();
        assert_eq!(
            parse_args(&mut b3, argv(&["bsdtar", "-h"])).unwrap(),
            CmdlineOutcome::Help
        );

        // With a mode, -h means -L (dereference), not help.
        let mut b4 = mk_bsdtar();
        assert_eq!(
            parse_args(&mut b4, argv(&["bsdtar", "-chf", "out.tar"])).unwrap(),
            CmdlineOutcome::Run('c')
        );
        assert_eq!(b4.symlink_mode, Some('L'));
    }

    #[test]
    fn mode_conflicts_and_validation_errors() {
        // Missing mode.
        let mut b = mk_bsdtar();
        let err = parse_args(&mut b, argv(&["bsdtar", "-f", "a.tar"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Must specify one of -c, -r, -t, -u, -x".to_owned())
        );

        // Conflicting modes.
        let mut b = mk_bsdtar();
        let err = parse_args(&mut b, argv(&["bsdtar", "-cx"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Can't specify both -x and -c".to_owned())
        );

        // Conflicting compressions.
        let mut b = mk_bsdtar();
        let err = parse_args(&mut b, argv(&["bsdtar", "-czj", "-f", "a.tar"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Can't specify both -j and -z".to_owned())
        );

        // --clamp-mtime without --mtime.
        let mut b = mk_bsdtar();
        let err =
            parse_args(&mut b, argv(&["bsdtar", "-cf", "a.tar", "--clamp-mtime"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("--clamp-mtime is not valid without --mtime <date>".to_owned())
        );

        // Invalid -b out of range.
        let mut b = mk_bsdtar();
        let err = parse_args(&mut b, argv(&["bsdtar", "-cb", "0", "-f", "a.tar"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Invalid or out of range (1..8192) argument to -b".to_owned())
        );

        // Option not permitted in mode.
        let mut b = mk_bsdtar();
        let err =
            parse_args(&mut b, argv(&["bsdtar", "-tf", "a.tar", "--format", "pax"])).unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Option --format is not permitted in mode -t".to_owned())
        );

        // Ambiguous long option prefix (`--newer` is exact, `--new` matches multiple).
        let mut b = mk_bsdtar();
        let err = parse_args(&mut b, argv(&["bsdtar", "-cf", "a.tar", "--new=2024"])).unwrap_err();
        assert_eq!(err, CmdlineError::Usage);

        // Invalid --mode.
        let mut b = mk_bsdtar();
        let err = parse_args(
            &mut b,
            argv(&["bsdtar", "-cf", "a.tar", "--mode", "badmode"]),
        )
        .unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Invalid file mode: badmode".to_owned())
        );
    }

    #[test]
    fn mode_specific_dash_o_and_multiple_t_rejection() {
        // -o in -c sets ustar format.
        let mut bc = mk_bsdtar();
        parse_args(&mut bc, argv(&["bsdtar", "-cof", "a.tar"])).unwrap();
        assert_eq!(bc.cset.get_format(), Some("ustar"));

        // -o in -x disables owner restoration.
        let mut bx = Bsdtar::with_env(0, 1_700_000_000, LocalTimeZone::utc(), false);
        parse_args(&mut bx, argv(&["bsdtar", "-xof", "a.tar"])).unwrap();
        assert!(bx.has_flag(OPTFLAG_NO_OWNER));
        assert!(!bx.extract_flags.contains(ExtractFlags::OWNER));

        // Multiple -T options rejected.
        let mut bt = mk_bsdtar();
        let err = parse_args(
            &mut bt,
            argv(&["bsdtar", "-cf", "a.tar", "-T", "f1", "-T", "f2"]),
        )
        .unwrap_err();
        assert_eq!(
            err,
            CmdlineError::Message("Multiple --files-from/-T options are not supported".to_owned())
        );
    }

    #[test]
    fn auto_compress_overrides_explicit_compression_when_suffix_matches() {
        let mut b = mk_bsdtar();
        parse_args(&mut b, argv(&["bsdtar", "-aczf", "out.tar.bz2"])).unwrap();
        assert_eq!(b.cset.get_format(), Some("paxr"));
        assert_eq!(b.cset.filters().len(), 1);
        assert_eq!(b.cset.filters()[0].filter_name, "bzip2");
    }

    #[test]
    fn exclude_and_exclude_vcs_populate_matcher() {
        let mut b = mk_bsdtar();
        parse_args(
            &mut b,
            argv(&[
                "bsdtar",
                "-cf",
                "out.tar",
                "--exclude",
                "*.tmp",
                "--exclude-vcs",
            ]),
        )
        .unwrap();

        let mut git_entry = libarchive_pure::compat::ArchiveEntry::new();
        git_entry.set_pathname(".git");
        assert!(b.matching.excluded(&git_entry).unwrap());

        let mut tmp_entry = libarchive_pure::compat::ArchiveEntry::new();
        tmp_entry.set_pathname("foo.tmp");
        assert!(b.matching.excluded(&tmp_entry).unwrap());

        let mut ok_entry = libarchive_pure::compat::ArchiveEntry::new();
        ok_entry.set_pathname("main.rs");
        assert!(!b.matching.excluded(&ok_entry).unwrap());
    }
}
