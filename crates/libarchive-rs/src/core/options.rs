//! Option string parsing (`module:key=value`, `!flag`, comma-separated lists)
//! and option dispatch helpers matching `archive_options.c` and
//! `archive_options_private.h`.

use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use crate::core::state::{ArchiveBase, ArchiveMagic, ArchiveState};

/// Special meta-option recognized by `set_options` to suppress errors when an
/// explicit module name does not match any registered format or filter.
pub const IGNORE_WRONG_MODULE_NAME: &str = "__ignore_wrong_module_name__";

/// A single parsed option token from a comma-separated option string.
///
/// Grammar matching `parse_option()` in `archive_options.c`:
/// - `""` (empty token) -> `module: None, key: None, value: None`
/// - `key` -> `module: None, key: Some("key"), value: Some("1")`
/// - `!key` -> `module: None, key: Some("key"), value: None`
/// - `key=val` -> `module: None, key: Some("key"), value: Some("val")`
/// - `key=` -> `module: None, key: Some("key"), value: Some("")`
/// - `mod:key` -> `module: Some("mod"), key: Some("key"), value: Some("1")`
/// - `mod:!key` -> `module: Some("mod"), key: Some("key"), value: None`
/// - `mod:key=val` -> `module: Some("mod"), key: Some("key"), value: Some("val")`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParsedOption<'a> {
    /// Optional target module name (e.g., `"gzip"`, `"tar"`, `"iso9660"`).
    pub module: Option<&'a str>,
    /// Option key name, or `None` for an empty comma-delimited slot.
    pub key: Option<&'a str>,
    /// Option value (`Some("1")` for bare flags, `None` for negated `!flag` or empty slot).
    pub value: Option<&'a str>,
}

impl<'a> ParsedOption<'a> {
    /// Returns `true` if this token represents an empty slot (`module`, `key`, and `value` all `None`).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.key.is_none() && self.value.is_none()
    }
}

/// Parse a single option token (without commas) using the exact rules of
/// `parse_option()` in `archive_options.c`.
pub fn parse_option(token: &str) -> ParsedOption<'_> {
    if token.is_empty() {
        return ParsedOption {
            module: None,
            key: None,
            value: None,
        };
    }

    let (lhs, has_eq, mut val) = match token.split_once('=') {
        Some((before_eq, after_eq)) => (before_eq, true, Some(after_eq)),
        None => (token, false, Some("1")),
    };

    let (module, mut key) = match lhs.split_once(':') {
        Some((m, o)) => (Some(m), o),
        None => (None, lhs),
    };

    if !has_eq {
        if let Some(stripped) = key.strip_prefix('!') {
            key = stripped;
            val = None;
        }
    }

    ParsedOption {
        module,
        key: Some(key),
        value: val,
    }
}

/// Iterator over comma-separated option tokens matching the `do { parse_option(...); } while (s != NULL)`
/// loop in `_archive_set_options()`.
#[derive(Debug, Clone)]
pub struct OptionIter<'a> {
    rest: Option<&'a str>,
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = ParsedOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.rest?;
        let token = match current.split_once(',') {
            Some((head, tail)) => {
                self.rest = Some(tail);
                head
            }
            None => {
                self.rest = None;
                current
            }
        };
        Some(parse_option(token))
    }
}

/// Iterate over all comma-separated option tokens in `options`.
///
/// Mirrors `_archive_set_options()`: an empty input yields zero items, while a
/// non-empty string splits on `','` (preserving empty slots such as trailing commas).
pub fn parse_options(options: &str) -> OptionIter<'_> {
    OptionIter {
        rest: if options.is_empty() {
            None
        } else {
            Some(options)
        },
    }
}

/// Internal handler outcome mirroring the return codes of `option_handler` in
/// `archive_options.c`:
/// - `ARCHIVE_OK` (0) -> [`OptionOutcome::Ok`]
/// - `ARCHIVE_WARN` (-20) -> [`OptionOutcome::UnknownOption`]
/// - `ARCHIVE_WARN - 1` (-21) -> [`OptionOutcome::UnknownModule`]
/// - `ARCHIVE_FAILED` (-25) -> [`OptionOutcome::Failed`]
/// - `ARCHIVE_FATAL` (-30) -> [`OptionOutcome::Fatal`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionOutcome {
    /// Option was recognized and successfully applied (`ARCHIVE_OK`).
    Ok,
    /// Option name was not recognized by any matching module (`ARCHIVE_WARN`).
    UnknownOption,
    /// Explicit module name did not match any registered module (`ARCHIVE_WARN - 1`).
    UnknownModule,
    /// Option application failed (e.g., invalid value) (`ARCHIVE_FAILED`).
    Failed,
    /// Fatal error; archive handle is no longer usable (`ARCHIVE_FATAL`).
    Fatal,
}

impl OptionOutcome {
    /// Numeric priority code matching `archive_options.c`.
    #[inline]
    pub const fn code(self) -> i32 {
        match self {
            Self::Ok => crate::core::error::ARCHIVE_OK,
            Self::UnknownOption => crate::core::error::ARCHIVE_WARN,
            Self::UnknownModule => crate::core::error::ARCHIVE_WARN - 1,
            Self::Failed => crate::core::error::ARCHIVE_FAILED,
            Self::Fatal => crate::core::error::ARCHIVE_FATAL,
        }
    }

    /// Combine a format-handler outcome and a filter-handler outcome identically
    /// to `_archive_set_either_option()` in `archive_options.c`.
    #[inline]
    pub const fn combine_either(format: Self, filter: Self) -> Self {
        if matches!(format, Self::Fatal) || matches!(filter, Self::Fatal) {
            return Self::Fatal;
        }
        if matches!(format, Self::UnknownModule) {
            return filter;
        }
        if matches!(filter, Self::UnknownModule) {
            return format;
        }
        if format.code() > filter.code() {
            format
        } else {
            filter
        }
    }
}

/// Trait implemented by archive handles that embed an [`ArchiveBase`], enabling
/// option dispatch helpers to validate handle magic/state and set errors while
/// passing `&mut Self` into module option handlers.
pub trait HasArchiveBase {
    /// Borrow the embedded [`ArchiveBase`].
    fn archive_base(&self) -> &ArchiveBase;
    /// Mutably borrow the embedded [`ArchiveBase`].
    fn archive_base_mut(&mut self) -> &mut ArchiveBase;
}

impl HasArchiveBase for ArchiveBase {
    #[inline]
    fn archive_base(&self) -> &ArchiveBase {
        self
    }

    #[inline]
    fn archive_base_mut(&mut self) -> &mut ArchiveBase {
        self
    }
}

#[inline]
fn non_empty(s: Option<&str>) -> Option<&str> {
    s.filter(|v| !v.is_empty())
}

/// Dispatch a single `(module, option, value)` tuple, matching `_archive_set_option()`
/// in `archive_options.c`.
pub fn set_option<A, F>(
    archive: &mut A,
    module: Option<&str>,
    option: Option<&str>,
    value: Option<&str>,
    expected_magic: ArchiveMagic,
    function: &str,
    mut use_option: F,
) -> ArchiveResult<ArchiveStatus>
where
    A: HasArchiveBase,
    F: FnMut(&mut A, Option<&str>, Option<&str>, Option<&str>) -> OptionOutcome,
{
    archive
        .archive_base_mut()
        .check_magic(expected_magic, ArchiveState::NEW, function)?;

    let mp = non_empty(module);
    let op = non_empty(option);
    let vp = non_empty(value);

    if op.is_none() && vp.is_none() {
        return Ok(ArchiveStatus::Ok);
    }
    let Some(opt_name) = op else {
        let msg = "Empty option";
        archive
            .archive_base_mut()
            .set_error(ARCHIVE_ERRNO_MISC, msg);
        return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg));
    };

    match use_option(archive, mp, Some(opt_name), vp) {
        OptionOutcome::Ok => Ok(ArchiveStatus::Ok),
        OptionOutcome::UnknownModule => {
            let msg = format!("Unknown module name: `{}'", mp.unwrap_or(""));
            archive
                .archive_base_mut()
                .set_error(ARCHIVE_ERRNO_MISC, msg.clone());
            Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg))
        }
        OptionOutcome::UnknownOption => {
            let msg = format!(
                "Undefined option: `{}{}{}{}{}{}'",
                if vp.is_some() { "" } else { "!" },
                mp.unwrap_or(""),
                if mp.is_some() { ":" } else { "" },
                opt_name,
                if vp.is_some() { "=" } else { "" },
                vp.unwrap_or(""),
            );
            archive
                .archive_base_mut()
                .set_error(ARCHIVE_ERRNO_MISC, msg.clone());
            Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg))
        }
        OptionOutcome::Failed => {
            let base = archive.archive_base();
            let errno = if base.errno() != 0 {
                base.errno()
            } else {
                ARCHIVE_ERRNO_MISC
            };
            let msg = base.error_string().unwrap_or("Failed to set option");
            Err(ArchiveError::failed(errno, msg))
        }
        OptionOutcome::Fatal => {
            archive.archive_base_mut().mark_fatal();
            let base = archive.archive_base();
            let errno = if base.errno() != 0 {
                base.errno()
            } else {
                ARCHIVE_ERRNO_MISC
            };
            let msg = base.error_string().unwrap_or("Fatal error setting option");
            Err(ArchiveError::fatal(errno, msg))
        }
    }
}

/// Dispatch an option to both a format handler and a filter handler, combining
/// outcomes identically to `_archive_set_either_option()` in `archive_options.c`.
pub fn set_either_option<A, FFmt, FFlt>(
    archive: &mut A,
    module: Option<&str>,
    option: Option<&str>,
    value: Option<&str>,
    mut use_format_option: FFmt,
    mut use_filter_option: FFlt,
) -> OptionOutcome
where
    FFmt: FnMut(&mut A, Option<&str>, Option<&str>, Option<&str>) -> OptionOutcome,
    FFlt: FnMut(&mut A, Option<&str>, Option<&str>, Option<&str>) -> OptionOutcome,
{
    if option.is_none() && value.is_none() {
        return OptionOutcome::Ok;
    }
    if option.is_none() {
        return OptionOutcome::Failed;
    }

    let r1 = use_format_option(archive, module, option, value);
    if matches!(r1, OptionOutcome::Fatal) {
        return OptionOutcome::Fatal;
    }

    let r2 = use_filter_option(archive, module, option, value);
    if matches!(r2, OptionOutcome::Fatal) {
        return OptionOutcome::Fatal;
    }

    OptionOutcome::combine_either(r1, r2)
}

/// Parse and dispatch a comma-separated option string, matching
/// `_archive_set_options()` in `archive_options.c`.
pub fn set_options<A, F>(
    archive: &mut A,
    options: Option<&str>,
    expected_magic: ArchiveMagic,
    function: &str,
    mut use_option: F,
) -> ArchiveResult<ArchiveStatus>
where
    A: HasArchiveBase,
    F: FnMut(&mut A, Option<&str>, Option<&str>, Option<&str>) -> OptionOutcome,
{
    archive
        .archive_base_mut()
        .check_magic(expected_magic, ArchiveState::NEW, function)?;

    let Some(opts_str) = options.filter(|s| !s.is_empty()) else {
        return Ok(ArchiveStatus::Ok);
    };

    let mut allok = true;
    let mut anyok = false;
    let mut ignore_mod_err = false;

    for parsed in parse_options(opts_str) {
        if parsed.module.is_none() && parsed.key == Some(IGNORE_WRONG_MODULE_NAME) {
            if parsed.value.is_some() {
                ignore_mod_err = true;
                anyok = true;
            }
            continue;
        }

        match use_option(archive, parsed.module, parsed.key, parsed.value) {
            OptionOutcome::Fatal => {
                archive.archive_base_mut().mark_fatal();
                let base = archive.archive_base();
                let errno = if base.errno() != 0 {
                    base.errno()
                } else {
                    ARCHIVE_ERRNO_MISC
                };
                let msg = base.error_string().unwrap_or("Fatal error setting options");
                return Err(ArchiveError::fatal(errno, msg));
            }
            OptionOutcome::Failed if parsed.module.is_some() => {
                let base = archive.archive_base();
                let errno = if base.errno() != 0 {
                    base.errno()
                } else {
                    ARCHIVE_ERRNO_MISC
                };
                let msg = base.error_string().unwrap_or("Failed to set option");
                return Err(ArchiveError::failed(errno, msg));
            }
            OptionOutcome::UnknownModule => {
                if ignore_mod_err {
                    continue;
                }
                let msg = format!("Unknown module name: `{}'", parsed.module.unwrap_or(""));
                archive
                    .archive_base_mut()
                    .set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg));
            }
            OptionOutcome::UnknownOption => {
                let msg = format!(
                    "Undefined option: `{}{}{}'",
                    parsed.module.unwrap_or(""),
                    if parsed.module.is_some() { ":" } else { "" },
                    parsed.key.unwrap_or(""),
                );
                archive
                    .archive_base_mut()
                    .set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, msg));
            }
            OptionOutcome::Ok => {
                anyok = true;
            }
            OptionOutcome::Failed => {
                allok = false;
            }
        }
    }

    if allok {
        Ok(ArchiveStatus::Ok)
    } else if anyok {
        Ok(ArchiveStatus::Warn)
    } else {
        let base = archive.archive_base();
        let errno = if base.errno() != 0 {
            base.errno()
        } else {
            ARCHIVE_ERRNO_MISC
        };
        let msg = base.error_string().unwrap_or("Failed to set options");
        Err(ArchiveError::failed(errno, msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_option_matches_libarchive_grammar() {
        assert_eq!(
            parse_option(""),
            ParsedOption {
                module: None,
                key: None,
                value: None
            }
        );
        assert_eq!(
            parse_option("compression-level=9"),
            ParsedOption {
                module: None,
                key: Some("compression-level"),
                value: Some("9")
            }
        );
        assert_eq!(
            parse_option("gzip:compression-level=6"),
            ParsedOption {
                module: Some("gzip"),
                key: Some("compression-level"),
                value: Some("6")
            }
        );
        assert_eq!(
            parse_option("hdrcharset=UTF-8"),
            ParsedOption {
                module: None,
                key: Some("hdrcharset"),
                value: Some("UTF-8")
            }
        );
        assert_eq!(
            parse_option("mac-ext"),
            ParsedOption {
                module: None,
                key: Some("mac-ext"),
                value: Some("1")
            }
        );
        assert_eq!(
            parse_option("!mac-ext"),
            ParsedOption {
                module: None,
                key: Some("mac-ext"),
                value: None
            }
        );
        assert_eq!(
            parse_option("tar:!mac-ext"),
            ParsedOption {
                module: Some("tar"),
                key: Some("mac-ext"),
                value: None
            }
        );
        // Colon inside value is preserved because '=' is split first.
        assert_eq!(
            parse_option("iso9660:volume-id=a:b:c"),
            ParsedOption {
                module: Some("iso9660"),
                key: Some("volume-id"),
                value: Some("a:b:c")
            }
        );
        // Empty value after '=' stays Some("") and does not treat leading '!' as negation.
        assert_eq!(
            parse_option("!k="),
            ParsedOption {
                module: None,
                key: Some("!k"),
                value: Some("")
            }
        );
    }

    #[test]
    fn parse_options_splits_commas_and_preserves_empty_slots() {
        assert_eq!(parse_options("").count(), 0);

        let items: Vec<_> = parse_options("gzip:compression-level=9,,!timestamp,").collect();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].module, Some("gzip"));
        assert_eq!(items[0].key, Some("compression-level"));
        assert_eq!(items[0].value, Some("9"));
        assert!(items[1].is_empty());
        assert_eq!(items[2].key, Some("timestamp"));
        assert_eq!(items[2].value, None);
        assert!(items[3].is_empty());
    }

    #[test]
    fn set_option_validates_state_and_formats_diagnostics() {
        let mut base = ArchiveBase::new(ArchiveMagic::Write);

        // Empty option & empty value -> OK
        assert_eq!(
            set_option(
                &mut base,
                None,
                Some(""),
                None,
                ArchiveMagic::Write,
                "archive_write_set_option",
                |_, _, _, _| OptionOutcome::Fatal
            ),
            Ok(ArchiveStatus::Ok)
        );

        // Empty option with non-empty value -> Failed ("Empty option")
        let err = set_option(
            &mut base,
            None,
            None,
            Some("1"),
            ArchiveMagic::Write,
            "archive_write_set_option",
            |_, _, _, _| OptionOutcome::Ok,
        )
        .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.message(), "Empty option");

        // Unknown module
        let err = set_option(
            &mut base,
            Some("nosuchmod"),
            Some("opt"),
            Some("val"),
            ArchiveMagic::Write,
            "archive_write_set_option",
            |_, _, _, _| OptionOutcome::UnknownModule,
        )
        .unwrap_err();
        assert_eq!(err.message(), "Unknown module name: `nosuchmod'");

        // Unknown negated option with module
        let err = set_option(
            &mut base,
            Some("tar"),
            Some("bogus"),
            None,
            ArchiveMagic::Write,
            "archive_write_set_option",
            |_, _, _, _| OptionOutcome::UnknownOption,
        )
        .unwrap_err();
        assert_eq!(err.message(), "Undefined option: `!tar:bogus'");

        // Unknown option with value
        let err = set_option(
            &mut base,
            Some("gzip"),
            Some("bogus"),
            Some("3"),
            ArchiveMagic::Write,
            "archive_write_set_option",
            |_, _, _, _| OptionOutcome::UnknownOption,
        )
        .unwrap_err();
        assert_eq!(err.message(), "Undefined option: `gzip:bogus=3'");
    }

    #[test]
    fn set_options_handles_ignore_wrong_module_and_partial_failures() {
        let mut base = ArchiveBase::new(ArchiveMagic::Read);

        // Without __ignore_wrong_module_name__, unknown module fails.
        let err = set_options(
            &mut base,
            Some("other:foo=1,tar:hdrcharset=UTF-8"),
            ArchiveMagic::Read,
            "archive_read_set_options",
            |_, m, o, _| match (m, o) {
                (Some("tar"), Some("hdrcharset")) => OptionOutcome::Ok,
                (Some(_), _) => OptionOutcome::UnknownModule,
                _ => OptionOutcome::UnknownOption,
            },
        )
        .unwrap_err();
        assert_eq!(err.message(), "Unknown module name: `other'");

        // With __ignore_wrong_module_name__, unknown module is ignored.
        let status = set_options(
            &mut base,
            Some("__ignore_wrong_module_name__,other:foo=1,tar:hdrcharset=UTF-8"),
            ArchiveMagic::Read,
            "archive_read_set_options",
            |_, m, o, _| match (m, o) {
                (Some("tar"), Some("hdrcharset")) => OptionOutcome::Ok,
                (Some(_), _) => OptionOutcome::UnknownModule,
                _ => OptionOutcome::UnknownOption,
            },
        )
        .unwrap();
        assert_eq!(status, ArchiveStatus::Ok);

        // Mixed Ok + unqualified Failed -> Warn
        let status = set_options(
            &mut base,
            Some("good=1,bad=2"),
            ArchiveMagic::Read,
            "archive_read_set_options",
            |_, _, o, _| match o {
                Some("good") => OptionOutcome::Ok,
                Some("bad") => OptionOutcome::Failed,
                _ => OptionOutcome::UnknownOption,
            },
        )
        .unwrap();
        assert_eq!(status, ArchiveStatus::Warn);

        // Qualified Failed immediately fails
        let err = set_options(
            &mut base,
            Some("good=1,tar:bad=2"),
            ArchiveMagic::Read,
            "archive_read_set_options",
            |a, m, o, _| match (m, o) {
                (None, Some("good")) => OptionOutcome::Ok,
                (Some("tar"), Some("bad")) => {
                    a.set_error(ARCHIVE_ERRNO_MISC, "bad tar option");
                    OptionOutcome::Failed
                }
                _ => OptionOutcome::UnknownOption,
            },
        )
        .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.message(), "bad tar option");
    }

    #[test]
    fn set_either_option_combines_format_and_filter_outcomes() {
        let mut base = ArchiveBase::new(ArchiveMagic::Write);

        assert_eq!(
            set_either_option(
                &mut base,
                Some("gzip"),
                Some("compression-level"),
                Some("9"),
                |_, _, _, _| OptionOutcome::UnknownModule,
                |_, _, _, _| OptionOutcome::Ok,
            ),
            OptionOutcome::Ok
        );
        assert_eq!(
            set_either_option(
                &mut base,
                Some("tar"),
                Some("hdrcharset"),
                Some("UTF-8"),
                |_, _, _, _| OptionOutcome::Ok,
                |_, _, _, _| OptionOutcome::UnknownModule,
            ),
            OptionOutcome::Ok
        );
        assert_eq!(
            set_either_option(
                &mut base,
                Some("bogus"),
                Some("x"),
                Some("1"),
                |_, _, _, _| OptionOutcome::UnknownModule,
                |_, _, _, _| OptionOutcome::UnknownModule,
            ),
            OptionOutcome::UnknownModule
        );
        assert_eq!(
            set_either_option(
                &mut base,
                None,
                Some("x"),
                Some("1"),
                |_, _, _, _| OptionOutcome::Fatal,
                |_, _, _, _| OptionOutcome::Ok,
            ),
            OptionOutcome::Fatal
        );
        assert_eq!(
            set_either_option(
                &mut base,
                None,
                None,
                None,
                |_, _, _, _| OptionOutcome::Fatal,
                |_, _, _, _| OptionOutcome::Fatal,
            ),
            OptionOutcome::Ok
        );
    }
}
