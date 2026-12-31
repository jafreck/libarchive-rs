//! Archive creation format/filter set and input-item resolution (`-a`, `@archive`, `-C`, `-T`).
//!
//! Mirrors `tar/creation_set.c` for format & filter stack management and suffix
//! auto-compression, and also provides structured helpers for parsing creation
//! input items (`@archive`, inline `-C`, and `-T`/`--files-from` lists) used by
//! `write.rs`.

use std::io::{self, Read};
use std::path::Path;

use libarchive_cli::fe::LineReader;
use libarchive_pure::compat::{ArchiveError, ArchiveReader, ArchiveWriter};

/// A single filter entry registered in [`CreationSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    /// `true` if `filter_name` is an external program requested via
    /// `--use-compress-program` (never executed; passed to libarchive's
    /// structured unsupported-program filter API).
    pub program: bool,
    /// Canonical libarchive filter name or program command string.
    pub filter_name: String,
}

/// Output archive format and ordered filter pipeline built during option
/// parsing (`struct creation_set` in `tar/creation_set.c`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreationSet {
    create_format: Option<String>,
    filters: Vec<FilterSpec>,
}

struct SuffixCode {
    suffix: &'static str,
    format: Option<&'static str>,
    filter: Option<&'static str>,
}

/// Suffix-to-format/filter table matching `get_filter_format_codes()` in
/// `tar/creation_set.c`.
const SUFFIX_TABLE: &[SuffixCode] = &[
    SuffixCode {
        suffix: ".7z",
        format: Some("7zip"),
        filter: None,
    },
    SuffixCode {
        suffix: ".ar",
        format: Some("arbsd"),
        filter: None,
    },
    SuffixCode {
        suffix: ".bz2",
        format: None,
        filter: Some("bzip2"),
    },
    SuffixCode {
        suffix: ".cpio",
        format: Some("cpio"),
        filter: None,
    },
    SuffixCode {
        suffix: ".grz",
        format: None,
        filter: Some("grzip"),
    },
    SuffixCode {
        suffix: ".gz",
        format: None,
        filter: Some("gzip"),
    },
    SuffixCode {
        suffix: ".iso",
        format: Some("iso9660"),
        filter: None,
    },
    SuffixCode {
        suffix: ".lrz",
        format: None,
        filter: Some("lrzip"),
    },
    SuffixCode {
        suffix: ".lz4",
        format: None,
        filter: Some("lz4"),
    },
    SuffixCode {
        suffix: ".lzma",
        format: None,
        filter: Some("lzma"),
    },
    SuffixCode {
        suffix: ".lz",
        format: None,
        filter: Some("lzip"),
    },
    SuffixCode {
        suffix: ".lzo",
        format: None,
        filter: Some("lzop"),
    },
    SuffixCode {
        suffix: ".mtree",
        format: Some("mtree"),
        filter: None,
    },
    SuffixCode {
        suffix: ".shar",
        format: Some("shar"),
        filter: None,
    },
    SuffixCode {
        suffix: ".tar",
        format: Some("paxr"),
        filter: None,
    },
    SuffixCode {
        suffix: ".taZ",
        format: Some("paxr"),
        filter: Some("compress"),
    },
    SuffixCode {
        suffix: ".taz",
        format: Some("paxr"),
        filter: Some("gzip"),
    },
    SuffixCode {
        suffix: ".tbz2",
        format: Some("paxr"),
        filter: Some("bzip2"),
    },
    SuffixCode {
        suffix: ".tbz",
        format: Some("paxr"),
        filter: Some("bzip2"),
    },
    SuffixCode {
        suffix: ".tgz",
        format: Some("paxr"),
        filter: Some("gzip"),
    },
    SuffixCode {
        suffix: ".tlz",
        format: Some("paxr"),
        filter: Some("lzma"),
    },
    SuffixCode {
        suffix: ".txz",
        format: Some("paxr"),
        filter: Some("xz"),
    },
    SuffixCode {
        suffix: ".tz2",
        format: Some("paxr"),
        filter: Some("bzip2"),
    },
    SuffixCode {
        suffix: ".tzo",
        format: Some("paxr"),
        filter: Some("lzop"),
    },
    SuffixCode {
        suffix: ".tZ",
        format: Some("paxr"),
        filter: Some("compress"),
    },
    SuffixCode {
        suffix: ".tzst",
        format: Some("paxr"),
        filter: Some("zstd"),
    },
    SuffixCode {
        suffix: ".uu",
        format: None,
        filter: Some("uuencode"),
    },
    SuffixCode {
        suffix: ".warc",
        format: Some("warc"),
        filter: None,
    },
    SuffixCode {
        suffix: ".xar",
        format: Some("xar"),
        filter: None,
    },
    SuffixCode {
        suffix: ".xz",
        format: None,
        filter: Some("xz"),
    },
    SuffixCode {
        suffix: ".zip",
        format: Some("zip"),
        filter: None,
    },
    SuffixCode {
        suffix: ".Z",
        format: None,
        filter: Some("compress"),
    },
    SuffixCode {
        suffix: ".zst",
        format: None,
        filter: Some("zstd"),
    },
];

fn lookup_suffix(suffix: &str) -> Option<(Option<&'static str>, Option<&'static str>)> {
    SUFFIX_TABLE
        .iter()
        .find(|entry| entry.suffix == suffix)
        .map(|entry| (entry.format, entry.filter))
}

impl CreationSet {
    /// Allocate an empty creation set (`cset_new`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a built-in compression filter by name (`cset_add_filter`).
    pub fn add_filter(&mut self, filter: impl Into<String>) {
        self.filters.push(FilterSpec {
            program: false,
            filter_name: filter.into(),
        });
    }

    /// Append an external compression program filter (`cset_add_filter_program`).
    pub fn add_filter_program(&mut self, program: impl Into<String>) {
        self.filters.push(FilterSpec {
            program: true,
            filter_name: program.into(),
        });
    }

    /// Set or replace the target output archive format name (`cset_set_format`).
    pub fn set_format(&mut self, format: impl Into<String>) {
        self.create_format = Some(format.into());
    }

    /// Return the configured output archive format name, if any (`cset_get_format`).
    pub fn get_format(&self) -> Option<&str> {
        self.create_format.as_deref()
    }

    /// Return the ordered slice of configured filters.
    #[allow(dead_code)] // Used by write module and tests.
    pub fn filters(&self) -> &[FilterSpec] {
        &self.filters
    }

    /// Register any `--use-compress-program` filters on `reader`
    /// (`cset_read_support_filter_program`).
    ///
    /// Returns the number of program filters registered.
    #[allow(dead_code)] // Used by read module.
    pub fn read_support_filter_program(&self, reader: &mut ArchiveReader<'_>) -> usize {
        let mut count = 0usize;
        for f in &self.filters {
            if f.program {
                let _ = reader.support_filter_program(f.filter_name.clone());
                count += 1;
            }
        }
        count
    }

    /// Attach all configured write filters to `writer` (`cset_write_add_filters`).
    ///
    /// Returns `Ok(count)` on success (including `ARCHIVE_WARN`), or
    /// `Err((failing_filter_name, error))` if adding a filter fails.
    #[allow(dead_code)] // Used by write module.
    pub fn write_add_filters(
        &self,
        writer: &mut ArchiveWriter<'_>,
    ) -> Result<usize, (String, ArchiveError)> {
        let mut count = 0usize;
        for f in &self.filters {
            let res = if f.program {
                writer.add_filter_program(f.filter_name.clone())
            } else {
                writer.add_filter_by_name(&f.filter_name)
            };
            if let Err(err) = res {
                return Err((f.filter_name.clone(), err));
            }
            count += 1;
        }
        Ok(count)
    }

    /// Resolve format and chained compression filters from `filename` suffixes
    /// (`cset_auto_compress`).
    ///
    /// Mirrors `tar/creation_set.c` semantics:
    /// - Peels recognized suffixes from right to left (e.g. `a.tar.gz.uu` ->
    ///   format `"paxr"`, filters `["gzip", "uuencode"]`).
    /// - Stops peeling once a suffix specifies a format or is unrecognized.
    /// - If at least one filter was resolved, replaces any prior filters with
    ///   the reversed (inner-to-outer) filter list and returns `true`.
    /// - If no filters were resolved (including format-only suffixes like
    ///   `.zip` or `.tar`), restores any prior filters and returns `false`
    ///   (while keeping any resolved format).
    pub fn auto_compress(&mut self, filename: &str) -> bool {
        let old_filters = std::mem::take(&mut self.filters);
        let mut remaining = filename;

        while let Some(dot_idx) = remaining.rfind('.') {
            let suffix = &remaining[dot_idx..];
            let Some((format, filter)) = lookup_suffix(suffix) else {
                break;
            };
            if let Some(filter_name) = filter {
                self.add_filter(filter_name);
            }
            if let Some(format_name) = format {
                self.set_format(format_name);
                break;
            }
            remaining = &remaining[..dot_idx];
        }

        if !self.filters.is_empty() {
            self.filters.reverse();
            true
        } else {
            self.filters = old_filters;
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Creation input items (@archive, inline -C, -T/--files-from)
// ---------------------------------------------------------------------------

/// A single item yielded while processing positional arguments or `-T` lists
/// in archive-creation modes (`-c`, `-r`, `-u`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Used by write module.
pub enum CreationItem {
    /// Change directory (`-C <dir>`).
    Chdir(String),
    /// Append entries from another archive (`@<archive>`, where `"-"` means stdin).
    Archive(String),
    /// Archive a filesystem path relative to the current (or pending `-C`) directory.
    Path(String),
}

/// Errors encountered while parsing positional creation arguments or `-T` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Used by write module.
pub enum CreationInputError {
    /// Trailing `-C` in positional arguments with no directory following it.
    MissingChdirArg,
    /// Empty directory argument `-C ''`.
    EmptyChdirArg,
    /// `-T` file ended immediately after a `-C` line.
    UnexpectedEofAfterChdir,
    /// I/O error reading `-T` file.
    Io(String),
}

impl std::fmt::Display for CreationInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingChdirArg => f.write_str("Missing argument for -C"),
            Self::EmptyChdirArg => f.write_str("Meaningless argument for -C: ''"),
            Self::UnexpectedEofAfterChdir => {
                f.write_str("Unexpected end of filename list; directory expected after -C")
            }
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

/// Parse positional creation arguments into an ordered list of [`CreationItem`]s,
/// mirroring the positional-arg loop in `write_archive()` (`tar/write.c`):
/// - `-C<dir>` or `-C <dir>` -> [`CreationItem::Chdir`]
/// - `@<archive>` -> [`CreationItem::Archive`] (stripped of leading `'@'`)
/// - anything else -> [`CreationItem::Path`]
#[allow(dead_code)] // Used by write module.
pub fn parse_positional_creation_args(
    args: &[String],
) -> Result<Vec<CreationItem>, CreationInputError> {
    let mut items = Vec::with_capacity(args.len());
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("-C") {
            let dir = if rest.is_empty() {
                i += 1;
                let Some(next) = args.get(i) else {
                    return Err(CreationInputError::MissingChdirArg);
                };
                if next.is_empty() {
                    return Err(CreationInputError::EmptyChdirArg);
                }
                next.as_str()
            } else {
                rest
            };
            items.push(CreationItem::Chdir(dir.to_owned()));
        } else if let Some(archive_name) = arg.strip_prefix('@') {
            items.push(CreationItem::Archive(archive_name.to_owned()));
        } else {
            items.push(CreationItem::Path(arg.clone()));
        }
        i += 1;
    }

    Ok(items)
}

/// Streaming reader over `-T` / `--files-from` entries, matching
/// `archive_names_from_file()` in `tar/write.c`.
///
/// When `null_separator` is `false`, a line equal to `"-C"` switches the next
/// line into [`CreationItem::Chdir`]. When `null_separator` is `true`, `"-C"`
/// is treated as an ordinary filename.
#[allow(dead_code)] // Used by write module.
pub struct NamesFromFile<R: Read = Box<dyn Read>> {
    reader: LineReader<R>,
    null_separator: bool,
    next_line_is_dir: bool,
}

#[allow(dead_code)] // Used by write module.
impl NamesFromFile<Box<dyn Read>> {
    /// Open a `-T` file list (`"-"` reads from stdin).
    pub fn open(path: impl AsRef<Path>, null_separator: bool) -> io::Result<Self> {
        let reader = LineReader::open(path, null_separator)?;
        Ok(Self {
            reader,
            null_separator,
            next_line_is_dir: false,
        })
    }
}

#[allow(dead_code)] // Used by write module.
impl<R: Read> NamesFromFile<R> {
    /// Wrap any [`Read`] stream as a `-T` filename list reader.
    pub fn from_reader(reader: R, null_separator: bool) -> Self {
        Self {
            reader: LineReader::from_reader(reader, null_separator),
            null_separator,
            next_line_is_dir: false,
        }
    }

    /// Read the next [`CreationItem`] from the `-T` stream.
    ///
    /// Returns `Ok(None)` cleanly on EOF, or `Err(CreationInputError)` on empty
    /// `-C ''`, dangling `-C` at EOF, or I/O error.
    pub fn next_item(&mut self) -> Result<Option<CreationItem>, CreationInputError> {
        loop {
            let line = self
                .reader
                .next_line()
                .map_err(|e| CreationInputError::Io(e.to_string()))?;

            let Some(bytes) = line else {
                if self.next_line_is_dir {
                    self.next_line_is_dir = false;
                    return Err(CreationInputError::UnexpectedEofAfterChdir);
                }
                return Ok(None);
            };

            let text = String::from_utf8_lossy(bytes).into_owned();
            if self.next_line_is_dir {
                self.next_line_is_dir = false;
                if text.is_empty() {
                    return Err(CreationInputError::EmptyChdirArg);
                }
                return Ok(Some(CreationItem::Chdir(text)));
            }

            if !self.null_separator && text == "-C" {
                self.next_line_is_dir = true;
                continue;
            }

            return Ok(Some(CreationItem::Path(text)));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use libarchive_pure::compat::{ArchiveReader, ArchiveWriter, FilterCode};

    use super::*;

    #[test]
    fn auto_compress_resolves_single_and_chained_suffixes() {
        let mut cset = CreationSet::new();
        assert!(cset.auto_compress("backup.tar.gz"));
        assert_eq!(cset.get_format(), Some("paxr"));
        assert_eq!(
            cset.filters(),
            &[FilterSpec {
                program: false,
                filter_name: "gzip".to_owned(),
            }]
        );

        // Chained suffix: inner filter (gzip) first, outer filter (uuencode) second.
        let mut chained = CreationSet::new();
        assert!(chained.auto_compress("/tmp/archive.tar.gz.uu"));
        assert_eq!(chained.get_format(), Some("paxr"));
        let names: Vec<&str> = chained
            .filters()
            .iter()
            .map(|f| f.filter_name.as_str())
            .collect();
        assert_eq!(names, vec!["gzip", "uuencode"]);

        // Compound tar shorthand extensions.
        for (name, expected_filter) in [
            ("a.tgz", "gzip"),
            ("a.taz", "gzip"),
            ("a.tbz", "bzip2"),
            ("a.tbz2", "bzip2"),
            ("a.tz2", "bzip2"),
            ("a.txz", "xz"),
            ("a.tlz", "lzma"),
            ("a.tzo", "lzop"),
            ("a.tZ", "compress"),
            ("a.taZ", "compress"),
            ("a.tzst", "zstd"),
        ] {
            let mut cs = CreationSet::new();
            assert!(cs.auto_compress(name), "expected filter for {name}");
            assert_eq!(cs.get_format(), Some("paxr"));
            assert_eq!(cs.filters().len(), 1);
            assert_eq!(cs.filters()[0].filter_name, expected_filter);
        }
    }

    #[test]
    fn auto_compress_format_only_preserves_prior_filters_and_returns_false() {
        let mut cset = CreationSet::new();
        cset.add_filter("gzip");

        // `.zip` sets format to "zip" with no filter -> returns false & keeps prior filters.
        assert!(!cset.auto_compress("out.zip"));
        assert_eq!(cset.get_format(), Some("zip"));
        assert_eq!(cset.filters().len(), 1);
        assert_eq!(cset.filters()[0].filter_name, "gzip");

        // Format-only suffix without prior filters.
        let mut cset2 = CreationSet::new();
        assert!(!cset2.auto_compress("out.7z"));
        assert_eq!(cset2.get_format(), Some("7zip"));
        assert!(cset2.filters().is_empty());

        // Unknown extension leaves format/filters unchanged.
        let mut cset3 = CreationSet::new();
        cset3.set_format("ustar");
        cset3.add_filter("xz");
        assert!(!cset3.auto_compress("out.unknown"));
        assert_eq!(cset3.get_format(), Some("ustar"));
        assert_eq!(cset3.filters()[0].filter_name, "xz");
    }

    #[test]
    fn auto_compress_replaces_prior_filters_when_suffix_adds_filter() {
        let mut cset = CreationSet::new();
        cset.add_filter("gzip");
        assert!(cset.auto_compress("out.tar.zst"));
        assert_eq!(cset.get_format(), Some("paxr"));
        assert_eq!(cset.filters().len(), 1);
        assert_eq!(cset.filters()[0].filter_name, "zstd");
    }

    #[test]
    fn write_add_filters_attaches_valid_and_reports_invalid() {
        let mut cset = CreationSet::new();
        cset.add_filter("gzip");
        cset.add_filter("b64encode");

        let mut writer = ArchiveWriter::new();
        let added = cset.write_add_filters(&mut writer).unwrap();
        assert_eq!(added, 2);
        assert_eq!(writer.active_filter_names(), vec!["gzip", "b64encode"]);
        assert_eq!(
            writer.active_filter_codes(),
            vec![FilterCode::Gzip, FilterCode::Uu]
        );

        let mut bad = CreationSet::new();
        bad.add_filter("not-a-real-filter");
        let mut writer2 = ArchiveWriter::new();
        let (bad_name, _err) = bad.write_add_filters(&mut writer2).unwrap_err();
        assert_eq!(bad_name, "not-a-real-filter");
    }

    #[test]
    fn read_support_filter_program_counts_only_program_filters() {
        let mut cset = CreationSet::new();
        cset.add_filter("gzip");
        cset.add_filter_program("my-custom-comp");

        let mut reader = ArchiveReader::new();
        assert_eq!(cset.read_support_filter_program(&mut reader), 1);
    }

    #[test]
    fn parse_positional_args_handles_chdir_at_archive_and_paths() {
        let args: Vec<String> = vec![
            "-C",
            "/tmp/src",
            "file1.txt",
            "-Csub",
            "@other.tar",
            "@-",
            "dir/file2.txt",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let items = parse_positional_creation_args(&args).unwrap();
        assert_eq!(
            items,
            vec![
                CreationItem::Chdir("/tmp/src".to_owned()),
                CreationItem::Path("file1.txt".to_owned()),
                CreationItem::Chdir("sub".to_owned()),
                CreationItem::Archive("other.tar".to_owned()),
                CreationItem::Archive("-".to_owned()),
                CreationItem::Path("dir/file2.txt".to_owned()),
            ]
        );

        assert_eq!(
            parse_positional_creation_args(&["-C".to_owned()]),
            Err(CreationInputError::MissingChdirArg)
        );
        assert_eq!(
            parse_positional_creation_args(&["-C".to_owned(), String::new()]),
            Err(CreationInputError::EmptyChdirArg)
        );
    }

    #[test]
    fn names_from_file_handles_chdir_lines_and_null_mode() {
        // Normal newline-delimited mode: "-C" switches next line to Chdir.
        let data = b"a.txt\n-C\n/some/dir\nb.txt\n";
        let mut nff = NamesFromFile::from_reader(Cursor::new(data.as_slice()), false);
        assert_eq!(
            nff.next_item().unwrap(),
            Some(CreationItem::Path("a.txt".to_owned()))
        );
        assert_eq!(
            nff.next_item().unwrap(),
            Some(CreationItem::Chdir("/some/dir".to_owned()))
        );
        assert_eq!(
            nff.next_item().unwrap(),
            Some(CreationItem::Path("b.txt".to_owned()))
        );
        assert_eq!(nff.next_item().unwrap(), None);

        // Dangling "-C" at EOF errors.
        let mut dangling = NamesFromFile::from_reader(Cursor::new(b"-C\n".as_slice()), false);
        assert_eq!(
            dangling.next_item(),
            Err(CreationInputError::UnexpectedEofAfterChdir)
        );

        // Null-delimited mode: "-C" is a literal filename, not a directive.
        let null_data = b"-C\0file with\nnewline\0";
        let mut nff_null = NamesFromFile::from_reader(Cursor::new(null_data.as_slice()), true);
        assert_eq!(
            nff_null.next_item().unwrap(),
            Some(CreationItem::Path("-C".to_owned()))
        );
        assert_eq!(
            nff_null.next_item().unwrap(),
            Some(CreationItem::Path("file with\nnewline".to_owned()))
        );
        assert_eq!(nff_null.next_item().unwrap(), None);
    }
}
