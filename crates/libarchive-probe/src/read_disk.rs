//! `libarchive-probe read-disk` subcommand.
//!
//! Syntax:
//! `read-disk [--physical|--logical] --path <dir>`
//!
//! Changes the working directory into `<dir>` and traverses `.` using
//! [`ArchiveReadDisk`].

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use crate::hash::to_hex_lower;
use libarchive_pure::compat::{ArchiveEntry, ArchiveReadDisk, ArchiveStatus, SymlinkMode};

use crate::json::JsonWriter;
use crate::{split_flag_value, ProbeError};

/// Parsed CLI options for `read-disk`.
#[derive(Debug, Clone)]
pub struct ReadDiskArgs {
    pub symlink_mode: SymlinkMode,
    pub path: OsString,
}

struct DiskEntryRecord {
    pathname: Vec<u8>,
    filetype: &'static str,
    mode: u32,
    size: i64,
    nlink: u32,
    uid: i64,
    gid: i64,
    uname: Option<Vec<u8>>,
    gname: Option<Vec<u8>>,
    mtime: Option<i64>,
    mtime_nsec: u32,
    symlink: Option<Vec<u8>>,
    rdevmajor: u32,
    rdevminor: u32,
    fflags: Option<String>,
    xattrs: Vec<(Vec<u8>, String)>,
    sparse: Vec<(i64, i64)>,
}

/// Parse CLI arguments for the `read-disk` subcommand.
pub fn parse_args(args: &[OsString]) -> Result<ReadDiskArgs, ProbeError> {
    let mut symlink_mode = SymlinkMode::Physical;
    let mut path: Option<OsString> = None;

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--physical" {
            symlink_mode = SymlinkMode::Physical;
            i += 1;
            continue;
        }
        if args[i] == "--logical" {
            symlink_mode = SymlinkMode::Logical;
            i += 1;
            continue;
        }
        if args[i] == "--hybrid" {
            symlink_mode = SymlinkMode::Hybrid;
            i += 1;
            continue;
        }
        if let Some(val) = split_flag_value(args, &mut i, "--path")? {
            path = Some(val);
            continue;
        }
        return Err(ProbeError::Cli(format!(
            "unknown read-disk argument: '{}'",
            args[i].to_string_lossy()
        )));
    }

    let path = path.ok_or_else(|| ProbeError::Cli("read-disk requires --path <dir>".into()))?;
    Ok(ReadDiskArgs { symlink_mode, path })
}

/// Execute the `read-disk` subcommand and write its JSON result to `out`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let parsed = parse_args(args)?;
    let json = run_read_disk(&parsed)?;
    writeln!(out, "{json}").map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
    Ok(())
}

/// Chdir into `args.path`, traverse `.` with [`ArchiveReadDisk`], and encode JSON.
pub fn run_read_disk(args: &ReadDiskArgs) -> Result<String, ProbeError> {
    std::env::set_current_dir(Path::new(&args.path)).map_err(|e| {
        ProbeError::Cli(format!(
            "failed to chdir into '{}': {e}",
            Path::new(&args.path).display()
        ))
    })?;

    let mut disk = ArchiveReadDisk::new();
    match args.symlink_mode {
        SymlinkMode::Physical => disk
            .set_symlink_physical()
            .map_err(|e| ProbeError::Archive(e.to_string()))?,
        SymlinkMode::Logical => disk
            .set_symlink_logical()
            .map_err(|e| ProbeError::Archive(e.to_string()))?,
        SymlinkMode::Hybrid => disk
            .set_symlink_hybrid()
            .map_err(|e| ProbeError::Archive(e.to_string()))?,
        _ => disk
            .set_symlink_physical()
            .map_err(|e| ProbeError::Archive(e.to_string()))?,
    }
    disk.set_standard_lookup()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    disk.open(".")
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    let mut entries: Vec<DiskEntryRecord> = Vec::new();
    let mut entry = ArchiveEntry::new();

    loop {
        match disk.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => break,
            Ok(ArchiveStatus::Retry) => continue,
            Ok(ArchiveStatus::Ok | ArchiveStatus::Warn) => {
                entries.push(extract_disk_entry(&mut entry));
                if disk.can_descend() {
                    disk.descend()
                        .map_err(|e| ProbeError::Archive(e.to_string()))?;
                }
            }
            Ok(_) => {
                let msg = disk
                    .error_string()
                    .unwrap_or("Failed reading directory entry")
                    .to_owned();
                let _ = disk.close();
                return Err(ProbeError::Archive(msg));
            }
            Err(err) => {
                let _ = disk.close();
                return Err(ProbeError::Archive(err.to_string()));
            }
        }
    }

    disk.close()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    Ok(encode_disk_entries(&entries))
}

fn extract_disk_entry(entry: &mut ArchiveEntry) -> DiskEntryRecord {
    let pathname = entry.pathname_bytes().unwrap_or(b"").to_vec();
    let filetype = entry.file_type().as_probe_str();
    let mode = entry.perm();
    let size = entry.size();
    let nlink = entry.nlink();
    let uid = entry.uid();
    let gid = entry.gid();
    let uname = entry.uname_bytes().map(<[u8]>::to_vec);
    let gname = entry.gname_bytes().map(<[u8]>::to_vec);
    let mtime = if entry.mtime_is_set() {
        Some(entry.mtime())
    } else {
        None
    };
    let mtime_nsec = if entry.mtime_is_set() {
        entry.mtime_nsec()
    } else {
        0
    };
    let symlink = entry.symlink_bytes().map(<[u8]>::to_vec);
    let rdevmajor = entry.rdevmajor();
    let rdevminor = entry.rdevminor();
    let fflags = entry.fflags_text().map(str::to_owned);

    let xattrs = entry
        .xattrs()
        .iter()
        .map(|x| (x.name_bytes().to_vec(), to_hex_lower(x.value())))
        .collect();

    let mut sparse = Vec::new();
    let _ = entry.sparse_reset();
    while let Some((offset, length)) = entry.sparse_next() {
        sparse.push((offset, length));
    }

    DiskEntryRecord {
        pathname,
        filetype,
        mode,
        size,
        nlink,
        uid,
        gid,
        uname,
        gname,
        mtime,
        mtime_nsec,
        symlink,
        rdevmajor,
        rdevminor,
        fflags,
        xattrs,
        sparse,
    }
}

fn encode_disk_entries(entries: &[DiskEntryRecord]) -> String {
    let mut w = JsonWriter::new();
    w.begin_object();
    w.begin_array_field("entries");
    for e in entries {
        w.begin_object();
        w.field_bytes("pathname", &e.pathname);
        w.field_str("filetype", e.filetype);
        w.field_u32("mode", e.mode);
        w.field_i64("size", e.size);
        w.field_u32("nlink", e.nlink);
        w.field_i64("uid", e.uid);
        w.field_i64("gid", e.gid);
        w.field_opt_bytes("uname", e.uname.as_deref());
        w.field_opt_bytes("gname", e.gname.as_deref());
        w.field_opt_i64("mtime", e.mtime);
        w.field_u32("mtime_nsec", e.mtime_nsec);
        w.field_opt_bytes("symlink", e.symlink.as_deref());
        w.field_u32("rdevmajor", e.rdevmajor);
        w.field_u32("rdevminor", e.rdevminor);
        w.field_opt_str("fflags", e.fflags.as_deref());

        w.begin_array_field("xattrs");
        for (name, hex) in &e.xattrs {
            w.begin_object();
            w.field_bytes("name", name);
            w.field_str("hex", hex);
            w.end_object();
        }
        w.end_array();

        w.begin_array_field("sparse");
        for &(offset, length) in &e.sparse {
            w.begin_object();
            w.field_i64("offset", offset);
            w.field_i64("length", length);
            w.end_object();
        }
        w.end_array();

        w.end_object();
    }
    w.end_array();
    w.end_object();
    w.into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    static CWD_LOCK: Mutex<()> = Mutex::new(());
    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct CwdGuard(std::path::PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    #[test]
    fn read_disk_physical_and_logical_traversal() {
        let _guard = CWD_LOCK.lock().unwrap();
        let orig_cwd = std::env::current_dir().unwrap();
        let _restore = CwdGuard(orig_cwd);

        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "libarchive-probe-readdisk-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/hello.txt"), b"12345").unwrap();
        symlink("sub/hello.txt", root.join("link.txt")).unwrap();

        let phys = run_read_disk(&ReadDiskArgs {
            symlink_mode: SymlinkMode::Physical,
            path: root.as_os_str().to_os_string(),
        })
        .unwrap();
        assert!(phys.contains(r#""pathname":".""#), "phys={phys}");
        assert!(
            phys.contains(r#""pathname":"./sub/hello.txt""#),
            "phys={phys}"
        );
        assert!(
            phys.contains(r#""pathname":"./link.txt","filetype":"symlink""#),
            "phys={phys}"
        );
        assert!(phys.contains(r#""symlink":"sub/hello.txt""#), "phys={phys}");

        let logical = run_read_disk(&ReadDiskArgs {
            symlink_mode: SymlinkMode::Logical,
            path: root.as_os_str().to_os_string(),
        })
        .unwrap();
        assert!(
            logical.contains(r#""pathname":"./link.txt","filetype":"file""#),
            "logical={logical}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
