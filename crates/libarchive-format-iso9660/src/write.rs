//! ISO9660 (ECMA-119) [`WriteFormat`] implementation with Rock Ridge
//! (RRIP/SUSP), Joliet (UCS-2 / UTF-16BE), El Torito bootable CD, and zisofs
//! paged-zlib compression support.
//!
//! Mirrors `libarchive/archive_write_set_format_iso9660.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{btree_map::Entry, BTreeMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be16enc, le32dec};
use libarchive_core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use libarchive_core::options::OptionOutcome;
use libarchive_core::parse_date::LocalTimeZone;
use libarchive_core::string::StringConv;
use libarchive_core::time::{days_from_civil, unix_to_local_with_tz, weekday_from_days};
use libarchive_core::version::archive_version_string;
use libarchive_engine::{WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use libarchive_filters::{zlib_compress, zlib_decompress};

use crate::write_rockridge::{
    set_date_time, set_date_time_null, set_directory_record_rr, set_num_711, set_num_721,
    set_num_722, set_num_723, set_num_731, set_num_732, set_num_733, set_time_915,
    write_rrip_er_block, DirRecType, ExtraRecordList, RockRidgeMode, RrEntryInfo,
    LOGICAL_BLOCK_SIZE,
};

// ---------------------------------------------------------------------------
// ISO9660 / El Torito / zisofs layout constants
// ---------------------------------------------------------------------------

const LOGICAL_BLOCK_BITS: u32 = 11;
const PATH_TABLE_BLOCK_SIZE: usize = 4096;

const SYSTEM_AREA_BLOCK: u32 = 16;
const PRIMARY_VOLUME_DESCRIPTOR_BLOCK: u32 = 1;
const SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK: u32 = 1;
const BOOT_RECORD_DESCRIPTOR_BLOCK: u32 = 1;
const VOLUME_DESCRIPTOR_SET_TERMINATOR_BLOCK: u32 = 1;
const NON_ISO_FILE_SYSTEM_INFORMATION_BLOCK: u32 = 1;
const RRIP_ER_BLOCK: u32 = 1;
const PADDING_BLOCK: u32 = 150;

const FD_1_2M_SIZE: u64 = 1024 * 1200;
const FD_1_44M_SIZE: u64 = 1024 * 1440;
const FD_2_88M_SIZE: u64 = 1024 * 2880;
const MULTI_EXTENT_SIZE: u64 = 1u64 << 32; // 4 GiB
const MAX_DEPTH: usize = 8;

const FILE_FLAG_DIRECTORY: u8 = 0x02;
const FILE_FLAG_MULTI_EXTENT: u8 = 0x80;

const ABSTRACT_FILE_SIZE: usize = 37;
const APPLICATION_IDENTIFIER_SIZE: usize = 128;
const BIBLIO_FILE_SIZE: usize = 37;
const COPYRIGHT_FILE_SIZE: usize = 37;
const PUBLISHER_IDENTIFIER_SIZE: usize = 128;
const VOLUME_IDENTIFIER_SIZE: usize = 32;

const BOOT_PLATFORM_X86: u8 = 0;
const BOOT_LOAD_SIZE_DEFAULT: u16 = 4;

const BOOT_MEDIA_NO_EMULATION: u8 = 0;
const BOOT_MEDIA_1_2M_DISKETTE: u8 = 1;
const BOOT_MEDIA_1_44M_DISKETTE: u8 = 2;
const BOOT_MEDIA_2_88M_DISKETTE: u8 = 3;
const BOOT_MEDIA_HARD_DISK: u8 = 4;

const ZISOFS_MAGIC: [u8; 8] = [0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07];
const ZF_HEADER_SIZE: usize = 16;
const ZF_LOG2_BS: u8 = 15;
const ZF_BLOCK_SIZE: usize = 1usize << ZF_LOG2_BS; // 32 KiB

const MAX_JOLIET_ID_NUM: u32 = 46_656; // 36^3
const WB_BUFFMAX: usize = LOGICAL_BLOCK_SIZE * 32; // 64 KiB
const MAX_PATH_COMPONENT_BYTES: usize = 255;

/// Static character validity tables matching ECMA-119 a/a1/d/d1 character sets.
const A_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 60-6F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 70-7F
];

const A1_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60-6F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, // 70-7F
];

const D_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 60-6F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 70-7F
];

const D1_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60-6F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, // 70-7F
];

// ---------------------------------------------------------------------------
// Options & enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JolietMode {
    Disabled,
    Enabled,
    LongName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootTypeOpt {
    Auto,
    NoEmulation,
    Fd,
    HardDisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VddType {
    Primary,
    Joliet,
    Enhanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VdType {
    BootRecord = 0,
    Primary = 1,
    Supplementary = 2,
    Terminator = 255,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vdc {
    Std,
    Lowercase,
    Ucs2,
    Ucs2Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharType {
    AChar,
    DChar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootRole {
    None,
    BootCatalog,
    BootImage,
}

#[derive(Debug, Clone)]
struct IsoOptions {
    abstract_file: bool,
    application_id: bool,
    allow_vernum: bool,
    biblio_file: bool,
    boot: bool,
    boot_catalog: bool,
    boot_info_table: bool,
    boot_load_seg: bool,
    boot_load_size: bool,
    boot_type: BootTypeOpt,
    compression_level: bool,
    copyright_file: bool,
    iso_level: u8,
    joliet: JolietMode,
    limit_depth: bool,
    limit_dirs: bool,
    pad: bool,
    publisher: bool,
    rr: RockRidgeMode,
    volume_id: bool,
    zisofs: bool,
}

impl Default for IsoOptions {
    fn default() -> Self {
        Self {
            abstract_file: false,
            application_id: false,
            allow_vernum: true,
            biblio_file: false,
            boot: false,
            boot_catalog: false,
            boot_info_table: false,
            boot_load_seg: false,
            boot_load_size: false,
            boot_type: BootTypeOpt::Auto,
            compression_level: false,
            copyright_file: false,
            iso_level: 1,
            joliet: JolietMode::Enabled,
            limit_depth: true,
            limit_dirs: true,
            pad: true,
            publisher: false,
            rr: RockRidgeMode::Useful,
            volume_id: false,
            zisofs: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Temporary payload staging file (O(1) memory, zero unsafe)
// ---------------------------------------------------------------------------

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempStage {
    file: File,
    cleanup_path: Option<PathBuf>,
    buf: Vec<u8>,
    buf_start: u64,
    file_len: u64,
}

impl std::fmt::Debug for TempStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempStage")
            .field("buf_start", &self.buf_start)
            .field("buf_len", &self.buf.len())
            .field("file_len", &self.file_len)
            .finish()
    }
}

impl Drop for TempStage {
    fn drop(&mut self) {
        if let Some(ref p) = self.cleanup_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl TempStage {
    fn create() -> ArchiveResult<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        for attempt in 0..1000u32 {
            let seq = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let name = format!("libarchive-iso9660-{pid}-{nanos}-{seq}-{attempt}.tmp");
            let path = dir.join(name);
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(file) => {
                    // On Unix, unlink immediately so the file is reclaimed even
                    // if the process exits abnormally. Keep cleanup_path only
                    // if unlinking failed (e.g. non-Unix platforms).
                    let cleanup_path = if std::fs::remove_file(&path).is_ok() {
                        None
                    } else {
                        Some(path)
                    };
                    return Ok(Self {
                        file,
                        cleanup_path,
                        buf: Vec::with_capacity(WB_BUFFMAX),
                        buf_start: 0,
                        file_len: 0,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(ArchiveError::fatal(
                        e.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                        format!("Couldn't create temporary file: {e}"),
                    ));
                }
            }
        }
        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Couldn't create temporary file: exhausted unique filenames",
        ))
    }

    #[inline]
    fn current_offset(&self) -> u64 {
        self.buf_start + self.buf.len() as u64
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.file
            .seek(SeekFrom::Start(self.buf_start))
            .map_err(temp_io_err("Can't seek temporary file"))?;
        self.file
            .write_all(&self.buf)
            .map_err(temp_io_err("Can't write to temporary file"))?;
        self.buf_start += self.buf.len() as u64;
        if self.buf_start > self.file_len {
            self.file_len = self.buf_start;
        }
        self.buf.clear();
        Ok(())
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.buf.is_empty() && data.len() > 16 * 1024 {
            let rem = data.len() % LOGICAL_BLOCK_SIZE;
            let direct = data.len() - rem;
            self.file
                .seek(SeekFrom::Start(self.buf_start))
                .map_err(temp_io_err("Can't seek temporary file"))?;
            self.file
                .write_all(&data[..direct])
                .map_err(temp_io_err("Can't write to temporary file"))?;
            self.buf_start += direct as u64;
            if self.buf_start > self.file_len {
                self.file_len = self.buf_start;
            }
            data = &data[direct..];
        }
        while !data.is_empty() {
            let space = WB_BUFFMAX.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush()?;
                continue;
            }
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= WB_BUFFMAX {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn write_zeros(&mut self, mut count: u64) -> ArchiveResult<()> {
        const ZEROS: [u8; 4096] = [0u8; 4096];
        while count > 0 {
            let chunk = (count as usize).min(ZEROS.len());
            self.write_bytes(&ZEROS[..chunk])?;
            count -= chunk as u64;
        }
        Ok(())
    }

    fn write_padding(&mut self, csize: u64) -> ArchiveResult<()> {
        let rem = (csize % LOGICAL_BLOCK_SIZE as u64) as usize;
        if rem != 0 {
            self.write_zeros((LOGICAL_BLOCK_SIZE - rem) as u64)?;
        }
        Ok(())
    }

    fn seek(&mut self, off: u64) -> ArchiveResult<()> {
        self.flush()?;
        if off > self.file_len {
            self.buf_start = self.file_len;
            let gap = off - self.file_len;
            self.write_zeros(gap)?;
            self.flush()?;
        }
        self.file
            .seek(SeekFrom::Start(off))
            .map_err(temp_io_err("Can't seek temporary file"))?;
        self.buf_start = off;
        Ok(())
    }

    fn read_at(&mut self, off: u64, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.flush()?;
        self.file
            .seek(SeekFrom::Start(off))
            .map_err(temp_io_err("Can't seek temporary file"))?;
        let mut total = 0usize;
        while total < dst.len() {
            let n = self
                .file
                .read(&mut dst[total..])
                .map_err(temp_io_err("Can't read temporary file"))?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    fn read_exact_at(&mut self, off: u64, dst: &mut [u8]) -> ArchiveResult<()> {
        let n = self.read_at(off, dst)?;
        if n < dst.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Can't read temporary file({n})"),
            ));
        }
        Ok(())
    }

    fn copy_range_to_stream(
        &mut self,
        mut off: u64,
        mut size: u64,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        self.flush()?;
        self.file
            .seek(SeekFrom::Start(off))
            .map_err(temp_io_err("Can't seek temporary file"))?;
        let mut chunk = vec![0u8; WB_BUFFMAX];
        while size > 0 {
            let want = (size as usize).min(chunk.len());
            let mut got = 0usize;
            while got < want {
                let n = self
                    .file
                    .read(&mut chunk[got..want])
                    .map_err(temp_io_err("Can't read temporary file"))?;
                if n == 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Can't read temporary file(0)",
                    ));
                }
                got += n;
            }
            stream.write_bytes(&chunk[..want], ctx)?;
            off += want as u64;
            let _ = off;
            size -= want as u64;
        }
        Ok(())
    }
}

fn temp_io_err(prefix: &'static str) -> impl FnOnce(std::io::Error) -> ArchiveError {
    move |e| {
        ArchiveError::fatal(
            e.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
            format!("{prefix}: {e}"),
        )
    }
}

// ---------------------------------------------------------------------------
// Buffered stream emitter (used during close())
// ---------------------------------------------------------------------------

struct StreamBuf {
    buf: Vec<u8>,
}

impl StreamBuf {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(WB_BUFFMAX),
        }
    }

    fn write_bytes(&mut self, mut data: &[u8], ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        while !data.is_empty() {
            let space = WB_BUFFMAX.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_blocks(ctx)?;
                continue;
            }
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= WB_BUFFMAX - LOGICAL_BLOCK_SIZE {
                self.flush_blocks(ctx)?;
            }
        }
        Ok(())
    }

    fn write_zeros(&mut self, mut count: u64, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        const ZEROS: [u8; 4096] = [0u8; 4096];
        while count > 0 {
            let take = (count as usize).min(ZEROS.len());
            self.write_bytes(&ZEROS[..take], ctx)?;
            count -= take as u64;
        }
        Ok(())
    }

    fn flush_blocks(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let full = (self.buf.len() / LOGICAL_BLOCK_SIZE) * LOGICAL_BLOCK_SIZE;
        if full == 0 {
            return Ok(());
        }
        ctx.write_output(&self.buf[..full])?;
        let rem = self.buf.len() - full;
        if rem > 0 {
            self.buf.copy_within(full.., 0);
        }
        self.buf.truncate(rem);
        Ok(())
    }

    fn finish(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if !self.buf.is_empty() {
            ctx.write_output(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Arena-backed file & directory tree structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EntId(usize);

#[derive(Debug, Clone, Default)]
struct ContentExtent {
    offset_of_temp: u64,
    size: u64,
    blocks: u32,
    location: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct ZisofsMeta {
    header_size: u8,
    log2_bs: u8,
    uncompressed_size: u32,
}

#[derive(Debug, Clone)]
struct IsoFile {
    entry: ArchiveEntry,
    parentdir: Vec<u8>,
    basename: Vec<u8>,
    basename_utf16: Vec<u8>,
    symlink: Vec<u8>,
    dircnt: usize,
    contents: Vec<ContentExtent>,
    write_content: bool,
    hardlink_target: Option<FileId>,
    boot: BootRole,
    zisofs: ZisofsMeta,
}

impl IsoFile {
    fn new(entry: ArchiveEntry) -> Self {
        Self {
            entry,
            parentdir: Vec::new(),
            basename: Vec::new(),
            basename_utf16: Vec::new(),
            symlink: Vec::new(),
            dircnt: 0,
            contents: vec![ContentExtent::default()],
            write_content: false,
            hardlink_target: None,
            boot: BootRole::None,
            zisofs: ZisofsMeta::default(),
        }
    }

    #[inline]
    fn cur_content(&self) -> &ContentExtent {
        self.contents
            .last()
            .expect("IsoFile always has >= 1 extent")
    }

    #[inline]
    fn cur_content_mut(&mut self) -> &mut ContentExtent {
        self.contents
            .last_mut()
            .expect("IsoFile always has >= 1 extent")
    }
}

#[derive(Debug, Clone)]
struct IsoEnt {
    file: FileId,
    parent: EntId,
    children: Vec<EntId>,
    children_map: BTreeMap<Vec<u8>, EntId>,
    subdirs: Vec<EntId>,
    children_sorted: Vec<EntId>,
    dir_number: u32,
    dr_len_vd: usize,
    dr_len_self: usize,
    dr_len_parent: usize,
    dr_len_normal: usize,
    dir_location: u32,
    dir_block: u32,
    identifier: Option<Vec<u8>>,
    ext_off: usize,
    ext_len: usize,
    id_len: usize,
    mb_len: usize,
    rr_parent: Option<EntId>,
    rr_child: Option<EntId>,
    extra_records: ExtraRecordList,
    is_virtual: bool,
    is_dir: bool,
}

impl IsoEnt {
    fn new(file: FileId, parent: EntId, is_dir: bool, is_virtual: bool) -> Self {
        Self {
            file,
            parent,
            children: Vec::new(),
            children_map: BTreeMap::new(),
            subdirs: Vec::new(),
            children_sorted: Vec::new(),
            dir_number: 0,
            dr_len_vd: 0,
            dr_len_self: 0,
            dr_len_parent: 0,
            dr_len_normal: 0,
            dir_location: 0,
            dir_block: 0,
            identifier: None,
            ext_off: 0,
            ext_len: 0,
            id_len: 0,
            mb_len: 0,
            rr_parent: None,
            rr_child: None,
            extra_records: ExtraRecordList::default(),
            is_virtual,
            is_dir,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct PathTableLevel {
    entries: Vec<EntId>,
    sorted: Vec<EntId>,
}

#[derive(Debug, Clone)]
struct IsoTree {
    nodes: Vec<IsoEnt>,
    root: EntId,
    vdd_type: VddType,
    pathtbl: Vec<PathTableLevel>,
    max_depth: usize,
    path_table_block: u32,
    path_table_size: u32,
    location_type_l_path_table: u32,
    location_type_m_path_table: u32,
    total_dir_block: u32,
}

impl IsoTree {
    fn new(vdd_type: VddType, root_file: FileId) -> Self {
        let root = EntId(0);
        let root_ent = IsoEnt::new(root_file, root, true, true);
        Self {
            nodes: vec![root_ent],
            root,
            vdd_type,
            pathtbl: Vec::new(),
            max_depth: 0,
            path_table_block: 0,
            path_table_size: 0,
            location_type_l_path_table: 0,
            location_type_m_path_table: 0,
            total_dir_block: 0,
        }
    }

    #[inline]
    fn get(&self, id: EntId) -> &IsoEnt {
        &self.nodes[id.0]
    }

    #[inline]
    fn get_mut(&mut self, id: EntId) -> &mut IsoEnt {
        &mut self.nodes[id.0]
    }

    fn alloc_node(&mut self, file: FileId, parent: EntId, is_dir: bool, is_virtual: bool) -> EntId {
        let id = EntId(self.nodes.len());
        self.nodes
            .push(IsoEnt::new(file, parent, is_dir, is_virtual));
        id
    }

    fn add_child_tail(&mut self, parent: EntId, child: EntId, basename: &[u8]) -> bool {
        if self.nodes[parent.0].children_map.contains_key(basename) {
            return false;
        }
        let is_dir = self.nodes[child.0].is_dir;
        self.nodes[child.0].parent = parent;
        self.nodes[parent.0]
            .children_map
            .insert(basename.to_vec(), child);
        self.nodes[parent.0].children.push(child);
        if is_dir {
            self.nodes[parent.0].subdirs.push(child);
        }
        true
    }

    fn add_child_head(&mut self, parent: EntId, child: EntId, basename: &[u8]) -> bool {
        if self.nodes[parent.0].children_map.contains_key(basename) {
            return false;
        }
        let is_dir = self.nodes[child.0].is_dir;
        self.nodes[child.0].parent = parent;
        self.nodes[parent.0]
            .children_map
            .insert(basename.to_vec(), child);
        self.nodes[parent.0].children.insert(0, child);
        if is_dir {
            self.nodes[parent.0].subdirs.insert(0, child);
        }
        true
    }

    fn remove_child(&mut self, parent: EntId, child: EntId, basename: &[u8]) {
        self.nodes[parent.0].children.retain(|&c| c != child);
        if self.nodes[child.0].is_dir {
            self.nodes[parent.0].subdirs.retain(|&c| c != child);
        }
        self.nodes[parent.0].children_map.remove(basename);
    }

    fn find_child(&self, parent: EntId, name: &[u8]) -> Option<EntId> {
        self.nodes[parent.0].children_map.get(name).copied()
    }

    fn find_entry(&self, path: &[u8]) -> Option<EntId> {
        let mut cur = self.root;
        let mut found = None;
        for comp in path.split(|&b| b == b'/') {
            if comp.is_empty() {
                continue;
            }
            if !self.nodes[cur.0].is_dir {
                return None;
            }
            let child = self.find_child(cur, comp)?;
            cur = child;
            found = Some(child);
        }
        found
    }

    fn clone_for_joliet(&self, files: &[IsoFile]) -> Self {
        let root_file = self.nodes[self.root.0].file;
        let mut cloned = Self::new(VddType::Joliet, root_file);
        cloned.nodes[0].is_virtual = self.nodes[self.root.0].is_virtual;
        cloned.nodes[0].is_dir = self.nodes[self.root.0].is_dir;

        // Iterative DFS to clone the tree without deep call stacks.
        let mut stack: Vec<(EntId, EntId)> = vec![(self.root, cloned.root)];
        while let Some((src_id, dst_id)) = stack.pop() {
            let children = self.nodes[src_id.0].children.clone();
            for child_src in children {
                let src_ent = &self.nodes[child_src.0];
                let child_dst =
                    cloned.alloc_node(src_ent.file, dst_id, src_ent.is_dir, src_ent.is_virtual);
                let basename = &files[src_ent.file.0].basename;
                let _ = cloned.add_child_tail(dst_id, child_dst, basename);
                if src_ent.is_dir && !src_ent.children.is_empty() {
                    stack.push((child_src, child_dst));
                }
            }
        }
        cloned
    }

    fn alloc_path_table(&mut self, max_depth: usize) {
        self.max_depth = max_depth;
        self.pathtbl = vec![PathTableLevel::default(); max_depth];
    }

    fn collect_dirs(&mut self, start: EntId, start_depth: usize) {
        let mut stack: Vec<(EntId, usize)> = vec![(start, start_depth)];
        while let Some((id, depth)) = stack.pop() {
            if depth >= self.max_depth {
                continue;
            }
            self.pathtbl[depth].entries.push(id);
            if depth + 1 < self.max_depth {
                // Push in reverse so first subdir is visited first (matching C).
                for &sub in self.nodes[id.0].subdirs.iter().rev() {
                    stack.push((sub, depth + 1));
                }
            }
        }
    }

    fn calculate_path_table_size(&mut self) {
        let mut size: usize = 0;
        for level in &self.pathtbl {
            if level.sorted.is_empty() {
                break;
            }
            for &id in &level.sorted {
                let mut len = self.nodes[id.0]
                    .identifier
                    .as_ref()
                    .map(|v| v.len())
                    .unwrap_or(1);
                if (len & 0x01) != 0 {
                    len += 1;
                }
                size += 8 + len;
            }
        }
        self.path_table_size = size as u32;
        self.path_table_block = (size.div_ceil(PATH_TABLE_BLOCK_SIZE)
            * (PATH_TABLE_BLOCK_SIZE / LOGICAL_BLOCK_SIZE)) as u32;
    }
}

#[derive(Debug, Default)]
struct HardlinkGroup {
    files: Vec<FileId>,
}

#[derive(Debug, Default)]
struct ElToritoState {
    catalog_filename: Vec<u8>,
    catalog: Option<EntId>,
    boot_filename: Vec<u8>,
    boot: Option<EntId>,
    platform_id: u8,
    id: Vec<u8>,
    media_type: u8,
    system_type: u8,
    boot_load_seg: u16,
    boot_load_size: u16,
}

#[derive(Debug, Default)]
struct ZisofsWriterState {
    detect_magic: bool,
    making: bool,
    magic_buffer: Vec<u8>,
    block_pointers: Vec<u32>,
    block_buf: Vec<u8>,
    total_size: u64,
    remaining: u64,
    compression_level: u32,
}

// ---------------------------------------------------------------------------
// Iso9660WriteFormat
// ---------------------------------------------------------------------------

/// ISO9660 (ECMA-119) streaming archive writer supporting ISO levels 1–4,
/// Rock Ridge (RRIP/SUSP), Joliet UCS-2/UTF-16BE, El Torito bootable images,
/// and zisofs paged-zlib compression.
#[derive(Debug)]
pub struct Iso9660WriteFormat {
    birth_time: i64,
    birth_time_override: Option<i64>,
    tz: LocalTimeZone,
    temp: Option<TempStage>,

    cur_file: Option<FileId>,
    cur_dirent: EntId,
    cur_dirstr: Vec<u8>,
    bytes_remaining: u64,
    need_multi_extent: bool,

    sconv_to_utf16be: Option<StringConv>,
    sconv_from_utf16be: Option<StringConv>,

    all_files: Vec<IsoFile>,
    data_files: Vec<FileId>,
    hardlinks: BTreeMap<Vec<u8>, HardlinkGroup>,
    detached_hardlinks: Vec<HardlinkGroup>,

    primary: IsoTree,
    joliet: Option<IsoTree>,

    volume_space_size: u32,
    volume_sequence_number: u16,
    total_file_block: u32,
    volume_identifier: String,
    publisher_identifier: String,
    data_preparer_identifier: String,
    application_identifier: String,
    copyright_file_identifier: String,
    abstract_file_identifier: String,
    bibliographic_file_identifier: String,

    location_rrip_er: u32,
    zisofs: ZisofsWriterState,
    directories_too_deep: Option<EntId>,
    dircnt_max: usize,

    el_torito: ElToritoState,
    opt: IsoOptions,
}

impl Default for Iso9660WriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

fn current_uid_gid() -> (i64, i64) {
    #[cfg(unix)]
    {
        (
            i64::from(rustix::process::getuid().as_raw()),
            i64::from(rustix::process::getgid().as_raw()),
        )
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

impl Iso9660WriteFormat {
    /// Create a new ISO9660 writer with libarchive 3.8.12 default options
    /// (`iso-level=1`, `joliet`, `rockridge=useful`, `allow-vernum`,
    /// `limit-depth`, `limit-dirs`, `pad`, `!zisofs`).
    pub fn new() -> Self {
        let (uid, gid) = current_uid_gid();
        let mut root_entry = ArchiveEntry::new();
        root_entry.set_pathname("");
        root_entry.unset_mtime();
        root_entry.unset_atime();
        root_entry.unset_ctime();
        root_entry.set_uid(uid);
        root_entry.set_gid(gid);
        root_entry.set_mode(0o555 | AE_IFDIR);
        root_entry.set_nlink(2);

        let root_file = IsoFile::new(root_entry);
        let root_file_id = FileId(0);
        let primary = IsoTree::new(VddType::Primary, root_file_id);
        let root_ent = primary.root;

        Self {
            birth_time: 0,
            birth_time_override: None,
            tz: LocalTimeZone::local(),
            temp: None,
            cur_file: None,
            cur_dirent: root_ent,
            cur_dirstr: Vec::new(),
            bytes_remaining: 0,
            need_multi_extent: false,
            sconv_to_utf16be: None,
            sconv_from_utf16be: None,
            all_files: vec![root_file],
            data_files: Vec::new(),
            hardlinks: BTreeMap::new(),
            detached_hardlinks: Vec::new(),
            primary,
            joliet: None,
            volume_space_size: 0,
            volume_sequence_number: 1,
            total_file_block: 0,
            volume_identifier: "CDROM".to_owned(),
            publisher_identifier: String::new(),
            data_preparer_identifier: String::new(),
            application_identifier: archive_version_string().to_owned(),
            copyright_file_identifier: String::new(),
            abstract_file_identifier: String::new(),
            bibliographic_file_identifier: String::new(),
            location_rrip_er: 0,
            zisofs: ZisofsWriterState {
                compression_level: 9,
                ..ZisofsWriterState::default()
            },
            directories_too_deep: None,
            dircnt_max: 1,
            el_torito: ElToritoState {
                catalog_filename: b"boot.catalog".to_vec(),
                platform_id: BOOT_PLATFORM_X86,
                boot_load_seg: 0,
                boot_load_size: BOOT_LOAD_SIZE_DEFAULT,
                ..ElToritoState::default()
            },
            opt: IsoOptions::default(),
        }
    }

    /// Override the volume creation timestamp (Unix seconds) for deterministic
    /// image generation.
    pub fn set_birth_time(&mut self, unix_secs: i64) {
        self.birth_time_override = Some(unix_secs);
    }

    fn ensure_utf16_convs(&mut self) -> ArchiveResult<()> {
        if self.sconv_to_utf16be.is_none() {
            let to = StringConv::to_charset("UTF-16BE", true)
                .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
            let from = StringConv::from_charset("UTF-16BE", true)
                .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
            self.sconv_to_utf16be = Some(to);
            self.sconv_from_utf16be = Some(from);
        }
        Ok(())
    }

    fn ensure_temp(&mut self) -> ArchiveResult<&mut TempStage> {
        if self.temp.is_none() {
            self.temp = Some(TempStage::create()?);
        }
        Ok(self.temp.as_mut().expect("temp initialized"))
    }

    fn add_file(&mut self, file: IsoFile) -> FileId {
        let id = FileId(self.all_files.len());
        self.all_files.push(file);
        id
    }

    fn create_virtual_dir(
        &mut self,
        ctx: &mut WriteContext<'_>,
        pathname: &[u8],
    ) -> ArchiveResult<EntId> {
        let (uid, gid) = current_uid_gid();
        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(pathname);
        entry.unset_mtime();
        entry.unset_atime();
        entry.unset_ctime();
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_mode(0o555 | AE_IFDIR);
        entry.set_nlink(2);

        let mut file = IsoFile::new(entry);
        self.gen_utility_names(ctx, &mut file)?;
        let fid = self.add_file(file);
        let root = self.primary.root;
        let eid = self.primary.alloc_node(fid, root, true, true);
        Ok(eid)
    }

    // -----------------------------------------------------------------------
    // Pathname normalization & UTF-16BE basename generation
    // -----------------------------------------------------------------------

    fn gen_utility_names(
        &mut self,
        ctx: &mut WriteContext<'_>,
        file: &mut IsoFile,
    ) -> ArchiveResult<ArchiveStatus> {
        file.parentdir.clear();
        file.basename.clear();
        file.basename_utf16.clear();
        file.symlink.clear();
        let mut ret = ArchiveStatus::Ok;

        let pathname = match file.entry.pathname_bytes() {
            Some(p) if !p.is_empty() => p.to_vec(),
            _ => {
                file.dircnt = 0;
                return Ok(ret);
            }
        };

        if self.opt.joliet != JolietMode::Disabled {
            self.ensure_utf16_convs()?;
            let sconv = self
                .sconv_to_utf16be
                .as_ref()
                .expect("sconv_to_utf16be initialized");
            let conv = sconv.convert(&pathname)?;
            if conv.had_errors {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "A filename cannot be converted to UTF-16BE;You should disable making Joliet extension",
                );
                ret = ArchiveStatus::Warn;
            }
            let u16_bytes = conv.bytes;
            let mut u16len = u16_bytes.len() & !1;
            // Strip trailing UTF-16BE '/'.
            while u16len >= 2 && u16_bytes[u16len - 2] == 0 && u16_bytes[u16len - 1] == b'/' {
                u16len -= 2;
            }
            // Extract basename after the last UTF-16BE '/'.
            let mut last_start = 0usize;
            let mut i = 0usize;
            while i + 1 < u16len {
                if u16_bytes[i] == 0 && u16_bytes[i + 1] == b'/' {
                    last_start = i + 2;
                }
                i += 2;
            }
            file.basename_utf16
                .extend_from_slice(&u16_bytes[last_start..u16len]);
        }

        let normalized = normalize_iso_path(&pathname);

        if file.entry.filetype() == AE_IFLNK {
            if let Some(sym) = file.entry.symlink_bytes() {
                file.symlink.extend_from_slice(sym);
            }
        }

        let mut last_slash: Option<usize> = None;
        let mut dircnt = 0usize;
        for (idx, &b) in normalized.iter().enumerate() {
            if b == b'/' {
                last_slash = Some(idx);
                dircnt += 1;
            }
        }

        match last_slash {
            None => {
                file.dircnt = dircnt;
                file.basename = normalized;
            }
            Some(slash_idx) => {
                file.parentdir.extend_from_slice(&normalized[..slash_idx]);
                file.basename
                    .extend_from_slice(&normalized[slash_idx + 1..]);
                if file.entry.filetype() == AE_IFDIR {
                    dircnt += 1;
                }
                file.dircnt = dircnt;
            }
        }

        Ok(ret)
    }

    // -----------------------------------------------------------------------
    // Directory tree insertion (isoent_tree)
    // -----------------------------------------------------------------------

    fn insert_into_tree(
        &mut self,
        ctx: &mut WriteContext<'_>,
        isoent_id: EntId,
    ) -> ArchiveResult<EntId> {
        let fid = self.primary.get(isoent_id).file;
        let parentdir = self.all_files[fid.0].parentdir.clone();
        let basename = self.all_files[fid.0].basename.clone();

        // Fast path: same parent directory as previous entry.
        if self.cur_dirstr == parentdir {
            let cur_dir = self.cur_dirent;
            if self.primary.add_child_tail(cur_dir, isoent_id, &basename) {
                return Ok(isoent_id);
            }
            let existing = self
                .primary
                .find_child(cur_dir, &basename)
                .expect("duplicate child must exist");
            return self.handle_duplicate_entry(ctx, existing, isoent_id);
        }

        let mut dent = self.primary.root;
        let mut pos = 0usize;
        let mut found_existing: Option<EntId> = None;

        while pos < parentdir.len() {
            let rest = &parentdir[pos..];
            let comp_len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
            if comp_len == 0 {
                pos += 1;
                continue;
            }
            if comp_len > MAX_PATH_COMPONENT_BYTES {
                let err = ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            let comp = &rest[..comp_len];
            match self.primary.find_child(dent, comp) {
                Some(child) => {
                    if !self.primary.get(child).is_dir {
                        let existing_path = self.all_files[self.primary.get(child).file.0]
                            .entry
                            .pathname_lossy()
                            .unwrap_or(Cow::Borrowed(""));
                        let new_path = self.all_files[fid.0]
                            .entry
                            .pathname_lossy()
                            .unwrap_or(Cow::Borrowed(""));
                        let err = ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "`{existing_path}' is not directory, we cannot insert `{new_path}' "
                            ),
                        );
                        ctx.set_error(err.errno(), err.message());
                        return Err(err);
                    }
                    dent = child;
                    pos += comp_len;
                    if pos < parentdir.len() && parentdir[pos] == b'/' {
                        pos += 1;
                    }
                }
                None => {
                    found_existing = None;
                    break;
                }
            }
        }

        // Create any missing virtual parent directories.
        while pos < parentdir.len() {
            let rest = &parentdir[pos..];
            let comp_len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
            if comp_len == 0 {
                pos += 1;
                continue;
            }
            if comp_len > MAX_PATH_COMPONENT_BYTES {
                let err = ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            let end = pos + comp_len;
            let vpath = &parentdir[..end];
            let vp = self.create_virtual_dir(ctx, vpath)?;
            let vp_fid = self.primary.get(vp).file;
            let vp_dircnt = self.all_files[vp_fid.0].dircnt;
            if vp_dircnt > self.dircnt_max {
                self.dircnt_max = vp_dircnt;
            }
            let vp_base = self.all_files[vp_fid.0].basename.clone();
            let _ = self.primary.add_child_tail(dent, vp, &vp_base);
            dent = vp;
            pos = end;
            if pos < parentdir.len() && parentdir[pos] == b'/' {
                pos += 1;
            }
        }

        // Update cached parent directory cursor.
        self.cur_dirent = dent;
        self.cur_dirstr.clear();
        let dent_fid = self.primary.get(dent).file;
        let dent_pdir = &self.all_files[dent_fid.0].parentdir;
        let dent_base = &self.all_files[dent_fid.0].basename;
        if !dent_pdir.is_empty() {
            self.cur_dirstr.extend_from_slice(dent_pdir);
            self.cur_dirstr.push(b'/');
        }
        self.cur_dirstr.extend_from_slice(dent_base);

        let _ = found_existing;
        if self.primary.add_child_tail(dent, isoent_id, &basename) {
            return Ok(isoent_id);
        }
        let existing = self
            .primary
            .find_child(dent, &basename)
            .expect("duplicate child must exist");
        self.handle_duplicate_entry(ctx, existing, isoent_id)
    }

    fn handle_duplicate_entry(
        &mut self,
        ctx: &mut WriteContext<'_>,
        existing: EntId,
        incoming: EntId,
    ) -> ArchiveResult<EntId> {
        let f1 = self.primary.get(existing).file;
        let f2 = self.primary.get(incoming).file;
        if self.all_files[f1.0].entry.filetype() != self.all_files[f2.0].entry.filetype() {
            let name = self.all_files[f1.0]
                .entry
                .pathname_lossy()
                .unwrap_or(Cow::Borrowed(""));
            let err = ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Found duplicate entries `{name}' and its file type is different"),
            );
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }
        // Replace existing entry's file with the newer file.
        self.primary.get_mut(existing).file = f2;
        self.primary.get_mut(existing).is_virtual = false;
        self.evict_from_hardlinks(f1);
        Ok(existing)
    }

    // -----------------------------------------------------------------------
    // Hardlinks
    // -----------------------------------------------------------------------

    fn evict_from_hardlinks(&mut self, evicted: FileId) {
        let hl_target = self.all_files[evicted.0]
            .entry
            .hardlink_bytes()
            .map(ToOwned::to_owned);
        match hl_target {
            Some(target_path) => {
                if let Some(group) = self.hardlinks.get_mut(&target_path) {
                    if let Some(&target) = group.files.first() {
                        group.files.retain(|&id| id == target || id != evicted);
                    }
                }
                for group in &mut self.detached_hardlinks {
                    if let Some(&target) = group.files.first() {
                        group.files.retain(|&id| id == target || id != evicted);
                    }
                }
            }
            None => {
                let key = self.all_files[evicted.0]
                    .entry
                    .pathname_bytes()
                    .unwrap_or(&[])
                    .to_vec();
                let is_head = self
                    .hardlinks
                    .get(&key)
                    .is_some_and(|g| g.files.first() == Some(&evicted));
                if is_head {
                    if let Some(group) = self.hardlinks.remove(&key) {
                        if group.files.len() > 1 {
                            // Live aliases still depend on `evicted` for payload data;
                            // move the group aside so they keep their extent while
                            // freeing `key` for the replacement entry.
                            self.detached_hardlinks.push(group);
                        }
                    }
                }
            }
        }
    }

    fn register_hardlink(&mut self, fid: FileId) {
        self.all_files[fid.0].entry.set_nlink(1);
        let hl_target = self.all_files[fid.0]
            .entry
            .hardlink_bytes()
            .map(ToOwned::to_owned);
        match hl_target {
            None => {
                let key = self.all_files[fid.0]
                    .entry
                    .pathname_bytes()
                    .unwrap_or(&[])
                    .to_vec();
                // Mirror C `isofile_register_hardlink` (`__archive_rb_tree_insert_node`):
                // only insert a new hardlink group when the key is vacant; never
                // append a non-hardlink regular file onto an existing group.
                self.hardlinks
                    .entry(key)
                    .or_insert_with(|| HardlinkGroup { files: vec![fid] });
            }
            Some(target_path) => {
                if let Some(group) = self.hardlinks.get_mut(&target_path) {
                    group.files.push(fid);
                }
                self.all_files[fid.0].entry.unset_size();
            }
        }
    }

    fn connect_hardlink_files(&mut self) {
        for group in self.hardlinks.values() {
            if group.files.is_empty() {
                continue;
            }
            let target = group.files[0];
            let nlink = group.files.len() as u32;
            self.all_files[target.0].entry.set_nlink(nlink);
            for &alias in &group.files[1..] {
                self.all_files[alias.0].hardlink_target = Some(target);
                self.all_files[alias.0].entry.set_nlink(nlink);
            }
        }
        for group in &self.detached_hardlinks {
            if group.files.len() <= 1 {
                continue;
            }
            let target = group.files[0];
            let aliases = &group.files[1..];
            let nlink = aliases.len() as u32;
            for &alias in aliases {
                self.all_files[alias.0].hardlink_target = Some(target);
                self.all_files[alias.0].entry.set_nlink(nlink);
            }
        }
    }

    // -----------------------------------------------------------------------
    // zisofs compression & detection
    // -----------------------------------------------------------------------

    fn zisofs_init(&mut self, fid: FileId) -> ArchiveResult<()> {
        self.zisofs.detect_magic = false;
        self.zisofs.making = false;
        self.zisofs.magic_buffer.clear();
        self.zisofs.block_buf.clear();

        if !self.opt.rr.is_enabled() || !self.opt.zisofs {
            return Ok(());
        }

        let entry_size = self.all_files[fid.0].entry.size().max(0) as u64;
        if !(24..MULTI_EXTENT_SIZE).contains(&entry_size) {
            return Ok(());
        }

        self.zisofs.detect_magic = true;

        // Files <= 1 logical block won't save space if zisofs-compressed.
        if entry_size <= LOGICAL_BLOCK_SIZE as u64 {
            return Ok(());
        }

        let uncompressed_size = entry_size as u32;
        self.all_files[fid.0].zisofs = ZisofsMeta {
            header_size: (ZF_HEADER_SIZE >> 2) as u8,
            log2_bs: ZF_LOG2_BS,
            uncompressed_size,
        };

        let num_blocks =
            ((u64::from(uncompressed_size) + (ZF_BLOCK_SIZE as u64 - 1)) >> ZF_LOG2_BS) as usize;
        let ptr_count = num_blocks + 1;
        let bpsize = ptr_count * 4;
        let tsize = (ZF_HEADER_SIZE + bpsize) as u64;

        self.ensure_temp()?.write_zeros(tsize)?;

        self.zisofs.block_pointers.clear();
        self.zisofs.block_pointers.reserve(ptr_count);
        self.zisofs.block_pointers.push(tsize as u32);
        self.zisofs.remaining = entry_size;
        self.zisofs.making = true;
        self.zisofs.total_size = tsize;
        self.all_files[fid.0].cur_content_mut().size = tsize;

        Ok(())
    }

    /// Inspect the first up-to-64 bytes of a file to detect pre-compressed
    /// `mkzftree` zisofs files. Returns `Some(buffered_prefix)` if a valid
    /// pre-compressed zisofs header was detected while `making` was active (so
    /// the caller should rewind and emit the raw bytes instead of double-compressing).
    fn zisofs_detect_magic(&mut self, fid: FileId, buff: &[u8]) -> Option<Vec<u8>> {
        let entry_size = self.all_files[fid.0].entry.size().max(0) as u64;
        let magic_max = (entry_size as usize).min(64);
        let prev_len = self.zisofs.magic_buffer.len();

        let magic_slice: Vec<u8> = if prev_len == 0 && buff.len() >= magic_max {
            buff[..magic_max].to_vec()
        } else {
            let need = magic_max.saturating_sub(prev_len);
            let take = need.min(buff.len());
            self.zisofs.magic_buffer.extend_from_slice(&buff[..take]);
            if self.zisofs.magic_buffer.len() < magic_max {
                return None;
            }
            self.zisofs.magic_buffer.clone()
        };

        self.zisofs.detect_magic = false;

        if magic_slice.len() < 16 || magic_slice[..8] != ZISOFS_MAGIC {
            return None;
        }
        let uncompressed_size = le32dec(&magic_slice[8..12]).unwrap_or(0);
        let header_size = magic_slice[12];
        let log2_bs = magic_slice[13];
        if uncompressed_size < 24 || header_size != 4 || !(7..=30).contains(&log2_bs) {
            return None;
        }

        let mut ceil_blocks =
            ((u64::from(uncompressed_size) + ((1u64 << log2_bs) - 1)) >> log2_bs) as usize;
        let mut doff = ((ceil_blocks as u64) + 1) * 4 + 16;
        if entry_size < doff {
            return None;
        }

        let mut pos = 16usize;
        while ceil_blocks > 0 && pos + 8 <= magic_slice.len() {
            let bst = u64::from(le32dec(&magic_slice[pos..pos + 4]).unwrap_or(0));
            if bst != doff {
                return None;
            }
            let bed = u64::from(le32dec(&magic_slice[pos + 4..pos + 8]).unwrap_or(0));
            if bed < bst || bed > entry_size {
                return None;
            }
            doff += bed - bst;
            pos += 4;
            ceil_blocks -= 1;
        }

        self.all_files[fid.0].zisofs = ZisofsMeta {
            header_size,
            log2_bs,
            uncompressed_size,
        };

        if self.zisofs.making {
            self.zisofs.making = false;
            self.zisofs.block_buf.clear();
            // Return the previously buffered bytes (before this `buff` call)
            // so caller can rewind temp file and write them raw.
            let prefix = magic_slice[..prev_len].to_vec();
            return Some(prefix);
        }
        None
    }

    fn zisofs_write_to_temp(&mut self, fid: FileId, mut data: &[u8]) -> ArchiveResult<()> {
        while !data.is_empty() {
            let avail_in_block = ZF_BLOCK_SIZE - self.zisofs.block_buf.len();
            let take = data.len().min(avail_in_block);
            self.zisofs.block_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            self.zisofs.remaining = self.zisofs.remaining.saturating_sub(take as u64);

            if self.zisofs.block_buf.len() == ZF_BLOCK_SIZE || self.zisofs.remaining == 0 {
                self.zisofs_flush_block(fid)?;
            }
        }
        Ok(())
    }

    fn zisofs_flush_block(&mut self, fid: FileId) -> ArchiveResult<()> {
        if self.zisofs.block_buf.is_empty() {
            return Ok(());
        }
        let is_full_zero = self.zisofs.block_buf.len() == ZF_BLOCK_SIZE
            && self.zisofs.block_buf.iter().all(|&b| b == 0);

        if !is_full_zero {
            let compressed = zlib_compress(&self.zisofs.block_buf, self.zisofs.compression_level)?;
            let csize = compressed.len() as u64;
            self.ensure_temp()?.write_bytes(&compressed)?;
            self.zisofs.total_size += csize;
            self.all_files[fid.0].cur_content_mut().size += csize;
        }
        self.zisofs
            .block_pointers
            .push(self.zisofs.total_size as u32);
        self.zisofs.block_buf.clear();
        Ok(())
    }

    fn zisofs_finish_entry(&mut self, fid: FileId) -> ArchiveResult<()> {
        if !self.zisofs.block_buf.is_empty() {
            self.zisofs_flush_block(fid)?;
        }
        let total_size = self.zisofs.total_size;
        self.all_files[fid.0].entry.set_size(total_size as i64);

        let zmeta = self.all_files[fid.0].zisofs;
        let offset_of_temp = self.all_files[fid.0].contents[0].offset_of_temp;

        let mut header = [0u8; ZF_HEADER_SIZE];
        header[..8].copy_from_slice(&ZISOFS_MAGIC);
        set_num_731(&mut header[8..12], zmeta.uncompressed_size);
        header[12] = zmeta.header_size;
        header[13] = zmeta.log2_bs;
        header[14] = 0;
        header[15] = 0;

        let mut ptr_bytes = Vec::with_capacity(self.zisofs.block_pointers.len() * 4);
        for &ptr in &self.zisofs.block_pointers {
            ptr_bytes.extend_from_slice(&ptr.to_le_bytes());
        }

        let temp = self.ensure_temp()?;
        let tail = temp.current_offset();
        temp.seek(offset_of_temp)?;
        temp.write_bytes(&header)?;
        temp.write_bytes(&ptr_bytes)?;
        temp.seek(tail)?;

        self.zisofs.making = false;
        Ok(())
    }

    /// If the El Torito boot image was zisofs-compressed, decompress it back
    /// into plain form at the end of the temporary file so the BIOS can boot it.
    fn zisofs_rewind_boot_file(&mut self) -> ArchiveResult<()> {
        let Some(boot_ent) = self.el_torito.boot else {
            return Ok(());
        };
        let fid = self.primary.get(boot_ent).file;
        let zmeta = self.all_files[fid.0].zisofs;
        if zmeta.header_size == 0 {
            return Ok(());
        }

        let src_offset = self.all_files[fid.0].contents[0].offset_of_temp;
        let compressed_size = self.all_files[fid.0].contents[0].size;
        let uncompressed_size = u64::from(zmeta.uncompressed_size);
        let log2_bs = zmeta.log2_bs;
        if !(7..=24).contains(&log2_bs) {
            return Err(ArchiveError::file_format("Illegal zisofs block size"));
        }
        let block_size = 1usize << log2_bs;
        let num_blocks = ((uncompressed_size + (block_size as u64 - 1)) >> log2_bs) as usize;
        let ptr_table_size = (num_blocks + 1) * 4;

        let temp = self.ensure_temp()?;
        let mut header = [0u8; ZF_HEADER_SIZE];
        temp.read_exact_at(src_offset, &mut header)?;
        if header[..8] != ZISOFS_MAGIC
            || le32dec(&header[8..12]).unwrap_or(0) != zmeta.uncompressed_size
            || header[12] != 4
            || header[13] != log2_bs
        {
            return Err(ArchiveError::file_format("Illegal zisofs file body"));
        }

        let mut ptr_buf = vec![0u8; ptr_table_size];
        temp.read_exact_at(src_offset + ZF_HEADER_SIZE as u64, &mut ptr_buf)?;

        let new_offset = temp.current_offset();
        let mut remaining_out = uncompressed_size;
        for blk_idx in 0..num_blocks {
            let bst = u64::from(le32dec(&ptr_buf[blk_idx * 4..blk_idx * 4 + 4]).unwrap_or(0));
            let bed =
                u64::from(le32dec(&ptr_buf[(blk_idx + 1) * 4..(blk_idx + 1) * 4 + 4]).unwrap_or(0));
            if bed < bst || bed > compressed_size {
                return Err(ArchiveError::file_format("Illegal zisofs block pointers"));
            }
            let comp_len = (bed - bst) as usize;
            let expected_out = (remaining_out as usize).min(block_size);
            if comp_len == 0 {
                let temp = self.ensure_temp()?;
                temp.seek(temp.file_len.max(temp.current_offset()))?;
                temp.write_zeros(expected_out as u64)?;
            } else {
                let mut comp_data = vec![0u8; comp_len];
                let temp = self.ensure_temp()?;
                temp.read_exact_at(src_offset + bst, &mut comp_data)?;
                let decompressed = zlib_decompress(&comp_data, Some(block_size))?;
                let write_len = decompressed.len().min(expected_out);
                temp.seek(temp.file_len.max(temp.current_offset()))?;
                temp.write_bytes(&decompressed[..write_len])?;
            }
            remaining_out = remaining_out.saturating_sub(expected_out as u64);
        }

        let temp = self.ensure_temp()?;
        temp.write_padding(uncompressed_size)?;
        temp.flush()?;

        let file = &mut self.all_files[fid.0];
        file.contents.truncate(1);
        file.contents[0].offset_of_temp = new_offset;
        file.contents[0].size = uncompressed_size;
        file.contents[0].blocks = uncompressed_size.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
        file.entry.set_size(uncompressed_size as i64);
        file.zisofs = ZisofsMeta::default();

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Data writing helpers
    // -----------------------------------------------------------------------

    fn write_iso9660_data(&mut self, mut buff: &[u8]) -> ArchiveResult<usize> {
        let orig_len = buff.len();
        let fid = self.cur_file.expect("cur_file set");
        self.ensure_temp()?;

        let max_extent = MULTI_EXTENT_SIZE - LOGICAL_BLOCK_SIZE as u64;
        if self.need_multi_extent
            && self.all_files[fid.0].cur_content().size + buff.len() as u64 >= max_extent
        {
            let ts = (max_extent - self.all_files[fid.0].cur_content().size) as usize;
            let (first, rest) = buff.split_at(ts);
            self.write_data_chunk(fid, first)?;

            // Pad and finalize the full extent.
            let csize = self.all_files[fid.0].cur_content().size;
            self.ensure_temp()?.write_padding(csize)?;
            let blocks = csize.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
            self.all_files[fid.0].cur_content_mut().blocks = blocks;

            // Start next extent.
            let next_off = self.ensure_temp()?.current_offset();
            self.all_files[fid.0].contents.push(ContentExtent {
                offset_of_temp: next_off,
                size: 0,
                blocks: 0,
                location: 0,
            });
            buff = rest;
        }

        self.write_data_chunk(fid, buff)?;
        Ok(orig_len)
    }

    fn write_data_chunk(&mut self, fid: FileId, buff: &[u8]) -> ArchiveResult<()> {
        if buff.is_empty() {
            return Ok(());
        }
        if self.zisofs.detect_magic {
            if let Some(prefix) = self.zisofs_detect_magic(fid, buff) {
                // Rewind reserved zisofs header/pointers and emit raw mkzftree data.
                let start_off = self.all_files[fid.0].contents[0].offset_of_temp;
                self.ensure_temp()?.seek(start_off)?;
                self.all_files[fid.0].cur_content_mut().size = 0;
                if !prefix.is_empty() {
                    self.ensure_temp()?.write_bytes(&prefix)?;
                    self.all_files[fid.0].cur_content_mut().size += prefix.len() as u64;
                }
            }
        }

        if self.zisofs.making {
            self.zisofs_write_to_temp(fid, buff)?;
        } else {
            self.ensure_temp()?.write_bytes(buff)?;
            self.all_files[fid.0].cur_content_mut().size += buff.len() as u64;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // El Torito boot catalog & boot info table
    // -----------------------------------------------------------------------

    fn find_boot_file(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let boot_name = self.el_torito.boot_filename.clone();
        let norm = normalize_iso_path(&boot_name);
        let found = self
            .primary
            .find_entry(&norm)
            .or_else(|| self.primary.find_entry(&boot_name));
        let Some(boot_ent) = found else {
            let s = String::from_utf8_lossy(&boot_name);
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Can't find the boot image file ``{s}''"),
            );
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        };
        let fid = self.primary.get(boot_ent).file;
        self.all_files[fid.0].boot = BootRole::BootImage;
        self.el_torito.boot = Some(boot_ent);
        Ok(())
    }

    fn create_boot_catalog(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let (uid, gid) = current_uid_gid();
        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(&self.el_torito.catalog_filename);
        entry.set_size(LOGICAL_BLOCK_SIZE as i64);
        entry.set_mtime(self.birth_time, 0);
        entry.set_atime(self.birth_time, 0);
        entry.set_ctime(self.birth_time, 0);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_mode(AE_IFREG | 0o444);
        entry.set_nlink(1);

        let mut file = IsoFile::new(entry);
        self.gen_utility_names(ctx, &mut file)?;
        file.boot = BootRole::BootCatalog;
        file.contents[0].size = LOGICAL_BLOCK_SIZE as u64;
        let fid = self.add_file(file);
        let root = self.primary.root;
        let ent = self.primary.alloc_node(fid, root, false, true);
        let inserted = self.insert_into_tree(ctx, ent)?;
        self.el_torito.catalog = Some(inserted);

        let boot_ent = self.el_torito.boot.expect("boot image found");
        let boot_size = self.all_files[self.primary.get(boot_ent).file.0]
            .entry
            .size()
            .max(0) as u64;

        self.el_torito.media_type = match self.opt.boot_type {
            BootTypeOpt::Auto => match boot_size {
                FD_1_2M_SIZE => BOOT_MEDIA_1_2M_DISKETTE,
                FD_1_44M_SIZE => BOOT_MEDIA_1_44M_DISKETTE,
                FD_2_88M_SIZE => BOOT_MEDIA_2_88M_DISKETTE,
                _ => BOOT_MEDIA_NO_EMULATION,
            },
            BootTypeOpt::NoEmulation => BOOT_MEDIA_NO_EMULATION,
            BootTypeOpt::HardDisk => BOOT_MEDIA_HARD_DISK,
            BootTypeOpt::Fd => {
                if boot_size <= FD_1_2M_SIZE {
                    BOOT_MEDIA_1_2M_DISKETTE
                } else if boot_size <= FD_1_44M_SIZE {
                    BOOT_MEDIA_1_44M_DISKETTE
                } else if boot_size <= FD_2_88M_SIZE {
                    BOOT_MEDIA_2_88M_DISKETTE
                } else {
                    let s = String::from_utf8_lossy(&self.el_torito.boot_filename);
                    let err = ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Boot image file(``{s}'') size is too big for fd type"),
                    );
                    ctx.set_error(err.errno(), err.message());
                    return Err(err);
                }
            }
        };

        self.el_torito.system_type = 0;
        if self.opt.publisher {
            self.el_torito.id = self.publisher_identifier.as_bytes().to_vec();
        }
        Ok(())
    }

    fn setup_boot_information(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let boot_ent = self.el_torito.boot.expect("boot image exists");
        let fid = self.primary.get(boot_ent).file;
        let entry_size = self.all_files[fid.0].entry.size();
        if entry_size <= 64 {
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Boot file({entry_size}) is too small"),
            );
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }
        let temp_off = self.all_files[fid.0].contents[0].offset_of_temp;
        let boot_location = self.all_files[fid.0].contents[0].location;

        let mut remaining = (entry_size - 64) as u64;
        let mut read_pos = temp_off + 64;
        let mut sum: u32 = 0;
        let mut buff = [0u8; 4096];

        let media_type = self.el_torito.media_type;
        let temp = self.ensure_temp()?;
        while remaining > 0 {
            let rsize = (remaining as usize).min(buff.len());
            let padded = (rsize + 3) & !3;
            buff[..padded].fill(0);
            temp.read_exact_at(read_pos, &mut buff[..rsize])?;
            for chunk in buff[..padded].as_chunks::<4>().0 {
                sum = sum.wrapping_add(u32::from_le_bytes(*chunk));
            }
            read_pos += rsize as u64;
            remaining -= rsize as u64;
        }

        let mut info = [0u8; 56];
        set_num_731(&mut info[0..4], SYSTEM_AREA_BLOCK);
        set_num_731(&mut info[4..8], boot_location);
        let fd_size = fd_boot_image_size(media_type);
        let boot_size = if fd_size > 0 {
            fd_size
        } else {
            entry_size as u64
        };
        set_num_731(&mut info[8..12], boot_size as u32);
        set_num_731(&mut info[12..16], sum);
        // info[16..56] remain zero.

        let tail = temp.current_offset();
        temp.seek(temp_off + 8)?;
        temp.write_bytes(&info)?;
        temp.seek(tail)?;
        Ok(())
    }

    fn write_boot_catalog(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        let mut block = [0u8; LOGICAL_BLOCK_SIZE];

        // Validation Entry (bytes 0..32)
        block[0] = 1; // Header ID
        block[1] = self.el_torito.platform_id;
        block[2] = 0;
        block[3] = 0;
        if !self.el_torito.id.is_empty() {
            let n = self.el_torito.id.len().min(23);
            block[4..4 + n].copy_from_slice(&self.el_torito.id[..n]);
        }
        block[27] = 0;
        block[30] = 0x55;
        block[31] = 0xAA;

        let mut sum: u16 = 0;
        for chunk in block[..32].as_chunks::<2>().0 {
            sum = sum.wrapping_add(u16::from_le_bytes(*chunk));
        }
        set_num_721(&mut block[28..30], (!sum).wrapping_add(1));

        // Initial/Default Entry (bytes 32..64)
        let p = &mut block[32..64];
        p[0] = 0x88; // Bootable
        p[1] = self.el_torito.media_type;
        if self.el_torito.media_type == BOOT_MEDIA_NO_EMULATION {
            set_num_721(&mut p[2..4], self.el_torito.boot_load_seg);
        } else {
            set_num_721(&mut p[2..4], 0);
        }
        p[4] = self.el_torito.system_type;
        p[5] = 0;
        if self.el_torito.media_type == BOOT_MEDIA_NO_EMULATION {
            set_num_721(&mut p[6..8], self.el_torito.boot_load_size);
        } else {
            set_num_721(&mut p[6..8], 1);
        }
        let boot_ent = self.el_torito.boot.expect("boot image exists");
        let boot_loc = self.all_files[self.primary.get(boot_ent).file.0].contents[0].location;
        set_num_731(&mut p[8..12], boot_loc);

        stream.write_bytes(&block, ctx)
    }

    // -----------------------------------------------------------------------
    // Rock Ridge deep-directory relocation (rr_moved)
    // -----------------------------------------------------------------------

    fn rr_move_deep_dirs(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if self.primary.max_depth < MAX_DEPTH
            || self.primary.pathtbl[MAX_DEPTH - 1].entries.is_empty()
        {
            return Ok(());
        }

        let root = self.primary.root;
        let mut rr_moved = self.primary.find_child(root, b"rr_moved");
        if let Some(rm) = rr_moved {
            if !self.primary.get(rm).is_dir {
                let err = ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Unable to relocate directories into rr_moved: the existing entry is not a directory",
                );
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            if self.primary.get(root).children.first().copied() != Some(rm) {
                self.primary.remove_child(root, rm, b"rr_moved");
                self.primary.add_child_head(root, rm, b"rr_moved");
            }
        }

        let mut idx = 0usize;
        while idx < self.primary.pathtbl[MAX_DEPTH - 1].entries.len() {
            let np = self.primary.pathtbl[MAX_DEPTH - 1].entries[idx];
            idx += 1;
            if !self.primary.get(np).is_dir {
                continue;
            }
            let subdirs = self.primary.get(np).subdirs.clone();
            for mvent in subdirs {
                let newent = self.rr_move_one_dir(ctx, &mut rr_moved, mvent)?;
                self.primary.collect_dirs(newent, 2);
            }
        }

        Ok(())
    }

    fn rr_move_one_dir(
        &mut self,
        ctx: &mut WriteContext<'_>,
        rr_moved: &mut Option<EntId>,
        curent: EntId,
    ) -> ArchiveResult<EntId> {
        let rrmoved = match *rr_moved {
            Some(rm) => rm,
            None => {
                let root = self.primary.root;
                let rm = self.create_virtual_dir(ctx, b"rr_moved")?;
                let _ = self.primary.add_child_head(root, rm, b"rr_moved");
                let root_fid = self.primary.get(root).file;
                let new_nlink = self.all_files[root_fid.0].entry.nlink().saturating_add(1);
                self.all_files[root_fid.0].entry.set_nlink(new_nlink);
                self.primary.pathtbl[1].entries.push(rm);
                *rr_moved = Some(rm);
                rm
            }
        };

        let cur_file = self.primary.get(curent).file;
        let cur_parent = self.primary.get(curent).parent;
        let newent = self.primary.alloc_node(cur_file, rrmoved, true, false);
        self.primary.get_mut(newent).rr_parent = Some(cur_parent);
        self.primary.get_mut(curent).rr_child = Some(newent);

        // Move children & subdirs from curent to newent.
        let moved_children = std::mem::take(&mut self.primary.get_mut(curent).children);
        let moved_map = std::mem::take(&mut self.primary.get_mut(curent).children_map);
        let moved_subdirs = std::mem::take(&mut self.primary.get_mut(curent).subdirs);
        for &ch in &moved_children {
            self.primary.get_mut(ch).parent = newent;
        }
        {
            let ne = self.primary.get_mut(newent);
            ne.children = moved_children;
            ne.children_map = moved_map;
            ne.subdirs = moved_subdirs;
        }

        let basename = self.all_files[cur_file.0].basename.clone();
        if !self.primary.add_child_tail(rrmoved, newent, &basename) {
            let err = ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Unable to insert rr_moved entry");
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }

        let rm_fid = self.primary.get(rrmoved).file;
        let rm_nlink = self.all_files[rm_fid.0].entry.nlink().saturating_add(1);
        self.all_files[rm_fid.0].entry.set_nlink(rm_nlink);

        // Relocated placeholder entry becomes a regular file marker (CL).
        self.primary.get_mut(curent).is_dir = false;
        Ok(newent)
    }

    // -----------------------------------------------------------------------
    // Path tables & identifier generation
    // -----------------------------------------------------------------------

    fn make_path_tables(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let primary_max_depth = if !self.opt.limit_depth || self.opt.iso_level == 4 {
            (self.dircnt_max + 2).max(MAX_DEPTH)
        } else {
            MAX_DEPTH
        };
        self.primary.alloc_path_table(primary_max_depth);
        let root_p = self.primary.root;
        self.primary.collect_dirs(root_p, 0);

        if let Some(ref mut joliet) = self.joliet {
            joliet.alloc_path_table(self.dircnt_max + 1);
            let root_j = joliet.root;
            joliet.collect_dirs(root_j, 0);
        }

        if self.opt.rr.is_enabled() && self.opt.limit_depth && self.opt.iso_level < 4 {
            self.rr_move_deep_dirs(ctx)?;
        }

        self.connect_hardlink_files();

        // Traverse primary tree: assign virtual timestamps, generate identifiers, sort children.
        self.traverse_tree(ctx, false)?;
        if self.joliet.is_some() {
            self.traverse_tree(ctx, true)?;
        }

        // Sort path tables and assign 1-based directory numbers.
        let mut dir_number: u32 = 1;
        sort_and_number_path_table(&mut self.primary, &mut dir_number);
        if self.opt.limit_dirs && dir_number > 0xffff {
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Too many directories({dir_number}) over 65535"),
            );
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }

        if let Some(ref mut joliet) = self.joliet {
            let mut j_dir_number: u32 = 1;
            sort_and_number_path_table(joliet, &mut j_dir_number);
            if self.opt.limit_dirs && j_dir_number > 0xffff {
                let err = ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Too many directories({j_dir_number}) over 65535"),
                );
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
        }

        self.primary.calculate_path_table_size();
        if let Some(ref mut joliet) = self.joliet {
            joliet.calculate_path_table_size();
        }
        Ok(())
    }

    fn traverse_tree(&mut self, ctx: &mut WriteContext<'_>, is_joliet: bool) -> ArchiveResult<()> {
        let birth_time = self.birth_time;
        let rr_enabled = self.opt.rr.is_enabled();
        let iso_level = self.opt.iso_level;
        let allow_vernum = self.opt.allow_vernum;
        let joliet_mode = self.opt.joliet;

        let char_map = build_iso_char_map(iso_level);
        let root = if is_joliet {
            self.joliet.as_ref().expect("joliet tree").root
        } else {
            self.primary.root
        };

        let mut stack: Vec<(EntId, usize)> = vec![(root, 0)];
        while let Some((np, depth)) = stack.pop() {
            let (is_virtual, fid, children_empty, max_depth, subdirs) = {
                let tree = if is_joliet {
                    self.joliet.as_ref().expect("joliet tree")
                } else {
                    &self.primary
                };
                let ent = tree.get(np);
                (
                    ent.is_virtual,
                    ent.file,
                    ent.children.is_empty(),
                    tree.max_depth,
                    ent.subdirs.clone(),
                )
            };

            if is_virtual && !self.all_files[fid.0].entry.mtime_is_set() {
                let e = &mut self.all_files[fid.0].entry;
                e.set_mtime(birth_time, 0);
                e.set_atime(birth_time, 0);
                e.set_ctime(birth_time, 0);
            }

            if !children_empty {
                if !is_joliet && !rr_enabled && depth + 1 >= max_depth {
                    self.directories_too_deep = Some(np);
                } else {
                    if is_joliet {
                        let sconv_from = self
                            .sconv_from_utf16be
                            .as_ref()
                            .expect("sconv_from_utf16be initialized");
                        let tree = self.joliet.as_mut().expect("joliet tree");
                        gen_joliet_identifiers(
                            ctx,
                            tree,
                            np,
                            &self.all_files,
                            joliet_mode,
                            sconv_from,
                        )?;
                    } else {
                        gen_iso9660_identifiers(
                            ctx,
                            &mut self.primary,
                            np,
                            &self.all_files,
                            iso_level,
                            allow_vernum,
                            rr_enabled,
                            &char_map,
                        )?;
                    }

                    if depth + 1 < max_depth {
                        for &sub in subdirs.iter().rev() {
                            stack.push((sub, depth + 1));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Directory & file extent layout
    // -----------------------------------------------------------------------

    fn setup_directory_locations(&mut self, mut location: u32, is_joliet: bool) -> u32 {
        let rr_mode = self.opt.rr;
        let location_rrip_er = self.location_rrip_er;
        let volume_seq = self.volume_sequence_number;
        let tz = &self.tz;
        let files = &self.all_files;
        let tree = if is_joliet {
            self.joliet.as_mut().expect("joliet tree")
        } else {
            &mut self.primary
        };
        let vdd_type = tree.vdd_type;
        let max_depth = tree.max_depth;
        tree.total_dir_block = 0;

        let mut stack: Vec<(EntId, usize)> = vec![(tree.root, 0)];
        while let Some((np, depth)) = stack.pop() {
            let dir_block = calculate_directory_descriptors(
                tree,
                np,
                depth,
                files,
                rr_mode,
                vdd_type,
                volume_seq,
                location_rrip_er,
                tz,
            );
            tree.get_mut(np).dir_block = dir_block;
            tree.get_mut(np).dir_location = location;
            tree.total_dir_block += dir_block;
            location += dir_block;

            let extra_blocks = tree.get_mut(np).extra_records.setup_locations(location);
            tree.total_dir_block += extra_blocks;
            location += extra_blocks;

            if depth + 1 < max_depth {
                for &sub in tree.get(np).subdirs.iter().rev() {
                    stack.push((sub, depth + 1));
                }
            }
        }
        location
    }

    fn setup_file_locations(&mut self, mut location: u32) -> u32 {
        self.total_file_block = 0;

        if let Some(cat_ent) = self.el_torito.catalog {
            let fid = self.primary.get(cat_ent).file;
            let size = self.all_files[fid.0].entry.size().max(0) as u64;
            let blocks = size.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
            self.all_files[fid.0].contents[0].location = location;
            self.all_files[fid.0].contents[0].blocks = blocks;
            location += blocks;
            self.total_file_block += blocks;
        }

        if let Some(boot_ent) = self.el_torito.boot {
            let fid = self.primary.get(boot_ent).file;
            let fd_size = fd_boot_image_size(self.el_torito.media_type);
            let size = if fd_size > 0 {
                fd_size
            } else {
                self.all_files[fid.0].entry.size().max(0) as u64
            };
            let blocks = size.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
            self.all_files[fid.0].contents[0].location = location;
            self.all_files[fid.0].contents[0].blocks = blocks;
            location += blocks;
            self.total_file_block += blocks;
        }

        // Walk the active directory tree to mark files that need payloads and
        // assign distinct negative-wrapped dummy locations for symlinks and
        // zero-byte files so the reader never conflates them as hardlinks.
        let use_joliet = !self.opt.rr.is_enabled() && self.joliet.is_some();
        let boot_ent = self.el_torito.boot;
        let rr_enabled = self.opt.rr.is_enabled();
        let mut symlocation: i32 = -16;

        let tree = if use_joliet {
            self.joliet.as_ref().expect("joliet tree")
        } else {
            &self.primary
        };
        let max_depth = tree.max_depth;
        let mut stack: Vec<(EntId, usize)> = vec![(tree.root, 0)];
        let mut referenced_targets: Vec<FileId> = Vec::new();

        while let Some((np, depth)) = stack.pop() {
            for &ch in &tree.get(np).children_sorted {
                let ent = tree.get(ch);
                if ent.is_dir {
                    continue;
                }
                if !use_joliet && boot_ent == Some(ch) {
                    continue;
                }
                let fid = ent.file;
                let file = &mut self.all_files[fid.0];
                if file.boot != BootRole::None {
                    continue;
                }
                if let Some(tgt) = file.hardlink_target {
                    referenced_targets.push(tgt);
                    continue;
                }
                if file.entry.filetype() == AE_IFLNK || file.contents[0].size == 0 {
                    file.contents[0].location = symlocation as u32;
                    symlocation = symlocation.wrapping_sub(1);
                    continue;
                }
                file.write_content = true;
            }

            let can_descend = if use_joliet {
                true
            } else if !rr_enabled {
                depth + 2 < max_depth
            } else {
                depth + 1 < max_depth
            };
            if can_descend {
                for &sub in tree.get(np).subdirs.iter().rev() {
                    stack.push((sub, depth + 1));
                }
            }
        }

        // Ensure any hardlink target still referenced by an in-tree alias (e.g.
        // a target later overwritten by a duplicate entry) receives a valid
        // extent or dummy location instead of defaulting to sector 0.
        for tgt in referenced_targets {
            let file = &mut self.all_files[tgt.0];
            if file.boot != BootRole::None || file.write_content || file.contents[0].location != 0 {
                continue;
            }
            if file.entry.filetype() == AE_IFLNK || file.contents[0].size == 0 {
                file.contents[0].location = symlocation as u32;
                symlocation = symlocation.wrapping_sub(1);
            } else {
                file.write_content = true;
            }
        }

        let mut total_block: u32 = 0;
        for &fid in &self.data_files {
            if !self.all_files[fid.0].write_content {
                continue;
            }
            for ext in &mut self.all_files[fid.0].contents {
                ext.location = location;
                location += ext.blocks;
                total_block += ext.blocks;
            }
        }
        self.total_file_block += total_block;
        location
    }

    // -----------------------------------------------------------------------
    // Volume Descriptors, Path Tables, Directory Descriptors, File Data
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn set_file_identifier(
        &self,
        ctx: &mut WriteContext<'_>,
        dst: &mut [u8],
        vdc: Vdc,
        tree: &IsoTree,
        id: &str,
        label: &str,
        leading_under: bool,
        char_type: CharType,
    ) -> ArchiveResult<()> {
        if !id.is_empty() && leading_under && !id.starts_with('_') {
            return set_str_chars(
                dst,
                id.as_bytes(),
                vdc,
                char_type,
                self.sconv_to_utf16be.as_ref(),
            );
        }
        if !id.is_empty() {
            let lookup = if leading_under { &id[1..] } else { id };
            let Some(ent_id) = tree.find_entry(lookup.as_bytes()) else {
                let err = ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Not Found {label} `{lookup}'"),
                );
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            };
            let ent = tree.get(ent_id);
            let ident = ent.identifier.as_deref().unwrap_or(&[]);
            let len = (ent.ext_off + ent.ext_len).min(ident.len());
            let effective_vdc = if tree.vdd_type == VddType::Joliet {
                Vdc::Ucs2Direct
            } else {
                vdc
            };
            return set_str_chars(
                dst,
                &ident[..len],
                effective_vdc,
                char_type,
                self.sconv_to_utf16be.as_ref(),
            );
        }
        set_str_chars(dst, &[], vdc, char_type, self.sconv_to_utf16be.as_ref())
    }

    fn write_vd(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
        tree: &IsoTree,
        override_type: Option<VddType>,
    ) -> ArchiveResult<()> {
        let vdd_type = override_type.unwrap_or(tree.vdd_type);
        let (vdt, vd_ver, fst_ver, vdc) = match vdd_type {
            VddType::Joliet => (VdType::Supplementary, 1u8, 1u8, Vdc::Ucs2),
            VddType::Enhanced => (VdType::Supplementary, 2u8, 2u8, Vdc::Lowercase),
            VddType::Primary => (VdType::Primary, 1u8, 1u8, Vdc::Std),
        };

        let mut block = [0u8; LOGICAL_BLOCK_SIZE];
        set_vd_header(&mut block, vdt, vd_ver);
        block[7] = 0;

        // System Identifier (bytes 8..40)
        set_str_chars(
            &mut block[8..40],
            get_system_identifier().as_bytes(),
            vdc,
            CharType::AChar,
            self.sconv_to_utf16be.as_ref(),
        )?;
        // Volume Identifier (bytes 40..72)
        set_str_chars(
            &mut block[40..72],
            self.volume_identifier.as_bytes(),
            vdc,
            CharType::DChar,
            self.sconv_to_utf16be.as_ref(),
        )?;
        // Unused 72..80 already zero.
        // Volume Space Size (bytes 80..88)
        set_num_733(&mut block[80..88], self.volume_space_size);
        // Escape Sequences (bytes 88..120)
        if vdd_type == VddType::Joliet {
            block[88] = 0x25;
            block[89] = 0x2F;
            block[90] = 0x45;
        }
        // Volume Set Size (bytes 120..124)
        set_num_723(&mut block[120..124], 1);
        // Volume Sequence Number (bytes 124..128)
        set_num_723(&mut block[124..128], self.volume_sequence_number);
        // Logical Block Size (bytes 128..132)
        set_num_723(&mut block[128..132], LOGICAL_BLOCK_SIZE as u16);
        // Path Table Size (bytes 132..140)
        set_num_733(&mut block[132..140], tree.path_table_size);
        // Type L Path Table (bytes 140..144)
        set_num_731(&mut block[140..144], tree.location_type_l_path_table);
        // Optional Type L Path Table (bytes 144..148)
        set_num_731(&mut block[144..148], 0);
        // Type M Path Table (bytes 148..152)
        set_num_732(&mut block[148..152], tree.location_type_m_path_table);
        // Optional Type M Path Table (bytes 152..156)
        set_num_732(&mut block[152..156], 0);
        // Root Directory Record (bytes 156..190)
        write_vd_root_directory_record(
            &mut block[156..190],
            tree.get(tree.root),
            &self.all_files,
            self.volume_sequence_number,
            &self.tz,
        );
        // Volume Set Identifier (bytes 190..318)
        set_str_chars(
            &mut block[190..318],
            &[],
            vdc,
            CharType::DChar,
            self.sconv_to_utf16be.as_ref(),
        )?;
        // Publisher Identifier (bytes 318..446)
        self.set_file_identifier(
            ctx,
            &mut block[318..446],
            vdc,
            tree,
            &self.publisher_identifier,
            "Publisher File",
            true,
            CharType::AChar,
        )?;
        // Data Preparer Identifier (bytes 446..574)
        self.set_file_identifier(
            ctx,
            &mut block[446..574],
            vdc,
            tree,
            &self.data_preparer_identifier,
            "Data Preparer File",
            true,
            CharType::AChar,
        )?;
        // Application Identifier (bytes 574..702)
        self.set_file_identifier(
            ctx,
            &mut block[574..702],
            vdc,
            tree,
            &self.application_identifier,
            "Application File",
            true,
            CharType::AChar,
        )?;
        // Copyright File Identifier (bytes 702..739)
        self.set_file_identifier(
            ctx,
            &mut block[702..739],
            vdc,
            tree,
            &self.copyright_file_identifier,
            "Copyright File",
            false,
            CharType::DChar,
        )?;
        // Abstract File Identifier (bytes 739..776)
        self.set_file_identifier(
            ctx,
            &mut block[739..776],
            vdc,
            tree,
            &self.abstract_file_identifier,
            "Abstract File",
            false,
            CharType::DChar,
        )?;
        // Bibliographic File Identifier (bytes 776..813)
        self.set_file_identifier(
            ctx,
            &mut block[776..813],
            vdc,
            tree,
            &self.bibliographic_file_identifier,
            "Bibliongraphic File",
            false,
            CharType::DChar,
        )?;
        // Volume Dates (bytes 813..881)
        set_date_time(&mut block[813..830], self.birth_time, &self.tz);
        set_date_time(&mut block[830..847], self.birth_time, &self.tz);
        set_date_time_null(&mut block[847..864]);
        set_date_time(&mut block[864..881], self.birth_time, &self.tz);
        // File Structure Version (byte 881) & Reserved (byte 882)
        block[881] = fst_ver;
        block[882] = 0;
        // Application Use (bytes 883..1395) filled with spaces
        block[883..1395].fill(0x20);
        // Reserved (bytes 1395..2048) already zero.

        stream.write_bytes(&block, ctx)
    }

    fn write_vd_boot_record(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        let mut block = [0u8; LOGICAL_BLOCK_SIZE];
        set_vd_header(&mut block, VdType::BootRecord, 1);
        block[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
        let cat_ent = self.el_torito.catalog.expect("boot catalog exists");
        let cat_loc = self.all_files[self.primary.get(cat_ent).file.0].contents[0].location;
        set_num_731(&mut block[71..75], cat_loc);
        stream.write_bytes(&block, ctx)
    }

    fn write_vd_terminator(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        let mut block = [0u8; LOGICAL_BLOCK_SIZE];
        set_vd_header(&mut block, VdType::Terminator, 1);
        stream.write_bytes(&block, ctx)
    }

    fn write_information_block(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        let ctime_str = format_ctime(self.birth_time, &self.tz);
        let mut info = format!("INFO {ctime_str}{}", archive_version_string());
        let mut has_opt = false;

        let mut push_opt = |text: String| {
            info.push(if !has_opt { ' ' } else { ',' });
            info.push_str(&text);
            has_opt = true;
        };

        if self.opt.abstract_file {
            push_opt(format!("abstract-file={}", self.abstract_file_identifier));
        }
        if self.opt.application_id {
            push_opt(format!("application-id={}", self.application_identifier));
        }
        if !self.opt.allow_vernum {
            push_opt("!allow-vernum".to_owned());
        }
        if self.opt.biblio_file {
            push_opt(format!(
                "biblio-file={}",
                self.bibliographic_file_identifier
            ));
        }
        if self.opt.boot {
            push_opt(format!(
                "boot={}",
                String::from_utf8_lossy(&self.el_torito.boot_filename)
            ));
        }
        if self.opt.boot_catalog {
            push_opt(format!(
                "boot-catalog={}",
                String::from_utf8_lossy(&self.el_torito.catalog_filename)
            ));
        }
        if self.opt.boot_info_table {
            push_opt("boot-info-table".to_owned());
        }
        if self.opt.boot_load_seg {
            push_opt(format!("boot-load-seg={:x}", self.el_torito.boot_load_seg));
        }
        if self.opt.boot_load_size {
            push_opt(format!("boot-load-size={}", self.el_torito.boot_load_size));
        }
        if self.opt.boot_type != BootTypeOpt::Auto {
            let v = match self.opt.boot_type {
                BootTypeOpt::Fd => "fd",
                BootTypeOpt::HardDisk => "hard-disk",
                _ => "no-emulation",
            };
            push_opt(format!("boot-type={v}"));
        }
        if self.opt.compression_level {
            push_opt(format!(
                "compression-level={}",
                self.zisofs.compression_level
            ));
        }
        if self.opt.copyright_file {
            push_opt(format!("copyright-file={}", self.copyright_file_identifier));
        }
        if self.opt.iso_level != 1 {
            push_opt(format!("iso-level={}", self.opt.iso_level));
        }
        if self.opt.joliet != JolietMode::Enabled {
            match self.opt.joliet {
                JolietMode::LongName => push_opt("joliet=long".to_owned()),
                JolietMode::Disabled => push_opt("!joliet".to_owned()),
                JolietMode::Enabled => {}
            }
        }
        if !self.opt.limit_depth {
            push_opt("!limit-depth".to_owned());
        }
        if !self.opt.limit_dirs {
            push_opt("!limit-dirs".to_owned());
        }
        if !self.opt.pad {
            push_opt("!pad".to_owned());
        }
        if self.opt.publisher {
            push_opt(format!("publisher={}", self.publisher_identifier));
        }
        if self.opt.rr != RockRidgeMode::Useful {
            match self.opt.rr {
                RockRidgeMode::Disabled => push_opt("!rockridge".to_owned()),
                RockRidgeMode::Strict => push_opt("rockridge=strict".to_owned()),
                RockRidgeMode::Useful => {}
            }
        }
        if self.opt.volume_id {
            push_opt(format!("volume-id={}", self.volume_identifier));
        }
        if self.opt.zisofs {
            push_opt("zisofs".to_owned());
        }

        let mut block = [0u8; LOGICAL_BLOCK_SIZE];
        let bytes = info.as_bytes();
        let n = bytes.len().min(LOGICAL_BLOCK_SIZE);
        block[..n].copy_from_slice(&bytes[..n]);
        stream.write_bytes(&block, ctx)
    }

    fn write_path_table(
        &self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
        type_m: bool,
        tree: &IsoTree,
    ) -> ArchiveResult<()> {
        let mut total_written: usize = 0;
        let mut rec = Vec::with_capacity(264);

        for level in &tree.pathtbl {
            if level.sorted.is_empty() {
                break;
            }
            for &id in &level.sorted {
                let np = tree.get(id);
                let ident = np.identifier.as_deref();
                let len = ident.map(|s| s.len()).unwrap_or(1);
                let padded_len = if (len & 1) != 0 { len + 1 } else { len };
                rec.clear();
                rec.resize(8 + padded_len, 0);

                set_num_711(&mut rec[0..1], len as u8);
                set_num_711(&mut rec[1..2], 0);
                if type_m {
                    set_num_732(&mut rec[2..6], np.dir_location);
                } else {
                    set_num_731(&mut rec[2..6], np.dir_location);
                }
                let parent_num = tree.get(np.parent).dir_number as u16;
                if type_m {
                    set_num_722(&mut rec[6..8], parent_num);
                } else {
                    set_num_721(&mut rec[6..8], parent_num);
                }
                if let Some(s) = ident {
                    rec[8..8 + len].copy_from_slice(s);
                } else {
                    rec[8] = 0;
                }
                stream.write_bytes(&rec, ctx)?;
                total_written += rec.len();
            }
        }

        let rem = total_written % PATH_TABLE_BLOCK_SIZE;
        if rem > 0 {
            stream.write_zeros((PATH_TABLE_BLOCK_SIZE - rem) as u64, ctx)?;
        }
        Ok(())
    }

    fn write_directory_descriptors(
        &mut self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
        is_joliet: bool,
    ) -> ArchiveResult<()> {
        let rr_mode = self.opt.rr;
        let location_rrip_er = self.location_rrip_er;
        let volume_seq = self.volume_sequence_number;
        let tz = &self.tz;
        let files = &self.all_files;
        let tree = if is_joliet {
            self.joliet.as_mut().expect("joliet tree")
        } else {
            &mut self.primary
        };
        let vdd_type = tree.vdd_type;
        let max_depth = tree.max_depth;

        let mut stack: Vec<(EntId, usize)> = vec![(tree.root, 0)];
        while let Some((np, depth)) = stack.pop() {
            write_single_directory(
                stream,
                ctx,
                tree,
                np,
                depth,
                files,
                rr_mode,
                vdd_type,
                volume_seq,
                location_rrip_er,
                tz,
            )?;

            if vdd_type != VddType::Joliet {
                for extr in &tree.get(np).extra_records.records {
                    let mut blk = [0u8; LOGICAL_BLOCK_SIZE];
                    let used = extr.offset.min(LOGICAL_BLOCK_SIZE);
                    blk[..used].copy_from_slice(&extr.buf[..used]);
                    stream.write_bytes(&blk, ctx)?;
                }
            }

            if depth + 1 < max_depth {
                for &sub in tree.get(np).subdirs.iter().rev() {
                    stack.push((sub, depth + 1));
                }
            }
        }
        Ok(())
    }

    fn write_file_descriptors(
        &mut self,
        stream: &mut StreamBuf,
        ctx: &mut WriteContext<'_>,
    ) -> ArchiveResult<()> {
        if self.el_torito.catalog.is_some() {
            self.write_boot_catalog(stream, ctx)?;
        }

        if let Some(boot_ent) = self.el_torito.boot {
            let fid = self.primary.get(boot_ent).file;
            let ext = self.all_files[fid.0].contents[0].clone();
            let actual_blocks = ext.size.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
            if actual_blocks > 0 {
                let temp = self.ensure_temp()?;
                temp.copy_range_to_stream(
                    ext.offset_of_temp,
                    u64::from(actual_blocks) << LOGICAL_BLOCK_BITS,
                    stream,
                    ctx,
                )?;
            }
            if ext.blocks > actual_blocks {
                let pad_bytes = u64::from(ext.blocks - actual_blocks) << LOGICAL_BLOCK_BITS;
                stream.write_zeros(pad_bytes, ctx)?;
            }
        }

        let data_files = self.data_files.clone();
        for fid in data_files {
            if !self.all_files[fid.0].write_content {
                continue;
            }
            let extents = self.all_files[fid.0].contents.clone();
            for ext in extents {
                if ext.blocks == 0 {
                    continue;
                }
                let temp = self.ensure_temp()?;
                temp.copy_range_to_stream(
                    ext.offset_of_temp,
                    u64::from(ext.blocks) << LOGICAL_BLOCK_BITS,
                    stream,
                    ctx,
                )?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// WriteFormat implementation
// ---------------------------------------------------------------------------

impl WriteFormat for Iso9660WriteFormat {
    fn name(&self) -> &str {
        "iso9660"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ISO9660
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("ISO9660")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "abstract-file" => {
                let val = parse_str_opt(key, value, ABSTRACT_FILE_SIZE)?;
                self.abstract_file_identifier = val;
                self.opt.abstract_file = true;
                Ok(OptionOutcome::Ok)
            }
            "application-id" => {
                let val = parse_str_opt(key, value, APPLICATION_IDENTIFIER_SIZE)?;
                self.application_identifier = val;
                self.opt.application_id = true;
                Ok(OptionOutcome::Ok)
            }
            "allow-vernum" => {
                self.opt.allow_vernum = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "biblio-file" => {
                let val = parse_str_opt(key, value, BIBLIO_FILE_SIZE)?;
                self.bibliographic_file_identifier = val;
                self.opt.biblio_file = true;
                Ok(OptionOutcome::Ok)
            }
            "boot" => {
                match value {
                    None => self.opt.boot = false,
                    Some(v) => {
                        self.opt.boot = true;
                        self.el_torito.boot_filename = v.as_bytes().to_vec();
                    }
                }
                Ok(OptionOutcome::Ok)
            }
            "boot-catalog" => {
                let val = parse_str_opt(key, value, 1024)?;
                self.el_torito.catalog_filename = val.into_bytes();
                self.opt.boot_catalog = true;
                Ok(OptionOutcome::Ok)
            }
            "boot-info-table" => {
                self.opt.boot_info_table = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "boot-load-seg" => {
                self.opt.boot_load_seg = false;
                let Some(v) = value else {
                    return Err(invalid_opt_value(key));
                };
                let hex = v
                    .strip_prefix("0x")
                    .or_else(|| v.strip_prefix("0X"))
                    .unwrap_or(v);
                let mut seg: u32 = 0;
                for b in hex.bytes() {
                    let digit = match b {
                        b'0'..=b'9' => u32::from(b - b'0'),
                        b'a'..=b'f' => u32::from(b - b'a' + 10),
                        b'A'..=b'F' => u32::from(b - b'A' + 10),
                        _ => return Err(invalid_opt_value(key)),
                    };
                    seg = (seg << 4) + digit;
                    if seg > 0xffff {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            format!("Invalid value(over 0xffff) for option ``{key}''"),
                        ));
                    }
                }
                self.el_torito.boot_load_seg = seg as u16;
                self.opt.boot_load_seg = true;
                Ok(OptionOutcome::Ok)
            }
            "boot-load-size" => {
                let num = parse_num_opt(key, value, 1, 0xffff)?;
                self.el_torito.boot_load_size = num as u16;
                self.opt.boot_load_size = true;
                Ok(OptionOutcome::Ok)
            }
            "boot-type" => {
                match value {
                    Some("no-emulation") => self.opt.boot_type = BootTypeOpt::NoEmulation,
                    Some("fd") => self.opt.boot_type = BootTypeOpt::Fd,
                    Some("hard-disk") => self.opt.boot_type = BootTypeOpt::HardDisk,
                    _ => return Err(invalid_opt_value(key)),
                }
                Ok(OptionOutcome::Ok)
            }
            "compression-level" => {
                let Some(v) = value else {
                    return Err(invalid_opt_value(key));
                };
                let bytes = v.as_bytes();
                if bytes.len() != 1 || !bytes[0].is_ascii_digit() {
                    return Err(invalid_opt_value(key));
                }
                self.zisofs.compression_level = u32::from(bytes[0] - b'0');
                self.opt.compression_level = true;
                Ok(OptionOutcome::Ok)
            }
            "copyright-file" => {
                let val = parse_str_opt(key, value, COPYRIGHT_FILE_SIZE)?;
                self.copyright_file_identifier = val;
                self.opt.copyright_file = true;
                Ok(OptionOutcome::Ok)
            }
            "iso-level" => {
                let Some(v) = value else {
                    return Err(invalid_opt_value(key));
                };
                let bytes = v.as_bytes();
                if bytes.len() == 1 && (b'1'..=b'4').contains(&bytes[0]) {
                    self.opt.iso_level = bytes[0] - b'0';
                    Ok(OptionOutcome::Ok)
                } else {
                    Err(invalid_opt_value(key))
                }
            }
            "joliet" => {
                match value {
                    None => self.opt.joliet = JolietMode::Disabled,
                    Some("1") => self.opt.joliet = JolietMode::Enabled,
                    Some("long") => self.opt.joliet = JolietMode::LongName,
                    _ => return Err(invalid_opt_value(key)),
                }
                Ok(OptionOutcome::Ok)
            }
            "limit-depth" => {
                self.opt.limit_depth = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "limit-dirs" => {
                self.opt.limit_dirs = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "pad" => {
                self.opt.pad = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "publisher" => {
                let val = parse_str_opt(key, value, PUBLISHER_IDENTIFIER_SIZE)?;
                self.publisher_identifier = val;
                self.opt.publisher = true;
                Ok(OptionOutcome::Ok)
            }
            "rockridge" | "Rockridge" => {
                match value {
                    None => self.opt.rr = RockRidgeMode::Disabled,
                    Some("1") | Some("useful") => self.opt.rr = RockRidgeMode::Useful,
                    Some("strict") => self.opt.rr = RockRidgeMode::Strict,
                    _ => return Err(invalid_opt_value(key)),
                }
                Ok(OptionOutcome::Ok)
            }
            "volume-id" => {
                let val = parse_str_opt(key, value, VOLUME_IDENTIFIER_SIZE)?;
                self.volume_identifier = val;
                self.opt.volume_id = true;
                Ok(OptionOutcome::Ok)
            }
            "zisofs" => {
                self.opt.zisofs = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.cur_file = None;
        self.bytes_remaining = 0;
        self.need_multi_extent = false;
        let mut ret = ArchiveStatus::Ok;

        if entry.filetype() == AE_IFLNK && !self.opt.rr.is_enabled() {
            ctx.set_error(ARCHIVE_ERRNO_MISC, "Ignore symlink file");
            return Ok(ArchiveStatus::Warn);
        }

        if entry.filetype() == AE_IFREG && entry.size().max(0) as u64 >= MULTI_EXTENT_SIZE {
            if self.opt.iso_level < 3 {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Ignore over {MULTI_EXTENT_SIZE} bytes file. This file too large"),
                );
                return Ok(ArchiveStatus::Warn);
            }
            self.need_multi_extent = true;
        }

        let mut file = IsoFile::new(entry.clone_entry());
        let status = self.gen_utility_names(ctx, &mut file)?;
        if status == ArchiveStatus::Warn {
            ret = ArchiveStatus::Warn;
        }

        // Ignore root-like paths (".", "/", "./", etc.).
        if file.parentdir.is_empty() && file.basename.is_empty() {
            return Ok(ret);
        }

        let dircnt = file.dircnt;
        let is_dir = file.entry.filetype() == AE_IFDIR;
        let fid = self.add_file(file);
        let root = self.primary.root;
        let ent = self.primary.alloc_node(fid, root, is_dir, false);
        if dircnt > self.dircnt_max {
            self.dircnt_max = dircnt;
        }

        let placed = self.insert_into_tree(ctx, ent)?;
        if self.primary.get(placed).file != fid {
            return Ok(ArchiveStatus::Ok);
        }

        if self.all_files[fid.0].entry.filetype() != AE_IFREG {
            return Ok(ret);
        }

        self.cur_file = Some(fid);

        if self.all_files[fid.0].entry.nlink() > 1
            || self.all_files[fid.0].entry.hardlink_bytes().is_some()
        {
            self.register_hardlink(fid);
        }

        let temp_off = self.ensure_temp()?.current_offset();
        self.all_files[fid.0].contents[0].offset_of_temp = temp_off;
        self.zisofs_init(fid)?;
        self.bytes_remaining = self.all_files[fid.0].entry.size().max(0) as u64;

        Ok(ret)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let Some(fid) = self.cur_file else {
            return Ok(0);
        };
        if self.all_files[fid.0].entry.filetype() != AE_IFREG {
            return Ok(0);
        }
        let s = (data.len() as u64).min(self.bytes_remaining) as usize;
        if s == 0 {
            return Ok(0);
        }
        match self.write_iso9660_data(&data[..s]) {
            Ok(written) => {
                self.bytes_remaining -= written as u64;
                Ok(written)
            }
            Err(err) => {
                ctx.set_error(err.errno(), err.message());
                Err(err)
            }
        }
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(fid) = self.cur_file else {
            return Ok(ArchiveStatus::Ok);
        };
        if self.all_files[fid.0].entry.filetype() != AE_IFREG {
            return Ok(ArchiveStatus::Ok);
        }
        if self.all_files[fid.0].contents[0].size == 0 {
            return Ok(ArchiveStatus::Ok);
        }

        // Pad any unwritten declared bytes with zeros.
        const ZEROS: [u8; 4096] = [0u8; 4096];
        while self.bytes_remaining > 0 {
            let s = (self.bytes_remaining as usize).min(ZEROS.len());
            if let Err(err) = self.write_iso9660_data(&ZEROS[..s]) {
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            self.bytes_remaining -= s as u64;
        }

        if self.zisofs.making {
            if let Err(err) = self.zisofs_finish_entry(fid) {
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
        }

        let csize = self.all_files[fid.0].cur_content().size;
        if let Err(err) = self.ensure_temp().and_then(|t| t.write_padding(csize)) {
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }
        let blocks = csize.div_ceil(LOGICAL_BLOCK_SIZE as u64) as u32;
        self.all_files[fid.0].cur_content_mut().blocks = blocks;
        self.data_files.push(fid);

        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if let Some(ref mut temp) = self.temp {
            temp.flush()?;
        }

        self.birth_time = self.birth_time_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });

        // 1. El Torito boot image & catalog setup.
        if self.opt.boot {
            self.find_boot_file(ctx)?;
            self.zisofs_rewind_boot_file().inspect_err(|err| {
                ctx.set_error(err.errno(), err.message());
            })?;
            if let Some(ref mut temp) = self.temp {
                temp.flush()?;
            }
            self.create_boot_catalog(ctx)?;
        }

        // 2. Joliet tree cloning & UTF-16BE converter setup.
        if self.opt.joliet != JolietMode::Disabled {
            self.joliet = Some(self.primary.clone_for_joliet(&self.all_files));
            self.ensure_utf16_convs()?;
        }

        // 3. Build path tables, run rr_moved relocation, generate identifiers.
        self.make_path_tables(ctx)?;

        // 4. Compute logical block layout.
        let mut blocks = SYSTEM_AREA_BLOCK
            + PRIMARY_VOLUME_DESCRIPTOR_BLOCK
            + VOLUME_DESCRIPTOR_SET_TERMINATOR_BLOCK
            + NON_ISO_FILE_SYSTEM_INFORMATION_BLOCK;
        if self.opt.boot {
            blocks += BOOT_RECORD_DESCRIPTOR_BLOCK;
        }
        if self.opt.joliet != JolietMode::Disabled {
            blocks += SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK;
        }
        if self.opt.iso_level == 4 {
            blocks += SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK;
        }

        self.primary.location_type_l_path_table = blocks;
        blocks += self.primary.path_table_block;
        self.primary.location_type_m_path_table = blocks;
        blocks += self.primary.path_table_block;

        if let Some(ref mut joliet) = self.joliet {
            joliet.location_type_l_path_table = blocks;
            blocks += joliet.path_table_block;
            joliet.location_type_m_path_table = blocks;
            blocks += joliet.path_table_block;
        }

        blocks = self.setup_directory_locations(blocks, false);
        if self.joliet.is_some() {
            blocks = self.setup_directory_locations(blocks, true);
        }

        if self.opt.rr.is_enabled() {
            self.location_rrip_er = blocks;
            blocks += RRIP_ER_BLOCK;
        }

        blocks = self.setup_file_locations(blocks);

        if self.opt.boot && self.opt.boot_info_table {
            self.setup_boot_information(ctx)?;
        }

        self.volume_space_size = blocks + if self.opt.pad { PADDING_BLOCK } else { 0 };
        self.volume_sequence_number = 1;

        // 5. Emit the complete ISO9660 image sequentially.
        let mut stream = StreamBuf::new();

        // System Area (16 blocks of zeros).
        stream.write_zeros(
            u64::from(SYSTEM_AREA_BLOCK) * LOGICAL_BLOCK_SIZE as u64,
            ctx,
        )?;

        // Primary Volume Descriptor.
        self.write_vd(&mut stream, ctx, &self.primary, None)?;

        // Boot Record Volume Descriptor.
        if self.opt.boot {
            self.write_vd_boot_record(&mut stream, ctx)?;
        }

        // Enhanced Volume Descriptor (ISO level 4).
        if self.opt.iso_level == 4 {
            self.write_vd(&mut stream, ctx, &self.primary, Some(VddType::Enhanced))?;
        }

        // Joliet Supplementary Volume Descriptor.
        if let Some(ref joliet) = self.joliet {
            self.write_vd(&mut stream, ctx, joliet, None)?;
        }

        // Volume Descriptor Set Terminator.
        self.write_vd_terminator(&mut stream, ctx)?;

        // Non-ISO File System Information Block.
        self.write_information_block(&mut stream, ctx)?;

        // Primary Type L & Type M Path Tables.
        self.write_path_table(&mut stream, ctx, false, &self.primary)?;
        self.write_path_table(&mut stream, ctx, true, &self.primary)?;

        // Joliet Type L & Type M Path Tables.
        if let Some(ref joliet) = self.joliet {
            self.write_path_table(&mut stream, ctx, false, joliet)?;
            self.write_path_table(&mut stream, ctx, true, joliet)?;
        }

        // Primary Directory Descriptors (+ RRIP extra CE blocks).
        self.write_directory_descriptors(&mut stream, ctx, false)?;

        // Joliet Directory Descriptors.
        if self.joliet.is_some() {
            self.write_directory_descriptors(&mut stream, ctx, true)?;
        }

        // Rock Ridge ER block.
        if self.opt.rr.is_enabled() {
            let mut er_block = [0u8; LOGICAL_BLOCK_SIZE];
            write_rrip_er_block(&mut er_block);
            stream.write_bytes(&er_block, ctx)?;
        }

        // File Descriptors (boot catalog, boot image, regular file extents).
        self.write_file_descriptors(&mut stream, ctx)?;

        // Trailing 300 KiB zero padding.
        if self.opt.pad {
            stream.write_zeros(u64::from(PADDING_BLOCK) * LOGICAL_BLOCK_SIZE as u64, ctx)?;
        }

        stream.finish(ctx)?;

        if let Some(deep_ent) = self.directories_too_deep {
            let name = self.all_files[self.primary.get(deep_ent).file.0]
                .entry
                .pathname_lossy()
                .unwrap_or(Cow::Borrowed(""));
            ctx.set_error(ARCHIVE_ERRNO_MISC, format!("{name}: Directories too deep"));
            return Ok(ArchiveStatus::Warn);
        }

        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.temp = None;
        self.all_files.clear();
        self.data_files.clear();
        self.hardlinks.clear();
        self.detached_hardlinks.clear();
        self.joliet = None;
        Ok(())
    }
}

/// Stateless factory for [`Iso9660WriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Iso9660WriteFormatFactory;

impl WriteFormatFactory for Iso9660WriteFormatFactory {
    fn name(&self) -> &'static str {
        "iso9660"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ISO9660
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(Iso9660WriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Directory Record sizing & serialization
// ---------------------------------------------------------------------------

fn write_vd_root_directory_record(
    dst: &mut [u8],
    root: &IsoEnt,
    files: &[IsoFile],
    volume_seq: u16,
    tz: &LocalTimeZone,
) {
    let dr_len: usize = 34; // 33 + 1 (fi_len = 1, even)
    dst[0] = dr_len as u8;
    set_num_711(&mut dst[1..2], 0);
    set_num_733(&mut dst[2..10], root.dir_location);
    set_num_733(
        &mut dst[10..18],
        root.dir_block.wrapping_mul(LOGICAL_BLOCK_SIZE as u32),
    );
    set_time_915(&mut dst[18..25], files[root.file.0].entry.mtime(), tz);
    dst[25] = FILE_FLAG_DIRECTORY;
    set_num_711(&mut dst[26..27], 0);
    set_num_711(&mut dst[27..28], 0);
    set_num_723(&mut dst[28..32], volume_seq);
    set_num_711(&mut dst[32..33], 1);
    set_num_711(&mut dst[33..34], 0);
}

#[allow(clippy::too_many_arguments)]
fn emit_or_measure_dir_record(
    buf: Option<&mut [u8]>,
    tree: &mut IsoTree,
    ent_id: EntId,
    extent_idx: usize,
    dir_rec_type: DirRecType,
    files: &[IsoFile],
    rr_mode: RockRidgeMode,
    vdd_type: VddType,
    volume_seq: u16,
    location_rrip_er: u32,
    tz: &LocalTimeZone,
) -> usize {
    if let Some(ref b) = buf {
        let saved = match dir_rec_type {
            DirRecType::Vd => tree.get(ent_id).dr_len_vd,
            DirRecType::SelfEntry => tree.get(ent_id).dr_len_self,
            DirRecType::Parent => tree.get(ent_id).dr_len_parent,
            DirRecType::Normal => tree.get(ent_id).dr_len_normal,
        };
        if saved > b.len() {
            return 0;
        }
    }

    let ent = tree.get(ent_id);
    let parent_id = ent.parent;
    let fi_len = if dir_rec_type == DirRecType::Normal {
        ent.identifier.as_ref().map(|v| v.len()).unwrap_or(1)
    } else {
        1
    };

    let mut dr_len = 33 + fi_len;
    let needs_pad = (dr_len & 0x01) != 0;
    if needs_pad {
        dr_len += 1;
    }

    let mut buf = buf;
    if let Some(ref mut out) = buf {
        let xent_id = if dir_rec_type == DirRecType::Parent {
            parent_id
        } else {
            ent_id
        };
        let xent = tree.get(xent_id);
        let raw_file = &files[ent.file.0];
        let data_file = match raw_file.hardlink_target {
            Some(tgt) => &files[tgt.0],
            None => raw_file,
        };
        let ext = &data_file.contents[extent_idx];

        let flag = if xent.is_dir {
            FILE_FLAG_DIRECTORY
        } else if extent_idx + 1 < data_file.contents.len() {
            FILE_FLAG_MULTI_EXTENT
        } else {
            0
        };

        set_num_711(&mut out[1..2], 0);
        if xent.is_dir {
            set_num_733(&mut out[2..10], xent.dir_location);
            set_num_733(
                &mut out[10..18],
                xent.dir_block.wrapping_mul(LOGICAL_BLOCK_SIZE as u32),
            );
        } else {
            set_num_733(&mut out[2..10], ext.location);
            set_num_733(&mut out[10..18], ext.size as u32);
        }
        set_time_915(&mut out[18..25], files[xent.file.0].entry.mtime(), tz);
        out[25] = flag;
        set_num_711(&mut out[26..27], 0);
        set_num_711(&mut out[27..28], 0);
        set_num_723(&mut out[28..32], volume_seq);
        set_num_711(&mut out[32..33], fi_len as u8);
        match dir_rec_type {
            DirRecType::Vd | DirRecType::SelfEntry => set_num_711(&mut out[33..34], 0),
            DirRecType::Parent => set_num_711(&mut out[33..34], 1),
            DirRecType::Normal => {
                if let Some(ref ident) = ent.identifier {
                    out[33..33 + fi_len].copy_from_slice(ident);
                } else {
                    set_num_711(&mut out[33..34], 0);
                }
            }
        }
        if needs_pad {
            out[dr_len - 1] = 0;
        }
    }

    if dir_rec_type == DirRecType::Vd {
        if let Some(out) = buf {
            set_num_711(&mut out[0..1], dr_len as u8);
        } else {
            tree.get_mut(ent_id).dr_len_vd = dr_len;
        }
        return dr_len;
    }

    if rr_mode.is_enabled() && vdd_type != VddType::Joliet {
        let ent = tree.get(ent_id);
        let target_ent_id = if dir_rec_type == DirRecType::Parent {
            ent.rr_parent.unwrap_or(ent.parent)
        } else {
            ent_id
        };
        let px_ent_id = if dir_rec_type == DirRecType::Parent {
            ent.parent
        } else {
            ent_id
        };
        let rr_parent_loc = if dir_rec_type == DirRecType::Parent {
            ent.rr_parent.map(|rp| tree.get(rp).dir_location)
        } else {
            None
        };
        let has_rr_parent = dir_rec_type == DirRecType::Normal && ent.rr_parent.is_some();
        let rr_child_loc = if dir_rec_type == DirRecType::Normal {
            ent.rr_child.map(|rc| tree.get(rc).dir_location)
        } else {
            None
        };
        let is_root_self = dir_rec_type == DirRecType::SelfEntry && ent_id == ent.parent;

        let target_file = &files[tree.get(target_ent_id).file.0];
        let px_ent = tree.get(px_ent_id);
        let serial_number = if px_ent.is_dir {
            px_ent.dir_location
        } else if let Some(tgt) = target_file.hardlink_target {
            files[tgt.0].contents[extent_idx.min(files[tgt.0].contents.len() - 1)].location
        } else {
            target_file.contents[extent_idx.min(target_file.contents.len() - 1)].location
        };
        let zisofs = if target_file.zisofs.header_size != 0 {
            Some((
                target_file.zisofs.header_size,
                target_file.zisofs.log2_bs,
                target_file.zisofs.uncompressed_size,
            ))
        } else {
            None
        };

        let rr_info = RrEntryInfo {
            entry: &target_file.entry,
            basename: &target_file.basename,
            symlink: &target_file.symlink,
            is_root_self,
            serial_number,
            rr_parent_location: rr_parent_loc,
            has_rr_parent,
            rr_child_location: rr_child_loc,
            zisofs,
            rr_mode,
            location_rrip_er,
            tz,
        };

        // Continuation blocks for `ent_id` live on `ent_id.parent`.
        let parent_extra = &mut tree.get_mut(parent_id).extra_records;
        dr_len = set_directory_record_rr(
            buf.as_deref_mut(),
            dr_len,
            dir_rec_type,
            &rr_info,
            parent_extra,
        );
    }

    if let Some(out) = buf {
        set_num_711(&mut out[0..1], dr_len as u8);
    } else {
        let e = tree.get_mut(ent_id);
        match dir_rec_type {
            DirRecType::Vd => {}
            DirRecType::SelfEntry => e.dr_len_self = dr_len,
            DirRecType::Parent => e.dr_len_parent = dr_len,
            DirRecType::Normal => e.dr_len_normal = dr_len,
        }
    }

    dr_len
}

#[allow(clippy::too_many_arguments)]
fn calculate_directory_descriptors(
    tree: &mut IsoTree,
    dir_id: EntId,
    depth: usize,
    files: &[IsoFile],
    rr_mode: RockRidgeMode,
    vdd_type: VddType,
    volume_seq: u16,
    location_rrip_er: u32,
    tz: &LocalTimeZone,
) -> u32 {
    let mut blocks: u32 = 1;
    let mut bs = emit_or_measure_dir_record(
        None,
        tree,
        dir_id,
        0,
        DirRecType::SelfEntry,
        files,
        rr_mode,
        vdd_type,
        volume_seq,
        location_rrip_er,
        tz,
    );
    bs += emit_or_measure_dir_record(
        None,
        tree,
        dir_id,
        0,
        DirRecType::Parent,
        files,
        rr_mode,
        vdd_type,
        volume_seq,
        location_rrip_er,
        tz,
    );

    if tree.get(dir_id).children_sorted.is_empty()
        || (vdd_type != VddType::Joliet && !rr_mode.is_enabled() && depth + 1 >= tree.max_depth)
    {
        return blocks;
    }

    let children = tree.get(dir_id).children_sorted.clone();
    for ch in children {
        let raw_fid = tree.get(ch).file;
        let data_fid = files[raw_fid.0].hardlink_target.unwrap_or(raw_fid);
        let num_extents = files[data_fid.0].contents.len();
        for ext_idx in 0..num_extents {
            let dr_l = emit_or_measure_dir_record(
                None,
                tree,
                ch,
                ext_idx,
                DirRecType::Normal,
                files,
                rr_mode,
                vdd_type,
                volume_seq,
                location_rrip_er,
                tz,
            );
            if bs + dr_l > LOGICAL_BLOCK_SIZE {
                blocks += 1;
                bs = dr_l;
            } else {
                bs += dr_l;
            }
        }
    }
    blocks
}

#[allow(clippy::too_many_arguments)]
fn write_single_directory(
    stream: &mut StreamBuf,
    ctx: &mut WriteContext<'_>,
    tree: &mut IsoTree,
    dir_id: EntId,
    depth: usize,
    files: &[IsoFile],
    rr_mode: RockRidgeMode,
    vdd_type: VddType,
    volume_seq: u16,
    location_rrip_er: u32,
    tz: &LocalTimeZone,
) -> ArchiveResult<()> {
    let mut block = [0u8; LOGICAL_BLOCK_SIZE];
    let mut pos = 0usize;

    pos += emit_or_measure_dir_record(
        Some(&mut block[pos..]),
        tree,
        dir_id,
        0,
        DirRecType::SelfEntry,
        files,
        rr_mode,
        vdd_type,
        volume_seq,
        location_rrip_er,
        tz,
    );
    pos += emit_or_measure_dir_record(
        Some(&mut block[pos..]),
        tree,
        dir_id,
        0,
        DirRecType::Parent,
        files,
        rr_mode,
        vdd_type,
        volume_seq,
        location_rrip_er,
        tz,
    );

    if tree.get(dir_id).children_sorted.is_empty()
        || (vdd_type != VddType::Joliet && !rr_mode.is_enabled() && depth + 1 >= tree.max_depth)
    {
        return stream.write_bytes(&block, ctx);
    }

    let children = tree.get(dir_id).children_sorted.clone();
    for ch in children {
        let raw_fid = tree.get(ch).file;
        let data_fid = files[raw_fid.0].hardlink_target.unwrap_or(raw_fid);
        let num_extents = files[data_fid.0].contents.len();
        for ext_idx in 0..num_extents {
            let mut dr_l = emit_or_measure_dir_record(
                Some(&mut block[pos..]),
                tree,
                ch,
                ext_idx,
                DirRecType::Normal,
                files,
                rr_mode,
                vdd_type,
                volume_seq,
                location_rrip_er,
                tz,
            );
            if dr_l == 0 {
                block[pos..].fill(0);
                stream.write_bytes(&block, ctx)?;
                block.fill(0);
                pos = 0;
                dr_l = emit_or_measure_dir_record(
                    Some(&mut block[pos..]),
                    tree,
                    ch,
                    ext_idx,
                    DirRecType::Normal,
                    files,
                    rr_mode,
                    vdd_type,
                    volume_seq,
                    location_rrip_er,
                    tz,
                );
            }
            pos += dr_l;
        }
    }

    block[pos..].fill(0);
    stream.write_bytes(&block, ctx)
}

// ---------------------------------------------------------------------------
// Identifier generation, duplicate resolution (IDR), and ECMA-119 sorting
// ---------------------------------------------------------------------------

fn build_iso_char_map(iso_level: u8) -> [u8; 0x80] {
    if iso_level <= 3 {
        D_CHARACTERS_MAP
    } else {
        let mut map = D1_CHARACTERS_MAP;
        for byte in &mut map[0x21..=0x2F] {
            *byte = 1;
        }
        for byte in &mut map[0x3A..=0x41] {
            *byte = 1;
        }
        for byte in &mut map[0x5B..=0x5E] {
            *byte = 1;
        }
        map[0x60] = 1;
        for byte in &mut map[0x7B..=0x7E] {
            *byte = 1;
        }
        map
    }
}

/// Key wrapper enforcing ECMA-119 9.3 ISO9660 identifier ordering.
#[derive(Debug, Clone)]
struct Iso9660IdKey {
    ident: Vec<u8>,
    ext_off: usize,
    ext_len: usize,
}

impl PartialEq for Iso9660IdKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Iso9660IdKey {}
impl PartialOrd for Iso9660IdKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Iso9660IdKey {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_iso9660_id(
            &self.ident,
            self.ext_off,
            self.ext_len,
            &other.ident,
            other.ext_off,
            other.ext_len,
        )
    }
}

fn cmp_iso9660_id(
    s1: &[u8],
    ext_off1: usize,
    ext_len1: usize,
    s2: &[u8],
    ext_off2: usize,
    ext_len2: usize,
) -> Ordering {
    let min_off = ext_off1.min(ext_off2);
    match s1[..min_off].cmp(&s2[..min_off]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if ext_off1 < ext_off2 {
        for &b in &s2[min_off..ext_off2] {
            if b != 0x20 {
                return 0x20u8.cmp(&b);
            }
        }
    } else if ext_off1 > ext_off2 {
        for &b in &s1[min_off..ext_off1] {
            if b != 0x20 {
                return b.cmp(&0x20u8);
            }
        }
    }

    if ext_len1 <= 1 && ext_len2 <= 1 {
        return Ordering::Equal;
    }
    if ext_len1 <= 1 {
        return Ordering::Less;
    }
    if ext_len2 <= 1 {
        return Ordering::Greater;
    }

    let min_ext = ext_len1.min(ext_len2);
    let e1 = &s1[ext_off1..ext_off1 + ext_len1];
    let e2 = &s2[ext_off2..ext_off2 + ext_len2];
    match e1[..min_ext].cmp(&e2[..min_ext]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if ext_len1 < ext_len2 {
        for &b in &e2[min_ext..] {
            if b != 0x20 {
                return 0x20u8.cmp(&b);
            }
        }
    } else if ext_len1 > ext_len2 {
        for &b in &e1[min_ext..] {
            if b != 0x20 {
                return b.cmp(&0x20u8);
            }
        }
    }
    Ordering::Equal
}

/// Key wrapper enforcing Joliet UTF-16BE identifier ordering.
#[derive(Debug, Clone)]
struct JolietIdKey {
    ident: Vec<u8>,
    ext_off: usize,
    ext_len: usize,
}

impl PartialEq for JolietIdKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for JolietIdKey {}
impl PartialOrd for JolietIdKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for JolietIdKey {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_joliet_id(
            &self.ident,
            self.ext_off,
            self.ext_len,
            &other.ident,
            other.ext_off,
            other.ext_len,
        )
    }
}

fn cmp_joliet_id(
    s1: &[u8],
    ext_off1: usize,
    ext_len1: usize,
    s2: &[u8],
    ext_off2: usize,
    ext_len2: usize,
) -> Ordering {
    let min_off = ext_off1.min(ext_off2);
    match s1[..min_off].cmp(&s2[..min_off]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if ext_off1 < ext_off2 {
        for &b in &s2[min_off..ext_off2] {
            if b != 0 {
                return 0u8.cmp(&b);
            }
        }
    } else if ext_off1 > ext_off2 {
        for &b in &s1[min_off..ext_off1] {
            if b != 0 {
                return b.cmp(&0u8);
            }
        }
    }

    if ext_len1 <= 2 && ext_len2 <= 2 {
        return ext_len1.cmp(&ext_len2);
    }
    if ext_len1 <= 2 {
        return Ordering::Less;
    }
    if ext_len2 <= 2 {
        return Ordering::Greater;
    }

    let min_ext = ext_len1.min(ext_len2);
    let e1 = &s1[ext_off1..ext_off1 + ext_len1];
    let e2 = &s2[ext_off2..ext_off2 + ext_len2];
    match e1[..min_ext].cmp(&e2[..min_ext]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if ext_len1 < ext_len2 {
        for &b in &e2[min_ext..] {
            if b != 0 {
                return 0u8.cmp(&b);
            }
        }
    } else if ext_len1 > ext_len2 {
        for &b in &e1[min_ext..] {
            if b != 0 {
                return b.cmp(&0u8);
            }
        }
    }
    Ordering::Equal
}

fn idr_set_num(dst: &mut [u8], mut num: u32) {
    const XDIG: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    num %= 36 * 36 * 36;
    dst[0] = XDIG[(num / (36 * 36)) as usize];
    num %= 36 * 36;
    dst[1] = XDIG[(num / 36) as usize];
    dst[2] = XDIG[(num % 36) as usize];
}

fn idr_set_num_beutf16(dst: &mut [u8], mut num: u32) {
    const XDIG: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    num %= 36 * 36 * 36;
    let _ = be16enc(&mut dst[0..2], u16::from(XDIG[(num / (36 * 36)) as usize]));
    num %= 36 * 36;
    let _ = be16enc(&mut dst[2..4], u16::from(XDIG[(num / 36) as usize]));
    let _ = be16enc(&mut dst[4..6], u16::from(XDIG[(num % 36) as usize]));
}

fn extend_identifier(
    ident: &mut Vec<u8>,
    ext_off: &mut usize,
    ext_len: usize,
    noff: usize,
    num_size: usize,
) {
    if noff + num_size != *ext_off {
        let new_len = noff + num_size + ext_len;
        if ident.len() < new_len {
            ident.resize(new_len, 0);
        }
        let old_ext_off = *ext_off;
        ident.copy_within(old_ext_off..old_ext_off + ext_len, noff + num_size);
        ident.truncate(new_len);
        *ext_off = noff + num_size;
    }
}

#[allow(clippy::too_many_arguments)]
fn gen_iso9660_identifiers(
    ctx: &mut WriteContext<'_>,
    tree: &mut IsoTree,
    dir_id: EntId,
    files: &[IsoFile],
    iso_level: u8,
    opt_allow_vernum: bool,
    rr_enabled: bool,
    char_map: &[u8; 0x80],
) -> ArchiveResult<()> {
    let children = tree.get(dir_id).children.clone();
    if children.is_empty() {
        return Ok(());
    }

    let (allow_ldots, allow_multidot, allow_period, allow_vernum, fnmax, ffmax, dnmax) =
        if iso_level <= 3 {
            let (fnm, ffm, dnm) = if iso_level == 1 {
                (8usize, 12usize, 8usize)
            } else {
                (30usize, 31usize, 31usize)
            };
            (false, false, true, opt_allow_vernum, fnm, ffm, dnm)
        } else {
            let m = if rr_enabled { 193usize } else { 207usize };
            (true, true, false, false, m, m, m)
        };

    // Map sorted ISO9660 identifier -> (EntId, rename_counter)
    let mut map: BTreeMap<Iso9660IdKey, (EntId, u32)> = BTreeMap::new();
    let mut wait_list: Vec<(EntId, usize, Iso9660IdKey)> = Vec::new();

    for &np in &children {
        let fid = tree.get(np).file;
        let is_dir = tree.get(np).is_dir;
        let mut buf = files[fid.0].basename.clone();
        let orig_len = buf.len();

        let mut dot: Option<usize> = None;
        let mut xdot: Option<usize> = None;
        let mut start_idx = 0usize;
        if !allow_ldots && buf.first() == Some(&b'.') {
            buf[0] = b'_';
            start_idx = 1;
        }
        for (i, slot) in buf.iter_mut().enumerate().skip(start_idx) {
            let b = *slot;
            if (b & 0x80) != 0 {
                *slot = b'_';
                continue;
            }
            if char_map[b as usize] != 0 {
                if b == b'.' {
                    xdot = dot;
                    dot = Some(i);
                }
                continue;
            }
            if b.is_ascii_lowercase() {
                *slot = b - (b'a' - b'A');
                continue;
            }
            if b == b'.' {
                xdot = dot;
                dot = Some(i);
                if allow_multidot {
                    continue;
                }
            }
            *slot = b'_';
        }

        let mut ext_off: usize;
        match dot {
            None => {
                let nammax = if is_dir { dnmax } else { fnmax };
                if orig_len > nammax {
                    buf.truncate(nammax);
                    ext_off = nammax;
                } else {
                    ext_off = orig_len;
                }
            }
            Some(dot_idx) => {
                buf[dot_idx] = b'.';
                ext_off = dot_idx;
                if iso_level == 1 {
                    if dot_idx <= 8 {
                        if buf.len() - dot_idx > 4 {
                            buf.truncate(dot_idx + 4);
                        }
                    } else {
                        let ext_slice_end = (dot_idx + 4).min(buf.len());
                        let copy_len = ext_slice_end - dot_idx;
                        buf.copy_within(dot_idx..ext_slice_end, 8);
                        buf.truncate(8 + copy_len);
                        ext_off = 8;
                    }
                } else if is_dir {
                    if buf.len() > dnmax {
                        buf.truncate(dnmax);
                        if ext_off > dnmax {
                            ext_off = dnmax;
                        }
                    }
                } else if buf.len() > ffmax {
                    let extlen = buf.len() - dot_idx;
                    let xdoff = xdot.unwrap_or(0);
                    if extlen > 1 && xdoff < fnmax - 1 {
                        let mut el = extlen.min(ffmax);
                        let mut off = ffmax - el;
                        if off == 0 {
                            off += 1;
                            el -= 1;
                        }
                        buf.copy_within(dot_idx..dot_idx + el, off);
                        buf.truncate(ffmax);
                        ext_off = off;
                    } else {
                        buf.truncate(fnmax);
                        ext_off = fnmax;
                    }
                }
            }
        }

        let ext_len = buf.len() - ext_off;
        let l = ext_off + ext_len;
        let noff = if iso_level == 1 {
            ext_off.min(5)
        } else {
            let sub = if l == ffmax {
                3
            } else if l == ffmax - 1 {
                2
            } else if l == ffmax - 2 {
                1
            } else {
                0
            };
            ext_off.saturating_sub(sub)
        };

        let key = Iso9660IdKey {
            ident: buf.clone(),
            ext_off,
            ext_len,
        };
        {
            let e = tree.get_mut(np);
            e.identifier = Some(buf);
            e.ext_off = ext_off;
            e.ext_len = ext_len;
            e.id_len = l;
        }

        match map.entry(key) {
            Entry::Occupied(occ) => wait_list.push((np, noff, occ.key().clone())),
            Entry::Vacant(vac) => {
                vac.insert((np, 0));
            }
        }
    }

    // Resolve duplicates with 3-digit base-36 suffixes.
    for (np, noff, orig_key) in wait_list {
        let mut ident = tree.get(np).identifier.clone().unwrap_or_default();
        let mut ext_off = tree.get(np).ext_off;
        let ext_len = tree.get(np).ext_len;
        extend_identifier(&mut ident, &mut ext_off, ext_len, noff, 3);

        loop {
            let counter = map
                .get_mut(&orig_key)
                .map(|(_, c)| {
                    let v = *c;
                    *c = c.saturating_add(1);
                    v
                })
                .unwrap_or(0);
            if counter >= MAX_JOLIET_ID_NUM {
                let err =
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Too many duplicated identifiers");
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            idr_set_num(&mut ident[noff..noff + 3], counter);
            let candidate = Iso9660IdKey {
                ident: ident.clone(),
                ext_off,
                ext_len,
            };
            if let Entry::Vacant(vac) = map.entry(candidate) {
                vac.insert((np, 0));
                let e = tree.get_mut(np);
                e.identifier = Some(ident);
                e.ext_off = ext_off;
                e.ext_len = ext_len;
                e.id_len = ext_off + ext_len;
                break;
            }
        }
    }

    // Append mandatory trailing period and `;1` version number on files.
    for &np in &children {
        let e = tree.get_mut(np);
        if !e.is_dir && e.rr_child.is_none() {
            let ident = e.identifier.as_mut().expect("identifier set");
            ident.truncate(e.ext_off + e.ext_len);
            if e.ext_len == 0 && allow_period {
                ident.push(b'.');
                e.ext_len = 1;
            }
            if e.ext_len == 1 && !allow_period {
                ident.pop();
                e.ext_len = 0;
            }
            e.id_len = e.ext_off + e.ext_len;
            if allow_vernum {
                ident.extend_from_slice(b";1");
                e.id_len += 2;
            }
        } else {
            e.id_len = e.ext_off + e.ext_len;
        }
        e.mb_len = e.id_len;
    }

    let sorted: Vec<EntId> = map.values().map(|&(id, _)| id).collect();
    tree.get_mut(dir_id).children_sorted = sorted;
    Ok(())
}

fn gen_joliet_identifiers(
    ctx: &mut WriteContext<'_>,
    tree: &mut IsoTree,
    dir_id: EntId,
    files: &[IsoFile],
    joliet_mode: JolietMode,
    sconv_from_utf16be: &StringConv,
) -> ArchiveResult<()> {
    let children = tree.get(dir_id).children.clone();
    if children.is_empty() {
        return Ok(());
    }

    let ffmax: usize = if joliet_mode == JolietMode::LongName {
        206
    } else {
        128
    };

    let mut parent_len: usize = 1;
    let mut cur = dir_id;
    while tree.get(cur).parent != cur {
        parent_len += tree.get(cur).mb_len + 1;
        cur = tree.get(cur).parent;
    }

    let mut map: BTreeMap<JolietIdKey, (EntId, u32)> = BTreeMap::new();
    let mut wait_list: Vec<(EntId, usize, JolietIdKey)> = Vec::new();

    for &np in &children {
        let fid = tree.get(np).file;
        let orig_u16 = &files[fid.0].basename_utf16;
        let l = orig_u16.len().min(ffmax) & !1;
        let mut buf = orig_u16[..l].to_vec();

        let mut dot_off = l;
        let mut pos = 0usize;
        while pos + 1 < l {
            if !joliet_allowed_char(buf[pos], buf[pos + 1]) {
                let _ = be16enc(&mut buf[pos..pos + 2], 0x005F);
            } else if buf[pos] == 0 && buf[pos + 1] == 0x2E {
                dot_off = pos;
            }
            pos += 2;
        }

        let ext_off = dot_off;
        let ext_len = l - ext_off;
        let mb_len = if orig_u16.len() > ffmax {
            sconv_from_utf16be.convert(&buf)?.bytes.len()
        } else {
            files[fid.0].basename.len()
        };

        if parent_len > 240 || mb_len > 240 || parent_len + mb_len > 240 {
            let name = files[fid.0]
                .entry
                .pathname_lossy()
                .unwrap_or(Cow::Borrowed(""));
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "The regulation of Joliet extensions; A length of a full-pathname of `{name}' is longer than 240 bytes, (p={parent_len}, b={mb_len})"
                ),
            );
            ctx.set_error(err.errno(), err.message());
            return Err(err);
        }

        let sub = if l == ffmax {
            6
        } else if l == ffmax - 2 {
            4
        } else if l == ffmax - 4 {
            2
        } else {
            0
        };
        let noff = ext_off.saturating_sub(sub);

        let key = JolietIdKey {
            ident: buf.clone(),
            ext_off,
            ext_len,
        };
        {
            let e = tree.get_mut(np);
            e.identifier = Some(buf);
            e.ext_off = ext_off;
            e.ext_len = ext_len;
            e.id_len = l;
            e.mb_len = mb_len;
        }

        match map.entry(key) {
            Entry::Occupied(occ) => wait_list.push((np, noff, occ.key().clone())),
            Entry::Vacant(vac) => {
                vac.insert((np, 0));
            }
        }
    }

    for (np, noff, orig_key) in wait_list {
        let mut ident = tree.get(np).identifier.clone().unwrap_or_default();
        let mut ext_off = tree.get(np).ext_off;
        let ext_len = tree.get(np).ext_len;
        extend_identifier(&mut ident, &mut ext_off, ext_len, noff, 6);

        loop {
            let counter = map
                .get_mut(&orig_key)
                .map(|(_, c)| {
                    let v = *c;
                    *c = c.saturating_add(1);
                    v
                })
                .unwrap_or(0);
            if counter >= MAX_JOLIET_ID_NUM {
                let err =
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Too many duplicated identifiers");
                ctx.set_error(err.errno(), err.message());
                return Err(err);
            }
            idr_set_num_beutf16(&mut ident[noff..noff + 6], counter);
            let candidate = JolietIdKey {
                ident: ident.clone(),
                ext_off,
                ext_len,
            };
            if let Entry::Vacant(vac) = map.entry(candidate) {
                vac.insert((np, 0));
                let e = tree.get_mut(np);
                e.identifier = Some(ident);
                e.ext_off = ext_off;
                e.ext_len = ext_len;
                e.id_len = ext_off + ext_len;
                break;
            }
        }
    }

    let sorted: Vec<EntId> = map.values().map(|&(id, _)| id).collect();
    tree.get_mut(dir_id).children_sorted = sorted;
    Ok(())
}

fn sort_and_number_path_table(tree: &mut IsoTree, dir_number: &mut u32) {
    let is_joliet = tree.vdd_type == VddType::Joliet;
    let max_depth = tree.max_depth;
    for depth in 0..max_depth {
        let mut entries = tree.pathtbl[depth].entries.clone();
        if entries.is_empty() {
            continue;
        }
        entries.sort_by(|&a, &b| {
            let ea = tree.get(a);
            let eb = tree.get(b);
            let pa_num = tree.get(ea.parent).dir_number;
            let pb_num = tree.get(eb.parent).dir_number;
            match pa_num.cmp(&pb_num) {
                Ordering::Equal => {}
                ord => return ord,
            }
            let s1 = ea.identifier.as_deref().unwrap_or(&[]);
            let s2 = eb.identifier.as_deref().unwrap_or(&[]);
            let off1 = ea.ext_off.min(s1.len());
            let off2 = eb.ext_off.min(s2.len());
            let min_off = off1.min(off2);
            match s1[..min_off].cmp(&s2[..min_off]) {
                Ordering::Equal => {}
                ord => return ord,
            }
            let pad = if is_joliet { 0u8 } else { 0x20u8 };
            if off1 < off2 {
                for &ch in &s2[min_off..off2] {
                    if ch != pad {
                        return pad.cmp(&ch);
                    }
                }
            } else if off1 > off2 {
                for &ch in &s1[min_off..off1] {
                    if ch != pad {
                        return ch.cmp(&pad);
                    }
                }
            }
            Ordering::Equal
        });

        for &id in &entries {
            tree.get_mut(id).dir_number = *dir_number;
            *dir_number = dir_number.saturating_add(1);
        }
        tree.pathtbl[depth].sorted = entries;
    }
}

// ---------------------------------------------------------------------------
// String, character-set, path normalization, and misc helpers
// ---------------------------------------------------------------------------

fn get_system_identifier() -> &'static str {
    match std::env::consts::OS {
        "macos" => "Darwin",
        "linux" => "Linux",
        "freebsd" => "FreeBSD",
        "netbsd" => "NetBSD",
        "openbsd" => "OpenBSD",
        "dragonfly" => "DragonFly",
        "windows" => "Windows",
        _ => "Unknown",
    }
}

#[inline]
fn joliet_allowed_char(high: u8, low: u8) -> bool {
    let utf16 = (u16::from(high) << 8) | u16::from(low);
    if utf16 <= 0x001F {
        return false;
    }
    !matches!(utf16, 0x002A | 0x002F | 0x003A | 0x003B | 0x003F | 0x005C)
}

fn set_str(dst: &mut [u8], src: &[u8], fill: u8, map: &[u8; 0x80]) {
    let mut i = 0usize;
    for &raw in src {
        if i >= dst.len() {
            break;
        }
        let c = if raw >= 0x80 || map[raw as usize] == 0 {
            if raw.is_ascii_lowercase() {
                raw - 0x20
            } else {
                0x5F
            }
        } else {
            raw
        };
        dst[i] = c;
        i += 1;
    }
    if i < dst.len() {
        dst[i..].fill(fill);
    }
}

fn set_str_utf16be(
    dst: &mut [u8],
    src: &[u8],
    fill: u16,
    vdc: Vdc,
    sconv_to_utf16be: Option<&StringConv>,
) -> ArchiveResult<()> {
    let onepad = (dst.len() & 1) != 0;
    let even_len = dst.len() & !1;

    let converted = if vdc == Vdc::Ucs2 {
        match sconv_to_utf16be {
            Some(sc) => sc.convert(src)?.bytes,
            None => {
                let mut out = Vec::with_capacity(src.len() * 2);
                for &b in src {
                    out.push(0);
                    out.push(b);
                }
                out
            }
        }
    } else {
        src.to_vec()
    };

    let size = (converted.len() & !1).min(even_len);
    dst[..size].copy_from_slice(&converted[..size]);

    let mut pos = 0usize;
    while pos + 1 < size {
        if !joliet_allowed_char(dst[pos], dst[pos + 1]) {
            let _ = be16enc(&mut dst[pos..pos + 2], 0x005F);
        }
        pos += 2;
    }
    while pos + 1 < even_len {
        let _ = be16enc(&mut dst[pos..pos + 2], fill);
        pos += 2;
    }
    if onepad {
        dst[even_len] = 0;
    }
    Ok(())
}

fn set_str_chars(
    dst: &mut [u8],
    src: &[u8],
    vdc: Vdc,
    char_type: CharType,
    sconv_to_utf16be: Option<&StringConv>,
) -> ArchiveResult<()> {
    match (vdc, char_type) {
        (Vdc::Std, CharType::AChar) => {
            set_str(dst, src, 0x20, &A_CHARACTERS_MAP);
            Ok(())
        }
        (Vdc::Std, CharType::DChar) => {
            set_str(dst, src, 0x20, &D_CHARACTERS_MAP);
            Ok(())
        }
        (Vdc::Lowercase, CharType::AChar) => {
            set_str(dst, src, 0x20, &A1_CHARACTERS_MAP);
            Ok(())
        }
        (Vdc::Lowercase, CharType::DChar) => {
            set_str(dst, src, 0x20, &D1_CHARACTERS_MAP);
            Ok(())
        }
        (Vdc::Ucs2 | Vdc::Ucs2Direct, _) => {
            set_str_utf16be(dst, src, 0x0020, vdc, sconv_to_utf16be)
        }
    }
}

fn set_vd_header(block: &mut [u8], vdt: VdType, version: u8) {
    block[0] = vdt as u8;
    block[1..6].copy_from_slice(b"CD001");
    block[6] = version;
}

fn fd_boot_image_size(media_type: u8) -> u64 {
    match media_type {
        BOOT_MEDIA_1_2M_DISKETTE => FD_1_2M_SIZE,
        BOOT_MEDIA_1_44M_DISKETTE => FD_1_44M_SIZE,
        BOOT_MEDIA_2_88M_DISKETTE => FD_2_88M_SIZE,
        _ => 0,
    }
}

/// Normalize a raw byte path matching `isofile_gen_utility_names`:
/// strips leading `/`, `./`, `../`, trailing `/`, `/.`, `/..`, collapses `//`,
/// `/./`, and resolves `dir/sub/../dir2` -> `dir/dir2`.
fn normalize_iso_path(raw: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for comp in raw.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            parts.pop();
            continue;
        }
        parts.push(comp);
    }
    let mut out = Vec::with_capacity(raw.len());
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

/// Format a Unix timestamp like POSIX `ctime(3)` (`"Day Mon DD HH:MM:SS YYYY\n"`).
fn format_ctime(unix_secs: i64, tz: &LocalTimeZone) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Some(dt) = unix_to_local_with_tz(unix_secs, tz) else {
        return "Thu Jan  1 00:00:00 1970\n".to_owned();
    };
    let wd = days_from_civil(dt.year, i64::from(dt.month), i64::from(dt.day))
        .map(weekday_from_days)
        .unwrap_or(0) as usize;
    let mon_idx = (dt.month.saturating_sub(1) as usize).min(11);
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {:04}\n",
        DAYS[wd % 7],
        MONTHS[mon_idx],
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        dt.year
    )
}

fn invalid_opt_value(key: &str) -> ArchiveError {
    ArchiveError::failed(
        ARCHIVE_ERRNO_MISC,
        format!("Invalid value for option ``{key}''"),
    )
}

fn parse_str_opt(key: &str, value: Option<&str>, maxsize: usize) -> ArchiveResult<String> {
    let Some(v) = value else {
        return Err(invalid_opt_value(key));
    };
    if v.len() > maxsize {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Value is longer than {maxsize} characters for option ``{key}''"),
        ));
    }
    Ok(v.to_owned())
}

fn parse_num_opt(key: &str, value: Option<&str>, low: i32, high: i32) -> ArchiveResult<i32> {
    let Some(v) = value else {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Invalid value(empty) for option ``{key}''"),
        ));
    };
    let mut bytes = v.as_bytes();
    let neg = if bytes.first() == Some(&b'-') {
        bytes = &bytes[1..];
        true
    } else {
        false
    };
    let mut data: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Invalid value for option ``{key}''"),
            ));
        }
        data = data * 10 + i64::from(b - b'0');
        if data > i64::from(high) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Invalid value(over {high}) for option ``{key}''"),
            ));
        }
    }
    if neg {
        data = -data;
    }
    if data < i64::from(low) {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Invalid value(under {low}) for option ``{key}''"),
        ));
    }
    Ok(data as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::Iso9660ReadFormat;
    use libarchive_core::endian::{le16dec, le32dec};
    use libarchive_core::time::civil_to_unix_raw;
    use libarchive_engine::{ArchiveReader, ArchiveWriter};
    use libarchive_entry::{AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFLNK, AE_IFREG};

    struct TestItem {
        entry: ArchiveEntry,
        data: Vec<u8>,
    }

    impl TestItem {
        fn file(path: &str, mode: u32, data: &[u8]) -> Self {
            let mut entry = ArchiveEntry::new();
            entry.set_pathname(path);
            entry.set_mode(AE_IFREG | (mode & 0o7777));
            entry.set_size(data.len() as i64);
            entry.set_nlink(1);
            entry.set_uid(1000);
            entry.set_gid(100);
            entry.set_mtime(1_700_000_000, 0);
            Self {
                entry,
                data: data.to_vec(),
            }
        }

        fn dir(path: &str, mode: u32) -> Self {
            let mut entry = ArchiveEntry::new();
            entry.set_pathname(path);
            entry.set_mode(AE_IFDIR | (mode & 0o7777));
            entry.set_nlink(2);
            entry.set_uid(1000);
            entry.set_gid(100);
            entry.set_mtime(1_700_000_000, 0);
            Self {
                entry,
                data: Vec::new(),
            }
        }

        fn symlink(path: &str, target: &str) -> Self {
            let mut entry = ArchiveEntry::new();
            entry.set_pathname(path);
            entry.set_mode(AE_IFLNK | 0o777);
            entry.set_symlink(target);
            entry.set_nlink(1);
            entry.set_uid(1000);
            entry.set_gid(100);
            entry.set_mtime(1_700_000_000, 0);
            Self {
                entry,
                data: Vec::new(),
            }
        }
    }

    fn write_iso(options: Option<&str>, items: &[TestItem]) -> (Vec<u8>, ArchiveStatus) {
        let mut out = Vec::new();
        let close_status;
        {
            let mut writer = ArchiveWriter::new();
            let mut fmt = Iso9660WriteFormat::new();
            fmt.set_birth_time(civil_to_unix_raw(2025, 1, 15, 12, 0, 0).unwrap());
            writer.set_format(Box::new(fmt)).unwrap();
            writer.set_bytes_per_block(0).unwrap();
            if let Some(opts) = options {
                writer.set_options(Some(opts)).unwrap();
            }
            writer.open_writer(&mut out).unwrap();
            for item in items {
                writer.write_header(&item.entry).unwrap();
                if !item.data.is_empty() {
                    let n = writer.write_data(&item.data).unwrap();
                    assert_eq!(n, item.data.len());
                }
                writer.finish_entry().unwrap();
            }
            close_status = writer.close_with_status().unwrap();
        }
        (out, close_status)
    }

    fn read_iso(
        img: &[u8],
        options: Option<&str>,
    ) -> (FormatCode, String, Vec<(ArchiveEntry, Vec<u8>)>) {
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(Iso9660ReadFormat::new()))
            .unwrap();
        if let Some(opts) = options {
            reader.set_options(Some(opts)).unwrap();
        }
        reader.open_memory(img).unwrap();
        let mut out = Vec::new();
        while let Some((entry, _status)) = reader.next_header().unwrap() {
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((entry, data));
        }
        let code = reader.format();
        let name = reader.format_name().unwrap_or("").to_owned();
        reader.close().unwrap();
        (code, name, out)
    }

    #[test]
    fn default_roundtrip_rockridge_useful_and_strict_and_padding() {
        let mut dev_chr = ArchiveEntry::new();
        dev_chr.set_pathname("dev/null");
        dev_chr.set_mode(AE_IFCHR | 0o666);
        dev_chr.set_rdevmajor(1);
        dev_chr.set_rdevminor(3);
        dev_chr.set_nlink(1);
        dev_chr.set_mtime(1_700_000_000, 0);

        let mut dev_blk = ArchiveEntry::new();
        dev_blk.set_pathname("dev/sda");
        dev_blk.set_mode(AE_IFBLK | 0o660);
        dev_blk.set_rdevmajor(8);
        dev_blk.set_rdevminor(0);
        dev_blk.set_nlink(1);
        dev_blk.set_mtime(1_700_000_000, 0);

        let mut file_ts = TestItem::file("dir/hello.txt", 0o640, b"Hello ISO9660 world!\n");
        file_ts.entry.set_birthtime(1_699_000_000, 0);
        file_ts.entry.set_atime(1_700_001_000, 0);
        file_ts.entry.set_ctime(1_700_002_000, 0);

        let items = vec![
            TestItem::dir("dir", 0o750),
            file_ts,
            TestItem::file("dir/exec.sh", 0o4700, b"#!/bin/sh\necho hi\n"),
            TestItem::file("empty.dat", 0o600, b""),
            TestItem::symlink("link_rel", "../dir/hello.txt"),
            TestItem::symlink("link_abs", "/usr/bin/env"),
            TestItem {
                entry: dev_chr,
                data: Vec::new(),
            },
            TestItem {
                entry: dev_blk,
                data: Vec::new(),
            },
        ];

        // Default: rockridge=useful, joliet, pad
        let (img_padded, status) = write_iso(None, &items);
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(img_padded.len() % LOGICAL_BLOCK_SIZE, 0);

        // !pad is exactly 150 blocks (300 KiB) smaller.
        let (img_unpadded, status) = write_iso(Some("!pad"), &items);
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(
            img_padded.len() - img_unpadded.len(),
            (PADDING_BLOCK as usize) * LOGICAL_BLOCK_SIZE
        );

        let (code, _, entries) = read_iso(&img_padded, None);
        assert_eq!(code, FormatCode::ISO9660_ROCKRIDGE);

        let hello = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("dir/hello.txt"))
            .expect("dir/hello.txt missing");
        assert_eq!(hello.1, b"Hello ISO9660 world!\n");
        assert_eq!(hello.0.mode(), AE_IFREG | 0o444); // useful mode
        assert_eq!(hello.0.uid(), 1000);
        assert_eq!(hello.0.gid(), 100);
        assert_eq!(hello.0.birthtime(), 1_699_000_000);
        assert_eq!(hello.0.mtime(), 1_700_000_000);
        assert_eq!(hello.0.atime(), 1_700_001_000);
        assert_eq!(hello.0.ctime(), 1_700_002_000);

        let exec = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("dir/exec.sh"))
            .expect("dir/exec.sh missing");
        assert_eq!(exec.0.mode(), AE_IFREG | 0o555); // useful strips suid & write, propagates exec

        let sym_rel = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("link_rel"))
            .expect("link_rel missing");
        assert_eq!(sym_rel.0.symlink(), Some("../dir/hello.txt"));

        let sym_abs = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("link_abs"))
            .expect("link_abs missing");
        assert_eq!(sym_abs.0.symlink(), Some("/usr/bin/env"));

        let chr = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("dev/null"))
            .expect("dev/null missing");
        assert_eq!(chr.0.filetype(), AE_IFCHR);
        assert_eq!(chr.0.rdevmajor(), 1);
        assert_eq!(chr.0.rdevminor(), 3);

        let blk = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("dev/sda"))
            .expect("dev/sda missing");
        assert_eq!(blk.0.filetype(), AE_IFBLK);
        assert_eq!(blk.0.rdevmajor(), 8);
        assert_eq!(blk.0.rdevminor(), 0);

        // rockridge=strict preserves exact mode bits (write + setuid).
        let (img_strict, _) = write_iso(Some("rockridge=strict,!pad"), &items);
        let (_, _, strict_entries) = read_iso(&img_strict, None);
        let exec_strict = strict_entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("dir/exec.sh"))
            .unwrap();
        assert_eq!(exec_strict.0.mode(), AE_IFREG | 0o4700);
    }

    #[test]
    fn iso_levels_1_2_4_and_duplicate_identifier_resolution() {
        let items = vec![
            TestItem::file("verylongfilename_alpha.txt", 0o644, b"alpha"),
            TestItem::file("verylongfilename_beta.txt", 0o644, b"beta"),
            TestItem::file("verylongfilename_gamma.txt", 0o644, b"gamma"),
            TestItem::file(".hidden.tar.gz", 0o644, b"hidden"),
            TestItem::file("noext", 0o644, b"noext"),
        ];

        // Level 1, plain ISO9660 (!rockridge,!joliet)
        let (img_l1, _) = write_iso(Some("iso-level=1,!rockridge,!joliet,!pad"), &items);
        let (code, _, entries_l1) = read_iso(&img_l1, None);
        assert_eq!(code, FormatCode::ISO9660);
        let file_entries: Vec<_> = entries_l1
            .iter()
            .filter(|(e, _)| e.filetype() == AE_IFREG)
            .collect();
        assert_eq!(file_entries.len(), 5);
        // All 5 payloads must be preserved distinctly despite 8.3 truncation collisions.
        let mut payloads: Vec<&[u8]> = file_entries.iter().map(|(_, d)| d.as_slice()).collect();
        payloads.sort();
        assert_eq!(
            payloads,
            vec![b"alpha".as_slice(), b"beta", b"gamma", b"hidden", b"noext",]
        );
        // Verify 8.3 compliance (max 8 name + '.' + 3 ext)
        for (e, _) in &file_entries {
            let p = e.pathname().unwrap();
            assert!(
                !p.starts_with('.'),
                "level 1 must not allow leading dot: {p}"
            );
            let (stem, ext) = p.split_once('.').unwrap_or((p, ""));
            assert!(stem.len() <= 8, "level 1 stem > 8: {p}");
            assert!(ext.len() <= 3, "level 1 ext > 3: {p}");
        }

        // Level 2 preserves up to 30/31 chars uppercase.
        let (img_l2, _) = write_iso(Some("iso-level=2,!rockridge,!joliet,!pad"), &items);
        let (_, _, entries_l2) = read_iso(&img_l2, None);
        let names_l2: Vec<&str> = entries_l2
            .iter()
            .filter(|(e, _)| e.filetype() == AE_IFREG)
            .map(|(e, _)| e.pathname().unwrap())
            .collect();
        assert!(names_l2.contains(&"VERYLONGFILENAME_ALPHA.TXT"));
        assert!(names_l2.contains(&"VERYLONGFILENAME_BETA.TXT"));
        assert!(names_l2.contains(&"VERYLONGFILENAME_GAMMA.TXT"));

        // Level 4 emits Enhanced Volume Descriptor (SVD ver 2) preserving lowercase,
        // leading dots, and multiple dots without Rock Ridge or Joliet.
        let (img_l4, _) = write_iso(Some("iso-level=4,!rockridge,!joliet,!pad"), &items);
        // Sector 16 = PVD, Sector 17 = EVD (type 2, ver 2)
        assert_eq!(img_l4[17 * LOGICAL_BLOCK_SIZE], 2);
        assert_eq!(img_l4[17 * LOGICAL_BLOCK_SIZE + 6], 2);
        let (_, _, entries_l4) = read_iso(&img_l4, None);
        let names_l4: Vec<&str> = entries_l4
            .iter()
            .filter(|(e, _)| e.filetype() == AE_IFREG)
            .map(|(e, _)| e.pathname().unwrap())
            .collect();
        assert!(names_l4.contains(&"verylongfilename_alpha.txt"));
        assert!(names_l4.contains(&".hidden.tar.gz"));
        assert!(names_l4.contains(&"noext"));
    }

    #[test]
    fn joliet_unicode_and_long_names_and_240_byte_limit() {
        let long_a = format!("{}_1.txt", "j".repeat(75));
        let long_b = format!("{}_2.txt", "j".repeat(75));
        let items = vec![
            TestItem::file("café/日本語.txt", 0o644, b"utf16-jp"),
            TestItem::file("café/Ελληνικά.txt", 0o644, b"utf16-gr"),
            TestItem::file(&long_a, 0o644, b"long-a"),
            TestItem::file(&long_b, 0o644, b"long-b"),
        ];

        // Normal Joliet (64 UCS-2 char limit -> disambiguates long_a and long_b).
        // Note: on macOS UTF-16BE -> UTF-8 normalizes to NFD ("cafe\u{0301}").
        let (img, _) = write_iso(Some("!rockridge,joliet,!pad"), &items);
        let (_, _, entries) = read_iso(&img, None);
        assert!(entries.iter().any(|(e, d)| {
            matches!(
                e.pathname(),
                Some("café/日本語.txt") | Some("cafe\u{0301}/日本語.txt")
            ) && d == b"utf16-jp"
        }));
        assert!(entries.iter().any(|(e, d)| {
            matches!(
                e.pathname(),
                Some("café/Ελληνικά.txt")
                    | Some("cafe\u{0301}/Ελληνικά.txt")
                    | Some("cafe\u{0301}/Ελληνικα\u{0301}.txt")
                    | Some("café/Ελληνικα\u{0301}.txt")
            ) && d == b"utf16-gr"
        }));
        assert!(entries.iter().any(|(_, d)| d == b"long-a"));
        assert!(entries.iter().any(|(_, d)| d == b"long-b"));

        // Joliet long (up to 103 UCS-2 chars -> preserves full 81-char names!)
        let (img_long, _) = write_iso(Some("!rockridge,joliet=long,!pad"), &items);
        let (_, _, entries_long) = read_iso(&img_long, None);
        assert!(entries_long
            .iter()
            .any(|(e, d)| e.pathname() == Some(long_a.as_str()) && d == b"long-a"));
        assert!(entries_long
            .iter()
            .any(|(e, d)| e.pathname() == Some(long_b.as_str()) && d == b"long-b"));

        // Joliet 240-byte full-path regulation error
        let too_long_path = format!("{}/{}/{}", "d".repeat(90), "e".repeat(90), "f".repeat(90));
        let mut out = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer
            .set_format(Box::new(Iso9660WriteFormat::new()))
            .unwrap();
        writer.set_options(Some("joliet=long,!pad")).unwrap();
        writer.open_writer(&mut out).unwrap();
        let item = TestItem::file(&too_long_path, 0o644, b"x");
        writer.write_header(&item.entry).unwrap();
        writer.write_data(&item.data).unwrap();
        writer.finish_entry().unwrap();
        let err = writer.close().expect_err("expected Joliet 240-byte error");
        assert!(
            err.message().contains("240 bytes"),
            "got: {}",
            err.message()
        );
    }

    #[test]
    fn rockridge_ce_long_names_and_long_symlinks_roundtrip() {
        let long_name = format!("prefix_{}_suffix.bin", "x".repeat(180));
        let long_sym_mid = format!(
            "/root/dir/{}/../sub/./{}/target_file",
            "comp1_".repeat(20),
            "comp2_".repeat(25)
        );
        // Generate enough overflowing entries to span multiple CE continuation blocks!
        let mut items = vec![
            TestItem::file(&long_name, 0o644, b"long-name-data"),
            TestItem::symlink("long_symlink", &long_sym_mid),
        ];
        for i in 0..20 {
            let name = format!("overflow_{i:02}_{}.txt", "z".repeat(170));
            items.push(TestItem::file(
                &name,
                0o644,
                format!("payload-{i}").as_bytes(),
            ));
        }

        let (img, status) = write_iso(Some("rockridge=strict,!joliet,!pad"), &items);
        assert_eq!(status, ArchiveStatus::Ok);

        let (_, _, entries) = read_iso(&img, None);
        let found_long = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some(long_name.as_str()))
            .expect("long_name missing");
        assert_eq!(found_long.1, b"long-name-data");

        let found_sym = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("long_symlink"))
            .expect("long_symlink missing");
        assert_eq!(found_sym.0.symlink(), Some(long_sym_mid.as_str()));

        for i in 0..20 {
            let name = format!("overflow_{i:02}_{}.txt", "z".repeat(170));
            let f = entries
                .iter()
                .find(|(e, _)| e.pathname() == Some(name.as_str()))
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(f.1, format!("payload-{i}").as_bytes());
        }
    }

    #[test]
    fn deep_directory_relocation_rr_moved_and_depth_limit() {
        let deep_path = "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/leaf.txt";
        let items = vec![TestItem::file(deep_path, 0o644, b"deep-leaf-payload")];

        // With Rock Ridge: relocated into rr_moved on disk, transparently restored on read!
        let (img_rr, status) = write_iso(Some("rockridge,!joliet,!pad"), &items);
        assert_eq!(status, ArchiveStatus::Ok);
        let (_, _, entries_rr) = read_iso(&img_rr, None);
        let leaf = entries_rr
            .iter()
            .find(|(e, _)| e.pathname() == Some(deep_path))
            .expect("deep leaf missing with Rock Ridge");
        assert_eq!(leaf.1, b"deep-leaf-payload");
        assert!(
            !entries_rr
                .iter()
                .any(|(e, _)| e.pathname() == Some("rr_moved")),
            "rr_moved should be hidden when reconstructing Rock Ridge tree"
        );

        // Without Rock Ridge & with limit-depth: warns "Directories too deep" but emits valid image.
        let (img_warn, status_warn) =
            write_iso(Some("!rockridge,!joliet,limit-depth,!pad"), &items);
        assert_eq!(status_warn, ArchiveStatus::Warn);
        let (_, _, entries_warn) = read_iso(&img_warn, None);
        assert!(entries_warn.iter().any(|(e, _)| e.pathname() == Some("D1")));

        // Without Rock Ridge & with !limit-depth: succeeds with full depth.
        let (img_unlim, status_unlim) =
            write_iso(Some("!rockridge,!joliet,!limit-depth,!pad"), &items);
        assert_eq!(status_unlim, ArchiveStatus::Ok);
        let (_, _, entries_unlim) = read_iso(&img_unlim, None);
        assert!(entries_unlim.iter().any(|(e, d)| e.pathname()
            == Some("D1/D2/D3/D4/D5/D6/D7/D8/D9/D10/D11/LEAF.TXT")
            && d == b"deep-leaf-payload"));
    }

    #[test]
    fn hardlinks_share_extent_and_nlink_and_roundtrip() {
        let mut a = TestItem::file("a.txt", 0o644, b"shared hardlink body");
        a.entry.set_nlink(2);

        let mut b = ArchiveEntry::new();
        b.set_pathname("b.txt");
        b.set_mode(AE_IFREG | 0o644);
        b.set_hardlink("a.txt");
        b.set_nlink(2);
        b.set_mtime(1_700_000_000, 0);

        let c = TestItem::file("empty1.txt", 0o644, b"");
        let d = TestItem::file("empty2.txt", 0o644, b"");

        let items = vec![
            a,
            TestItem {
                entry: b,
                data: Vec::new(),
            },
            c,
            d,
        ];

        let (img, status) = write_iso(Some("rockridge,!joliet,!pad"), &items);
        assert_eq!(status, ArchiveStatus::Ok);

        let (_, _, entries) = read_iso(&img, None);
        let ea = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("a.txt"))
            .expect("a.txt missing");
        let eb = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("b.txt"))
            .expect("b.txt missing");
        assert_eq!(ea.0.nlink(), 2);
        assert_eq!(eb.0.nlink(), 2);
        // One of the pair carries the payload and the other points to it via hardlink().
        assert!(
            (ea.1 == b"shared hardlink body" && eb.0.hardlink() == Some("a.txt"))
                || (eb.1 == b"shared hardlink body" && ea.0.hardlink() == Some("b.txt"))
        );

        // Distinct empty files must NOT be treated as hardlinks of each other.
        let ec = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("empty1.txt"))
            .unwrap();
        let ed = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("empty2.txt"))
            .unwrap();
        assert!(ec.0.hardlink().is_none());
        assert!(ed.0.hardlink().is_none());
    }

    #[test]
    fn duplicate_regular_file_with_nlink_gt_1_preserves_replacement_payload() {
        // Case 1: duplicate regular file with nlink > 1, no hardlink aliases.
        let mut first = TestItem::file("dup.txt", 0o644, b"first version payload");
        first.entry.set_nlink(2);
        let mut second = TestItem::file("dup.txt", 0o644, b"replacement version payload");
        second.entry.set_nlink(2);

        let (img, status) = write_iso(Some("rockridge,!joliet,!pad"), &[first, second]);
        assert_eq!(status, ArchiveStatus::Ok);

        let (_, _, entries) = read_iso(&img, None);
        let dups: Vec<_> = entries
            .iter()
            .filter(|(e, _)| e.pathname() == Some("dup.txt"))
            .collect();
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].0.nlink(), 1);
        assert!(dups[0].0.hardlink().is_none());
        assert_eq!(dups[0].1, b"replacement version payload");

        // Case 2: duplicate regular file with nlink > 1 followed by a hardlink alias.
        let mut old_a = TestItem::file("a.txt", 0o644, b"old a payload");
        old_a.entry.set_nlink(2);
        let mut new_a = TestItem::file("a.txt", 0o644, b"new a payload");
        new_a.entry.set_nlink(2);
        let mut link_b = ArchiveEntry::new();
        link_b.set_pathname("b.txt");
        link_b.set_mode(AE_IFREG | 0o644);
        link_b.set_hardlink("a.txt");
        link_b.set_nlink(2);
        link_b.set_mtime(1_700_000_000, 0);

        let (img2, status2) = write_iso(
            Some("rockridge,!joliet,!pad"),
            &[
                old_a,
                new_a,
                TestItem {
                    entry: link_b,
                    data: Vec::new(),
                },
            ],
        );
        assert_eq!(status2, ArchiveStatus::Ok);
        let (_, _, entries2) = read_iso(&img2, None);
        let ea = entries2
            .iter()
            .find(|(e, _)| e.pathname() == Some("a.txt"))
            .expect("a.txt missing");
        let eb = entries2
            .iter()
            .find(|(e, _)| e.pathname() == Some("b.txt"))
            .expect("b.txt missing");
        assert_eq!(ea.0.nlink(), 2);
        assert_eq!(eb.0.nlink(), 2);
        assert!(
            (ea.1 == b"new a payload" && eb.0.hardlink() == Some("a.txt"))
                || (eb.1 == b"new a payload" && ea.0.hardlink() == Some("b.txt"))
        );

        // Case 3: regular file -> hardlink alias -> duplicate regular file.
        let mut orig_x = TestItem::file("x.txt", 0o644, b"original x payload");
        orig_x.entry.set_nlink(2);
        let mut alias_y = ArchiveEntry::new();
        alias_y.set_pathname("y.txt");
        alias_y.set_mode(AE_IFREG | 0o644);
        alias_y.set_hardlink("x.txt");
        alias_y.set_nlink(2);
        alias_y.set_mtime(1_700_000_000, 0);
        let mut repl_x = TestItem::file("x.txt", 0o644, b"replaced x payload");
        repl_x.entry.set_nlink(2);

        let (img3, status3) = write_iso(
            Some("rockridge,!joliet,!pad"),
            &[
                orig_x,
                TestItem {
                    entry: alias_y,
                    data: Vec::new(),
                },
                repl_x,
            ],
        );
        assert_eq!(status3, ArchiveStatus::Ok);
        let (_, _, entries3) = read_iso(&img3, None);
        let ex = entries3
            .iter()
            .find(|(e, _)| e.pathname() == Some("x.txt"))
            .expect("x.txt missing");
        let ey = entries3
            .iter()
            .find(|(e, _)| e.pathname() == Some("y.txt"))
            .expect("y.txt missing");
        assert_eq!(ex.0.nlink(), 1);
        assert!(ex.0.hardlink().is_none());
        assert_eq!(ex.1, b"replaced x payload");
        assert_eq!(ey.0.nlink(), 1);
        assert!(ey.0.hardlink().is_none());
        assert_eq!(ey.1, b"original x payload");

        // Case 4: duplicate hardlink alias must not inflate nlink.
        let mut base = TestItem::file("base.txt", 0o644, b"base payload");
        base.entry.set_nlink(2);
        let mut hl1 = ArchiveEntry::new();
        hl1.set_pathname("alias.txt");
        hl1.set_mode(AE_IFREG | 0o644);
        hl1.set_hardlink("base.txt");
        hl1.set_nlink(2);
        hl1.set_mtime(1_700_000_000, 0);
        let hl2 = hl1.clone_entry();

        let (img4, status4) = write_iso(
            Some("rockridge,!joliet,!pad"),
            &[
                base,
                TestItem {
                    entry: hl1,
                    data: Vec::new(),
                },
                TestItem {
                    entry: hl2,
                    data: Vec::new(),
                },
            ],
        );
        assert_eq!(status4, ArchiveStatus::Ok);
        let (_, _, entries4) = read_iso(&img4, None);
        let ebase = entries4
            .iter()
            .find(|(e, _)| e.pathname() == Some("base.txt"))
            .expect("base.txt missing");
        let ealias = entries4
            .iter()
            .find(|(e, _)| e.pathname() == Some("alias.txt"))
            .expect("alias.txt missing");
        assert_eq!(ebase.0.nlink(), 2);
        assert_eq!(ealias.0.nlink(), 2);
        assert!(
            (ebase.1 == b"base payload" && ealias.0.hardlink() == Some("base.txt"))
                || (ealias.1 == b"base payload" && ebase.0.hardlink() == Some("alias.txt"))
        );
    }

    #[test]
    fn el_torito_boot_catalog_and_boot_info_table_and_fd_mode() {
        let mut boot_payload = vec![0xA5u8; 4096];
        for (i, b) in boot_payload[64..].iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xFF) as u8;
        }
        let expected_sum: u32 = boot_payload[64..]
            .as_chunks::<4>()
            .0
            .iter()
            .fold(0u32, |acc, c| acc.wrapping_add(u32::from_le_bytes(*c)));

        let items = vec![
            TestItem::file("boot/loader.bin", 0o644, &boot_payload),
            TestItem::file("README.TXT", 0o644, b"bootable iso"),
        ];

        let opts = "boot=boot/loader.bin,boot-catalog=boot/my.cat,boot-load-seg=0x07c0,boot-load-size=4,boot-info-table,publisher=MYPUBLISHER,!pad";
        let (img, status) = write_iso(Some(opts), &items);
        assert_eq!(status, ArchiveStatus::Ok);

        // Sector 17 is the Boot Record Volume Descriptor.
        let brvd = &img[17 * LOGICAL_BLOCK_SIZE..18 * LOGICAL_BLOCK_SIZE];
        assert_eq!(brvd[0], 0);
        assert_eq!(&brvd[1..6], b"CD001");
        assert_eq!(&brvd[7..30], b"EL TORITO SPECIFICATION");
        let cat_lba = le32dec(&brvd[71..75]).unwrap() as usize;

        // Verify Boot Catalog sector.
        let cat = &img[cat_lba * LOGICAL_BLOCK_SIZE..(cat_lba + 1) * LOGICAL_BLOCK_SIZE];
        assert_eq!(cat[0], 1); // Validation entry
        assert_eq!(&cat[4..15], b"MYPUBLISHER");
        assert_eq!(cat[30], 0x55);
        assert_eq!(cat[31], 0xAA);
        let checksum_sum: u16 = cat[..32]
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0u16, |acc, c| acc.wrapping_add(u16::from_le_bytes(*c)));
        assert_eq!(checksum_sum, 0, "Validation entry checksum must sum to 0");

        // Initial/Default Entry
        assert_eq!(cat[32], 0x88);
        assert_eq!(cat[33], BOOT_MEDIA_NO_EMULATION);
        assert_eq!(le16dec(&cat[34..36]), Some(0x07c0));
        assert_eq!(le16dec(&cat[38..40]), Some(4));
        let boot_lba = le32dec(&cat[40..44]).unwrap() as usize;

        // Verify boot-info-table patched bytes 8..64 of boot image.
        let boot_sec = &img[boot_lba * LOGICAL_BLOCK_SIZE..boot_lba * LOGICAL_BLOCK_SIZE + 64];
        assert_eq!(le32dec(&boot_sec[8..12]), Some(SYSTEM_AREA_BLOCK));
        assert_eq!(le32dec(&boot_sec[12..16]), Some(boot_lba as u32));
        assert_eq!(le32dec(&boot_sec[16..20]), Some(boot_payload.len() as u32));
        assert_eq!(le32dec(&boot_sec[20..24]), Some(expected_sum));
        assert!(boot_sec[24..64].iter().all(|&b| b == 0));

        // Also test boot-type=fd (pads small image to 1.2M floppy).
        let (img_fd, _) = write_iso(Some("boot=boot/loader.bin,boot-type=fd,!pad"), &items);
        let brvd_fd = &img_fd[17 * LOGICAL_BLOCK_SIZE..18 * LOGICAL_BLOCK_SIZE];
        let cat_lba_fd = le32dec(&brvd_fd[71..75]).unwrap() as usize;
        let cat_fd =
            &img_fd[cat_lba_fd * LOGICAL_BLOCK_SIZE..(cat_lba_fd + 1) * LOGICAL_BLOCK_SIZE];
        assert_eq!(cat_fd[33], BOOT_MEDIA_1_2M_DISKETTE);
        assert!(img_fd.len() as u64 >= FD_1_2M_SIZE);
    }

    #[test]
    fn zisofs_direct_compression_sparse_zero_block_mkzftree_and_boot_rewind() {
        // 80 KiB file: 32 KiB patterned + 32 KiB all-zero (sparse block!) + 16 KiB patterned.
        let mut big = Vec::with_capacity(80 * 1024);
        for i in 0..(32 * 1024) {
            big.push(((i / 17) & 0xFF) as u8);
        }
        big.extend(std::iter::repeat_n(0u8, 32 * 1024));
        for i in 0..(16 * 1024) {
            big.push(b'A' + (i % 26) as u8);
        }

        // Build a synthetic pre-compressed mkzftree file (3500 bytes uncompressed -> <2048 compressed).
        let orig_mkzf = vec![b'Z'; 3500];
        let comp_mkzf = zlib_compress(&orig_mkzf, 6).unwrap();
        let mut mkzf_blob = Vec::new();
        mkzf_blob.extend_from_slice(&ZISOFS_MAGIC);
        mkzf_blob.extend_from_slice(&(orig_mkzf.len() as u32).to_le_bytes());
        mkzf_blob.push(4); // header_size >> 2
        mkzf_blob.push(15); // log2_bs
        mkzf_blob.extend_from_slice(&[0, 0]);
        let data_start: u32 = 16 + 8;
        let data_end: u32 = data_start + comp_mkzf.len() as u32;
        mkzf_blob.extend_from_slice(&data_start.to_le_bytes());
        mkzf_blob.extend_from_slice(&data_end.to_le_bytes());
        mkzf_blob.extend_from_slice(&comp_mkzf);

        let boot_img = vec![0x42u8; 4096];

        let items = vec![
            TestItem::file("big.bin", 0o644, &big),
            TestItem::file("small.txt", 0o644, b"tiny file under 2048 bytes"),
            TestItem::file("precomp.bin", 0o644, &mkzf_blob),
            TestItem::file("boot.img", 0o644, &boot_img),
        ];

        let (img, status) = write_iso(
            Some("rockridge,zisofs,compression-level=6,boot=boot.img,!joliet,!pad"),
            &items,
        );
        assert_eq!(status, ArchiveStatus::Ok);
        // Compressed image should be significantly smaller than 80 KiB raw payload alone.
        assert!(
            img.len() < 70 * 1024,
            "expected zisofs compression to shrink image, got {} bytes",
            img.len()
        );

        // Read back through Iso9660ReadFormat and verify exact decompression!
        let (_, _, entries) = read_iso(&img, None);
        let read_big = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("big.bin"))
            .expect("big.bin missing");
        assert_eq!(read_big.1.len(), big.len());
        assert_eq!(read_big.1, big);

        let read_small = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("small.txt"))
            .expect("small.txt missing");
        assert_eq!(read_small.1, b"tiny file under 2048 bytes");

        let read_precomp = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("precomp.bin"))
            .expect("precomp.bin missing");
        assert_eq!(read_precomp.1, orig_mkzf);

        let read_boot = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("boot.img"))
            .expect("boot.img missing");
        assert_eq!(read_boot.1, boot_img);

        // Verify boot.img on disk is raw uncompressed (not zisofs magic!).
        let brvd = &img[17 * LOGICAL_BLOCK_SIZE..18 * LOGICAL_BLOCK_SIZE];
        let cat_lba = le32dec(&brvd[71..75]).unwrap() as usize;
        let cat = &img[cat_lba * LOGICAL_BLOCK_SIZE..(cat_lba + 1) * LOGICAL_BLOCK_SIZE];
        let boot_lba = le32dec(&cat[40..44]).unwrap() as usize;
        assert_eq!(
            &img[boot_lba * LOGICAL_BLOCK_SIZE..boot_lba * LOGICAL_BLOCK_SIZE + 8],
            &[0x42u8; 8]
        );
    }

    #[test]
    fn volume_metadata_and_option_validation_and_warnings() {
        let items = vec![
            TestItem::file("COPYRIGHT.TXT", 0o644, b"(c) 2025"),
            TestItem::file("ABSTRACT.TXT", 0o644, b"abstract"),
            TestItem::file("BIBLIO.TXT", 0o644, b"biblio"),
            TestItem::file("PUBINFO.TXT", 0o644, b"pubinfo"),
        ];

        let opts = "volume-id=MY_VOL,application-id=MY_APP,publisher=_PUBINFO.TXT,copyright-file=COPYRIGHT.TXT,abstract-file=ABSTRACT.TXT,biblio-file=BIBLIO.TXT,!pad";
        let (img, status) = write_iso(Some(opts), &items);
        assert_eq!(status, ArchiveStatus::Ok);

        let pvd = &img[16 * LOGICAL_BLOCK_SIZE..17 * LOGICAL_BLOCK_SIZE];
        assert_eq!(&pvd[40..46], b"MY_VOL");
        assert_eq!(&pvd[318..329], b"PUBINFO.TXT");
        assert_eq!(&pvd[574..580], b"MY_APP");
        // Copyright/Abstract/Biblio file identifiers use ECMA-119 d-characters
        // ('.' is mapped to '_'), whereas Publisher/Application use a-characters.
        assert_eq!(&pvd[702..715], b"COPYRIGH_TXT ");
        assert_eq!(&pvd[739..751], b"ABSTRACT_TXT");
        assert_eq!(&pvd[776..786], b"BIBLIO_TXT");

        // Verify information block contains version string and non-default options.
        // Sectors: 16 PVD, 17 Joliet SVD, 18 Terminator, 19 Info block.
        let info = &img[19 * LOGICAL_BLOCK_SIZE..20 * LOGICAL_BLOCK_SIZE];
        let info_str =
            std::str::from_utf8(&info[..info.iter().position(|&b| b == 0).unwrap()]).unwrap();
        assert!(info_str.starts_with("INFO "));
        assert!(info_str.contains(archive_version_string()));
        assert!(info_str.contains("volume-id=MY_VOL"));
        assert!(info_str.contains("!pad"));

        // Option validation errors
        let mut fmt = Iso9660WriteFormat::new();
        assert_eq!(
            fmt.set_option("unknown-opt", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
        assert!(fmt.set_option("iso-level", Some("5")).is_err());
        assert!(fmt.set_option("joliet", Some("bad")).is_err());
        assert!(fmt.set_option("rockridge", Some("bad")).is_err());
        assert!(fmt.set_option("boot-type", Some("cdrom")).is_err());
        assert!(fmt.set_option("boot-load-seg", Some("0x10000")).is_err());
        assert!(fmt.set_option("boot-load-size", Some("0")).is_err());
        assert!(fmt.set_option("compression-level", Some("10")).is_err());
        assert!(fmt.set_option("volume-id", Some(&"V".repeat(33))).is_err());

        // Symlink with !rockridge returns Warn, and >= 4 GiB file on iso-level=1 returns Warn.
        let mut out = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer
            .set_format(Box::new(Iso9660WriteFormat::new()))
            .unwrap();
        writer.set_options(Some("!rockridge,!joliet,!pad")).unwrap();
        writer.open_writer(&mut out).unwrap();

        let sym = TestItem::symlink("slink", "target");
        assert_eq!(
            writer.write_header(&sym.entry).unwrap(),
            ArchiveStatus::Warn
        );

        let mut huge = ArchiveEntry::new();
        huge.set_pathname("huge.bin");
        huge.set_mode(AE_IFREG | 0o644);
        huge.set_size(MULTI_EXTENT_SIZE as i64);
        assert_eq!(writer.write_header(&huge).unwrap(), ArchiveStatus::Warn);

        // Duplicate entry with different filetype returns Failed.
        let f1 = TestItem::file("clash", 0o644, b"file");
        writer.write_header(&f1.entry).unwrap();
        writer.write_data(&f1.data).unwrap();
        writer.finish_entry().unwrap();

        let d1 = TestItem::dir("clash", 0o755);
        assert!(writer.write_header(&d1.entry).is_err());

        writer.close().unwrap();
    }

    #[test]
    fn id_ord_antisymmetry_and_dot_collision_disambiguation() {
        // Verify Ord antisymmetry, reflexivity, and transitivity for Iso9660IdKey.
        let iso_keys = [
            Iso9660IdKey {
                ident: b"FOO".to_vec(),
                ext_off: 3,
                ext_len: 0,
            },
            Iso9660IdKey {
                ident: b"FOO.".to_vec(),
                ext_off: 3,
                ext_len: 1,
            },
            Iso9660IdKey {
                ident: b"FOO.A".to_vec(),
                ext_off: 3,
                ext_len: 2,
            },
            Iso9660IdKey {
                ident: b"FOO.TXT".to_vec(),
                ext_off: 3,
                ext_len: 4,
            },
        ];
        assert_eq!(iso_keys[0].cmp(&iso_keys[1]), Ordering::Equal);
        assert_eq!(iso_keys[1].cmp(&iso_keys[0]), Ordering::Equal);
        for a in &iso_keys {
            assert_eq!(a.cmp(a), Ordering::Equal);
            for b in &iso_keys {
                assert_eq!(a.cmp(b), b.cmp(a).reverse());
                for c in &iso_keys {
                    if a.cmp(b) != Ordering::Greater && b.cmp(c) != Ordering::Greater {
                        assert_ne!(a.cmp(c), Ordering::Greater);
                    }
                }
            }
        }

        // Verify Ord antisymmetry, reflexivity, and transitivity for JolietIdKey.
        let joliet_keys = [
            JolietIdKey {
                ident: vec![0, b'F', 0, b'O', 0, b'O'],
                ext_off: 6,
                ext_len: 0,
            },
            JolietIdKey {
                ident: vec![0, b'F', 0, b'O', 0, b'O', 0, b'.'],
                ext_off: 6,
                ext_len: 2,
            },
            JolietIdKey {
                ident: vec![0, b'F', 0, b'O', 0, b'O', 0, b'.', 0, b'A'],
                ext_off: 6,
                ext_len: 4,
            },
        ];
        assert_eq!(joliet_keys[0].cmp(&joliet_keys[1]), Ordering::Less);
        assert_eq!(joliet_keys[1].cmp(&joliet_keys[0]), Ordering::Greater);
        for a in &joliet_keys {
            assert_eq!(a.cmp(a), Ordering::Equal);
            for b in &joliet_keys {
                assert_eq!(a.cmp(b), b.cmp(a).reverse());
                for c in &joliet_keys {
                    if a.cmp(b) != Ordering::Greater && b.cmp(c) != Ordering::Greater {
                        assert_ne!(a.cmp(c), Ordering::Greater);
                    }
                }
            }
        }

        // End-to-end: "foo" and "foo." must be disambiguated in ISO9660 levels 1 & 4,
        // and kept distinct in Joliet.
        let items = vec![
            TestItem::file("foo", 0o644, b"no-dot"),
            TestItem::file("foo.", 0o644, b"with-dot"),
        ];
        for opts in [
            "iso-level=1,!rockridge,!joliet,!pad",
            "iso-level=4,!rockridge,!joliet,!pad",
        ] {
            let (img, status) = write_iso(Some(opts), &items);
            assert_eq!(status, ArchiveStatus::Ok);
            let (_, _, entries) = read_iso(&img, Some("iso9660:!rockridge,!joliet"));
            let names: Vec<&str> = entries
                .iter()
                .filter_map(|(e, _)| e.pathname())
                .filter(|&p| p != ".")
                .collect();
            assert_eq!(
                names.len(),
                2,
                "opts={opts}: expected 2 files, got {names:?}"
            );
            assert_ne!(
                names[0], names[1],
                "opts={opts}: duplicate ISO9660 identifiers emitted: {names:?}"
            );
        }

        let (img_j, status_j) = write_iso(Some("!rockridge,joliet,!pad"), &items);
        assert_eq!(status_j, ArchiveStatus::Ok);
        let (_, _, entries_j) = read_iso(&img_j, Some("iso9660:!rockridge,joliet"));
        let j_names: Vec<&str> = entries_j
            .iter()
            .filter_map(|(e, _)| e.pathname())
            .filter(|&p| p != ".")
            .collect();
        assert_eq!(j_names, vec!["foo", "foo."]);
    }

    #[test]
    fn unlimited_depth_and_iso_level_4_skip_rr_moved() {
        let deep_path = "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/leaf.txt";
        let items = vec![TestItem::file(deep_path, 0o644, b"deep-unlimited-payload")];

        for opts in [
            "iso-level=4,rockridge,!joliet,!pad",
            "!limit-depth,rockridge,!joliet,!pad",
        ] {
            let (img, status) = write_iso(Some(opts), &items);
            assert_eq!(status, ArchiveStatus::Ok, "opts={opts}");

            // Reading with Rock Ridge recovers the full tree cleanly.
            let (_, _, entries_rr) = read_iso(&img, None);
            let leaf = entries_rr
                .iter()
                .find(|(e, _)| e.pathname() == Some(deep_path))
                .unwrap_or_else(|| panic!("opts={opts}: deep leaf missing with RR"));
            assert_eq!(leaf.1, b"deep-unlimited-payload");

            // Reading raw ISO9660 (without Rock Ridge) must NOT contain rr_moved
            // and must still find the deep directory hierarchy intact.
            let (_, _, entries_raw) = read_iso(&img, Some("iso9660:!rockridge,!joliet"));
            assert!(
                !entries_raw.iter().any(|(e, _)| e
                    .pathname()
                    .is_some_and(|p| p.eq_ignore_ascii_case("rr_moved"))),
                "opts={opts}: rr_moved must not be created when depth is unlimited"
            );
            assert!(
                entries_raw.iter().any(|(e, d)| {
                    e.pathname()
                        .is_some_and(|p| p.eq_ignore_ascii_case(deep_path))
                        && d == b"deep-unlimited-payload"
                }),
                "opts={opts}: raw ISO9660 deep leaf missing"
            );

            // Verify the L-path-table contains no duplicate entries (exactly 12 dirs:
            // root + d1..d11).
            let pvd = &img[16 * LOGICAL_BLOCK_SIZE..17 * LOGICAL_BLOCK_SIZE];
            let pt_size = le32dec(&pvd[132..136]).unwrap() as usize;
            let pt_lba = le32dec(&pvd[140..144]).unwrap() as usize;
            let pt = &img[pt_lba * LOGICAL_BLOCK_SIZE..pt_lba * LOGICAL_BLOCK_SIZE + pt_size];
            let mut off = 0usize;
            let mut dir_count = 0usize;
            while off < pt.len() {
                let name_len = pt[off] as usize;
                assert!(name_len > 0);
                dir_count += 1;
                off += 8 + name_len + (name_len & 1);
            }
            assert_eq!(dir_count, 12, "opts={opts}: expected 12 path table dirs");
        }
    }

    #[test]
    fn virtual_entries_use_current_process_uid_gid() {
        let (expected_uid, expected_gid) = current_uid_gid();
        let boot_data = vec![0x55u8; 2048];
        let items = vec![
            TestItem::file("vparent/child.txt", 0o644, b"child"),
            TestItem::file("boot.bin", 0o644, &boot_data),
        ];
        let (img, status) = write_iso(Some("rockridge,boot=boot.bin,!joliet,!pad"), &items);
        assert_eq!(status, ArchiveStatus::Ok);

        let (_, _, entries) = read_iso(&img, None);
        for vpath in [".", "vparent", "boot.catalog"] {
            let (entry, _) = entries
                .iter()
                .find(|(e, _)| e.pathname() == Some(vpath))
                .unwrap_or_else(|| panic!("virtual entry {vpath} missing"));
            assert_eq!(entry.uid(), expected_uid, "uid mismatch for {vpath}");
            assert_eq!(entry.gid(), expected_gid, "gid mismatch for {vpath}");
        }
    }
}
