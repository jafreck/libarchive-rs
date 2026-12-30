//! Thin C-ABI adapter exposing `libarchive-rs` to the unified `libarchive-bench` harness.
//!
//! All `unsafe` code is strictly isolated to this external adapter crate's FFI boundary;
//! the 22-crate `libarchive-rs` workspace remains 100% `#![forbid(unsafe_code)]`.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;
use std::slice;
use std::sync::OnceLock;

use libarchive::{
    archive_version_details, archive_version_string, ArchiveEntry, ArchiveMatch, ArchiveReadDisk,
    ArchiveReader, ArchiveReaderExt, ArchiveStatus, ArchiveWriteDisk, ArchiveWriter,
    ArchiveWriterExt, ExtractFlags, FilterCode, FormatCode, LinkResolver, MatchFlags,
    ReadDiskFlags, AE_IFMT, AE_IFREG, ARCHIVE_EXTRACT_PERM, ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
    ARCHIVE_EXTRACT_SECURE_NODOTDOT, ARCHIVE_EXTRACT_SECURE_SYMLINKS, ARCHIVE_EXTRACT_TIME,
    ARCHIVE_FORMAT_BASE_MASK, ARCHIVE_MATCH_MTIME, ARCHIVE_MATCH_NEWER, ARCHIVE_READDISK_NO_ACL,
    ARCHIVE_READDISK_NO_FFLAGS, ARCHIVE_READDISK_NO_XATTR,
};

const WRITE_BUF_CAPACITY: usize = 64 * 1024 * 1024;
const MATCH_CUTOFF_MTIME: i64 = 1_700_000_000 - 86_400 * 10;

const MATCH_EXCLUDE_PATTERNS: &[&str] = &[
    "target/*",
    "vendor/*",
    "build/*",
    "*.o",
    "*.tmp",
    "*.bak",
    "*.log",
    "*/tmp/*",
    "*/cache/*",
    "docs/*.md",
];

const MATCH_INCLUDE_PATTERNS: &[&str] = &[
    "src/*",
    "crates/*",
    "tests/*",
    "scripts/*",
    "*.rs",
    "*.c",
    "*.h",
    "*.toml",
    "*.json",
    "docs/*",
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ByteSlice {
    pub data: *const u8,
    pub len: usize,
}

impl ByteSlice {
    #[inline]
    unsafe fn as_slice<'a>(self) -> &'a [u8] {
        if self.len == 0 || self.data.is_null() {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.data, self.len) }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ByteSliceList {
    pub items: *const ByteSlice,
    pub count: usize,
}

impl ByteSliceList {
    #[inline]
    unsafe fn as_slice<'a>(self) -> &'a [ByteSlice] {
        if self.count == 0 || self.items.is_null() {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.items, self.count) }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SparseRange {
    pub offset: i64,
    pub length: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XattrSpec {
    pub name: ByteSlice,
    pub value: ByteSlice,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntrySpec {
    pub path: ByteSlice,
    pub link: ByteSlice,
    pub filetype: u32,
    pub perm: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub nlink: u32,
    pub ino: u64,
    pub dev: u64,
    pub is_hardlink: u8,
    pub logical_size: u64,
    pub sparse: *const SparseRange,
    pub sparse_count: usize,
    pub xattrs: *const XattrSpec,
    pub xattr_count: usize,
    pub payload: ByteSlice,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryList {
    pub items: *const EntrySpec,
    pub count: usize,
}

impl EntryList {
    #[inline]
    unsafe fn as_slice<'a>(self) -> &'a [EntrySpec] {
        if self.count == 0 || self.items.is_null() {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.items, self.count) }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FixturePack {
    pub large_stream: EntryList,
    pub small_tree_pax: EntryList,
    pub small_tree_ustar: EntryList,
    pub sparse_pax: EntryList,
    pub codec_8m: EntryList,
    pub codec_4m: EntryList,
    pub heavy_codec_2m: EntryList,
    pub ar_flat_8m: EntryList,
    pub iso_tree_4m: EntryList,
    pub xar_tree_4m: EntryList,
    pub warc_4m: EntryList,
    pub match_entries_50k: EntryList,
    pub link_entries_50k: EntryList,
    pub disk_tree_1500: EntryList,
    pub mt_item_256k: EntryList,

    pub arch_pax_large_32m: ByteSlice,
    pub arch_pax_small_5k: ByteSlice,
    pub arch_ustar_small_5k: ByteSlice,
    pub arch_pax_sparse: ByteSlice,
    pub arch_zip_store_8m: ByteSlice,
    pub arch_zip64_store_5k: ByteSlice,
    pub arch_cpio_newc_5k: ByteSlice,
    pub arch_ar_bsd_8m: ByteSlice,
    pub arch_7zip_store_8m: ByteSlice,
    pub arch_iso9660_4m: ByteSlice,
    pub arch_mtree_5k: ByteSlice,
    pub arch_xar_none_4m: ByteSlice,
    pub arch_warc_4m: ByteSlice,

    pub arch_targz_8m: ByteSlice,
    pub arch_tarbz2_8m: ByteSlice,
    pub arch_tarxz_2m: ByteSlice,
    pub arch_tarzst_8m: ByteSlice,
    pub arch_tarlz4_8m: ByteSlice,
    pub arch_tar_z_8m: ByteSlice,
    pub arch_tarb64_8m: ByteSlice,
    pub arch_targz_b64_8m: ByteSlice,
    pub arch_zip_deflate_8m: ByteSlice,
    pub arch_zip_zstd_8m: ByteSlice,
    pub arch_zip_aes256_4m: ByteSlice,
    pub arch_7zip_lzma2_2m: ByteSlice,
    pub arch_7zip_ppmd_2m: ByteSlice,

    pub arch_disk_tree_tar: ByteSlice,
    pub disk_tree_dir: *const c_char,
    pub autodetect_batch: ByteSliceList,
    pub mt_targz_batch: ByteSliceList,
    pub mt_zip_batch: ByteSliceList,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct EngineChecksum {
    pub entry_count: i64,
    pub logical_bytes: i64,
    pub output_bytes: i64,
    pub digest_u64: u64,
}

#[repr(C)]
pub struct WorkloadParams {
    pub compression_level: i32,
    pub mode: i32,
    pub scratch_dir: *const c_char,
    pub passphrase: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(non_camel_case_types)]
pub enum OpId {
    OP_TAR_PAX_WRITE_LARGE_32M = 0,
    OP_TAR_PAX_READ_LARGE_32M,
    OP_TAR_PAX_WRITE_SMALL_5K,
    OP_TAR_PAX_READ_SMALL_5K,
    OP_TAR_PAX_SKIP_SMALL_5K,
    OP_TAR_USTAR_WRITE_5K,
    OP_TAR_USTAR_READ_5K,
    OP_TAR_PAX_SPARSE_WRITE,
    OP_TAR_PAX_SPARSE_READ,

    OP_ZIP_STORE_WRITE_8M,
    OP_ZIP_STORE_READ_STREAM_8M,
    OP_ZIP_STORE_READ_SEEK_8M,
    OP_ZIP64_STORE_READ_SMALL_5K,

    OP_CPIO_NEWC_WRITE_5K,
    OP_CPIO_NEWC_READ_5K,
    OP_AR_BSD_WRITE_8M,
    OP_AR_BSD_READ_8M,
    OP_7ZIP_STORE_WRITE_8M,
    OP_7ZIP_STORE_READ_8M,
    OP_ISO9660_WRITE_4M,
    OP_ISO9660_READ_4M,
    OP_MTREE_WRITE_5K,
    OP_MTREE_READ_5K,
    OP_XAR_NONE_WRITE_4M,
    OP_XAR_NONE_READ_4M,
    OP_WARC_WRITE_4M,
    OP_WARC_READ_4M,

    OP_TARGZ_READ_8M,
    OP_TARBZ2_READ_8M,
    OP_TARXZ_READ_2M,
    OP_TARZST_READ_8M,
    OP_TARLZ4_READ_8M,
    OP_TARZ_READ_8M,
    OP_TARB64_READ_8M,
    OP_TARGZ_B64_READ_8M,

    OP_TARGZ_WRITE_L1_8M,
    OP_TARGZ_WRITE_L6_8M,
    OP_TARBZ2_WRITE_L9_8M,
    OP_TARXZ_WRITE_L1_2M,
    OP_TARXZ_WRITE_L6_2M,
    OP_TARZST_WRITE_L1_8M,
    OP_TARZST_WRITE_L3_8M,
    OP_TARLZ4_WRITE_8M,
    OP_TARZ_WRITE_8M,
    OP_TARB64_WRITE_8M,

    OP_ZIP_DEFLATE_WRITE_8M,
    OP_ZIP_DEFLATE_READ_8M,
    OP_ZIP_ZSTD_WRITE_8M,
    OP_ZIP_ZSTD_READ_8M,
    OP_ZIP_AES256_WRITE_4M,
    OP_ZIP_AES256_READ_4M,
    OP_7ZIP_LZMA2_WRITE_2M,
    OP_7ZIP_LZMA2_READ_2M,
    OP_7ZIP_PPMD_WRITE_2M,
    OP_7ZIP_PPMD_READ_2M,

    OP_AUTODETECT_OPEN_200,
    OP_MATCH_GLOB_MTIME_50K,
    OP_LINKRESOLVER_TAR_50K,
    OP_LINKRESOLVER_NEWC_50K,

    OP_DISK_READ_TREE_1500,
    OP_DISK_WRITE_EXTRACT_1500,

    OP_COUNT,
}

#[repr(C)]
pub struct EngineVTable {
    pub name: *const c_char,
    pub version: extern "C" fn() -> *const c_char,
    pub version_details: extern "C" fn() -> *const c_char,
    pub create: extern "C" fn(*const FixturePack) -> *mut c_void,
    pub destroy: extern "C" fn(*mut c_void),
    pub run_op:
        extern "C" fn(*mut c_void, OpId, *const WorkloadParams, c_int, *mut EngineChecksum) -> u64,
    pub last_output: extern "C" fn(*mut c_void) -> ByteSlice,
    pub verify_archive_bytes: extern "C" fn(
        *mut c_void,
        ByteSlice,
        *const c_char,
        c_int,
        c_int,
        *mut EngineChecksum,
    ) -> c_int,
    pub mt_reader_create: extern "C" fn(*mut c_void, c_int) -> *mut c_void,
    pub mt_reader_run_item: extern "C" fn(*mut c_void, usize, c_int, *mut EngineChecksum) -> u64,
    pub mt_reader_destroy: extern "C" fn(*mut c_void),
}

// SAFETY: EngineVTable holds only function pointers and static C string pointers.
unsafe impl Sync for EngineVTable {}

#[inline]
const fn fnv1a_init() -> u64 {
    14_695_981_039_346_656_037u64
}

#[inline]
fn fnv1a_bytes(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211u64);
    }
    h
}

#[inline]
fn fnv1a_u64(h: u64, v: u64) -> u64 {
    fnv1a_bytes(h, &v.to_le_bytes())
}

fn populate_entry(e: &mut ArchiveEntry, s: &EntrySpec, allow_hardlink: bool) {
    e.clear();
    let path_bytes = unsafe { s.path.as_slice() };
    e.set_pathname_bytes(path_bytes);
    e.set_filetype(s.filetype);
    e.set_perm(s.perm);
    e.set_mtime(s.mtime_sec, i64::from(s.mtime_nsec));
    e.set_uid(1000);
    e.set_gid(1000);
    e.set_uname("bench");
    e.set_gname("bench");
    e.set_nlink(s.nlink);
    e.set_ino64(s.ino as i64);
    e.set_dev(s.dev);

    if s.link.len > 0 {
        let link_bytes = unsafe { s.link.as_slice() };
        if s.is_hardlink != 0 {
            if allow_hardlink {
                e.set_hardlink_bytes(link_bytes);
            }
        } else {
            e.set_symlink_bytes(link_bytes);
        }
    }

    if s.filetype == AE_IFREG && !(s.is_hardlink != 0 && allow_hardlink) {
        e.set_size(s.logical_size as i64);
    } else {
        e.set_size(0);
    }

    if s.sparse_count > 0 && !s.sparse.is_null() {
        let sp = unsafe { slice::from_raw_parts(s.sparse, s.sparse_count) };
        for r in sp {
            let _ = e.sparse_add_entry(r.offset, r.length);
        }
    }
    if s.xattr_count > 0 && !s.xattrs.is_null() {
        let xa = unsafe { slice::from_raw_parts(s.xattrs, s.xattr_count) };
        for x in xa {
            let k = unsafe { x.name.as_slice() };
            let v = unsafe { x.value.as_slice() };
            e.xattr_add_entry(k, v);
        }
    }
}

struct RustState {
    fp: FixturePack,
    out_buf: Vec<u8>,
    out_used: usize,
    match_entries: Vec<ArchiveEntry>,
}

impl RustState {
    fn new(fp: FixturePack) -> Self {
        let mut out_buf = vec![0u8; WRITE_BUF_CAPACITY];
        // Pre-fault write buffer pages once during setup.
        for i in (0..out_buf.len()).step_by(4096) {
            out_buf[i] = 0;
        }
        let specs = unsafe { fp.match_entries_50k.as_slice() };
        let mut match_entries = Vec::with_capacity(specs.len());
        for s in specs {
            let mut e = ArchiveEntry::new();
            populate_entry(&mut e, s, true);
            match_entries.push(e);
        }
        Self {
            fp,
            out_buf,
            out_used: 0,
            match_entries,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_archive_memory(
    bytes: &[u8],
    format_mode: i32, // 0=all, 1=zip_streamable, 2=zip_seekable
    passphrase: Option<&str>,
    skip_data: bool,
    is_mtree: bool,
    is_sparse: bool,
    verify: bool,
    out: Option<&mut EngineChecksum>,
) -> u64 {
    let mut reader = ArchiveReader::new();
    reader
        .support_filter_all()
        .expect("rust support_filter_all");
    match format_mode {
        1 => {
            reader
                .support_format_zip_streamable()
                .expect("rust support_format_zip_streamable");
        }
        2 => {
            reader
                .support_format_zip_seekable()
                .expect("rust support_format_zip_seekable");
        }
        _ => {
            reader
                .support_format_all()
                .expect("rust support_format_all");
        }
    }
    if let Some(pass) = passphrase {
        reader.add_passphrase(pass).expect("rust add_passphrase");
    }
    reader.open_memory(bytes).expect("rust open_memory");

    let mut entry = ArchiveEntry::new();
    let mut sink: u64 = 0;
    let mut h = fnv1a_init();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;

    while reader
        .next_header_into(&mut entry)
        .expect("rust next_header_into")
        != ArchiveStatus::Eof
    {
        entry_count += 1;
        let p = entry.pathname_bytes().unwrap_or(&[]);
        let ftype = entry.filetype() & AE_IFMT;
        let esize = entry.size();

        if verify {
            if !p.is_empty() {
                h = fnv1a_bytes(h, p);
            }
            h = fnv1a_bytes(h, &[0u8]);
            h = fnv1a_u64(h, u64::from(ftype));
            if is_mtree || skip_data {
                h = fnv1a_u64(h, esize as u64);
            }
        } else {
            sink ^= (p.len() as u64).wrapping_add(esize as u64);
        }

        if is_mtree {
            logical_bytes += esize;
            continue;
        }
        if skip_data {
            reader.read_data_skip().expect("rust read_data_skip");
            logical_bytes += esize;
            continue;
        }

        let mut expected_off: i64 = 0;
        let mut consume_buf = [0u8; 65536];
        while let Some((chunk, offset)) = reader.read_data_block().expect("rust read_data_block") {
            if !chunk.is_empty() {
                logical_bytes += chunk.len() as i64;
                if verify {
                    if is_sparse && offset != expected_off {
                        h = fnv1a_u64(h, offset as u64);
                    }
                    h = fnv1a_bytes(h, chunk);
                    expected_off = offset + chunk.len() as i64;
                } else {
                    // Materialize every payload byte into a warm 64 KiB caller buffer identically
                    // to the C adapter so neither engine skips reading payload bytes.
                    let mut pos = 0usize;
                    while pos < chunk.len() {
                        let take = (chunk.len() - pos).min(consume_buf.len());
                        consume_buf[..take].copy_from_slice(&chunk[pos..pos + take]);
                        let consumed = std::hint::black_box(&consume_buf[..take]);
                        sink = sink.wrapping_add(
                            (take as u64) ^ u64::from(consumed[0]) ^ u64::from(consumed[take - 1]),
                        );
                        pos += take;
                    }
                }
            }
        }
    }

    reader.close().expect("rust reader close");

    if verify {
        if let Some(o) = out {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (logical_bytes as u64)
}

fn write_archive_memory<F>(
    st: &mut RustState,
    entries: &[EntrySpec],
    configure: F,
    allow_hardlink: bool,
    verify: bool,
    out: Option<&mut EngineChecksum>,
) -> u64
where
    F: FnOnce(&mut ArchiveWriter<'_>),
{
    let mut used: usize = 0;
    let mut logical_bytes: i64 = 0;
    {
        let mut writer = ArchiveWriter::new();
        configure(&mut writer);
        writer
            .open_memory(&mut st.out_buf[..], &mut used)
            .expect("rust write open_memory");

        let mut entry = ArchiveEntry::new();
        for s in entries {
            populate_entry(&mut entry, s, allow_hardlink);
            writer.write_header(&entry).expect("rust write_header");
            if s.filetype == AE_IFREG
                && !(s.is_hardlink != 0 && allow_hardlink)
                && s.payload.len > 0
            {
                let payload = unsafe { s.payload.as_slice() };
                writer.write_data_all(payload).expect("rust write_data_all");
                logical_bytes += payload.len() as i64;
            }
            writer.finish_entry().expect("rust finish_entry");
        }
        writer.close().expect("rust write close");
    }
    st.out_used = used;

    if verify {
        if let Some(o) = out {
            o.entry_count = entries.len() as i64;
            o.logical_bytes = logical_bytes;
            o.output_bytes = used as i64;
            o.digest_u64 = 0;
        }
    }
    let mut sink = used as u64;
    if used > 0 {
        sink ^= u64::from(st.out_buf[0]) ^ u64::from(st.out_buf[used - 1]);
    }
    sink
}

fn run_autodetect_200(fp: &FixturePack, verify: bool, out: Option<&mut EngineChecksum>) -> u64 {
    let items = unsafe { fp.autodetect_batch.as_slice() };
    let mut sink: u64 = 0;
    let mut h = fnv1a_init();
    let mut total_entries: i64 = 0;
    let mut total_bytes: i64 = 0;
    let mut entry = ArchiveEntry::new();

    for item in items {
        let bytes = unsafe { item.as_slice() };
        let mut reader = ArchiveReader::new();
        reader.support_filter_all().expect("auto filter_all");
        reader.support_format_all().expect("auto format_all");
        reader.open_memory(bytes).expect("auto open_memory");
        let status = reader
            .next_header_into(&mut entry)
            .expect("auto next_header");
        assert_ne!(status, ArchiveStatus::Eof);
        let fmt = reader.format().code() & ARCHIVE_FORMAT_BASE_MASK;
        let flt = reader
            .active_filter_codes()
            .first()
            .copied()
            .unwrap_or(FilterCode::None)
            .code();
        let p = entry.pathname_bytes().unwrap_or(&[]);
        total_entries += 1;
        total_bytes += bytes.len() as i64;
        if verify {
            h = fnv1a_u64(h, u64::from(fmt));
            h = fnv1a_u64(h, u64::from(flt));
            if !p.is_empty() {
                h = fnv1a_bytes(h, p);
            }
        } else {
            sink ^= u64::from(fmt ^ flt).wrapping_add(p.len() as u64);
        }
        reader.close().expect("auto close");
    }

    if verify {
        if let Some(o) = out {
            o.entry_count = total_entries;
            o.logical_bytes = total_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (total_entries as u64)
}

fn run_match_50k(st: &RustState, verify: bool, out: Option<&mut EngineChecksum>) -> u64 {
    let mut m = ArchiveMatch::new();
    for &pat in MATCH_EXCLUDE_PATTERNS {
        m.exclude_pattern(pat).expect("match exclude_pattern");
    }
    for &pat in MATCH_INCLUDE_PATTERNS {
        m.include_pattern(pat).expect("match include_pattern");
    }
    m.include_time(
        MatchFlags::from_bits_retain(ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER),
        MATCH_CUTOFF_MTIME,
        0,
    )
    .expect("match include_time");

    let mut excluded_cnt: i64 = 0;
    let mut h = fnv1a_init();
    for (i, e) in st.match_entries.iter().enumerate() {
        let ex = m.excluded(e).expect("match excluded");
        if ex {
            excluded_cnt += 1;
        }
        if verify {
            h = fnv1a_u64(h, ((i as u64) << 1) | u64::from(ex));
        }
    }

    if verify {
        if let Some(o) = out {
            o.entry_count = st.match_entries.len() as i64;
            o.logical_bytes = excluded_cnt;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    excluded_cnt as u64
}

fn run_linkresolver_50k(
    fp: &FixturePack,
    format: FormatCode,
    verify: bool,
    out: Option<&mut EngineChecksum>,
) -> u64 {
    let specs = unsafe { fp.link_entries_50k.as_slice() };
    let mut lr = LinkResolver::new();
    lr.set_strategy(format);

    let mut emitted: i64 = 0;
    let mut hardlinked: i64 = 0;
    let mut h = fnv1a_init();

    let mut inspect_out = |opt: Option<ArchiveEntry>| {
        if let Some(e) = opt {
            emitted += 1;
            let hl = e.hardlink_bytes();
            if hl.is_some() {
                hardlinked += 1;
            }
            if verify {
                if let Some(p) = e.pathname_bytes() {
                    h = fnv1a_bytes(h, p);
                }
                if let Some(hlb) = hl {
                    h = fnv1a_bytes(h, hlb);
                }
                h = fnv1a_u64(h, e.size() as u64);
            }
        }
    };

    for s in specs {
        let mut e = ArchiveEntry::new();
        e.set_pathname_bytes(unsafe { s.path.as_slice() });
        e.set_filetype(s.filetype);
        e.set_nlink(s.nlink);
        e.set_ino64(s.ino as i64);
        e.set_dev(s.dev);
        e.set_size(s.logical_size as i64);

        let (a, b) = lr.linkify(Some(e));
        inspect_out(a);
        inspect_out(b);
    }

    loop {
        let (a, b) = lr.linkify(None);
        if a.is_none() && b.is_none() {
            break;
        }
        inspect_out(a);
        inspect_out(b);
    }

    if verify {
        if let Some(o) = out {
            o.entry_count = emitted;
            o.logical_bytes = hardlinked;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    (emitted as u64) ^ ((hardlinked as u64) << 16)
}

fn run_disk_read_1500(st: &RustState, verify: bool, out: Option<&mut EngineChecksum>) -> u64 {
    let dir_str = unsafe { CStr::from_ptr(st.fp.disk_tree_dir) }
        .to_str()
        .expect("disk_tree_dir utf-8");
    let mut prefix = dir_str.to_owned();
    if !prefix.ends_with('/') {
        prefix.push('/');
    }

    let mut disk = ArchiveReadDisk::new();
    disk.set_symlink_physical().expect("disk symlink_physical");
    disk.set_behavior(ReadDiskFlags::from_bits_retain(
        ARCHIVE_READDISK_NO_ACL | ARCHIVE_READDISK_NO_XATTR | ARCHIVE_READDISK_NO_FFLAGS,
    ))
    .expect("disk behavior");
    disk.open(Path::new(dir_str)).expect("disk open");

    let mut entry = ArchiveEntry::new();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;
    let mut fold_xor: u64 = 0;
    let mut sink: u64 = 0;

    while disk
        .next_header_into(&mut entry)
        .expect("disk next_header_into")
        != ArchiveStatus::Eof
    {
        disk.descend().expect("disk descend");

        let p = entry.pathname_bytes().unwrap_or(&[]);
        if p == dir_str.as_bytes() || p == prefix.as_bytes() {
            continue;
        }
        let rel = p.strip_prefix(prefix.as_bytes()).unwrap_or(p);

        entry_count += 1;
        let ftype = entry.filetype() & AE_IFMT;
        let mut eh = fnv1a_init();
        if verify {
            eh = fnv1a_bytes(eh, rel);
            eh = fnv1a_u64(h_or_init(eh), u64::from(ftype));
        }

        if ftype == AE_IFREG {
            while let Some((chunk, _off)) = disk.read_data_block().expect("disk read_data_block") {
                if !chunk.is_empty() {
                    logical_bytes += chunk.len() as i64;
                    if verify {
                        eh = fnv1a_bytes(eh, chunk);
                    } else {
                        sink = sink.wrapping_add((chunk.len() as u64) ^ u64::from(chunk[0]));
                    }
                }
            }
        }
        if verify {
            fold_xor ^= eh;
        }
    }

    disk.close().expect("disk close");

    if verify {
        if let Some(o) = out {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = fold_xor;
        }
    }
    sink ^ (logical_bytes as u64)
}

#[inline]
const fn h_or_init(h: u64) -> u64 {
    h
}

fn run_disk_extract_1500(
    st: &RustState,
    scratch_dir: &str,
    verify: bool,
    out: Option<&mut EngineChecksum>,
) -> u64 {
    let tar_bytes = unsafe { st.fp.arch_disk_tree_tar.as_slice() };
    let mut reader = ArchiveReader::new();
    reader.support_format_tar().expect("extract support_tar");
    reader.open_memory(tar_bytes).expect("extract open_memory");

    let mut ext = ArchiveWriteDisk::in_dir(Path::new(scratch_dir)).expect("extract in_dir");
    let flags = ExtractFlags::from_bits_retain(
        ARCHIVE_EXTRACT_TIME
            | ARCHIVE_EXTRACT_PERM
            | ARCHIVE_EXTRACT_SECURE_NODOTDOT
            | ARCHIVE_EXTRACT_SECURE_SYMLINKS
            | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
    );
    ext.set_options(flags).expect("extract set_options");

    let mut entry = ArchiveEntry::new();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;
    let mut h = fnv1a_init();
    let mut sink: u64 = 0;

    while reader
        .next_header_into(&mut entry)
        .expect("extract next_header_into")
        != ArchiveStatus::Eof
    {
        ext.write_header(&entry).expect("extract write_header");
        entry_count += 1;
        if verify {
            if let Some(p) = entry.pathname_bytes() {
                h = fnv1a_bytes(h, p);
            }
            h = fnv1a_u64(h, u64::from(entry.filetype() & AE_IFMT));
        }

        if entry.size() > 0 {
            while let Some((chunk, off)) =
                reader.read_data_block().expect("extract read_data_block")
            {
                ext.write_data_block(chunk, off)
                    .expect("extract write_data_block");
                logical_bytes += chunk.len() as i64;
                if verify && !chunk.is_empty() {
                    h = fnv1a_bytes(h, chunk);
                } else {
                    sink = sink.wrapping_add(chunk.len() as u64);
                }
            }
        }
        ext.finish_entry().expect("extract finish_entry");
    }

    ext.close().expect("extract close");
    reader.close().expect("extract reader close");

    if verify {
        if let Some(o) = out {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (entry_count as u64)
}

static RUST_VERSION_CSTR: OnceLock<CString> = OnceLock::new();
static RUST_DETAILS_CSTR: OnceLock<CString> = OnceLock::new();

extern "C" fn rust_version() -> *const c_char {
    RUST_VERSION_CSTR
        .get_or_init(|| CString::new(archive_version_string()).expect("version cstr"))
        .as_ptr()
}

extern "C" fn rust_version_details() -> *const c_char {
    RUST_DETAILS_CSTR
        .get_or_init(|| CString::new(archive_version_details()).expect("details cstr"))
        .as_ptr()
}

extern "C" fn rust_create(fixtures: *const FixturePack) -> *mut c_void {
    let fp = unsafe { *fixtures };
    Box::into_raw(Box::new(RustState::new(fp))).cast()
}

extern "C" fn rust_destroy(state: *mut c_void) {
    if !state.is_null() {
        unsafe {
            drop(Box::from_raw(state.cast::<RustState>()));
        }
    }
}

extern "C" fn rust_last_output(state: *mut c_void) -> ByteSlice {
    let st = unsafe { &*state.cast::<RustState>() };
    ByteSlice {
        data: st.out_buf.as_ptr(),
        len: st.out_used,
    }
}

extern "C" fn rust_verify_archive_bytes(
    _state: *mut c_void,
    archive_bytes: ByteSlice,
    passphrase: *const c_char,
    is_mtree: c_int,
    is_sparse: c_int,
    out: *mut EngineChecksum,
) -> c_int {
    let bytes = unsafe { archive_bytes.as_slice() };
    let pass = if passphrase.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(passphrase) }
                .to_str()
                .expect("pass utf-8"),
        )
    };
    let out_ref = unsafe { out.as_mut() };
    let _ = read_archive_memory(
        bytes,
        0,
        pass,
        false,
        is_mtree != 0,
        is_sparse != 0,
        true,
        out_ref,
    );
    0
}

extern "C" fn rust_run_op(
    state: *mut c_void,
    op: OpId,
    wp: *const WorkloadParams,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let st = unsafe { &mut *state.cast::<RustState>() };
    let verify_b = verify != 0;
    let out_opt = unsafe { out.as_mut() };
    let level = if wp.is_null() {
        0
    } else {
        unsafe { (*wp).compression_level }
    };
    let mode = if wp.is_null() {
        0
    } else {
        unsafe { (*wp).mode }
    };
    let pass = if wp.is_null() || unsafe { (*wp).passphrase.is_null() } {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr((*wp).passphrase) }
                .to_str()
                .expect("passphrase utf-8"),
        )
    };
    let lvl_str = level.to_string();

    match op {
        // ---- Scope 1: TAR Family ----
        OpId::OP_TAR_PAX_WRITE_LARGE_32M => {
            let entries = unsafe { st.fp.large_stream.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                },
                true,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TAR_PAX_READ_LARGE_32M => read_archive_memory(
            unsafe { st.fp.arch_pax_large_32m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TAR_PAX_WRITE_SMALL_5K => {
            let entries = unsafe { st.fp.small_tree_pax.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                },
                true,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TAR_PAX_READ_SMALL_5K => read_archive_memory(
            unsafe { st.fp.arch_pax_small_5k.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TAR_PAX_SKIP_SMALL_5K => read_archive_memory(
            unsafe { st.fp.arch_pax_small_5k.as_slice() },
            0,
            None,
            true,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TAR_USTAR_WRITE_5K => {
            let entries = unsafe { st.fp.small_tree_ustar.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_ustar().expect("ustar");
                },
                true,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TAR_USTAR_READ_5K => read_archive_memory(
            unsafe { st.fp.arch_ustar_small_5k.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TAR_PAX_SPARSE_WRITE => {
            let entries = unsafe { st.fp.sparse_pax.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax sparse");
                },
                true,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TAR_PAX_SPARSE_READ => read_archive_memory(
            unsafe { st.fp.arch_pax_sparse.as_slice() },
            0,
            None,
            false,
            false,
            true,
            verify_b,
            out_opt,
        ),

        // ---- Scope 1: ZIP Uncompressed ----
        OpId::OP_ZIP_STORE_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_zip().expect("zip");
                    w.set_format_option(Some("zip"), Some("compression"), Some("store"))
                        .expect("zip store");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_ZIP_STORE_READ_STREAM_8M => read_archive_memory(
            unsafe { st.fp.arch_zip_store_8m.as_slice() },
            1,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_ZIP_STORE_READ_SEEK_8M => read_archive_memory(
            unsafe { st.fp.arch_zip_store_8m.as_slice() },
            2,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_ZIP64_STORE_READ_SMALL_5K => read_archive_memory(
            unsafe { st.fp.arch_zip64_store_5k.as_slice() },
            2,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),

        // ---- Scope 1: Other Containers ----
        OpId::OP_CPIO_NEWC_WRITE_5K => {
            let entries = unsafe { st.fp.small_tree_ustar.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_cpio_newc().expect("cpio_newc");
                },
                true,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_CPIO_NEWC_READ_5K => read_archive_memory(
            unsafe { st.fp.arch_cpio_newc_5k.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_AR_BSD_WRITE_8M => {
            let entries = unsafe { st.fp.ar_flat_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_ar_bsd().expect("ar_bsd");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_AR_BSD_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_ar_bsd_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_7ZIP_STORE_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_7zip().expect("7zip");
                    w.set_format_option(Some("7zip"), Some("compression"), Some("store"))
                        .expect("7zip store");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_7ZIP_STORE_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_7zip_store_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_ISO9660_WRITE_4M => {
            let entries = unsafe { st.fp.iso_tree_4m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_iso9660().expect("iso9660");
                    w.set_format_option(Some("iso9660"), Some("rockridge"), Some("1"))
                        .expect("iso rr");
                    w.set_format_option(Some("iso9660"), Some("joliet"), Some("1"))
                        .expect("iso joliet");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_ISO9660_READ_4M => read_archive_memory(
            unsafe { st.fp.arch_iso9660_4m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_MTREE_WRITE_5K => {
            let entries = unsafe { st.fp.small_tree_ustar.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_mtree().expect("mtree");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_MTREE_READ_5K => read_archive_memory(
            unsafe { st.fp.arch_mtree_5k.as_slice() },
            0,
            None,
            false,
            true,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_XAR_NONE_WRITE_4M => {
            let entries = unsafe { st.fp.xar_tree_4m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_xar().expect("xar");
                    w.set_format_option(Some("xar"), Some("compression"), Some("none"))
                        .expect("xar none");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_XAR_NONE_READ_4M => read_archive_memory(
            unsafe { st.fp.arch_xar_none_4m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_WARC_WRITE_4M => {
            let entries = unsafe { st.fp.warc_4m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_warc().expect("warc");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_WARC_READ_4M => read_archive_memory(
            unsafe { st.fp.arch_warc_4m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),

        // ---- Scope 2: Compressed TAR Read ----
        OpId::OP_TARGZ_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_targz_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARBZ2_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_tarbz2_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARXZ_READ_2M => read_archive_memory(
            unsafe { st.fp.arch_tarxz_2m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARZST_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_tarzst_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARLZ4_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_tarlz4_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARZ_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_tar_z_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARB64_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_tarb64_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_TARGZ_B64_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_targz_b64_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),

        // ---- Scope 2: Compressed TAR Write ----
        OpId::OP_TARGZ_WRITE_L1_8M | OpId::OP_TARGZ_WRITE_L6_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Gzip).expect("gzip");
                    w.set_filter_option(Some("gzip"), Some("compression-level"), Some(&lvl_str))
                        .expect("gzip level");
                    w.set_filter_option(Some("gzip"), Some("timestamp"), None)
                        .expect("gzip !ts");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARBZ2_WRITE_L9_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Bzip2).expect("bzip2");
                    w.set_filter_option(Some("bzip2"), Some("compression-level"), Some(&lvl_str))
                        .expect("bzip2 level");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARXZ_WRITE_L1_2M | OpId::OP_TARXZ_WRITE_L6_2M => {
            let entries = unsafe { st.fp.heavy_codec_2m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Xz).expect("xz");
                    w.set_filter_option(Some("xz"), Some("compression-level"), Some(&lvl_str))
                        .expect("xz level");
                    let _ = w.set_filter_option(Some("xz"), Some("threads"), Some("1"));
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARZST_WRITE_L1_8M | OpId::OP_TARZST_WRITE_L3_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Zstd).expect("zstd");
                    w.set_filter_option(Some("zstd"), Some("compression-level"), Some(&lvl_str))
                        .expect("zstd level");
                    let _ = w.set_filter_option(Some("zstd"), Some("threads"), Some("1"));
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARLZ4_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Lz4).expect("lz4");
                    w.set_filter_option(Some("lz4"), Some("compression-level"), Some(&lvl_str))
                        .expect("lz4 level");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARZ_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    w.add_filter_by_code(FilterCode::Compress)
                        .expect("compress");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_TARB64_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            let stacked = mode == 1;
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_pax().expect("pax");
                    if stacked {
                        w.add_filter_by_code(FilterCode::Gzip).expect("gzip");
                        w.set_filter_option(
                            Some("gzip"),
                            Some("compression-level"),
                            Some(&lvl_str),
                        )
                        .expect("gzip level");
                        w.set_filter_option(Some("gzip"), Some("timestamp"), None)
                            .expect("gzip !ts");
                    }
                    w.add_filter_by_name("b64encode").expect("b64encode");
                },
                false,
                verify_b,
                out_opt,
            )
        }

        // ---- Scope 2: Compressed & Encrypted Formats ----
        OpId::OP_ZIP_DEFLATE_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_zip().expect("zip");
                    w.set_format_option(Some("zip"), Some("compression"), Some("deflate"))
                        .expect("zip deflate");
                    w.set_format_option(Some("zip"), Some("compression-level"), Some(&lvl_str))
                        .expect("zip level");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_ZIP_DEFLATE_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_zip_deflate_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_ZIP_ZSTD_WRITE_8M => {
            let entries = unsafe { st.fp.codec_8m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_zip().expect("zip");
                    w.set_format_option(Some("zip"), Some("compression"), Some("zstd"))
                        .expect("zip zstd");
                    w.set_format_option(Some("zip"), Some("compression-level"), Some(&lvl_str))
                        .expect("zip zstd lvl");
                    let _ = w.set_format_option(Some("zip"), Some("threads"), Some("1"));
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_ZIP_ZSTD_READ_8M => read_archive_memory(
            unsafe { st.fp.arch_zip_zstd_8m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_ZIP_AES256_WRITE_4M => {
            let entries = unsafe { st.fp.codec_4m.as_slice() };
            let pass_s = pass.expect("aes256 passphrase");
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_zip().expect("zip");
                    w.set_format_option(Some("zip"), Some("compression"), Some("deflate"))
                        .expect("zip deflate");
                    w.set_format_option(Some("zip"), Some("compression-level"), Some(&lvl_str))
                        .expect("zip level");
                    w.set_format_option(Some("zip"), Some("encryption"), Some("aes256"))
                        .expect("zip aes256");
                    w.set_passphrase(pass_s).expect("zip passphrase");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_ZIP_AES256_READ_4M => read_archive_memory(
            unsafe { st.fp.arch_zip_aes256_4m.as_slice() },
            0,
            pass,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_7ZIP_LZMA2_WRITE_2M => {
            let entries = unsafe { st.fp.heavy_codec_2m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_7zip().expect("7zip");
                    w.set_format_option(Some("7zip"), Some("compression"), Some("lzma2"))
                        .expect("7z lzma2");
                    w.set_format_option(Some("7zip"), Some("compression-level"), Some(&lvl_str))
                        .expect("7z lvl");
                    let _ = w.set_format_option(Some("7zip"), Some("threads"), Some("1"));
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_7ZIP_LZMA2_READ_2M => read_archive_memory(
            unsafe { st.fp.arch_7zip_lzma2_2m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),
        OpId::OP_7ZIP_PPMD_WRITE_2M => {
            let entries = unsafe { st.fp.heavy_codec_2m.as_slice() };
            write_archive_memory(
                st,
                entries,
                |w| {
                    w.set_format_7zip().expect("7zip");
                    w.set_format_option(Some("7zip"), Some("compression"), Some("ppmd"))
                        .expect("7z ppmd");
                    w.set_format_option(Some("7zip"), Some("compression-level"), Some(&lvl_str))
                        .expect("7z ppmd lvl");
                },
                false,
                verify_b,
                out_opt,
            )
        }
        OpId::OP_7ZIP_PPMD_READ_2M => read_archive_memory(
            unsafe { st.fp.arch_7zip_ppmd_2m.as_slice() },
            0,
            None,
            false,
            false,
            false,
            verify_b,
            out_opt,
        ),

        // ---- Scope 3: Core Subsystems ----
        OpId::OP_AUTODETECT_OPEN_200 => run_autodetect_200(&st.fp, verify_b, out_opt),
        OpId::OP_MATCH_GLOB_MTIME_50K => run_match_50k(st, verify_b, out_opt),
        OpId::OP_LINKRESOLVER_TAR_50K => {
            run_linkresolver_50k(&st.fp, FormatCode::TAR_PAX_INTERCHANGE, verify_b, out_opt)
        }
        OpId::OP_LINKRESOLVER_NEWC_50K => {
            run_linkresolver_50k(&st.fp, FormatCode::CPIO_SVR4_NOCRC, verify_b, out_opt)
        }

        // ---- Scope 4: Real Disk I/O ----
        OpId::OP_DISK_READ_TREE_1500 => run_disk_read_1500(st, verify_b, out_opt),
        OpId::OP_DISK_WRITE_EXTRACT_1500 => {
            let scratch = unsafe { CStr::from_ptr((*wp).scratch_dir) }
                .to_str()
                .expect("scratch_dir utf-8");
            run_disk_extract_1500(st, scratch, verify_b, out_opt)
        }

        OpId::OP_COUNT => panic!("invalid OpId::OP_COUNT"),
    }
}

struct RustMtWorker {
    batch: ByteSliceList,
}

extern "C" fn rust_mt_reader_create(state: *mut c_void, kind: c_int) -> *mut c_void {
    let st = unsafe { &*state.cast::<RustState>() };
    let batch = if kind == 0 {
        st.fp.mt_targz_batch
    } else {
        st.fp.mt_zip_batch
    };
    Box::into_raw(Box::new(RustMtWorker { batch })).cast()
}

extern "C" fn rust_mt_reader_run_item(
    worker: *mut c_void,
    idx: usize,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let wk = unsafe { &*worker.cast::<RustMtWorker>() };
    let items = unsafe { wk.batch.as_slice() };
    let bytes = unsafe { items[idx].as_slice() };
    read_archive_memory(bytes, 0, None, false, false, false, verify != 0, unsafe {
        out.as_mut()
    })
}

extern "C" fn rust_mt_reader_destroy(worker: *mut c_void) {
    if !worker.is_null() {
        unsafe {
            drop(Box::from_raw(worker.cast::<RustMtWorker>()));
        }
    }
}

static RUST_ENGINE_VTABLE: EngineVTable = EngineVTable {
    name: c"rust".as_ptr(),
    version: rust_version,
    version_details: rust_version_details,
    create: rust_create,
    destroy: rust_destroy,
    run_op: rust_run_op,
    last_output: rust_last_output,
    verify_archive_bytes: rust_verify_archive_bytes,
    mt_reader_create: rust_mt_reader_create,
    mt_reader_run_item: rust_mt_reader_run_item,
    mt_reader_destroy: rust_mt_reader_destroy,
};

#[no_mangle]
pub extern "C" fn libarchive_rust_engine_vtable() -> *const EngineVTable {
    &RUST_ENGINE_VTABLE
}
