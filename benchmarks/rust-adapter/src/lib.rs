//! Thin C-ABI adapter exposing `libarchive-rs` to the unified `libarchive-bench` harness.
//!
//! All `unsafe` code is strictly isolated to this external adapter crate's FFI boundary;
//! the `libarchive-rs` workspace remains 100% `#![forbid(unsafe_code)]`.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::{self, Read};
use std::path::Path;
use std::slice;
use std::sync::OnceLock;

use libarchive_pure::compat::{
    archive_version_details, archive_version_string, write_set_format_by_name, ArchiveEntry,
    ArchiveMatch, ArchiveReadDisk, ArchiveReader, ArchiveReaderExt, ArchiveStatus,
    ArchiveWriteDisk, ArchiveWriter, ExtractFlags, FilterCode, FormatCode, LinkResolver,
    MatchFlags, ReadDiskFlags, AE_IFMT, AE_IFREG, ARCHIVE_EXTRACT_PERM,
    ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS, ARCHIVE_EXTRACT_SECURE_NODOTDOT,
    ARCHIVE_EXTRACT_SECURE_SYMLINKS, ARCHIVE_EXTRACT_TIME, ARCHIVE_FORMAT_BASE_MASK,
    ARCHIVE_MATCH_MTIME, ARCHIVE_MATCH_NEWER, ARCHIVE_READDISK_NO_ACL, ARCHIVE_READDISK_NO_FFLAGS,
    ARCHIVE_READDISK_NO_XATTR,
};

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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SparseRange {
    pub offset: i64,
    pub length: i64,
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
    pub payload: ByteSlice,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryList {
    pub items: *const EntrySpec,
    pub count: usize,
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
pub struct ReadSpec {
    pub format_mode: c_int,
    pub passphrase: *const c_char,
    pub skip_data: c_int,
    pub is_mtree: c_int,
    pub is_sparse: c_int,
    pub chunk_size: usize,
    pub select_path: *const c_char,
}

#[repr(C)]
pub struct WriteSpec {
    pub format_name: *const c_char,
    pub filters_csv: *const c_char,
    pub options_str: *const c_char,
    pub passphrase: *const c_char,
    pub allow_hardlink: c_int,
}

#[repr(C)]
pub struct EngineVTable {
    pub version: extern "C" fn() -> *const c_char,
    pub version_details: extern "C" fn() -> *const c_char,
    pub read_archive: extern "C" fn(ByteSlice, *const ReadSpec, c_int, *mut EngineChecksum) -> u64,
    pub write_archive:
        extern "C" fn(EntryList, *const WriteSpec, *mut u8, usize, *mut usize) -> u64,
    pub autodetect_batch: extern "C" fn(ByteSliceList, c_int, *mut EngineChecksum) -> u64,
    pub match_prepare: extern "C" fn(EntryList) -> *mut c_void,
    pub match_run: extern "C" fn(
        *mut c_void,
        *const *const c_char,
        usize,
        *const *const c_char,
        usize,
        i64,
        c_int,
        *mut EngineChecksum,
    ) -> u64,
    pub match_destroy: extern "C" fn(*mut c_void),
    pub linkresolve: extern "C" fn(EntryList, c_int, c_int, *mut EngineChecksum) -> u64,
    pub disk_read: extern "C" fn(*const c_char, c_int, *mut EngineChecksum) -> u64,
    pub disk_extract:
        extern "C" fn(*const c_char, *const c_char, c_int, *mut EngineChecksum) -> u64,
    pub disk_create: extern "C" fn(
        *const c_char,
        *const c_char,
        *const WriteSpec,
        c_int,
        *mut EngineChecksum,
    ) -> u64,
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

#[inline]
unsafe fn opt_cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        let s = unsafe { CStr::from_ptr(p) }.to_str().expect("utf-8 cstr");
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

fn populate_entry(e: &mut ArchiveEntry, s: &EntrySpec, allow_hardlink: bool) {
    e.clear();
    e.set_pathname_bytes(unsafe { s.path.as_slice() });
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
        let link = unsafe { s.link.as_slice() };
        if s.is_hardlink != 0 {
            if allow_hardlink {
                e.set_hardlink_bytes(link);
            }
        } else {
            e.set_symlink_bytes(link);
        }
    }

    if s.filetype == AE_IFREG && !(s.is_hardlink != 0 && allow_hardlink) {
        e.set_size(s.logical_size as i64);
    } else {
        e.set_size(0);
    }

    if s.sparse_count > 0 && !s.sparse.is_null() {
        for r in unsafe { slice::from_raw_parts(s.sparse, s.sparse_count) } {
            let _ = e.sparse_add_entry(r.offset, r.length);
        }
    }
}

struct ChunkedSliceReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl Read for ChunkedSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let take = (self.data.len() - self.pos)
            .min(self.chunk_size)
            .min(buf.len());
        buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

extern "C" fn rust_read_archive(
    bytes: ByteSlice,
    spec_ptr: *const ReadSpec,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let spec = unsafe { &*spec_ptr };
    let data = unsafe { bytes.as_slice() };
    let verify_b = verify != 0;
    let select_path = unsafe { opt_cstr(spec.select_path) }.map(str::as_bytes);

    let mut reader = ArchiveReader::new();
    reader.support_filter_all().expect("support_filter_all");
    match spec.format_mode {
        1 => {
            reader
                .support_format_zip_streamable()
                .expect("support_format_zip_streamable");
        }
        2 => {
            reader
                .support_format_zip_seekable()
                .expect("support_format_zip_seekable");
        }
        _ => {
            reader.support_format_all().expect("support_format_all");
        }
    }
    if let Some(pass) = unsafe { opt_cstr(spec.passphrase) } {
        reader.add_passphrase(pass).expect("add_passphrase");
    }
    if spec.chunk_size > 0 {
        let cr = ChunkedSliceReader {
            data,
            pos: 0,
            chunk_size: spec.chunk_size,
        };
        reader.open_reader(cr).expect("open_reader");
    } else {
        reader.open_memory(data).expect("open_memory");
    }

    let mut entry = ArchiveEntry::new();
    let mut sink: u64 = 0;
    let mut h = fnv1a_init();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;
    let mut consume_buf = [0u8; 65536];

    while reader
        .next_header_into(&mut entry)
        .expect("next_header_into")
        != ArchiveStatus::Eof
    {
        let p = entry.pathname_bytes().unwrap_or(&[]);
        if let Some(target) = select_path {
            if p != target {
                reader.read_data_skip().expect("select read_data_skip");
                continue;
            }
        }

        entry_count += 1;
        let ftype = entry.filetype() & AE_IFMT;
        let esize = entry.size();

        if verify_b {
            if !p.is_empty() {
                h = fnv1a_bytes(h, p);
            }
            h = fnv1a_bytes(h, &[0u8]);
            h = fnv1a_u64(h, u64::from(ftype));
            if spec.is_mtree != 0 || spec.skip_data != 0 {
                h = fnv1a_u64(h, esize as u64);
            }
        } else {
            sink ^= (p.len() as u64).wrapping_add(esize as u64);
        }

        if spec.is_mtree != 0 {
            logical_bytes += esize;
            continue;
        }
        if spec.skip_data != 0 {
            reader.read_data_skip().expect("read_data_skip");
            logical_bytes += esize;
            continue;
        }

        let mut expected_off: i64 = 0;
        while let Some((chunk, offset)) = reader.read_data_block().expect("read_data_block") {
            if !chunk.is_empty() {
                logical_bytes += chunk.len() as i64;
                if verify_b {
                    if spec.is_sparse != 0 && offset != expected_off {
                        h = fnv1a_u64(h, offset as u64);
                    }
                    h = fnv1a_bytes(h, chunk);
                    expected_off = offset + chunk.len() as i64;
                } else {
                    let mut pos = 0usize;
                    while pos < chunk.len() {
                        let take = (chunk.len() - pos).min(consume_buf.len());
                        consume_buf[..take].copy_from_slice(&chunk[pos..pos + take]);
                        let c = std::hint::black_box(&consume_buf[..take]);
                        sink = sink
                            .wrapping_add((take as u64) ^ u64::from(c[0]) ^ u64::from(c[take - 1]));
                        pos += take;
                    }
                }
            }
        }
        if select_path.is_some() {
            break;
        }
    }

    reader.close().expect("reader close");

    if verify_b {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (logical_bytes as u64)
}

extern "C" fn rust_write_archive(
    entries_list: EntryList,
    spec_ptr: *const WriteSpec,
    out_buf_ptr: *mut u8,
    out_cap: usize,
    out_used: *mut usize,
) -> u64 {
    let spec = unsafe { &*spec_ptr };
    let entries = if entries_list.count == 0 || entries_list.items.is_null() {
        &[]
    } else {
        unsafe { slice::from_raw_parts(entries_list.items, entries_list.count) }
    };
    let out_buf = unsafe { slice::from_raw_parts_mut(out_buf_ptr, out_cap) };
    let format_name = unsafe { opt_cstr(spec.format_name) }.expect("format_name");
    let allow_hl = spec.allow_hardlink != 0;

    let mut used: usize = 0;
    {
        let mut writer = ArchiveWriter::new();
        write_set_format_by_name(&mut writer, format_name).expect("set_format_by_name");
        if let Some(csv) = unsafe { opt_cstr(spec.filters_csv) } {
            for f in csv.split(',').filter(|s| !s.is_empty()) {
                writer.add_filter_by_name(f).expect("add_filter_by_name");
            }
        }
        if let Some(opts) = unsafe { opt_cstr(spec.options_str) } {
            writer.set_options(Some(opts)).expect("set_options");
        }
        if let Some(pass) = unsafe { opt_cstr(spec.passphrase) } {
            writer.set_passphrase(pass).expect("set_passphrase");
        }
        writer
            .open_memory(out_buf, &mut used)
            .expect("write open_memory");

        let mut entry = ArchiveEntry::new();
        for s in entries {
            populate_entry(&mut entry, s, allow_hl);
            writer.write_header(&entry).expect("write_header");
            if s.filetype == AE_IFREG && !(s.is_hardlink != 0 && allow_hl) && s.payload.len > 0 {
                let payload = unsafe { s.payload.as_slice() };
                writer.write_data_all(payload).expect("write_data_all");
            }
            writer.finish_entry().expect("finish_entry");
        }
        writer.close().expect("write close");
    }

    if let Some(u) = unsafe { out_used.as_mut() } {
        *u = used;
    }
    let mut sink = used as u64;
    if used > 0 {
        sink ^= u64::from(out_buf[0]) ^ u64::from(out_buf[used - 1]);
    }
    sink
}

extern "C" fn rust_autodetect_batch(
    batch: ByteSliceList,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let items = unsafe { slice::from_raw_parts(batch.items, batch.count) };
    let verify_b = verify != 0;
    let mut sink: u64 = 0;
    let mut h = fnv1a_init();
    let mut total_bytes: i64 = 0;
    let mut entry = ArchiveEntry::new();

    for item in items {
        let bytes = unsafe { item.as_slice() };
        let mut reader = ArchiveReader::new();
        reader.support_filter_all().expect("auto filter_all");
        reader.support_format_all().expect("auto format_all");
        reader.open_memory(bytes).expect("auto open_memory");
        assert_ne!(
            reader.next_header_into(&mut entry).expect("auto next"),
            ArchiveStatus::Eof
        );
        let fmt = reader.format().code() & ARCHIVE_FORMAT_BASE_MASK;
        let flt = reader
            .active_filter_codes()
            .first()
            .copied()
            .unwrap_or(FilterCode::None)
            .code();
        let p = entry.pathname_bytes().unwrap_or(&[]);
        total_bytes += bytes.len() as i64;
        if verify_b {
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

    if verify_b {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = items.len() as i64;
            o.logical_bytes = total_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (items.len() as u64)
}

extern "C" fn rust_match_prepare(entries_list: EntryList) -> *mut c_void {
    let specs = unsafe { slice::from_raw_parts(entries_list.items, entries_list.count) };
    let mut entries = Vec::with_capacity(specs.len());
    for s in specs {
        let mut e = ArchiveEntry::new();
        populate_entry(&mut e, s, true);
        entries.push(e);
    }
    Box::into_raw(Box::new(entries)).cast()
}

extern "C" fn rust_match_run(
    prepared: *mut c_void,
    excludes: *const *const c_char,
    n_excludes: usize,
    includes: *const *const c_char,
    n_includes: usize,
    cutoff_mtime: i64,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let entries = unsafe { &*prepared.cast::<Vec<ArchiveEntry>>() };
    let mut m = ArchiveMatch::new();
    for &p in unsafe { slice::from_raw_parts(excludes, n_excludes) } {
        m.exclude_pattern(unsafe { opt_cstr(p) }.expect("exclude"))
            .expect("exclude_pattern");
    }
    for &p in unsafe { slice::from_raw_parts(includes, n_includes) } {
        m.include_pattern(unsafe { opt_cstr(p) }.expect("include"))
            .expect("include_pattern");
    }
    m.include_time(
        MatchFlags::from_bits_retain(ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER),
        cutoff_mtime,
        0,
    )
    .expect("include_time");

    let mut excluded_cnt: i64 = 0;
    let mut h = fnv1a_init();
    for (i, e) in entries.iter().enumerate() {
        let ex = m.excluded(e).expect("excluded");
        if ex {
            excluded_cnt += 1;
        }
        if verify != 0 {
            h = fnv1a_u64(h, ((i as u64) << 1) | u64::from(ex));
        }
    }

    if verify != 0 {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = entries.len() as i64;
            o.logical_bytes = excluded_cnt;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    excluded_cnt as u64
}

extern "C" fn rust_match_destroy(prepared: *mut c_void) {
    if !prepared.is_null() {
        unsafe { drop(Box::from_raw(prepared.cast::<Vec<ArchiveEntry>>())) };
    }
}

extern "C" fn rust_linkresolve(
    entries_list: EntryList,
    use_newc: c_int,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let specs = unsafe { slice::from_raw_parts(entries_list.items, entries_list.count) };
    let mut lr = LinkResolver::new();
    lr.set_strategy(if use_newc != 0 {
        FormatCode::CPIO_SVR4_NOCRC
    } else {
        FormatCode::TAR_PAX_INTERCHANGE
    });

    let mut emitted: i64 = 0;
    let mut hardlinked: i64 = 0;
    let mut h = fnv1a_init();
    let mut inspect = |opt: Option<ArchiveEntry>| {
        if let Some(e) = opt {
            emitted += 1;
            let hl = e.hardlink_bytes();
            if hl.is_some() {
                hardlinked += 1;
            }
            if verify != 0 {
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
        inspect(a);
        inspect(b);
    }
    loop {
        let (a, b) = lr.linkify(None);
        if a.is_none() && b.is_none() {
            break;
        }
        inspect(a);
        inspect(b);
    }

    if verify != 0 {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = emitted;
            o.logical_bytes = hardlinked;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    (emitted as u64) ^ ((hardlinked as u64) << 16)
}

extern "C" fn rust_disk_read(
    dir_path: *const c_char,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let dir_str = unsafe { opt_cstr(dir_path) }.expect("dir_path");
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

    while disk.next_header_into(&mut entry).expect("disk next_header") != ArchiveStatus::Eof {
        disk.descend().expect("disk descend");
        let p = entry.pathname_bytes().unwrap_or(&[]);
        if p == dir_str.as_bytes() || p == prefix.as_bytes() {
            continue;
        }
        let rel = p.strip_prefix(prefix.as_bytes()).unwrap_or(p);

        entry_count += 1;
        let ftype = entry.filetype() & AE_IFMT;
        let mut eh = fnv1a_init();
        if verify != 0 {
            eh = fnv1a_bytes(eh, rel);
            eh = fnv1a_u64(eh, u64::from(ftype));
        }
        if ftype == AE_IFREG {
            while let Some((chunk, _off)) = disk.read_data_block().expect("disk read_data_block") {
                if !chunk.is_empty() {
                    logical_bytes += chunk.len() as i64;
                    if verify != 0 {
                        eh = fnv1a_bytes(eh, chunk);
                    } else {
                        sink = sink.wrapping_add((chunk.len() as u64) ^ u64::from(chunk[0]));
                    }
                }
            }
        }
        if verify != 0 {
            fold_xor ^= eh;
        }
    }
    disk.close().expect("disk close");

    if verify != 0 {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = fold_xor;
        }
    }
    sink ^ (logical_bytes as u64)
}

extern "C" fn rust_disk_extract(
    archive_path: *const c_char,
    scratch_dir: *const c_char,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let arch_str = unsafe { opt_cstr(archive_path) }.expect("archive_path");
    let dir_str = unsafe { opt_cstr(scratch_dir) }.expect("scratch_dir");
    let mut reader = ArchiveReader::new();
    reader
        .support_filter_all()
        .expect("extract support_filter_all");
    reader
        .support_format_all()
        .expect("extract support_format_all");
    reader
        .open_filename(Some(Path::new(arch_str)), 65536)
        .expect("extract open_filename");

    let mut ext = ArchiveWriteDisk::in_dir(Path::new(dir_str)).expect("extract in_dir");
    ext.set_options(ExtractFlags::from_bits_retain(
        ARCHIVE_EXTRACT_TIME
            | ARCHIVE_EXTRACT_PERM
            | ARCHIVE_EXTRACT_SECURE_NODOTDOT
            | ARCHIVE_EXTRACT_SECURE_SYMLINKS
            | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
    ))
    .expect("extract set_options");

    let mut entry = ArchiveEntry::new();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;
    let mut h = fnv1a_init();
    let mut sink: u64 = 0;

    while reader
        .next_header_into(&mut entry)
        .expect("extract next_header")
        != ArchiveStatus::Eof
    {
        ext.write_header(&entry).expect("extract write_header");
        entry_count += 1;
        if verify != 0 {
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
                if verify != 0 && !chunk.is_empty() {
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

    if verify != 0 {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = 0;
            o.digest_u64 = h;
        }
    }
    sink ^ (entry_count as u64)
}

extern "C" fn rust_disk_create(
    src_dir: *const c_char,
    out_archive_path: *const c_char,
    spec_ptr: *const WriteSpec,
    verify: c_int,
    out: *mut EngineChecksum,
) -> u64 {
    let dir_str = unsafe { opt_cstr(src_dir) }.expect("src_dir");
    let out_str = unsafe { opt_cstr(out_archive_path) }.expect("out_archive_path");
    let spec = unsafe { &*spec_ptr };
    let format_name = unsafe { opt_cstr(spec.format_name) }.expect("format_name");

    let mut prefix = dir_str.to_owned();
    if !prefix.ends_with('/') {
        prefix.push('/');
    }

    let mut disk = ArchiveReadDisk::new();
    disk.set_symlink_physical()
        .expect("disk_create symlink_physical");
    disk.set_behavior(ReadDiskFlags::from_bits_retain(
        ARCHIVE_READDISK_NO_ACL | ARCHIVE_READDISK_NO_XATTR | ARCHIVE_READDISK_NO_FFLAGS,
    ))
    .expect("disk_create behavior");
    disk.open(Path::new(dir_str)).expect("disk_create open");

    let mut writer = ArchiveWriter::new();
    write_set_format_by_name(&mut writer, format_name).expect("disk_create set_format");
    if let Some(csv) = unsafe { opt_cstr(spec.filters_csv) } {
        for f in csv.split(',').filter(|s| !s.is_empty()) {
            writer
                .add_filter_by_name(f)
                .expect("disk_create add_filter");
        }
    }
    if let Some(opts) = unsafe { opt_cstr(spec.options_str) } {
        writer
            .set_options(Some(opts))
            .expect("disk_create set_options");
    }
    writer
        .open_filename(Some(Path::new(out_str)))
        .expect("disk_create open_filename");

    let mut entry = ArchiveEntry::new();
    let mut entry_count: i64 = 0;
    let mut logical_bytes: i64 = 0;
    let mut fold_xor: u64 = 0;
    let mut sink: u64 = 0;

    while disk
        .next_header_into(&mut entry)
        .expect("disk_create next_header")
        != ArchiveStatus::Eof
    {
        disk.descend().expect("disk_create descend");
        let p = entry.pathname_bytes().unwrap_or(&[]);
        if p == dir_str.as_bytes() || p == prefix.as_bytes() {
            continue;
        }
        let rel = p.strip_prefix(prefix.as_bytes()).unwrap_or(p).to_vec();
        entry.set_pathname_bytes(&rel);

        writer
            .write_header(&entry)
            .expect("disk_create write_header");
        entry_count += 1;
        let ftype = entry.filetype() & AE_IFMT;
        let mut eh = fnv1a_init();
        if verify != 0 {
            eh = fnv1a_bytes(eh, &rel);
            eh = fnv1a_u64(eh, u64::from(ftype));
        }
        if ftype == AE_IFREG {
            while let Some((chunk, _off)) = disk
                .read_data_block()
                .expect("disk_create read_data_block")
            {
                if !chunk.is_empty() {
                    writer
                        .write_data_all(chunk)
                        .expect("disk_create write_data_all");
                    logical_bytes += chunk.len() as i64;
                    if verify != 0 {
                        eh = fnv1a_bytes(eh, chunk);
                    } else {
                        sink = sink.wrapping_add(chunk.len() as u64);
                    }
                }
            }
        }
        writer
            .finish_entry()
            .expect("disk_create finish_entry");
        if verify != 0 {
            fold_xor ^= eh;
        }
    }

    writer.close().expect("disk_create write close");
    disk.close().expect("disk_create disk close");

    let out_bytes = std::fs::metadata(out_str)
        .map(|m| m.len() as i64)
        .unwrap_or(0);

    if verify != 0 {
        if let Some(o) = unsafe { out.as_mut() } {
            o.entry_count = entry_count;
            o.logical_bytes = logical_bytes;
            o.output_bytes = out_bytes;
            o.digest_u64 = fold_xor;
        }
    }
    sink ^ (out_bytes as u64)
}

static RUST_VERSION_CSTR: OnceLock<CString> = OnceLock::new();
static RUST_DETAILS_CSTR: OnceLock<CString> = OnceLock::new();

extern "C" fn rust_version() -> *const c_char {
    RUST_VERSION_CSTR
        .get_or_init(|| CString::new(archive_version_string()).expect("version"))
        .as_ptr()
}

extern "C" fn rust_version_details() -> *const c_char {
    RUST_DETAILS_CSTR
        .get_or_init(|| CString::new(archive_version_details()).expect("details"))
        .as_ptr()
}

static RUST_ENGINE_VTABLE: EngineVTable = EngineVTable {
    version: rust_version,
    version_details: rust_version_details,
    read_archive: rust_read_archive,
    write_archive: rust_write_archive,
    autodetect_batch: rust_autodetect_batch,
    match_prepare: rust_match_prepare,
    match_run: rust_match_run,
    match_destroy: rust_match_destroy,
    linkresolve: rust_linkresolve,
    disk_read: rust_disk_read,
    disk_extract: rust_disk_extract,
    disk_create: rust_disk_create,
};

#[no_mangle]
pub extern "C" fn libarchive_rust_engine_vtable() -> *const EngineVTable {
    &RUST_ENGINE_VTABLE
}
