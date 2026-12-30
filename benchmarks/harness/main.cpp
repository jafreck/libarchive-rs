#include "engine.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

using Clock = std::chrono::steady_clock;

template <class T>
inline void do_not_optimize(T const& value) {
    asm volatile("" : : "r,m"(value) : "memory");
}

static constexpr const char* BENCH_PASSPHRASE = "libarchive-bench-secret-2026";
static constexpr int64_t MATCH_CUTOFF_MTIME = 1700000000LL - 86400LL * 10LL;

static const char* const kMatchExcludes[] = {
    "target/*", "vendor/*", "build/*", "*.o", "*.tmp",
    "*.bak",    "*.log",    "*/tmp/*", "*/cache/*", "docs/*.md",
};
static const char* const kMatchIncludes[] = {
    "src/*", "crates/*", "tests/*", "scripts/*", "*.rs",
    "*.c",   "*.h",      "*.toml",  "*.json",    "docs/*",
};

std::vector<uint8_t> read_bytes(const fs::path& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::fprintf(stderr, "Failed to open fixture: %s\n", path.c_str());
        std::exit(1);
    }
    std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0 && !f.read(reinterpret_cast<char*>(buf.data()), sz)) std::exit(1);
    return buf;
}

void write_bytes(const fs::path& path, const uint8_t* data, size_t len) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f || (len > 0 && !f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len)))) {
        std::fprintf(stderr, "Failed to write fixture: %s\n", path.c_str());
        std::exit(1);
    }
}

template <typename T>
T read_le(const uint8_t* p) {
    T v{};
    std::memcpy(&v, p, sizeof(T));
    return v;
}

struct OwnedEntryList {
    std::vector<uint8_t> raw;
    std::vector<SparseRange> sparse_pool;
    std::vector<XattrSpec> xattr_pool;
    std::vector<EntrySpec> specs;
    EntryList view() const { return EntryList{specs.data(), specs.size()}; }
};

OwnedEntryList read_bundle(const fs::path& path) {
    OwnedEntryList out;
    out.raw = read_bytes(path);
    const uint8_t* base = out.raw.data();
    const size_t total = out.raw.size();
    size_t off = 0;
    auto need = [&](size_t n) {
        if (off + n > total) { std::fprintf(stderr, "Truncated bundle: %s\n", path.c_str()); std::exit(1); }
    };
    need(8);
    uint64_t count = read_le<uint64_t>(base + off); off += 8;
    struct Tmp { EntrySpec s; size_t sp, xa; };
    std::vector<Tmp> tmp;
    tmp.reserve(count);
    for (uint64_t i = 0; i < count; ++i) {
        need(72);
        uint32_t pl = read_le<uint32_t>(base + off); off += 4;
        uint32_t ll = read_le<uint32_t>(base + off); off += 4;
        uint32_t ft = read_le<uint32_t>(base + off); off += 4;
        uint32_t pm = read_le<uint32_t>(base + off); off += 4;
        int64_t ms = read_le<int64_t>(base + off); off += 8;
        uint32_t mn = read_le<uint32_t>(base + off); off += 4;
        uint32_t nl = read_le<uint32_t>(base + off); off += 4;
        uint64_t ino = read_le<uint64_t>(base + off); off += 8;
        uint64_t dev = read_le<uint64_t>(base + off); off += 8;
        uint8_t hl = base[off]; off += 8;
        uint64_t lsz = read_le<uint64_t>(base + off); off += 8;
        uint32_t spc = read_le<uint32_t>(base + off); off += 4;
        uint32_t xac = read_le<uint32_t>(base + off); off += 4;
        uint64_t pay = read_le<uint64_t>(base + off); off += 8;
        need(pl + ll);
        ByteSlice ps{base + off, pl}; off += pl;
        ByteSlice ls{base + off, ll}; off += ll;
        size_t sp_i = out.sparse_pool.size();
        need(static_cast<size_t>(spc) * 16);
        for (uint32_t s = 0; s < spc; ++s) {
            int64_t so = read_le<int64_t>(base + off); off += 8;
            int64_t sl = read_le<int64_t>(base + off); off += 8;
            out.sparse_pool.push_back(SparseRange{so, sl});
        }
        size_t xa_i = out.xattr_pool.size();
        for (uint32_t x = 0; x < xac; ++x) {
            need(8);
            uint32_t kl = read_le<uint32_t>(base + off); off += 4;
            uint32_t vl = read_le<uint32_t>(base + off); off += 4;
            need(kl + vl);
            ByteSlice ks{base + off, kl}; off += kl;
            ByteSlice vs{base + off, vl}; off += vl;
            out.xattr_pool.push_back(XattrSpec{ks, vs});
        }
        need(pay);
        ByteSlice pys{base + off, static_cast<size_t>(pay)}; off += pay;
        tmp.push_back(Tmp{EntrySpec{ps, ls, ft, pm, ms, mn, nl, ino, dev, hl, lsz, nullptr, spc, nullptr, xac, pys}, sp_i, xa_i});
    }
    out.specs.reserve(tmp.size());
    for (auto& t : tmp) {
        if (t.s.sparse_count) t.s.sparse = out.sparse_pool.data() + t.sp;
        if (t.s.xattr_count) t.s.xattrs = out.xattr_pool.data() + t.xa;
        out.specs.push_back(t.s);
    }
    return out;
}

struct OwnedSliceList {
    std::vector<uint8_t> raw;
    std::vector<ByteSlice> slices;
    ByteSliceList view() const { return ByteSliceList{slices.data(), slices.size()}; }
};

OwnedSliceList read_pack(const fs::path& path) {
    OwnedSliceList out;
    out.raw = read_bytes(path);
    const uint8_t* base = out.raw.data();
    size_t off = 0, total = out.raw.size();
    uint64_t count = read_le<uint64_t>(base + off); off += 8;
    out.slices.reserve(count);
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t len = read_le<uint64_t>(base + off); off += 8;
        if (off + len > total) std::exit(1);
        out.slices.push_back(ByteSlice{base + off, static_cast<size_t>(len)});
        off += len;
    }
    return out;
}

void write_pack(const fs::path& path, const std::vector<std::vector<uint8_t>>& items) {
    std::vector<uint8_t> buf;
    auto push_u64 = [&](uint64_t v) {
        uint8_t b[8]; std::memcpy(b, &v, 8); buf.insert(buf.end(), b, b + 8);
    };
    push_u64(items.size());
    for (const auto& it : items) { push_u64(it.size()); buf.insert(buf.end(), it.begin(), it.end()); }
    write_bytes(path, buf.data(), buf.size());
}

class ReusableBarrier {
public:
    explicit ReusableBarrier(size_t count) : threshold_(count), remaining_(count), gen_(0) {}
    void wait() {
        std::unique_lock<std::mutex> lock(mu_);
        size_t g = gen_;
        if (--remaining_ == 0) { gen_++; remaining_ = threshold_; cv_.notify_all(); }
        else cv_.wait(lock, [&] { return g != gen_; });
    }
private:
    std::mutex mu_;
    std::condition_variable cv_;
    size_t threshold_, remaining_, gen_;
};

enum class Kind { Read, Write, Autodetect, Match, LinkResolve, DiskRead, DiskExtract, MtRead };

struct WorkloadDef {
    const char* name;
    const char* scope;
    const char* category;
    Kind kind;
    const char* input_file;  // bundle name, archive name, or pack name
    int iters;
    int default_samples;
    int default_warmup;
    ReadSpec rspec;
    WriteSpec wspec;
    int sub_arg;  // LinkResolve: use_newc; MtRead: threads
    const char* meta;
};

static WorkloadDef WRead(const char* name, const char* scope, const char* cat, const char* arch,
                         int iters, int warm, int fmode, const char* pass, int skip, int mtree, int sparse, const char* meta) {
    return WorkloadDef{name, scope, cat, Kind::Read, arch, iters, 5, warm, ReadSpec{fmode, pass, skip, mtree, sparse}, {}, 0, meta};
}

static WorkloadDef WWrite(const char* name, const char* scope, const char* cat, const char* bundle,
                          int iters, int warm, const char* fmt, const char* flt, const char* opts,
                          const char* pass, int allow_hl, int mtree, int sparse, const char* meta) {
    return WorkloadDef{name, scope, cat, Kind::Write, bundle, iters, 5, warm,
                       ReadSpec{0, pass, 0, mtree, sparse}, WriteSpec{fmt, flt, opts, pass, allow_hl}, 0, meta};
}

static WorkloadDef WMt(const char* name, const char* pack, int threads, const char* meta) {
    return WorkloadDef{name, "multithreaded", "Multithreaded (1/4/8T)", Kind::MtRead, pack, 1, 5, 1, {}, {}, threads, meta};
}

static const std::vector<WorkloadDef>& workload_registry() {
    static const std::vector<WorkloadDef> kWorkloads = {
        // Scope 1: Container & Archive Engine (Uncompressed / Store)
        WWrite("tar_pax_write_large_32m", "container", "TAR Family", "large_stream.bundle", 1, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 0, "32 MiB (8x4 MiB) PAX write"),
        WRead ("tar_pax_read_large_32m",  "container", "TAR Family", "pax_large_32m.tar",   2, 2, 0, nullptr, 0, 0, 0, "32 MiB PAX read_data_block"),
        WWrite("tar_pax_write_small_5k",  "container", "TAR Family", "small_tree_pax.bundle", 1, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry nested tree PAX write"),
        WRead ("tar_pax_read_small_5k",   "container", "TAR Family", "pax_small_5k.tar",    2, 2, 0, nullptr, 0, 0, 0, "5,000-entry nested tree PAX read"),
        WRead ("tar_pax_skip_small_5k",   "container", "TAR Family", "pax_small_5k.tar",    3, 2, 0, nullptr, 1, 0, 0, "5,000-entry header-only skip"),
        WWrite("tar_ustar_write_5k",      "container", "TAR Family", "small_tree_ustar.bundle", 1, 2, "ustar", nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry USTAR write"),
        WRead ("tar_ustar_read_5k",       "container", "TAR Family", "ustar_small_5k.tar",  2, 2, 0, nullptr, 0, 0, 0, "5,000-entry USTAR read"),
        WWrite("tar_pax_sparse_write",    "container", "TAR Family", "sparse_pax.bundle",   2, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 1, "32 MiB logical GNU sparse 1.0 write"),
        WRead ("tar_pax_sparse_read",     "container", "TAR Family", "pax_sparse.tar",      4, 2, 0, nullptr, 0, 0, 1, "32 MiB logical GNU sparse 1.0 read"),

        WWrite("zip_store_write_8m",        "container", "ZIP Uncompressed", "codec_8m.bundle",   2, 2, "zip", nullptr, "zip:compression=store", nullptr, 0, 0, 0, "8 MiB ZIP store write"),
        WRead ("zip_store_read_stream_8m",  "container", "ZIP Uncompressed", "zip_store_8m.zip",  2, 2, 1, nullptr, 0, 0, 0, "8 MiB ZIP store streamable read"),
        WRead ("zip_store_read_seek_8m",    "container", "ZIP Uncompressed", "zip_store_8m.zip",  2, 2, 2, nullptr, 0, 0, 0, "8 MiB ZIP store seekable read"),
        WRead ("zip64_store_read_small_5k", "container", "ZIP Uncompressed", "zip64_store_5k.zip", 2, 2, 2, nullptr, 0, 0, 0, "5,000-entry ZIP64 store read"),

        WWrite("cpio_newc_write_5k", "container", "Other Containers", "small_tree_ustar.bundle", 1, 2, "newc",    nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry CPIO newc write"),
        WRead ("cpio_newc_read_5k",  "container", "Other Containers", "cpio_newc_5k.cpio",       2, 2, 0, nullptr, 0, 0, 0, "5,000-entry CPIO newc read"),
        WWrite("ar_bsd_write_8m",    "container", "Other Containers", "ar_flat_8m.bundle",       2, 2, "arbsd",   nullptr, nullptr, nullptr, 0, 0, 0, "500-member (8 MiB) BSD ar write"),
        WRead ("ar_bsd_read_8m",     "container", "Other Containers", "ar_bsd_8m.a",             2, 2, 0, nullptr, 0, 0, 0, "500-member (8 MiB) BSD ar read"),
        WWrite("7zip_store_write_8m","container", "Other Containers", "codec_8m.bundle",         1, 2, "7zip",    nullptr, "7zip:compression=store", nullptr, 0, 0, 0, "8 MiB 7zip store write"),
        WRead ("7zip_store_read_8m", "container", "Other Containers", "7zip_store_8m.7z",        2, 2, 0, nullptr, 0, 0, 0, "8 MiB 7zip store read"),
        WWrite("iso9660_write_4m",   "container", "Other Containers", "iso_tree_4m.bundle",      1, 2, "iso9660", nullptr, "iso9660:rockridge,iso9660:joliet", nullptr, 0, 0, 0, "500-file (4 MiB) ISO9660 write"),
        WRead ("iso9660_read_4m",    "container", "Other Containers", "iso9660_4m.iso",          2, 2, 0, nullptr, 0, 0, 0, "500-file (4 MiB) ISO9660 read"),
        WWrite("mtree_write_5k",     "container", "Other Containers", "small_tree_ustar.bundle", 2, 2, "mtree",   nullptr, nullptr, nullptr, 0, 1, 0, "5,000-entry mtree manifest write"),
        WRead ("mtree_read_5k",      "container", "Other Containers", "mtree_5k.mtree",          2, 2, 0, nullptr, 0, 1, 0, "5,000-entry mtree manifest read"),
        WWrite("xar_none_write_4m",  "container", "Other Containers", "xar_tree_4m.bundle",      1, 2, "xar",     nullptr, "xar:compression=none", nullptr, 0, 0, 0, "4 MiB XAR (compression=none) write"),
        WRead ("xar_none_read_4m",   "container", "Other Containers", "xar_none_4m.xar",         2, 2, 0, nullptr, 0, 0, 0, "4 MiB XAR (compression=none) read"),
        WWrite("warc_write_4m",      "container", "Other Containers", "warc_4m.bundle",          2, 2, "warc",    nullptr, nullptr, nullptr, 0, 0, 0, "400-record (4 MiB) WARC write"),
        WRead ("warc_read_4m",       "container", "Other Containers", "warc_4m.warc",            2, 2, 0, nullptr, 0, 0, 0, "400-record (4 MiB) WARC read"),

        // Scope 2: Streaming Compression Filters & Compressed Formats
        WRead("targz_read_8m",     "compression", "Compressed TAR Read", "targz_8m.tar.gz",      1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.gz decompress"),
        WRead("tarbz2_read_8m",    "compression", "Compressed TAR Read", "tarbz2_8m.tar.bz2",    1, 1, 0, nullptr, 0, 0, 0, "8 MiB tar.bz2 decompress"),
        WRead("tarxz_read_2m",     "compression", "Compressed TAR Read", "tarxz_2m.tar.xz",      1, 2, 0, nullptr, 0, 0, 0, "2 MiB tar.xz decompress"),
        WRead("tarzst_read_8m",    "compression", "Compressed TAR Read", "tarzst_8m.tar.zst",    2, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.zst decompress"),
        WRead("tarlz4_read_8m",    "compression", "Compressed TAR Read", "tarlz4_8m.tar.lz4",    4, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.lz4 decompress"),
        WRead("tarZ_read_8m",      "compression", "Compressed TAR Read", "tarZ_8m.tar.Z",        1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.Z (LZW) decompress"),
        WRead("tarb64_read_8m",    "compression", "Compressed TAR Read", "tarb64_8m.tar.b64",    1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.b64 decode"),
        WRead("targz_b64_read_8m", "compression", "Compressed TAR Read", "targz_b64_8m.tar.gz.b64", 1, 2, 0, nullptr, 0, 0, 0, "8 MiB stacked tar.gz.b64 read"),

        WWrite("targz_write_l1_8m",  "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 2, "pax", "gzip",      "gzip:compression-level=1,gzip:!timestamp", nullptr, 0, 0, 0, "8 MiB tar.gz write (level 1)"),
        WWrite("targz_write_l6_8m",  "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 1, "pax", "gzip",      "gzip:compression-level=6,gzip:!timestamp", nullptr, 0, 0, 0, "8 MiB tar.gz write (level 6)"),
        WWrite("tarbz2_write_l9_8m", "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 1, "pax", "bzip2",     "bzip2:compression-level=9", nullptr, 0, 0, 0, "8 MiB tar.bz2 write (level 9)"),
        WWrite("tarxz_write_l1_2m",  "compression", "Compressed TAR Write", "heavy_codec_2m.bundle", 1, 1, "pax", "xz",        "xz:compression-level=1,xz:threads=1", nullptr, 0, 0, 0, "2 MiB tar.xz write (level 1, 1T)"),
        WWrite("tarxz_write_l6_2m",  "compression", "Compressed TAR Write", "heavy_codec_2m.bundle", 1, 1, "pax", "xz",        "xz:compression-level=6,xz:threads=1", nullptr, 0, 0, 0, "2 MiB tar.xz write (level 6, 1T)"),
        WWrite("tarzst_write_l1_8m", "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 2, "pax", "zstd",      "zstd:compression-level=1,zstd:threads=1", nullptr, 0, 0, 0, "8 MiB tar.zst write (level 1, 1T)"),
        WWrite("tarzst_write_l3_8m", "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 2, "pax", "zstd",      "zstd:compression-level=3,zstd:threads=1", nullptr, 0, 0, 0, "8 MiB tar.zst write (level 3, 1T)"),
        WWrite("tarlz4_write_8m",    "compression", "Compressed TAR Write", "codec_8m.bundle",       2, 2, "pax", "lz4",       "lz4:compression-level=1", nullptr, 0, 0, 0, "8 MiB tar.lz4 write (level 1)"),
        WWrite("tarZ_write_8m",      "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 2, "pax", "compress",  nullptr, nullptr, 0, 0, 0, "8 MiB tar.Z (LZW) write"),
        WWrite("tarb64_write_8m",    "compression", "Compressed TAR Write", "codec_8m.bundle",       1, 2, "pax", "b64encode", nullptr, nullptr, 0, 0, 0, "8 MiB tar.b64 encode"),

        WWrite("zip_deflate_write_8m", "compression", "Compressed Formats", "codec_8m.bundle",       1, 1, "zip",  nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0, 0, 0, "8 MiB ZIP deflate write"),
        WRead ("zip_deflate_read_8m",  "compression", "Compressed Formats", "zip_deflate_8m.zip",    1, 2, 0, nullptr, 0, 0, 0, "8 MiB ZIP deflate read"),
        WWrite("zip_zstd_write_8m",    "compression", "Compressed Formats", "codec_8m.bundle",       1, 2, "zip",  nullptr, "zip:compression=zstd,zip:compression-level=3,zip:threads=1", nullptr, 0, 0, 0, "8 MiB ZIP zstd write"),
        WRead ("zip_zstd_read_8m",     "compression", "Compressed Formats", "zip_zstd_8m.zip",       2, 2, 0, nullptr, 0, 0, 0, "8 MiB ZIP zstd read"),
        WWrite("zip_aes256_write_4m",  "compression", "Compressed Formats", "codec_4m.bundle",       1, 1, "zip",  nullptr, "zip:compression=deflate,zip:compression-level=6,zip:encryption=aes256", BENCH_PASSPHRASE, 0, 0, 0, "4 MiB ZIP deflate + AES-256 write"),
        WRead ("zip_aes256_read_4m",   "compression", "Compressed Formats", "zip_aes256_4m.zip",     1, 2, 0, BENCH_PASSPHRASE, 0, 0, 0, "4 MiB ZIP deflate + AES-256 read"),
        WWrite("7zip_lzma2_write_2m",  "compression", "Compressed Formats", "heavy_codec_2m.bundle", 1, 1, "7zip", nullptr, "7zip:compression=lzma2,7zip:compression-level=6,7zip:threads=1", nullptr, 0, 0, 0, "2 MiB 7zip LZMA2 write"),
        WRead ("7zip_lzma2_read_2m",   "compression", "Compressed Formats", "7zip_lzma2_2m.7z",      1, 2, 0, nullptr, 0, 0, 0, "2 MiB 7zip LZMA2 read"),
        WWrite("7zip_ppmd_write_2m",   "compression", "Compressed Formats", "heavy_codec_2m.bundle", 1, 1, "7zip", nullptr, "7zip:compression=ppmd,7zip:compression-level=6", nullptr, 0, 0, 0, "2 MiB 7zip PPMd7 write"),
        WRead ("7zip_ppmd_read_2m",    "compression", "Compressed Formats", "7zip_ppmd_2m.7z",       1, 2, 0, nullptr, 0, 0, 0, "2 MiB 7zip PPMd7 read"),

        // Scope 3: Core Subsystems
        {"autodetect_open_200",  "subsystems", "Core Subsystems", Kind::Autodetect,  "autodetect_batch.pack",    3, 5, 2, {}, {}, 0, "200 cold format+filter auto-detect opens"},
        {"match_glob_mtime_50k", "subsystems", "Core Subsystems", Kind::Match,       "match_entries_50k.bundle", 1, 5, 2, {}, {}, 0, "50k ArchiveMatch glob+mtime evals"},
        {"linkresolver_tar_50k", "subsystems", "Core Subsystems", Kind::LinkResolve, "link_entries_50k.bundle",  1, 5, 2, {}, {}, 0, "50k LinkResolver (tar strategy)"},
        {"linkresolver_newc_50k","subsystems", "Core Subsystems", Kind::LinkResolve, "link_entries_50k.bundle",  1, 5, 2, {}, {}, 1, "50k LinkResolver (newc deferred)"},

        // Scope 4: Real Disk I/O
        {"disk_read_tree_1500",    "disk", "Disk I/O", Kind::DiskRead,    "disk_tree",          1, 5, 1, {}, {}, 0, "1,500-file ArchiveReadDisk tree walk"},
        {"disk_write_extract_1500","disk", "Disk I/O", Kind::DiskExtract, "disk_tree_1500.tar", 1, 5, 1, {}, {}, 0, "1,500-file ArchiveWriteDisk secure extract"},

        // Scope 5: Multithreaded Scaling (1/4/8T)
        WMt("mt_targz_read_64_1t", "mt_targz_batch.pack", 1, "64x256 KiB tar.gz parallel read (1T)"),
        WMt("mt_targz_read_64_4t", "mt_targz_batch.pack", 4, "64x256 KiB tar.gz parallel read (4T)"),
        WMt("mt_targz_read_64_8t", "mt_targz_batch.pack", 8, "64x256 KiB tar.gz parallel read (8T)"),
        WMt("mt_zip_read_64_1t",   "mt_zip_batch.pack",   1, "64x256 KiB ZIP deflate parallel read (1T)"),
        WMt("mt_zip_read_64_4t",   "mt_zip_batch.pack",   4, "64x256 KiB ZIP deflate parallel read (4T)"),
        WMt("mt_zip_read_64_8t",   "mt_zip_batch.pack",   8, "64x256 KiB ZIP deflate parallel read (8T)"),
    };
    return kWorkloads;
}

struct FixtureStore {
    fs::path root;
    std::map<std::string, OwnedEntryList> bundles;
    std::map<std::string, std::vector<uint8_t>> archives;
    std::map<std::string, OwnedSliceList> packs;

    EntryList bundle(const std::string& name) {
        auto it = bundles.find(name);
        if (it == bundles.end()) it = bundles.emplace(name, read_bundle(root / name)).first;
        return it->second.view();
    }
    ByteSlice archive(const std::string& name) {
        auto it = archives.find(name);
        if (it == archives.end()) it = archives.emplace(name, read_bytes(root / "archives" / name)).first;
        return ByteSlice{it->second.data(), it->second.size()};
    }
    ByteSliceList pack(const std::string& name) {
        auto it = packs.find(name);
        if (it == packs.end()) it = packs.emplace(name, read_pack(root / "archives" / name)).first;
        return it->second.view();
    }
};

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

int generate_canonical_archives(const fs::path& fixtures_dir) {
    const EngineVTable* c_eng = libarchive_c_engine_vtable();
    void* state = c_eng->create();
    FixtureStore store{fixtures_dir, {}, {}, {}};
    fs::path adir = fixtures_dir / "archives";
    fs::create_directories(adir);

    auto emit = [&](const char* filename, const char* bundle_name, WriteSpec spec) {
        c_eng->write_archive(state, store.bundle(bundle_name), &spec, 0, nullptr);
        ByteSlice out = c_eng->last_output(state);
        if (out.len == 0) { std::fprintf(stderr, "0-byte archive for %s\n", filename); std::exit(1); }
        write_bytes(adir / filename, out.data, out.len);
    };

    emit("pax_large_32m.tar",   "large_stream.bundle",     {"pax", nullptr, nullptr, nullptr, 1});
    emit("pax_small_5k.tar",    "small_tree_pax.bundle",   {"pax", nullptr, nullptr, nullptr, 1});
    emit("ustar_small_5k.tar",  "small_tree_ustar.bundle", {"ustar", nullptr, nullptr, nullptr, 1});
    emit("pax_sparse.tar",      "sparse_pax.bundle",       {"pax", nullptr, nullptr, nullptr, 1});
    emit("zip_store_8m.zip",    "codec_8m.bundle",         {"zip", nullptr, "zip:compression=store", nullptr, 0});
    emit("zip64_store_5k.zip",  "small_tree_pax.bundle",   {"zip", nullptr, "zip:compression=store,zip:zip64", nullptr, 0});
    emit("cpio_newc_5k.cpio",   "small_tree_ustar.bundle", {"newc", nullptr, nullptr, nullptr, 1});
    emit("ar_bsd_8m.a",         "ar_flat_8m.bundle",       {"arbsd", nullptr, nullptr, nullptr, 0});
    emit("7zip_store_8m.7z",    "codec_8m.bundle",         {"7zip", nullptr, "7zip:compression=store", nullptr, 0});
    emit("iso9660_4m.iso",      "iso_tree_4m.bundle",      {"iso9660", nullptr, "iso9660:rockridge,iso9660:joliet", nullptr, 0});
    emit("mtree_5k.mtree",      "small_tree_ustar.bundle", {"mtree", nullptr, nullptr, nullptr, 0});
    emit("xar_none_4m.xar",     "xar_tree_4m.bundle",      {"xar", nullptr, "xar:compression=none", nullptr, 0});
    emit("warc_4m.warc",        "warc_4m.bundle",          {"warc", nullptr, nullptr, nullptr, 0});

    emit("targz_8m.tar.gz",       "codec_8m.bundle",       {"pax", "gzip", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit("tarbz2_8m.tar.bz2",     "codec_8m.bundle",       {"pax", "bzip2", "bzip2:compression-level=9", nullptr, 0});
    emit("tarxz_2m.tar.xz",       "heavy_codec_2m.bundle", {"pax", "xz", "xz:compression-level=6,xz:threads=1", nullptr, 0});
    emit("tarzst_8m.tar.zst",     "codec_8m.bundle",       {"pax", "zstd", "zstd:compression-level=3,zstd:threads=1", nullptr, 0});
    emit("tarlz4_8m.tar.lz4",     "codec_8m.bundle",       {"pax", "lz4", "lz4:compression-level=1", nullptr, 0});
    emit("tarZ_8m.tar.Z",         "codec_8m.bundle",       {"pax", "compress", nullptr, nullptr, 0});
    emit("tarb64_8m.tar.b64",     "codec_8m.bundle",       {"pax", "b64encode", nullptr, nullptr, 0});
    emit("targz_b64_8m.tar.gz.b64", "codec_8m.bundle",     {"pax", "gzip,b64encode", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit("zip_deflate_8m.zip",    "codec_8m.bundle",       {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0});
    emit("zip_zstd_8m.zip",       "codec_8m.bundle",       {"zip", nullptr, "zip:compression=zstd,zip:compression-level=3,zip:threads=1", nullptr, 0});
    emit("zip_aes256_4m.zip",     "codec_4m.bundle",       {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6,zip:encryption=aes256", BENCH_PASSPHRASE, 0});
    emit("7zip_lzma2_2m.7z",      "heavy_codec_2m.bundle", {"7zip", nullptr, "7zip:compression=lzma2,7zip:compression-level=6,7zip:threads=1", nullptr, 0});
    emit("7zip_ppmd_2m.7z",       "heavy_codec_2m.bundle", {"7zip", nullptr, "7zip:compression=ppmd,7zip:compression-level=6", nullptr, 0});
    emit("disk_tree_1500.tar",    "disk_tree_1500.bundle", {"pax", nullptr, nullptr, nullptr, 1});

    // Autodetect batch: 200 mini archives (50 each of pax, tar.gz, zip, cpio)
    EntryList ustar = store.bundle("small_tree_ustar.bundle");
    EntrySpec mini[2];
    size_t found = 0;
    for (size_t i = 0; i < ustar.count && found < 2; ++i) {
        if (ustar.items[i].filetype == 0100000U && !ustar.items[i].is_hardlink) mini[found++] = ustar.items[i];
    }
    WriteSpec protos[4] = {
        {"pax", nullptr, nullptr, nullptr, 1},
        {"pax", "gzip", "gzip:!timestamp", nullptr, 1},
        {"zip", nullptr, nullptr, nullptr, 0},
        {"newc", nullptr, nullptr, nullptr, 1},
    };
    std::vector<uint8_t> proto_bytes[4];
    for (int k = 0; k < 4; ++k) {
        c_eng->write_archive(state, EntryList{mini, found}, &protos[k], 0, nullptr);
        ByteSlice o = c_eng->last_output(state);
        proto_bytes[k].assign(o.data, o.data + o.len);
    }
    std::vector<std::vector<uint8_t>> auto_items;
    auto_items.reserve(200);
    for (int i = 0; i < 200; ++i) auto_items.push_back(proto_bytes[i % 4]);
    write_pack(adir / "autodetect_batch.pack", auto_items);

    // Multithreaded batches: 64 x 256 KiB tar.gz and zip deflate
    auto emit_pack = [&](const char* fname, WriteSpec spec) {
        c_eng->write_archive(state, store.bundle("mt_item_256k.bundle"), &spec, 0, nullptr);
        ByteSlice o = c_eng->last_output(state);
        std::vector<uint8_t> item(o.data, o.data + o.len);
        write_pack(adir / fname, std::vector<std::vector<uint8_t>>(64, item));
    };
    emit_pack("mt_targz_batch.pack", {"pax", "gzip", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit_pack("mt_zip_batch.pack",   {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0});

    c_eng->destroy(state);
    std::fprintf(stderr, "[gen] Generated all canonical read archive fixtures in %s\n", adir.c_str());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string engine_name = "c", fixtures_dir, filter, scratch_root;
    bool smoke = false, gen_archives = false, print_version = false;
    int override_samples = -1, override_warmup = -1;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) { std::fprintf(stderr, "Missing value for %s\n", flag); std::exit(2); }
            return argv[++i];
        };
        if (a == "--engine") engine_name = next_val("--engine");
        else if (a == "--fixtures") fixtures_dir = next_val("--fixtures");
        else if (a == "--filter") filter = next_val("--filter");
        else if (a == "--scratch-dir") scratch_root = next_val("--scratch-dir");
        else if (a == "--smoke") smoke = true;
        else if (a == "--generate-archives") gen_archives = true;
        else if (a == "--print-version") print_version = true;
        else if (a == "--samples") override_samples = std::atoi(next_val("--samples").c_str());
        else if (a == "--warmup") override_warmup = std::atoi(next_val("--warmup").c_str());
        else { std::fprintf(stderr, "Unknown argument: %s\n", a.c_str()); return 2; }
    }

    const EngineVTable* eng = (engine_name == "c") ? libarchive_c_engine_vtable()
                            : (engine_name == "rust") ? libarchive_rust_engine_vtable()
                            : nullptr;
    if (!eng) { std::fprintf(stderr, "Unknown engine '%s'\n", engine_name.c_str()); return 2; }

    if (print_version) {
        std::cout << "{\"engine\":\"" << engine_name << "\",\"version\":\"" << json_escape(eng->version())
                  << "\",\"details\":\"" << json_escape(eng->version_details()) << "\"}\n";
        return 0;
    }
    if (fixtures_dir.empty()) { std::fprintf(stderr, "Missing --fixtures <dir>\n"); return 2; }
    if (gen_archives) return generate_canonical_archives(fs::path(fixtures_dir));

    FixtureStore store{fs::path(fixtures_dir), {}, {}, {}};
    void* state = eng->create();
    const EngineVTable* verifier_eng = libarchive_c_engine_vtable();
    void* verifier_state = (engine_name == "c") ? state : verifier_eng->create();
    if (scratch_root.empty()) scratch_root = (fs::path(fixtures_dir).parent_path() / "scratch").string();
    fs::create_directories(scratch_root);

    std::cout << "{\n  \"engine\": \"" << engine_name << "\",\n"
              << "  \"version\": \"" << json_escape(eng->version()) << "\",\n"
              << "  \"version_details\": \"" << json_escape(eng->version_details()) << "\",\n"
              << "  \"benchmarks\": [\n";

    bool first_record = true;
    for (const auto& w : workload_registry()) {
        if (!filter.empty() && std::string(w.name).find(filter) == std::string::npos) continue;

        int iters = smoke ? 1 : w.iters;
        int warmup = (override_warmup >= 0) ? override_warmup : (smoke ? 1 : w.default_warmup);
        int samples = (override_samples >= 0) ? override_samples : (smoke ? 1 : w.default_samples);
        std::vector<double> sample_ms;
        sample_ms.reserve(static_cast<size_t>(samples));
        EngineChecksum chk{};
        uint64_t sink = 0;

        if (w.kind != Kind::MtRead) {
            void* match_prep = (w.kind == Kind::Match) ? eng->match_prepare(store.bundle(w.input_file)) : nullptr;
            std::string disk_dir = (w.kind == Kind::DiskRead) ? (store.root / w.input_file).string() : std::string();

            auto run_one = [&](bool verify, EngineChecksum* out_chk) -> double {
                fs::path ext_dir;
                if (w.kind == Kind::DiskExtract) {
                    ext_dir = fs::path(scratch_root) / (std::string("ext_") + engine_name);
                    std::error_code ec;
                    fs::remove_all(ext_dir, ec);
                    fs::create_directories(ext_dir);
                }
                auto t0 = Clock::now();
                for (int it = 0; it < iters; ++it) {
                    int v = (verify && it == 0) ? 1 : 0;
                    EngineChecksum tmp{};
                    switch (w.kind) {
                        case Kind::Read:
                            sink ^= eng->read_archive(state, store.archive(w.input_file), &w.rspec, v, &tmp); break;
                        case Kind::Write:
                            sink ^= eng->write_archive(state, store.bundle(w.input_file), &w.wspec, v, &tmp); break;
                        case Kind::Autodetect:
                            sink ^= eng->autodetect_batch(state, store.pack(w.input_file), v, &tmp); break;
                        case Kind::Match:
                            sink ^= eng->match_run(match_prep, kMatchExcludes, 10, kMatchIncludes, 10, MATCH_CUTOFF_MTIME, v, &tmp); break;
                        case Kind::LinkResolve:
                            sink ^= eng->linkresolve(state, store.bundle(w.input_file), w.sub_arg, v, &tmp); break;
                        case Kind::DiskRead:
                            sink ^= eng->disk_read(state, disk_dir.c_str(), v, &tmp); break;
                        case Kind::DiskExtract:
                            sink ^= eng->disk_extract(state, store.archive(w.input_file), ext_dir.c_str(), v, &tmp); break;
                        case Kind::MtRead: break;
                    }
                    if (v && out_chk) *out_chk = tmp;
                }
                auto t1 = Clock::now();
                if (w.kind == Kind::DiskExtract) { std::error_code ec; fs::remove_all(ext_dir, ec); }
                return std::chrono::duration<double, std::milli>(t1 - t0).count() / static_cast<double>(iters);
            };

            for (int u = 0; u < warmup; ++u) (void)run_one(false, nullptr);
            for (int s = 0; s < samples; ++s) sample_ms.push_back(run_one(false, nullptr));
            (void)run_one(true, &chk);
            if (match_prep) eng->match_destroy(match_prep);

            if (w.kind == Kind::Write) {
                ByteSlice produced = eng->last_output(state);
                EngineChecksum wire_chk{};
                verifier_eng->read_archive(verifier_state, produced, &w.rspec, 1, &wire_chk);
                chk.entry_count = wire_chk.entry_count;
                chk.logical_bytes = wire_chk.logical_bytes;
                chk.digest_u64 = wire_chk.digest_u64;
                chk.output_bytes = static_cast<int64_t>(produced.len);
            }
        } else {
            ByteSliceList batch = store.pack(w.input_file);
            const int nthreads = w.sub_arg;
            const int total_rounds = warmup + samples + 1;
            ReusableBarrier start_bar(static_cast<size_t>(nthreads + 1));
            ReusableBarrier end_bar(static_cast<size_t>(nthreads + 1));
            std::atomic<size_t> next_item{0};
            std::atomic<int> cur_verify{0};
            std::vector<EngineChecksum> item_chks(batch.count);
            std::atomic<uint64_t> mt_sink{0};

            std::vector<std::thread> threads;
            threads.reserve(static_cast<size_t>(nthreads));
            for (int t = 0; t < nthreads; ++t) {
                threads.emplace_back([&]() {
                    uint64_t local_sink = 0;
                    for (int r = 0; r < total_rounds; ++r) {
                        start_bar.wait();
                        int do_verify = cur_verify.load(std::memory_order_relaxed);
                        while (true) {
                            size_t idx = next_item.fetch_add(1, std::memory_order_relaxed);
                            if (idx >= batch.count) break;
                            EngineChecksum tmp{};
                            local_sink ^= eng->read_archive(state, batch.items[idx], &w.rspec, do_verify, &tmp);
                            if (do_verify) item_chks[idx] = tmp;
                        }
                        end_bar.wait();
                    }
                    mt_sink.fetch_xor(local_sink, std::memory_order_relaxed);
                });
            }
            for (int r = 0; r < total_rounds; ++r) {
                bool is_verify = (r == total_rounds - 1);
                next_item.store(0, std::memory_order_relaxed);
                cur_verify.store(is_verify ? 1 : 0, std::memory_order_relaxed);
                auto t0 = Clock::now();
                start_bar.wait();
                end_bar.wait();
                auto t1 = Clock::now();
                if (r >= warmup && !is_verify) {
                    sample_ms.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
                }
            }
            for (auto& th : threads) th.join();
            sink ^= mt_sink.load();

            uint64_t fold = bench_fnv1a_init();
            for (size_t i = 0; i < batch.count; ++i) {
                chk.entry_count += item_chks[i].entry_count;
                chk.logical_bytes += item_chks[i].logical_bytes;
                fold = bench_fnv1a_u64(fold, item_chks[i].digest_u64);
            }
            chk.digest_u64 = fold;
        }

        do_not_optimize(sink);
        if (!first_record) std::cout << ",\n";
        first_record = false;
        std::cout << "    {\"name\":\"" << w.name << "\",\"scope\":\"" << w.scope
                  << "\",\"category\":\"" << w.category << "\",\"meta\":\"" << json_escape(w.meta)
                  << "\",\"is_write\":" << (w.kind == Kind::Write ? "true" : "false")
                  << ",\"iters\":" << iters << ",\"entry_count\":" << chk.entry_count
                  << ",\"logical_bytes\":" << chk.logical_bytes << ",\"output_bytes\":" << chk.output_bytes
                  << ",\"digest_u64\":" << chk.digest_u64 << ",\"samples_ms\":[";
        std::cout << std::fixed << std::setprecision(4);
        for (size_t i = 0; i < sample_ms.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << sample_ms[i];
        }
        std::cout << "]}";
    }

    std::cout << "\n  ]\n}\n";
    if (verifier_state != state) verifier_eng->destroy(verifier_state);
    eng->destroy(state);
    return 0;
}
