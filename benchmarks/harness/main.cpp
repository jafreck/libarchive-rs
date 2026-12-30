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
#include <mutex>
#include <sstream>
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

std::vector<uint8_t> read_bytes(const fs::path& path, bool required = true) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        if (!required) return {};
        std::fprintf(stderr, "Failed to open fixture: %s\n", path.c_str());
        std::exit(1);
    }
    std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0 && !f.read(reinterpret_cast<char*>(buf.data()), sz)) {
        std::fprintf(stderr, "Failed to read fixture: %s\n", path.c_str());
        std::exit(1);
    }
    return buf;
}

void write_bytes(const fs::path& path, const uint8_t* data, size_t len) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        std::fprintf(stderr, "Failed to create fixture: %s\n", path.c_str());
        std::exit(1);
    }
    if (len > 0) {
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    }
    if (!f) {
        std::fprintf(stderr, "Failed to write fixture: %s\n", path.c_str());
        std::exit(1);
    }
}

struct OwnedEntryList {
    std::vector<uint8_t> raw;
    std::vector<SparseRange> sparse_pool;
    std::vector<XattrSpec> xattr_pool;
    std::vector<EntrySpec> specs;

    EntryList view() const { return EntryList{specs.data(), specs.size()}; }
};

template <typename T>
T read_le(const uint8_t* p) {
    T v{};
    std::memcpy(&v, p, sizeof(T));
    return v;
}

OwnedEntryList read_bundle(const fs::path& path) {
    OwnedEntryList out;
    out.raw = read_bytes(path);
    const uint8_t* base = out.raw.data();
    const size_t total = out.raw.size();
    size_t off = 0;
    auto need = [&](size_t n) {
        if (off + n > total) {
            std::fprintf(stderr, "Truncated bundle: %s\n", path.c_str());
            std::exit(1);
        }
    };

    need(8);
    uint64_t count = read_le<uint64_t>(base + off);
    off += 8;

    // Two passes: first collect offsets so pool reallocations never invalidate pointers.
    struct TempEntry {
        EntrySpec spec;
        size_t sparse_idx;
        size_t xattr_idx;
    };
    std::vector<TempEntry> temp;
    temp.reserve(count);

    for (uint64_t i = 0; i < count; ++i) {
        need(4 + 4 + 4 + 4 + 8 + 4 + 4 + 8 + 8 + 1 + 7 + 8 + 4 + 4 + 8);
        uint32_t path_len = read_le<uint32_t>(base + off); off += 4;
        uint32_t link_len = read_le<uint32_t>(base + off); off += 4;
        uint32_t filetype = read_le<uint32_t>(base + off); off += 4;
        uint32_t perm = read_le<uint32_t>(base + off); off += 4;
        int64_t mtime_sec = read_le<int64_t>(base + off); off += 8;
        uint32_t mtime_nsec = read_le<uint32_t>(base + off); off += 4;
        uint32_t nlink = read_le<uint32_t>(base + off); off += 4;
        uint64_t ino = read_le<uint64_t>(base + off); off += 8;
        uint64_t dev = read_le<uint64_t>(base + off); off += 8;
        uint8_t is_hardlink = base[off]; off += 8;  // 1 byte + 7 reserved
        uint64_t logical_size = read_le<uint64_t>(base + off); off += 8;
        uint32_t sparse_count = read_le<uint32_t>(base + off); off += 4;
        uint32_t xattr_count = read_le<uint32_t>(base + off); off += 4;
        uint64_t payload_len = read_le<uint64_t>(base + off); off += 8;

        need(path_len + link_len);
        ByteSlice path_s{base + off, path_len}; off += path_len;
        ByteSlice link_s{base + off, link_len}; off += link_len;

        size_t sp_idx = out.sparse_pool.size();
        need(static_cast<size_t>(sparse_count) * 16);
        for (uint32_t s = 0; s < sparse_count; ++s) {
            int64_t so = read_le<int64_t>(base + off); off += 8;
            int64_t sl = read_le<int64_t>(base + off); off += 8;
            out.sparse_pool.push_back(SparseRange{so, sl});
        }

        size_t xa_idx = out.xattr_pool.size();
        for (uint32_t x = 0; x < xattr_count; ++x) {
            need(8);
            uint32_t kl = read_le<uint32_t>(base + off); off += 4;
            uint32_t vl = read_le<uint32_t>(base + off); off += 4;
            need(kl + vl);
            ByteSlice ks{base + off, kl}; off += kl;
            ByteSlice vs{base + off, vl}; off += vl;
            out.xattr_pool.push_back(XattrSpec{ks, vs});
        }

        need(payload_len);
        ByteSlice pay_s{base + off, static_cast<size_t>(payload_len)}; off += payload_len;

        EntrySpec spec{};
        spec.path = path_s;
        spec.link = link_s;
        spec.filetype = filetype;
        spec.perm = perm;
        spec.mtime_sec = mtime_sec;
        spec.mtime_nsec = mtime_nsec;
        spec.nlink = nlink;
        spec.ino = ino;
        spec.dev = dev;
        spec.is_hardlink = is_hardlink;
        spec.logical_size = logical_size;
        spec.sparse = nullptr;
        spec.sparse_count = sparse_count;
        spec.xattrs = nullptr;
        spec.xattr_count = xattr_count;
        spec.payload = pay_s;

        temp.push_back(TempEntry{spec, sp_idx, xa_idx});
    }

    out.specs.reserve(temp.size());
    for (auto& t : temp) {
        if (t.spec.sparse_count > 0) t.spec.sparse = out.sparse_pool.data() + t.sparse_idx;
        if (t.spec.xattr_count > 0) t.spec.xattrs = out.xattr_pool.data() + t.xattr_idx;
        out.specs.push_back(t.spec);
    }
    return out;
}

struct OwnedSliceList {
    std::vector<uint8_t> raw;
    std::vector<ByteSlice> slices;

    ByteSliceList view() const { return ByteSliceList{slices.data(), slices.size()}; }
};

OwnedSliceList read_pack(const fs::path& path, bool required = true) {
    OwnedSliceList out;
    out.raw = read_bytes(path, required);
    if (out.raw.empty()) return out;
    const uint8_t* base = out.raw.data();
    const size_t total = out.raw.size();
    if (total < 8) {
        std::fprintf(stderr, "Corrupt pack: %s\n", path.c_str());
        std::exit(1);
    }
    size_t off = 0;
    uint64_t count = read_le<uint64_t>(base + off); off += 8;
    out.slices.reserve(count);
    for (uint64_t i = 0; i < count; ++i) {
        if (off + 8 > total) {
            std::fprintf(stderr, "Truncated pack header: %s\n", path.c_str());
            std::exit(1);
        }
        uint64_t len = read_le<uint64_t>(base + off); off += 8;
        if (off + len > total) {
            std::fprintf(stderr, "Truncated pack item: %s\n", path.c_str());
            std::exit(1);
        }
        out.slices.push_back(ByteSlice{base + off, static_cast<size_t>(len)});
        off += len;
    }
    return out;
}

void write_pack(const fs::path& path, const std::vector<std::vector<uint8_t>>& items) {
    std::vector<uint8_t> buf;
    auto push_u64 = [&](uint64_t v) {
        uint8_t b[8];
        std::memcpy(b, &v, 8);
        buf.insert(buf.end(), b, b + 8);
    };
    push_u64(items.size());
    for (const auto& it : items) {
        push_u64(it.size());
        buf.insert(buf.end(), it.begin(), it.end());
    }
    write_bytes(path, buf.data(), buf.size());
}

inline ByteSlice as_slice(const std::vector<uint8_t>& v) { return ByteSlice{v.data(), v.size()}; }

struct OwnedFixtures {
    OwnedEntryList large_stream;
    OwnedEntryList small_tree_pax;
    OwnedEntryList small_tree_ustar;
    OwnedEntryList sparse_pax;
    OwnedEntryList codec_8m;
    OwnedEntryList codec_4m;
    OwnedEntryList heavy_codec_2m;
    OwnedEntryList ar_flat_8m;
    OwnedEntryList iso_tree_4m;
    OwnedEntryList xar_tree_4m;
    OwnedEntryList warc_4m;
    OwnedEntryList match_entries_50k;
    OwnedEntryList link_entries_50k;
    OwnedEntryList disk_tree_1500;
    OwnedEntryList mt_item_256k;

    std::vector<uint8_t> arch_pax_large_32m;
    std::vector<uint8_t> arch_pax_small_5k;
    std::vector<uint8_t> arch_ustar_small_5k;
    std::vector<uint8_t> arch_pax_sparse;
    std::vector<uint8_t> arch_zip_store_8m;
    std::vector<uint8_t> arch_zip64_store_5k;
    std::vector<uint8_t> arch_cpio_newc_5k;
    std::vector<uint8_t> arch_ar_bsd_8m;
    std::vector<uint8_t> arch_7zip_store_8m;
    std::vector<uint8_t> arch_iso9660_4m;
    std::vector<uint8_t> arch_mtree_5k;
    std::vector<uint8_t> arch_xar_none_4m;
    std::vector<uint8_t> arch_warc_4m;

    std::vector<uint8_t> arch_targz_8m;
    std::vector<uint8_t> arch_tarbz2_8m;
    std::vector<uint8_t> arch_tarxz_2m;
    std::vector<uint8_t> arch_tarzst_8m;
    std::vector<uint8_t> arch_tarlz4_8m;
    std::vector<uint8_t> arch_tarZ_8m;
    std::vector<uint8_t> arch_tarb64_8m;
    std::vector<uint8_t> arch_targz_b64_8m;
    std::vector<uint8_t> arch_zip_deflate_8m;
    std::vector<uint8_t> arch_zip_zstd_8m;
    std::vector<uint8_t> arch_zip_aes256_4m;
    std::vector<uint8_t> arch_7zip_lzma2_2m;
    std::vector<uint8_t> arch_7zip_ppmd_2m;

    std::vector<uint8_t> arch_disk_tree_tar;
    std::string disk_tree_dir;
    OwnedSliceList autodetect_batch;
    OwnedSliceList mt_targz_batch;
    OwnedSliceList mt_zip_batch;

    FixturePack pack() const {
        return FixturePack{
            large_stream.view(),
            small_tree_pax.view(),
            small_tree_ustar.view(),
            sparse_pax.view(),
            codec_8m.view(),
            codec_4m.view(),
            heavy_codec_2m.view(),
            ar_flat_8m.view(),
            iso_tree_4m.view(),
            xar_tree_4m.view(),
            warc_4m.view(),
            match_entries_50k.view(),
            link_entries_50k.view(),
            disk_tree_1500.view(),
            mt_item_256k.view(),

            as_slice(arch_pax_large_32m),
            as_slice(arch_pax_small_5k),
            as_slice(arch_ustar_small_5k),
            as_slice(arch_pax_sparse),
            as_slice(arch_zip_store_8m),
            as_slice(arch_zip64_store_5k),
            as_slice(arch_cpio_newc_5k),
            as_slice(arch_ar_bsd_8m),
            as_slice(arch_7zip_store_8m),
            as_slice(arch_iso9660_4m),
            as_slice(arch_mtree_5k),
            as_slice(arch_xar_none_4m),
            as_slice(arch_warc_4m),

            as_slice(arch_targz_8m),
            as_slice(arch_tarbz2_8m),
            as_slice(arch_tarxz_2m),
            as_slice(arch_tarzst_8m),
            as_slice(arch_tarlz4_8m),
            as_slice(arch_tarZ_8m),
            as_slice(arch_tarb64_8m),
            as_slice(arch_targz_b64_8m),
            as_slice(arch_zip_deflate_8m),
            as_slice(arch_zip_zstd_8m),
            as_slice(arch_zip_aes256_4m),
            as_slice(arch_7zip_lzma2_2m),
            as_slice(arch_7zip_ppmd_2m),

            as_slice(arch_disk_tree_tar),
            disk_tree_dir.c_str(),
            autodetect_batch.view(),
            mt_targz_batch.view(),
            mt_zip_batch.view(),
        };
    }
};

OwnedFixtures load_bundles_only(const fs::path& dir) {
    OwnedFixtures f;
    f.large_stream = read_bundle(dir / "large_stream.bundle");
    f.small_tree_pax = read_bundle(dir / "small_tree_pax.bundle");
    f.small_tree_ustar = read_bundle(dir / "small_tree_ustar.bundle");
    f.sparse_pax = read_bundle(dir / "sparse_pax.bundle");
    f.codec_8m = read_bundle(dir / "codec_8m.bundle");
    f.codec_4m = read_bundle(dir / "codec_4m.bundle");
    f.heavy_codec_2m = read_bundle(dir / "heavy_codec_2m.bundle");
    f.ar_flat_8m = read_bundle(dir / "ar_flat_8m.bundle");
    f.iso_tree_4m = read_bundle(dir / "iso_tree_4m.bundle");
    f.xar_tree_4m = read_bundle(dir / "xar_tree_4m.bundle");
    f.warc_4m = read_bundle(dir / "warc_4m.bundle");
    f.match_entries_50k = read_bundle(dir / "match_entries_50k.bundle");
    f.link_entries_50k = read_bundle(dir / "link_entries_50k.bundle");
    f.disk_tree_1500 = read_bundle(dir / "disk_tree_1500.bundle");
    f.mt_item_256k = read_bundle(dir / "mt_item_256k.bundle");
    f.disk_tree_dir = (dir / "disk_tree").string();
    return f;
}

OwnedFixtures load_all_fixtures(const fs::path& dir) {
    OwnedFixtures f = load_bundles_only(dir);
    fs::path adir = dir / "archives";
    f.arch_pax_large_32m = read_bytes(adir / "pax_large_32m.tar");
    f.arch_pax_small_5k = read_bytes(adir / "pax_small_5k.tar");
    f.arch_ustar_small_5k = read_bytes(adir / "ustar_small_5k.tar");
    f.arch_pax_sparse = read_bytes(adir / "pax_sparse.tar");
    f.arch_zip_store_8m = read_bytes(adir / "zip_store_8m.zip");
    f.arch_zip64_store_5k = read_bytes(adir / "zip64_store_5k.zip");
    f.arch_cpio_newc_5k = read_bytes(adir / "cpio_newc_5k.cpio");
    f.arch_ar_bsd_8m = read_bytes(adir / "ar_bsd_8m.a");
    f.arch_7zip_store_8m = read_bytes(adir / "7zip_store_8m.7z");
    f.arch_iso9660_4m = read_bytes(adir / "iso9660_4m.iso");
    f.arch_mtree_5k = read_bytes(adir / "mtree_5k.mtree");
    f.arch_xar_none_4m = read_bytes(adir / "xar_none_4m.xar");
    f.arch_warc_4m = read_bytes(adir / "warc_4m.warc");

    f.arch_targz_8m = read_bytes(adir / "targz_8m.tar.gz");
    f.arch_tarbz2_8m = read_bytes(adir / "tarbz2_8m.tar.bz2");
    f.arch_tarxz_2m = read_bytes(adir / "tarxz_2m.tar.xz");
    f.arch_tarzst_8m = read_bytes(adir / "tarzst_8m.tar.zst");
    f.arch_tarlz4_8m = read_bytes(adir / "tarlz4_8m.tar.lz4");
    f.arch_tarZ_8m = read_bytes(adir / "tarZ_8m.tar.Z");
    f.arch_tarb64_8m = read_bytes(adir / "tarb64_8m.tar.b64");
    f.arch_targz_b64_8m = read_bytes(adir / "targz_b64_8m.tar.gz.b64");
    f.arch_zip_deflate_8m = read_bytes(adir / "zip_deflate_8m.zip");
    f.arch_zip_zstd_8m = read_bytes(adir / "zip_zstd_8m.zip");
    f.arch_zip_aes256_4m = read_bytes(adir / "zip_aes256_4m.zip");
    f.arch_7zip_lzma2_2m = read_bytes(adir / "7zip_lzma2_2m.7z");
    f.arch_7zip_ppmd_2m = read_bytes(adir / "7zip_ppmd_2m.7z");

    f.arch_disk_tree_tar = read_bytes(adir / "disk_tree_1500.tar");
    f.autodetect_batch = read_pack(adir / "autodetect_batch.pack");
    f.mt_targz_batch = read_pack(adir / "mt_targz_batch.pack");
    f.mt_zip_batch = read_pack(adir / "mt_zip_batch.pack");
    return f;
}

// Reusable barrier for deterministic multi-round multithreaded timing.
class ReusableBarrier {
public:
    explicit ReusableBarrier(size_t count) : threshold_(count), remaining_(count), gen_(0) {}

    void wait() {
        std::unique_lock<std::mutex> lock(mu_);
        size_t g = gen_;
        if (--remaining_ == 0) {
            gen_++;
            remaining_ = threshold_;
            cv_.notify_all();
        } else {
            cv_.wait(lock, [&] { return g != gen_; });
        }
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    size_t threshold_;
    size_t remaining_;
    size_t gen_;
};

struct WorkloadDef {
    const char* name;
    const char* scope;
    const char* category;
    OpId op;  // unused if mt_kind >= 0
    int iters;
    int default_samples;
    int default_warmup;
    int compression_level;
    int mode;
    bool is_write;
    bool is_mtree;
    bool is_sparse;
    bool is_disk_extract;
    bool use_passphrase;
    int mt_kind;      // -1 = single-threaded, 0 = mt_targz, 1 = mt_zip
    int mt_threads;
    const char* meta;
};

static const std::vector<WorkloadDef>& workload_registry() {
    static const std::vector<WorkloadDef> kWorkloads = {
        // ==================== Scope 1: Container & Archive Engine ====================
        // Category: TAR Family
        {"tar_pax_write_large_32m", "container", "TAR Family", OP_TAR_PAX_WRITE_LARGE_32M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "32 MiB (8x4 MiB) PAX write"},
        {"tar_pax_read_large_32m", "container", "TAR Family", OP_TAR_PAX_READ_LARGE_32M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "32 MiB PAX read_data_block"},
        {"tar_pax_write_small_5k", "container", "TAR Family", OP_TAR_PAX_WRITE_SMALL_5K, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "5,000-entry nested tree PAX write"},
        {"tar_pax_read_small_5k", "container", "TAR Family", OP_TAR_PAX_READ_SMALL_5K, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "5,000-entry nested tree PAX read"},
        {"tar_pax_skip_small_5k", "container", "TAR Family", OP_TAR_PAX_SKIP_SMALL_5K, 3, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "5,000-entry header-only skip"},
        {"tar_ustar_write_5k", "container", "TAR Family", OP_TAR_USTAR_WRITE_5K, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "5,000-entry USTAR write"},
        {"tar_ustar_read_5k", "container", "TAR Family", OP_TAR_USTAR_READ_5K, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "5,000-entry USTAR read"},
        {"tar_pax_sparse_write", "container", "TAR Family", OP_TAR_PAX_SPARSE_WRITE, 2, 5, 2, 0, 0, true, false, true, false, false, -1, 1, "32 MiB logical GNU sparse 1.0 write"},
        {"tar_pax_sparse_read", "container", "TAR Family", OP_TAR_PAX_SPARSE_READ, 4, 5, 2, 0, 0, false, false, true, false, false, -1, 1, "32 MiB logical GNU sparse 1.0 read"},

        // Category: ZIP Uncompressed
        {"zip_store_write_8m", "container", "ZIP Uncompressed", OP_ZIP_STORE_WRITE_8M, 2, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "8 MiB ZIP store write"},
        {"zip_store_read_stream_8m", "container", "ZIP Uncompressed", OP_ZIP_STORE_READ_STREAM_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB ZIP store streamable read"},
        {"zip_store_read_seek_8m", "container", "ZIP Uncompressed", OP_ZIP_STORE_READ_SEEK_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB ZIP store seekable read"},
        {"zip64_store_read_small_5k", "container", "ZIP Uncompressed", OP_ZIP64_STORE_READ_SMALL_5K, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "5,000-entry ZIP64 store read"},

        // Category: Other Containers
        {"cpio_newc_write_5k", "container", "Other Containers", OP_CPIO_NEWC_WRITE_5K, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "5,000-entry CPIO newc write"},
        {"cpio_newc_read_5k", "container", "Other Containers", OP_CPIO_NEWC_READ_5K, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "5,000-entry CPIO newc read"},
        {"ar_bsd_write_8m", "container", "Other Containers", OP_AR_BSD_WRITE_8M, 2, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "500-member (8 MiB) BSD ar write"},
        {"ar_bsd_read_8m", "container", "Other Containers", OP_AR_BSD_READ_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "500-member (8 MiB) BSD ar read"},
        {"7zip_store_write_8m", "container", "Other Containers", OP_7ZIP_STORE_WRITE_8M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "8 MiB 7zip store write"},
        {"7zip_store_read_8m", "container", "Other Containers", OP_7ZIP_STORE_READ_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB 7zip store read"},
        {"iso9660_write_4m", "container", "Other Containers", OP_ISO9660_WRITE_4M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "500-file (4 MiB) ISO9660 write"},
        {"iso9660_read_4m", "container", "Other Containers", OP_ISO9660_READ_4M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "500-file (4 MiB) ISO9660 read"},
        {"mtree_write_5k", "container", "Other Containers", OP_MTREE_WRITE_5K, 2, 5, 2, 0, 0, true, true, false, false, false, -1, 1, "5,000-entry mtree manifest write"},
        {"mtree_read_5k", "container", "Other Containers", OP_MTREE_READ_5K, 2, 5, 2, 0, 0, false, true, false, false, false, -1, 1, "5,000-entry mtree manifest read"},
        {"xar_none_write_4m", "container", "Other Containers", OP_XAR_NONE_WRITE_4M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "4 MiB XAR (compression=none) write"},
        {"xar_none_read_4m", "container", "Other Containers", OP_XAR_NONE_READ_4M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "4 MiB XAR (compression=none) read"},
        {"warc_write_4m", "container", "Other Containers", OP_WARC_WRITE_4M, 2, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "400-record (4 MiB) WARC write"},
        {"warc_read_4m", "container", "Other Containers", OP_WARC_READ_4M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "400-record (4 MiB) WARC read"},

        // ==================== Scope 2: Compression Filters & Compressed Formats ====================
        // Category: Compressed TAR Read (bit-identical C-generated inputs)
        {"targz_read_8m", "compression", "Compressed TAR Read", OP_TARGZ_READ_8M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.gz decompress"},
        {"tarbz2_read_8m", "compression", "Compressed TAR Read", OP_TARBZ2_READ_8M, 1, 5, 1, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.bz2 decompress"},
        {"tarxz_read_2m", "compression", "Compressed TAR Read", OP_TARXZ_READ_2M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "2 MiB tar.xz decompress"},
        {"tarzst_read_8m", "compression", "Compressed TAR Read", OP_TARZST_READ_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.zst decompress"},
        {"tarlz4_read_8m", "compression", "Compressed TAR Read", OP_TARLZ4_READ_8M, 4, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.lz4 decompress"},
        {"tarZ_read_8m", "compression", "Compressed TAR Read", OP_TARZ_READ_8M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.Z (LZW) decompress"},
        {"tarb64_read_8m", "compression", "Compressed TAR Read", OP_TARB64_READ_8M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB tar.b64 decode"},
        {"targz_b64_read_8m", "compression", "Compressed TAR Read", OP_TARGZ_B64_READ_8M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB stacked tar.gz.b64 read"},

        // Category: Compressed TAR Write (ratio + throughput reported)
        {"targz_write_l1_8m", "compression", "Compressed TAR Write", OP_TARGZ_WRITE_L1_8M, 1, 5, 2, 1, 0, true, false, false, false, false, -1, 1, "8 MiB tar.gz write (level 1)"},
        {"targz_write_l6_8m", "compression", "Compressed TAR Write", OP_TARGZ_WRITE_L6_8M, 1, 5, 1, 6, 0, true, false, false, false, false, -1, 1, "8 MiB tar.gz write (level 6)"},
        {"tarbz2_write_l9_8m", "compression", "Compressed TAR Write", OP_TARBZ2_WRITE_L9_8M, 1, 5, 1, 9, 0, true, false, false, false, false, -1, 1, "8 MiB tar.bz2 write (level 9)"},
        {"tarxz_write_l1_2m", "compression", "Compressed TAR Write", OP_TARXZ_WRITE_L1_2M, 1, 5, 1, 1, 0, true, false, false, false, false, -1, 1, "2 MiB tar.xz write (level 1, 1T)"},
        {"tarxz_write_l6_2m", "compression", "Compressed TAR Write", OP_TARXZ_WRITE_L6_2M, 1, 5, 1, 6, 0, true, false, false, false, false, -1, 1, "2 MiB tar.xz write (level 6, 1T)"},
        {"tarzst_write_l1_8m", "compression", "Compressed TAR Write", OP_TARZST_WRITE_L1_8M, 1, 5, 2, 1, 0, true, false, false, false, false, -1, 1, "8 MiB tar.zst write (level 1, 1T)"},
        {"tarzst_write_l3_8m", "compression", "Compressed TAR Write", OP_TARZST_WRITE_L3_8M, 1, 5, 2, 3, 0, true, false, false, false, false, -1, 1, "8 MiB tar.zst write (level 3, 1T)"},
        {"tarlz4_write_8m", "compression", "Compressed TAR Write", OP_TARLZ4_WRITE_8M, 2, 5, 2, 1, 0, true, false, false, false, false, -1, 1, "8 MiB tar.lz4 write (level 1)"},
        {"tarZ_write_8m", "compression", "Compressed TAR Write", OP_TARZ_WRITE_8M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "8 MiB tar.Z (LZW) write"},
        {"tarb64_write_8m", "compression", "Compressed TAR Write", OP_TARB64_WRITE_8M, 1, 5, 2, 0, 0, true, false, false, false, false, -1, 1, "8 MiB tar.b64 encode"},

        // Category: Compressed & Encrypted Formats
        {"zip_deflate_write_8m", "compression", "Compressed Formats", OP_ZIP_DEFLATE_WRITE_8M, 1, 5, 1, 6, 0, true, false, false, false, false, -1, 1, "8 MiB ZIP deflate write"},
        {"zip_deflate_read_8m", "compression", "Compressed Formats", OP_ZIP_DEFLATE_READ_8M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB ZIP deflate read"},
        {"zip_zstd_write_8m", "compression", "Compressed Formats", OP_ZIP_ZSTD_WRITE_8M, 1, 5, 2, 3, 0, true, false, false, false, false, -1, 1, "8 MiB ZIP zstd write"},
        {"zip_zstd_read_8m", "compression", "Compressed Formats", OP_ZIP_ZSTD_READ_8M, 2, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "8 MiB ZIP zstd read"},
        {"zip_aes256_write_4m", "compression", "Compressed Formats", OP_ZIP_AES256_WRITE_4M, 1, 5, 1, 6, 0, true, false, false, false, true, -1, 1, "4 MiB ZIP deflate + AES-256 write"},
        {"zip_aes256_read_4m", "compression", "Compressed Formats", OP_ZIP_AES256_READ_4M, 1, 5, 2, 0, 0, false, false, false, false, true, -1, 1, "4 MiB ZIP deflate + AES-256 read"},
        {"7zip_lzma2_write_2m", "compression", "Compressed Formats", OP_7ZIP_LZMA2_WRITE_2M, 1, 5, 1, 6, 0, true, false, false, false, false, -1, 1, "2 MiB 7zip LZMA2 write"},
        {"7zip_lzma2_read_2m", "compression", "Compressed Formats", OP_7ZIP_LZMA2_READ_2M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "2 MiB 7zip LZMA2 read"},
        {"7zip_ppmd_write_2m", "compression", "Compressed Formats", OP_7ZIP_PPMD_WRITE_2M, 1, 5, 1, 6, 0, true, false, false, false, false, -1, 1, "2 MiB 7zip PPMd7 write"},
        {"7zip_ppmd_read_2m", "compression", "Compressed Formats", OP_7ZIP_PPMD_READ_2M, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "2 MiB 7zip PPMd7 read"},

        // ==================== Scope 3: Core Subsystems ====================
        {"autodetect_open_200", "subsystems", "Core Subsystems", OP_AUTODETECT_OPEN_200, 3, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "200 cold format+filter auto-detect opens"},
        {"match_glob_mtime_50k", "subsystems", "Core Subsystems", OP_MATCH_GLOB_MTIME_50K, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "50k ArchiveMatch glob+mtime evals"},
        {"linkresolver_tar_50k", "subsystems", "Core Subsystems", OP_LINKRESOLVER_TAR_50K, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "50k LinkResolver (tar strategy)"},
        {"linkresolver_newc_50k", "subsystems", "Core Subsystems", OP_LINKRESOLVER_NEWC_50K, 1, 5, 2, 0, 0, false, false, false, false, false, -1, 1, "50k LinkResolver (newc deferred)"},

        // ==================== Scope 4: Real Disk I/O ====================
        {"disk_read_tree_1500", "disk", "Disk I/O", OP_DISK_READ_TREE_1500, 1, 5, 1, 0, 0, false, false, false, false, false, -1, 1, "1,500-file ArchiveReadDisk tree walk"},
        {"disk_write_extract_1500", "disk", "Disk I/O", OP_DISK_WRITE_EXTRACT_1500, 1, 5, 1, 0, 0, false, false, false, true, false, -1, 1, "1,500-file ArchiveWriteDisk secure extract"},

        // ==================== Scope 5: Multithreaded Scaling ====================
        {"mt_targz_read_64_1t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 0, 1, "64x256 KiB tar.gz parallel read (1T)"},
        {"mt_targz_read_64_4t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 0, 4, "64x256 KiB tar.gz parallel read (4T)"},
        {"mt_targz_read_64_8t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 0, 8, "64x256 KiB tar.gz parallel read (8T)"},
        {"mt_zip_read_64_1t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 1, 1, "64x256 KiB ZIP deflate parallel read (1T)"},
        {"mt_zip_read_64_4t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 1, 4, "64x256 KiB ZIP deflate parallel read (4T)"},
        {"mt_zip_read_64_8t", "multithreaded", "Multithreaded (1/4/8T)", OP_COUNT, 1, 5, 1, 0, 0, false, false, false, false, false, 1, 8, "64x256 KiB ZIP deflate parallel read (8T)"},
    };
    return kWorkloads;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

int generate_canonical_archives(const fs::path& fixtures_dir) {
    const EngineVTable* c_eng = libarchive_c_engine_vtable();
    OwnedFixtures f = load_bundles_only(fixtures_dir);
    FixturePack fp = f.pack();
    void* state = c_eng->create(&fp);

    fs::path adir = fixtures_dir / "archives";
    fs::create_directories(adir);

    auto emit = [&](OpId op, int level, bool use_pass, const char* filename) {
        WorkloadParams wp{};
        wp.compression_level = level;
        wp.passphrase = use_pass ? BENCH_PASSPHRASE : nullptr;
        EngineChecksum chk{};
        c_eng->run_op(state, op, &wp, 1, &chk);
        ByteSlice out = c_eng->last_output(state);
        if (out.len == 0) {
            std::fprintf(stderr, "Archive generation produced 0 bytes for %s\n", filename);
            std::exit(1);
        }
        write_bytes(adir / filename, out.data, out.len);
    };

    emit(OP_TAR_PAX_WRITE_LARGE_32M, 0, false, "pax_large_32m.tar");
    emit(OP_TAR_PAX_WRITE_SMALL_5K, 0, false, "pax_small_5k.tar");
    emit(OP_TAR_USTAR_WRITE_5K, 0, false, "ustar_small_5k.tar");
    emit(OP_TAR_PAX_SPARSE_WRITE, 0, false, "pax_sparse.tar");
    emit(OP_ZIP_STORE_WRITE_8M, 0, false, "zip_store_8m.zip");
    // Zip64 5k store archive: use mode=1 on OP_ZIP_STORE_WRITE_8M -> writes small_tree_pax as zip64 store
    {
        WorkloadParams wp{};
        wp.mode = 1;
        EngineChecksum chk{};
        c_eng->run_op(state, OP_ZIP_STORE_WRITE_8M, &wp, 1, &chk);
        ByteSlice out = c_eng->last_output(state);
        write_bytes(adir / "zip64_store_5k.zip", out.data, out.len);
    }
    emit(OP_CPIO_NEWC_WRITE_5K, 0, false, "cpio_newc_5k.cpio");
    emit(OP_AR_BSD_WRITE_8M, 0, false, "ar_bsd_8m.a");
    emit(OP_7ZIP_STORE_WRITE_8M, 0, false, "7zip_store_8m.7z");
    emit(OP_ISO9660_WRITE_4M, 0, false, "iso9660_4m.iso");
    emit(OP_MTREE_WRITE_5K, 0, false, "mtree_5k.mtree");
    emit(OP_XAR_NONE_WRITE_4M, 0, false, "xar_none_4m.xar");
    emit(OP_WARC_WRITE_4M, 0, false, "warc_4m.warc");

    emit(OP_TARGZ_WRITE_L6_8M, 6, false, "targz_8m.tar.gz");
    emit(OP_TARBZ2_WRITE_L9_8M, 9, false, "tarbz2_8m.tar.bz2");
    emit(OP_TARXZ_WRITE_L6_2M, 6, false, "tarxz_2m.tar.xz");
    emit(OP_TARZST_WRITE_L3_8M, 3, false, "tarzst_8m.tar.zst");
    emit(OP_TARLZ4_WRITE_8M, 1, false, "tarlz4_8m.tar.lz4");
    emit(OP_TARZ_WRITE_8M, 0, false, "tarZ_8m.tar.Z");
    emit(OP_TARB64_WRITE_8M, 0, false, "tarb64_8m.tar.b64");
    // Stacked tar.gz.b64: mode=1 on OP_TARB64_WRITE_8M writes tar + gzip(6) + b64encode
    {
        WorkloadParams wp{};
        wp.compression_level = 6;
        wp.mode = 1;
        EngineChecksum chk{};
        c_eng->run_op(state, OP_TARB64_WRITE_8M, &wp, 1, &chk);
        ByteSlice out = c_eng->last_output(state);
        write_bytes(adir / "targz_b64_8m.tar.gz.b64", out.data, out.len);
    }

    emit(OP_ZIP_DEFLATE_WRITE_8M, 6, false, "zip_deflate_8m.zip");
    emit(OP_ZIP_ZSTD_WRITE_8M, 3, false, "zip_zstd_8m.zip");
    emit(OP_ZIP_AES256_WRITE_4M, 6, true, "zip_aes256_4m.zip");
    emit(OP_7ZIP_LZMA2_WRITE_2M, 6, false, "7zip_lzma2_2m.7z");
    emit(OP_7ZIP_PPMD_WRITE_2M, 6, false, "7zip_ppmd_2m.7z");

    // Disk tree tar (mode=1 on OP_TAR_PAX_WRITE_SMALL_5K writes disk_tree_1500)
    {
        WorkloadParams wp{};
        wp.mode = 1;
        EngineChecksum chk{};
        c_eng->run_op(state, OP_TAR_PAX_WRITE_SMALL_5K, &wp, 1, &chk);
        ByteSlice out = c_eng->last_output(state);
        write_bytes(adir / "disk_tree_1500.tar", out.data, out.len);
    }

    // Autodetect batch: 200 small archives (50 pax, 50 tar.gz, 50 zip deflate, 50 cpio newc)
    // Use mode=2..5 on OP_TAR_PAX_WRITE_SMALL_5K (writes 2-entry mini archives from mt_item_256k[0..1] truncated).
    {
        std::vector<std::vector<uint8_t>> auto_items;
        auto_items.reserve(200);
        std::vector<uint8_t> proto[4];
        for (int k = 0; k < 4; ++k) {
            WorkloadParams wp{};
            wp.mode = 2 + k;  // 2=mini pax, 3=mini tar.gz, 4=mini zip, 5=mini cpio
            EngineChecksum chk{};
            c_eng->run_op(state, OP_TAR_PAX_WRITE_SMALL_5K, &wp, 1, &chk);
            ByteSlice out = c_eng->last_output(state);
            proto[k].assign(out.data, out.data + out.len);
        }
        for (int i = 0; i < 200; ++i) {
            auto_items.push_back(proto[i % 4]);
        }
        write_pack(adir / "autodetect_batch.pack", auto_items);
    }

    // Multithreaded batches: 64 x 256 KiB tar.gz and 64 x 256 KiB zip deflate
    {
        WorkloadParams wp_gz{};
        wp_gz.mode = 10;  // mt_item_256k -> tar.gz level 6
        wp_gz.compression_level = 6;
        EngineChecksum chk{};
        c_eng->run_op(state, OP_TARGZ_WRITE_L6_8M, &wp_gz, 1, &chk);
        ByteSlice gz_out = c_eng->last_output(state);
        std::vector<uint8_t> gz_item(gz_out.data, gz_out.data + gz_out.len);
        std::vector<std::vector<uint8_t>> gz_batch(64, gz_item);
        write_pack(adir / "mt_targz_batch.pack", gz_batch);

        WorkloadParams wp_zip{};
        wp_zip.mode = 10;  // mt_item_256k -> zip deflate level 6
        wp_zip.compression_level = 6;
        c_eng->run_op(state, OP_ZIP_DEFLATE_WRITE_8M, &wp_zip, 1, &chk);
        ByteSlice zip_out = c_eng->last_output(state);
        std::vector<uint8_t> zip_item(zip_out.data, zip_out.data + zip_out.len);
        std::vector<std::vector<uint8_t>> zip_batch(64, zip_item);
        write_pack(adir / "mt_zip_batch.pack", zip_batch);
    }

    c_eng->destroy(state);
    std::fprintf(stderr, "[gen] Generated all canonical read archive fixtures in %s\n", adir.c_str());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string engine_name = "c";
    std::string fixtures_dir;
    std::string filter;
    std::string scratch_root;
    bool smoke = false;
    bool gen_archives = false;
    bool print_version = false;
    int override_samples = -1;
    int override_warmup = -1;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", flag);
                std::exit(2);
            }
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
        else {
            std::fprintf(stderr, "Unknown argument: %s\n", a.c_str());
            return 2;
        }
    }

    const EngineVTable* eng = nullptr;
    if (engine_name == "c") eng = libarchive_c_engine_vtable();
    else if (engine_name == "rust") eng = libarchive_rust_engine_vtable();
    else {
        std::fprintf(stderr, "Unknown engine '%s' (expected 'c' or 'rust')\n", engine_name.c_str());
        return 2;
    }

    if (print_version) {
        std::cout << "{\"engine\":\"" << engine_name
                  << "\",\"version\":\"" << json_escape(eng->version())
                  << "\",\"details\":\"" << json_escape(eng->version_details())
                  << "\"}\n";
        return 0;
    }

    if (fixtures_dir.empty()) {
        std::fprintf(stderr, "Missing --fixtures <dir>\n");
        return 2;
    }

    if (gen_archives) {
        return generate_canonical_archives(fs::path(fixtures_dir));
    }

    OwnedFixtures fixtures = load_all_fixtures(fs::path(fixtures_dir));
    FixturePack fp = fixtures.pack();
    void* state = eng->create(&fp);

    // Keep a C reference handle solely for cross-engine wire verification during verify=1.
    const EngineVTable* verifier_eng = libarchive_c_engine_vtable();
    void* verifier_state = (engine_name == "c") ? state : verifier_eng->create(&fp);

    if (scratch_root.empty()) {
        scratch_root = (fs::path(fixtures_dir).parent_path() / "scratch").string();
    }
    fs::create_directories(scratch_root);

    std::cout << "{\n";
    std::cout << "  \"engine\": \"" << engine_name << "\",\n";
    std::cout << "  \"version\": \"" << json_escape(eng->version()) << "\",\n";
    std::cout << "  \"version_details\": \"" << json_escape(eng->version_details()) << "\",\n";
    std::cout << "  \"benchmarks\": [\n";

    bool first_record = true;
    for (const auto& w : workload_registry()) {
        if (!filter.empty() && std::string(w.name).find(filter) == std::string::npos) {
            continue;
        }

        int iters = smoke ? 1 : w.iters;
        int warmup = (override_warmup >= 0) ? override_warmup : (smoke ? 1 : w.default_warmup);
        int samples = (override_samples >= 0) ? override_samples : (smoke ? 1 : w.default_samples);

        std::vector<double> sample_ms;
        sample_ms.reserve(static_cast<size_t>(samples));
        EngineChecksum chk{};
        uint64_t sink = 0;

        if (w.mt_kind < 0) {
            // Single-threaded workload
            WorkloadParams wp{};
            wp.compression_level = w.compression_level;
            wp.mode = w.mode;
            wp.passphrase = w.use_passphrase ? BENCH_PASSPHRASE : nullptr;

            auto run_one = [&](bool verify, EngineChecksum* out_chk) -> double {
                fs::path ext_dir;
                if (w.is_disk_extract) {
                    ext_dir = fs::path(scratch_root) / (std::string("ext_") + engine_name);
                    std::error_code ec;
                    fs::remove_all(ext_dir, ec);
                    fs::create_directories(ext_dir);
                    wp.scratch_dir = ext_dir.c_str();
                } else {
                    wp.scratch_dir = nullptr;
                }

                auto t0 = Clock::now();
                for (int it = 0; it < iters; ++it) {
                    EngineChecksum tmp{};
                    sink ^= eng->run_op(state, w.op, &wp, (verify && it == 0) ? 1 : 0, &tmp);
                    if (verify && it == 0 && out_chk) {
                        *out_chk = tmp;
                    }
                }
                auto t1 = Clock::now();

                if (w.is_disk_extract) {
                    std::error_code ec;
                    fs::remove_all(ext_dir, ec);
                }
                return std::chrono::duration<double, std::milli>(t1 - t0).count() / static_cast<double>(iters);
            };

            // Warmup
            for (int u = 0; u < warmup; ++u) {
                (void)run_one(false, nullptr);
            }
            // Timed samples
            for (int s = 0; s < samples; ++s) {
                sample_ms.push_back(run_one(false, nullptr));
            }
            // Untimed parity + cross-engine wire verification
            (void)run_one(true, &chk);
            if (w.is_write) {
                ByteSlice produced = eng->last_output(state);
                EngineChecksum wire_chk{};
                int rc = verifier_eng->verify_archive_bytes(
                    verifier_state,
                    produced,
                    wp.passphrase,
                    w.is_mtree ? 1 : 0,
                    w.is_sparse ? 1 : 0,
                    &wire_chk
                );
                if (rc != 0) {
                    std::fprintf(stderr, "Cross-engine wire verification FAILED for %s (engine=%s, rc=%d)\n",
                                 w.name, engine_name.c_str(), rc);
                    std::exit(1);
                }
                // Record verified unpacked checksum alongside written output_bytes
                chk.entry_count = wire_chk.entry_count;
                chk.logical_bytes = wire_chk.logical_bytes;
                chk.digest_u64 = wire_chk.digest_u64;
                chk.output_bytes = static_cast<int64_t>(produced.len);
            }
        } else {
            // Multithreaded work-stealing batch reader
            const size_t total_items = (w.mt_kind == 0) ? fp.mt_targz_batch.count : fp.mt_zip_batch.count;
            const int nthreads = w.mt_threads;
            std::vector<void*> workers(static_cast<size_t>(nthreads), nullptr);
            for (int t = 0; t < nthreads; ++t) {
                workers[static_cast<size_t>(t)] = eng->mt_reader_create(state, w.mt_kind);
            }

            const int total_rounds = warmup + samples + 1;  // last round = verify
            ReusableBarrier start_bar(static_cast<size_t>(nthreads + 1));
            ReusableBarrier end_bar(static_cast<size_t>(nthreads + 1));
            std::atomic<size_t> next_item{0};
            std::atomic<int> cur_verify{0};
            std::vector<EngineChecksum> item_chks(total_items);
            std::atomic<uint64_t> mt_sink{0};

            std::vector<std::thread> threads;
            threads.reserve(static_cast<size_t>(nthreads));
            for (int t = 0; t < nthreads; ++t) {
                threads.emplace_back([&, t]() {
                    void* worker = workers[static_cast<size_t>(t)];
                    uint64_t local_sink = 0;
                    for (int r = 0; r < total_rounds; ++r) {
                        start_bar.wait();
                        int do_verify = cur_verify.load(std::memory_order_relaxed);
                        while (true) {
                            size_t idx = next_item.fetch_add(1, std::memory_order_relaxed);
                            if (idx >= total_items) break;
                            EngineChecksum tmp{};
                            local_sink ^= eng->mt_reader_run_item(worker, idx, do_verify, &tmp);
                            if (do_verify) {
                                item_chks[idx] = tmp;
                            }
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
            for (void* wk : workers) eng->mt_reader_destroy(wk);
            sink ^= mt_sink.load();

            // Deterministically fold per-item checksums in index order
            uint64_t fold = bench_fnv1a_init();
            int64_t tot_entries = 0;
            int64_t tot_bytes = 0;
            for (size_t i = 0; i < total_items; ++i) {
                tot_entries += item_chks[i].entry_count;
                tot_bytes += item_chks[i].logical_bytes;
                fold = bench_fnv1a_u64(fold, item_chks[i].digest_u64);
            }
            chk.entry_count = tot_entries;
            chk.logical_bytes = tot_bytes;
            chk.output_bytes = 0;
            chk.digest_u64 = fold;
        }

        do_not_optimize(sink);

        if (!first_record) std::cout << ",\n";
        first_record = false;

        std::cout << "    {\n";
        std::cout << "      \"name\": \"" << w.name << "\",\n";
        std::cout << "      \"scope\": \"" << w.scope << "\",\n";
        std::cout << "      \"category\": \"" << w.category << "\",\n";
        std::cout << "      \"meta\": \"" << json_escape(w.meta) << "\",\n";
        std::cout << "      \"is_write\": " << (w.is_write ? "true" : "false") << ",\n";
        std::cout << "      \"iters\": " << iters << ",\n";
        std::cout << "      \"entry_count\": " << chk.entry_count << ",\n";
        std::cout << "      \"logical_bytes\": " << chk.logical_bytes << ",\n";
        std::cout << "      \"output_bytes\": " << chk.output_bytes << ",\n";
        std::cout << "      \"digest_u64\": " << chk.digest_u64 << ",\n";
        std::cout << "      \"samples_ms\": [";
        std::cout << std::fixed << std::setprecision(4);
        for (size_t i = 0; i < sample_ms.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << sample_ms[i];
        }
        std::cout << "]\n";
        std::cout << "    }";
    }

    std::cout << "\n  ]\n}\n";

    if (verifier_state != state) verifier_eng->destroy(verifier_state);
    eng->destroy(state);
    return 0;
}
