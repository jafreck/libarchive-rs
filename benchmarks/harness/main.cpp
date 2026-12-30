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
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {

using Clock = std::chrono::steady_clock;

template <class T>
inline void do_not_optimize(T const& value) {
    asm volatile("" : : "r,m"(value) : "memory");
}

static constexpr uint32_t kIfReg = 0100000U;
static constexpr uint32_t kIfDir = 0040000U;
static constexpr uint32_t kIfLnk = 0120000U;
static constexpr int64_t kBaseMtime = 1700000000LL;
static constexpr int64_t kMatchCutoffMtime = kBaseMtime - 86400LL * 10LL;
static constexpr const char* kBenchPassphrase = "libarchive-bench-secret-2026";

static const char* const kMatchExcludes[] = {
    "target/*", "vendor/*", "build/*", "*.o", "*.tmp",
    "*.bak",    "*.log",    "*/tmp/*", "*/cache/*", "docs/*.md",
};
static const char* const kMatchIncludes[] = {
    "src/*", "crates/*", "tests/*", "scripts/*", "*.rs",
    "*.c",   "*.h",      "*.toml",  "*.json",    "docs/*",
};

// -------------------- Deterministic SplitMix64 Corpus Generator --------------------

struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) : state(seed) {}
    uint64_t next_u64() {
        state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint64_t next_range(uint64_t lo, uint64_t hi) { return lo + (next_u64() % (hi - lo)); }
};

void append_source(SplitMix64& rng, std::vector<uint8_t>& out, size_t n, int id) {
    static const char* const kSnips[] = {
        "pub fn archive_read_next_block(r: &mut ArchiveReader, out: &mut [u8]) -> Result<usize, Error> {\n",
        "    let mut total = 0usize;\n    while total < out.len() {\n",
        "        match r.read_data_block()? { Some((s, _)) => total += s.len(), None => break }\n",
        "    }\n    Ok(total)\n}\n// O(1) streaming verified metadata header.\n",
        "pub struct EntryHeader { pub pathname: Vec<u8>, pub mode: u32, pub mtime: i64, pub size: u64 }\n",
    };
    size_t target = out.size() + n;
    int line = 0;
    char tmp[128];
    while (out.size() < target) {
        const char* s = kSnips[rng.next_range(0, 5)];
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(s),
                   reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
        if ((line++ & 3) == 0) {
            int k = std::snprintf(tmp, sizeof(tmp), "fn helper_%d_%d(x: u64) -> u64 { x.wrapping_mul(%llu) ^ %d }\n",
                                  id, line, static_cast<unsigned long long>(rng.next_u64() & 0xFFFF), line);
            out.insert(out.end(), reinterpret_cast<const uint8_t*>(tmp), reinterpret_cast<const uint8_t*>(tmp) + k);
        }
    }
    out.resize(target);
}

void append_json(SplitMix64& rng, std::vector<uint8_t>& out, size_t n, int id) {
    static const char* const kReg[] = {"us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"};
    static const char* const kSvc[] = {"archive-ingest", "tar-indexer", "zip-gateway", "delta-sync"};
    static const char* const kFmt[] = {"pax", "ustar", "zip", "7zip", "cpio", "iso9660", "xar", "warc"};
    size_t target = out.size() + n;
    int rec = 0;
    char tmp[256];
    while (out.size() < target) {
        int k = std::snprintf(
            tmp, sizeof(tmp),
            "{\"ts\":%lld,\"req\":\"%016llx\",\"reg\":\"%s\",\"svc\":\"%s\",\"code\":200,"
            "\"lat\":%.1f,\"in\":%llu,\"out\":%llu,\"hit\":%s,\"fmt\":\"%s\"}\n",
            static_cast<long long>(kBaseMtime + id * 1000 + rec++),
            static_cast<unsigned long long>(rng.next_u64()),
            kReg[rng.next_range(0, 4)], kSvc[rng.next_range(0, 4)],
            static_cast<double>(rng.next_range(1, 5000)) / 10.0,
            static_cast<unsigned long long>(rng.next_range(64, 65536)),
            static_cast<unsigned long long>(rng.next_range(32, 32768)),
            (rng.next_u64() & 3) ? "true" : "false", kFmt[rng.next_range(0, 8)]);
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(tmp), reinterpret_cast<const uint8_t*>(tmp) + k);
    }
    out.resize(target);
}

void append_binary(SplitMix64& rng, std::vector<uint8_t>& out, size_t n, int id) {
    size_t target = out.size() + n;
    uint32_t acc = static_cast<uint32_t>(id * 4096), idx = 0;
    while (out.size() < target) {
        acc += static_cast<uint32_t>(rng.next_range(1, 32));
        uint32_t tag = static_cast<uint32_t>(rng.next_range(0, 16));
        uint32_t w[4] = {idx, acc, ((idx & 7U) << 8) | tag, acc ^ (tag * 0x10101U)};
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(w), reinterpret_cast<const uint8_t*>(w) + 16);
        if ((idx++ & 15U) == 0) {
            uint64_t s[4] = {0x4C49424152434800ULL, tag, static_cast<uint64_t>(id), 0};
            out.insert(out.end(), reinterpret_cast<const uint8_t*>(s), reinterpret_cast<const uint8_t*>(s) + 32);
        }
    }
    out.resize(target);
}

void append_mixed(SplitMix64& rng, std::vector<uint8_t>& out, size_t n, int id) {
    size_t s1 = n * 40 / 100, s2 = n * 30 / 100, s3 = n * 20 / 100, s4 = n - s1 - s2 - s3;
    append_source(rng, out, s1, id);
    append_json(rng, out, s2, id);
    append_binary(rng, out, s3, id);
    size_t target = out.size() + s4;
    while (out.size() < target) {
        uint64_t v = rng.next_u64();
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(&v), reinterpret_cast<const uint8_t*>(&v) + 8);
    }
    out.resize(target);
}

struct OwnedBundle {
    std::vector<std::string> paths, links;
    std::vector<std::vector<uint8_t>> payloads;
    std::vector<std::vector<SparseRange>> sparses;
    std::vector<EntrySpec> specs;

    void add(std::string path, uint32_t ft, uint32_t perm, int64_t mtime, uint32_t nsec,
             uint32_t nlink, uint64_t ino, uint64_t dev, std::string link, bool is_hl,
             uint64_t lsize, std::vector<uint8_t> payload, std::vector<SparseRange> sp = {}) {
        paths.push_back(std::move(path));
        links.push_back(std::move(link));
        payloads.push_back(std::move(payload));
        sparses.push_back(std::move(sp));
        EntrySpec e{};
        e.filetype = ft; e.perm = perm; e.mtime_sec = mtime; e.mtime_nsec = nsec;
        e.nlink = nlink; e.ino = ino; e.dev = dev; e.is_hardlink = is_hl ? 1 : 0;
        e.logical_size = lsize;
        specs.push_back(e);
    }

    void finalize() {
        for (size_t i = 0; i < specs.size(); ++i) {
            specs[i].path = ByteSlice{reinterpret_cast<const uint8_t*>(paths[i].data()), paths[i].size()};
            specs[i].link = ByteSlice{reinterpret_cast<const uint8_t*>(links[i].data()), links[i].size()};
            specs[i].payload = ByteSlice{payloads[i].data(), payloads[i].size()};
            specs[i].sparse = sparses[i].empty() ? nullptr : sparses[i].data();
            specs[i].sparse_count = sparses[i].size();
        }
    }
    EntryList view() const { return EntryList{specs.data(), specs.size()}; }
};

OwnedBundle make_large_stream(SplitMix64& rng) {
    OwnedBundle b;
    for (int i = 0; i < 8; ++i) {
        std::vector<uint8_t> base, pay;
        base.reserve(1024 * 1024);
        append_mixed(rng, base, 1024 * 1024, 100 + i);
        pay.reserve(4 * 1024 * 1024);
        for (int k = 0; k < 4; ++k) {
            char hdr[64];
            int hl = std::snprintf(hdr, sizeof(hdr), "FILE_%02d_BLOCK_%02d_%016llx\n",
                                   i, k, static_cast<unsigned long long>(rng.next_u64()));
            pay.insert(pay.end(), reinterpret_cast<const uint8_t*>(hdr), reinterpret_cast<const uint8_t*>(hdr) + hl);
            pay.insert(pay.end(), base.begin() + hl, base.end());
        }
        char p[64]; std::snprintf(p, sizeof(p), "blobs/stream_%02d.bin", i);
        uint64_t sz = pay.size();
        b.add(p, kIfReg, 0644, kBaseMtime + i * 60, 0, 1, 1000 + i, 1, "", false, sz, std::move(pay));
    }
    b.finalize();
    return b;
}

OwnedBundle make_small_tree(SplitMix64& rng, bool long_paths, bool subsec) {
    OwnedBundle b;
    uint64_t ino = 2000;
    std::vector<std::string> regs;
    char p[256];
    for (int pkg = 0; pkg < 20; ++pkg) {
        std::snprintf(p, sizeof(p), "pkg_%02d", pkg);
        b.add(p, kIfDir, 0755, kBaseMtime + pkg, subsec ? (pkg * 1234567U) % 1000000000U : 0, 2, ino++, 1, "", false, 0, {});
        for (int m = 0; m < 10; ++m) {
            std::snprintf(p, sizeof(p), "pkg_%02d/src/mod_%02d", pkg, m);
            b.add(p, kIfDir, 0755, kBaseMtime + pkg * 10 + m, subsec ? ((pkg * 31 + m) * 987654U) % 1000000000U : 0, 2, ino++, 1, "", false, 0, {});
        }
    }
    static const char* const kExt[] = {"rs", "toml", "json", "txt"};
    for (int idx = 0; b.specs.size() < 5000; ++idx) {
        int pkg = idx % 20, m = (idx / 20) % 10;
        uint32_t nsec = subsec ? static_cast<uint32_t>((static_cast<uint64_t>(idx) * 1047299ULL) % 1000000000ULL) : 0;
        int64_t mt = kBaseMtime + (idx % 100000);
        if (!regs.empty() && idx % 25 == 23) {
            std::snprintf(p, sizeof(p), "pkg_%02d/src/mod_%02d/link_%05d.sym", pkg, m, idx);
            b.add(p, kIfLnk, 0777, mt, nsec, 1, ino++, 1, "../../../" + regs[idx % regs.size()], false, 0, {});
        } else if (!regs.empty() && idx % 25 == 24) {
            std::snprintf(p, sizeof(p), "pkg_%02d/src/mod_%02d/hard_%05d.hl", pkg, m, idx);
            b.add(p, kIfReg, 0644, mt, nsec, 2, ino++, 1, regs[idx % regs.size()], true, 0, {});
        } else {
            size_t sz = 128 + static_cast<size_t>(rng.next_range(0, 1400));
            if (long_paths && idx % 40 == 0) {
                std::snprintf(p, sizeof(p), "pkg_%02d/src/mod_%02d/deeply_nested_component_directory_name_for_pax_headers_segment_%02d_%02d/unit_%05d.rs",
                              pkg, m, pkg, m, idx);
            } else {
                std::snprintf(p, sizeof(p), "pkg_%02d/src/mod_%02d/file_%05d.%s", pkg, m, idx, kExt[idx & 3]);
            }
            std::vector<uint8_t> pay;
            if (idx % 3 == 0) append_source(rng, pay, sz, idx);
            else if (idx % 3 == 1) append_json(rng, pay, sz, idx);
            else append_binary(rng, pay, sz, idx);
            regs.emplace_back(p);
            b.add(p, kIfReg, (idx % 17 == 0) ? 0755 : 0644, mt, nsec, 1, ino++, 1, "", false, sz, std::move(pay));
        }
    }
    b.finalize();
    return b;
}

OwnedBundle make_sparse_pax(SplitMix64& rng) {
    OwnedBundle b;
    constexpr size_t kLog = 8 * 1024 * 1024, kExt = 64 * 1024, kStride = kLog / 16;
    for (int f = 0; f < 4; ++f) {
        std::vector<uint8_t> buf(kLog, 0);
        std::vector<SparseRange> sp;
        for (int e = 0; e < 16; ++e) {
            size_t off = e * kStride + (static_cast<size_t>(e) * 4096) % (kStride - kExt);
            std::vector<uint8_t> d;
            append_binary(rng, d, kExt, f * 100 + e);
            std::memcpy(buf.data() + off, d.data(), kExt);
            sp.push_back(SparseRange{static_cast<int64_t>(off), static_cast<int64_t>(kExt)});
        }
        char p[64]; std::snprintf(p, sizeof(p), "sparse/image_%02d.img", f);
        b.add(p, kIfReg, 0644, kBaseMtime + f * 100, 0, 1, 9000 + f, 1, "", false, kLog, std::move(buf), std::move(sp));
    }
    b.finalize();
    return b;
}

OwnedBundle make_codec_corpus(SplitMix64& rng, size_t total_bytes, int nfiles) {
    OwnedBundle b;
    size_t per = total_bytes / static_cast<size_t>(nfiles);
    char p[96];
    for (int i = 0; i < nfiles; ++i) {
        size_t sz = (i < nfiles - 1) ? per : (total_bytes - per * static_cast<size_t>(nfiles - 1));
        std::vector<uint8_t> pay;
        pay.reserve(sz);
        if (i % 4 == 0) { std::snprintf(p, sizeof(p), "corpus/src/module_%03d.rs", i); append_source(rng, pay, sz, 5000 + i); }
        else if (i % 4 == 1) { std::snprintf(p, sizeof(p), "corpus/logs/events_%03d.ndjson", i); append_json(rng, pay, sz, 6000 + i); }
        else if (i % 4 == 2) { std::snprintf(p, sizeof(p), "corpus/data/table_%03d.bin", i); append_binary(rng, pay, sz, 7000 + i); }
        else { std::snprintf(p, sizeof(p), "corpus/mixed/asset_%03d.dat", i); append_mixed(rng, pay, sz, 8000 + i); }
        b.add(p, kIfReg, 0644, kBaseMtime + i * 37, 0, 1, 20000 + i, 1, "", false, sz, std::move(pay));
    }
    b.finalize();
    return b;
}

OwnedBundle make_flat_or_tree(SplitMix64& rng, const char* kind) {
    OwnedBundle b;
    char p[128];
    if (std::strcmp(kind, "ar_flat_8m") == 0) {
        for (int i = 0; i < 500; ++i) {
            size_t sz = 16384 + static_cast<size_t>(i % 7) * 512;
            std::vector<uint8_t> pay; append_binary(rng, pay, sz, 9000 + i);
            std::snprintf(p, sizeof(p), "obj_%04d.o", i);
            b.add(p, kIfReg, 0644, kBaseMtime + i * 5, 0, 1, 30000 + i, 1, "", false, sz, std::move(pay));
        }
    } else if (std::strcmp(kind, "iso_tree_4m") == 0) {
        uint64_t ino = 40000;
        for (int d = 0; d < 50; ++d) { std::snprintf(p, sizeof(p), "dir_%02d", d); b.add(p, kIfDir, 0755, kBaseMtime + d, 0, 2, ino++, 1, "", false, 0, {}); }
        for (int i = 0; i < 500; ++i) {
            std::vector<uint8_t> pay; append_source(rng, pay, 8192, 11000 + i);
            std::snprintf(p, sizeof(p), "dir_%02d/file_%04d.txt", i % 50, i);
            b.add(p, kIfReg, 0644, kBaseMtime + i * 3, 0, 1, ino++, 1, "", false, 8192, std::move(pay));
        }
    } else if (std::strcmp(kind, "xar_tree_4m") == 0) {
        uint64_t ino = 55000;
        for (int d = 0; d < 20; ++d) { std::snprintf(p, sizeof(p), "pkg_%02d", d); b.add(p, kIfDir, 0755, kBaseMtime + d, 0, 2, ino++, 1, "", false, 0, {}); }
        for (int i = 0; i < 400; ++i) {
            std::vector<uint8_t> pay; append_source(rng, pay, 10240, 13000 + i);
            std::snprintf(p, sizeof(p), "pkg_%02d/item_%04d.dat", i % 20, i);
            b.add(p, kIfReg, 0644, kBaseMtime + i * 7, 0, 1, ino++, 1, "", false, 10240, std::move(pay));
        }
    } else if (std::strcmp(kind, "warc_4m") == 0) {
        for (int i = 0; i < 400; ++i) {
            std::vector<uint8_t> pay; append_json(rng, pay, 10240, 12000 + i);
            std::snprintf(p, sizeof(p), "http://bench.example/page/%05d.json", i);
            b.add(p, kIfReg, 0644, kBaseMtime + i * 11, 0, 1, 50000 + i, 1, "", false, 10240, std::move(pay));
        }
    } else if (std::strcmp(kind, "match_entries_50k") == 0) {
        static const char* const kD[] = {"src", "crates", "tests", "target", "vendor", "docs", "scripts", "build"};
        static const char* const kS[] = {"core", "net", "fs", "crypto", "format", "filters", "tmp", "cache"};
        static const char* const kE[] = {"rs", "c", "h", "toml", "json", "md", "o", "tmp", "log", "bak"};
        for (int i = 0; i < 50000; ++i) {
            std::snprintf(p, sizeof(p), "%s/%s/mod_%03d/item_%05d.%s",
                          kD[rng.next_range(0, 8)], kS[rng.next_range(0, 8)], i % 256, i, kE[rng.next_range(0, 10)]);
            int64_t mt = kBaseMtime - 86400LL * 30 + static_cast<int64_t>(rng.next_range(0, 86400ULL * 60));
            b.add(p, kIfReg, 0644, mt, 0, 1, 100000 + i, 1, "", false, 1024, {});
        }
    } else if (std::strcmp(kind, "link_entries_50k") == 0) {
        uint64_t next_ino = 1;
        for (int idx = 0; idx < 50000;) {
            if (rng.next_range(0, 10) < 6 || idx + 2 > 50000) {
                std::snprintf(p, sizeof(p), "tree/dir_%03d/uniq_%05d.dat", idx % 128, idx);
                b.add(p, kIfReg, 0644, kBaseMtime + (idx % 10000), 0, 1, next_ino++, 1, "", false, 4096, {});
                idx++;
            } else {
                int gn = std::min(static_cast<int>(rng.next_range(2, 6)), 50000 - idx);
                uint64_t dev = 1 + (next_ino & 3);
                for (int k = 0; k < gn; ++k) {
                    std::snprintf(p, sizeof(p), "tree/dir_%03d/shared_%05llu_%d.dat",
                                  (idx + k) % 128, static_cast<unsigned long long>(next_ino), k);
                    b.add(p, kIfReg, 0644, kBaseMtime + static_cast<int64_t>(next_ino % 10000), 0,
                          static_cast<uint32_t>(gn), next_ino, dev, "", false, 4096, {});
                }
                next_ino++; idx += gn;
            }
        }
    } else if (std::strcmp(kind, "disk_tree_1500") == 0) {
        uint64_t ino = 70000;
        for (int d = 0; d < 60; ++d) {
            std::snprintf(p, sizeof(p), "sub_%02d/leaf_%02d", d / 10, d);
            b.add(p, kIfDir, 0755, kBaseMtime + d, 0, 2, ino++, 1, "", false, 0, {});
        }
        std::vector<std::string> regs;
        for (int i = 0; i < 1500; ++i) {
            size_t sz = 512 + static_cast<size_t>(rng.next_range(0, 3072));
            std::vector<uint8_t> pay; append_source(rng, pay, sz, 15000 + i);
            std::snprintf(p, sizeof(p), "sub_%02d/leaf_%02d/file_%04d.txt", (i % 60) / 10, i % 60, i);
            regs.emplace_back(p);
            b.add(p, kIfReg, 0644, kBaseMtime + i, 0, 1, ino++, 1, "", false, sz, std::move(pay));
        }
        for (int s = 0; s < 40; ++s) {
            std::snprintf(p, sizeof(p), "sub_%02d/leaf_%02d/sym_%02d.lnk", (s % 60) / 10, s % 60, s);
            b.add(p, kIfLnk, 0777, kBaseMtime + 5000 + s, 0, 1, ino++, 1, "../../" + regs[(s * 17) % regs.size()], false, 0, {});
        }
    }
    b.finalize();
    return b;
}

std::vector<uint8_t> read_bytes(const fs::path& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { std::fprintf(stderr, "Failed to open fixture: %s\n", path.c_str()); std::exit(1); }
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

void materialize_disk_tree(const fs::path& root, const OwnedBundle& b) {
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root);
    for (size_t i = 0; i < b.specs.size(); ++i) {
        fs::path full = root / b.paths[i];
        if (b.specs[i].filetype == kIfDir) fs::create_directories(full);
    }
    for (size_t i = 0; i < b.specs.size(); ++i) {
        fs::path full = root / b.paths[i];
        if (b.specs[i].filetype == kIfReg) {
            fs::create_directories(full.parent_path());
            write_bytes(full, b.payloads[i].data(), b.payloads[i].size());
            ::chmod(full.c_str(), static_cast<mode_t>(b.specs[i].perm));
            struct timeval tv[2] = {{b.specs[i].mtime_sec, 0}, {b.specs[i].mtime_sec, 0}};
            ::utimes(full.c_str(), tv);
        } else if (b.specs[i].filetype == kIfLnk) {
            fs::create_directories(full.parent_path());
            if (::symlink(b.links[i].c_str(), full.c_str()) != 0) std::exit(1);
        }
    }
}

// -------------------- Fixture Store & Workload Registry --------------------

struct FixtureStore {
    fs::path root;
    std::map<std::string, OwnedBundle> bundles;
    std::map<std::string, std::vector<uint8_t>> archives;
    std::vector<ByteSlice> auto_slices, mt_gz_slices, mt_zip_slices;

    const OwnedBundle& owned_bundle(const std::string& name) {
        auto it = bundles.find(name);
        if (it != bundles.end()) return it->second;
        uint64_t seed = 0x4C49424152434849ULL ^ bench_fnv1a_bytes(bench_fnv1a_init(),
                                                                  reinterpret_cast<const uint8_t*>(name.data()), name.size());
        SplitMix64 rng(seed);
        OwnedBundle b;
        if (name == "large_stream") b = make_large_stream(rng);
        else if (name == "small_tree_pax") b = make_small_tree(rng, true, true);
        else if (name == "small_tree_ustar") b = make_small_tree(rng, false, false);
        else if (name == "sparse_pax") b = make_sparse_pax(rng);
        else if (name == "codec_8m") b = make_codec_corpus(rng, 8 * 1024 * 1024, 64);
        else if (name == "codec_4m") b = make_codec_corpus(rng, 4 * 1024 * 1024, 32);
        else if (name == "heavy_codec_2m") b = make_codec_corpus(rng, 2 * 1024 * 1024, 16);
        else if (name == "mt_item_256k") b = make_codec_corpus(rng, 256 * 1024, 2);
        else b = make_flat_or_tree(rng, name.c_str());
        return bundles.emplace(name, std::move(b)).first->second;
    }

    EntryList bundle(const std::string& name) { return owned_bundle(name).view(); }

    ByteSlice archive(const std::string& name) {
        auto it = archives.find(name);
        if (it == archives.end()) it = archives.emplace(name, read_bytes(root / "archives" / name)).first;
        return ByteSlice{it->second.data(), it->second.size()};
    }

    ByteSliceList batch(const std::string& name) {
        if (name == "autodetect") {
            if (auto_slices.empty()) {
                ByteSlice p[4] = {archive("auto_0.tar"), archive("auto_1.tar.gz"), archive("auto_2.zip"), archive("auto_3.cpio")};
                auto_slices.reserve(200);
                for (int i = 0; i < 200; ++i) auto_slices.push_back(p[i % 4]);
            }
            return ByteSliceList{auto_slices.data(), auto_slices.size()};
        }
        auto& vec = (name == "mt_targz") ? mt_gz_slices : mt_zip_slices;
        if (vec.empty()) {
            ByteSlice item = archive(name == "mt_targz" ? "mt_targz_item.tar.gz" : "mt_zip_item.zip");
            vec.assign(64, item);
        }
        return ByteSliceList{vec.data(), vec.size()};
    }
};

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
    const char* input_name;
    int iters;
    int default_warmup;
    ReadSpec rspec;
    WriteSpec wspec;
    int sub_arg;
    const char* meta;
};

static WorkloadDef WRead(const char* name, const char* scope, const char* cat, const char* arch,
                         int iters, int warm, int fmode, const char* pass, int skip, int mtree, int sparse, const char* meta) {
    return WorkloadDef{name, scope, cat, Kind::Read, arch, iters, warm, ReadSpec{fmode, pass, skip, mtree, sparse}, {}, 0, meta};
}
static WorkloadDef WWrite(const char* name, const char* scope, const char* cat, const char* bundle,
                          int iters, int warm, const char* fmt, const char* flt, const char* opts,
                          const char* pass, int allow_hl, int mtree, int sparse, const char* meta) {
    return WorkloadDef{name, scope, cat, Kind::Write, bundle, iters, warm,
                       ReadSpec{0, pass, 0, mtree, sparse}, WriteSpec{fmt, flt, opts, pass, allow_hl}, 0, meta};
}
static WorkloadDef WMt(const char* name, const char* batch, int threads, const char* meta) {
    return WorkloadDef{name, "multithreaded", "Multithreaded (1/4/8T)", Kind::MtRead, batch, 1, 1, {}, {}, threads, meta};
}

static const std::vector<WorkloadDef>& workload_registry() {
    static const std::vector<WorkloadDef> kWorkloads = {
        // Scope 1: Container & Archive Engine (Uncompressed / Store)
        WWrite("tar_pax_write_large_32m", "container", "TAR Family", "large_stream",     1, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 0, "32 MiB (8x4 MiB) PAX write"),
        WRead ("tar_pax_read_large_32m",  "container", "TAR Family", "pax_large_32m.tar", 2, 2, 0, nullptr, 0, 0, 0, "32 MiB PAX read_data_block"),
        WWrite("tar_pax_write_small_5k",  "container", "TAR Family", "small_tree_pax",   1, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry nested tree PAX write"),
        WRead ("tar_pax_read_small_5k",   "container", "TAR Family", "pax_small_5k.tar", 2, 2, 0, nullptr, 0, 0, 0, "5,000-entry nested tree PAX read"),
        WRead ("tar_pax_skip_small_5k",   "container", "TAR Family", "pax_small_5k.tar", 3, 2, 0, nullptr, 1, 0, 0, "5,000-entry header-only skip"),
        WWrite("tar_ustar_write_5k",      "container", "TAR Family", "small_tree_ustar", 1, 2, "ustar", nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry USTAR write"),
        WRead ("tar_ustar_read_5k",       "container", "TAR Family", "ustar_small_5k.tar", 2, 2, 0, nullptr, 0, 0, 0, "5,000-entry USTAR read"),
        WWrite("tar_pax_sparse_write",    "container", "TAR Family", "sparse_pax",       2, 2, "pax", nullptr, nullptr, nullptr, 1, 0, 1, "32 MiB logical GNU sparse 1.0 write"),
        WRead ("tar_pax_sparse_read",     "container", "TAR Family", "pax_sparse.tar",   4, 2, 0, nullptr, 0, 0, 1, "32 MiB logical GNU sparse 1.0 read"),

        WWrite("zip_store_write_8m",        "container", "ZIP Uncompressed", "codec_8m",           2, 2, "zip", nullptr, "zip:compression=store", nullptr, 0, 0, 0, "8 MiB ZIP store write"),
        WRead ("zip_store_read_stream_8m",  "container", "ZIP Uncompressed", "zip_store_8m.zip",   2, 2, 1, nullptr, 0, 0, 0, "8 MiB ZIP store streamable read"),
        WRead ("zip_store_read_seek_8m",    "container", "ZIP Uncompressed", "zip_store_8m.zip",   2, 2, 2, nullptr, 0, 0, 0, "8 MiB ZIP store seekable read"),
        WRead ("zip64_store_read_small_5k", "container", "ZIP Uncompressed", "zip64_store_5k.zip", 2, 2, 2, nullptr, 0, 0, 0, "5,000-entry ZIP64 store read"),

        WWrite("cpio_newc_write_5k", "container", "Other Containers", "small_tree_ustar", 1, 2, "newc",    nullptr, nullptr, nullptr, 1, 0, 0, "5,000-entry CPIO newc write"),
        WRead ("cpio_newc_read_5k",  "container", "Other Containers", "cpio_newc_5k.cpio", 2, 2, 0, nullptr, 0, 0, 0, "5,000-entry CPIO newc read"),
        WWrite("ar_bsd_write_8m",    "container", "Other Containers", "ar_flat_8m",       2, 2, "arbsd",   nullptr, nullptr, nullptr, 0, 0, 0, "500-member (8 MiB) BSD ar write"),
        WRead ("ar_bsd_read_8m",     "container", "Other Containers", "ar_bsd_8m.a",      2, 2, 0, nullptr, 0, 0, 0, "500-member (8 MiB) BSD ar read"),
        WWrite("7zip_store_write_8m","container", "Other Containers", "codec_8m",         1, 2, "7zip",    nullptr, "7zip:compression=store", nullptr, 0, 0, 0, "8 MiB 7zip store write"),
        WRead ("7zip_store_read_8m", "container", "Other Containers", "7zip_store_8m.7z", 2, 2, 0, nullptr, 0, 0, 0, "8 MiB 7zip store read"),
        WWrite("iso9660_write_4m",   "container", "Other Containers", "iso_tree_4m",      1, 2, "iso9660", nullptr, "iso9660:rockridge,iso9660:joliet", nullptr, 0, 0, 0, "500-file (4 MiB) ISO9660 write"),
        WRead ("iso9660_read_4m",    "container", "Other Containers", "iso9660_4m.iso",   2, 2, 0, nullptr, 0, 0, 0, "500-file (4 MiB) ISO9660 read"),
        WWrite("mtree_write_5k",     "container", "Other Containers", "small_tree_ustar", 2, 2, "mtree",   nullptr, nullptr, nullptr, 0, 1, 0, "5,000-entry mtree manifest write"),
        WRead ("mtree_read_5k",      "container", "Other Containers", "mtree_5k.mtree",   2, 2, 0, nullptr, 0, 1, 0, "5,000-entry mtree manifest read"),
        WWrite("xar_none_write_4m",  "container", "Other Containers", "xar_tree_4m",      1, 2, "xar",     nullptr, "xar:compression=none", nullptr, 0, 0, 0, "4 MiB XAR (compression=none) write"),
        WRead ("xar_none_read_4m",   "container", "Other Containers", "xar_none_4m.xar",  2, 2, 0, nullptr, 0, 0, 0, "4 MiB XAR (compression=none) read"),
        WWrite("warc_write_4m",      "container", "Other Containers", "warc_4m",          2, 2, "warc",    nullptr, nullptr, nullptr, 0, 0, 0, "400-record (4 MiB) WARC write"),
        WRead ("warc_read_4m",       "container", "Other Containers", "warc_4m.warc",     2, 2, 0, nullptr, 0, 0, 0, "400-record (4 MiB) WARC read"),

        // Scope 2: Streaming Compression Filters & Compressed Formats
        WRead("targz_read_8m",     "compression", "Compressed TAR Read", "targz_8m.tar.gz",      1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.gz decompress"),
        WRead("tarbz2_read_8m",    "compression", "Compressed TAR Read", "tarbz2_8m.tar.bz2",    1, 1, 0, nullptr, 0, 0, 0, "8 MiB tar.bz2 decompress"),
        WRead("tarxz_read_2m",     "compression", "Compressed TAR Read", "tarxz_2m.tar.xz",      1, 2, 0, nullptr, 0, 0, 0, "2 MiB tar.xz decompress"),
        WRead("tarzst_read_8m",    "compression", "Compressed TAR Read", "tarzst_8m.tar.zst",    2, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.zst decompress"),
        WRead("tarlz4_read_8m",    "compression", "Compressed TAR Read", "tarlz4_8m.tar.lz4",    4, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.lz4 decompress"),
        WRead("tarZ_read_8m",      "compression", "Compressed TAR Read", "tarZ_8m.tar.Z",        1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.Z (LZW) decompress"),
        WRead("tarb64_read_8m",    "compression", "Compressed TAR Read", "tarb64_8m.tar.b64",    1, 2, 0, nullptr, 0, 0, 0, "8 MiB tar.b64 decode"),
        WRead("targz_b64_read_8m", "compression", "Compressed TAR Read", "targz_b64_8m.tar.gz.b64", 1, 2, 0, nullptr, 0, 0, 0, "8 MiB stacked tar.gz.b64 read"),

        WWrite("targz_write_l1_8m",  "compression", "Compressed TAR Write", "codec_8m",       1, 2, "pax", "gzip",      "gzip:compression-level=1,gzip:!timestamp", nullptr, 0, 0, 0, "8 MiB tar.gz write (level 1)"),
        WWrite("targz_write_l6_8m",  "compression", "Compressed TAR Write", "codec_8m",       1, 1, "pax", "gzip",      "gzip:compression-level=6,gzip:!timestamp", nullptr, 0, 0, 0, "8 MiB tar.gz write (level 6)"),
        WWrite("tarbz2_write_l9_8m", "compression", "Compressed TAR Write", "codec_8m",       1, 1, "pax", "bzip2",     "bzip2:compression-level=9", nullptr, 0, 0, 0, "8 MiB tar.bz2 write (level 9)"),
        WWrite("tarxz_write_l1_2m",  "compression", "Compressed TAR Write", "heavy_codec_2m", 1, 1, "pax", "xz",        "xz:compression-level=1,xz:threads=1", nullptr, 0, 0, 0, "2 MiB tar.xz write (level 1, 1T)"),
        WWrite("tarxz_write_l6_2m",  "compression", "Compressed TAR Write", "heavy_codec_2m", 1, 1, "pax", "xz",        "xz:compression-level=6,xz:threads=1", nullptr, 0, 0, 0, "2 MiB tar.xz write (level 6, 1T)"),
        WWrite("tarzst_write_l1_8m", "compression", "Compressed TAR Write", "codec_8m",       1, 2, "pax", "zstd",      "zstd:compression-level=1,zstd:threads=1", nullptr, 0, 0, 0, "8 MiB tar.zst write (level 1, 1T)"),
        WWrite("tarzst_write_l3_8m", "compression", "Compressed TAR Write", "codec_8m",       1, 2, "pax", "zstd",      "zstd:compression-level=3,zstd:threads=1", nullptr, 0, 0, 0, "8 MiB tar.zst write (level 3, 1T)"),
        WWrite("tarlz4_write_8m",    "compression", "Compressed TAR Write", "codec_8m",       2, 2, "pax", "lz4",       "lz4:compression-level=1", nullptr, 0, 0, 0, "8 MiB tar.lz4 write (level 1)"),
        WWrite("tarZ_write_8m",      "compression", "Compressed TAR Write", "codec_8m",       1, 2, "pax", "compress",  nullptr, nullptr, 0, 0, 0, "8 MiB tar.Z (LZW) write"),
        WWrite("tarb64_write_8m",    "compression", "Compressed TAR Write", "codec_8m",       1, 2, "pax", "b64encode", nullptr, nullptr, 0, 0, 0, "8 MiB tar.b64 encode"),

        WWrite("zip_deflate_write_8m", "compression", "Compressed Formats", "codec_8m",       1, 1, "zip",  nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0, 0, 0, "8 MiB ZIP deflate write"),
        WRead ("zip_deflate_read_8m",  "compression", "Compressed Formats", "zip_deflate_8m.zip", 1, 2, 0, nullptr, 0, 0, 0, "8 MiB ZIP deflate read"),
        WWrite("zip_zstd_write_8m",    "compression", "Compressed Formats", "codec_8m",       1, 2, "zip",  nullptr, "zip:compression=zstd,zip:compression-level=3,zip:threads=1", nullptr, 0, 0, 0, "8 MiB ZIP zstd write"),
        WRead ("zip_zstd_read_8m",     "compression", "Compressed Formats", "zip_zstd_8m.zip", 2, 2, 0, nullptr, 0, 0, 0, "8 MiB ZIP zstd read"),
        WWrite("zip_aes256_write_4m",  "compression", "Compressed Formats", "codec_4m",       1, 1, "zip",  nullptr, "zip:compression=deflate,zip:compression-level=6,zip:encryption=aes256", kBenchPassphrase, 0, 0, 0, "4 MiB ZIP deflate + AES-256 write"),
        WRead ("zip_aes256_read_4m",   "compression", "Compressed Formats", "zip_aes256_4m.zip", 1, 2, 0, kBenchPassphrase, 0, 0, 0, "4 MiB ZIP deflate + AES-256 read"),
        WWrite("7zip_lzma2_write_2m",  "compression", "Compressed Formats", "heavy_codec_2m", 1, 1, "7zip", nullptr, "7zip:compression=lzma2,7zip:compression-level=6,7zip:threads=1", nullptr, 0, 0, 0, "2 MiB 7zip LZMA2 write"),
        WRead ("7zip_lzma2_read_2m",   "compression", "Compressed Formats", "7zip_lzma2_2m.7z", 1, 2, 0, nullptr, 0, 0, 0, "2 MiB 7zip LZMA2 read"),
        WWrite("7zip_ppmd_write_2m",   "compression", "Compressed Formats", "heavy_codec_2m", 1, 1, "7zip", nullptr, "7zip:compression=ppmd,7zip:compression-level=6", nullptr, 0, 0, 0, "2 MiB 7zip PPMd7 write"),
        WRead ("7zip_ppmd_read_2m",    "compression", "Compressed Formats", "7zip_ppmd_2m.7z", 1, 2, 0, nullptr, 0, 0, 0, "2 MiB 7zip PPMd7 read"),

        // Scope 3: Core Subsystems
        {"autodetect_open_200",   "subsystems", "Core Subsystems", Kind::Autodetect,  "autodetect",        3, 2, {}, {}, 0, "200 cold format+filter auto-detect opens"},
        {"match_glob_mtime_50k",  "subsystems", "Core Subsystems", Kind::Match,       "match_entries_50k", 1, 2, {}, {}, 0, "50k ArchiveMatch glob+mtime evals"},
        {"linkresolver_tar_50k",  "subsystems", "Core Subsystems", Kind::LinkResolve, "link_entries_50k",  1, 2, {}, {}, 0, "50k LinkResolver (tar strategy)"},
        {"linkresolver_newc_50k", "subsystems", "Core Subsystems", Kind::LinkResolve, "link_entries_50k",  1, 2, {}, {}, 1, "50k LinkResolver (newc deferred)"},

        // Scope 4: Real Disk I/O
        {"disk_read_tree_1500",     "disk", "Disk I/O", Kind::DiskRead,    "disk_tree",          1, 1, {}, {}, 0, "1,500-file ArchiveReadDisk tree walk"},
        {"disk_write_extract_1500", "disk", "Disk I/O", Kind::DiskExtract, "disk_tree_1500.tar", 1, 1, {}, {}, 0, "1,500-file ArchiveWriteDisk secure extract"},

        // Scope 5: Multithreaded Scaling (1/4/8T)
        WMt("mt_targz_read_64_1t", "mt_targz", 1, "64x256 KiB tar.gz parallel read (1T)"),
        WMt("mt_targz_read_64_4t", "mt_targz", 4, "64x256 KiB tar.gz parallel read (4T)"),
        WMt("mt_targz_read_64_8t", "mt_targz", 8, "64x256 KiB tar.gz parallel read (8T)"),
        WMt("mt_zip_read_64_1t",   "mt_zip",   1, "64x256 KiB ZIP deflate parallel read (1T)"),
        WMt("mt_zip_read_64_4t",   "mt_zip",   4, "64x256 KiB ZIP deflate parallel read (4T)"),
        WMt("mt_zip_read_64_8t",   "mt_zip",   8, "64x256 KiB ZIP deflate parallel read (8T)"),
    };
    return kWorkloads;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else out.push_back(c);
    }
    return out;
}

int generate_canonical_archives(const fs::path& fixtures_dir) {
    const EngineVTable* c_eng = libarchive_c_engine_vtable();
    void* state = c_eng->create();
    FixtureStore store{fixtures_dir, {}, {}, {}, {}, {}};
    fs::path adir = fixtures_dir / "archives";
    fs::create_directories(adir);

    auto emit = [&](const char* filename, const char* bundle_name, WriteSpec spec) {
        c_eng->write_archive(state, store.bundle(bundle_name), &spec, 0, nullptr);
        ByteSlice out = c_eng->last_output(state);
        if (out.len == 0) { std::fprintf(stderr, "0-byte archive for %s\n", filename); std::exit(1); }
        write_bytes(adir / filename, out.data, out.len);
    };

    emit("pax_large_32m.tar",   "large_stream",     {"pax", nullptr, nullptr, nullptr, 1});
    emit("pax_small_5k.tar",    "small_tree_pax",   {"pax", nullptr, nullptr, nullptr, 1});
    emit("ustar_small_5k.tar",  "small_tree_ustar", {"ustar", nullptr, nullptr, nullptr, 1});
    emit("pax_sparse.tar",      "sparse_pax",       {"pax", nullptr, nullptr, nullptr, 1});
    emit("zip_store_8m.zip",    "codec_8m",         {"zip", nullptr, "zip:compression=store", nullptr, 0});
    emit("zip64_store_5k.zip",  "small_tree_pax",   {"zip", nullptr, "zip:compression=store,zip:zip64", nullptr, 0});
    emit("cpio_newc_5k.cpio",   "small_tree_ustar", {"newc", nullptr, nullptr, nullptr, 1});
    emit("ar_bsd_8m.a",         "ar_flat_8m",       {"arbsd", nullptr, nullptr, nullptr, 0});
    emit("7zip_store_8m.7z",    "codec_8m",         {"7zip", nullptr, "7zip:compression=store", nullptr, 0});
    emit("iso9660_4m.iso",      "iso_tree_4m",      {"iso9660", nullptr, "iso9660:rockridge,iso9660:joliet", nullptr, 0});
    emit("mtree_5k.mtree",      "small_tree_ustar", {"mtree", nullptr, nullptr, nullptr, 0});
    emit("xar_none_4m.xar",     "xar_tree_4m",      {"xar", nullptr, "xar:compression=none", nullptr, 0});
    emit("warc_4m.warc",        "warc_4m",          {"warc", nullptr, nullptr, nullptr, 0});

    emit("targz_8m.tar.gz",         "codec_8m",       {"pax", "gzip", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit("tarbz2_8m.tar.bz2",       "codec_8m",       {"pax", "bzip2", "bzip2:compression-level=9", nullptr, 0});
    emit("tarxz_2m.tar.xz",         "heavy_codec_2m", {"pax", "xz", "xz:compression-level=6,xz:threads=1", nullptr, 0});
    emit("tarzst_8m.tar.zst",       "codec_8m",       {"pax", "zstd", "zstd:compression-level=3,zstd:threads=1", nullptr, 0});
    emit("tarlz4_8m.tar.lz4",       "codec_8m",       {"pax", "lz4", "lz4:compression-level=1", nullptr, 0});
    emit("tarZ_8m.tar.Z",           "codec_8m",       {"pax", "compress", nullptr, nullptr, 0});
    emit("tarb64_8m.tar.b64",       "codec_8m",       {"pax", "b64encode", nullptr, nullptr, 0});
    emit("targz_b64_8m.tar.gz.b64", "codec_8m",       {"pax", "gzip,b64encode", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit("zip_deflate_8m.zip",      "codec_8m",       {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0});
    emit("zip_zstd_8m.zip",         "codec_8m",       {"zip", nullptr, "zip:compression=zstd,zip:compression-level=3,zip:threads=1", nullptr, 0});
    emit("zip_aes256_4m.zip",       "codec_4m",       {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6,zip:encryption=aes256", kBenchPassphrase, 0});
    emit("7zip_lzma2_2m.7z",        "heavy_codec_2m", {"7zip", nullptr, "7zip:compression=lzma2,7zip:compression-level=6,7zip:threads=1", nullptr, 0});
    emit("7zip_ppmd_2m.7z",         "heavy_codec_2m", {"7zip", nullptr, "7zip:compression=ppmd,7zip:compression-level=6", nullptr, 0});
    emit("disk_tree_1500.tar",      "disk_tree_1500", {"pax", nullptr, nullptr, nullptr, 1});
    emit("mt_targz_item.tar.gz",    "mt_item_256k",   {"pax", "gzip", "gzip:compression-level=6,gzip:!timestamp", nullptr, 0});
    emit("mt_zip_item.zip",         "mt_item_256k",   {"zip", nullptr, "zip:compression=deflate,zip:compression-level=6", nullptr, 0});

    // 4 mini prototype archives for autodetect batch
    EntryList ustar = store.bundle("small_tree_ustar");
    EntrySpec mini[2];
    size_t found = 0;
    for (size_t i = 0; i < ustar.count && found < 2; ++i) {
        if (ustar.items[i].filetype == kIfReg && !ustar.items[i].is_hardlink) mini[found++] = ustar.items[i];
    }
    const std::pair<const char*, WriteSpec> protos[4] = {
        {"auto_0.tar",    {"pax", nullptr, nullptr, nullptr, 1}},
        {"auto_1.tar.gz", {"pax", "gzip", "gzip:!timestamp", nullptr, 1}},
        {"auto_2.zip",    {"zip", nullptr, nullptr, nullptr, 0}},
        {"auto_3.cpio",   {"newc", nullptr, nullptr, nullptr, 1}},
    };
    for (const auto& [fname, spec] : protos) {
        c_eng->write_archive(state, EntryList{mini, found}, &spec, 0, nullptr);
        ByteSlice o = c_eng->last_output(state);
        write_bytes(adir / fname, o.data, o.len);
    }

    materialize_disk_tree(fixtures_dir / "disk_tree", store.owned_bundle("disk_tree_1500"));
    c_eng->destroy(state);
    std::fprintf(stderr, "[gen] Generated canonical archives and disk_tree in %s\n", fixtures_dir.c_str());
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

    FixtureStore store{fs::path(fixtures_dir), {}, {}, {}, {}, {}};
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
        int samples = (override_samples >= 0) ? override_samples : (smoke ? 1 : 5);
        std::vector<double> sample_ms;
        sample_ms.reserve(static_cast<size_t>(samples));
        EngineChecksum chk{};
        uint64_t sink = 0;

        if (w.kind != Kind::MtRead) {
            void* match_prep = (w.kind == Kind::Match) ? eng->match_prepare(store.bundle(w.input_name)) : nullptr;
            std::string disk_dir = (w.kind == Kind::DiskRead) ? (store.root / w.input_name).string() : std::string();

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
                            sink ^= eng->read_archive(state, store.archive(w.input_name), &w.rspec, v, &tmp); break;
                        case Kind::Write:
                            sink ^= eng->write_archive(state, store.bundle(w.input_name), &w.wspec, v, &tmp); break;
                        case Kind::Autodetect:
                            sink ^= eng->autodetect_batch(state, store.batch(w.input_name), v, &tmp); break;
                        case Kind::Match:
                            sink ^= eng->match_run(match_prep, kMatchExcludes, 10, kMatchIncludes, 10, kMatchCutoffMtime, v, &tmp); break;
                        case Kind::LinkResolve:
                            sink ^= eng->linkresolve(state, store.bundle(w.input_name), w.sub_arg, v, &tmp); break;
                        case Kind::DiskRead:
                            sink ^= eng->disk_read(state, disk_dir.c_str(), v, &tmp); break;
                        case Kind::DiskExtract:
                            sink ^= eng->disk_extract(state, store.archive(w.input_name), ext_dir.c_str(), v, &tmp); break;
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
            ByteSliceList batch = store.batch(w.input_name);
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
