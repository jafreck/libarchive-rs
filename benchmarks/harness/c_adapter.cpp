#include "engine.h"

#include <archive.h>
#include <archive_entry.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

static constexpr size_t WRITE_BUF_CAPACITY = 64ULL * 1024ULL * 1024ULL;
static constexpr int64_t MATCH_CUTOFF_MTIME = 1700000000LL - 86400LL * 10LL;

static const char* const kMatchExcludePatterns[] = {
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
};

static const char* const kMatchIncludePatterns[] = {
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
};

inline void check_ok(struct archive* a, int rc, const char* ctx) {
    if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN) {
        std::fprintf(stderr, "C libarchive error in %s: rc=%d msg=%s\n",
                     ctx, rc, a ? archive_error_string(a) : "(null)");
        std::exit(1);
    }
}

inline void set_c_pathname(struct archive_entry* e, ByteSlice s) {
    char buf[512];
    if (s.len < sizeof(buf)) {
        std::memcpy(buf, s.data, s.len);
        buf[s.len] = '\0';
        archive_entry_copy_pathname(e, buf);
    } else {
        std::string tmp(reinterpret_cast<const char*>(s.data), s.len);
        archive_entry_copy_pathname(e, tmp.c_str());
    }
}

inline void set_c_hardlink(struct archive_entry* e, ByteSlice s) {
    char buf[512];
    if (s.len < sizeof(buf)) {
        std::memcpy(buf, s.data, s.len);
        buf[s.len] = '\0';
        archive_entry_copy_hardlink(e, buf);
    } else {
        std::string tmp(reinterpret_cast<const char*>(s.data), s.len);
        archive_entry_copy_hardlink(e, tmp.c_str());
    }
}

inline void set_c_symlink(struct archive_entry* e, ByteSlice s) {
    char buf[512];
    if (s.len < sizeof(buf)) {
        std::memcpy(buf, s.data, s.len);
        buf[s.len] = '\0';
        archive_entry_copy_symlink(e, buf);
    } else {
        std::string tmp(reinterpret_cast<const char*>(s.data), s.len);
        archive_entry_copy_symlink(e, tmp.c_str());
    }
}

void populate_entry(struct archive_entry* e, const EntrySpec& s, bool allow_hardlink = true) {
    archive_entry_clear(e);
    set_c_pathname(e, s.path);
    archive_entry_set_filetype(e, s.filetype);
    archive_entry_set_perm(e, s.perm);
    archive_entry_set_mtime(e, static_cast<time_t>(s.mtime_sec), static_cast<long>(s.mtime_nsec));
    archive_entry_set_uid(e, 1000);
    archive_entry_set_gid(e, 1000);
    archive_entry_set_uname(e, "bench");
    archive_entry_set_gname(e, "bench");
    archive_entry_set_nlink(e, s.nlink);
    archive_entry_set_ino64(e, static_cast<la_int64_t>(s.ino));
    archive_entry_set_dev(e, static_cast<dev_t>(s.dev));

    if (s.link.len > 0) {
        if (s.is_hardlink) {
            if (allow_hardlink) {
                set_c_hardlink(e, s.link);
            }
        } else {
            set_c_symlink(e, s.link);
        }
    }

    if (s.filetype == AE_IFREG && !(s.is_hardlink && allow_hardlink)) {
        archive_entry_set_size(e, static_cast<la_int64_t>(s.logical_size));
    } else {
        archive_entry_set_size(e, 0);
    }

    for (size_t i = 0; i < s.sparse_count; ++i) {
        archive_entry_sparse_add_entry(e, s.sparse[i].offset, s.sparse[i].length);
    }
    for (size_t i = 0; i < s.xattr_count; ++i) {
        std::string k(reinterpret_cast<const char*>(s.xattrs[i].name.data), s.xattrs[i].name.len);
        archive_entry_xattr_add_entry(e, k.c_str(), s.xattrs[i].value.data, s.xattrs[i].value.len);
    }
}

struct CState {
    FixturePack fp;
    std::vector<uint8_t> out_buf;
    size_t out_used = 0;
    std::vector<struct archive_entry*> match_entries;

    explicit CState(const FixturePack* f) : fp(*f), out_buf(WRITE_BUF_CAPACITY, 0) {
        // Pre-fault write buffer pages once during setup.
        for (size_t i = 0; i < out_buf.size(); i += 4096) {
            out_buf[i] = 0;
        }
        match_entries.reserve(fp.match_entries_50k.count);
        for (size_t i = 0; i < fp.match_entries_50k.count; ++i) {
            struct archive_entry* e = archive_entry_new();
            populate_entry(e, fp.match_entries_50k.items[i]);
            match_entries.push_back(e);
        }
    }

    ~CState() {
        for (auto* e : match_entries) {
            archive_entry_free(e);
        }
    }
};

uint64_t read_archive_memory(
    ByteSlice bytes,
    int format_mode,  // 0=all, 1=zip_streamable, 2=zip_seekable
    const char* passphrase,
    bool skip_data,
    bool is_mtree,
    bool is_sparse,
    int verify,
    EngineChecksum* out
) {
    struct archive* a = archive_read_new();
    check_ok(a, archive_read_support_filter_all(a), "support_filter_all");
    if (format_mode == 1) {
        check_ok(a, archive_read_support_format_zip_streamable(a), "support_format_zip_streamable");
    } else if (format_mode == 2) {
        check_ok(a, archive_read_support_format_zip_seekable(a), "support_format_zip_seekable");
    } else {
        check_ok(a, archive_read_support_format_all(a), "support_format_all");
    }
    if (passphrase) {
        check_ok(a, archive_read_add_passphrase(a, passphrase), "add_passphrase");
    }
    check_ok(a, archive_read_open_memory(a, bytes.data, bytes.len), "open_memory");

    struct archive_entry* entry = archive_entry_new();
    uint64_t sink = 0;
    uint64_t h = bench_fnv1a_init();
    int64_t entry_count = 0;
    int64_t logical_bytes = 0;

    while (true) {
        int rc = archive_read_next_header2(a, entry);
        if (rc == ARCHIVE_EOF) break;
        check_ok(a, rc, "next_header2");

        entry_count++;
        const char* p = archive_entry_pathname(entry);
        size_t plen = p ? std::strlen(p) : 0;
        uint32_t ftype = static_cast<uint32_t>(archive_entry_filetype(entry)) & 0170000U;
        int64_t esize = static_cast<int64_t>(archive_entry_size(entry));

        if (verify) {
            if (plen > 0) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), plen);
            uint8_t nul = 0;
            h = bench_fnv1a_bytes(h, &nul, 1);
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(ftype));
            if (is_mtree || skip_data) {
                h = bench_fnv1a_u64(h, static_cast<uint64_t>(esize));
            }
        } else {
            sink ^= static_cast<uint64_t>(plen) + static_cast<uint64_t>(esize);
        }

        if (is_mtree) {
            logical_bytes += esize;
            continue;
        }
        if (skip_data) {
            check_ok(a, archive_read_data_skip(a), "read_data_skip");
            logical_bytes += esize;
            continue;
        }

        const void* buff = nullptr;
        size_t sz = 0;
        la_int64_t offset = 0;
        int64_t expected_off = 0;
        alignas(64) uint8_t consume_buf[65536];
        while (true) {
            int drc = archive_read_data_block(a, &buff, &sz, &offset);
            if (drc == ARCHIVE_EOF) break;
            check_ok(a, drc, "read_data_block");
            if (sz > 0) {
                const uint8_t* ptr = static_cast<const uint8_t*>(buff);
                logical_bytes += static_cast<int64_t>(sz);
                if (verify) {
                    if (is_sparse && static_cast<int64_t>(offset) != expected_off) {
                        h = bench_fnv1a_u64(h, static_cast<uint64_t>(offset));
                    }
                    h = bench_fnv1a_bytes(h, ptr, sz);
                    expected_off = static_cast<int64_t>(offset) + static_cast<int64_t>(sz);
                } else {
                    // Materialize every payload byte into a warm 64 KiB caller buffer so
                    // zero-copy memory pointers cannot skip reading RAM.
                    size_t pos = 0;
                    while (pos < sz) {
                        size_t take = sz - pos;
                        if (take > sizeof(consume_buf)) take = sizeof(consume_buf);
                        std::memcpy(consume_buf, ptr + pos, take);
                        asm volatile("" : : "r"(consume_buf) : "memory");
                        sink += static_cast<uint64_t>(take) ^ static_cast<uint64_t>(consume_buf[0]) ^
                                static_cast<uint64_t>(consume_buf[take - 1]);
                        pos += take;
                    }
                }
            }
        }
    }

    archive_entry_free(entry);
    check_ok(a, archive_read_close(a), "read_close");
    archive_read_free(a);

    if (verify && out) {
        out->entry_count = entry_count;
        out->logical_bytes = logical_bytes;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return sink ^ static_cast<uint64_t>(logical_bytes);
}

template <typename ConfigureFn>
uint64_t write_archive_memory(
    CState* st,
    EntryList entries,
    ConfigureFn configure,
    bool allow_hardlink,
    int verify,
    EngineChecksum* out
) {
    struct archive* a = archive_write_new();
    configure(a);
    st->out_used = 0;
    check_ok(a, archive_write_open_memory(a, st->out_buf.data(), st->out_buf.size(), &st->out_used), "write_open_memory");

    struct archive_entry* e = archive_entry_new();
    int64_t logical_bytes = 0;
    for (size_t i = 0; i < entries.count; ++i) {
        const EntrySpec& s = entries.items[i];
        populate_entry(e, s, allow_hardlink);
        check_ok(a, archive_write_header(a, e), "write_header");
        if (s.filetype == AE_IFREG && !(s.is_hardlink && allow_hardlink) && s.payload.len > 0) {
            const uint8_t* ptr = s.payload.data;
            size_t rem = s.payload.len;
            while (rem > 0) {
                la_ssize_t n = archive_write_data(a, ptr, rem);
                if (n < 0) {
                    std::fprintf(stderr, "C archive_write_data failed: %s\n", archive_error_string(a));
                    std::exit(1);
                }
                ptr += static_cast<size_t>(n);
                rem -= static_cast<size_t>(n);
            }
            logical_bytes += static_cast<int64_t>(s.payload.len);
        }
        check_ok(a, archive_write_finish_entry(a), "write_finish_entry");
    }

    archive_entry_free(e);
    check_ok(a, archive_write_close(a), "write_close");
    archive_write_free(a);

    if (verify && out) {
        out->entry_count = static_cast<int64_t>(entries.count);
        out->logical_bytes = logical_bytes;
        out->output_bytes = static_cast<int64_t>(st->out_used);
        out->digest_u64 = 0;
    }
    uint64_t sink = static_cast<uint64_t>(st->out_used);
    if (st->out_used > 0) {
        sink ^= static_cast<uint64_t>(st->out_buf[0]) ^ static_cast<uint64_t>(st->out_buf[st->out_used - 1]);
    }
    return sink;
}

uint64_t run_autodetect_200(const FixturePack& fp, int verify, EngineChecksum* out) {
    uint64_t sink = 0;
    uint64_t h = bench_fnv1a_init();
    int64_t total_entries = 0;
    int64_t total_bytes = 0;
    struct archive_entry* e = archive_entry_new();

    for (size_t i = 0; i < fp.autodetect_batch.count; ++i) {
        ByteSlice b = fp.autodetect_batch.items[i];
        struct archive* a = archive_read_new();
        check_ok(a, archive_read_support_filter_all(a), "auto filter_all");
        check_ok(a, archive_read_support_format_all(a), "auto format_all");
        check_ok(a, archive_read_open_memory(a, b.data, b.len), "auto open_memory");
        int rc = archive_read_next_header2(a, e);
        check_ok(a, rc, "auto next_header2");
        int fmt = archive_format(a) & ARCHIVE_FORMAT_BASE_MASK;
        int flt = archive_filter_code(a, 0);
        const char* p = archive_entry_pathname(e);
        size_t plen = p ? std::strlen(p) : 0;
        total_entries++;
        total_bytes += static_cast<int64_t>(b.len);
        if (verify) {
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(fmt));
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(flt));
            if (plen > 0) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), plen);
        } else {
            sink ^= static_cast<uint64_t>(fmt ^ flt) + static_cast<uint64_t>(plen);
        }
        archive_read_close(a);
        archive_read_free(a);
    }

    archive_entry_free(e);
    if (verify && out) {
        out->entry_count = total_entries;
        out->logical_bytes = total_bytes;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return sink ^ static_cast<uint64_t>(total_entries);
}

uint64_t run_match_50k(CState* st, int verify, EngineChecksum* out) {
    struct archive* m = archive_match_new();
    for (const char* pat : kMatchExcludePatterns) {
        check_ok(m, archive_match_exclude_pattern(m, pat), "match exclude_pattern");
    }
    for (const char* pat : kMatchIncludePatterns) {
        check_ok(m, archive_match_include_pattern(m, pat), "match include_pattern");
    }
    check_ok(m, archive_match_include_time(m, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER, MATCH_CUTOFF_MTIME, 0),
             "match include_time");

    int64_t excluded_cnt = 0;
    uint64_t h = bench_fnv1a_init();
    for (size_t i = 0; i < st->match_entries.size(); ++i) {
        int ex = archive_match_excluded(m, st->match_entries[i]);
        if (ex) excluded_cnt++;
        if (verify) {
            h = bench_fnv1a_u64(h, (static_cast<uint64_t>(i) << 1) | static_cast<uint64_t>(ex ? 1 : 0));
        }
    }
    archive_match_free(m);

    if (verify && out) {
        out->entry_count = static_cast<int64_t>(st->match_entries.size());
        out->logical_bytes = excluded_cnt;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return static_cast<uint64_t>(excluded_cnt);
}

uint64_t run_linkresolver_50k(const FixturePack& fp, int strategy_fmt, int verify, EngineChecksum* out) {
    struct archive_entry_linkresolver* lr = archive_entry_linkresolver_new();
    archive_entry_linkresolver_set_strategy(lr, strategy_fmt);

    int64_t emitted = 0;
    int64_t hardlinked = 0;
    uint64_t h = bench_fnv1a_init();

    auto inspect_out = [&](struct archive_entry* e) {
        if (!e) return;
        emitted++;
        const char* hl = archive_entry_hardlink(e);
        if (hl != nullptr) hardlinked++;
        if (verify) {
            const char* p = archive_entry_pathname(e);
            if (p) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), std::strlen(p));
            if (hl) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(hl), std::strlen(hl));
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(archive_entry_size(e)));
        }
        archive_entry_free(e);
    };

    for (size_t i = 0; i < fp.link_entries_50k.count; ++i) {
        const EntrySpec& s = fp.link_entries_50k.items[i];
        struct archive_entry* e = archive_entry_new();
        set_c_pathname(e, s.path);
        archive_entry_set_filetype(e, s.filetype);
        archive_entry_set_nlink(e, s.nlink);
        archive_entry_set_ino64(e, static_cast<la_int64_t>(s.ino));
        archive_entry_set_dev(e, static_cast<dev_t>(s.dev));
        archive_entry_set_size(e, static_cast<la_int64_t>(s.logical_size));

        struct archive_entry* f = nullptr;
        archive_entry_linkify(lr, &e, &f);
        inspect_out(e);
        inspect_out(f);
    }

    // Flush deferred entries (newc)
    while (true) {
        struct archive_entry* e = nullptr;
        struct archive_entry* f = nullptr;
        archive_entry_linkify(lr, &e, &f);
        if (!e && !f) break;
        inspect_out(e);
        inspect_out(f);
    }

    archive_entry_linkresolver_free(lr);

    if (verify && out) {
        out->entry_count = emitted;
        out->logical_bytes = hardlinked;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return static_cast<uint64_t>(emitted) ^ (static_cast<uint64_t>(hardlinked) << 16);
}

uint64_t run_disk_read_1500(CState* st, int verify, EngineChecksum* out) {
    struct archive* disk = archive_read_disk_new();
    check_ok(disk, archive_read_disk_set_symlink_physical(disk), "disk symlink_physical");
    check_ok(disk, archive_read_disk_set_behavior(disk, ARCHIVE_READDISK_NO_ACL | ARCHIVE_READDISK_NO_XATTR | ARCHIVE_READDISK_NO_FFLAGS),
             "disk behavior");
    check_ok(disk, archive_read_disk_open(disk, st->fp.disk_tree_dir), "disk open");

    struct archive_entry* e = archive_entry_new();
    std::string prefix = std::string(st->fp.disk_tree_dir);
    if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');

    int64_t entry_count = 0;
    int64_t logical_bytes = 0;
    uint64_t fold_xor = 0;
    uint64_t sink = 0;

    while (true) {
        int rc = archive_read_next_header2(disk, e);
        if (rc == ARCHIVE_EOF) break;
        check_ok(disk, rc, "disk next_header2");
        archive_read_disk_descend(disk);

        const char* p = archive_entry_pathname(e);
        std::string rel = p ? std::string(p) : std::string();
        if (rel == st->fp.disk_tree_dir || rel + "/" == prefix) {
            continue;  // skip root dir itself for exact cross-engine parity
        }
        if (rel.rfind(prefix, 0) == 0) {
            rel = rel.substr(prefix.size());
        }

        entry_count++;
        uint32_t ftype = static_cast<uint32_t>(archive_entry_filetype(e)) & 0170000U;
        uint64_t eh = bench_fnv1a_init();
        if (verify) {
            eh = bench_fnv1a_bytes(eh, reinterpret_cast<const uint8_t*>(rel.data()), rel.size());
            eh = bench_fnv1a_u64(eh, ftype);
        }

        if (ftype == AE_IFREG) {
            const void* buff = nullptr;
            size_t sz = 0;
            la_int64_t off = 0;
            while (true) {
                int drc = archive_read_data_block(disk, &buff, &sz, &off);
                if (drc == ARCHIVE_EOF) break;
                check_ok(disk, drc, "disk read_data_block");
                if (sz > 0) {
                    const uint8_t* ptr = static_cast<const uint8_t*>(buff);
                    logical_bytes += static_cast<int64_t>(sz);
                    if (verify) {
                        eh = bench_fnv1a_bytes(eh, ptr, sz);
                    } else {
                        sink += static_cast<uint64_t>(sz) ^ ptr[0];
                    }
                }
            }
        }
        if (verify) fold_xor ^= eh;
    }

    archive_entry_free(e);
    archive_read_close(disk);
    archive_read_free(disk);

    if (verify && out) {
        out->entry_count = entry_count;
        out->logical_bytes = logical_bytes;
        out->output_bytes = 0;
        out->digest_u64 = fold_xor;
    }
    return sink ^ static_cast<uint64_t>(logical_bytes);
}

uint64_t run_disk_extract_1500(CState* st, const char* scratch_dir, int verify, EngineChecksum* out) {
    char saved_cwd[4096];
    if (!getcwd(saved_cwd, sizeof(saved_cwd))) {
        std::fprintf(stderr, "getcwd failed\n");
        std::exit(1);
    }
    if (chdir(scratch_dir) != 0) {
        std::fprintf(stderr, "chdir(%s) failed\n", scratch_dir);
        std::exit(1);
    }

    struct archive* a = archive_read_new();
    check_ok(a, archive_read_support_format_tar(a), "extract support_tar");
    check_ok(a, archive_read_open_memory(a, st->fp.arch_disk_tree_tar.data, st->fp.arch_disk_tree_tar.len),
             "extract open_memory");

    struct archive* ext = archive_write_disk_new();
    int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM |
                ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS |
                ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    check_ok(ext, archive_write_disk_set_options(ext, flags), "extract set_options");

    struct archive_entry* entry = archive_entry_new();
    int64_t entry_count = 0;
    int64_t logical_bytes = 0;
    uint64_t h = bench_fnv1a_init();
    uint64_t sink = 0;

    while (true) {
        int rc = archive_read_next_header2(a, entry);
        if (rc == ARCHIVE_EOF) break;
        check_ok(a, rc, "extract next_header2");
        check_ok(ext, archive_write_header(ext, entry), "extract write_header");

        entry_count++;
        if (verify) {
            const char* p = archive_entry_pathname(entry);
            if (p) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), std::strlen(p));
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(archive_entry_filetype(entry)) & 0170000U);
        }

        if (archive_entry_size(entry) > 0) {
            const void* buff = nullptr;
            size_t sz = 0;
            la_int64_t off = 0;
            while (true) {
                int drc = archive_read_data_block(a, &buff, &sz, &off);
                if (drc == ARCHIVE_EOF) break;
                check_ok(a, drc, "extract read_data_block");
                check_ok(ext, archive_write_data_block(ext, buff, sz, off), "extract write_data_block");
                logical_bytes += static_cast<int64_t>(sz);
                if (verify && sz > 0) {
                    h = bench_fnv1a_bytes(h, static_cast<const uint8_t*>(buff), sz);
                } else {
                    sink += static_cast<uint64_t>(sz);
                }
            }
        }
        check_ok(ext, archive_write_finish_entry(ext), "extract finish_entry");
    }

    archive_entry_free(entry);
    check_ok(ext, archive_write_close(ext), "extract close");
    archive_write_free(ext);
    archive_read_close(a);
    archive_read_free(a);

    if (chdir(saved_cwd) != 0) {
        std::fprintf(stderr, "restore chdir failed\n");
        std::exit(1);
    }

    if (verify && out) {
        out->entry_count = entry_count;
        out->logical_bytes = logical_bytes;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return sink ^ static_cast<uint64_t>(entry_count);
}

void* c_create(const FixturePack* fixtures) { return new CState(fixtures); }
void c_destroy(void* state) { delete static_cast<CState*>(state); }
const char* c_version(void) { return archive_version_string(); }
const char* c_version_details(void) { return archive_version_details(); }

ByteSlice c_last_output(void* state) {
    auto* st = static_cast<CState*>(state);
    return ByteSlice{st->out_buf.data(), st->out_used};
}

int c_verify_archive_bytes(
    void* /*state*/,
    ByteSlice archive_bytes,
    const char* passphrase,
    int is_mtree,
    int is_sparse,
    EngineChecksum* out
) {
    (void)read_archive_memory(archive_bytes, 0, passphrase, false, is_mtree != 0, is_sparse != 0, 1, out);
    return 0;
}

uint64_t c_run_op(void* state, OpId op, const WorkloadParams* wp, int verify, EngineChecksum* out) {
    auto* st = static_cast<CState*>(state);
    const FixturePack& fp = st->fp;
    char lvl_buf[16];
    std::snprintf(lvl_buf, sizeof(lvl_buf), "%d", wp ? wp->compression_level : 0);

    switch (op) {
        // ---- Scope 1: TAR Family ----
        case OP_TAR_PAX_WRITE_LARGE_32M:
            return write_archive_memory(st, fp.large_stream, [](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
            }, true, verify, out);
        case OP_TAR_PAX_READ_LARGE_32M:
            return read_archive_memory(fp.arch_pax_large_32m, 0, nullptr, false, false, false, verify, out);

        case OP_TAR_PAX_WRITE_SMALL_5K: {
            if (wp && wp->mode == 1) {
                return write_archive_memory(st, fp.disk_tree_1500, [](struct archive* a) {
                    check_ok(a, archive_write_set_format_pax(a), "pax disk");
                }, true, verify, out);
            }
            if (wp && wp->mode >= 2 && wp->mode <= 5) {
                // Mini archives for autodetect batch (2 small entries from small_tree_ustar regular files)
                EntrySpec mini[2];
                size_t found = 0;
                for (size_t i = 0; i < fp.small_tree_ustar.count && found < 2; ++i) {
                    if (fp.small_tree_ustar.items[i].filetype == AE_IFREG && !fp.small_tree_ustar.items[i].is_hardlink) {
                        mini[found++] = fp.small_tree_ustar.items[i];
                    }
                }
                EntryList list{mini, found};
                int m = wp->mode;
                return write_archive_memory(st, list, [m](struct archive* a) {
                    if (m == 2) check_ok(a, archive_write_set_format_pax(a), "mini pax");
                    else if (m == 3) {
                        check_ok(a, archive_write_set_format_pax(a), "mini targz");
                        check_ok(a, archive_write_add_filter_gzip(a), "mini gz");
                        check_ok(a, archive_write_set_filter_option(a, "gzip", "timestamp", nullptr), "mini gz !ts");
                    } else if (m == 4) {
                        check_ok(a, archive_write_set_format_zip(a), "mini zip");
                    } else {
                        check_ok(a, archive_write_set_format_cpio_newc(a), "mini cpio");
                    }
                }, true, verify, out);
            }
            return write_archive_memory(st, fp.small_tree_pax, [](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
            }, true, verify, out);
        }
        case OP_TAR_PAX_READ_SMALL_5K:
            return read_archive_memory(fp.arch_pax_small_5k, 0, nullptr, false, false, false, verify, out);
        case OP_TAR_PAX_SKIP_SMALL_5K:
            return read_archive_memory(fp.arch_pax_small_5k, 0, nullptr, true, false, false, verify, out);
        case OP_TAR_USTAR_WRITE_5K:
            return write_archive_memory(st, fp.small_tree_ustar, [](struct archive* a) {
                check_ok(a, archive_write_set_format_ustar(a), "ustar");
            }, true, verify, out);
        case OP_TAR_USTAR_READ_5K:
            return read_archive_memory(fp.arch_ustar_small_5k, 0, nullptr, false, false, false, verify, out);
        case OP_TAR_PAX_SPARSE_WRITE:
            return write_archive_memory(st, fp.sparse_pax, [](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax sparse");
            }, true, verify, out);
        case OP_TAR_PAX_SPARSE_READ:
            return read_archive_memory(fp.arch_pax_sparse, 0, nullptr, false, false, true, verify, out);

        // ---- Scope 1: ZIP Uncompressed ----
        case OP_ZIP_STORE_WRITE_8M: {
            bool zip64_5k = (wp && wp->mode == 1);
            EntryList list = zip64_5k ? fp.small_tree_pax : fp.codec_8m;
            return write_archive_memory(st, list, [zip64_5k](struct archive* a) {
                check_ok(a, archive_write_set_format_zip(a), "zip");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression", "store"), "zip store");
                if (zip64_5k) {
                    check_ok(a, archive_write_set_format_option(a, "zip", "zip64", "1"), "zip64");
                }
            }, false, verify, out);
        }
        case OP_ZIP_STORE_READ_STREAM_8M:
            return read_archive_memory(fp.arch_zip_store_8m, 1, nullptr, false, false, false, verify, out);
        case OP_ZIP_STORE_READ_SEEK_8M:
            return read_archive_memory(fp.arch_zip_store_8m, 2, nullptr, false, false, false, verify, out);
        case OP_ZIP64_STORE_READ_SMALL_5K:
            return read_archive_memory(fp.arch_zip64_store_5k, 2, nullptr, false, false, false, verify, out);

        // ---- Scope 1: Other Containers ----
        case OP_CPIO_NEWC_WRITE_5K:
            return write_archive_memory(st, fp.small_tree_ustar, [](struct archive* a) {
                check_ok(a, archive_write_set_format_cpio_newc(a), "cpio_newc");
            }, true, verify, out);
        case OP_CPIO_NEWC_READ_5K:
            return read_archive_memory(fp.arch_cpio_newc_5k, 0, nullptr, false, false, false, verify, out);
        case OP_AR_BSD_WRITE_8M:
            return write_archive_memory(st, fp.ar_flat_8m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_ar_bsd(a), "ar_bsd");
            }, false, verify, out);
        case OP_AR_BSD_READ_8M:
            return read_archive_memory(fp.arch_ar_bsd_8m, 0, nullptr, false, false, false, verify, out);
        case OP_7ZIP_STORE_WRITE_8M:
            return write_archive_memory(st, fp.codec_8m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_7zip(a), "7zip");
                check_ok(a, archive_write_set_format_option(a, "7zip", "compression", "store"), "7zip store");
            }, false, verify, out);
        case OP_7ZIP_STORE_READ_8M:
            return read_archive_memory(fp.arch_7zip_store_8m, 0, nullptr, false, false, false, verify, out);
        case OP_ISO9660_WRITE_4M:
            return write_archive_memory(st, fp.iso_tree_4m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_iso9660(a), "iso9660");
                check_ok(a, archive_write_set_format_option(a, "iso9660", "rockridge", "1"), "iso rr");
                check_ok(a, archive_write_set_format_option(a, "iso9660", "joliet", "1"), "iso joliet");
            }, false, verify, out);
        case OP_ISO9660_READ_4M:
            return read_archive_memory(fp.arch_iso9660_4m, 0, nullptr, false, false, false, verify, out);
        case OP_MTREE_WRITE_5K:
            return write_archive_memory(st, fp.small_tree_ustar, [](struct archive* a) {
                check_ok(a, archive_write_set_format_mtree(a), "mtree");
            }, false, verify, out);
        case OP_MTREE_READ_5K:
            return read_archive_memory(fp.arch_mtree_5k, 0, nullptr, false, true, false, verify, out);
        case OP_XAR_NONE_WRITE_4M:
            return write_archive_memory(st, fp.xar_tree_4m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_xar(a), "xar");
                check_ok(a, archive_write_set_format_option(a, "xar", "compression", "none"), "xar none");
            }, false, verify, out);
        case OP_XAR_NONE_READ_4M:
            return read_archive_memory(fp.arch_xar_none_4m, 0, nullptr, false, false, false, verify, out);
        case OP_WARC_WRITE_4M:
            return write_archive_memory(st, fp.warc_4m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_warc(a), "warc");
            }, false, verify, out);
        case OP_WARC_READ_4M:
            return read_archive_memory(fp.arch_warc_4m, 0, nullptr, false, false, false, verify, out);

        // ---- Scope 2: Compressed TAR Read ----
        case OP_TARGZ_READ_8M:
            return read_archive_memory(fp.arch_targz_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARBZ2_READ_8M:
            return read_archive_memory(fp.arch_tarbz2_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARXZ_READ_2M:
            return read_archive_memory(fp.arch_tarxz_2m, 0, nullptr, false, false, false, verify, out);
        case OP_TARZST_READ_8M:
            return read_archive_memory(fp.arch_tarzst_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARLZ4_READ_8M:
            return read_archive_memory(fp.arch_tarlz4_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARZ_READ_8M:
            return read_archive_memory(fp.arch_tarZ_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARB64_READ_8M:
            return read_archive_memory(fp.arch_tarb64_8m, 0, nullptr, false, false, false, verify, out);
        case OP_TARGZ_B64_READ_8M:
            return read_archive_memory(fp.arch_targz_b64_8m, 0, nullptr, false, false, false, verify, out);

        // ---- Scope 2: Compressed TAR Write ----
        case OP_TARGZ_WRITE_L1_8M:
        case OP_TARGZ_WRITE_L6_8M: {
            EntryList list = (wp && wp->mode == 10) ? fp.mt_item_256k : fp.codec_8m;
            return write_archive_memory(st, list, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_gzip(a), "gzip");
                check_ok(a, archive_write_set_filter_option(a, "gzip", "compression-level", lvl_buf), "gzip level");
                check_ok(a, archive_write_set_filter_option(a, "gzip", "timestamp", nullptr), "gzip !ts");
            }, false, verify, out);
        }
        case OP_TARBZ2_WRITE_L9_8M:
            return write_archive_memory(st, fp.codec_8m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_bzip2(a), "bzip2");
                check_ok(a, archive_write_set_filter_option(a, "bzip2", "compression-level", lvl_buf), "bz2 level");
            }, false, verify, out);
        case OP_TARXZ_WRITE_L1_2M:
        case OP_TARXZ_WRITE_L6_2M:
            return write_archive_memory(st, fp.heavy_codec_2m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_xz(a), "xz");
                check_ok(a, archive_write_set_filter_option(a, "xz", "compression-level", lvl_buf), "xz level");
                (void)archive_write_set_filter_option(a, "xz", "threads", "1");
            }, false, verify, out);
        case OP_TARZST_WRITE_L1_8M:
        case OP_TARZST_WRITE_L3_8M:
            return write_archive_memory(st, fp.codec_8m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_zstd(a), "zstd");
                check_ok(a, archive_write_set_filter_option(a, "zstd", "compression-level", lvl_buf), "zstd level");
                (void)archive_write_set_filter_option(a, "zstd", "threads", "1");
            }, false, verify, out);
        case OP_TARLZ4_WRITE_8M:
            return write_archive_memory(st, fp.codec_8m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_lz4(a), "lz4");
                check_ok(a, archive_write_set_filter_option(a, "lz4", "compression-level", lvl_buf), "lz4 level");
            }, false, verify, out);
        case OP_TARZ_WRITE_8M:
            return write_archive_memory(st, fp.codec_8m, [](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                check_ok(a, archive_write_add_filter_compress(a), "compress");
            }, false, verify, out);
        case OP_TARB64_WRITE_8M: {
            bool stacked = (wp && wp->mode == 1);
            return write_archive_memory(st, fp.codec_8m, [stacked, &lvl_buf](struct archive* a) {
                check_ok(a, archive_write_set_format_pax(a), "pax");
                if (stacked) {
                    check_ok(a, archive_write_add_filter_gzip(a), "gzip");
                    check_ok(a, archive_write_set_filter_option(a, "gzip", "compression-level", lvl_buf), "gzip level");
                    check_ok(a, archive_write_set_filter_option(a, "gzip", "timestamp", nullptr), "gzip !ts");
                }
                check_ok(a, archive_write_add_filter_b64encode(a), "b64encode");
            }, false, verify, out);
        }

        // ---- Scope 2: Compressed & Encrypted Formats ----
        case OP_ZIP_DEFLATE_WRITE_8M: {
            EntryList list = (wp && wp->mode == 10) ? fp.mt_item_256k : fp.codec_8m;
            return write_archive_memory(st, list, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_zip(a), "zip");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression", "deflate"), "zip deflate");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression-level", lvl_buf), "zip level");
            }, false, verify, out);
        }
        case OP_ZIP_DEFLATE_READ_8M:
            return read_archive_memory(fp.arch_zip_deflate_8m, 0, nullptr, false, false, false, verify, out);
        case OP_ZIP_ZSTD_WRITE_8M:
            return write_archive_memory(st, fp.codec_8m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_zip(a), "zip");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression", "zstd"), "zip zstd");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression-level", lvl_buf), "zip zstd lvl");
                (void)archive_write_set_format_option(a, "zip", "threads", "1");
            }, false, verify, out);
        case OP_ZIP_ZSTD_READ_8M:
            return read_archive_memory(fp.arch_zip_zstd_8m, 0, nullptr, false, false, false, verify, out);
        case OP_ZIP_AES256_WRITE_4M:
            return write_archive_memory(st, fp.codec_4m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_zip(a), "zip");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression", "deflate"), "zip deflate");
                check_ok(a, archive_write_set_format_option(a, "zip", "compression-level", lvl_buf), "zip level");
                check_ok(a, archive_write_set_format_option(a, "zip", "encryption", "aes256"), "zip aes256");
                check_ok(a, archive_write_set_passphrase(a, wp->passphrase), "zip passphrase");
            }, false, verify, out);
        case OP_ZIP_AES256_READ_4M:
            return read_archive_memory(fp.arch_zip_aes256_4m, 0, wp ? wp->passphrase : nullptr, false, false, false, verify, out);
        case OP_7ZIP_LZMA2_WRITE_2M:
            return write_archive_memory(st, fp.heavy_codec_2m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_7zip(a), "7zip");
                check_ok(a, archive_write_set_format_option(a, "7zip", "compression", "lzma2"), "7z lzma2");
                check_ok(a, archive_write_set_format_option(a, "7zip", "compression-level", lvl_buf), "7z lvl");
                (void)archive_write_set_format_option(a, "7zip", "threads", "1");
            }, false, verify, out);
        case OP_7ZIP_LZMA2_READ_2M:
            return read_archive_memory(fp.arch_7zip_lzma2_2m, 0, nullptr, false, false, false, verify, out);
        case OP_7ZIP_PPMD_WRITE_2M:
            return write_archive_memory(st, fp.heavy_codec_2m, [&](struct archive* a) {
                check_ok(a, archive_write_set_format_7zip(a), "7zip");
                check_ok(a, archive_write_set_format_option(a, "7zip", "compression", "ppmd"), "7z ppmd");
                check_ok(a, archive_write_set_format_option(a, "7zip", "compression-level", lvl_buf), "7z ppmd lvl");
            }, false, verify, out);
        case OP_7ZIP_PPMD_READ_2M:
            return read_archive_memory(fp.arch_7zip_ppmd_2m, 0, nullptr, false, false, false, verify, out);

        // ---- Scope 3: Core Subsystems ----
        case OP_AUTODETECT_OPEN_200:
            return run_autodetect_200(fp, verify, out);
        case OP_MATCH_GLOB_MTIME_50K:
            return run_match_50k(st, verify, out);
        case OP_LINKRESOLVER_TAR_50K:
            return run_linkresolver_50k(fp, ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE, verify, out);
        case OP_LINKRESOLVER_NEWC_50K:
            return run_linkresolver_50k(fp, ARCHIVE_FORMAT_CPIO_SVR4_NOCRC, verify, out);

        // ---- Scope 4: Real Disk I/O ----
        case OP_DISK_READ_TREE_1500:
            return run_disk_read_1500(st, verify, out);
        case OP_DISK_WRITE_EXTRACT_1500:
            return run_disk_extract_1500(st, wp->scratch_dir, verify, out);

        default:
            std::fprintf(stderr, "Unhandled C op: %d\n", static_cast<int>(op));
            std::exit(1);
    }
}

struct CMtWorker {
    ByteSliceList batch;
};

void* c_mt_reader_create(void* state, int kind) {
    auto* st = static_cast<CState*>(state);
    auto* wk = new CMtWorker();
    wk->batch = (kind == 0) ? st->fp.mt_targz_batch : st->fp.mt_zip_batch;
    return wk;
}

uint64_t c_mt_reader_run_item(void* worker, size_t idx, int verify, EngineChecksum* out) {
    auto* wk = static_cast<CMtWorker*>(worker);
    return read_archive_memory(wk->batch.items[idx], 0, nullptr, false, false, false, verify, out);
}

void c_mt_reader_destroy(void* worker) { delete static_cast<CMtWorker*>(worker); }

static const EngineVTable kCEngineVTable = {
    "c",
    c_version,
    c_version_details,
    c_create,
    c_destroy,
    c_run_op,
    c_last_output,
    c_verify_archive_bytes,
    c_mt_reader_create,
    c_mt_reader_run_item,
    c_mt_reader_destroy,
};

}  // namespace

extern "C" const EngineVTable* libarchive_c_engine_vtable(void) {
    return &kCEngineVTable;
}
