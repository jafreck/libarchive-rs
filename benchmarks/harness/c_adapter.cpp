#include "engine.h"

#include <archive.h>
#include <archive_entry.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

inline void check_ok(struct archive* a, int rc, const char* ctx) {
    if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN) {
        std::fprintf(stderr, "C libarchive error in %s: rc=%d msg=%s\n",
                     ctx, rc, a ? archive_error_string(a) : "(null)");
        std::exit(1);
    }
}

inline void copy_slice_str(struct archive_entry* e, ByteSlice s,
                           void (*setter)(struct archive_entry*, const char*)) {
    char buf[512];
    if (s.len < sizeof(buf)) {
        std::memcpy(buf, s.data, s.len);
        buf[s.len] = '\0';
        setter(e, buf);
    } else {
        std::string tmp(reinterpret_cast<const char*>(s.data), s.len);
        setter(e, tmp.c_str());
    }
}

void populate_entry(struct archive_entry* e, const EntrySpec& s, bool allow_hardlink) {
    archive_entry_clear(e);
    copy_slice_str(e, s.path, archive_entry_copy_pathname);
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
            if (allow_hardlink) copy_slice_str(e, s.link, archive_entry_copy_hardlink);
        } else {
            copy_slice_str(e, s.link, archive_entry_copy_symlink);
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
}

struct ChunkedReadCtx {
    const uint8_t* data;
    size_t len;
    size_t pos;
    size_t chunk_size;
};

la_ssize_t chunked_read_cb(struct archive*, void* client_data, const void** buff) {
    auto* ctx = static_cast<ChunkedReadCtx*>(client_data);
    if (ctx->pos >= ctx->len) return 0;
    size_t take = ctx->len - ctx->pos;
    if (take > ctx->chunk_size) take = ctx->chunk_size;
    *buff = ctx->data + ctx->pos;
    ctx->pos += take;
    return static_cast<la_ssize_t>(take);
}

uint64_t c_read_archive(ByteSlice bytes, const ReadSpec* spec, int verify, EngineChecksum* out) {
    struct archive* a = archive_read_new();
    check_ok(a, archive_read_support_filter_all(a), "support_filter_all");
    if (spec->format_mode == 1) {
        check_ok(a, archive_read_support_format_zip_streamable(a), "support_format_zip_streamable");
    } else if (spec->format_mode == 2) {
        check_ok(a, archive_read_support_format_zip_seekable(a), "support_format_zip_seekable");
    } else {
        check_ok(a, archive_read_support_format_all(a), "support_format_all");
    }
    if (spec->passphrase) {
        check_ok(a, archive_read_add_passphrase(a, spec->passphrase), "add_passphrase");
    }
    ChunkedReadCtx chunk_ctx{bytes.data, bytes.len, 0, spec->chunk_size};
    if (spec->chunk_size > 0) {
        check_ok(a, archive_read_open(a, &chunk_ctx, nullptr, chunked_read_cb, nullptr), "open_chunked");
    } else {
        check_ok(a, archive_read_open_memory(a, bytes.data, bytes.len), "open_memory");
    }

    struct archive_entry* entry = archive_entry_new();
    uint64_t sink = 0;
    uint64_t h = bench_fnv1a_init();
    int64_t entry_count = 0;
    int64_t logical_bytes = 0;
    alignas(64) uint8_t consume_buf[65536];
    const char* select_path = (spec->select_path && spec->select_path[0] != '\0') ? spec->select_path : nullptr;
    size_t select_len = select_path ? std::strlen(select_path) : 0;

    while (true) {
        int rc = archive_read_next_header2(a, entry);
        if (rc == ARCHIVE_EOF) break;
        check_ok(a, rc, "next_header2");

        const char* p = archive_entry_pathname(entry);
        size_t plen = p ? std::strlen(p) : 0;
        if (select_path) {
            if (plen != select_len || std::memcmp(p, select_path, select_len) != 0) {
                check_ok(a, archive_read_data_skip(a), "select read_data_skip");
                continue;
            }
        }

        entry_count++;
        uint32_t ftype = static_cast<uint32_t>(archive_entry_filetype(entry)) & 0170000U;
        int64_t esize = static_cast<int64_t>(archive_entry_size(entry));

        if (verify) {
            if (plen > 0) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), plen);
            uint8_t nul = 0;
            h = bench_fnv1a_bytes(h, &nul, 1);
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(ftype));
            if (spec->is_mtree || spec->skip_data) h = bench_fnv1a_u64(h, static_cast<uint64_t>(esize));
        } else {
            sink ^= static_cast<uint64_t>(plen) + static_cast<uint64_t>(esize);
        }

        if (spec->is_mtree) {
            logical_bytes += esize;
            continue;
        }
        if (spec->skip_data) {
            check_ok(a, archive_read_data_skip(a), "read_data_skip");
            logical_bytes += esize;
            continue;
        }

        const void* buff = nullptr;
        size_t sz = 0;
        la_int64_t offset = 0;
        int64_t expected_off = 0;
        while (true) {
            int drc = archive_read_data_block(a, &buff, &sz, &offset);
            if (drc == ARCHIVE_EOF) break;
            check_ok(a, drc, "read_data_block");
            if (sz > 0) {
                const uint8_t* ptr = static_cast<const uint8_t*>(buff);
                logical_bytes += static_cast<int64_t>(sz);
                if (verify) {
                    if (spec->is_sparse && static_cast<int64_t>(offset) != expected_off) {
                        h = bench_fnv1a_u64(h, static_cast<uint64_t>(offset));
                    }
                    h = bench_fnv1a_bytes(h, ptr, sz);
                    expected_off = static_cast<int64_t>(offset) + static_cast<int64_t>(sz);
                } else {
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
        if (select_path) break;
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

uint64_t c_write_archive(EntryList entries, const WriteSpec* spec,
                         uint8_t* out_buf, size_t out_cap, size_t* out_used) {
    struct archive* a = archive_write_new();
    check_ok(a, archive_write_set_format_by_name(a, spec->format_name), spec->format_name);

    if (spec->filters_csv && spec->filters_csv[0] != '\0') {
        const char* p = spec->filters_csv;
        while (*p) {
            const char* comma = std::strchr(p, ',');
            std::string name = comma ? std::string(p, static_cast<size_t>(comma - p)) : std::string(p);
            check_ok(a, archive_write_add_filter_by_name(a, name.c_str()), name.c_str());
            if (!comma) break;
            p = comma + 1;
        }
    }
    if (spec->options_str && spec->options_str[0] != '\0') {
        check_ok(a, archive_write_set_options(a, spec->options_str), spec->options_str);
    }
    if (spec->passphrase) {
        check_ok(a, archive_write_set_passphrase(a, spec->passphrase), "set_passphrase");
    }

    size_t used = 0;
    check_ok(a, archive_write_open_memory(a, out_buf, out_cap, &used), "write_open_memory");

    struct archive_entry* e = archive_entry_new();
    bool allow_hl = spec->allow_hardlink != 0;
    for (size_t i = 0; i < entries.count; ++i) {
        const EntrySpec& s = entries.items[i];
        populate_entry(e, s, allow_hl);
        check_ok(a, archive_write_header(a, e), "write_header");
        if (s.filetype == AE_IFREG && !(s.is_hardlink && allow_hl) && s.payload.len > 0) {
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
        }
        check_ok(a, archive_write_finish_entry(a), "write_finish_entry");
    }

    archive_entry_free(e);
    check_ok(a, archive_write_close(a), "write_close");
    archive_write_free(a);

    if (out_used) *out_used = used;
    uint64_t sink = static_cast<uint64_t>(used);
    if (used > 0) sink ^= static_cast<uint64_t>(out_buf[0]) ^ static_cast<uint64_t>(out_buf[used - 1]);
    return sink;
}

uint64_t c_autodetect_batch(ByteSliceList batch, int verify, EngineChecksum* out) {
    uint64_t sink = 0;
    uint64_t h = bench_fnv1a_init();
    int64_t total_bytes = 0;
    struct archive_entry* e = archive_entry_new();

    for (size_t i = 0; i < batch.count; ++i) {
        ByteSlice b = batch.items[i];
        struct archive* a = archive_read_new();
        check_ok(a, archive_read_support_filter_all(a), "auto filter_all");
        check_ok(a, archive_read_support_format_all(a), "auto format_all");
        check_ok(a, archive_read_open_memory(a, b.data, b.len), "auto open_memory");
        check_ok(a, archive_read_next_header2(a, e), "auto next_header2");
        int fmt = archive_format(a) & ARCHIVE_FORMAT_BASE_MASK;
        int flt = archive_filter_code(a, 0);
        const char* p = archive_entry_pathname(e);
        size_t plen = p ? std::strlen(p) : 0;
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
        out->entry_count = static_cast<int64_t>(batch.count);
        out->logical_bytes = total_bytes;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return sink ^ static_cast<uint64_t>(batch.count);
}

struct CMatchPrepared {
    std::vector<struct archive_entry*> entries;
    ~CMatchPrepared() {
        for (auto* e : entries) archive_entry_free(e);
    }
};

void* c_match_prepare(EntryList entries) {
    auto* p = new CMatchPrepared();
    p->entries.reserve(entries.count);
    for (size_t i = 0; i < entries.count; ++i) {
        struct archive_entry* e = archive_entry_new();
        populate_entry(e, entries.items[i], true);
        p->entries.push_back(e);
    }
    return p;
}

uint64_t c_match_run(void* prepared, const char* const* excludes, size_t n_excludes,
                     const char* const* includes, size_t n_includes,
                     int64_t cutoff_mtime, int verify, EngineChecksum* out) {
    auto* prep = static_cast<CMatchPrepared*>(prepared);
    struct archive* m = archive_match_new();
    for (size_t i = 0; i < n_excludes; ++i) check_ok(m, archive_match_exclude_pattern(m, excludes[i]), "exclude");
    for (size_t i = 0; i < n_includes; ++i) check_ok(m, archive_match_include_pattern(m, includes[i]), "include");
    check_ok(m, archive_match_include_time(m, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER, cutoff_mtime, 0), "time");

    int64_t excluded_cnt = 0;
    uint64_t h = bench_fnv1a_init();
    for (size_t i = 0; i < prep->entries.size(); ++i) {
        int ex = archive_match_excluded(m, prep->entries[i]);
        if (ex) excluded_cnt++;
        if (verify) h = bench_fnv1a_u64(h, (static_cast<uint64_t>(i) << 1) | static_cast<uint64_t>(ex ? 1 : 0));
    }
    archive_match_free(m);

    if (verify && out) {
        out->entry_count = static_cast<int64_t>(prep->entries.size());
        out->logical_bytes = excluded_cnt;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return static_cast<uint64_t>(excluded_cnt);
}

void c_match_destroy(void* prepared) { delete static_cast<CMatchPrepared*>(prepared); }

uint64_t c_linkresolve(EntryList entries, int use_newc, int verify, EngineChecksum* out) {
    struct archive_entry_linkresolver* lr = archive_entry_linkresolver_new();
    archive_entry_linkresolver_set_strategy(
        lr, use_newc ? ARCHIVE_FORMAT_CPIO_SVR4_NOCRC : ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE);

    int64_t emitted = 0, hardlinked = 0;
    uint64_t h = bench_fnv1a_init();
    auto inspect = [&](struct archive_entry* e) {
        if (!e) return;
        emitted++;
        const char* hl = archive_entry_hardlink(e);
        if (hl) hardlinked++;
        if (verify) {
            const char* p = archive_entry_pathname(e);
            if (p) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(p), std::strlen(p));
            if (hl) h = bench_fnv1a_bytes(h, reinterpret_cast<const uint8_t*>(hl), std::strlen(hl));
            h = bench_fnv1a_u64(h, static_cast<uint64_t>(archive_entry_size(e)));
        }
        archive_entry_free(e);
    };

    for (size_t i = 0; i < entries.count; ++i) {
        const EntrySpec& s = entries.items[i];
        struct archive_entry* e = archive_entry_new();
        copy_slice_str(e, s.path, archive_entry_copy_pathname);
        archive_entry_set_filetype(e, s.filetype);
        archive_entry_set_nlink(e, s.nlink);
        archive_entry_set_ino64(e, static_cast<la_int64_t>(s.ino));
        archive_entry_set_dev(e, static_cast<dev_t>(s.dev));
        archive_entry_set_size(e, static_cast<la_int64_t>(s.logical_size));
        struct archive_entry* f = nullptr;
        archive_entry_linkify(lr, &e, &f);
        inspect(e);
        inspect(f);
    }
    while (true) {
        struct archive_entry* e = nullptr;
        struct archive_entry* f = nullptr;
        archive_entry_linkify(lr, &e, &f);
        if (!e && !f) break;
        inspect(e);
        inspect(f);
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

uint64_t c_disk_read(const char* dir_path, int verify, EngineChecksum* out) {
    struct archive* disk = archive_read_disk_new();
    check_ok(disk, archive_read_disk_set_symlink_physical(disk), "disk symlink_physical");
    check_ok(disk, archive_read_disk_set_behavior(
                 disk, ARCHIVE_READDISK_NO_ACL | ARCHIVE_READDISK_NO_XATTR | ARCHIVE_READDISK_NO_FFLAGS),
             "disk behavior");
    check_ok(disk, archive_read_disk_open(disk, dir_path), "disk open");

    struct archive_entry* e = archive_entry_new();
    std::string prefix = dir_path;
    if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
    int64_t entry_count = 0, logical_bytes = 0;
    uint64_t fold_xor = 0, sink = 0;

    while (true) {
        int rc = archive_read_next_header2(disk, e);
        if (rc == ARCHIVE_EOF) break;
        check_ok(disk, rc, "disk next_header2");
        archive_read_disk_descend(disk);

        const char* p = archive_entry_pathname(e);
        std::string rel = p ? std::string(p) : std::string();
        if (rel == dir_path || rel + "/" == prefix) continue;
        if (rel.rfind(prefix, 0) == 0) rel = rel.substr(prefix.size());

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
                    if (verify) eh = bench_fnv1a_bytes(eh, ptr, sz);
                    else sink += static_cast<uint64_t>(sz) ^ ptr[0];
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

uint64_t c_disk_extract(const char* archive_path, const char* scratch_dir, int verify, EngineChecksum* out) {
    char saved_cwd[4096];
    if (!getcwd(saved_cwd, sizeof(saved_cwd)) || chdir(scratch_dir) != 0) {
        std::fprintf(stderr, "chdir(%s) failed\n", scratch_dir);
        std::exit(1);
    }

    struct archive* a = archive_read_new();
    check_ok(a, archive_read_support_filter_all(a), "extract support_filter_all");
    check_ok(a, archive_read_support_format_all(a), "extract support_format_all");
    check_ok(a, archive_read_open_filename(a, archive_path, 65536), "extract open_filename");

    struct archive* ext = archive_write_disk_new();
    check_ok(ext, archive_write_disk_set_options(
                 ext, ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM |
                          ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS |
                          ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS),
             "extract set_options");

    struct archive_entry* entry = archive_entry_new();
    int64_t entry_count = 0, logical_bytes = 0;
    uint64_t h = bench_fnv1a_init(), sink = 0;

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
                if (verify && sz > 0) h = bench_fnv1a_bytes(h, static_cast<const uint8_t*>(buff), sz);
                else sink += static_cast<uint64_t>(sz);
            }
        }
        check_ok(ext, archive_write_finish_entry(ext), "extract finish_entry");
    }

    archive_entry_free(entry);
    check_ok(ext, archive_write_close(ext), "extract close");
    archive_write_free(ext);
    archive_read_close(a);
    archive_read_free(a);
    if (chdir(saved_cwd) != 0) std::exit(1);

    if (verify && out) {
        out->entry_count = entry_count;
        out->logical_bytes = logical_bytes;
        out->output_bytes = 0;
        out->digest_u64 = h;
    }
    return sink ^ static_cast<uint64_t>(entry_count);
}

uint64_t c_disk_create(const char* src_dir, const char* out_archive_path, const WriteSpec* spec,
                       int verify, EngineChecksum* out) {
    struct archive* disk = archive_read_disk_new();
    check_ok(disk, archive_read_disk_set_symlink_physical(disk), "disk_create symlink_physical");
    check_ok(disk, archive_read_disk_set_behavior(
                 disk, ARCHIVE_READDISK_NO_ACL | ARCHIVE_READDISK_NO_XATTR | ARCHIVE_READDISK_NO_FFLAGS),
             "disk_create behavior");
    check_ok(disk, archive_read_disk_open(disk, src_dir), "disk_create open");

    struct archive* w = archive_write_new();
    check_ok(w, archive_write_set_format_by_name(w, spec->format_name), spec->format_name);
    if (spec->filters_csv && spec->filters_csv[0] != '\0') {
        const char* p = spec->filters_csv;
        while (*p) {
            const char* comma = std::strchr(p, ',');
            std::string name = comma ? std::string(p, static_cast<size_t>(comma - p)) : std::string(p);
            check_ok(w, archive_write_add_filter_by_name(w, name.c_str()), name.c_str());
            if (!comma) break;
            p = comma + 1;
        }
    }
    if (spec->options_str && spec->options_str[0] != '\0') {
        check_ok(w, archive_write_set_options(w, spec->options_str), spec->options_str);
    }
    check_ok(w, archive_write_open_filename(w, out_archive_path), "disk_create open_filename");

    struct archive_entry* e = archive_entry_new();
    std::string prefix = src_dir;
    if (!prefix.empty() && prefix.back() != '/') prefix.push_back('/');
    int64_t entry_count = 0, logical_bytes = 0;
    uint64_t fold_xor = 0, sink = 0;

    while (true) {
        int rc = archive_read_next_header2(disk, e);
        if (rc == ARCHIVE_EOF) break;
        check_ok(disk, rc, "disk_create next_header2");
        archive_read_disk_descend(disk);

        const char* p = archive_entry_pathname(e);
        std::string rel = p ? std::string(p) : std::string();
        if (rel == src_dir || rel + "/" == prefix) continue;
        if (rel.rfind(prefix, 0) == 0) rel = rel.substr(prefix.size());
        archive_entry_copy_pathname(e, rel.c_str());

        check_ok(w, archive_write_header(w, e), "disk_create write_header");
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
                check_ok(disk, drc, "disk_create read_data_block");
                if (sz > 0) {
                    const uint8_t* ptr = static_cast<const uint8_t*>(buff);
                    size_t rem = sz;
                    while (rem > 0) {
                        la_ssize_t wn = archive_write_data(w, ptr, rem);
                        if (wn < 0) {
                            std::fprintf(stderr, "C disk_create write_data failed: %s\n", archive_error_string(w));
                            std::exit(1);
                        }
                        ptr += static_cast<size_t>(wn);
                        rem -= static_cast<size_t>(wn);
                    }
                    logical_bytes += static_cast<int64_t>(sz);
                    if (verify) eh = bench_fnv1a_bytes(eh, static_cast<const uint8_t*>(buff), sz);
                    else sink += static_cast<uint64_t>(sz);
                }
            }
        }
        check_ok(w, archive_write_finish_entry(w), "disk_create finish_entry");
        if (verify) fold_xor ^= eh;
    }

    archive_entry_free(e);
    check_ok(w, archive_write_close(w), "disk_create write_close");
    archive_write_free(w);
    archive_read_close(disk);
    archive_read_free(disk);

    int64_t out_bytes = 0;
    struct stat st{};
    if (::stat(out_archive_path, &st) == 0) out_bytes = static_cast<int64_t>(st.st_size);

    if (verify && out) {
        out->entry_count = entry_count;
        out->logical_bytes = logical_bytes;
        out->output_bytes = out_bytes;
        out->digest_u64 = fold_xor;
    }
    return sink ^ static_cast<uint64_t>(out_bytes);
}

const char* c_version(void) { return archive_version_string(); }
const char* c_version_details(void) { return archive_version_details(); }

static const EngineVTable kCEngineVTable = {
    c_version,       c_version_details, c_read_archive, c_write_archive, c_autodetect_batch,
    c_match_prepare, c_match_run,       c_match_destroy, c_linkresolve,   c_disk_read,
    c_disk_extract,  c_disk_create,
};

}  // namespace

extern "C" const EngineVTable* libarchive_c_engine_vtable(void) { return &kCEngineVTable; }
