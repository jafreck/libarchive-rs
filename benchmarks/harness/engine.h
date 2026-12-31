#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t* data;
    size_t len;
} ByteSlice;

typedef struct {
    const ByteSlice* items;
    size_t count;
} ByteSliceList;

typedef struct {
    int64_t offset;
    int64_t length;
} SparseRange;

typedef struct {
    ByteSlice path;
    ByteSlice link;
    uint32_t filetype;
    uint32_t perm;
    int64_t mtime_sec;
    uint32_t mtime_nsec;
    uint32_t nlink;
    uint64_t ino;
    uint64_t dev;
    uint8_t is_hardlink;
    uint64_t logical_size;
    const SparseRange* sparse;
    size_t sparse_count;
    ByteSlice payload;
} EntrySpec;

typedef struct {
    const EntrySpec* items;
    size_t count;
} EntryList;

typedef struct {
    int64_t entry_count;
    int64_t logical_bytes;
    int64_t output_bytes;  // archive bytes on writes (0 on reads)
    uint64_t digest_u64;   // deterministic FNV-1a digest over unpacked metadata + payload
} EngineChecksum;

typedef struct {
    int format_mode;          // 0=all, 1=zip_streamable, 2=zip_seekable
    const char* passphrase;   // NULL if none
    int skip_data;            // 1 = read_data_skip
    int is_mtree;             // 1 = metadata-only mtree
    int is_sparse;            // 1 = sparse offset hashing
    size_t chunk_size;        // 0 = open_memory, >0 = non-seekable chunked Read callback
    const char* select_path;  // NULL = read all entries; non-NULL = extract only matching entry
} ReadSpec;

typedef struct {
    const char* format_name;  // e.g. "pax", "ustar", "zip", "newc", "arbsd", "7zip", "iso9660", "mtree", "xar", "warc"
    const char* filters_csv;  // NULL or comma-separated filter names e.g. "gzip", "gzip,b64encode"
    const char* options_str;  // NULL or libarchive set_options string
    const char* passphrase;   // NULL if none
    int allow_hardlink;       // 1 for tar/cpio, 0 otherwise
} WriteSpec;

// Shared deterministic FNV-1a helpers used identically by both C and Rust adapters.
static inline uint64_t bench_fnv1a_init(void) { return 14695981039346656037ULL; }
static inline uint64_t bench_fnv1a_bytes(uint64_t h, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}
static inline uint64_t bench_fnv1a_u64(uint64_t h, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
    return bench_fnv1a_bytes(h, b, 8);
}

typedef struct {
    const char* (*version)(void);
    const char* (*version_details)(void);

    // 7 stateless libarchive primitives (read_archive is thread-safe for concurrent MT batches).
    uint64_t (*read_archive)(ByteSlice bytes, const ReadSpec* spec, int verify, EngineChecksum* out);
    uint64_t (*write_archive)(EntryList entries, const WriteSpec* spec,
                              uint8_t* out_buf, size_t out_cap, size_t* out_used);
    uint64_t (*autodetect_batch)(ByteSliceList batch, int verify, EngineChecksum* out);

    void* (*match_prepare)(EntryList entries);
    uint64_t (*match_run)(void* prepared, const char* const* excludes, size_t n_excludes,
                          const char* const* includes, size_t n_includes,
                          int64_t cutoff_mtime, int verify, EngineChecksum* out);
    void (*match_destroy)(void* prepared);

    uint64_t (*linkresolve)(EntryList entries, int use_newc, int verify, EngineChecksum* out);
    uint64_t (*disk_read)(const char* dir_path, int verify, EngineChecksum* out);
    uint64_t (*disk_extract)(const char* archive_path, const char* scratch_dir, int verify, EngineChecksum* out);
    uint64_t (*disk_create)(const char* src_dir, const char* out_archive_path, const WriteSpec* spec,
                            int verify, EngineChecksum* out);
} EngineVTable;

const EngineVTable* libarchive_c_engine_vtable(void);
const EngineVTable* libarchive_rust_engine_vtable(void);

#ifdef __cplusplus
}
#endif
