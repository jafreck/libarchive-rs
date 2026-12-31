# libarchive-rs Performance Benchmarks

Unified native in-process benchmarks comparing `libarchive-rs` (`#![forbid(unsafe_code)]`, 100% pure-Rust crates) directly against pinned upstream C **libarchive 3.8.12** (`68acf70c1fb6e490e45bbd0c29590945c29a069d`).

## Single-Harness Architecture (Zero Harness Drift)

A single compiled executable (`libarchive-bench --engine c|rust`) drives both engines through a shared C ABI (`EngineVTable`) so timing, parameters, buffer handling, and multithreaded scheduling cannot drift between implementations:

- **`benchmarks/harness/engine.h` & `benchmarks/harness/main.cpp`**: Owns the single CLI, fixture loader, authoritative 67-workload registry (names, scopes, categories, `iters`, `samples`, compression levels, thread counts), warmup/timing loop, multithreaded `ReusableBarrier` + work-stealing pool, cross-engine wire verifier, and JSON emitter.
- **`benchmarks/harness/c_adapter.cpp`**: Thin direct C adapter calling `<archive.h>` / `<archive_entry.h>` directly.
- **`benchmarks/rust-adapter/`**: Standalone Rust `staticlib` adapter calling `crates/libarchive-pure` directly (`[workspace]` keeps it isolated so all workspace crates in `libarchive-rs` remain strictly `#![forbid(unsafe_code)]`).

All tight entry/block/query loops stay inside each adapter so there is only **one vtable dispatch per timed iteration** (zero FFI overhead in inner loops and full LTO/inlining on both sides).

## Methodology, Apples-to-Apples Guarantees & Legitimate Divergences

- **67 Workloads Across 9 Categories & 5 Scopes:**
  1. **Container & Archive Engine (Uncompressed / Store — 27 workloads):** Pure first-party C vs. first-party Rust (`tar`/`pax` large 32 MiB stream, 5k small files, header-only skip, `ustar`, GNU sparse 1.0; `zip` store streamable/seekable & `zip64`; `cpio` `newc`; `ar` BSD; `7zip` store; `iso9660` Rock Ridge + Joliet; `mtree`; `xar` uncompressed XML TOC; `warc`).
  2. **Compression Filters & Compressed Formats (28 workloads):** `tar.{gz,bz2,xz,zst,lz4,Z,b64}`, stacked `tar.gz.b64`, `zip` (`deflate`, `zstd`, `deflate+aes256`), and `7zip` (`lzma2`, `ppmd`).
  3. **Core Subsystems (4 workloads):** Cold `support_format_all` + `support_filter_all` auto-detection (200 mixed archives), `ArchiveMatch` (50k glob+mtime evaluations), and `LinkResolver` (`tar` and `newc` strategies over 50k entries).
  4. **Real Disk I/O (2 workloads):** `ArchiveReadDisk` 1,500-file tree walk and `ArchiveWriteDisk` secure extraction (`SECURE_NODOTDOT | SECURE_SYMLINKS | SECURE_NOABSOLUTEPATHS | PERM | TIME`, directory setup and teardown strictly outside the timed window).
  5. **Multithreaded Scaling (6 workloads, 1/4/8T):** Parallel independent batch decompression of `64 × 256 KiB` `tar.gz` and `zip` (`deflate`) archives with one archive handle per thread.
- **Two Symmetric Build Profiles:**
  - `--profile default`: Cargo `--release` (`opt-level=3`, `lto=false`, `codegen-units=16`) vs. standard CMake Release (`-O3 -DNDEBUG`, shared `libarchive`).
  - `--profile max`: Cargo `--profile max` (`opt-level=3`, `lto="fat"`, `codegen-units=1`, `panic="abort"`, `-C target-cpu=native`) vs. static C `libarchive.a` (`-DBUILD_SHARED_LIBS=OFF`, `-O3 -DNDEBUG -flto -mcpu=native` on ARM64 / `-march=native` on x86_64).
- **Apples-to-Apples Invariants:**
  - **SHA-256-verified bit-identical inputs:** `main.cpp` deterministically synthesizes all uncompressed corpora in memory via SplitMix64 (zero custom `.bundle`/`.pack` formats), and `--generate-archives` creates canonical read archives + `disk_tree/` once from pinned C `libarchive 3.8.12`. Every cached archive is SHA-256 verified against `manifest.json` (plus `main.cpp`'s SHA-256 and the baseline git SHA) before every run.
  - **Honest payload consumption:** Timed read loops materialize every byte returned by `read_data_block` into a warm 64 KiB caller buffer (`memcpy` + compiler barrier / `black_box`) so C's zero-copy `open_memory` pointers cannot skip reading RAM.
  - **Matched options & pre-allocated buffers:** Both engines reuse `ArchiveEntry` handles, write into a pre-faulted 64 MiB memory buffer (`open_memory`), pin explicit compression levels, and set `threads=1` on single-threaded codec workloads.
  - **Mandatory parity + cross-engine wire verification:** Every read verifies exact entry counts, byte counts, and FNV-1a payload/metadata digests; every write is decoded in-process by C `libarchive` to prove bidirectional wire interoperability, and compressed output ratios are reported alongside throughput (`MiB/s`).
  - **Fail-fast codec introspection:** `run.py` inspects `CMakeCache.txt` and `archive_version_details()` and refuses to run if C `libarchive` silently drops native `zlib`, `bz2lib`, `liblzma`, `liblz4`, or `libzstd`.
- **Explicitly Documented Legitimate Divergences:**
  - **Pure-Rust crates + fat LTO vs. C/ASM system libraries:** C `libarchive` delegates compression/XML/crypto to native C/ASM libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`, `libxml2`, `CommonCrypto`), while `libarchive-rs` uses 100% safe pure-Rust crates (`flate2`/`miniz_oxide`, `ruzstd`, `lzma-rust2`, `lz4_flex`, `crabz2`, `quick-xml`, `RustCrypto`) compiled statically with fat LTO.
  - **`zstd` compression level semantics:** `ruzstd`'s pure-Rust encoder currently supports `Fastest` / `Uncompressed` modes, so `libarchive-rs` `zstd` writes emit a slightly larger ratio (`37.7%` vs. C `libzstd`'s `29.1–30.9%`); both output ratios are printed right alongside `MiB/s`.
  - **TOCTOU-free dirfd-relative extraction:** `libarchive-rs`'s `ArchiveWriteDisk::in_dir` uses `*at` syscalls via `rustix` without `chdir`, while C `archive_write_disk` operates relative to the process working directory.
- **Symmetric Interleaved Rounds:** Full runs execute 4 alternating rounds (`c -> rust`, `rust -> c`, `c -> rust`, `rust -> c`), pooling 20 samples per workload and reporting medians, IQR, p95, throughput, size ratios, and deterministic 95% bootstrap confidence intervals.

## Setting Up the Pinned C libarchive 3.8.12 Baseline

Automate cloning `v3.8.12` (`68acf70c1fb6e490e45bbd0c29590945c29a069d`) and building both `default` and `max` CMake trees into `benchmarks/.baseline/` (gitignored):

```sh
python3 benchmarks/run.py --setup-baseline --build-only
```

Or configure manually (add `-DCMAKE_PREFIX_PATH=...` on macOS/Homebrew if needed):

```sh
git clone --depth 1 --branch v3.8.12 https://github.com/libarchive/libarchive.git benchmarks/.baseline/libarchive

# Standard Release build (--profile default)
cmake -S benchmarks/.baseline/libarchive -B benchmarks/.baseline/libarchive-build \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
  -DENABLE_EXPAT=OFF -DENABLE_LIBXML2=ON
cmake --build benchmarks/.baseline/libarchive-build --target archive --parallel

# Static full-LTO + native CPU build (--profile max; use -march=native on x86_64)
cmake -S benchmarks/.baseline/libarchive -B benchmarks/.baseline/libarchive-build-max \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_C_FLAGS="-O3 -DNDEBUG -flto -mcpu=native" \
  -DCMAKE_EXE_LINKER_FLAGS="-flto" \
  -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
  -DENABLE_EXPAT=OFF -DENABLE_LIBXML2=ON
cmake --build benchmarks/.baseline/libarchive-build-max --target archive_static --parallel
```

You can also point to an existing checkout/build with `--libarchive-src <path>` and `--libarchive-build <path>` (or `LIBARCHIVE_SRC`, `LIBARCHIVE_BUILD`, `LIBARCHIVE_BUILD_MAX`).

## Usage

Fast smoke test and 67/67 parity verification:

```sh
python3 benchmarks/run.py --smoke
python3 benchmarks/run.py --profile max --smoke
```

Full 4-round interleaved benchmark suite (20 pooled samples per workload):

```sh
python3 benchmarks/run.py                 # default release profile
python3 benchmarks/run.py --profile max   # max-opt (static LTO + native CPU)
```

Filter to a subset of workloads or print combined README summary tables from saved JSON:

```sh
python3 benchmarks/run.py --profile max --filter tar_pax --rounds 4
python3 benchmarks/run.py --readme-summary
```

Results are written to `benchmarks/results/{full,smoke}[_max]_{results.json,report.md}`.
