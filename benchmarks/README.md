# libarchive-rs Performance Benchmarks

Unified native in-process benchmarks comparing `libarchive-rs` (`#![forbid(unsafe_code)]`, zero-FFI native Rust crates) directly against pinned upstream C **libarchive 3.8.12** (`68acf70c1fb6e490e45bbd0c29590945c29a069d`).

See **[`RESULTS.md`](RESULTS.md)** for the full generated drill-down report (every workload, compression ratios, 95% confidence intervals, multithreaded scaling, isolated peak RSS, and extended formats).

## Single-Harness Architecture (Zero Harness Drift)

A single compiled executable (`libarchive-bench --engine c|rust`) drives both engines through a shared C ABI (`EngineVTable`) so timing, parameters, buffer handling, and multithreaded scheduling cannot drift between implementations:

- **`benchmarks/harness/engine.h` & `benchmarks/harness/main.cpp`**: Owns the CLI, deterministic real-world & synthetic corpus loader, core + extended workload registry, warmup/timing loop, multithreaded `ReusableBarrier` + work-stealing pool, cross-engine wire verifier, isolated peak-RSS probe (`getrusage`), and JSON emitter.
- **`benchmarks/harness/c_adapter.cpp`**: Thin direct C adapter calling `<archive.h>` / `<archive_entry.h>` directly.
- **`benchmarks/rust-adapter/`**: Standalone Rust `staticlib` adapter calling `crates/libarchive-pure` directly (`[workspace]` keeps it isolated so all workspace crates in `libarchive-rs` remain strictly `#![forbid(unsafe_code)]`).

All tight entry/block/query loops stay inside each adapter so there is only **one vtable dispatch per timed iteration**.

## Workload Suite (`core` vs. `--suite all`)

- **`core` suite (default — user-facing workloads):**
  1. **Containers:** Cache-busting 64 MiB `tar` PAX read/write, 20,000-entry nested tree read/write/header-only list (`-tf`), GNU sparse 1.0, and 64 MiB `zip` store seekable/streamable framing.
  2. **Compressed TAR:** Real pinned `libarchive v3.8.12` source tree (1,638 files, 20.3 MiB) for `tar.gz`, `tar.zst`, `tar.lz4`; real `libarchive/*.{c,h}` C source subset (176 files, 3.7 MiB) for heavy codecs (`tar.xz`, `tar.bz2`); plus 32 MiB incompressible high-entropy payloads for `tar.gz` and `tar.zst`.
  3. **ZIP & 7-Zip:** Real source tree `zip` (`deflate`, `zstd`, `aes256`), `7z` (`lzma2`), and selective single-file extraction (`1 of 20,000` entries via seekable ZIP).
  4. **Non-Seekable Chunked Streaming (16 KiB):** `tar.gz`, `tar.zst`, and streamable `zip` reads fed via a non-seekable 16 KiB callback reader (no `open_memory` shortcut).
  5. **Multithreaded Scaling (1/4/8T):** Single-archive multithreaded 64 MiB `tar.zst` compression (`threads=1/4/8`) and parallel batch decompression of `64 × 256 KiB` `tar.gz` and `zip` archives.
  6. **End-to-End Real Disk I/O:** Disk-to-disk archive creation (`.tar`, `.tar.gz`, `.tar.zst`) and secure `WriteDisk` extraction (`.tar`, `.tar.gz`, `.tar.zst`, `.zip`) over the real 1,638-file `libarchive` source tree.
  7. **Peak Memory (RSS):** Isolated subprocess `ru_maxrss` probes comparing C vs. Rust streaming and disk memory footprints.
- **`extended` tier (`--suite all`):** Secondary/legacy formats (`cpio`, `ar`, `iso9660`, `mtree`, `xar`, `warc`, `tar.Z`, `tar.b64`, `7z` PPMd) and internal subsystem microbenchmarks (`autodetect`, `ArchiveMatch`, `LinkResolver`).

## Apples-to-Apples Guarantees

- **SHA-256-verified canonical fixtures:** Real source corpora come from the pinned `v3.8.12` checkout (`68acf70c1fb6`); synthetic cache-busting, incompressible, and 20k-tree corpora are generated deterministically via SplitMix64. Every cached archive is SHA-256 verified against `manifest.json` before every run.
- **Honest payload consumption:** Timed read loops materialize every byte returned by `read_data_block` into a warm 64 KiB caller buffer (`memcpy` + compiler barrier / `black_box`).
- **Mandatory parity + cross-engine wire verification:** Every read verifies exact entry counts, byte counts, and FNV-1a payload/metadata digests; every write and disk-created archive is decoded in-process by C `libarchive`, and compressed output ratios are reported alongside `MiB/s`.
- **Symmetric interleaved rounds:** Full runs execute 4 alternating rounds (`c -> rust`, `rust -> c`, ...), pooling 20 samples per workload.

## Usage

Set up the pinned C `libarchive 3.8.12` baseline once:

```sh
python3 benchmarks/run.py --setup-baseline --build-only
```

Fast smoke test and full parity verification:

```sh
python3 benchmarks/run.py --suite all --smoke
```

Run the full suite and automatically regenerate `benchmarks/RESULTS.md` and the `README.md` benchmark table:

```sh
python3 benchmarks/run.py --suite all --update-docs
```

Other useful options:

```sh
python3 benchmarks/run.py                          # core user-facing suite only
python3 benchmarks/run.py --filter tarzst          # subset by substring
python3 benchmarks/run.py --profile max            # static LTO + native CPU on both sides
python3 benchmarks/run.py --render-docs            # re-render README.md & RESULTS.md from saved JSON
```
