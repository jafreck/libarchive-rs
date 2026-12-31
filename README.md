# libarchive-rs

[![CI](https://github.com/jafreck/libarchive-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/jafreck/libarchive-rs/actions/workflows/ci.yml)
[![libarchive-pure on crates.io](https://img.shields.io/crates/v/libarchive-pure.svg?label=libarchive-pure)](https://crates.io/crates/libarchive-pure)
[![libarchive-cli on crates.io](https://img.shields.io/crates/v/libarchive-cli.svg?label=libarchive-cli)](https://crates.io/crates/libarchive-cli)
[![docs.rs](https://docs.rs/libarchive-pure/badge.svg)](https://docs.rs/libarchive-pure)
[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](LICENSE)

A 100% safe-Rust (`#![forbid(unsafe_code)]`) drop-in replacement for **[libarchive](https://github.com/libarchive/libarchive) 3.8.12**, shipping both the streaming archive library (**`libarchive-pure`**) and the four BSD command-line utilities (**`libarchive-cli`**: `bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip`).

## Overview

- **100% safe Rust:** `#![forbid(unsafe_code)]` across every crate — zero FFI, no C `-sys` crates, no `build.rs`, and no external binary shell-outs.
- **Broad format and filter support:**
  - *Read & write:* `tar` (PAX/USTAR/GNU/V7, sparse), `cpio`, `zip` / `zip64` (ZipCrypto & WinZip AES), `7zip`, `ar`, `iso9660`, `mtree`, `xar`, `warc`, `shar` (write-only), `raw`, and `empty`.
  - *Read-only:* `rar4`, `rar5`, `cab`, `lha`, and `rpm`.
  - *Streaming filters:* `gzip`, `bzip2`, `xz`, `lzma`, `zstd`, `lz4`, `compress`, `lzip`, `lzop`, `uuencode`, `b64encode`, and stacked filter chains.
- **Ergonomic & C-parity APIs:** Idiomatic streaming Rust types (`Reader`, `Writer`, `Entry`, `ErrorKind`) at the crate root, with full `libarchive 3.8.12` C-parity APIs under `libarchive_pure::compat`.
- **Hardened streaming extraction:** Constant-memory streaming, TOCTOU-free dirfd-relative extraction (`*at` syscalls via `rustix`), and built-in path-traversal, symlink-escape, and decompression-bomb protections.
- **Platform & MSRV:** Unix-only (Linux, macOS, and BSDs; Windows is not supported). Requires Rust **1.97+**.

## Quickstart

### Library (`libarchive-pure`)

Add [`libarchive-pure`](crates/libarchive-pure) to your `Cargo.toml` (all formats are enabled by default; disable default features and pick formats like `features = ["tar"]` to trim dependencies):

```sh
cargo add libarchive-pure
```

```rust
use libarchive_pure::{FilterCode, FormatCode, Reader, Writer};

// Create a .tar.gz archive in memory
let mut bytes = Vec::new();
let mut writer = Writer::builder()
    .format(FormatCode::TAR_PAX_RESTRICTED)
    .filter(FilterCode::Gzip)
    .open_vec(&mut bytes)?;
writer.append_bytes("hello.txt", b"Hello from libarchive-pure!")?;
writer.finish()?;

// Stream entries back with automatic format and filter detection
let mut reader = Reader::from_bytes(&bytes)?;
while let Some(mut entry) = reader.next_entry()? {
    println!(
        "{} ({} bytes): {}",
        entry.pathname().unwrap_or("<non-utf8>"),
        entry.size_u64().unwrap_or(0),
        entry.read_string()?,
    );
}
```

For safe disk extraction with path-traversal and symlink-escape guards enabled by default, use `reader.extract_to("output_dir")?`. Full C-parity APIs live in `libarchive_pure::compat`.

### CLI Utilities (`libarchive-cli`)

Install `bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip` via Cargo (or build from source):

```sh
cargo install libarchive-cli
```

```sh
# Or build from source:
cargo build --workspace --bins --all-features --locked --release

bsdtar -czf archive.tar.gz path/to/dir
bsdtar -tzvf archive.tar.gz
bsdcat archive.tar.gz | bsdtar -tf -
bsdcpio -idmv < archive.cpio
bsdunzip -l archive.zip
```

## Migration Provenance

This repository was migrated autonomously from upstream C [libarchive](https://github.com/libarchive/libarchive) `v3.8.12` (`68acf70c1fb6`) using **[RewriteAlmostAnything](https://github.com/jafreck/RewriteAlmostAnything)** ([`examples/libarchive`](https://github.com/jafreck/RewriteAlmostAnything/tree/main/examples/libarchive)).

| Metric | Value |
| --- | --- |
| Upstream C source | `v3.8.12` — 205 files, 140,994 lines |
| Initial generated workspace | 22 crates, 133 files, 199,963 lines (`0` `unsafe`) — later consolidated into `libarchive-pure` & `libarchive-cli` |
| Execution | 22 units, 61 tasks, 165 agent calls (`gemini-4-neon-high`) |
| Active duration / tokens | 11h 15m active (20h 32m wall) · 749.3M tokens (692.7M cached) |
| Test suite | 955+ Rust unit tests passing |

Correctness was verified against a live C `libarchive 3.8.12` differential oracle across 16 scenarios (plus 5 `--release` gate scenarios), covering bidirectional C↔Rust wire interoperability across formats and CLIs, upstream corpus fixtures, streaming memory bounds, extraction hardening, CVE regressions, and mutational fuzzing.

## Benchmarks

<!-- BENCHMARKS:START -->
A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares **`libarchive-pure`** (`cargo --release`) directly against pinned C **libarchive 3.8.12** (CMake `Release`, `-O3 -DNDEBUG`) across 4 interleaved rounds (20 samples/workload, Apple M2 Max, `rustc 1.100.1` vs `Apple clang version 21.0.0`).

| Workload | Write (`C` → `Rust`) | Write vs. C | Read (`C` → `Rust`) | Read vs. C |
| --- | ---: | --- | ---: | --- |
| `tar` PAX (64 MiB stream) | 39.00 GiB/s → 48.37 GiB/s | **1.24× faster** | 50.57 GiB/s → 51.27 GiB/s | **1.01× faster** |
| `tar` PAX (20k small files) | 329 MiB/s → 512 MiB/s | **1.56× faster** | 1.23 GiB/s → 1.29 GiB/s | **1.05× faster** |
| `tar.gz` (20.3 MiB source, L6) | 55.2 MiB/s → 109 MiB/s | **1.98× faster** | 812 MiB/s → 688 MiB/s | 1.18× slower |
| `tar.zst` (20.3 MiB source, L3) | 525 MiB/s → 341 MiB/s | 1.54× slower | 1.30 GiB/s → 955 MiB/s | 1.39× slower |
| `tar.zst` multithreaded (64 MiB, 8T) | 2.42 GiB/s → 1.38 GiB/s | 1.75× slower | — | — |
| `tar.xz` (3.7 MiB C source, L6) | 6.2 MiB/s → 4.6 MiB/s | 1.34× slower | 159 MiB/s → 121 MiB/s | 1.31× slower |
| `tar.bz2` (3.7 MiB C source, L9) | 19.5 MiB/s → 13.7 MiB/s | 1.42× slower | 72.9 MiB/s → 72.6 MiB/s | 1.00× (parity) |
| `tar.lz4` (20.3 MiB source) | 802 MiB/s → 799 MiB/s | 1.00× (parity) | 2.33 GiB/s → 2.16 GiB/s | 1.08× slower |
| `zip` deflate (20.3 MiB source) | 59.2 MiB/s → 101 MiB/s | **1.71× faster** | 580 MiB/s → 559 MiB/s | 1.04× slower |
| `zip` zstd (20.3 MiB source) | 109 MiB/s → 191 MiB/s | **1.75× faster** | 824 MiB/s → 774 MiB/s | 1.06× slower |
| `zip` AES-256 (3.7 MiB C source) | 18.4 MiB/s → 44.9 MiB/s | **2.44× faster** | 26.3 MiB/s → 70.2 MiB/s | **2.67× faster** |
| `7z` LZMA2 (3.7 MiB C source) | 6.3 MiB/s → 4.7 MiB/s | 1.34× slower | 185 MiB/s → 157 MiB/s | 1.18× slower |
| Disk `.tar.gz` (1,638 files) | 44.1 MiB/s → 74.8 MiB/s | **1.70× faster** | 90.1 MiB/s → 110 MiB/s | **1.22× faster** |
| Disk `.tar.zst` (1,638 files) | 251 MiB/s → 193 MiB/s | 1.30× slower | 101 MiB/s → 114 MiB/s | **1.13× faster** |

- **Full drill-down:** See **[`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)** for all workloads, compression ratios, incompressible fast-paths, 16 KiB chunked streaming, selective ZIP extraction, 1/4/8T scaling, isolated peak RSS, 95% confidence intervals, and extended legacy/subsystem benchmarks.
- **Codec stack:** C links native C/ASM libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`), while `libarchive-pure` uses zero-FFI native Rust crates (`zlib-rs`, `zstdr`, `lzma-rust2`, `lz4_flex`, `crabz2`). All **parity checks pass**, including in-process C decoding of every Rust-written archive.
- **Regenerate locally:**

```sh
python3 benchmarks/run.py --setup-baseline --build-only
python3 benchmarks/run.py --suite all --update-docs
```
<!-- BENCHMARKS:END -->

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
