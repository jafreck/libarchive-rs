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

A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares **`libarchive-pure`** (`cargo --release`) directly against pinned C **libarchive 3.8.12** (CMake `Release`, `-O3 -DNDEBUG`) across 4 interleaved rounds (20 samples per workload, Apple M2 Max, `rustc 1.100.1` vs `Apple clang 21.0.0`).

| Workload | C `libarchive` | `libarchive-rs` | vs. C |
| --- | ---: | ---: | --- |
| `tar` PAX write (32 MiB stream) | 49.07 GiB/s | 46.44 GiB/s | 1.06× slower |
| `tar` PAX read (32 MiB stream) | 46.50 GiB/s | 53.20 GiB/s | **1.14× faster** |
| `tar` PAX write (5k small files) | 325 MiB/s | 488 MiB/s | **1.50× faster** |
| `tar` PAX read (5k small files) | 1.20 GiB/s | 1.28 GiB/s | **1.07× faster** |
| `tar.gz` write (level 6) | 49.8 MiB/s | 125 MiB/s | **2.52× faster** |
| `tar.gz` read | 0.98 GiB/s | 853 MiB/s | 1.18× slower |
| `tar.zst` write (level 3) | 447 MiB/s | 235 MiB/s | 1.90× slower |
| `tar.zst` read | 1.38 GiB/s | 869 MiB/s | 1.63× slower |
| `tar.xz` write (level 6) | 7.8 MiB/s | 5.3 MiB/s | 1.47× slower |
| `tar.xz` read | 101 MiB/s | 79.6 MiB/s | 1.26× slower |
| `tar.bz2` write (level 9) | 15.3 MiB/s | 14.3 MiB/s | 1.07× slower |
| `tar.bz2` read | 66.7 MiB/s | 63.8 MiB/s | 1.05× slower |
| `tar.lz4` write | 922 MiB/s | 812 MiB/s | 1.14× slower |
| `tar.lz4` read | 2.49 GiB/s | 2.07 GiB/s | 1.21× slower |
| `zip` deflate write | 51.0 MiB/s | 128 MiB/s | **2.50× faster** |
| `zip` deflate read | 0.99 GiB/s | 856 MiB/s | 1.19× slower |
| `zip` zstd write | 178 MiB/s | 194 MiB/s | **1.09× faster** |
| `zip` zstd read | 1.30 GiB/s | 1.42 GiB/s | **1.09× faster** |
| `zip` AES-256 write | 37.7 MiB/s | 98.9 MiB/s | **2.63× faster** |
| `zip` AES-256 read | 136 MiB/s | 291 MiB/s | **2.13× faster** |
| `7z` LZMA2 write | 7.7 MiB/s | 5.3 MiB/s | 1.47× slower |
| `7z` LZMA2 read | 111 MiB/s | 94.8 MiB/s | 1.17× slower |
| Disk read (1,500 files) | 55.1 MiB/s | 60.8 MiB/s | **1.10× faster** |
| Disk extract (1,500 files) | 19.2 MiB/s | 16.9 MiB/s | 1.14× slower |

- **Codec stack:** C links native C/ASM libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`), while `libarchive-pure` uses zero-FFI native Rust crates (`zlib-rs`, `zstdr`, `lzma-rust2`, `lz4_flex`, `crabz2`).
- **Full 67-workload suite:** Additional formats (`cpio`, `ar`, `iso9660`, `mtree`, `xar`, `warc`, `tar.Z`, `tar.b64`, `7z` PPMd), uncompressed `zip`/`7z` store, multithreaded scaling (`1/4/8T`), internal subsystem microbenchmarks, and static LTO + native-CPU builds (`--profile max`) are available in [`benchmarks/`](benchmarks/README.md). All **67/67 parity checks pass**, including in-process C decoding of every Rust-written archive.
- **Reproduce locally:** See [`benchmarks/README.md`](benchmarks/README.md) for methodology, or run:

```sh
python3 benchmarks/run.py --setup-baseline --build-only
python3 benchmarks/run.py --smoke
python3 benchmarks/run.py --profile max
```

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
