# libarchive-rs

[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](https://github.com/libarchive/libarchive/blob/v3.8.12/COPYING)

A 100% safe-Rust (`#![forbid(unsafe_code)]`) drop-in replacement for **[libarchive](https://github.com/libarchive/libarchive) 3.8.12**, providing both the streaming archive library and the four BSD command-line utilities (`bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip`).

## Overview

- **100% safe Rust:** `#![forbid(unsafe_code)]` across every crate — no FFI, no C `-sys` dependencies, no `build.rs` scripts, and no external binary shell-outs.
- **Broad format and filter support:**
  - *Read & write:* `tar` (PAX/USTAR/GNU/V7, sparse files), `cpio`, `zip` / `zip64` (including ZipCrypto and WinZip AES), `7zip`, `ar`, `iso9660`, `mtree`, `xar`, `warc`, `shar` (write-only), `raw`, and `empty`.
  - *Read-only:* `rar4`, `rar5`, `cab`, `lha`, and `rpm`.
  - *Streaming filters:* `gzip`, `bzip2`, `xz`, `lzma`, `zstd`, `lz4`, `compress`, `lzip`, `lzop`, `uuencode`, `b64encode`, and stacked filter chains.
- **Drop-in BSD CLIs:** Ships `bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip` backed directly by the Rust library crates.
- **Hardened streaming extraction:** Constant-memory streaming without whole-archive buffering, TOCTOU-free dirfd-relative extraction (`*at` syscalls via `rustix`), and protections against path traversal, symlink escapes, and decompression bombs.

## Quickstart

Requires Rust (2021 edition). Build the release CLI binaries from source:

```sh
cargo build --workspace --bins --all-features --locked --release
```

Run the utilities from `./target/release/`:

```sh
./target/release/bsdtar --version
./target/release/bsdtar -czf archive.tar.gz path/to/dir
./target/release/bsdtar -tzvf archive.tar.gz
./target/release/bsdcat archive.tar.gz | ./target/release/bsdtar -tf -
./target/release/bsdcpio -idmv < archive.cpio
./target/release/bsdunzip -l archive.zip
```

### Library Usage

The unified facade crate lives in [`crates/libarchive`](crates/libarchive):

```rust
use std::path::Path;
use libarchive::{ArchiveEntry, ArchiveReader, ArchiveReaderExt, ArchiveStatus};

let mut reader = ArchiveReader::new();
reader.support_filter_all()?;
reader.support_format_all()?;
reader.open_filename(Some(Path::new("archive.tar.gz")), 10_240)?;

let mut entry = ArchiveEntry::new();
while reader.next_header_into(&mut entry)? != ArchiveStatus::Eof {
    println!("{}", entry.pathname().unwrap_or("<non-utf8>"));
    reader.read_data_skip()?;
}
```

## Migration Provenance

This repository was migrated autonomously from upstream C [libarchive](https://github.com/libarchive/libarchive) `v3.8.12` (`68acf70c1fb6`) using **[RewriteAlmostAnything](https://github.com/jafreck/RewriteAlmostAnything)** ([`examples/libarchive`](https://github.com/jafreck/RewriteAlmostAnything/tree/main/examples/libarchive)).

| Metric | Value |
| --- | --- |
| Upstream C source | `v3.8.12` — 205 files, 140,994 lines |
| Generated Rust workspace | 22 crates, 133 files, 199,963 lines (`0` `unsafe`) |
| Execution | 22 units, 61 tasks, 165 agent calls (`gemini-4-neon-high`) |
| Active duration / tokens | 11h 15m active (20h 32m wall) · 749.3M tokens (692.7M cached) |
| Test suite | 955 Rust unit tests passing |

Correctness was verified against a live C `libarchive 3.8.12` differential oracle across 16 scenarios (plus 5 `--release` gate scenarios), covering bidirectional C↔Rust wire interoperability across formats and CLIs, upstream corpus fixtures, streaming memory bounds, extraction hardening, CVE regressions, and mutational fuzzing.

## Benchmarks

A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares `libarchive-rs` against pinned C **libarchive 3.8.12** across **67 workloads** (4 interleaved rounds, Apple M2 Max, `rustc 1.100.1` vs `Apple clang 21.0.0`) under two symmetric build profiles:

- **`default`:** Cargo `--release` vs CMake Release (shared `libarchive`).
- **`max`:** Cargo `--profile max` (fat LTO, `target-cpu=native`) vs static C `libarchive.a` (`-O3 -flto -mcpu=native`).

All **67/67 parity checks pass**, including in-process C decoding of every Rust-written archive.

| Scope | Workloads | `default` (`Rust / C`) | `max` (`Rust / C`) |
| --- | ---: | --- | --- |
| Uncompressed Containers | 27 | `0.63×` (**1.58× faster**) | `0.63×` (**1.59× faster**) |
| Compression Filters & Formats | 28 | `1.17×` | `1.14×` |
| Core Subsystems (Auto-Detect / Match / LinkResolver) | 4 | `0.83×` (**1.21× faster**) | `0.86×` (**1.16× faster**) |
| Real Disk I/O (ReadDisk / WriteDisk) | 2 | `0.97×` (**1.03× faster**) | `1.02×` |
| Multithreaded Scaling (1/4/8T) | 6 | `1.99×` | `1.97×` |
| **All Workloads Combined** | **67** | **`0.93×` (1.07× faster)** | **`0.93×` (1.08× faster)** |

*Geometric mean of `Rust / C` time; `< 1.00×` means Rust is faster.*

- **Container formats:** Pure-Rust `zip`/`zip64` (**3.8× faster**), `iso9660` (**11.4× faster**), `warc` (**2.0–6.1× faster**), and `tar`/PAX (**1.05× faster**) consistently beat C.
- **Compression:** C links native C/ASM codec libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`), while `libarchive-rs` uses pure-Rust codecs. Encrypted `zip` AES-256 (**1.4–2.0× faster**), `tar.b64`, and `targz -1` lead; pure-Rust `zstd` (`ruzstd`) accounts for most of the remaining compression gap.
- **Methodology:** See [`benchmarks/README.md`](benchmarks/README.md) for harness design, apples-to-apples guarantees, and reproduction options.

To reproduce locally:

```sh
python3 benchmarks/run.py --setup-baseline --build-only
python3 benchmarks/run.py --smoke
python3 benchmarks/run.py --profile max
```

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
