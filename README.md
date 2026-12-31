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
- **Platform & MSRV:** Unix-only (Linux, macOS, and BSDs; Windows is not supported). Requires Rust **1.89+**.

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

A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares `libarchive-pure` against pinned C **libarchive 3.8.12** across **67 workloads** (4 interleaved rounds, Apple M2 Max, `rustc 1.100.1` vs `Apple clang 21.0.0`) under two symmetric build profiles:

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
- **Compression:** C links native C/ASM codecs (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`), while `libarchive-pure` uses pure-Rust codecs. Encrypted `zip` AES-256 (**1.4–2.0× faster**), `tar.b64`, and `targz -1` lead; pure-Rust `zstd` (`ruzstd`) accounts for most of the remaining compression gap.
- **Reproduce locally:** See [`benchmarks/README.md`](benchmarks/README.md) for methodology, or run:

```sh
python3 benchmarks/run.py --setup-baseline --build-only
python3 benchmarks/run.py --smoke
python3 benchmarks/run.py --profile max
```

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
