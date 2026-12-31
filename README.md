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
*(Run `python3 benchmarks/run.py --suite all --update-docs` to regenerate.)*
<!-- BENCHMARKS:END -->

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
