# libarchive-rs

[![License: BSD-2-Clause](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](https://github.com/libarchive/libarchive/blob/v3.8.12/COPYING)

A 100% safe-Rust (`#![forbid(unsafe_code)]`) drop-in replacement for **[libarchive](https://github.com/libarchive/libarchive) 3.8.12** — including the full streaming archive library (`archive_read`, `archive_write`, `archive_entry`, `archive_match`, `archive_read_disk`, `archive_write_disk`, `archive_entry_linkresolver`) and all four BSD command-line utilities (`bsdtar`, `bsdcpio`, `bsdcat`, `bsdunzip`).

Migrated autonomously from upstream C [libarchive/libarchive](https://github.com/libarchive/libarchive) `v3.8.12` (`68acf70c1fb6e490e45bbd0c29590945c29a069d`) using **[Rewrite Almost Anything (RAA)](https://github.com/jafreck/RewriteAlmostAnything)** and verified against a 16-scenario live C-vs-Rust differential oracle (plus 5 `--release` production gate scenarios) exercising bidirectional C↔Rust wire interoperability, upstream `.uu` corpus fixtures, O(1) streaming memory bounds, extraction hardening, CVE regressions, and mutational fuzzing.

## Highlights

- **100% safe Rust:** `#![forbid(unsafe_code)]` and workspace `unsafe_code = "forbid"` enforced across every crate root — zero first-party `unsafe`, zero FFI, zero raw `libc`, zero custom `build.rs` scripts, zero prohibited native `-sys` compression/crypto/XML crates, and zero production `std::process::Command` shell-outs.
- **Full format & filter coverage (no stubbing or downgrades):**
  - **Read & write formats:** `tar` / `pax` / `paxr` / `ustar` / `gnutar` / `v7tar` (PAX global headers, GNU sparse `0.0`/`0.1`/`1.0`), `cpio` / `odc` / `newc` (deferred hardlink payloads) / `bin` / `pwb` + `crc` read, `zip` / `zip64` streaming & seeking (store/deflate/deflate64/bzip2/lzma/ppmd8/zstd, ZipCrypto & WinZip AES-128/256, UTF-8/CP437 `hdrcharset`), `7zip` (store/deflate/bzip2/lzma1/lzma2/ppmd/zstd/Delta/BCJ), `ar` / `arbsd` / `argnu`, `iso9660` (Rock Ridge + Joliet + zisofs), `mtree`, `xar`, `shar` / `shardump` (write-only), `warc`, `empty`, and `raw`.
  - **Read-only legacy formats:** `rar4` (LZSS/PPMd/filters/multivolume), `rar5` (compressed/solid/BLAKE2/Delta/ARM), `cab` (store/MSZIP/LZX/Quantum), `lha` (`lh0`–`lh7`/`hd2`), and `rpm`.
  - **Native streaming filters:** `none`, `gzip`, `bzip2`, `xz`, `lzma`, `zstd`, `lz4`, `compress`, `uuencode`, `b64encode`, `lzip`, `lzop`, and multi-layer filter chains (with clean detection and structured unsupported errors for external-program filters like `lrzip`/`grzip` without spawning binaries).
- **Drop-in BSD CLIs:** Ships `bsdtar` (`bsdtar --version` reports `libarchive 3.8.12`), `bsdcpio`, `bsdcat`, and `bsdunzip` routed through the production library crates, plus `libarchive-probe` for differential verification.
- **Security & streaming hardening:** TOCTOU-free dirfd-relative extraction (`openat`/`mkdirat`/`unlinkat`/`symlinkat`/`linkat`/`chmodat`/`chownat`/`utimensat` via `rustix`), O(1)-memory streaming without whole-archive buffering, bounded allocations/headers/recursion, and hardened handling for CVE-2025-60753 (chained `-s` expansions), CVE-2026-15028 (sparse maps), CVE-2025-1632 (malformed ZIPs), CVE-2025-64031 (oversized gzip filenames), and decompression bombs.

## Quickstart

Requires Rust (2021 edition). Build all release binaries from source:

```sh
cargo build --workspace --bins --all-features --locked --release
```

Run the drop-in BSD utilities from `./target/release/`:

```sh
./target/release/bsdtar --version
./target/release/bsdtar -czf archive.tar.gz path/to/dir
./target/release/bsdtar -tzvf archive.tar.gz
./target/release/bsdcat archive.tar.gz | ./target/release/bsdtar -tf -
./target/release/bsdcpio -idmv < archive.cpio
./target/release/bsdunzip -l archive.zip
```

Use the unified `libarchive` library crate (`crates/libarchive`) for programmatic streaming reads/writes via `ArchiveReader`, `ArchiveWriter`, `ArchiveEntry`, `ArchiveMatch`, `LinkResolver`, `ArchiveReadDisk`, and `ArchiveWriteDisk` (with extension traits `ArchiveReaderExt` and `ArchiveWriterExt`).

## Workspace Architecture

Organized as a 22-crate Cargo workspace (17 library crates and 5 binary crates):

| Crate | Purpose |
| --- | --- |
| `libarchive-core` | Core codes, status/error types, state machine, endian/checked arithmetic, date/option/cmdline parsers |
| `libarchive-crypto` | Pure-Rust digests, HMAC, PBKDF2, AES-CTR, ZipCrypto, and BLAKE2 primitives |
| `libarchive-ppmd` | Pure-Rust PPMd7 (`RAR4`/`7z`) and PPMd8 (`ZIP`) range-coding models |
| `libarchive-fe` | Shared CLI frontend utilities (`lafe_*` argument, line-reader, and passphrase helpers) |
| `libarchive-entry` | `ArchiveEntry` metadata, stat/fflags/ACL/xattr/sparse maps, and `LinkResolver` |
| `libarchive-filters` | Streaming read/write decompression & compression filters and multi-layer filter chains |
| `libarchive-match` | `ArchiveMatch` path/glob, timestamp, owner, and inclusion/exclusion filtering |
| `libarchive-disk` | Safe POSIX `ArchiveReadDisk` and TOCTOU-free dirfd-relative `ArchiveWriteDisk` |
| `libarchive-engine` | Streaming `ArchiveReader`/`ArchiveWriter` engines and trait-inverted `ReadFormat`/`WriteFormat` interfaces |
| `libarchive-format-tar` | `tar`/`pax`/`paxr`/`ustar`/`gnutar`/`v7tar` readers and writers (incl. PAX global headers & GNU sparse) |
| `libarchive-format-cpio-ar` | `cpio`/`odc`/`newc`/`bin`/`pwb`/`crc`, `ar`/`arbsd`/`argnu`, `shar`/`shardump`, `warc`, `raw`, `empty` |
| `libarchive-format-zip` | Streaming & seeking `zip`/`zip64` reader/writer (Deflate64, ZipCrypto, WinZip AES, UTF-8/CP437) |
| `libarchive-format-7zip` | `7zip` reader/writer (Store/Deflate/BZip2/LZMA1/LZMA2/PPMd/Zstd/Delta/BCJ) |
| `libarchive-format-iso9660` | `iso9660` reader/writer (ECMA-119, Rock Ridge, Joliet, El Torito, multi-extent, zisofs) |
| `libarchive-format-mtree-xar` | `mtree` v1/v2 and `xar` v1 readers and writers |
| `libarchive-format-legacy` | Read-only `rar4`, `rar5`, `cab`, and `lha` decoders |
| `libarchive` | Unified facade crate registering all formats/filters and re-exporting public APIs |
| `bsdtar` | Drop-in `bsdtar` CLI binary |
| `bsdcpio` | Drop-in `bsdcpio` CLI binary |
| `bsdcat` | Drop-in `bsdcat` CLI binary |
| `bsdunzip` | Drop-in `bsdunzip` CLI binary |
| `libarchive-probe` | Differential verification CLI (`inspect`, `create`, `match`, `linkresolver`, `read-disk`) |

## Migration Provenance ([RAA](https://github.com/jafreck/RewriteAlmostAnything))

This repository was generated end-to-end by **[Rewrite Almost Anything (RAA)](https://github.com/jafreck/RewriteAlmostAnything)** using the libarchive migration configuration ([`examples/libarchive`](https://github.com/jafreck/RewriteAlmostAnything/tree/main/examples/libarchive)).

### Migration Statistics

| Metric | Value |
| --- | --- |
| Upstream source | [libarchive/libarchive](https://github.com/libarchive/libarchive) `v3.8.12` (`68acf70c1fb6e490e45bbd0c29590945c29a069d`) |
| C source scope | 205 files (145 `.c`, 60 `.h`), 140,994 lines |
| Generated Rust codebase | 199,963 lines across 22 crates and 133 `.rs` files (`0` `unsafe`, `#![forbid(unsafe_code)]`) |
| Migration plan & execution | 22 units, 61 tasks, 26 Git checkpoints |
| Model & runtime | `gemini-4-neon-high` (effort `high`, Antigravity runtime, concurrency 12) |
| Agent calls | 165 calls (2 passing finalization repairs across 9 total finalization repair attempts) |
| Tokens spent | 749.3M total (738.8M input [692.7M cached, 46.1M uncached] / 10.5M output) |
| Active migration duration | 11h 15m 36s (20h 32m 20s wall time across pauses/resumes) |
| Rust unit tests | 955 passed (0 failed, 0 ignored) |
| Live C differential oracle | **16/16 debug scenarios passed (212 bidirectional C↔Rust checks) + 5/5 `--release` gate scenarios passed (100 bidirectional checks)** |

### Live C Differential Oracle Coverage (`56.3 s`)

Verified directly against reference C `libarchive 3.8.12` (`zlib`, `liblzma`, `bz2lib`, `liblz4`, `libzstd`, `liblzo2`, `libxml2`, `CommonCrypto`, `libb2`):

| Scenario | Profile | Result |
| --- | --- | --- |
| `corpus-edge-fixtures` | debug | PASS (670 ms) — live C parity ok |
| `corpus-upstream-uu` | debug | PASS (16,807 ms) — live C parity ok |
| `streaming-chunk-boundaries` | debug | PASS (1,079 ms) — live C parity ok |
| `streaming-memory-and-bomb-bounds` | debug + release | PASS (13,968 ms / 1,909 ms) — O(1) RSS & bomb bounds ok |
| `format-shar-and-shardump-write` | debug | PASS (20,734 ms) — live C parity ok |
| `formats-library-metadata-and-stacked-filters` | debug | PASS (21,122 ms) — 18 bidirectional C↔Rust checks |
| `formats-cli-roundtrip` | debug + release | PASS (34,630 ms / 2,987 ms) — 100 bidirectional C↔Rust checks each |
| `core-match-linkresolver-readdisk` | debug | PASS (487 ms) — live C parity ok |
| `extract-disk-workflow` | debug | PASS (1,121 ms) — live C parity ok |
| `cli-bsdtar` | debug | PASS (9,947 ms) — 45 bidirectional C↔Rust checks |
| `cli-bsdcpio` | debug | PASS (11,239 ms) — 27 bidirectional C↔Rust checks |
| `cli-bsdcat` | debug | PASS (1,331 ms) — 16 bidirectional C↔Rust checks |
| `cli-bsdunzip` | debug | PASS (1,426 ms) — 6 bidirectional C↔Rust checks |
| `security-extraction-hardening` | debug + release | PASS (2,159 ms / 2,364 ms) — live C parity ok |
| `security-malformed-and-cve` | debug + release | PASS (124 ms / 364 ms) — live C parity ok |
| `security-mutational-fuzz` | debug + release | PASS (5,173 ms / 3,085 ms) — live C parity ok |

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings -F unsafe_code
cargo test --workspace --all-features --locked
cargo build --workspace --bins --all-features --locked --release
```

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
