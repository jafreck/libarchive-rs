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

## Performance Benchmarks

A single unified native harness ([`benchmarks/`](benchmarks/README.md), `libarchive-bench --engine c|rust`) compares `libarchive-rs` (`#![forbid(unsafe_code)]`, pure-Rust crates) directly against pinned C **libarchive 3.8.12** (`libarchive 3.8.12 zlib/1.2.12 liblzma/5.8.5 bz2lib/1.0.8 liblz4/1.12.0 libzstd/1.6.0 libxml2/2.9.13 CommonCrypto/system libb2/system`, git `68acf70c1fb6`) across **67 workloads in 9 categories (5 scopes)** and **4 symmetric interleaved rounds** (20 pooled samples/workload) on an Apple M2 Max (12 cores, 64.0 GiB RAM, Darwin 25.6.0 arm64, `rustc 1.100.1`, `Apple clang 21.0.0`) under two symmetric build profiles:

- **`default`:** Cargo `--release` (`opt-level=3`, `lto=false`, `codegen-units=16`) vs standard CMake Release (`-O3 -DNDEBUG`, shared `libarchive`).
- **`max`:** Cargo `--profile max` (`opt-level=3`, `lto="fat"`, `codegen-units=1`, `panic="abort"`, `-C target-cpu=native`) vs static C `libarchive.a` (`-DBUILD_SHARED_LIBS=OFF`, `-O3 -DNDEBUG -flto -mcpu=native`).

All **67/67 parity checks pass** in both profiles (exact entry counts, byte counts, FNV-1a payload/metadata digests, and in-process cross-engine C decoding of every Rust-written archive). Note that C `libarchive` links native C/ASM system codec libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`, `libxml2`, `CommonCrypto`), whereas `libarchive-rs` uses 100% safe pure-Rust crates.

**Scope Breakdown (Geometric Mean, `Rust / C`; `< 1.00×` = Rust faster):**

| Scope | Workloads | `default` (`Rust / C`) | `max` (`Rust / C`) |
| --- | ---: | --- | --- |
| **Container & Archive Engine (Uncompressed / Store)** | 27 | `0.63×` (**1.58× faster**) | `0.63×` (**1.59× faster**) |
| **Compression Filters & Compressed Formats** | 28 | `1.17×` (`1.17× slower`) | `1.14×` (`1.14× slower`) |
| **Core Subsystems (Auto-Detect / Match / LinkResolver)** | 4 | `0.83×` (**1.21× faster**) | `0.86×` (**1.16× faster**) |
| **Real Disk I/O (ReadDisk / WriteDisk)** | 2 | `0.97×` (**1.03× faster**) | `1.02×` (`1.02× slower`) |
| **Multithreaded Scaling (1/4/8T)** | 6 | `1.99×` (`1.99× slower`) | `1.97×` (`1.97× slower`) |
| **All Workloads Combined** | **67** | **`0.93×` (1.07× faster)** | **`0.93×` (1.08× faster)** |

**Category Breakdown (`max` and `default` profiles, `Rust / C`):**

| Category | Scope | Workloads | `max` (`Rust / C`) | `default` (`Rust / C`) | Highlights (`max` profile) |
| --- | --- | ---: | --- | --- | --- |
| TAR Family | `container` | 9 | `0.95×` (**1.05× faster**) | `0.94×` (**1.06× faster**) | PAX 5k write **1.60× faster** (`6.55` vs `10.5 ms`), all PAX/USTAR reads & skip faster (`0.90–0.97×`, 32 MiB read `51.3 GiB/s`); large 32 MiB write `1.27×` |
| ZIP Uncompressed | `container` | 4 | `0.26×` (**3.79× faster**) | `0.27×` (**3.73× faster**) | All 4 faster than C: `zip64` 5k read **8.2× faster** (`2.13` vs `17.5 ms`), seekable read **5.2× faster** (`30.8 GiB/s`), store write **3.8× faster** (`23.9 GiB/s`), stream read **1.26× faster** |
| Other Containers | `container` | 14 | `0.62×` (**1.61× faster**) | `0.62×` (**1.61× faster**) | `iso9660` read **11.4× faster**, `warc` read/write **2.0–6.1× faster**, `7zip` store read **1.62× faster**, `mtree` write/read **1.17–1.53× faster**, `cpio` write & `xar` read **1.41× faster**, `ar` read at parity (`0.99×`, `40.3 GiB/s`) |
| Compressed TAR Read | `compression` | 8 | `1.24×` (`1.24× slower`) | `1.26×` | `tarb64` **2.09× faster** (`1.85 GiB/s`), pure-Rust `tarZ` (LZW) **1.15× faster**, `tarbz2` at parity (`1.05×`), `tarlz4` `1.18×`, `tarxz` `1.27×`, `targz_b64` `1.46×`, `targz` `1.72×`, `tarzst` `3.28×` |
| Compressed TAR Write | `compression` | 10 | `1.06×` (`1.06× slower`) | `1.09×` | `tarb64` **7.78× faster** (`2.34 GiB/s`), `targz -1` **1.95× faster**, `tarxz -1`/`tarbz2`/`tarZ`/`targz -6`/`tarlz4` within `1–13%`; `tarzst` `2.84–4.66× slower` (`36.8%` vs `28.6–30.3%` ratio; `ruzstd` Fastest mode) |
| Compressed Formats | `compression` | 10 | `1.16×` (`1.16× slower`) | `1.18×` | Encrypted `zip` AES-256 read **2.00× faster** & write **1.40× faster**, `zip` deflate write **1.14× faster** (`26.8%` vs `26.8%` ratio); `zip` zstd write `1.10×`, `7zip` PPMd7 `1.11–1.14×`, `7zip` LZMA2 read `1.21×`, `zip` zstd read `3.03×` |
| Core Subsystems | `subsystems` | 4 | `0.86×` (**1.16× faster**) | `0.83×` (**1.21× faster**) | Cold `autodetect_open_200` **1.97× faster** (`0.636` vs `1.25 ms`), `LinkResolver` (`tar`) **1.04× faster**, `ArchiveMatch` 50k (`1.03×`) & `LinkResolver` (`newc`, `1.08×`) near parity |
| Disk I/O | `disk` | 2 | `1.02×` (`1.02× slower`) | `0.97×` (**1.03× faster**) | `ArchiveReadDisk` 1,500-file walk **1.06× faster** (`55.7` vs `58.8 ms`); TOCTOU-free `openat` `ArchiveWriteDisk` extract `1.10×` (`max`, `218` vs `199 ms`) / `0.98×` (`default`) |
| Multithreaded (1/4/8T) | `multithreaded` | 6 | `1.97×` (`1.97× slower`) | `1.99×` | Stronger 8T scaling than C: `tar.gz` **6.40×** vs `6.20×` (`1.94×` at 8T), `zip` deflate **6.78×** vs `5.98×` (`1.89×` at 8T) |

Reproduce locally:

```sh
python3 benchmarks/run.py --setup-baseline --build-only  # clone & build pinned C libarchive 3.8.12
python3 benchmarks/run.py --smoke                        # fast 67/67 parity verification
python3 benchmarks/run.py                                # full 4-round suite (default release)
python3 benchmarks/run.py --profile max                  # full 4-round suite (static LTO + native CPU)
python3 benchmarks/run.py --readme-summary               # regenerate README tables from JSON results
```

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings -F unsafe_code
cargo test --workspace --all-features --locked
cargo build --workspace --bins --all-features --locked --release
```

## License

Licensed under the **2-Clause BSD License** (`BSD-2-Clause`), matching upstream libarchive.
