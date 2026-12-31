# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial safe-Rust (`#![forbid(unsafe_code)]`) implementation compatible with libarchive `3.8.12`, published as `libarchive-pure` (library) and `libarchive-cli` (BSD CLI utilities).
- Idiomatic streaming Rust public API (`Reader`, `Writer`, `Entry`, `Entries`, `EntryWriter`, `ErrorKind`, `Reader::extract_to`, `Writer::append_dir_all`, `Send` readers/writers) alongside full `libarchive 3.8.12` C-parity APIs under `libarchive_pure::compat`.
- Full read/write format coverage (`tar`/`pax`/`ustar`/`gnutar`/`v7tar`, `cpio`, `zip`/`zip64`, `7zip`, `ar`, `iso9660`, `mtree`, `xar`, `warc`, `shar`, `raw`, `empty`) and read-only legacy formats (`rar4`, `rar5`, `cab`, `lha`, `rpm`).
- Pure-Rust streaming compression filters (`gzip`, `bzip2`, `xz`, `lzma`, `zstd`, `lz4`, `compress`, `lzip`, `lzop`, `uuencode`, `b64encode`) and multi-layer filter chains.
- Drop-in BSD CLI utilities: `bsdtar`, `bsdcpio`, `bsdcat`, and `bsdunzip`.
- TOCTOU-free dirfd-relative extraction (`*at` syscalls via `rustix`) and hardened archive parsing.
- Unified C `libarchive 3.8.12` vs `libarchive-pure` 67-workload performance benchmark suite.
- CI workflows (Linux & macOS), MSRV 1.89 verification, Dependabot configuration, and crates.io Trusted Publishing release workflow.
