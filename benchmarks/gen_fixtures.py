#!/usr/bin/env python3
"""Deterministic SplitMix64 fixture generator for libarchive-rs benchmarks.

Generates bit-identical uncompressed entry bundles (`.bundle`) and a
deterministic on-disk directory tree (`disk_tree/`) with SHA-256 verification.
Canonical archive fixtures (`.tar`, `.tar.gz`, `.zip`, `.7z`, etc.) are then
generated once by the pinned C libarchive 3.8.12 engine via:
    libarchive-bench --engine c --generate-archives <fixtures_dir>
and verified by SHA-256 in `manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
from pathlib import Path
from typing import Dict, List, Tuple

AE_IFREG = 0o100000
AE_IFDIR = 0o040000
AE_IFLNK = 0o120000

BASE_MTIME = 1_700_000_000
SCHEMA_VERSION = 1


class SplitMix64:
    """Deterministic 64-bit PRNG identical across Python versions and platforms."""

    __slots__ = ("state",)

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def next_int(self, lo: int, hi_exclusive: int) -> int:
        return lo + (self.next_u64() % (hi_exclusive - lo))

    def next_bytes(self, n: int) -> bytes:
        chunks = bytearray()
        words = (n + 7) // 8
        for _ in range(words):
            chunks.extend(struct.pack("<Q", self.next_u64()))
        return bytes(chunks[:n])


CODE_SNIPPETS = [
    b"pub fn archive_read_next_block(reader: &mut ArchiveReader, out: &mut [u8]) -> Result<usize, ArchiveError> {\n",
    b"    let mut total_bytes: usize = 0;\n",
    b"    while total_bytes < out.len() {\n",
    b"        match reader.read_data_block()? {\n",
    b"            Some((slice, offset)) => {\n",
    b"                let take = slice.len().min(out.len() - total_bytes);\n",
    b"                out[total_bytes..total_bytes + take].copy_from_slice(&slice[..take]);\n",
    b"                total_bytes += take;\n",
    b"                let _ = offset;\n",
    b"            }\n",
    b"            None => break,\n",
    b"        }\n",
    b"    }\n",
    b"    Ok(total_bytes)\n",
    b"}\n\n",
    b"// Verified streaming header checksum and metadata bounds (O(1) memory).\n",
    b"#[derive(Debug, Clone, PartialEq, Eq)]\n",
    b"pub struct StreamingEntryHeader {\n",
    b"    pub pathname: Vec<u8>,\n",
    b"    pub mode: u32,\n",
    b"    pub uid: i64,\n",
    b"    pub gid: i64,\n",
    b"    pub mtime: i64,\n",
    b"    pub size: u64,\n",
    b"}\n\n",
]

JSON_KEYS = [
    b"timestamp",
    b"request_id",
    b"region",
    b"service",
    b"status_code",
    b"latency_ms",
    b"bytes_in",
    b"bytes_out",
    b"cache_hit",
    b"format",
]

REGIONS = [b"us-west-2", b"us-east-1", b"eu-central-1", b"ap-northeast-1"]
SERVICES = [b"archive-ingest", b"tar-indexer", b"zip-gateway", b"delta-sync", b"snapshot-store"]
FORMATS = [b"pax", b"ustar", b"zip", b"7zip", b"cpio", b"iso9660", b"xar", b"warc"]


def gen_source_payload(rng: SplitMix64, size: int, file_idx: int) -> bytes:
    """Realistic compressible source-code-like text."""
    out = bytearray()
    line_no = 0
    while len(out) < size:
        snip = CODE_SNIPPETS[rng.next_int(0, len(CODE_SNIPPETS))]
        out.extend(snip)
        if (line_no & 3) == 0:
            ident = f"fn helper_{file_idx}_{line_no}(x: u64) -> u64 {{ x.wrapping_mul({rng.next_u64() & 0xFFFF}) ^ {line_no} }}\n"
            out.extend(ident.encode("ascii"))
        line_no += 1
    return bytes(out[:size])


def gen_json_payload(rng: SplitMix64, size: int, file_idx: int) -> bytes:
    """Realistic NDJSON log records with repeated keys and varying numeric values."""
    out = bytearray()
    rec = 0
    while len(out) < size:
        ts = BASE_MTIME + file_idx * 1000 + rec
        req = f"{rng.next_u64():016x}"
        reg = REGIONS[rng.next_int(0, len(REGIONS))].decode("ascii")
        svc = SERVICES[rng.next_int(0, len(SERVICES))].decode("ascii")
        fmt = FORMATS[rng.next_int(0, len(FORMATS))].decode("ascii")
        lat = rng.next_int(1, 5000) / 10.0
        bin_sz = rng.next_int(64, 65536)
        bout_sz = rng.next_int(32, 32768)
        hit = "true" if (rng.next_u64() & 3) != 0 else "false"
        line = (
            f'{{"{JSON_KEYS[0].decode()}":{ts},"{JSON_KEYS[1].decode()}":"{req}",'
            f'"{JSON_KEYS[2].decode()}":"{reg}","{JSON_KEYS[3].decode()}":"{svc}",'
            f'"{JSON_KEYS[4].decode()}":200,"{JSON_KEYS[5].decode()}":{lat:.1f},'
            f'"{JSON_KEYS[6].decode()}":{bin_sz},"{JSON_KEYS[7].decode()}":{bout_sz},'
            f'"{JSON_KEYS[8].decode()}":{hit},"{JSON_KEYS[9].decode()}":"{fmt}"}}\n'
        )
        out.extend(line.encode("ascii"))
        rec += 1
    return bytes(out[:size])


def gen_structured_binary(rng: SplitMix64, size: int, file_idx: int) -> bytes:
    """Structured binary table with aligned little-endian ints, deltas, and repeats."""
    out = bytearray()
    acc = (file_idx * 4096) & 0xFFFFFFFF
    idx = 0
    while len(out) < size:
        step = rng.next_int(1, 32)
        acc = (acc + step) & 0xFFFFFFFF
        tag = rng.next_int(0, 16)
        flags = (idx & 7) << 8 | tag
        val = (acc ^ (tag * 0x10101)) & 0xFFFFFFFF
        out.extend(struct.pack("<IIII", idx, acc, flags, val))
        if (idx & 15) == 0:
            # Periodic repeated 32-byte sentinel record
            out.extend(struct.pack("<QQQQ", 0x4C49424152434800, tag, file_idx, 0))
        idx += 1
    return bytes(out[:size])


def gen_mixed_realistic_payload(rng: SplitMix64, size: int, file_idx: int) -> bytes:
    """40% source code, 30% JSON logs, 20% structured binary, 10% high-entropy bytes."""
    s_src = int(size * 0.40)
    s_json = int(size * 0.30)
    s_bin = int(size * 0.20)
    s_rnd = size - s_src - s_json - s_bin
    return (
        gen_source_payload(rng, s_src, file_idx)
        + gen_json_payload(rng, s_json, file_idx)
        + gen_structured_binary(rng, s_bin, file_idx)
        + rng.next_bytes(s_rnd)
    )


class BundleEntry:
    __slots__ = (
        "path",
        "link",
        "filetype",
        "perm",
        "mtime_sec",
        "mtime_nsec",
        "nlink",
        "ino",
        "dev",
        "is_hardlink",
        "logical_size",
        "sparse",
        "xattrs",
        "payload",
    )

    def __init__(
        self,
        path: str,
        filetype: int = AE_IFREG,
        perm: int = 0o644,
        mtime_sec: int = BASE_MTIME,
        mtime_nsec: int = 0,
        nlink: int = 1,
        ino: int = 1,
        dev: int = 1,
        link: str = "",
        is_hardlink: bool = False,
        logical_size: int | None = None,
        sparse: List[Tuple[int, int]] | None = None,
        xattrs: List[Tuple[bytes, bytes]] | None = None,
        payload: bytes = b"",
    ) -> None:
        self.path = path.encode("utf-8")
        self.link = link.encode("utf-8")
        self.filetype = filetype
        self.perm = perm
        self.mtime_sec = mtime_sec
        self.mtime_nsec = mtime_nsec
        self.nlink = nlink
        self.ino = ino
        self.dev = dev
        self.is_hardlink = is_hardlink
        self.logical_size = len(payload) if logical_size is None else logical_size
        self.sparse = sparse or []
        self.xattrs = xattrs or []
        self.payload = payload


def write_bundle(path: Path, entries: List[BundleEntry]) -> None:
    buf = bytearray()
    buf.extend(struct.pack("<Q", len(entries)))
    for e in entries:
        buf.extend(
            struct.pack(
                "<IIIIqIIQQB7xQIIQ",
                len(e.path),
                len(e.link),
                e.filetype,
                e.perm,
                e.mtime_sec,
                e.mtime_nsec,
                e.nlink,
                e.ino,
                e.dev,
                1 if e.is_hardlink else 0,
                e.logical_size,
                len(e.sparse),
                len(e.xattrs),
                len(e.payload),
            )
        )
        buf.extend(e.path)
        buf.extend(e.link)
        for off, length in e.sparse:
            buf.extend(struct.pack("<qq", off, length))
        for k, v in e.xattrs:
            buf.extend(struct.pack("<II", len(k), len(v)))
            buf.extend(k)
            buf.extend(v)
        buf.extend(e.payload)
    path.write_bytes(buf)


def build_large_stream_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """8 x 4 MiB = 32 MiB large-file streaming payload."""
    entries: List[BundleEntry] = []
    # Build 1 MiB base blocks and tile/perturb for fast generation + realistic diversity.
    for i in range(8):
        chunk = gen_mixed_realistic_payload(rng, 1024 * 1024, 100 + i)
        payload = bytearray()
        for b in range(4):
            # Vary first 64 bytes per MiB slice so blocks are distinct.
            hdr = f"FILE_{i:02d}_BLOCK_{b:02d}_{rng.next_u64():016x}\n".encode("ascii")
            payload.extend(hdr)
            payload.extend(chunk[len(hdr) :])
        entries.append(
            BundleEntry(
                path=f"blobs/stream_{i:02d}.bin",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 60,
                ino=1000 + i,
                payload=bytes(payload),
            )
        )
    return entries


def build_small_tree_bundle(
    rng: SplitMix64,
    *,
    include_long_paths: bool,
    include_subsec: bool,
    include_links: bool,
    target_entries: int = 5000,
) -> List[BundleEntry]:
    """Realistic nested source-tree hierarchy with 5,000 entries."""
    entries: List[BundleEntry] = []
    ino = 2000
    reg_paths: List[str] = []

    num_pkgs = 20
    mods_per_pkg = 10
    for p in range(num_pkgs):
        pdir = f"pkg_{p:02d}"
        entries.append(
            BundleEntry(
                path=pdir,
                filetype=AE_IFDIR,
                perm=0o755,
                mtime_sec=BASE_MTIME + p,
                mtime_nsec=(p * 1_234_567) % 1_000_000_000 if include_subsec else 0,
                nlink=2,
                ino=ino,
            )
        )
        ino += 1
        for m in range(mods_per_pkg):
            mdir = f"{pdir}/src/mod_{m:02d}"
            entries.append(
                BundleEntry(
                    path=mdir,
                    filetype=AE_IFDIR,
                    perm=0o755,
                    mtime_sec=BASE_MTIME + p * 10 + m,
                    mtime_nsec=((p * 31 + m) * 987_654) % 1_000_000_000 if include_subsec else 0,
                    nlink=2,
                    ino=ino,
                )
            )
            ino += 1

    # Add regular files, symlinks, and hardlinks up to target_entries.
    idx = 0
    while len(entries) < target_entries:
        p = idx % num_pkgs
        m = (idx // num_pkgs) % mods_per_pkg
        base_dir = f"pkg_{p:02d}/src/mod_{m:02d}"
        nsec = ((idx * 1_047_299) % 1_000_000_000) if include_subsec else 0
        mtime = BASE_MTIME + (idx % 100_000)

        if include_links and reg_paths and (idx % 25 == 23):
            # Symlink
            target = reg_paths[idx % len(reg_paths)]
            entries.append(
                BundleEntry(
                    path=f"{base_dir}/link_{idx:05d}.sym",
                    filetype=AE_IFLNK,
                    perm=0o777,
                    mtime_sec=mtime,
                    mtime_nsec=nsec,
                    ino=ino,
                    link=f"../../../{target}",
                    is_hardlink=False,
                )
            )
            ino += 1
        elif include_links and reg_paths and (idx % 25 == 24):
            # Hardlink to an existing regular file
            target = reg_paths[idx % len(reg_paths)]
            entries.append(
                BundleEntry(
                    path=f"{base_dir}/hard_{idx:05d}.hl",
                    filetype=AE_IFREG,
                    perm=0o644,
                    mtime_sec=mtime,
                    mtime_nsec=nsec,
                    nlink=2,
                    ino=ino,
                    link=target,
                    is_hardlink=True,
                    logical_size=0,
                    payload=b"",
                )
            )
            ino += 1
        else:
            sz = 128 + (rng.next_int(0, 1400))
            if include_long_paths and (idx % 40 == 0):
                # > 110 bytes to trigger PAX extended path headers
                path = (
                    f"{base_dir}/deeply_nested_component_directory_name_for_pax_headers_"
                    f"segment_{p:02d}_{m:02d}/implementation_unit_{idx:05d}.rs"
                )
            else:
                ext = ("rs", "toml", "json", "txt")[idx & 3]
                path = f"{base_dir}/file_{idx:05d}.{ext}"
            if idx % 3 == 0:
                payload = gen_source_payload(rng, sz, idx)
            elif idx % 3 == 1:
                payload = gen_json_payload(rng, sz, idx)
            else:
                payload = gen_structured_binary(rng, sz, idx)
            entries.append(
                BundleEntry(
                    path=path,
                    filetype=AE_IFREG,
                    perm=0o755 if (idx % 17 == 0) else 0o644,
                    mtime_sec=mtime,
                    mtime_nsec=nsec,
                    ino=ino,
                    payload=payload,
                )
            )
            reg_paths.append(path)
            ino += 1
        idx += 1

    return entries


def build_sparse_pax_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """4 sparse files x 8 MiB logical (32 MiB logical total, 4 MiB non-zero data extents)."""
    entries: List[BundleEntry] = []
    logical_size = 8 * 1024 * 1024  # 8 MiB
    extent_size = 64 * 1024  # 64 KiB
    num_extents = 16  # 1 MiB actual data per file, 7 MiB holes
    stride = logical_size // num_extents  # 512 KiB

    for f_idx in range(4):
        buf = bytearray(logical_size)
        sparse_map: List[Tuple[int, int]] = []
        for e_idx in range(num_extents):
            off = e_idx * stride + (e_idx * 4096) % (stride - extent_size)
            data = gen_structured_binary(rng, extent_size, f_idx * 100 + e_idx)
            buf[off : off + extent_size] = data
            sparse_map.append((off, extent_size))
        entries.append(
            BundleEntry(
                path=f"sparse/image_{f_idx:02d}.img",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + f_idx * 100,
                ino=9000 + f_idx,
                logical_size=logical_size,
                sparse=sparse_map,
                payload=bytes(buf),
            )
        )
    return entries


def build_codec_corpus_bundle(rng: SplitMix64, total_mb: int, num_files: int) -> List[BundleEntry]:
    """Realistic mixed corpus for compression/decompression benchmarks."""
    entries: List[BundleEntry] = []
    total_bytes = total_mb * 1024 * 1024
    per_file = total_bytes // num_files
    for i in range(num_files):
        sz = per_file if i < num_files - 1 else (total_bytes - per_file * (num_files - 1))
        kind = i % 4
        if kind == 0:
            path = f"corpus/src/module_{i:03d}.rs"
            data = gen_source_payload(rng, sz, 5000 + i)
        elif kind == 1:
            path = f"corpus/logs/events_{i:03d}.ndjson"
            data = gen_json_payload(rng, sz, 6000 + i)
        elif kind == 2:
            path = f"corpus/data/table_{i:03d}.bin"
            data = gen_structured_binary(rng, sz, 7000 + i)
        else:
            path = f"corpus/mixed/asset_{i:03d}.dat"
            data = gen_mixed_realistic_payload(rng, sz, 8000 + i)
        entries.append(
            BundleEntry(
                path=path,
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 37,
                ino=20_000 + i,
                payload=data,
            )
        )
    return entries


def build_ar_flat_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """500 flat `.o`-like binary objects (~8 MiB total) for BSD ar format."""
    entries: List[BundleEntry] = []
    for i in range(500):
        sz = 16 * 1024 + (i % 7) * 512
        entries.append(
            BundleEntry(
                path=f"obj_{i:04d}.o",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 5,
                ino=30_000 + i,
                payload=gen_structured_binary(rng, sz, 9000 + i),
            )
        )
    return entries


def build_iso_tree_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """500 files + 50 dirs (~4 MiB total) safe for ISO9660 + Rock Ridge + Joliet."""
    entries: List[BundleEntry] = []
    ino = 40_000
    for d in range(50):
        entries.append(
            BundleEntry(
                path=f"dir_{d:02d}",
                filetype=AE_IFDIR,
                perm=0o755,
                mtime_sec=BASE_MTIME + d,
                nlink=2,
                ino=ino,
            )
        )
        ino += 1
    for i in range(500):
        d = i % 50
        sz = 8 * 1024
        entries.append(
            BundleEntry(
                path=f"dir_{d:02d}/file_{i:04d}.txt",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 3,
                ino=ino,
                payload=gen_source_payload(rng, sz, 11_000 + i),
            )
        )
        ino += 1
    return entries


def build_warc_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """400 regular records (~4 MiB total) for WARC container."""
    entries: List[BundleEntry] = []
    for i in range(400):
        sz = 10 * 1024
        entries.append(
            BundleEntry(
                path=f"http://bench.example/page/{i:05d}.json",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 11,
                ino=50_000 + i,
                payload=gen_json_payload(rng, sz, 12_000 + i),
            )
        )
    return entries


def build_xar_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """400 files (~4 MiB total) for uncompressed XAR (XML TOC stress)."""
    entries: List[BundleEntry] = []
    ino = 55_000
    for d in range(20):
        entries.append(
            BundleEntry(
                path=f"pkg_{d:02d}",
                filetype=AE_IFDIR,
                perm=0o755,
                mtime_sec=BASE_MTIME + d,
                nlink=2,
                ino=ino,
            )
        )
        ino += 1
    for i in range(400):
        d = i % 20
        entries.append(
            BundleEntry(
                path=f"pkg_{d:02d}/item_{i:04d}.dat",
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i * 7,
                ino=ino,
                payload=gen_source_payload(rng, 10 * 1024, 13_000 + i),
            )
        )
        ino += 1
    return entries


def build_match_entries_bundle(rng: SplitMix64, count: int = 50_000) -> List[BundleEntry]:
    """50,000 lightweight entry descriptors for ArchiveMatch benchmark."""
    dirs = ["src", "crates", "tests", "target", "vendor", "docs", "scripts", "build"]
    subs = ["core", "net", "fs", "crypto", "format", "filters", "tmp", "cache"]
    exts = ["rs", "c", "h", "toml", "json", "md", "o", "tmp", "log", "bak"]
    entries: List[BundleEntry] = []
    for i in range(count):
        d = dirs[rng.next_int(0, len(dirs))]
        s = subs[rng.next_int(0, len(subs))]
        ext = exts[rng.next_int(0, len(exts))]
        path = f"{d}/{s}/mod_{i % 256:03d}/item_{i:05d}.{ext}"
        mtime = BASE_MTIME - 86400 * 30 + int(rng.next_int(0, 86400 * 60))
        entries.append(
            BundleEntry(
                path=path,
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=mtime,
                ino=100_000 + i,
                logical_size=1024,
                payload=b"",
            )
        )
    return entries


def build_link_entries_bundle(rng: SplitMix64, count: int = 50_000) -> List[BundleEntry]:
    """50,000 entries with a realistic mix of unique files (60%) and multi-link inodes (40%)."""
    entries: List[BundleEntry] = []
    # Build groups so nlink is exact for every shared inode.
    next_ino = 1
    idx = 0
    while idx < count:
        r = rng.next_int(0, 10)
        if r < 6 or idx + 2 > count:
            # Unique file (nlink=1)
            entries.append(
                BundleEntry(
                    path=f"tree/dir_{idx % 128:03d}/uniq_{idx:05d}.dat",
                    filetype=AE_IFREG,
                    perm=0o644,
                    mtime_sec=BASE_MTIME + (idx % 10_000),
                    nlink=1,
                    ino=next_ino,
                    dev=1,
                    logical_size=4096,
                    payload=b"",
                )
            )
            next_ino += 1
            idx += 1
        else:
            # Hardlink group of size 2..=5
            group_n = min(rng.next_int(2, 6), count - idx)
            dev = 1 + (next_ino & 3)
            for k in range(group_n):
                entries.append(
                    BundleEntry(
                        path=f"tree/dir_{(idx + k) % 128:03d}/shared_{next_ino:05d}_{k}.dat",
                        filetype=AE_IFREG,
                        perm=0o644,
                        mtime_sec=BASE_MTIME + (next_ino % 10_000),
                        nlink=group_n,
                        ino=next_ino,
                        dev=dev,
                        logical_size=4096,
                        payload=b"",
                    )
                )
            next_ino += 1
            idx += group_n
    return entries


def build_disk_tree_bundle(rng: SplitMix64) -> List[BundleEntry]:
    """1,500 files + 60 dirs + 40 symlinks (~3 MiB) for ArchiveReadDisk & ArchiveWriteDisk."""
    entries: List[BundleEntry] = []
    ino = 70_000
    for d in range(60):
        entries.append(
            BundleEntry(
                path=f"sub_{d // 10:02d}/leaf_{d:02d}",
                filetype=AE_IFDIR,
                perm=0o755,
                mtime_sec=BASE_MTIME + d,
                nlink=2,
                ino=ino,
            )
        )
        ino += 1
    reg_paths: List[str] = []
    for i in range(1500):
        d = i % 60
        sz = 512 + rng.next_int(0, 3072)
        path = f"sub_{d // 10:02d}/leaf_{d:02d}/file_{i:04d}.txt"
        entries.append(
            BundleEntry(
                path=path,
                filetype=AE_IFREG,
                perm=0o644,
                mtime_sec=BASE_MTIME + i,
                ino=ino,
                payload=gen_source_payload(rng, sz, 15_000 + i),
            )
        )
        reg_paths.append(path)
        ino += 1
    for s in range(40):
        d = s % 60
        target = f"../../{reg_paths[s * 17 % len(reg_paths)]}"
        entries.append(
            BundleEntry(
                path=f"sub_{d // 10:02d}/leaf_{d:02d}/sym_{s:02d}.lnk",
                filetype=AE_IFLNK,
                perm=0o777,
                mtime_sec=BASE_MTIME + 5000 + s,
                ino=ino,
                link=target,
                is_hardlink=False,
            )
        )
        ino += 1
    return entries


def materialize_disk_tree(root: Path, entries: List[BundleEntry]) -> None:
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    # Create parent dirs first
    for e in entries:
        rel = e.path.decode("utf-8")
        full = root / rel
        if e.filetype == AE_IFDIR:
            full.mkdir(parents=True, exist_ok=True)
    for e in entries:
        rel = e.path.decode("utf-8")
        full = root / rel
        if e.filetype == AE_IFREG:
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_bytes(e.payload)
            os.chmod(full, e.perm)
            os.utime(full, (e.mtime_sec, e.mtime_sec))
        elif e.filetype == AE_IFLNK:
            full.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(e.link.decode("utf-8"), full)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def generate_all(out_dir: Path) -> Dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = SplitMix64(0x4C494241_52434849)

    bundles: Dict[str, List[BundleEntry]] = {
        "large_stream.bundle": build_large_stream_bundle(rng),
        "small_tree_pax.bundle": build_small_tree_bundle(
            rng, include_long_paths=True, include_subsec=True, include_links=True, target_entries=5000
        ),
        "small_tree_ustar.bundle": build_small_tree_bundle(
            rng, include_long_paths=False, include_subsec=False, include_links=True, target_entries=5000
        ),
        "sparse_pax.bundle": build_sparse_pax_bundle(rng),
        "codec_8m.bundle": build_codec_corpus_bundle(rng, total_mb=8, num_files=64),
        "codec_4m.bundle": build_codec_corpus_bundle(rng, total_mb=4, num_files=32),
        "heavy_codec_2m.bundle": build_codec_corpus_bundle(rng, total_mb=2, num_files=16),
        "ar_flat_8m.bundle": build_ar_flat_bundle(rng),
        "iso_tree_4m.bundle": build_iso_tree_bundle(rng),
        "xar_tree_4m.bundle": build_xar_bundle(rng),
        "warc_4m.bundle": build_warc_bundle(rng),
        "match_entries_50k.bundle": build_match_entries_bundle(rng, 50_000),
        "link_entries_50k.bundle": build_link_entries_bundle(rng, 50_000),
        "disk_tree_1500.bundle": build_disk_tree_bundle(rng),
        "mt_item_256k.bundle": build_codec_corpus_bundle(rng, total_mb=1, num_files=8)[:2],  # 256 KiB item
    }

    files_meta: Dict[str, Dict[str, object]] = {}
    for fname, entries in bundles.items():
        fpath = out_dir / fname
        write_bundle(fpath, entries)
        files_meta[fname] = {
            "bytes": fpath.stat().st_size,
            "entries": len(entries),
            "sha256": sha256_file(fpath),
        }

    # Materialize deterministic on-disk tree for ArchiveReadDisk
    disk_dir = out_dir / "disk_tree"
    materialize_disk_tree(disk_dir, bundles["disk_tree_1500.bundle"])

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generator_sha256": sha256_file(Path(__file__).resolve()),
        "files": files_meta,
    }
    (out_dir / "bundle_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic libarchive-rs benchmark fixtures.")
    parser.add_argument("--out", type=Path, required=True, help="Output directory for fixtures")
    args = parser.parse_args()
    manifest = generate_all(args.out)
    total_bytes = sum(int(v["bytes"]) for v in manifest["files"].values())  # type: ignore[union-attr]
    print(f"Generated {len(manifest['files'])} bundles ({total_bytes / (1024 * 1024):.2f} MiB) in {args.out}")


if __name__ == "__main__":
    main()
