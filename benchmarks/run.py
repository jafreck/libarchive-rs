#!/usr/bin/env python3
"""Unified benchmark runner for libarchive-rs vs pinned C libarchive 3.8.12."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
HARNESS_DIR = BENCH_DIR / "harness"
RUST_ADAPTER_DIR = BENCH_DIR / "rust-adapter"
BASELINE_DIR = BENCH_DIR / ".baseline"
README_PATH = ROOT / "README.md"
RESULTS_DOC_PATH = BENCH_DIR / "RESULTS.md"

README_START = "<!-- BENCHMARKS:START -->"
README_END = "<!-- BENCHMARKS:END -->"

PINNED_REPO = "https://github.com/libarchive/libarchive.git"
PINNED_TAG = "v3.8.12"
PINNED_SHA = "68acf70c1fb6e490e45bbd0c29590945c29a069d"

DEFAULT_SRC = Path(os.environ.get("LIBARCHIVE_SRC", str(BASELINE_DIR / "libarchive")))
DEFAULT_BUILD = Path(os.environ.get("LIBARCHIVE_BUILD", str(BASELINE_DIR / "libarchive-build")))
DEFAULT_BUILD_MAX = Path(os.environ.get("LIBARCHIVE_BUILD_MAX", str(BASELINE_DIR / "libarchive-build-max")))

ENGINES = ("c", "rust")
REQUIRED_C_CODECS = ("zlib/", "liblzma/", "bz2lib/", "liblz4/", "libzstd/")

RSS_PROBE_WORKLOADS: Sequence[Tuple[str, str]] = (
    ("`tar.gz` 20.3 MiB chunked read", "stream_targz_read_src"),
    ("`tar.zst` 20.3 MiB chunked read", "stream_tarzst_read_src"),
    ("`zip` 20.3 MiB chunked read", "stream_zip_deflate_read_src"),
    ("Disk `.tar` extract (1,638 files)", "disk_tar_extract_src"),
    ("Disk `.tar.gz` create (1,638 files)", "disk_targz_create_src"),
    ("Disk `.tar.zst` extract (1,638 files)", "disk_tarzst_extract_src"),
)

# Condensed high-signal user-facing rows for README.md (Write / Read paired where helpful).
README_PAIRED_ROWS: Sequence[Tuple[str, Optional[str], Optional[str]]] = (
    ("`tar` PAX (64 MiB stream)", "tar_pax_write_64m", "tar_pax_read_64m"),
    ("`tar` PAX (20k small files)", "tar_pax_write_20k", "tar_pax_read_20k"),
    ("`tar.gz` (20.3 MiB source, L6)", "targz_write_l6_src", "targz_read_src"),
    ("`tar.zst` (20.3 MiB source, L3)", "tarzst_write_l3_src", "tarzst_read_src"),
    ("`tar.zst` multithreaded (64 MiB, 8T)", "mt_tarzst_write_64m_8t", None),
    ("`tar.xz` (3.7 MiB C source, L6)", "tarxz_write_l6_src", "tarxz_read_src"),
    ("`tar.bz2` (3.7 MiB C source, L9)", "tarbz2_write_l9_src", "tarbz2_read_src"),
    ("`tar.lz4` (20.3 MiB source)", "tarlz4_write_src", "tarlz4_read_src"),
    ("`zip` deflate (20.3 MiB source)", "zip_deflate_write_src", "zip_deflate_read_src"),
    ("`zip` zstd (20.3 MiB source)", "zip_zstd_write_src", "zip_zstd_read_src"),
    ("`zip` AES-256 (3.7 MiB C source)", "zip_aes256_write_src", "zip_aes256_read_src"),
    ("`7z` LZMA2 (3.7 MiB C source)", "7zip_lzma2_write_src", "7zip_lzma2_read_src"),
    ("Disk `.tar.gz` (1,638 files)", "disk_targz_create_src", "disk_targz_extract_src"),
    ("Disk `.tar.zst` (1,638 files)", "disk_tarzst_create_src", "disk_tarzst_extract_src"),
)

CORE_CATEGORIES: Sequence[str] = (
    "TAR Container",
    "ZIP Store",
    "Compressed TAR",
    "ZIP & 7-Zip",
    "Chunked Streaming (16 KiB)",
    "Disk I/O",
)


def run_cmd(cmd: Sequence[str], *, env: Optional[Dict[str, str]] = None) -> None:
    print(f"  $ {' '.join(shlex.quote(str(c)) for c in cmd)}")
    subprocess.run([str(c) for c in cmd], env=env, check=True)


def cmd_out(args: Sequence[str]) -> str:
    try:
        return subprocess.check_output([str(a) for a in args], text=True, stderr=subprocess.STDOUT).strip()
    except Exception:
        return "unknown"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def native_cpu_flag() -> str:
    return "-mcpu=native" if platform.machine().lower() in ("arm64", "aarch64") else "-march=native"


def pick_cxx() -> str:
    if os.environ.get("CXX"):
        return os.environ["CXX"]
    for cand in ("clang++", "c++", "g++"):
        if shutil.which(cand):
            return cand
    raise RuntimeError("No C++17 compiler found (set CXX)")


def detect_cmake_prefixes() -> List[str]:
    if platform.system() != "Darwin" or not shutil.which("brew"):
        return []
    bp_str = cmd_out(["brew", "--prefix"])
    if bp_str == "unknown":
        return []
    bp = Path(bp_str)
    prefixes = [str(bp)]
    for keg in ("libxml2", "zlib", "bzip2", "xz", "lz4", "zstd", "libb2"):
        kp = bp / "opt" / keg
        if kp.exists():
            prefixes.append(str(kp))
    return prefixes


def setup_baseline(src_dir: Path, build_default: Path, build_max: Path) -> None:
    """Clone pinned C libarchive v3.8.12 and build both default (shared) and max (static LTO) CMake trees."""
    src_dir.parent.mkdir(parents=True, exist_ok=True)
    if not (src_dir / ".git").exists():
        print(f"[baseline] Cloning libarchive ({PINNED_TAG}) into {src_dir}...")
        run_cmd(["git", "clone", "--depth", "1", "--branch", PINNED_TAG, PINNED_REPO, str(src_dir)])
    head = cmd_out(["git", "-C", str(src_dir), "rev-parse", "HEAD"])
    if head != PINNED_SHA:
        run_cmd(["git", "-C", str(src_dir), "checkout", "--quiet", PINNED_SHA])
        head = cmd_out(["git", "-C", str(src_dir), "rev-parse", "HEAD"])
    if head != PINNED_SHA:
        raise RuntimeError(f"Expected baseline SHA {PINNED_SHA}, got {head}")

    common = [
        "-DCMAKE_BUILD_TYPE=Release",
        "-DENABLE_TEST=OFF", "-DENABLE_TAR=OFF", "-DENABLE_CPIO=OFF",
        "-DENABLE_CAT=OFF", "-DENABLE_UNZIP=OFF", "-DENABLE_INSTALL=OFF", "-DENABLE_WERROR=OFF",
        "-DENABLE_ZLIB=ON", "-DENABLE_BZip2=ON", "-DENABLE_LZMA=ON", "-DENABLE_LZ4=ON",
        "-DENABLE_ZSTD=ON", "-DENABLE_LIBB2=ON", "-DENABLE_EXPAT=OFF", "-DENABLE_LIBXML2=ON",
        "-DENABLE_OPENSSL=OFF" if platform.system() == "Darwin" else "-DENABLE_OPENSSL=ON",
    ]
    prefixes = detect_cmake_prefixes()
    if prefixes:
        common.append(f"-DCMAKE_PREFIX_PATH={';'.join(prefixes)}")

    ncpu = str(os.cpu_count() or 4)
    print(f"[baseline] Building C libarchive (Release) in {build_default}...")
    run_cmd(["cmake", "-S", str(src_dir), "-B", str(build_default), "-DBUILD_SHARED_LIBS=ON", *common])
    run_cmd(["cmake", "--build", str(build_default), "--target", "archive", "--parallel", ncpu])

    cpu_flag = native_cpu_flag()
    print(f"[baseline] Building C libarchive (max: static + LTO + {cpu_flag}) in {build_max}...")
    run_cmd([
        "cmake", "-S", str(src_dir), "-B", str(build_max), "-DBUILD_SHARED_LIBS=OFF",
        f"-DCMAKE_C_FLAGS=-O3 -DNDEBUG -flto {cpu_flag}",
        "-DCMAKE_EXE_LINKER_FLAGS=-flto", "-DCMAKE_SHARED_LINKER_FLAGS=-flto",
        *common,
    ])
    run_cmd(["cmake", "--build", str(build_max), "--target", "archive_static", "--parallel", ncpu])


def parse_cmake_cache(build_dir: Path) -> Dict[str, str]:
    cache = build_dir / "CMakeCache.txt"
    vals: Dict[str, str] = {}
    if not cache.exists():
        return vals
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line and not line.startswith(("#", "//")):
            lhs, rhs = line.split("=", 1)
            vals[lhs.split(":", 1)[0]] = rhs
    return vals


def parse_pc_libs_private(build_dir: Path) -> List[str]:
    flags: List[str] = []
    for rel in ("build/pkgconfig/libarchive.pc", "pkgconfig/libarchive.pc"):
        pc = build_dir / rel
        if pc.exists():
            for line in pc.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Libs.private:"):
                    flags.extend(shlex.split(line.split(":", 1)[1].strip()))
            break
    for p in detect_cmake_prefixes():
        libdir = Path(p) / "lib"
        if libdir.exists():
            flags.insert(0, f"-L{libdir}")
    return flags


def find_c_libarchive(build_dir: Path, profile: str) -> Tuple[Path, bool]:
    ext = "a" if profile == "max" else ("dylib" if platform.system() == "Darwin" else "so")
    for rel in (f"libarchive/libarchive.{ext}", f"libarchive.{ext}", f"lib/libarchive.{ext}"):
        p = build_dir / rel
        if p.exists():
            return p, profile == "max"
    raise FileNotFoundError(f"libarchive.{ext} not found under {build_dir}")


def build_rust_adapter(profile: str) -> Tuple[Path, str]:
    env = os.environ.copy()
    adapter_lock, root_lock = RUST_ADAPTER_DIR / "Cargo.lock", ROOT / "Cargo.lock"
    if not adapter_lock.exists() and root_lock.exists():
        shutil.copy2(root_lock, adapter_lock)

    cmd = ["cargo", "build", "--manifest-path", str(RUST_ADAPTER_DIR / "Cargo.toml")]
    if profile == "max":
        cmd += ["--profile", "max"]
        env["RUSTFLAGS"] = f"{env.get('RUSTFLAGS', '')} -C target-cpu=native".strip()
        target_sub = "max"
    else:
        cmd += ["--release"]
        target_sub = "release"

    print(f"[build] Building Rust adapter ({profile})...")
    res = subprocess.run([*cmd, "--offline"], env=env, text=True, capture_output=True)
    if res.returncode != 0:
        if any(tok in res.stderr for tok in ("no matching package", "failed to select a version", "not cached")):
            run_cmd(cmd, env=env)
        else:
            sys.stderr.write(res.stdout + res.stderr)
            raise subprocess.CalledProcessError(res.returncode, [*cmd, "--offline"])

    lib_path = RUST_ADAPTER_DIR / "target" / target_sub / "liblibarchive_rs_bench_adapter.a"
    if not lib_path.exists():
        raise FileNotFoundError(f"Missing Rust staticlib: {lib_path}")
    rf = f"RUSTFLAGS='{env['RUSTFLAGS']}' " if env.get("RUSTFLAGS") else ""
    return lib_path, rf + " ".join(cmd)


def build_unified_harness(
    cxx: str, src_dir: Path, build_dir: Path, rust_lib: Path, out_bin: Path, profile: str
) -> List[str]:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    c_lib, is_static = find_c_libarchive(build_dir, profile)

    cmd = [cxx, "-std=c++17", "-O3", "-DNDEBUG"]
    if profile == "max":
        cmd += [native_cpu_flag(), "-flto"]
    for inc in (HARNESS_DIR, src_dir / "libarchive", build_dir):
        cmd += ["-I", str(inc)]
    cmd += [str(HARNESS_DIR / "main.cpp"), str(HARNESS_DIR / "c_adapter.cpp"), str(c_lib), str(rust_lib)]

    extra = parse_pc_libs_private(build_dir) if is_static else [f"-Wl,-rpath,{c_lib.parent}"]
    extra += ["-liconv", "-lpthread"] if platform.system() == "Darwin" else ["-lpthread", "-ldl", "-lm"]

    seen: set[str] = set()
    for fl in extra:
        if fl.startswith(("-l", "-L")) and fl in seen:
            continue
        seen.add(fl)
        cmd.append(fl)

    cmd += ["-o", str(out_bin)]
    print(f"[build] Linking unified harness ({profile}) -> {out_bin}...")
    run_cmd(cmd)
    return cmd


def ensure_canonical_archives(bench_bin: Path, fixtures_dir: Path, src_dir: Path, baseline_sha: str) -> str:
    harness_sha = sha256_file(HARNESS_DIR / "main.cpp")
    manifest_path = fixtures_dir / "manifest.json"
    adir = fixtures_dir / "archives"

    if manifest_path.exists() and adir.exists() and (fixtures_dir / "src_disk_tree").exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if m.get("harness_sha256") == harness_sha and m.get("baseline_sha") == baseline_sha and m.get("archives"):
                if all((adir / fn).exists() and sha256_file(adir / fn) == info["sha256"] for fn, info in m["archives"].items()):
                    print(f"[fixtures] Verified archive SHA-256 manifest ({manifest_path}).")
                    return "verified"
        except Exception:
            pass

    print(f"[fixtures] Generating canonical C libarchive read fixtures & src_disk_tree in {fixtures_dir}...")
    if adir.exists():
        shutil.rmtree(adir)
    run_cmd([
        str(bench_bin), "--engine", "c", "--generate-archives",
        "--fixtures", str(fixtures_dir), "--src-corpus", str(src_dir),
    ])
    arch_meta = {
        fp.name: {"bytes": fp.stat().st_size, "sha256": sha256_file(fp)}
        for fp in sorted(adir.iterdir())
        if fp.is_file()
    }
    manifest_path.write_text(
        json.dumps({"harness_sha256": harness_sha, "baseline_sha": baseline_sha, "archives": arch_meta}, indent=2) + "\n",
        encoding="utf-8",
    )
    return "regenerated"


def verify_c_codecs(bench_bin: Path) -> Tuple[str, str, str, str]:
    c_info = json.loads(cmd_out([bench_bin, "--engine", "c", "--print-version"]))
    r_info = json.loads(cmd_out([bench_bin, "--engine", "rust", "--print-version"]))
    missing = [tok for tok in REQUIRED_C_CODECS if tok not in c_info["details"]]
    if missing:
        raise RuntimeError(f"C libarchive missing native codecs {missing}: {c_info['details']}")
    return c_info["version"], c_info["details"], r_info["version"], r_info["details"]


def collect_env_info(
    cxx: str, profile: str, suite: str, src_dir: Path, build_dir: Path, bench_bin: Path,
    harness_cmd: List[str], rust_cmd: str, archive_status: str, rounds: int,
    versions: Tuple[str, str, str, str],
) -> Dict[str, Any]:
    cpu, ram_gib = platform.processor() or platform.machine(), 0.0
    if platform.system() == "Darwin":
        cpu = cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = cmd_out(["sysctl", "-n", "hw.memsize"])
        if mem.isdigit():
            ram_gib = int(mem) / (1024**3)
    elif Path("/proc/meminfo").exists():
        m = re.search(r"MemTotal:\s+(\d+)\s+kB", Path("/proc/meminfo").read_text())
        if m:
            ram_gib = int(m.group(1)) / (1024**2)

    cache = parse_cmake_cache(build_dir)
    c_ver, c_det, r_ver, r_det = versions
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu": cpu,
        "cores": os.cpu_count() or 0,
        "ram_gib": round(ram_gib, 1),
        "rustc": cmd_out(["rustc", "--version"]),
        "cxx": cmd_out([cxx, "--version"]).splitlines()[0],
        "profile": profile,
        "suite": suite,
        "rounds": rounds,
        "baseline_sha": cmd_out(["git", "-C", str(src_dir), "rev-parse", "HEAD"]),
        "c_version": c_ver,
        "c_version_details": c_det,
        "rust_version": r_ver,
        "rust_version_details": r_det,
        "cmake_build_type": cache.get("CMAKE_BUILD_TYPE", "unknown"),
        "cmake_shared_libs": cache.get("BUILD_SHARED_LIBS", "unknown"),
        "cmake_c_flags": cache.get("CMAKE_C_FLAGS", ""),
        "cmake_c_flags_release": cache.get("CMAKE_C_FLAGS_RELEASE", ""),
        "rust_build_cmd": rust_cmd,
        "harness_build_cmd": " ".join(harness_cmd),
        "bench_bin": str(bench_bin),
        "archive_status": archive_status,
    }


def run_engine(
    bench_bin: Path, engine: str, fixtures_dir: Path, src_dir: Path, suite: str, mode: str,
    warmup: Optional[int], samples: Optional[int], filt: str,
) -> List[Dict[str, Any]]:
    cmd = [
        str(bench_bin), "--engine", engine, "--fixtures", str(fixtures_dir),
        "--src-corpus", str(src_dir), "--suite", suite,
    ]
    if mode == "smoke":
        cmd.append("--smoke")
    if warmup is not None:
        cmd += ["--warmup", str(warmup)]
    if samples is not None:
        cmd += ["--samples", str(samples)]
    if filt:
        cmd += ["--filter", filt]
    return json.loads(subprocess.run(cmd, check=True, text=True, capture_output=True).stdout)["benchmarks"]


def run_rss_probes(bench_bin: Path, fixtures_dir: Path, src_dir: Path) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for label, wname in RSS_PROBE_WORKLOADS:
        rec: Dict[str, Any] = {"label": label, "name": wname}
        for eng in ENGINES:
            out = subprocess.run(
                [
                    str(bench_bin), "--engine", eng, "--fixtures", str(fixtures_dir),
                    "--src-corpus", str(src_dir), "--rss-probe", "--filter", wname,
                ],
                check=True, text=True, capture_output=True,
            ).stdout
            rec[f"{eng}_peak_rss_kib"] = json.loads(out)["peak_rss_kib"]
        results.append(rec)
    return results


def merge_rounds(round_lists: List[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for recs in round_lists:
        for r in recs:
            name = r["name"]
            if name not in merged:
                merged[name] = {**r, "samples_ms": list(r["samples_ms"])}
            else:
                prev = merged[name]
                if any(prev[k] != r[k] for k in ("entry_count", "logical_bytes", "digest_u64")):
                    raise RuntimeError(f"Non-deterministic checksum across rounds for {name}")
                prev["samples_ms"].extend(r["samples_ms"])
    return merged


def percentile(vals: Sequence[float], p: float) -> float:
    if not vals:
        return 0.0
    if len(vals) == 1:
        return vals[0]
    k = (len(vals) - 1) * p
    lo, hi = math.floor(k), math.ceil(k)
    return vals[lo] if lo == hi else vals[lo] + (vals[hi] - vals[lo]) * (k - lo)


def compute_stats(rec: Dict[str, Any]) -> Dict[str, Any]:
    s = sorted(float(x) for x in rec["samples_ms"])
    med = statistics.median(s)
    mib_s = 0.0
    if med > 0 and rec["logical_bytes"] > 0 and rec["scope"] != "subsystems":
        mib_s = (rec["logical_bytes"] / (1024.0 * 1024.0)) / (med / 1000.0)
    return {
        "n_samples": len(s),
        "median_ms": med,
        "iqr_ms": percentile(s, 0.75) - percentile(s, 0.25),
        "p95_ms": percentile(s, 0.95),
        "min_ms": s[0],
        "max_ms": s[-1],
        "mib_per_sec": mib_s,
        "samples_ms": s,
    }


def bootstrap_ratio_ci(r_s: Sequence[float], c_s: Sequence[float], *, seed: int, n: int = 2000) -> Tuple[float, float]:
    if not r_s or not c_s:
        return (0.0, 0.0)
    rng = random.Random(seed)
    nr, nc = len(r_s), len(c_s)
    ratios = sorted(
        mr / mc
        for _ in range(n)
        if (mc := statistics.median(c_s[rng.randrange(nc)] for _ in range(nc))) > 0
        for mr in (statistics.median(r_s[rng.randrange(nr)] for _ in range(nr)),)
    )
    return (percentile(ratios, 0.025), percentile(ratios, 0.975))


def check_parity(c: Dict[str, Any], r: Dict[str, Any]) -> Tuple[bool, str]:
    ok = all(c[k] == r[k] for k in ("entry_count", "logical_bytes", "digest_u64"))
    extra = ""
    if c["is_write"] and c["logical_bytes"] > 0:
        lb = c["logical_bytes"]
        extra = f", out={r['output_bytes']:,}B ({100.0 * r['output_bytes'] / lb:.1f}%) vs C {c['output_bytes']:,}B ({100.0 * c['output_bytes'] / lb:.1f}%)"
    if ok:
        return True, f"PASS (entries={r['entry_count']:,}, bytes={r['logical_bytes']:,}, fnv=0x{r['digest_u64']:016x}{extra})"
    return False, (
        f"FAIL (C: e={c['entry_count']}, b={c['logical_bytes']}, h=0x{c['digest_u64']:016x} "
        f"vs Rust: e={r['entry_count']}, b={r['logical_bytes']}, h=0x{r['digest_u64']:016x}{extra})"
    )


def fmt_ms(ms: float) -> str:
    return f"{ms:.3f}" if ms < 1.0 else (f"{ms:.2f}" if ms < 10.0 else (f"{ms:.1f}" if ms < 100.0 else f"{ms:.0f}"))


def fmt_ratio(r: float) -> str:
    if r <= 0:
        return "n/a"
    if r < 1.0:
        s = f"{1.0 / r:.2f}"
        return "1.00× (parity)" if s == "1.00" else f"**{s}× faster**"
    s = f"{r:.2f}"
    return "1.00× (parity)" if s == "1.00" else f"{s}× slower"


def fmt_mib(mib: float) -> str:
    if mib <= 0:
        return "—"
    if mib >= 1000.0:
        return f"{mib / 1024.0:.2f} GiB/s"
    return f"{mib:.0f} MiB/s" if mib >= 100.0 else f"{mib:.1f} MiB/s"


def fmt_size_ratio(row: Dict[str, Any]) -> str:
    if not row["is_write"] or row["checksums"]["c"]["logical_bytes"] <= 0:
        return "—"
    lb = row["checksums"]["c"]["logical_bytes"]
    cr = 100.0 * row["checksums"]["c"]["output_bytes"] / lb
    rr = 100.0 * row["checksums"]["rust"]["output_bytes"] / lb
    return f"C `{cr:.1f}%` / R `{rr:.1f}%`"


def fmt_workload_metric(row: Dict[str, Any], engine: str) -> str:
    st = row[f"{engine}_stats"]
    if st["mib_per_sec"] > 0 and row["name"] != "zip_select_1_of_20k":
        return fmt_mib(st["mib_per_sec"])
    return f"{fmt_ms(st['median_ms'])} ms"


def render_workload_table(rows: Sequence[Dict[str, Any]]) -> List[str]:
    lines = [
        "| Workload | C `libarchive` | `libarchive-rs` | vs. C | Output Size (Write) | Parity |",
        "| --- | ---: | ---: | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(
            f"| `{row['name']}` ({row['meta']}) | {fmt_workload_metric(row, 'c')} | "
            f"{fmt_workload_metric(row, 'rust')} | {fmt_ratio(row['rust_over_c_ratio'])} | "
            f"{fmt_size_ratio(row)} | {'PASS' if row['parity_ok'] else '**FAIL**'} |"
        )
    lines.append("")
    return lines


def render_full_results_doc(data: Dict[str, Any]) -> str:
    env = data["env"]
    rows = data["benchmarks"]
    rss_probes = data.get("rss_probes", [])
    all_ok = data["all_parity_ok"]
    by_name = {r["name"]: r for r in rows}

    core_rows = [r for r in rows if r.get("tier", "core") == "core"]
    ext_rows = [r for r in rows if r.get("tier") == "extended"]
    rw = "round" if env["rounds"] == 1 else "rounds"

    lines = [
        "# libarchive-rs vs C libarchive 3.8.12 — Full Benchmark Results",
        "",
        "*Auto-generated by `python3 benchmarks/run.py --suite all --update-docs`.*",
        "",
        "## Environment & Build Configuration",
        "",
        f"- **Machine:** {env['cpu']} ({env['cores']} cores, {env['ram_gib']} GiB RAM), {env['os']}",
        f"- **Compilers:** `{env['rustc']}` vs `{env['cxx']}`",
        f"- **C Baseline:** `{env['c_version_details']}` (git `{env['baseline_sha'][:12]}`)",
        f"- **Rust Library:** `{env['rust_version_details']}` (`#![forbid(unsafe_code)]`, zero FFI)",
        f"- **C Build:** `CMAKE_BUILD_TYPE={env['cmake_build_type']}`, `BUILD_SHARED_LIBS={env['cmake_shared_libs']}`, `CMAKE_C_FLAGS_RELEASE={env['cmake_c_flags_release']}`",
        f"- **Rust Build:** `{env['rust_build_cmd']}`",
        f"- **Execution:** {env['rounds']} symmetric interleaved {rw} (`c -> rust`, `rust -> c`, ...); parity: **{'ALL PASS' if all_ok else 'FAILED'}** ({sum(x['parity_ok'] for x in rows)}/{len(rows)})",
        "- **Corpora:**",
        "  - `src_tree`: Full pinned upstream `libarchive v3.8.12` source checkout (1,638 real files, 20.3 MiB).",
        "  - `src_c_4m`: `libarchive/*.{c,h}` source subset (176 real C/H files, 3.7 MiB) for heavy codecs (`xz`, `bzip2`, `7z`, `zip` AES-256).",
        "  - `large_64m`: 64 MiB cache-busting multi-regime stream (source, NDJSON, binary, incompressible).",
        "  - `incomp_32m`: 32 MiB high-entropy incompressible data (already-compressed media fast-path).",
        "  - `small_tree_20k`: 20,000-entry nested directory tree with symlinks, hardlinks, and long PAX paths.",
        "",
    ]

    for cat in CORE_CATEGORIES:
        sub = [r for r in core_rows if r["category"] == cat]
        if sub:
            lines += [f"## {cat}", ""]
            lines += render_workload_table(sub)

    if any(r["scope"] == "multithreaded" for r in core_rows):
        lines += [
            "## Multithreaded Scaling",
            "",
            "| Workload | Threads | C `libarchive` (speedup) | `libarchive-rs` (speedup) | vs. C | Output Size |",
            "| --- | ---: | ---: | ---: | --- | --- |",
        ]
        mt_specs = (
            ("mt_tarzst_write_64m", "64 MiB `tar.zst` write (L3)"),
            ("mt_targz_read_64", "64×256 KiB `tar.gz` parallel read"),
            ("mt_zip_read_64", "64×256 KiB `zip` deflate parallel read"),
        )
        for prefix, label in mt_specs:
            if base := by_name.get(f"{prefix}_1t"):
                c1, r1 = base["c_stats"]["median_ms"], base["rust_stats"]["median_ms"]
                for t in (1, 4, 8):
                    if row := by_name.get(f"{prefix}_{t}t"):
                        cm, rm = row["c_stats"]["median_ms"], row["rust_stats"]["median_ms"]
                        c_str = f"{fmt_workload_metric(row, 'c')} ({c1 / cm:.2f}×)"
                        r_str = f"{fmt_workload_metric(row, 'rust')} ({r1 / rm:.2f}×)"
                        lines.append(f"| {label} | {t}T | {c_str} | {r_str} | {fmt_ratio(rm / cm)} | {fmt_size_ratio(row)} |")
        lines.append("")

    if rss_probes:
        lines += [
            "## Peak Memory (Isolated Subprocess RSS)",
            "",
            "Each engine runs in a fresh isolated subprocess for one pass; `ru_maxrss` reports total process peak RSS (lower is better).",
            "",
            "| Workload | C `libarchive` Peak RSS | `libarchive-rs` Peak RSS | Delta |",
            "| --- | ---: | ---: | ---: |",
        ]
        for p in rss_probes:
            c_mib = p["c_peak_rss_kib"] / 1024.0
            r_mib = p["rust_peak_rss_kib"] / 1024.0
            delta = r_mib - c_mib
            sign = "+" if delta >= 0 else ""
            lines.append(f"| {p['label']} | {c_mib:.1f} MiB | {r_mib:.1f} MiB | {sign}{delta:.1f} MiB |")
        lines.append("")

    if ext_rows:
        lines += [
            "## Extended Suite (Secondary Formats & Internal Subsystems)",
            "",
            "Excluded from the README summary so niche/legacy formats and internal microbenchmarks do not skew user-facing numbers.",
            "",
        ]
        for cat in ("Secondary & Legacy Formats", "Internal Subsystems"):
            sub = [r for r in ext_rows if r["category"] == cat]
            if sub:
                lines += [f"### {cat}", ""]
                lines += render_workload_table(sub)

    lines += [
        "## Detailed Latency Distribution (Median / IQR / p95)",
        "",
        "| Workload | Samples | C med / IQR / p95 (ms) | Rust med / IQR / p95 (ms) | 95% CI (`Rust / C`) |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for row in rows:
        c, r, ci = row["c_stats"], row["rust_stats"], row["rust_over_c_ci95"]
        lines.append(
            f"| `{row['name']}` | {r['n_samples']} | {fmt_ms(c['median_ms'])} / {fmt_ms(c['iqr_ms'])} / {fmt_ms(c['p95_ms'])} | "
            f"{fmt_ms(r['median_ms'])} / {fmt_ms(r['iqr_ms'])} / {fmt_ms(r['p95_ms'])} | `[{ci[0]:.2f}, {ci[1]:.2f}]` |"
        )
    lines.append("")
    return "\n".join(lines)


def render_readme_block(data: Dict[str, Any]) -> str:
    env = data["env"]
    rows = data["benchmarks"]
    by_name = {r["name"]: r for r in rows}

    def cell(name: Optional[str]) -> Tuple[str, str, str]:
        if not name or name not in by_name:
            return ("—", "—", "—")
        row = by_name[name]
        return (
            fmt_workload_metric(row, "c"),
            fmt_workload_metric(row, "rust"),
            fmt_ratio(row["rust_over_c_ratio"]),
        )

    lines = [
        f"A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares **`libarchive-pure`** "
        f"(`cargo --release`) directly against pinned C **libarchive 3.8.12** (CMake `Release`, `-O3 -DNDEBUG`) "
        f"across {env['rounds']} interleaved rounds (20 samples/workload, {env['cpu']}, "
        f"`{env['rustc'].split(' (')[0]}` vs `{env['cxx'].split(' (')[0]}`).",
        "",
        "| Workload | Write (`C` → `Rust`) | Write vs. C | Read (`C` → `Rust`) | Read vs. C |",
        "| --- | ---: | --- | ---: | --- |",
    ]
    for label, w_name, r_name in README_PAIRED_ROWS:
        wc, wr, wv = cell(w_name)
        rc, rr, rv = cell(r_name)
        w_pair = f"{wc} → {wr}" if w_name and w_name in by_name else "—"
        r_pair = f"{rc} → {rr}" if r_name and r_name in by_name else "—"
        lines.append(f"| {label} | {w_pair} | {wv} | {r_pair} | {rv} |")

    lines += [
        "",
        "- **Full drill-down:** See **[`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)** for all workloads, compression ratios, incompressible fast-paths, 16 KiB chunked streaming, selective ZIP extraction, 1/4/8T scaling, isolated peak RSS, 95% confidence intervals, and extended legacy/subsystem benchmarks.",
        "- **Codec stack:** C links native C/ASM libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, `bz2lib`), while `libarchive-pure` uses zero-FFI native Rust crates (`zlib-rs`, `zstdr`, `lzma-rust2`, `lz4_flex`, `crabz2`). All **parity checks pass**, including in-process C decoding of every Rust-written archive.",
        "- **Regenerate locally:**",
        "",
        "```sh",
        "python3 benchmarks/run.py --setup-baseline --build-only",
        "python3 benchmarks/run.py --suite all --update-docs",
        "```",
    ]
    return "\n".join(lines)


def update_docs_from_json(results_json: Path) -> None:
    data = json.loads(results_json.read_text(encoding="utf-8"))
    full_doc = render_full_results_doc(data)
    RESULTS_DOC_PATH.write_text(full_doc, encoding="utf-8")
    print(f"[docs] Updated {RESULTS_DOC_PATH}")

    readme_block = render_readme_block(data)
    readme_text = README_PATH.read_text(encoding="utf-8")
    if README_START in readme_text and README_END in readme_text:
        pattern = re.compile(rf"{re.escape(README_START)}.*?{re.escape(README_END)}", re.DOTALL)
        updated = pattern.sub(f"{README_START}\n{readme_block}\n{README_END}", readme_text, count=1)
        README_PATH.write_text(updated, encoding="utf-8")
        print(f"[docs] Updated {README_PATH} between benchmark markers.")
    else:
        print(f"[warn] Markers {README_START} / {README_END} not found in {README_PATH}; skipped README update.")


def main() -> None:
    p = argparse.ArgumentParser(description="Run unified libarchive-rs vs C libarchive 3.8.12 benchmarks.")
    p.add_argument("--setup-baseline", action="store_true", help="Clone pinned C libarchive 3.8.12 and build CMake baselines")
    p.add_argument("--suite", choices=("core", "all"), default="core", help="Benchmark suite: core (user-facing) or all (includes extended)")
    p.add_argument("--update-docs", action="store_true", help="Update benchmarks/RESULTS.md and README.md after running")
    p.add_argument("--render-docs", action="store_true", help="Re-render benchmarks/RESULTS.md and README.md from saved JSON without running")
    p.add_argument("--skip-rss", action="store_true", help="Skip isolated subprocess peak-RSS probes")
    p.add_argument("--smoke", action="store_true", help="Fast smoke test + parity verification")
    p.add_argument("--profile", choices=("default", "max"), default="default", help="Build profile: default (Release) or max (LTO + native)")
    p.add_argument("--build-only", action="store_true", help="Compile harness and verify fixtures only")
    p.add_argument("--skip-build", action="store_true", help="Skip compilation (still verifies fixtures)")
    p.add_argument("--rounds", type=int, default=None, help="Interleaved rounds (default: 4 full, 1 smoke)")
    p.add_argument("--warmup", type=int, default=None, help="Override warmup count per round")
    p.add_argument("--samples", type=int, default=None, help="Override sample count per round")
    p.add_argument("--filter", type=str, default="", help="Substring filter for benchmark names")
    p.add_argument("--libarchive-src", type=Path, default=DEFAULT_SRC)
    p.add_argument("--libarchive-build", type=Path, default=None)
    p.add_argument("--out-dir", type=Path, default=BENCH_DIR / "results")
    args = p.parse_args()

    profile = args.profile
    suffix = "" if profile == "default" else f"_{profile}"
    if args.render_docs:
        json_path = args.out_dir / f"full{suffix}_results.json"
        update_docs_from_json(json_path)
        return

    build_dir = args.libarchive_build or (DEFAULT_BUILD_MAX if profile == "max" else DEFAULT_BUILD)
    if args.setup_baseline:
        setup_baseline(args.libarchive_src, DEFAULT_BUILD, DEFAULT_BUILD_MAX)
        if args.build_only:
            print("[done] Baseline setup complete.")
            return

    mode = "smoke" if args.smoke else "full"
    rounds = args.rounds if args.rounds is not None else (1 if args.smoke else 4)
    samples = args.samples if args.samples is not None else (None if args.smoke or rounds == 1 else max(3, math.ceil(20 / rounds)))
    fixtures_dir = BENCH_DIR / "fixtures"
    bench_bin = HARNESS_DIR / ("build-max" if profile == "max" else "build") / "libarchive-bench"
    cxx = pick_cxx()

    harness_cmd: List[str] = []
    rust_cmd = ""
    if not args.skip_build:
        if not build_dir.exists() or not args.libarchive_src.exists():
            raise FileNotFoundError(
                f"Missing C libarchive 3.8.12 baseline for profile='{profile}'. Run `python3 benchmarks/run.py --setup-baseline`."
            )
        rust_lib, rust_cmd = build_rust_adapter(profile)
        harness_cmd = build_unified_harness(cxx, args.libarchive_src, build_dir, rust_lib, bench_bin, profile)
        if not args.build_only and not args.smoke:
            time.sleep(1.0)

    versions = verify_c_codecs(bench_bin)
    baseline_sha = cmd_out(["git", "-C", str(args.libarchive_src), "rev-parse", "HEAD"])
    archive_status = ensure_canonical_archives(bench_bin, fixtures_dir, args.libarchive_src, baseline_sha)
    if args.build_only:
        print("[done] Build-only & fixture verification complete.")
        return

    env_info = collect_env_info(
        cxx, profile, args.suite, args.libarchive_src, build_dir, bench_bin,
        harness_cmd, rust_cmd, archive_status, rounds, versions,
    )
    rounds_by_eng: Dict[str, List[List[Dict[str, Any]]]] = {e: [] for e in ENGINES}
    for r_idx in range(rounds):
        order = ENGINES if r_idx % 2 == 0 else tuple(reversed(ENGINES))
        print(f"[round {r_idx + 1}/{rounds}] Execution order: {' -> '.join(order)}")
        for eng in order:
            print(f"  [run] {eng} ({mode}, suite={args.suite}, samples/round={samples or 'default'})...")
            rounds_by_eng[eng].append(
                run_engine(bench_bin, eng, fixtures_dir, args.libarchive_src, args.suite, mode, args.warmup, samples, args.filter)
            )

    merged = {e: merge_rounds(rounds_by_eng[e]) for e in ENGINES}
    if list(merged["c"]) != list(merged["rust"]):
        raise RuntimeError("Benchmark list mismatch between C and Rust")

    rows: List[Dict[str, Any]] = []
    all_ok = True
    for idx, name in enumerate(merged["c"]):
        c, r = merged["c"][name], merged["rust"][name]
        ok, detail = check_parity(c, r)
        all_ok = all_ok and ok
        cs, rs = compute_stats(c), compute_stats(r)
        ratio = rs["median_ms"] / cs["median_ms"] if cs["median_ms"] > 0 else 0.0
        rows.append({
            "name": name, "tier": c.get("tier", "core"), "scope": c["scope"], "category": c["category"],
            "meta": c["meta"], "is_write": c["is_write"], "c_stats": cs, "rust_stats": rs,
            "rust_over_c_ratio": ratio,
            "rust_over_c_ci95": list(bootstrap_ratio_ci(rs["samples_ms"], cs["samples_ms"], seed=2000 + idx)),
            "parity_ok": ok, "parity_detail": detail,
            "checksums": {
                eng: {k: rec[k] for k in ("entry_count", "logical_bytes", "output_bytes", "digest_u64")}
                for eng, rec in (("c", c), ("rust", r))
            },
        })

    rss_probes: List[Dict[str, Any]] = []
    if not args.skip_rss and not args.filter:
        print("[rss] Running isolated subprocess peak-RSS probes...")
        rss_probes = run_rss_probes(bench_bin, fixtures_dir, args.libarchive_src)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / f"{mode}{suffix}_results.json"
    md_path = args.out_dir / f"{mode}{suffix}_report.md"

    payload = {
        "mode": mode, "profile": profile, "suite": args.suite, "env": env_info,
        "all_parity_ok": all_ok, "benchmarks": rows, "rss_probes": rss_probes,
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_text = render_full_results_doc(payload)
    md_path.write_text(md_text, encoding="utf-8")

    print(f"[saved] JSON: {json_path}\n[saved] Markdown: {md_path}")
    if not all_ok:
        sys.exit("One or more parity checks FAILED!")

    if args.update_docs:
        update_docs_from_json(json_path)


if __name__ == "__main__":
    main()
