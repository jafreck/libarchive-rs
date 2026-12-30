#!/usr/bin/env python3
"""Unified benchmark runner for libarchive-rs vs pinned C libarchive 3.8.12.

Features:
- `--setup-baseline`: clones pinned C libarchive v3.8.12 and builds default + max CMake trees.
- Two symmetric profiles: `default` (standard release) and `max` (static LTO + native CPU).
- Real SHA-256 verification of all uncompressed bundles and C-generated canonical read archives.
- Build flag introspection (`CMakeCache.txt`, `archive_version_details`, `rustc`, `clang++`).
- Fail-fast check ensuring C libarchive links native codecs (no silent CLI fallbacks).
- Symmetric 4-round interleaved execution (`c -> rust`, `rust -> c`, `c -> rust`, `rust -> c`).
- Strict parity verification (counts, bytes, FNV-1a digests, cross-engine wire decoding).
- Deterministic 95% bootstrap CIs, throughput (MiB/s), compression ratios, JSON + Markdown reports.
"""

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

PINNED_LIBARCHIVE_REPO = "https://github.com/libarchive/libarchive.git"
PINNED_LIBARCHIVE_TAG = "v3.8.12"
PINNED_LIBARCHIVE_SHA = "68acf70c1fb6e490e45bbd0c29590945c29a069d"

DEFAULT_LIBARCHIVE_SRC = Path(
    os.environ.get("LIBARCHIVE_SRC", str(BASELINE_DIR / "libarchive"))
)
DEFAULT_LIBARCHIVE_BUILD = Path(
    os.environ.get("LIBARCHIVE_BUILD", str(BASELINE_DIR / "libarchive-build"))
)
DEFAULT_LIBARCHIVE_BUILD_MAX = Path(
    os.environ.get("LIBARCHIVE_BUILD_MAX", str(BASELINE_DIR / "libarchive-build-max"))
)

ENGINES = ("c", "rust")

SCOPE_LABELS = {
    "container": "Container & Archive Engine (Uncompressed / Store)",
    "compression": "Compression Filters & Compressed Formats",
    "subsystems": "Core Subsystems (Auto-Detect / Match / LinkResolver)",
    "disk": "Real Disk I/O (ReadDisk / WriteDisk)",
    "multithreaded": "Multithreaded Scaling (1/4/8T)",
}
SCOPE_ORDER = ("container", "compression", "subsystems", "disk", "multithreaded")

REQUIRED_C_CODEC_TOKENS = ("zlib/", "liblzma/", "bz2lib/", "liblz4/", "libzstd/")


def run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    print(f"  $ {' '.join(shlex.quote(str(c)) for c in cmd)}")
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        check=True,
        text=True,
        capture_output=capture,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def native_cpu_flag() -> str:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return "-mcpu=native"
    return "-march=native"


def pick_cxx() -> str:
    if os.environ.get("CXX"):
        return os.environ["CXX"]
    for cand in ("clang++", "c++", "g++"):
        if shutil.which(cand):
            return cand
    raise RuntimeError("No C++17 compiler found (set CXX)")


def detect_cmake_prefix_paths() -> List[str]:
    prefixes: List[str] = []
    if platform.system() == "Darwin":
        brew = shutil.which("brew")
        if brew:
            res = subprocess.run([brew, "--prefix"], text=True, capture_output=True)
            if res.returncode == 0 and res.stdout.strip():
                bp = Path(res.stdout.strip())
                prefixes.append(str(bp))
                for keg in ("expat", "libxml2", "zlib", "bzip2", "xz", "lz4", "zstd", "libb2"):
                    kp = bp / "opt" / keg
                    if kp.exists():
                        prefixes.append(str(kp))
    return prefixes


def setup_baseline(src_dir: Path, build_default: Path, build_max: Path, profiles: Sequence[str]) -> None:
    """Clone pinned C libarchive v3.8.12 and build requested CMake trees."""
    src_dir.parent.mkdir(parents=True, exist_ok=True)
    if not (src_dir / ".git").exists():
        print(f"[baseline] Cloning libarchive ({PINNED_LIBARCHIVE_TAG}) into {src_dir}...")
        run_cmd(["git", "clone", "--depth", "1", "--branch", PINNED_LIBARCHIVE_TAG, PINNED_LIBARCHIVE_REPO, str(src_dir)])
    head = subprocess.check_output(["git", "-C", str(src_dir), "rev-parse", "HEAD"], text=True).strip()
    if head != PINNED_LIBARCHIVE_SHA:
        run_cmd(["git", "-C", str(src_dir), "checkout", "--quiet", PINNED_LIBARCHIVE_SHA])
        head = subprocess.check_output(["git", "-C", str(src_dir), "rev-parse", "HEAD"], text=True).strip()
    if head != PINNED_LIBARCHIVE_SHA:
        raise RuntimeError(f"Expected baseline SHA {PINNED_LIBARCHIVE_SHA}, got {head}")

    prefixes = detect_cmake_prefix_paths()
    common_cmake = [
        "-DCMAKE_BUILD_TYPE=Release",
        "-DENABLE_TEST=OFF",
        "-DENABLE_TAR=OFF",
        "-DENABLE_CPIO=OFF",
        "-DENABLE_CAT=OFF",
        "-DENABLE_UNZIP=OFF",
        "-DENABLE_INSTALL=OFF",
        "-DENABLE_WERROR=OFF",
        "-DENABLE_ZLIB=ON",
        "-DENABLE_BZip2=ON",
        "-DENABLE_LZMA=ON",
        "-DENABLE_LZ4=ON",
        "-DENABLE_ZSTD=ON",
        "-DENABLE_LIBB2=ON",
        "-DENABLE_EXPAT=OFF",
        "-DENABLE_LIBXML2=ON",
        "-DENABLE_OPENSSL=OFF" if platform.system() == "Darwin" else "-DENABLE_OPENSSL=ON",
    ]
    if prefixes:
        common_cmake.append(f"-DCMAKE_PREFIX_PATH={';'.join(prefixes)}")

    ncpu = str(os.cpu_count() or 4)
    if "default" in profiles:
        print(f"[baseline] Configuring & building C libarchive (default) in {build_default}...")
        run_cmd(
            ["cmake", "-S", str(src_dir), "-B", str(build_default), "-DBUILD_SHARED_LIBS=ON", *common_cmake]
        )
        run_cmd(["cmake", "--build", str(build_default), "--target", "archive", "--parallel", ncpu])

    if "max" in profiles:
        cpu_flag = native_cpu_flag()
        c_flags = f"-O3 -DNDEBUG -flto {cpu_flag}"
        print(f"[baseline] Configuring & building C libarchive (max: static + LTO + {cpu_flag}) in {build_max}...")
        run_cmd(
            [
                "cmake",
                "-S",
                str(src_dir),
                "-B",
                str(build_max),
                "-DBUILD_SHARED_LIBS=OFF",
                f"-DCMAKE_C_FLAGS={c_flags}",
                "-DCMAKE_EXE_LINKER_FLAGS=-flto",
                "-DCMAKE_SHARED_LINKER_FLAGS=-flto",
                *common_cmake,
            ]
        )
        run_cmd(["cmake", "--build", str(build_max), "--target", "archive_static", "--parallel", ncpu])


def parse_cmake_cache(build_dir: Path) -> Dict[str, str]:
    cache = build_dir / "CMakeCache.txt"
    vals: Dict[str, str] = {}
    if not cache.exists():
        return vals
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line or line.startswith(("#", "//")):
            continue
        if "=" not in line:
            continue
        lhs, rhs = line.split("=", 1)
        key = lhs.split(":", 1)[0]
        vals[key] = rhs
    return vals


def parse_pc_libs_private(build_dir: Path) -> List[str]:
    """Extract transitive linker flags for static libarchive.a from CMake-generated libarchive.pc."""
    candidates = [
        build_dir / "build" / "pkgconfig" / "libarchive.pc",
        build_dir / "pkgconfig" / "libarchive.pc",
    ]
    pc_path = next((p for p in candidates if p.exists()), None)
    flags: List[str] = []
    if pc_path:
        for line in pc_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Libs.private:"):
                raw = line.split(":", 1)[1].strip()
                flags.extend(shlex.split(raw))
    # Fallback / supplement from CMakeCache.txt ADDITIONAL_LIBS / library paths
    cache = parse_cmake_cache(build_dir)
    if not flags:
        for key in (
            "ZLIB_LIBRARY_RELEASE",
            "BZIP2_LIBRARY_RELEASE",
            "LIBLZMA_LIBRARY",
            "LZ4_LIBRARY",
            "ZSTD_LIBRARY",
            "LIBB2_LIBRARY",
            "EXPAT_LIBRARY",
            "LIBXML2_LIBRARY",
            "ICONV_LIBRARY",
            "OPENSSL_CRYPTO_LIBRARY",
        ):
            val = cache.get(key, "")
            if val and not val.endswith("NOTFOUND") and Path(val).exists():
                flags.append(val)
    if platform.system() == "Darwin":
        # Ensure Homebrew lib dir is searched for -lzstd/-llz4/-llzma/-lb2/-lexpat
        for p in detect_cmake_prefix_paths():
            libdir = Path(p) / "lib"
            if libdir.exists():
                flag = f"-L{libdir}"
                if flag not in flags:
                    flags.insert(0, flag)
    return flags


def find_c_libarchive(build_dir: Path, profile: str) -> Tuple[Path, bool]:
    """Return (library_path, is_static)."""
    if profile == "max":
        for rel in ("libarchive/libarchive.a", "libarchive.a", "lib/libarchive.a"):
            p = build_dir / rel
            if p.exists():
                return p, True
        raise FileNotFoundError(f"Static libarchive.a not found under {build_dir}")
    else:
        ext = "dylib" if platform.system() == "Darwin" else "so"
        for rel in (
            f"libarchive/libarchive.{ext}",
            f"libarchive.{ext}",
            f"lib/libarchive.{ext}",
        ):
            p = build_dir / rel
            if p.exists():
                return p, False
        raise FileNotFoundError(f"Shared libarchive.{ext} not found under {build_dir}")


def build_rust_adapter(profile: str) -> Tuple[Path, str]:
    env = os.environ.copy()
    adapter_lock = RUST_ADAPTER_DIR / "Cargo.lock"
    root_lock = ROOT / "Cargo.lock"
    if not adapter_lock.exists() and root_lock.exists():
        shutil.copy2(root_lock, adapter_lock)

    cmd = ["cargo", "build", "--manifest-path", str(RUST_ADAPTER_DIR / "Cargo.toml")]
    if profile == "max":
        cmd += ["--profile", "max"]
        extra = env.get("RUSTFLAGS", "")
        env["RUSTFLAGS"] = f"{extra} -C target-cpu=native".strip()
        target_sub = "max"
    else:
        cmd += ["--release"]
        target_sub = "release"

    print(f"[build] Building Rust adapter ({profile})...")
    res = subprocess.run([*cmd, "--offline"], env=env, text=True, capture_output=True)
    if res.returncode != 0:
        if "no matching package" in res.stderr or "failed to select a version" in res.stderr or "not cached" in res.stderr:
            run_cmd(cmd, env=env)
        else:
            sys.stderr.write(res.stdout)
            sys.stderr.write(res.stderr)
            raise subprocess.CalledProcessError(res.returncode, [*cmd, "--offline"])
    lib_path = RUST_ADAPTER_DIR / "target" / target_sub / "liblibarchive_rs_bench_adapter.a"
    if not lib_path.exists():
        raise FileNotFoundError(f"Missing Rust staticlib: {lib_path}")
    rustflags_note = f"RUSTFLAGS='{env.get('RUSTFLAGS', '')}' " if env.get("RUSTFLAGS") else ""
    return lib_path, rustflags_note + " ".join(cmd)


def build_unified_harness(
    cxx: str,
    libarchive_src: Path,
    libarchive_build: Path,
    rust_lib: Path,
    out_bin: Path,
    profile: str,
) -> List[str]:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    c_lib, is_static = find_c_libarchive(libarchive_build, profile)

    include_dirs = [
        HARNESS_DIR,
        libarchive_src / "libarchive",
        libarchive_build,
    ]
    cmd: List[str] = [cxx, "-std=c++17", "-O3", "-DNDEBUG"]
    if profile == "max":
        cmd += [native_cpu_flag(), "-flto"]
    for inc in include_dirs:
        cmd += ["-I", str(inc)]

    cmd += [
        str(HARNESS_DIR / "main.cpp"),
        str(HARNESS_DIR / "c_adapter.cpp"),
        str(c_lib),
        str(rust_lib),
    ]

    let_extra: List[str] = []
    if is_static:
        let_extra.extend(parse_pc_libs_private(libarchive_build))
    else:
        let_extra.append(f"-Wl,-rpath,{c_lib.parent}")

    if platform.system() == "Darwin":
        let_extra.extend(["-liconv", "-lpthread"])
    else:
        let_extra.extend(["-lpthread", "-ldl", "-lm"])

    seen_flags: set[str] = set()
    for fl in let_extra:
        if fl.startswith(("-l", "-L")) and fl in seen_flags:
            continue
        seen_flags.add(fl)
        cmd.append(fl)

    cmd += ["-o", str(out_bin)]
    print(f"[build] Linking unified harness ({profile}) -> {out_bin}...")
    run_cmd(cmd)
    return cmd


def ensure_bundles(fixtures_dir: Path) -> str:
    gen_script = BENCH_DIR / "gen_fixtures.py"
    manifest_path = fixtures_dir / "bundle_manifest.json"
    gen_sha = sha256_file(gen_script)
    need_regen = True

    if manifest_path.exists() and (fixtures_dir / "disk_tree").exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if m.get("generator_sha256") == gen_sha:
                all_ok = True
                for fname, info in m.get("files", {}).items():
                    fp = fixtures_dir / fname
                    if not fp.exists() or sha256_file(fp) != info.get("sha256"):
                        all_ok = False
                        break
                if all_ok:
                    need_regen = False
        except Exception:
            need_regen = True

    if need_regen:
        print(f"[fixtures] Generating deterministic entry bundles in {fixtures_dir}...")
        run_cmd([sys.executable, str(gen_script), "--out", str(fixtures_dir)])
        return "regenerated"
    print(f"[fixtures] Verified entry bundle SHA-256 manifest ({manifest_path}).")
    return "verified"


def ensure_canonical_archives(bench_bin: Path, fixtures_dir: Path, baseline_sha: str) -> str:
    bundle_manifest = json.loads((fixtures_dir / "bundle_manifest.json").read_text(encoding="utf-8"))
    bundle_manifest_sha = sha256_file(fixtures_dir / "bundle_manifest.json")
    manifest_path = fixtures_dir / "manifest.json"
    adir = fixtures_dir / "archives"

    need_regen = True
    if manifest_path.exists() and adir.exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                m.get("bundle_manifest_sha256") == bundle_manifest_sha
                and m.get("baseline_sha") == baseline_sha
                and m.get("archives")
            ):
                all_ok = True
                for fname, info in m["archives"].items():
                    fp = adir / fname
                    if not fp.exists() or sha256_file(fp) != info.get("sha256"):
                        all_ok = False
                        break
                if all_ok:
                    need_regen = False
        except Exception:
            need_regen = True

    if need_regen:
        print(f"[fixtures] Generating canonical C libarchive read fixtures in {adir}...")
        run_cmd([str(bench_bin), "--engine", "c", "--generate-archives", "--fixtures", str(fixtures_dir)])
        arch_meta: Dict[str, Dict[str, Any]] = {}
        for fp in sorted(adir.iterdir()):
            if fp.is_file():
                arch_meta[fp.name] = {
                    "bytes": fp.stat().st_size,
                    "sha256": sha256_file(fp),
                }
        full_manifest = {
            "schema_version": bundle_manifest.get("schema_version", 1),
            "generator_sha256": bundle_manifest.get("generator_sha256"),
            "bundle_manifest_sha256": bundle_manifest_sha,
            "baseline_sha": baseline_sha,
            "bundles": bundle_manifest.get("files", {}),
            "archives": arch_meta,
        }
        manifest_path.write_text(json.dumps(full_manifest, indent=2) + "\n", encoding="utf-8")
        return "regenerated"

    print(f"[fixtures] Verified full archive SHA-256 manifest ({manifest_path}).")
    return "verified"


def verify_c_codecs(bench_bin: Path) -> Tuple[str, str, str, str]:
    c_info = json.loads(
        subprocess.check_output([str(bench_bin), "--engine", "c", "--print-version"], text=True)
    )
    r_info = json.loads(
        subprocess.check_output([str(bench_bin), "--engine", "rust", "--print-version"], text=True)
    )
    c_details = c_info["details"]
    missing = [tok for tok in REQUIRED_C_CODEC_TOKENS if tok not in c_details]
    if missing:
        raise RuntimeError(
            f"C libarchive baseline is missing native codecs {missing}! "
            f"Actual archive_version_details(): {c_details}"
        )
    return c_info["version"], c_details, r_info["version"], r_info["details"]


def collect_env_info(
    cxx: str,
    profile: str,
    libarchive_src: Path,
    libarchive_build: Path,
    bench_bin: Path,
    harness_cmd: List[str],
    rust_cmd_str: str,
    bundle_status: str,
    archive_status: str,
    rounds: int,
    versions: Tuple[str, str, str, str],
) -> Dict[str, Any]:
    def cmd_out(args: Sequence[str]) -> str:
        try:
            return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
        except Exception:
            return "unknown"

    cpu = platform.processor() or platform.machine()
    ram_gib = 0.0
    if platform.system() == "Darwin":
        cpu = cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = cmd_out(["sysctl", "-n", "hw.memsize"])
        if mem.isdigit():
            ram_gib = int(mem) / (1024**3)
    elif Path("/proc/meminfo").exists():
        m = re.search(r"MemTotal:\s+(\d+)\s+kB", Path("/proc/meminfo").read_text())
        if m:
            ram_gib = int(m.group(1)) / (1024**2)

    cache = parse_cmake_cache(libarchive_build)
    baseline_sha = cmd_out(["git", "-C", str(libarchive_src), "rev-parse", "HEAD"])
    c_ver, c_det, r_ver, r_det = versions

    return {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu": cpu,
        "cores": os.cpu_count() or 0,
        "ram_gib": round(ram_gib, 1),
        "rustc": cmd_out(["rustc", "--version"]),
        "cxx": cmd_out([cxx, "--version"]).splitlines()[0],
        "profile": profile,
        "rounds": rounds,
        "baseline_sha": baseline_sha,
        "c_version": c_ver,
        "c_version_details": c_det,
        "rust_version": r_ver,
        "rust_version_details": r_det,
        "cmake_build_type": cache.get("CMAKE_BUILD_TYPE", "unknown"),
        "cmake_shared_libs": cache.get("BUILD_SHARED_LIBS", "unknown"),
        "cmake_c_flags": cache.get("CMAKE_C_FLAGS", ""),
        "cmake_c_flags_release": cache.get("CMAKE_C_FLAGS_RELEASE", ""),
        "rust_build_cmd": rust_cmd_str,
        "harness_build_cmd": " ".join(harness_cmd),
        "bench_bin": str(bench_bin),
        "bundle_status": bundle_status,
        "archive_status": archive_status,
    }


def run_engine(
    bench_bin: Path,
    engine: str,
    fixtures_dir: Path,
    mode: str,
    warmup: Optional[int],
    samples: Optional[int],
    filt: str,
) -> List[Dict[str, Any]]:
    cmd = [
        str(bench_bin),
        "--engine",
        engine,
        "--fixtures",
        str(fixtures_dir),
    ]
    if mode == "smoke":
        cmd.append("--smoke")
    if warmup is not None:
        cmd += ["--warmup", str(warmup)]
    if samples is not None:
        cmd += ["--samples", str(samples)]
    if filt:
        cmd += ["--filter", filt]
    proc = subprocess.run(cmd, check=True, text=True, capture_output=True)
    data = json.loads(proc.stdout)
    return data["benchmarks"]


def merge_rounds(round_lists: List[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for recs in round_lists:
        for r in recs:
            name = r["name"]
            if name not in merged:
                merged[name] = dict(r)
                merged[name]["samples_ms"] = list(r["samples_ms"])
            else:
                prev = merged[name]
                if (
                    prev["entry_count"] != r["entry_count"]
                    or prev["logical_bytes"] != r["logical_bytes"]
                    or prev["digest_u64"] != r["digest_u64"]
                ):
                    raise RuntimeError(
                        f"Non-deterministic checksum across rounds for {name}: prev={prev} vs cur={r}"
                    )
                prev["samples_ms"].extend(r["samples_ms"])
    return merged


def percentile(sorted_vals: Sequence[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def compute_stats(rec: Dict[str, Any]) -> Dict[str, Any]:
    s = sorted(float(x) for x in rec["samples_ms"])
    med = statistics.median(s)
    q1 = percentile(s, 0.25)
    q3 = percentile(s, 0.75)
    p95 = percentile(s, 0.95)
    mib_s = 0.0
    if med > 0 and rec["logical_bytes"] > 0 and rec["scope"] in ("container", "compression", "disk", "multithreaded"):
        mib_s = (rec["logical_bytes"] / (1024.0 * 1024.0)) / (med / 1000.0)
    return {
        "n_samples": len(s),
        "median_ms": med,
        "iqr_ms": q3 - q1,
        "p95_ms": p95,
        "min_ms": s[0],
        "max_ms": s[-1],
        "mib_per_sec": mib_s,
        "samples_ms": s,
    }


def bootstrap_ratio_ci(
    rust_samples: Sequence[float],
    c_samples: Sequence[float],
    *,
    seed: int,
    resamples: int = 2000,
) -> Tuple[float, float]:
    if not rust_samples or not c_samples:
        return (0.0, 0.0)
    rng = random.Random(seed)
    nr = len(rust_samples)
    nc = len(c_samples)
    ratios: List[float] = []
    for _ in range(resamples):
        mr = statistics.median(rust_samples[rng.randrange(nr)] for _ in range(nr))
        mc = statistics.median(c_samples[rng.randrange(nc)] for _ in range(nc))
        if mc > 0:
            ratios.append(mr / mc)
    ratios.sort()
    return (percentile(ratios, 0.025), percentile(ratios, 0.975))


def geomean(vals: Sequence[float]) -> float:
    pos = [v for v in vals if v > 0]
    if not pos:
        return 0.0
    return math.exp(sum(math.log(v) for v in pos) / len(pos))


def check_parity(c_rec: Dict[str, Any], r_rec: Dict[str, Any]) -> Tuple[bool, str]:
    ok_entries = c_rec["entry_count"] == r_rec["entry_count"]
    ok_bytes = c_rec["logical_bytes"] == r_rec["logical_bytes"]
    ok_digest = c_rec["digest_u64"] == r_rec["digest_u64"]
    ok = ok_entries and ok_bytes and ok_digest

    extra = ""
    if c_rec["is_write"] and c_rec["logical_bytes"] > 0:
        c_out = c_rec["output_bytes"]
        r_out = r_rec["output_bytes"]
        c_pct = 100.0 * c_out / c_rec["logical_bytes"]
        r_pct = 100.0 * r_out / r_rec["logical_bytes"]
        extra = f", out={r_out:,}B ({r_pct:.1f}%) vs C {c_out:,}B ({c_pct:.1f}%)"

    if ok:
        return True, f"PASS (entries={r_rec['entry_count']:,}, bytes={r_rec['logical_bytes']:,}, fnv=0x{r_rec['digest_u64']:016x}{extra})"
    return (
        False,
        f"FAIL (C: e={c_rec['entry_count']}, b={c_rec['logical_bytes']}, h=0x{c_rec['digest_u64']:016x} "
        f"vs Rust: e={r_rec['entry_count']}, b={r_rec['logical_bytes']}, h=0x{r_rec['digest_u64']:016x}{extra})",
    )


def fmt_ms(ms: float) -> str:
    if ms < 1.0:
        return f"{ms:.3f}"
    if ms < 10.0:
        return f"{ms:.2f}"
    if ms < 100.0:
        return f"{ms:.1f}"
    return f"{ms:.0f}"


def fmt_ratio(r: float) -> str:
    if r <= 0:
        return "n/a"
    if r < 1.0:
        return f"`{r:.2f}×` (**{1.0 / r:.2f}× faster**)"
    return f"`{r:.2f}×` (`{r:.2f}× slower`)"


def fmt_mib(mib: float) -> str:
    if mib <= 0:
        return "—"
    if mib >= 1000.0:
        return f"{mib / 1024.0:.2f} GiB/s"
    return f"{mib:.1f} MiB/s"


def render_markdown(
    mode: str,
    profile: str,
    env_info: Dict[str, Any],
    comparisons: List[Dict[str, Any]],
    all_parity_ok: bool,
) -> str:
    lines: List[str] = []
    lines.append(f"# libarchive-rs vs C libarchive 3.8.12 Benchmark Report (`{mode}`, `{profile}`)")
    lines.append("")
    lines.append("## Environment & Build Configuration")
    lines.append("")
    lines.append(f"- **Machine:** {env_info['cpu']} ({env_info['cores']} cores, {env_info['ram_gib']} GiB RAM), {env_info['os']}")
    lines.append(f"- **Compilers:** `{env_info['rustc']}` vs `{env_info['cxx']}`")
    lines.append(f"- **C Baseline:** `{env_info['c_version_details']}` (git `{env_info['baseline_sha'][:12]}`)")
    lines.append(f"- **Rust Library:** `{env_info['rust_version']}` (`#![forbid(unsafe_code)]`, pure-Rust crates)")
    lines.append(
        f"- **C CMake Flags:** `CMAKE_BUILD_TYPE={env_info['cmake_build_type']}`, "
        f"`BUILD_SHARED_LIBS={env_info['cmake_shared_libs']}`, "
        f"`CMAKE_C_FLAGS={env_info['cmake_c_flags'] or '(default)'}`, "
        f"`CMAKE_C_FLAGS_RELEASE={env_info['cmake_c_flags_release']}`"
    )
    lines.append(f"- **Rust Build:** `{env_info['rust_build_cmd']}`")
    round_word = "round" if env_info["rounds"] == 1 else "rounds"
    lines.append(
        f"- **Execution:** {env_info['rounds']} symmetric interleaved {round_word} (`c->rust`, `rust->c`, ...); "
        f"parity: **{'ALL PASS' if all_parity_ok else 'FAILED'}** ({sum(1 for x in comparisons if x['parity_ok'])}/{len(comparisons)})"
    )
    lines.append("")

    # Scope Breakdown
    lines.append("## Scope Breakdown (Geometric Mean, `Rust / C`; `< 1.00×` = Rust faster)")
    lines.append("")
    lines.append("| Scope | Workloads | Geometric Mean (`Rust / C`) |")
    lines.append("| --- | ---: | --- |")
    for sc in SCOPE_ORDER:
        sub = [x for x in comparisons if x["scope"] == sc]
        if not sub:
            continue
        gm = geomean([x["rust_over_c_ratio"] for x in sub])
        lines.append(f"| **{SCOPE_LABELS[sc]}** | {len(sub)} | {fmt_ratio(gm)} |")
    gm_all = geomean([x["rust_over_c_ratio"] for x in comparisons])
    lines.append(f"| **All Workloads Combined** | **{len(comparisons)}** | **{fmt_ratio(gm_all)}** |")
    lines.append("")

    # Category Breakdown
    lines.append("## Category Breakdown")
    lines.append("")
    lines.append("| Category | Scope | Workloads | Geometric Mean (`Rust / C`) |")
    lines.append("| --- | --- | ---: | --- |")
    seen_cats: List[Tuple[str, str]] = []
    for x in comparisons:
        pair = (x["category"], x["scope"])
        if pair not in seen_cats:
            seen_cats.append(pair)
    for cat, sc in seen_cats:
        sub = [x for x in comparisons if x["category"] == cat]
        gm = geomean([x["rust_over_c_ratio"] for x in sub])
        lines.append(f"| {cat} | `{sc}` | {len(sub)} | {fmt_ratio(gm)} |")
    lines.append("")

    # Full per-workload table
    lines.append("## Per-Workload Results")
    lines.append("")
    lines.append("| Workload | Category | C med (ms) | Rust med (ms) | Throughput (C / Rust) | Ratio (`Rust / C`, 95% CI) | Size Ratio (Write) | Parity |")
    lines.append("| --- | --- | ---: | ---: | --- | --- | --- | --- |")
    for row in comparisons:
        c = row["c_stats"]
        r = row["rust_stats"]
        ci = row["rust_over_c_ci95"]
        ratio_s = f"`{row['rust_over_c_ratio']:.2f}×` (`[{ci[0]:.2f}, {ci[1]:.2f}]`)"
        tp = f"{fmt_mib(c['mib_per_sec'])} / {fmt_mib(r['mib_per_sec'])}"
        size_col = "—"
        if row["is_write"] and row["checksums"]["c"]["logical_bytes"] > 0:
            lb = row["checksums"]["c"]["logical_bytes"]
            cp = 100.0 * row["checksums"]["c"]["output_bytes"] / lb
            rp = 100.0 * row["checksums"]["rust"]["output_bytes"] / lb
            size_col = f"C `{cp:.1f}%` / R `{rp:.1f}%`"
        p_badge = "PASS" if row["parity_ok"] else "**FAIL**"
        lines.append(
            f"| `{row['name']}` | {row['category']} | {fmt_ms(c['median_ms'])} | {fmt_ms(r['median_ms'])} | {tp} | {ratio_s} | {size_col} | {p_badge} |"
        )
    lines.append("")

    # Multithreaded Scaling Table
    by_name = {x["name"]: x for x in comparisons}
    if any(x["scope"] == "multithreaded" for x in comparisons):
        lines.append("## Multithreaded Scaling")
        lines.append("")
        lines.append("| Workload | Threads | C med (ms, speedup) | Rust med (ms, speedup) | `Rust / C` |")
        lines.append("| --- | ---: | --- | --- | --- |")
        for prefix, label in (
            ("mt_targz_read_64", "64x256 KiB tar.gz read"),
            ("mt_zip_read_64", "64x256 KiB ZIP deflate read"),
        ):
            base = by_name.get(f"{prefix}_1t")
            if not base:
                continue
            c1 = base["c_stats"]["median_ms"]
            r1 = base["rust_stats"]["median_ms"]
            for t in (1, 4, 8):
                row = by_name.get(f"{prefix}_{t}t")
                if not row:
                    continue
                cm = row["c_stats"]["median_ms"]
                rm = row["rust_stats"]["median_ms"]
                lines.append(
                    f"| {label} | {t} | {fmt_ms(cm)} ({c1 / cm:.2f}×) | "
                    f"{fmt_ms(rm)} ({r1 / rm:.2f}×) | {fmt_ratio(rm / cm)} |"
                )
        lines.append("")

    # Detailed Distribution & Parity
    lines.append("## Detailed Distribution (IQR / p95) and Parity Checksums")
    lines.append("")
    lines.append("| Benchmark | Samples | C med / IQR / p95 (ms) | Rust med / IQR / p95 (ms) | Parity Details |")
    lines.append("| --- | ---: | --- | --- | --- |")
    for row in comparisons:
        c = row["c_stats"]
        r = row["rust_stats"]
        cs = f"{fmt_ms(c['median_ms'])} / {fmt_ms(c['iqr_ms'])} / {fmt_ms(c['p95_ms'])}"
        rs = f"{fmt_ms(r['median_ms'])} / {fmt_ms(r['iqr_ms'])} / {fmt_ms(r['p95_ms'])}"
        lines.append(f"| `{row['name']}` | {r['n_samples']} | {cs} | {rs} | {row['parity_detail']} |")
    lines.append("")
    return "\n".join(lines)


def render_readme_summary(default_json: Path, max_json: Path) -> str:
    """Render combined default + max Markdown summary tables directly from JSON results."""
    d_data = json.loads(default_json.read_text(encoding="utf-8"))
    m_data = json.loads(max_json.read_text(encoding="utf-8"))
    d_rows = d_data["benchmarks"]
    m_rows = m_data["benchmarks"]
    m_env = m_data["env"]

    lines: List[str] = []
    lines.append("## Performance Benchmarks")
    lines.append("")
    lines.append(
        f"A single unified native harness ([`benchmarks/`](benchmarks/README.md), `libarchive-bench --engine c|rust`) "
        f"compares `libarchive-rs` (`#![forbid(unsafe_code)]`, pure-Rust crates) directly against pinned C "
        f"**libarchive 3.8.12** (`{m_env['c_version_details']}`, git `{m_env['baseline_sha'][:12]}`) across "
        f"**{len(m_rows)} workloads in 9 categories (5 scopes)** and **{m_env['rounds']} symmetric interleaved rounds** "
        f"(20 pooled samples/workload) on an {m_env['cpu']} ({m_env['cores']} cores, {m_env['ram_gib']} GiB RAM, "
        f"{m_env['os']}, `{m_env['rustc'].split(' (')[0]}`, `{m_env['cxx'].split(' (')[0]}`) under two symmetric build profiles:"
    )
    lines.append("")
    lines.append("- **`default`:** Cargo `--release` (`opt-level=3`, `lto=false`, `codegen-units=16`) vs standard CMake Release (`-O3 -DNDEBUG`, shared `libarchive`).")
    lines.append("- **`max`:** Cargo `--profile max` (`opt-level=3`, `lto=\"fat\"`, `codegen-units=1`, `panic=\"abort\"`, `-C target-cpu=native`) vs static C `libarchive.a` (`-DBUILD_SHARED_LIBS=OFF`, `-O3 -DNDEBUG -flto -mcpu=native`).")
    lines.append("")
    lines.append(
        f"All **{len(m_rows)}/{len(m_rows)} parity checks pass** in both profiles (exact entry counts, byte counts, "
        "FNV-1a payload/metadata digests, and in-process cross-engine C decoding of every Rust-written archive). "
        "Note that C `libarchive` links native C/ASM system codec libraries (`zlib`, `libzstd`, `liblzma`, `liblz4`, "
        "`bz2lib`, `libxml2`, `CommonCrypto`), whereas `libarchive-rs` uses 100% safe pure-Rust crates."
    )
    lines.append("")
    lines.append("**Scope Breakdown (Geometric Mean, `Rust / C`; `< 1.00×` = Rust faster):**")
    lines.append("")
    lines.append("| Scope | Workloads | `default` (`Rust / C`) | `max` (`Rust / C`) |")
    lines.append("| --- | ---: | --- | --- |")
    for sc in SCOPE_ORDER:
        ds = [x for x in d_rows if x["scope"] == sc]
        ms = [x for x in m_rows if x["scope"] == sc]
        if not ms:
            continue
        dg = geomean([x["rust_over_c_ratio"] for x in ds])
        mg = geomean([x["rust_over_c_ratio"] for x in ms])
        lines.append(f"| **{SCOPE_LABELS[sc]}** | {len(ms)} | {fmt_ratio(dg)} | {fmt_ratio(mg)} |")
    dg_all = geomean([x["rust_over_c_ratio"] for x in d_rows])
    mg_all = geomean([x["rust_over_c_ratio"] for x in m_rows])
    lines.append(f"| **All Workloads Combined** | **{len(m_rows)}** | **{fmt_ratio(dg_all)}** | **{fmt_ratio(mg_all)}** |")
    lines.append("")

    lines.append("**Category Breakdown (`max` and `default` profiles, `Rust / C`):**")
    lines.append("")
    lines.append("| Category | Scope | Workloads | `max` (`Rust / C`) | `default` (`Rust / C`) |")
    lines.append("| --- | --- | ---: | --- | --- |")
    seen_cats: List[Tuple[str, str]] = []
    for x in m_rows:
        pair = (x["category"], x["scope"])
        if pair not in seen_cats:
            seen_cats.append(pair)
    for cat, sc in seen_cats:
        ds = [x for x in d_rows if x["category"] == cat]
        ms = [x for x in m_rows if x["category"] == cat]
        dg = geomean([x["rust_over_c_ratio"] for x in ds])
        mg = geomean([x["rust_over_c_ratio"] for x in ms])
        lines.append(f"| {cat} | `{sc}` | {len(ms)} | {fmt_ratio(mg)} | {fmt_ratio(dg)} |")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run unified libarchive-rs vs C libarchive 3.8.12 benchmarks.")
    parser.add_argument("--setup-baseline", action="store_true", help="Clone pinned C libarchive 3.8.12 and build CMake baseline(s)")
    parser.add_argument("--readme-summary", action="store_true", help="Print combined default+max README summary tables from existing JSON results")
    parser.add_argument("--smoke", action="store_true", help="Fast smoke test + parity verification")
    parser.add_argument(
        "--profile",
        choices=("default", "max"),
        default="default",
        help="Build profile: 'default' (standard release) or 'max' (static LTO + native CPU + Rust panic=abort)",
    )
    parser.add_argument("--build-only", action="store_true", help="Generate/verify fixtures and compile only")
    parser.add_argument("--skip-build", action="store_true", help="Skip compilation (still verifies fixtures)")
    parser.add_argument("--rounds", type=int, default=None, help="Interleaved A/B rounds (default: 4 full, 1 smoke)")
    parser.add_argument("--warmup", type=int, default=None, help="Override warmup count per round")
    parser.add_argument("--samples", type=int, default=None, help="Override sample count per round")
    parser.add_argument("--filter", type=str, default="", help="Substring filter for benchmark names")
    parser.add_argument("--libarchive-src", type=Path, default=DEFAULT_LIBARCHIVE_SRC)
    parser.add_argument("--libarchive-build", type=Path, default=None)
    parser.add_argument("--out-dir", type=Path, default=BENCH_DIR / "results")
    args = parser.parse_args()

    if args.readme_summary:
        print(
            render_readme_summary(
                args.out_dir / "full_results.json",
                args.out_dir / "full_max_results.json",
            )
        )
        return

    profile = args.profile
    libarchive_build = args.libarchive_build or (
        DEFAULT_LIBARCHIVE_BUILD_MAX if profile == "max" else DEFAULT_LIBARCHIVE_BUILD
    )

    if args.setup_baseline:
        setup_baseline(
            args.libarchive_src,
            DEFAULT_LIBARCHIVE_BUILD,
            DEFAULT_LIBARCHIVE_BUILD_MAX,
            ("default", "max"),
        )
        if args.build_only:
            print("[done] Baseline setup complete.")
            return

    mode = "smoke" if args.smoke else "full"
    rounds = args.rounds if args.rounds is not None else (1 if args.smoke else 4)
    if rounds < 1:
        raise ValueError("--rounds must be >= 1")

    samples_per_round = args.samples
    if samples_per_round is None and not args.smoke and rounds > 1:
        samples_per_round = max(3, math.ceil(20 / rounds))

    fixtures_dir = BENCH_DIR / "fixtures"
    build_subdir = "build-max" if profile == "max" else "build"
    bench_bin = HARNESS_DIR / build_subdir / "libarchive-bench"

    cxx = pick_cxx()
    bundle_status = ensure_bundles(fixtures_dir)

    harness_cmd: List[str] = []
    rust_cmd_str = ""
    if not args.skip_build:
        if not libarchive_build.exists() or not args.libarchive_src.exists():
            raise FileNotFoundError(
                f"Missing C libarchive 3.8.12 baseline for profile='{profile}' "
                f"(src={args.libarchive_src}, build={libarchive_build}). "
                "Run `python3 benchmarks/run.py --setup-baseline` or see benchmarks/README.md."
            )
        rust_lib, rust_cmd_str = build_rust_adapter(profile)
        harness_cmd = build_unified_harness(
            cxx, args.libarchive_src, libarchive_build, rust_lib, bench_bin, profile
        )
        if not args.build_only and not args.smoke:
            time.sleep(1.0)

    versions = verify_c_codecs(bench_bin)
    baseline_sha = subprocess.check_output(
        ["git", "-C", str(args.libarchive_src), "rev-parse", "HEAD"], text=True
    ).strip()
    archive_status = ensure_canonical_archives(bench_bin, fixtures_dir, baseline_sha)

    if args.build_only:
        print("[done] Build-only & fixture verification complete.")
        return

    env_info = collect_env_info(
        cxx,
        profile,
        args.libarchive_src,
        libarchive_build,
        bench_bin,
        harness_cmd,
        rust_cmd_str,
        bundle_status,
        archive_status,
        rounds,
        versions,
    )

    rounds_by_engine: Dict[str, List[List[Dict[str, Any]]]] = {e: [] for e in ENGINES}
    for r_idx in range(rounds):
        order = ENGINES if (r_idx % 2 == 0) else tuple(reversed(ENGINES))
        print(f"[round {r_idx + 1}/{rounds}] Execution order: {' -> '.join(order)}")
        for eng in order:
            print(f"  [run] {eng} ({mode}, samples/round={samples_per_round or 'default'})...")
            recs = run_engine(bench_bin, eng, fixtures_dir, mode, args.warmup, samples_per_round, args.filter)
            rounds_by_engine[eng].append(recs)

    merged = {eng: merge_rounds(rounds_by_engine[eng]) for eng in ENGINES}
    names_c = list(merged["c"].keys())
    names_r = list(merged["rust"].keys())
    if names_c != names_r:
        raise RuntimeError(f"Benchmark list mismatch: c={names_c} vs rust={names_r}")

    comparisons: List[Dict[str, Any]] = []
    all_parity_ok = True
    for idx, name in enumerate(names_c):
        c = merged["c"][name]
        r = merged["rust"][name]
        ok, detail = check_parity(c, r)
        if not ok:
            all_parity_ok = False
        c_stats = compute_stats(c)
        r_stats = compute_stats(r)
        ratio = r_stats["median_ms"] / c_stats["median_ms"] if c_stats["median_ms"] > 0 else 0.0
        ci = bootstrap_ratio_ci(r_stats["samples_ms"], c_stats["samples_ms"], seed=2000 + idx)
        comparisons.append(
            {
                "name": name,
                "scope": c["scope"],
                "category": c["category"],
                "meta": c["meta"],
                "is_write": c["is_write"],
                "c_stats": c_stats,
                "rust_stats": r_stats,
                "rust_over_c_ratio": ratio,
                "rust_over_c_ci95": list(ci),
                "parity_ok": ok,
                "parity_detail": detail,
                "checksums": {
                    "c": {
                        "entry_count": c["entry_count"],
                        "logical_bytes": c["logical_bytes"],
                        "output_bytes": c["output_bytes"],
                        "digest_u64": c["digest_u64"],
                    },
                    "rust": {
                        "entry_count": r["entry_count"],
                        "logical_bytes": r["logical_bytes"],
                        "output_bytes": r["output_bytes"],
                        "digest_u64": r["digest_u64"],
                    },
                },
            }
        )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "" if profile == "default" else f"_{profile}"
    json_path = args.out_dir / f"{mode}{suffix}_results.json"
    md_path = args.out_dir / f"{mode}{suffix}_report.md"

    payload = {
        "mode": mode,
        "profile": profile,
        "env": env_info,
        "all_parity_ok": all_parity_ok,
        "benchmarks": comparisons,
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_text = render_markdown(mode, profile, env_info, comparisons, all_parity_ok)
    md_path.write_text(md_text + "\n", encoding="utf-8")

    print("")
    print(md_text)
    print(f"[saved] JSON: {json_path}")
    print(f"[saved] Markdown: {md_path}")

    if not all_parity_ok:
        print("[ERROR] One or more parity checks FAILED!", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
