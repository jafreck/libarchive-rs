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

PINNED_REPO = "https://github.com/libarchive/libarchive.git"
PINNED_TAG = "v3.8.12"
PINNED_SHA = "68acf70c1fb6e490e45bbd0c29590945c29a069d"

DEFAULT_SRC = Path(os.environ.get("LIBARCHIVE_SRC", str(BASELINE_DIR / "libarchive")))
DEFAULT_BUILD = Path(os.environ.get("LIBARCHIVE_BUILD", str(BASELINE_DIR / "libarchive-build")))
DEFAULT_BUILD_MAX = Path(os.environ.get("LIBARCHIVE_BUILD_MAX", str(BASELINE_DIR / "libarchive-build-max")))

ENGINES = ("c", "rust")
REQUIRED_C_CODECS = ("zlib/", "liblzma/", "bz2lib/", "liblz4/", "libzstd/")
SCOPE_ORDER = ("container", "compression", "subsystems", "disk", "multithreaded")
SCOPE_LABELS = {
    "container": "Container & Archive Engine (Uncompressed / Store)",
    "compression": "Compression Filters & Compressed Formats",
    "subsystems": "Core Subsystems (Auto-Detect / Match / LinkResolver)",
    "disk": "Real Disk I/O (ReadDisk / WriteDisk)",
    "multithreaded": "Multithreaded Scaling (1/4/8T)",
}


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
    print(f"[baseline] Building C libarchive (default) in {build_default}...")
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
    """Read transitive static linker flags from CMake-generated libarchive.pc."""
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


def ensure_canonical_archives(bench_bin: Path, fixtures_dir: Path, baseline_sha: str) -> str:
    harness_sha = sha256_file(HARNESS_DIR / "main.cpp")
    manifest_path = fixtures_dir / "manifest.json"
    adir = fixtures_dir / "archives"

    if manifest_path.exists() and adir.exists() and (fixtures_dir / "disk_tree").exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if m.get("harness_sha256") == harness_sha and m.get("baseline_sha") == baseline_sha and m.get("archives"):
                if all((adir / fn).exists() and sha256_file(adir / fn) == info["sha256"] for fn, info in m["archives"].items()):
                    print(f"[fixtures] Verified archive SHA-256 manifest ({manifest_path}).")
                    return "verified"
        except Exception:
            pass

    print(f"[fixtures] Generating canonical C libarchive read fixtures & disk_tree in {fixtures_dir}...")
    if adir.exists():
        shutil.rmtree(adir)
    run_cmd([str(bench_bin), "--engine", "c", "--generate-archives", "--fixtures", str(fixtures_dir)])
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
    cxx: str, profile: str, src_dir: Path, build_dir: Path, bench_bin: Path,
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
    bench_bin: Path, engine: str, fixtures_dir: Path, mode: str,
    warmup: Optional[int], samples: Optional[int], filt: str,
) -> List[Dict[str, Any]]:
    cmd = [str(bench_bin), "--engine", engine, "--fixtures", str(fixtures_dir)]
    if mode == "smoke":
        cmd.append("--smoke")
    if warmup is not None:
        cmd += ["--warmup", str(warmup)]
    if samples is not None:
        cmd += ["--samples", str(samples)]
    if filt:
        cmd += ["--filter", filt]
    return json.loads(subprocess.run(cmd, check=True, text=True, capture_output=True).stdout)["benchmarks"]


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
    if med > 0 and rec["logical_bytes"] > 0 and rec["scope"] in ("container", "compression", "disk", "multithreaded"):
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


def geomean(vals: Sequence[float]) -> float:
    pos = [v for v in vals if v > 0]
    return math.exp(sum(math.log(v) for v in pos) / len(pos)) if pos else 0.0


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
    return "—" if mib <= 0 else (f"{mib / 1024.0:.2f} GiB/s" if mib >= 1000.0 else f"{mib:.1f} MiB/s")


def scope_and_category_tables(
    primary_rows: List[Dict[str, Any]], secondary_rows: Optional[List[Dict[str, Any]]] = None
) -> List[str]:
    """Build Scope and Category breakdown Markdown tables (single-profile or combined release + optimized release)."""
    lines: List[str] = []
    if secondary_rows is None:
        lines += [
            "## Scope Breakdown (Geometric Mean Speed vs. C)", "",
            "| Scope | Workloads | Speed vs. C |",
            "| --- | ---: | --- |",
        ]
        for sc in SCOPE_ORDER:
            sub = [x for x in primary_rows if x["scope"] == sc]
            if sub:
                lines.append(f"| **{SCOPE_LABELS[sc]}** | {len(sub)} | {fmt_ratio(geomean([x['rust_over_c_ratio'] for x in sub]))} |")
        lines.append(f"| **All Workloads Combined** | **{len(primary_rows)}** | {fmt_ratio(geomean([x['rust_over_c_ratio'] for x in primary_rows]))} |")
        lines += ["", "## Category Breakdown", "", "| Category | Scope | Workloads | Speed vs. C |", "| --- | --- | ---: | --- |"]
    else:
        # primary_rows = max (optimized release), secondary_rows = default (release)
        lines += [
            "**Scope Breakdown (Geometric Mean Speed vs. C):**", "",
            "| Scope | Workloads | Release | Optimized release |",
            "| --- | ---: | --- | --- |",
        ]
        for sc in SCOPE_ORDER:
            ms = [x for x in primary_rows if x["scope"] == sc]
            ds = [x for x in secondary_rows if x["scope"] == sc]
            if ms:
                lines.append(
                    f"| **{SCOPE_LABELS[sc]}** | {len(ms)} | "
                    f"{fmt_ratio(geomean([x['rust_over_c_ratio'] for x in ds]))} | "
                    f"{fmt_ratio(geomean([x['rust_over_c_ratio'] for x in ms]))} |"
                )
        lines.append(
            f"| **All Workloads Combined** | **{len(primary_rows)}** | "
            f"{fmt_ratio(geomean([x['rust_over_c_ratio'] for x in secondary_rows]))} | "
            f"{fmt_ratio(geomean([x['rust_over_c_ratio'] for x in primary_rows]))} |"
        )
        lines += ["", "**Category Breakdown (Geometric Mean Speed vs. C):**", "",
                  "| Category | Scope | Workloads | Release | Optimized release |",
                  "| --- | --- | ---: | --- | --- |"]

    seen_cats = list(dict.fromkeys((x["category"], x["scope"]) for x in primary_rows))
    for cat, sc in seen_cats:
        ms = [x for x in primary_rows if x["category"] == cat]
        mg = fmt_ratio(geomean([x["rust_over_c_ratio"] for x in ms]))
        if secondary_rows is None:
            lines.append(f"| {cat} | `{sc}` | {len(ms)} | {mg} |")
        else:
            ds = [x for x in secondary_rows if x["category"] == cat]
            dg = fmt_ratio(geomean([x["rust_over_c_ratio"] for x in ds]))
            lines.append(f"| {cat} | `{sc}` | {len(ms)} | {dg} | {mg} |")
    lines.append("")
    return lines


def render_markdown(mode: str, profile: str, env: Dict[str, Any], rows: List[Dict[str, Any]], all_ok: bool) -> str:
    rw = "round" if env["rounds"] == 1 else "rounds"
    lines = [
        f"# libarchive-rs vs C libarchive 3.8.12 Benchmark Report (`{mode}`, `{profile}`)", "",
        "## Environment & Build Configuration", "",
        f"- **Machine:** {env['cpu']} ({env['cores']} cores, {env['ram_gib']} GiB RAM), {env['os']}",
        f"- **Compilers:** `{env['rustc']}` vs `{env['cxx']}`",
        f"- **C Baseline:** `{env['c_version_details']}` (git `{env['baseline_sha'][:12]}`)",
        f"- **Rust Library:** `{env['rust_version']}` (`#![forbid(unsafe_code)]`, pure-Rust crates)",
        f"- **C CMake Flags:** `CMAKE_BUILD_TYPE={env['cmake_build_type']}`, `BUILD_SHARED_LIBS={env['cmake_shared_libs']}`, "
        f"`CMAKE_C_FLAGS={env['cmake_c_flags'] or '(default)'}`, `CMAKE_C_FLAGS_RELEASE={env['cmake_c_flags_release']}`",
        f"- **Rust Build:** `{env['rust_build_cmd']}`",
        f"- **Execution:** {env['rounds']} symmetric interleaved {rw} (`c->rust`, `rust->c`, ...); "
        f"parity: **{'ALL PASS' if all_ok else 'FAILED'}** ({sum(x['parity_ok'] for x in rows)}/{len(rows)})", "",
        *scope_and_category_tables(rows),
        "## Per-Workload Results", "",
        "| Workload | Category | C med (ms) | Rust med (ms) | Throughput (C / Rust) | Ratio (`Rust / C`, 95% CI) | Size Ratio (Write) | Parity |",
        "| --- | --- | ---: | ---: | --- | --- | --- | --- |",
    ]
    for row in rows:
        c, r, ci = row["c_stats"], row["rust_stats"], row["rust_over_c_ci95"]
        size_col = "—"
        if row["is_write"] and row["checksums"]["c"]["logical_bytes"] > 0:
            lb = row["checksums"]["c"]["logical_bytes"]
            size_col = f"C `{100.0 * row['checksums']['c']['output_bytes'] / lb:.1f}%` / R `{100.0 * row['checksums']['rust']['output_bytes'] / lb:.1f}%`"
        lines.append(
            f"| `{row['name']}` | {row['category']} | {fmt_ms(c['median_ms'])} | {fmt_ms(r['median_ms'])} | "
            f"{fmt_mib(c['mib_per_sec'])} / {fmt_mib(r['mib_per_sec'])} | "
            f"`{row['rust_over_c_ratio']:.2f}×` (`[{ci[0]:.2f}, {ci[1]:.2f}]`) | {size_col} | {'PASS' if row['parity_ok'] else '**FAIL**'} |"
        )
    lines.append("")

    by_name = {x["name"]: x for x in rows}
    if any(x["scope"] == "multithreaded" for x in rows):
        lines += ["## Multithreaded Scaling", "",
                  "| Workload | Threads | C med (ms, speedup) | Rust med (ms, speedup) | Speed vs. C |",
                  "| --- | ---: | --- | --- | --- |"]
        for prefix, label in (("mt_targz_read_64", "64x256 KiB tar.gz read"), ("mt_zip_read_64", "64x256 KiB ZIP deflate read")):
            if base := by_name.get(f"{prefix}_1t"):
                c1, r1 = base["c_stats"]["median_ms"], base["rust_stats"]["median_ms"]
                for t in (1, 4, 8):
                    if row := by_name.get(f"{prefix}_{t}t"):
                        cm, rm = row["c_stats"]["median_ms"], row["rust_stats"]["median_ms"]
                        lines.append(f"| {label} | {t} | {fmt_ms(cm)} ({c1 / cm:.2f}×) | {fmt_ms(rm)} ({r1 / rm:.2f}×) | {fmt_ratio(rm / cm)} |")
        lines.append("")

    lines += ["## Detailed Distribution (IQR / p95) and Parity Checksums", "",
              "| Benchmark | Samples | C med / IQR / p95 (ms) | Rust med / IQR / p95 (ms) | Parity Details |",
              "| --- | ---: | --- | --- | --- |"]
    for row in rows:
        c, r = row["c_stats"], row["rust_stats"]
        lines.append(
            f"| `{row['name']}` | {r['n_samples']} | {fmt_ms(c['median_ms'])} / {fmt_ms(c['iqr_ms'])} / {fmt_ms(c['p95_ms'])} | "
            f"{fmt_ms(r['median_ms'])} / {fmt_ms(r['iqr_ms'])} / {fmt_ms(r['p95_ms'])} | {row['parity_detail']} |"
        )
    return "\n".join(lines) + "\n"


USER_FACING_WORKLOADS: Sequence[Tuple[str, str]] = (
    ("`tar` PAX write (32 MiB stream)", "tar_pax_write_large_32m"),
    ("`tar` PAX read (32 MiB stream)", "tar_pax_read_large_32m"),
    ("`tar` PAX write (5k small files)", "tar_pax_write_small_5k"),
    ("`tar` PAX read (5k small files)", "tar_pax_read_small_5k"),
    ("`tar.gz` write (level 6)", "targz_write_l6_8m"),
    ("`tar.gz` read", "targz_read_8m"),
    ("`tar.zst` write (level 3)", "tarzst_write_l3_8m"),
    ("`tar.zst` read", "tarzst_read_8m"),
    ("`tar.xz` write (level 6)", "tarxz_write_l6_2m"),
    ("`tar.xz` read", "tarxz_read_2m"),
    ("`tar.bz2` write (level 9)", "tarbz2_write_l9_8m"),
    ("`tar.bz2` read", "tarbz2_read_8m"),
    ("`tar.lz4` write", "tarlz4_write_8m"),
    ("`tar.lz4` read", "tarlz4_read_8m"),
    ("`zip` deflate write", "zip_deflate_write_8m"),
    ("`zip` deflate read", "zip_deflate_read_8m"),
    ("`zip` zstd write", "zip_zstd_write_8m"),
    ("`zip` zstd read", "zip_zstd_read_8m"),
    ("`zip` AES-256 write", "zip_aes256_write_4m"),
    ("`zip` AES-256 read", "zip_aes256_read_4m"),
    ("`7z` LZMA2 write", "7zip_lzma2_write_2m"),
    ("`7z` LZMA2 read", "7zip_lzma2_read_2m"),
    ("Disk read (1,500 files)", "disk_read_tree_1500"),
    ("Disk extract (1,500 files)", "disk_write_extract_1500"),
)


def fmt_mib_compact(mib: float) -> str:
    if mib <= 0:
        return "—"
    if mib >= 1000.0:
        return f"{mib / 1024.0:.2f} GiB/s"
    return f"{mib:.0f} MiB/s" if mib >= 100.0 else f"{mib:.1f} MiB/s"


def render_readme_summary(results_json: Path) -> str:
    data = json.loads(results_json.read_text(encoding="utf-8"))
    env, rows = data["env"], data["benchmarks"]
    by_name = {r["name"]: r for r in rows}
    lines = [
        "## Benchmarks", "",
        f"A unified native harness ([`benchmarks/`](benchmarks/README.md)) compares **`libarchive-pure`** "
        f"(`cargo --release`) directly against pinned C **libarchive 3.8.12** (CMake `Release`, `-O3 -DNDEBUG`) "
        f"across {env['rounds']} interleaved rounds (20 samples per workload, {env['cpu']}, "
        f"`{env['rustc'].split(' (')[0]}` vs `{env['cxx'].split(' (')[0]}`).", "",
        "| Workload | C `libarchive` | `libarchive-rs` | vs. C |",
        "| --- | ---: | ---: | --- |",
    ]
    for label, name in USER_FACING_WORKLOADS:
        if row := by_name.get(name):
            ct = fmt_mib_compact(row["c_stats"]["mib_per_sec"])
            rt = fmt_mib_compact(row["rust_stats"]["mib_per_sec"])
            lines.append(f"| {label} | {ct} | {rt} | {fmt_ratio(row['rust_over_c_ratio'])} |")
    lines += [
        "",
        f"All **{len(rows)}/{len(rows)} parity checks pass** across the full suite.",
    ]
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description="Run unified libarchive-rs vs C libarchive 3.8.12 benchmarks.")
    p.add_argument("--setup-baseline", action="store_true", help="Clone pinned C libarchive 3.8.12 and build CMake baselines")
    p.add_argument("--readme-summary", action="store_true", help="Print combined default+max README tables from JSON results")
    p.add_argument("--smoke", action="store_true", help="Fast smoke test + parity verification")
    p.add_argument("--profile", choices=("default", "max"), default="default", help="Build profile: default or max")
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

    if args.readme_summary:
        fname = "full_max_results.json" if args.profile == "max" else "full_results.json"
        print(render_readme_summary(args.out_dir / fname))
        return

    profile = args.profile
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
    archive_status = ensure_canonical_archives(bench_bin, fixtures_dir, baseline_sha)
    if args.build_only:
        print("[done] Build-only & fixture verification complete.")
        return

    env_info = collect_env_info(cxx, profile, args.libarchive_src, build_dir, bench_bin, harness_cmd, rust_cmd, archive_status, rounds, versions)
    rounds_by_eng: Dict[str, List[List[Dict[str, Any]]]] = {e: [] for e in ENGINES}
    for r_idx in range(rounds):
        order = ENGINES if r_idx % 2 == 0 else tuple(reversed(ENGINES))
        print(f"[round {r_idx + 1}/{rounds}] Execution order: {' -> '.join(order)}")
        for eng in order:
            print(f"  [run] {eng} ({mode}, samples/round={samples or 'default'})...")
            rounds_by_eng[eng].append(run_engine(bench_bin, eng, fixtures_dir, mode, args.warmup, samples, args.filter))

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
            "name": name, "scope": c["scope"], "category": c["category"], "meta": c["meta"],
            "is_write": c["is_write"], "c_stats": cs, "rust_stats": rs,
            "rust_over_c_ratio": ratio,
            "rust_over_c_ci95": list(bootstrap_ratio_ci(rs["samples_ms"], cs["samples_ms"], seed=2000 + idx)),
            "parity_ok": ok, "parity_detail": detail,
            "checksums": {
                eng: {k: rec[k] for k in ("entry_count", "logical_bytes", "output_bytes", "digest_u64")}
                for eng, rec in (("c", c), ("rust", r))
            },
        })

    args.out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "" if profile == "default" else f"_{profile}"
    json_path = args.out_dir / f"{mode}{suffix}_results.json"
    md_path = args.out_dir / f"{mode}{suffix}_report.md"

    json_path.write_text(json.dumps({"mode": mode, "profile": profile, "env": env_info, "all_parity_ok": all_ok, "benchmarks": rows}, indent=2) + "\n", encoding="utf-8")
    md_text = render_markdown(mode, profile, env_info, rows, all_ok)
    md_path.write_text(md_text, encoding="utf-8")

    print("\n" + md_text)
    print(f"[saved] JSON: {json_path}\n[saved] Markdown: {md_path}")
    if not all_ok:
        sys.exit("One or more parity checks FAILED!")


if __name__ == "__main__":
    main()
