#!/usr/bin/env python3
"""Shared utilities for the Rebut 200-Repository Commercial Benchmark Suite."""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
CATALOG_PATH = BENCH_DIR / "catalog_200_repos.json"
RESULTS_DIR = BENCH_DIR / "results"

CORE4_LANGS: tuple[str, ...] = ("Python", "Rust", "TypeScript", "Go", "JavaScript")
NON_CORE4_LANGS: tuple[str, ...] = ("Java", "C#", "C", "C++")

LANG_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "Python": (".py",),
    "Rust": (".rs",),
    "TypeScript": (".ts", ".tsx", ".mts", ".cts"),
    "Go": (".go",),
    "JavaScript": (".js", ".jsx", ".mjs", ".cjs"),
    "Java": (".java",),
    "C#": (".cs",),
    "C": (".c",),
    "C++": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
}

NOISY_DIRS = {
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "vendor",
    "third_party",
    "__pycache__",
    ".venv",
    "venv",
    ".rebut",
    ".tox",
    "bin",
    "obj",
}


def resolve_rebut_bin() -> Path:
    env_bin = os.environ.get("REBUT_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin).resolve()
    exe = "rebut.exe" if platform.system() == "Windows" else "rebut"
    for candidate in [
        REPO_ROOT / "target" / "release" / exe,
        REPO_ROOT / "target" / "debug" / exe,
    ]:
        if candidate.is_file():
            return candidate.resolve()
    found = shutil.which(exe) or shutil.which("rebut")
    if found:
        return Path(found).resolve()
    raise FileNotFoundError(
        "Could not locate compiled `rebut` binary. Run `cargo build --release --locked` or set REBUT_BIN."
    )


def get_rebut_version(rebut_bin: Path) -> str:
    p = subprocess.run([str(rebut_bin), "--version"], capture_output=True, text=True, check=True)
    return p.stdout.strip()


def get_cache_root(cli_cache: str | None = None) -> Path:
    if cli_cache:
        p = Path(cli_cache).resolve()
    elif os.environ.get("REBUT_BENCH_CACHE"):
        p = Path(os.environ["REBUT_BENCH_CACHE"]).resolve()
    else:
        p = (Path.home() / ".cache" / "rebut_bench200_repos").resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def load_catalog(limit: int | None = None) -> list[dict[str, Any]]:
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    repos = list(data["repos"])
    if limit is not None and limit > 0:
        return repos[:limit]
    return repos


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 2)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] + (k - f) * (s[c] - s[f]), 2)


def summarize_latencies(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    return {
        "count": len(values),
        "min_ms": round(min(values), 2),
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "max_ms": round(max(values), 2),
        "mean_ms": round(sum(values) / len(values), 2),
    }


def _force_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def rmtree_force(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onerror=_force_remove_readonly)


def clone_one_repo(entry: dict[str, Any], cache_root: Path, depth: int = 6) -> tuple[str, Path | None, str]:
    dest = cache_root / entry["slug"]
    git_dir = dest / ".git"
    if git_dir.is_dir():
        p = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "--verify", "HEAD"],
            capture_output=True,
            text=True,
        )
        if p.returncode == 0:
            return entry["repo"], dest, "cached"
        rmtree_force(dest)

    # For local tensegral/rebut, clone directly from local REPO_ROOT if available
    url = str(REPO_ROOT) if entry["repo"].lower() == "tensegral/rebut" else entry["url"]
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = [
        "git",
        "clone",
        "--quiet",
        f"--depth={depth}",
        "--single-branch",
        "--no-tags",
        "-c",
        "core.longpaths=true",
        "-c",
        "core.autocrlf=false",
        url,
        str(dest),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=180)
    if p.returncode != 0:
        rmtree_force(dest)
        return entry["repo"], None, (p.stderr or p.stdout or "clone_failed").strip()[:200]
    return entry["repo"], dest, "cloned"


def ensure_repos_cloned(
    repos: list[dict[str, Any]],
    cache_root: Path,
    depth: int = 6,
    workers: int = 8,
) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    failed: list[tuple[str, str]] = []
    t0 = time.perf_counter()
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(clone_one_repo, r, cache_root, depth): r for r in repos}
        for fut in concurrent.futures.as_completed(futs):
            repo_name, path, status = fut.result()
            done += 1
            if path is not None:
                paths[repo_name] = path
            else:
                failed.append((repo_name, status))
            if done % 25 == 0 or done == len(repos):
                print(
                    f"  [clone] {done}/{len(repos)} ready={len(paths)} failed={len(failed)} ({time.perf_counter()-t0:.1f}s)",
                    flush=True,
                )
    if failed:
        print(f"  [clone] WARNING {len(failed)} failed: {failed[:10]}", flush=True)
    return paths


def run_rebut(
    rebut_bin: Path,
    args: list[str],
    cwd: Path | None = None,
    env_overrides: dict[str, str] | None = None,
    timeout: int = 120,
    stdin_text: str | None = None,
) -> tuple[int, str, str, float]:
    env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)
    t0 = time.perf_counter()
    try:
        p = subprocess.run(
            [str(rebut_bin), *args],
            cwd=str(cwd) if cwd else None,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        return p.returncode, p.stdout, p.stderr, ms
    except subprocess.TimeoutExpired as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        return 124, (exc.stdout or ""), (exc.stderr or "TIMEOUT"), ms


def parse_json_output(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not s:
        return None
    try:
        val = json.loads(s)
        return val if isinstance(val, dict) else None
    except json.JSONDecodeError:
        # Handle occasional leading diagnostic lines before JSON object
        idx = s.find("{")
        if idx >= 0:
            try:
                val = json.loads(s[idx:])
                return val if isinstance(val, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def pick_representative_source_file(repo_dir: Path, language: str) -> Path | None:
    exts = LANG_EXTENSIONS.get(language, (".py",))
    candidates: list[tuple[int, Path]] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [
            d
            for d in dirs
            if d.lower() not in NOISY_DIRS and not d.startswith(".")
        ]
        for fname in files:
            low = fname.lower()
            if not any(low.endswith(e) for e in exts):
                continue
            if low.endswith(".d.ts") or low.startswith("test_") or ".test." in low or ".spec." in low or low.endswith("_test.go") or low.endswith("_test.py") or low.endswith("test.java") or low.endswith("tests.cs"):
                continue
            p = Path(root) / fname
            rel_low = p.relative_to(repo_dir).as_posix().lower()
            if "/test/" in f"/{rel_low}" or "/tests/" in f"/{rel_low}" or "/__tests__/" in f"/{rel_low}" or "/examples/" in f"/{rel_low}" or "/bench" in f"/{rel_low}":
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            if 1_500 <= sz <= 80_000:
                # Prefer mid-sized core production files (~4KB-25KB)
                score = abs(sz - 10_000)
                candidates.append((score, p))
    if not candidates:
        # Fallback: accept any smaller source file >= 200 bytes
        for root, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d.lower() not in NOISY_DIRS and not d.startswith(".")]
            for fname in files:
                low = fname.lower()
                if any(low.endswith(e) for e in exts) and not low.endswith(".d.ts"):
                    p = Path(root) / fname
                    try:
                        sz = p.stat().st_size
                    except OSError:
                        continue
                    if 200 <= sz <= 250_000:
                        candidates.append((abs(sz - 8_000), p))
    if not candidates:
        return None
    candidates.sort(key=lambda t: t[0])
    return candidates[0][1]


def git_run(repo_dir: Path, args: list[str]) -> str:
    p = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return p.stdout


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)


def get_repo_git_sha() -> str:
    try:
        return git_run(REPO_ROOT, ["rev-parse", "--short=7", "HEAD"]).strip()
    except Exception:
        return "unknown"


def get_repo_git_dirty() -> bool:
    try:
        out = git_run(REPO_ROOT, ["status", "--porcelain", "--untracked-files=no"])
        return bool(out.strip())
    except Exception:
        return True


def machine_metadata(rebut_bin: Path) -> dict[str, Any]:
    return {
        "schema_version": "2.0",
        "rebut_version": get_rebut_version(rebut_bin),
        "rebut_bin": str(rebut_bin),
        "rebut_git_sha": get_repo_git_sha(),
        "rebut_git_dirty": get_repo_git_dirty(),
        "os": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
