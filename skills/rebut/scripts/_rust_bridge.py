#!/usr/bin/env python3
"""
Rebut CLI wrapper bridge -> compiled `rebut` binary.
Locates an existing `rebut` binary (REBUT_BIN override, bundled, workspace build,
global ~/.rebut/bin or ~/.cargo/bin) or downloads/builds it automatically on first run.
"""

import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

GITHUB_REPO = "tensegral/rebut"
SKILL_VERSION = "1.0.0-rc.2"
RELEASE_BASE_URL = f"https://github.com/{GITHUB_REPO}/releases/download/v{SKILL_VERSION}"

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError, AttributeError):
        # Non-TTY or custom stream wrappers may not support reconfigure(); keep default streams.
        pass


def _is_linux_musl() -> bool:
    if Path("/etc/alpine-release").is_file():
        return True
    try:
        libc_name, _ = platform.libc_ver()
        if libc_name and "musl" in libc_name.lower():
            return True
        if not libc_name:
            ldd = shutil.which("ldd")
            if ldd:
                proc = subprocess.run(
                    [ldd, "--version"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                combined = f"{proc.stdout}\n{proc.stderr}".lower()
                if "musl" in combined:
                    return True
    except (OSError, subprocess.SubprocessError, ValueError):
        # Fall back to glibc asset detection when ldd/libc probing is unavailable.
        return False
    return False


def _detect_release_asset_name() -> str | None:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()

    if sys_name == "windows" and machine in ("amd64", "x86_64"):
        return "rebut-windows-x86_64.exe"
    if sys_name == "linux":
        if machine in ("aarch64", "arm64"):
            return "rebut-linux-aarch64"
        if machine in ("x86_64", "amd64"):
            return "rebut-linux-x86_64-musl" if _is_linux_musl() else "rebut-linux-x86_64"
    if sys_name == "darwin":
        if machine in ("arm64", "aarch64"):
            return "rebut-macos-aarch64"
        if machine in ("x86_64", "amd64"):
            return "rebut-macos-x86_64"
    return None


def _parse_sha256_for_asset(sums_txt: str, asset_name: str) -> str | None:
    for line in sums_txt.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == asset_name:
            digest = parts[0].lower()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                return digest
            return None
    return None


def _cache_global_binary(src_bin: Path, exe_name: str) -> None:
    try:
        global_dir = Path.home() / ".rebut" / "bin"
        global_dir.mkdir(parents=True, exist_ok=True)
        global_bin = global_dir / exe_name
        if src_bin.resolve() != global_bin.resolve() and not global_bin.is_file():
            shutil.copy2(src_bin, global_bin)
    except OSError:
        # Global binary cache is best-effort; bundled binary remains usable.
        return None


def _download_prebuilt_binary(dest_bin: Path) -> bool:
    """
    Downloads the version-pinned prebuilt Rebut binary with fail-closed SHA-256 verification.

    - Fetches `SHA256SUMS.txt` FIRST.
    - Returns `False` (allowing `cargo` fallback) ONLY on HTTP 404 or offline/network errors.
    - Hard-raises `RuntimeError` on missing/malformed checksum entry or SHA-256 mismatch.
    """
    asset_name = _detect_release_asset_name()
    if not asset_name:
        return False

    dest_bin.parent.mkdir(parents=True, exist_ok=True)
    tmp_bin = dest_bin.with_suffix(dest_bin.suffix + f".tmp.{os.getpid()}")
    asset_url = f"{RELEASE_BASE_URL}/{asset_name}"
    sums_url = f"{RELEASE_BASE_URL}/SHA256SUMS.txt"

    # 1. Fetch SHA256SUMS.txt FIRST (allow cargo fallback ONLY on 404 / network offline)
    try:
        sums_req = urllib.request.Request(
            sums_url, headers={"User-Agent": f"rebut-skill-bootstrap/{SKILL_VERSION}"}
        )
        with urllib.request.urlopen(sums_req, timeout=15) as sums_resp:
            sums_txt = sums_resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise RuntimeError(
            f"Failed to fetch SHA256SUMS.txt from {sums_url}: HTTP {exc.code}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError):
        return False

    expected = _parse_sha256_for_asset(sums_txt, asset_name)
    if not expected:
        raise RuntimeError(
            f"Fail-closed checksum verification error: SHA256SUMS.txt at {sums_url} "
            f"does not contain a valid 64-hex SHA-256 digest for '{asset_name}'."
        )

    # 2. Download the release binary (allow cargo fallback ONLY on 404 / network offline)
    try:
        req = urllib.request.Request(
            asset_url, headers={"User-Agent": f"rebut-skill-bootstrap/{SKILL_VERSION}"}
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise RuntimeError(
            f"Failed to download release binary from {asset_url}: HTTP {exc.code}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError):
        return False

    if not data:
        raise RuntimeError(
            f"Fail-closed checksum verification error: downloaded empty payload from {asset_url}."
        )

    # 3. Verify 64-hex SHA-256 digest (HARD-RAISE on mismatch; never silently fall back!)
    actual = hashlib.sha256(data).hexdigest().lower()
    if actual != expected:
        raise RuntimeError(
            f"SHA-256 checksum mismatch for '{asset_name}' (v{SKILL_VERSION}): "
            f"expected {expected}, got {actual}. Aborting download."
        )

    try:
        tmp_bin.write_bytes(data)
        if os.name != "nt":
            tmp_bin.chmod(tmp_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        os.replace(tmp_bin, dest_bin)
        return dest_bin.is_file()
    except Exception:
        if tmp_bin.exists():
            try:
                tmp_bin.unlink()
            except OSError:
                pass
        raise


def _cargo_bootstrap_binary(skill_root: Path, dest_bin: Path) -> bool:
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        return False
    try:
        proc = subprocess.run(
            [
                cargo_bin,
                "install",
                "--git",
                f"https://github.com/{GITHUB_REPO}.git",
                "--tag",
                f"v{SKILL_VERSION}",
                "--root",
                str(skill_root),
                "--force",
                "--quiet",
            ],
            check=False,
        )
        return proc.returncode == 0 and dest_bin.is_file()
    except Exception:
        return False


def find_rebut_binary() -> str:
    exe_name = "rebut.exe" if os.name == "nt" else "rebut"

    env_override = os.environ.get("REBUT_BIN", "").strip()
    if env_override:
        env_path = Path(env_override)
        if env_path.is_file():
            return str(env_path)

    script_dir = Path(__file__).resolve().parent
    skill_root = script_dir.parent
    bundled_bin = skill_root / "bin" / exe_name

    candidates = [
        # 1. Bundled or cached inside the skill directory: <skill_dir>/bin/rebut(.exe)
        bundled_bin,
        # 2. Repo root target/release or target/debug (2 levels above skills/rebut)
        skill_root.parent.parent / "target" / "release" / exe_name,
        skill_root.parent.parent / "target" / "debug" / exe_name,
        # 3. Repo root target/release or target/debug (3 levels above .agents/skills/rebut)
        skill_root.parent.parent.parent / "target" / "release" / exe_name,
        skill_root.parent.parent.parent / "target" / "debug" / exe_name,
        # 4. Global Rebut & Cargo binary caches (~/.rebut/bin and ~/.cargo/bin)
        Path.home() / ".rebut" / "bin" / exe_name,
        Path.home() / ".cargo" / "bin" / exe_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    which_bin = shutil.which("rebut")
    if which_bin:
        return which_bin

    # 5. Auto-bootstrap when installed standalone (e.g. via `npx skills add tensegral/rebut`)
    if _download_prebuilt_binary(bundled_bin):
        _cache_global_binary(bundled_bin, exe_name)
        return str(bundled_bin)

    if _cargo_bootstrap_binary(skill_root, bundled_bin):
        _cache_global_binary(bundled_bin, exe_name)
        return str(bundled_bin)

    raise FileNotFoundError(
        f"CLI binary '{exe_name}' not found. Set REBUT_BIN, install via "
        f"`cargo install --git https://github.com/{GITHUB_REPO} --tag v{SKILL_VERSION}`, "
        f"or place '{exe_name}' in ~/.rebut/bin/."
    )


def run_rebut(subcommand_args: list[str]) -> int:
    binary = find_rebut_binary()
    proc = subprocess.run(
        [binary, *subcommand_args],
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode
