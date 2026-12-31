#!/usr/bin/env python3
"""
5-Minute Modal RLVR Certification Starter (`modal>=1.0`).

Runs `rebut audit-rlvr --format harbor` inside an isolated Modal Debian Slim container using
the static `rebut-linux-x86_64-musl` binary (immune to glibc mismatches). Keep Ed25519 signing
keys strictly outside untrusted rollout containers — this remote function returns unsigned
`reward.json` only and enforces strict exit-code/reward parity fail-closed.

Prerequisites:
    pip install "modal>=1.0"
    modal setup

Usage:
    modal run examples/rlvr_starter/modal/modal_eval.py
    REBUT_SHA256=<64-hex> modal run examples/rlvr_starter/modal/modal_eval.py
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REBUT_VERSION = os.environ.get("REBUT_VERSION", "1.0.1")
REBUT_SHA256 = os.environ.get("REBUT_SHA256", "").strip().lower()
REBUT_ASSET = "rebut-linux-x86_64-musl"

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$")
ASSET_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

STARTER_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_WORKSPACE = STARTER_ROOT / "sample_task" / "workspace"
SAMPLE_GOLD_DIFF = STARTER_ROOT / "sample_task" / "gold.diff"


def build_install_command(version: str, asset: str = REBUT_ASSET, pinned_sha256: str = "") -> str:
    """Return a POSIX-/bin/sh-safe command wrapping bash -euo pipefail to install & verify Rebut."""
    ver = version.strip().lstrip("v")
    if not SEMVER_RE.match(ver):
        raise ValueError(f"Invalid Rebut semver version: {version!r}")
    if not ASSET_RE.match(asset):
        raise ValueError(f"Invalid Rebut asset name: {asset!r}")
    pin = pinned_sha256.strip().lower()
    if pin and not SHA256_RE.match(pin):
        raise ValueError(f"Invalid pinned SHA-256 digest: {pinned_sha256!r}")

    base_url = f"https://github.com/tensegral/rebut/releases/download/v{ver}"
    pin_check = (
        f'if [ "$EXPECTED_SHA" != {shlex.quote(pin)} ]; then '
        'echo "Pinned REBUT_SHA256 mismatch" >&2; exit 1; fi; '
        if pin
        else ""
    )
    inner = (
        f"BASE_URL={shlex.quote(base_url)}; ASSET={shlex.quote(asset)}; "
        'curl -fsSL --proto "=https" --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 '
        '-o /tmp/SHA256SUMS.txt "${BASE_URL}/SHA256SUMS.txt"; '
        "EXPECTED_SHA=\"$(awk -v asset=\"$ASSET\" '{sub(/\\r$/,\"\"); f=$2; sub(/^\\*/,\"\",f); "
        "if (f==asset) {h=tolower($1); sub(/^\\\\/,\"\",h); print h; exit}}' /tmp/SHA256SUMS.txt)\"; "
        'if [ -z "$EXPECTED_SHA" ] || ! printf "%s" "$EXPECTED_SHA" | grep -Eq "^[0-9a-f]{64}$"; then '
        'echo "Invalid SHA256SUMS.txt entry for ${ASSET}" >&2; exit 1; fi; '
        f"{pin_check}"
        'curl -fsSL --proto "=https" --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 '
        '-o "/tmp/${ASSET}" "${BASE_URL}/${ASSET}"; '
        'printf "%s  /tmp/%s\\n" "$EXPECTED_SHA" "$ASSET" | sha256sum -c -; '
        'install -m 0755 "/tmp/${ASSET}" /usr/local/bin/rebut; '
        'rm -f "/tmp/${ASSET}" /tmp/SHA256SUMS.txt; '
        "rebut --version"
    )
    # Explicit `bash -euo pipefail -c` avoids Debian Bookworm /bin/sh (`dash`) pipefail errors.
    return "bash -euo pipefail -c " + shlex.quote(inner)


def normalize_fail_closed_reward(reward_path: Path, exit_code: int, stderr_excerpt: str = "") -> dict[str, Any]:
    """Validate exit-code/reward parity fail-closed so forged reward.json on crash never passes."""
    try:
        if not reward_path.is_symlink() and reward_path.is_file():
            payload = json.loads(reward_path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                rw = payload.get("reward")
                rw_is_num = isinstance(rw, (int, float)) and not isinstance(rw, bool)
                ok_pass = exit_code == 0 and rw_is_num and rw == 1.0 and payload.get("certified") is True
                ok_reject = exit_code == 1 and rw_is_num and rw == 0.0 and payload.get("certified") is False
                if ok_pass or ok_reject:
                    payload["exit_code"] = exit_code
                    return payload
    except (OSError, json.JSONDecodeError):
        pass
    return {
        "reward": 0.0,
        "certified": False,
        "error": "rebut_audit_rlvr_failed",
        "exit_code": exit_code,
        "stderr": stderr_excerpt[-1000:],
    }


try:
    import modal
except ImportError:  # Allows offline syntax & unit checks without cloud SDK installed.
    modal = None  # type: ignore[assignment]


if modal is not None and hasattr(modal, "App"):
    app = modal.App("rebut-rlvr-starter")

    image = (
        modal.Image.debian_slim(python_version="3.11")
        .apt_install("git", "curl", "ca-certificates")
        .pip_install("pytest==8.3.5")
        .env({"PYTHONDONTWRITEBYTECODE": "1"})
        .run_commands(build_install_command(REBUT_VERSION, REBUT_ASSET, REBUT_SHA256))
        .add_local_dir(
            SAMPLE_WORKSPACE,
            remote_path="/workspace_src",
            ignore=["__pycache__", "*.pyc", "*.pyo", ".pytest_cache"],
        )
        .add_local_file(SAMPLE_GOLD_DIFF, remote_path="/verifier/gold.diff")
    )

    @app.function(image=image, timeout=180)
    def certify_rlvr_task(
        test_file: str = "tests/test_discount.py",
        target_file: str = "src/discount.py",
        min_mutation_kill: float = 0.75,
    ) -> dict[str, Any]:
        """Run Rebut 4-check RLVR certification in a fresh isolated workspace copy."""
        if test_file.startswith("-") or target_file.startswith("-"):
            raise ValueError("test_file and target_file must not start with '-'")
        if not (0.0 < float(min_mutation_kill) <= 1.0):
            raise ValueError("min_mutation_kill must be in (0.0, 1.0]")

        with tempfile.TemporaryDirectory(prefix="rebut_modal_ws_") as ws_td, tempfile.TemporaryDirectory(
            prefix="rebut_modal_out_"
        ) as out_td:
            ws = Path(ws_td) / "workspace"
            gold_copy = Path(out_td) / "gold.diff"
            reward_path = Path(out_td) / "reward.json"

            shutil.copytree(
                "/workspace_src",
                ws,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".pytest_cache"),
            )
            for py_file in ws.rglob("*.py"):
                py_file.write_bytes(py_file.read_bytes().replace(b"\r\n", b"\n"))
            gold_copy.write_bytes(Path("/verifier/gold.diff").read_bytes().replace(b"\r\n", b"\n"))

            for git_cmd in (
                ["git", "init", "-q"],
                ["git", "config", "core.autocrlf", "false"],
                ["git", "config", "user.name", "RLVR Modal Runner"],
                ["git", "config", "user.email", "rlvr@tensegral.dev"],
                ["git", "add", "-A"],
                ["git", "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-q", "-m", "chore: initial RLVR task workspace"],
            ):
                subprocess.run(git_cmd, cwd=ws, check=True)

            proc = subprocess.run(
                [
                    "rebut",
                    "audit-rlvr",
                    f"--path={ws}",
                    f"--test={test_file}",
                    f"--target-file={target_file}",
                    f"--gold-patch={gold_copy}",
                    f"--min-mutation-kill={float(min_mutation_kill)}",
                    "--format=harbor",
                    f"--out={reward_path}",
                ],
                capture_output=True,
                text=True,
            )
            return normalize_fail_closed_reward(reward_path, proc.returncode, proc.stderr)

    @app.local_entrypoint()
    def main() -> None:
        result = certify_rlvr_task.remote()
        print(json.dumps(result, indent=2))
        if not (
            result.get("exit_code") == 0
            and result.get("certified") is True
            and result.get("reward") == 1.0
        ):
            sys.exit(1)
