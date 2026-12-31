#!/usr/bin/env python3
"""
5-Minute Modal RLVR Certification Starter (`modal>=1.0`).

Runs `rebut audit-rlvr --format harbor` inside an isolated Modal Debian Slim container using
the static `rebut-linux-x86_64-musl` binary (immune to glibc mismatches). Keep Ed25519 signing
keys strictly outside untrusted rollout containers — this remote function returns unsigned
`reward.json` only.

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
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import modal

REBUT_VERSION = os.environ.get("REBUT_VERSION", "1.0.1")
REBUT_SHA256 = os.environ.get("REBUT_SHA256", "").strip().lower()
REBUT_ASSET = "rebut-linux-x86_64-musl"

STARTER_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_WORKSPACE = STARTER_ROOT / "sample_task" / "workspace"
SAMPLE_GOLD_DIFF = STARTER_ROOT / "sample_task" / "gold.diff"


def build_install_command(version: str, asset: str = REBUT_ASSET, pinned_sha256: str = "") -> str:
    """Return a fail-closed shell command that downloads and SHA-256 verifies Rebut."""
    base_url = f"https://github.com/tensegral/rebut/releases/download/v{version}"
    pin_check = (
        f'if [ "$EXPECTED_SHA" != "{pinned_sha256}" ]; then '
        'echo "Pinned REBUT_SHA256 mismatch" >&2; exit 1; fi; '
        if pinned_sha256
        else ""
    )
    return (
        "set -euo pipefail; "
        f'BASE_URL="{base_url}"; ASSET="{asset}"; '
        'curl -fsSL --retry 3 --retry-delay 2 -o /tmp/SHA256SUMS.txt "${BASE_URL}/SHA256SUMS.txt"; '
        "EXPECTED_SHA=\"$(awk -v asset=\"$ASSET\" '{sub(/\\r$/,\"\"); f=$2; sub(/^\\*/,\"\",f); "
        "if (f==asset) {h=tolower($1); sub(/^\\\\/,\"\",h); print h; exit}}' /tmp/SHA256SUMS.txt)\"; "
        'if [ -z "$EXPECTED_SHA" ] || ! printf "%s" "$EXPECTED_SHA" | grep -Eq "^[0-9a-f]{64}$"; then '
        'echo "Invalid SHA256SUMS.txt entry for ${ASSET}" >&2; exit 1; fi; '
        f"{pin_check}"
        'curl -fsSL --retry 3 --retry-delay 2 -o "/tmp/${ASSET}" "${BASE_URL}/${ASSET}"; '
        'printf "%s  /tmp/%s\\n" "$EXPECTED_SHA" "$ASSET" | sha256sum -c -; '
        'install -m 0755 "/tmp/${ASSET}" /usr/local/bin/rebut; '
        'rm -f "/tmp/${ASSET}" /tmp/SHA256SUMS.txt; '
        "rebut --version"
    )


app = modal.App("rebut-rlvr-starter")

image = (
    modal.Image.debian_slim(python_version="3.11")
    .apt_install("git", "curl", "ca-certificates")
    .pip_install("pytest")
    .env({"PYTHONDONTWRITEBYTECODE": "1"})
    .run_commands(build_install_command(REBUT_VERSION, REBUT_ASSET, REBUT_SHA256))
    .add_local_dir(SAMPLE_WORKSPACE, remote_path="/workspace_src")
    .add_local_file(SAMPLE_GOLD_DIFF, remote_path="/verifier/gold.diff")
)


@app.function(image=image, timeout=180)
def certify_rlvr_task(
    test_file: str = "tests/test_discount.py",
    target_file: str = "src/discount.py",
    min_mutation_kill: float = 0.75,
) -> dict[str, Any]:
    """Run Rebut 4-check RLVR certification in a fresh isolated workspace copy."""
    with tempfile.TemporaryDirectory(prefix="rebut_modal_") as td:
        ws = Path(td) / "workspace"
        reward_path = Path(td) / "reward.json"
        shutil.copytree("/workspace_src", ws)

        for git_cmd in (
            ["git", "init", "-q"],
            ["git", "config", "core.autocrlf", "false"],
            ["git", "config", "user.name", "RLVR Modal Runner"],
            ["git", "config", "user.email", "rlvr@tensegral.dev"],
            ["git", "add", "-A"],
            ["git", "commit", "-q", "-m", "chore: initial RLVR task workspace"],
        ):
            subprocess.run(git_cmd, cwd=ws, check=True)

        proc = subprocess.run(
            [
                "rebut",
                "audit-rlvr",
                "--path",
                str(ws),
                "--test",
                test_file,
                "--target-file",
                target_file,
                "--gold-patch",
                "/verifier/gold.diff",
                "--min-mutation-kill",
                str(min_mutation_kill),
                "--format",
                "harbor",
                "--out",
                str(reward_path),
            ],
            capture_output=True,
            text=True,
        )
        if reward_path.is_file():
            payload = json.loads(reward_path.read_text(encoding="utf-8"))
        else:
            payload = {
                "reward": 0.0,
                "certified": False,
                "error": "rebut_audit_rlvr_failed",
                "exit_code": proc.returncode,
                "stderr": proc.stderr[-1000:],
            }
        payload["exit_code"] = proc.returncode
        return payload


@app.local_entrypoint()
def main() -> None:
    result = certify_rlvr_task.remote()
    print(json.dumps(result, indent=2))
    if not result.get("certified"):
        sys.exit(1)
