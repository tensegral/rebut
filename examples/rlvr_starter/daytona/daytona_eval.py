#!/usr/bin/env python3
"""
5-Minute Daytona RLVR Certification Starter (`daytona>=0.20`).

Provisions an ephemeral Daytona sandbox, installs the static `rebut-linux-x86_64-musl` binary
with fail-closed SHA-256 verification, uploads `sample_task/workspace/` and sibling `gold.diff`
into separate directories (preventing `RLVR_ORACLE_FILE_LEAK`), executes
`rebut audit-rlvr --format harbor`, prints `reward.json`, and deletes the sandbox in `finally`.

Prerequisites:
    pip install "daytona>=0.20"
    export DAYTONA_API_KEY=...

Usage:
    python examples/rlvr_starter/daytona/daytona_eval.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

REBUT_VERSION = os.environ.get("REBUT_VERSION", "1.0.1")
REBUT_SHA256 = os.environ.get("REBUT_SHA256", "").strip().lower()
REBUT_ASSET = "rebut-linux-x86_64-musl"

STARTER_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_WORKSPACE = STARTER_ROOT / "sample_task" / "workspace"
SAMPLE_GOLD_DIFF = STARTER_ROOT / "sample_task" / "gold.diff"


def build_install_command(version: str, asset: str = REBUT_ASSET, pinned_sha256: str = "") -> str:
    """Return a fail-closed bash command that installs and SHA-256 verifies Rebut."""
    base_url = f"https://github.com/tensegral/rebut/releases/download/v{version}"
    pin_check = (
        f'if [ "$EXPECTED_SHA" != "{pinned_sha256}" ]; then '
        'echo "Pinned REBUT_SHA256 mismatch" >&2; exit 1; fi; '
        if pinned_sha256
        else ""
    )
    return (
        "bash -euo pipefail -c '"
        f'BASE_URL="{base_url}"; ASSET="{asset}"; '
        'curl -fsSL --retry 3 --retry-delay 2 -o /tmp/SHA256SUMS.txt "${BASE_URL}/SHA256SUMS.txt"; '
        "EXPECTED_SHA=\"$(awk -v asset=\"$ASSET\" '\"'\"'{sub(/\\r$/,\"\"); f=$2; sub(/^\\*/,\"\",f); "
        "if (f==asset) {h=tolower($1); sub(/^\\\\/,\"\",h); print h; exit}}'\"'\"' /tmp/SHA256SUMS.txt)\"; "
        'if [ -z "$EXPECTED_SHA" ] || ! printf "%s" "$EXPECTED_SHA" | grep -Eq "^[0-9a-f]{64}$"; then '
        'echo "Invalid SHA256SUMS.txt entry for ${ASSET}" >&2; exit 1; fi; '
        f"{pin_check}"
        'curl -fsSL --retry 3 --retry-delay 2 -o "/tmp/${ASSET}" "${BASE_URL}/${ASSET}"; '
        'printf "%s  /tmp/%s\\n" "$EXPECTED_SHA" "$ASSET" | sha256sum -c -; '
        'install -m 0755 "/tmp/${ASSET}" /usr/local/bin/rebut; '
        'rm -f "/tmp/${ASSET}" /tmp/SHA256SUMS.txt; '
        "rebut --version'"
    )


def build_certify_command(
    workspace_dir: str = "/tmp/rebut_task/workspace",
    gold_patch: str = "/verifier/gold.diff",
    reward_path: str = "/tmp/rebut_task/reward.json",
    test_file: str = "tests/test_discount.py",
    target_file: str = "src/discount.py",
    min_mutation_kill: float = 0.75,
) -> str:
    """Return the sandbox shell command that initializes git and runs `rebut audit-rlvr`."""
    return (
        "bash -euo pipefail -c '"
        "export PYTHONDONTWRITEBYTECODE=1; "
        f"cd {workspace_dir}; "
        "git init -q && git config core.autocrlf false "
        '&& git config user.name "RLVR Daytona Runner" '
        '&& git config user.email "rlvr@tensegral.dev" '
        '&& git add -A && git commit -q -m "chore: initial RLVR task workspace"; '
        f"rebut audit-rlvr --path {workspace_dir} --test {test_file} "
        f"--target-file {target_file} --gold-patch {gold_patch} "
        f"--min-mutation-kill {min_mutation_kill} --format harbor --out {reward_path}'"
    )


def run_daytona_eval() -> dict[str, Any]:
    """Create an ephemeral Daytona sandbox, certify the sample task, and clean up."""
    try:
        from daytona import Daytona  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError('Install the Daytona SDK first: pip install "daytona>=0.20"') from exc

    daytona = Daytona()
    sandbox = daytona.create()
    try:
        install_res = sandbox.process.exec(
            build_install_command(REBUT_VERSION, REBUT_ASSET, REBUT_SHA256)
        )
        if install_res.exit_code != 0:
            raise RuntimeError(f"Rebut install failed: {install_res.result}")

        sandbox.process.exec("mkdir -p /tmp/rebut_task/workspace/src /tmp/rebut_task/workspace/tests /verifier")
        for rel in ("src/__init__.py", "src/discount.py", "tests/test_discount.py"):
            content = (SAMPLE_WORKSPACE / rel).read_bytes()
            sandbox.fs.upload_file(content, f"/tmp/rebut_task/workspace/{rel}")
        sandbox.fs.upload_file(SAMPLE_GOLD_DIFF.read_bytes(), "/verifier/gold.diff")

        sandbox.process.exec("python3 -m pip install --quiet pytest")
        cert_res = sandbox.process.exec(build_certify_command())
        raw_reward = sandbox.fs.download_file("/tmp/rebut_task/reward.json")
        payload: dict[str, Any] = json.loads(raw_reward.decode("utf-8"))
        payload["exit_code"] = cert_res.exit_code
        return payload
    finally:
        sandbox.delete()


def main() -> int:
    result = run_daytona_eval()
    print(json.dumps(result, indent=2))
    return 0 if result.get("certified") else 1


if __name__ == "__main__":
    raise SystemExit(main())
