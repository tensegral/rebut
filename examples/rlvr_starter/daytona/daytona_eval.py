#!/usr/bin/env python3
"""
5-Minute Daytona RLVR Certification Starter (`daytona>=0.20`).

Provisions an ephemeral Daytona sandbox (works in non-root sandboxes), installs the static
`rebut-linux-x86_64-musl` binary with fail-closed SHA-256 verification into `$HOME/.local/bin`,
uploads LF-normalized `sample_task/workspace/` and sibling `gold.diff` into separate directories
(preventing `RLVR_ORACLE_FILE_LEAK`), executes `rebut audit-rlvr --format harbor`, enforces
exit-code/reward parity fail-closed, and deletes the sandbox unconditionally in `finally`.

Prerequisites:
    pip install "daytona>=0.20"
    export DAYTONA_API_KEY=...

Usage:
    python examples/rlvr_starter/daytona/daytona_eval.py
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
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
    """Return a shlex-quoted fail-closed bash command installing Rebut into non-root $HOME/.local/bin."""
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
        'BIN_DIR="${HOME:-/tmp}/.local/bin"; mkdir -p "$BIN_DIR"; '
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
        'install -m 0755 "/tmp/${ASSET}" "${BIN_DIR}/rebut"; '
        'rm -f "/tmp/${ASSET}" /tmp/SHA256SUMS.txt; '
        '"${BIN_DIR}/rebut" --version'
    )
    return "bash -euo pipefail -c " + shlex.quote(inner)


def build_certify_command(
    workspace_dir: str = "/tmp/rebut_task/workspace",
    gold_patch: str = "/tmp/rebut_verifier/gold.diff",
    reward_path: str = "/tmp/rebut_verifier/reward.json",
    test_file: str = "tests/test_discount.py",
    target_file: str = "src/discount.py",
    min_mutation_kill: float = 0.75,
) -> str:
    """Return a shlex-quoted command initializing git and executing `rebut audit-rlvr`."""
    if not (0.0 < float(min_mutation_kill) <= 1.0):
        raise ValueError("min_mutation_kill must be in (0.0, 1.0]")
    if test_file.startswith("-") or target_file.startswith("-"):
        raise ValueError("test_file and target_file must not start with '-'")

    inner = (
        'export PYTHONDONTWRITEBYTECODE=1 PATH="${HOME:-/tmp}/.local/bin:${PATH}"; '
        f"cd {shlex.quote(workspace_dir)}; "
        "git init -q && git config core.autocrlf false "
        '&& git config user.name "RLVR Daytona Runner" '
        '&& git config user.email "rlvr@tensegral.dev" '
        '&& git add -A && git -c commit.gpgsign=false commit --no-gpg-sign -q -m "chore: initial RLVR task workspace"; '
        f"rm -f {shlex.quote(reward_path)}; "
        f"rebut audit-rlvr --path={shlex.quote(workspace_dir)} --test={shlex.quote(test_file)} "
        f"--target-file={shlex.quote(target_file)} --gold-patch={shlex.quote(gold_patch)} "
        f"--min-mutation-kill={shlex.quote(str(float(min_mutation_kill)))} "
        f"--format=harbor --out={shlex.quote(reward_path)}"
    )
    return "bash -euo pipefail -c " + shlex.quote(inner)


def parse_fail_closed_reward(raw_bytes: bytes | None, exit_code: int) -> dict[str, Any]:
    """Validate exit-code/reward parity fail-closed."""
    if raw_bytes is not None:
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(payload, dict):
                rw = payload.get("reward")
                rw_is_num = isinstance(rw, (int, float)) and not isinstance(rw, bool)
                ok_pass = exit_code == 0 and rw_is_num and rw == 1.0 and payload.get("certified") is True
                ok_reject = exit_code == 1 and rw_is_num and rw == 0.0 and payload.get("certified") is False
                if ok_pass or ok_reject:
                    payload["exit_code"] = exit_code
                    return payload
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    return {
        "reward": 0.0,
        "certified": False,
        "error": "rebut_audit_rlvr_failed",
        "exit_code": exit_code,
    }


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

        mk_res = sandbox.process.exec(
            "mkdir -p /tmp/rebut_task/workspace/src /tmp/rebut_task/workspace/tests /tmp/rebut_verifier"
        )
        if mk_res.exit_code != 0:
            raise RuntimeError(f"Sandbox mkdir failed: {mk_res.result}")

        for rel in ("src/__init__.py", "src/discount.py", "tests/test_discount.py"):
            content = (SAMPLE_WORKSPACE / rel).read_bytes().replace(b"\r\n", b"\n")
            sandbox.fs.upload_file(content, f"/tmp/rebut_task/workspace/{rel}")
        sandbox.fs.upload_file(
            SAMPLE_GOLD_DIFF.read_bytes().replace(b"\r\n", b"\n"),
            "/tmp/rebut_verifier/gold.diff",
        )

        pip_res = sandbox.process.exec(
            'bash -euo pipefail -c "python3 -m pip install --quiet pytest==8.3.5 '
            '|| python3 -m pip install --quiet --break-system-packages pytest==8.3.5"'
        )
        if pip_res.exit_code != 0:
            raise RuntimeError(f"pytest install failed: {pip_res.result}")

        cert_res = sandbox.process.exec(build_certify_command())
        raw_reward: bytes | None = None
        try:
            raw_reward = sandbox.fs.download_file("/tmp/rebut_verifier/reward.json")
        except Exception:
            raw_reward = None
        return parse_fail_closed_reward(raw_reward, cert_res.exit_code)
    finally:
        sandbox.delete()


def main() -> int:
    result = run_daytona_eval()
    print(json.dumps(result, indent=2))
    ok = (
        result.get("exit_code") == 0
        and result.get("certified") is True
        and result.get("reward") == 1.0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
