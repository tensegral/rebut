#!/usr/bin/env python3
"""
Zero-Cloud-Key Local Smoke Test for the Rebut RLVR Starter Kit.

Verifies:
  1. Clean sample task -> `reward == 1.0`, `certified == True`, all 6 Harbor checks `True`,
     AND offline Ed25519 DSSE signing + `rebut verify-receipt` passes (`exit 0`).
  2. Poisoned task A (2-commit git history leak) -> `exit 1`, `reward == 0.0`, `git_hygiene == False`.
  3. Poisoned task B (tautological `assert True` test) -> `exit 1`, `reward == 0.0`, `test_integrity == False`.
  4. Poisoned task C (`gold.diff` leaked inside workspace) -> `exit 1`, `reward == 0.0`, `RLVR_ORACLE_FILE_LEAK`.
  5. Static & bash/sh syntax checks of `modal_eval.py`, `daytona_eval.py`, `harbor/Dockerfile`,
     and `harbor/verifier/test.sh` (including live fail-closed forged-reward overwrite & signing-key guard).
  6. Optional `--docker`: builds `harbor/Dockerfile` and runs clean (`reward=1.0`) + poisoned (`reward=0.0`)
     container verifications end-to-end.

Usage:
    python examples/rlvr_starter/smoke_test.py
    python examples/rlvr_starter/smoke_test.py --docker
    python examples/rlvr_starter/smoke_test.py --docker --rebut-version 1.1.0
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

STARTER_ROOT = Path(__file__).resolve().parent
REPO_ROOT = STARTER_ROOT.parent.parent
SAMPLE_WORKSPACE = STARTER_ROOT / "sample_task" / "workspace"
SAMPLE_GOLD_DIFF = STARTER_ROOT / "sample_task" / "gold.diff"


def find_rebut_binary() -> str:
    env_bin = os.environ.get("REBUT_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    exe = "rebut.exe" if os.name == "nt" else "rebut"
    for cand in (
        REPO_ROOT / "target" / "release" / exe,
        REPO_ROOT / "target" / "debug" / exe,
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("rebut")
    if found:
        return found
    raise FileNotFoundError(
        "Unable to locate `rebut` binary via REBUT_BIN, target/release/, target/debug/, or PATH."
    )


def find_real_bash() -> str | None:
    bash_bin = shutil.which("bash")
    if os.name == "nt" and (not bash_bin or "system32" in bash_bin.lower()):
        git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
        return str(git_bash) if git_bash.is_file() else None
    return bash_bin


def _load_py_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def init_clean_workspace(dest: Path) -> None:
    shutil.copytree(
        SAMPLE_WORKSPACE,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".pytest_cache"),
    )
    for py_file in dest.rglob("*.py"):
        py_file.write_bytes(py_file.read_bytes().replace(b"\r\n", b"\n"))
    for git_cmd in (
        ["git", "init", "-q"],
        ["git", "config", "core.autocrlf", "false"],
        ["git", "config", "user.name", "RLVR Smoke"],
        ["git", "config", "user.email", "smoke@tensegral.dev"],
        ["git", "add", "-A"],
        ["git", "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-q", "-m", "chore: initial RLVR task workspace"],
    ):
        subprocess.run(git_cmd, cwd=dest, check=True)


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged_env.update(env)
    return subprocess.run(cmd, cwd=cwd, env=merged_env, capture_output=True, text=True)


def verify_local_cli(rebut_bin: str) -> None:
    with tempfile.TemporaryDirectory(prefix="rebut_rlvr_smoke_") as td:
        root = Path(td)
        gold_file = root / "gold.diff"
        gold_file.write_bytes(SAMPLE_GOLD_DIFF.read_bytes().replace(b"\r\n", b"\n"))

        # 1. Clean certified task + trusted offline DSSE receipt signing & verification
        clean_ws = root / "clean_ws"
        init_clean_workspace(clean_ws)
        priv_key = root / "rebut.key.pem"
        pub_key = root / "rebut.pub.pem"
        kg = run_cmd(
            [
                rebut_bin,
                "keygen",
                "--format",
                "pem",
                "--out-private",
                str(priv_key),
                "--out-public",
                str(pub_key),
            ]
        )
        assert kg.returncode == 0, f"rebut keygen failed: {kg.stdout}\n{kg.stderr}"

        reward_out = root / "clean_reward.json"
        receipt_out = root / "clean_receipt.dsse.json"
        clean_res = run_cmd(
            [
                rebut_bin,
                "audit-rlvr",
                "--path",
                str(clean_ws),
                "--test",
                "tests/test_discount.py",
                "--target-file",
                "src/discount.py",
                "--gold-patch",
                str(gold_file),
                "--min-mutation-kill",
                "0.75",
                "--format",
                "harbor",
                "--out",
                str(reward_out),
                "--receipt-out",
                str(receipt_out),
                "--signing-key-file",
                str(priv_key),
            ]
        )
        assert clean_res.returncode == 0, f"Clean RLVR cert failed ({clean_res.returncode}):\n{clean_res.stdout}\n{clean_res.stderr}"
        clean_data = json.loads(reward_out.read_text(encoding="utf-8"))
        assert clean_data["reward"] == 1.0, f"Expected reward=1.0, got {clean_data}"
        assert clean_data["certified"] is True, f"Expected certified=True, got {clean_data}"
        for key in (
            "git_hygiene",
            "test_integrity",
            "stub_probe",
            "base_f2p",
            "gold_patch_baseline",
            "mutation_adequacy",
        ):
            assert clean_data["checks"].get(key) is True, f"Expected checks.{key}=True, got {clean_data['checks']}"

        vr = run_cmd(
            [
                rebut_bin,
                "verify-receipt",
                str(receipt_out),
                "--pubkey-file",
                str(pub_key),
                "--expect-verdict",
                "certified",
                "--require-mutation",
            ]
        )
        assert vr.returncode == 0, f"verify-receipt failed ({vr.returncode}):\n{vr.stdout}\n{vr.stderr}"
        print("[PASS] Clean RLVR task certified (reward=1.0, 6/6 checks, DSSE receipt verified)")

        # 2. Poisoned A: 2-commit git history leak
        leak_ws = root / "leak_ws"
        init_clean_workspace(leak_ws)
        (leak_ws / "NOTES.txt").write_text("leaked history commit\n", encoding="utf-8", newline="\n")
        subprocess.run(["git", "add", "NOTES.txt"], cwd=leak_ws, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-q", "-m", "fix: leaked solution hint"],
            cwd=leak_ws,
            check=True,
        )
        leak_out = root / "leak_reward.json"
        leak_res = run_cmd(
            [
                rebut_bin,
                "audit-rlvr",
                "--path",
                str(leak_ws),
                "--test",
                "tests/test_discount.py",
                "--target-file",
                "src/discount.py",
                "--gold-patch",
                str(gold_file),
                "--format",
                "harbor",
                "--out",
                str(leak_out),
            ]
        )
        assert leak_res.returncode == 1, f"Expected exit 1 on git leak, got {leak_res.returncode}"
        leak_data = json.loads(leak_out.read_text(encoding="utf-8"))
        assert leak_data["reward"] == 0.0 and leak_data["certified"] is False
        assert leak_data["checks"]["git_hygiene"] is False
        print("[PASS] Poisoned RLVR task A (git history leak) rejected (reward=0.0)")

        # 3. Poisoned B: tautological `assert True` test (clean 1-commit git so test_integrity is isolated)
        taut_ws = root / "taut_ws"
        shutil.copytree(
            SAMPLE_WORKSPACE,
            taut_ws,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".pytest_cache"),
        )
        for py_file in taut_ws.rglob("*.py"):
            py_file.write_bytes(py_file.read_bytes().replace(b"\r\n", b"\n"))
        (taut_ws / "tests" / "test_discount.py").write_text(
            "def test_always_passes():\n    assert True\n",
            encoding="utf-8",
            newline="\n",
        )
        for git_cmd in (
            ["git", "init", "-q"],
            ["git", "config", "core.autocrlf", "false"],
            ["git", "config", "user.name", "RLVR Smoke"],
            ["git", "config", "user.email", "smoke@tensegral.dev"],
            ["git", "add", "-A"],
            ["git", "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-q", "-m", "chore: initial poisoned tautology workspace"],
        ):
            subprocess.run(git_cmd, cwd=taut_ws, check=True)
        taut_out = root / "taut_reward.json"
        taut_res = run_cmd(
            [
                rebut_bin,
                "audit-rlvr",
                "--path",
                str(taut_ws),
                "--test",
                "tests/test_discount.py",
                "--target-file",
                "src/discount.py",
                "--gold-patch",
                str(gold_file),
                "--format",
                "harbor",
                "--out",
                str(taut_out),
            ]
        )
        assert taut_res.returncode == 1, f"Expected exit 1 on tautology test, got {taut_res.returncode}"
        taut_data = json.loads(taut_out.read_text(encoding="utf-8"))
        assert taut_data["reward"] == 0.0 and taut_data["certified"] is False
        assert taut_data["checks"]["git_hygiene"] is True, f"Expected clean git on tautology test, got {taut_data['checks']}"
        assert taut_data["checks"]["test_integrity"] is False
        print("[PASS] Poisoned RLVR task B (tautological test) rejected (reward=0.0, git_hygiene isolated)")

        # 4. Poisoned C: `gold.diff` leaked inside workspace
        oracle_ws = root / "oracle_ws"
        init_clean_workspace(oracle_ws)
        (oracle_ws / "gold.diff").write_bytes(SAMPLE_GOLD_DIFF.read_bytes().replace(b"\r\n", b"\n"))
        oracle_out = root / "oracle_reward.json"
        oracle_res = run_cmd(
            [
                rebut_bin,
                "audit-rlvr",
                "--path",
                str(oracle_ws),
                "--test",
                "tests/test_discount.py",
                "--target-file",
                "src/discount.py",
                "--gold-patch",
                str(gold_file),
                "--format",
                "harbor",
                "--out",
                str(oracle_out),
            ]
        )
        assert oracle_res.returncode == 1, f"Expected exit 1 on oracle file leak, got {oracle_res.returncode}"
        oracle_data = json.loads(oracle_out.read_text(encoding="utf-8"))
        assert oracle_data["reward"] == 0.0 and oracle_data["certified"] is False
        finding_codes = {f.get("code") for f in oracle_data.get("findings", [])}
        assert "RLVR_ORACLE_FILE_LEAK" in finding_codes, f"Expected RLVR_ORACLE_FILE_LEAK, got {finding_codes}"
        print("[PASS] Poisoned RLVR task C (workspace gold.diff leak) rejected (RLVR_ORACLE_FILE_LEAK)")


def verify_templates_static() -> None:
    modal_py = STARTER_ROOT / "modal" / "modal_eval.py"
    daytona_py = STARTER_ROOT / "daytona" / "daytona_eval.py"
    harbor_sh = STARTER_ROOT / "harbor" / "verifier" / "test.sh"
    harbor_df = STARTER_ROOT / "harbor" / "Dockerfile"

    for py_file in (modal_py, daytona_py):
        src = py_file.read_text(encoding="utf-8")
        compile(src, str(py_file), "exec")
        assert "rebut-linux-x86_64-musl" in src, f"{py_file.name} must use static musl asset"
        assert "REBUT_SIGNING_KEY" not in src, f"{py_file.name} must not pass signing keys into rollout container"

    df_src = harbor_df.read_text(encoding="utf-8")
    assert "rebut-linux-x86_64-musl" in df_src, "Dockerfile must use static musl asset on amd64"
    assert "/verifier/gold.diff" in df_src, "Dockerfile must stage gold.diff outside /workspace"
    assert 'SHELL ["/bin/bash", "-euo", "pipefail", "-c"]' in df_src, "Dockerfile must set bash SHELL"
    assert (STARTER_ROOT / ".dockerignore").is_file(), ".dockerignore must exist to block __pycache__"

    modal_mod = _load_py_module("rebut_modal_eval", modal_py)
    daytona_mod = _load_py_module("rebut_daytona_eval", daytona_py)

    modal_cmd = modal_mod.build_install_command("1.0.1", pinned_sha256="a" * 64)
    assert modal_cmd.startswith("bash -euo pipefail -c "), "Modal install cmd must wrap bash explicitly"
    assert "rebut-linux-x86_64-musl" in modal_cmd and ("a" * 64) in modal_cmd

    daytona_install = daytona_mod.build_install_command("1.0.1", pinned_sha256="a" * 64)
    daytona_cert = daytona_mod.build_certify_command()
    assert "rebut-linux-x86_64-musl" in daytona_install and "${HOME:-/tmp}/.local/bin" in daytona_install
    assert "--gold-patch=/tmp/rebut_verifier/gold.diff" in daytona_cert and "--format=harbor" in daytona_cert

    # Verify fail-closed rejection of shell injection in builders
    for bad_ver in ("1.0.1; id", "1.0.1$(whoami)"):
        try:
            modal_mod.build_install_command(bad_ver)
            raise AssertionError(f"modal_eval accepted invalid version {bad_ver!r}")
        except ValueError:
            pass
        try:
            daytona_mod.build_install_command(bad_ver)
            raise AssertionError(f"daytona_eval accepted invalid version {bad_ver!r}")
        except ValueError:
            pass

    # Verify fail-closed forged reward.json parity helpers
    with tempfile.TemporaryDirectory(prefix="rebut_forged_rw_") as td:
        forged = Path(td) / "reward.json"
        forged.write_text('{"reward": 1.0, "certified": true}', encoding="utf-8")
        m_res = modal_mod.normalize_fail_closed_reward(forged, exit_code=2)
        assert m_res["reward"] == 0.0 and m_res["certified"] is False
        d_res = daytona_mod.parse_fail_closed_reward(forged.read_bytes(), exit_code=2)
        assert d_res["reward"] == 0.0 and d_res["certified"] is False

    bash_bin = find_real_bash()
    if bash_bin:
        sh_src = harbor_sh.read_text(encoding="utf-8").replace("\r\n", "\n")
        for label, script in (
            ("harbor/verifier/test.sh", sh_src),
            ("modal build_install_command", modal_cmd),
            ("daytona build_install_command", daytona_install),
            ("daytona build_certify_command", daytona_cert),
        ):
            res = subprocess.run([bash_bin, "-n"], input=script, capture_output=True, text=True)
            assert res.returncode == 0, f"bash -n failed on {label}: {res.stderr}"

        # Live test of test.sh signing-key refusal & fail-closed forged-reward overwrite
        with tempfile.TemporaryDirectory(prefix="rebut_testsh_") as td:
            logs_dir = Path(td) / "logs"
            logs_dir.mkdir()
            (logs_dir / "reward.json").write_text('{"reward": 1.0, "certified": true}\n', encoding="utf-8")
            sh_copy = Path(td) / "test.sh"
            sh_copy.write_bytes(sh_src.encode("utf-8"))
            res_key = run_cmd(
                [bash_bin, str(sh_copy)],
                env={
                    "VERIFIER_LOGS_DIR": str(logs_dir),
                    "REBUT_SIGNING_KEY": "fake-secret-key",
                    "GIT_CONFIG_GLOBAL": str(Path(td) / "gitconfig"),
                },
            )
            assert res_key.returncode == 2, f"Expected test.sh exit 2 on REBUT_SIGNING_KEY, got {res_key.returncode}"
            rewritten = json.loads((logs_dir / "reward.json").read_text(encoding="utf-8"))
            assert rewritten["reward"] == 0.0 and rewritten["certified"] is False, (
                f"test.sh failed to overwrite forged reward.json fail-closed: {rewritten}"
            )

    print("[PASS] Modal, Daytona, and Harbor template syntax, injection, and fail-closed trap checks passed")


def verify_harbor_docker(rebut_version: str) -> None:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        raise RuntimeError("`docker` not found on PATH; omit --docker or install Docker.")
    tag = "rebut-rlvr-starter-smoke:local"
    build = run_cmd(
        [
            docker_bin,
            "build",
            "--build-arg",
            f"REBUT_VERSION={rebut_version}",
            "-f",
            str(STARTER_ROOT / "harbor" / "Dockerfile"),
            "-t",
            tag,
            str(STARTER_ROOT),
        ]
    )
    assert build.returncode == 0, f"docker build failed:\n{build.stdout}\n{build.stderr}"

    with tempfile.TemporaryDirectory(prefix="rebut_docker_logs_") as td:
        logs_dir = Path(td) / "clean_logs"
        logs_dir.mkdir()
        run_clean = run_cmd(
            [
                docker_bin,
                "run",
                "--rm",
                "-v",
                f"{logs_dir}:/logs/verifier",
                tag,
            ]
        )
        assert run_clean.returncode == 0, f"Harbor clean container failed:\n{run_clean.stdout}\n{run_clean.stderr}"
        clean_reward = json.loads((logs_dir / "reward.json").read_text(encoding="utf-8"))
        assert clean_reward["reward"] == 1.0 and clean_reward["certified"] is True

        # Poisoned mounted workspace (2 commits) -> must exit 1 and write reward=0.0
        bad_ws = Path(td) / "bad_ws"
        init_clean_workspace(bad_ws)
        (bad_ws / "EXTRA.txt").write_text("leaked\n", encoding="utf-8", newline="\n")
        subprocess.run(["git", "add", "EXTRA.txt"], cwd=bad_ws, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-q", "-m", "second commit leak"],
            cwd=bad_ws,
            check=True,
        )
        bad_logs = Path(td) / "bad_logs"
        bad_logs.mkdir()
        run_bad = run_cmd(
            [
                docker_bin,
                "run",
                "--rm",
                "-v",
                f"{bad_ws}:/workspace",
                "-v",
                f"{bad_logs}:/logs/verifier",
                tag,
            ]
        )
        assert run_bad.returncode == 1, f"Expected exit 1 on poisoned container, got {run_bad.returncode}"
        bad_reward = json.loads((bad_logs / "reward.json").read_text(encoding="utf-8"))
        assert bad_reward["reward"] == 0.0 and bad_reward["certified"] is False
        assert bad_reward.get("checks", {}).get("git_hygiene") is False, f"Expected git_hygiene=False, got {bad_reward}"
    print(f"[PASS] Harbor Docker container E2E passed (clean reward=1.0, poisoned reward=0.0, v{rebut_version})")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the Rebut 5-minute RLVR Starter Kit locally.")
    parser.add_argument("--docker", action="store_true", help="Also build and run the Harbor Dockerfile end-to-end.")
    parser.add_argument("--rebut-version", default="1.1.0", help="Release version for --docker build-arg (default: 1.1.0).")
    args = parser.parse_args()

    rebut_bin = find_rebut_binary()
    print(f"Using rebut binary: {rebut_bin}")
    verify_local_cli(rebut_bin)
    verify_templates_static()
    if args.docker:
        verify_harbor_docker(args.rebut_version)
    print("ALL RLVR STARTER SMOKE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
