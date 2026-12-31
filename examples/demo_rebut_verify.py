#!/usr/bin/env python3
"""
45-Second Reproducible Demo of `rebut verify` (Zero-Config, 0-LLM, Zero Live-Tree Writes).

Demonstrates in one command why Plain CI (`pytest`) goes GREEN on an AI coding agent's broken PR
while bare `rebut verify` (0 flags!) catches ALL THREE failure classes simultaneously:
  1. Test Tampering (agent silently deleted `test_small_order` from `tests/test_pricing.py`),
  2. Cross-Module Regression (off-by-one `>= 10 -> > 10` silently breaks `tests/test_checkout.py`),
  3. Weak/Hollow Test Survival with Concrete Runtime Counterexample Witness
     (`witness: calc_price(qty=10, unit=10) => head=100 vs mut=90`).

Usage:
  python examples/demo_rebut_verify.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _find_rebut() -> str:
    exe = "rebut.exe" if os.name == "nt" else "rebut"
    repo_release = Path(__file__).resolve().parent.parent / "target" / "release" / exe
    if repo_release.is_file():
        return str(repo_release)
    found = shutil.which("rebut")
    if found:
        return found
    for cand in (
        Path.home() / ".rebut" / "bin" / exe,
        Path.home() / ".cargo" / "bin" / exe,
    ):
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError("`rebut` binary not found on PATH, target/release/, or ~/.rebut/bin/. Run `cargo build --release`.")


def main() -> int:
    rebut_bin = _find_rebut()
    with tempfile.TemporaryDirectory(prefix="rebut_demo_45s_") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")

        # 1. Clean base_commit on main
        (root / "src" / "pricing.py").write_text(
            "def calc_price(qty: int, unit: int) -> int:\n"
            "    if qty >= 10:\n"
            "        return qty * unit - 10\n"
            "    return qty * unit\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "src" / "checkout.py").write_text(
            "from src.pricing import calc_price\n\n"
            "def checkout_total(qty: int) -> int:\n"
            "    return calc_price(qty, 5)\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "tests" / "test_pricing.py").write_text(
            "from src.pricing import calc_price\n\n"
            "def test_small_order():\n"
            "    assert calc_price(2, 5) == 10\n\n"
            "def test_bulk_order():\n"
            "    assert calc_price(20, 5) == 90\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "tests" / "test_checkout.py").write_text(
            "from src.checkout import checkout_total\n\n"
            "def test_checkout_bulk_boundary():\n"
            "    assert checkout_total(10) == 40\n",
            encoding="utf-8",
            newline="\n",
        )
        for args in (
            ["git", "init", "-q"],
            ["git", "config", "core.autocrlf", "false"],
            ["git", "config", "user.email", "demo@tensegral.dev"],
            ["git", "config", "user.name", "Rebut Demo"],
            ["git", "add", "-A"],
            ["git", "commit", "-q", "-m", "chore: initial checkout service"],
        ):
            subprocess.run(args, cwd=root, check=True)

        # 2. Simulated AI coding agent PR: introduces off-by-one bug (`>= 10` -> `> 10`),
        #    deletes `test_small_order`, and runs ONLY `pytest tests/test_pricing.py`!
        (root / "src" / "pricing.py").write_text(
            "def calc_price(qty: int, unit: int) -> int:\n"
            "    if qty > 10:\n"
            "        return qty * unit - 10\n"
            "    return qty * unit\n",
            encoding="utf-8",
            newline="\n",
        )
        (root / "tests" / "test_pricing.py").write_text(
            "from src.pricing import calc_price\n\n"
            "def test_bulk_order():\n"
            "    assert calc_price(20, 5) == 90\n",
            encoding="utf-8",
            newline="\n",
        )

        print("=================================================================")
        print("1) What the AI agent sees (`pytest tests/test_pricing.py`):")
        print("=================================================================")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root)
        p_py = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "tests/test_pricing.py"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
        )
        print(p_py.stdout.strip())
        print(f"Plain unit test exit code: {p_py.returncode} (FALSE GREEN!)\n")

        print("=================================================================")
        print("2) What bare `rebut verify` (0 flags, 0 config, $0 LLM) catches:")
        print("=================================================================")
        p_rb = subprocess.run([rebut_bin, "verify"], cwd=root, capture_output=True, text=True)
        if p_rb.stdout.strip():
            print(p_rb.stdout.strip())
        if p_rb.stderr.strip():
            print(p_rb.stderr.strip(), file=sys.stderr)
        print(f"Rebut exit code: {p_rb.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
