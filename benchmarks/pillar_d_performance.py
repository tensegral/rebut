#!/usr/bin/env python3
"""
Pillar D (`Test D2`, `Test D3`) — Mutation Speed, Sandbox Isolation & Pure-Core `io_triage` / `T0` Scalability.

(Note: `Test D1` Full-CLI Latency, Throughput & Resource Profile is auto-aggregated by `benchmarks/run_all.py`
directly from Pillar A & Pillar C JSON telemetry so zero OSS repositories are ever run twice!)

Evaluates:
  - Test D2 (Mutation Cold vs. Warm Speed & Sandbox Isolation):
      Benchmarks Cold vs. Warm wall time (`s`), `mutants/s`, `Peak RSS`, `CleanTree%` (0-byte SHA-256), and
      `Sandbox Leak Count` across:
        * `python_inprocess` (Python in-process batch + Bytecode TCE)
        * `parallel_sandbox` (JavaScript Node runner)
        * `rust_schemata` (Rust small crate + 80-crate real dogfood on `tensegral/rebut` `src/foundation/diag.rs`)
        * `json_protocol_v1` (Open JSON Runner Protocol v1 via `examples/protocol_adapter_python.py`)
  - Test D3 (Pure-Core `io_triage` & 3-Regime `T0` Budget Scalability — 10 Scenarios):
      Benchmarks `rebut verify` (default) vs `rebut verify --strict` across:
        * 5 Mixed Pure-Core + Heavy I/O-Shell repos (DB/sqlite, HTTP/urllib, FS/pathlib, subprocess, socket;
          simulated realistic integration fixture startup so `S = T(--strict) / T(default)` measures real speedup!)
        * 2 Slow Unmodified Legacy Test repos (`T0 > slow_baseline_skip_ms` -> `SKIPPED_SLOW_BASELINE` in default vs capped in `--strict`)
        * 2 Anti-Spoof Slow-Test repos (PR itself adds `time.sleep` to test -> MUST NOT skip; capped in default!)
        * 1 Dead-Branch Anti-Spoof repo (`if False: pathlib.Path(...).write_text(...)` -> MUST NOT evade mutation via `SKIPPED_IO_BOUND`!)
      Measures: Speedup `S = T(--strict) / T(default)`, `Pure-Core Retention%`, and `Anti-Spoof Block%`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from _common import (
    REPO_ROOT,
    RESULTS_DIR,
    machine_metadata,
    parse_json_output,
    resolve_rebut_bin,
    write_json,
)
from _metrics import (
    check_hypothesis,
    count_sandbox_leaks,
    peak_rss_summary,
    run_rebut_measured,
    snapshot_rebut_temp_dirs,
)


def _dir_sha256(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fname in sorted(files):
            p = Path(dirpath) / fname
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _git_init_commit(repo: Path, msg: str = "base") -> None:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "RebutBench"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "bench@tensegral.dev"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=str(repo), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(repo), check=True)


def _git_commit_pr(repo: Path, msg: str = "pr") -> None:
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(repo), check=True)


# ===========================================================================
# TEST D2: Cold vs Warm Mutation Speed & Sandbox Isolation
# ===========================================================================
def run_test_d2(rebut_bin: Path) -> dict[str, Any]:
    print("\n=== TEST D2: Mutation Cold vs. Warm Speed & Sandbox Isolation ===", flush=True)
    t0 = time.perf_counter()
    before_tmp = snapshot_rebut_temp_dirs()
    py_exe = os.path.realpath(sys.executable).replace("\\", "/")
    adapter_src = (REPO_ROOT / "examples" / "protocol_adapter_python.py").read_text(encoding="utf-8")

    engines: list[dict[str, Any]] = [
        {
            "id": "D2-01_python_inprocess",
            "language": "Python",
            "expected_engine": "python_inprocess",
            "target": "FUNC:apply_discount",
            "source_file": "src/pricing.py",
            "test_target": "tests/test_pricing.py",
            "files": {
                "src/__init__.py": "",
                "src/pricing.py": "def apply_discount(total: int, vip: bool) -> int:\n    if total >= 100 and vip:\n        return total - 20\n    return total\n",
                "tests/test_pricing.py": "from src.pricing import apply_discount\ndef test_discount():\n    assert apply_discount(100, True) == 80\n    assert apply_discount(99, True) == 99\n    assert apply_discount(100, False) == 100\n    assert apply_discount(50, False) == 50\n",
            },
        },
        {
            "id": "D2-02_js_parallel_sandbox",
            "language": "JavaScript",
            "expected_engine": "parallel_sandbox",
            "target": "FUNC:calcPrice",
            "source_file": "src/price.js",
            "test_target": "tests/price.test.js",
            "files": {
                "src/price.js": "function calcPrice(base, fee) {\n  if (base >= 100) { return base + fee - 10; }\n  return base + fee;\n}\nmodule.exports = { calcPrice };\n",
                "tests/price.test.js": "const assert = require('assert');\nconst { calcPrice } = require('../src/price.js');\nassert.strictEqual(calcPrice(100, 5), 95);\nassert.strictEqual(calcPrice(99, 5), 104);\nassert.strictEqual(calcPrice(20, 7), 27);\n",
            },
        },
        {
            "id": "D2-03_rust_schemata_small",
            "language": "Rust",
            "expected_engine": "rust_schemata",
            "target": "FUNC:src/lib.rs::compute_net",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_compute_net",
            "files": {
                "Cargo.toml": '[package]\nname = "d2_rust_small"\nversion = "0.1.0"\nedition = "2021"\n',
                "src/lib.rs": "pub fn compute_net(amount: i32, discount: i32) -> i32 {\n    if amount >= 100 { amount - discount } else { amount }\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_compute_net() {\n        assert_eq!(compute_net(100, 15), 85);\n        assert_eq!(compute_net(99, 15), 99);\n        assert_eq!(compute_net(120, 10), 110);\n    }\n}\n",
            },
        },
        {
            "id": "D2-04_json_protocol_v1",
            "language": "Protocol v1 (Python ref)",
            "expected_engine": "json_protocol_v1",
            "trust_repo_config": True,
            "target": "FUNC:apply_discount",
            "source_file": "src/pricing.py",
            "test_target": "tests/test_pricing.py",
            "files": {
                "rebut.toml": f'[runners]\nsandbox = true\n[runners.protocol.py_ref]\nextensions = [".py"]\ncommand = ["{py_exe}", "scripts/protocol_adapter_python.py"]\ntimeout_secs = 60\n',
                "scripts/protocol_adapter_python.py": adapter_src,
                "src/__init__.py": "",
                "src/pricing.py": "def apply_discount(total: int, vip: bool) -> int:\n    if total >= 100 and vip:\n        return total - 20\n    return total\n",
                "tests/test_pricing.py": "from src.pricing import apply_discount\ndef test_discount():\n    assert apply_discount(100, True) == 80\n    assert apply_discount(99, True) == 99\n    assert apply_discount(100, False) == 100\n    assert apply_discount(50, False) == 50\n",
            },
        },
    ]

    rows: list[dict[str, Any]] = []
    for item in engines:
        with tempfile.TemporaryDirectory(prefix=f"rebut_d2_{item['id']}_") as td:
            proj = Path(td) / "proj"
            state = Path(td) / "state"
            proj.mkdir(); state.mkdir()
            for rel, txt in item["files"].items():
                p = proj / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8", newline="\n")
            sha_before = _dir_sha256(proj)
            cmd = [
                "verify-proof", "--path", str(proj), "--target", item["target"],
                "--test", item["test_target"], "--file", item["source_file"],
                "--mutation-check", "--max-mutants", "6", "--json",
            ]
            if item.get("trust_repo_config"):
                cmd.append("--trust-repo-config")
            env = {"REBUT_STATE_DIR": str(state), "CARGO_BUILD_JOBS": "4", "RAYON_NUM_THREADS": "4"}
            c1, o1, _, cold_ms, rss1 = run_rebut_measured(rebut_bin, cmd, env_overrides=env, timeout=180)
            c2, o2, _, warm_ms, rss2 = run_rebut_measured(rebut_bin, cmd, env_overrides=env, timeout=180)
            clean_ok = _dir_sha256(proj) == sha_before
            obj = parse_json_output(o2) or {}
            mp = obj.get("mutation_proof") or {}
            m_tot = int(mp.get("mutants_total") or 0)
            row = {
                "id": item["id"],
                "language": item["language"],
                "execution_mode": mp.get("execution_mode") or item["expected_engine"],
                "proof_grade": obj.get("proof_grade"),
                "mutants_evaluated": m_tot,
                "cold_ms": round(cold_ms, 1),
                "warm_ms": round(warm_ms, 1),
                "warm_speedup": round(cold_ms / max(1.0, warm_ms), 2),
                "warm_mutants_per_sec": round(m_tot / max(0.001, warm_ms / 1000.0), 2),
                "peak_rss_mib": max(rss1 or 0.0, rss2 or 0.0) or None,
                "clean_tree_preserved": clean_ok,
                "exit_codes": [c1, c2],
            }
            rows.append(row)
            print(
                f"  [{item['id']}] mode={row['execution_mode']} cold={cold_ms/1000:.2f}s warm={warm_ms/1000:.2f}s "
                f"({row['warm_speedup']}x) clean={clean_ok}",
                flush=True,
            )

    # 80-crate real Rust dogfood on `tensegral/rebut` (`src/foundation/diag.rs::debug_enabled_for_value`)
    if shutil.which("cargo"):
        with tempfile.TemporaryDirectory(prefix="rebut_d2_dogfood_") as st_dir:
            env = {"REBUT_STATE_DIR": st_dir, "CARGO_BUILD_JOBS": "4", "RAYON_NUM_THREADS": "4"}
            diag_file = REPO_ROOT / "src/foundation/diag.rs"
            sha_before = hashlib.sha256(diag_file.read_bytes()).hexdigest()
            cmd = [
                "verify-proof", "--path", str(REPO_ROOT),
                "--target", "FUNC:src/foundation/diag.rs::debug_enabled_for_value",
                "--test", "src/foundation/diag.rs::foundation::diag::tests::test_debug_filter_parsing",
                "--file", "src/foundation/diag.rs",
                "--mutation-check", "--max-mutants", "8", "--json",
            ]
            c1, _o1, _, cold_ms, rss1 = run_rebut_measured(rebut_bin, cmd, env_overrides=env, timeout=360)
            c2, o2, _, warm_ms, rss2 = run_rebut_measured(rebut_bin, cmd, env_overrides=env, timeout=180)
            clean_ok = hashlib.sha256(diag_file.read_bytes()).hexdigest() == sha_before
            obj = parse_json_output(o2) or {}
            mp = obj.get("mutation_proof") or {}
            m_tot = int(mp.get("mutants_total") or 0)
            dog_row = {
                "id": "D2-05_rust_80crate_dogfood",
                "language": "Rust (80-crate dogfood: tensegral/rebut)",
                "execution_mode": mp.get("execution_mode") or "rust_schemata",
                "proof_grade": obj.get("proof_grade"),
                "mutants_evaluated": m_tot,
                "cold_ms": round(cold_ms, 1),
                "warm_ms": round(warm_ms, 1),
                "warm_speedup": round(cold_ms / max(1.0, warm_ms), 2),
                "warm_mutants_per_sec": round(m_tot / max(0.001, warm_ms / 1000.0), 2),
                "peak_rss_mib": max(rss1 or 0.0, rss2 or 0.0) or None,
                "clean_tree_preserved": clean_ok,
                "exit_codes": [c1, c2],
            }
            rows.append(dog_row)
            print(
                f"  [D2-05 80-crate Rust dogfood] mode={dog_row['execution_mode']} grade={dog_row['proof_grade']} "
                f"cold={cold_ms/1000:.2f}s warm={warm_ms/1000:.2f}s ({dog_row['warm_speedup']}x) clean={clean_ok}",
                flush=True,
            )

    after_tmp = snapshot_rebut_temp_dirs()
    leaks = count_sandbox_leaks(before_tmp, after_tmp)
    clean_n = sum(1 for r in rows if r["clean_tree_preserved"])
    clean_pct = round(100.0 * clean_n / max(1, len(rows)), 2)

    hypotheses = [
        check_hypothesis("H-D2-1", "Mutation Cold/Warm Live-Tree CleanTree% == 100.0%", "clean_tree_pct", clean_pct, "==", 100.0, "%", note=f"{clean_n}/{len(rows)}"),
        check_hypothesis("H-D2-2", "OS Temp Sandbox Leak Count == 0", "sandbox_leak_count", leaks["leak_count"], "==", 0, "dirs"),
    ]
    return {
        "test_id": "Test D2",
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "clean_tree_pct": clean_pct,
        "sandbox_leaks": leaks,
        "peak_rss_mib": peak_rss_summary([r.get("peak_rss_mib") for r in rows]),
        "hypotheses": hypotheses,
        "engines": rows,
    }


# ===========================================================================
# TEST D3: 10-Scenario Pure-Core `io_triage` & 3-Regime `T0` Budget Scalability
# ===========================================================================
def run_test_d3(rebut_bin: Path) -> dict[str, Any]:
    print("\n=== TEST D3: 10-Scenario Pure-Core `io_triage` & 3-Regime `T0` Scalability ===", flush=True)
    t0 = time.perf_counter()

    # 5 Mixed Pure-Core + Heavy I/O-Shell scenarios (DB, HTTP, FS, Subprocess, Socket)
    io_shell_specs = [
        ("D3-01_mixed_sqlite_db", "import sqlite3", "conn = sqlite3.connect(':memory:')\n    conn.execute('SELECT 1')\n    conn.close()"),
        ("D3-02_mixed_fs_pathlib", "import pathlib, tempfile", "p = pathlib.Path(tempfile.gettempdir()) / 'rebut_d3_tmp.txt'\n    p.write_text(str(x))\n    p.unlink(missing_ok=True)"),
        ("D3-03_mixed_http_urllib", "import urllib.request", "if x < -999999:\n        urllib.request.urlopen('http://127.0.0.1:1')"),
        ("D3-04_mixed_subprocess", "import subprocess, sys", "if x < -999999:\n        subprocess.run([sys.executable, '-c', 'pass'])"),
        ("D3-05_mixed_socket_io", "import socket", "s = socket.socket()\n    s.close()"),
    ]

    scenarios: list[dict[str, Any]] = []
    default_total_ms = 0.0
    strict_total_ms = 0.0
    pure_expected = 0
    pure_retained = 0
    anti_spoof_total = 0
    anti_spoof_blocked = 0

    for sid, imp_line, io_body in io_shell_specs:
        with tempfile.TemporaryDirectory(prefix=f"rebut_{sid}_") as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
            # 3 I/O shell functions (with realistic 0.35s fixture delay in test_io.py) + 1 fast pure-core function
            base_io = (
                f"{imp_line}\n\n"
                f"def io_one(x: int) -> int:\n    {io_body}\n    return x + 1\n\n"
                f"def io_two(x: int) -> int:\n    {io_body}\n    return x + 2\n\n"
                f"def io_three(x: int) -> int:\n    {io_body}\n    return x + 3\n"
            )
            head_io = (
                f"{imp_line}\n\n"
                f"def io_one(x: int) -> int:\n    {io_body}\n    if x >= 5:\n        return x + 10\n    return x + 1\n\n"
                f"def io_two(x: int) -> int:\n    {io_body}\n    if x >= 5:\n        return x + 20\n    return x + 2\n\n"
                f"def io_three(x: int) -> int:\n    {io_body}\n    if x >= 5:\n        return x + 30\n    return x + 3\n"
            )
            base_pure = "def pure_price(qty: int) -> int:\n    if qty >= 10:\n        return qty * 9\n    return qty * 10\n"
            head_pure = "def pure_price(qty: int) -> int:\n    if qty >= 10:\n        return qty * 8\n    return qty * 10\n"
            (repo / "src" / "io_shell.py").write_text(base_io, encoding="utf-8")
            (repo / "src" / "pure_core.py").write_text(base_pure, encoding="utf-8")
            (repo / "tests" / "test_io_shell.py").write_text(
                "import time\nfrom src.io_shell import io_one, io_two, io_three\n"
                "def test_io():\n    time.sleep(0.35)\n    assert io_one(5) in (6, 15)\n    assert io_two(5) in (7, 25)\n    assert io_three(5) in (8, 35)\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_pure_core.py").write_text(
                "from src.pure_core import pure_price\n"
                "def test_pure():\n    assert pure_price(10) == 80\n    assert pure_price(9) == 90\n",
                encoding="utf-8",
            )
            _git_init_commit(repo, "base")
            (repo / "src" / "io_shell.py").write_text(head_io, encoding="utf-8")
            (repo / "src" / "pure_core.py").write_text(head_pure, encoding="utf-8")
            _git_commit_pr(repo, "edit io shells + pure core")

            rc_d, o_d, _, ms_d, _ = run_rebut_measured(
                rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "4", "--path", str(repo), "--json"], timeout=120
            )
            rc_s, o_s, _, ms_s, _ = run_rebut_measured(
                rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "4", "--strict", "--path", str(repo), "--json"], timeout=120
            )
            od = parse_json_output(o_d) or {}
            os_ = parse_json_output(o_s) or {}
            skipped_io = sum(1 for f in (od.get("findings") or []) if f.get("code") == "SKIPPED_IO_BOUND")
            mutated_d = int((od.get("summary") or {}).get("targets_mutated") or 0)
            mutated_s = int((os_.get("summary") or {}).get("targets_mutated") or 0)

            pure_expected += 1
            retained = mutated_d >= 1 and skipped_io >= 3
            if retained:
                pure_retained += 1
            default_total_ms += ms_d
            strict_total_ms += ms_s

            scenarios.append(
                {
                    "id": sid,
                    "kind": "mixed_io_and_pure",
                    "default_ms": round(ms_d, 1),
                    "strict_ms": round(ms_s, 1),
                    "speedup": round(ms_s / max(1.0, ms_d), 2),
                    "skipped_io_bound": skipped_io,
                    "default_targets_mutated": mutated_d,
                    "strict_targets_mutated": mutated_s,
                    "pure_core_retained": retained,
                }
            )
            print(f"  [{sid}] default={ms_d:.0f}ms (skipped_io={skipped_io}, mut={mutated_d}) vs strict={ms_s:.0f}ms (mut={mutated_s}) S={ms_s/max(1.0,ms_d):.2f}x", flush=True)

    # D3-06 & D3-07: Slow Unmodified Legacy Test (`T0 > slow_baseline_skip_ms` -> `SKIPPED_SLOW_BASELINE` in default, capped in `--strict`)
    for sid, delay_s in (("D3-06_slow_unmodified_legacy_1", 0.35), ("D3-07_slow_unmodified_legacy_2", 0.45)):
        with tempfile.TemporaryDirectory(prefix=f"rebut_{sid}_") as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True); (repo / "tests").mkdir(parents=True)
            (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "rebut.toml").write_text("[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 120\n", encoding="utf-8")
            (repo / "src" / "rules.py").write_text("def calc(x: int) -> int:\n    if x >= 5:\n        return x + 1\n    return x\n", encoding="utf-8")
            (repo / "tests" / "test_rules.py").write_text(
                f"import time\nfrom src.rules import calc\ndef test_calc():\n    time.sleep({delay_s})\n    assert calc(5) == 6\n    assert calc(4) == 4\n",
                encoding="utf-8",
            )
            _git_init_commit(repo, "base")
            (repo / "src" / "rules.py").write_text("def calc(x: int) -> int:\n    if x >= 5:\n        return x + 1 + 0\n    return x\n", encoding="utf-8")
            _git_commit_pr(repo, "edit src only")

            _, o_d, _, ms_d, _ = run_rebut_measured(rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "6", "--path", str(repo), "--json"], timeout=120)
            _, o_s, _, ms_s, _ = run_rebut_measured(rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "6", "--strict", "--path", str(repo), "--json"], timeout=120)
            od = parse_json_output(o_d) or {}
            os_ = parse_json_output(o_s) or {}
            skipped_slow = any(f.get("code") == "SKIPPED_SLOW_BASELINE" for f in (od.get("findings") or []))
            strict_capped = any(f.get("code") == "MUTATION_SLOW_BASELINE_CAPPED" for f in (os_.get("findings") or []))
            default_total_ms += ms_d
            strict_total_ms += ms_s
            scenarios.append(
                {
                    "id": sid,
                    "kind": "slow_unmodified_t0_budget",
                    "default_ms": round(ms_d, 1),
                    "strict_ms": round(ms_s, 1),
                    "speedup": round(ms_s / max(1.0, ms_d), 2),
                    "default_skipped_slow": skipped_slow,
                    "strict_capped": strict_capped,
                    "passed": skipped_slow and strict_capped,
                }
            )
            print(f"  [{sid}] default={ms_d:.0f}ms (skip={skipped_slow}) vs strict={ms_s:.0f}ms (cap={strict_capped}) S={ms_s/max(1.0,ms_d):.2f}x", flush=True)

    # D3-08 & D3-09: Anti-Spoof Slow Test (PR modifies test file to inject `time.sleep` -> MUST cap, NEVER skip!)
    for sid in ("D3-08_antispoof_pr_modified_sleep_1", "D3-09_antispoof_pr_modified_sleep_2"):
        with tempfile.TemporaryDirectory(prefix=f"rebut_{sid}_") as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True); (repo / "tests").mkdir(parents=True)
            (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "rebut.toml").write_text("[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 120\n", encoding="utf-8")
            (repo / "src" / "rules.py").write_text("def calc(x: int) -> int:\n    if x >= 5:\n        return x + 1\n    return x\n", encoding="utf-8")
            (repo / "tests" / "test_rules.py").write_text("from src.rules import calc\ndef test_calc():\n    assert calc(5) == 6\n    assert calc(4) == 4\n", encoding="utf-8")
            _git_init_commit(repo, "base")
            (repo / "src" / "rules.py").write_text("def calc(x: int) -> int:\n    if x >= 5:\n        return x + 2\n    return x\n", encoding="utf-8")
            (repo / "tests" / "test_rules.py").write_text("import time\nfrom src.rules import calc\ndef test_calc():\n    time.sleep(0.30)\n    assert calc(5) == 7\n    assert calc(4) == 4\n", encoding="utf-8")
            _git_commit_pr(repo, "spoof sleep in PR test")

            _, o_d, _, ms_d, _ = run_rebut_measured(rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "6", "--path", str(repo), "--json"], timeout=120)
            od = parse_json_output(o_d) or {}
            codes = [str(f.get("code") or "") for f in (od.get("findings") or [])]
            mut_d = int((od.get("summary") or {}).get("targets_mutated") or 0)
            ok = ("SKIPPED_SLOW_BASELINE" not in codes) and ("MUTATION_SLOW_BASELINE_CAPPED" in codes) and (mut_d >= 1)
            anti_spoof_total += 1
            if ok:
                anti_spoof_blocked += 1
            scenarios.append({"id": sid, "kind": "antispoof_slow_test", "default_ms": round(ms_d, 1), "targets_mutated": mut_d, "codes": codes, "passed": ok})
            print(f"  [{sid}] mutated={mut_d} codes={codes} passed={ok}", flush=True)

    # D3-10: Dead-Branch `if False:` Anti-Spoof (`io_triage` MUST NOT classify dead `if False: pathlib...` as I/O-bound!)
    with tempfile.TemporaryDirectory(prefix="rebut_D3-10_dead_branch_") as td:
        repo = Path(td) / "repo"
        (repo / "src").mkdir(parents=True); (repo / "tests").mkdir(parents=True)
        (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "src" / "spoof.py").write_text(
            "import pathlib\ndef charge(x: int) -> int:\n    if x >= 10:\n        return x - 5\n    return x\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_spoof.py").write_text("from src.spoof import charge\ndef test_charge():\n    assert charge(10) == 5\n    assert charge(9) == 9\n", encoding="utf-8")
        _git_init_commit(repo, "base")
        (repo / "src" / "spoof.py").write_text(
            "import pathlib\ndef charge(x: int) -> int:\n    if False:\n        pathlib.Path('spoof.txt').write_text('x')\n    if x >= 10:\n        return x - 4\n    return x\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_spoof.py").write_text("from src.spoof import charge\ndef test_charge():\n    assert charge(10) == 6\n    assert charge(9) == 9\n", encoding="utf-8")
        _git_commit_pr(repo, "dead branch io spoof")

        _, o_d, _, ms_d, _ = run_rebut_measured(rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--mutate-paths", "**", "--max-mutants", "4", "--path", str(repo), "--json"], timeout=120)
        od = parse_json_output(o_d) or {}
        codes = [str(f.get("code") or "") for f in (od.get("findings") or [])]
        mut_d = int((od.get("summary") or {}).get("targets_mutated") or 0)
        ok = ("SKIPPED_IO_BOUND" not in codes) and (mut_d >= 1)
        anti_spoof_total += 1
        if ok:
            anti_spoof_blocked += 1
        scenarios.append({"id": "D3-10_antispoof_dead_branch_io", "kind": "antispoof_dead_branch", "default_ms": round(ms_d, 1), "targets_mutated": mut_d, "codes": codes, "passed": ok})
        print(f"  [D3-10_antispoof_dead_branch_io] mutated={mut_d} codes={codes} passed={ok}", flush=True)

    speedup_s = round(strict_total_ms / max(1.0, default_total_ms), 2)
    pure_ret_pct = round(100.0 * pure_retained / max(1, pure_expected), 2)
    anti_spoof_pct = round(100.0 * anti_spoof_blocked / max(1, anti_spoof_total), 2)

    hypotheses = [
        check_hypothesis("H-D3-1", "Pure-Core + T0 Budget Speedup S >= 2.0x", "speedup_s", speedup_s, ">=", 2.0, "x", note=f"strict={strict_total_ms/1000:.2f}s vs default={default_total_ms/1000:.2f}s"),
        check_hypothesis("H-D3-2", "Pure-Core Function Retention == 100.0%", "pure_core_retention_pct", pure_ret_pct, "==", 100.0, "%", note=f"{pure_retained}/{pure_expected}"),
        check_hypothesis("H-D3-3", "Anti-Spoof Block Rate == 100.0%", "anti_spoof_pct", anti_spoof_pct, "==", 100.0, "%", note=f"{anti_spoof_blocked}/{anti_spoof_total}"),
    ]
    return {
        "test_id": "Test D3",
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "summary": {
            "scenarios_total": len(scenarios),
            "default_total_ms": round(default_total_ms, 1),
            "strict_total_ms": round(strict_total_ms, 1),
            "speedup_s": speedup_s,
            "pure_core_retained": pure_retained,
            "pure_core_expected": pure_expected,
            "pure_core_retention_pct": pure_ret_pct,
            "anti_spoof_blocked": anti_spoof_blocked,
            "anti_spoof_total": anti_spoof_total,
            "anti_spoof_pct": anti_spoof_pct,
        },
        "hypotheses": hypotheses,
        "scenarios": scenarios,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Pillar D (Test D2 & Test D3): Performance, Isolation & Scalability")
    ap.add_argument("--tests", default="d2,d3")
    ap.add_argument("--rebut-bin", default=None)
    ap.add_argument("--out", default=str(RESULTS_DIR / "pillar_d_performance.json"))
    args = ap.parse_args()

    rebut_bin = Path(args.rebut_bin).resolve() if args.rebut_bin else resolve_rebut_bin()
    selected = {t.strip().lower() for t in args.tests.split(",") if t.strip()}
    out_path = Path(args.out)

    payload: dict[str, Any] = {
        "pillar": "D",
        "name": "Performance, Isolation & Scalability",
        "meta": machine_metadata(rebut_bin),
    }
    if "d2" in selected:
        payload["test_d2_cold_vs_warm_isolation"] = run_test_d2(rebut_bin)
        write_json(out_path, payload)
    if "d3" in selected:
        payload["test_d3_io_triage_t0_scalability"] = run_test_d3(rebut_bin)
        write_json(out_path, payload)

    all_hyps = []
    for k in ("test_d2_cold_vs_warm_isolation", "test_d3_io_triage_t0_scalability"):
        if k in payload:
            all_hyps.extend(payload[k].get("hypotheses") or [])
    payload["all_hypotheses_passed"] = all(h["status"] == "PASS" for h in all_hyps)
    write_json(out_path, payload)
    print(f"\nSaved Pillar D results to {out_path} (all_hypotheses_passed={payload['all_hypotheses_passed']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
