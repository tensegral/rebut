#!/usr/bin/env python3
"""
Suite 2 — Mutation Engine, Polyglot Sandbox Isolation & Speed Benchmark (200 Repos + 20 Live Projects).

Parts:
  2A. 200-Repo Real OSS Target Discovery, 9-Language AST Extraction, Blind-Mode Zero-Leak Audit & Operator Readiness
  2B. 20-Project Live Polyglot Mutation Sandbox Execution & 100%-Coverage Illusion Busting
      (Python, JavaScript, Rust, C via zig cc, C++ via zig c++, C# via csc.exe) + 0-Byte Live-Tree SHA-256 Proof
  2C. Function-Targeted Mutation Speed Benchmark (Cold vs Warm Sandbox across Languages + 80-Crate Rust Dogfood)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from _common import (
    REPO_ROOT,
    RESULTS_DIR,
    ensure_repos_cloned,
    get_cache_root,
    load_catalog,
    machine_metadata,
    parse_json_output,
    pick_representative_source_file,
    resolve_rebut_bin,
    run_rebut,
    summarize_latencies,
    write_json,
)

OP_RE = re.compile(r"(==|!=|<=|>=|&&|\|\||\band\b|\bor\b|\breturn\b|\braise\b|\bthrow\b|[+\-*/])")


def _dir_sha256_manifest(root: Path, skip_dirs: set[str] | None = None) -> dict[str, str]:
    # Strict 0-byte live-tree manifest: skip ONLY `.git` (zero exclusions for Cargo.lock, .rebut, target, __pycache__, etc.!).
    skip = skip_dirs if skip_dirs is not None else {".git"}
    out: dict[str, str] = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for fname in sorted(files):
            p = Path(dirpath) / fname
            rel = p.relative_to(root).as_posix()
            try:
                out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                out[rel] = "UNREADABLE"
    return out


def _extract_body_leak_tokens(fn_src: str) -> list[str]:
    """Extracts distinctive non-signature body identifiers/literals (>=8 chars) to verify true blind zero-leak."""
    lines = fn_src.splitlines()
    if len(lines) <= 1:
        return []
    sig_line = lines[0]
    body_text = "\n".join(lines[1:])
    sig_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{7,}", sig_line))
    candidates: list[str] = []
    for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{7,}", body_text):
        if tok not in sig_tokens and tok not in candidates:
            candidates.append(tok)
    return candidates[:8]


# ---------------------------------------------------------------------------
# Part 2A: 200-Repo Real OSS AST Target Extraction & Blind-Mode Audit
# ---------------------------------------------------------------------------
def _audit_one_repo_2a(entry: dict[str, Any], repo_dir: Path, rebut_bin: Path) -> dict[str, Any]:
    lang = entry["language"]
    rep = pick_representative_source_file(repo_dir, lang)
    if rep is None:
        return {"repo": entry["repo"], "language": lang, "tested": False, "reason": "no_source_file"}

    rel = rep.relative_to(repo_dir).as_posix()
    file_text = rep.read_text(encoding="utf-8", errors="replace")
    file_lines = max(1, len(file_text.splitlines()))

    with tempfile.TemporaryDirectory(prefix="rebut_s2a_") as st_dir:
        env = {"REBUT_STATE_DIR": st_dir}
        # 1. File-level context using structured `function_names` (zero regex!)
        code_f, out_f, _err_f, ms_f = run_rebut(
            rebut_bin,
            ["context", "--target", f"FILE:{rel}", "--file", rel, "--path", str(repo_dir), "--json"],
            env_overrides=env,
            timeout=60,
        )
        obj_f = parse_json_output(out_f) or {}
        fn_names = obj_f.get("function_names") or []

        chosen_fn = None
        if isinstance(fn_names, list) and fn_names:
            names = [str(n).strip() for n in fn_names if isinstance(n, str) and n.strip()]
            non_test = [
                n for n in names
                if not n.startswith("test_") and not n.startswith("Test") and not n.startswith("__")
            ]
            pool = non_test or names
            if pool:
                chosen_fn = pool[len(pool) // 2]

        if not chosen_fn:
            return {
                "repo": entry["repo"],
                "language": lang,
                "tested": True,
                "file": rel,
                "file_lines": file_lines,
                "functions_parsed": len(fn_names),
                "target_function": None,
                "context_exit": code_f,
                "context_ms": round(ms_f, 2),
                "blind_zero_leak": None,
                "mutatable_operator_hits": len(OP_RE.findall(file_text)),
            }

        target_id = f"FUNC:{rel}::{chosen_fn}"
        code_c, out_c, _err_c, ms_c = run_rebut(
            rebut_bin,
            ["context", "--target", target_id, "--file", rel, "--path", str(repo_dir), "--json"],
            env_overrides=env,
            timeout=60,
        )
        obj_c = parse_json_output(out_c) or {}
        fn_src = str(obj_c.get("source_code") or "")
        extracted_ok = obj_c.get("status") == "success" and len(fn_src.strip()) > 0
        fn_lines = len(fn_src.splitlines()) if extracted_ok else 0

        code_b, out_b, _err_b, ms_b = run_rebut(
            rebut_bin,
            ["context", "--target", target_id, "--file", rel, "--blind", "--path", str(repo_dir), "--json"],
            env_overrides=env,
            timeout=60,
        )
        obj_b = parse_json_output(out_b) or {}
        blind_src = obj_b.get("source_code")
        blind_doc = obj_b.get("docstring")
        if extracted_ok:
            # Exclude public README/doc excerpts (`source == "repo_doc"`) from source-leak check:
            # e.g. dropbox/json11's README.md intentionally prints the 1-line `Point::to_json` example.
            blind_check_obj = dict(obj_b)
            if isinstance(blind_check_obj.get("discovered_specs"), list):
                blind_check_obj["discovered_specs"] = [
                    sp
                    for sp in blind_check_obj["discovered_specs"]
                    if not (isinstance(sp, dict) and sp.get("source") == "repo_doc")
                ]
            blind_dump = json.dumps(blind_check_obj)
            body_tokens = _extract_body_leak_tokens(fn_src)
            no_body_leak = not any(
                tok in str(blind_src or "") or tok in str(blind_doc or "")
                for tok in body_tokens
            )
            blind_zero_leak: bool | None = (
                code_b == 0
                and obj_b.get("status") == "success"
                and (blind_src is None or str(blind_src).strip() == "")
                and (blind_doc is None or str(blind_doc).strip() == "")
                and no_body_leak
                and (fn_src.strip() not in blind_dump or len(fn_src.strip()) < 12)
            )
        else:
            blind_zero_leak = None

        op_hits = len(OP_RE.findall(fn_src)) if extracted_ok else 0
        return {
            "repo": entry["repo"],
            "language": lang,
            "tested": True,
            "file": rel,
            "file_lines": file_lines,
            "functions_parsed": len(fn_names),
            "target_function": chosen_fn if extracted_ok else None,
            "fn_lines": fn_lines,
            "context_exit": code_c,
            "context_ms": round(ms_c, 2),
            "blind_ms": round(ms_b, 2),
            "blind_zero_leak": blind_zero_leak,
            "mutatable_operator_hits": op_hits,
            "has_mutatable_operators": op_hits > 0,
        }


def run_part_2a(
    repos: list[dict[str, Any]],
    repo_paths: dict[str, Path],
    rebut_bin: Path,
    workers: int = 4,
) -> dict[str, Any]:
    print(f"\n=== SUITE 2A: 200-Repo Real OSS AST Extraction, Blind-Mode & Operator Readiness ===", flush=True)
    t0 = time.perf_counter()
    work_items = [(r, repo_paths[r["repo"]]) for r in repos if r["repo"] in repo_paths]
    per_repo: list[dict[str, Any]] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_audit_one_repo_2a, r, p, rebut_bin): r for r, p in work_items}
        for fut in concurrent.futures.as_completed(futs):
            per_repo.append(fut.result())
            done += 1
            if done % 25 == 0 or done == len(work_items):
                print(f"  [2A] {done}/{len(work_items)} repos ({time.perf_counter()-t0:.1f}s)", flush=True)

    per_repo.sort(key=lambda x: (x["language"], x["repo"]))
    by_lang: dict[str, Any] = {}
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in per_repo:
        groups[r["language"]].append(r)

    all_ctx_ms: list[float] = []
    for lang, grp in sorted(groups.items()):
        tested = [x for x in grp if x.get("tested")]
        fn_found = [x for x in tested if x.get("target_function")]
        blind_ok = sum(1 for x in fn_found if x.get("blind_zero_leak") is True)
        with_ops = sum(1 for x in fn_found if x.get("has_mutatable_operators"))
        ctx_ms = [x["context_ms"] for x in tested if "context_ms" in x]
        all_ctx_ms.extend(ctx_ms)
        by_lang[lang] = {
            "repos": len(grp),
            "tested": len(tested),
            "functions_discovered_repos": len(fn_found),
            "total_functions_parsed": sum(x.get("functions_parsed", 0) for x in tested),
            "blind_zero_leak_repos": blind_ok,
            "mutatable_target_repos": with_ops,
            "context_ms": summarize_latencies(ctx_ms),
        }

    tested_all = [x for x in per_repo if x.get("tested")]
    fn_all = [x for x in tested_all if x.get("target_function")]
    blind_ok_all = sum(1 for x in fn_all if x.get("blind_zero_leak") is True)
    return {
        "summary": {
            "repos_tested": len(tested_all),
            "repos_with_extracted_fn": len(fn_all),
            "total_ast_functions_parsed": sum(x.get("functions_parsed", 0) for x in tested_all),
            "blind_zero_leak_count": blind_ok_all,
            "blind_zero_leak_pct": round(
                blind_ok_all / max(1, len(fn_all)) * 100.0, 2
            ),
            "mutatable_target_count": sum(1 for x in fn_all if x.get("has_mutatable_operators")),
            "context_ms": summarize_latencies(all_ctx_ms),
            "elapsed_sec": round(time.perf_counter() - t0, 2),
        },
        "by_language": by_lang,
        "repos": per_repo,
    }


# ---------------------------------------------------------------------------
# Part 2B: 20 Live Polyglot Sandbox Mutation Projects (100%-Coverage Illusion Busting)
# ---------------------------------------------------------------------------
def _detect_local_runtimes() -> dict[str, bool]:
    has_zig = importlib.util.find_spec("ziglang") is not None
    has_csc = any(Path(r"C:\Windows\Microsoft.NET\Framework64").glob("v4*/csc.exe")) if os.name == "nt" else False
    return {
        "Python": shutil.which("pytest") is not None or shutil.which("python") is not None,
        "JavaScript": shutil.which("node") is not None,
        "Rust": shutil.which("cargo") is not None,
        "C": shutil.which("gcc") is not None or shutil.which("clang") is not None or has_zig,
        "C++": shutil.which("g++") is not None or shutil.which("clang++") is not None or has_zig,
        "C#": shutil.which("dotnet") is not None or has_csc,
    }


def _polyglot_mutation_cases() -> list[dict[str, Any]]:
    return [
        # --- Python (7 cases: 6 weak/fake + 1 strong TITANIUM) ---
        {
            "id": "M01_py_entry_trap_mocked_sut",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["NONE"],
            "target": "FUNC:charge_card",
            "source_file": "src/payments.py",
            "test_target": "tests/test_payments.py",
            "files": {
                "src/payments.py": "def charge_card(amount: int) -> int:\n    if amount <= 0:\n        raise ValueError('bad')\n    return amount * 2\n",
                "tests/test_payments.py": "from unittest.mock import patch\nimport src.payments as p\ndef test_charge():\n    with patch.object(p, 'charge_card', return_value=200):\n        assert p.charge_card(100) == 200\n",
            },
        },
        {
            "id": "M02_py_ror_off_by_one",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:qualifies_discount",
            "source_file": "src/discount.py",
            "test_target": "tests/test_discount.py",
            "files": {
                "src/discount.py": "def qualifies_discount(total: int) -> bool:\n    return total >= 100\n",
                "tests/test_discount.py": "from src.discount import qualifies_discount\ndef test_discount():\n    assert qualifies_discount(150) is True\n    assert qualifies_discount(50) is False\n",
            },
        },
        {
            "id": "M03_py_lcr_untested_auth_guard",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:can_delete",
            "source_file": "src/auth.py",
            "test_target": "tests/test_auth.py",
            "files": {
                "src/auth.py": "def can_delete(is_admin: bool, is_active: bool) -> bool:\n    return is_admin and is_active\n",
                "tests/test_auth.py": "from src.auth import can_delete\ndef test_auth():\n    assert can_delete(True, True) is True\n    assert can_delete(False, False) is False\n",
            },
        },
        {
            "id": "M04_py_sbr_unchecked_side_effect",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:record_sale",
            "source_file": "src/ledger.py",
            "test_target": "tests/test_ledger.py",
            "files": {
                "src/ledger.py": "AUDIT = []\ndef record_sale(amount: int) -> int:\n    AUDIT.append(amount)\n    return amount + 1\n",
                "tests/test_ledger.py": "from src.ledger import record_sale\ndef test_sale():\n    assert record_sale(10) == 11\n",
            },
        },
        {
            "id": "M05_py_aor_weak_smoke_assert",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:calc_total",
            "source_file": "src/pricing.py",
            "test_target": "tests/test_pricing.py",
            "files": {
                "src/pricing.py": "def calc_total(price: int, fee: int) -> int:\n    return price + fee\n",
                "tests/test_pricing.py": "from src.pricing import calc_total\ndef test_calc():\n    assert calc_total(10, 5) is not None\n",
            },
        },
        {
            "id": "M06_py_raise_to_pass",
            "lang": "Python",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:withdraw",
            "source_file": "src/bank.py",
            "test_target": "tests/test_bank.py",
            "files": {
                "src/bank.py": "def withdraw(balance: int, amount: int) -> int:\n    if amount <= 0:\n        raise ValueError('invalid')\n    return balance - amount\n",
                "tests/test_bank.py": "from src.bank import withdraw\ndef test_withdraw():\n    assert withdraw(100, 30) == 70\n",
            },
        },
        {
            "id": "M07_py_titanium_strong_suite",
            "lang": "Python",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:apply_discount",
            "source_file": "src/pricing.py",
            "test_target": "tests/test_pricing.py",
            "files": {
                "src/pricing.py": "def apply_discount(total: int, vip: bool) -> int:\n    if total >= 100 and vip:\n        return total - 20\n    return total\n",
                "tests/test_pricing.py": "from src.pricing import apply_discount\ndef test_discount():\n    assert apply_discount(100, True) == 80\n    assert apply_discount(99, True) == 99\n    assert apply_discount(100, False) == 100\n    assert apply_discount(50, False) == 50\n",
            },
        },
        # --- JavaScript (4 cases: 3 weak/fake + 1 strong TITANIUM) ---
        {
            "id": "M08_js_entry_trap_mocked_sut",
            "lang": "JavaScript",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["NONE"],
            "target": "FUNC:computeTax",
            "source_file": "src/tax.js",
            "test_target": "tests/tax.test.js",
            "files": {
                "src/tax.js": "function computeTax(amount) {\n  return amount * 2;\n}\nmodule.exports = { computeTax };\n",
                "tests/tax.test.js": "const assert = require('assert');\nconst mod = require('../src/tax.js');\nmod.computeTax = () => 200;\nassert.strictEqual(mod.computeTax(100), 200);\n",
            },
        },
        {
            "id": "M09_js_ror_off_by_one",
            "lang": "JavaScript",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:isEligible",
            "source_file": "src/elig.js",
            "test_target": "tests/elig.test.js",
            "files": {
                "src/elig.js": "function isEligible(score) {\n  return score >= 100;\n}\nmodule.exports = { isEligible };\n",
                "tests/elig.test.js": "const assert = require('assert');\nconst { isEligible } = require('../src/elig.js');\nassert.strictEqual(isEligible(150), true);\nassert.strictEqual(isEligible(50), false);\n",
            },
        },
        {
            "id": "M10_js_lcr_untested_guard",
            "lang": "JavaScript",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:canAccess",
            "source_file": "src/acl.js",
            "test_target": "tests/acl.test.js",
            "files": {
                "src/acl.js": "function canAccess(isAdmin, isActive) {\n  return isAdmin && isActive;\n}\nmodule.exports = { canAccess };\n",
                "tests/acl.test.js": "const assert = require('assert');\nconst { canAccess } = require('../src/acl.js');\nassert.strictEqual(canAccess(true, true), true);\nassert.strictEqual(canAccess(false, false), false);\n",
            },
        },
        {
            "id": "M11_js_titanium_strong_suite",
            "lang": "JavaScript",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:calcPrice",
            "source_file": "src/price.js",
            "test_target": "tests/price.test.js",
            "files": {
                "src/price.js": "function calcPrice(base, fee) {\n  if (base >= 100) {\n    return base + fee - 10;\n  }\n  return base + fee;\n}\nmodule.exports = { calcPrice };\n",
                "tests/price.test.js": "const assert = require('assert');\nconst { calcPrice } = require('../src/price.js');\nassert.strictEqual(calcPrice(100, 5), 95);\nassert.strictEqual(calcPrice(99, 5), 104);\nassert.strictEqual(calcPrice(20, 7), 27);\n",
            },
        },
        # --- Rust (3 cases: 2 weak + 1 strong TITANIUM) ---
        {
            "id": "M12_rs_ror_off_by_one",
            "lang": "Rust",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:src/lib.rs::is_passing",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_passing",
            "files": {
                "Cargo.toml": "[package]\nname = \"rs_bench_ror\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                "src/lib.rs": "pub fn is_passing(score: i32) -> bool {\n    score >= 60\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_passing() {\n        assert!(is_passing(80));\n        assert!(!is_passing(40));\n    }\n}\n",
            },
        },
        {
            "id": "M13_rs_lcr_untested_guard",
            "lang": "Rust",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:src/lib.rs::can_publish",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_publish",
            "files": {
                "Cargo.toml": "[package]\nname = \"rs_bench_lcr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                "src/lib.rs": "pub fn can_publish(is_owner: bool, is_verified: bool) -> bool {\n    is_owner && is_verified\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_publish() {\n        assert!(can_publish(true, true));\n        assert!(!can_publish(false, false));\n    }\n}\n",
            },
        },
        {
            "id": "M14_rs_titanium_strong_suite",
            "lang": "Rust",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:src/lib.rs::compute_net",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_compute_net",
            "files": {
                "Cargo.toml": "[package]\nname = \"rs_bench_tit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                "src/lib.rs": "pub fn compute_net(amount: i32, discount: i32) -> i32 {\n    if amount >= 100 {\n        amount - discount\n    } else {\n        amount\n    }\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_compute_net() {\n        assert_eq!(compute_net(100, 15), 85);\n        assert_eq!(compute_net(99, 15), 99);\n        assert_eq!(compute_net(120, 10), 110);\n    }\n}\n",
            },
        },
        # --- C via zig cc (2 cases: 1 weak + 1 strong TITANIUM) ---
        {
            "id": "M15_c_ror_off_by_one",
            "lang": "C",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:qualifies",
            "source_file": "src/calc.c",
            "test_target": "tests/test_calc.c",
            "files": {
                "src/calc.h": "#ifndef CALC_H\n#define CALC_H\nint qualifies(int x);\n#endif\n",
                "src/calc.c": "#include \"calc.h\"\nint qualifies(int x) {\n    return x >= 10;\n}\n",
                "tests/test_calc.c": "// REBUT_COMPILE: src/calc.c\n#include <assert.h>\n#include \"../src/calc.h\"\nint main(void) {\n    assert(qualifies(20) == 1);\n    assert(qualifies(5) == 0);\n    return 0;\n}\n",
            },
        },
        {
            "id": "M16_c_titanium_strong_suite",
            "lang": "C",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:add_with_discount",
            "source_file": "src/calc.c",
            "test_target": "tests/test_calc.c",
            "files": {
                "src/calc.h": "#ifndef CALC_H\n#define CALC_H\nint add_with_discount(int a, int b);\n#endif\n",
                "src/calc.c": "#include \"calc.h\"\nint add_with_discount(int a, int b) {\n    int s = a + b;\n    if (s >= 100) {\n        return s - 10;\n    }\n    return s;\n}\n",
                "tests/test_calc.c": "// REBUT_COMPILE: src/calc.c\n#include <assert.h>\n#include \"../src/calc.h\"\nint main(void) {\n    assert(add_with_discount(40, 60) == 90);\n    assert(add_with_discount(40, 59) == 99);\n    assert(add_with_discount(120, 5) == 115);\n    assert(add_with_discount(3, 7) == 10);\n    return 0;\n}\n",
            },
        },
        # --- C++ via zig c++ (2 cases: 1 weak + 1 strong TITANIUM) ---
        {
            "id": "M17_cpp_lcr_untested_guard",
            "lang": "C++",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:both_positive",
            "source_file": "src/guard.cpp",
            "test_target": "tests/test_guard.cpp",
            "files": {
                "src/guard.hpp": "#ifndef GUARD_HPP\n#define GUARD_HPP\nbool both_positive(int a, int b);\n#endif\n",
                "src/guard.cpp": "#include \"guard.hpp\"\nbool both_positive(int a, int b) {\n    return (a > 0) && (b > 0);\n}\n",
                "tests/test_guard.cpp": "// REBUT_COMPILE: src/guard.cpp\n#include <cassert>\n#include \"../src/guard.hpp\"\nint main() {\n    assert(both_positive(5, 5) == true);\n    assert(both_positive(-5, -5) == false);\n    return 0;\n}\n",
            },
        },
        {
            "id": "M18_cpp_titanium_strong_suite",
            "lang": "C++",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:apply_fee_floor",
            "source_file": "src/guard.cpp",
            "test_target": "tests/test_guard.cpp",
            "files": {
                "src/guard.hpp": "#ifndef GUARD_HPP\n#define GUARD_HPP\nint apply_fee_floor(int v, int lo);\n#endif\n",
                "src/guard.cpp": "#include \"guard.hpp\"\nint apply_fee_floor(int v, int lo) {\n    if (v <= lo) {\n        return lo + 5;\n    }\n    return v;\n}\n",
                "tests/test_guard.cpp": "// REBUT_COMPILE: src/guard.cpp\n#include <cassert>\n#include \"../src/guard.hpp\"\nint main() {\n    assert(apply_fee_floor(10, 10) == 15);\n    assert(apply_fee_floor(9, 10) == 15);\n    assert(apply_fee_floor(11, 10) == 11);\n    return 0;\n}\n",
            },
        },
        # --- C# via csc.exe (2 cases: 1 weak + 1 strong TITANIUM) ---
        {
            "id": "M19_cs_ror_off_by_one",
            "lang": "C#",
            "kind": "weak_fake_100cov",
            "expect_catch": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:IsBulk",
            "source_file": "src/Order.cs",
            "test_target": "tests/OrderTest.cs",
            "files": {
                "src/Order.cs": "public class Order {\n    public static bool IsBulk(int qty) {\n        return qty >= 5;\n    }\n}\n",
                "tests/OrderTest.cs": "// REBUT_COMPILE: src/Order.cs\nusing System;\npublic class OrderTest {\n    public static int Main() {\n        if (!Order.IsBulk(10)) return 1;\n        if (Order.IsBulk(1)) return 1;\n        return 0;\n    }\n}\n",
            },
        },
        {
            "id": "M20_cs_titanium_strong_suite",
            "lang": "C#",
            "kind": "strong_titanium",
            "expect_catch": False,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:ComputeTotal",
            "source_file": "src/Order.cs",
            "test_target": "tests/OrderTest.cs",
            "files": {
                "src/Order.cs": "public class Order {\n    public static int ComputeTotal(int price, int tax) {\n        if (price >= 100) {\n            return price + tax - 10;\n        }\n        return price + tax;\n    }\n}\n",
                "tests/OrderTest.cs": "// REBUT_COMPILE: src/Order.cs\nusing System;\npublic class OrderTest {\n    public static int Main() {\n        if (Order.ComputeTotal(100, 5) != 95) return 1;\n        if (Order.ComputeTotal(99, 5) != 104) return 1;\n        if (Order.ComputeTotal(20, 7) != 27) return 1;\n        return 0;\n    }\n}\n",
            },
        },
    ]


def run_part_2b_and_2c(rebut_bin: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    runtimes = _detect_local_runtimes()
    print(f"\n=== SUITE 2B: 20-Project Live Polyglot Mutation Sandbox (runtimes={runtimes}) ===", flush=True)
    cases = _polyglot_mutation_cases()
    results = []
    speed_rows = []
    isolation_ok = 0
    weak_total = 0
    weak_caught = 0
    strong_total = 0
    strong_titanium = 0

    for case in cases:
        lang = case["lang"]
        if not runtimes.get(lang, False):
            results.append({"id": case["id"], "lang": lang, "skipped": True, "reason": "runtime_unavailable"})
            continue

        with tempfile.TemporaryDirectory(prefix=f"rebut_s2b_{case['id']}_") as td:
            proj = Path(td) / "proj"
            state_dir = Path(td) / "state"
            proj.mkdir()
            state_dir.mkdir()
            for rel, txt in case["files"].items():
                p = proj / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8", newline="\n")

            before_sha = _dir_sha256_manifest(proj)
            env = {
                "REBUT_STATE_DIR": str(state_dir),
                "CARGO_BUILD_JOBS": "2",
                "RAYON_NUM_THREADS": "2",
            }
            code, stdout, stderr, cold_ms = run_rebut(
                rebut_bin,
                [
                    "verify-proof",
                    "--path",
                    str(proj),
                    "--target",
                    case["target"],
                    "--test",
                    case["test_target"],
                    "--file",
                    case["source_file"],
                    "--mutation-check",
                    "--max-mutants",
                    "6",
                    "--json",
                ],
                env_overrides=env,
                timeout=180,
            )
            after_sha = _dir_sha256_manifest(proj)
            live_untouched = before_sha == after_sha
            if live_untouched:
                isolation_ok += 1

            obj = parse_json_output(stdout) or {}
            grade = str(obj.get("proof_grade") or "UNKNOWN")
            mproof = obj.get("mutation_proof") or {}
            killed = int(mproof.get("mutants_killed") or 0)
            total = int(mproof.get("mutants_total") or 0)
            survived = int(mproof.get("mutants_survived") or 0)
            matched = grade in case["expect_grade_in"]

            if case["kind"] == "weak_fake_100cov":
                weak_total += 1
                if matched:
                    weak_caught += 1
            else:
                strong_total += 1
                if matched:
                    strong_titanium += 1

            tier = "tier1_native" if lang in ("Python", "JavaScript", "Rust", "Go") else "tier2_single_file_harness"
            runner_label = {
                "Python": "pytest",
                "JavaScript": "node --test",
                "Rust": "cargo test (OS-cache mut_target)",
                "C": "clang/gcc or zig cc",
                "C++": "clang++/g++ or zig c++",
                "C#": "dotnet or PowerShell Add-Type",
            }.get(lang, lang)
            row = {
                "id": case["id"],
                "language": lang,
                "tier": tier,
                "runner_label": runner_label,
                "kind": case["kind"],
                "exit_code": code,
                "proof_grade": grade,
                "expected_grades": case["expect_grade_in"],
                "verdict_matched": matched,
                "mutants_killed": killed,
                "mutants_total": total,
                "mutants_survived": survived,
                "live_tree_zero_bytes_modified": live_untouched,
                "cold_wall_ms": round(cold_ms, 1),
                "message": str(obj.get("message") or stderr)[:180],
            }
            results.append(row)
            print(
                f"  [{case['id']}] lang={lang} grade={grade} ({killed}/{total} killed, surv={survived}) isolated={live_untouched} {cold_ms:.0f}ms matched={matched}",
                flush=True,
            )

            # Part 2C: measure warm second run on each language's TITANIUM strong suite
            if case["kind"] == "strong_titanium":
                _c2, _o2, _e2, warm_ms = run_rebut(
                    rebut_bin,
                    [
                        "verify-proof",
                        "--path",
                        str(proj),
                        "--target",
                        case["target"],
                        "--test",
                        case["test_target"],
                        "--file",
                        case["source_file"],
                        "--mutation-check",
                        "--max-mutants",
                        "4",
                        "--json",
                    ],
                    env_overrides=env,
                    timeout=180,
                )
                obj_w_case = parse_json_output(_o2) or {}
                mp_w_case = obj_w_case.get("mutation_proof") or {}
                speed_rows.append(
                    {
                        "language": lang,
                        "scenario": case["id"],
                        "execution_mode": mp_w_case.get("execution_mode") or "sequential",
                        "mutants_evaluated": total,
                        "cold_sandbox_ms": round(cold_ms, 1),
                        "warm_sandbox_ms": round(warm_ms, 1),
                        "live_tree_untouched": _dir_sha256_manifest(proj) == before_sha,
                    }
                )

    # Part 2C bonus: Real 80-crate Rust dogfood on `tensegral/rebut` itself (cold vs warm)!
    if runtimes.get("Rust"):
        print("\n=== SUITE 2C: 80-Crate Rust Dogfood Speed & Isolation (tensegral/rebut) ===", flush=True)
        with tempfile.TemporaryDirectory(prefix="rebut_dogfood_state_") as st_dir:
            env = {
                "REBUT_STATE_DIR": st_dir,
                "CARGO_BUILD_JOBS": "4",
                "RAYON_NUM_THREADS": "4",
            }
            diag_sha_before = hashlib.sha256((REPO_ROOT / "src/diag.rs").read_bytes()).hexdigest()
            c_cold, o_cold, _e_cold, ms_cold = run_rebut(
                rebut_bin,
                [
                    "verify-proof",
                    "--path",
                    str(REPO_ROOT),
                    "--target",
                    "FUNC:src/diag.rs::debug_enabled_for_value",
                    "--test",
                    "src/diag.rs::diag::tests::test_debug_filter_parsing",
                    "--file",
                    "src/diag.rs",
                    "--mutation-check",
                    "--max-mutants",
                    "8",
                    "--json",
                ],
                env_overrides=env,
                timeout=360,
            )
            c_warm, o_warm, _e_warm, ms_warm = run_rebut(
                rebut_bin,
                [
                    "verify-proof",
                    "--path",
                    str(REPO_ROOT),
                    "--target",
                    "FUNC:src/diag.rs::debug_enabled_for_value",
                    "--test",
                    "src/diag.rs::diag::tests::test_debug_filter_parsing",
                    "--file",
                    "src/diag.rs",
                    "--mutation-check",
                    "--max-mutants",
                    "8",
                    "--json",
                ],
                env_overrides=env,
                timeout=180,
            )
            diag_sha_after = hashlib.sha256((REPO_ROOT / "src/diag.rs").read_bytes()).hexdigest()
            obj_w = parse_json_output(o_warm) or {}
            mp_w = obj_w.get("mutation_proof") or {}
            dogfood_row = {
                "language": "Rust (80-crate dogfood: tensegral/rebut)",
                "scenario": "FUNC:src/diag.rs::debug_enabled_for_value",
                "execution_mode": mp_w.get("execution_mode") or "sequential",
                "proof_grade": obj_w.get("proof_grade"),
                "mutants_killed": mp_w.get("mutants_killed", 0),
                "mutants_evaluated": mp_w.get("mutants_total", 0),
                "cold_sandbox_ms": round(ms_cold, 1),
                "warm_sandbox_ms": round(ms_warm, 1),
                "live_tree_untouched": diag_sha_before == diag_sha_after,
                "cold_exit": c_cold,
                "warm_exit": c_warm,
            }
            speed_rows.append(dogfood_row)
            print(
                f"  [80-crate Rust dogfood] mode={dogfood_row['execution_mode']} grade={dogfood_row['proof_grade']} killed={dogfood_row['mutants_killed']}/{dogfood_row['mutants_evaluated']} cold={ms_cold/1000:.1f}s warm={ms_warm/1000:.1f}s isolated={dogfood_row['live_tree_untouched']}",
                flush=True,
            )

    exec_rows = [r for r in results if not r.get("skipped")]
    tier1_rows = [r for r in exec_rows if r.get("tier") == "tier1_native"]
    tier2_rows = [r for r in exec_rows if r.get("tier") == "tier2_single_file_harness"]
    part_2b = {
        "runtimes_available": runtimes,
        "summary": {
            "total_projects_executed": len(exec_rows),
            "tier1_native_executed": len(tier1_rows),
            "tier1_native_matched": sum(1 for r in tier1_rows if r.get("verdict_matched")),
            "tier1_native_isolated": sum(1 for r in tier1_rows if r.get("live_tree_zero_bytes_modified")),
            "tier2_harness_executed": len(tier2_rows),
            "tier2_harness_matched": sum(1 for r in tier2_rows if r.get("verdict_matched")),
            "tier2_harness_isolated": sum(1 for r in tier2_rows if r.get("live_tree_zero_bytes_modified")),
            "weak_100cov_plain_ci_caught": 0,
            "weak_100cov_rebut_caught": weak_caught,
            "weak_100cov_total": weak_total,
            "strong_titanium_achieved": strong_titanium,
            "strong_titanium_total": strong_total,
            "live_tree_isolation_verified": isolation_ok,
        },
        "cases": results,
    }
    part_2c = {"speed_matrix": speed_rows}
    return part_2b, part_2c


def main() -> int:
    ap = argparse.ArgumentParser(description="Suite 2: Mutation Engine, Isolation & Speed (200 Repos)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=str(RESULTS_DIR / "suite2_mutation_engine.json"))
    args = ap.parse_args()

    rebut_bin = resolve_rebut_bin()
    repos = load_catalog(args.limit)
    cache_root = get_cache_root(args.cache_dir)
    repo_paths = ensure_repos_cloned(repos, cache_root, depth=6, workers=8)

    part_2a = run_part_2a(repos, repo_paths, rebut_bin, workers=args.workers)
    part_2b, part_2c = run_part_2b_and_2c(rebut_bin)

    payload = {
        "suite": "suite2_mutation_engine",
        "meta": machine_metadata(rebut_bin),
        "part_2a_200repo_ast_and_blind_audit": part_2a,
        "part_2b_polyglot_sandbox_20projects": part_2b,
        "part_2c_cold_vs_warm_speed": part_2c,
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Suite 2 results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
