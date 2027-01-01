#!/usr/bin/env python3
"""
Pillar B (`Test B1`) — Live Core-4 Mutation Sandboxes & Open JSON Runner Protocol v1.

Evaluates Rebut's live AST mutation & Core-4 Tier-A counterexample witness engine across:
  - 18 Core-4 Native Live Sandboxes (Python 7, JavaScript 4, TypeScript 2, Go 2, Rust 3):
      * 13 Weak / 100%-Coverage-Illusion suites (Entry-Trap mocked SUT, ROR off-by-one, LCR auth guard,
        SBR side-effect, AOR weak smoke assert, raise-to-pass) — Plain CI catches 0/13 (0.0%).
      * 5 Strong TITANIUM suites (100% boundary + branch coverage).
  - 2 Open JSON Runner Protocol v1 Projects (using reference adapter `examples/protocol_adapter_python.py`):
      * 1 Weak 100%-Coverage suite -> caught (`BRONZE`/`SILVER`).
      * 1 Strong TITANIUM suite -> `TITANIUM` (`100%` kill).
  - 6 Protocol v1 Fail-Closed Negative Controls:
      * `compile_error` (UNVIABLE excluded from denominator, never credited as killed)
      * `tests_executed=0` on `failed` (infra_error, 0 kills credited)
      * `tests_executed=0` on `passed` (infra_error, 0 kills credited)
      * `timeout` status (infra_error, never credited as killed)
      * `infra_error` status (fail-closed)
      * `wrong_protocol_version` / malformed JSON (fail-closed)

Measures: `100%-Cov Catch%`, `Strong TITANIUM%`, `MS_viable`, `Unviable%`, `InfraErr%`,
`Witness Coverage%`, `CleanTree%` (strict 0-byte SHA-256 live-tree manifest), `Sandbox Leak Count`, and `Peak RSS`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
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
    latency_stats,
    mutation_metrics,
    peak_rss_summary,
    run_rebut_measured,
    snapshot_rebut_temp_dirs,
)


def _dir_sha256_manifest(root: Path, skip_dirs: set[str] | None = None) -> dict[str, str]:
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


def _detect_runtimes() -> dict[str, bool]:
    node_bin = shutil.which("node")
    ts_native = False
    if node_bin is not None:
        import subprocess
        try:
            r = subprocess.run(
                [node_bin, "-e", "process.exit(Boolean(process.features && process.features.typescript) && typeof require('module').stripTypeScriptTypes === 'function' ? 0 : 1)"],
                capture_output=True,
                timeout=10,
            )
            ts_native = r.returncode == 0
        except Exception:
            ts_native = False
    return {
        "Python": shutil.which("pytest") is not None or shutil.which("python") is not None or shutil.which("python3") is not None,
        "JavaScript": node_bin is not None,
        "TypeScript": ts_native,
        "Go": shutil.which("go") is not None,
        "Rust": shutil.which("cargo") is not None,
    }


def _parse_mutation_details(mp: dict[str, Any]) -> dict[str, int]:
    details = mp.get("details") or []
    if details:
        killed = survived = unviable = infra_err = witnessed = runtime_wit = hint_wit = 0
        for d in details:
            st = str(d.get("status") or "").strip().lower()
            vd = str(d.get("verdict") or "").strip().upper()
            if st == "killed" or vd.startswith("KILLED"):
                killed += 1
            elif st == "survived" or vd.startswith("SURVIVED"):
                survived += 1
                w = d.get("counterexample_witness")
                if w is not None:
                    witnessed += 1
                    if isinstance(w, dict) and w.get("kind") == "runtime_counterexample":
                        runtime_wit += 1
                    else:
                        hint_wit += 1
            elif st in ("unviable", "stillborn", "compile_error") or vd.startswith("UNVIABLE"):
                unviable += 1
            elif st in ("infra_error", "timeout", "error", "failed") or vd.startswith(("INFRA_ERROR", "TIMEOUT")):
                infra_err += 1
        return {
            "killed": killed,
            "survived": survived,
            "unviable": unviable,
            "infra_err": infra_err,
            "witnessed_survivors": witnessed,
            "runtime_witnessed_survivors": runtime_wit,
            "hint_witnessed_survivors": hint_wit,
        }
    return {
        "killed": int(mp.get("mutants_killed") or 0),
        "survived": int(mp.get("mutants_survived") or 0),
        "unviable": 0,
        "infra_err": 1 if mp.get("mutation_gate_status") == "infra_error" else 0,
        "witnessed_survivors": 0,
        "runtime_witnessed_survivors": 0,
        "hint_witnessed_survivors": 0,
    }


def _core4_native_cases() -> list[dict[str, Any]]:
    return [
        # --- Python (7 cases: 6 weak/fake + 1 strong TITANIUM) ---
        {
            "id": "B1-01_py_entry_trap_mocked_sut",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-02_py_ror_off_by_one",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-03_py_lcr_untested_auth_guard",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-04_py_sbr_unchecked_side_effect",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-05_py_aor_weak_smoke_assert",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-06_py_raise_to_pass",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "weak_fake_100cov",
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
            "id": "B1-07_py_titanium_strong_suite",
            "lang": "Python",
            "engine": "python_inprocess",
            "kind": "strong_titanium",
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
            "id": "B1-08_js_entry_trap_mocked_sut",
            "lang": "JavaScript",
            "engine": "parallel_sandbox",
            "kind": "weak_fake_100cov",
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
            "id": "B1-09_js_ror_off_by_one",
            "lang": "JavaScript",
            "engine": "parallel_sandbox",
            "kind": "weak_fake_100cov",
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
            "id": "B1-10_js_lcr_untested_guard",
            "lang": "JavaScript",
            "engine": "parallel_sandbox",
            "kind": "weak_fake_100cov",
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
            "id": "B1-11_js_titanium_strong_suite",
            "lang": "JavaScript",
            "engine": "parallel_sandbox",
            "kind": "strong_titanium",
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:calcPrice",
            "source_file": "src/price.js",
            "test_target": "tests/price.test.js",
            "files": {
                "src/price.js": "function calcPrice(base, fee) {\n  if (base >= 100) {\n    return base + fee - 10;\n  }\n  return base + fee;\n}\nmodule.exports = { calcPrice };\n",
                "tests/price.test.js": "const assert = require('assert');\nconst { calcPrice } = require('../src/price.js');\nassert.strictEqual(calcPrice(100, 5), 95);\nassert.strictEqual(calcPrice(99, 5), 104);\nassert.strictEqual(calcPrice(20, 7), 27);\n",
            },
        },
        # --- TypeScript (2 cases: 1 weak ROR + 1 strong TITANIUM; Node >= 22.18 native strip-types) ---
        {
            "id": "B1-17_ts_ror_off_by_one",
            "lang": "TypeScript",
            "engine": "parallel_sandbox",
            "kind": "weak_fake_100cov",
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:isDiscountEligible",
            "source_file": "src/discount.ts",
            "test_target": "tests/discount.test.ts",
            "files": {
                "package.json": '{"type":"module"}\n',
                "src/discount.ts": "export function isDiscountEligible(total: number): boolean {\n  return total >= 100;\n}\n",
                "tests/discount.test.ts": "import assert from 'node:assert/strict';\nimport { isDiscountEligible } from '../src/discount.ts';\nassert.equal(isDiscountEligible(150), true);\nassert.equal(isDiscountEligible(50), false);\n",
            },
        },
        {
            "id": "B1-18_ts_titanium_strong_suite",
            "lang": "TypeScript",
            "engine": "parallel_sandbox",
            "kind": "strong_titanium",
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:applyTier",
            "source_file": "src/tier.ts",
            "test_target": "tests/tier.test.ts",
            "files": {
                "package.json": '{"type":"module"}\n',
                "src/tier.ts": "export function applyTier(total: number, vip: boolean): number {\n  if (total >= 100 && vip) {\n    return total - 20;\n  }\n  return total;\n}\n",
                "tests/tier.test.ts": "import assert from 'node:assert/strict';\nimport { applyTier } from '../src/tier.ts';\nassert.equal(applyTier(100, true), 80);\nassert.equal(applyTier(99, true), 99);\nassert.equal(applyTier(100, false), 100);\nassert.equal(applyTier(50, false), 50);\n",
            },
        },
        # --- Go (2 cases: 1 weak ROR + 1 strong TITANIUM; runs when `go` is on PATH) ---
        {
            "id": "B1-19_go_ror_off_by_one",
            "lang": "Go",
            "engine": "parallel_sandbox",
            "kind": "weak_fake_100cov",
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:Qualifies",
            "source_file": "qualifies.go",
            "test_target": "qualifies_test.go",
            "files": {
                "go.mod": "module example.com/b1go\n\ngo 1.21\n",
                "qualifies.go": "package b1go\nfunc Qualifies(score int) bool {\n\treturn score >= 100\n}\n",
                "qualifies_test.go": "package b1go\nimport \"testing\"\nfunc TestQualifies(t *testing.T) {\n\tif !Qualifies(150) { t.Fatal(\"expected true\") }\n\tif Qualifies(50) { t.Fatal(\"expected false\") }\n}\n",
            },
        },
        {
            "id": "B1-20_go_titanium_strong_suite",
            "lang": "Go",
            "engine": "parallel_sandbox",
            "kind": "strong_titanium",
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:NetPrice",
            "source_file": "net.go",
            "test_target": "net_test.go",
            "files": {
                "go.mod": "module example.com/b1gotit\n\ngo 1.21\n",
                "net.go": "package b1gotit\nfunc NetPrice(total int, vip bool) int {\n\tif total >= 100 && vip {\n\t\treturn total - 20\n\t}\n\treturn total\n}\n",
                "net_test.go": "package b1gotit\nimport \"testing\"\nfunc TestNetPrice(t *testing.T) {\n\tif NetPrice(100, true) != 80 { t.Fatal(\"100,true\") }\n\tif NetPrice(99, true) != 99 { t.Fatal(\"99,true\") }\n\tif NetPrice(100, false) != 100 { t.Fatal(\"100,false\") }\n\tif NetPrice(50, false) != 50 { t.Fatal(\"50,false\") }\n}\n",
            },
        },
        # --- Rust (3 cases: 2 weak + 1 strong TITANIUM) ---
        {
            "id": "B1-12_rs_ror_off_by_one",
            "lang": "Rust",
            "engine": "rust_schemata",
            "kind": "weak_fake_100cov",
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:src/lib.rs::is_passing",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_passing",
            "files": {
                "Cargo.toml": '[package]\nname = "rs_b1_ror"\nversion = "0.1.0"\nedition = "2021"\n',
                "src/lib.rs": "pub fn is_passing(score: i32) -> bool {\n    score >= 60\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_passing() {\n        assert!(is_passing(80));\n        assert!(!is_passing(40));\n    }\n}\n",
            },
        },
        {
            "id": "B1-13_rs_lcr_untested_guard",
            "lang": "Rust",
            "engine": "rust_schemata",
            "kind": "weak_fake_100cov",
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:src/lib.rs::can_publish",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_publish",
            "files": {
                "Cargo.toml": '[package]\nname = "rs_b1_lcr"\nversion = "0.1.0"\nedition = "2021"\n',
                "src/lib.rs": "pub fn can_publish(is_owner: bool, is_verified: bool) -> bool {\n    is_owner && is_verified\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_publish() {\n        assert!(can_publish(true, true));\n        assert!(!can_publish(false, false));\n    }\n}\n",
            },
        },
        {
            "id": "B1-14_rs_titanium_strong_suite",
            "lang": "Rust",
            "engine": "rust_schemata",
            "kind": "strong_titanium",
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:src/lib.rs::compute_net",
            "source_file": "src/lib.rs",
            "test_target": "src/lib.rs::tests::test_compute_net",
            "files": {
                "Cargo.toml": '[package]\nname = "rs_b1_tit"\nversion = "0.1.0"\nedition = "2021"\n',
                "src/lib.rs": "pub fn compute_net(amount: i32, discount: i32) -> i32 {\n    if amount >= 100 {\n        amount - discount\n    } else {\n        amount\n    }\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_compute_net() {\n        assert_eq!(compute_net(100, 15), 85);\n        assert_eq!(compute_net(99, 15), 99);\n        assert_eq!(compute_net(120, 10), 110);\n    }\n}\n",
            },
        },
    ]


def _protocol_v1_cases() -> list[dict[str, Any]]:
    py_exe = os.path.realpath(sys.executable).replace("\\", "/")
    adapter_src = (REPO_ROOT / "examples" / "protocol_adapter_python.py").read_text(encoding="utf-8")
    toml_cfg = (
        f"[runners]\nsandbox = true\n"
        f"[runners.protocol.py_ref]\n"
        f'extensions = [".py"]\n'
        f'command = ["{py_exe}", "scripts/protocol_adapter_python.py"]\n'
        f"timeout_secs = 60\n"
    )
    return [
        {
            "id": "B1-15_protocol_v1_weak_100cov",
            "lang": "Protocol v1 (Python ref)",
            "engine": "json_protocol_v1",
            "kind": "weak_fake_100cov",
            "trust_repo_config": True,
            "expect_grade_in": ["BRONZE", "SILVER"],
            "target": "FUNC:qualifies_discount",
            "source_file": "src/discount.py",
            "test_target": "tests/test_discount.py",
            "files": {
                "rebut.toml": toml_cfg,
                "scripts/protocol_adapter_python.py": adapter_src,
                "src/__init__.py": "",
                "src/discount.py": "def qualifies_discount(total: int) -> bool:\n    return total >= 100\n",
                "tests/test_discount.py": "from src.discount import qualifies_discount\ndef test_discount():\n    assert qualifies_discount(150) is True\n    assert qualifies_discount(50) is False\n",
            },
        },
        {
            "id": "B1-16_protocol_v1_titanium_strong",
            "lang": "Protocol v1 (Python ref)",
            "engine": "json_protocol_v1",
            "kind": "strong_titanium",
            "trust_repo_config": True,
            "expect_grade_in": ["TITANIUM"],
            "target": "FUNC:apply_discount",
            "source_file": "src/pricing.py",
            "test_target": "tests/test_pricing.py",
            "files": {
                "rebut.toml": toml_cfg,
                "scripts/protocol_adapter_python.py": adapter_src,
                "src/__init__.py": "",
                "src/pricing.py": "def apply_discount(total: int, vip: bool) -> int:\n    if total >= 100 and vip:\n        return total - 20\n    return total\n",
                "tests/test_pricing.py": "from src.pricing import apply_discount\ndef test_discount():\n    assert apply_discount(100, True) == 80\n    assert apply_discount(99, True) == 99\n    assert apply_discount(100, False) == 100\n    assert apply_discount(50, False) == 50\n",
            },
        },
    ]


def _run_protocol_fail_closed_controls(rebut_bin: Path) -> dict[str, Any]:
    py_exe = os.path.realpath(sys.executable).replace("\\", "/")
    controls = [
        ("FC-01_compile_error_unviable", '{"protocol_version":"1","status":"compile_error","tests_executed":0,"duration_ms":5,"failure_excerpt":"syntax error"}', "unviable"),
        ("FC-02_failed_zero_tests", '{"protocol_version":"1","status":"failed","tests_executed":0,"duration_ms":5}', "infra_error"),
        ("FC-03_passed_zero_tests", '{"protocol_version":"1","status":"passed","tests_executed":0,"duration_ms":5}', "infra_error"),
        ("FC-04_timeout_never_killed", '{"protocol_version":"1","status":"timeout","tests_executed":0,"duration_ms":500}', "infra_error"),
        ("FC-05_infra_error_status", '{"protocol_version":"1","status":"infra_error","tests_executed":0,"duration_ms":5,"failure_excerpt":"runner down"}', "infra_error"),
        ("FC-06_wrong_protocol_version", '{"protocol_version":"2","status":"failed","tests_executed":1,"duration_ms":5}', "infra_error"),
    ]
    rows = []
    passed_n = 0
    for cid, mutant_resp, expected_mode in controls:
        with tempfile.TemporaryDirectory(prefix=f"rebut_fc_{cid}_") as td:
            proj = Path(td) / "proj"
            state = Path(td) / "state"
            (proj / "scripts").mkdir(parents=True)
            state.mkdir()
            (proj / "scripts" / "mock_adapter.py").write_text(
                f"import json, sys\nreq = json.loads(sys.stdin.read())\n"
                f"if req['phase'] == 'baseline':\n"
                f"    sys.stdout.write(json.dumps({{'protocol_version':'1','status':'passed','tests_executed':1,'duration_ms':5}}))\n"
                f"else:\n"
                f"    sys.stdout.write({mutant_resp!r})\n",
                encoding="utf-8",
            )
            (proj / "rebut.toml").write_text(
                f'[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [".java"]\ncommand = ["{py_exe}", "scripts/mock_adapter.py"]\n',
                encoding="utf-8",
            )
            (proj / "Calc.java").write_text("public class Calc { public static int f(int x) { return x >= 5 ? x + 1 : x; } }\n", encoding="utf-8")
            (proj / "CalcTest.java").write_text("public class CalcTest { void t() { assertEquals(6, Calc.f(5)); } }\n", encoding="utf-8")

            rc, out, _err, ms, rss = run_rebut_measured(
                rebut_bin,
                [
                    "verify-proof", "--path", str(proj), "--target", "FILE:Calc.java",
                    "--test", "CalcTest.java", "--file", "Calc.java",
                    "--mutation-check", "--max-mutants", "2", "--trust-repo-config", "--json",
                ],
                env_overrides={"REBUT_STATE_DIR": str(state)},
                timeout=60,
            )
            obj = parse_json_output(out) or {}
            mp = obj.get("mutation_proof") or {}
            dcounts = _parse_mutation_details(mp)
            gate_st = str(mp.get("mutation_gate_status") or "")
            if expected_mode == "unviable":
                ok = dcounts["killed"] == 0 and dcounts["unviable"] >= 1
            else:
                ok = dcounts["killed"] == 0 and gate_st == "infra_error" and obj.get("proof_status") == "fail"
            if ok:
                passed_n += 1
            rows.append(
                {
                    "id": cid,
                    "expected_mode": expected_mode,
                    "gate_status": gate_st,
                    "killed": dcounts["killed"],
                    "unviable": dcounts["unviable"],
                    "infra_err": dcounts["infra_err"],
                    "passed": ok,
                    "wall_ms": round(ms, 2),
                }
            )
            print(f"  [FC {cid}] gate={gate_st} killed={dcounts['killed']} unviable={dcounts['unviable']} passed={ok}", flush=True)
    return {
        "total": len(controls),
        "passed": passed_n,
        "pass_rate_pct": round(100.0 * passed_n / max(1, len(controls)), 2),
        "controls": rows,
    }


def run_test_b1(rebut_bin: Path) -> dict[str, Any]:
    runtimes = _detect_runtimes()
    cases = _core4_native_cases() + _protocol_v1_cases()
    print(f"\n=== TEST B1: {len(cases)} Live Core-4 + Protocol v1 Mutation Sandboxes (runtimes={runtimes}) ===", flush=True)
    t0 = time.perf_counter()
    before_tmp = snapshot_rebut_temp_dirs()

    rows: list[dict[str, Any]] = []
    tot_killed = tot_survived = tot_unviable = tot_infra = tot_witnessed = tot_rt_wit = tot_hint_wit = 0
    weak_total = weak_caught = strong_total = strong_titanium = isolated_n = 0
    wall_ms_list: list[float] = []
    rss_list: list[float | None] = []

    for case in cases:
        lang = case["lang"]
        if lang in runtimes and not runtimes[lang]:
            rows.append({"id": case["id"], "language": lang, "skipped": True, "reason": "runtime_unavailable"})
            continue

        with tempfile.TemporaryDirectory(prefix=f"rebut_b1_{case['id']}_") as td:
            proj = Path(td) / "proj"
            state = Path(td) / "state"
            proj.mkdir()
            state.mkdir()
            for rel, txt in case["files"].items():
                p = proj / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8", newline="\n")

            before_sha = _dir_sha256_manifest(proj)
            cmd = [
                "verify-proof",
                "--path", str(proj),
                "--target", case["target"],
                "--test", case["test_target"],
                "--file", case["source_file"],
                "--mutation-check",
                "--max-mutants", "6",
                "--json",
            ]
            if case.get("trust_repo_config"):
                cmd.append("--trust-repo-config")

            env = {"REBUT_STATE_DIR": str(state), "CARGO_BUILD_JOBS": "2", "RAYON_NUM_THREADS": "2"}
            rc, out, stderr, wall_ms, peak_rss = run_rebut_measured(rebut_bin, cmd, env_overrides=env, timeout=180)
            after_sha = _dir_sha256_manifest(proj)
            live_untouched = before_sha == after_sha
            if live_untouched:
                isolated_n += 1

            obj = parse_json_output(out) or {}
            grade = str(obj.get("proof_grade") or "UNKNOWN")
            mp = obj.get("mutation_proof") or {}
            dc = _parse_mutation_details(mp)
            mm = mutation_metrics(dc["killed"], dc["survived"], dc["unviable"], dc["infra_err"])

            tot_killed += dc["killed"]
            tot_survived += dc["survived"]
            tot_unviable += dc["unviable"]
            tot_infra += dc["infra_err"]
            tot_witnessed += dc["witnessed_survivors"]
            tot_rt_wit += dc["runtime_witnessed_survivors"]
            tot_hint_wit += dc["hint_witnessed_survivors"]
            wall_ms_list.append(wall_ms)
            rss_list.append(peak_rss)

            matched = grade in case["expect_grade_in"]
            if case["kind"] == "weak_fake_100cov":
                weak_total += 1
                if matched:
                    weak_caught += 1
            else:
                strong_total += 1
                if matched:
                    strong_titanium += 1

            rows.append(
                {
                    "id": case["id"],
                    "language": lang,
                    "engine": mp.get("execution_mode") or case["engine"],
                    "kind": case["kind"],
                    "exit_code": rc,
                    "proof_grade": grade,
                    "expected_grades": case["expect_grade_in"],
                    "verdict_matched": matched,
                    "mutation": mm,
                    "witnessed_survivors": dc["witnessed_survivors"],
                    "runtime_witnessed_survivors": dc["runtime_witnessed_survivors"],
                    "hint_witnessed_survivors": dc["hint_witnessed_survivors"],
                    "clean_tree_preserved": live_untouched,
                    "wall_ms": round(wall_ms, 2),
                    "peak_rss_mib": peak_rss,
                }
            )
            print(
                f"  [{case['id']}] grade={grade} ms={mm['ms_viable_pct']}% ({dc['killed']}/{mm['viable']}) "
                f"rt_wit={dc['runtime_witnessed_survivors']}/{dc['survived']} (all={dc['witnessed_survivors']}) clean={live_untouched} {wall_ms:.0f}ms matched={matched}",
                flush=True,
            )

    fc = _run_protocol_fail_closed_controls(rebut_bin)
    after_tmp = snapshot_rebut_temp_dirs()
    leaks = count_sandbox_leaks(before_tmp, after_tmp)

    exec_rows = [r for r in rows if not r.get("skipped")]
    agg_mm = mutation_metrics(tot_killed, tot_survived, tot_unviable, tot_infra)
    weak_catch_pct = round(100.0 * weak_caught / max(1, weak_total), 2)
    strong_tit_pct = round(100.0 * strong_titanium / max(1, strong_total), 2)
    clean_tree_pct = round(100.0 * isolated_n / max(1, len(exec_rows)), 2)
    wit_cov_pct = round(100.0 * tot_witnessed / max(1, tot_survived), 2) if tot_survived > 0 else 100.0
    rt_wit_cov_pct = round(100.0 * tot_rt_wit / max(1, tot_survived), 2) if tot_survived > 0 else 100.0

    hypotheses = [
        check_hypothesis("H-B1-1", "100%-Coverage Weak Suites Caught == 100.0%", "weak_catch_pct", weak_catch_pct, "==", 100.0, "%", note=f"{weak_caught}/{weak_total} vs Plain CI 0/{weak_total}"),
        check_hypothesis("H-B1-2", "Strong TITANIUM Suites Matched == 100.0%", "strong_titanium_pct", strong_tit_pct, "==", 100.0, "%", note=f"{strong_titanium}/{strong_total}"),
        check_hypothesis("H-B1-3", "0-Byte Live-Tree CleanTree% == 100.0%", "clean_tree_pct", clean_tree_pct, "==", 100.0, "%", note=f"{isolated_n}/{len(exec_rows)}"),
        check_hypothesis("H-B1-4", "OS Temp Sandbox Leak Count == 0", "sandbox_leak_count", leaks["leak_count"], "==", 0, "dirs"),
        check_hypothesis("H-B1-5", "Protocol v1 Fail-Closed Controls == 100.0%", "protocol_fail_closed_pct", fc["pass_rate_pct"], "==", 100.0, "%", note=f"{fc['passed']}/{fc['total']}"),
        check_hypothesis("H-B1-6", "Runtime Counterexample Witness Coverage >= 75.0%", "runtime_witness_coverage_pct", rt_wit_cov_pct, ">=", 75.0, "%", note=f"{tot_rt_wit}/{tot_survived} runtime + {tot_hint_wit} Tier-B hints"),
    ]

    return {
        "test_id": "Test B1",
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "runtimes_available": runtimes,
        "summary": {
            "projects_executed": len(exec_rows),
            "weak_100cov_total": weak_total,
            "weak_100cov_caught": weak_caught,
            "weak_100cov_catch_pct": weak_catch_pct,
            "weak_100cov_plain_ci_caught": 0,
            "strong_titanium_total": strong_total,
            "strong_titanium_matched": strong_titanium,
            "strong_titanium_pct": strong_tit_pct,
            "aggregate_mutation": agg_mm,
            "witnessed_survivors": tot_witnessed,
            "runtime_witnessed_survivors": tot_rt_wit,
            "hint_witnessed_survivors": tot_hint_wit,
            "total_survivors": tot_survived,
            "witness_coverage_pct": wit_cov_pct,
            "runtime_witness_coverage_pct": rt_wit_cov_pct,
            "clean_tree_repos": isolated_n,
            "clean_tree_pct": clean_tree_pct,
            "sandbox_leaks": leaks,
            "wall_ms": latency_stats(wall_ms_list),
            "peak_rss_mib": peak_rss_summary(rss_list),
        },
        "protocol_v1_fail_closed": fc,
        "hypotheses": hypotheses,
        "projects": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Pillar B (Test B1): Core-4 + Protocol v1 Live Mutation Sandboxes")
    ap.add_argument("--rebut-bin", default=None)
    ap.add_argument("--out", default=str(RESULTS_DIR / "pillar_b_mutation.json"))
    args = ap.parse_args()

    rebut_bin = Path(args.rebut_bin).resolve() if args.rebut_bin else resolve_rebut_bin()
    res = run_test_b1(rebut_bin)
    payload = {
        "pillar": "B",
        "name": "Mutation & Oracle Adequacy — Live Sandboxes (Test B1)",
        "meta": machine_metadata(rebut_bin),
        "test_b1_live_sandboxes": res,
        "all_hypotheses_passed": all(h["status"] == "PASS" for h in res["hypotheses"]),
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Pillar B (Test B1) to {args.out} (all_hypotheses_passed={payload['all_hypotheses_passed']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
