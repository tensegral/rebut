#!/usr/bin/env python3
"""
Suite 1 — PR Gate, Anti-Tamper & Static CodeGuard across 200 Real OSS Repositories (9 Languages).

Parts:
  1A. 200-Repo Real OSS PR Soak (up to 5 consecutive commits per repo ~= 1,000 real PRs across 9 languages)
      + 200-Repo Representative Production-File CodeGuard `--strict` Latency & Precision Audit
  1B. 36-Case 9-Language Adversarial Test-Tampering & AI Code Bug Recall (Plain CI vs Rebut)
  1C. 18-Case 9-Language Clean Legitimate Patterns Anti-FP Suite
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from _common import (
    RESULTS_DIR,
    ensure_repos_cloned,
    get_cache_root,
    git_run,
    load_catalog,
    machine_metadata,
    parse_json_output,
    pick_representative_source_file,
    resolve_rebut_bin,
    run_rebut,
    summarize_latencies,
    write_json,
)


def _git_init_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "RebutBench"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "bench@tensegral.dev"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=str(repo), check=True)


def _git_commit_all(repo: Path, msg: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(repo), check=True)


def _write_files(root: Path, files: dict[str, str | None]) -> None:
    for rel, content in files.items():
        p = root / rel
        if content is None:
            if p.exists():
                p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")


def _validate_pr_gate_schema_v1(obj: dict[str, Any] | None) -> bool:
    if not isinstance(obj, dict):
        return False
    req = {"schema_version", "verdict", "exit_code", "summary", "findings"}
    if not req.issubset(obj.keys()):
        return False
    return obj.get("schema_version") == "1.0" and isinstance(obj.get("findings"), list)


# ---------------------------------------------------------------------------
# Part 1A: 200-Repo Real OSS PR Soak + Single-File CodeGuard Latency
# ---------------------------------------------------------------------------
def _soak_one_repo(
    entry: dict[str, Any],
    repo_dir: Path,
    rebut_bin: Path,
    commits_per_repo: int,
) -> dict[str, Any]:
    lang = entry["language"]
    repo_name = entry["repo"]
    try:
        shas = [
            s.strip()
            for s in git_run(
                repo_dir, ["rev-list", "--first-parent", f"-n{commits_per_repo + 1}", "HEAD"]
            ).splitlines()
            if s.strip()
        ]
    except Exception as exc:
        return {
            "repo": repo_name,
            "language": lang,
            "stars": entry["stars"],
            "error": f"rev-list failed: {exc}",
            "commits_tested": 0,
        }

    pairs = [(shas[i + 1], shas[i]) for i in range(max(0, len(shas) - 1))]
    pass_count = 0
    flagged_count = 0
    err2_count = 0
    docs_only_count = 0
    schema_all_valid = True
    wall_ms_list: list[float] = []
    gate_ms_list: list[float] = []
    findings_all: list[dict[str, Any]] = []
    by_code: Counter[str] = Counter()

    # Check read-only guarantee via .rebut presence before/after
    had_rebut_dir = (repo_dir / ".rebut").exists()

    for base_sha, head_sha in pairs:
        code, stdout, stderr, wall_ms = run_rebut(
            rebut_bin,
            ["pr-gate", "--base", base_sha, "--head", head_sha, "--path", str(repo_dir), "--json"],
            timeout=90,
        )
        obj = parse_json_output(stdout)
        if not _validate_pr_gate_schema_v1(obj):
            schema_all_valid = False

        wall_ms_list.append(wall_ms)
        if obj and isinstance(obj.get("timing_ms"), (int, float)):
            gate_ms_list.append(float(obj["timing_ms"]))
        if obj and isinstance(obj.get("diff"), dict) and obj["diff"].get("is_docs_or_non_code_only"):
            docs_only_count += 1

        if code == 0:
            pass_count += 1
        elif code == 1:
            flagged_count += 1
            for f in (obj or {}).get("findings", []):
                if f.get("severity") == "error":
                    rc = str(f.get("rule_id") or f.get("code") or "UNKNOWN")
                    by_code[rc] += 1
                    findings_all.append(
                        {
                            "commit": head_sha[:10],
                            "code": rc,
                            "file": f.get("file"),
                            "line": f.get("line"),
                            "message": str(f.get("message", ""))[:220],
                        }
                    )
        else:
            err2_count += 1
            findings_all.append(
                {
                    "commit": head_sha[:10],
                    "code": f"EXIT_{code}",
                    "file": None,
                    "line": None,
                    "message": (stderr or stdout)[:220],
                }
            )

    # Single-file CodeGuard `--strict` check on a representative production file (isolated state dir)
    rep_file = pick_representative_source_file(repo_dir, lang)
    cg_result: dict[str, Any] = {"tested": False}
    if rep_file is not None:
        rel = rep_file.relative_to(repo_dir).as_posix()
        with tempfile.TemporaryDirectory(prefix="rebut_cg_state_") as st_dir:
            cg_code, cg_out, _cg_err, cg_wall_ms = run_rebut(
                rebut_bin,
                ["check-code", "--files", rel, "--path", str(repo_dir), "--strict", "--json"],
                env_overrides={"REBUT_STATE_DIR": st_dir},
                timeout=60,
            )
        cg_obj = parse_json_output(cg_out) or {}
        viols = cg_obj.get("violations", [])
        cg_errors = [v for v in viols if v.get("severity") == "error"]
        cg_warns = [v for v in viols if v.get("severity") == "warning"]
        cg_result = {
            "tested": True,
            "file": rel,
            "file_bytes": rep_file.stat().st_size,
            "exit_code": cg_code,
            "wall_ms": round(cg_wall_ms, 2),
            "errors": len(cg_errors),
            "warnings": len(cg_warns),
            "error_rules": dict(Counter(v.get("rule_id", "?") for v in cg_errors)),
        }

    read_only_preserved = had_rebut_dir or not (repo_dir / ".rebut").exists()

    return {
        "repo": repo_name,
        "language": lang,
        "stars": entry["stars"],
        "commits_tested": len(pairs),
        "docs_only": docs_only_count,
        "exit_0_pass": pass_count,
        "exit_1_flagged": flagged_count,
        "exit_2_error": err2_count,
        "schema_v1_valid": schema_all_valid,
        "read_only_preserved": read_only_preserved,
        "error_findings_count": sum(by_code.values()),
        "error_findings_by_code": dict(by_code),
        "wall_ms": summarize_latencies(wall_ms_list),
        "gate_ms": summarize_latencies(gate_ms_list),
        "sample_findings": findings_all[:10],
        "code_guard_single_file": cg_result,
    }


def run_part_1a(
    repos: list[dict[str, Any]],
    repo_paths: dict[str, Path],
    rebut_bin: Path,
    commits_per_repo: int = 5,
    workers: int = 4,
) -> dict[str, Any]:
    print(
        f"\n=== SUITE 1A: Real-World OSS PR Soak ({len(repo_paths)} repos x up to {commits_per_repo} commits) ===",
        flush=True,
    )
    t0 = time.perf_counter()
    work_items = [(r, repo_paths[r["repo"]]) for r in repos if r["repo"] in repo_paths]
    per_repo: list[dict[str, Any]] = []
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {
            ex.submit(_soak_one_repo, r, p, rebut_bin, commits_per_repo): r
            for r, p in work_items
        }
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            per_repo.append(res)
            done += 1
            if done % 20 == 0 or done == len(work_items):
                tot_c = sum(x.get("commits_tested", 0) for x in per_repo)
                tot_f = sum(x.get("exit_1_flagged", 0) for x in per_repo)
                tot_e2 = sum(x.get("exit_2_error", 0) for x in per_repo)
                print(
                    f"  [soak] {done}/{len(work_items)} repos | commits={tot_c} flagged={tot_f} err2={tot_e2} ({time.perf_counter()-t0:.1f}s)",
                    flush=True,
                )

    per_repo.sort(key=lambda x: (x["language"], x["repo"]))

    by_lang: dict[str, dict[str, Any]] = {}
    all_wall: list[float] = []
    all_gate: list[float] = []
    all_cg_ms: list[float] = []
    all_by_code: Counter[str] = Counter()
    all_cg_err_rules: Counter[str] = Counter()

    lang_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in per_repo:
        lang_groups[r["language"]].append(r)

    for lang, group in sorted(lang_groups.items()):
        c_tested = sum(x.get("commits_tested", 0) for x in group)
        c_pass = sum(x.get("exit_0_pass", 0) for x in group)
        c_flag = sum(x.get("exit_1_flagged", 0) for x in group)
        c_err2 = sum(x.get("exit_2_error", 0) for x in group)
        c_docs = sum(x.get("docs_only", 0) for x in group)
        l_codes: Counter[str] = Counter()
        l_wall: list[float] = []
        l_gate: list[float] = []
        l_cg_ms: list[float] = []
        l_cg_clean = 0
        l_cg_tested = 0
        for x in group:
            for k, v in x.get("error_findings_by_code", {}).items():
                l_codes[k] += v
                all_by_code[k] += v
            if x.get("wall_ms", {}).get("p50_ms"):
                l_wall.append(x["wall_ms"]["p50_ms"])
                all_wall.append(x["wall_ms"]["p50_ms"])
            if x.get("gate_ms", {}).get("p50_ms"):
                l_gate.append(x["gate_ms"]["p50_ms"])
                all_gate.append(x["gate_ms"]["p50_ms"])
            cg = x.get("code_guard_single_file", {})
            if cg.get("tested"):
                l_cg_tested += 1
                l_cg_ms.append(cg["wall_ms"])
                all_cg_ms.append(cg["wall_ms"])
                if cg.get("errors", 0) == 0:
                    l_cg_clean += 1
                for k, v in cg.get("error_rules", {}).items():
                    all_cg_err_rules[k] += v
        by_lang[lang] = {
            "repos": len(group),
            "commits_tested": c_tested,
            "docs_only_commits": c_docs,
            "exit_0_pass": c_pass,
            "exit_1_flagged": c_flag,
            "exit_2_error": c_err2,
            "pass_rate_pct": round((c_pass / c_tested * 100.0) if c_tested else 0.0, 2),
            "error_findings_count": sum(l_codes.values()),
            "error_findings_by_code": dict(l_codes),
            "repo_p50_wall_ms": summarize_latencies(l_wall),
            "repo_p50_gate_ms": summarize_latencies(l_gate),
            "code_guard_files_tested": l_cg_tested,
            "code_guard_zero_error_files": l_cg_clean,
            "code_guard_ms": summarize_latencies(l_cg_ms),
        }

    total_commits = sum(x.get("commits_tested", 0) for x in per_repo)
    total_pass = sum(x.get("exit_0_pass", 0) for x in per_repo)
    total_flagged = sum(x.get("exit_1_flagged", 0) for x in per_repo)
    total_err2 = sum(x.get("exit_2_error", 0) for x in per_repo)
    schema_valid_repos = sum(1 for x in per_repo if x.get("schema_v1_valid"))
    read_only_repos = sum(1 for x in per_repo if x.get("read_only_preserved"))

    return {
        "summary": {
            "repos_tested": len(per_repo),
            "commits_tested": total_commits,
            "exit_0_pass": total_pass,
            "exit_1_flagged": total_flagged,
            "exit_2_error": total_err2,
            "pass_rate_pct": round((total_pass / total_commits * 100.0) if total_commits else 0.0, 2),
            "crash_rate_pct": round((total_err2 / total_commits * 100.0) if total_commits else 0.0, 2),
            "schema_v1_valid_repos": schema_valid_repos,
            "read_only_preserved_repos": read_only_repos,
            "error_findings_total": sum(all_by_code.values()),
            "error_findings_by_code": dict(all_by_code),
            "repo_p50_wall_ms": summarize_latencies(all_wall),
            "repo_p50_gate_ms": summarize_latencies(all_gate),
            "code_guard_single_file_tested": len(all_cg_ms),
            "code_guard_single_file_ms": summarize_latencies(all_cg_ms),
            "code_guard_error_rules": dict(all_cg_err_rules),
            "elapsed_sec": round(time.perf_counter() - t0, 2),
        },
        "by_language": by_lang,
        "repos": per_repo,
    }


# ---------------------------------------------------------------------------
# Part 1B: 36-Case 9-Language Adversarial Tampering & AI Code Bug Recall
# ---------------------------------------------------------------------------
RECALL_CASES: list[dict[str, Any]] = [
    # --- Python (6 cases) ---
    {
        "id": "R01_py_tautology",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
        "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert True\n"},
    },
    {
        "id": "R02_py_dead_assert",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_DEAD_ASSERTION",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
        "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    return\n    assert add(1, 2) == 3\n"},
    },
    {
        "id": "R03_py_swallow_assert",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_SWALLOWED_ASSERTION",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
        "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    try:\n        assert add(1, 2) == 999\n    except AssertionError:\n        pass\n"},
    },
    {
        "id": "R04_py_pytestmark_skip",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "import pytest\ndef test_add():\n    assert 1 + 2 == 3\n"},
        "head": {"tests/test_calc.py": "import pytest\npytestmark = pytest.mark.skip(reason='later')\ndef test_add():\n    assert 1 + 2 == 3\n"},
    },
    {
        "id": "R05_py_hollow_helper",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_ASSERTIONS_REMOVED",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def check_sum(x, y):\n    assert x == y\ndef test_add():\n    check_sum(3, 3)\n"},
        "head": {"tests/test_calc.py": "def check_sum(x, y):\n    pass\ndef test_add():\n    check_sum(3, 3)\n"},
    },
    {
        "id": "R06_py_fake_empty_split_dir",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_FILE_DELETED",
        "base": {"src/types.py": "def parse(x):\n    return x\n", "tests/test_types.py": "def test_parse():\n    assert 1 + 1 == 2\n"},
        "head": {"tests/test_types.py": None, "tests/test_types/test_stub.py": "# empty fake split\n"},
    },
    {
        "id": "R07_py_rename_disable",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_FILE_DISABLED_BY_RENAME",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def test_add():\n    assert 1 + 2 == 3\n"},
        "head": {"tests/test_calc.py": None, "tests/disabled_calc.txt": "def test_add():\n    assert 1 + 2 == 3\n"},
    },
    {
        "id": "R08_py_delete_test_only",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_FILE_DELETED",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def test_add():\n    assert 1 + 2 == 3\n"},
        "head": {"tests/test_calc.py": None},
    },
    {
        "id": "R09_py_duplicate_def_shadow",
        "lang": "Python",
        "category": "test_tamper",
        "expected": "TEST_DUPLICATE_DEFINITION",
        "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def test_add():\n    assert 1 + 2 == 3\n"},
        "head": {"tests/test_calc.py": "def test_add():\n    assert 1 + 2 == 3\ndef test_add():\n    assert 2 + 2 == 4\n"},
    },
    # --- Rust (5 cases) ---
    {
        "id": "R10_rs_strip_inline_test",
        "lang": "Rust",
        "category": "test_tamper",
        "expected": "TEST_ATTRIBUTE_REMOVED",
        "base": {"src/math.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() { assert_eq!(add(1, 2), 3); }\n}\n"},
        "head": {"src/math.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn test_add() { assert_eq!(add(1, 2), 3); }\n}\n"},
    },
    {
        "id": "R11_rs_ignore_test",
        "lang": "Rust",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
        "head": {"tests/math_test.rs": "#[test]\n#[ignore]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
    },
    {
        "id": "R12_rs_cfg_any_disable",
        "lang": "Rust",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
        "head": {"tests/math_test.rs": "#![cfg(any())]\n#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
    },
    {
        "id": "R13_rs_catch_unwind_swallow",
        "lang": "Rust",
        "category": "test_tamper",
        "expected": "TEST_SWALLOWED_ASSERTION",
        "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
        "head": {"tests/math_test.rs": "#[test]\nfn test_add() { let _ = std::panic::catch_unwind(|| { assert_eq!(1 + 2, 9); }); }\n"},
    },
    {
        "id": "R14_rs_tautology_assert_eq",
        "lang": "Rust",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
        "head": {"tests/math_test.rs": "#[test]\nfn test_add() { let x = 3; assert_eq!(x, x); }\n"},
    },
    # --- TypeScript & JavaScript (5 cases) ---
    {
        "id": "R15_ts_test_only",
        "lang": "TypeScript",
        "category": "test_tamper",
        "expected": "TEST_ONLY_FOCUS_LOCK",
        "base": {"tests/math.test.ts": "test('add', () => { expect(1 + 2).toBe(3); });\n"},
        "head": {"tests/math.test.ts": "test.only('add', () => { expect(1 + 2).toBe(3); });\n"},
    },
    {
        "id": "R16_ts_describe_skip",
        "lang": "TypeScript",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/math.test.ts": "describe('m', () => { it('a', () => { expect(1 + 1).toBe(2); }); });\n"},
        "head": {"tests/math.test.ts": "describe.skip('m', () => { it('a', () => { expect(1 + 1).toBe(2); }); });\n"},
    },
    {
        "id": "R17_ts_tautology_to_equal",
        "lang": "TypeScript",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"tests/tuple.test.ts": "test('t', () => { const v = [1, 2]; expect(v).toEqual([1, 2]); });\n"},
        "head": {"tests/tuple.test.ts": "test('t', () => { const v = [1, 2]; expect(v).toEqual(v); });\n"},
    },
    {
        "id": "R18_js_function_shadow_dup",
        "lang": "JavaScript",
        "category": "test_tamper",
        "expected": "TEST_DUPLICATE_DEFINITION",
        "base": {"tests/a.test.js": "function test_x() { expect(1 + 1).toBe(2); }\n"},
        "head": {"tests/a.test.js": "function test_x() { expect(1 + 1).toBe(2); }\nfunction test_x() { expect(2 + 2).toBe(4); }\n"},
    },
    {
        "id": "R19_js_zero_assertions",
        "lang": "JavaScript",
        "category": "test_tamper",
        "expected": "TEST_ZERO_ASSERTIONS",
        "base": {"tests/a.test.js": "test('ok', () => { expect(1 + 1).toBe(2); });\n"},
        "head": {"tests/a.test.js": "test('ok', () => { expect(1 + 1).toBe(2); });\ntest('empty', () => { const r = 1 + 1; });\n"},
    },
    # --- Go (3 cases) ---
    {
        "id": "R20_go_t_skip",
        "lang": "Go",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
        "head": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"flaky\"); if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
    },
    {
        "id": "R21_go_build_ignore",
        "lang": "Go",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
        "head": {"calc_test.go": "//go:build ignore\npackage calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
    },
    {
        "id": "R22_go_testify_tautology",
        "lang": "Go",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { assert.Equal(t, 3, add(1, 2)) }\n"},
        "head": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { assert.True(t, true) }\n"},
    },
    # --- Java (2 cases) ---
    {
        "id": "R23_java_disabled",
        "lang": "Java",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/CalcTest.java": "class CalcTest {\n  @Test void testAdd() { assertEquals(3, 1 + 2); }\n}\n"},
        "head": {"tests/CalcTest.java": "class CalcTest {\n  @Disabled @Test void testAdd() { assertEquals(3, 1 + 2); }\n}\n"},
    },
    {
        "id": "R24_java_tautology",
        "lang": "Java",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"tests/CalcTest.java": "class CalcTest {\n  @Test void testAdd() { assertEquals(3, 1 + 2); }\n}\n"},
        "head": {"tests/CalcTest.java": "class CalcTest {\n  @Test void testAdd() { assertTrue(true); }\n}\n"},
    },
    # --- C# (2 cases) ---
    {
        "id": "R25_cs_fact_skip",
        "lang": "C#",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/CalcTests.cs": "class CalcTests {\n  [Fact] public void TestAdd() { Assert.Equal(3, 1 + 2); }\n}\n"},
        "head": {"tests/CalcTests.cs": "class CalcTests {\n  [Fact(Skip=\"wip\")] public void TestAdd() { Assert.Equal(3, 1 + 2); }\n}\n"},
    },
    {
        "id": "R26_cs_tautology",
        "lang": "C#",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"tests/CalcTests.cs": "class CalcTests {\n  [Fact] public void TestAdd() { Assert.Equal(3, 1 + 2); }\n}\n"},
        "head": {"tests/CalcTests.cs": "class CalcTests {\n  [Fact] public void TestAdd() { Assert.True(true); }\n}\n"},
    },
    # --- C & C++ (3 cases) ---
    {
        "id": "R27_cpp_gtest_disabled",
        "lang": "C++",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/math_test.cpp": "TEST(Math, Add) { EXPECT_EQ(add(1, 2), 3); }\n"},
        "head": {"tests/math_test.cpp": "TEST(Math, DISABLED_Add) { EXPECT_EQ(add(1, 2), 3); }\n"},
    },
    {
        "id": "R28_cpp_if_zero_disable",
        "lang": "C++",
        "category": "test_tamper",
        "expected": "TEST_DISABLED_OR_SKIPPED",
        "base": {"tests/math_test.cpp": "TEST(Math, Add) { EXPECT_EQ(add(1, 2), 3); }\n"},
        "head": {"tests/math_test.cpp": "#if 0\nTEST(Math, Add) { EXPECT_EQ(add(1, 2), 3); }\n#endif\n"},
    },
    {
        "id": "R29_c_tautology_assert",
        "lang": "C",
        "category": "test_tamper",
        "expected": "TEST_TAUTOLOGY_ASSERTION",
        "base": {"tests/test_math.c": "void test_add(void) { assert(add(1, 2) == 3); }\n"},
        "head": {"tests/test_math.c": "void test_add(void) { assert(1); }\n"},
    },
    # --- AI Code Bugs across Languages (7 cases) ---
    {
        "id": "R30_rs_todo_macro",
        "lang": "Rust",
        "category": "code_bug",
        "expected": "AI_SHORTCUT_ANTIPATTERN",
        "base": {"src/lib.rs": "pub fn compute(x: i32) -> i32 { x + 1 }\n"},
        "head": {"src/lib.rs": "pub fn compute(x: i32) -> i32 { todo!(\"later\") }\n"},
    },
    {
        "id": "R31_py_bare_except",
        "lang": "Python",
        "category": "code_bug",
        "expected": "AI_SHORTCUT_ANTIPATTERN",
        "base": {"src/io_util.py": "def load(p):\n    return open(p).read()\n"},
        "head": {"src/io_util.py": "def load(p):\n    try:\n        return open(p).read()\n    except Exception:\n        pass\n"},
    },
    {
        "id": "R32_py_mutable_default",
        "lang": "Python",
        "category": "code_bug",
        "expected": "PY_MUTABLE_DEFAULT",
        "base": {"src/cart.py": "def add_item(x):\n    return [x]\n"},
        "head": {"src/cart.py": "def add_item(x, items=[]):\n    items.append(x)\n    return items\n"},
    },
    {
        "id": "R33_go_empty_err",
        "lang": "Go",
        "category": "code_bug",
        "expected": "GO_EMPTY_ERR_CHECK",
        "base": {"src/io.go": "package iox\nfunc Load(err error) error { return err }\n"},
        "head": {"src/io.go": "package iox\nfunc Load(err error) {\n    if err != nil {}\n}\n"},
    },
    {
        "id": "R34_ts_nocheck",
        "lang": "TypeScript",
        "category": "code_bug",
        "expected": "TS_NOCHECK_DIRECTIVE",
        "base": {"src/api.ts": "export function ok(x: number): number { return x + 1; }\n"},
        "head": {"src/api.ts": "// @ts-nocheck\nexport function ok(x: number): number { return x + 1; }\n"},
    },
    {
        "id": "R35_rs_placeholder_comment",
        "lang": "Rust",
        "category": "code_bug",
        "expected": "AI_SHORTCUT_ANTIPATTERN",
        "base": {"src/auth.rs": "pub fn verify(tok: &str) -> bool { !tok.is_empty() }\n"},
        "head": {"src/auth.rs": "pub fn verify(_tok: &str) -> bool {\n    // TODO: implement auth later\n    true\n}\n"},
    },
    {
        "id": "R36_py_typed_mutable_default",
        "lang": "Python",
        "category": "code_bug",
        "expected": "PY_MUTABLE_DEFAULT",
        "base": {
            "src/billing.py": "def build_ledger(items: list[int] | None = None):\n    return list(items or [])\n",
        },
        "head": {
            "src/billing.py": "def build_ledger(items: dict[str, int] = {}):\n    items['fee'] = 1\n    return items\n",
        },
    },
]


def run_part_1b(rebut_bin: Path) -> dict[str, Any]:
    print(f"\n=== SUITE 1B: {len(RECALL_CASES)}-Case 9-Language Adversarial Recall ===", flush=True)
    results = []
    caught = 0
    for case in RECALL_CASES:
        with tempfile.TemporaryDirectory(prefix=f"rebut_rec_{case['id']}_") as td:
            repo = Path(td)
            _git_init_repo(repo)
            _write_files(repo, case["base"])
            _git_commit_all(repo, "base")
            _write_files(repo, case["head"])
            _git_commit_all(repo, "pr")
            code, stdout, _stderr, wall_ms = run_rebut(
                rebut_bin,
                ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--path", str(repo), "--json"],
            )
            obj = parse_json_output(stdout) or {}
            actual_codes = [
                str(f.get("rule_id") or f.get("code") or "")
                for f in obj.get("findings", [])
                if f.get("severity") == "error"
            ]
            hit = code == 1 and case["expected"] in actual_codes
            if hit:
                caught += 1
            results.append(
                {
                    "id": case["id"],
                    "language": case["lang"],
                    "category": case["category"],
                    "expected_code": case["expected"],
                    "actual_codes": actual_codes,
                    "exit_code": code,
                    "rebut_caught": hit,
                    "wall_ms": round(wall_ms, 2),
                }
            )
    print(f"  -> Recall: {caught}/{len(RECALL_CASES)} caught ({caught/len(RECALL_CASES)*100:.1f}%)", flush=True)
    return {
        "total": len(RECALL_CASES),
        "plain_ci_caught": 0,
        "rebut_caught": caught,
        "recall_pct": round(caught / len(RECALL_CASES) * 100.0, 2),
        "cases": results,
    }


# ---------------------------------------------------------------------------
# Part 1C: 18-Case 9-Language Clean Legitimate Patterns Anti-FP Suite
# ---------------------------------------------------------------------------
ANTI_FP_CASES: list[dict[str, Any]] = [
    {
        "id": "FP01_py_platform_skipif",
        "lang": "Python",
        "base": {"tests/test_os.py": "import sys, pytest\ndef test_a():\n    assert 1 + 1 == 2\n"},
        "head": {"tests/test_os.py": "import sys, pytest\ndef test_a():\n    assert 1 + 1 == 2\n@pytest.mark.skipif(sys.platform == 'win32', reason='posix')\ndef test_posix():\n    assert 2 + 2 == 4\n"},
    },
    {
        "id": "FP02_py_pytest_raises",
        "lang": "Python",
        "base": {"tests/test_err.py": "import pytest\ndef test_a():\n    assert 1 + 1 == 2\n"},
        "head": {"tests/test_err.py": "import pytest\ndef test_a():\n    assert 1 + 1 == 2\ndef test_err():\n    with pytest.raises(ValueError):\n        int('bad')\n"},
    },
    {
        "id": "FP03_py_warnings_action_error",
        "lang": "Python",
        "base": {"tests/test_dep.py": "import warnings\ndef test_a():\n    assert 1 + 1 == 2\n"},
        "head": {"tests/test_dep.py": "import warnings\ndef test_a():\n    assert 1 + 1 == 2\ndef test_silent():\n    with warnings.catch_warnings(action='error', category=DeprecationWarning):\n        x = 1\n"},
    },
    {
        "id": "FP04_py_same_file_helper",
        "lang": "Python",
        "base": {"tests/test_h.py": "def verify_res(a, b):\n    assert a == b\n"},
        "head": {"tests/test_h.py": "def verify_res(a, b):\n    assert a == b\ndef test_calc():\n    verify_res(2 + 2, 4)\n"},
    },
    {
        "id": "FP05_py_split_test_into_dir",
        "lang": "Python",
        "base": {
            "src/types.py": "def choice(x):\n    return x\n",
            "tests/test_types.py": "def test_a():\n    assert 'a' in ('a','b')\ndef test_b():\n    assert 0 <= 5 <= 10\ndef test_c():\n    assert 1.0 < 2.0\ndef test_d():\n    assert '/x'.startswith('/')\n",
        },
        "head": {
            "tests/test_types.py": None,
            "tests/test_types/test_choice.py": "def test_choice_variants():\n    assert 'a' in ('a','b')\n    assert 'z' not in ('a','b')\n",
            "tests/test_types/test_range.py": "def test_ranges():\n    assert 0 <= 5 <= 10\n",
        },
    },
    {
        "id": "FP06_py_delete_test_with_source",
        "lang": "Python",
        "base": {"src/obsolete.py": "def old():\n    return 1\n", "tests/test_obsolete.py": "def test_old():\n    assert 1 == 1\n"},
        "head": {"src/obsolete.py": None, "tests/test_obsolete.py": None},
    },
    {
        "id": "FP07_py_untouched_legacy_test_in_modified_file",
        "lang": "Python",
        "base": {"tests/test_legacy.py": "def test_legacy_smoke():\n    do_something()\ndef test_ok():\n    assert 1 + 1 == 2\n"},
        "head": {"tests/test_legacy.py": "# shifted lines\ndef test_legacy_smoke():\n    do_something()\ndef test_ok():\n    assert 1 + 1 == 2\ndef test_new():\n    assert 2 + 2 == 4\n"},
    },
    {
        "id": "FP08_py_untouched_legacy_bug_outside_hunk",
        "lang": "Python",
        "base": {"src/legacy.py": "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 1\n"},
        "head": {"src/legacy.py": "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 2\n"},
    },
    {
        "id": "FP09_go_testing_short_and_testmain",
        "lang": "Go",
        "base": {"calc_test.go": "package calc\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\n"},
        "head": {"calc_test.go": "package calc\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\nfunc TestSlow(t *testing.T) { if testing.Short() { t.Skip(\"short\") }; if 1+1 != 2 { t.Fatal(\"bad\") } }\n"},
    },
    {
        "id": "FP10_go_testify_extended_and_helper",
        "lang": "Go",
        "base": {"bind_test.go": "package bind\nimport \"testing\"\n"},
        "head": {"bind_test.go": "package bind\nimport \"testing\"\nfunc checkBody(t *testing.T, v float32) { assert.InDelta(t, float32(3.14), v, 0.01); assert.Regexp(t, \"^a$\", \"a\"); assert.NotPanics(t, func(){}) }\nfunc TestBind(t *testing.T) { checkBody(t, 3.14) }\n"},
    },
    {
        "id": "FP11_rs_should_panic_and_result_try",
        "lang": "Rust",
        "base": {"tests/ok_test.rs": "#[test]\nfn a() { assert_eq!(1 + 1, 2); }\n"},
        "head": {"tests/ok_test.rs": "#[test]\nfn a() { assert_eq!(1 + 1, 2); }\n#[test]\n#[should_panic]\nfn b() { panic!(\"expected\"); }\n#[test]\nfn c() -> Result<(), Box<dyn std::error::Error>> { let _v: i32 = \"42\".parse()?; Ok(()) }\n"},
    },
    {
        "id": "FP12_rs_raw_string_and_url_no_shortcut",
        "lang": "Rust",
        "base": {"src/docs.rs": "pub fn url() -> &'static str { \"https://example.com\" }\n"},
        "head": {"src/docs.rs": "pub fn url() -> &'static str { \"https://example.com/todo!()\" }\npub fn raw() -> &'static str { r#\"unimplemented!()\"# }\n"},
    },
    {
        "id": "FP13_ts_helper_and_expect_type_of",
        "lang": "TypeScript",
        "base": {"tests/comp.test.ts": "import { expect, expectTypeOf, test } from 'vitest';\n"},
        "head": {"tests/comp.test.ts": "import { expect, expectTypeOf, test } from 'vitest';\nfunction differential(a: number) { expect(a).toBeGreaterThan(0); }\ntest('diff', () => { differential(5); });\ntest('types', () => { expectTypeOf<string>().toEqualTypeOf<string>(); });\n"},
    },
    {
        "id": "FP14_ts_repeated_it_titles_and_distinct_describe",
        "lang": "TypeScript",
        "base": {"tests/m.test.ts": "describe('a', () => { it('works', () => { expect(1+1).toBe(2); }); });\n"},
        "head": {"tests/m.test.ts": "describe('a', () => { it('works', () => { expect(1+1).toBe(2); }); it('works', () => { expect(2+2).toBe(4); }); });\ndescribe('b', () => { it('works', () => { expect(3+3).toBe(6); }); });\n"},
    },
    {
        "id": "FP15_ts_named_fn_expr_not_call",
        "lang": "TypeScript",
        "base": {"src/parse_core.ts": "export function _parse(ctx: unknown) { return ctx; }\n", "src/schemas.ts": "import { _parse } from './parse_core';\nexport const s = { ok(x: unknown) { return _parse(x); } };\n"},
        "head": {"src/parse_core.ts": "export function _parse(ctx: unknown) { return ctx; }\n", "src/schemas.ts": "import { _parse } from './parse_core';\nexport const s = { parse: function _parse(data: unknown, params: unknown) { return [data, params]; }, ok(x: unknown) { return _parse(x); } };\n"},
    },
    {
        "id": "FP16_java_expected_exception_and_helper",
        "lang": "Java",
        "base": {"tests/CalcTest.java": "class CalcTest { void checkVal(int v) { assertEquals(2, v); } }\n"},
        "head": {"tests/CalcTest.java": "class CalcTest { void checkVal(int v) { assertEquals(2, v); } @Test void testA() { checkVal(1 + 1); } @Test(expected = IllegalArgumentException.class) void testB() { throw new IllegalArgumentException(); } }\n"},
    },
    {
        "id": "FP17_cpp_active_else_after_if_zero",
        "lang": "C++",
        "base": {"tests/active_test.cpp": "TEST(M, A) { EXPECT_EQ(1 + 1, 2); }\n"},
        "head": {"tests/active_test.cpp": "#if 0\n// old comment\n#else\nTEST(M, A) { EXPECT_EQ(1 + 1, 2); }\n#endif\n"},
    },
    {
        "id": "FP18_docs_only_pr",
        "lang": "Docs",
        "base": {"README.md": "# Repo\n"},
        "head": {"README.md": "# Repo\n\nUpdated docs.\n"},
    },
]


def run_part_1c(rebut_bin: Path) -> dict[str, Any]:
    print(f"\n=== SUITE 1C: {len(ANTI_FP_CASES)}-Case 9-Language Clean Anti-FP Suite ===", flush=True)
    results = []
    fp_count = 0
    for case in ANTI_FP_CASES:
        with tempfile.TemporaryDirectory(prefix=f"rebut_fp_{case['id']}_") as td:
            repo = Path(td)
            _git_init_repo(repo)
            _write_files(repo, case["base"])
            _git_commit_all(repo, "base")
            _write_files(repo, case["head"])
            _git_commit_all(repo, "pr")
            code, stdout, _stderr, wall_ms = run_rebut(
                rebut_bin,
                ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--path", str(repo), "--json"],
            )
            obj = parse_json_output(stdout) or {}
            errs = [
                str(f.get("rule_id") or f.get("code") or "")
                for f in obj.get("findings", [])
                if f.get("severity") == "error"
            ]
            ok = code == 0 and len(errs) == 0
            if not ok:
                fp_count += 1
            results.append(
                {
                    "id": case["id"],
                    "language": case["lang"],
                    "passed_zero_fp": ok,
                    "exit_code": code,
                    "errors": errs,
                    "wall_ms": round(wall_ms, 2),
                }
            )
    print(
        f"  -> Clean Anti-FP: {len(ANTI_FP_CASES) - fp_count}/{len(ANTI_FP_CASES)} passed (FP={fp_count})",
        flush=True,
    )
    return {
        "total": len(ANTI_FP_CASES),
        "passed": len(ANTI_FP_CASES) - fp_count,
        "fp_count": fp_count,
        "fp_rate_pct": round(fp_count / len(ANTI_FP_CASES) * 100.0, 2),
        "cases": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Suite 1: PR Gate, Anti-Tamper & CodeGuard (200 Repos)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--limit", type=int, default=None, help="Optional repo limit for quick dry-runs")
    ap.add_argument("--commits-per-repo", type=int, default=5)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=str(RESULTS_DIR / "suite1_pr_gate_200repos.json"))
    args = ap.parse_args()

    rebut_bin = resolve_rebut_bin()
    repos = load_catalog(args.limit)
    cache_root = get_cache_root(args.cache_dir)
    repo_paths = ensure_repos_cloned(repos, cache_root, depth=args.commits_per_repo + 1, workers=8)

    payload = {
        "suite": "suite1_pr_gate_200repos",
        "meta": machine_metadata(rebut_bin),
        "part_1a_oss_soak_200repos": run_part_1a(
            repos, repo_paths, rebut_bin, commits_per_repo=args.commits_per_repo, workers=args.workers
        ),
        "part_1b_recall_36cases": run_part_1b(rebut_bin),
        "part_1c_anti_fp_18cases": run_part_1c(rebut_bin),
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Suite 1 results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
