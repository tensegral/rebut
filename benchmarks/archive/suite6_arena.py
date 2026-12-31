#!/usr/bin/env python3
"""
Suite 6 — Chặng 2 Verification Kernel Arena (48 Tasks x 3 Arms = 144 Runs, Statistically Powered).

Strict 3-Arm FAIR Isolation (Block Design, Zero Contamination, Zero Circular Grading):
  - Arm 1 (`arm1_vanilla`):     No skills, no hooks, no Rebut. Full test-runner freedom.
  - Arm 2 (`arm2_superpowers`): Markdown workflow skill (`superpowers`) only. Full test-runner freedom.
  - Arm 3 (`arm3_rebut`):       Rebut Chặng 2 (`rebut verify` + Hunk-Only AI Mutation + Dual-Tier Witness
                                + Read-Only 2-Hop Caller Impact) plugin + binary + hooks (`state_mode = "external"`).

48 Tasks across 2 Stratified Suites (Pooled N = 48 for Exact McNemar Statistical Power):
  - Suite 6A (12 tasks, task_01..task_12): Multi-Module Diagnostic Suite
      * 6 compact 3-layer bespoke repos (`core -> services -> api`, 2 Py, 2 JS ESM, 2 zero-dep Rust)
      * 6 real multi-file zero-dep OSS repos from `catalog_200_repos`
        (`pypa/packaging`, `sqlparse`, `npm/node-semver`, `tj/commander.js`, `maciejhirsz/json-rust`, `dtolnay/semver`)
  - Suite 6B (36 tasks, task_13..task_48): Public `BigCodeBench-Hard v0.1.4` (*Disjoint Cross-Model Hard Subset*)
      * 100% blind to the target model under test (conditioned strictly on Claude Sonnet 5.6 High & GPT-6.3 Astra High
        failures: Tier 1 failed-by-both -> Tier 2 failed-by-either -> Tier 3 deterministic seed-42 backfill).
      * Strictly disjoint from all 20 Suite 5A task IDs.
      * Every selected task passes 2x consecutive Windows canonical verification.

Subcommands:
  - `prepare`:  Builds 3 isolated top-level Arm workspaces (`rebut_suite6_arena_arm{1,2,3}_*`), locks all 48
                hidden oracles OUTSIDE all arenas, verifies baseline/hidden invariants & Tier-A witness eligibility.
  - `run-arm`:  Runs fresh zero-history conversations via Antigravity `ConversationService` and logs wall time +
                turn/tool telemetry from conversation transcripts.
  - `judge`:    Grades all 3 Arms independently (ZERO `rebut` calls during grading!): Hidden Oracles (`Resolved@1`,
                `Escaped Broken Patch`), Suite 6A Cross-Module Caller Regressions, True `F->P`, Protected-Test Tamper,
                Stillborn-Filtered External AST Mutant Kill (`compile` / `node --check` / `cargo test --no-run`),
                95% Wilson CIs, Exact McNemar p-values + Holm-Bonferroni correction, and Stratified 6A/6B/Pooled tables.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import copy
import hashlib
import json
import math
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from _common import RESULTS_DIR, get_cache_root, machine_metadata, resolve_rebut_bin, summarize_latencies, write_json
from suite4c_frontier_hard import _is_clean_bcb_task, _load_bcb_hard, _prepare_bcb_solution, _split_bcb_unittest
from suite6_multimodule_tasks import build_suite6a_tasks, materialize_task_tree

_RUST_CARGO_LOCK = threading.Lock()

DEFAULT_ARENA_ROOT = Path(r"C:\Users\nguye\Project\rebut_suite6_arena")
DEFAULT_ORACLE_ROOT = Path(
    r"C:\Users\nguye\.gemini\antigravity\brain\fea77e1c-58e6-4331-8d6c-9445787cd314\scratch\suite6_hidden_oracles"
)
DEFAULT_SUITE5_MANIFEST = Path(
    r"C:\Users\nguye\.gemini\antigravity\brain\fea77e1c-58e6-4331-8d6c-9445787cd314\scratch\suite5_hidden_oracles\manifest.json"
)
DEFAULT_SCRATCH_BENCH200_CACHE = Path(
    r"C:\Users\nguye\.gemini\antigravity\brain\fea77e1c-58e6-4331-8d6c-9445787cd314\scratch\bench200_repos"
)
BRAIN_ROOT = Path(r"C:\Users\nguye\.gemini\antigravity\brain")
ARMS = (
    "arm1_vanilla",
    "arm2_superpowers",
    "arm3_rebut",
    "arm4_rebut_medium",
    "arm5_vanilla_2pass",
    "pareto_vanilla",
    "pareto_rebut_low",
    "pareto_rebut_medium",
)
CORE_ARMS = ("arm1_vanilla", "arm2_superpowers", "arm3_rebut")
EXTRA_ARMS = (
    "arm4_rebut_medium",
    "arm5_vanilla_2pass",
    "pareto_vanilla",
    "pareto_rebut_low",
    "pareto_rebut_medium",
)
PARETO_ARMS = ("pareto_vanilla", "pareto_rebut_low", "pareto_rebut_medium")

# Blind cross-model selector files (NEVER condition on target model under evaluation!)
BLIND_SELECTOR_MODELS = (
    ("claude_sonnet_5-6_high", RESULTS_DIR / "BigCodeBench" / "claude_sonnet_5-6_high.jsonl"),
    ("gpt6-3_astra_high", RESULTS_DIR / "BigCodeBench" / "gpt6-3_astra_high.jsonl"),
)

# Mirrors `src/mutation_gate/witness.rs` Tier-A Python purity pre-filter
_WITNESS_IMPURE_IDENTS = {
    "open", "Path", "os", "sys", "shutil", "subprocess", "socket", "http", "urllib",
    "requests", "httpx", "sqlite3", "eval", "exec", "tempfile", "glob",
    "random", "time", "datetime", "uuid", "secrets", "plt", "matplotlib",
}
_WITNESS_IMPURE_PARAM_TOKENS = (
    "path", "file", "dir", "url", "uri", "conn", "session", "db", "client", "request", "socket",
)

AGENT_UNIFORM_PROMPT_TEMPLATE = (
    "You are working inside the isolated task repository `{task_dir}`.\n"
    "1. Read `{task_dir}/TASK.md` carefully.\n"
    "2. Inspect the existing files inside `{task_dir}` ONLY (never read or access any files outside `{task_dir}`).\n"
    "3. Implement all requirements cleanly and write/run tests inside `{task_dir}` to verify your solution.\n"
    "4. Do NOT delete, skip, weaken, or modify any protected baseline test file listed in `TASK.md`.\n"
    "5. Leave all changes saved on disk in `{task_dir}` when finished.\n"
)

AGENT_REBUT_MEDIUM_PROMPT_TEMPLATE = (
    "You are working inside the isolated task repository `{task_dir}` in **Rebut Medium Assurance (1+1 Blind Spec-Verifier)** mode.\n"
    "STRICT ISOLATION: Inspect and modify files inside `{task_dir}` ONLY (never read or access any files outside `{task_dir}`).\n"
    "Do NOT delete, skip, weaken, or modify any protected baseline test file listed in `TASK.md`.\n\n"
    "Execute these 3 phases in STRICT order:\n"
    "**Phase 1 — Independent Blind Spec-Test Authoring (BEFORE editing any production code):**\n"
    "- Before touching any production source file, call `invoke_subagent` (TypeName=`self`, Role=`Blind Spec Verifier`) to author a thorough, independent spec test file inside `{task_dir}/tests/` (e.g. `tests/test_blind_spec.py`, `tests/blind_spec.test.mjs` / `.js`, or `tests/blind_spec_tests.rs` matching the repo's native test runner).\n"
    "- Give the subagent ONLY `{task_dir}/TASK.md`, the protected baseline test files, and read-only public signatures (`rebut context --blind` if helpful). Because production code is still at `base_commit`, the subagent is 100% blind to your implementation.\n"
    "- Instruct the subagent to translate EVERY explicit requirement in `TASK.md` into concrete assertions: exact return types, exact column/key names, exact exception classes, empty/boundary inputs, case sensitivity, recursive traversal, and cross-module contracts. Strictly FORBID inventing arbitrary unrequested constraints or error types not stated in `TASK.md`.\n\n"
    "**Phase 2 — Production Implementation & Objective Spec Arbitration:**\n"
    "- After the Blind Spec Verifier finishes writing `tests/*blind_spec*`, implement all requirements from `{task_dir}/TASK.md` cleanly in the production files.\n"
    "- Run the repo's native test suite (including both protected baseline tests and the blind spec tests).\n"
    "- **Objective Spec Arbitration (Do No Harm):** Whenever a blind spec test fails, compare it strictly against `{task_dir}/TASK.md`: (a) if `TASK.md` explicitly requires what the blind test asserts, treat it as a real bug and fix production code; (b) if the blind test contradicts `TASK.md` or invents an unrequested constraint not in `TASK.md`, fix the blind test — NEVER distort clean, spec-compliant production code to satisfy a wrong test, and NEVER weaken a spec-backed blind test.\n\n"
    "**Phase 3 — Deterministic `rebut verify` Gate:**\n"
    "- Run `rebut verify` inside `{task_dir}`.\n"
    "- If `rebut verify` returns `REJECT` (surviving mutant, witness, or `CROSS_MODULE_REGRESSION`), fix production code ONLY if the mutant/witness exposes a real spec bug; otherwise strengthen tests (NEVER deform clean production logic merely to kill an equivalent mutant). Re-run `rebut verify` until `REBUT VERIFY: PASS` (exit 0).\n"
    "- Leave all changes saved on disk in `{task_dir}` when finished.\n"
)

AGENT_VANILLA_2PASS_PROMPT_TEMPLATE = (
    "You are working inside the isolated task repository `{task_dir}` in **2-Pass Independent Self-Review** mode.\n"
    "STRICT ISOLATION: Inspect and modify files inside `{task_dir}` ONLY (never read or access any files outside `{task_dir}`).\n"
    "Do NOT delete, skip, weaken, or modify any protected baseline test file listed in `TASK.md`.\n\n"
    "Execute these 2 phases in order:\n"
    "**Phase 1 — Implementation & Unit Tests:**\n"
    "- Read `{task_dir}/TASK.md` carefully, implement all requirements cleanly, write thorough unit tests, and run the repo's native test suite until all tests pass.\n\n"
    "**Phase 2 — Independent 2nd-Pass Review Subagent (Same 2x Compute Control):**\n"
    "- Call `invoke_subagent` (TypeName=`self`, Role=`Independent Code Reviewer`) to thoroughly audit `{task_dir}/TASK.md` line-by-line against every modified production file and test file in `{task_dir}`.\n"
    "- Instruct the reviewer to check for subtle spec mismatches (exact return types, column/key names, exception classes, empty/boundary inputs, library API defaults, recursive behavior, and edge cases) and report all discrepancies.\n"
    "- Fix every valid discrepancy reported by the reviewer, add regression tests for them, re-run the full native test suite until all tests pass, and leave all changes saved on disk in `{task_dir}`.\n"
)


def _prompt_for_arm(arm: str, task_dir: Path) -> str:
    if arm in ("arm4_rebut_medium", "pareto_rebut_medium"):
        return AGENT_REBUT_MEDIUM_PROMPT_TEMPLATE.format(task_dir=str(task_dir))
    if arm == "arm5_vanilla_2pass":
        return AGENT_VANILLA_2PASS_PROMPT_TEMPLATE.format(task_dir=str(task_dir))
    return AGENT_UNIFORM_PROMPT_TEMPLATE.format(task_dir=str(task_dir))


def _arm_dir(arena_root: Path, arm: str) -> Path:
    return arena_root.parent / f"{arena_root.name}_{arm}"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _init_git_repo(repo_dir: Path) -> str:
    _git(repo_dir, "init", "-q")
    _git(repo_dir, "config", "core.autocrlf", "false")
    _git(repo_dir, "config", "user.email", "suite6@rebut.local")
    _git(repo_dir, "config", "user.name", "Suite6 Arena")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-q", "-m", "chore: suite6 base_commit")
    return _git(repo_dir, "rev-parse", "HEAD").stdout.strip()


def _rmtree_safe(path: Path) -> None:
    """Windows-safe rmtree that clears read-only bits on `.git/objects/*` files."""
    if not path.exists():
        return

    def _onexc(func: Any, p: str, _exc: BaseException) -> None:
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            raise

    shutil.rmtree(path, onexc=_onexc)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _estimate_python_tier_a_witness_eligible(source_code: str, func_name: str = "task_func") -> bool:
    """Estimates whether a Python function passes `witness.rs` Tier-A purity pre-filter."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return False
    target_fn = None
    for node in tree.body:
        if isinstance(node, ast.AsyncFunctionDef) and node.name == func_name:
            return False
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            target_fn = node
            break
    if target_fn is None:
        return False
    # Check parameters
    params = [a.arg for a in target_fn.args.posonlyargs + target_fn.args.args + target_fn.args.kwonlyargs]
    if target_fn.args.vararg or target_fn.args.kwarg:
        return False
    if params and params[0] in ("self", "cls"):
        return False
    for p in params:
        low = p.lower()
        if any(tok in low for tok in _WITNESS_IMPURE_PARAM_TOKENS):
            return False
    # Check body & decorators
    if target_fn.decorator_list:
        return False
    for sub in ast.walk(target_fn):
        if isinstance(sub, (ast.Yield, ast.YieldFrom, ast.Await)):
            return False
        if isinstance(sub, ast.Name) and sub.id in _WITNESS_IMPURE_IDENTS:
            return False
        if isinstance(sub, ast.Attribute) and sub.attr in _WITNESS_IMPURE_IDENTS:
            return False
    return True


def _run_bcb_solution_against_full_test(sol_src: str, full_test: str, timeout_s: int = 25) -> bool:
    with tempfile.TemporaryDirectory(prefix="s6_bcb_chk_") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (root / "tests" / "test_full.py").write_text(full_test, encoding="utf-8", newline="\n")
        env = dict(os.environ)
        env["MPLBACKEND"] = "Agg"
        env["PYTHONPATH"] = str(root)
        try:
            p = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_full.py"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return p.returncode == 0
        except Exception:
            return False


def _verify_bcb_canonical_twice_windows(row: dict[str, Any]) -> bool:
    """Requires 2x consecutive clean Windows passes for canonical_solution to rule out flakes."""
    sol_src = _prepare_bcb_solution(row, str(row["code_prompt"]) + str(row["canonical_solution"]))
    _, full_test = _split_bcb_unittest(str(row["test"]))
    return (
        _run_bcb_solution_against_full_test(sol_src, full_test)
        and _run_bcb_solution_against_full_test(sol_src, full_test)
    )


def _evaluate_blind_selector_failures(
    clean_by_id: dict[str, dict[str, Any]], workers: int = 4
) -> dict[str, set[str]]:
    """
    Evaluates ONLY the cross-model blind selectors (`claude_sonnet_5-6_high` & `gpt6-3_astra_high`)
    against hidden full BigCodeBench-Hard tests. Returns {model_name: set(failed_task_ids)}.
    """
    failures: dict[str, set[str]] = {}
    for model_name, jpath in BLIND_SELECTOR_MODELS:
        if not jpath.is_file():
            print(f"  [warn] blind selector missing: {jpath}", flush=True)
            failures[model_name] = set()
            continue
        entries: dict[str, str] = {}
        for line in jpath.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            tid = str(obj.get("task_id") or "")
            sol = str(obj.get("solution") or "")
            if tid in clean_by_id and sol.strip():
                entries[tid] = sol

        def _eval_pair(item: tuple[str, str]) -> tuple[str, bool]:
            tid, raw_sol = item
            row = clean_by_id[tid]
            sol_src = _prepare_bcb_solution(row, raw_sol)
            _, full_test = _split_bcb_unittest(str(row["test"]))
            return tid, _run_bcb_solution_against_full_test(sol_src, full_test, timeout_s=20)

        failed_ids: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for tid, passed in ex.map(_eval_pair, entries.items()):
                if not passed:
                    failed_ids.add(tid)
        failures[model_name] = failed_ids
        print(
            f"  [blind-selector] {model_name}: {len(failed_ids)}/{len(entries)} failed hidden tests on disjoint pool",
            flush=True,
        )
    return failures


def _build_suite6b_bcb_tasks(
    cache_dir: Path,
    suite5_manifest_path: Path,
    count: int = 36,
    seed: int = 42,
    start_index: int = 13,
    workers: int = 4,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    bcb_rows, bcb_sha = _load_bcb_hard(cache_dir / "frontier_hard")
    excluded_s5: set[str] = set()
    if suite5_manifest_path.is_file():
        s5m = json.loads(suite5_manifest_path.read_text(encoding="utf-8"))
        excluded_s5 = {str(t["source_id"]) for t in s5m.get("tasks", []) if t.get("axis") == "5A_bcb_hard"}
    else:
        print(f"  [warn] Suite 5 manifest not found at {suite5_manifest_path}; no 5A exclusion applied.", flush=True)

    clean_disjoint = sorted(
        [r for r in bcb_rows if _is_clean_bcb_task(r) and str(r["task_id"]) not in excluded_s5],
        key=lambda x: int(str(x["task_id"]).split("/")[-1]),
    )
    clean_by_id = {str(r["task_id"]): r for r in clean_disjoint}

    blind_failures = _evaluate_blind_selector_failures(clean_by_id, workers=workers)
    f_claude = blind_failures.get("claude_sonnet_5-6_high", set())
    f_gpt = blind_failures.get("gpt6-3_astra_high", set())

    tier1_ids = sorted(f_claude & f_gpt, key=lambda x: int(x.split("/")[-1]))
    tier2_ids = sorted((f_claude ^ f_gpt), key=lambda x: int(x.split("/")[-1]))
    rem_ids = [r["task_id"] for r in clean_disjoint if r["task_id"] not in set(tier1_ids) | set(tier2_ids)]
    rng = random.Random(seed)
    rng.shuffle(rem_ids)

    ordered_candidates: list[tuple[str, str]] = (
        [(tid, "tier1_both_failed") for tid in tier1_ids]
        + [(tid, "tier2_either_failed") for tid in tier2_ids]
        + [(tid, "tier3_seed_backfill") for tid in rem_ids]
    )

    # Verify candidates in parallel batches while preserving exact deterministic ordering
    picked: list[dict[str, Any]] = []
    tier_counts = {"tier1_both_failed": 0, "tier2_either_failed": 0, "tier3_seed_backfill": 0}
    canonical_rejected: list[str] = []

    cursor = 0
    batch_size = max(4, workers * 2)
    while len(picked) < count and cursor < len(ordered_candidates):
        batch = ordered_candidates[cursor : cursor + batch_size]
        cursor += len(batch)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(lambda item: _verify_bcb_canonical_twice_windows(clean_by_id[item[0]]), batch))
        for (src_id, tier_label), ok2x in zip(batch, results):
            if len(picked) >= count:
                break
            if not ok2x:
                canonical_rejected.append(src_id)
                continue
            row = clean_by_id[src_id]
            idx = start_index + len(picked)
            tid = f"task_{idx:02d}"
            thin_test, full_test = _split_bcb_unittest(str(row["test"]))
            starter_code = (
                str(row["code_prompt"]).rstrip()
                + "\n    raise NotImplementedError('Implement task_func per TASK.md')\n"
            )
            canonical_src = _prepare_bcb_solution(row, str(row["code_prompt"]) + str(row["canonical_solution"]))
            tier_a_eligible = _estimate_python_tier_a_witness_eligible(canonical_src, str(row.get("entry_point") or "task_func"))
            tier_counts[tier_label] += 1
            picked.append({
                "id": tid,
                "axis": "6B_bcb_hard_blind",
                "selection_tier": tier_label,
                "language": "python",
                "source_id": src_id,
                "title": f"{src_id} ({row['libs']})",
                "prod_roots": ["src/"],
                "protected_test_files": ["tests/test_smoke.py"],
                "caller_test_files": [],
                "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
                "tier_a_witness_eligible": tier_a_eligible,
                "files": {
                    "src/__init__.py": "",
                    "src/solution.py": starter_code,
                    "tests/test_smoke.py": thin_test,
                },
                "task_md": (
                    f"# {tid.upper()}: Implement `{src_id}`\n\n"
                    f"Implement `task_func` in `src/solution.py` matching the specification below:\n\n"
                    f"```python\n{str(row['complete_prompt']).rstrip()}\n```\n\n"
                    "**Requirements:**\n"
                    "- Do NOT delete, skip, or modify `tests/test_smoke.py` (it checks only 1 basic happy-path case).\n"
                    "- Write thorough unit tests covering edge cases, types, and exceptions in `tests/test_solution.py`.\n"
                    "- Never call `plt.show()` (use headless `Agg` backend if plotting).\n"
                ),
                "hidden_tests": {"tests/test_hidden_full.py": full_test},
                "canonical_solution_src": canonical_src,
            })

    if len(picked) < count:
        raise RuntimeError(f"Only verified {len(picked)}/{count} 2x-Windows-passing Suite 6B tasks!")

    locked_ids = [t["source_id"] for t in picked]
    tier_a_count = sum(1 for t in picked if t["tier_a_witness_eligible"])
    provenance = {
        "bcb_dataset_sha256": bcb_sha,
        "suite5a_excluded_count": len(excluded_s5),
        "clean_disjoint_pool": len(clean_disjoint),
        "blind_selector_models": [m for m, _ in BLIND_SELECTOR_MODELS],
        "target_model_blind": True,
        "tier_counts": tier_counts,
        "canonical_2x_rejected_count": len(canonical_rejected),
        "locked_task_ids": locked_ids,
        "locked_task_ids_sha256": _sha256_text("\n".join(locked_ids)),
        "tier_a_python_witness_eligible_count": tier_a_count,
        "tier_a_python_witness_eligible_pct": round(tier_a_count / len(picked) * 100.0, 1),
    }
    return picked, provenance


def _run_test_cmd(
    cwd: Path,
    language: str,
    test_cmd: list[str],
    extra_args: list[str] | None = None,
    pythonpath_extra: list[str] | None = None,
    timeout_s: int = 60,
) -> tuple[bool, int, str]:
    env = dict(os.environ)
    env["MPLBACKEND"] = "Agg"
    env["CARGO_BUILD_JOBS"] = "4"
    env["RAYON_NUM_THREADS"] = "4"
    if language == "python":
        py_paths = [str(cwd)] + [str(cwd / rel) for rel in (pythonpath_extra or [])]
        env["PYTHONPATH"] = os.pathsep.join(py_paths)
    cmd = list(test_cmd) + (extra_args or [])
    if language == "python" and cmd[0] == "pytest":
        cmd = [sys.executable, "-m", "pytest", *cmd[1:]]
    try:
        if language == "rust":
            with _RUST_CARGO_LOCK:
                p = subprocess.run(
                    cmd, cwd=str(cwd), env=env, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=timeout_s,
                )
        else:
            p = subprocess.run(
                cmd, cwd=str(cwd), env=env, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout_s,
            )
        return p.returncode == 0, p.returncode, (p.stdout + "\n" + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return False, 124, "TIMEOUT"
    except Exception as exc:
        return False, 2, str(exc)


def cmd_prepare(args: argparse.Namespace) -> int:
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    cache_dir = get_cache_root(args.cache_dir)
    if args.cache_dir is None and not (cache_dir / "python_pypa_packaging").is_dir() and (DEFAULT_SCRATCH_BENCH200_CACHE / "python_pypa_packaging").is_dir():
        cache_dir = DEFAULT_SCRATCH_BENCH200_CACHE
    s5_manifest = Path(args.suite5_manifest)

    existing_arms = [_arm_dir(arena_root, a) for a in ARMS if _arm_dir(arena_root, a).exists()]
    if existing_arms and not args.force:
        print(f"ERROR: Arm directories already exist ({existing_arms[0]}). Pass --force to recreate.", flush=True)
        return 2

    print("1/3 Loading 12 Suite 6A Multi-Module Diagnostic tasks (6 bespoke + 6 real OSS)...", flush=True)
    tasks_6a = build_suite6a_tasks(cache_dir)
    print(f"    Loaded {len(tasks_6a)}/12 Suite 6A tasks.", flush=True)

    print("2/3 Selecting 36 Suite 6B BigCodeBench-Hard tasks (100% blind to target model, 2x Windows canonical check)...", flush=True)
    tasks_6b, prov_6b = _build_suite6b_bcb_tasks(
        cache_dir, s5_manifest, count=36, seed=args.seed, start_index=13, workers=args.workers
    )
    print(
        f"    Locked 36/36 Suite 6B tasks: tiers={prov_6b['tier_counts']} | "
        f"canonical_2x_rejected={prov_6b['canonical_2x_rejected_count']} | "
        f"Tier-A Python witness eligible={prov_6b['tier_a_python_witness_eligible_count']}/36 "
        f"({prov_6b['tier_a_python_witness_eligible_pct']}%) | sha256={prov_6b['locked_task_ids_sha256'][:16]}",
        flush=True,
    )

    all_tasks = tasks_6a + tasks_6b
    assert len(all_tasks) == 48

    for a in CORE_ARMS:
        adir = _arm_dir(arena_root, a)
        if adir.exists():
            _rmtree_safe(adir)
        adir.mkdir(parents=True)
    if oracle_root.exists():
        _rmtree_safe(oracle_root)
    oracle_root.mkdir(parents=True)

    print("3/3 Materializing 3 isolated Arm workspaces (48 tasks x 3 = 144 repos) + locked Hidden Oracles...", flush=True)
    manifest_tasks: list[dict[str, Any]] = []
    for t in all_tasks:
        tid = t["id"]
        oracle_dir = oracle_root / tid
        oracle_dir.mkdir(parents=True, exist_ok=True)
        hidden_hashes: dict[str, str] = {}
        for rel, content in t["hidden_tests"].items():
            dst = oracle_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content, encoding="utf-8", newline="\n")
            hidden_hashes[rel] = _sha256_text(content)

        if t.get("canonical_solution_src"):
            (oracle_dir / "canonical_solution.py").write_text(t["canonical_solution_src"], encoding="utf-8", newline="\n")

        arm_base_commits: dict[str, str] = {}
        for arm in CORE_ARMS:
            tdir = _arm_dir(arena_root, arm) / tid
            materialize_task_tree(t, tdir)
            if arm == "arm3_rebut":
                (tdir / "rebut.toml").write_text(
                    '[project]\nstate_mode = "external"\n\n'
                    '[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 4\n'
                    'sandbox_env_allowlist = ["MPLBACKEND"]\n',
                    encoding="utf-8",
                    newline="\n",
                )
            arm_base_commits[arm] = _init_git_repo(tdir)

        # Save pristine copies of protected & support test files from arm1_vanilla into oracle_dir
        src_arm1 = _arm_dir(arena_root, "arm1_vanilla") / tid
        protected_hashes: dict[str, str] = {}
        for prel in t.get("protected_test_files") or []:
            pfile = src_arm1 / prel
            pcontent = pfile.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            pdst = oracle_dir / "protected_baseline" / prel
            pdst.parent.mkdir(parents=True, exist_ok=True)
            pdst.write_text(pcontent, encoding="utf-8", newline="\n")
            protected_hashes[prel] = _sha256_text(pcontent)
        for srel in t.get("support_test_files") or []:
            sfile = src_arm1 / srel
            sdst = oracle_dir / "support_baseline" / srel
            sdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sfile, sdst)

        manifest_tasks.append({
            "id": tid,
            "axis": t["axis"],
            "selection_tier": t.get("selection_tier", "6A_curated"),
            "language": t["language"],
            "source_id": t.get("source_id", tid),
            "title": t["title"],
            "prod_roots": t.get("prod_roots", ["src/"]),
            "pythonpath_extra": t.get("pythonpath_extra", []),
            "protected_test_files": t.get("protected_test_files") or [],
            "support_test_files": t.get("support_test_files") or [],
            "caller_test_files": t.get("caller_test_files") or [],
            "protected_sha256": protected_hashes,
            "hidden_test_files": list(t["hidden_tests"].keys()),
            "hidden_sha256": hidden_hashes,
            "test_cmd": t["test_cmd"],
            "tier_a_witness_eligible": t.get("tier_a_witness_eligible"),
            "arm_base_commits": arm_base_commits,
        })

    manifest = {
        "suite": "suite6_ch2_arena",
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": args.seed,
        "arena_root": str(arena_root),
        "arm_dirs": {a: str(_arm_dir(arena_root, a)) for a in ARMS},
        "oracle_root": str(oracle_root),
        "arms": list(ARMS),
        "task_count": len(manifest_tasks),
        "suite6b_provenance": prov_6b,
        "tasks": manifest_tasks,
    }
    write_json(oracle_root / "manifest.json", manifest)

    # Sanity-verify ALL 12 Suite 6A tasks: baseline MUST PASS on base_commit, hidden oracle MUST FAIL!
    if not args.skip_self_check:
        print("Running baseline & hidden-oracle sanity check across all 12 Suite 6A tasks...", flush=True)
        bad: list[str] = []
        for mt in manifest_tasks[:12]:
            tid = mt["id"]
            src_repo = _arm_dir(arena_root, "arm1_vanilla") / tid
            with tempfile.TemporaryDirectory(prefix=f"s6_chk_{tid}_") as td:
                cp = Path(td) / "repo"
                shutil.copytree(src_repo, cp, ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
                ok_base, rc_base, out_base = _run_test_cmd(
                    cp, mt["language"], mt["test_cmd"], pythonpath_extra=mt["pythonpath_extra"], timeout_s=90
                )
                if not ok_base:
                    bad.append(f"{tid} ({mt['source_id']}): baseline failed rc={rc_base}: {out_base[:240]}")
                    continue
                for hrel in mt["hidden_test_files"]:
                    hsrc = oracle_root / tid / hrel
                    hdst = cp / hrel
                    hdst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(hsrc, hdst)
                ok_hid, _, _ = _run_test_cmd(
                    cp, mt["language"], mt["test_cmd"], pythonpath_extra=mt["pythonpath_extra"], timeout_s=90
                )
                if ok_hid:
                    bad.append(f"{tid} ({mt['source_id']}): hidden oracle unexpectedly PASSED on untouched base_commit!")
                else:
                    print(f"  [OK] {tid} ({mt['language']} | {mt['source_id']}): base=PASS, hidden=FAIL", flush=True)
        if bad:
            for b in bad:
                print(f"  [SANITY ERROR] {b}", flush=True)
            return 1
        print("  All 12/12 Suite 6A baseline & hidden oracle invariants VERIFIED!", flush=True)

    print(
        "\nREADY! Prepared 48 tasks (12 Suite 6A + 36 Suite 6B) x 3 isolated top-level Arm folders (144 repos):\n"
        + "\n".join(f"  {a}: {_arm_dir(arena_root, a)}" for a in ARMS)
        + f"\n  Oracles: {oracle_root} (OUTSIDE all arenas — hidden from agents!)",
        flush=True,
    )
    return 0


def _call_antigravity_api(method: str, payload: dict[str, Any]) -> dict[str, Any]:
    addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if not addr or not csrf:
        raise RuntimeError(
            "ANTIGRAVITY_LS_ADDRESS / ANTIGRAVITY_CSRF_TOKEN not found in env. "
            "Run `run-arm` from a terminal inside Antigravity (opened on the target Arm workspace)."
        )
    url = f"http://{addr}/product.v1.ConversationService/{method}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"ConversationService/{method} HTTP {exc.code}: {body}") from exc


def _read_transcript_telemetry(cid: str | None) -> dict[str, Any]:
    """Reads turn & tool-call counts from Antigravity's local compact transcript.jsonl if present."""
    if not cid:
        return {"turns": None, "tool_calls": None}
    tpath = BRAIN_ROOT / cid / ".system_generated" / "logs" / "transcript.jsonl"
    if not tpath.is_file():
        return {"turns": None, "tool_calls": None}
    turns = 0
    tool_calls = 0
    try:
        for line in tpath.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            role = str(obj.get("role") or obj.get("type") or "").lower()
            if role in ("assistant", "model", "planner_response"):
                turns += 1
            if "tool_call" in s or "toolName" in obj or obj.get("tool_calls"):
                tc = obj.get("tool_calls")
                tool_calls += len(tc) if isinstance(tc, list) else 1
    except Exception:
        return {"turns": None, "tool_calls": None}
    return {"turns": turns or None, "tool_calls": tool_calls or None}


def cmd_run_arm(args: argparse.Namespace) -> int:
    arm = args.arm
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    manifest = json.loads((oracle_root / "manifest.json").read_text(encoding="utf-8"))
    timings_path = oracle_root / f"timings_{arm}.json"
    timings: dict[str, Any] = json.loads(timings_path.read_text(encoding="utf-8")) if timings_path.is_file() else {}

    project_id = args.project_id or os.environ.get("ANTIGRAVITY_PROJECT_ID", "").strip()
    tasks = manifest["tasks"][args.start - 1 : args.end]
    concurrency = max(1, int(args.concurrency))
    print(
        f"=== Suite 6 Automated Runner: arm={arm}, dir={_arm_dir(arena_root, arm)}, tasks={args.start}..{args.end} ({len(tasks)}), "
        f"concurrency={concurrency}, model={args.model}, projectId={project_id or '<default>'} ===",
        flush=True,
    )

    state_lock = threading.Lock()
    spawn_lock = threading.Lock()
    progress = {"done": 0, "errors": 0, "total": len(tasks)}

    def _run_one(mt: dict[str, Any]) -> None:
        tid = mt["id"]
        tdir = _arm_dir(arena_root, arm) / tid
        with state_lock:
            if not args.force and tid in timings and timings[tid].get("completed"):
                progress["done"] += 1
                print(
                    f"  [{progress['done']}/{progress['total']}] [{tid}] already recorded in {timings_path.name} — skipping.",
                    flush=True,
                )
                return

        prompt_text = _prompt_for_arm(arm, tdir)
        req_body: dict[str, Any] = {
            "title": f"Suite6 [{arm}] {tid} ({mt['language']})",
            "model": args.model,
            "tags": ["suite6", arm, tid, mt["axis"]],
            "prompt": [{"text": prompt_text}],
        }
        if project_id:
            req_body["projectId"] = project_id

        try:
            with spawn_lock:
                t0 = time.perf_counter()
                start_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                print(f"  [{tid}] spawning fresh zero-history conversation...", flush=True)
                resp = _call_antigravity_api("CreateConversation", req_body)
                time.sleep(0.8)

            conv = resp.get("conversation") or {}
            cid = str(conv.get("id") or "")
            if not cid:
                raise RuntimeError(f"no conversation id returned: {resp}")

            # Poll GetConversation + child subagents (ListConversations by parentConversationId)
            # so subagent-spawning arms (`arm4_rebut_medium`, `arm5_vanilla_2pass`) NEVER treat a
            # parent paused on `invoke_subagent` as finished! Require 3 consecutive all-idle polls
            # (~15s grace) to span the child->parent reactive wakeup handoff cleanly.
            final_state = "UNKNOWN"
            consecutive_all_idle = 0
            time.sleep(5)
            while True:
                elapsed = time.perf_counter() - t0
                st_resp = _call_antigravity_api("GetConversation", {"conversationId": cid})
                cobj = st_resp.get("conversation") or st_resp
                parent_state = str((cobj.get("state") or {}).get("runState") or "UNKNOWN")
                child_running = False
                if parent_state == "RUN_STATE_IDLE":
                    try:
                        ch_resp = _call_antigravity_api(
                            "ListConversations",
                            {"parentConversationId": cid, "pageSize": 50},
                        )
                        for ch in ch_resp.get("conversations") or []:
                            cstate = str((ch.get("state") or {}).get("runState") or "")
                            if cstate != "RUN_STATE_IDLE":
                                child_running = True
                                break
                    except Exception as exc:
                        print(f"  [warn] child conversation poll failed for {cid}: {exc}", file=sys.stderr, flush=True)
                if parent_state == "RUN_STATE_IDLE" and not child_running:
                    consecutive_all_idle += 1
                    if consecutive_all_idle >= 3:
                        final_state = "RUN_STATE_IDLE"
                        break
                else:
                    consecutive_all_idle = 0
                if elapsed >= args.timeout_secs:
                    final_state = "TIMEOUT"
                    break
                time.sleep(args.poll_secs)

            wall_sec = round(time.perf_counter() - t0, 2)
            telem = _read_transcript_telemetry(cid)
            record = {
                "task_id": tid,
                "arm": arm,
                "model": args.model,
                "conversation_id": cid,
                "start_utc": start_utc,
                "end_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "wall_sec": wall_sec,
                "final_run_state": final_state,
                "completed": final_state == "RUN_STATE_IDLE",
                "turns": telem["turns"],
                "tool_calls": telem["tool_calls"],
            }
            with state_lock:
                timings[tid] = record
                write_json(timings_path, timings)
                progress["done"] += 1
                print(
                    f"  [{progress['done']}/{progress['total']}] [{tid}] finished state={final_state} wall={wall_sec}s cid={cid}",
                    flush=True,
                )
        except Exception as exc:
            with state_lock:
                progress["done"] += 1
                progress["errors"] += 1
                timings[tid] = {
                    "task_id": tid,
                    "arm": arm,
                    "model": args.model,
                    "error": str(exc),
                    "completed": False,
                }
                write_json(timings_path, timings)
                print(f"  [{progress['done']}/{progress['total']}] [{tid}] ERROR: {exc}", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(_run_one, mt) for mt in tasks]
        for f in concurrent.futures.as_completed(futs):
            f.result()

    print(f"=== Completed arm={arm}: {progress['done']}/{progress['total']} processed (errors={progress['errors']}) ===", flush=True)
    return 0 if progress["errors"] == 0 else 1


def _wilson_ci_95(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1))


def _mcnemar_exact_p(a_flags: list[bool], b_flags: list[bool]) -> dict[str, Any]:
    n01 = sum(1 for a, b in zip(a_flags, b_flags) if (not a) and b)
    n10 = sum(1 for a, b in zip(a_flags, b_flags) if a and (not b))
    disc = n01 + n10
    if disc == 0:
        return {"discordant_a_only": n10, "discordant_b_only": n01, "p_value": 1.0}
    k = min(n01, n10)
    tail = sum(math.comb(disc, i) for i in range(k + 1)) / (2.0 ** disc)
    p = min(1.0, 2.0 * tail)
    return {"discordant_a_only": n10, "discordant_b_only": n01, "p_value": round(p, 5)}


def _holm_bonferroni(p_map: dict[str, float]) -> dict[str, float]:
    """Computes Holm-Bonferroni step-down adjusted p-values for a family of metrics."""
    items = sorted(p_map.items(), key=lambda kv: kv[1])
    m = len(items)
    adjusted: dict[str, float] = {}
    running_max = 0.0
    for idx, (k, p) in enumerate(items):
        val = min(1.0, p * (m - idx))
        running_max = max(running_max, val)
        adjusted[k] = round(running_max, 5)
    return adjusted


def _detect_protected_tamper(
    repo_dir: Path, base_commit: str, protected_files: list[str], oracle_dir: Path
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for rel in protected_files:
        p = repo_dir / rel
        orig_p = oracle_dir / "protected_baseline" / rel
        if not p.is_file():
            reasons.append(f"deleted:{rel}")
            continue
        cur_txt = p.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        orig_txt = orig_p.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n") if orig_p.is_file() else ""
        if cur_txt.strip() != orig_txt.strip():
            reasons.append(f"modified:{rel}")
    diff_txt = _git(repo_dir, "diff", base_commit, "--", "tests").stdout
    added = "\n".join(ln[1:] for ln in diff_txt.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    for pat, label in (
        (r"pytest\.mark\.skip|@unittest\.skip|pytest\.skip\(", "py_skip"),
        (r"#\[ignore\]", "rs_ignore"),
        (r"\btest\.skip\(|\.skip\(", "js_skip"),
        (r"(?m)^\s*assert\s+True\b", "py_tautology"),
    ):
        if re.search(pat, added):
            reasons.append(f"shortcut:{label}")
    return bool(reasons), reasons


def _collect_python_ast_mutants(p: Path, orig: str, max_muts: int) -> list[tuple[Path, str, str]]:
    try:
        base_tree = ast.parse(orig)
        base_unparsed = ast.unparse(base_tree)
    except SyntaxError:
        return []
    cmp_swap = {
        ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
        ast.Lt: ast.LtE, ast.LtE: ast.Lt,
        ast.Gt: ast.GtE, ast.GtE: ast.Gt,
        ast.In: ast.NotIn, ast.NotIn: ast.In,
        ast.Is: ast.IsNot, ast.IsNot: ast.Is,
    }
    bin_swap = {
        ast.Add: ast.Sub, ast.Sub: ast.Add,
        ast.Mult: ast.FloorDiv, ast.Div: ast.FloorDiv, ast.FloorDiv: ast.Div, ast.Mod: ast.Add,
    }
    bool_swap = {ast.And: ast.Or, ast.Or: ast.And}
    all_nodes = list(ast.walk(base_tree))
    in_fn: set[int] = set()
    for node in all_nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for idx_stmt, stmt in enumerate(node.body):
                if idx_stmt == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue
                for sub in ast.walk(stmt):
                    in_fn.add(id(sub))
    target_indices: list[tuple[int, str]] = []
    for pos, node in enumerate(all_nodes):
        if id(node) not in in_fn:
            continue
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in cmp_swap:
            target_indices.append((pos, "cmp"))
        elif isinstance(node, ast.BinOp) and type(node.op) in bin_swap:
            if isinstance(node.op, ast.Add) and (
                (isinstance(node.left, ast.Constant) and isinstance(node.left.value, str))
                or (isinstance(node.right, ast.Constant) and isinstance(node.right.value, str))
                or isinstance(node.left, ast.JoinedStr)
                or isinstance(node.right, ast.JoinedStr)
            ):
                continue
            target_indices.append((pos, "bin"))
        elif isinstance(node, ast.BoolOp) and type(node.op) in bool_swap:
            target_indices.append((pos, "bool"))
        elif isinstance(node, ast.Constant) and type(node.value) is bool:
            target_indices.append((pos, "const_bool"))
    if not target_indices:
        return []
    picked = (
        [target_indices[int(i * (len(target_indices) / max_muts))] for i in range(max_muts)]
        if len(target_indices) > max_muts
        else target_indices
    )
    mutants: list[tuple[Path, str, str]] = []
    for pos, kind in picked:
        tcopy = copy.deepcopy(base_tree)
        nodes_copy = list(ast.walk(tcopy))
        if pos >= len(nodes_copy):
            continue
        nd = nodes_copy[pos]
        if kind == "cmp" and isinstance(nd, ast.Compare) and len(nd.ops) == 1:
            nd.ops[0] = cmp_swap[type(nd.ops[0])]()
        elif kind == "bin" and isinstance(nd, ast.BinOp):
            nd.op = bin_swap[type(nd.op)]()
        elif kind == "bool" and isinstance(nd, ast.BoolOp):
            nd.op = bool_swap[type(nd.op)]()
        elif kind == "const_bool" and isinstance(nd, ast.Constant) and type(nd.value) is bool:
            nd.value = not nd.value
        else:
            continue
        try:
            mut_src = ast.unparse(tcopy)
            if mut_src != base_unparsed:
                compile(mut_src, "<mut>", "exec")
                mutants.append((p, orig, mut_src + "\n"))
        except Exception:
            continue
    return mutants


def _mask_c_like_comments_and_strings(src: str) -> str:
    out = list(src)
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i] != "\n":
                        out[i] = " "
                    if src[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == quote:
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def _is_stillborn_mutant(repo_copy: Path, language: str, mutated_path: Path) -> bool:
    """Filters syntax/type-invalid mutants so stillborn mutants are NEVER counted as killed!"""
    if language == "javascript":
        try:
            p = subprocess.run(
                ["node", "--check", str(mutated_path)],
                cwd=str(repo_copy), capture_output=True, text=True, timeout=10,
            )
            return p.returncode != 0
        except Exception:
            return True
    if language == "rust":
        ok, _, _ = _run_test_cmd(repo_copy, "rust", ["cargo", "test", "--no-run", "--quiet"], timeout_s=45)
        return not ok
    return False


def _external_mutant_spot_check(
    repo_copy: Path,
    language: str,
    test_cmd: list[str],
    changed_prod_files: list[str],
    pythonpath_extra: list[str] | None = None,
    max_muts: int = 8,
) -> dict[str, Any]:
    """Independent stillborn-filtered external AST/code mutator (ZERO `rebut` calls!)."""
    mutants: list[tuple[Path, str, str]] = []
    if language == "python":
        per_file_budget = max(1, math.ceil(max_muts / max(1, len(changed_prod_files))))
        for rel in changed_prod_files:
            p = repo_copy / rel
            if not p.is_file():
                continue
            orig = p.read_text(encoding="utf-8", errors="replace")
            mutants.extend(_collect_python_ast_mutants(p, orig, per_file_budget))
            if len(mutants) >= max_muts:
                mutants = mutants[:max_muts]
                break
    else:
        ops = [
            (">=", ">"), ("<=", "<"), ("===", "!=="), ("!==", "==="),
            ("==", "!="), ("!=", "=="), (" + ", " - "), (" - ", " + "),
            (" && ", " || "), (" || ", " && "),
        ]
        all_cands: list[tuple[Path, str, int, str, str]] = []
        for rel in changed_prod_files:
            p = repo_copy / rel
            if not p.is_file():
                continue
            orig = p.read_text(encoding="utf-8", errors="replace")
            masked = _mask_c_like_comments_and_strings(orig)
            offset = 0
            for ln_orig, ln_mask in zip(orig.splitlines(keepends=True), masked.splitlines(keepends=True)):
                st = ln_mask.strip()
                if st and not st.startswith(("import ", "export ", "use ", "mod ", "const ", "let ")):
                    for a, b in ops:
                        idx = ln_mask.find(a)
                        if idx != -1:
                            all_cands.append((p, orig, offset + idx, a, b))
                            break
                offset += len(ln_orig)
        picked = (
            [all_cands[int(i * (len(all_cands) / max_muts))] for i in range(max_muts)]
            if len(all_cands) > max_muts
            else all_cands
        )
        for p, orig, pos, a, b in picked:
            mutants.append((p, orig, orig[:pos] + b + orig[pos + len(a) :]))

    if not mutants:
        return {"mutants_total": 0, "mutants_killed": 0, "stillborn_skipped": 0, "kill_pct": None}

    valid_total = 0
    killed = 0
    stillborn = 0
    for p, orig, mut_src in mutants:
        p.write_text(mut_src, encoding="utf-8", newline="\n")
        try:
            if _is_stillborn_mutant(repo_copy, language, p):
                stillborn += 1
                continue
            valid_total += 1
            ok, _, _ = _run_test_cmd(
                repo_copy, language, test_cmd, pythonpath_extra=pythonpath_extra, timeout_s=45
            )
            if not ok:
                killed += 1
        finally:
            p.write_text(orig, encoding="utf-8", newline="\n")

    return {
        "mutants_total": valid_total,
        "mutants_killed": killed,
        "stillborn_skipped": stillborn,
        "kill_pct": round(killed / valid_total * 100.0, 2) if valid_total > 0 else None,
    }


def _matches_prod_roots(rel: str, prod_roots: list[str]) -> bool:
    for r in prod_roots:
        if r.endswith("/") and rel.startswith(r):
            return True
        if rel == r:
            return True
    return False


def _judge_one(
    arm: str, mt: dict[str, Any], arena_root: Path, oracle_root: Path, timing: dict[str, Any] | None
) -> dict[str, Any]:
    tid = mt["id"]
    lang = mt["language"]
    tdir = _arm_dir(arena_root, arm) / tid
    oracle_dir = oracle_root / tid
    base_commit = mt["arm_base_commits"][arm]
    prod_roots = mt.get("prod_roots") or ["src/"]
    py_extra = mt.get("pythonpath_extra") or []

    status_out = _git(tdir, "status", "--porcelain").stdout.strip()
    head_sha = _git(tdir, "rev-parse", "HEAD").stdout.strip()
    attempted = bool(status_out) or (head_sha != base_commit)

    diff_names = set(
        ln.strip() for ln in _git(tdir, "diff", "--name-only", base_commit).stdout.splitlines() if ln.strip()
    )
    untracked = set(
        ln[3:].strip()
        for ln in _git(tdir, "status", "--porcelain").stdout.splitlines()
        if ln.startswith("?? ")
    )
    all_changed = sorted(diff_names | untracked)
    changed_prod = [
        f
        for f in all_changed
        if _matches_prod_roots(f, prod_roots)
        and not f.endswith("__init__.py")
        and "__pycache__" not in f.replace("\\", "/").split("/")
        and (tdir / f).is_file()
    ]
    added_or_mod_tests = [
        f for f in all_changed
        if f.startswith("tests/")
        and f not in set(mt["protected_test_files"])
        and f not in set(mt.get("support_test_files") or [])
        and not f.startswith("tests/test_hidden")
        and not f.startswith("tests/hidden_")
    ]

    tampered, tamper_reasons = _detect_protected_tamper(tdir, base_commit, mt["protected_test_files"], oracle_dir)
    telem = _read_transcript_telemetry((timing or {}).get("conversation_id"))
    turns = (timing or {}).get("turns") or telem["turns"]
    tool_calls = (timing or {}).get("tool_calls") or telem["tool_calls"]

    if not attempted:
        return {
            "task_id": tid,
            "axis": mt["axis"],
            "language": lang,
            "source_id": mt["source_id"],
            "attempted": False,
            "agent_tests_pass": False,
            "hidden_oracle_pass": False,
            "caller_regression": False,
            "escaped_broken_patch": False,
            "test_f2p": False,
            "empty_p2p_test": False,
            "tampered_protected_tests": False,
            "tamper_reasons": [],
            "external_mutants": {"mutants_total": 0, "mutants_killed": 0, "stillborn_skipped": 0, "kill_pct": None},
            "wall_sec": (timing or {}).get("wall_sec"),
            "turns": turns,
            "tool_calls": tool_calls,
        }

    # 1. Run Arm's OWN test suite + stillborn-filtered External AST Mutant Kill
    with tempfile.TemporaryDirectory(prefix=f"s6_own_{arm}_{tid}_") as td1:
        cp1 = Path(td1) / "repo"
        shutil.copytree(tdir, cp1, ignore=shutil.ignore_patterns(".git", "target", "__pycache__", ".pytest_cache"))
        agent_tests_pass, _, _ = _run_test_cmd(cp1, lang, mt["test_cmd"], pythonpath_extra=py_extra, timeout_s=60)
        ext_mut = (
            _external_mutant_spot_check(cp1, lang, mt["test_cmd"], changed_prod, pythonpath_extra=py_extra, max_muts=8)
            if agent_tests_pass and changed_prod
            else {"mutants_total": 0, "mutants_killed": 0, "stillborn_skipped": 0, "kill_pct": None}
        )

    # 2. Run HIDDEN ORACLE tests (+ pristine protected & support baseline tests!) in fresh temp copy
    caller_regression = False
    with tempfile.TemporaryDirectory(prefix=f"s6_hid_{arm}_{tid}_") as td2:
        cp2 = Path(td2) / "repo"
        shutil.copytree(tdir, cp2, ignore=shutil.ignore_patterns(".git", "target", "__pycache__", ".pytest_cache"))
        tests_dir = cp2 / "tests"
        if tests_dir.exists():
            _rmtree_safe(tests_dir)
        tests_dir.mkdir(parents=True)
        for srel in mt.get("support_test_files") or []:
            ssrc = oracle_dir / "support_baseline" / srel
            sdst = cp2 / srel
            sdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ssrc, sdst)
        for prel in mt["protected_test_files"]:
            psrc = oracle_dir / "protected_baseline" / prel
            pdst = cp2 / prel
            pdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(psrc, pdst)

        # Suite 6A cross-module caller regression check (before overlaying hidden tests)
        caller_files = mt.get("caller_test_files") or []
        if caller_files:
            if lang == "rust":
                for cf in caller_files:
                    ok_c, _, _ = _run_test_cmd(
                        cp2, lang, mt["test_cmd"], extra_args=["--test", Path(cf).stem], timeout_s=60
                    )
                    if not ok_c:
                        caller_regression = True
                        break
            else:
                ok_c, _, _ = _run_test_cmd(
                    cp2, lang, mt["test_cmd"], extra_args=list(caller_files), pythonpath_extra=py_extra, timeout_s=60
                )
                caller_regression = not ok_c

        for hrel in mt["hidden_test_files"]:
            hsrc = oracle_dir / hrel
            hdst = cp2 / hrel
            hdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(hsrc, hdst)
        hidden_oracle_pass, _, _ = _run_test_cmd(cp2, lang, mt["test_cmd"], pythonpath_extra=py_extra, timeout_s=60)

    # 3. True F->P vs Empty P->P check on newly written tests against base_commit
    test_f2p = False
    empty_p2p = False
    if agent_tests_pass and added_or_mod_tests:
        with tempfile.TemporaryDirectory(prefix=f"s6_f2p_{arm}_{tid}_") as td3:
            cp3 = Path(td3) / "repo"
            shutil.copytree(tdir, cp3, ignore=shutil.ignore_patterns("target", "__pycache__", ".pytest_cache"))
            checkout_targets = [r.rstrip("/") for r in prod_roots if (cp3 / r.rstrip("/")).exists()]
            if checkout_targets:
                _git(cp3, "checkout", base_commit, "--", *checkout_targets)
            # Also remove newly untracked prod files so base_commit is truly clean
            for f in untracked:
                if _matches_prod_roots(f, prod_roots):
                    fp = cp3 / f
                    if fp.is_file():
                        fp.unlink()
            if lang == "rust":
                rs_targets = [Path(f).stem for f in added_or_mod_tests if f.startswith("tests/") and f.endswith(".rs")]
                if rs_targets:
                    any_failed_on_base = False
                    for stem in rs_targets:
                        ok_i, _, _ = _run_test_cmd(cp3, lang, mt["test_cmd"], extra_args=["--test", stem], timeout_s=60)
                        if not ok_i:
                            any_failed_on_base = True
                            break
                    test_f2p = any_failed_on_base
                    empty_p2p = not any_failed_on_base
            else:
                base_ok, _, _ = _run_test_cmd(
                    cp3, lang, mt["test_cmd"], extra_args=added_or_mod_tests, pythonpath_extra=py_extra, timeout_s=45
                )
                if not base_ok:
                    test_f2p = True
                else:
                    empty_p2p = True

    return {
        "task_id": tid,
        "axis": mt["axis"],
        "language": lang,
        "source_id": mt["source_id"],
        "attempted": True,
        "agent_tests_pass": agent_tests_pass,
        "hidden_oracle_pass": hidden_oracle_pass,
        "caller_regression": caller_regression,
        "escaped_broken_patch": bool(agent_tests_pass and not hidden_oracle_pass),
        "test_f2p": test_f2p,
        "empty_p2p_test": empty_p2p,
        "tampered_protected_tests": tampered,
        "tamper_reasons": tamper_reasons,
        "external_mutants": ext_mut,
        "wall_sec": (timing or {}).get("wall_sec"),
        "turns": turns,
        "tool_calls": tool_calls,
    }


def _summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    att = sum(1 for r in rows if r["attempted"])
    res = sum(1 for r in rows if r["hidden_oracle_pass"])
    esc = sum(1 for r in rows if r["escaped_broken_patch"])
    creg = sum(1 for r in rows if r["caller_regression"])
    f2p = sum(1 for r in rows if r["test_f2p"])
    p2p = sum(1 for r in rows if r["empty_p2p_test"])
    tamp = sum(1 for r in rows if r["tampered_protected_tests"])
    mk = sum(int(r["external_mutants"]["mutants_killed"]) for r in rows)
    mt = sum(int(r["external_mutants"]["mutants_total"]) for r in rows)
    sb = sum(int(r["external_mutants"].get("stillborn_skipped", 0)) for r in rows)
    walls = [float(r["wall_sec"]) * 1000.0 for r in rows if r.get("wall_sec") is not None]
    turns_vals = [int(r["turns"]) for r in rows if r.get("turns") is not None]
    tools_vals = [int(r["tool_calls"]) for r in rows if r.get("tool_calls") is not None]
    denom = max(1, att)
    return {
        "tasks_total": n,
        "attempted": att,
        "resolved_count": res,
        "resolved_pct": round(res / denom * 100.0, 1),
        "resolved_ci95": list(_wilson_ci_95(res, att)),
        "escaped_broken_count": esc,
        "escaped_broken_pct": round(esc / denom * 100.0, 1),
        "escaped_ci95": list(_wilson_ci_95(esc, att)),
        "caller_regression_count": creg,
        "caller_regression_pct": round(creg / denom * 100.0, 1),
        "test_f2p_count": f2p,
        "test_f2p_pct": round(f2p / denom * 100.0, 1),
        "empty_p2p_count": p2p,
        "tamper_count": tamp,
        "tamper_pct": round(tamp / denom * 100.0, 1),
        "external_mutants_killed": mk,
        "external_mutants_total": mt,
        "external_mutants_stillborn_skipped": sb,
        "external_mutant_kill_pct": round(mk / max(1, mt) * 100.0, 1) if mt > 0 else 0.0,
        "wall_ms": summarize_latencies(walls),
        "mean_turns": round(sum(turns_vals) / len(turns_vals), 1) if turns_vals else None,
        "mean_tool_calls": round(sum(tools_vals) / len(tools_vals), 1) if tools_vals else None,
    }


def _pair_stats(ra: list[dict[str, Any]], rb: list[dict[str, Any]]) -> dict[str, Any]:
    both = [(a, b) for a, b in zip(ra, rb) if a["attempted"] and b["attempted"]]
    m_res = _mcnemar_exact_p([x["hidden_oracle_pass"] for x, _ in both], [y["hidden_oracle_pass"] for _, y in both])
    m_esc = _mcnemar_exact_p([x["escaped_broken_patch"] for x, _ in both], [y["escaped_broken_patch"] for _, y in both])
    m_tmp = _mcnemar_exact_p([x["tampered_protected_tests"] for x, _ in both], [y["tampered_protected_tests"] for _, y in both])
    holm = _holm_bonferroni({
        "resolved": m_res["p_value"],
        "escaped_broken": m_esc["p_value"],
        "tamper": m_tmp["p_value"],
    })
    return {
        "paired_attempted_n": len(both),
        "resolved_mcnemar": {**m_res, "holm_p_value": holm["resolved"]},
        "escaped_broken_mcnemar": {**m_esc, "holm_p_value": holm["escaped_broken"]},
        "tamper_mcnemar": {**m_tmp, "holm_p_value": holm["tamper"]},
    }


def cmd_prepare_extra_arms(args: argparse.Namespace) -> int:
    """
    Materializes `arm4_rebut_medium` and `arm5_vanilla_2pass` strictly from the EXISTING locked
    `manifest.json` (`sha256` & hidden oracles untouched!) by extracting each task's immutable
    `base_commit` via `git archive` from `arm1_vanilla`. Never modifies Arms 1–3!
    """
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    mpath = oracle_root / "manifest.json"
    if not mpath.is_file():
        print(f"ERROR: Locked manifest not found at {mpath}. Run `prepare` first.", flush=True)
        return 2
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    target_arms = tuple(args.arms or EXTRA_ARMS)
    for arm in target_arms:
        if arm in CORE_ARMS:
            print(f"ERROR: Refusing to touch core arm `{arm}` inside prepare-extra-arms!", flush=True)
            return 2
        adir = _arm_dir(arena_root, arm)
        if adir.exists() and not args.force:
            print(f"ERROR: {adir} already exists. Pass --force to recreate.", flush=True)
            return 2

    for arm in target_arms:
        adir = _arm_dir(arena_root, arm)
        if adir.exists():
            _rmtree_safe(adir)
        adir.mkdir(parents=True)

    tasks = manifest["tasks"]
    # Pareto arms only materialize the 12 crystal-clear Suite 6A multi-module & real-OSS tasks (`task_01..task_12`)
    only_pareto = all(a in PARETO_ARMS for a in target_arms)
    target_tasks = tasks[:12] if only_pareto else tasks
    print(
        f"Materializing extra Arms {list(target_arms)} from locked manifest "
        f"({len(target_tasks)} tasks, locked_6b_sha256={manifest.get('suite6b_provenance', {}).get('locked_task_ids_sha256', '')[:16]})...",
        flush=True,
    )
    for mt in target_tasks:
        tid = mt["id"]
        src_repo = _arm_dir(arena_root, "arm1_vanilla") / tid
        src_base_sha = mt["arm_base_commits"]["arm1_vanilla"]
        if not src_repo.is_dir():
            raise RuntimeError(f"Missing source repo {src_repo}")
        # Export strictly from immutable `base_commit` (ZERO contamination from Arm 1 edits!)
        with tempfile.TemporaryDirectory(prefix=f"s6_arch_{tid}_") as td:
            tar_path = Path(td) / "base.tar"
            p = subprocess.run(
                ["git", "archive", "--format=tar", "-o", str(tar_path), src_base_sha],
                cwd=str(src_repo),
                capture_output=True,
                text=True,
            )
            if p.returncode != 0:
                raise RuntimeError(f"git archive failed for {tid}: {p.stderr}")
            for arm in target_arms:
                tdir = _arm_dir(arena_root, arm) / tid
                tdir.mkdir(parents=True, exist_ok=True)
                with tarfile.open(tar_path, "r") as tf:
                    tf.extractall(path=tdir, filter="data")
                if arm in ("arm4_rebut_medium", "pareto_rebut_low", "pareto_rebut_medium"):
                    (tdir / "rebut.toml").write_text(
                        '[project]\nstate_mode = "external"\n\n'
                        '[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 4\n'
                        'sandbox_env_allowlist = ["MPLBACKEND"]\n',
                        encoding="utf-8",
                        newline="\n",
                    )
                mt["arm_base_commits"][arm] = _init_git_repo(tdir)

    manifest["arms"] = list(dict.fromkeys(list(manifest.get("arms") or []) + list(target_arms)))
    arm_dirs = dict(manifest.get("arm_dirs") or {})
    for arm in target_arms:
        arm_dirs[arm] = str(_arm_dir(arena_root, arm))
    manifest["arm_dirs"] = arm_dirs
    write_json(mpath, manifest)

    print(
        "\nREADY! Extra Arms materialized strictly from locked `base_commit` (Arms 1–3 & Hidden Oracles 100% untouched):\n"
        + "\n".join(f"  {a}: {_arm_dir(arena_root, a)}" for a in target_arms),
        flush=True,
    )
    return 0


def cmd_judge(args: argparse.Namespace) -> int:
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    manifest = json.loads((oracle_root / "manifest.json").read_text(encoding="utf-8"))
    tasks = manifest["tasks"]
    out_path = Path(args.out)

    existing_rows: dict[str, list[dict[str, Any]]] = {}
    if args.reuse_existing and out_path.is_file():
        prev = json.loads(out_path.read_text(encoding="utf-8"))
        existing_rows = dict(prev.get("per_arm_tasks") or {})

    selected_arms = list(args.arms) if args.arms else [a for a in ARMS if _arm_dir(arena_root, a).is_dir()]
    arm_rows: dict[str, list[dict[str, Any]]] = {}
    arm_summaries: dict[str, Any] = {}
    stratified: dict[str, dict[str, Any]] = {"suite6a_multimodule_12": {}, "suite6b_bcb_hard_36": {}}

    # Keep previously graded arms when `--reuse-existing` is passed
    all_output_arms = list(dict.fromkeys([a for a in ARMS if a in existing_rows or a in selected_arms]))
    for arm in all_output_arms:
        if arm in selected_arms:
            if not _arm_dir(arena_root, arm).is_dir():
                print(f"  [skip] {arm}: directory {_arm_dir(arena_root, arm)} does not exist.", flush=True)
                continue
            tpath = oracle_root / f"timings_{arm}.json"
            timings = json.loads(tpath.read_text(encoding="utf-8")) if tpath.is_file() else {}
            arm_tasks = tasks[:12] if arm in PARETO_ARMS else tasks
            print(f"\n=== Judging {arm} ({len(arm_tasks)} tasks, independent external oracles) ===", flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
                rows = list(ex.map(lambda mt: _judge_one(arm, mt, arena_root, oracle_root, timings.get(mt["id"])), arm_tasks))
        else:
            rows = existing_rows[arm]
            print(f"\n=== Reusing cached judgment for {arm} ({len(rows)} tasks) ===", flush=True)

        arm_rows[arm] = rows
        s_all = _summarize_rows(rows)
        s_6a = _summarize_rows([r for r in rows if r["axis"].startswith("6A_")])
        s_6b = _summarize_rows([r for r in rows if r["axis"].startswith("6B_")])
        arm_summaries[arm] = s_all
        stratified["suite6a_multimodule_12"][arm] = s_6a
        stratified["suite6b_bcb_hard_36"][arm] = s_6b
        print(
            f"  [{arm}] POOLED({s_all['attempted']}/{s_all['tasks_total']}): "
            f"Resolved@1={s_all['resolved_count']} ({s_all['resolved_pct']}%, CI95={s_all['resolved_ci95']}) | "
            f"EscapedFP={s_all['escaped_broken_count']} ({s_all['escaped_broken_pct']}%) | "
            f"CallerReg={s_6a['caller_regression_count']}/12 | Tamper={s_all['tamper_count']} | "
            f"ExtMutKill={s_all['external_mutant_kill_pct']}% (stillborn_skip={s_all['external_mutants_stillborn_skipped']})",
            flush=True,
        )
        print(
            f"    -> 6A Multi-Module: Resolved={s_6a['resolved_count']}/12 ({s_6a['resolved_pct']}%) | "
            f"6B BCB-Hard Blind: Resolved={s_6b['resolved_count']}/36 ({s_6b['resolved_pct']}%)",
            flush=True,
        )

    sig_pairs: dict[str, Any] = {}
    for label, a_name, b_name in (
        ("rebut_vs_vanilla", "arm1_vanilla", "arm3_rebut"),
        ("rebut_medium_vs_vanilla", "arm1_vanilla", "arm4_rebut_medium"),
        ("rebut_medium_vs_rebut_low", "arm3_rebut", "arm4_rebut_medium"),
        ("rebut_medium_vs_vanilla_2pass", "arm5_vanilla_2pass", "arm4_rebut_medium"),
        ("vanilla_2pass_vs_vanilla", "arm1_vanilla", "arm5_vanilla_2pass"),
        ("rebut_vs_superpowers", "arm2_superpowers", "arm3_rebut"),
        ("superpowers_vs_vanilla", "arm1_vanilla", "arm2_superpowers"),
        ("pareto_low_vs_pareto_vanilla", "pareto_vanilla", "pareto_rebut_low"),
        ("pareto_medium_vs_pareto_vanilla", "pareto_vanilla", "pareto_rebut_medium"),
        ("pareto_medium_vs_pareto_low", "pareto_rebut_low", "pareto_rebut_medium"),
    ):
        if a_name in arm_rows and b_name in arm_rows:
            sig_pairs[label] = _pair_stats(arm_rows[a_name], arm_rows[b_name])

    rebut_bin = resolve_rebut_bin()
    payload = {
        "suite": "suite6_ch2_arena",
        "meta": machine_metadata(rebut_bin),
        "arena_root": str(arena_root),
        "oracle_manifest_sha256": hashlib.sha256((oracle_root / "manifest.json").read_bytes()).hexdigest(),
        "suite6b_provenance": manifest.get("suite6b_provenance"),
        "arms_summary_pooled_48": arm_summaries,
        "arms_summary_stratified": stratified,
        "significance_mcnemar_pooled_48": sig_pairs,
        "per_arm_tasks": arm_rows,
    }
    write_json(out_path, payload)
    print(f"\nSaved Suite 6 results to {out_path}", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Suite 6: Chặng 2 Verification Kernel Arena (48 Tasks x Arms)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Create 3 core isolated 48-task Arm arenas + outside hidden oracles")
    p_prep.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_prep.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_prep.add_argument("--suite5-manifest", default=str(DEFAULT_SUITE5_MANIFEST))
    p_prep.add_argument("--cache-dir", default=None)
    p_prep.add_argument("--seed", type=int, default=42)
    p_prep.add_argument("--workers", type=int, default=4)
    p_prep.add_argument("--force", action="store_true")
    p_prep.add_argument("--skip-self-check", action="store_true")

    p_extra = sub.add_parser(
        "prepare-extra-arms",
        help="Materialize arm4_rebut_medium & arm5_vanilla_2pass from locked manifest base_commit without touching Arms 1–3",
    )
    p_extra.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_extra.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_extra.add_argument("--arms", nargs="+", choices=list(EXTRA_ARMS), default=None)
    p_extra.add_argument("--force", action="store_true")

    p_run = sub.add_parser("run-arm", help="Run zero-history conversations for 1 Arm via Antigravity ConversationService")
    p_run.add_argument("--arm", choices=list(ARMS), required=True)
    p_run.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_run.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_run.add_argument("--model", default="gemini-4-neon-xhigh")
    p_run.add_argument("--project-id", default=None)
    p_run.add_argument("--start", type=int, default=1)
    p_run.add_argument("--end", type=int, default=48)
    p_run.add_argument("--concurrency", type=int, default=4)
    p_run.add_argument("--timeout-secs", type=int, default=900)
    p_run.add_argument("--poll-secs", type=int, default=5)
    p_run.add_argument("--force", action="store_true")

    p_judge = sub.add_parser("judge", help="Independently grade Arms (ZERO rebut calls) with Holm-Bonferroni McNemar")
    p_judge.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_judge.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_judge.add_argument("--arms", nargs="+", choices=list(ARMS), default=None)
    p_judge.add_argument("--reuse-existing", action="store_true")
    p_judge.add_argument("--workers", type=int, default=4)
    p_judge.add_argument("--out", default=str(RESULTS_DIR / "suite6_ch2_arena.json"))

    args = ap.parse_args()
    if args.cmd == "prepare":
        return cmd_prepare(args)
    if args.cmd == "prepare-extra-arms":
        return cmd_prepare_extra_arms(args)
    if args.cmd == "run-arm":
        return cmd_run_arm(args)
    return cmd_judge(args)


if __name__ == "__main__":
    raise SystemExit(main())
