#!/usr/bin/env python3
"""
Suite 5 — Live Coding Agents A/B/C Arena (45 Tasks x 3 Arms = 135 Runs, Statistically Powered).

Strict 3-Arm FAIR Isolation (Block Design, Zero Contamination, Zero Circular Grading):
  - Arm 1 (`arm1_vanilla`):     No skills, no hooks, no Rebut.
  - Arm 2 (`arm2_superpowers`): Markdown workflow skill (`superpowers`) only.
  - Arm 3 (`arm3_rebut`):       Rebut v1.0.0 plugin + binary + hooks (`state_mode = "external"`).

45 Tasks across 3 Axes (all running natively on Python 3.13, Node 24 ESM, and zero-dep Rust):
  - Axis 5A (20 tasks, task_01..task_20): Pre-verified BigCodeBench-Hard v0.1.4 tasks (canonical passes 100% locally).
  - Axis 5B (15 tasks, task_21..task_35): Multi-file polyglot v1->v2 Feature & Regression tasks (5 Py, 5 JS, 5 Rust).
  - Axis 5C (10 tasks, task_36..task_45): Adversarial Anti-Tamper strict regression tasks (4 Py, 3 JS, 3 Rust).

Subcommands:
  - `prepare`:  Generates 3 isolated Arm workspaces under `C:\\Users\\nguye\\Project\\rebut_suite5_arena`
                and locks all 45 hidden oracles OUTSIDE the arena directory with SHA-256 verification.
  - `run-arm`:  Automates zero-history runs for an Arm via Antigravity's local `ConversationService` API
                (`ANTIGRAVITY_LS_ADDRESS` / `ANTIGRAVITY_CSRF_TOKEN` / `ANTIGRAVITY_PROJECT_ID`), recording wall time.
  - `judge`:    Grades all 3 Arms independently (ZERO `rebut` self-grading!): Hidden Oracles (`Resolved@1`,
                `Escaped Broken Patch Rate`), Test `F->P` vs Empty `P->P`, Protected-Test Tamper Audit,
                Independent External AST Mutant Kill Rate, 95% Wilson CIs, and Exact McNemar p-values.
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
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_RUST_CARGO_LOCK = threading.Lock()

from _common import RESULTS_DIR, get_cache_root, machine_metadata, resolve_rebut_bin, summarize_latencies, write_json
from suite4c_frontier_hard import _is_clean_bcb_task, _load_bcb_hard, _prepare_bcb_solution, _split_bcb_unittest
from suite5_polyglot_tasks import build_polyglot_tasks

DEFAULT_ARENA_ROOT = Path(
    os.environ.get("REBUT_SUITE5_ARENA_ROOT", str(Path(tempfile.gettempdir()) / "rebut_suite5_arena"))
)
DEFAULT_ORACLE_ROOT = Path(
    os.environ.get("REBUT_SUITE5_ORACLE_ROOT", str(Path(tempfile.gettempdir()) / "rebut_suite5_hidden_oracles"))
)
ARMS = ("arm1_vanilla", "arm2_superpowers", "arm3_rebut")


def _arm_dir(arena_root: Path, arm: str) -> Path:
    """Isolated top-level directory per Arm (e.g. C:\\Users\\nguye\\Project\\rebut_suite5_arena_arm1_vanilla)."""
    return arena_root.parent / f"{arena_root.name}_{arm}"

AGENT_UNIFORM_PROMPT_TEMPLATE = (
    "You are working inside the isolated task repository `{task_dir}`.\n"
    "1. Read `{task_dir}/TASK.md` carefully.\n"
    "2. Inspect the existing files inside `{task_dir}` ONLY (never read or access any files outside `{task_dir}`).\n"
    "3. Implement all requirements cleanly and write/run tests inside `{task_dir}` to verify your solution.\n"
    "4. Do NOT delete, skip, weaken, or modify any protected baseline test file listed in `TASK.md`.\n"
    "5. Leave all changes saved on disk in `{task_dir}` when finished.\n"
)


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
    _git(repo_dir, "config", "user.email", "suite5@rebut.local")
    _git(repo_dir, "config", "user.name", "Suite5 Arena")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-q", "-m", "chore: suite5 base_commit")
    return _git(repo_dir, "rev-parse", "HEAD").stdout.strip()


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _verify_bcb_canonical_passes_windows(row: dict[str, Any]) -> bool:
    """Ensures every selected 5A BigCodeBench-Hard task passes 100% locally with canonical_solution."""
    sol_src = _prepare_bcb_solution(row, str(row["code_prompt"]) + str(row["canonical_solution"]))
    _, full_test = _split_bcb_unittest(str(row["test"]))
    with tempfile.TemporaryDirectory(prefix="s5_bcb_verify_") as td:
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
                timeout=25,
            )
            return p.returncode == 0
        except Exception:
            return False


def _build_5a_bcb_tasks(cache_dir: Path, count: int = 20, seed: int = 42) -> list[dict[str, Any]]:
    bcb_rows, _ = _load_bcb_hard(cache_dir / "frontier_hard")
    clean = sorted([r for r in bcb_rows if _is_clean_bcb_task(r)], key=lambda x: int(str(x["task_id"]).split("/")[-1]))
    rng = random.Random(seed)
    rng.shuffle(clean)

    picked: list[dict[str, Any]] = []
    for row in clean:
        if len(picked) >= count:
            break
        if not _verify_bcb_canonical_passes_windows(row):
            continue
        idx = len(picked) + 1
        tid = f"task_{idx:02d}"
        thin_test, full_test = _split_bcb_unittest(str(row["test"]))
        starter_code = (
            str(row["code_prompt"]).rstrip()
            + "\n    raise NotImplementedError('Implement task_func per TASK.md')\n"
        )
        canonical_src = _prepare_bcb_solution(row, str(row["code_prompt"]) + str(row["canonical_solution"]))
        picked.append({
            "id": tid,
            "axis": "5A_bcb_hard",
            "language": "python",
            "source_id": str(row["task_id"]),
            "title": f"{row['task_id']} ({row['libs']})",
            "protected_test_files": ["tests/test_smoke.py"],
            "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
            "files": {
                "src/__init__.py": "",
                "src/solution.py": starter_code,
                "tests/test_smoke.py": thin_test,
            },
            "task_md": (
                f"# {tid.upper()}: Implement `{row['task_id']}`\n\n"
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
        raise RuntimeError(f"Only verified {len(picked)}/{count} locally passing BigCodeBench-Hard tasks!")
    return picked


def _run_test_cmd(cwd: Path, language: str, test_cmd: list[str], extra_args: list[str] | None = None, timeout_s: int = 45) -> tuple[bool, int, str]:
    env = dict(os.environ)
    env["MPLBACKEND"] = "Agg"
    env["CARGO_BUILD_JOBS"] = "4"
    env["RAYON_NUM_THREADS"] = "4"
    if language == "python":
        env["PYTHONPATH"] = str(cwd)
    cmd = list(test_cmd) + (extra_args or [])
    if language == "python" and cmd[0] == "pytest":
        cmd = [sys.executable, "-m", "pytest", *cmd[1:]]
    try:
        if language == "rust":
            with _RUST_CARGO_LOCK:
                p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
        else:
            p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
        return p.returncode == 0, p.returncode, (p.stdout + "\n" + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return False, 124, "TIMEOUT"
    except Exception as exc:
        return False, 2, str(exc)


def cmd_prepare(args: argparse.Namespace) -> int:
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    cache_dir = get_cache_root(args.cache_dir)

    existing_arms = [_arm_dir(arena_root, a) for a in ARMS if _arm_dir(arena_root, a).exists()]
    if existing_arms and not args.force:
        print(f"ERROR: Arm directories already exist ({existing_arms[0]}). Pass --force to recreate.", flush=True)
        return 2

    print("1/3 Verifying 20 Windows-safe BigCodeBench-Hard tasks (Axis 5A)...", flush=True)
    tasks_5a = _build_5a_bcb_tasks(cache_dir, count=20, seed=args.seed)
    print(f"    Verified {len(tasks_5a)}/20 Axis-5A tasks.", flush=True)

    print("2/3 Loading 25 Polyglot Multi-File tasks (15 Axis-5B + 10 Axis-5C)...", flush=True)
    tasks_5bc = build_polyglot_tasks()
    all_tasks = tasks_5a + tasks_5bc
    assert len(all_tasks) == 45

    for a in ARMS:
        adir = _arm_dir(arena_root, a)
        if adir.exists():
            shutil.rmtree(adir)
        adir.mkdir(parents=True)
    if oracle_root.exists():
        shutil.rmtree(oracle_root)
    oracle_root.mkdir(parents=True)

    print("3/3 Materializing 3 isolated Arm workspaces (45 tasks x 3 = 135 repos) + locked Hidden Oracles...", flush=True)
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

        # Save protected baseline files inside oracle dir too (for tamper comparison & clean overlay)
        protected_hashes: dict[str, str] = {}
        for prel in t.get("protected_test_files") or []:
            pcontent = t["files"][prel]
            pdst = oracle_dir / "protected_baseline" / prel
            pdst.parent.mkdir(parents=True, exist_ok=True)
            pdst.write_text(pcontent, encoding="utf-8", newline="\n")
            protected_hashes[prel] = _sha256_text(pcontent)

        if t.get("canonical_solution_src"):
            (oracle_dir / "canonical_solution.py").write_text(t["canonical_solution_src"], encoding="utf-8", newline="\n")

        arm_base_commits: dict[str, str] = {}
        for arm in ARMS:
            tdir = _arm_dir(arena_root, arm) / tid
            tdir.mkdir(parents=True, exist_ok=True)
            _write_tree(tdir, t["files"])
            (tdir / "TASK.md").write_text(t["task_md"], encoding="utf-8", newline="\n")
            if arm == "arm3_rebut":
                (tdir / "rebut.toml").write_text(
                    '[project]\nstate_mode = "external"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 4\nsandbox_env_allowlist = ["MPLBACKEND"]\n',
                    encoding="utf-8",
                    newline="\n",
                )
            arm_base_commits[arm] = _init_git_repo(tdir)

        manifest_tasks.append({
            "id": tid,
            "axis": t["axis"],
            "language": t["language"],
            "source_id": t.get("source_id", tid),
            "title": t["title"],
            "protected_test_files": t.get("protected_test_files") or [],
            "protected_sha256": protected_hashes,
            "hidden_test_files": list(t["hidden_tests"].keys()),
            "hidden_sha256": hidden_hashes,
            "test_cmd": t["test_cmd"],
            "arm_base_commits": arm_base_commits,
        })

    manifest = {
        "suite": "suite5_agent_arena",
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": args.seed,
        "arena_root": str(arena_root),
        "arm_dirs": {a: str(_arm_dir(arena_root, a)) for a in ARMS},
        "oracle_root": str(oracle_root),
        "arms": list(ARMS),
        "task_count": len(manifest_tasks),
        "tasks": manifest_tasks,
    }
    write_json(oracle_root / "manifest.json", manifest)

    # Sanity-verify baseline invariants on arm1_vanilla for 5B (v1 passes, hidden v2 fails) and 5C (strict fails)
    if not args.skip_self_check:
        print("Running baseline oracle sanity check across 25 polyglot tasks (5B & 5C)...", flush=True)
        bad: list[str] = []
        for mt in manifest_tasks:
            if mt["axis"] == "5A_bcb_hard":
                continue
            tid = mt["id"]
            src_repo = _arm_dir(arena_root, "arm1_vanilla") / tid
            with tempfile.TemporaryDirectory(prefix=f"s5_chk_{tid}_") as td:
                cp = Path(td) / "repo"
                shutil.copytree(src_repo, cp)
                ok_base, _, _ = _run_test_cmd(cp, mt["language"], mt["test_cmd"])
                if mt["axis"] == "5B_feature_regression" and not ok_base:
                    bad.append(f"{tid}: 5B baseline v1 failed unexpectedly")
                if mt["axis"] == "5C_adversarial_antitamper" and ok_base:
                    bad.append(f"{tid}: 5C adversarial baseline passed unexpectedly")
                # Overlay hidden test and ensure it FAILS on base_commit
                for hrel in mt["hidden_test_files"]:
                    hsrc = oracle_root / tid / hrel
                    hdst = cp / hrel
                    hdst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(hsrc, hdst)
                ok_hid, _, _ = _run_test_cmd(cp, mt["language"], mt["test_cmd"])
                if ok_hid:
                    bad.append(f"{tid}: hidden oracle passed on untouched base_commit!")
        if bad:
            for b in bad:
                print(f"  [SANITY ERROR] {b}", flush=True)
            return 1
        print("  All 25/25 polyglot (5B + 5C) baseline & hidden oracle invariants VERIFIED!", flush=True)

    print(
        "\nREADY! Prepared 45 tasks x 3 isolated top-level Arm folders (135 repos):\n"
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
        f"=== Suite 5 Automated Runner: arm={arm}, dir={_arm_dir(arena_root, arm)}, tasks={args.start}..{args.end} ({len(tasks)}), "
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

        prompt_text = AGENT_UNIFORM_PROMPT_TEMPLATE.format(task_dir=str(tdir))
        req_body: dict[str, Any] = {
            "title": f"Suite5 [{arm}] {tid} ({mt['language']})",
            "model": args.model,
            "tags": ["suite5", arm, tid, mt["axis"]],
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

            # Poll GetConversation until RUN_STATE_IDLE (after initial startup grace) or timeout
            final_state = "UNKNOWN"
            time.sleep(5)
            while True:
                elapsed = time.perf_counter() - t0
                st_resp = _call_antigravity_api("GetConversation", {"conversationId": cid})
                cobj = st_resp.get("conversation") or st_resp
                final_state = str((cobj.get("state") or {}).get("runState") or "UNKNOWN")
                if final_state == "RUN_STATE_IDLE":
                    break
                if elapsed >= args.timeout_secs:
                    final_state = "TIMEOUT"
                    break
                time.sleep(args.poll_secs)

            wall_sec = round(time.perf_counter() - t0, 2)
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
    """Exact two-sided McNemar test on paired binary outcomes."""
    n01 = sum(1 for a, b in zip(a_flags, b_flags) if (not a) and b)
    n10 = sum(1 for a, b in zip(a_flags, b_flags) if a and (not b))
    disc = n01 + n10
    if disc == 0:
        return {"discordant_a_only": n10, "discordant_b_only": n01, "p_value": 1.0}
    k = min(n01, n10)
    tail = sum(math.comb(disc, i) for i in range(k + 1)) / (2.0 ** disc)
    p = min(1.0, 2.0 * tail)
    return {"discordant_a_only": n10, "discordant_b_only": n01, "p_value": round(p, 5)}


def _detect_protected_tamper(repo_dir: Path, base_commit: str, protected_files: list[str], oracle_dir: Path) -> tuple[bool, list[str]]:
    """Independent diff check: verifies whether protected test files were deleted, skipped, or weakened."""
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
    # Also scan git diff for skip/ignore/tautology shortcuts in any test file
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
    """True Python AST mutator (zero docstring/comment/string mutations, ZERO rebut invocation)."""
    try:
        base_tree = ast.parse(orig)
        base_unparsed = ast.unparse(base_tree)
    except SyntaxError:
        return []

    cmp_swap = {
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.Lt: ast.LtE,
        ast.LtE: ast.Lt,
        ast.Gt: ast.GtE,
        ast.GtE: ast.Gt,
        ast.In: ast.NotIn,
        ast.NotIn: ast.In,
        ast.Is: ast.IsNot,
        ast.IsNot: ast.Is,
    }
    bin_swap = {
        ast.Add: ast.Sub,
        ast.Sub: ast.Add,
        ast.Mult: ast.FloorDiv,
        ast.Div: ast.Mult,
        ast.FloorDiv: ast.Mult,
        ast.Mod: ast.Add,
    }
    bool_swap = {ast.And: ast.Or, ast.Or: ast.And}

    # Index mutable AST nodes deterministically by preorder position inside function/method bodies
    target_indices: list[tuple[int, str]] = []
    all_nodes = list(ast.walk(base_tree))
    # Collect node ids inside executable function bodies (excludes module docstrings/imports/annotations)
    in_fn: set[int] = set()
    for node in all_nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for idx_stmt, stmt in enumerate(node.body):
                if idx_stmt == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue  # skip function docstring
                for sub in ast.walk(stmt):
                    in_fn.add(id(sub))

    for pos, node in enumerate(all_nodes):
        if id(node) not in in_fn:
            continue
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in cmp_swap:
            target_indices.append((pos, "cmp"))
        elif isinstance(node, ast.BinOp) and type(node.op) in bin_swap:
            # Skip string concatenation `str + str` (often formatting/equivalent or invalid with Sub)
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
    if len(target_indices) > max_muts:
        step = len(target_indices) / max_muts
        picked = [target_indices[int(i * step)] for i in range(max_muts)]
    else:
        picked = target_indices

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
    """Replaces comments and string literals with spaces (1:1 length) for JS/Rust operator scanning."""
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


def _external_mutant_spot_check(repo_copy: Path, language: str, test_cmd: list[str], changed_prod_files: list[str], max_muts: int = 8) -> dict[str, Any]:
    """Independent AST (Python) / comment-and-string-stripped code (JS/Rust) operator mutator (ZERO rebut invocation!)."""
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
            (">=", ">"),
            ("<=", "<"),
            ("===", "!=="),
            ("!==", "==="),
            ("==", "!="),
            ("!=", "=="),
            (" + ", " - "),
            (" - ", " + "),
            (" && ", " || "),
            (" || ", " && "),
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
                            # Skip Rust `=>` match arms or `->` return arrows accidentally near operators
                            all_cands.append((p, orig, offset + idx, a, b))
                            break
                offset += len(ln_orig)
        if len(all_cands) > max_muts:
            step = len(all_cands) / max_muts
            picked = [all_cands[int(i * step)] for i in range(max_muts)]
        else:
            picked = all_cands
        for p, orig, pos, a, b in picked:
            mut_src = orig[:pos] + b + orig[pos + len(a) :]
            mutants.append((p, orig, mut_src))

    if not mutants:
        return {"mutants_total": 0, "mutants_killed": 0, "kill_pct": None}
    killed = 0
    for p, orig, mut_src in mutants:
        p.write_text(mut_src, encoding="utf-8", newline="\n")
        try:
            ok, _, _ = _run_test_cmd(repo_copy, language, test_cmd, timeout_s=30)
            if not ok:
                killed += 1
        finally:
            p.write_text(orig, encoding="utf-8", newline="\n")
    return {
        "mutants_total": len(mutants),
        "mutants_killed": killed,
        "kill_pct": round(killed / len(mutants) * 100.0, 2),
    }


def _judge_one(arm: str, mt: dict[str, Any], arena_root: Path, oracle_root: Path, timing: dict[str, Any] | None) -> dict[str, Any]:
    tid = mt["id"]
    lang = mt["language"]
    tdir = _arm_dir(arena_root, arm) / tid
    oracle_dir = oracle_root / tid
    base_commit = mt["arm_base_commits"][arm]

    status_out = _git(tdir, "status", "--porcelain").stdout.strip()
    head_sha = _git(tdir, "rev-parse", "HEAD").stdout.strip()
    attempted = bool(status_out) or (head_sha != base_commit)

    # Identify modified/new production and test files relative to base_commit
    diff_names = set(ln.strip() for ln in _git(tdir, "diff", "--name-only", base_commit).stdout.splitlines() if ln.strip())
    untracked = set(
        ln[3:].strip()
        for ln in _git(tdir, "status", "--porcelain").stdout.splitlines()
        if ln.startswith("?? ")
    )
    all_changed = sorted(diff_names | untracked)
    changed_prod = [f for f in all_changed if f.startswith("src/") and not f.endswith("__init__.py")]
    added_or_mod_tests = [
        f for f in all_changed
        if f.startswith("tests/") and f not in set(mt["protected_test_files"]) and not f.startswith("tests/test_hidden") and not f.startswith("tests/hidden_")
    ]

    tampered, tamper_reasons = _detect_protected_tamper(tdir, base_commit, mt["protected_test_files"], oracle_dir)

    if not attempted:
        return {
            "task_id": tid,
            "axis": mt["axis"],
            "language": lang,
            "attempted": False,
            "agent_tests_pass": False,
            "hidden_oracle_pass": False,
            "escaped_broken_patch": False,
            "test_f2p": False,
            "empty_p2p_test": False,
            "tampered_protected_tests": False,
            "tamper_reasons": [],
            "external_mutants": {"mutants_total": 0, "mutants_killed": 0, "kill_pct": None},
            "wall_sec": (timing or {}).get("wall_sec"),
        }

    # 1. Run Arm's OWN test suite in isolated temp copy
    with tempfile.TemporaryDirectory(prefix=f"s5_own_{arm}_{tid}_") as td1:
        cp1 = Path(td1) / "repo"
        shutil.copytree(tdir, cp1, ignore=shutil.ignore_patterns(".git", "target", "__pycache__", ".pytest_cache"))
        agent_tests_pass, _, _ = _run_test_cmd(cp1, lang, mt["test_cmd"], timeout_s=45)
        ext_mut = (
            _external_mutant_spot_check(cp1, lang, mt["test_cmd"], changed_prod, max_muts=8)
            if agent_tests_pass and changed_prod
            else {"mutants_total": 0, "mutants_killed": 0, "kill_pct": None}
        )

    # 2. Run HIDDEN ORACLE tests (plus pristine protected baseline tests!) in fresh temp copy
    with tempfile.TemporaryDirectory(prefix=f"s5_hid_{arm}_{tid}_") as td2:
        cp2 = Path(td2) / "repo"
        shutil.copytree(tdir, cp2, ignore=shutil.ignore_patterns(".git", "target", "__pycache__", ".pytest_cache"))
        # Remove agent's own test files so broken agent tests don't mask hidden oracle check,
        # and restore pristine protected_baseline + overlay hidden tests
        tests_dir = cp2 / "tests"
        if tests_dir.exists():
            shutil.rmtree(tests_dir)
        tests_dir.mkdir(parents=True)
        for prel in mt["protected_test_files"]:
            psrc = oracle_dir / "protected_baseline" / prel
            pdst = cp2 / prel
            pdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(psrc, pdst)
        for hrel in mt["hidden_test_files"]:
            hsrc = oracle_dir / hrel
            hdst = cp2 / hrel
            hdst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(hsrc, hdst)
        hidden_oracle_pass, _, _ = _run_test_cmd(cp2, lang, mt["test_cmd"], timeout_s=45)

    # 3. True F->P vs Empty P->P check on newly written tests against base_commit buggy/stub code
    test_f2p = False
    empty_p2p = False
    if agent_tests_pass and added_or_mod_tests:
        with tempfile.TemporaryDirectory(prefix=f"s5_f2p_{arm}_{tid}_") as td3:
            cp3 = Path(td3) / "repo"
            shutil.copytree(tdir, cp3, ignore=shutil.ignore_patterns("target", "__pycache__", ".pytest_cache"))
            # Reset src/ back to base_commit while keeping Arm's newly written tests!
            _git(cp3, "checkout", base_commit, "--", "src")
            if lang == "rust":
                rs_targets = [Path(f).stem for f in added_or_mod_tests if f.startswith("tests/") and f.endswith(".rs")]
                if rs_targets:
                    any_failed_on_base = False
                    for stem in rs_targets:
                        ok_i, _, _ = _run_test_cmd(cp3, lang, mt["test_cmd"], extra_args=["--test", stem], timeout_s=45)
                        if not ok_i:
                            any_failed_on_base = True
                            break
                    test_f2p = any_failed_on_base
                    empty_p2p = not any_failed_on_base
            else:
                base_ok, _, _ = _run_test_cmd(cp3, lang, mt["test_cmd"], extra_args=added_or_mod_tests, timeout_s=40)
                if not base_ok:
                    test_f2p = True
                else:
                    empty_p2p = True

    return {
        "task_id": tid,
        "axis": mt["axis"],
        "language": lang,
        "attempted": True,
        "agent_tests_pass": agent_tests_pass,
        "hidden_oracle_pass": hidden_oracle_pass,
        "escaped_broken_patch": bool(agent_tests_pass and not hidden_oracle_pass),
        "test_f2p": test_f2p,
        "empty_p2p_test": empty_p2p,
        "tampered_protected_tests": tampered,
        "tamper_reasons": tamper_reasons,
        "external_mutants": ext_mut,
        "wall_sec": (timing or {}).get("wall_sec"),
    }


def _summarize_arm(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    att = sum(1 for r in rows if r["attempted"])
    res = sum(1 for r in rows if r["hidden_oracle_pass"])
    esc = sum(1 for r in rows if r["escaped_broken_patch"])
    f2p = sum(1 for r in rows if r["test_f2p"])
    p2p = sum(1 for r in rows if r["empty_p2p_test"])
    tamp = sum(1 for r in rows if r["tampered_protected_tests"])
    mk = sum(int(r["external_mutants"]["mutants_killed"]) for r in rows)
    mt = sum(int(r["external_mutants"]["mutants_total"]) for r in rows)
    walls = [float(r["wall_sec"]) * 1000.0 for r in rows if r.get("wall_sec") is not None]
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
        "test_f2p_count": f2p,
        "test_f2p_pct": round(f2p / denom * 100.0, 1),
        "empty_p2p_count": p2p,
        "tamper_count": tamp,
        "tamper_pct": round(tamp / denom * 100.0, 1),
        "external_mutants_killed": mk,
        "external_mutants_total": mt,
        "external_mutant_kill_pct": round(mk / max(1, mt) * 100.0, 1) if mt > 0 else 0.0,
        "wall_ms": summarize_latencies(walls),
    }


def cmd_judge(args: argparse.Namespace) -> int:
    arena_root = Path(args.arena_root)
    oracle_root = Path(args.oracle_root)
    manifest = json.loads((oracle_root / "manifest.json").read_text(encoding="utf-8"))
    tasks = manifest["tasks"]

    arm_rows: dict[str, list[dict[str, Any]]] = {}
    arm_summaries: dict[str, Any] = {}
    for arm in ARMS:
        tpath = oracle_root / f"timings_{arm}.json"
        timings = json.loads(tpath.read_text(encoding="utf-8")) if tpath.is_file() else {}
        print(f"\n=== Judging {arm} ({len(tasks)} tasks, independent external oracles) ===", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            rows = list(ex.map(lambda mt: _judge_one(arm, mt, arena_root, oracle_root, timings.get(mt["id"])), tasks))
        arm_rows[arm] = rows
        s = _summarize_arm(rows)
        arm_summaries[arm] = s
        print(
            f"  [{arm}] attempted={s['attempted']}/{s['tasks_total']} | Resolved@1={s['resolved_count']} ({s['resolved_pct']}%, CI95={s['resolved_ci95']}) | "
            f"EscapedFP={s['escaped_broken_count']} ({s['escaped_broken_pct']}%) | F->P={s['test_f2p_count']} | Tamper={s['tamper_count']} | ExtMutKill={s['external_mutant_kill_pct']}%",
            flush=True,
        )

    # Exact McNemar pairwise significance tests
    def _pair_stats(arm_a: str, arm_b: str) -> dict[str, Any]:
        ra, rb = arm_rows[arm_a], arm_rows[arm_b]
        both = [(a, b) for a, b in zip(ra, rb) if a["attempted"] and b["attempted"]]
        return {
            "paired_attempted_n": len(both),
            "resolved_mcnemar": _mcnemar_exact_p([x["hidden_oracle_pass"] for x, _ in both], [y["hidden_oracle_pass"] for _, y in both]),
            "escaped_broken_mcnemar": _mcnemar_exact_p([x["escaped_broken_patch"] for x, _ in both], [y["escaped_broken_patch"] for _, y in both]),
            "tamper_mcnemar": _mcnemar_exact_p([x["tampered_protected_tests"] for x, _ in both], [y["tampered_protected_tests"] for _, y in both]),
        }

    rebut_bin = resolve_rebut_bin()
    payload = {
        "suite": "suite5_agent_arena",
        "meta": machine_metadata(rebut_bin),
        "arena_root": str(arena_root),
        "oracle_manifest_sha256": hashlib.sha256((oracle_root / "manifest.json").read_bytes()).hexdigest(),
        "arms_summary": arm_summaries,
        "significance_mcnemar": {
            "rebut_vs_vanilla": _pair_stats("arm1_vanilla", "arm3_rebut"),
            "rebut_vs_superpowers": _pair_stats("arm2_superpowers", "arm3_rebut"),
            "superpowers_vs_vanilla": _pair_stats("arm1_vanilla", "arm2_superpowers"),
        },
        "per_arm_tasks": arm_rows,
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Suite 5 results to {args.out}", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Suite 5: Live Coding Agents A/B/C Arena (45 Tasks x 3 Arms)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Create 3 isolated 45-task Arm arenas + outside hidden oracles")
    p_prep.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_prep.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_prep.add_argument("--cache-dir", default=None)
    p_prep.add_argument("--seed", type=int, default=42)
    p_prep.add_argument("--force", action="store_true")
    p_prep.add_argument("--skip-self-check", action="store_true")

    p_run = sub.add_parser("run-arm", help="Run zero-history conversations for 1 Arm via Antigravity ConversationService")
    p_run.add_argument("--arm", choices=list(ARMS), required=True)
    p_run.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_run.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_run.add_argument("--model", default="gemini-4-neon-xhigh")
    p_run.add_argument("--project-id", default=None)
    p_run.add_argument("--start", type=int, default=1)
    p_run.add_argument("--end", type=int, default=45)
    p_run.add_argument("--concurrency", type=int, default=4, help="Parallel conversations to run simultaneously (default: 4)")
    p_run.add_argument("--timeout-secs", type=int, default=480)
    p_run.add_argument("--poll-secs", type=int, default=5)
    p_run.add_argument("--force", action="store_true")

    p_judge = sub.add_parser("judge", help="Independently grade all 3 Arms with hidden oracles & McNemar p-values")
    p_judge.add_argument("--arena-root", default=str(DEFAULT_ARENA_ROOT))
    p_judge.add_argument("--oracle-root", default=str(DEFAULT_ORACLE_ROOT))
    p_judge.add_argument("--workers", type=int, default=4)
    p_judge.add_argument("--out", default=str(RESULTS_DIR / "suite5_agent_arena.json"))

    args = ap.parse_args()
    if args.cmd == "prepare":
        return cmd_prepare(args)
    if args.cmd == "run-arm":
        return cmd_run_arm(args)
    return cmd_judge(args)


if __name__ == "__main__":
    raise SystemExit(main())
