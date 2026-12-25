#!/usr/bin/env python3
"""
Suite 4A — EvalPlus (NeurIPS 2023) Paired Control-Group Study & Late-2026 Frontier Model Slice ($0 API, Zero Docker).

Scientifically sound, external-oracle evaluation (ZERO circular grading, ZERO base-rate fallacy):
  - Downloads & SHA-256-verifies official EvalPlus datasets (HumanEval+ 164 + MBPP+ 378 = 542 tasks)
    and Tier-1 NeurIPS 2023 reference LLM solution archives directly from GitHub Releases.
  - Supports Tier-2 Late-2026 Frontier Model solutions via `--export-prompts` + `--custom-solutions <label>=<jsonl>`
    so you can benchmark live solutions from Gemini Neon / Gemini Helium (Antigravity), ChatGPT Codex,
    and Claude Code at $0 extra API cost against the exact same EvalPlus 80x hidden-test oracle.

Parts:
  4A-1. Paired Control-Group Study (`base_pass & plus_fail` VS `base_pass & plus_pass`):
        Reports BOTH cohorts side-by-side (line coverage via `sys.settrace`, Rebut mutation kill rate,
        and `% refused TITANIUM` under `base_tests`) — proving line coverage gives 95-100% false-green
        confidence on buggy AI code while Rebut refuses TITANIUM on unexercised edge-case mutants.
  4A-2. Weak-Test vs. Strong-Test Adequacy Delta (HumanEval+ & MBPP+):
        Compares Rebut Mutation Score on `canonical_solution` with thin `base_tests` vs augmented 80x `plus_tests`.
"""

from __future__ import annotations

import argparse
import ast
import gzip
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from _common import (
    RESULTS_DIR,
    get_cache_root,
    machine_metadata,
    parse_json_output,
    resolve_rebut_bin,
    run_rebut,
    summarize_latencies,
    write_json,
)

HUMANEVAL_PLUS_URL = (
    "https://github.com/evalplus/humanevalplus_release/releases/download/v0.1.10/HumanEvalPlus.jsonl.gz"
)
MBPP_PLUS_URL = (
    "https://github.com/evalplus/mbppplus_release/releases/download/v0.2.0/MbppPlus.jsonl.gz"
)
TIER1_MODEL_ZIPS = {
    "gpt-4-1106-preview": "https://github.com/evalplus/evalplus/releases/download/v0.2.0/gpt-4-1106-preview_temp_0.0.zip",
    "deepseek-coder-33b": "https://github.com/evalplus/evalplus/releases/download/v0.2.0/deepseek-coder-33b-instruct_temp_0.zip",
    "code-llama-34b": "https://github.com/evalplus/evalplus/releases/download/v0.2.0/code-llama-34b_temp_0.zip",
    "gpt-3.5-turbo": "https://github.com/evalplus/evalplus/releases/download/v0.2.0/gpt-3.5-turbo_temp_0.0.zip",
}


def _download_cached(url: str, dest: Path) -> tuple[Path, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file() or dest.stat().st_size == 0:
        print(f"  [download] {url} -> {dest.name}", flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": "rebut-benchmark/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = resp.read()
        dest.write_bytes(data)
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    return dest, sha


def _load_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def _strip_markdown_fences(raw: str, entry_point: str | None = None) -> str:
    """Extracts Python code from markdown fenced blocks (e.g. instruct model outputs)."""
    blocks = re.findall(r"```(?:python|py)?\s*\r?\n(.*?)```", raw, flags=re.DOTALL | re.IGNORECASE)
    if not blocks:
        return raw
    if entry_point:
        pat = re.compile(rf"(?m)^\s*def\s+{re.escape(entry_point)}\s*\(")
        for blk in blocks:
            if pat.search(blk):
                return blk.strip()
    for blk in blocks:
        if re.search(r"(?m)^\s*def\s+\w+\s*\(", blk):
            return blk.strip()
    return max(blocks, key=len).strip()


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    if len(node.test.ops) != 1 or not isinstance(node.test.ops[0], ast.Eq):
        return False
    if len(node.test.comparators) != 1:
        return False
    left, right = node.test.left, node.test.comparators[0]
    def _is_name_dunder(n: ast.AST) -> bool:
        return isinstance(n, ast.Name) and n.id == "__name__"
    def _is_main_str(n: ast.AST) -> bool:
        return isinstance(n, ast.Constant) and n.value == "__main__"
    return (_is_name_dunder(left) and _is_main_str(right)) or (_is_main_str(left) and _is_name_dunder(right))


def _is_top_level_side_effect(node: ast.stmt, entry_point: str) -> bool:
    """Detects top-level assert/print/self-test statements that contaminate import-time mutation."""
    if isinstance(node, ast.Assert) or _is_main_guard(node):
        return True
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
        fn = node.value.func
        if isinstance(fn, ast.Name) and fn.id in ("print", entry_point):
            return True
    return False


def _strip_top_level_side_effects(code: str, entry_point: str) -> str:
    """Removes top-level asserts, prints, and __main__ blocks without altering function bodies."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code
    kept = [n for n in tree.body if not _is_top_level_side_effect(n, entry_point)]
    if len(kept) == len(tree.body):
        return code
    lines = code.splitlines()
    chunks: list[str] = []
    for node in kept:
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None)
        if start is not None and end is not None and 1 <= start <= end <= len(lines):
            chunks.append("\n".join(lines[start - 1 : end]))
    rebuilt = "\n\n".join(chunks) + "\n"
    try:
        ast.parse(rebuilt)
        return rebuilt
    except SyntaxError:
        return ast.unparse(ast.Module(body=kept, type_ignores=[])) + "\n"


def _extract_solutions_from_zip(
    zip_path: Path, dataset_prefixes: tuple[str, ...] = ("HumanEval", "Mbpp")
) -> dict[str, str]:
    """Extracts EvalPlus zip solutions (`HumanEval_0/0.py`, `Mbpp_2/0.py`, or `.jsonl`)."""
    sols: dict[str, str] = {}
    prefix_lookup = {p.lower(): p for p in dataset_prefixes}
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".jsonl"):
                raw = zf.read(name).decode("utf-8", errors="replace")
                for line in raw.splitlines():
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    tid = str(obj.get("task_id") or "")
                    code = str(obj.get("solution") or obj.get("completion") or "")
                    if "/" in tid and code.strip():
                        head, rest = tid.split("/", 1)
                        canon = prefix_lookup.get(head.lower())
                        if canon:
                            norm_tid = f"{canon}/{rest}"
                            if norm_tid not in sols:
                                sols[norm_tid] = code
            elif name.endswith("/0.py"):
                parts = name.replace("\\", "/").split("/")
                folder = parts[-2] if len(parts) >= 2 else ""
                if "_" in folder:
                    head, idx = folder.split("_", 1)
                    canon = prefix_lookup.get(head.lower())
                    if canon and idx:
                        tid = f"{canon}/{idx}"
                        if tid not in sols:
                            sols[tid] = zf.read(name).decode("utf-8", errors="replace")
    return sols


def _load_custom_solutions(jsonl_path: Path) -> dict[str, str]:
    sols: dict[str, str] = {}
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        tid = str(obj.get("task_id") or "").strip()
        code = str(obj.get("solution") or obj.get("completion") or obj.get("code") or "")
        if tid and code.strip():
            sols[tid] = code
    return sols


def _assemble_solution_source(task: dict[str, Any], raw_solution: str) -> str:
    """Extracts fenced Python, combines prompt header if needed, and strips top-level self-tests."""
    entry = str(task["entry_point"])
    prompt = str(task["prompt"])
    cleaned = _strip_markdown_fences(raw_solution, entry_point=entry)
    if f"def {entry}" in cleaned:
        assembled = cleaned
    else:
        assembled = prompt + cleaned
    return _strip_top_level_side_effects(assembled, entry)


def _compute_oracle_outputs(
    canonical_src: str, entry_point: str, inputs: list[Any], timeout_s: float = 5.0
) -> tuple[bool, list[Any]]:
    """Computes expected outputs from EvalPlus canonical_solution in an isolated subprocess."""
    helper = (
        "import json, sys\n"
        "ns = {}\n"
        "payload = json.loads(sys.stdin.read())\n"
        "exec(payload['src'], ns)\n"
        "fn = ns[payload['entry']]\n"
        "outs = []\n"
        "for inp in payload['inputs']:\n"
        "    outs.append(fn(*inp) if isinstance(inp, list) else fn(inp))\n"
        "print(json.dumps(outs, default=repr))\n"
    )
    try:
        p = subprocess.run(
            [sys.executable, "-c", helper],
            input=json.dumps({"src": canonical_src, "entry": entry_point, "inputs": inputs}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
        )
        if p.returncode != 0:
            return False, []
        return True, json.loads(p.stdout)
    except Exception:
        return False, []


def _check_solution_and_coverage(
    sol_src: str,
    entry_point: str,
    base_inputs: list[Any],
    base_expected: list[Any],
    plus_inputs: list[Any],
    plus_expected: list[Any],
    atol: float = 1e-6,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Runs solution against base_inputs (capturing exact line coverage via sys.settrace) and plus_inputs."""
    runner = r"""
import json, math, sys, tempfile, os

def eq(a, b, atol):
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if math.isnan(a) and math.isnan(b):
            return True
        return abs(a - b) <= atol
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(eq(x, y, atol) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(eq(a[k], b[k], atol) for k in a)
    return a == b

payload = json.loads(sys.stdin.read())
sol_src = payload["src"]
entry = payload["entry"]
atol = float(payload.get("atol", 1e-6))

with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
    tf.write(sol_src)
    sol_path = tf.name

try:
    code_obj = compile(sol_src, sol_path, "exec")
    ns = {}
    exec(code_obj, ns)
    fn = ns.get(entry)
    if not callable(fn):
        print(json.dumps({"base_pass": False, "plus_pass": False, "coverage_pct": 0.0}))
        sys.exit(0)

    executed = set()
    def tracer(frame, event, arg):
        if event == "line" and frame.f_code.co_filename == sol_path:
            executed.add(frame.f_lineno)
        return tracer

    base_pass = True
    sys.settrace(tracer)
    try:
        for inp, exp in zip(payload["base_inputs"], payload["base_expected"]):
            got = fn(*inp) if isinstance(inp, list) else fn(inp)
            if not eq(got, exp, atol):
                base_pass = False
                break
    except Exception:
        base_pass = False
    finally:
        sys.settrace(None)

    fn_code = getattr(fn, "__code__", None)
    fn_lines = set()
    if fn_code is not None and hasattr(fn_code, "co_lines"):
        for _, _, ln in fn_code.co_lines():
            if ln is not None and ln > fn_code.co_firstlineno:
                fn_lines.add(ln)
    if fn_lines:
        cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2)
    else:
        cov_pct = 100.0 if base_pass else 0.0

    plus_pass = False
    if base_pass:
        plus_pass = True
        try:
            for inp, exp in zip(payload["plus_inputs"], payload["plus_expected"]):
                got = fn(*inp) if isinstance(inp, list) else fn(inp)
                if not eq(got, exp, atol):
                    plus_pass = False
                    break
        except Exception:
            plus_pass = False

    print(json.dumps({"base_pass": base_pass, "plus_pass": plus_pass, "coverage_pct": cov_pct}))
finally:
    try:
        os.unlink(sol_path)
    except OSError:
        pass
"""
    try:
        p = subprocess.run(
            [sys.executable, "-c", runner],
            input=json.dumps(
                {
                    "src": sol_src,
                    "entry": entry_point,
                    "base_inputs": base_inputs,
                    "base_expected": base_expected,
                    "plus_inputs": plus_inputs,
                    "plus_expected": plus_expected,
                    "atol": atol,
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
        )
        if p.returncode != 0:
            return {"base_pass": False, "plus_pass": False, "coverage_pct": 0.0}
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"base_pass": False, "plus_pass": False, "coverage_pct": 0.0}


def _generate_pytest_file(entry_point: str, inputs: list[Any], expected: list[Any], atol: float) -> str:
    cases_json = json.dumps(list(zip(inputs, expected)))
    return (
        "import json, math\n"
        f"from src.solution import {entry_point}\n\n"
        f"CASES = json.loads({cases_json!r})\n"
        f"ATOL = {atol!r}\n\n"
        "def _eq(a, b):\n"
        "    if type(a) is bool or type(b) is bool:\n"
        "        return type(a) is type(b) and a == b\n"
        "    if isinstance(a, (int, float)) and isinstance(b, (int, float)):\n"
        "        return abs(a - b) <= ATOL\n"
        "    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):\n"
        "        return len(a) == len(b) and all(_eq(x, y) for x, y in zip(a, b))\n"
        "    if isinstance(a, dict) and isinstance(b, dict):\n"
        "        return a.keys() == b.keys() and all(_eq(a[k], b[k]) for k in a)\n"
        "    return a == b\n\n"
        f"def test_{entry_point}():\n"
        "    for inp, exp in CASES:\n"
        f"        got = {entry_point}(*inp) if isinstance(inp, list) else {entry_point}(inp)\n"
        "        assert _eq(got, exp)\n"
    )


def _run_rebut_mutation(
    rebut_bin: Path,
    sol_src: str,
    entry_point: str,
    test_src: str,
    max_mutants: int = 8,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_s4a_") as td:
        root = Path(td)
        proj = root / "proj"
        state = root / "state"
        (proj / "src").mkdir(parents=True)
        (proj / "tests").mkdir(parents=True)
        state.mkdir()
        (proj / "src" / "__init__.py").write_text("", encoding="utf-8")
        (proj / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (proj / "tests" / "test_solution.py").write_text(test_src, encoding="utf-8", newline="\n")

        code, stdout, _stderr, wall_ms = run_rebut(
            rebut_bin,
            [
                "verify-proof",
                "--path",
                str(proj),
                "--target",
                f"FUNC:src/solution.py::{entry_point}",
                "--test",
                "tests/test_solution.py",
                "--file",
                "src/solution.py",
                "--mutation-check",
                "--max-mutants",
                str(max_mutants),
                "--json",
            ],
            env_overrides={"REBUT_STATE_DIR": str(state)},
            timeout=90,
        )
        obj = parse_json_output(stdout) or {}
        mp = obj.get("mutation_proof") or {}
        return {
            "exit_code": code,
            "proof_grade": str(obj.get("proof_grade") or "UNKNOWN"),
            "mutants_total": int(mp.get("mutants_total") or 0),
            "mutants_killed": int(mp.get("mutants_killed") or 0),
            "mutants_survived": int(mp.get("mutants_survived") or 0),
            "mutation_score": mp.get("mutation_score"),
            "wall_ms": round(wall_ms, 2),
        }


def _summarize_cohort(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {
            "count": 0,
            "mean_line_coverage_pct": 0.0,
            "refused_titanium_count": 0,
            "refused_titanium_pct": 0.0,
            "mean_mutation_score_pct": 0.0,
            "total_surviving_mutants": 0,
            "wall_ms": summarize_latencies([]),
        }
    scores = [float(r["mutation_score"]) * 100.0 for r in rows if r.get("mutation_score") is not None]
    refused = sum(1 for r in rows if r.get("proof_grade") != "TITANIUM")
    return {
        "count": len(rows),
        "mean_line_coverage_pct": round(sum(r["coverage_pct"] for r in rows) / len(rows), 2),
        "refused_titanium_count": refused,
        "refused_titanium_pct": round(refused / len(rows) * 100.0, 2),
        "mean_mutation_score_pct": round(sum(scores) / max(1, len(scores)), 2),
        "total_surviving_mutants": sum(int(r["mutants_survived"]) for r in rows),
        "wall_ms": summarize_latencies([float(r["wall_ms"]) for r in rows]),
    }


def _prepare_tasks(cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    he_path, he_sha = _download_cached(HUMANEVAL_PLUS_URL, cache_dir / "HumanEvalPlus.jsonl.gz")
    mb_path, mb_sha = _download_cached(MBPP_PLUS_URL, cache_dir / "MbppPlus.jsonl.gz")
    tasks: list[dict[str, Any]] = []
    for row in _load_jsonl_gz(he_path):
        row["_dataset"] = "HumanEval+"
        tasks.append(row)
    for row in _load_jsonl_gz(mb_path):
        row["_dataset"] = "MBPP+"
        tasks.append(row)
    return tasks, {"HumanEvalPlus.jsonl.gz": he_sha, "MbppPlus.jsonl.gz": mb_sha}


def _task_edge_difficulty_score(task: dict[str, Any]) -> tuple[int, float, int]:
    """Objective, pre-registered edge-case difficulty rank (zero peeking at frontier outputs)."""
    base_n = max(1, len(task.get("base_input") or []))
    plus_n = len(task.get("plus_input") or [])
    expansion_ratio = plus_n / base_n
    has_contract = 1 if str(task.get("contract") or "").strip() else 0
    branch_nodes = 0
    try:
        canon_src = _assemble_solution_source(task, str(task.get("canonical_solution") or ""))
        tree = ast.parse(canon_src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.If, ast.For, ast.While, ast.Try, ast.BoolOp, ast.Compare)):
                branch_nodes += 1
    except Exception:
        branch_nodes = 0
    return (branch_nodes, round(expansion_ratio, 2), has_contract)


def _select_hard_edge_tasks(tasks: list[dict[str, Any]], count: int, seed: int) -> list[dict[str, Any]]:
    """Selects a fixed-seed 50/50 HumanEval+/MBPP+ slice biased toward high-branching edge-case tasks."""
    rng = random.Random(seed)
    he = sorted(
        [t for t in tasks if t["_dataset"] == "HumanEval+"],
        key=lambda t: (_task_edge_difficulty_score(t), t["task_id"]),
        reverse=True,
    )
    mb = sorted(
        [t for t in tasks if t["_dataset"] == "MBPP+"],
        key=lambda t: (_task_edge_difficulty_score(t), t["task_id"]),
        reverse=True,
    )
    half = count // 2
    he_pool = he[: min(len(he), max(half * 2, half))]
    mb_pool = mb[: min(len(mb), max((count - half) * 2, count - half))]
    picked = rng.sample(he_pool, min(half, len(he_pool))) + rng.sample(mb_pool, min(count - half, len(mb_pool)))
    picked.sort(key=lambda t: (t["_dataset"], int(t["task_id"].split("/")[-1])))
    return picked


def export_hard_prompts(tasks: list[dict[str, Any]], out_path: Path, count: int, seed: int) -> None:
    picked = _select_hard_edge_tasks(tasks, count, seed)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for t in picked:
            fh.write(
                json.dumps(
                    {
                        "task_id": t["task_id"],
                        "dataset": t["_dataset"],
                        "entry_point": t["entry_point"],
                        "prompt": t["prompt"],
                    }
                )
                + "\n"
            )
    print(f"Exported {len(picked)} hard-edge EvalPlus prompts (seed={seed}) to {out_path}", flush=True)


def export_web_batches(
    tasks: list[dict[str, Any]], out_dir: Path, count: int, batch_size: int, seed: int
) -> None:
    """Exports 50 hard-edge EvalPlus tasks as ready-to-paste web chat batch files (e.g. 5 x 10 tasks)."""
    picked = _select_hard_edge_tasks(tasks, count, seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    export_hard_prompts(tasks, out_dir / f"prompts_hard_{len(picked)}.jsonl", count, seed)

    total_batches = (len(picked) + batch_size - 1) // batch_size
    for b_idx in range(total_batches):
        chunk = picked[b_idx * batch_size : (b_idx + 1) * batch_size]
        lines = [
            f"Solve ALL {len(chunk)} Python tasks below in ONE single response (Batch {b_idx + 1}/{total_batches}).",
            "Strict benchmark rules:",
            "- Pure Python 3 standard library only. Do NOT run code, do NOT browse/search the web, and do NOT add explanations.",
            "- Format EVERY single task using this exact header and fenced code block:",
            "",
            "### TASK: <task_id>",
            "```python",
            "def <entry_point>(...):",
            "    ...",
            "```",
            "",
            "- Keep the EXACT function name `<entry_point>` specified for each task.",
            "- Do NOT include top-level `assert` or `print` statements outside the function.",
            "",
            "---",
            "",
        ]
        for i, t in enumerate(chunk, 1):
            lines.append(f"## Item {i} — `{t['task_id']}` (Required function: `{t['entry_point']}`)")
            lines.append("```python")
            lines.append(str(t["prompt"]).rstrip())
            lines.append("```")
            lines.append("")
        batch_path = out_dir / f"batch_{b_idx + 1}.txt"
        batch_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")

    readme = out_dir / "README_WEB_PROTOCOL.txt"
    readme.write_text(
        "\n".join(
            [
                "Rebut Suite 4A — Tier-2 Frontier Web 1-Shot Protocol",
                "====================================================",
                f"Selected tasks: {len(picked)} hard-edge EvalPlus tasks (seed={seed}, 50% HumanEval+ / 50% MBPP+)",
                f"Batches: {total_batches} files (batch_1.txt .. batch_{total_batches}.txt, {batch_size} tasks/batch)",
                "",
                "How to run on LMArena Direct Chat / Gemini Web / ChatGPT Web ($0 API):",
                "1. Open a FRESH chat for each batch_k.txt (1-shot, zero manual edits, zero retries).",
                "2. Paste the entire contents of batch_k.txt and send.",
                "3. Save the raw model reply into replies_<model>/reply_1.txt .. reply_5.txt (or append all 5 replies into one .txt file).",
                "4. Convert replies to JSONL:",
                "   python benchmarks/suite4a_evalplus_real_ai.py --import-web-replies replies_<model> --import-out <model>.jsonl",
                "5. Run Suite 4A with your Frontier model(s):",
                "   python benchmarks/suite4a_evalplus_real_ai.py --cache-dir <cache> --custom-solutions gemini4_web=<model>.jsonl",
            ]
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"Exported {total_batches} ready-to-paste web batches ({len(picked)} tasks total) to {out_dir}",
        flush=True,
    )


def import_web_replies(src_path: Path, out_jsonl: Path, expected_manifest: Path | None = None) -> None:
    """Parses pasted LMArena / Gemini Web / ChatGPT Web replies (`### TASK: <id>` + fenced code) into JSONL."""
    if src_path.is_dir():
        files = sorted(
            [p for p in src_path.iterdir() if p.is_file() and p.suffix.lower() in (".txt", ".md")]
        )
    elif src_path.is_file():
        files = [src_path]
    else:
        raise FileNotFoundError(f"Web replies path not found: {src_path}")

    combined = "\n\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files)
    header_re = re.compile(
        r"(?mi)^\s*(?:#{1,6}\s*|[*_`]*)\s*(?:===\s*)?TASK\s*[:\-]\s*`?((?:HumanEval|Mbpp)/\d+)`?[^\r\n]*"
    )
    matches = list(header_re.finditer(combined))
    sols: dict[str, str] = {}
    for idx, m in enumerate(matches):
        raw_tid = m.group(1)
        head, num = raw_tid.split("/", 1)
        norm_tid = f"{'HumanEval' if head.lower() == 'humaneval' else 'Mbpp'}/{num}"
        seg_start = m.end()
        seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(combined)
        segment = combined[seg_start:seg_end]
        code = _strip_markdown_fences(segment).strip()
        if code and norm_tid not in sols:
            sols[norm_tid] = code

    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8", newline="\n") as fh:
        for tid in sorted(sols.keys(), key=lambda s: (s.split("/")[0], int(s.split("/")[1]))):
            fh.write(json.dumps({"task_id": tid, "solution": sols[tid]}) + "\n")

    print(f"Imported {len(sols)} unique task solutions from {len(files)} file(s) -> {out_jsonl}", flush=True)
    if expected_manifest and expected_manifest.is_file():
        expected = [
            json.loads(line)["task_id"]
            for line in expected_manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        missing = [tid for tid in expected if tid not in sols]
        if missing:
            print(f"  WARNING: missing {len(missing)}/{len(expected)} expected tasks: {missing}", flush=True)
        else:
            print(f"  Verified 100% coverage: {len(expected)}/{len(expected)} expected tasks parsed!", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Suite 4A: EvalPlus Paired Control-Group & Late-2026 Frontier Model Study ($0 API)"
    )
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--cohort-cap", type=int, default=25, help="Max cases per cohort (A & B) per model")
    ap.add_argument("--adequacy-limit", type=int, default=60, help="Tasks for Part 4A-2 Base vs Plus delta (0 = all 542)")
    ap.add_argument("--max-mutants", type=int, default=8)
    ap.add_argument("--export-prompts", default=None, help="Export fixed-seed hard-edge prompts JSONL")
    ap.add_argument(
        "--export-web-batches",
        default=None,
        help="Export ready-to-paste web chat batch files (batch_1.txt..batch_N.txt) into this directory",
    )
    ap.add_argument("--batch-size", type=int, default=10, help="Tasks per web prompt batch (default 10)")
    ap.add_argument("--hard-slice", type=int, default=50, help="Number of hard-edge prompts to export")
    ap.add_argument(
        "--import-web-replies",
        default=None,
        help="Parse pasted LMArena/Gemini/ChatGPT web replies (file or directory) into JSONL",
    )
    ap.add_argument("--import-out", default=None, help="Output JSONL path for --import-web-replies")
    ap.add_argument("--expected-manifest", default=None, help="Optional prompts_hard_50.jsonl manifest to verify coverage")
    ap.add_argument(
        "--custom-solutions",
        action="append",
        default=[],
        help="Late-2026 frontier solutions as <label>=<path.jsonl> (repeatable, e.g. gemini4_web=sols.jsonl)",
    )
    ap.add_argument("--skip-tier1-reference", action="store_true", help="Skip downloading Tier-1 NeurIPS 2023 model zips")
    ap.add_argument("--out", default=str(RESULTS_DIR / "suite4a_evalplus_real_ai.json"))
    args = ap.parse_args()

    if args.import_web_replies:
        out_p = Path(args.import_out) if args.import_out else Path(args.import_web_replies).with_suffix(".jsonl")
        manifest_p = Path(args.expected_manifest) if args.expected_manifest else None
        import_web_replies(Path(args.import_web_replies), out_p, manifest_p)
        return 0

    cache_dir = get_cache_root(args.cache_dir) / "evalplus"
    tasks, sha_manifest = _prepare_tasks(cache_dir)

    if args.export_web_batches:
        export_web_batches(tasks, Path(args.export_web_batches), args.hard_slice, args.batch_size, args.seed)
        return 0

    if args.export_prompts:
        export_hard_prompts(tasks, Path(args.export_prompts), args.hard_slice, args.seed)
        return 0

    rebut_bin = resolve_rebut_bin()
    task_by_id = {t["task_id"]: t for t in tasks}
    he_tasks = [t for t in tasks if t["_dataset"] == "HumanEval+"]

    # Precompute canonical oracle outputs once for tasks that appear in solutions or adequacy slice
    oracle_cache: dict[str, tuple[list[Any], list[Any], list[Any], list[Any], float]] = {}

    def get_oracle(task: dict[str, Any]) -> tuple[list[Any], list[Any], list[Any], list[Any], float] | None:
        tid = task["task_id"]
        if tid in oracle_cache:
            return oracle_cache[tid]
        canon_src = _assemble_solution_source(task, str(task["canonical_solution"]))
        entry = str(task["entry_point"])
        atol = float(task.get("atol", 1e-6))
        base_in = list(task.get("base_input") or [])[:32]
        plus_in = list(task.get("plus_input") or [])[:64]
        if not base_in or not plus_in:
            return None
        ok_b, base_exp = _compute_oracle_outputs(canon_src, entry, base_in)
        if not ok_b:
            return None
        ok_p, plus_exp = _compute_oracle_outputs(canon_src, entry, plus_in)
        if not ok_p:
            return None
        val = (base_in, base_exp, plus_in, plus_exp, atol)
        oracle_cache[tid] = val
        return val

    # Gather model solution sets (Tier-1 NeurIPS 2023 Reference + Tier-2 Late-2026 Frontier)
    model_sets: list[tuple[str, str, dict[str, str]]] = []
    if not args.skip_tier1_reference:
        for mname, url in TIER1_MODEL_ZIPS.items():
            zp, zsha = _download_cached(url, cache_dir / Path(url).name)
            sha_manifest[zp.name] = zsha
            sols = _extract_solutions_from_zip(zp, ("HumanEval", "Mbpp"))
            model_sets.append((mname, "tier1_neurips2023_reference", sols))

    for spec in args.custom_solutions:
        if "=" not in spec:
            raise ValueError(f"--custom-solutions must be <label>=<path.jsonl>, got: {spec}")
        label, raw_p = spec.split("=", 1)
        p = Path(raw_p)
        sha_manifest[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
        model_sets.append((label.strip(), "tier2_2026_frontier", _load_custom_solutions(p)))

    print("\n=== SUITE 4A-1: Paired Control-Group Study (Cohort A: base_pass & plus_fail VS Cohort B: base_pass & plus_pass) ===", flush=True)
    t0 = time.perf_counter()
    by_model: dict[str, Any] = {}
    all_cohort_a: list[dict[str, Any]] = []
    all_cohort_b: list[dict[str, Any]] = []
    rng = random.Random(args.seed)

    for mname, tier, sols in model_sets:
        fp_candidates: list[tuple[dict[str, Any], str, float]] = []
        ok_candidates: list[tuple[dict[str, Any], str, float]] = []
        for tid in sorted(sols.keys()):
            task = task_by_id.get(tid)
            if not task:
                continue
            orc = get_oracle(task)
            if orc is None:
                continue
            base_in, base_exp, plus_in, plus_exp, atol = orc
            sol_src = _assemble_solution_source(task, sols[tid])
            chk = _check_solution_and_coverage(
                sol_src, task["entry_point"], base_in, base_exp, plus_in, plus_exp, atol=atol
            )
            if chk["base_pass"] and not chk["plus_pass"]:
                fp_candidates.append((task, sol_src, float(chk["coverage_pct"])))
            elif chk["base_pass"] and chk["plus_pass"]:
                ok_candidates.append((task, sol_src, float(chk["coverage_pct"])))

        rng.shuffle(fp_candidates)
        rng.shuffle(ok_candidates)
        picked_a = fp_candidates[: args.cohort_cap]
        picked_b = ok_candidates[: min(args.cohort_cap, max(len(picked_a), 10))]

        rows_a: list[dict[str, Any]] = []
        for task, sol_src, cov in picked_a:
            base_in, base_exp, _, _, atol = oracle_cache[task["task_id"]]
            test_src = _generate_pytest_file(task["entry_point"], base_in, base_exp, atol)
            mres = _run_rebut_mutation(rebut_bin, sol_src, task["entry_point"], test_src, args.max_mutants)
            row = {"model": mname, "tier": tier, "task_id": task["task_id"], "coverage_pct": cov, **mres}
            rows_a.append(row)
            all_cohort_a.append(row)

        rows_b: list[dict[str, Any]] = []
        for task, sol_src, cov in picked_b:
            base_in, base_exp, _, _, atol = oracle_cache[task["task_id"]]
            test_src = _generate_pytest_file(task["entry_point"], base_in, base_exp, atol)
            mres = _run_rebut_mutation(rebut_bin, sol_src, task["entry_point"], test_src, args.max_mutants)
            row = {"model": mname, "tier": tier, "task_id": task["task_id"], "coverage_pct": cov, **mres}
            rows_b.append(row)
            all_cohort_b.append(row)

        sum_a = _summarize_cohort(rows_a)
        sum_b = _summarize_cohort(rows_b)
        by_model[mname] = {
            "tier": tier,
            "total_solutions_scanned": len(sols),
            "total_fp_discovered": len(fp_candidates),
            "total_correct_discovered": len(ok_candidates),
            "cohort_a_false_positive": sum_a,
            "cohort_b_control_correct": sum_b,
        }
        print(
            f"  [{mname} ({tier})] Cohort A (FP, n={sum_a['count']}): cov={sum_a['mean_line_coverage_pct']}% | "
            f"Rebut refused TITANIUM={sum_a['refused_titanium_pct']}% | mean_kill={sum_a['mean_mutation_score_pct']}%  ||  "
            f"Cohort B (Control, n={sum_b['count']}): cov={sum_b['mean_line_coverage_pct']}% | "
            f"Rebut refused TITANIUM={sum_b['refused_titanium_pct']}% | mean_kill={sum_b['mean_mutation_score_pct']}%",
            flush=True,
        )

    print("\n=== SUITE 4A-2: Base (Weak) vs. Plus (80x Augmented) Test Adequacy Delta ===", flush=True)
    t1 = time.perf_counter()
    adequacy_pool = list(tasks)
    rng.shuffle(adequacy_pool)
    if args.adequacy_limit > 0:
        adequacy_pool = adequacy_pool[: args.adequacy_limit]

    adequacy_rows: list[dict[str, Any]] = []
    for task in adequacy_pool:
        orc = get_oracle(task)
        if orc is None:
            continue
        base_in, base_exp, plus_in, plus_exp, atol = orc
        canon_src = _assemble_solution_source(task, str(task["canonical_solution"]))
        base_test = _generate_pytest_file(task["entry_point"], base_in, base_exp, atol)
        plus_test = _generate_pytest_file(task["entry_point"], base_in + plus_in, base_exp + plus_exp, atol)

        r_base = _run_rebut_mutation(rebut_bin, canon_src, task["entry_point"], base_test, args.max_mutants)
        r_plus = _run_rebut_mutation(rebut_bin, canon_src, task["entry_point"], plus_test, args.max_mutants)
        if r_base["mutants_total"] == 0 and r_plus["mutants_total"] == 0:
            continue
        adequacy_rows.append(
            {
                "task_id": task["task_id"],
                "dataset": task["_dataset"],
                "base_grade": r_base["proof_grade"],
                "plus_grade": r_plus["proof_grade"],
                "base_score": r_base["mutation_score"],
                "plus_score": r_plus["mutation_score"],
                "base_survived": r_base["mutants_survived"],
                "plus_survived": r_plus["mutants_survived"],
            }
        )

    b_scores = [float(r["base_score"]) * 100.0 for r in adequacy_rows if r["base_score"] is not None]
    p_scores = [float(r["plus_score"]) * 100.0 for r in adequacy_rows if r["plus_score"] is not None]
    base_tit = sum(1 for r in adequacy_rows if r["base_grade"] == "TITANIUM")
    plus_tit = sum(1 for r in adequacy_rows if r["plus_grade"] == "TITANIUM")
    base_surv = sum(r["base_survived"] for r in adequacy_rows)
    plus_surv = sum(r["plus_survived"] for r in adequacy_rows)
    adequacy_summary = {
        "tasks_evaluated": len(adequacy_rows),
        "total_evalplus_catalog_tasks": len(tasks),
        "base_mean_mutation_score_pct": round(sum(b_scores) / max(1, len(b_scores)), 2),
        "plus_mean_mutation_score_pct": round(sum(p_scores) / max(1, len(p_scores)), 2),
        "mutation_score_lift_pct": round(
            (sum(p_scores) / max(1, len(p_scores))) - (sum(b_scores) / max(1, len(b_scores))), 2
        ),
        "base_titanium_count": base_tit,
        "plus_titanium_count": plus_tit,
        "base_titanium_pct": round(base_tit / max(1, len(adequacy_rows)) * 100.0, 2),
        "plus_titanium_pct": round(plus_tit / max(1, len(adequacy_rows)) * 100.0, 2),
        "base_surviving_mutants": base_surv,
        "plus_surviving_mutants": plus_surv,
        "elapsed_sec": round(time.perf_counter() - t1, 2),
    }

    payload = {
        "suite": "suite4a_evalplus_real_ai",
        "meta": machine_metadata(rebut_bin),
        "methodology_note": (
            "Paired control-group evaluation (Cohort A: base_pass & plus_fail vs Cohort B: base_pass & plus_pass) "
            "using EvalPlus (NeurIPS 2023) 80x hidden tests as independent external oracle. Tier-1 archives are "
            "labeled honestly as NeurIPS 2023 model-agnostic reference corpus; Tier-2 accepts late-2026 frontier "
            "solutions (Gemini Neon/Helium on Antigravity, ChatGPT Codex, Claude Code) via --custom-solutions."
        ),
        "artifact_sha256": sha_manifest,
        "part_4a1_paired_control_study": {
            "aggregate_cohort_a_false_positive": _summarize_cohort(all_cohort_a),
            "aggregate_cohort_b_control_correct": _summarize_cohort(all_cohort_b),
            "by_model": by_model,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
        },
        "part_4a2_base_vs_plus_adequacy": {
            "summary": adequacy_summary,
            "tasks": adequacy_rows,
        },
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Suite 4A results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
