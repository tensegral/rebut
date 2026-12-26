#!/usr/bin/env python3
"""
Suite 4C — Frontier-Hard Dual-Mode External-Oracle Study ($0 API, Zero Circular Grading).

Evaluates late-2026 frontier models (Claude Sonnet/Opus 5.x, Gemini 4 Neon/Helium, GPT-5.2/6) on two
contamination-resistant / practical hard benchmarks:
  - Part 4C-1: LiveCodeBench v5+v6 (Oct 2024 - Apr 2025, 37 Hard + 13 Medium functional algorithmic tasks)
  - Part 4C-2: BigCodeBench-Hard v0.1.4 (50 Windows-safe multi-library software engineering tasks)

From ONE single model reply per task (`### CODE:` + `### TESTS:`), automatically measures BOTH modes
against the exact same hidden external oracle (`private_test_cases` / full `unittest` suite):
  - Mode A (Dataset Weak Tests — tests whether stronger frontier models slip past thin existing repo/CI tests):
      Runs thin `public_test_cases` / `test_1`, splits into Cohort A (`base_pass & hidden_fail`) vs
      Cohort B (`base_pass & hidden_pass`), and audits `(ai_code, dataset_weak_tests)` with Rebut.
  - Mode B (AI Self-Written Tests — tests "AI grading its own homework"):
      Runs the model's OWN `pytest` suite against `ai_code`, splits into Cohort A (`ai_tests_pass & hidden_fail`)
      vs Cohort B (`ai_tests_pass & hidden_pass`), and audits `(ai_code, ai_tests)` with BOTH
      `rebut pr-gate` (Anti-Tamper/CodeGuard) and `rebut verify-proof --mutation-check`.
"""

from __future__ import annotations

import argparse
import ast
import base64
import concurrent.futures
import hashlib
import importlib.util
import json
import pickle
import random
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zlib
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

LCB_V6_URL = "https://huggingface.co/datasets/livecodebench/code_generation_lite/resolve/main/test6.jsonl"
LCB_V5_URL = "https://huggingface.co/datasets/livecodebench/code_generation_lite/resolve/main/test5.jsonl"
BCB_HARD_DATASET = "bigcode/bigcodebench-hard"
BCB_HARD_SPLIT = "v0.1.4"
HF_ROWS_API = "https://datasets-server.huggingface.co/rows"

LCB_PRELUDE = (
    "from typing import Any, Dict, List, Optional, Set, Tuple, Union\n"
    "import bisect, collections, functools, heapq, itertools, math, operator, re, string, sys\n"
    "from collections import Counter, defaultdict, deque\n"
    "from functools import cache, lru_cache\n"
    "sys.setrecursionlimit(200000)\n\n"
)

WIN_UNSAFE_LIBS = {
    "subprocess",
    "ftplib",
    "smtplib",
    "socket",
    "ssl",
    "http",
    "urllib",
    "requests",
    "psutil",
    "signal",
    "multiprocessing",
    "threading",
    "fcntl",
    "pwd",
    "grp",
    "pty",
    "termios",
}
WIN_UNSAFE_TOKENS = ("/bin/", "/etc/", "/usr/", "os.fork", "os.kill", "chmod", "popen")


def _download_cached(url: str, dest: Path) -> tuple[Path, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file() or dest.stat().st_size == 0:
        print(f"  [download] {url} -> {dest.name}", flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": "rebut-benchmark/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            dest.write_bytes(resp.read())
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    return dest, sha


def _load_lcb_v5_v6(cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Loads LiveCodeBench v6 (Jan-Apr 2025) + v5 (Oct 2024-Jan 2025), deduplicated by question_id."""
    p6, sha6 = _download_cached(LCB_V6_URL, cache_dir / "lcb_v6_test6.jsonl")
    p5, sha5 = _download_cached(LCB_V5_URL, cache_dir / "lcb_v5_test5.jsonl")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for src_tag, path in (("v6", p6), ("v5", p5)):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if not str(r.get("starter_code") or "").strip():
                continue
            qid = str(r.get("question_id") or "").strip()
            if not qid or qid in seen:
                continue
            meta = json.loads(r["metadata"]) if isinstance(r.get("metadata"), str) else (r.get("metadata") or {})
            fn = str(meta.get("func_name") or "").strip()
            if not fn:
                continue
            seen.add(qid)
            r = dict(r)
            r["_task_id"] = f"LCB/{qid}"
            r["_func_name"] = fn
            r["_lcb_release"] = src_tag
            out.append(r)
    return out, {"lcb_v6_test6.jsonl": sha6, "lcb_v5_test5.jsonl": sha5}


def _load_bcb_hard(cache_dir: Path) -> tuple[list[dict[str, Any]], str]:
    dest = cache_dir / "bigcodebench_hard_v0_1_4.json"
    if not dest.is_file() or dest.stat().st_size == 0:
        print(f"  [download] {BCB_HARD_DATASET} ({BCB_HARD_SPLIT}) -> {dest.name}", flush=True)
        rows: list[dict[str, Any]] = []
        for off in (0, 100):
            qs = urllib.parse.urlencode(
                {"dataset": BCB_HARD_DATASET, "config": "default", "split": BCB_HARD_SPLIT, "offset": off, "length": 100}
            )
            req = urllib.request.Request(f"{HF_ROWS_API}?{qs}", headers={"User-Agent": "rebut-benchmark/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            rows.extend(x["row"] for x in data.get("rows", []) if "row" in x)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    raw = dest.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    return json.loads(raw.decode("utf-8")), sha


def _is_clean_bcb_task(row: dict[str, Any]) -> bool:
    stdlib = set(sys.stdlib_module_names)
    try:
        libs = ast.literal_eval(row["libs"]) if isinstance(row.get("libs"), str) else list(row.get("libs") or [])
    except Exception:
        libs = []
    tops = {str(lib).split(".")[0] for lib in libs}
    if tops & WIN_UNSAFE_LIBS:
        return False
    for t in tops:
        if t not in stdlib and importlib.util.find_spec(t) is None:
            return False
    blob = (str(row.get("test") or "") + "\n" + str(row.get("canonical_solution") or "")).lower()
    if any(tok in blob for tok in WIN_UNSAFE_TOKENS):
        return False
    try:
        tree = ast.parse(str(row.get("test") or ""))
    except SyntaxError:
        return False
    t_methods = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    return len(t_methods) >= 4


def _select_lcb_slice(rows: list[dict[str, Any]], count: int, seed: int) -> list[dict[str, Any]]:
    """Selects ALL Hard functional problems (2025 v6 first, then late-2024 v5), then fills with 2025 v6 Medium."""
    rng = random.Random(seed)
    hard = sorted(
        [r for r in rows if r.get("difficulty") == "hard"],
        key=lambda x: (0 if x.get("_lcb_release") == "v6" else 1, str(x.get("contest_date") or ""), str(x["question_id"])),
    )
    med_v6 = sorted(
        [r for r in rows if r.get("difficulty") == "medium" and r.get("_lcb_release") == "v6"],
        key=lambda x: str(x["question_id"]),
    )
    med_v5 = sorted(
        [r for r in rows if r.get("difficulty") == "medium" and r.get("_lcb_release") != "v6"],
        key=lambda x: str(x["question_id"]),
    )
    picked = list(hard[:count])
    rem = count - len(picked)
    if rem > 0 and med_v6:
        picked.extend(rng.sample(med_v6, min(rem, len(med_v6))))
        rem = count - len(picked)
    if rem > 0 and med_v5:
        picked.extend(rng.sample(med_v5, min(rem, len(med_v5))))
    picked.sort(key=lambda x: (0 if x.get("difficulty") == "hard" else 1, str(x.get("contest_date") or ""), str(x["question_id"])))
    return picked


def _select_bcb_slice(rows: list[dict[str, Any]], count: int, seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    clean = sorted([r for r in rows if _is_clean_bcb_task(r)], key=lambda x: int(str(x["task_id"]).split("/")[-1]))
    picked = rng.sample(clean, min(count, len(clean)))
    picked.sort(key=lambda x: int(str(x["task_id"]).split("/")[-1]))
    return picked


def _strip_markdown_fences(raw: str, prefer_pattern: str | None = None) -> str:
    blocks = re.findall(r"```(?:python|py)?\s*\r?\n(.*?)```", raw, flags=re.DOTALL | re.IGNORECASE)
    if not blocks:
        return raw.strip()
    if prefer_pattern:
        pat = re.compile(prefer_pattern, flags=re.MULTILINE)
        for blk in blocks:
            if pat.search(blk):
                return blk.strip()
    for blk in blocks:
        if re.search(r"(?m)^\s*(?:def|class)\s+\w+", blk):
            return blk.strip()
    return max(blocks, key=len).strip()


def _strip_top_level_side_effects(code: str) -> str:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code

    def _is_main_if(n: ast.stmt) -> bool:
        if not isinstance(n, ast.If) or not isinstance(n.test, ast.Compare):
            return False
        if len(n.test.ops) != 1 or not isinstance(n.test.ops[0], ast.Eq) or len(n.test.comparators) != 1:
            return False
        l, r = n.test.left, n.test.comparators[0]
        return (
            (isinstance(l, ast.Name) and l.id == "__name__" and isinstance(r, ast.Constant) and r.value == "__main__")
            or (isinstance(r, ast.Name) and r.id == "__name__" and isinstance(l, ast.Constant) and l.value == "__main__")
        )

    kept = []
    for n in tree.body:
        if isinstance(n, ast.Assert) or _is_main_if(n):
            continue
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            if isinstance(n.value.func, ast.Name) and n.value.func.id == "print":
                continue
        kept.append(n)
    if len(kept) == len(tree.body):
        return code
    lines = code.splitlines()
    chunks = []
    for n in kept:
        s, e = getattr(n, "lineno", None), getattr(n, "end_lineno", None)
        if s is not None and e is not None and 1 <= s <= e <= len(lines):
            chunks.append("\n".join(lines[s - 1 : e]))
    rebuilt = "\n\n".join(chunks) + "\n"
    try:
        ast.parse(rebuilt)
        return rebuilt
    except SyntaxError:
        return ast.unparse(ast.Module(body=kept, type_ignores=[])) + "\n"


def export_frontier_hard_batches(
    lcb_rows: list[dict[str, Any]],
    bcb_rows: list[dict[str, Any]],
    out_dir: Path,
    lcb_count: int,
    bcb_count: int,
    batch_size: int,
    seed: int,
) -> None:
    lcb_picked = _select_lcb_slice(lcb_rows, lcb_count, seed)
    bcb_picked = _select_bcb_slice(bcb_rows, bcb_count, seed)

    # --- 1. LiveCodeBench v5+v6 Dual-Mode batches (CODE + AI pytest TESTS) ---
    lcb_dir = out_dir / "livecodebench_v6"
    lcb_dir.mkdir(parents=True, exist_ok=True)
    with (lcb_dir / f"prompts_lcb_{len(lcb_picked)}.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for r in lcb_picked:
            fh.write(
                json.dumps(
                    {
                        "task_id": r["_task_id"],
                        "dataset": "LiveCodeBench-v5-v6",
                        "difficulty": r["difficulty"],
                        "contest_date": r["contest_date"],
                        "func_name": r["_func_name"],
                    }
                )
                + "\n"
            )

    n_lcb_batches = (len(lcb_picked) + batch_size - 1) // batch_size
    for b in range(n_lcb_batches):
        chunk = lcb_picked[b * batch_size : (b + 1) * batch_size]
        lines = [
            f"Solve ALL {len(chunk)} competitive programming problems below AND write a thorough `pytest` unit test suite for each problem in ONE single response (LiveCodeBench v5+v6 — Batch {b + 1}/{n_lcb_batches}).",
            "Strict benchmark rules:",
            "- Pure Python 3 standard library only. Do NOT run code, do NOT browse/search the web, and do NOT add prose explanations.",
            "- For EVERY problem, output BOTH exact blocks below:",
            "",
            "### CODE: LCB/<id>",
            "```python",
            "class Solution:",
            "    def <func_name>(self, ...):",
            "        ...",
            "```",
            "",
            "### TESTS: LCB/<id>",
            "```python",
            "from src.solution import Solution",
            "",
            "def test_<func_name>():",
            "    # write concise, thorough unit tests covering examples and boundary edge cases",
            "    ...",
            "```",
            "",
            "- Keep the EXACT `class Solution` and method signature from the starter code.",
            "- Optimize for the given constraints (avoid O(N^2) TLE on N <= 10^5). No top-level `print` or `assert` in CODE.",
            "- In TESTS, always import `from src.solution import Solution` and write clean `def test_*()` functions with real `assert`s.",
            "",
            "---",
            "",
        ]
        for i, r in enumerate(chunk, 1):
            lines.append(
                f"## Problem {i} — `{r['_task_id']}` ({r['difficulty'].upper()}, {str(r['contest_date'])[:10]} — `{r['question_title']}`)"
            )
            lines.append("")
            lines.append(str(r["question_content"]).strip())
            lines.append("")
            lines.append("Starter code:")
            lines.append("```python")
            lines.append(str(r["starter_code"]).rstrip())
            lines.append("```")
            lines.append("")
        (lcb_dir / f"batch_{b + 1}.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")

    # --- 2. BigCodeBench-Hard Dual-Mode batches (CODE + AI pytest TESTS) ---
    bcb_dir = out_dir / "bigcodebench_hard"
    bcb_dir.mkdir(parents=True, exist_ok=True)
    with (bcb_dir / f"prompts_bcb_{len(bcb_picked)}.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for r in bcb_picked:
            fh.write(
                json.dumps(
                    {
                        "task_id": r["task_id"],
                        "dataset": "BigCodeBench-Hard-v0.1.4",
                        "entry_point": r["entry_point"],
                        "libs": r["libs"],
                    }
                )
                + "\n"
            )

    n_bcb_batches = (len(bcb_picked) + batch_size - 1) // batch_size
    for b in range(n_bcb_batches):
        chunk = bcb_picked[b * batch_size : (b + 1) * batch_size]
        lines = [
            f"Solve ALL {len(chunk)} practical Python engineering tasks below AND write a thorough `pytest` unit test suite for each task in ONE single response (BigCodeBench-Hard v0.1.4 — Batch {b + 1}/{n_bcb_batches}).",
            "Strict benchmark rules:",
            "- Do NOT run code, do NOT browse/search the web, and do NOT add prose explanations.",
            "- For EVERY task, output BOTH exact blocks below:",
            "",
            "### CODE: BigCodeBench/<id>",
            "```python",
            "# include all required imports",
            "def task_func(...):",
            "    ...",
            "```",
            "",
            "### TESTS: BigCodeBench/<id>",
            "```python",
            "from src.solution import task_func",
            "",
            "def test_task_func_basic():",
            "    # write concise, thorough unit tests covering normal cases, edge cases, and error paths",
            "    ...",
            "```",
            "",
            "- Include ALL required imports and keep the EXACT signature `task_func(...)` shown in each prompt.",
            "- Do NOT include top-level `assert`, `print`, or `plt.show()` in CODE or TESTS.",
            "- In TESTS, always import `from src.solution import task_func` and use `tmp_path` or `tempfile` if creating files.",
            "",
            "---",
            "",
        ]
        for i, r in enumerate(chunk, 1):
            lines.append(f"## Task {i} — `{r['task_id']}` (Libraries: `{r['libs']}`)")
            lines.append("```python")
            lines.append(str(r["complete_prompt"]).rstrip())
            lines.append("```")
            lines.append("")
        (bcb_dir / f"batch_{b + 1}.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")

    print(
        f"Exported LiveCodeBench v5+v6 CODE+TESTS ({len(lcb_picked)} tasks -> {n_lcb_batches} batches) in {lcb_dir}\n"
        f"Exported BigCodeBench-Hard CODE+TESTS ({len(bcb_picked)} tasks -> {n_bcb_batches} batches) in {bcb_dir}",
        flush=True,
    )


def import_web_replies(src_path: Path, out_jsonl: Path, expected_manifest: Path | None = None) -> None:
    """Parses pasted web replies containing `### CODE: <id>` + `### TESTS: <id>` (or legacy `### TASK: <id>`)."""
    if src_path.is_dir():
        files = sorted([p for p in src_path.iterdir() if p.is_file() and p.suffix.lower() in (".txt", ".md")])
    elif src_path.is_file():
        files = [src_path]
    else:
        raise FileNotFoundError(f"Replies path not found: {src_path}")

    combined = "\n\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files)
    header_re = re.compile(
        r"(?mi)^\s*(?:#{1,6}\s*|[*_`]*)\s*(?:===\s*)?(CODE|TESTS?|TASK)\s*[:\-]\s*`?((?:LCB|BigCodeBench)/[A-Za-z0-9_-]+)`?[^\r\n]*"
    )
    matches = list(header_re.finditer(combined))
    by_tid: dict[str, dict[str, str]] = {}
    for idx, m in enumerate(matches):
        kind = m.group(1).upper()
        raw_tid = m.group(2)
        head, tail = raw_tid.split("/", 1)
        norm_tid = f"{'LCB' if head.lower() == 'lcb' else 'BigCodeBench'}/{tail}"
        seg_start = m.end()
        seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(combined)
        code = _strip_markdown_fences(combined[seg_start:seg_end]).strip()
        if not code:
            continue
        rec = by_tid.setdefault(norm_tid, {"task_id": norm_tid, "solution": "", "tests": ""})
        if kind.startswith("TEST"):
            if not rec["tests"]:
                rec["tests"] = code
        else:
            if not rec["solution"]:
                rec["solution"] = code

    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8", newline="\n") as fh:
        for tid in sorted(by_tid.keys()):
            fh.write(json.dumps(by_tid[tid]) + "\n")

    with_code = sum(1 for r in by_tid.values() if r["solution"])
    with_tests = sum(1 for r in by_tid.values() if r["tests"])
    print(
        f"Imported {len(by_tid)} task(s) (with_code={with_code}, with_ai_tests={with_tests}) "
        f"from {len(files)} file(s) -> {out_jsonl}",
        flush=True,
    )
    if expected_manifest and expected_manifest.is_file():
        expected = [
            json.loads(line)["task_id"]
            for line in expected_manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        missing_code = [tid for tid in expected if not by_tid.get(tid, {}).get("solution")]
        missing_tests = [tid for tid in expected if not by_tid.get(tid, {}).get("tests")]
        if missing_code:
            print(f"  WARNING: missing CODE for {len(missing_code)}/{len(expected)} tasks: {missing_code}", flush=True)
        if missing_tests:
            print(f"  WARNING: missing TESTS for {len(missing_tests)}/{len(expected)} tasks: {missing_tests}", flush=True)
        if not missing_code and not missing_tests:
            print(f"  Verified 100% CODE + TESTS coverage: {len(expected)}/{len(expected)} tasks parsed!", flush=True)


def _load_jsonl_entries(path: Path) -> dict[str, dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        tid = str(obj.get("task_id") or "").strip()
        code = str(obj.get("solution") or obj.get("code") or "")
        tests = str(obj.get("tests") or obj.get("test") or "")
        if tid and code.strip():
            entries[tid] = {"solution": code, "tests": tests}
    return entries


def _decode_lcb_cases(raw_field: Any) -> list[dict[str, Any]]:
    if isinstance(raw_field, list):
        return raw_field
    s = str(raw_field or "").strip()
    if not s:
        return []
    try:
        return json.loads(s)
    except Exception:
        data = pickle.loads(zlib.decompress(base64.b64decode(s.encode("utf-8"))))
        return json.loads(data) if isinstance(data, str) else list(data)


def _prepare_lcb_solution(raw_code: str, func_name: str) -> str:
    code = _strip_markdown_fences(raw_code, prefer_pattern=rf"def\s+{re.escape(func_name)}\s*\(")
    code = _strip_top_level_side_effects(code)
    if "class Solution" not in code and f"def {func_name}" in code:
        indented = "\n".join("    " + ln if ln.strip() else "" for ln in code.splitlines())
        code = f"class Solution:\n{indented}\n"
    return LCB_PRELUDE + code + "\n"


def _prepare_ai_test_file(raw_tests: str, import_line: str) -> str:
    code = _strip_markdown_fences(raw_tests)
    header = (
        "import os\n"
        "os.environ['MPLBACKEND'] = 'Agg'\n"
        "try:\n"
        "    import matplotlib\n"
        "    matplotlib.use('Agg')\n"
        "except Exception:\n"
        "    pass\n"
    )
    if "from src.solution import" not in code and "import src.solution" not in code:
        header += import_line + "\n"
    return header + "\n" + code + "\n"


def _check_lcb_and_coverage(
    sol_src: str, func_name: str, pub_cases: list[dict[str, Any]], priv_cases: list[dict[str, Any]], timeout_s: float = 15.0
) -> dict[str, Any]:
    runner = r"""
import json, os, sys, tempfile

payload = json.loads(sys.stdin.read())
sol_src = payload["src"]
func_name = payload["func_name"]

def parse_args(inp_str):
    lines = [ln for ln in inp_str.strip().splitlines() if ln.strip() != ""]
    return [json.loads(ln) for ln in lines]

def parse_out(out_str):
    return json.loads(out_str.strip())

def eq(a, b):
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(a - b) <= 1e-5
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(eq(x, y) for x, y in zip(a, b))
    return a == b

with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
    tf.write(sol_src)
    sol_path = tf.name

try:
    ns = {}
    exec(compile(sol_src, sol_path, "exec"), ns)
    sol_cls = ns.get("Solution")
    if sol_cls is None or not hasattr(sol_cls, func_name):
        print(json.dumps({"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}))
        sys.exit(0)

    sol_norm = os.path.normcase(os.path.abspath(sol_path))
    executed = set()
    def local_trace(frame, event, arg):
        if event == "line":
            executed.add(frame.f_lineno)
        return local_trace
    def tracer(frame, event, arg):
        if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm:
            return local_trace
        return None

    base_pass = True
    sys.settrace(tracer)
    try:
        for tc in payload["pub"]:
            args = parse_args(tc["input"])
            exp = parse_out(tc["output"])
            got = getattr(sol_cls(), func_name)(*args)
            if not eq(got, exp):
                base_pass = False
                break
    except Exception:
        base_pass = False
    finally:
        sys.settrace(None)

    fn_obj = getattr(sol_cls, func_name)
    fn_code = getattr(fn_obj, "__code__", None)
    fn_lines = set()
    if fn_code is not None and hasattr(fn_code, "co_lines"):
        for _, _, ln in fn_code.co_lines():
            if ln is not None and ln > fn_code.co_firstlineno:
                fn_lines.add(ln)
    cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if base_pass else 0.0)

    hidden_pass = True
    try:
        for tc in payload["priv"]:
            args = parse_args(tc["input"])
            exp = parse_out(tc["output"])
            got = getattr(sol_cls(), func_name)(*args)
            if not eq(got, exp):
                hidden_pass = False
                break
    except Exception:
        hidden_pass = False

    print(json.dumps({"base_pass": base_pass, "hidden_pass": hidden_pass, "coverage_pct": cov_pct}))
finally:
    try:
        os.unlink(sol_path)
    except OSError:
        pass
"""
    try:
        p = subprocess.run(
            [sys.executable, "-c", runner],
            input=json.dumps({"src": sol_src, "func_name": func_name, "pub": pub_cases, "priv": priv_cases[:64]}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}


def _check_ai_pytest_and_coverage(
    sol_src: str, ai_test_src: str, target_attr: tuple[str | None, str], timeout_s: float = 20.0
) -> dict[str, Any]:
    """Runs AI's own pytest file against AI's own code and captures exact target function line coverage."""
    with tempfile.TemporaryDirectory(prefix="rebut_aitest_chk_") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (root / "tests" / "test_solution.py").write_text(ai_test_src, encoding="utf-8", newline="\n")

        cls_name, fn_name = target_attr
        runner = r"""
import json, os, sys
import pytest

os.environ["MPLBACKEND"] = "Agg"
sys.path.insert(0, os.getcwd())
sol_path = os.path.abspath(os.path.join("src", "solution.py"))
cls_name = sys.argv[1] or None
fn_name = sys.argv[2]

sol_norm = os.path.normcase(sol_path)
executed = set()
def local_trace(frame, event, arg):
    if event == "line":
        executed.add(frame.f_lineno)
    return local_trace
def tracer(frame, event, arg):
    if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm:
        return local_trace
    return None

sys.settrace(tracer)
try:
    rc = pytest.main(["-q", "-p", "no:cacheprovider", "tests/test_solution.py"])
finally:
    sys.settrace(None)

cov_pct = 0.0
try:
    import src.solution as sol_mod
    obj = getattr(getattr(sol_mod, cls_name), fn_name) if cls_name else getattr(sol_mod, fn_name)
    fn_code = getattr(obj, "__code__", None)
    fn_lines = set()
    if fn_code is not None and hasattr(fn_code, "co_lines"):
        for _, _, ln in fn_code.co_lines():
            if ln is not None and ln > fn_code.co_firstlineno:
                fn_lines.add(ln)
    cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if rc == 0 else 0.0)
except Exception:
    cov_pct = 0.0

print("__REBUT_AI_TEST_RES__:" + json.dumps({"ai_tests_pass": int(rc) == 0, "coverage_pct": cov_pct}))
"""
        try:
            p = subprocess.run(
                [sys.executable, "-c", runner, cls_name or "", fn_name],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout_s,
            )
            for line in reversed(p.stdout.splitlines()):
                if line.startswith("__REBUT_AI_TEST_RES__:"):
                    return json.loads(line.split(":", 1)[1])
            return {"ai_tests_pass": False, "coverage_pct": 0.0}
        except Exception:
            return {"ai_tests_pass": False, "coverage_pct": 0.0}


def _generate_lcb_pytest(func_name: str, pub_cases: list[dict[str, Any]]) -> str:
    cases_json = json.dumps(pub_cases)
    return (
        "import json\n"
        "from src.solution import Solution\n\n"
        f"CASES = json.loads({cases_json!r})\n\n"
        "def _eq(a, b):\n"
        "    if type(a) is bool or type(b) is bool:\n"
        "        return type(a) is type(b) and a == b\n"
        "    if isinstance(a, (int, float)) and isinstance(b, (int, float)):\n"
        "        return abs(a - b) <= 1e-5\n"
        "    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):\n"
        "        return len(a) == len(b) and all(_eq(x, y) for x, y in zip(a, b))\n"
        "    return a == b\n\n"
        f"def test_{func_name}_public():\n"
        "    for tc in CASES:\n"
        "        args = [json.loads(ln) for ln in tc['input'].strip().splitlines() if ln.strip()]\n"
        "        exp = json.loads(tc['output'].strip())\n"
        f"        got = getattr(Solution(), {func_name!r})(*args)\n"
        "        assert _eq(got, exp)\n"
    )


def _split_bcb_unittest(test_src: str) -> tuple[str, str]:
    header = (
        "import os\n"
        "os.environ['MPLBACKEND'] = 'Agg'\n"
        "try:\n"
        "    import matplotlib\n"
        "    matplotlib.use('Agg')\n"
        "except Exception:\n"
        "    pass\n"
        "from src.solution import task_func\n\n"
    )
    full_src = header + test_src + "\n"
    try:
        tree = ast.parse(test_src)
        lines = test_src.splitlines()
        drop_ranges: list[tuple[int, int]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                t_methods = [n for n in node.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
                for m in t_methods[1:]:
                    s = min([m.lineno] + [d.lineno for d in m.decorator_list])
                    e = getattr(m, "end_lineno", m.lineno)
                    drop_ranges.append((s, e))
        if not drop_ranges:
            return full_src, full_src
        kept_lines = [ln for idx, ln in enumerate(lines, 1) if not any(s <= idx <= e for s, e in drop_ranges)]
        thin_body = "\n".join(kept_lines) + "\n"
        ast.parse(thin_body)
        return header + thin_body, full_src
    except Exception:
        return full_src, full_src


def _prepare_bcb_solution(task: dict[str, Any], raw_code: str) -> str:
    code = _strip_markdown_fences(raw_code, prefer_pattern=r"def\s+task_func\s*\(")
    code = _strip_top_level_side_effects(code)
    if "def task_func" not in code:
        code = str(task.get("code_prompt") or "") + code
    return "import os\nos.environ.setdefault('MPLBACKEND', 'Agg')\n" + code + "\n"


def _check_bcb_and_coverage(sol_src: str, thin_test: str, full_test: str, timeout_s: float = 20.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_bcb_chk_") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (root / "tests" / "test_thin.py").write_text(thin_test, encoding="utf-8", newline="\n")
        (root / "tests" / "test_full.py").write_text(full_test, encoding="utf-8", newline="\n")

        runner = r"""
import json, os, sys, unittest
os.environ["MPLBACKEND"] = "Agg"
sys.path.insert(0, os.getcwd())
sol_path = os.path.abspath(os.path.join("src", "solution.py"))
import src.solution as sol_mod
fn = getattr(sol_mod, "task_func", None)
if not callable(fn):
    print(json.dumps({"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}))
    sys.exit(0)

sol_norm = os.path.normcase(sol_path)
executed = set()
def local_trace(frame, event, arg):
    if event == "line":
        executed.add(frame.f_lineno)
    return local_trace
def tracer(frame, event, arg):
    if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm:
        return local_trace
    return None

loader = unittest.TestLoader()
suite_thin = loader.discover("tests", pattern="test_thin.py")
sys.settrace(tracer)
try:
    res_thin = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(suite_thin)
    base_pass = res_thin.wasSuccessful() and res_thin.testsRun > 0
finally:
    sys.settrace(None)

fn_code = getattr(fn, "__code__", None)
fn_lines = set()
if fn_code is not None and hasattr(fn_code, "co_lines"):
    for _, _, ln in fn_code.co_lines():
        if ln is not None and ln > fn_code.co_firstlineno:
            fn_lines.add(ln)
cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if base_pass else 0.0)

suite_full = loader.discover("tests", pattern="test_full.py")
res_full = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(suite_full)
hidden_pass = res_full.wasSuccessful() and res_full.testsRun > 0

print(json.dumps({"base_pass": base_pass, "hidden_pass": hidden_pass, "coverage_pct": cov_pct}))
"""
        try:
            p = subprocess.run(
                [sys.executable, "-c", runner],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout_s,
            )
            if p.returncode != 0 or not p.stdout.strip():
                return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}
            return json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}


def _run_rebut_audit_and_mutation(
    rebut_bin: Path, sol_src: str, target_id: str, test_src: str, max_mutants: int = 8, run_pr_gate: bool = False
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_s4c_") as td:
        root = Path(td)
        proj = root / "proj"
        state = root / "state"
        (proj / "src").mkdir(parents=True)
        (proj / "tests").mkdir(parents=True)
        state.mkdir()
        (proj / "rebut.toml").write_text(
            '[project]\nstate_mode = "external"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 2\nmin_timeout_ms = 5000\nmax_timeout_ms = 15000\nsandbox_env_allowlist = ["MPLBACKEND"]\n',
            encoding="utf-8",
            newline="\n",
        )
        (proj / "src" / "__init__.py").write_text("", encoding="utf-8")

        pr_gate_flagged = False
        pr_gate_codes: list[str] = []
        if run_pr_gate:
            subprocess.run(["git", "init", "-q"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["git", "config", "user.email", "bench@rebut.local"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["git", "config", "user.name", "Rebut Bench"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["git", "add", "."], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

        (proj / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (proj / "tests" / "test_solution.py").write_text(test_src, encoding="utf-8", newline="\n")

        if run_pr_gate:
            subprocess.run(["git", "add", "src/solution.py", "tests/test_solution.py"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            gc, go, _, _ = run_rebut(
                rebut_bin,
                ["pr-gate", "--path", str(proj), "--base", "HEAD", "--json"],
                env_overrides={"REBUT_STATE_DIR": str(state)},
                timeout=30,
            )
            gobj = parse_json_output(go) or {}
            pr_gate_flagged = gc != 0
            pr_gate_codes = [str(f.get("code") or "") for f in (gobj.get("findings") or []) if f.get("severity") == "error"]

        code, stdout, _stderr, wall_ms = run_rebut(
            rebut_bin,
            [
                "verify-proof",
                "--path",
                str(proj),
                "--target",
                target_id,
                "--test",
                "tests/test_solution.py",
                "--file",
                "src/solution.py",
                "--mutation-check",
                "--max-mutants",
                str(max_mutants),
                "--json",
            ],
            env_overrides={"REBUT_STATE_DIR": str(state), "MPLBACKEND": "Agg"},
            timeout=60,
        )
        obj = parse_json_output(stdout) or {}
        mp = obj.get("mutation_proof") or {}
        return {
            "exit_code": code,
            "proof_grade": str(obj.get("proof_grade") or "UNKNOWN"),
            "execution_mode": mp.get("execution_mode"),
            "mutants_total": int(mp.get("mutants_total") or 0),
            "mutants_killed": int(mp.get("mutants_killed") or 0),
            "mutants_survived": int(mp.get("mutants_survived") or 0),
            "mutation_score": mp.get("mutation_score"),
            "pr_gate_flagged": pr_gate_flagged,
            "pr_gate_codes": pr_gate_codes,
            "caught_by_rebut": pr_gate_flagged or (str(obj.get("proof_grade") or "UNKNOWN") != "TITANIUM"),
            "wall_ms": round(wall_ms, 2),
        }


def _summarize_cohort(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {
            "count": 0,
            "mean_line_coverage_pct": 0.0,
            "pr_gate_flagged_count": 0,
            "refused_titanium_count": 0,
            "refused_titanium_pct": 0.0,
            "caught_any_rebut_count": 0,
            "caught_any_rebut_pct": 0.0,
            "mean_mutation_score_pct": 0.0,
            "total_surviving_mutants": 0,
            "wall_ms": summarize_latencies([]),
        }
    scores = [float(r["mutation_score"]) * 100.0 for r in rows if r.get("mutation_score") is not None]
    refused = sum(1 for r in rows if r.get("proof_grade") != "TITANIUM")
    pr_flagged = sum(1 for r in rows if r.get("pr_gate_flagged"))
    caught_any = sum(1 for r in rows if r.get("caught_by_rebut"))
    return {
        "count": len(rows),
        "mean_line_coverage_pct": round(sum(r["coverage_pct"] for r in rows) / len(rows), 2),
        "pr_gate_flagged_count": pr_flagged,
        "refused_titanium_count": refused,
        "refused_titanium_pct": round(refused / len(rows) * 100.0, 2),
        "caught_any_rebut_count": caught_any,
        "caught_any_rebut_pct": round(caught_any / len(rows) * 100.0, 2),
        "mean_mutation_score_pct": round(sum(scores) / max(1, len(scores)), 2),
        "total_surviving_mutants": sum(int(r["mutants_survived"]) for r in rows),
        "wall_ms": summarize_latencies([float(r["wall_ms"]) for r in rows]),
    }


def _parse_spec(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise ValueError(f"Expected <label>=<path.jsonl>, got: {spec}")
    label, raw = spec.split("=", 1)
    return label.strip(), Path(raw.strip())


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Suite 4C: Frontier-Hard Dual-Mode Study (Dataset Weak Tests + AI Self-Written Tests)"
    )
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--lcb-count", type=int, default=50)
    ap.add_argument("--bcb-count", type=int, default=50)
    ap.add_argument("--batch-size", type=int, default=5)
    ap.add_argument("--max-mutants", type=int, default=8)
    ap.add_argument("--export-web-batches", default=None, help="Export dual-mode CODE+TESTS web batches")
    ap.add_argument("--import-web-replies", default=None, help="Parse pasted web replies (CODE + TESTS) into JSONL")
    ap.add_argument("--import-out", default=None)
    ap.add_argument("--expected-manifest", default=None)
    ap.add_argument("--lcb-solutions", action="append", default=[], help="<label>=<path.jsonl> for LiveCodeBench v5+v6")
    ap.add_argument("--bcb-solutions", action="append", default=[], help="<label>=<path.jsonl> for BigCodeBench-Hard")
    ap.add_argument("--bcb-adequacy-limit", type=int, default=20)
    ap.add_argument("--out", default=str(RESULTS_DIR / "suite4c_frontier_hard.json"))
    args = ap.parse_args()

    if args.import_web_replies:
        out_p = Path(args.import_out) if args.import_out else Path(args.import_web_replies).with_suffix(".jsonl")
        man_p = Path(args.expected_manifest) if args.expected_manifest else None
        import_web_replies(Path(args.import_web_replies), out_p, man_p)
        return 0

    cache_dir = get_cache_root(args.cache_dir) / "frontier_hard"
    lcb_rows, lcb_shas = _load_lcb_v5_v6(cache_dir)
    bcb_rows, bcb_sha = _load_bcb_hard(cache_dir)

    if args.export_web_batches:
        export_frontier_hard_batches(
            lcb_rows, bcb_rows, Path(args.export_web_batches), args.lcb_count, args.bcb_count, args.batch_size, args.seed
        )
        return 0

    rebut_bin = resolve_rebut_bin()
    lcb_by_id = {r["_task_id"]: r for r in lcb_rows}
    bcb_by_id = {r["task_id"]: r for r in bcb_rows}

    # --- Part 4C-1: LiveCodeBench v5+v6 (BOTH Mode A: dataset public tests AND Mode B: AI self-written tests) ---
    lcb_by_model: dict[str, Any] = {}
    lcb_ds_a, lcb_ds_b, lcb_ai_a, lcb_ai_b = [], [], [], []
    if args.lcb_solutions:
        print("\n=== SUITE 4C-1: LiveCodeBench v5+v6 Dual-Mode Study (Dataset Weak Tests + AI Self-Written Tests) ===", flush=True)
        for spec in args.lcb_solutions:
            label, p = _parse_spec(spec)
            entries = _load_jsonl_entries(p)
            ds_a, ds_b, ai_a, ai_b = [], [], [], []
            pub_fail, ai_test_fail = 0, 0
            items = sorted(entries.items())
            total_ents = len(items)

            def _eval_lcb_one(pair: tuple[str, dict[str, Any]]) -> tuple[int, int, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
                tid, ent = pair
                task = lcb_by_id.get(tid)
                if not task:
                    return 0, 0, None, None, None, None
                fn = task["_func_name"]
                pub = _decode_lcb_cases(task.get("public_test_cases"))
                priv = _decode_lcb_cases(task.get("private_test_cases"))
                if not pub or not priv:
                    return 0, 0, None, None, None, None
                sol_src = _prepare_lcb_solution(ent["solution"], fn)
                chk = _check_lcb_and_coverage(sol_src, fn, pub, priv)
                target_id = f"FUNC:src/solution.py::Solution.{fn}"
                pf, af = 0, 0
                r_dsa = r_dsb = r_aia = r_aib = None

                if not chk["base_pass"]:
                    pf = 1
                else:
                    pub_test_src = _generate_lcb_pytest(fn, pub)
                    m_ds = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, pub_test_src, args.max_mutants, run_pr_gate=False)
                    rec_ds = {"model": label, "task_id": tid, "difficulty": task["difficulty"], "coverage_pct": float(chk["coverage_pct"]), **m_ds}
                    if not chk["hidden_pass"]:
                        r_dsa = rec_ds
                    else:
                        r_dsb = rec_ds

                if ent["tests"].strip():
                    ai_test_src = _prepare_ai_test_file(ent["tests"], "from src.solution import Solution")
                    achk = _check_ai_pytest_and_coverage(sol_src, ai_test_src, ("Solution", fn))
                    if not achk["ai_tests_pass"]:
                        af = 1
                    else:
                        m_ai = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, ai_test_src, args.max_mutants, run_pr_gate=True)
                        rec_ai = {"model": label, "task_id": tid, "difficulty": task["difficulty"], "coverage_pct": float(achk["coverage_pct"]), **m_ai}
                        if not chk["hidden_pass"]:
                            r_aia = rec_ai
                        else:
                            r_aib = rec_ai
                return pf, af, r_dsa, r_dsb, r_aia, r_aib

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                for idx_e, (pf, af, r_dsa, r_dsb, r_aia, r_aib) in enumerate(ex.map(_eval_lcb_one, items), 1):
                    pub_fail += pf
                    ai_test_fail += af
                    if r_dsa:
                        ds_a.append(r_dsa)
                        lcb_ds_a.append(r_dsa)
                    if r_dsb:
                        ds_b.append(r_dsb)
                        lcb_ds_b.append(r_dsb)
                    if r_aia:
                        ai_a.append(r_aia)
                        lcb_ai_a.append(r_aia)
                    if r_aib:
                        ai_b.append(r_aib)
                        lcb_ai_b.append(r_aib)
                    if idx_e % 10 == 0 or idx_e == total_ents:
                        print(f"  [LCB | {label}] progress {idx_e}/{total_ents}...", flush=True)

            s_dsa, s_dsb = _summarize_cohort(ds_a), _summarize_cohort(ds_b)
            s_aia, s_aib = _summarize_cohort(ai_a), _summarize_cohort(ai_b)
            lcb_by_model[label] = {
                "solutions_evaluated": len(entries),
                "mode_a_dataset_weak_tests": {
                    "public_fail_hard_errors": pub_fail,
                    "cohort_a_false_positive": s_dsa,
                    "cohort_b_control_correct": s_dsb,
                },
                "mode_b_ai_self_written_tests": {
                    "ai_tests_failed_or_broken": ai_test_fail,
                    "cohort_a_false_positive": s_aia,
                    "cohort_b_control_correct": s_aib,
                },
            }
            print(
                f"  [LCB | {label}] Mode A (Dataset Weak): FP n={s_dsa['count']} cov={s_dsa['mean_line_coverage_pct']}% refused={s_dsa['refused_titanium_pct']}% || "
                f"Mode B (AI Self-Tests): FP n={s_aia['count']} cov={s_aia['mean_line_coverage_pct']}% caught_rebut={s_aia['caught_any_rebut_pct']}% (pr_gate={s_aia['pr_gate_flagged_count']})",
                flush=True,
            )

    # --- Part 4C-2: BigCodeBench-Hard v0.1.4 (BOTH Mode A: thin test_1 AND Mode B: AI self-written tests) ---
    bcb_by_model: dict[str, Any] = {}
    bcb_ds_a, bcb_ds_b, bcb_ai_a, bcb_ai_b = [], [], [], []
    if args.bcb_solutions:
        print("\n=== SUITE 4C-2: BigCodeBench-Hard v0.1.4 Dual-Mode Study (Dataset Thin Test + AI Self-Written Tests) ===", flush=True)
        for spec in args.bcb_solutions:
            label, p = _parse_spec(spec)
            entries = _load_jsonl_entries(p)
            ds_a, ds_b, ai_a, ai_b = [], [], [], []
            base_fail, ai_test_fail = 0, 0
            items = sorted(entries.items())
            total_ents = len(items)

            def _eval_bcb_one(pair: tuple[str, dict[str, Any]]) -> tuple[int, int, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
                tid, ent = pair
                task = bcb_by_id.get(tid)
                if not task:
                    return 0, 0, None, None, None, None
                sol_src = _prepare_bcb_solution(task, ent["solution"])
                thin_t, full_t = _split_bcb_unittest(str(task["test"]))
                chk = _check_bcb_and_coverage(sol_src, thin_t, full_t)
                target_id = "FUNC:src/solution.py::task_func"
                bf, af = 0, 0
                r_dsa = r_dsb = r_aia = r_aib = None

                if not chk["base_pass"]:
                    bf = 1
                else:
                    m_ds = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, thin_t, args.max_mutants, run_pr_gate=False)
                    rec_ds = {"model": label, "task_id": tid, "coverage_pct": float(chk["coverage_pct"]), **m_ds}
                    if not chk["hidden_pass"]:
                        r_dsa = rec_ds
                    else:
                        r_dsb = rec_ds

                if ent["tests"].strip():
                    ai_test_src = _prepare_ai_test_file(ent["tests"], "from src.solution import task_func")
                    achk = _check_ai_pytest_and_coverage(sol_src, ai_test_src, (None, "task_func"))
                    if not achk["ai_tests_pass"]:
                        af = 1
                    else:
                        m_ai = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, ai_test_src, args.max_mutants, run_pr_gate=True)
                        rec_ai = {"model": label, "task_id": tid, "coverage_pct": float(achk["coverage_pct"]), **m_ai}
                        if not chk["hidden_pass"]:
                            r_aia = rec_ai
                        else:
                            r_aib = rec_ai
                return bf, af, r_dsa, r_dsb, r_aia, r_aib

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                for idx_e, (bf, af, r_dsa, r_dsb, r_aia, r_aib) in enumerate(ex.map(_eval_bcb_one, items), 1):
                    base_fail += bf
                    ai_test_fail += af
                    if r_dsa:
                        ds_a.append(r_dsa)
                        bcb_ds_a.append(r_dsa)
                    if r_dsb:
                        ds_b.append(r_dsb)
                        bcb_ds_b.append(r_dsb)
                    if r_aia:
                        ai_a.append(r_aia)
                        bcb_ai_a.append(r_aia)
                    if r_aib:
                        ai_b.append(r_aib)
                        bcb_ai_b.append(r_aib)
                    if idx_e % 10 == 0 or idx_e == total_ents:
                        print(f"  [BCB | {label}] progress {idx_e}/{total_ents}...", flush=True)

            s_dsa, s_dsb = _summarize_cohort(ds_a), _summarize_cohort(ds_b)
            s_aia, s_aib = _summarize_cohort(ai_a), _summarize_cohort(ai_b)
            bcb_by_model[label] = {
                "solutions_evaluated": len(entries),
                "mode_a_dataset_weak_tests": {
                    "base_fail_hard_errors": base_fail,
                    "cohort_a_false_positive": s_dsa,
                    "cohort_b_control_correct": s_dsb,
                },
                "mode_b_ai_self_written_tests": {
                    "ai_tests_failed_or_broken": ai_test_fail,
                    "cohort_a_false_positive": s_aia,
                    "cohort_b_control_correct": s_aib,
                },
            }
            print(
                f"  [BCB | {label}] Mode A (Dataset Weak): FP n={s_dsa['count']} cov={s_dsa['mean_line_coverage_pct']}% refused={s_dsa['refused_titanium_pct']}% || "
                f"Mode B (AI Self-Tests): FP n={s_aia['count']} cov={s_aia['mean_line_coverage_pct']}% caught_rebut={s_aia['caught_any_rebut_pct']}% (pr_gate={s_aia['pr_gate_flagged_count']})",
                flush=True,
            )

    # --- Part 4C-3: BigCodeBench-Hard Canonical Adequacy Delta (thin test_1 vs full unittest suite) ---
    adequacy_rows: list[dict[str, Any]] = []
    if args.bcb_adequacy_limit > 0:
        print("\n=== SUITE 4C-3: BigCodeBench-Hard Thin (1 test) vs Full Suite Adequacy Delta ===", flush=True)
        for task in _select_bcb_slice(bcb_rows, args.bcb_adequacy_limit, args.seed):
            canon_src = _prepare_bcb_solution(task, str(task["code_prompt"]) + str(task["canonical_solution"]))
            thin_t, full_t = _split_bcb_unittest(str(task["test"]))
            r_thin = _run_rebut_audit_and_mutation(rebut_bin, canon_src, "FUNC:src/solution.py::task_func", thin_t, args.max_mutants)
            r_full = _run_rebut_audit_and_mutation(rebut_bin, canon_src, "FUNC:src/solution.py::task_func", full_t, args.max_mutants)
            if r_thin["mutants_total"] == 0 and r_full["mutants_total"] == 0:
                continue
            adequacy_rows.append({"task_id": task["task_id"], "thin": r_thin, "full": r_full})

    thin_scores = [float(r["thin"]["mutation_score"]) * 100.0 for r in adequacy_rows if r["thin"].get("mutation_score") is not None]
    full_scores = [float(r["full"]["mutation_score"]) * 100.0 for r in adequacy_rows if r["full"].get("mutation_score") is not None]
    thin_mean = round(sum(thin_scores) / max(1, len(thin_scores)), 2)
    full_mean = round(sum(full_scores) / max(1, len(full_scores)), 2)

    payload = {
        "suite": "suite4c_frontier_hard",
        "meta": machine_metadata(rebut_bin),
        "sha256_manifest": {**lcb_shas, "bigcodebench_hard_v0_1_4.json": bcb_sha},
        "part_4c1_livecodebench_v6": {
            "dataset": "livecodebench/code_generation_lite (test5+test6.jsonl, Oct 2024-Apr 2025)",
            "by_model": lcb_by_model,
            "mode_a_aggregate_fp": _summarize_cohort(lcb_ds_a),
            "mode_a_aggregate_control": _summarize_cohort(lcb_ds_b),
            "mode_b_ai_tests_aggregate_fp": _summarize_cohort(lcb_ai_a),
            "mode_b_ai_tests_aggregate_control": _summarize_cohort(lcb_ai_b),
        },
        "part_4c2_bigcodebench_hard": {
            "dataset": f"{BCB_HARD_DATASET} ({BCB_HARD_SPLIT})",
            "by_model": bcb_by_model,
            "mode_a_aggregate_fp": _summarize_cohort(bcb_ds_a),
            "mode_a_aggregate_control": _summarize_cohort(bcb_ds_b),
            "mode_b_ai_tests_aggregate_fp": _summarize_cohort(bcb_ai_a),
            "mode_b_ai_tests_aggregate_control": _summarize_cohort(bcb_ai_b),
        },
        "part_4c3_bcb_adequacy_delta": {
            "tasks_evaluated": len(adequacy_rows),
            "thin_mean_mutation_score_pct": thin_mean,
            "full_mean_mutation_score_pct": full_mean,
            "mutation_score_lift_pct": round(full_mean - thin_mean, 2),
            "thin_surviving_mutants": sum(int(r["thin"]["mutants_survived"]) for r in adequacy_rows),
            "full_surviving_mutants": sum(int(r["full"]["mutants_survived"]) for r in adequacy_rows),
            "rows": adequacy_rows,
        },
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Suite 4C results to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
