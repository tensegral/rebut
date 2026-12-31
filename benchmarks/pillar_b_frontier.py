#!/usr/bin/env python3
"""
Pillar B (`Test B2-frontier`) — BigCodeBench-Hard & LiveCodeBench v5+v6 Oracle Adequacy ($0 API).

Migrated cleanly from legacy `suite4c_frontier_hard.py` onto Rebut v1.0.0 (`c74ed49`) and `_metrics.py`:
  - Auto-discovers cached frontier JSONLs in `benchmarks/results/{LiveCodeBench,BigCodeBench}/*.jsonl`
    when `--lcb-solutions` / `--bcb-solutions` are omitted.
  - Part 1: LiveCodeBench v5+v6 Dual-Mode External-Oracle Study (Dataset Weak Tests + AI Self-Written Tests).
  - Part 2: BigCodeBench-Hard v0.1.4 Dual-Mode External-Oracle Study (Dataset Thin Test + AI Self-Written Tests).
  - Part 3: BigCodeBench-Hard Canonical Adequacy Delta (`thin` 1-test vs `full` unittest suite), computing
    exact `MS_viable`, `Delta MS`, and **exact paired mutant-level McNemar p-value** (`p < 0.01` gate).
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
import time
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
    write_json,
)
from _metrics import (
    check_hypothesis,
    latency_stats,
    mcnemar_exact_2sided,
    mutation_metrics,
    peak_rss_summary,
    run_rebut_measured,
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
    "subprocess", "ftplib", "smtplib", "socket", "ssl", "http", "urllib",
    "requests", "psutil", "signal", "multiprocessing", "threading", "fcntl",
    "pwd", "grp", "pty", "termios",
}
WIN_UNSAFE_TOKENS = ("/bin/", "/etc/", "/usr/", "os.fork", "os.kill", "chmod", "popen")


def _download_cached(url: str, dest: Path) -> tuple[Path, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file() or dest.stat().st_size == 0:
        print(f"  [download] {url} -> {dest.name}", flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": "rebut-pillar-b/2.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            dest.write_bytes(resp.read())
    return dest, hashlib.sha256(dest.read_bytes()).hexdigest()


def _load_lcb_v5_v6(cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    p6, sha6 = _download_cached(LCB_V6_URL, cache_dir / "lcb_v6_test6.jsonl")
    p5, sha5 = _download_cached(LCB_V5_URL, cache_dir / "lcb_v5_test5.jsonl")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for tag, path in (("v6", p6), ("v5", p5)):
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
            r["_lcb_release"] = tag
            out.append(r)
    return out, {"lcb_v6_test6.jsonl": sha6, "lcb_v5_test5.jsonl": sha5}


def _load_bcb_hard(cache_dir: Path) -> tuple[list[dict[str, Any]], str]:
    dest = cache_dir / "bigcodebench_hard_v0_1_4.json"
    if not dest.is_file() or dest.stat().st_size == 0:
        rows: list[dict[str, Any]] = []
        for off in (0, 100):
            qs = urllib.parse.urlencode({"dataset": BCB_HARD_DATASET, "config": "default", "split": BCB_HARD_SPLIT, "offset": off, "length": 100})
            req = urllib.request.Request(f"{HF_ROWS_API}?{qs}", headers={"User-Agent": "rebut-pillar-b/2.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            rows.extend(x["row"] for x in data.get("rows", []) if "row" in x)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    raw = dest.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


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

    kept = [
        n for n in tree.body
        if not (isinstance(n, ast.Assert) or _is_main_if(n) or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name) and n.value.func.id == "print"))
    ]
    if len(kept) == len(tree.body):
        return code
    lines = code.splitlines()
    chunks = ["\n".join(lines[n.lineno - 1 : n.end_lineno]) for n in kept if getattr(n, "lineno", None) and getattr(n, "end_lineno", None)]
    rebuilt = "\n\n".join(chunks) + "\n"
    try:
        ast.parse(rebuilt)
        return rebuilt
    except SyntaxError:
        return ast.unparse(ast.Module(body=kept, type_ignores=[])) + "\n"


def _load_jsonl_entries(path: Path) -> dict[str, dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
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
    header = "import os\nos.environ['MPLBACKEND'] = 'Agg'\ntry:\n    import matplotlib\n    matplotlib.use('Agg')\nexcept Exception:\n    pass\n"
    if "from src.solution import" not in code and "import src.solution" not in code:
        header += import_line + "\n"
    return header + "\n" + code + "\n"


def _check_lcb_and_coverage(sol_src: str, func_name: str, pub_cases: list[dict[str, Any]], priv_cases: list[dict[str, Any]], timeout_s: float = 15.0) -> dict[str, Any]:
    runner = r"""
import json, os, sys, tempfile
payload = json.loads(sys.stdin.read())
def parse_args(s): return [json.loads(ln) for ln in s.strip().splitlines() if ln.strip()]
def eq(a, b):
    if type(a) is bool or type(b) is bool: return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)): return abs(a - b) <= 1e-5
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)): return len(a) == len(b) and all(eq(x, y) for x, y in zip(a, b))
    return a == b
with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
    tf.write(payload["src"]); sol_path = tf.name
try:
    ns = {}; exec(compile(payload["src"], sol_path, "exec"), ns)
    sol_cls = ns.get("Solution")
    if sol_cls is None or not hasattr(sol_cls, payload["func_name"]):
        print(json.dumps({"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0})); sys.exit(0)
    sol_norm = os.path.normcase(os.path.abspath(sol_path)); executed = set()
    def local_trace(frame, event, arg):
        if event == "line": executed.add(frame.f_lineno)
        return local_trace
    def tracer(frame, event, arg):
        if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm: return local_trace
        return None
    base_pass = True; sys.settrace(tracer)
    try:
        for tc in payload["pub"]:
            if not eq(getattr(sol_cls(), payload["func_name"])(*parse_args(tc["input"])), json.loads(tc["output"].strip())):
                base_pass = False; break
    except Exception: base_pass = False
    finally: sys.settrace(None)
    fn_code = getattr(getattr(sol_cls, payload["func_name"]), "__code__", None)
    fn_lines = {ln for _, _, ln in (fn_code.co_lines() if fn_code and hasattr(fn_code, "co_lines") else []) if ln and ln > fn_code.co_firstlineno}
    cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if base_pass else 0.0)
    hidden_pass = True
    try:
        for tc in payload["priv"]:
            if not eq(getattr(sol_cls(), payload["func_name"])(*parse_args(tc["input"])), json.loads(tc["output"].strip())):
                hidden_pass = False; break
    except Exception: hidden_pass = False
    print(json.dumps({"base_pass": base_pass, "hidden_pass": hidden_pass, "coverage_pct": cov_pct}))
finally:
    try: os.unlink(sol_path)
    except OSError: pass
"""
    try:
        p = subprocess.run(
            [sys.executable, "-c", runner],
            input=json.dumps({"src": sol_src, "func_name": func_name, "pub": pub_cases, "priv": priv_cases[:64]}),
            capture_output=True, text=True, encoding="utf-8", timeout=timeout_s,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}


def _check_ai_pytest_and_coverage(sol_src: str, ai_test_src: str, target_attr: tuple[str | None, str], timeout_s: float = 20.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_b2f_ai_") as td:
        root = Path(td)
        (root / "src").mkdir(); (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (root / "tests" / "test_solution.py").write_text(ai_test_src, encoding="utf-8", newline="\n")
        cls_name, fn_name = target_attr
        runner = r"""
import json, os, sys, pytest
os.environ["MPLBACKEND"] = "Agg"; sys.path.insert(0, os.getcwd())
sol_norm = os.path.normcase(os.path.abspath(os.path.join("src", "solution.py")))
executed = set()
def local_trace(frame, event, arg):
    if event == "line": executed.add(frame.f_lineno)
    return local_trace
def tracer(frame, event, arg):
    if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm: return local_trace
    return None
sys.settrace(tracer)
try: rc = pytest.main(["-q", "-p", "no:cacheprovider", "tests/test_solution.py"])
finally: sys.settrace(None)
cov_pct = 0.0
try:
    import src.solution as sol_mod
    obj = getattr(getattr(sol_mod, sys.argv[1]), sys.argv[2]) if sys.argv[1] else getattr(sol_mod, sys.argv[2])
    fn_code = getattr(obj, "__code__", None)
    fn_lines = {ln for _, _, ln in (fn_code.co_lines() if fn_code and hasattr(fn_code, "co_lines") else []) if ln and ln > fn_code.co_firstlineno}
    cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if rc == 0 else 0.0)
except Exception: cov_pct = 0.0
print("__RES__:" + json.dumps({"ai_tests_pass": int(rc) == 0, "coverage_pct": cov_pct}))
"""
        try:
            p = subprocess.run([sys.executable, "-c", runner, cls_name or "", fn_name], cwd=str(root), capture_output=True, text=True, encoding="utf-8", timeout=timeout_s)
            for ln in reversed(p.stdout.splitlines()):
                if ln.startswith("__RES__:"):
                    return json.loads(ln.split(":", 1)[1])
            return {"ai_tests_pass": False, "coverage_pct": 0.0}
        except Exception:
            return {"ai_tests_pass": False, "coverage_pct": 0.0}


def _generate_lcb_pytest(func_name: str, pub_cases: list[dict[str, Any]]) -> str:
    cases_json = json.dumps(pub_cases)
    return (
        f"import json\nfrom src.solution import Solution\nCASES = json.loads({cases_json!r})\n"
        "def _eq(a, b):\n"
        "    if type(a) is bool or type(b) is bool: return type(a) is type(b) and a == b\n"
        "    if isinstance(a, (int, float)) and isinstance(b, (int, float)): return abs(a - b) <= 1e-5\n"
        "    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)): return len(a) == len(b) and all(_eq(x, y) for x, y in zip(a, b))\n"
        "    return a == b\n"
        f"def test_{func_name}_public():\n"
        "    for tc in CASES:\n"
        "        args = [json.loads(ln) for ln in tc['input'].strip().splitlines() if ln.strip()]\n"
        f"        assert _eq(getattr(Solution(), {func_name!r})(*args), json.loads(tc['output'].strip()))\n"
    )


def _split_bcb_unittest(test_src: str) -> tuple[str, str]:
    header = "import os\nos.environ['MPLBACKEND'] = 'Agg'\ntry:\n    import matplotlib\n    matplotlib.use('Agg')\nexcept Exception:\n    pass\nfrom src.solution import task_func\n\n"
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
        kept = [ln for idx, ln in enumerate(lines, 1) if not any(s <= idx <= e for s, e in drop_ranges)]
        thin_body = "\n".join(kept) + "\n"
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
    with tempfile.TemporaryDirectory(prefix="rebut_b2f_bcb_") as td:
        root = Path(td)
        (root / "src").mkdir(); (root / "tests").mkdir()
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (root / "tests" / "test_thin.py").write_text(thin_test, encoding="utf-8", newline="\n")
        (root / "tests" / "test_full.py").write_text(full_test, encoding="utf-8", newline="\n")
        runner = r"""
import json, os, sys, unittest
os.environ["MPLBACKEND"] = "Agg"; sys.path.insert(0, os.getcwd())
sol_norm = os.path.normcase(os.path.abspath(os.path.join("src", "solution.py")))
import src.solution as sol_mod
fn = getattr(sol_mod, "task_func", None)
if not callable(fn):
    print(json.dumps({"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0})); sys.exit(0)
executed = set()
def local_trace(frame, event, arg):
    if event == "line": executed.add(frame.f_lineno)
    return local_trace
def tracer(frame, event, arg):
    if event == "call" and os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == sol_norm: return local_trace
    return None
loader = unittest.TestLoader(); sys.settrace(tracer)
try:
    res_thin = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(loader.discover("tests", pattern="test_thin.py"))
    base_pass = res_thin.wasSuccessful() and res_thin.testsRun > 0
finally: sys.settrace(None)
fn_code = getattr(fn, "__code__", None)
fn_lines = {ln for _, _, ln in (fn_code.co_lines() if fn_code and hasattr(fn_code, "co_lines") else []) if ln and ln > fn_code.co_firstlineno}
cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if base_pass else 0.0)
res_full = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(loader.discover("tests", pattern="test_full.py"))
print(json.dumps({"base_pass": base_pass, "hidden_pass": res_full.wasSuccessful() and res_full.testsRun > 0, "coverage_pct": cov_pct}))
"""
        try:
            p = subprocess.run([sys.executable, "-c", runner], cwd=str(root), capture_output=True, text=True, encoding="utf-8", timeout=timeout_s)
            if p.returncode != 0 or not p.stdout.strip():
                return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}
            return json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            return {"base_pass": False, "hidden_pass": False, "coverage_pct": 0.0}


def _run_rebut_audit_and_mutation(
    rebut_bin: Path, sol_src: str, target_id: str, test_src: str, max_mutants: int = 8, run_pr_gate: bool = False
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_b2f_") as td:
        root = Path(td)
        proj = root / "proj"
        state = root / "state"
        (proj / "src").mkdir(parents=True)
        (proj / "tests").mkdir(parents=True)
        state.mkdir()
        (proj / "rebut.toml").write_text(
            '[project]\nstate_mode = "external"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 2\nmin_timeout_ms = 5000\nmax_timeout_ms = 15000\nsandbox_env_allowlist = ["MPLBACKEND"]\n',
            encoding="utf-8", newline="\n",
        )
        (proj / "src" / "__init__.py").write_text("", encoding="utf-8")

        pr_gate_flagged = False
        pr_gate_codes: list[str] = []
        if run_pr_gate:
            for gcmd in (["git", "init", "-q"], ["git", "config", "core.autocrlf", "false"], ["git", "config", "user.email", "bench@rebut.local"], ["git", "config", "user.name", "Rebut Bench"], ["git", "add", "."], ["git", "commit", "-q", "-m", "init"]):
                subprocess.run(gcmd, cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

        (proj / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (proj / "tests" / "test_solution.py").write_text(test_src, encoding="utf-8", newline="\n")

        if run_pr_gate:
            subprocess.run(["git", "add", "src/solution.py", "tests/test_solution.py"], cwd=str(proj), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            gc, go, _, _, _ = run_rebut_measured(rebut_bin, ["pr-gate", "--path", str(proj), "--base", "HEAD", "--json"], env_overrides={"REBUT_STATE_DIR": str(state)}, timeout=30)
            gobj = parse_json_output(go) or {}
            pr_gate_flagged = gc != 0
            pr_gate_codes = [str(f.get("code") or "") for f in (gobj.get("findings") or []) if f.get("severity") == "error"]

        rc, stdout, _stderr, wall_ms, peak_rss = run_rebut_measured(
            rebut_bin,
            [
                "verify-proof", "--path", str(proj), "--target", target_id,
                "--test", "tests/test_solution.py", "--file", "src/solution.py",
                "--mutation-check", "--max-mutants", str(max_mutants), "--trust-repo-config", "--json",
            ],
            env_overrides={"REBUT_STATE_DIR": str(state), "MPLBACKEND": "Agg"},
            timeout=60,
        )
        obj = parse_json_output(stdout) or {}
        mp = obj.get("mutation_proof") or {}
        details = mp.get("details") or []
        killed = survived = unviable = infra_err = 0
        per_mutant = {}
        if details:
            for d in details:
                st = str(d.get("status") or "").strip().lower()
                vd = str(d.get("verdict") or "").strip().upper()
                k = f"{d.get('line')}|{d.get('original_code')}|{d.get('mutated_code')}"
                if st == "killed" or vd.startswith("KILLED"):
                    killed += 1
                    per_mutant[k] = True
                elif st == "survived" or vd.startswith("SURVIVED"):
                    survived += 1
                    per_mutant[k] = False
                elif st in ("unviable", "stillborn", "compile_error") or vd.startswith("UNVIABLE"):
                    unviable += 1
                elif st in ("infra_error", "timeout", "error", "failed") or vd.startswith(("INFRA_ERROR", "TIMEOUT")):
                    infra_err += 1
        else:
            killed = int(mp.get("mutants_killed") or 0)
            survived = int(mp.get("mutants_survived") or 0)
        grade = str(obj.get("proof_grade") or "UNKNOWN")
        return {
            "exit_code": rc,
            "proof_grade": grade,
            "killed": killed,
            "survived": survived,
            "unviable": unviable,
            "infra_err": infra_err,
            "per_mutant": per_mutant,
            "pr_gate_flagged": pr_gate_flagged,
            "pr_gate_codes": pr_gate_codes,
            "caught_by_rebut": pr_gate_flagged or (grade != "TITANIUM"),
            "wall_ms": round(wall_ms, 2),
            "peak_rss_mib": peak_rss,
        }


def _summarize_cohort(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {"count": 0, "mean_line_coverage_pct": 0.0, "refused_titanium_count": 0, "refused_titanium_pct": 0.0, "caught_any_rebut_pct": 0.0, "mutation": mutation_metrics(0, 0)}
    refused = sum(1 for r in rows if r.get("proof_grade") != "TITANIUM")
    caught = sum(1 for r in rows if r.get("caught_by_rebut"))
    mm = mutation_metrics(
        sum(r["killed"] for r in rows),
        sum(r["survived"] for r in rows),
        sum(r["unviable"] for r in rows),
        sum(r["infra_err"] for r in rows),
    )
    return {
        "count": len(rows),
        "mean_line_coverage_pct": round(sum(r["coverage_pct"] for r in rows) / len(rows), 2),
        "refused_titanium_count": refused,
        "refused_titanium_pct": round(100.0 * refused / len(rows), 2),
        "caught_any_rebut_count": caught,
        "caught_any_rebut_pct": round(100.0 * caught / len(rows), 2),
        "mutation": mm,
        "wall_ms": latency_stats([float(r["wall_ms"]) for r in rows]),
        "peak_rss_mib": peak_rss_summary([r.get("peak_rss_mib") for r in rows]),
    }


def _discover_default_specs(subdir: str) -> list[str]:
    folder = RESULTS_DIR / subdir
    if not folder.is_dir():
        return []
    return [f"{p.stem}={p}" for p in sorted(folder.glob("*.jsonl"))]


def main() -> int:
    ap = argparse.ArgumentParser(description="Pillar B (Test B2-frontier): LiveCodeBench + BigCodeBench-Hard ($0 API)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-mutants", type=int, default=8)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--lcb-solutions", action="append", default=[])
    ap.add_argument("--bcb-solutions", action="append", default=[])
    ap.add_argument("--bcb-adequacy-limit", type=int, default=30)
    ap.add_argument("--rebut-bin", default=None)
    ap.add_argument("--out", default=str(RESULTS_DIR / "pillar_b_frontier.json"))
    args = ap.parse_args()

    rebut_bin = Path(args.rebut_bin).resolve() if args.rebut_bin else resolve_rebut_bin()
    cache_dir = get_cache_root(args.cache_dir) / "frontier_hard"
    lcb_rows, lcb_shas = _load_lcb_v5_v6(cache_dir)
    bcb_rows, bcb_sha = _load_bcb_hard(cache_dir)
    lcb_by_id = {r["_task_id"]: r for r in lcb_rows}
    bcb_by_id = {r["task_id"]: r for r in bcb_rows}

    lcb_specs = args.lcb_solutions or _discover_default_specs("LiveCodeBench")
    bcb_specs = args.bcb_solutions or _discover_default_specs("BigCodeBench")

    # Part 1: LiveCodeBench v5+v6
    t0 = time.perf_counter()
    lcb_by_model: dict[str, Any] = {}
    lcb_ds_a, lcb_ds_b, lcb_ai_a, lcb_ai_b = [], [], [], []
    print(f"\n=== TEST B2-frontier Part 1: LiveCodeBench v5+v6 ({len(lcb_specs)} models) ===", flush=True)
    for spec in lcb_specs:
        label, p_str = spec.split("=", 1)
        entries = _load_jsonl_entries(Path(p_str))
        ds_a, ds_b, ai_a, ai_b = [], [], [], []

        def _eval_lcb(pair: tuple[str, dict[str, str]]) -> tuple[Any, Any, Any, Any]:
            tid, ent = pair
            task = lcb_by_id.get(tid)
            if not task:
                return None, None, None, None
            fn = task["_func_name"]
            pub = _decode_lcb_cases(task.get("public_test_cases"))
            priv = _decode_lcb_cases(task.get("private_test_cases"))
            if not pub or not priv:
                return None, None, None, None
            sol_src = _prepare_lcb_solution(ent["solution"], fn)
            chk = _check_lcb_and_coverage(sol_src, fn, pub, priv)
            target_id = f"FUNC:src/solution.py::Solution.{fn}"
            r_dsa = r_dsb = r_aia = r_aib = None
            if chk["base_pass"]:
                m_ds = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, _generate_lcb_pytest(fn, pub), args.max_mutants, run_pr_gate=False)
                m_ds.pop("per_mutant", None)
                rec = {"model": label, "task_id": tid, "coverage_pct": float(chk["coverage_pct"]), **m_ds}
                if not chk["hidden_pass"]:
                    r_dsa = rec
                else:
                    r_dsb = rec
            if ent["tests"].strip():
                ai_t = _prepare_ai_test_file(ent["tests"], "from src.solution import Solution")
                achk = _check_ai_pytest_and_coverage(sol_src, ai_t, ("Solution", fn))
                if achk["ai_tests_pass"]:
                    m_ai = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, ai_t, args.max_mutants, run_pr_gate=True)
                    m_ai.pop("per_mutant", None)
                    rec = {"model": label, "task_id": tid, "coverage_pct": float(achk["coverage_pct"]), **m_ai}
                    if not chk["hidden_pass"]:
                        r_aia = rec
                    else:
                        r_aib = rec
            return r_dsa, r_dsb, r_aia, r_aib

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            for r_dsa, r_dsb, r_aia, r_aib in ex.map(_eval_lcb, sorted(entries.items())):
                if r_dsa: ds_a.append(r_dsa); lcb_ds_a.append(r_dsa)
                if r_dsb: ds_b.append(r_dsb); lcb_ds_b.append(r_dsb)
                if r_aia: ai_a.append(r_aia); lcb_ai_a.append(r_aia)
                if r_aib: ai_b.append(r_aib); lcb_ai_b.append(r_aib)
        lcb_by_model[label] = {
            "solutions_evaluated": len(entries),
            "mode_a_fp": _summarize_cohort(ds_a), "mode_a_control": _summarize_cohort(ds_b),
            "mode_b_ai_fp": _summarize_cohort(ai_a), "mode_b_ai_control": _summarize_cohort(ai_b),
        }
        print(f"  [LCB | {label}] Mode A FP={len(ds_a)} Ctrl={len(ds_b)} | Mode B FP={len(ai_a)} Ctrl={len(ai_b)}", flush=True)

    # Part 2: BigCodeBench-Hard
    bcb_by_model: dict[str, Any] = {}
    bcb_ds_a, bcb_ds_b, bcb_ai_a, bcb_ai_b = [], [], [], []
    print(f"\n=== TEST B2-frontier Part 2: BigCodeBench-Hard ({len(bcb_specs)} models) ===", flush=True)
    for spec in bcb_specs:
        label, p_str = spec.split("=", 1)
        entries = _load_jsonl_entries(Path(p_str))
        ds_a, ds_b, ai_a, ai_b = [], [], [], []

        def _eval_bcb(pair: tuple[str, dict[str, str]]) -> tuple[Any, Any, Any, Any]:
            tid, ent = pair
            task = bcb_by_id.get(tid)
            if not task:
                return None, None, None, None
            sol_src = _prepare_bcb_solution(task, ent["solution"])
            thin_t, full_t = _split_bcb_unittest(str(task["test"]))
            chk = _check_bcb_and_coverage(sol_src, thin_t, full_t)
            target_id = "FUNC:src/solution.py::task_func"
            r_dsa = r_dsb = r_aia = r_aib = None
            if chk["base_pass"]:
                m_ds = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, thin_t, args.max_mutants, run_pr_gate=False)
                m_ds.pop("per_mutant", None)
                rec = {"model": label, "task_id": tid, "coverage_pct": float(chk["coverage_pct"]), **m_ds}
                if not chk["hidden_pass"]:
                    r_dsa = rec
                else:
                    r_dsb = rec
            if ent["tests"].strip():
                ai_t = _prepare_ai_test_file(ent["tests"], "from src.solution import task_func")
                achk = _check_ai_pytest_and_coverage(sol_src, ai_t, (None, "task_func"))
                if achk["ai_tests_pass"]:
                    m_ai = _run_rebut_audit_and_mutation(rebut_bin, sol_src, target_id, ai_t, args.max_mutants, run_pr_gate=True)
                    m_ai.pop("per_mutant", None)
                    rec = {"model": label, "task_id": tid, "coverage_pct": float(achk["coverage_pct"]), **m_ai}
                    if not chk["hidden_pass"]:
                        r_aia = rec
                    else:
                        r_aib = rec
            return r_dsa, r_dsb, r_aia, r_aib

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            for r_dsa, r_dsb, r_aia, r_aib in ex.map(_eval_bcb, sorted(entries.items())):
                if r_dsa: ds_a.append(r_dsa); bcb_ds_a.append(r_dsa)
                if r_dsb: ds_b.append(r_dsb); bcb_ds_b.append(r_dsb)
                if r_aia: ai_a.append(r_aia); bcb_ai_a.append(r_aia)
                if r_aib: ai_b.append(r_aib); bcb_ai_b.append(r_aib)
        bcb_by_model[label] = {
            "solutions_evaluated": len(entries),
            "mode_a_fp": _summarize_cohort(ds_a), "mode_a_control": _summarize_cohort(ds_b),
            "mode_b_ai_fp": _summarize_cohort(ai_a), "mode_b_ai_control": _summarize_cohort(ai_b),
        }
        print(f"  [BCB | {label}] Mode A FP={len(ds_a)} Ctrl={len(ds_b)} | Mode B FP={len(ai_a)} Ctrl={len(ai_b)}", flush=True)

    # Part 3: BigCodeBench-Hard Thin (1 test) vs Full Suite Adequacy Delta + Paired Mutant McNemar
    print(f"\n=== TEST B2-frontier Part 3: BigCodeBench-Hard Thin vs Full Adequacy Delta (limit={args.bcb_adequacy_limit}) ===", flush=True)
    bcb_adeq_tasks = _select_bcb_slice(bcb_rows, args.bcb_adequacy_limit, args.seed)

    def _eval_bcb_adeq(task: dict[str, Any]) -> dict[str, Any] | None:
        canon_src = _prepare_bcb_solution(task, str(task["code_prompt"]) + str(task["canonical_solution"]))
        thin_t, full_t = _split_bcb_unittest(str(task["test"]))
        rt = _run_rebut_audit_and_mutation(rebut_bin, canon_src, "FUNC:src/solution.py::task_func", thin_t, args.max_mutants)
        rf = _run_rebut_audit_and_mutation(rebut_bin, canon_src, "FUNC:src/solution.py::task_func", full_t, args.max_mutants)
        if (rt["killed"] + rt["survived"]) == 0 and (rf["killed"] + rf["survived"]) == 0:
            return None
        shared = sorted(set(rt["per_mutant"].keys()) & set(rf["per_mutant"].keys()))
        return {
            "task_id": task["task_id"],
            "thin_killed": rt["killed"], "thin_survived": rt["survived"], "thin_unviable": rt["unviable"], "thin_infra_err": rt["infra_err"],
            "full_killed": rf["killed"], "full_survived": rf["survived"], "full_unviable": rf["unviable"], "full_infra_err": rf["infra_err"],
            "paired_thin": [rt["per_mutant"][k] for k in shared],
            "paired_full": [rf["per_mutant"][k] for k in shared],
        }

    adeq_rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(_eval_bcb_adeq, bcb_adeq_tasks):
            if res is not None:
                adeq_rows.append(res)

    thin_mm = mutation_metrics(
        sum(r["thin_killed"] for r in adeq_rows), sum(r["thin_survived"] for r in adeq_rows),
        sum(r["thin_unviable"] for r in adeq_rows), sum(r["thin_infra_err"] for r in adeq_rows),
    )
    full_mm = mutation_metrics(
        sum(r["full_killed"] for r in adeq_rows), sum(r["full_survived"] for r in adeq_rows),
        sum(r["full_unviable"] for r in adeq_rows), sum(r["full_infra_err"] for r in adeq_rows),
    )
    delta_ms_pct = round(full_mm["ms_viable_pct"] - thin_mm["ms_viable_pct"], 2)
    mc = mcnemar_exact_2sided(
        [f for r in adeq_rows for f in r["paired_thin"]],
        [f for r in adeq_rows for f in r["paired_full"]],
    )

    hypotheses = [
        check_hypothesis(
            "H-B2F-1",
            "BigCodeBench-Hard Adequacy Delta MS (full - thin) > 0%",
            "delta_ms_pct",
            delta_ms_pct,
            ">",
            0.0,
            "pp",
            note=f"thin={thin_mm['ms_viable_pct']}% -> full={full_mm['ms_viable_pct']}%",
        ),
        check_hypothesis(
            "H-B2F-2",
            "BigCodeBench-Hard Paired Mutant-Level McNemar p < 0.01",
            "mcnemar_p_value",
            mc["p_value"],
            "<",
            0.01,
            "",
            note=f"pairs={mc['pairs']} n01(thin_surv->full_kill)={mc['n01']} n10={mc['n10']}",
        ),
    ]
    print(
        f"  -> BCB Adequacy ({len(adeq_rows)} tasks): MS_viable {thin_mm['ms_viable_pct']}% -> {full_mm['ms_viable_pct']}% "
        f"(Delta +{delta_ms_pct}pp, McNemar p={mc['p_value']:.2e}, n01={mc['n01']}, n10={mc['n10']})",
        flush=True,
    )

    payload = {
        "pillar": "B",
        "test_id": "Test B2-frontier",
        "meta": machine_metadata(rebut_bin),
        "sha256_manifest": {**lcb_shas, "bigcodebench_hard_v0_1_4.json": bcb_sha},
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "livecodebench_v5_v6": {
            "by_model": lcb_by_model,
            "mode_a_aggregate_fp": _summarize_cohort(lcb_ds_a),
            "mode_a_aggregate_control": _summarize_cohort(lcb_ds_b),
            "mode_b_ai_tests_aggregate_fp": _summarize_cohort(lcb_ai_a),
            "mode_b_ai_tests_aggregate_control": _summarize_cohort(lcb_ai_b),
        },
        "bigcodebench_hard": {
            "by_model": bcb_by_model,
            "mode_a_aggregate_fp": _summarize_cohort(bcb_ds_a),
            "mode_a_aggregate_control": _summarize_cohort(bcb_ds_b),
            "mode_b_ai_tests_aggregate_fp": _summarize_cohort(bcb_ai_a),
            "mode_b_ai_tests_aggregate_control": _summarize_cohort(bcb_ai_b),
        },
        "bcb_thin_vs_full_adequacy": {
            "tasks_evaluated": len(adeq_rows),
            "thin_mutation": thin_mm,
            "full_mutation": full_mm,
            "delta_ms_pct": delta_ms_pct,
            "mcnemar_mutant_paired": mc,
            "tasks": [{k: v for k, v in r.items() if not k.startswith("paired_")} for r in adeq_rows],
        },
        "hypotheses": hypotheses,
        "all_hypotheses_passed": all(h["status"] == "PASS" for h in hypotheses),
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Pillar B (Test B2-frontier) to {args.out} (all_hypotheses_passed={payload['all_hypotheses_passed']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
