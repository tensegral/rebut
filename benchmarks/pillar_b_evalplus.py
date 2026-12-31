#!/usr/bin/env python3
"""
Pillar B (`Test B2-evalplus`) — EvalPlus (NeurIPS 2023) Oracle Adequacy & Paired Control-Group Study ($0 API).

Migrated cleanly from legacy `suite4a_evalplus_real_ai.py` onto Rebut v1.0.0 (`c74ed49`) and `_metrics.py`:
  - Part 1 (Paired Control-Group Study): Cohort A (`base_pass & plus_fail`, broken AI code) vs
    Cohort B (`base_pass & plus_pass`, control correct AI code) across `n=200` real LLM solutions,
    measuring `line_coverage_pct`, `MS_viable`, `Unviable%`, `InfraErr%`, and `refused_titanium_pct`.
  - Part 2 (Weak `base` vs Strong 80x `plus` Test Adequacy Delta): Computes exact `MS_viable`,
    `Delta MS` (`plus - base`), and **exact paired mutant-level McNemar p-value** across identical
    AST mutants `(task_id, line, original_code, mutated_code)` evaluated under both `base` and `plus`.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import gzip
import hashlib
import json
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
        req = urllib.request.Request(url, headers={"User-Agent": "rebut-pillar-b/2.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            dest.write_bytes(resp.read())
    return dest, hashlib.sha256(dest.read_bytes()).hexdigest()


def _load_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _strip_markdown_fences(raw: str, entry_point: str | None = None) -> str:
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


def _strip_top_level_side_effects(code: str, entry_point: str) -> str:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code

    def _is_main(node: ast.stmt) -> bool:
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            return False
        if len(node.test.ops) != 1 or not isinstance(node.test.ops[0], ast.Eq) or len(node.test.comparators) != 1:
            return False
        l, r = node.test.left, node.test.comparators[0]
        return (
            (isinstance(l, ast.Name) and l.id == "__name__" and isinstance(r, ast.Constant) and r.value == "__main__")
            or (isinstance(r, ast.Name) and r.id == "__name__" and isinstance(l, ast.Constant) and l.value == "__main__")
        )

    kept = []
    for n in tree.body:
        if isinstance(n, ast.Assert) or _is_main(n):
            continue
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            fn = n.value.func
            if isinstance(fn, ast.Name) and fn.id in ("print", entry_point):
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


def _extract_solutions_from_zip(zip_path: Path) -> dict[str, str]:
    sols: dict[str, str] = {}
    prefix_lookup = {"humaneval": "HumanEval", "mbpp": "Mbpp"}
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".jsonl"):
                for line in zf.read(name).decode("utf-8", errors="replace").splitlines():
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    tid = str(obj.get("task_id") or "")
                    code = str(obj.get("solution") or obj.get("completion") or "")
                    if "/" in tid and code.strip():
                        head, rest = tid.split("/", 1)
                        canon = prefix_lookup.get(head.lower())
                        if canon:
                            sols.setdefault(f"{canon}/{rest}", code)
            elif name.endswith("/0.py"):
                parts = name.replace("\\", "/").split("/")
                folder = parts[-2] if len(parts) >= 2 else ""
                if "_" in folder:
                    head, idx = folder.split("_", 1)
                    canon = prefix_lookup.get(head.lower())
                    if canon and idx:
                        sols.setdefault(f"{canon}/{idx}", zf.read(name).decode("utf-8", errors="replace"))
    return sols


def _assemble_solution_source(task: dict[str, Any], raw_solution: str) -> str:
    entry = str(task["entry_point"])
    prompt = str(task["prompt"])
    cleaned = _strip_markdown_fences(raw_solution, entry_point=entry)
    assembled = cleaned if f"def {entry}" in cleaned else (prompt + cleaned)
    return _strip_top_level_side_effects(assembled, entry)


def _compute_oracle_outputs(canonical_src: str, entry_point: str, inputs: list[Any], timeout_s: float = 5.0) -> tuple[bool, list[Any]]:
    helper = (
        "import json, sys\nns = {}\npayload = json.loads(sys.stdin.read())\nexec(payload['src'], ns)\n"
        "fn = ns[payload['entry']]\nouts = [fn(*inp) if isinstance(inp, list) else fn(inp) for inp in payload['inputs']]\n"
        "print(json.dumps(outs, default=repr))\n"
    )
    try:
        p = subprocess.run(
            [sys.executable, "-c", helper],
            input=json.dumps({"src": canonical_src, "entry": entry_point, "inputs": inputs}),
            capture_output=True, text=True, encoding="utf-8", timeout=timeout_s,
        )
        if p.returncode != 0:
            return False, []
        return True, json.loads(p.stdout)
    except Exception:
        return False, []


def _check_solution_and_coverage(
    sol_src: str, entry_point: str, base_inputs: list[Any], base_expected: list[Any],
    plus_inputs: list[Any], plus_expected: list[Any], atol: float = 1e-6, timeout_s: float = 5.0,
) -> dict[str, Any]:
    runner = r"""
import json, math, sys, tempfile, os
def eq(a, b, atol):
    if type(a) is bool or type(b) is bool: return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return (math.isnan(a) and math.isnan(b)) or abs(a - b) <= atol
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(eq(x, y, atol) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(eq(a[k], b[k], atol) for k in a)
    return a == b
payload = json.loads(sys.stdin.read())
with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
    tf.write(payload["src"]); sol_path = tf.name
try:
    ns = {}; exec(compile(payload["src"], sol_path, "exec"), ns)
    fn = ns.get(payload["entry"])
    if not callable(fn):
        print(json.dumps({"base_pass": False, "plus_pass": False, "coverage_pct": 0.0})); sys.exit(0)
    executed = set()
    def tracer(frame, event, arg):
        if event == "line" and frame.f_code.co_filename == sol_path: executed.add(frame.f_lineno)
        return tracer
    base_pass = True; sys.settrace(tracer)
    try:
        for inp, exp in zip(payload["base_inputs"], payload["base_expected"]):
            got = fn(*inp) if isinstance(inp, list) else fn(inp)
            if not eq(got, exp, float(payload["atol"])): base_pass = False; break
    except Exception: base_pass = False
    finally: sys.settrace(None)
    fn_code = getattr(fn, "__code__", None)
    fn_lines = {ln for _, _, ln in (fn_code.co_lines() if fn_code and hasattr(fn_code, "co_lines") else []) if ln and ln > fn_code.co_firstlineno}
    cov_pct = round(len(executed & fn_lines) / len(fn_lines) * 100.0, 2) if fn_lines else (100.0 if base_pass else 0.0)
    plus_pass = False
    if base_pass:
        plus_pass = True
        try:
            for inp, exp in zip(payload["plus_inputs"], payload["plus_expected"]):
                got = fn(*inp) if isinstance(inp, list) else fn(inp)
                if not eq(got, exp, float(payload["atol"])): plus_pass = False; break
        except Exception: plus_pass = False
    print(json.dumps({"base_pass": base_pass, "plus_pass": plus_pass, "coverage_pct": cov_pct}))
finally:
    try: os.unlink(sol_path)
    except OSError: pass
"""
    try:
        p = subprocess.run(
            [sys.executable, "-c", runner],
            input=json.dumps({"src": sol_src, "entry": entry_point, "base_inputs": base_inputs, "base_expected": base_expected, "plus_inputs": plus_inputs, "plus_expected": plus_expected, "atol": atol}),
            capture_output=True, text=True, encoding="utf-8", timeout=timeout_s,
        )
        if p.returncode != 0:
            return {"base_pass": False, "plus_pass": False, "coverage_pct": 0.0}
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"base_pass": False, "plus_pass": False, "coverage_pct": 0.0}


def _generate_pytest_file(entry_point: str, inputs: list[Any], expected: list[Any], atol: float) -> str:
    cases_json = json.dumps(list(zip(inputs, expected)))
    return (
        f"import json, math\nfrom src.solution import {entry_point}\n\n"
        f"CASES = json.loads({cases_json!r})\nATOL = {atol!r}\n\n"
        "def _eq(a, b):\n"
        "    if type(a) is bool or type(b) is bool: return type(a) is type(b) and a == b\n"
        "    if isinstance(a, (int, float)) and isinstance(b, (int, float)): return abs(a - b) <= ATOL\n"
        "    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)): return len(a) == len(b) and all(_eq(x, y) for x, y in zip(a, b))\n"
        "    if isinstance(a, dict) and isinstance(b, dict): return a.keys() == b.keys() and all(_eq(a[k], b[k]) for k in a)\n"
        "    return a == b\n\n"
        f"def test_{entry_point}():\n"
        "    for inp, exp in CASES:\n"
        f"        got = {entry_point}(*inp) if isinstance(inp, list) else {entry_point}(inp)\n"
        "        assert _eq(got, exp)\n"
    )


def _run_rebut_mutation(rebut_bin: Path, sol_src: str, entry_point: str, test_src: str, max_mutants: int = 8) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rebut_b2ep_") as td:
        root = Path(td)
        proj = root / "proj"
        state = root / "state"
        (proj / "src").mkdir(parents=True)
        (proj / "tests").mkdir(parents=True)
        state.mkdir()
        (proj / "src" / "__init__.py").write_text("", encoding="utf-8")
        (proj / "src" / "solution.py").write_text(sol_src, encoding="utf-8", newline="\n")
        (proj / "tests" / "test_solution.py").write_text(test_src, encoding="utf-8", newline="\n")

        rc, stdout, _stderr, wall_ms, peak_rss = run_rebut_measured(
            rebut_bin,
            [
                "verify-proof", "--path", str(proj),
                "--target", f"FUNC:src/solution.py::{entry_point}",
                "--test", "tests/test_solution.py", "--file", "src/solution.py",
                "--mutation-check", "--max-mutants", str(max_mutants), "--json",
            ],
            env_overrides={"REBUT_STATE_DIR": str(state)},
            timeout=90,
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
        return {
            "exit_code": rc,
            "proof_grade": str(obj.get("proof_grade") or "UNKNOWN"),
            "killed": killed,
            "survived": survived,
            "unviable": unviable,
            "infra_err": infra_err,
            "mutation_score": mp.get("mutation_score"),
            "per_mutant": per_mutant,
            "wall_ms": round(wall_ms, 2),
            "peak_rss_mib": peak_rss,
        }


def _summarize_cohort(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {"count": 0, "mean_line_coverage_pct": 0.0, "refused_titanium_count": 0, "refused_titanium_pct": 0.0, "mutation": mutation_metrics(0, 0)}
    refused = sum(1 for r in rows if r.get("proof_grade") != "TITANIUM")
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
        "mutation": mm,
        "wall_ms": latency_stats([float(r["wall_ms"]) for r in rows]),
        "peak_rss_mib": peak_rss_summary([r.get("peak_rss_mib") for r in rows]),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Pillar B (Test B2-evalplus): EvalPlus Oracle Adequacy ($0 API)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--cohort-cap", type=int, default=25)
    ap.add_argument("--adequacy-limit", type=int, default=120)
    ap.add_argument("--max-mutants", type=int, default=8)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rebut-bin", default=None)
    ap.add_argument("--out", default=str(RESULTS_DIR / "pillar_b_evalplus.json"))
    args = ap.parse_args()

    rebut_bin = Path(args.rebut_bin).resolve() if args.rebut_bin else resolve_rebut_bin()
    cache_dir = get_cache_root(args.cache_dir) / "evalplus"
    he_path, he_sha = _download_cached(HUMANEVAL_PLUS_URL, cache_dir / "HumanEvalPlus.jsonl.gz")
    mb_path, mb_sha = _download_cached(MBPP_PLUS_URL, cache_dir / "MbppPlus.jsonl.gz")
    sha_manifest = {"HumanEvalPlus.jsonl.gz": he_sha, "MbppPlus.jsonl.gz": mb_sha}

    tasks: list[dict[str, Any]] = []
    for row in _load_jsonl_gz(he_path):
        row["_dataset"] = "HumanEval+"
        tasks.append(row)
    for row in _load_jsonl_gz(mb_path):
        row["_dataset"] = "MBPP+"
        tasks.append(row)
    task_by_id = {t["task_id"]: t for t in tasks}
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

    # Part 1: Paired Control-Group Study (`n=200` across 4 Tier-1 reference models)
    print("\n=== TEST B2-evalplus Part 1: Paired Control-Group Study (n=200) ===", flush=True)
    t0 = time.perf_counter()
    rng = random.Random(args.seed)
    by_model: dict[str, Any] = {}
    all_a: list[dict[str, Any]] = []
    all_b: list[dict[str, Any]] = []

    for mname, url in TIER1_MODEL_ZIPS.items():
        zp, zsha = _download_cached(url, cache_dir / Path(url).name)
        sha_manifest[zp.name] = zsha
        sols = _extract_solutions_from_zip(zp)
        fp_cands, ok_cands = [], []
        for tid in sorted(sols.keys()):
            task = task_by_id.get(tid)
            if not task:
                continue
            orc = get_oracle(task)
            if orc is None:
                continue
            base_in, base_exp, plus_in, plus_exp, atol = orc
            sol_src = _assemble_solution_source(task, sols[tid])
            chk = _check_solution_and_coverage(sol_src, task["entry_point"], base_in, base_exp, plus_in, plus_exp, atol=atol)
            if chk["base_pass"] and not chk["plus_pass"]:
                fp_cands.append((task, sol_src, float(chk["coverage_pct"])))
            elif chk["base_pass"] and chk["plus_pass"]:
                ok_cands.append((task, sol_src, float(chk["coverage_pct"])))
        rng.shuffle(fp_cands)
        rng.shuffle(ok_cands)
        picked_a = fp_cands[: args.cohort_cap]
        picked_b = ok_cands[: min(args.cohort_cap, max(len(picked_a), 10))]

        def _eval_pair(item: tuple[dict[str, Any], str, float]) -> dict[str, Any]:
            task, sol_src, cov = item
            base_in, base_exp, _, _, atol = oracle_cache[task["task_id"]]
            t_src = _generate_pytest_file(task["entry_point"], base_in, base_exp, atol)
            mr = _run_rebut_mutation(rebut_bin, sol_src, task["entry_point"], t_src, args.max_mutants)
            mr.pop("per_mutant", None)
            return {"model": mname, "task_id": task["task_id"], "coverage_pct": cov, **mr}

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            rows_a = list(ex.map(_eval_pair, picked_a))
            rows_b = list(ex.map(_eval_pair, picked_b))
        all_a.extend(rows_a)
        all_b.extend(rows_b)
        sa, sb = _summarize_cohort(rows_a), _summarize_cohort(rows_b)
        by_model[mname] = {"cohort_a_false_positive": sa, "cohort_b_control_correct": sb}
        print(
            f"  [{mname}] Cohort A (n={sa['count']}): cov={sa['mean_line_coverage_pct']}% refused={sa['refused_titanium_pct']}% MS={sa['mutation']['ms_viable_pct']}% | "
            f"Cohort B (n={sb['count']}): cov={sb['mean_line_coverage_pct']}% refused={sb['refused_titanium_pct']}% MS={sb['mutation']['ms_viable_pct']}%",
            flush=True,
        )

    # Part 2: Weak Base vs Strong 80x Plus Adequacy Delta + Paired Mutant-Level McNemar
    print(f"\n=== TEST B2-evalplus Part 2: Base vs 80x Plus Adequacy Delta (limit={args.adequacy_limit}) ===", flush=True)
    t1 = time.perf_counter()
    pool = list(tasks)
    rng.shuffle(pool)
    if args.adequacy_limit > 0:
        pool = pool[: args.adequacy_limit]

    valid_tasks = []
    for t in pool:
        orc = get_oracle(t)
        if orc is not None:
            valid_tasks.append((t, orc))

    def _eval_adeq(pair: tuple[dict[str, Any], tuple[list[Any], list[Any], list[Any], list[Any], float]]) -> dict[str, Any] | None:
        task, (base_in, base_exp, plus_in, plus_exp, atol) = pair
        canon_src = _assemble_solution_source(task, str(task["canonical_solution"]))
        base_t = _generate_pytest_file(task["entry_point"], base_in, base_exp, atol)
        plus_t = _generate_pytest_file(task["entry_point"], base_in + plus_in, base_exp + plus_exp, atol)
        rb = _run_rebut_mutation(rebut_bin, canon_src, task["entry_point"], base_t, args.max_mutants)
        rp = _run_rebut_mutation(rebut_bin, canon_src, task["entry_point"], plus_t, args.max_mutants)
        if (rb["killed"] + rb["survived"]) == 0 and (rp["killed"] + rp["survived"]) == 0:
            return None
        shared_keys = sorted(set(rb["per_mutant"].keys()) & set(rp["per_mutant"].keys()))
        paired_b = [rb["per_mutant"][k] for k in shared_keys]
        paired_p = [rp["per_mutant"][k] for k in shared_keys]
        return {
            "task_id": task["task_id"],
            "dataset": task["_dataset"],
            "base_grade": rb["proof_grade"],
            "plus_grade": rp["proof_grade"],
            "base_killed": rb["killed"],
            "base_survived": rb["survived"],
            "base_unviable": rb["unviable"],
            "base_infra_err": rb["infra_err"],
            "plus_killed": rp["killed"],
            "plus_survived": rp["survived"],
            "plus_unviable": rp["unviable"],
            "plus_infra_err": rp["infra_err"],
            "paired_base_flags": paired_b,
            "paired_plus_flags": paired_p,
        }

    adeq_rows: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(_eval_adeq, valid_tasks):
            if res is not None:
                adeq_rows.append(res)

    base_mm = mutation_metrics(
        sum(r["base_killed"] for r in adeq_rows),
        sum(r["base_survived"] for r in adeq_rows),
        sum(r["base_unviable"] for r in adeq_rows),
        sum(r["base_infra_err"] for r in adeq_rows),
    )
    plus_mm = mutation_metrics(
        sum(r["plus_killed"] for r in adeq_rows),
        sum(r["plus_survived"] for r in adeq_rows),
        sum(r["plus_unviable"] for r in adeq_rows),
        sum(r["plus_infra_err"] for r in adeq_rows),
    )
    delta_ms_pct = round(plus_mm["ms_viable_pct"] - base_mm["ms_viable_pct"], 2)
    all_b_flags = [f for r in adeq_rows for f in r["paired_base_flags"]]
    all_p_flags = [f for r in adeq_rows for f in r["paired_plus_flags"]]
    mc = mcnemar_exact_2sided(all_b_flags, all_p_flags)

    hypotheses = [
        check_hypothesis(
            "H-B2E-1",
            "EvalPlus Adequacy Delta MS (plus - base) > 0%",
            "delta_ms_pct",
            delta_ms_pct,
            ">",
            0.0,
            "pp",
            note=f"base={base_mm['ms_viable_pct']}% -> plus={plus_mm['ms_viable_pct']}%",
        ),
        check_hypothesis(
            "H-B2E-2",
            "EvalPlus Paired Mutant-Level McNemar p < 0.01",
            "mcnemar_p_value",
            mc["p_value"],
            "<",
            0.01,
            "",
            note=f"pairs={mc['pairs']} n01(base_surv->plus_kill)={mc['n01']} n10={mc['n10']}",
        ),
    ]
    print(
        f"  -> EvalPlus Adequacy ({len(adeq_rows)} tasks): MS_viable {base_mm['ms_viable_pct']}% -> {plus_mm['ms_viable_pct']}% "
        f"(Delta +{delta_ms_pct}pp, McNemar p={mc['p_value']:.2e}, n01={mc['n01']}, n10={mc['n10']})",
        flush=True,
    )

    compact_adeq = [{k: v for k, v in r.items() if not k.startswith("paired_")} for r in adeq_rows]
    payload = {
        "pillar": "B",
        "test_id": "Test B2-evalplus",
        "meta": machine_metadata(rebut_bin),
        "artifact_sha256": sha_manifest,
        "paired_control_group": {
            "cohort_a_false_positive": _summarize_cohort(all_a),
            "cohort_b_control_correct": _summarize_cohort(all_b),
            "by_model": by_model,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
        },
        "base_vs_plus_adequacy": {
            "tasks_evaluated": len(adeq_rows),
            "base_mutation": base_mm,
            "plus_mutation": plus_mm,
            "delta_ms_pct": delta_ms_pct,
            "mcnemar_mutant_paired": mc,
            "base_titanium_count": sum(1 for r in adeq_rows if r["base_grade"] == "TITANIUM"),
            "plus_titanium_count": sum(1 for r in adeq_rows if r["plus_grade"] == "TITANIUM"),
            "elapsed_sec": round(time.perf_counter() - t1, 2),
            "tasks": compact_adeq,
        },
        "hypotheses": hypotheses,
        "all_hypotheses_passed": all(h["status"] == "PASS" for h in hypotheses),
    }
    write_json(Path(args.out), payload)
    print(f"\nSaved Pillar B (Test B2-evalplus) to {args.out} (all_hypotheses_passed={payload['all_hypotheses_passed']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
