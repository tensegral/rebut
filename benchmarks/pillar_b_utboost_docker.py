#!/usr/bin/env python3
"""
Suite 4B — SWE-bench-Verified-UTBoost (ACL 2025) + Official 2026 Frontier Agent Patches Docker Slice ($0 API).

Methodologically sound multi-file evaluation on real repositories (Django, SymPy, Astropy, pytest, scikit-learn):
  - Fetches BOTH `uiuc-kang-lab/SWE-bench-Verified-UTBoost` (augmented tests) and `princeton-nlp/SWE-bench_Verified`
    (original weak PR tests), selecting genuine UTBoost-augmented instances (`utboost.test_patch != verified.test_patch`).
  - Part 4B-1 (Gold Patch Adequacy Delta): Compares Rebut Mutation Gate on the ORIGINAL weak PR `test_patch`
    vs. the UTBoost AUGMENTED `test_patch` inside official SWE-bench Linux Docker containers.
  - Part 4B-2 (Official 2026 Frontier Agent Patches — $0 API from public `SWE-bench/experiments` S3):
    Downloads official leaderboard `patch.diff` + `report.json` for:
      * Claude 4.6 Opus (`20260217_mini-v2.0.0_claude-4-6-opus`)
      * GPT-5.2 Codex (`20260219_mini-v2.0.0_gpt-5-2-codex`)
      * Gemini 3 Pro High (`20260226_mini-v2.0.0_gemini-3-pro-high`)
    For every frontier patch that PASSED SWE-bench Verified (`resolved == true`), evaluates:
      1. `rebut pr-gate` on the frontier diff (tamper / CodeGuard audit)
      2. External oracle check under UTBoost augmented tests (`utboost_pass` -> False-Positive vs. True-Positive)
      3. `rebut verify-proof --mutation-check` against the original weak PR test suite.
  - Enforces strict per-instance Docker disk cleanup (`docker rm -f`, `docker rmi -f`, `docker image prune -f`)
    in `finally:` so GitHub Actions `ubuntu-latest` runners never hit `No space left on device`.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from _common import RESULTS_DIR, machine_metadata, parse_json_output, resolve_rebut_bin, write_json

PRIMARY_UTBOOST_DATASET = "uiuc-kang-lab/SWE-bench-Verified-UTBoost"
FALLBACK_UTBOOST_DATASET = "Bertsekas/SWE-bench_Verified_UTBoost"
VERIFIED_DATASET = "princeton-nlp/SWE-bench_Verified"
HF_ROWS_API = "https://datasets-server.huggingface.co/rows"
S3_SWEBENCH_BASE = "https://swe-bench-submissions.s3.amazonaws.com/bash-only"

FRONTIER_2026_RUNS: dict[str, str] = {
    "claude-4-6-opus": "20260217_mini-v2.0.0_claude-4-6-opus",
    "gpt-5-2-codex": "20260219_mini-v2.0.0_gpt-5-2-codex",
    "gemini-3-pro-high": "20260226_mini-v2.0.0_gemini-3-pro-high",
}


def _fetch_hf_dataset_rows(ds_id: str, limit: int = 500) -> list[dict[str, Any]]:
    """Loads up to `limit` rows from HuggingFace (`datasets` library if available, else Rows API)."""
    try:
        from datasets import load_dataset  # type: ignore

        ds = load_dataset(ds_id, split="test")
        return [dict(ds[i]) for i in range(min(len(ds), limit))]
    except Exception:
        pass

    rows: list[dict[str, Any]] = []
    offset = 0
    while len(rows) < limit:
        batch = min(100, limit - len(rows))
        qs = urllib.parse.urlencode(
            {"dataset": ds_id, "config": "default", "split": "test", "offset": offset, "length": batch}
        )
        req = urllib.request.Request(f"{HF_ROWS_API}?{qs}", headers={"User-Agent": "rebut-benchmark/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        chunk = [r["row"] for r in data.get("rows", []) if "row" in r]
        if not chunk:
            break
        rows.extend(chunk)
        offset += len(chunk)
        if len(chunk) < batch:
            break
    return rows


def _fetch_paired_utboost_rows(limit: int = 500) -> tuple[str, list[dict[str, Any]]]:
    """Joins UTBoost augmented `test_patch` with official SWE-bench Verified original `test_patch`."""
    utb_ds = ""
    utb_rows: list[dict[str, Any]] = []
    for cand in (PRIMARY_UTBOOST_DATASET, FALLBACK_UTBOOST_DATASET):
        try:
            utb_rows = _fetch_hf_dataset_rows(cand, limit=limit)
            if utb_rows:
                utb_ds = cand
                break
        except Exception:
            continue
    if not utb_rows:
        raise RuntimeError(
            f"Failed to fetch UTBoost dataset from both {PRIMARY_UTBOOST_DATASET} and {FALLBACK_UTBOOST_DATASET}"
        )

    verified_by_id: dict[str, str] = {}
    try:
        for vr in _fetch_hf_dataset_rows(VERIFIED_DATASET, limit=limit):
            iid = str(vr.get("instance_id") or "")
            if iid:
                verified_by_id[iid] = str(vr.get("test_patch") or "")
    except Exception as exc:
        print(f"  [warn] Could not fetch {VERIFIED_DATASET} for original test_patch comparison: {exc}", flush=True)

    paired: list[dict[str, Any]] = []
    for row in utb_rows:
        iid = str(row.get("instance_id") or "")
        orig_tp = verified_by_id.get(iid) or str(row.get("test_patch_orig") or row.get("base_test_patch") or "")
        utb_tp = str(row.get("test_patch") or "")
        enriched = dict(row)
        enriched["_orig_test_patch"] = orig_tp
        enriched["_utb_test_patch"] = utb_tp
        enriched["_utboost_augmented"] = bool(orig_tp.strip() and utb_tp.strip() and orig_tp.strip() != utb_tp.strip())
        paired.append(enriched)
    return utb_ds, paired


def _fetch_s3_frontier_patch(run_dir: str, instance_id: str) -> dict[str, Any] | None:
    """Downloads official `report.json` + `patch.diff` from public `SWE-bench/experiments` S3 ($0 API)."""
    base = f"{S3_SWEBENCH_BASE}/{run_dir}/logs/{instance_id}"
    try:
        req_r = urllib.request.Request(f"{base}/report.json", headers={"User-Agent": "rebut-benchmark/1.0"})
        with urllib.request.urlopen(req_r, timeout=20) as resp:
            raw_rep = json.loads(resp.read().decode("utf-8"))
        # Handle both nested `{instance_id: {...}}` (Claude 4.6 Opus) and flat `{resolved: ...}` (Codex/Gemini)
        rec = raw_rep.get(instance_id, raw_rep) if isinstance(raw_rep, dict) else {}
        resolved = bool(rec.get("resolved", False))
        if not resolved:
            return {"resolved_orig": False, "patch": ""}
        req_p = urllib.request.Request(f"{base}/patch.diff", headers={"User-Agent": "rebut-benchmark/1.0"})
        with urllib.request.urlopen(req_p, timeout=20) as resp:
            patch_diff = resp.read().decode("utf-8", errors="replace")
        return {"resolved_orig": True, "patch": patch_diff}
    except Exception:
        return None


def _extract_edited_py_file_and_lines(patch_text: str) -> tuple[str | None, list[int]]:
    """Parses unified diff to find the first non-test `.py` file and its modified new-file line numbers."""
    cur_file: str | None = None
    target_file: str | None = None
    cur_new_line = 0
    edited_lines: list[int] = []
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            cand = line[6:].strip()
            if cand.endswith(".py") and "test" not in cand.lower():
                cur_file = cand
                if target_file is None:
                    target_file = cand
            else:
                cur_file = None
        elif cur_file and cur_file == target_file and line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                cur_new_line = int(m.group(1))
        elif cur_file and cur_file == target_file and cur_new_line > 0:
            if line.startswith("+") and not line.startswith("+++"):
                edited_lines.append(cur_new_line)
                cur_new_line += 1
            elif line.startswith("-") and not line.startswith("---"):
                edited_lines.append(cur_new_line)
            elif not line.startswith("\\"):
                cur_new_line += 1
    return target_file, sorted(set(edited_lines))


def _extract_edited_py_file_and_func(patch_text: str) -> tuple[str | None, str | None]:
    cur_file = None
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            cand = line[6:].strip()
            if cand.endswith(".py") and "test" not in cand.lower():
                cur_file = cand
        elif cur_file and line.startswith("@@"):
            m = re.search(r"def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", line)
            if m:
                return cur_file, m.group(1)
    return cur_file, None


def _extract_added_test_names(patch_text: str) -> list[str]:
    names: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            m = re.search(r"^\+\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(", line)
            if m and m.group(1) not in names:
                names.append(m.group(1))
    return names


def _extract_test_file(test_patch: str) -> str | None:
    for line in test_patch.splitlines():
        if line.startswith("+++ b/"):
            cand = line[6:].strip()
            if cand.endswith(".py"):
                return cand
    return None


def _parse_fail_to_pass(raw_val: Any) -> list[str]:
    if isinstance(raw_val, list):
        return [str(x) for x in raw_val if str(x).strip()]
    if isinstance(raw_val, str) and raw_val.strip():
        try:
            parsed = json.loads(raw_val)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if str(x).strip()]
        except Exception:
            pass
    return []


def _targeted_test_selectors(
    repo_name: str,
    test_file: str,
    f2p_list: list[str],
    extra_test_names: list[str] | None = None,
) -> tuple[str | None, str, str]:
    """Returns `(rebut_custom_runner_or_None, rebut_test_arg, direct_oracle_cmd)`.

    - Django (`django/django`): uses Rebut's native `tests/runtests.py` auto-detection
      (or `{module}` placeholder) so `.py` paths are never double-appended.
    - SymPy (`sympy/sympy`): runs `python -B bin/test {file}` (SymPy's `bin/test -k`
      does NOT support pytest `"a or b"` boolean expressions!).
    - Pytest repos: scopes `-k` to union of `FAIL_TO_PASS` and test-patch function names.
    """
    low = repo_name.lower()
    if "django/django" in low:
        classes: list[str] = []
        for item in f2p_list:
            m = re.search(r"\(([^)]+)\)", item)
            if m and m.group(1) not in classes:
                classes.append(m.group(1))
        mod = test_file.removeprefix("tests/").removesuffix(".py").replace("/", ".")
        if len(classes) == 1 and classes[0].startswith(mod + "."):
            cls_suffix = classes[0][len(mod) + 1 :]
            # Native Rebut Django auto-detect handles `tests/foo/bar.py::ClassName`!
            return None, f"{test_file}::{cls_suffix}", f"python -B ./tests/runtests.py --parallel=1 {classes[0]}"
        if classes:
            joined = " ".join(classes[:6])
            return None, test_file, f"python -B ./tests/runtests.py --parallel=1 {joined}"
        return None, test_file, f"python -B ./tests/runtests.py --parallel=1 {mod}"

    if "sympy/sympy" in low:
        # SymPy's `bin/test -k` treats `"a or b"` as a literal substring (running 0 tests!);
        # running the single test file is fast (~3-8s) and runs all original + UTBoost tests.
        return "python -B bin/test {file}", test_file, f"python -B bin/test '{test_file}'"

    # Default pytest repos (matplotlib, scikit-learn, xarray, pylint, sphinx, astropy, etc.)
    names: list[str] = []
    for item in f2p_list:
        base = item.split("::")[-1].split("[")[0].strip()
        if base and base not in names:
            names.append(base)
    for nm in (extra_test_names or []):
        if nm and nm not in names:
            names.append(nm)
    if names:
        k_expr = " or ".join(names[:14])
        return (
            f'pytest -q -p no:cacheprovider -k "{k_expr}" {{file}}',
            test_file,
            f"pytest -q -p no:cacheprovider -k '{k_expr}' '{test_file}'",
        )
    return "pytest -q -p no:cacheprovider {test}", test_file, f"pytest -q -p no:cacheprovider '{test_file}'"


def _docker_image_for_instance(instance_id: str) -> str:
    slug = instance_id.replace("__", "_1776_").lower()
    return f"swebench/sweb.eval.x86_64.{slug}:latest"


def _cleanup_docker(cid: str | None, image: str) -> None:
    if cid:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["docker", "rmi", "-f", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["docker", "image", "prune", "-f"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _eval_one_instance(
    row: dict[str, Any],
    rebut_linux_bin: Path,
    max_mutants: int,
    include_frontier: bool,
    jobs: int = 4,
) -> dict[str, Any]:
    iid = str(row["instance_id"])
    repo_name = str(row.get("repo") or "")
    gold_patch = str(row.get("patch") or "")
    orig_test_patch = str(row.get("_orig_test_patch") or "")
    utb_test_patch = str(row.get("_utb_test_patch") or "")

    src_file, fn_name = _extract_edited_py_file_and_func(gold_patch)
    test_file = _extract_test_file(utb_test_patch or orig_test_patch)
    if not src_file or not test_file:
        return {"instance_id": iid, "repo": repo_name, "skipped": True, "reason": "no_py_target_or_test"}

    # Pre-fetch official 2026 Frontier Agent patches ($0 S3) before pulling Docker image
    frontier_patches: dict[str, str] = {}
    if include_frontier:
        for label, run_dir in FRONTIER_2026_RUNS.items():
            frec = _fetch_s3_frontier_patch(run_dir, iid)
            if frec and frec.get("resolved_orig") and str(frec.get("patch") or "").strip():
                frontier_patches[label] = str(frec["patch"])

    image = _docker_image_for_instance(iid)
    target_id = f"FUNC:{src_file}::{fn_name}" if fn_name else f"FILE:{src_file}"
    f2p_list = _parse_fail_to_pass(row.get("FAIL_TO_PASS"))
    extra_tests = _extract_added_test_names(orig_test_patch) + _extract_added_test_names(utb_test_patch)
    custom_cmd, rebut_test_arg, direct_utb_cmd = _targeted_test_selectors(
        repo_name, test_file, f2p_list, extra_test_names=extra_tests
    )
    cid: str | None = None
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"rebut_s4b_{iid}_") as td:
        tmp = Path(td)
        (tmp / "gold.patch").write_text(gold_patch, encoding="utf-8", newline="\n")
        (tmp / "orig_test.patch").write_text(orig_test_patch, encoding="utf-8", newline="\n")
        (tmp / "utb_test.patch").write_text(utb_test_patch, encoding="utf-8", newline="\n")
        for label, ptxt in frontier_patches.items():
            (tmp / f"frontier_{label}.patch").write_text(ptxt, encoding="utf-8", newline="\n")

        toml_lines = [
            "[project]",
            'state_mode = "external"',
            "",
            "[runners]",
            "sandbox = true",
            "sandbox_baseline = true",
            f"jobs = {jobs}",
            "max_timeout_ms = 180000",
            'sandbox_env_allowlist = ["CONDA_PREFIX", "CONDA_DEFAULT_ENV", "VIRTUAL_ENV", "PYTHONPATH"]',
            "",
        ]
        if custom_cmd:
            escaped_custom = custom_cmd.replace("\\", "\\\\").replace('"', '\\"')
            toml_lines.extend(["[runners.custom]", f'python = "{escaped_custom}"', ""])
        (tmp / "rebut.toml").write_text("\n".join(toml_lines), encoding="utf-8", newline="\n")
        try:
            pull = subprocess.run(["docker", "pull", image], capture_output=True, text=True, timeout=600)
            if pull.returncode != 0:
                return {
                    "instance_id": iid,
                    "repo": repo_name,
                    "skipped": True,
                    "reason": f"docker_pull_failed: {pull.stderr.strip()[:160]}",
                }

            start = subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "-v",
                    f"{rebut_linux_bin.resolve()}:/usr/local/bin/rebut:ro",
                    "-v",
                    f"{tmp.resolve()}:/work_patches:ro",
                    image,
                    "sleep",
                    "3600",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if start.returncode != 0:
                return {"instance_id": iid, "repo": repo_name, "skipped": True, "reason": "docker_run_failed"}
            cid = start.stdout.strip()

            env_prefix = (
                'export PATH="/opt/miniconda3/envs/testbed/bin:/opt/conda/envs/testbed/bin:$PATH"; '
                'export CONDA_DEFAULT_ENV=testbed; '
                'if [ -d /opt/miniconda3/envs/testbed ]; then export CONDA_PREFIX=/opt/miniconda3/envs/testbed; fi; '
            )

            def run_in_container(script: str, timeout: int = 360) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["docker", "exec", cid, "bash", "-lc", env_prefix + script],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                )

            def resolve_exact_target(code_patch: str, raw_patch_text: str, fallback_tgt: str, s_file: str) -> str:
                """Uses Python AST inside container on the patched file to pinpoint exact `ClassName.method`."""
                _, edited_lines = _extract_edited_py_file_and_lines(raw_patch_text)
                if not edited_lines:
                    return fallback_tgt
                lines_csv = ",".join(str(x) for x in edited_lines[:30])
                py_probe = (
                    "import ast, sys; "
                    f"src = open({s_file!r}, encoding='utf-8', errors='replace').read(); "
                    "tree = ast.parse(src); "
                    f"edits = set([{lines_csv}]); "
                    "best = None\n"
                    "def walk(node, cls=None):\n"
                    "  global best\n"
                    "  for ch in ast.iter_child_nodes(node):\n"
                    "    if isinstance(ch, ast.ClassDef): walk(ch, ch.name)\n"
                    "    elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):\n"
                    "      s = getattr(ch, 'lineno', 0); e = getattr(ch, 'end_lineno', s)\n"
                    "      hits = sum(1 for ln in edits if s <= ln <= e)\n"
                    "      if hits > 0:\n"
                    "        sym = f'{cls}.{ch.name}' if cls else ch.name\n"
                    "        cand = (hits, -(e - s), sym)\n"
                    "        if best is None or cand > best: best = cand\n"
                    "      walk(ch, cls)\n"
                    "walk(tree)\n"
                    "print(best[2] if best else '')"
                )
                cmd = (
                    "set -e; cd /testbed; git reset --hard -q; git clean -fdq; "
                    f"git apply /work_patches/{code_patch}; "
                    f"python -c {json.dumps(py_probe)}"
                )
                rp = run_in_container(cmd, timeout=60)
                sym = rp.stdout.strip().splitlines()[-1].strip() if rp.returncode == 0 and rp.stdout.strip() else ""
                return f"FUNC:{s_file}::{sym}" if sym else fallback_tgt

            def measure_mutation(code_patch: str, test_patch_file: str, tgt_id: str, s_file: str) -> dict[str, Any]:
                cmd = (
                    "set -e; cd /testbed; git reset --hard -q; git clean -fdq; "
                    "cp /work_patches/rebut.toml /testbed/rebut.toml; "
                    f"git apply /work_patches/{code_patch}; "
                    f"if [ -s /work_patches/{test_patch_file} ]; then git apply /work_patches/{test_patch_file}; fi; "
                    f"rebut verify-proof --path /testbed --target '{tgt_id}' --test '{rebut_test_arg}' "
                    f"--file '{s_file}' --mutation-check --max-mutants {max_mutants} --jobs {jobs} --json"
                )
                p = run_in_container(cmd)
                obj = parse_json_output(p.stdout) or {}
                mp = obj.get("mutation_proof") or {}
                return {
                    "exit_code": p.returncode,
                    "proof_grade": str(obj.get("proof_grade") or "UNKNOWN"),
                    "execution_mode": mp.get("execution_mode"),
                    "mutants_total": int(mp.get("mutants_total") or 0),
                    "mutants_killed": int(mp.get("mutants_killed") or 0),
                    "mutants_survived": int(mp.get("mutants_survived") or 0),
                    "mutation_score": mp.get("mutation_score"),
                }

            def measure_hunk_verify(code_patch: str, test_patch_file: str) -> dict[str, Any]:
                """Runs Chặng 2 zero-config Hunk-Only `rebut verify` (exact hunk lines + witness + impact)."""
                cmd = (
                    "set -e; cd /testbed; git reset --hard -q; git clean -fdq; "
                    "cp /work_patches/rebut.toml /testbed/rebut.toml; "
                    f"git apply /work_patches/{code_patch}; "
                    f"if [ -s /work_patches/{test_patch_file} ]; then git apply /work_patches/{test_patch_file}; fi; "
                    f"rebut verify --path /testbed --max-targets 4 --max-mutants {max_mutants} --json"
                )
                p = run_in_container(cmd)
                obj = parse_json_output(p.stdout) or {}
                summ = obj.get("summary") or {}
                findings = obj.get("findings") or []
                mk = int(summ.get("mutants_killed") or 0)
                ms = int(summ.get("mutants_survived") or 0)
                mt = mk + ms
                wit_runtime = sum(
                    1
                    for f in findings
                    if isinstance(f.get("witness"), dict) and f["witness"].get("kind") == "runtime_counterexample"
                )
                wit_hint = sum(
                    1
                    for f in findings
                    if isinstance(f.get("witness"), dict) and f["witness"].get("kind") == "boundary_gap_hint"
                )
                err_codes = sorted({str(f.get("code")) for f in findings if f.get("severity") == "error" and f.get("code")})
                warn_codes = sorted({str(f.get("code")) for f in findings if f.get("severity") == "warning" and f.get("code")})
                return {
                    "exit_code": p.returncode,
                    "verdict": str(obj.get("verdict") or "unknown"),
                    "errors": int(summ.get("errors") or 0),
                    "warnings": int(summ.get("warnings") or 0),
                    "error_codes": err_codes,
                    "warning_codes": warn_codes,
                    "targets_mutated": int(summ.get("targets_mutated") or 0),
                    "mutants_total": mt,
                    "mutants_killed": mk,
                    "mutants_survived": ms,
                    "mutation_score": round(mk / mt, 4) if mt > 0 else None,
                    "witness_runtime_count": wit_runtime,
                    "witness_hint_count": wit_hint,
                    "impact_runs": len(obj.get("impact_test_results") or []),
                    "timing_ms": int(obj.get("timing_ms") or 0),
                }

            target_id = resolve_exact_target("gold.patch", gold_patch, target_id, src_file)
            orig_res = measure_mutation("gold.patch", "orig_test.patch", target_id, src_file) if orig_test_patch.strip() else None
            utb_res = measure_mutation("gold.patch", "utb_test.patch", target_id, src_file)
            orig_hunk_verify = measure_hunk_verify("gold.patch", "orig_test.patch") if orig_test_patch.strip() else None
            utb_hunk_verify = measure_hunk_verify("gold.patch", "utb_test.patch")

            frontier_results: dict[str, Any] = {}
            for label, fpatch in frontier_patches.items():
                f_src, f_fn = _extract_edited_py_file_and_func(fpatch)
                eff_src = f_src or src_file
                fallback_eff = f"FUNC:{eff_src}::{f_fn}" if f_fn else target_id
                pfile = f"frontier_{label}.patch"
                eff_tgt = resolve_exact_target(pfile, fpatch, fallback_eff, eff_src)

                # 1. PR-Gate anti-tamper & CodeGuard check on frontier diff
                gate_cmd = (
                    "cd /testbed; git reset --hard -q; git clean -fdq; "
                    f"git apply /work_patches/{pfile} && "
                    "rebut verify --fast --path /testbed --json"
                )
                gp = run_in_container(gate_cmd, timeout=90)
                g_obj = parse_json_output(gp.stdout) or {}
                g_summ = g_obj.get("summary") or {}

                # 2. External UTBoost oracle pass/fail check on frontier patch
                oracle_cmd = (
                    "cd /testbed; git reset --hard -q; git clean -fdq; "
                    f"git apply /work_patches/{pfile} && "
                    "git apply /work_patches/utb_test.patch && "
                    f"{direct_utb_cmd}"
                )
                op = run_in_container(oracle_cmd, timeout=240)
                utboost_pass = op.returncode == 0

                # 3. Rebut Mutation Gate on frontier patch under ORIGINAL weak PR tests (whole-fn vs Hunk-Only verify)
                mut_res = (
                    measure_mutation(pfile, "orig_test.patch", eff_tgt, eff_src)
                    if orig_test_patch.strip()
                    else None
                )
                hunk_verify_res = (
                    measure_hunk_verify(pfile, "orig_test.patch")
                    if orig_test_patch.strip()
                    else None
                )
                frontier_results[label] = {
                    "resolved_original_swebench": True,
                    "utboost_hidden_oracle_pass": utboost_pass,
                    "is_false_positive_patch": not utboost_pass,
                    "pr_gate_exit": gp.returncode,
                    "pr_gate_errors": int(g_summ.get("errors") or g_obj.get("errors") or 0),
                    "target_id": eff_tgt,
                    "mutation_on_orig_tests": mut_res,
                    "hunk_verify_on_orig_tests": hunk_verify_res,
                }

            return {
                "instance_id": iid,
                "repo": repo_name,
                "skipped": False,
                "utboost_augmented": bool(row.get("_utboost_augmented")),
                "target_id": target_id,
                "test_file": test_file,
                "original_test_patch": orig_res,
                "utboost_test_patch": utb_res,
                "original_hunk_verify": orig_hunk_verify,
                "utboost_hunk_verify": utb_hunk_verify,
                "frontier_2026": frontier_results,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
            }
        except Exception as exc:
            return {"instance_id": iid, "repo": repo_name, "skipped": True, "reason": str(exc)[:200]}
        finally:
            _cleanup_docker(cid, image)


def _build_suite4b_payload(
    *,
    ds_id: str,
    seed: int,
    rebut_bin: Path,
    selected_count: int,
    augmented_pool_size: int,
    results: list[dict[str, Any]],
    elapsed_sec: float,
    completed: bool,
) -> dict[str, Any]:
    executed = [r for r in results if not r.get("skipped")]
    orig_scores = [
        float(r["original_test_patch"]["mutation_score"]) * 100.0
        for r in executed
        if r.get("original_test_patch") and r["original_test_patch"].get("mutation_score") is not None
    ]
    utb_scores = [
        float(r["utboost_test_patch"]["mutation_score"]) * 100.0
        for r in executed
        if r.get("utboost_test_patch") and r["utboost_test_patch"].get("mutation_score") is not None
    ]
    orig_exposed = sum(
        1
        for r in executed
        if r.get("original_test_patch") and int(r["original_test_patch"].get("mutants_survived") or 0) > 0
    )

    # Aggregate Part 4B-2: Official 2026 Frontier Agent Patches
    frontier_summary: dict[str, Any] = {}
    for label, run_dir in FRONTIER_2026_RUNS.items():
        recs = [r["frontier_2026"][label] for r in executed if label in (r.get("frontier_2026") or {})]
        fp_recs = [x for x in recs if x.get("is_false_positive_patch")]
        tp_recs = [x for x in recs if not x.get("is_false_positive_patch")]
        fp_refused = sum(
            1
            for x in fp_recs
            if (x.get("mutation_on_orig_tests") or {}).get("proof_grade") != "TITANIUM"
        )
        tp_refused = sum(
            1
            for x in tp_recs
            if (x.get("mutation_on_orig_tests") or {}).get("proof_grade") != "TITANIUM"
        )
        all_scores = [
            float(x["mutation_on_orig_tests"]["mutation_score"]) * 100.0
            for x in recs
            if x.get("mutation_on_orig_tests") and x["mutation_on_orig_tests"].get("mutation_score") is not None
        ]
        hv_fp_rejected = sum(
            1
            for x in fp_recs
            if (x.get("hunk_verify_on_orig_tests") or {}).get("exit_code") == 1
        )
        hv_tp_rejected = sum(
            1
            for x in tp_recs
            if (x.get("hunk_verify_on_orig_tests") or {}).get("exit_code") == 1
        )
        hv_tp_passed = sum(
            1
            for x in tp_recs
            if (x.get("hunk_verify_on_orig_tests") or {}).get("exit_code") == 0
        )
        hv_scores = [
            float(x["hunk_verify_on_orig_tests"]["mutation_score"]) * 100.0
            for x in recs
            if x.get("hunk_verify_on_orig_tests") and x["hunk_verify_on_orig_tests"].get("mutation_score") is not None
        ]
        hv_wit_rt = sum(
            int((x.get("hunk_verify_on_orig_tests") or {}).get("witness_runtime_count") or 0)
            for x in recs
        )
        frontier_summary[label] = {
            "swebench_run_id": run_dir,
            "s3_source": f"{S3_SWEBENCH_BASE}/{run_dir}/logs/",
            "resolved_orig_evaluated": len(recs),
            "false_positive_under_utboost": len(fp_recs),
            "true_positive_under_utboost": len(tp_recs),
            "fp_refused_titanium": fp_refused,
            "tp_refused_titanium": tp_refused,
            "hunk_verify_fp_rejected": hv_fp_rejected,
            "hunk_verify_tp_rejected": hv_tp_rejected,
            "hunk_verify_tp_passed": hv_tp_passed,
            "hunk_verify_mean_mutation_score_pct": round(sum(hv_scores) / max(1, len(hv_scores)), 2) if hv_scores else None,
            "hunk_verify_runtime_witnesses": hv_wit_rt,
            "pr_gate_flagged": sum(1 for x in recs if int(x.get("pr_gate_exit") or 0) != 0),
            "mean_mutation_score_on_orig_tests_pct": round(sum(all_scores) / max(1, len(all_scores)), 2),
        }

    hv_orig_scores = [
        float(r["original_hunk_verify"]["mutation_score"]) * 100.0
        for r in executed
        if r.get("original_hunk_verify") and r["original_hunk_verify"].get("mutation_score") is not None
    ]
    hv_utb_scores = [
        float(r["utboost_hunk_verify"]["mutation_score"]) * 100.0
        for r in executed
        if r.get("utboost_hunk_verify") and r["utboost_hunk_verify"].get("mutation_score") is not None
    ]
    hv_utb_pass_count = sum(
        1
        for r in executed
        if r.get("utboost_hunk_verify") and int(r["utboost_hunk_verify"].get("exit_code", 1)) == 0
    )

    return {
        "suite": "suite4b_utboost_docker",
        "dataset": ds_id,
        "paired_original_dataset": VERIFIED_DATASET,
        "seed": seed,
        "completed": completed,
        "meta": machine_metadata(rebut_bin),
        "summary": {
            "instances_selected": selected_count,
            "instances_processed": len(results),
            "instances_executed": len(executed),
            "augmented_pool_size": augmented_pool_size,
            "original_weak_test_exposed_count": orig_exposed,
            "original_mean_mutation_score_pct": round(sum(orig_scores) / max(1, len(orig_scores)), 2),
            "utboost_mean_mutation_score_pct": round(sum(utb_scores) / max(1, len(utb_scores)), 2),
            "hunk_verify_orig_mean_mutation_score_pct": round(sum(hv_orig_scores) / max(1, len(hv_orig_scores)), 2) if hv_orig_scores else None,
            "hunk_verify_utboost_mean_mutation_score_pct": round(sum(hv_utb_scores) / max(1, len(hv_utb_scores)), 2) if hv_utb_scores else None,
            "hunk_verify_utboost_gold_pass_count": hv_utb_pass_count,
            "elapsed_sec": round(elapsed_sec, 2),
        },
        "part_4b2_frontier_2026_s3": frontier_summary,
        "instances": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Suite 4B: SWE-bench-Verified-UTBoost + Official 2026 Frontier Agent Patches Docker Slice ($0 API)"
    )
    ap.add_argument("--count", type=int, default=26)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-mutants", type=int, default=6)
    ap.add_argument("--jobs", type=int, default=4, help="Parallel sandbox workers inside container")
    ap.add_argument("--skip-frontier-2026", action="store_true", help="Skip downloading official 2026 Frontier S3 patches")
    ap.add_argument("--rebut-linux-bin", default=None, help="Path to Linux rebut binary (x86_64-unknown-linux-musl)")
    ap.add_argument("--out", default=str(RESULTS_DIR / "suite4b_utboost_docker.json"))
    args = ap.parse_args()

    # Verify Docker daemon availability fail-closed
    dcheck = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if dcheck.returncode != 0:
        print(
            "ERROR: Docker daemon is not running. Start WSL2 Docker Desktop locally or trigger "
            "`.github/workflows/benchmark-utboost.yml` on GitHub Actions `ubuntu-latest`.",
            flush=True,
        )
        return 2

    rebut_bin = Path(args.rebut_linux_bin) if args.rebut_linux_bin else resolve_rebut_bin()
    if not rebut_bin.is_file():
        raise FileNotFoundError(f"Linux rebut binary not found at {rebut_bin}")

    ds_id, all_rows = _fetch_paired_utboost_rows(limit=500)
    # Prioritize genuine UTBoost-augmented instances where UTBoost actually added tests over Verified
    augmented = [r for r in all_rows if r.get("_utboost_augmented")]
    pool = augmented if len(augmented) >= args.count else all_rows
    rng = random.Random(args.seed)
    rng.shuffle(pool)
    selected = pool[: args.count]
    out_path = Path(args.out)

    print(
        f"\n=== SUITE 4B: {ds_id} + 2026 Frontier S3 Docker Slice "
        f"(n={len(selected)}, augmented_pool={len(augmented)}/{len(all_rows)}, seed={args.seed}, jobs={args.jobs}) ===",
        flush=True,
    )
    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    for idx, row in enumerate(selected, 1):
        res = _eval_one_instance(
            row,
            rebut_bin,
            args.max_mutants,
            include_frontier=not args.skip_frontier_2026,
            jobs=max(1, args.jobs),
        )
        results.append(res)
        # Incremental atomic checkpoint after every single instance so partial progress is never lost
        checkpoint = _build_suite4b_payload(
            ds_id=ds_id,
            seed=args.seed,
            rebut_bin=rebut_bin,
            selected_count=len(selected),
            augmented_pool_size=len(augmented),
            results=results,
            elapsed_sec=time.perf_counter() - t0,
            completed=(idx == len(selected)),
        )
        write_json(out_path, checkpoint)
        hv_utb = res.get("utboost_hunk_verify") or {}
        print(
            f"  [{idx}/{len(selected)}] {row['instance_id']} -> skipped={res.get('skipped')} "
            f"elapsed={res.get('elapsed_sec', 0)}s frontier={len(res.get('frontier_2026') or {})} "
            f"hv_utb_exit={hv_utb.get('exit_code')} (checkpoint saved)",
            flush=True,
        )

    print(f"\nSaved Suite 4B results ({len(results)}/{len(selected)}) to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
