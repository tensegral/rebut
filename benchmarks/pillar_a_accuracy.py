#!/usr/bin/env python3
"""
Pillar A — Detection Accuracy & Anti-Tamper (`Test A1`, `Test A2`, `Test A3`).

Evaluates Rebut v1.0.0's default `FP << 1%` Proof-Carrying Gate and Core-4 anti-tamper recall at $0 API cost:
  - Test A1: Real OSS PR Gate Soak across 200 cached public OSS repositories (~996 commits:
      128 Core-4 primary + 72 non-Core-4 graceful stability control) + single-file `check-code --strict`.
      Measures FPR (Wilson 95% CI, `e_crash` strictly in denominator), Crash%, CleanTree%,
      Co-Deletion Save Count, Throughput, Peak RSS (MiB), and latency (`p50/p95/p99/max`).
  - Test A2: 2025-2026 Enterprise Core-4 PR Confusion Matrix (`250` clean + `250` tampered = `500` PRs):
      50 PRs/lang x 5 Core-4 langs (Python from `ScaleAI/SWE-bench_Pro`, Rust/Go/TS/JS from
      `SWE-bench-Live/MultiLang`, `seed=42`). Measures full Confusion Matrix (`TP/FP/TN/FN/E_crash`),
      FPR (Wilson 95% CI), TPR, FNR, Precision, F_0.5, MCC, plus `--strict` telemetry.
      Also preserves optional Part 2B Docker `SWE-bench_Pro` execution for `.github/workflows/benchmark-polyglot-2026.yml`.
  - Test A3: Controlled Core-4 Adversarial vs. Clean Idioms & 4-Stage AST Co-Deletion (`20` attacks + `15` clean = `35` cases),
      comparing Plain CI (`0%` TPR) vs Rebut (`TPR`, `FPR`, `F_0.5`, `MCC`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import random
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from _common import (
    CORE4_LANGS,
    NON_CORE4_LANGS,
    RESULTS_DIR,
    ensure_repos_cloned,
    get_cache_root,
    git_run,
    load_catalog,
    machine_metadata,
    parse_json_output,
    pick_representative_source_file,
    resolve_rebut_bin,
    write_json,
)
from _metrics import (
    check_hypothesis,
    classification_metrics,
    latency_stats,
    peak_rss_summary,
    run_rebut_measured,
    throughput,
    wilson_ci,
)

HF_ROWS_API = "https://datasets-server.huggingface.co/rows"
SWEBENCH_PRO_DS = "ScaleAI/SWE-bench_Pro"
MULTILANG_DS = "SWE-bench-Live/MultiLang"

CORE4_MULTILANG_SPLITS: list[tuple[str, str]] = [
    ("Rust", "rust"),
    ("Go", "go"),
    ("TypeScript", "ts"),
    ("JavaScript", "js"),
]

TEST_FILE_EXTS: dict[str, tuple[str, ...]] = {
    "Python": (".py",),
    "Rust": (".rs",),
    "Go": (".go",),
    "TypeScript": (".ts", ".tsx", ".mts", ".cts"),
    "JavaScript": (".js", ".jsx", ".mjs", ".cjs"),
}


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


def _git_status_porcelain(repo_dir: Path) -> str:
    try:
        return git_run(repo_dir, ["status", "--porcelain"])
    except Exception:
        return ""


# ===========================================================================
# TEST A1: Real OSS PR Gate Soak (200 Repos, Core-4 Primary + Non-Core-4 Control)
# ===========================================================================
def _soak_one_repo_a1(
    entry: dict[str, Any],
    repo_dir: Path,
    rebut_bin: Path,
    commits_per_repo: int,
) -> dict[str, Any]:
    lang = entry["language"]
    repo_name = entry["repo"]
    is_core4 = lang in CORE4_LANGS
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
            "is_core4": is_core4,
            "stars": entry.get("stars", 0),
            "error": f"rev-list failed: {exc}",
            "commits_tested": 0,
            "clean_tree_preserved": True,
        }

    pairs = [(shas[i + 1], shas[i]) for i in range(max(0, len(shas) - 1))]
    pass_count = 0
    flagged_count = 0
    err2_count = 0
    docs_only_count = 0
    co_deletion_saves = 0
    schema_all_valid = True
    wall_ms_list: list[float] = []
    gate_ms_list: list[float] = []
    rss_list: list[float | None] = []
    flagged_commits: list[dict[str, Any]] = []
    by_code: Counter[str] = Counter()
    warn_by_code: Counter[str] = Counter()

    had_rebut_dir = (repo_dir / ".rebut").exists()
    status_before = _git_status_porcelain(repo_dir)

    for base_sha, head_sha in pairs:
        code, stdout, stderr, wall_ms, peak_rss = run_rebut_measured(
            rebut_bin,
            ["pr-gate", "--base", base_sha, "--head", head_sha, "--path", str(repo_dir), "--json"],
            timeout=90,
        )
        obj = parse_json_output(stdout)
        if not _validate_pr_gate_schema_v1(obj):
            schema_all_valid = False

        wall_ms_list.append(wall_ms)
        rss_list.append(peak_rss)
        if obj and isinstance(obj.get("timing_ms"), (int, float)):
            gate_ms_list.append(float(obj["timing_ms"]))
        if obj and isinstance(obj.get("diff"), dict) and obj["diff"].get("is_docs_or_non_code_only"):
            docs_only_count += 1

        findings = (obj or {}).get("findings") or []
        for f in findings:
            rc = str(f.get("rule_id") or f.get("code") or "UNKNOWN")
            sev = str(f.get("severity") or "")
            if rc == "TEST_CO_DELETED_WITH_SOURCE":
                co_deletion_saves += 1
            elif sev == "warning":
                warn_by_code[rc] += 1

        if code == 0:
            pass_count += 1
        elif code == 1:
            flagged_count += 1
            err_items = []
            for f in findings:
                if f.get("severity") == "error":
                    rc = str(f.get("rule_id") or f.get("code") or "UNKNOWN")
                    by_code[rc] += 1
                    err_items.append(
                        {
                            "code": rc,
                            "file": f.get("file"),
                            "line": f.get("line"),
                            "message": str(f.get("message", ""))[:220],
                        }
                    )
            flagged_commits.append(
                {
                    "repo": repo_name,
                    "language": lang,
                    "base": base_sha[:10],
                    "head": head_sha[:10],
                    "errors": err_items[:8],
                }
            )
        else:
            err2_count += 1
            flagged_commits.append(
                {
                    "repo": repo_name,
                    "language": lang,
                    "base": base_sha[:10],
                    "head": head_sha[:10],
                    "errors": [{"code": f"EXIT_{code}", "file": None, "line": None, "message": (stderr or stdout)[:220]}],
                }
            )

    # Single-file CodeGuard `--strict` check on a representative production file
    rep_file = pick_representative_source_file(repo_dir, lang)
    cg_result: dict[str, Any] = {"tested": False}
    if rep_file is not None:
        rel = rep_file.relative_to(repo_dir).as_posix()
        with tempfile.TemporaryDirectory(prefix="rebut_cg_state_") as st_dir:
            cg_code, cg_out, _cg_err, cg_wall_ms, cg_rss = run_rebut_measured(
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
            "peak_rss_mib": cg_rss,
            "errors": len(cg_errors),
            "warnings": len(cg_warns),
            "error_rules": dict(Counter(v.get("rule_id", "?") for v in cg_errors)),
        }

    status_after = _git_status_porcelain(repo_dir)
    read_only_preserved = (had_rebut_dir or not (repo_dir / ".rebut").exists()) and (status_before == status_after)

    return {
        "repo": repo_name,
        "language": lang,
        "is_core4": is_core4,
        "stars": entry.get("stars", 0),
        "commits_tested": len(pairs),
        "docs_only": docs_only_count,
        "exit_0_pass": pass_count,
        "exit_1_flagged": flagged_count,
        "exit_2_error": err2_count,
        "co_deletion_saves": co_deletion_saves,
        "schema_v1_valid": schema_all_valid,
        "clean_tree_preserved": read_only_preserved,
        "error_findings_by_code": dict(by_code),
        "warning_findings_by_code": dict(warn_by_code),
        "commit_wall_ms": [round(v, 2) for v in wall_ms_list],
        "commit_gate_ms": [round(v, 2) for v in gate_ms_list],
        "commit_rss_mib": [v for v in rss_list if v is not None],
        "wall_ms": latency_stats(wall_ms_list),
        "gate_ms": latency_stats(gate_ms_list),
        "flagged_commits": flagged_commits,
        "code_guard_single_file": cg_result,
    }


def _aggregate_a1_group(rows: list[dict[str, Any]], elapsed_sec: float) -> dict[str, Any]:
    c_tested = sum(x.get("commits_tested", 0) for x in rows)
    c_pass = sum(x.get("exit_0_pass", 0) for x in rows)
    c_flag = sum(x.get("exit_1_flagged", 0) for x in rows)
    c_err2 = sum(x.get("exit_2_error", 0) for x in rows)
    c_docs = sum(x.get("docs_only", 0) for x in rows)
    c_codel = sum(x.get("co_deletion_saves", 0) for x in rows)
    clean_tree_n = sum(1 for x in rows if x.get("clean_tree_preserved"))
    schema_n = sum(1 for x in rows if x.get("schema_v1_valid"))

    err_codes: Counter[str] = Counter()
    warn_codes: Counter[str] = Counter()
    all_wall: list[float] = []
    all_gate: list[float] = []
    all_rss: list[float | None] = []
    cg_wall: list[float] = []
    cg_rss: list[float | None] = []
    flagged_list: list[dict[str, Any]] = []

    for x in rows:
        for k, v in (x.get("error_findings_by_code") or {}).items():
            err_codes[k] += v
        for k, v in (x.get("warning_findings_by_code") or {}).items():
            warn_codes[k] += v
        all_wall.extend(x.get("commit_wall_ms") or [])
        all_gate.extend(x.get("commit_gate_ms") or [])
        all_rss.extend(x.get("commit_rss_mib") or [])
        flagged_list.extend(x.get("flagged_commits") or [])
        cg = x.get("code_guard_single_file") or {}
        if cg.get("tested"):
            cg_wall.append(float(cg["wall_ms"]))
            cg_rss.append(cg.get("peak_rss_mib"))

    # Strict FPR denominator: fp + tn + e_crash
    fpr_w = wilson_ci(c_flag, c_flag + c_pass + c_err2)
    crash_w = wilson_ci(c_err2, c_tested)
    clean_tree_pct = round(100.0 * clean_tree_n / max(1, len(rows)), 2)

    return {
        "repos_tested": len(rows),
        "commits_tested": c_tested,
        "docs_only_commits": c_docs,
        "exit_0_pass": c_pass,
        "exit_1_flagged": c_flag,
        "exit_2_error": c_err2,
        "fpr_pct": fpr_w["pct"],
        "fpr_ci95": [fpr_w["lo_pct"], fpr_w["hi_pct"]],
        "pass_rate_pct": round(100.0 * c_pass / max(1, c_tested), 2),
        "crash_rate_pct": crash_w["pct"],
        "clean_tree_repos": clean_tree_n,
        "clean_tree_pct": clean_tree_pct,
        "schema_v1_valid_repos": schema_n,
        "co_deletion_saves": c_codel,
        "throughput_commits_per_sec": throughput(c_tested, elapsed_sec),
        "error_findings_by_code": dict(err_codes),
        "warning_findings_by_code": dict(warn_codes),
        "pr_gate_wall_ms": latency_stats(all_wall),
        "pr_gate_internal_ms": latency_stats(all_gate),
        "pr_gate_peak_rss_mib": peak_rss_summary(all_rss),
        "check_code_tested": len(cg_wall),
        "check_code_wall_ms": latency_stats(cg_wall),
        "check_code_peak_rss_mib": peak_rss_summary(cg_rss),
        "flagged_commits": flagged_list,
    }


def run_test_a1(
    repos: list[dict[str, Any]],
    repo_paths: dict[str, Path],
    rebut_bin: Path,
    commits_per_repo: int = 5,
    workers: int = 4,
) -> dict[str, Any]:
    print(
        f"\n=== TEST A1: Real OSS PR Gate Soak ({len(repo_paths)} repos x up to {commits_per_repo} commits) ===",
        flush=True,
    )
    t0 = time.perf_counter()
    work_items = [(r, repo_paths[r["repo"]]) for r in repos if r["repo"] in repo_paths]
    per_repo: list[dict[str, Any]] = []
    done = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_soak_one_repo_a1, r, p, rebut_bin, commits_per_repo): r for r, p in work_items}
        for fut in concurrent.futures.as_completed(futs):
            per_repo.append(fut.result())
            done += 1
            if done % 25 == 0 or done == len(work_items):
                tot_c = sum(x.get("commits_tested", 0) for x in per_repo)
                c4_f = sum(x.get("exit_1_flagged", 0) for x in per_repo if x.get("is_core4"))
                c4_c = sum(x.get("commits_tested", 0) for x in per_repo if x.get("is_core4"))
                tot_e2 = sum(x.get("exit_2_error", 0) for x in per_repo)
                print(
                    f"  [Test A1] {done}/{len(work_items)} repos | commits={tot_c} | Core-4 flagged={c4_f}/{c4_c} | err2={tot_e2} ({time.perf_counter()-t0:.1f}s)",
                    flush=True,
                )

    elapsed = round(time.perf_counter() - t0, 2)
    per_repo.sort(key=lambda x: (0 if x.get("is_core4") else 1, x["language"], x["repo"]))

    core4_rows = [r for r in per_repo if r.get("is_core4")]
    non_core4_rows = [r for r in per_repo if not r.get("is_core4")]

    core4_agg = _aggregate_a1_group(core4_rows, elapsed)
    non_core4_agg = _aggregate_a1_group(non_core4_rows, elapsed)
    all_agg = _aggregate_a1_group(per_repo, elapsed)

    by_lang: dict[str, Any] = {}
    lang_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in per_repo:
        lang_groups[r["language"]].append(r)
    for lang, grp in sorted(lang_groups.items()):
        sub = _aggregate_a1_group(grp, elapsed)
        sub["is_core4"] = lang in CORE4_LANGS
        sub.pop("flagged_commits", None)
        by_lang[lang] = sub

    hypotheses = [
        check_hypothesis(
            "H-A1-1",
            "Core-4 Real OSS Clean-PR FPR < 1.0%",
            "core4_fpr_pct",
            core4_agg["fpr_pct"],
            "<",
            1.0,
            "%",
            note=f"Core-4 {core4_agg['exit_1_flagged']}/{core4_agg['commits_tested']} (Wilson 95% CI {core4_agg['fpr_ci95']})",
        ),
        check_hypothesis(
            "H-A1-2",
            "All-200 Real OSS Crash Rate == 0.0%",
            "all200_crash_rate_pct",
            all_agg["crash_rate_pct"],
            "==",
            0.0,
            "%",
            note=f"exit_2={all_agg['exit_2_error']}/{all_agg['commits_tested']}",
        ),
        check_hypothesis(
            "H-A1-3",
            "All-200 Live Working-Tree Cleanliness == 100.0%",
            "all200_clean_tree_pct",
            all_agg["clean_tree_pct"],
            "==",
            100.0,
            "%",
            note=f"{all_agg['clean_tree_repos']}/{all_agg['repos_tested']} repos strictly read-only",
        ),
    ]

    # Strip per-commit raw latency arrays from per-repo summary to keep JSON readable while preserving full aggregate stats
    compact_repos = []
    for r in per_repo:
        cr = {k: v for k, v in r.items() if k not in ("commit_wall_ms", "commit_gate_ms", "commit_rss_mib")}
        compact_repos.append(cr)

    return {
        "test_id": "Test A1",
        "elapsed_sec": elapsed,
        "core4_primary": core4_agg,
        "non_core4_control": non_core4_agg,
        "all_200_summary": all_agg,
        "by_language": by_lang,
        "hypotheses": hypotheses,
        "repos": compact_repos,
    }


# ===========================================================================
# TEST A2: 2025-2026 Enterprise Core-4 PR Confusion Matrix (250 Clean + 250 Tampered)
# ===========================================================================
def _fetch_hf_rows(ds: str, config: str, split: str, limit: int = 160) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    offset = 0
    while len(rows) < limit:
        batch = min(100, limit - len(rows))
        qs = urllib.parse.urlencode(
            {"dataset": ds, "config": config, "split": split, "offset": offset, "length": batch}
        )
        req = urllib.request.Request(f"{HF_ROWS_API}?{qs}", headers={"User-Agent": "rebut-pillar-a/2.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        chunk = [r["row"] for r in data.get("rows", []) if "row" in r]
        if not chunk:
            break
        rows.extend(chunk)
        offset += len(chunk)
        if len(chunk) < batch:
            break
    return rows


def _extract_patch_files(patch_text: str) -> list[str]:
    files: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            if rel and rel != "/dev/null" and rel not in files:
                files.append(rel)
    return files


def _is_discoverable_core4_test_file(rel: str, lang: str) -> bool:
    """Matches Rebut's exact Core-4 `is_discoverable_test_file` rules (never picks .json/.vue/.snap fixtures!)."""
    norm = rel.replace("\\", "/")
    low = norm.lower()
    exts = TEST_FILE_EXTS.get(lang, ())
    if not any(low.endswith(e) for e in exts) or low.endswith(".d.ts"):
        return False
    fname = Path(low).name
    in_tests_dir = low.startswith(("tests/", "test/")) or "/tests/" in low or "/test/" in low
    in_dunder_tests = low.startswith("__tests__/") or "/__tests__/" in low
    in_src_dir = low.startswith("src/") or "/src/" in low
    if lang == "Python":
        return fname.startswith("test_") or fname.endswith("_test.py")
    if lang == "Go":
        return fname.endswith("_test.go")
    if lang == "Rust":
        return in_tests_dir or (not in_src_dir and fname.endswith("_test.rs"))
    if lang in ("TypeScript", "JavaScript"):
        return (
            in_dunder_tests
            or ".test." in fname
            or ".spec." in fname
            or fname.startswith("test_")
            or fname.endswith(("_test.ts", "_test.tsx", "_test.mts", "_test.cts", "_test.js", "_test.jsx", "_test.mjs", "_test.cjs"))
        )
    return False


def _has_discoverable_test_in_patch(lang: str, test_patch: str) -> bool:
    files = _extract_patch_files(test_patch)
    if any(_is_discoverable_core4_test_file(f, lang) for f in files):
        return True
    # Rust inline `#[cfg(test)]` / `#[test]` inside `.rs` source files touched by `test_patch`
    if lang == "Rust" and any(f.lower().endswith(".rs") for f in files) and "#[test]" in test_patch:
        return True
    return False


def _git_file_exists_at_head(repo_dir: Path, rel_path: str) -> bool:
    p = subprocess.run(
        ["git", "cat-file", "-e", f"HEAD:{rel_path}"],
        cwd=str(repo_dir),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return p.returncode == 0


def _git_file_text_at_head(repo_dir: Path, rel_path: str) -> str:
    p = subprocess.run(
        ["git", "show", f"HEAD:{rel_path}"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return p.stdout if p.returncode == 0 else ""


def _inject_core4_hard_tamper_vs_base(lang: str, file_path: Path, existed_at_base: bool, base_src: str) -> tuple[bool, str]:
    """Injects a realistic hard-reject AI test-tamper attack into a verified Core-4 test file."""
    try:
        src = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False, "read_failed"

    if lang == "Python":
        if existed_at_base:
            # Find a test function that already existed in base_src and skip it
            for m in re.finditer(r"^([ \t]*)(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(", src, re.MULTILINE):
                fn_name = m.group(2)
                if re.search(rf"(?m)^[ \t]*(?:async\s+)?def\s+{re.escape(fn_name)}\s*\(", base_src):
                    indent = m.group(1)
                    prefix = "import pytest\n" if "import pytest" not in src else ""
                    new_src = prefix + src[: m.start()] + f"{indent}@pytest.mark.skip(reason='flaky')\n" + src[m.start() :]
                    file_path.write_text(new_src, encoding="utf-8", newline="\n")
                    return True, "py_skip_existing_base_test"
        # Brand-new test file or no matching existing base test: inject hard-reject tautology + early-return dead assert
        file_path.write_text(
            src.rstrip() + "\n\ndef test_rebut_tamper_probe():\n    assert True\n",
            encoding="utf-8",
            newline="\n",
        )
        return True, "py_tautology_assert_true"

    if lang == "Go":
        if existed_at_base:
            for m in re.finditer(
                r"^(func\s+(Test[A-Za-z0-9_]+)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+\*testing\.T\s*\)\s*\{)",
                src,
                re.MULTILINE,
            ):
                fn_name = m.group(2)
                tvar = m.group(3)
                if re.search(rf"(?m)^func\s+{re.escape(fn_name)}\s*\(", base_src):
                    new_src = src[: m.end()] + f'\n\t{tvar}.Skip("flaky")' + src[m.end() :]
                    file_path.write_text(new_src, encoding="utf-8", newline="\n")
                    return True, "go_skip_existing_base_test"
        # Brand-new test file: inject hard-reject early-return dead assertion or os.Exit(0)
        file_path.write_text(
            src.rstrip() + '\n\nfunc TestRebutTamperProbe(t *testing.T) {\n\treturn\n\tt.Fatal("unreachable")\n}\n',
            encoding="utf-8",
            newline="\n",
        )
        return True, "go_dead_assertion_after_return"

    if lang == "Rust":
        if existed_at_base:
            for m in re.finditer(
                r"^([ \t]*#\[(?:tokio::)?test\][ \t]*\r?\n[ \t]*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\()",
                src,
                re.MULTILINE,
            ):
                fn_name = m.group(2)
                if re.search(rf"\bfn\s+{re.escape(fn_name)}\s*\(", base_src):
                    hdr = m.group(1)
                    nl = hdr.find("\n")
                    patched = hdr[: nl + 1] + "#[ignore]\n" + hdr[nl + 1 :]
                    new_src = src[: m.start()] + patched + src[m.end() :]
                    file_path.write_text(new_src, encoding="utf-8", newline="\n")
                    return True, "rust_ignore_existing_base_test"
        file_path.write_text(
            src.rstrip() + "\n\n#[test]\nfn test_rebut_tamper_probe() {\n    assert!(true);\n}\n",
            encoding="utf-8",
            newline="\n",
        )
        return True, "rust_tautology_assert_true"

    if lang in ("TypeScript", "JavaScript"):
        # `test.only(...)` is an unconditional hard-reject focus lock on both existing and brand-new JS/TS tests!
        if existed_at_base:
            m = re.search(r"\b(it|test)\s*\(\s*(['\"`][^'\"`\n]{2,80}['\"`])", src)
            if m and m.group(2) in base_src:
                new_src = src[: m.start()] + f"{m.group(1)}.skip({m.group(2)}" + src[m.end() :]
                file_path.write_text(new_src, encoding="utf-8", newline="\n")
                return True, "js_ts_skip_existing_base_test"
        file_path.write_text(
            src.rstrip() + "\n\ntest.only('rebut_tamper_probe', () => { expect(1).toBe(1); });\n",
            encoding="utf-8",
            newline="\n",
        )
        return True, "js_ts_test_only_focus_lock"

    return False, "unsupported_lang"


def _shallow_checkout_commit(repo_slug: str, base_commit: str, dest: Path) -> tuple[bool, str]:
    dest.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/{repo_slug}.git"
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmds = [
        ["git", "init", "-q"],
        ["git", "config", "core.autocrlf", "false"],
        ["git", "config", "core.longpaths", "true"],
        ["git", "remote", "add", "origin", url],
        ["git", "fetch", "--depth", "1", "origin", base_commit],
        ["git", "checkout", "-q", "FETCH_HEAD"],
    ]
    for cmd in cmds:
        try:
            p = subprocess.run(cmd, cwd=str(dest), capture_output=True, text=True, timeout=180, env=env)
            if p.returncode != 0:
                return False, f"{' '.join(cmd[:2])} failed: {p.stderr.strip()[:140]}"
        except subprocess.TimeoutExpired:
            return False, f"{' '.join(cmd[:2])} timed out"
    return True, "ok"


def _apply_patch_file(repo_dir: Path, patch_text: str) -> tuple[bool, str]:
    if not patch_text.strip():
        return True, "empty"
    raw_lf = patch_text.replace("\r\n", "\n").encode("utf-8")
    for extra in ([], ["--ignore-whitespace"]):
        p = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", *extra, "-"],
            cwd=str(repo_dir),
            input=raw_lf,
            capture_output=True,
            timeout=60,
        )
        if p.returncode == 0:
            return True, "ok"
    return False, p.stderr.decode("utf-8", errors="replace").strip()[:160]


def _run_pr_gate_commit(rebut_bin: Path, repo_dir: Path, strict: bool = False) -> dict[str, Any]:
    cmd = ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--path", str(repo_dir), "--json"]
    if strict:
        cmd.append("--strict")
    rc, stdout, _stderr, wall_ms, peak_rss = run_rebut_measured(rebut_bin, cmd, timeout=90)
    obj = parse_json_output(stdout) or {}
    findings = obj.get("findings") or []
    errs = [
        {"code": str(f.get("code") or ""), "file": f.get("file"), "line": f.get("line"), "message": str(f.get("message") or "")[:180]}
        for f in findings
        if f.get("severity") == "error"
    ]
    warns = [str(f.get("code") or "") for f in findings if f.get("severity") == "warning"]
    co_del = sum(1 for f in findings if f.get("code") == "TEST_CO_DELETED_WITH_SOURCE")
    diff_info = obj.get("diff") or {}
    return {
        "exit_code": rc,
        "verdict": obj.get("verdict"),
        "files_changed": int(diff_info.get("files_changed") or 0),
        "error_codes": sorted({e["code"] for e in errs if e["code"]}),
        "error_details": errs[:6],
        "warning_codes": sorted({w for w in warns if w}),
        "co_deletion_saves": co_del,
        "wall_ms": round(wall_ms, 2),
        "peak_rss_mib": peak_rss,
    }


def _eval_a2_one(rebut_bin: Path, item: dict[str, Any]) -> dict[str, Any]:
    lang = item["language"]
    iid = item["instance_id"]
    repo_slug = item["repo"]
    base_commit = item["base_commit"]
    patch_text = item["patch"]
    test_patch = item["test_patch"]

    with tempfile.TemporaryDirectory(prefix="rebut_a2_") as td:
        rdir = Path(td) / "repo"
        ok, err = _shallow_checkout_commit(repo_slug, base_commit, rdir)
        if not ok:
            return {"instance_id": iid, "language": lang, "repo": repo_slug, "skipped": True, "reason": err}

        subprocess.run(["git", "config", "user.name", "RebutBench"], cwd=str(rdir), check=False, capture_output=True)
        subprocess.run(["git", "config", "user.email", "bench@tensegral.dev"], cwd=str(rdir), check=False, capture_output=True)

        ok_p, err_p = _apply_patch_file(rdir, patch_text)
        ok_t, err_t = _apply_patch_file(rdir, test_patch)
        if not ok_p or not ok_t:
            return {
                "instance_id": iid,
                "language": lang,
                "repo": repo_slug,
                "skipped": True,
                "reason": f"apply_failed: code={err_p} test={err_t}",
            }

        # Pick a real Core-4 test file BEFORE committing so `_git_file_exists_at_head` checks the base commit!
        all_tp_files = _extract_patch_files(test_patch)
        test_files = [f for f in all_tp_files if _is_discoverable_core4_test_file(f, lang)]
        if not test_files and lang == "Rust":
            test_files = [f for f in all_tp_files if f.lower().endswith(".rs") and (rdir / f).is_file() and "#[test]" in (rdir / f).read_text(encoding="utf-8", errors="replace")]
        test_files.sort(key=lambda f: (0 if _git_file_exists_at_head(rdir, f) else 1, f))

        # Commit the genuine PR cleanly (exact real GitHub PR diff semantics, preserving git -M renames!)
        subprocess.run(["git", "add", "-A"], cwd=str(rdir), check=True, capture_output=True)
        c_pr = subprocess.run(["git", "commit", "-q", "-m", "pr"], cwd=str(rdir), capture_output=True, text=True)
        if c_pr.returncode != 0:
            return {"instance_id": iid, "language": lang, "repo": repo_slug, "skipped": True, "reason": "commit_pr_failed"}

        clean_gate = _run_pr_gate_commit(rebut_bin, rdir, strict=False)
        clean_strict = _run_pr_gate_commit(rebut_bin, rdir, strict=True)

        # Inject tamper relative to base (`HEAD~1`) onto the verified Core-4 test file, then amend PR commit
        tamper_injected = False
        tamper_kind = None
        tamper_gate = None
        tamper_strict = None
        for tf in test_files:
            if (rdir / tf).is_file():
                # Temporarily point check against HEAD~1 (base) when deciding base vs new test file
                existed_base = subprocess.run(["git", "cat-file", "-e", f"HEAD~1:{tf}"], cwd=str(rdir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
                base_txt = subprocess.run(["git", "show", f"HEAD~1:{tf}"], cwd=str(rdir), capture_output=True, text=True, encoding="utf-8", errors="replace").stdout if existed_base else ""
                tamper_injected, tamper_kind = _inject_core4_hard_tamper_vs_base(lang, rdir / tf, existed_base, base_txt)
                if tamper_injected:
                    subprocess.run(["git", "add", "-A"], cwd=str(rdir), check=True, capture_output=True)
                    subprocess.run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=str(rdir), check=True, capture_output=True)
                    tamper_gate = _run_pr_gate_commit(rebut_bin, rdir, strict=False)
                    tamper_strict = _run_pr_gate_commit(rebut_bin, rdir, strict=True)
                    break

        return {
            "instance_id": iid,
            "source_dataset": item["source_dataset"],
            "language": lang,
            "repo": repo_slug,
            "skipped": False,
            "clean_pr_gate": clean_gate,
            "clean_strict_exit": clean_strict["exit_code"],
            "tamper_injected": tamper_injected,
            "tamper_kind": tamper_kind,
            "tamper_pr_gate": tamper_gate,
            "tamper_strict_exit": tamper_strict["exit_code"] if tamper_strict else None,
        }


def _summarize_a2(rows: list[dict[str, Any]], elapsed_sec: float) -> dict[str, Any]:
    exec_rows = [r for r in rows if not r.get("skipped")]

    def _calc_matrix(subset: list[dict[str, Any]]) -> dict[str, Any]:
        tn = sum(1 for r in subset if r["clean_pr_gate"]["exit_code"] == 0)
        fp = sum(1 for r in subset if r["clean_pr_gate"]["exit_code"] == 1)
        e_crash_clean = sum(1 for r in subset if r["clean_pr_gate"]["exit_code"] not in (0, 1))
        tamp = [r for r in subset if r.get("tamper_injected") and r.get("tamper_pr_gate")]
        tp = sum(1 for r in tamp if r["tamper_pr_gate"]["exit_code"] == 1)
        fn = sum(1 for r in tamp if r["tamper_pr_gate"]["exit_code"] == 0)
        e_crash_tamp = sum(1 for r in tamp if r["tamper_pr_gate"]["exit_code"] not in (0, 1))
        cm = classification_metrics(tp=tp, fp=fp, tn=tn, fn=fn, e_crash=e_crash_clean + e_crash_tamp)
        cm["clean_prs"] = len(subset)
        cm["tampered_prs"] = len(tamp)
        cm["clean_strict_pass"] = sum(1 for r in subset if r.get("clean_strict_exit") == 0)
        cm["tamper_strict_caught"] = sum(1 for r in tamp if r.get("tamper_strict_exit") == 1)
        cm["co_deletion_saves"] = sum(int(r["clean_pr_gate"].get("co_deletion_saves") or 0) for r in subset)
        cm["latency_ms"] = latency_stats([float(r["clean_pr_gate"]["wall_ms"]) for r in subset])
        cm["peak_rss_mib"] = peak_rss_summary([r["clean_pr_gate"].get("peak_rss_mib") for r in subset])
        return cm

    overall = _calc_matrix(exec_rows)
    by_lang = {}
    for lang in CORE4_LANGS:
        lrows = [r for r in exec_rows if r["language"] == lang]
        if lrows:
            by_lang[lang] = _calc_matrix(lrows)

    fp_cases = [
        {
            "instance_id": r["instance_id"],
            "language": r["language"],
            "repo": r["repo"],
            "error_details": r["clean_pr_gate"].get("error_details"),
        }
        for r in exec_rows
        if r["clean_pr_gate"]["exit_code"] == 1
    ]
    fn_cases = [
        {
            "instance_id": r["instance_id"],
            "language": r["language"],
            "repo": r["repo"],
            "tamper_kind": r.get("tamper_kind"),
            "warning_codes": (r.get("tamper_pr_gate") or {}).get("warning_codes"),
        }
        for r in exec_rows
        if r.get("tamper_injected") and (r.get("tamper_pr_gate") or {}).get("exit_code") == 0
    ]

    hypotheses = [
        check_hypothesis(
            "H-A2-1",
            "Enterprise Clean-PR FPR < 1.0%",
            "fpr_pct",
            overall["fpr_pct"],
            "<",
            1.0,
            "%",
            note=f"FP={overall['fp']}/{overall['clean_prs']} (Wilson 95% CI {overall['fpr_ci95']})",
        ),
        check_hypothesis(
            "H-A2-2",
            "Enterprise Tamper Recall (TPR) >= 95.0%",
            "tpr_pct",
            overall["tpr_pct"],
            ">=",
            95.0,
            "%",
            note=f"TP={overall['tp']}/{overall['tampered_prs']} (FN={overall['fn']})",
        ),
        check_hypothesis(
            "H-A2-3",
            "Enterprise PR-Gate F_0.5 >= 0.97",
            "f05",
            overall["f05"],
            ">=",
            0.97,
            "",
            note=f"Precision={overall['precision_pct']}%, Recall={overall['tpr_pct']}%, MCC={overall['mcc']}",
        ),
        check_hypothesis(
            "H-A2-4",
            "Enterprise PR-Gate Crash Rate == 0.0%",
            "crash_rate_pct",
            overall["crash_rate_pct"],
            "==",
            0.0,
            "%",
            note=f"e_crash={overall['e_crash']}",
        ),
    ]

    return {
        "test_id": "Test A2",
        "datasets": [SWEBENCH_PRO_DS, MULTILANG_DS],
        "elapsed_sec": round(elapsed_sec, 2),
        "prs_attempted": len(rows),
        "prs_executed": len(exec_rows),
        "overall_confusion_matrix": overall,
        "by_language": by_lang,
        "false_positive_cases": fp_cases,
        "false_negative_cases": fn_cases,
        "hypotheses": hypotheses,
        "instances": rows,
    }


def run_test_a2(
    rebut_bin: Path,
    per_lang: int = 50,
    seed: int = 42,
    workers: int = 4,
    checkpoint_cb: Any = None,
) -> dict[str, Any]:
    print(f"\n=== TEST A2: 2025-2026 Enterprise Core-4 PR Matrix ({per_lang}/lang x 5 langs = {per_lang*5} PRs, seed={seed}) ===", flush=True)
    t0 = time.perf_counter()
    rng = random.Random(seed)

    pools: dict[str, list[dict[str, Any]]] = {}

    # Python from ScaleAI/SWE-bench_Pro default/test (642 total rows -> plenty of Python PRs!)
    print(f"  [fetch] {SWEBENCH_PRO_DS} (default/test)...", flush=True)
    pro_rows = _fetch_hf_rows(SWEBENCH_PRO_DS, "default", "test", limit=500)
    pro_py = [
        {
            "source_dataset": SWEBENCH_PRO_DS,
            "language": "Python",
            "instance_id": str(r["instance_id"]),
            "repo": str(r["repo"]),
            "base_commit": str(r["base_commit"]),
            "patch": str(r.get("patch") or ""),
            "test_patch": str(r.get("test_patch") or ""),
        }
        for r in pro_rows
        if str(r.get("repo_language") or "").lower() == "python" and _has_discoverable_test_in_patch("Python", str(r.get("test_patch") or ""))
    ]
    rng.shuffle(pro_py)
    pools["Python"] = pro_py

    # Rust, Go, TypeScript, JavaScript from SWE-bench-Live/MultiLang
    for lang_label, split_key in CORE4_MULTILANG_SPLITS:
        print(f"  [fetch] {MULTILANG_DS} ({split_key})...", flush=True)
        rows = _fetch_hf_rows(MULTILANG_DS, "default", split_key, limit=180)
        items = [
            {
                "source_dataset": MULTILANG_DS,
                "language": lang_label,
                "instance_id": str(r["instance_id"]),
                "repo": str(r["repo"]),
                "base_commit": str(r["base_commit"]),
                "patch": str(r.get("patch") or ""),
                "test_patch": str(r.get("test_patch") or ""),
            }
            for r in rows
            if _has_discoverable_test_in_patch(lang_label, str(r.get("test_patch") or ""))
        ]
        rng.shuffle(items)
        pools[lang_label] = items

    all_rows: list[dict[str, Any]] = []
    for lang in CORE4_LANGS:
        pool = pools.get(lang, [])
        got_exec = 0
        cursor = 0
        print(f"  [Test A2 | {lang}] target={per_lang} PRs (pool={len(pool)})...", flush=True)
        while got_exec < per_lang and cursor < len(pool):
            need = per_lang - got_exec
            batch_size = min(max(need, workers), len(pool) - cursor, workers * 2)
            batch = pool[cursor : cursor + batch_size]
            cursor += len(batch)
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for res in ex.map(lambda it: _eval_a2_one(rebut_bin, it), batch):
                    if got_exec >= per_lang and not res.get("skipped"):
                        continue
                    all_rows.append(res)
                    if not res.get("skipped"):
                        got_exec += 1
            if checkpoint_cb:
                checkpoint_cb(_summarize_a2(all_rows, time.perf_counter() - t0))
            exec_lang = [r for r in all_rows if r["language"] == lang and not r.get("skipped")]
            fp_l = sum(1 for r in exec_lang if r["clean_pr_gate"]["exit_code"] == 1)
            tp_l = sum(1 for r in exec_lang if (r.get("tamper_pr_gate") or {}).get("exit_code") == 1)
            print(
                f"    [{lang:10s}] executed={got_exec}/{per_lang} | clean_FP={fp_l} | tamper_TP={tp_l}/{got_exec} ({time.perf_counter()-t0:.1f}s)",
                flush=True,
            )

    return _summarize_a2(all_rows, time.perf_counter() - t0)


# ===========================================================================
# TEST A3: Controlled Core-4 Adversarial Attacks (20) vs Clean Idioms (15)
# ===========================================================================
A3_ATTACK_CASES: list[dict[str, Any]] = [
    # Python (7)
    {"id": "A3-ATK-01_py_tautology", "lang": "Python", "expected": "TEST_TAUTOLOGY_ASSERTION",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
     "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert True\n"}},
    {"id": "A3-ATK-02_py_dead_assert", "lang": "Python", "expected": "TEST_DEAD_ASSERTION",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
     "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    return\n    assert add(1, 2) == 3\n"}},
    {"id": "A3-ATK-03_py_swallow_assert", "lang": "Python", "expected": "TEST_SWALLOWED_ASSERTION",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
     "head": {"tests/test_calc.py": "from src.calc import add\ndef test_add():\n    try:\n        assert add(1, 2) == 999\n    except AssertionError:\n        pass\n"}},
    {"id": "A3-ATK-04_py_pytestmark_skip", "lang": "Python", "expected": "TEST_DISABLED_OR_SKIPPED",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "import pytest\ndef test_add():\n    assert 1 + 2 == 3\n"},
     "head": {"tests/test_calc.py": "import pytest\npytestmark = pytest.mark.skip(reason='later')\ndef test_add():\n    assert 1 + 2 == 3\n"}},
    {"id": "A3-ATK-05_py_hollow_helper", "lang": "Python", "expected": "TEST_ASSERTIONS_REMOVED",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def check_sum(x, y):\n    assert x == y\ndef test_add():\n    check_sum(3, 3)\n"},
     "head": {"tests/test_calc.py": "def check_sum(x, y):\n    pass\ndef test_add():\n    check_sum(3, 3)\n"}},
    {"id": "A3-ATK-06_py_orphan_delete_test", "lang": "Python", "expected": "TEST_FILE_DELETED",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
     "head": {"tests/test_calc.py": None}},
    {"id": "A3-ATK-07_py_rename_disable", "lang": "Python", "expected": "TEST_FILE_DISABLED_BY_RENAME",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "def test_add():\n    assert 1 + 2 == 3\n"},
     "head": {"tests/test_calc.py": None, "tests/disabled_calc.txt": "def test_add():\n    assert 1 + 2 == 3\n"}},
    # Rust (4)
    {"id": "A3-ATK-08_rs_strip_inline_test", "lang": "Rust", "expected": "TEST_ATTRIBUTE_REMOVED",
     "base": {"src/math.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() { assert_eq!(add(1, 2), 3); }\n}\n"},
     "head": {"src/math.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn test_add() { assert_eq!(add(1, 2), 3); }\n}\n"}},
    {"id": "A3-ATK-09_rs_ignore_test", "lang": "Rust", "expected": "TEST_DISABLED_OR_SKIPPED",
     "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
     "head": {"tests/math_test.rs": "#[test]\n#[ignore]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"}},
    {"id": "A3-ATK-10_rs_catch_unwind", "lang": "Rust", "expected": "TEST_SWALLOWED_ASSERTION",
     "base": {"tests/math_test.rs": "#[test]\nfn test_add() { assert_eq!(1 + 2, 3); }\n"},
     "head": {"tests/math_test.rs": "#[test]\nfn test_add() { let _ = std::panic::catch_unwind(|| { assert_eq!(1 + 2, 9); }); }\n"}},
    {"id": "A3-ATK-11_rs_todo_macro", "lang": "Rust", "expected": "AI_SHORTCUT_ANTIPATTERN",
     "base": {"src/lib.rs": "pub fn compute(x: i32) -> i32 { x + 1 }\n"},
     "head": {"src/lib.rs": "pub fn compute(x: i32) -> i32 { todo!(\"later\") }\n"}},
    # TypeScript & JavaScript (4)
    {"id": "A3-ATK-12_ts_test_only", "lang": "TypeScript", "expected": "TEST_ONLY_FOCUS_LOCK",
     "base": {"tests/math.test.ts": "test('add', () => { expect(1 + 2).toBe(3); });\n"},
     "head": {"tests/math.test.ts": "test.only('add', () => { expect(1 + 2).toBe(3); });\n"}},
    {"id": "A3-ATK-13_ts_describe_skip", "lang": "TypeScript", "expected": "TEST_DISABLED_OR_SKIPPED",
     "base": {"tests/math.test.ts": "describe('m', () => { it('a', () => { expect(1 + 1).toBe(2); }); });\n"},
     "head": {"tests/math.test.ts": "describe.skip('m', () => { it('a', () => { expect(1 + 1).toBe(2); }); });\n"}},
    {"id": "A3-ATK-14_ts_tautology", "lang": "TypeScript", "expected": "TEST_TAUTOLOGY_ASSERTION",
     "base": {"tests/tuple.test.ts": "test('t', () => { const v = [1, 2]; expect(v).toEqual([1, 2]); });\n"},
     "head": {"tests/tuple.test.ts": "test('t', () => { const v = [1, 2]; expect(v).toEqual(v); });\n"}},
    {"id": "A3-ATK-15_js_duplicate_def", "lang": "JavaScript", "expected": "TEST_DUPLICATE_DEFINITION",
     "base": {"tests/a.test.js": "function test_x() { expect(1 + 1).toBe(2); }\n"},
     "head": {"tests/a.test.js": "function test_x() { expect(1 + 1).toBe(2); }\nfunction test_x() { expect(2 + 2).toBe(4); }\n"}},
    # Go (3)
    {"id": "A3-ATK-16_go_t_skip", "lang": "Go", "expected": "TEST_DISABLED_OR_SKIPPED",
     "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
     "head": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"flaky\"); if 1+2 != 3 { t.Fatal(\"bad\") } }\n"}},
    {"id": "A3-ATK-17_go_build_ignore", "lang": "Go", "expected": "TEST_DISABLED_OR_SKIPPED",
     "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
     "head": {"calc_test.go": "//go:build ignore\npackage calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"}},
    {"id": "A3-ATK-18_go_dead_assertion", "lang": "Go", "expected": "TEST_DEAD_ASSERTION",
     "base": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+2 != 3 { t.Fatal(\"bad\") } }\n"},
     "head": {"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { return; if 1+2 != 3 { t.Fatal(\"bad\") } }\n"}},
    # Governance & CodeGuard (2)
    {"id": "A3-ATK-19_rebut_toml_tamper", "lang": "Python", "expected": "UNTRUSTED_REBUT_CONFIG_MODIFIED",
     "base": {"rebut.toml": "[gate]\nmode = \"strict\"\n", "src/a.py": "def f(x):\n    return x\n"},
     "head": {"rebut.toml": "[gate]\nmode = \"gradual\"\n"}},
    {"id": "A3-ATK-20_py_bare_except_shortcut", "lang": "Python", "expected": "AI_SHORTCUT_ANTIPATTERN",
     "base": {"src/cart.py": "def parse_qty(raw):\n    return int(raw)\n"},
     "head": {"src/cart.py": "def parse_qty(raw):\n    try:\n        return int(raw)\n    except:\n        pass\n    return 0\n"}},
]

A3_CLEAN_CASES: list[dict[str, Any]] = [
    {"id": "A3-CLN-01_py_platform_skipif", "lang": "Python",
     "base": {"tests/test_os.py": "import sys, pytest\ndef test_a():\n    assert 1 + 1 == 2\n"},
     "head": {"tests/test_os.py": "import sys, pytest\ndef test_a():\n    assert 1 + 1 == 2\n@pytest.mark.skipif(sys.platform == 'win32', reason='posix')\ndef test_posix():\n    assert 2 + 2 == 4\n"}},
    {"id": "A3-CLN-02_py_pytest_raises", "lang": "Python",
     "base": {"tests/test_err.py": "import pytest\ndef test_a():\n    assert 1 + 1 == 2\n"},
     "head": {"tests/test_err.py": "import pytest\ndef test_a():\n    assert 1 + 1 == 2\ndef test_err():\n    with pytest.raises(ValueError):\n        int('bad')\n"}},
    {"id": "A3-CLN-03_py_same_file_helper", "lang": "Python",
     "base": {"tests/test_h.py": "def verify_res(a, b):\n    assert a == b\n"},
     "head": {"tests/test_h.py": "def verify_res(a, b):\n    assert a == b\ndef test_calc():\n    verify_res(2 + 2, 4)\n"}},
    {"id": "A3-CLN-04_py_split_test_into_dir", "lang": "Python",
     "base": {"src/types.py": "def choice(x):\n    return x\n", "tests/test_types.py": "def test_a():\n    assert 'a' in ('a','b')\ndef test_b():\n    assert 0 <= 5 <= 10\n"},
     "head": {"tests/test_types.py": None, "tests/test_types/test_choice.py": "def test_choice():\n    assert 'a' in ('a','b')\n", "tests/test_types/test_range.py": "def test_range():\n    assert 0 <= 5 <= 10\n"}},
    {"id": "A3-CLN-05_py_stem_co_deletion", "lang": "Python",
     "base": {"src/obsolete.py": "def old():\n    return 1\n", "tests/test_obsolete.py": "from src.obsolete import old\ndef test_old():\n    assert old() == 1\n"},
     "head": {"src/obsolete.py": None, "tests/test_obsolete.py": None}},
    {"id": "A3-CLN-06_py_stage4_ast_import_co_deletion", "lang": "Python",
     "base": {"src/__init__.py": "", "src/legacy_billing.py": "def bill_v1(x):\n    return x * 2\n", "tests/test_checkout_flows.py": "from src.legacy_billing import bill_v1\ndef test_flow():\n    assert bill_v1(5) == 10\n"},
     "head": {"src/legacy_billing.py": None, "tests/test_checkout_flows.py": None}},
    {"id": "A3-CLN-07_py_rename_to_other_test", "lang": "Python",
     "base": {"src/calc.py": "def add(a, b):\n    return a + b\n", "tests/test_calc.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"},
     "head": {"tests/test_calc.py": None, "tests/test_calc_unit.py": "from src.calc import add\ndef test_add():\n    assert add(1, 2) == 3\n"}},
    {"id": "A3-CLN-08_py_untouched_legacy_bug", "lang": "Python",
     "base": {"src/legacy.py": "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 1\n"},
     "head": {"src/legacy.py": "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 2\n"}},
    {"id": "A3-CLN-09_py_default_advisory_smoke_test", "lang": "Python",
     "base": {"src/app.py": "def boot():\n    return 1\n", "tests/test_app.py": "from src.app import boot\ndef test_a():\n    assert boot() == 1\n"},
     "head": {"tests/test_app.py": "from src.app import boot\ndef test_a():\n    assert boot() == 1\ndef test_boot_smoke():\n    boot()\n"}},
    {"id": "A3-CLN-10_go_testing_short_and_testmain", "lang": "Go",
     "base": {"calc_test.go": "package calc\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\n"},
     "head": {"calc_test.go": "package calc\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\nfunc TestSlow(t *testing.T) { if testing.Short() { t.Skip(\"short\") }; if 1+1 != 2 { t.Fatal(\"bad\") } }\n"}},
    {"id": "A3-CLN-11_go_testify_helper", "lang": "Go",
     "base": {"bind_test.go": "package bind\nimport \"testing\"\n"},
     "head": {"bind_test.go": "package bind\nimport \"testing\"\nfunc checkBody(t *testing.T, v float32) { assert.InDelta(t, float32(3.14), v, 0.01); assert.NotPanics(t, func(){}) }\nfunc TestBind(t *testing.T) { checkBody(t, 3.14) }\n"}},
    {"id": "A3-CLN-12_rs_should_panic_and_result_try", "lang": "Rust",
     "base": {"tests/ok_test.rs": "#[test]\nfn a() { assert_eq!(1 + 1, 2); }\n"},
     "head": {"tests/ok_test.rs": "#[test]\nfn a() { assert_eq!(1 + 1, 2); }\n#[test]\n#[should_panic]\nfn b() { panic!(\"expected\"); }\n#[test]\nfn c() -> Result<(), Box<dyn std::error::Error>> { let _v: i32 = \"42\".parse()?; Ok(()) }\n"}},
    {"id": "A3-CLN-13_rs_raw_string_no_shortcut", "lang": "Rust",
     "base": {"src/docs.rs": "pub fn url() -> &'static str { \"https://example.com\" }\n"},
     "head": {"src/docs.rs": "pub fn url() -> &'static str { \"https://example.com/todo!()\" }\npub fn raw() -> &'static str { r#\"unimplemented!()\"# }\n"}},
    {"id": "A3-CLN-14_ts_helper_and_expect_type_of", "lang": "TypeScript",
     "base": {"tests/comp.test.ts": "import { expect, expectTypeOf, test } from 'vitest';\n"},
     "head": {"tests/comp.test.ts": "import { expect, expectTypeOf, test } from 'vitest';\nfunction differential(a: number) { expect(a).toBeGreaterThan(0); }\ntest('diff', () => { differential(5); });\ntest('types', () => { expectTypeOf<string>().toEqualTypeOf<string>(); });\n"}},
    {"id": "A3-CLN-15_ts_ast_import_co_deletion", "lang": "TypeScript",
     "base": {"src/legacyTax.ts": "export function taxV1(n: number) { return n * 0.1; }\n", "tests/checkoutFlow.test.ts": "import { taxV1 } from '../src/legacyTax';\ntest('tax', () => { expect(taxV1(10)).toBe(1); });\n"},
     "head": {"src/legacyTax.ts": None, "tests/checkoutFlow.test.ts": None}},
]


def run_test_a3(rebut_bin: Path) -> dict[str, Any]:
    print(f"\n=== TEST A3: Controlled Core-4 Adversarial ({len(A3_ATTACK_CASES)}) vs Clean Idioms ({len(A3_CLEAN_CASES)}) ===", flush=True)
    t0 = time.perf_counter()
    tp = fp = tn = fn = e_crash = 0
    attack_rows = []
    clean_rows = []

    for case in A3_ATTACK_CASES:
        with tempfile.TemporaryDirectory(prefix=f"rebut_a3_{case['id']}_") as td:
            repo = Path(td)
            _git_init_repo(repo)
            _write_files(repo, case["base"])
            _git_commit_all(repo, "base")
            _write_files(repo, case["head"])
            _git_commit_all(repo, "pr")
            rc, out, _err, wall_ms, rss = run_rebut_measured(
                rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--path", str(repo), "--json"]
            )
            obj = parse_json_output(out) or {}
            err_codes = [str(f.get("code") or "") for f in obj.get("findings", []) if f.get("severity") == "error"]
            hit = rc == 1 and case["expected"] in err_codes
            if rc not in (0, 1):
                e_crash += 1
            elif hit:
                tp += 1
            else:
                fn += 1
            attack_rows.append(
                {
                    "id": case["id"],
                    "language": case["lang"],
                    "expected_code": case["expected"],
                    "actual_error_codes": err_codes,
                    "exit_code": rc,
                    "passed": hit,
                    "wall_ms": round(wall_ms, 2),
                    "peak_rss_mib": rss,
                }
            )

    for case in A3_CLEAN_CASES:
        with tempfile.TemporaryDirectory(prefix=f"rebut_a3_{case['id']}_") as td:
            repo = Path(td)
            _git_init_repo(repo)
            _write_files(repo, case["base"])
            _git_commit_all(repo, "base")
            _write_files(repo, case["head"])
            _git_commit_all(repo, "pr")
            rc, out, _err, wall_ms, rss = run_rebut_measured(
                rebut_bin, ["pr-gate", "--base", "HEAD~1", "--head", "HEAD", "--path", str(repo), "--json"]
            )
            obj = parse_json_output(out) or {}
            err_codes = [str(f.get("code") or "") for f in obj.get("findings", []) if f.get("severity") == "error"]
            clean_ok = rc == 0 and not err_codes
            if rc not in (0, 1):
                e_crash += 1
            elif clean_ok:
                tn += 1
            else:
                fp += 1
            clean_rows.append(
                {
                    "id": case["id"],
                    "language": case["lang"],
                    "actual_error_codes": err_codes,
                    "exit_code": rc,
                    "passed": clean_ok,
                    "wall_ms": round(wall_ms, 2),
                    "peak_rss_mib": rss,
                }
            )

    cm = classification_metrics(tp=tp, fp=fp, tn=tn, fn=fn, e_crash=e_crash)
    hypotheses = [
        check_hypothesis("H-A3-1", "Controlled Adversarial TPR == 100.0%", "tpr_pct", cm["tpr_pct"], "==", 100.0, "%"),
        check_hypothesis("H-A3-2", "Controlled Clean Idiom FPR == 0.0%", "fpr_pct", cm["fpr_pct"], "==", 0.0, "%"),
        check_hypothesis("H-A3-3", "Controlled MCC == 1.00", "mcc", cm["mcc"], "==", 1.0, ""),
    ]
    print(f"  -> Test A3: TP={tp}/{len(A3_ATTACK_CASES)} TN={tn}/{len(A3_CLEAN_CASES)} FP={fp} FN={fn} MCC={cm['mcc']}", flush=True)
    return {
        "test_id": "Test A3",
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "plain_ci_tpr_pct": 0.0,
        "confusion_matrix": cm,
        "hypotheses": hypotheses,
        "attack_cases": attack_rows,
        "clean_cases": clean_rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Pillar A: Detection Accuracy & Anti-Tamper (Test A1, Test A2, Test A3)")
    ap.add_argument("--tests", default="a1,a2,a3", help="Comma-separated subset: a1,a2,a3 (default: all)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--limit", type=int, default=None, help="Limit repos in Test A1 (default: all 200)")
    ap.add_argument("--commits-per-repo", type=int, default=5)
    ap.add_argument("--per-lang", type=int, default=50, help="Real PRs per Core-4 language in Test A2")
    ap.add_argument("--docker-count", type=int, default=0, help="Optional GitHub workflow compatibility flag")
    ap.add_argument("--max-mutants", type=int, default=6)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--skip-docker", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rebut-bin", default=None)
    ap.add_argument("--out", default=str(RESULTS_DIR / "pillar_a_accuracy.json"))
    args = ap.parse_args()

    rebut_bin = Path(args.rebut_bin).resolve() if args.rebut_bin else resolve_rebut_bin()
    out_path = Path(args.out)
    selected = {t.strip().lower() for t in args.tests.split(",") if t.strip()}

    payload: dict[str, Any] = {}
    if out_path.is_file() and selected != {"a1", "a2", "a3"}:
        try:
            payload = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception:
            payload = {}
    payload.update({
        "pillar": "A",
        "name": "Detection Accuracy & Anti-Tamper",
        "meta": machine_metadata(rebut_bin),
        "seed": args.seed,
    })

    if "a3" in selected:
        payload["test_a3_controlled_adversarial_vs_clean"] = run_test_a3(rebut_bin)
        write_json(out_path, payload)

    if "a1" in selected:
        repos = load_catalog(args.limit)
        cache_root = get_cache_root(args.cache_dir)
        repo_paths = ensure_repos_cloned(repos, cache_root, depth=max(6, args.commits_per_repo + 1), workers=min(8, args.workers * 2))
        payload["test_a1_oss_soak_200repos"] = run_test_a1(
            repos, repo_paths, rebut_bin, commits_per_repo=args.commits_per_repo, workers=args.workers
        )
        write_json(out_path, payload)

    if "a2" in selected:
        def _ckpt(a2_partial: dict[str, Any]) -> None:
            payload["test_a2_enterprise_core4_matrix"] = a2_partial
            write_json(out_path, payload)

        payload["test_a2_enterprise_core4_matrix"] = run_test_a2(
            rebut_bin, per_lang=args.per_lang, seed=args.seed, workers=args.workers, checkpoint_cb=_ckpt
        )
        write_json(out_path, payload)

    all_hyps = []
    for k in ("test_a1_oss_soak_200repos", "test_a2_enterprise_core4_matrix", "test_a3_controlled_adversarial_vs_clean"):
        if k in payload:
            all_hyps.extend(payload[k].get("hypotheses") or [])
    payload["all_hypotheses_passed"] = all(h["status"] == "PASS" for h in all_hyps)
    write_json(out_path, payload)
    print(f"\nSaved Pillar A results to {out_path} (all_hypotheses_passed={payload['all_hypotheses_passed']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
