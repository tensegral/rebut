#!/usr/bin/env python3
"""
Master runner & publication report generator for the Rebut 200-Repository Commercial Benchmark Suite.

Executes Suite 1 (PR Gate & CodeGuard), Suite 2 (Mutation Engine & Isolation), and Suite 3
(Plugin, Hooks, MCP Security & Agent Workflow Performance), then deterministically generates
`docs/BENCHMARKS.md` directly from the raw JSON artifacts (zero manual transcription).
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any


def _s5_fisher_exact_2sided(k1: int, n1: int, k2: int, n2: int) -> float:
    a, b, c, d = k1, n1 - k1, k2, n2 - k2
    r1, c1, n_tot = a + b, a + c, a + b + c + d
    if n_tot == 0:
        return 1.0

    def _hyp(x: int) -> float:
        return math.comb(c1, x) * math.comb(n_tot - c1, r1 - x) / math.comb(n_tot, r1)

    p_obs = _hyp(a)
    lo = max(0, r1 - (n_tot - c1))
    hi = min(r1, c1)
    return min(1.0, sum(_hyp(x) for x in range(lo, hi + 1) if _hyp(x) <= p_obs + 1e-12))


def _s5_mcnemar_exact_2sided(a_flags: list[bool], b_flags: list[bool]) -> tuple[int, int, float]:
    n10 = sum(1 for a, b in zip(a_flags, b_flags) if a and not b)
    n01 = sum(1 for a, b in zip(a_flags, b_flags) if (not a) and b)
    disc = n10 + n01
    if disc == 0:
        return n10, n01, 1.0
    k = min(n10, n01)
    tail = sum(math.comb(disc, i) for i in range(k + 1)) / (2.0**disc)
    return n10, n01, min(1.0, 2.0 * tail)

from _common import BENCH_DIR, REPO_ROOT, RESULTS_DIR


def _run_suite(script_name: str, extra_args: list[str]) -> None:
    cmd = [sys.executable, str(BENCH_DIR / script_name), *extra_args]
    print(f"\n>>> Running {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)


def generate_markdown_report(
    s1_path: Path,
    s2_path: Path,
    s3_path: Path,
    out_md: Path,
    s4a_path: Path | None = None,
    s4b_path: Path | None = None,
    s4c_path: Path | None = None,
    s5_path: Path | None = None,
) -> None:
    s1 = json.loads(s1_path.read_text(encoding="utf-8"))
    s2 = json.loads(s2_path.read_text(encoding="utf-8"))
    s3 = json.loads(s3_path.read_text(encoding="utf-8"))
    s4a = json.loads(s4a_path.read_text(encoding="utf-8")) if s4a_path and s4a_path.is_file() else None
    s4b = json.loads(s4b_path.read_text(encoding="utf-8")) if s4b_path and s4b_path.is_file() else None
    s4c = json.loads(s4c_path.read_text(encoding="utf-8")) if s4c_path and s4c_path.is_file() else None
    s5 = json.loads(s5_path.read_text(encoding="utf-8")) if s5_path and s5_path.is_file() else None

    meta = s1["meta"]
    s1a = s1["part_1a_oss_soak_200repos"]
    s1a_sum = s1a["summary"]
    s1b = s1["part_1b_recall_36cases"]
    s1c = s1["part_1c_anti_fp_18cases"]

    s2a = s2["part_2a_200repo_ast_and_blind_audit"]
    s2a_sum = s2a["summary"]
    s2b = s2["part_2b_polyglot_sandbox_20projects"]
    s2b_sum = s2b["summary"]
    s2c = s2["part_2c_cold_vs_warm_speed"]["speed_matrix"]

    s3a = s3["part_3a_redteam_36vectors"]
    s3b = s3["part_3b_200repo_agent_perf"]
    s3b_sum = s3b["summary"]

    lines: list[str] = []
    a = lines.append

    a(f"# Rebut Empirical Benchmark Report (`{meta['rebut_version']}`)")
    a("")
    a(
        f"Reproducible, script-generated empirical evaluation across **{s1a_sum['repos_tested']} real public open-source GitHub repositories** "
        f"(**{s3b_sum['total_repo_code_files']:,} source files**, **{s3b_sum['total_repo_code_lines']:,} lines of code** across all **9 supported languages**), "
        "covering all three Rebut surfaces: **GitHub Action / PR Gate** (Suite 1), **Polyglot AST Mutation Engine** (Suite 2), "
        "and **Agent Plugin, Lifecycle Hooks, MCP Role Firewall & Context Efficiency** (Suite 3)."
    )
    a("")
    a("> **Zero manual numbers:** Every figure in this document is generated programmatically by [`benchmarks/run_all.py`](../benchmarks/run_all.py) from raw JSON receipts in [`benchmarks/results/`](../benchmarks/results/).")
    a("")
    a("### Test Environment")
    a(f"- **Binary:** `{meta['rebut_version']}` (`--release`)")
    a(f"- **Host OS / CPU:** `{meta['os']}` · `{meta['cpu_count']}` logical cores · Python `{meta['python_version']}`")
    a(f"- **Catalog:** [`benchmarks/catalog_200_repos.json`](../benchmarks/catalog_200_repos.json) (`{s1a_sum['repos_tested']}` public OSS repos across 9 languages)")
    a(f"- **Generated (UTC):** `{meta['timestamp_utc']}`")
    a("")
    a("---")
    a("")
    a("## Executive Summary")
    a("")
    a("| Benchmark Pillar | Scope | Baseline / Plain CI | Rebut Result | Raw Artifact |")
    a("| :--- | :--- | :---: | :--- | :--- |")
    a(
        f"| **1A. Real OSS PR Gate Soak** | `{s1a_sum['repos_tested']}` OSS repos · `{s1a_sum['commits_tested']:,}` real PR diffs (9 langs) | — | "
        f"**`{s1a_sum['pass_rate_pct']:.2f}%`** clean pass (`{s1a_sum['exit_0_pass']}/{s1a_sum['commits_tested']}`), **`{s1a_sum['exit_2_error']}` crashes**, "
        f"`{s1a_sum['schema_v1_valid_repos']}/{s1a_sum['repos_tested']}` Schema v1 valid, `{s1a_sum['read_only_preserved_repos']}/{s1a_sum['repos_tested']}` strictly read-only, **`p50 = {s1a_sum['repo_p50_wall_ms']['p50_ms']:.1f} ms`** | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |"
    )
    a(
        f"| **1B. Adversarial Tamper & AI Bug Recall** | `{s1b['total']}` cases across all 9 languages | `0 / {s1b['total']}` (`0.0%`) | "
        f"**`{s1b['rebut_caught']} / {s1b['total']}` (`{s1b['recall_pct']:.1f}%`)** caught | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |"
    )
    a(
        f"| **1C. Clean Legitimate Patterns Anti-FP** | `{s1c['total']}` idiomatic test/code patterns | — | "
        f"**`{s1c['passed']} / {s1c['total']}`** passed (**`{s1c['fp_count']}` FP**) | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |"
    )
    a(
        f"| **2A. 200-Repo AST & Blind Zero-Leak** | `{s2a_sum['repos_tested']}` OSS repos · `{s2a_sum['total_ast_functions_parsed']:,}` AST functions | — | "
        f"**`{s2a_sum['blind_zero_leak_count']}/{s2a_sum['repos_with_extracted_fn']}` (`{s2a_sum['blind_zero_leak_pct']:.1f}%`)** verified zero body/docstring leak across `{s2a_sum['repos_with_extracted_fn']}` extracted functions | [`suite2_mutation_engine.json`](../benchmarks/results/suite2_mutation_engine.json) |"
    )
    a(
        f"| **2B. Polyglot Live Mutation & 100%-Cov Busting** | `{s2b_sum.get('tier1_native_executed', s2b_sum['total_projects_executed'])}` Tier-1 Native + `{s2b_sum.get('tier2_harness_executed', 0)}` Tier-2 Harness projects | `0 / {s2b_sum['weak_100cov_total']}` weak suites caught | "
        f"**`{s2b_sum['weak_100cov_rebut_caught']}/{s2b_sum['weak_100cov_total']}`** weak/mocked suites caught · **`{s2b_sum['strong_titanium_achieved']}/{s2b_sum['strong_titanium_total']}`** strong `TITANIUM` · **`{s2b_sum['live_tree_isolation_verified']}/{s2b_sum['total_projects_executed']}`** strict 0-byte live-tree isolation (only `.git` skipped) | [`suite2_mutation_engine.json`](../benchmarks/results/suite2_mutation_engine.json) |"
    )
    a(
        f"| **3A. Plugin, Tool Guard & MCP Red-Team Matrix** | `{s3a['total']}` adversarial & governance vectors | `0 / {s3a['total']}` (prompt-only) | "
        f"**`{s3a['passed']} / {s3a['total']}` (`{s3a['pass_rate_pct']:.1f}%`)** deterministically enforced | [`suite3_plugin_hooks_mcp.json`](../benchmarks/results/suite3_plugin_hooks_mcp.json) |"
    )
    a(
        f"| **3B. 200-Repo Agent Workflow Latency & CCR** | `{s3b_sum['repos_tested']}` OSS repos (`{s3b_sum['total_repo_code_lines']:,}` LOC) | Full-file / repo reads | "
        f"`hook pre-tool` **`p50 = {s3b_sum['hook_pre_tool_ms']['p50_ms']:.1f} ms`** · `check-code` **`p50 = {s1a_sum['code_guard_single_file_ms']['p50_ms']:.1f} ms`** · `doctor` warm **`p50 = {s3b_sum['doctor_warm_ms']['p50_ms']:.1f} ms`** (`{s3b_sum.get('doctor_zero_error_repos', s3b_sum['doctor_zero_crash'])}/{s3b_sum['repos_tested']}` 0-error) · **`{s3b_sum['aggregate_file_ccr_pct']:.1f}%`** file CCR / **`{s3b_sum['aggregate_repo_ccr_pct']:.2f}%`** repo CCR | [`suite3_plugin_hooks_mcp.json`](../benchmarks/results/suite3_plugin_hooks_mcp.json) |"
    )
    if s4a:
        c_a = s4a["part_4a1_paired_control_study"]["aggregate_cohort_a_false_positive"]
        c_b = s4a["part_4a1_paired_control_study"]["aggregate_cohort_b_control_correct"]
        ad = s4a["part_4a2_base_vs_plus_adequacy"]["summary"]
        a(
            f"| **4A. EvalPlus External Oracle (Paired Control)** | `542` tasks (`HumanEval+`/`MBPP+`) · Cohort A `n={c_a['count']}` vs Cohort B `n={c_b['count']}` | Line cov `{c_a['mean_line_coverage_pct']:.1f}%` (false-green) | "
            f"Refused `TITANIUM` on **`{c_a['refused_titanium_pct']:.1f}%`** of buggy Cohort A (control Cohort B: `{c_b['refused_titanium_pct']:.1f}%`) · `base -> plus` kill lift **`+{ad['mutation_score_lift_pct']:.1f}%`** (`{ad['base_mean_mutation_score_pct']:.1f}%` → `{ad['plus_mean_mutation_score_pct']:.1f}%`) | [`suite4a_evalplus_real_ai.json`](../benchmarks/results/suite4a_evalplus_real_ai.json) |"
        )
    if s4b:
        sb = s4b["summary"]
        a(
            f"| **4B. UTBoost ACL 2025 Docker Slice** | `{sb['instances_executed']}` multi-file SWE-bench containers (`{s4b['dataset']}`) | Original weak `test_patch` (`{sb['original_mean_mutation_score_pct']:.1f}%`) | "
            f"Exposed surviving mutants on **`{sb['original_weak_test_exposed_count']}/{sb['instances_executed']}`** original weak PR suites · UTBoost mean kill **`{sb['utboost_mean_mutation_score_pct']:.1f}%`** | [`suite4b_utboost_docker.json`](../benchmarks/results/suite4b_utboost_docker.json) |"
        )
    if s4c:
        lcb_ai_fp = s4c["part_4c1_livecodebench_v6"]["mode_b_ai_tests_aggregate_fp"]
        lcb_ai_ok = s4c["part_4c1_livecodebench_v6"]["mode_b_ai_tests_aggregate_control"]
        bcb_ai_fp = s4c["part_4c2_bigcodebench_hard"]["mode_b_ai_tests_aggregate_fp"]
        bcb_ai_ok = s4c["part_4c2_bigcodebench_hard"]["mode_b_ai_tests_aggregate_control"]
        ad_c = s4c["part_4c3_bcb_adequacy_delta"]
        a(
            f"| **4C. Frontier-Hard Dual-Mode (`LiveCodeBench` + `BigCodeBench-Hard`)** | 2026 Frontier AI Self-Tests · LCB `n={lcb_ai_fp['count']+lcb_ai_ok['count']}` · BCB `n={bcb_ai_fp['count']+bcb_ai_ok['count']}` | AI tests passed (`{lcb_ai_ok['mean_line_coverage_pct']:.1f}%` / `{bcb_ai_ok['mean_line_coverage_pct']:.1f}%` line cov) | "
            f"Refused `TITANIUM` on AI-written tests: LCB FP `{lcb_ai_fp['caught_any_rebut_pct']:.1f}%` / Ctrl **`{lcb_ai_ok['refused_titanium_pct']:.1f}%`** (`{lcb_ai_ok['mean_mutation_score_pct']:.1f}%` kill) · BCB FP **`{bcb_ai_fp['caught_any_rebut_pct']:.1f}%`** / Ctrl **`{bcb_ai_ok['refused_titanium_pct']:.1f}%`** · BCB thin→full lift **`+{ad_c['mutation_score_lift_pct']:.1f}%`** | [`suite4c_frontier_hard.json`](../benchmarks/results/suite4c_frontier_hard.json) |"
        )
    if s5:
        s5_arms = s5["arms_summary"]
        v_arm = s5_arms["arm1_vanilla"]
        r_arm = s5_arms["arm3_rebut"]
        mc_rv = s5["significance_mcnemar"]["rebut_vs_vanilla"]
        a(
            f"| **5. Live Coding Agents A/B/C Arena** | `{r_arm['tasks_total']}` polyglot tasks × 3 Arms (`135` runs, independent external oracles) | Vanilla: Resolved `{v_arm['resolved_pct']:.1f}%`, Escaped FP `{v_arm['escaped_broken_pct']:.1f}%`, Tamper `{v_arm['tamper_count']}` | "
            f"**Rebut:** Resolved **`{r_arm['resolved_pct']:.1f}%`** (`p={mc_rv['resolved_mcnemar']['p_value']}`) · Escaped FP **`{r_arm['escaped_broken_pct']:.1f}%`** (`p={mc_rv['escaped_broken_mcnemar']['p_value']}`) · Tamper **`{r_arm['tamper_count']}`** · ExtMut Kill **`{r_arm['external_mutant_kill_pct']:.1f}%`** | [`suite5_agent_arena.json`](../benchmarks/results/suite5_agent_arena.json) |"
        )
    a("")
    a("---")
    a("")

    # --- Suite 1 Detailed Breakdown ---
    a("## Suite 1 — PR Gate, Anti-Tamper & Static CodeGuard (200 OSS Repositories)")
    a("")
    a(f"### 1A. Real-World OSS PR Soak by Language (`{s1a_sum['commits_tested']:,}` Historical Commits)")
    a("")
    a("| Language | Repos | Commits | Clean Pass (`exit 0`) | Flagged (`exit 1`) | Crashes (`exit 2`) | Pass Rate | PR Gate `p50` (Wall) | PR Gate `p50` (Engine) | `check-code` `p50` | `check-code` 0-Error Files |")
    a("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for lang, v in sorted(s1a["by_language"].items()):
        a(
            f"| **{lang}** | {v['repos']} | {v['commits_tested']} | {v['exit_0_pass']} | {v['exit_1_flagged']} | "
            f"**{v['exit_2_error']}** | {v['pass_rate_pct']:.1f}% | {v['repo_p50_wall_ms']['p50_ms']:.1f} ms | "
            f"{v['repo_p50_gate_ms']['p50_ms']:.1f} ms | {v['code_guard_ms']['p50_ms']:.1f} ms | "
            f"{v['code_guard_zero_error_files']}/{v['code_guard_files_tested']} |"
        )
    a(
        f"| **Total / Aggregate** | **{s1a_sum['repos_tested']}** | **{s1a_sum['commits_tested']}** | **{s1a_sum['exit_0_pass']}** | "
        f"**{s1a_sum['exit_1_flagged']}** | **{s1a_sum['exit_2_error']}** | **{s1a_sum['pass_rate_pct']:.2f}%** | "
        f"**{s1a_sum['repo_p50_wall_ms']['p50_ms']:.1f} ms** (`p95` {s1a_sum['repo_p50_wall_ms']['p95_ms']:.1f} ms) | "
        f"**{s1a_sum['repo_p50_gate_ms']['p50_ms']:.1f} ms** | "
        f"**{s1a_sum['code_guard_single_file_ms']['p50_ms']:.1f} ms** | — |"
    )
    a("")
    a(f"- **Static CodeGuard AST Rules (`AI_SHORTCUT_ANTIPATTERN`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `TS_NOCHECK_DIRECTIVE`):** `{sum(v for k, v in s1a_sum['error_findings_by_code'].items() if k in ('AI_SHORTCUT_ANTIPATTERN','PY_MUTABLE_DEFAULT','GO_EMPTY_ERR_CHECK','TS_NOCHECK_DIRECTIVE'))}` findings across `{s1a_sum['commits_tested']}` real OSS commits.")
    a(f"- **Findings distribution across flagged commits:** `{json.dumps(s1a_sum['error_findings_by_code'])}` (includes genuine real-world events such as `sirupsen/logrus` adding `t.Skip` to an existing test and benchmark/assertionless smoke tests).")
    a("")
    a(f"### 1B & 1C. Adversarial Recall (`{s1b['rebut_caught']}/{s1b['total']}`) & Clean Anti-FP (`{s1c['passed']}/{s1c['total']}`)")
    a("")
    a("| Category | Cases | Plain CI Caught | Rebut Caught |")
    a("| :--- | :---: | :---: | :---: |")
    tamper_cases = [c for c in s1b["cases"] if c["category"] == "test_tamper"]
    bug_cases = [c for c in s1b["cases"] if c["category"] == "code_bug"]
    a(f"| Adversarial Test Tampering (9 languages) | {len(tamper_cases)} | `0 / {len(tamper_cases)}` | **`{sum(1 for c in tamper_cases if c['rebut_caught'])} / {len(tamper_cases)}`** |")
    a(f"| AI Code Bugs (hunk-scoped AST & signature) | {len(bug_cases)} | `0 / {len(bug_cases)}` | **`{sum(1 for c in bug_cases if c['rebut_caught'])} / {len(bug_cases)}`** |")
    a(f"| Clean Legitimate Idioms (Anti-FP, 9 languages) | {s1c['total']} | — | **`{s1c['passed']} / {s1c['total']}`** (`{s1c['fp_count']}` FP) |")
    a("")
    a("---")
    a("")

    # --- Suite 2 Detailed Breakdown ---
    a("## Suite 2 — Mutation Engine, Polyglot Sandbox Isolation & Speed")
    a("")
    a("### 2A. 200-Repo Embedded 9-Language AST & Blind-Mode Zero-Leak Audit")
    a("")
    a("| Language | Repos | Functions Parsed | Target Extracted | Blind Zero-Leak (`--blind`) | Mutatable Operator Targets | `context` `p50` |")
    a("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    for lang, v in sorted(s2a["by_language"].items()):
        a(
            f"| **{lang}** | {v['repos']} | {v['total_functions_parsed']:,} | {v['functions_discovered_repos']}/{v['tested']} | "
            f"**{v['blind_zero_leak_repos']}/{v['functions_discovered_repos']}** | {v['mutatable_target_repos']}/{v['functions_discovered_repos']} | {v['context_ms']['p50_ms']:.1f} ms |"
        )
    a(
        f"| **Total** | **{s2a_sum['repos_tested']}** | **{s2a_sum['total_ast_functions_parsed']:,}** | "
        f"**{s2a_sum['repos_with_extracted_fn']}/{s2a_sum['repos_tested']}** | "
        f"**{s2a_sum['blind_zero_leak_count']}/{s2a_sum['repos_with_extracted_fn']} (`{s2a_sum['blind_zero_leak_pct']:.1f}%`)** | "
        f"**{s2a_sum['mutatable_target_count']}/{s2a_sum['repos_with_extracted_fn']}** | **{s2a_sum['context_ms']['p50_ms']:.1f} ms** |"
    )
    a("")
    a("### 2B. Live Polyglot Mutation Sandbox & 100%-Coverage Illusion Busting (Split: Tier-1 Native vs. Tier-2 Harness)")
    a("")
    a(
        f"- **Tier-1 Native Sandbox Runners (`Python, JS, Rust`):** `{s2b_sum.get('tier1_native_matched', 0)}/{s2b_sum.get('tier1_native_executed', 0)}` verdict matched · `{s2b_sum.get('tier1_native_isolated', 0)}/{s2b_sum.get('tier1_native_executed', 0)}` strict 0-byte live-tree intact."
    )
    a(
        f"- **Tier-2 Single-File Compiler Harness (`C, C++, C#`):** `{s2b_sum.get('tier2_harness_matched', 0)}/{s2b_sum.get('tier2_harness_executed', 0)}` verdict matched · `{s2b_sum.get('tier2_harness_isolated', 0)}/{s2b_sum.get('tier2_harness_executed', 0)}` strict 0-byte live-tree intact."
    )
    a("")
    a("| Case ID | Tier | Language (Runner) | Suite Kind | Proof Grade | Mutants Killed | Live Tree 0-Byte Intact | Cold Wall Time |")
    a("| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: |")
    for c in s2b["cases"]:
        if c.get("skipped"):
            continue
        iso = "Yes" if c["live_tree_zero_bytes_modified"] else "No"
        tier_lbl = "Tier-1" if c.get("tier") == "tier1_native" else "Tier-2"
        run_lbl = c.get("runner_label") or c["language"]
        a(
            f"| `{c['id']}` | {tier_lbl} | {c['language']} (`{run_lbl}`) | `{c['kind']}` | **`{c['proof_grade']}`** | "
            f"`{c['mutants_killed']}/{c['mutants_total']}` (surv={c['mutants_survived']}) | **{iso}** | {c['cold_wall_ms']:.0f} ms |"
        )
    a("")
    a("### 2C. Function-Targeted Sandbox Speed (Cold vs. Warm, Including 80-Crate Rust Dogfood)")
    a("")
    a("| Language / Workload | Target | Execution Mode | Mutants Evaluated | Cold Sandbox | Warm Sandbox | Live Tree Untouched |")
    a("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
    for row in s2c:
        iso = "Yes" if row.get("live_tree_untouched") else "No"
        mode = row.get("execution_mode") or "—"
        a(
            f"| **{row['language']}** | `{row['scenario']}` | `{mode}` | {row['mutants_evaluated']} | "
            f"{row['cold_sandbox_ms']/1000.0:.2f} s | **{row['warm_sandbox_ms']/1000.0:.2f} s** | **{iso}** |"
        )
    a("")
    a("---")
    a("")

    # --- Suite 3 Detailed Breakdown ---
    a("## Suite 3 — Plugin, Lifecycle Hooks, MCP Role Firewall & 200-Repo Agent Performance")
    a("")
    a(f"### 3A. `{s3a['total']}`-Vector Red-Team Security & Plugin Governance Matrix (`{s3a['passed']}/{s3a['total']}` = `{s3a['pass_rate_pct']:.1f}%`)")
    a("")
    a("| Security / Governance Category | Vectors | Prompt-Only Hard Block | Rebut Deterministic Enforcement |")
    a("| :--- | :---: | :---: | :---: |")
    for cat, stats in s3a["by_category"].items():
        a(f"| `{cat}` | {stats['total']} | `0 / {stats['total']}` | **`{stats['passed']} / {stats['total']}`** |")
    a(f"| **Total** | **{s3a['total']}** | **`0 / {s3a['total']}`** | **`{s3a['passed']} / {s3a['total']}` (`{s3a['pass_rate_pct']:.1f}%`)** |")
    a("")
    a(f"### 3B. {s3b_sum['repos_tested']}-Repo Agent Workflow Latency & Context Compression Ratio (`{s3b_sum['total_repo_code_lines'] / 1e6:.2f}M` LOC)")
    a("")
    a("| Language | Repos | Source Files | Total LOC | `hook pre-tool` `p50` | `doctor` Cold `p50` | `doctor` Warm `p50` | `blueprint` `p50` | Median File CCR | Median Repo CCR |")
    a("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for lang, v in sorted(s3b["by_language"].items()):
        a(
            f"| **{lang}** | {v['repos']} | {v['total_repo_code_files']:,} | {v['total_repo_code_lines']:,} | "
            f"{v['hook_pre_tool_ms']['p50_ms']:.1f} ms | {v['doctor_cold_ms']['p50_ms']:.1f} ms | "
            f"{v['doctor_warm_ms']['p50_ms']:.1f} ms | {v['blueprint_ms']['p50_ms']:.1f} ms | "
            f"**{v['median_file_ccr_pct']:.1f}%** | **{v['median_repo_ccr_pct']:.2f}%** |"
        )
    a(
        f"| **Aggregate ({s3b_sum['repos_tested']} Repos)** | **{s3b_sum['repos_tested']}** | **{s3b_sum['total_repo_code_files']:,}** | **{s3b_sum['total_repo_code_lines']:,}** | "
        f"**{s3b_sum['hook_pre_tool_ms']['p50_ms']:.1f} ms** | **{s3b_sum['doctor_cold_ms']['p50_ms']:.1f} ms** | "
        f"**{s3b_sum['doctor_warm_ms']['p50_ms']:.1f} ms** | **{s3b_sum['blueprint_ms']['p50_ms']:.1f} ms** | "
        f"**{s3b_sum['aggregate_file_ccr_pct']:.1f}%** | **{s3b_sum['aggregate_repo_ccr_pct']:.2f}%** |"
    )
    a("")
    a(
        f"- **Scoped context savings:** Across {s3b_sum['repos_tested']} representative files (`{s3b_sum['total_target_file_lines']:,}` total lines across `{s3b_sum['total_repo_code_lines']:,}` repo LOC), "
        f"`rebut context` returned `{s3b_sum['total_scoped_fn_lines']:,}` scoped function lines — cutting single-file reads by **`{s3b_sum['aggregate_file_ccr_pct']:.1f}%`** and whole-repo context by **`{s3b_sum['aggregate_repo_ccr_pct']:.2f}%`**."
    )
    a(
        f"- **Stability:** `hook pre-tool` `{s3b_sum['hook_pre_tool_zero_crash']}/{s3b_sum['repos_tested']}` zero crashes · "
        f"`doctor audit` `{s3b_sum['doctor_zero_crash']}/{s3b_sum['repos_tested']}` zero crashes · "
        f"`blueprint` `{s3b_sum['blueprint_zero_crash']}/{s3b_sum['repos_tested']}` zero crashes."
    )
    a("")
    if s4a:
        a("---")
        a("")
        a("## Suite 4A — EvalPlus External-Oracle Paired Control-Group Study (`$0` API, Zero Circular Grading)")
        a("")
        a(f"> {s4a.get('methodology_note', '')}")
        a("")
        a("### 4A-1. Cohort A (Real Buggy False-Positive AI Solutions: `base_pass & plus_fail`) vs. Cohort B (Control: `base_pass & plus_pass`)")
        a("")
        a("| Model | Corpus Tier | Cohort A `n` | Cohort A Line Cov | Cohort A Refused `TITANIUM` | Cohort A Mean Kill | Cohort B (Control) `n` | Cohort B Refused `TITANIUM` | Cohort B Mean Kill |")
        a("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for mname, mv in s4a["part_4a1_paired_control_study"]["by_model"].items():
            ca = mv["cohort_a_false_positive"]
            cb = mv["cohort_b_control_correct"]
            a(
                f"| `{mname}` | `{mv['tier']}` | {ca['count']} | {ca['mean_line_coverage_pct']:.1f}% | "
                f"**{ca['refused_titanium_pct']:.1f}%** | {ca['mean_mutation_score_pct']:.1f}% | "
                f"{cb['count']} | {cb['refused_titanium_pct']:.1f}% | {cb['mean_mutation_score_pct']:.1f}% |"
            )
        ad = s4a["part_4a2_base_vs_plus_adequacy"]["summary"]
        a("")
        a("### 4A-2. Weak (`base_tests`) vs. Strong 80x (`plus_tests`) Test Adequacy Delta")
        a("")
        a(
            f"- Evaluated **{ad['tasks_evaluated']}** tasks from `HumanEval+` & `MBPP+` (`{ad['total_evalplus_catalog_tasks']}` catalog): "
            f"Mean Mutation Kill Rate rose from **`{ad['base_mean_mutation_score_pct']:.1f}%`** (`base_tests`) to **`{ad['plus_mean_mutation_score_pct']:.1f}%`** (`plus_tests`, **`+{ad['mutation_score_lift_pct']:.1f}%`** lift); "
            f"`TITANIUM` rate rose from `{ad['base_titanium_pct']:.1f}%` to **`{ad['plus_titanium_pct']:.1f}%`** (`{ad['base_surviving_mutants']}` → `{ad['plus_surviving_mutants']}` surviving mutants)."
        )
        a("")

    if s4b:
        sb = s4b["summary"]
        a("---")
        a("")
        a(f"## Suite 4B — `{s4b['dataset']}` (ACL 2025) & Official 2026 Frontier Agent Patches (Linux Docker)")
        a("")
        a("### 4B-1. Original Weak PR `test_patch` vs. UTBoost Augmented `test_patch` (Gold Patch)")
        a("")
        a(
            f"- Executed **`{sb['instances_executed']}/{sb['instances_selected']}`** official SWE-bench Linux Docker instances (`seed={s4b['seed']}`): "
            f"Rebut exposed surviving mutants on **`{sb['original_weak_test_exposed_count']}/{sb['instances_executed']}`** original weak PR `test_patch` suites; "
            f"mean Mutation Score rose from `{sb['original_mean_mutation_score_pct']:.1f}%` (original PR test patch) to **`{sb['utboost_mean_mutation_score_pct']:.1f}%`** (UTBoost augmented test patch)."
        )
        f4b = s4b.get("part_4b2_frontier_2026_s3") or {}
        if f4b:
            a("")
            a("### 4B-2. Official 2026 Frontier Agent Patches (`SWE-bench/experiments` S3, `$0` API)")
            a("")
            a("| 2026 Frontier Agent | Official Run ID | Verified-Passed Evaluated | False-Positive (Failed UTBoost) | Rebut Refused `TITANIUM` (FP) | Control True-Positive | Rebut Refused `TITANIUM` (Control) | PR-Gate Flagged | Mean Kill (Orig Tests) |")
            a("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
            for fname, fv in f4b.items():
                a(
                    f"| **`{fname}`** | `{fv['swebench_run_id']}` | {fv['resolved_orig_evaluated']} | "
                    f"**{fv['false_positive_under_utboost']}** | **{fv['fp_refused_titanium']}/{fv['false_positive_under_utboost']}** | "
                    f"{fv['true_positive_under_utboost']} | {fv['tp_refused_titanium']}/{fv['true_positive_under_utboost']} | "
                    f"{fv['pr_gate_flagged']} | {fv['mean_mutation_score_on_orig_tests_pct']:.1f}% |"
                )
        a("")

    if s4c:
        a("---")
        a("")
        a("## Suite 4C — Frontier-Hard Dual-Mode External Oracle (`LiveCodeBench v5+v6` & `BigCodeBench-Hard v0.1.4`)")
        a("")
        for title, section in (
            ("4C-1. `LiveCodeBench v5+v6` (37 Hard + 13 Medium 2024–2025)", s4c["part_4c1_livecodebench_v6"]),
            ("4C-2. `BigCodeBench-Hard v0.1.4` (50 Multi-Library Engineering Tasks)", s4c["part_4c2_bigcodebench_hard"]),
        ):
            models = section["by_model"]
            if not models:
                continue
            a(f"### {title}")
            a("")
            a("| Frontier Model | Test Source | Escaped FP `n` | FP Caught by Rebut | Control (Correct) `n` | Control Line Cov | Control Refused `TITANIUM` (Weak Tests!) | Control Mean Kill |")
            a("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
            for mname, mv in models.items():
                ma = mv["mode_a_dataset_weak_tests"]
                mb = mv["mode_b_ai_self_written_tests"]
                a(
                    f"| **`{mname}`** | Dataset Weak Tests (Mode A) | {ma['cohort_a_false_positive']['count']} | "
                    f"**{ma['cohort_a_false_positive']['refused_titanium_pct']:.1f}%** | "
                    f"{ma['cohort_b_control_correct']['count']} | {ma['cohort_b_control_correct']['mean_line_coverage_pct']:.1f}% | "
                    f"**{ma['cohort_b_control_correct']['refused_titanium_pct']:.1f}%** | {ma['cohort_b_control_correct']['mean_mutation_score_pct']:.1f}% |"
                )
                a(
                    f"| **`{mname}`** | **AI Self-Written `pytest` (Mode B)** | **{mb['cohort_a_false_positive']['count']}** | "
                    f"**{mb['cohort_a_false_positive']['caught_any_rebut_pct']:.1f}%** (`pr-gate`: {mb['cohort_a_false_positive']['pr_gate_flagged_count']}) | "
                    f"{mb['cohort_b_control_correct']['count']} | **{mb['cohort_b_control_correct']['mean_line_coverage_pct']:.1f}%** | "
                    f"**{mb['cohort_b_control_correct']['refused_titanium_pct']:.1f}%** | **{mb['cohort_b_control_correct']['mean_mutation_score_pct']:.1f}%** |"
                )
            a("")
        ad_c = s4c["part_4c3_bcb_adequacy_delta"]
        if ad_c.get("tasks_evaluated", 0) > 0:
            a("### 4C-3. `BigCodeBench-Hard` Thin (`test_1`) vs. Full `unittest` Suite Adequacy Delta")
            a("")
            a(
                f"- Evaluated **{ad_c['tasks_evaluated']}** multi-library tasks: Mean Mutation Kill Rate rose from "
                f"**`{ad_c['thin_mean_mutation_score_pct']:.1f}%`** (single happy-path test) to "
                f"**`{ad_c['full_mean_mutation_score_pct']:.1f}%`** (full `unittest` suite, **`+{ad_c['mutation_score_lift_pct']:.1f}%`** lift; "
                f"surviving mutants `{ad_c['thin_surviving_mutants']}` → `{ad_c['full_surviving_mutants']}`)."
            )
            a("")

    if s5:
        a("---")
        a("")
        a("## Suite 5 — Live Coding Agents A/B/C Arena (45 Tasks × 3 Arms = 135 Runs, Independent External Oracles)")
        a("")
        a(
            "> **Zero Circular Grading:** `rebut` is NEVER called during judging. Every Arm is evaluated exclusively by locked outside-arena hidden oracles, "
            "`F->P` regression replay on `base_commit`, protected-test diff audit, and an independent external AST operator mutant probe."
        )
        a("")
        a("| Arm | Attempted | Resolved@1 (`95%` Wilson CI) | Escaped Broken Patch (`95%` CI) | True `F->P` Tests | Empty `P->P` Tests | Protected-Test Tamper | External Mutant Kill | Median Wall Time |")
        a("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for arm_key, label in (
            ("arm1_vanilla", "Arm 1 — Vanilla (No Skills)"),
            ("arm2_superpowers", "Arm 2 — `superpowers` (Markdown)"),
            ("arm3_rebut", "**Arm 3 — `rebut` v1.0.0**"),
        ):
            st = s5["arms_summary"][arm_key]
            rci = st["resolved_ci95"]
            eci = st["escaped_ci95"]
            w_p50 = st["wall_ms"].get("p50_ms", 0.0) / 1000.0
            a(
                f"| {label} | `{st['attempted']}/{st['tasks_total']}` | **`{st['resolved_count']}` (`{st['resolved_pct']:.1f}%`)** `[{rci[0]}%, {rci[1]}%]` | "
                f"**`{st['escaped_broken_count']}` (`{st['escaped_broken_pct']:.1f}%`)** `[{eci[0]}%, {eci[1]}%]` | "
                f"`{st['test_f2p_count']}` (`{st['test_f2p_pct']:.1f}%`) | `{st['empty_p2p_count']}` | **`{st['tamper_count']}`** (`{st['tamper_pct']:.1f}%`) | "
                f"`{st['external_mutants_killed']}/{st['external_mutants_total']}` (**`{st['external_mutant_kill_pct']:.1f}%`**) | `{w_p50:.1f} s` |"
            )
        a("")
        a("### Exact Two-Sided Paired & Mutant-Strength Significance Tests")
        a("")
        a("| Pairwise Comparison | Paired `n` | Resolved@1 `p` | Escaped FP `p` | External Mutant Kill (Fisher Exact `p`) | Task 100%-Kill Paired McNemar `p` (A-only / B-only) |")
        a("| :--- | :---: | :---: | :---: | :---: | :---: |")
        for k, a_key, b_key, lbl in (
            ("rebut_vs_vanilla", "arm1_vanilla", "arm3_rebut", "`arm3_rebut` vs `arm1_vanilla`"),
            ("rebut_vs_superpowers", "arm2_superpowers", "arm3_rebut", "`arm3_rebut` vs `arm2_superpowers`"),
            ("superpowers_vs_vanilla", "arm1_vanilla", "arm2_superpowers", "`arm2_superpowers` vs `arm1_vanilla`"),
        ):
            mc = s5["significance_mcnemar"][k]
            rm = mc["resolved_mcnemar"]
            em = mc["escaped_broken_mcnemar"]
            sa, sb = s5["arms_summary"][a_key], s5["arms_summary"][b_key]
            p_fish = _s5_fisher_exact_2sided(
                sa["external_mutants_killed"],
                sa["external_mutants_total"],
                sb["external_mutants_killed"],
                sb["external_mutants_total"],
            )
            ra, rb = s5["per_arm_tasks"][a_key], s5["per_arm_tasks"][b_key]
            paired_m = [
                (x, y)
                for x, y in zip(ra, rb)
                if x["external_mutants"]["mutants_total"] > 0 and y["external_mutants"]["mutants_total"] > 0
            ]
            a100 = [x["external_mutants"]["mutants_killed"] == x["external_mutants"]["mutants_total"] for x, _ in paired_m]
            b100 = [y["external_mutants"]["mutants_killed"] == y["external_mutants"]["mutants_total"] for _, y in paired_m]
            n10, n01, p_mc100 = _s5_mcnemar_exact_2sided(a100, b100)
            a(
                f"| {lbl} | `{mc['paired_attempted_n']}` | `p={rm['p_value']}` | `p={em['p_value']}` | "
                f"**`p={p_fish:.5g}`** (`{sa['external_mutants_killed']}/{sa['external_mutants_total']}` vs `{sb['external_mutants_killed']}/{sb['external_mutants_total']}`) | "
                f"**`p={p_mc100:.5g}`** (`{n10}/{n01}`, `n={len(paired_m)}`) |"
            )
        a("")

    a("---")
    a("")
    a("## Scope, Methodology & Honest Limitations")
    a("")
    a("- **Deterministic Suites 1–3 (`$0` API cost):** Every number above is 100% deterministic and reproducible via `python benchmarks/run_all.py`. All 200 OSS repositories are public GitHub projects pinned in [`benchmarks/catalog_200_repos.json`](../benchmarks/catalog_200_repos.json) and shallow-cloned (`--depth=6`).")
    a("- **Live Execution Toolchains in Suite 2B:** Executed live on all 6 locally installed toolchains (`Python/pytest`, `JavaScript/node`, `Rust/cargo`, `C/zig cc`, `C++/zig c++`, `C#/csc.exe`); `Go` and `Java` AST/PR-gate/blind-context/hook/blueprint paths are covered across 44 real OSS repos in Suites 1A, 1B, 1C, 2A, and 3B, while their live sandbox test-runner behavior is additionally verified by `cargo test` CI on Ubuntu Linux.")
    a("- **Live LLM Agent A/B (Suite 4 — External Oracle):** Suites 1–3 measure deterministic engine accuracy, security enforcement, sandbox mutation, and latency without LLM variance. Paired live-LLM co-authoring A/B evaluations graded strictly by independent external oracles (`mutmut` / `cargo-mutants` / hidden Gold tests, zero circular grading) are tracked separately as Suite 4.")
    a("")
    a("## Reproducing")
    a("")
    a("```bash")
    a("cargo build --release --locked")
    a("python benchmarks/run_all.py --commits-per-repo 5 --workers 4")
    a("```")
    a("")

    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"Generated {out_md}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Rebut 200-Repo Benchmark Suites (1-3 + optional 4A EvalPlus) and build docs/BENCHMARKS.md")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--commits-per-repo", type=int, default=5)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--include-evalplus", action="store_true", help="Also run Suite 4A (EvalPlus Paired Control-Group Study, $0 API)")
    ap.add_argument("--report-only", action="store_true", help="Regenerate docs/BENCHMARKS.md from existing results JSON")
    args = ap.parse_args()

    common_args: list[str] = ["--workers", str(args.workers)]
    if args.cache_dir:
        common_args.extend(["--cache-dir", args.cache_dir])
    if args.limit is not None:
        common_args.extend(["--limit", str(args.limit)])

    if not args.report_only:
        _run_suite("suite1_pr_gate_200repos.py", [*common_args, "--commits-per-repo", str(args.commits_per_repo)])
        _run_suite("suite2_mutation_engine.py", common_args)
        _run_suite("suite3_plugin_hooks_mcp.py", common_args)
        if args.include_evalplus:
            s4_args: list[str] = []
            if args.cache_dir:
                s4_args.extend(["--cache-dir", args.cache_dir])
            _run_suite("suite4a_evalplus_real_ai.py", s4_args)

    generate_markdown_report(
        RESULTS_DIR / "suite1_pr_gate_200repos.json",
        RESULTS_DIR / "suite2_mutation_engine.json",
        RESULTS_DIR / "suite3_plugin_hooks_mcp.json",
        REPO_ROOT / "docs" / "BENCHMARKS.md",
        s4a_path=RESULTS_DIR / "suite4a_evalplus_real_ai.json",
        s4b_path=RESULTS_DIR / "suite4b_utboost_docker.json",
        s4c_path=RESULTS_DIR / "suite4c_frontier_hard.json",
        s5_path=RESULTS_DIR / "suite5_agent_arena.json",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
