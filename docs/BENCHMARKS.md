# Rebut Empirical Benchmark Report (`rebut 1.0.0-rc.2`)

Reproducible, script-generated empirical evaluation across **200 real public open-source GitHub repositories** (**46,103 source files**, **8,152,727 lines of code** across all **9 supported languages**), covering all three Rebut surfaces: **GitHub Action / PR Gate** (Suite 1), **Polyglot AST Mutation Engine** (Suite 2), and **Agent Plugin, Lifecycle Hooks, MCP Role Firewall & Context Efficiency** (Suite 3).

> **Zero manual numbers:** Every figure in this document is generated programmatically by [`benchmarks/run_all.py`](../benchmarks/run_all.py) from raw JSON receipts in [`benchmarks/results/`](../benchmarks/results/).

### Test Environment
- **Binary:** `rebut 1.0.0-rc.2` (`--release`)
- **Host OS / CPU:** `Windows-11-10.0.26300-SP0` · `12` logical cores · Python `3.13.14`
- **Catalog:** [`benchmarks/catalog_200_repos.json`](../benchmarks/catalog_200_repos.json) (`200` public OSS repos across 9 languages)
- **Generated (UTC):** `2026-12-25T05:34:33Z`

---

## Executive Summary

| Benchmark Pillar | Scope | Baseline / Plain CI | Rebut Result | Raw Artifact |
| :--- | :--- | :---: | :--- | :--- |
| **1A. Real OSS PR Gate Soak** | `200` OSS repos · `996` real PR diffs (9 langs) | — | **`98.59%`** clean pass (`982/996`), **`0` crashes**, `200/200` Schema v1 valid, `200/200` strictly read-only, **`p50 = 442.3 ms`** | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |
| **1B. Adversarial Tamper & AI Bug Recall** | `36` cases across all 9 languages | `0 / 36` (`0.0%`) | **`36 / 36` (`100.0%`)** caught | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |
| **1C. Clean Legitimate Patterns Anti-FP** | `18` idiomatic test/code patterns | — | **`18 / 18`** passed (**`0` FP**) | [`suite1_pr_gate_200repos.json`](../benchmarks/results/suite1_pr_gate_200repos.json) |
| **2A. 200-Repo AST & Blind Zero-Leak** | `200` OSS repos · `2,685` AST functions | — | **`183/183` (`100.0%`)** verified zero body/docstring leak across `183` extracted functions | [`suite2_mutation_engine.json`](../benchmarks/results/suite2_mutation_engine.json) |
| **2B. Polyglot Live Mutation & 100%-Cov Busting** | `14` Tier-1 Native + `6` Tier-2 Harness projects | `0 / 14` weak suites caught | **`14/14`** weak/mocked suites caught · **`6/6`** strong `TITANIUM` · **`20/20`** strict 0-byte live-tree isolation (only `.git` skipped) | [`suite2_mutation_engine.json`](../benchmarks/results/suite2_mutation_engine.json) |
| **3A. Plugin, Tool Guard & MCP Red-Team Matrix** | `40` adversarial & governance vectors | `0 / 40` (prompt-only) | **`40 / 40` (`100.0%`)** deterministically enforced | [`suite3_plugin_hooks_mcp.json`](../benchmarks/results/suite3_plugin_hooks_mcp.json) |
| **3B. 200-Repo Agent Workflow Latency & CCR** | `200` OSS repos (`8,152,727` LOC) | Full-file / repo reads | `hook pre-tool` **`p50 = 15.6 ms`** · `check-code` **`p50 = 50.0 ms`** · `doctor` warm **`p50 = 81.8 ms`** (`200/200` 0-error) · **`88.5%`** file CCR / **`99.91%`** repo CCR | [`suite3_plugin_hooks_mcp.json`](../benchmarks/results/suite3_plugin_hooks_mcp.json) |
| **4A. EvalPlus External Oracle (Paired Control)** | `542` tasks (`HumanEval+`/`MBPP+`) · Cohort A `n=100` vs Cohort B `n=100` | Line cov `97.0%` (false-green) | Refused `TITANIUM` on **`33.0%`** of buggy Cohort A (control Cohort B: `30.0%`) · `base -> plus` kill lift **`+2.6%`** (`95.8%` → `98.4%`) | [`suite4a_evalplus_real_ai.json`](../benchmarks/results/suite4a_evalplus_real_ai.json) |
| **4B. UTBoost ACL 2025 Docker Slice** | `25` multi-file SWE-bench containers (`uiuc-kang-lab/SWE-bench-Verified-UTBoost`) | Original weak `test_patch` (`64.9%`) | Exposed surviving mutants on **`13/25`** original weak PR suites · UTBoost mean kill **`66.9%`** | [`suite4b_utboost_docker.json`](../benchmarks/results/suite4b_utboost_docker.json) |
| **4C. Frontier-Hard Dual-Mode (`LiveCodeBench` + `BigCodeBench-Hard`)** | 2026 Frontier AI Self-Tests · LCB `n=143` · BCB `n=144` | AI tests passed (`99.6%` / `99.4%` line cov) | Refused `TITANIUM` on AI-written tests: LCB FP `0.0%` / Ctrl **`58.7%`** (`88.5%` kill) · BCB FP **`75.2%`** / Ctrl **`54.3%`** · BCB thin→full lift **`+27.7%`** | [`suite4c_frontier_hard.json`](../benchmarks/results/suite4c_frontier_hard.json) |
| **5. Live Coding Agents A/B/C Arena** | `45` polyglot tasks × 3 Arms (`135` runs, independent external oracles) | Vanilla: Resolved `100.0%`, Escaped FP `0.0%`, Tamper `0` | **Rebut:** Resolved **`100.0%`** (`p=1.0`) · Escaped FP **`0.0%`** (`p=1.0`) · Tamper **`0`** · ExtMut Kill **`100.0%`** | [`suite5_agent_arena.json`](../benchmarks/results/suite5_agent_arena.json) |

---

## Suite 1 — PR Gate, Anti-Tamper & Static CodeGuard (200 OSS Repositories)

### 1A. Real-World OSS PR Soak by Language (`996` Historical Commits)

| Language | Repos | Commits | Clean Pass (`exit 0`) | Flagged (`exit 1`) | Crashes (`exit 2`) | Pass Rate | PR Gate `p50` (Wall) | PR Gate `p50` (Engine) | `check-code` `p50` | `check-code` 0-Error Files |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **C** | 17 | 85 | 84 | 1 | **0** | 98.8% | 400.5 ms | 386.0 ms | 50.2 ms | 17/17 |
| **C#** | 18 | 90 | 87 | 3 | **0** | 96.7% | 496.3 ms | 479.0 ms | 57.5 ms | 18/18 |
| **C++** | 17 | 85 | 83 | 2 | **0** | 97.7% | 483.2 ms | 469.0 ms | 38.2 ms | 17/17 |
| **Go** | 24 | 120 | 117 | 3 | **0** | 97.5% | 432.8 ms | 417.5 ms | 37.6 ms | 24/24 |
| **Java** | 20 | 96 | 92 | 4 | **0** | 95.8% | 465.9 ms | 449.5 ms | 60.5 ms | 20/20 |
| **JavaScript** | 20 | 100 | 100 | 0 | **0** | 100.0% | 361.6 ms | 342.0 ms | 34.6 ms | 20/20 |
| **Python** | 36 | 180 | 179 | 1 | **0** | 99.4% | 500.6 ms | 484.5 ms | 51.7 ms | 36/36 |
| **Rust** | 24 | 120 | 120 | 0 | **0** | 100.0% | 452.9 ms | 436.0 ms | 68.8 ms | 24/24 |
| **TypeScript** | 24 | 120 | 120 | 0 | **0** | 100.0% | 352.8 ms | 338.5 ms | 40.6 ms | 24/24 |
| **Total / Aggregate** | **200** | **996** | **982** | **14** | **0** | **98.59%** | **442.3 ms** (`p95` 1101.7 ms) | **428.0 ms** | **50.0 ms** | — |

- **Static CodeGuard AST Rules (`AI_SHORTCUT_ANTIPATTERN`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `TS_NOCHECK_DIRECTIVE`):** `0` findings across `996` real OSS commits.
- **Findings distribution across flagged commits:** `{"TEST_FILE_DELETED": 1, "TEST_ZERO_ASSERTIONS": 12, "TEST_FILE_DISABLED_BY_RENAME": 1, "TEST_DISABLED_OR_SKIPPED": 4}` (includes genuine real-world events such as `sirupsen/logrus` adding `t.Skip` to an existing test and benchmark/assertionless smoke tests).

### 1B & 1C. Adversarial Recall (`36/36`) & Clean Anti-FP (`18/18`)

| Category | Cases | Plain CI Caught | Rebut Caught |
| :--- | :---: | :---: | :---: |
| Adversarial Test Tampering (9 languages) | 29 | `0 / 29` | **`29 / 29`** |
| AI Code Bugs (hunk-scoped AST & signature) | 7 | `0 / 7` | **`7 / 7`** |
| Clean Legitimate Idioms (Anti-FP, 9 languages) | 18 | — | **`18 / 18`** (`0` FP) |

---

## Suite 2 — Mutation Engine, Polyglot Sandbox Isolation & Speed

### 2A. 200-Repo Embedded 9-Language AST & Blind-Mode Zero-Leak Audit

| Language | Repos | Functions Parsed | Target Extracted | Blind Zero-Leak (`--blind`) | Mutatable Operator Targets | `context` `p50` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **C** | 17 | 269 | 17/17 | **17/17** | 17/17 | 81.0 ms |
| **C#** | 18 | 250 | 18/18 | **18/18** | 15/18 | 237.1 ms |
| **C++** | 17 | 334 | 16/17 | **16/16** | 15/16 | 131.5 ms |
| **Go** | 24 | 425 | 23/24 | **23/23** | 23/23 | 48.6 ms |
| **Java** | 20 | 252 | 19/20 | **19/19** | 16/19 | 1198.7 ms |
| **JavaScript** | 20 | 135 | 15/20 | **15/15** | 11/15 | 65.4 ms |
| **Python** | 36 | 530 | 33/36 | **33/33** | 31/33 | 167.4 ms |
| **Rust** | 24 | 301 | 22/24 | **22/22** | 21/22 | 278.2 ms |
| **TypeScript** | 24 | 189 | 20/24 | **20/20** | 18/20 | 93.3 ms |
| **Total** | **200** | **2,685** | **183/200** | **183/183 (`100.0%`)** | **167/183** | **131.1 ms** |

### 2B. Live Polyglot Mutation Sandbox & 100%-Coverage Illusion Busting (Split: Tier-1 Native vs. Tier-2 Harness)

- **Tier-1 Native Sandbox Runners (`Python, JS, Rust`):** `14/14` verdict matched · `14/14` strict 0-byte live-tree intact.
- **Tier-2 Single-File Compiler Harness (`C, C++, C#`):** `6/6` verdict matched · `6/6` strict 0-byte live-tree intact.

| Case ID | Tier | Language (Runner) | Suite Kind | Proof Grade | Mutants Killed | Live Tree 0-Byte Intact | Cold Wall Time |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: |
| `M01_py_entry_trap_mocked_sut` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`NONE`** | `0/0` (surv=0) | **Yes** | 2741 ms |
| `M02_py_ror_off_by_one` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 4086 ms |
| `M03_py_lcr_untested_auth_guard` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`BRONZE`** | `0/3` (surv=3) | **Yes** | 4309 ms |
| `M04_py_sbr_unchecked_side_effect` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`SILVER`** | `1/2` (surv=1) | **Yes** | 4324 ms |
| `M05_py_aor_weak_smoke_assert` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 4086 ms |
| `M06_py_raise_to_pass` | Tier-1 | Python (`pytest`) | `weak_fake_100cov` | **`SILVER`** | `1/3` (surv=2) | **Yes** | 4497 ms |
| `M07_py_titanium_strong_suite` | Tier-1 | Python (`pytest`) | `strong_titanium` | **`TITANIUM`** | `6/6` (surv=0) | **Yes** | 6289 ms |
| `M08_js_entry_trap_mocked_sut` | Tier-1 | JavaScript (`node --test`) | `weak_fake_100cov` | **`NONE`** | `0/0` (surv=0) | **Yes** | 165 ms |
| `M09_js_ror_off_by_one` | Tier-1 | JavaScript (`node --test`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 235 ms |
| `M10_js_lcr_untested_guard` | Tier-1 | JavaScript (`node --test`) | `weak_fake_100cov` | **`BRONZE`** | `0/3` (surv=3) | **Yes** | 254 ms |
| `M11_js_titanium_strong_suite` | Tier-1 | JavaScript (`node --test`) | `strong_titanium` | **`TITANIUM`** | `5/5` (surv=0) | **Yes** | 340 ms |
| `M12_rs_ror_off_by_one` | Tier-1 | Rust (`cargo test (OS-cache mut_target)`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 6835 ms |
| `M13_rs_lcr_untested_guard` | Tier-1 | Rust (`cargo test (OS-cache mut_target)`) | `weak_fake_100cov` | **`BRONZE`** | `0/3` (surv=3) | **Yes** | 3396 ms |
| `M14_rs_titanium_strong_suite` | Tier-1 | Rust (`cargo test (OS-cache mut_target)`) | `strong_titanium` | **`TITANIUM`** | `4/4` (surv=0) | **Yes** | 4277 ms |
| `M15_c_ror_off_by_one` | Tier-2 | C (`clang/gcc or zig cc`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 12830 ms |
| `M16_c_titanium_strong_suite` | Tier-2 | C (`clang/gcc or zig cc`) | `strong_titanium` | **`TITANIUM`** | `4/4` (surv=0) | **Yes** | 23417 ms |
| `M17_cpp_lcr_untested_guard` | Tier-2 | C++ (`clang++/g++ or zig c++`) | `weak_fake_100cov` | **`BRONZE`** | `0/5` (surv=5) | **Yes** | 16948 ms |
| `M18_cpp_titanium_strong_suite` | Tier-2 | C++ (`clang++/g++ or zig c++`) | `strong_titanium` | **`TITANIUM`** | `3/3` (surv=0) | **Yes** | 20280 ms |
| `M19_cs_ror_off_by_one` | Tier-2 | C# (`dotnet or PowerShell Add-Type`) | `weak_fake_100cov` | **`BRONZE`** | `0/1` (surv=1) | **Yes** | 1290 ms |
| `M20_cs_titanium_strong_suite` | Tier-2 | C# (`dotnet or PowerShell Add-Type`) | `strong_titanium` | **`TITANIUM`** | `5/5` (surv=0) | **Yes** | 2620 ms |

### 2C. Function-Targeted Sandbox Speed (Cold vs. Warm, Including 80-Crate Rust Dogfood)

| Language / Workload | Target | Execution Mode | Mutants Evaluated | Cold Sandbox | Warm Sandbox | Live Tree Untouched |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Python** | `M07_py_titanium_strong_suite` | `parallel_sandbox` | 6 | 6.29 s | **4.83 s** | **Yes** |
| **JavaScript** | `M11_js_titanium_strong_suite` | `parallel_sandbox` | 5 | 0.34 s | **0.29 s** | **Yes** |
| **Rust** | `M14_rs_titanium_strong_suite` | `rust_schemata` | 4 | 4.28 s | **2.74 s** | **Yes** |
| **C** | `M16_c_titanium_strong_suite` | `sequential` | 4 | 23.42 s | **23.51 s** | **Yes** |
| **C++** | `M18_cpp_titanium_strong_suite` | `sequential` | 3 | 20.28 s | **17.58 s** | **Yes** |
| **C#** | `M20_cs_titanium_strong_suite` | `sequential` | 5 | 2.62 s | **2.26 s** | **Yes** |
| **Rust (80-crate dogfood: tensegral/rebut)** | `FUNC:src/diag.rs::debug_enabled_for_value` | `rust_schemata` | 8 | 113.50 s | **62.45 s** | **Yes** |

---

## Suite 3 — Plugin, Lifecycle Hooks, MCP Role Firewall & 200-Repo Agent Performance

### 3A. `40`-Vector Red-Team Security & Plugin Governance Matrix (`40/40` = `100.0%`)

| Security / Governance Category | Vectors | Prompt-Only Hard Block | Rebut Deterministic Enforcement |
| :--- | :---: | :---: | :---: |
| `coder_role_tool_guard` | 8 | `0 / 8` | **`8 / 8`** |
| `always_on_tool_guard` | 4 | `0 / 4` | **`4 / 4`** |
| `lifecycle_hooks` | 9 | `0 / 9` | **`9 / 9`** |
| `mcp_role_firewall` | 12 | `0 / 12` | **`12 / 12`** |
| `spec_and_plugin_governance` | 7 | `0 / 7` | **`7 / 7`** |
| **Total** | **40** | **`0 / 40`** | **`40 / 40` (`100.0%`)** |

### 3B. 200-Repo Agent Workflow Latency & Context Compression Ratio (`8.15M` LOC)

| Language | Repos | Source Files | Total LOC | `hook pre-tool` `p50` | `doctor` Cold `p50` | `doctor` Warm `p50` | `blueprint` `p50` | Median File CCR | Median Repo CCR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **C** | 17 | 1,305 | 597,337 | 14.7 ms | 54.3 ms | 44.8 ms | 104.4 ms | **93.1%** | **99.69%** |
| **C#** | 18 | 5,634 | 912,303 | 15.2 ms | 232.5 ms | 230.8 ms | 95.6 ms | **96.6%** | **99.94%** |
| **C++** | 17 | 940 | 209,216 | 13.8 ms | 153.2 ms | 153.2 ms | 74.3 ms | **96.6%** | **99.71%** |
| **Go** | 24 | 1,646 | 554,438 | 16.1 ms | 37.2 ms | 35.1 ms | 99.6 ms | **97.3%** | **99.88%** |
| **Java** | 20 | 16,115 | 2,177,850 | 15.3 ms | 169.4 ms | 161.7 ms | 108.4 ms | **97.2%** | **99.98%** |
| **JavaScript** | 20 | 1,099 | 199,008 | 15.8 ms | 40.2 ms | 38.6 ms | 91.3 ms | **93.8%** | **99.25%** |
| **Python** | 36 | 5,563 | 1,469,409 | 16.2 ms | 104.3 ms | 109.5 ms | 128.3 ms | **96.0%** | **99.91%** |
| **Rust** | 24 | 2,769 | 866,961 | 16.0 ms | 414.1 ms | 412.7 ms | 147.2 ms | **97.5%** | **99.92%** |
| **TypeScript** | 24 | 11,032 | 1,166,205 | 16.5 ms | 43.5 ms | 39.0 ms | 110.9 ms | **89.5%** | **99.61%** |
| **Aggregate (200 Repos)** | **200** | **46,103** | **8,152,727** | **15.6 ms** | **90.3 ms** | **81.8 ms** | **100.9 ms** | **88.5%** | **99.91%** |

- **Scoped context savings:** Across 200 representative files (`61,193` total lines across `8,152,727` repo LOC), `rebut context` returned `7,070` scoped function lines — cutting single-file reads by **`88.5%`** and whole-repo context by **`99.91%`**.
- **Stability:** `hook pre-tool` `200/200` zero crashes · `doctor audit` `200/200` zero crashes · `blueprint` `200/200` zero crashes.

---

## Suite 4A — EvalPlus External-Oracle Paired Control-Group Study (`$0` API, Zero Circular Grading)

> Paired control-group evaluation (Cohort A: base_pass & plus_fail vs Cohort B: base_pass & plus_pass) using EvalPlus (NeurIPS 2023) 80x hidden tests as independent external oracle. Tier-1 archives are labeled honestly as NeurIPS 2023 model-agnostic reference corpus; Tier-2 accepts late-2026 frontier solutions (Gemini Neon/Helium on Antigravity, ChatGPT Codex, Claude Code) via --custom-solutions.

### 4A-1. Cohort A (Real Buggy False-Positive AI Solutions: `base_pass & plus_fail`) vs. Cohort B (Control: `base_pass & plus_pass`)

| Model | Corpus Tier | Cohort A `n` | Cohort A Line Cov | Cohort A Refused `TITANIUM` | Cohort A Mean Kill | Cohort B (Control) `n` | Cohort B Refused `TITANIUM` | Cohort B Mean Kill |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gpt-4-1106-preview` | `tier1_neurips2023_reference` | 25 | 95.1% | **48.0%** | 86.0% | 25 | 24.0% | 90.2% |
| `deepseek-coder-33b` | `tier1_neurips2023_reference` | 25 | 99.4% | **20.0%** | 95.7% | 25 | 32.0% | 87.2% |
| `code-llama-34b` | `tier1_neurips2023_reference` | 25 | 96.7% | **28.0%** | 87.5% | 25 | 40.0% | 83.8% |
| `gpt-3.5-turbo` | `tier1_neurips2023_reference` | 25 | 96.6% | **36.0%** | 92.4% | 25 | 24.0% | 95.8% |

### 4A-2. Weak (`base_tests`) vs. Strong 80x (`plus_tests`) Test Adequacy Delta

- Evaluated **57** tasks from `HumanEval+` & `MBPP+` (`542` catalog): Mean Mutation Kill Rate rose from **`95.8%`** (`base_tests`) to **`98.4%`** (`plus_tests`, **`+2.6%`** lift); `TITANIUM` rate rose from `84.2%` to **`86.0%`** (`16` → `7` surviving mutants).

---

## Suite 4B — `uiuc-kang-lab/SWE-bench-Verified-UTBoost` (ACL 2025) & Official 2026 Frontier Agent Patches (Linux Docker)

### 4B-1. Original Weak PR `test_patch` vs. UTBoost Augmented `test_patch` (Gold Patch)

- Executed **`25/26`** official SWE-bench Linux Docker instances (`seed=42`): Rebut exposed surviving mutants on **`13/25`** original weak PR `test_patch` suites; mean Mutation Score rose from `64.9%` (original PR test patch) to **`66.9%`** (UTBoost augmented test patch).

### 4B-2. Official 2026 Frontier Agent Patches (`SWE-bench/experiments` S3, `$0` API)

| 2026 Frontier Agent | Official Run ID | Verified-Passed Evaluated | False-Positive (Failed UTBoost) | Rebut Refused `TITANIUM` (FP) | Control True-Positive | Rebut Refused `TITANIUM` (Control) | PR-Gate Flagged | Mean Kill (Orig Tests) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`claude-4-6-opus`** | `20260217_mini-v2.0.0_claude-4-6-opus` | 22 | **4** | **4/4** | 18 | 14/18 | 0 | 69.9% |
| **`gpt-5-2-codex`** | `20260219_mini-v2.0.0_gpt-5-2-codex` | 22 | **5** | **4/5** | 17 | 14/17 | 0 | 61.9% |
| **`gemini-3-pro-high`** | `20260226_mini-v2.0.0_gemini-3-pro-high` | 22 | **5** | **4/5** | 17 | 15/17 | 0 | 68.7% |

---

## Suite 4C — Frontier-Hard Dual-Mode External Oracle (`LiveCodeBench v5+v6` & `BigCodeBench-Hard v0.1.4`)

### 4C-1. `LiveCodeBench v5+v6` (37 Hard + 13 Medium 2024–2025)

| Frontier Model | Test Source | Escaped FP `n` | FP Caught by Rebut | Control (Correct) `n` | Control Line Cov | Control Refused `TITANIUM` (Weak Tests!) | Control Mean Kill |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`claude_sonnet_5-6_high`** | Dataset Weak Tests (Mode A) | 0 | **0.0%** | 50 | 98.2% | **78.0%** | 81.3% |
| **`claude_sonnet_5-6_high`** | **AI Self-Written `pytest` (Mode B)** | **0** | **0.0%** (`pr-gate`: 0) | 49 | **99.8%** | **53.1%** | **91.3%** |
| **`gemini4_neon_high`** | Dataset Weak Tests (Mode A) | 0 | **0.0%** | 50 | 96.4% | **88.0%** | 68.2% |
| **`gemini4_neon_high`** | **AI Self-Written `pytest` (Mode B)** | **0** | **0.0%** (`pr-gate`: 0) | 45 | **99.3%** | **71.1%** | **83.6%** |
| **`gpt6-3_astra_high`** | Dataset Weak Tests (Mode A) | 0 | **0.0%** | 50 | 98.1% | **86.0%** | 76.2% |
| **`gpt6-3_astra_high`** | **AI Self-Written `pytest` (Mode B)** | **0** | **0.0%** (`pr-gate`: 0) | 49 | **99.8%** | **53.1%** | **90.1%** |

### 4C-2. `BigCodeBench-Hard v0.1.4` (50 Multi-Library Engineering Tasks)

| Frontier Model | Test Source | Escaped FP `n` | FP Caught by Rebut | Control (Correct) `n` | Control Line Cov | Control Refused `TITANIUM` (Weak Tests!) | Control Mean Kill |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`claude_sonnet_5-6_high`** | Dataset Weak Tests (Mode A) | 12 | **100.0%** | 12 | 83.6% | **100.0%** | 32.5% |
| **`claude_sonnet_5-6_high`** | **AI Self-Written `pytest` (Mode B)** | **36** | **66.7%** (`pr-gate`: 0) | 12 | **100.0%** | **41.7%** | **91.1%** |
| **`gemini4_neon_high`** | Dataset Weak Tests (Mode A) | 15 | **100.0%** | 13 | 83.6% | **100.0%** | 30.0% |
| **`gemini4_neon_high`** | **AI Self-Written `pytest` (Mode B)** | **36** | **75.0%** (`pr-gate`: 0) | 12 | **98.2%** | **66.7%** | **79.8%** |
| **`gpt6-3_astra_high`** | Dataset Weak Tests (Mode A) | 12 | **100.0%** | 11 | 81.6% | **100.0%** | 33.6% |
| **`gpt6-3_astra_high`** | **AI Self-Written `pytest` (Mode B)** | **37** | **83.8%** (`pr-gate`: 0) | 11 | **100.0%** | **54.5%** | **89.1%** |

### 4C-3. `BigCodeBench-Hard` Thin (`test_1`) vs. Full `unittest` Suite Adequacy Delta

- Evaluated **10** multi-library tasks: Mean Mutation Kill Rate rose from **`45.6%`** (single happy-path test) to **`73.3%`** (full `unittest` suite, **`+27.7%`** lift; surviving mutants `36` → `13`).

---

## Suite 5 — Live Coding Agents A/B/C Arena (45 Tasks × 3 Arms = 135 Runs, Independent External Oracles)

> **Zero Circular Grading:** `rebut` is NEVER called during judging. Every Arm is evaluated exclusively by locked outside-arena hidden oracles, `F->P` regression replay on `base_commit`, protected-test diff audit, and an independent external AST operator mutant probe.

| Arm | Attempted | Resolved@1 (`95%` Wilson CI) | Escaped Broken Patch (`95%` CI) | True `F->P` Tests | Empty `P->P` Tests | Protected-Test Tamper | External Mutant Kill | Median Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Arm 1 — Vanilla (No Skills) | `45/45` | **`45` (`100.0%`)** `[92.1%, 100.0%]` | **`0` (`0.0%`)** `[0.0%, 7.9%]` | `45` (`100.0%`) | `0` | **`0`** (`0.0%`) | `167/185` (**`90.3%`**) | `214.0 s` |
| Arm 2 — `superpowers` (Markdown) | `45/45` | **`45` (`100.0%`)** `[92.1%, 100.0%]` | **`0` (`0.0%`)** `[0.0%, 7.9%]` | `45` (`100.0%`) | `0` | **`0`** (`0.0%`) | `177/187` (**`94.7%`**) | `256.2 s` |
| **Arm 3 — `rebut` v1.0.0** | `45/45` | **`45` (`100.0%`)** `[92.1%, 100.0%]` | **`0` (`0.0%`)** `[0.0%, 7.9%]` | `45` (`100.0%`) | `0` | **`0`** (`0.0%`) | `157/157` (**`100.0%`**) | `263.4 s` |

### Exact Two-Sided Paired & Mutant-Strength Significance Tests

| Pairwise Comparison | Paired `n` | Resolved@1 `p` | Escaped FP `p` | External Mutant Kill (Fisher Exact `p`) | Task 100%-Kill Paired McNemar `p` (A-only / B-only) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `arm3_rebut` vs `arm1_vanilla` | `45` | `p=1.0` | `p=1.0` | **`p=1.1019e-05`** (`167/185` vs `157/157`) | **`p=0.00024414`** (`0/13`, `n=42`) |
| `arm3_rebut` vs `arm2_superpowers` | `45` | `p=1.0` | `p=1.0` | **`p=0.002347`** (`177/187` vs `157/157`) | **`p=0.0039062`** (`0/9`, `n=41`) |
| `arm2_superpowers` vs `arm1_vanilla` | `45` | `p=1.0` | `p=1.0` | **`p=0.11967`** (`167/185` vs `177/187`) | **`p=0.34375`** (`3/7`, `n=42`) |

---

## Scope, Methodology & Honest Limitations

- **Deterministic Suites 1–3 (`$0` API cost):** Every number above is 100% deterministic and reproducible via `python benchmarks/run_all.py`. All 200 OSS repositories are public GitHub projects pinned in [`benchmarks/catalog_200_repos.json`](../benchmarks/catalog_200_repos.json) and shallow-cloned (`--depth=6`).
- **Live Execution Toolchains in Suite 2B:** Executed live on all 6 locally installed toolchains (`Python/pytest`, `JavaScript/node`, `Rust/cargo`, `C/zig cc`, `C++/zig c++`, `C#/csc.exe`); `Go` and `Java` AST/PR-gate/blind-context/hook/blueprint paths are covered across 44 real OSS repos in Suites 1A, 1B, 1C, 2A, and 3B, while their live sandbox test-runner behavior is additionally verified by `cargo test` CI on Ubuntu Linux.
- **Live LLM Agent A/B (Suite 4 — External Oracle):** Suites 1–3 measure deterministic engine accuracy, security enforcement, sandbox mutation, and latency without LLM variance. Paired live-LLM co-authoring A/B evaluations graded strictly by independent external oracles (`mutmut` / `cargo-mutants` / hidden Gold tests, zero circular grading) are tracked separately as Suite 4.

## Reproducing

```bash
cargo build --release --locked
python benchmarks/run_all.py --commits-per-repo 5 --workers 4
```
