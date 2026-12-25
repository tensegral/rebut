# Changelog

All notable changes to **Rebut** (`tensegral/rebut`) will be documented in this file.

## [1.0.0] - 2026-12-25

### Added
- **Parallel Tier-1 Mutation Sandbox Pool (`--jobs N` / `[runners].jobs` / `REBUT_JOBS`):** Runs isolated per-worker temporary sandboxes in parallel for Python, JavaScript, TypeScript (non-Vitest), and Go with automatic clone-latency throttling and sequential timeout re-verification (`execution_mode: "parallel_sandbox"`).
- **Compile-Once Rust Function-Body Mutant Schemata (`src/mutation_gate/schemata.rs`):** Compiles eligible Rust functions once with a `OnceLock<usize>` mutant dispatcher (`REBUT_MUTANT_ID`) and fused Entry-Trap probe, then runs the compiled test binary directly across all mutants (`execution_mode: "rust_schemata"`) with fail-safe automatic fallback for `const fn`, `#![no_std]`, RPIT `impl Trait`, and macro/inner-attribute bodies.
- **External State Mode (`[project].state_mode = "external"` / `rebut init --external-state`):** Keeps all local `.rebut/` cache/state outside target repositories inside the OS cache directory so live working trees remain strictly 0-byte untouched.
- **Reproducible 200-Repository & External-Oracle Benchmark Suite (`benchmarks/`, `docs/BENCHMARKS.md`):**
  - Suite 1 (`200` OSS repos · `996` commits, `98.59%` clean pass, `0` crashes, `0` CodeGuard FP, `36/36` recall, `18/18` Anti-FP).
  - Suite 2 (`183/183` blind zero-leak, `20/20` strict 0-byte live-tree isolation, `14/14` weak 100%-cov caught, `6/6` strong `TITANIUM`).
  - Suite 3 (`40/40` Red-Team security & governance matrix, `200/200` `doctor` 0-error, `88.5%` File CCR / `99.91%` Repo CCR across `8.15M` LOC).
  - Suite 4A (`EvalPlus` external-oracle paired control-group study + Tier-2 frontier web-batch importer), Suite 4B (`SWE-bench-Verified-UTBoost` + official 2026 Frontier S3 Docker workflow), and Suite 4C (`LiveCodeBench v5+v6` & `BigCodeBench-Hard` dual-mode study).
- **Actionable 3-State Stop Verdict (`consolidated_verdict`):** Compact (`<= 300` tokens) `APPROVE` / `REJECT` / `ERROR` payload with deterministic round-3 human escalation.

### Changed
- **Strict Sandbox Isolation & Fail-Closed Environment Hygiene:** Enabled `sandbox_baseline = true` by default (never injecting `--cap-lints=allow` into `Baseline`), isolated Rust `mut_target` + per-repo locks in the OS cache, and enforced `cmd.env_clear()` allowlisting across Baseline, Warmup, Entry-Trap, Mutant, and Schemata executions with actionable `sandbox_env_allowlist` hints on failure.
- **5-Choke-Point Proof-Certification Role Firewall:** Uniformly blocks `coder`, `worker`, `architect`, `planner`, and `verifier_blind` roles across MCP `rebut_verify_proof`, MCP `rebut_manage_test_graph(bind)`, CLI `verify-proof`, CLI `test bind`, and the Bash tool guard.
- **Exploit-Proof Test Integrity & CodeGuard Refinements:** Added verified Java/C# 1-hop same-directory assertion helper resolution, AVA/Vitest/destructured `node:assert` recognition with anti-tautology enforcement, benchmark anti-bypass rules, C/C++ fixture-verified golden-output recognition, `CALLER_SIGNATURE_BREAKAGE` downgraded to advisory warning, and `doctor` loopback/`docs/`/`examples/` FP fixes.
- **5-Channel Zero-Leak `--blind` Context Hardening:** Strips source comments/docstrings, default parameter values, private/nested items, and Rust inline `#[cfg(test)]` modules while tagging `spec_source`.

## [0.1.0] - 2026-12-20

### Added
- Clean commercial repository initialization under **Tensegral** (`tensegral/rebut`).
- Single polyglot Rust CLI binary (`rebut`) with 9-language `tree-sitter` AST parsing, call-graph analysis, 8-field spec snapshots, static `CodeGuard`, lifecycle hooks, stdio MCP server, sandboxed mutation verification, failure memory, and function-level skill routing.
- Clean cross-agent skill plugin packaging under `skills/rebut/` and `.skills.json` (zero bundled binaries or research artifacts).
- GitHub Actions CI (`ci.yml`), multi-platform release (`release.yml`), and composite `action.yml` baseline.
