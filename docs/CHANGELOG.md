# Changelog

All notable changes to **Rebut** (`tensegral/rebut`) will be documented in this file.

## [Unreleased / 1.1.0]

### Added
- **5-Minute RLVR Starter Kit (`examples/rlvr_starter/`):** Drop-in templates for **Harbor** (`harbor/Dockerfile` using `python:3.11-slim-trixie` + static `rebut-linux-x86_64-musl` + `harbor/verifier/test.sh` with `EXIT`-trap fail-closed `reward.json` and root signing-key isolation guard), **Modal** (`modal/modal_eval.py`, `modal>=1.0`), and **Daytona** (`daytona/daytona_eval.py`, `daytona>=0.20`), backed by a clean-vs-poisoned Python sample task (`sample_task/workspace/` isolated from sibling `gold.diff`) and 1-command local smoke test (`smoke_test.py [--docker]`).
- **Automated GitHub Maker–Checker Review Waivers (`action.yml`, `.github/scripts/auto_waiver.py`, `.github/scripts/render_pr_comment.py`):**
  - Opt-in `auto-waive-from-reviews: "true"` (default `"false"`) synthesizes external `$RUNNER_TEMP/rebut-auto-waivers.json` inside a dedicated `GH_TOKEN`-isolated step BEFORE `Run Rebut PR Gate`, enforcing live PR `head.sha` freshness, GitHub's review state machine (`APPROVED` / `CHANGES_REQUESTED` / `DISMISSED`), exact `commit_id == PR_HEAD_SHA`, human-only `reviewer != pr_author`, and **`OWNER`-only default authorization** (expandable explicitly via `waiver-approvers` allowlist — blocking read-only org `MEMBER`s and `triage` collaborators by default).
  - Appends a collapsible copy-pasteable `/rebut-waive <RULE> path=<PATH> reason="..."` hint block to both PR comments and Job Summaries strictly for waivable `error` findings (enforced 1-to-1 with `src/engines/pr_gate/waiver_rules.rs` via automated parity tests; never rendered for unwaivable security/sabotage rules).
  - Adds fail-closed PR checkout verification (`cat-file -e` on `base` & `head`, `merge-base`, and `merge-base --is-ancestor "$HEAD_REF" HEAD`) plus `pull_request_review` PR comment upserts (`tests/action_auto_waiver_test.py`).

## [1.0.1] - 2027-01-01

### Fixed
- **GitHub Action YAML Parsing (`action.yml`):** Replaced 3 unindented `<<EOF` heredocs in PR comment `curl` calls with piped `printf ... | curl -sS -K -` so `action.yml` parses cleanly as valid YAML while keeping `GH_TOKEN` out of process `argv`.
- **Self-Dogfood CI Workflow (`.github/workflows/rebut-gate.yml`):** Switched PR gate dogfooding to `uses: ./` so every PR validates live `action.yml` syntax and execution.

### Changed
- **GitHub Marketplace Listing (`action.yml`):** Shortened Action display name to **`Rebut Gate`** with `branding: { icon: shield, color: red }`, and switched `release.yml` to create Draft releases (`draft: true`) for clean 1-click Marketplace publishing while auto-updating floating `@v1` only once published.
- **Documentation & Community Health:** Added animated pure-SVG demo (`docs/assets/demo-verify.svg`), 5-language READMEs (`EN`, `VI`, `zh-CN`, `JA`, `KO`), Action outputs & GitHub Alerts, and `.github/SECURITY.md` + `.github/CONTRIBUTING.md`.

## [1.0.0] - 2026-12-30

### Added
- **Neutral Verification Kernel & 4-Command Front-Door CLI (`verify`, `blind`, `audit-rlvr`, `verify-receipt`):** Distilled `rebut --help` to exact 4 invariant front-door commands (with 9 callable operator/plumbing commands: `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test`) and a focused MCP surface (**2 default tools**: `rebut_verify`, `rebut_blind`; **`--full` 4 tools**: `+ rebut_verify_proof`, `rebut_audit_report`) with typed path/ref/role jailing (`--role` lock).
- **4-Stage AST Co-Deletion & Dual Risk-Budget `AuditStrictness` (`src/analyzers/co_deletion/`, `src/analyzers/test_integrity/`, `src/analyzers/code_guard/`):** Recognizes legitimate co-deleted source+test files, directory-wide cleanups, split-file test refactors (requiring zero assertion shrinkage), and verified `test_graph.json` co-deletions (`TEST_CO_DELETED_WITH_SOURCE`), while separating `VerifyDefault` (zero-FP default PR gate where `TEST_ZERO_ASSERTIONS`, `TEST_UNCONDITIONAL_SKIP`, and style-sensitive static rules stay advisory `warning`) from `StrictOrRlvr` (auto-promoted to blocking `error` on `--strict`, `[gate].mode = "strict"`, `high_risk_paths`, high-risk-coupled tests, credited split targets, and `audit-rlvr`).
- **Pure-Core `io_triage`, 3-Regime `T0` Baseline Budget & Open JSON Runner Protocol v1 (`src/analyzers/mutation/`):**
  - Static import-gated, dead-branch-safe, 1-hop AST side-effect triage skips DB/ORM, HTTP/network, FS-write, and subprocess shells (`SKIPPED_IO_BOUND`) in default `verify` while keeping pure logic and `high_risk_paths`/`--strict` targets fully mutated.
  - 3-regime wall-clock `T0` baseline budget (`<= 3 s` full budget, `3–15 s` critical-operator cap `<= 3` (`MUTATION_SLOW_BASELINE_CAPPED`), `> 15 s` skip (`SKIPPED_SLOW_BASELINE`), with Rust `--no-run` warmup excluded and skips disabled on PR-modified tests or `--strict`).
  - Fail-closed **Open JSON Runner Protocol v1** (`[runners.protocol.<name>]`, `stdin`/`stdout` JSON with `4 MiB` cap, `tests_executed >= 1` enforcement, `compile_error -> UNVIABLE` backfill, unconditional env scrubbing, and PR adapter-script tamper locking) documented in [`docs/runner-protocol.md`](docs/runner-protocol.md) with runnable reference adapter [`examples/protocol_adapter_python.py`](examples/protocol_adapter_python.py).
- **Maker–Checker Waivers & Offline DSSE Waiver Verification (`src/engines/pr_gate/waivers.rs`, `src/engines/pr_gate/waiver_rules.rs`, `src/engines/receipt/verify.rs`):**
  - Explicit opt-in `--waiver-file` + `--pr-author` on `verify`, `pr-gate`, and `action.yml` (`waivers-applied-count` output, auto-defaulted `pr-author` on `pull_request`, fail-closed `exit 2` under privileged triggers).
  - Atomic file-wide fail-closed validation (`approver != pr_author` with normalized ASCII identity matching, `reason >= 12` visible chars, strict RFC 3339 UTC expiry, safe non-blanket paths, unwaivable security-rule lock, and `WAIVER_FILE_MODIFIED_IN_PR` tamper lock). Blocked uniformly across all agent roles (`ROLE_FIREWALL_BLOCK` in CLI; `ROLE_FIREWALL_VIOLATION` in MCP/hooks).
  - Cryptographically sealed into Ed25519 DSSE (`in-toto` v1) receipts via exact `1` `rebut:waivers` SHA-256 subject + `predicate.waivers_applied[]`, validated offline by **Always-On Step 4** (`POLICY_INVALID_WAIVER_RECORD`) and optional **`verify-receipt --forbid-waivers`** (`POLICY_WAIVERS_FORBIDDEN`).
- **5-Channel Zero-Leak `rebut blind` Engine (`src/engines/blind.rs`) & 3-Mode Tree-sitter AST Masker (`src/analyzers/ts_parser/mask.rs`):** Dedicated zero-leak blind signature extractor (`sanitize_blind_signature`, public symbol filtering, Rust inline `#[cfg(test)]` stripping, forcing `source_code = ""`, `docstring = ""`, `imports = []`, `callees = []`) paired with a 3-mode Tree-sitter AST masker (comment-only, comments+strings, byte-flag masking) across Core-4 analyzers.
- **Core-4 High-Speed Mutation Execution Engines (`src/analyzers/mutation/`):**
  - Single-process Python batch & bytecode TCE engine (`python_inprocess`) with process-state snapshotting and `BaseException` timeout protection.
  - Compile-once Rust function-body mutant schemata (`rust_schemata`) with `OnceLock<usize>` dispatcher and fused Entry-Trap probe.
  - Parallel Tier-1 workspace sandbox pool (`parallel_sandbox`, `--jobs N` / `[runners].jobs` / `REBUT_JOBS`) for JS/TS/Go/fallback Python.
  - Dual-Tier Counterexample Witness (`witness: fn(...) => head=X vs mut=Y` + polyglot boundary gap hints), intra-procedural dominance pruning, and read-only batched 2-hop cross-module caller impact tests (`CROSS_MODULE_REGRESSION`).
- **Pure-Rust Ed25519 DSSE (`in-toto` v1) Receipts & 4-Check RLVR Certifier (`src/engines/receipt/`, `src/engines/rlvr_cert/`):** `rebut keygen`, `--receipt-out`, `rebut verify-receipt`, and `rebut audit-rlvr` (Harbor `reward.json` output across git/workspace leakage hygiene, strict test integrity, trivial-stub hackability probe, and gold-patch F2P + hunk mutation adequacy).
- **45-Second Reproducible Demo (`examples/demo_rebut_verify.py`):** Demonstrates plain `pytest` false-green vs. bare `rebut verify` catching test tampering, cross-module regression, and a concrete runtime counterexample witness.

### Changed
- **4-Layer Zero-Cycle Architecture Locked by Automated DAG Tests (`tests/arch_dag_test.rs`):** Decomposed the entire Rust codebase into 4 strict acyclic layers (`foundation` -> `analyzers` -> `engines` -> `interface`) with zero root shims (`src/lib.rs` = `4` lines), `<= 6` fan-out per leaf, `<= 1,000` LOC per leaf, and `<= 250` LOC per function (`12/12` automated DAG invariants enforced in `cargo test`).
- **Core-4 Native AST Focus + Open JSON Runner Protocol v1:** Focused built-in AST parsing, co-deletion, `CodeGuard`, and native mutation runners strictly on `Python`, `TypeScript`, `JavaScript`, `Rust`, and `Go`, delegating Java/C#/C/C++ and custom build systems to `[runners.protocol.*]` to eliminate multi-language maintenance drag and false-positive surface.
- **2026 Fail-Closed Security Hardening:** Untrusted `rebut.toml` execution settings are ignored fail-closed unless `--trust-repo-config` / `REBUT_TRUST_REPO_CONFIG=1` is passed and `rebut.toml` + adapter scripts are unmodified; unconditional secret/control env scrubbing + code-injection env blocklist (`PYTEST_*`, `NODE_OPTIONS`, `LD_*`, `DYLD_*`, etc.); `safe_git_command` (`-c core.fsmonitor=false -c core.sshCommand=false`); single-pass `git cat-file --batch`; `action.yml` privileged-trigger & same-UID receipt isolation guards.
- **MSRV `1.88`:** Updated `Cargo.toml` `rust-version` and CI parity checks (`0` clippy warnings across `--all-targets`, `100%` workspace tests passing).

## [0.1.0] - 2026-12-20

### Added
- Initial commercial repository setup under **Tensegral** (`tensegral/rebut`) with Rust CLI binary, Tree-sitter AST analysis, static guardrails, lifecycle hooks, stdio MCP server, sandboxed mutation verification, GitHub Actions CI (`ci.yml`), multi-platform release workflow (`release.yml`), and composite `action.yml`.
