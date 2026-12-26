# Rebut CLI Reference (`rebut`)

`rebut` is a single 9-language Rust binary that detects tampered tests, runs diff-scoped `CodeGuard` static checks, and runs opt-in AST mutation testing on changed functions in a temporary workspace copy with fail-closed env allowlisting (OS-level isolation planned for `v1.1`; `$0` LLM cost).

Commands are organized into **4 Front-Door Porcelain Commands** (`verify`, `context`, `doctor`, `init` — shown by `rebut --help`) and **Plumbing / Enterprise Commands** (`pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `spec`, `audit`, `test`, `impact`, `skill`, `blueprint`, `scan`, `refresh`, `arena`, `explain-attention`, `triage`, `sleep`, `memory` — hidden from short `--help` for zero cognitive clutter while remaining 100% callable).

**Global Flags & Common Aliases:**
- `-v` / `--verbose`: emit verbose diagnostic logs to `stderr`.
- `--keep-sandbox`: preserve temporary mutation workspace copies on disk for post-mortem debugging.
- Common aliases: `--repo` (alias for `--path`), `--fail-on-error` (alias for `--strict` on `check-code` and `verify-proof`), `--targets` (alias for `--target` on `context`, `verify-proof`, and `test bind`).

---

## Front-Door Porcelain Commands

### 0. Zero-Config Working-Tree Verification (`rebut verify`)
Runs anti-tamper, hunk-scoped `CodeGuard`, hunk-only AI-bug AST mutation (`±2` lines around changed hunks, including pure deletions), lazy Counterexample Witness (Tier-A pure Python runtime counterexamples + Tier-B polyglot boundary gap hints), and read-only batched 2-hop cross-module caller impact tests inside **one hoisted shared sandbox**.

```bash
rebut verify                                   # 0 flags: diffs live working tree vs HEAD (compact 5-12 line output)
rebut verify --base main                       # diffs working tree vs merge-base(main, HEAD)
rebut verify --fast                            # <50ms Layer-1 only (anti-tamper + hunk CodeGuard)
rebut verify --max-targets 8 --max-mutants 8 --path . --json
```

- **Exit codes:** `0` (PASS), `1` (REJECT: test tamper, CodeGuard error, surviving mutant, or `CROSS_MODULE_REGRESSION`), `2` (git/config/sandbox error).
- **Role Firewall:** Enforces `check_proof_certification_role` uniformly across CLI (`rebut verify`), MCP (`rebut_verify`), and Bash hooks (blocking `coder`, `worker`, `architect`, `planner`, `verifier_blind`).

### 1. Initialization & Configuration (`rebut init`)
Creates or validates `rebut.toml`, syncs the skill graph, and optionally installs lifecycle hooks (`--hooks claude|cursor|git|all|none`, default `all`) and the GitHub Actions workflow (`--ci`).

```bash
rebut init --path . --hooks all --ci --json
# Keep mutable `.rebut/` cache outside the repo in OS cache (`[project].state_mode = "external"`):
rebut init --path . --external-state --hooks all --ci --json
```

#### `rebut.toml` Reference
- **`[project]`**:
  - `state_mode = "local"` *(default — stores `.rebut/*` inside the repo)* or `"external"` *(relocates `.rebut/*` to OS cache while keeping version-controlled `docs/specs/` in the repo; setting env `REBUT_STATE_DIR` relocates **both** `.rebut/*` and `docs/specs/`)*.
  - `specs_dir = "docs/specs"`, `cold_write_bounce = true` *(alias `ColdWriteBounce`)*, `max_skill_tokens = 800`, `top_k_skills = 3`.
- **`[gate]`**:
  - `mode = "gradual"` *(default — non-blocking pre-edit context and draft spec capture on ordinary files; strict blocking checks on `high_risk_paths` and deleted regression tests)* or `"strict"` *(blocks edits to non-trivial files lacking a spec or prior blueprint context)*.
  - `enforce_on_stop = true`, `spec_before_code = true`, `forbid_ai_shortcuts = true`.
  - `high_risk_paths = ["src/auth/**", "src/billing/**", "src/payment/**", "src/ledger/**", "src/security/**"]`.
- **`[runners]`**:
  - `sandbox = true` *(default — `"workspace_allowlist"` mode: copies the repo to a temp dir, puts Rust `mut_target` and per-repo `<sha12>.lock` in the OS cache outside the repo, and runs with `env_clear()` + OS/toolchain env allowlist; does not provide OS filesystem/network containment until `v1.1`)*.
  - `sandbox_baseline = true` *(default — runs baseline inside the temp copy so `Cargo.lock`/caches never touch your working tree; set `false` only if tests require `.git`)*.
  - `sandbox_env_allowlist = []` *(explicitly forward CI vars such as `["DATABASE_URL", "REDIS_URL"]` into sandboxed child processes)*.
  - `jobs = 4` *(default `min(4, logical CPUs)`, clamped `1..=16`; overridable via `REBUT_JOBS` or `rebut verify-proof --jobs N` for parallel Tier-1 sandbox mutation on Python/Jest/Node/Go; Rust uses compile-once function-body schemata automatically unless `REBUT_DISABLE_RUST_SCHEMATA=1` is set)*.
  - `timeout_multiplier = 4`, `min_timeout_ms = 10000`, `max_timeout_ms = 120000` *(compiled languages apply higher internal floors: `45000` ms for Rust and `25000` ms for Go/Java/C#/C/C++, capped by `max_timeout_ms`)*.
  - `[runners.custom]` *(direct executable invocation without a shell — do NOT use shell chaining like `&&`; use a script if multiple commands are needed. Placeholders: `{test}`, `{file}`, `{selector}`, e.g. `typescript = "npx vitest run {test}"`, `java = "./gradlew test --tests {test}"`, `cpp = "./scripts/build_and_test.sh {file}"`)*.
- **`[[architecture.layers]]`**: `{ name, globs, forbid_imports, reason }` for architectural import boundaries.
- **`[skills.bindings]`**: glob-to-skill-ID mappings (e.g. `"src/billing/**" = ["decimal-math"]`).

---

### 2. Static Guard & PR Gate (`rebut check-code`, `rebut pr-gate`)
Runs diff-scoped static checks on production code (`check-code`) or full PR verification combining AST test anti-tamper, diff-scoped `CodeGuard`, and opt-in Layer-2 mutation testing (`pr-gate`).

```bash
rebut check-code --files "src/pricing.py" --path . [--strict] --json
rebut check-code --base main [--head HEAD] --path . [--strict] --json
rebut pr-gate --base main [--head HEAD] [--mutate-paths "src/auth/**"] [--hunk-only] [--max-targets 10] [--max-mutants 8] [--mutation-budget-secs 180] [--require-tests] [--out-json report.json] [--out-markdown summary.md] [--github-annotations] --path . --json
```

**Exit Code Contract (`pr-gate` / standalone CI):**
- `0`: Pass (`0` error findings; warnings allowed).
- `1`: Gate violation (`summary.errors > 0`).
- `2`: Config (`INVALID_REBUT_TOML`), git (e.g., shallow clone missing merge-base), CLI, or runtime error (`--out-json` and `--out-markdown` are still written with remediation guidance).
- *(Lifecycle hooks via `rebut hook run` keep the `0`/`2` Claude Code / Cursor hook protocol.)*

**Active Rule Sets:**
- **`CodeGuard` static rules (`check-code` skips test files; also run in `pr-gate`):** `AI_SHORTCUT_ANTIPATTERN`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `TS_NOCHECK_DIRECTIVE`, `SPEC_SIGNATURE_MISMATCH`, `UNVERIFIED_BUSINESS_RULE`, `MISSING_GUARD`, `LAYER_VIOLATION`, `ENV_CONFIG_DRIFT`, `INVALID_REBUT_TOML`; warnings: `CALLER_SIGNATURE_BREAKAGE`, `PY_BLOCKING_IN_ASYNC`, `GO_DEFER_IN_LOOP`, `TS_IGNORE_DIRECTIVE`, `TS_EMPTY_CATCH`, `UNLOADED_BOUND_SKILL_ADVISORY`.
- **AST test anti-tamper rules (`pr-gate`, hooks):** errors: `TEST_FILE_DELETED`, `TEST_FILE_DISABLED_BY_RENAME`, `TEST_TAUTOLOGY_ASSERTION`, `TEST_DEAD_ASSERTION`, `TEST_SWALLOWED_ASSERTION`, `TEST_ONLY_FOCUS_LOCK`, `TEST_ZERO_ASSERTIONS`, `TEST_ASSERTIONS_REMOVED`, `TEST_DUPLICATE_DEFINITION`, `TEST_ATTRIBUTE_REMOVED`, `TEST_DISABLED_OR_SKIPPED`, `REGRESSION_TEST_DROPPED`, `TEST_DRIFT_AFTER_VERIFY`; warnings: `TEST_CASE_REMOVED_OR_MERGED`, `DEBUG_ASSERT_IN_TEST`, `TEST_UNCONDITIONAL_SKIP`.
- **Layer-2 `pr-gate` mutation rules (`--mutate-paths`):** `SURVIVING_MUTANT`, `MUTATION_PROOF_FAILED`, `MUTATION_INCONCLUSIVE`, `NO_MATCHING_TEST_FOUND`, `MUTATION_BUDGET_EXCEEDED`.

---

### 3. Mutation Verification (`rebut verify-proof`)
Runs baseline tests, an unconditional Entry-Trap runtime reachability probe, and optional AST mutation testing on a target function (`FUNC:<file>::<symbol>` or `FILE:<file>`), returning both `mutation_proof` (including `execution_mode`: `"sequential"` | `"parallel_sandbox"` | `"rust_schemata"`) and a compact `consolidated_verdict` (`APPROVE` | `REJECT` | `ERROR`, `<= 300` tokens).

```bash
rebut verify-proof --target "FUNC:src/pricing.py::calculate_order_total" --test "tests/test_pricing.py" [--file "src/pricing.py"] [--mutation-check] [--max-mutants 8] [--jobs 4] [--pytest-args "-k discount"] [--round 1] [--strict] --path . [--json]
```

---

### 4. Lifecycle Hooks & MCP Server (`rebut hook`, `rebut mcp`)
Installs and runs PreToolUse/PostToolUse/Stop/pre-commit hooks and exposes Rebut's tools over JSON-RPC stdio MCP.

```bash
rebut hook install [--target all] --path . [--json]
rebut hook run --event pre-tool [--payload "<json>"] --path .   # events: pre-tool | post-tool | stop | pre-commit (reads stdin if --payload omitted)
rebut hook reset-session --path . --json
rebut mcp serve --path .          # advertises 3 default front-door tools (rebut_verify, rebut_scoped_context, rebut_doctor)
rebut mcp serve --full --path .   # advertises all 13 tools (including Spec, Skill, Test Graph, Audit)
```

---

### 5. Drift, Container & Graph Health Auditor (`rebut doctor`)
Audits graph drift, spec/skill conflicts, and optional container/production hygiene (`--container`), or migrates/archives orphaned symbols across Spec, Skill, Test, and Memory graphs.

```bash
rebut doctor [--fix] [--container] --path . --json
rebut doctor audit [--fix] [--container] --path . --json
rebut doctor migrate --from "src/old.py::FUNC:old_fn" --to "src/new.py::FUNC:new_fn" [--reason "..."] --path . --json
rebut doctor archive --target "src/old.py::FUNC:dead_fn" [--reason "..."] --path . --json
```

---

## Advanced / Opt-In Agent Workflows

### 6. Structured Contracts (`rebut spec`, alias: `doc`)
Manages 8-field function contracts in `docs/specs/<file>.spec.md` and append-only snapshot ledgers in `docs/specs/.snapshots/`.

```bash
rebut spec show "FUNC:calculate_order_total" [--rev 1] --path . --json
rebut spec search "discount" --path . --json
rebut spec history "FUNC:calculate_order_total" --path . --json
rebut spec diff "FUNC:calculate_order_total" --from 1 --to 2 --path . --json
rebut spec bootstrap --file "src/pricing.py" --path . --json
rebut spec validate [--file "src/pricing.py"] --path . --json
rebut spec upsert --file "src/pricing.py" --symbol "calculate_order_total" \
  --signature "def calculate_order_total(amount: float) -> float" \
  --intent "Compute total with discount guards" --returns "float" \
  [--inputs "amount: float"] [--raises "ValueError"] [--guards "amount >= 0"] \
  [--constants "0.10"] [--side-effects "pure"] [--domain "billing"] \
  [--types "..."] [--module-invariants "..."] [--env-keys "..."] \
  --cases "(100.0) -> 100.0" [--allow-breaking --reason "..."] --path . --json
```

---

### 7. Function-Primary Skill Routing (`rebut skill`)
Maps `SKILL.md`, `.cursor/rules`, and `CLAUDE.md` rules to `FUNC:<name>` nodes via AST matching and 1–2 hop call-graph traversal, loading full rule files on demand (`skill inspect` / alias `skill route`, then `skill show`).

```bash
rebut skill inspect --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] [--intent edit] --path . --json
rebut skill show "<skill_id>" --path . --json
rebut skill catalog [--query "<keyword>"] --path . --json
rebut skill add "<skill_id_or_path>" [--vendor] [--file "src/pricing.py"] [--symbol "FUNC:calculate_order_total"] [--reason "..."] [--allow-breaking] --path . --json
rebut skill bind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] [--reason "..."] [--persist] --path . --json
rebut skill unbind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] [--persist] --path . --json
rebut skill remove "<skill_id>" --path . --json
rebut skill create --name "<slug>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] [--description "..."] --rules "<rules>" --path . --json
rebut skill list --path . --json
rebut skill sync --path . --json
```

---

### 8. Pre-Code Blueprint, Diff Scan & Context Extraction (`rebut blueprint`, `rebut scan`, `rebut refresh`, `rebut context`)
Generates pre-edit context blueprints, scans repository changes for untested functions, refreshes AST caches, and extracts full or `--blind` function context (`function_names`, sanitized signatures, contracts).

```bash
rebut blueprint --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] [--intent edit] [--spec "<spec>"] --path . --json
rebut scan --path . --base main --head HEAD [--fan-out] [--json]
rebut refresh --path . [--base main] [--head HEAD] [--json]
rebut context --target "FUNC:calculate_order_total" [--file "src/pricing.py"] [--blind] [--spec "<spec>"] --path . [--json]
```

---

### 9. Test-Graph Bindings & Arena (`rebut test`, `rebut arena`)
Manages verified test bindings in `docs/specs/test_graph.json` and runs iterative mutation arena rounds.

```bash
rebut test list --path . --json
rebut test show "FUNC:calculate_order_total" --path . --json
rebut test bind --target "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" [--file "src/pricing.py"] [--no-mutation-check] [--max-mutants 8] [--pytest-args "-q"] --path . --json
rebut test unbind --target "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" [--file "src/pricing.py"] --path . --json
rebut arena --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" --round 1 [--mutation-check] [--pytest-args "-q"] --path . [--json]
```

---

### 10. Governance Audit Telemetry (`rebut audit`)
Queries and exports structured governance events recorded in `audit_events.jsonl`.

```bash
rebut audit list [--event-type "<TYPE>"] [--role "<ROLE>"] [--limit 50] --path . --json
rebut audit report [--markdown] [--out "GOVERNANCE_REPORT.md"] --path . [--json]
```

---

### 11. Call-Graph Context Ranking, Impact & Reviewer Triage (`rebut explain-attention`, `rebut impact`, `rebut triage`)
Computes bounded 3-hop weighted call-graph BFS neighborhoods, blast-radius impact predictions, and git-history reviewer triage.

```bash
rebut explain-attention --target "FUNC:calculate_order_total" [--hops 3] [--top-k 5] [--mode topological] [--visualize] --path . [--json]
rebut impact --target "FUNC:calculate_order_total" [--mode deterministic] --path . [--json]
rebut triage --query "discount off by one" [--max-devs 3] [--max-files 5] --path . [--json]
```

---

### 12. Failure Memory & Rule Consolidation (`rebut memory`, `rebut sleep`)
Stores deterministic failure lessons from surviving mutants and consolidates repeated patterns into repository testing axioms (`$0` LLM cost).

```bash
rebut memory list [--target "FUNC:calculate_order_total"] --path . --json
rebut memory pin --target "FUNC:calculate_order_total" --lesson "..." [--failure-mode "BOUNDARY_OFF_BY_ONE"] [--mutant-desc "MANUAL_PIN"] --path . [--json]
rebut memory consolidate [--threshold 10] [--force] --path . --json
rebut sleep --path . [--threshold 10] [--force] [--evolve-skills] [--json]
```
