# Rebut CLI Reference (`rebut` v1.0.0-rc.2)

`rebut` provides AST/call-graph indexing, 8-field Spec snapshots, function-level Skill-in-Graph routing, static guardrails (`<50ms`), lifecycle hooks, stdio MCP tools, isolated AST mutation verification, and failure-rule consolidation through a single CLI binary.

> **Note**: Every subcommand can be called directly (`rebut <subcommand>`) or under the `agent` namespace (`rebut agent <subcommand>`).

---

## 1. Initialization & Configuration (`rebut init`)
Initializes `rebut.toml`, `.rebut/.gitignore`, unified graph sync, lifecycle hooks (`--hooks claude|cursor|git|all|none`), and optional GitHub Actions CI gate (`--ci`).

```bash
rebut init --path . --hooks all --ci --json
```

### Key `rebut.toml` Settings
- **`[gate].mode`**: `"gradual"` *(default — non-blocking Blueprint + PostToolUse draft spec capture on ordinary files; strict gates enforced on `high_risk_paths` and regression test deletion)* or `"strict"` *(enforces ColdWriteBounce and Spec-Before-Code on all non-trivial files)*.
- **`[runners]`**:
  - `sandbox = true` *(default — runs AST mutation tests inside an isolated temporary sandbox with linked `node_modules`/`.venv` so the working tree is never edited in-place)*
  - `timeout_multiplier = 4`, `min_timeout_ms = 10000`, `max_timeout_ms = 120000` *(dynamic timeout computed from measured baseline latency)*
  - `[runners.custom]` *(per-language overrides such as `typescript = "npx vitest run {test}"`, `java = "./gradlew test --tests {test}"`)*

---

## 2. Structured Contracts (`rebut spec`, alias: `doc`)
Manages 8-field function contracts in `docs/specs/<file>.spec.md` and append-only snapshot ledgers in `docs/specs/.snapshots/`.

```bash
rebut spec show "FUNC:calculate_order_total" --path . --json
rebut spec search "discount" --path . --json
rebut spec history "FUNC:calculate_order_total" --path . --json
rebut spec diff "FUNC:calculate_order_total" --from 1 --to 2 --path . --json
rebut spec bootstrap --file "src/pricing.py" --path . --json
rebut spec validate --path . --json
rebut spec upsert --file "src/pricing.py" --symbol "calculate_order_total" \
  --signature "def calculate_order_total(amount: float) -> float" \
  --intent "Compute total with discount guards" --returns "float" \
  --cases "(100.0) -> 100.0" [--allow-breaking --reason "..."] --path . --json
```

---

## 3. Function-Primary Skill Routing (`rebut skill`)
Maps `SKILL.md` / `.cursor/rules` / `CLAUDE.md` directly to `FUNC:<name>` nodes via AST body matching and 1–2 hop Call-Graph propagation, with 2-step untruncated loading.

```bash
rebut skill inspect --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
rebut skill show "<skill_id>" --path . --json
rebut skill catalog [--query "<keyword>"] --path . --json
rebut skill add "<skill_id_or_path>" [--vendor] --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
rebut skill bind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
rebut skill unbind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
rebut skill remove "<skill_id>" --path . --json
rebut skill create --name "<slug>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --rules "<rules>" --path . --json
rebut skill list --path . --json
rebut skill sync --path . --json
```

---

## 4. Pre-Code Blueprint, Static Guard & Day-1 PR Gate (`rebut blueprint`, `rebut check-code`, `rebut pr-gate`)

```bash
rebut blueprint --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --intent edit --path . --json
rebut check-code --files "src/pricing.py" --path . [--strict] --json
rebut check-code --base main [--head HEAD] --path . [--strict] --json
rebut pr-gate --base main [--head HEAD] [--mutate-paths "src/auth/**"] [--max-targets 10] [--max-mutants 8] [--mutation-budget-secs 180] [--require-tests] [--out-json report.json] [--out-markdown summary.md] [--github-annotations] --path . --json
```

**Exit Code v1 Contract (`pr-gate` / standalone CI):**
- `0`: Pass (0 error findings; warnings allowed)
- `1`: Gate violation (`summary.errors > 0`)
- `2`: Config, git (e.g., shallow clone missing merge-base), CLI, or runtime error (`--out-json` and `--out-markdown` are still written with remediation guidance)
- *(Lifecycle hooks via `rebut hook run` keep the `0`/`2` Claude Code / Cursor hook protocol.)*

Checks `SPEC_SIGNATURE_MISMATCH`, `UNVERIFIED_BUSINESS_RULE`, `MISSING_GUARD`, `LAYER_VIOLATION`, `CALLER_SIGNATURE_BREAKAGE`, `ENV_CONFIG_DRIFT`, `UNLOADED_BOUND_SKILL_ADVISORY`, `AI_SHORTCUT_ANTIPATTERN`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `TS_NOCHECK_DIRECTIVE`, and Tree-sitter test anti-tamper rules (`TEST_TAUTOLOGY_ASSERTION`, `TEST_DEAD_ASSERTION`, `TEST_SWALLOWED_ASSERTION`, `TEST_ONLY_FOCUS_LOCK`, `TEST_ZERO_ASSERTIONS`, `TEST_DUPLICATE_DEFINITION`, `TEST_ATTRIBUTE_REMOVED`, `TEST_DISABLED_OR_SKIPPED`, `TEST_FILE_DISABLED_BY_RENAME`, `TEST_DRIFT_AFTER_VERIFY`).

---

## 5. Lifecycle Hooks & MCP Server (`rebut hook`, `rebut mcp`)

```bash
rebut hook install --target all --path .
rebut hook run --event pre-tool --path .   # or post-tool | stop | pre-commit (reads JSON on stdin)
rebut hook reset-session --path . --json
rebut mcp serve --path .
```

---

## 6. Graph Drift & Conflict Auditor (`rebut doctor`)

```bash
rebut doctor audit [--fix] --path . --json
rebut doctor migrate --from "src/old.py::FUNC:old_fn" --to "src/new.py::FUNC:new_fn" --path . --json
rebut doctor archive --target "src/old.py::FUNC:dead_fn" --path . --json
```

---

## 7. Context Extraction & Test Verification (`rebut scan`, `rebut refresh`, `rebut context`, `rebut verify-proof`, `rebut test`, `rebut arena`)

```bash
rebut scan --path . --base main --head HEAD [--fan-out] [--json]
rebut refresh --path . [--base main] [--head HEAD] [--json]
rebut context --target "FUNC:calculate_order_total" [--file "src/pricing.py"] [--blind] [--spec "<spec>"] --path . [--json]
rebut verify-proof --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" [--file "src/pricing.py"] [--mutation-check] [--max-mutants 8] --path . [--json]
rebut test list --path . --json
rebut test show "FUNC:calculate_order_total" --path . --json
rebut test bind --target "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" [--max-mutants 8] --path . --json
rebut test unbind --target "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" --path . --json
rebut arena --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" --round 1 --path . [--json]
```

---

## 8. Call-Graph Attention, Impact & Reviewer Triage (`rebut explain-attention`, `rebut impact`, `rebut triage`)

```bash
rebut explain-attention --target "FUNC:calculate_order_total" [--hops 3] [--top-k 5] [--visualize] [--json]
rebut impact --target "FUNC:calculate_order_total" --path . [--json]
rebut triage --query "discount off by one" [--max-devs 3] [--max-files 5] --path . [--json]
```

---

## 9. Failure Memory & Skill Evolution (`rebut sleep`, `rebut memory`)

```bash
rebut sleep --path . [--threshold 10] [--force] [--evolve-skills] [--json]
rebut memory list [--target "FUNC:calculate_order_total"] --path . [--json]
rebut memory pin --target "FUNC:calculate_order_total" --lesson "..." --failure-mode "DIV_ZERO_OR_BOUNDARY" --path .
```
