# Rebut CLI & Skill Scripts API Reference

All skill wrapper scripts in `skills/rebut/scripts/` are thin wrappers around the binary (`rebut`). Every script supports `--schema` and `--json`.

---

## 1. Core Verification Loop (Tier 1)

### `scan_impact.py` -> `rebut scan`
Scans git diffs (`base..head`), working tree changes, and untracked files to identify untested functions and audit environment variable drift against `.env.example` / `.env.sample` / `.env.template`.
```bash
python skills/rebut/scripts/scan_impact.py --path . --base main --head HEAD [--fan-out] --json
```
- **Key Output Fields**: `status`, `track`, `language`, `changed_count`, `missing_count`, `changed_files`, `changed_nodes`, `missing_coverage`, `fan_out_tasks` (when `--fan-out` is passed; includes `blind_context_cmd`, `context_cmd`, and `verify_cmd`), `warnings`, `config_audit` (`ConfigAuditReport`: `env_example_files`, `referenced_env_keys`, `declared_env_example_keys`, `missing_env_example_keys`).

### `get_target_context.py` -> `rebut context`
Extracts external specifications, sibling guard omissions, signature domain invariants, scoped AST source slice, 1-hop callers/callees, 3-hop call-graph PageRank context, integration/concurrency hints, and `<80`-token failure rules.
```bash
python skills/rebut/scripts/get_target_context.py --target "FUNC:my_func" [--file "src/mod.py"] [--blind] [--spec "SPEC.md"] --path . --json
```
- **Key Output Fields** (`TargetContext`): `status`, `track`, `target_id`, `language`, `source_file`, `module_path`, `signature`, `docstring`, `source_code` (empty when `--blind`), `imports`, `functions`, `callers`, `callees`, `suggested_test_file`, `existing_test_file_exists`, `existing_test_preview`, `repo_memory`, `graph_rag_prompt`, `pinned_lessons`, `blind_mode`, `discovered_specs`, `inferred_invariants`, `missing_sibling_guards`, `unverified_literals`, `integration_slice`, `concurrency_risk`.

### `verify_runtime_proof.py` -> `rebut verify-proof`
Executes the test suite (supporting direct target invocation, up to 6-hop transitive call-graph traversal, and unconditional sandboxed runtime Entry-Trap probing, plus Go `GOMAXPROCS=4` / `-race`) and runs the 6-family compile-safe AST Mutation Gate (`--max-mutants 8` default).
```bash
python skills/rebut/scripts/verify_runtime_proof.py --target "FUNC:my_func" --test "tests/test_mod.py" --mutation-check [--max-mutants 8] [--jobs 4] [--round 1] [--pytest-args "-race"] [--strict] --json
```
- **Flags**: `--jobs N` overrides `[runners].jobs` (`1..=16`), `--round N` sets the verification loop round (escalating to human at round `3` on `REJECT`), and `--strict` (alias `--fail-on-error`) exits with code `1` whenever `proof_status != "pass"`.
- **Key Output Fields** (`VerifyProofResult`): `status` (`success` | `error`), `track`, `proof_status` (`pass` | `fail`), `proof_grade` (`TITANIUM` | `SILVER` | `NO_MUTANTS` | `INCONCLUSIVE` | `BRONZE` | `NONE` | `FAILED`), `target_id`, `test_target`, `pytest_passed`, `pytest_returncode`, `message`, `covered_fraction`, `covered_lines`, `covered_line_count`, `function_line_count`, `sandbox_tier` (`workspace_allowlist` | `unsandboxed`), `mutation_proof` (`MutationGateResult`, including `execution_mode`: `sequential` | `parallel_sandbox` | `rust_schemata`), `consolidated_verdict` (`APPROVE` | `REJECT` | `ERROR`, `<= 300` tokens).
- **Grade Rules**:
  - `TITANIUM` (`pass`): `100%` viable mutants killed with zero timeouts. Always passes `Stop`.
  - `SILVER` (`pass`): Partial mutant kills (`> 0` killed, `> 0` survived). Passes `Stop` **only when `mutation_score >= 80%`** (and certified test AST has not drifted).
  - `NO_MUTANTS`: `0` mutable AST operators; qualifies only when `risk_tier != HIGH`, real assertions exist, and Entry-Trap confirmed execution.
  - `INCONCLUSIVE` (`fail`): All mutants were compile-error stillborns (`UNVIABLE`) even after backfill.
  - `BRONZE` (`fail`): `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a mutatable function, or `0` assertions. Never sealed; always blocks `Stop`.
  - `NONE` / `FAILED` (`fail`): `FAILED` on baseline test failure; `NONE` when target is never invoked.

### `run_arena.py` -> `rebut arena`
Referees a single adversarial round between Blue Team (Test Author) and Red Team (AST Mutator).
```bash
python skills/rebut/scripts/run_arena.py --target "FUNC:my_func" --test "tests/test_mod.py" --round 1 --json
```
- **Key Output Fields** (`ArenaRoundResult`): `target_id`, `test_target`, `round`, `max_rounds`, `stop_condition` (`TITANIUM_VICTORY` | `SILVER_ACCEPTED` | `CONTINUE_ARENA` | `MAX_ROUNDS_EXCEEDED_VULNERABILITY`), `is_titanium`, `proof_grade`, `mutation_score`, `message`, `reflexion_prompt`, `red_swarm_summary`. Note: `SILVER_ACCEPTED` requires `mutation_score >= 0.80` (regardless of round number).

---

## 2. Topological GraphRAG, Impact & Memory (Tier 2)

### `explain_attention.py` -> `rebut explain-attention`
Computes deterministic multi-hop Personalized PageRank + degree-normalized decay over the AST call graph.
```bash
python skills/rebut/scripts/explain_attention.py --target "FUNC:my_func" --hops 3 --top-k 5 [--visualize] [--json]
```
- **Key Output Fields** (`SubgraphAttentionResult`): `target_id`, `target_label`, `hops`, `mode`, `engine`, `total_subgraph_nodes`, `attended_nodes`, `prompt_block`, `ascii_tree`.

### `query_impact.py` -> `rebut impact`
Predicts the change impact blast radius, direct dependents, and latent risk candidates.
```bash
python skills/rebut/scripts/query_impact.py --target "FUNC:my_func" --path . --json
```
- **Key Output Fields** (`ImpactPredictionResult`): `status`, `project`, `target`, `target_type`, `mode`, `direct_impact_count`, `direct_dependents`, `latent_risk_candidates`, `warnings`.

### `triage_expert.py` -> `rebut triage`
Ranks suspect files and recommended reviewers using AST symbol matching + `git log` ownership topology.
```bash
python skills/rebut/scripts/triage_expert.py --query "Null pointer in payment webhook" --path . --json
```
- **Key Output Fields** (`TriageResult`): `status`, `project`, `query`, `top_engineers`, `related_files`.

### `consolidate_memory.py` -> `rebut sleep`
Runs CLS Sleep Consolidation to compress `.rebut/memory.json` into deduplicated repo axioms (`<= 45` words) and optionally evolve bound skills (`--evolve-skills`).
```bash
python skills/rebut/scripts/consolidate_memory.py --path . --force --evolve-skills --json
```
- **Key Output Fields** (`SleepConsolidationResult`): `status`, `consolidated_lessons`, `axioms_count`, `axioms_file`, `message`.

### `commit_axiom.py` -> `rebut memory`
Lists or pins lessons into `.rebut/memory.json`.
```bash
python skills/rebut/scripts/commit_axiom.py --target "FUNC:my_func" --lesson "Assert exact boundary equality" --failure-mode "DIV_ZERO_OR_BOUNDARY" --json
python skills/rebut/scripts/commit_axiom.py --list --json
```

### `refresh_runtime_map.py` -> `rebut refresh`
Re-indexes the repository AST graph and refreshes the verification status map.
```bash
python skills/rebut/scripts/refresh_runtime_map.py --path . --json
```

---

## 3. Governance, Specs, Skills, Doctor & Audit (Tier 3)

### `blueprint.py` -> `rebut blueprint`
Generates a pre-code implementation blueprint, function-level skill map, sibling archetype, and Spec Lock.
```bash
python skills/rebut/scripts/blueprint.py --file "src/mod.py" [--symbol "FUNC:my_func"] --intent edit --path . --json
```

### `check_code.py` -> `rebut check-code`
Runs the `<50ms` static code guard checking Spec Signature, Spec Lock literals, guards, layer boundaries, callers, `.env` drift, and zero-FP Tree-sitter AST rules (`--files` or diff-hunk scoped read-only `--base <ref>`).
```bash
python skills/rebut/scripts/check_code.py --files "src/mod.py" --path . [--strict] --json
python skills/rebut/scripts/check_code.py --base main [--head HEAD] --path . [--strict] --json
```
- **Flags**: `--strict` (alias `--fail-on-error`) exits with code `1` when `!report.passed`; missing files or unresolved git refs exit `2`.

### `pr_gate.py` -> `rebut pr-gate`
Runs the Day-1 Zero-Config PR Gate (hunk-scoped test anti-tamper + zero-FP `CodeGuard` + optional Layer-2 `--mutate-paths` AST mutation testing, strictly read-only).
```bash
python skills/rebut/scripts/pr_gate.py --base main [--head HEAD] [--mutate-paths "src/auth/**"] [--max-targets 10] [--max-mutants 8] [--mutation-budget-secs 180] [--require-tests] [--out-json report.json] [--out-markdown summary.md] [--github-annotations] --path . --json
```
- **Exit Code v1**: `0` = pass, `1` = gate violation, `2` = config/git/CLI error (still writes `--out-json` and `--out-markdown`).

### `manage_spec.py` -> `rebut spec`
Manages 8-field function contracts, snapshots, diffs, bootstrapping, and validation (`show|search|history|diff|upsert|bootstrap|validate`).
```bash
python skills/rebut/scripts/manage_spec.py upsert --file "src/mod.py" --symbol "my_func" \
  --signature "def my_func(x: int) -> int" --intent "..." --returns "..." --cases "..." --path . --json
python skills/rebut/scripts/manage_spec.py validate --path . --json
```
- **Role Enforcement**: When `REBUT_AGENT_ROLE` is set, `upsert` is restricted to `architect` and `planner`; signature or `canonical_cases` shrinkage requires `--allow-breaking --reason "<why>"` (recorded as `BREAKING_DRAFT`).

### `route_skills.py` -> `rebut skill`
Manages function-primary skill routing and bindings (`sync|inspect|show|catalog|add|remove|bind|unbind|create|list`).
```bash
python skills/rebut/scripts/route_skills.py inspect --file "src/mod.py" [--symbol "FUNC:my_func"] --path . --json
python skills/rebut/scripts/route_skills.py show "<skill_id>" --path . --json
```

### `doctor.py` -> `rebut doctor`
Audits Spec/Skill/Test/Memory graph drift and container/production readiness (`audit|migrate|archive`).
```bash
python skills/rebut/scripts/doctor.py audit [--container] [--fix] --path . --json
python skills/rebut/scripts/doctor.py migrate --from "FUNC:old_name" --to "FUNC:new_name" --reason "..." --path . --json
python skills/rebut/scripts/doctor.py archive --target "FUNC:removed" --reason "..." --path . --json
```
- **`--container` Checks** (also auto-enabled when a `Dockerfile` is present): detects hardcoded `127.0.0.1`/`localhost` server binds (`CONTAINER_LOCALHOST_BIND`), `EXPOSE`/`PORT` conflicts (`CONTAINER_PORT_MISMATCH`), external `http(s)://` CDN assets (`EXTERNAL_CDN_ASSET`), and hardcoded secret patterns (`HARDCODED_SECRET_LEAK`).
- **Role Enforcement**: `migrate` and `archive` require `REBUT_AGENT_ROLE` to be `architect`, `planner`, or unset.

### `audit.py` -> `rebut audit`
Queries and summarizes the append-only governance telemetry ledger (`audit_events.jsonl`).
```bash
python skills/rebut/scripts/audit.py list [--event-type HOOK_BLOCKED] [--role coder] [--limit 50] --path . --json
python skills/rebut/scripts/audit.py report --markdown [--out GOVERNANCE_SUMMARY.md] --path .
```
- **Tracked Event Types**: `HOOK_BLOCKED`, `ROLE_FIREWALL_VIOLATION`, `COLD_WRITE_BOUNCE`, `CODE_GUARD_CATCH`, `BASELINE_BUG_CAUGHT`, `MUTATION_PROOF_RECORDED`, `BREAKING_SPEC_APPROVED`.
- **`report --markdown`**: Emits `# Governance & Mutation Proof Summary` with event counts, role/seat breakdown, proof grade distribution (`TITANIUM`, `SILVER`, `BRONZE`, `NONE`, `FAILED`), and catches/blocks table.

---

## 4. Environment Variables & Multi-Seat Enforcement

| Variable | Default | Behavior |
| :--- | :--- | :--- |
| `REBUT_STATE_DIR` | unset (uses `<repo>/.rebut` & `<repo>/docs/specs`) | Relocates all mutable state (`.rebut/*`, `specs/`, `test_graph.json`, `skill_graph.json`, `.snapshots/`, `audit_events.jsonl`, `memory.json`, `axioms.md`) outside the repository root. |
| `REBUT_SEAT_ID` | falls back to `REBUT_AGENT_ROLE` | Partitions `session_state.<seat_id>.json` so parallel agent seats remain isolated (falls back to `session_state.json` when both are unset). |
| `REBUT_AGENT_ROLE` | unset (single-agent mode) | Enforced across `PreToolUse` (file + shell firewall), `PostToolUse`, `Stop`, CLI (`spec upsert`, `doctor migrate|archive`, `test unbind`, `context`), and MCP (`rebut mcp serve`, overriding payload `agent_role`). |
| `REBUT_BIN` | unset (auto-discovered / `PATH`) | Explicit path to the `rebut` executable used by `_rust_bridge.py` and external orchestrators. |
| `REBUT_JOBS` | `min(4, CPUs)` (or `[runners].jobs`) | Overrides parallel Tier-1 sandbox worker count (`1..=16`; CLI `--jobs` takes precedence). |
| `REBUT_DISABLE_RUST_SCHEMATA` | unset | Set `1`/`true`/`yes` to disable Rust compile-once function-body schemata and force sequential Cargo runs. |
| `REBUT_CARGO_MUT_TARGET_DIR` | OS cache (`<cache>/rebut/mut_target/<sha12>`) | Overrides the isolated Cargo target directory for Rust mutation builds. |
| `REBUT_KEEP_SANDBOX` | unset | Set `1`/`true`/`yes` to keep temporary mutation workspaces and copied schemata binaries on disk. |
| `REBUT_MAX_SANDBOX_FILE_MB` | `32` | Overrides the per-file size limit (MiB) copied into mutation workspaces. |
| `REBUT_DEBUG` | unset | Verbose subsystem logs (`1`, `*`, `all`, `true`, or comma-separated `cache,hooks,state,sandbox,schemata`). |
