---
name: rebut
description: Verify production code and tests with static guardrails, anti-tamper checks, and AST mutation testing. Use when editing code, writing or running tests, auditing PRs, or orchestrating multi-agent handoffs.
version: 1.0.0-rc.2
author: Tensegral (LTCD)
license: MIT OR Apache-2.0
tags:
  - governance
  - testing
  - mutation-testing
  - ast
  - call-graph
  - specifications
  - multi-agent
---

# Rebut — Coding Agent Governance & Mutation Verification Kit

**Rebut (`rebut`)** enforces specification-driven engineering, function-primary skill routing, `<50ms` static guardrails, role-isolated handoffs, and sandboxed AST mutation verification across **9 languages** (`Python`, `Rust`, `Go`, `TypeScript`, `JavaScript`, `C`, `C++`, `Java`, `C#`).

> **Invocation Note**: Run wrapper scripts inside `<skill_dir>/scripts/` (e.g. `python <skill_dir>/scripts/verify_runtime_proof.py ...`) or call `rebut` directly on `PATH` (or via `REBUT_BIN`). Never stop after running a plain test runner (`pytest`, `cargo test`, `vitest`, `go test`) on modified logic — always seal modified functions with `verify_runtime_proof.py --mutation-check` (`TITANIUM`, or qualifying `SILVER`). Pass `--strict` / `--fail-on-error` on `check_code.py` and `verify_runtime_proof.py` when enforcing non-zero gate exit codes.

---

## Proof Grades (`BRONZE` / `SILVER` / `TITANIUM` / `NO_MUTANTS` / `INCONCLUSIVE`)

| Grade | Status | Criteria | `Stop` Gate Behavior (`enforce_on_stop = true`) |
| :--- | :--- | :--- | :--- |
| **`TITANIUM`** | `pass` | `100%` of viable mutants killed with zero infrastructure timeouts. | **Passes** and seals verification in the Test Graph, Spec snapshots, and Session State. |
| **`SILVER`** | `pass` | Partial mutant kills (`> 0` killed and `> 0` survived). | **Passes only when `mutation_score >= 80%`** (and registered test AST has not drifted). Sub-80% `SILVER` **blocks** at `Stop`. |
| **`NO_MUTANTS`** | `pass` / `fail` | `0` mutable AST operators in the target function. | **Passes only when `risk_tier != HIGH`**, real assertions exist, and runtime Entry-Trap confirmed execution. Rejected on `HIGH`-risk targets. |
| **`INCONCLUSIVE`** | `fail` | All generated mutants were compile-error stillborns (`UNVIABLE`) even after backfill. | **Never sealed** as passing; inspect runner/build setup. |
| **`BRONZE`** | `fail` | `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a function with mutable operators, or `0` mutants with zero assertions. | **Never sealed** as verified; **always blocks** at `Stop`. |
| **`NONE` / `FAILED`** | `fail` | `FAILED` when baseline tests fail; `NONE` when baseline passes but the target is never reached (direct call, `<= 6` transitive hops, or sandboxed Entry-Trap probe). | **Blocks** at `Stop`. |

---

## Choose Your Execution Track

Pick the track that matches your current situation:

### Track A — Co-Authoring / Post-Edit Fast Path *(Same Agent Editing Code + Writing Tests)*
Use this track whenever you are fixing a bug, refactoring, or adding a feature **and** writing/updating tests in the same turn (you have already read or edited the production file):

1. **Pre-Edit / Post-Edit Blueprint & Static Guard (`<50ms`)**:
   ```bash
   python <skill_dir>/scripts/blueprint.py --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --intent edit --path . --json
   python <skill_dir>/scripts/check_code.py --files "<rel_file>" --path . [--strict] --json
   ```
   - Load any bound/suggested skill you need via `python <skill_dir>/scripts/route_skills.py show "<skill_id>" --path . --json`.
   - In `gradual` mode (default), draft specs capture automatically; for `HIGH`-risk paths (`src/auth/**`, `src/billing/**`, etc.) or `strict` mode, upsert the 8-field contract first via `manage_spec.py upsert`.
2. **Full Context Audit *(Skip `--blind` since you just authored the code)***:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<fn_name>" --file "<rel_file>" --path . --json
   ```
   - Check `missing_sibling_guards`, `integration_slice` (use real `:memory:` DB/callers without mocking internal callees), `concurrency_risk`, `unverified_literals`, and `pinned_lessons`.
3. **Mandatory Sandboxed Mutation Seal *(Replaces plain `pytest`-only sign-off)***:
   ```bash
   python <skill_dir>/scripts/verify_runtime_proof.py \
     --target "FUNC:<fn_name>" \
     --test "<test_file>" \
     --file "<rel_file>" \
     --mutation-check \
     [--strict] \
     --path . \
     --json
   ```
   - Strengthen assertions for any survived mutants in `mutation_proof.details` until `proof_grade == "TITANIUM"` (or qualifying `SILVER`: `mutation_score >= 80%`). Note: modifying any certified test function body invalidates its binding (`TEST_DRIFT_AFTER_VERIFY`) and requires re-running `verify_runtime_proof.py`.

---

### Track B — Blind QA / PR Audit Path *(Independent Testing of Unseen Code)*
Use this track when asked to write tests for existing functions/PRs you did **not** just write in this turn:

1. **Phase A — Blind Spec-First (`--blind`, do NOT read production source yet)**:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<target_name>" --file "<rel_file>" --blind [--spec "<spec>"] --path . --json
   ```
   - Author Turn-1 tests strictly from `structured_spec` / `discovered_specs`, `missing_sibling_guards`, and `inferred_invariants` (`0`, `-1`, empty, `None`). Never rewrite failing spec tests to match broken implementation output; report candidate bugs cleanly.
2. **Phase B — Full Context & Sandboxed Mutation Gate**:
   - Inspect full context (`get_target_context.py` without `--blind`) for `integration_slice` and `concurrency_risk`, then run `verify_runtime_proof.py --mutation-check` until `proof_grade == "TITANIUM"`.

---

### Track C — Autonomous Multi-Agent Factory *(Role & State Isolation)*
Use this track in decoupled multi-agent pipelines (*"An agent never grades its own homework"*). `REBUT_AGENT_ROLE` is enforced across **hooks** (`PreToolUse` file + shell firewall, `PostToolUse` spec guard, role-gated `Stop`), **CLI subcommands**, and **MCP tools** (`rebut mcp serve`, where env `REBUT_AGENT_ROLE` overrides payload arguments):

1. **Spec Architect (`REBUT_AGENT_ROLE=architect` or `planner`)**:
   - Runs `blueprint.py` + `route_skills.py inspect|show` and locks the 8-field contract (`manage_spec.py upsert`), or runs `doctor.py migrate|archive`.
   - File & shell firewalls limit writes to `.spec.md` contracts, `docs/**`, `.env.example`, `.agents/skills/**`, `FACTORY.md`, and `README.md`; **`rebut.toml` is strictly human-only** (blocked for all agent roles), and production source/tests are blocked. `Stop` validates all `.spec.md` contracts.
2. **Implementation Worker (`REBUT_AGENT_ROLE=coder` or `worker`)**:
   - Implements production code conforming to the Spec Lock and passes `check_code.py` (`<50ms`).
   - File, shell, CLI, and MCP firewalls block editing `.spec.md` specs, `tests/**`, `manage_spec.py upsert`, `rebut test unbind`, and `doctor.py migrate|archive`. `Stop` checks `check_code` without blocking on `verify-proof`.
3. **Blind & Mutation Verifier (`REBUT_AGENT_ROLE=verifier_blind` → `verifier`)**:
   - Under `verifier_blind`, file, shell, CLI (`rebut context` forces `--blind`), and MCP firewalls block reading production source (`src/**`, `app/**`, `lib/**`) while authoring assertion-backed tests in `tests/**`. `Stop` verifies test assertions and zero regression drops.
   - Under `verifier`, runs `verify_runtime_proof.py --mutation-check` inside isolated `MutationSandbox` and `doctor.py audit --container`; `Stop` enforces regression audit, `check_code`, `verify-proof`, and `doctor` health.

### Environment Variables & Multi-Seat Isolation

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `REBUT_AGENT_ROLE` | unset (single-agent) | Enforces role permissions (`architect`, `planner`, `coder`, `worker`, `verifier_blind`, `verifier`) across hooks, CLI, and MCP. |
| `REBUT_SEAT_ID` | falls back to role | Partitions `session_state.<seat>.json` so concurrent agent seats never overwrite each other's session state (falls back to `session_state.json` when both are unset). |
| `REBUT_STATE_DIR` | `<repo>/.rebut` & `<repo>/docs/specs` | Relocates all mutable Rebut state (`.rebut/*`, `specs/`, `test_graph.json`, `skill_graph.json`, `.snapshots/`, `audit_events.jsonl`, memory/axioms) into an external directory, keeping the target repo clean. |
| `REBUT_BIN` | auto-discovered / `PATH` | Explicit path to the `rebut` executable used by wrapper scripts and automation runners. |

---

## Core Governance Commands & Graph Maintenance

### 8-Field Spec Management (`docs/specs/<rel_file>.spec.md`)
```bash
python <skill_dir>/scripts/manage_spec.py upsert --file "<rel_file>" --symbol "<fn_name>" \
  --signature "<sig>" --intent "<why>" --returns "<ret>" --cases "<case1>" --path . --json
python <skill_dir>/scripts/manage_spec.py validate --path . --json
```
- **Additive Regression Guard**: Never silently delete certified `test_*` functions or existing `Canonical Cases`. Pass `--allow-breaking --reason "<why>"` only for intentional contract changes.

### Skill Graph, Doctor Audit, Governance Ledger & CLS Memory
```bash
python <skill_dir>/scripts/route_skills.py inspect --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --path . --json
python <skill_dir>/scripts/route_skills.py show "<skill_id>" --path . --json
python <skill_dir>/scripts/route_skills.py bind --skill "<skill_id>" --target "<rel_file>" --symbol "FUNC:<fn_name>" --reason "<why>" --path . --json
python <skill_dir>/scripts/doctor.py audit [--container] [--fix] --path . --json
python <skill_dir>/scripts/audit.py list [--event-type "<TYPE>"] [--role "<ROLE>"] [--limit 50] --path . --json
python <skill_dir>/scripts/audit.py report --markdown [--out "GOVERNANCE_REPORT.md"] --path .
python <skill_dir>/scripts/consolidate_memory.py --force --evolve-skills --path . --json
```

---

## Reference Index

| Situation | Reference | Purpose |
| :--- | :--- | :--- |
| CLI flags & JSON output schemas | [`references/scripts_api_reference.md`](references/scripts_api_reference.md) | Schemas for `rebut` subcommands and wrapper scripts. |
| Multi-round mutation feedback | [`references/tri_agent_arena.md`](references/tri_agent_arena.md) | Iterative mutation verification (`rebut arena`, max 3 rounds). |
| Test failed execution or mutation check | [`references/proof_gate_guide.md`](references/proof_gate_guide.md) | Diagnosis codes (`WEAK_ASSERTION`, `UNCHECKED_SIDE_EFFECT`, `MISSING_EXCEPTION_CONTRACT`). |
| Impact analysis or reviewer lookup | [`references/tier2_guide.md`](references/tier2_guide.md) | Call-graph PageRank impact estimation and `git log` triage. |
| Polyglot projects (Rust, Go, JS, TS, C, C++, Java, C#) | [`references/universal_lcov_guide.md`](references/universal_lcov_guide.md) | 9-language Tree-sitter AST extraction and `[runners]` config. |
| Installing across agent tools | [`references/agent_integration.md`](references/agent_integration.md) | Setup via `rebut init --hooks all --ci` or `npx skills add`. |
