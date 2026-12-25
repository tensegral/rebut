---
name: rebut
description: Verify production code and tests with static guardrails, anti-tamper checks, and AST mutation testing. Use when editing code, writing or running tests, auditing PRs, or orchestrating multi-agent handoffs.
version: 1.0.0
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

# Rebut — Deterministic Code Guard, Anti-Tamper & Mutation Verification Skill

**Rebut (`rebut`)** is a single Rust binary (`$0` LLM cost) providing Tree-sitter test anti-tamper, diff-scoped `CodeGuard` static checks, isolated AST mutation verification, and opt-in agent governance (8-field specs, function-level skill routing, role isolation, and failure memory) across **9 languages** (`Python`, `Rust`, `Go`, `TypeScript`, `JavaScript`, `C`, `C++`, `Java`, `C#`).

> **How Invocation Works:** Scripts inside `<skill_dir>/scripts/*.py` are thin Python shims that locate/download and delegate to the single native `rebut` Rust binary (or call `rebut` directly on `PATH` / via `REBUT_BIN`).
> - **Target syntax:** `FUNC:<rel_file>::<symbol>` (e.g. `FUNC:src/pricing.py::calculate_order_total`), `FUNC:<symbol>`, or `FILE:<rel_file>`.
> - **Verification rule:** Never stop after running a plain test runner (`pytest`, `cargo test`, `vitest`, `go test`) on modified logic — verify changed functions with `verify_runtime_proof.py --mutation-check` (pass `--strict` / `--fail-on-error` for non-zero exit codes on failures).

---

## Proof Grades (`TITANIUM` / `SILVER` / `NO_MUTANTS` / `INCONCLUSIVE` / `BRONZE` / `NONE` / `FAILED`)

*Glossary:* **Entry-Trap** = an unconditional runtime probe injected at function entry inside the temporary workspace copy to prove the test actually executed the real function (catching mocked targets and unreachable branches). **`risk_tier`** = `"HIGH"` on paths matching `[gate].high_risk_paths` (`src/auth/**`, `src/billing/**`, `src/payment/**`, `src/ledger/**`, `src/security/**`), otherwise `"NORMAL"`.

| Grade | Criteria | `consolidated_verdict` & `Stop` Gate (`enforce_on_stop = true`) |
| :--- | :--- | :--- |
| **`TITANIUM`** | `100%` of viable mutants killed and `0` infrastructure timeouts. | **`APPROVE`** — passes and seals `docs/specs/.snapshots/`, `docs/specs/test_graph.json`, and Session State. |
| **`SILVER`** | Partial mutant kills (`> 0` killed and `> 0` survived), OR `0` kills with `infra_timeouts > 0`, OR `0` survived with `infra_timeouts > 0` (`infra_timeout`). | **`APPROVE`** and seals `.snapshots/` only when `mutation_score >= 80%`. Sub-80% `SILVER` returns **`REJECT`** in `consolidated_verdict` and **blocks** at `Stop`. |
| **`NO_MUTANTS`** | `0` mutable AST operators in the target function. | **`APPROVE`** only when `risk_tier != HIGH`, real assertions exist, and invocation/Entry-Trap succeeded (static invocation fallback applies to non-probeable targets such as Rust `const fn`, `FILE:`/`CLASS:`, or bodyless traits). Rejected on `HIGH`-risk targets. |
| **`INCONCLUSIVE`** | All generated mutants failed to compile/load (`UNVIABLE`) even after backfill. | **`REJECT`** — never sealed; inspect runner/build setup. |
| **`BRONZE`** | `0` mutants killed (`infra_timeouts == 0`) when `mutants_total > 0`, `--mutation-check` omitted on a mutatable function, or `0` mutants with `0` assertions. | **`REJECT`** — never sealed; always blocks at `Stop`. |
| **`NONE` / `FAILED`** | `NONE`: baseline passed, but target was never reached at runtime (for every probeable function, Entry-Trap runs unconditionally and overrides static matches to `NONE` / `PSEUDOSWEEP` if the test still passes). `FAILED`: baseline failed, config/path/lock/sandbox/warmup error, role block, or missing target. | **`REJECT`** (`NONE`) / **`ERROR`** (`FAILED`) — blocks at `Stop`. |

---

## Choose Your Execution Track

### Track A — Fast Path *(Same Agent Editing Code + Writing Tests)*
Use this track for everyday bug fixes, refactors, and features when you already edited the production file:

1. **Diff-Scoped Static Guard (`check_code.py`)**:
   ```bash
   python <skill_dir>/scripts/check_code.py --files "<rel_file>" --path . --strict --json
   ```
   *(Opt-in governance: run `blueprint.py --file "<rel_file>" --symbol "FUNC:<fn_name>"` and `route_skills.py show "<skill_id>"` if the repo maintains specs or function-level playbooks; for `HIGH`-risk paths or `strict` mode, upsert the contract via `manage_spec.py upsert`.)*
2. **Optional Context Audit *(Skip `--blind` since you authored the code)***:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<rel_file>::<fn_name>" --file "<rel_file>" --path . --json
   ```
   Inspect sibling guard hints, integration slice (prefer real `:memory:` DB over mocking internal callees), concurrency risks, and pinned failure lessons.
3. **Isolated AST Mutation Verification *(Replaces plain `pytest`-only sign-off)***:
   ```bash
   python <skill_dir>/scripts/verify_runtime_proof.py \
     --target "FUNC:<rel_file>::<fn_name>" \
     --test "<test_file>" \
     --file "<rel_file>" \
     --mutation-check \
     --round 1 \
     --strict \
     --path . \
     --json
   ```
   Strengthen assertions for any surviving mutants in `mutation_proof.details` until `consolidated_verdict.verdict == "APPROVE"` (`TITANIUM`, or qualifying `SILVER >= 80%`). Modifying a certified test function later triggers `TEST_DRIFT_AFTER_VERIFY` and requires re-running `verify_runtime_proof.py`.

---

### Track B — `1+1` Ephemeral Blind Subagent Path *(Recommended for Antigravity, Codex, and Claude Code)*
Use this track whenever an AI writes BOTH the code AND tests, eliminating "correlated bug / mirror test" bias with **1 cheap ephemeral blind subagent**:

1. **Main Agent (unset `REBUT_AGENT_ROLE`):** Writes a concise contract (or updates `docs/specs/<file>.spec.md`) and implements `src/` in parallel with spawning **1 ephemeral Blind Subagent** (`REBUT_AGENT_ROLE=verifier_blind`).
2. **Ephemeral Blind Subagent (`REBUT_AGENT_ROLE=verifier_blind` — Phase A):**
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<rel_file>::<fn_name>" --file "<rel_file>" --blind [--spec "<spec>"] --path . --json
   ```
   - `context --blind` strips all `src/` comments/docstrings, strips default parameter values, excludes private/nested helpers on file-level queries, isolates Rust inline `#[cfg(test)]` previews, and tags `spec_source` (`locked_file` vs `inline_unlocked`).
   - Author **Black-Box Tests + a Differential Reference Oracle** (for math/pricing/parser functions, compare against a simple brute-force reference oracle across boundary inputs `0`, `-1`, `1`, empty, `None`). Never rewrite failing spec tests to match broken implementation output.
3. **Deterministic (`$0` LLM) Verification Loop (`<= 300`-token verdict, max 3 rounds):**
   ```bash
   python <skill_dir>/scripts/verify_runtime_proof.py \
     --target "FUNC:<rel_file>::<fn_name>" --test "<test_file>" --file "<rel_file>" \
     --mutation-check --round 1 --strict --path . --json
   ```
   - Read `consolidated_verdict` (`APPROVE` | `REJECT` | `ERROR`, capped `<= 300` tokens). On `REJECT`, fix strictly from `items` and increment `--round` (`2`, `3`). If `escalate_to_human == true` (round `>= 3`) or `verdict == "ERROR"`, stop and escalate to the user.

---

### Track C — Multi-Agent Role Isolation *(Optional)*
Use `REBUT_AGENT_ROLE` in decoupled pipelines (*"An agent never grades its own homework"*). Role boundaries are enforced across **hooks** (`PreToolUse`, `PostToolUse`, `Stop`), **MCP tools** (`rebut mcp serve`, where env `REBUT_AGENT_ROLE` overrides arguments), and **proof/spec/graph CLI subcommands** (`context`, `verify-proof`, `arena`, `test bind|unbind`, `spec upsert`, `doctor migrate|archive`, `skill bind|unbind --persist`).

> **Protected Governance Paths (blocked for ALL roles, including `architect` and single-agent mode):** `rebut.toml`, `docs/specs/test_graph.json`, `docs/specs/.snapshots/**`, `.rebut/**`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, and `.github/workflows/rebut-gate.yml/.yaml`.

1. **Spec Architect (`REBUT_AGENT_ROLE=architect` or `planner`):**
   - Writes `.spec.md` contracts (`manage_spec.py upsert`), docs, and `.env.example`; blocked from editing `src/**`, `tests/**`, and blocked from certifying proofs (`verify-proof`, `test bind`, `arena`).
2. **Implementation Worker (`REBUT_AGENT_ROLE=coder` or `worker`):**
   - Implements production code and runs `check_code.py`; blocked from editing `.spec.md`, `tests/**`, mutating skills/graphs, and blocked from self-certifying proofs (`verify-proof`, `test bind`, `arena`, MCP `rebut_verify_proof` / `rebut_manage_test_graph:bind`).
3. **Blind & Mutation Verifier (`REBUT_AGENT_ROLE=verifier_blind` → `verifier`):**
   - `verifier_blind` is blocked from reading `src/**` (and `context` forces `--blind`) and blocked from running live mutation proofs while writing black-box tests in `tests/**`.
   - `verifier` runs `verify_runtime_proof.py --mutation-check` and `doctor.py audit --container` (checks Dockerfiles, hardcoded localhost binds, external CDN assets, and hardcoded secret leaks).

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `REBUT_AGENT_ROLE` | unset (single-agent) | Enforces role permissions (`architect`, `planner`, `coder`, `worker`, `verifier_blind`, `verifier`). |
| `REBUT_SEAT_ID` | falls back to role | Partitions `session_state.<seat>.json` across concurrent agent seats. |
| `REBUT_STATE_DIR` | `<repo>/.rebut` & `<repo>/docs/specs` | Relocates **all** mutable state (both `.rebut/*` AND `docs/specs/*`) outside the repo. *(By contrast, `[project].state_mode = "external"` in `rebut.toml` relocates only `.rebut/*` to OS cache while keeping version-controlled `docs/specs/` in the repo.)* |
| `REBUT_BIN` | auto-discovered / `PATH` | Explicit path to the `rebut` binary used by wrapper scripts. |
| `REBUT_DEBUG` | unset | Verbose subsystem logs (`1`, `*`, `all`, `true`, or comma-separated `cache,hooks,state,sandbox`). |
| `REBUT_KEEP_SANDBOX` | unset | Set `1`/`true`/`yes` to keep temporary mutation workspace copies on disk. |
| `REBUT_MAX_SANDBOX_FILE_MB` | `32` | Overrides the per-file size limit (MiB) copied into mutation workspaces. |
| `REBUT_CARGO_MUT_TARGET_DIR` | OS cache (`<cache>/rebut/mut_target/<sha12>`) | Overrides the isolated Cargo target directory for Rust mutation builds. |
| `REBUT_JOBS` | `min(4, CPUs)` (or `[runners].jobs`) | Overrides parallel Tier-1 sandbox worker count (`1..=16`; CLI `--jobs` takes precedence). |
| `REBUT_DISABLE_RUST_SCHEMATA` | unset | Set `1`/`true`/`yes` to disable Rust compile-once function-body schemata and force sequential per-mutant Cargo runs. |

---

## Optional: Governance Commands & Graph Maintenance

### 8-Field Spec Contracts (`docs/specs/<rel_file>.spec.md`)
The 8 contract fields are: `signature`, `intent`, `inputs`, `returns`, `raises`, `guards`, `constants`, and `side_effects_and_invariants` (plus `canonical_cases` examples). A **Spec Lock** freezes the `.spec.md` contract against `coder` edits and validates code literals/guards in `check_code.py`.

```bash
python <skill_dir>/scripts/manage_spec.py upsert --file "<rel_file>" --symbol "<fn_name>" \
  --signature "<sig>" --intent "<why>" --returns "<ret>" --cases "<case1>" --path . --json
python <skill_dir>/scripts/manage_spec.py validate --path . --json
```
Pass `--allow-breaking --reason "<why>"` only for intentional contract changes.

### Skill Graph, Doctor Audit, Governance Ledger & Failure Memory (`$0` LLM)
**CLS (Complementary Learning Systems) Memory** (`consolidate_memory.py` / `rebut sleep`) deterministically groups repeated surviving-mutant lessons into reusable repository axioms with zero LLM calls.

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
| Impact analysis or reviewer lookup | [`references/tier2_guide.md`](references/tier2_guide.md) | Bounded 3-hop weighted call-graph BFS impact estimation and `git log` triage. |
| Polyglot projects (Rust, Go, JS, TS, C, C++, Java, C#) | [`references/universal_lcov_guide.md`](references/universal_lcov_guide.md) | 9-language Tree-sitter AST extraction and `[runners]` config. |
| Installing across agent tools | [`references/agent_integration.md`](references/agent_integration.md) | Setup via `rebut init --hooks all --ci` or `npx skills add`. |
