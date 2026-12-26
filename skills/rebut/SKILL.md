---
name: rebut
description: Use when editing production code, writing or running tests, auditing PRs, or orchestrating multi-agent handoffs to verify changes with anti-tamper checks, hunk CodeGuard, AST mutation testing, and caller impact tests. Don't use for pure docs, Q&A, or read-only code explanations.
version: 1.0.0
license: MIT OR Apache-2.0
---

# Rebut — Deterministic Code Guard, Anti-Tamper & Mutation Verification

**Rebut (`rebut`)** is a single 9-language Rust binary (`$0` LLM cost) providing Tree-sitter test anti-tamper, hunk-scoped `CodeGuard`, exact hunk-only AST mutation testing, lazy Counterexample Witnesses, and 2-hop cross-module caller impact testing across `Python`, `Rust`, `Go`, `TypeScript`, `JavaScript`, `C`, `C++`, `Java`, and `C#`.

## Front-Door Commands

| Command | When to Run |
| :--- | :--- |
| **`rebut verify`** *(0 flags required)* | Default verification loop after editing code & tests. Runs anti-tamper, hunk `CodeGuard`, exact hunk-only AST mutation, lazy Counterexample Witness / Boundary Gap Hint, and batched 2-hop caller impact tests in one shared sandbox. Pass `--base <ref>` for committed branches, `--fast` for `<50ms` Layer-1 only, or `--json`. |
| **`rebut context --target "FUNC:<file>::<fn>" --file "<file>"`** | Before editing complex symbols or spawning an independent Blind Subagent (`--blind` strips `src/` comments/bodies for black-box test authoring). |
| **`rebut doctor [--container] [--json]`** | Full-repo audit for graph drift, Dockerfile/localhost/CDN hygiene, and hardcoded secret leaks. |
| **`rebut init [--external-state] --hooks all --ci`** | One-time repo setup (`rebut.toml`, IDE/Git hooks, CI workflow). |

---

## Core Verification Workflow

Choose **Track A** by default for everyday PRs (`+5%` latency, `$0` extra LLM); switch to **Track B** for high-stakes, complex, or multi-module specs where eliminating mirror-test bias justifies a second independent pass.

### Track A — Default Single-Agent Loop (`rebut verify`)
Never sign off after a plain `pytest` / `cargo test` / `node --test` / `go test` pass on modified logic:

1. Edit production code and tests.
2. Run **`rebut verify`** (returns compact `5–12` line summary; exit `0` = `PASS`, `1` = `REJECT`, `2` = git/config error).
3. **Act rigorously on every finding (Do No Harm):**
   - **`witness: fn(inputs) => head=X vs mut=Y`:** **STOP and check the specification** before writing a test! If `head=X` violates the spec (e.g., an off-by-one bug), **fix production code first**, then add a regression test asserting the spec-correct value. If `head=X` is spec-correct, pin `fn(inputs) == X` in tests.
   - **`hint:` (`boundary_gap_hint`):** Inspect the unreferenced boundary literal or surviving operator on stateful/polyglot code, verify spec behavior at that boundary, and add a discriminating assertion. **Never deform clean, spec-compliant production code merely to kill an equivalent mutant.**
   - **`CROSS_MODULE_REGRESSION`:** A 1–2 hop sibling caller test broke; fix the contract regression in production code (never weaken/delete existing tests).
4. Re-run `rebut verify` until `REBUT VERIFY: PASS` (`exit 0`).

### Track B — Medium Assurance: `1+1` Independent Blind Spec-Verifier *(Eliminates Mirror-Test Bias)*
1. **Before editing production code**, spawn 1 fresh Blind Subagent (`REBUT_AGENT_ROLE=verifier_blind`) with ONLY the task specification, protected baseline tests, and `rebut context --blind` signatures. Have it author an independent spec test suite covering explicit requirements without inventing unrequested constraints.
2. Implement production code and run both protected baseline tests and the blind spec tests.
3. **Objective Spec Arbitration (Do No Harm):** Whenever a blind spec test fails, check the specification objectively — fix production code if the requirement is genuinely violated; revise the blind test only if it contradicts the spec or invents an unrequested constraint.
4. Run **`rebut verify`** until `REBUT VERIFY: PASS` (`exit 0`).

### Track C — Multi-Agent Role Isolation *(Optional)*
Set `REBUT_AGENT_ROLE` (`architect` | `planner` | `coder` | `worker` | `verifier_blind` | `verifier`) to enforce role boundaries uniformly across CLI (`verify`, `verify-proof`, `pr-gate`), MCP (`rebut mcp serve`, 3 default tools or `--full` for 13), and hooks (`PreToolUse`, `PostToolUse`, `Stop`). Protected governance paths (`rebut.toml`, `docs/specs/test_graph.json`, `docs/specs/.snapshots/**`, `.rebut/**`, hook/CI configs) are write-blocked for all agent roles.

### Fallback & Error Handling
If `rebut` is missing from `PATH` or exits with code `2` (missing git base ref, invalid `rebut.toml`, sandbox error), run `rebut doctor` or report the exact error to the user — never silently skip verification or weaken/delete protected tests.

---

## Reference Index (Plumbing, Proof Grades, Env Vars & Enterprise Specs/Skills)

| Topic | Reference |
| :--- | :--- |
| Plumbing commands (`verify-proof`, `pr-gate`, `check-code`, `spec`, `skill`, `audit`, `test`) & JSON schemas | [`references/scripts_api_reference.md`](references/scripts_api_reference.md) |
| Proof grades (`TITANIUM`/`SILVER`/`NO_MUTANTS`/`BRONZE`/`NONE`), Entry-Trap & failure codes | [`references/proof_gate_guide.md`](references/proof_gate_guide.md) |
| Iterative mutation loop & Tri-Agent Arena | [`references/tri_agent_arena.md`](references/tri_agent_arena.md) |
| Call-graph impact, triage & polyglot `[runners]` config | [`references/tier2_guide.md`](references/tier2_guide.md), [`references/universal_lcov_guide.md`](references/universal_lcov_guide.md) |
| IDE/CI hooks & `REBUT_*` environment variables | [`references/agent_integration.md`](references/agent_integration.md) |
