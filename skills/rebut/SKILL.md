---
name: rebut
description: Use when editing production code, writing or running tests, auditing PRs, certifying RLVR environments, or orchestrating Maker-Checker handoffs to verify changes with anti-tamper checks, hunk CodeGuard, AST mutation testing, blind context extraction, and Ed25519 DSSE receipts. Don't use for pure docs, Q&A, or read-only code explanations.
version: 1.1.0
license: MIT OR Apache-2.0
---

# Rebut — Neutral Deterministic Verification Kernel

**Rebut (`rebut`)** is a single Rust binary (`$0` LLM cost) with native Core-4 AST & mutation engines (`Python`, `TypeScript`, `JavaScript`, `Rust`, `Go`) plus **Open JSON Runner Protocol v1** for any external ecosystem.

## Front-Door Commands (`rebut --help`)

| Command | When to Run |
| :--- | :--- |
| **`rebut verify`** *(0 flags required)* | Default proof-carrying verification loop after editing code & tests. Runs AST anti-tamper, 4-stage co-deletion, runner-config tamper checks, hunk `CodeGuard`, Pure-Core (`io_triage`) diff-scoped AST mutation with 3-regime `T0` budget (`--strict` for 100%-kill blocking), lazy Counterexample Witness, and batched 2-hop caller impact tests in one hoisted sandbox. Pass `--base <ref>`, `--fast` (`< 50 ms` Layer-1 only), `--receipt-out <file>`, or `--json`. |
| **`rebut blind --target "FUNC:<file>::<fn>" --file "<file>"`** | 5-channel zero-leak **Maker–Checker** extractor for independent test authoring: returns sanitized public signatures, callers, discovered specs, and inferred invariants while stripping bodies, comments, docstrings, default values, private items, and inline tests (intentionally forcing `imports = []`, `callees = []`). |
| **`rebut audit-rlvr [--test <file>] [--gold-patch <diff>]`** | Certify an RLVR coding task/environment across 4 deterministic checks (anti-leakage git/workspace hygiene, strict test integrity, trivial-stub hackability probe, gold-patch F2P + mutation adequacy; `--format harbor` emits Harbor `reward.json`). |
| **`rebut verify-receipt <file> --pubkey-file <pub.pem>`** | Offline cryptographic & policy verification of signed Ed25519 DSSE (`in-toto` v1) receipts (Always-On Step 4 offline waiver validation + `--forbid-waivers`, `--expect-verdict`, `--expect-commit`, `--expect-base`, `--require-clean-worktree`, `--require-mutation`, `--require-strict`). |

*(Operator/plumbing commands `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` remain callable when explicitly needed.)*

---

## Core Verification Workflow

Choose **Track A** by default (`< 50 ms` `--fast` or a few seconds for Pure-Core hunk mutation, `$0` extra LLM); use **Track B** for high-stakes or multi-module specs where eliminating mirror-test bias justifies a separate blind pass.

### Track A — Default Single-Agent Loop (`rebut verify`)
Never sign off after a plain `pytest` / `cargo test` / `node --test` / `go test` pass on modified logic:

1. Edit production code and tests.
2. Run **`rebut verify`** (compact summary; exit `0` = `PASS`, `1` = `REJECT`, `2` = git/config/sandbox/signing-key error; add `--strict` on high-stakes/audit paths).
3. **Act rigorously on every finding (Do No Harm):**
   - **`witness: fn(inputs) => head=X vs mut=Y`:** **STOP and check the specification** before writing a test! If `head=X` violates the spec (e.g., an off-by-one bug), **fix production code first**, then add a regression test asserting the spec-correct value. If `head=X` is spec-correct, pin `fn(inputs) == X` in tests.
   - **`hint:` (`boundary_gap_hint`) or `ADVISORY` warning:** Inspect the boundary or surviving operator, verify spec behavior, and add a discriminating assertion where meaningful. **Never deform clean, spec-compliant production code merely to kill an equivalent mutant.**
   - **`CROSS_MODULE_REGRESSION` / `RUNNER_CONFIG_TAMPER` / `UNTRUSTED_REBUT_CONFIG_MODIFIED`:** A 1–2 hop sibling caller test broke or a runner/governance config (`conftest.py`, `pyproject.toml`, `.cargo/config.toml`, `rebut.toml`, or `[runners.protocol.*]` adapter script) was tampered with. Fix the contract regression in production code — never weaken/delete tests, tamper with runner configs, or pass `--trust-repo-config` without explicit repo-owner approval.
4. Re-run `rebut verify` until `REBUT VERIFY: PASS` (`exit 0`).

### Track B — Independent `1+1` Blind Spec-Verifier (`rebut blind`)
1. **Before editing production code**, spawn 1 fresh Blind Subagent (`REBUT_AGENT_ROLE=verifier_blind`) with ONLY the task specification, protected baseline tests, and `rebut blind` signatures. Have it author independent behavioral tests covering explicit requirements without inventing unrequested constraints.
2. Implement production code and run both baseline tests and the blind spec tests.
3. **Objective Spec Arbitration (Do No Harm):** When a blind test fails, check the specification objectively — fix production code if a requirement is genuinely violated; revise the blind test only if it contradicts the spec or invents an unrequested constraint.
4. Run **`rebut verify`** until `REBUT VERIFY: PASS` (`exit 0`).

### Track C — Multi-Agent Role Isolation & Human-Only Waivers
- Set `REBUT_AGENT_ROLE` (`architect` | `planner` | `coder` | `worker` | `verifier_blind` | `verifier`) to enforce role boundaries uniformly across CLI, MCP (`rebut mcp serve [--role <role>]`: **2 default tools** `rebut_verify`, `rebut_blind`; `--full` for **4 tools**: `+ rebut_verify_proof`, `rebut_audit_report`), and hooks (`PreToolUse`, `PostToolUse`, `Stop`).
- **Human/CI-Only Governance Boundaries:** `--waiver-file`, `--pr-author`, and `rebut.waivers.json` are strictly human/CI-only (blocked for all agent roles with `ROLE_FIREWALL_BLOCK` in CLI, `ROLE_FIREWALL_VIOLATION` in MCP/hooks, and `WAIVER_FILE_MODIFIED_IN_PR` on edits). Never create, edit, or invoke waiver files as an autonomous agent; never modify `rebut.toml`, `docs/specs/test_graph.json`, `docs/specs/.snapshots/**`, `.rebut/**`, `.github/workflows/**`, `.cargo/config*`, `sitecustomize.py`/`usercustomize.py`, `.git/config`, or IDE/Git hook configs.

### Fallback & Error Handling
If `rebut` is missing from `PATH` or exits with code `2` (missing git base ref, invalid `rebut.toml`, invalid waiver file, sandbox/signing error), report the exact error output directly to the user — never silently skip verification or weaken/delete protected tests.

---

## Reference Index

| Topic | Reference |
| :--- | :--- |
| Python wrapper scripts (`pr_gate.py`, `verify_runtime_proof.py`, `check_code.py`, `audit.py`) & `REBUT_*` env vars | [`references/scripts_api_reference.md`](references/scripts_api_reference.md) |
| Proof grades (`TITANIUM`/`SILVER`/`NO_MUTANTS`/`BRONZE`/`NONE`), Pure-Core triage, `T0` budget & Entry-Trap | [`references/proof_gate_guide.md`](references/proof_gate_guide.md) |
| Skill installation, focused MCP (`2`/`4` tools), lifecycle hooks & role firewall | [`references/agent_integration.md`](references/agent_integration.md) |
| Blind Test Author persona (`rebut blind`) | [`agents/author_agent.md`](agents/author_agent.md) |
| Non-Core-4 languages via Open JSON Runner Protocol v1 (`[runners.protocol.<name>]`) | [`../../docs/runner-protocol.md`](../../docs/runner-protocol.md) |
