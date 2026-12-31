# Rebut Plumbing Scripts & Environment Reference

The 4 optional auto-bootstrap/`--schema` Python plumbing shims in `skills/rebut/scripts/` forward directly to the compiled `rebut` binary via `_rust_bridge.py`. Every script supports `--schema` and `--json`.

---

## 1. Python Wrapper Scripts (`skills/rebut/scripts/`)

### `pr_gate.py` -> `rebut pr-gate`
Runs the Day-1 Zero-Config PR Gate (hunk-scoped AST test anti-tamper, 4-stage co-deletion, runner-config tamper checks, diff-scoped `CodeGuard`, and optional Layer-2 `--mutate-paths` Pure-Core AST mutation testing, strictly read-only).
```bash
python skills/rebut/scripts/pr_gate.py --base main [--head HEAD] \
  [--mutate-paths "src/auth/**"] [--hunk-only] [--strict] [--trust-repo-config] \
  [--waiver-file /ci/waivers.json] [--pr-author octocat] \
  [--max-targets 10] [--max-mutants 8] [--mutation-budget-secs 180] [--require-tests] \
  [--out-json report.json] [--out-markdown summary.md] [--github-annotations] \
  [--receipt-out /tmp/receipt.dsse.json --signing-key-env REBUT_SIGNING_KEY] \
  [--signing-key-file ~/.config/rebut/rebut.key.pem] --path . --json
```
- **Exit Codes:** `0` = pass, `1` = gate violation, `2` = config/git/waiver-file/CLI/signing error (`--out-json` and `--out-markdown` are still written).
- **Note:** `--waiver-file` and `--pr-author` are human/CI-only and blocked whenever `REBUT_AGENT_ROLE` is set (`ROLE_FIREWALL_BLOCK` in CLI; `ROLE_FIREWALL_VIOLATION` in hooks).

### `verify_runtime_proof.py` -> `rebut verify-proof`
Executes target tests (with unconditional sandboxed runtime Entry-Trap probing) and runs the 6-family compile-safe AST Mutation Gate (`--max-mutants 8` default).
```bash
python skills/rebut/scripts/verify_runtime_proof.py \
  --target "FUNC:src/pricing.py::calc_price" \
  --test "tests/test_pricing.py" \
  [--file "src/pricing.py"] --mutation-check \
  [--max-mutants 8] [--jobs 4] [--round 1] [--pytest-args "-q"] \
  [--strict] [--trust-repo-config] --path . --json
```
- **Flags:** `--jobs N` overrides `[runners].jobs` (`1..=16`), `--round N` sets the verification loop round (escalating to human at round `3` on `REJECT`), and `--strict` (alias `--fail-on-error`) exits `1` whenever `proof_status != "pass"`.
- **Key Output Fields (`VerifyProofResult`):** `status`, `track`, `proof_status` (`pass` | `fail`), `proof_grade` (`TITANIUM` | `SILVER` | `NO_MUTANTS` | `INCONCLUSIVE` | `BRONZE` | `NONE` | `FAILED`), `target_id`, `test_target`, `pytest_passed`, `pytest_returncode`, `message`, `covered_fraction`, `covered_lines`, `covered_line_count`, `function_line_count`, `sandbox_tier` (`workspace_allowlist` | `unsandboxed`), `mutation_proof` (`MutationGateResult`, including `execution_mode`: `python_inprocess` | `parallel_sandbox` | `rust_schemata` | `sequential` and optional `t0_budget_note`), `consolidated_verdict` (`APPROVE` | `REJECT` | `ERROR`, `<= 300` tokens).

### `check_code.py` -> `rebut check-code`
Runs `< 50 ms` static `CodeGuard` checks on production files (skips test files; supports explicit `--files` or read-only diff-hunk scoped `--base <ref>`).
```bash
python skills/rebut/scripts/check_code.py --files "src/pricing.py" --path . [--strict] --json
python skills/rebut/scripts/check_code.py --base main [--head HEAD] --path . [--strict] --json
```
- **Flags:** `--strict` (alias `--fail-on-error`) exits `1` when `!report.passed`; missing files or unresolved git refs exit `2`.

### `audit.py` -> `rebut audit`
Queries and summarizes the append-only governance telemetry ledger (`audit_events.jsonl`).
```bash
python skills/rebut/scripts/audit.py list [--event-type HOOK_BLOCKED] [--role coder] [--limit 50] --path . --json
python skills/rebut/scripts/audit.py report --markdown [--out GOVERNANCE_SUMMARY.md] --path .
```
- **Tracked Event Types:** `HOOK_BLOCKED`, `ROLE_FIREWALL_VIOLATION`, `UNTRUSTED_CONFIG_BLOCKED`, `INVALID_REBUT_TOML`, `CODE_GUARD_CATCH`, `BASELINE_BUG_CAUGHT`, `MUTATION_PROOF_RECORDED`.

*(For the 4 front-door commands — `rebut verify`, `rebut blind`, `rebut audit-rlvr`, `rebut verify-receipt` — invoke the `rebut` CLI directly; see [`../../docs/cli-reference.md`](../../docs/cli-reference.md).)*

---

## 2. Environment Variables & Multi-Seat Enforcement

| Variable | Default | Behavior |
| :--- | :--- | :--- |
| `REBUT_STATE_DIR` | unset (`<repo>/.rebut` & `<repo>/docs/specs`) | Relocates mutable state (`.rebut/*`, `specs/`, `test_graph.json`, `audit_events.jsonl`) outside the repository root. |
| `REBUT_SEAT_ID` | falls back to `REBUT_AGENT_ROLE` | Partitions `session_state.<seat_id>.json` so parallel agent seats remain isolated. |
| `REBUT_AGENT_ROLE` | unset (single-agent mode) | Enforced across hooks (`PreToolUse`, `PostToolUse`, `Stop`), CLI (`verify`, `pr-gate`, `audit-rlvr`, `verify-proof`, `check-code`, `audit`, `test list|show|bind|unbind`, `init`, `hook install|reset-session`, `keygen`, waiver block), and MCP (`rebut mcp serve [--role <role>]`, rejecting conflicting `agent_role` with `ROLE_FIREWALL_VIOLATION` and unknown roles with `INVALID_AGENT_ROLE`). |
| `REBUT_TRUST_REPO_CONFIG` | unset (`false`, fail-closed) | Set `1`/`true`/`yes` (or pass `--trust-repo-config`) to explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in an unmodified `rebut.toml`. Unconditionally stripped from child processes. |
| `REBUT_SIGNING_KEY` | unset | Default env var holding the Ed25519 private signing key (PKCS#8 PEM, 64-hex, or 32-byte base64) when `--receipt-out` is passed without `--signing-key-file`. Unconditionally stripped from all child test/witness/git processes. |
| `REBUT_BIN` | unset (auto-discovered / `PATH`) | Explicit path to the `rebut` executable used by `_rust_bridge.py`. |
| `REBUT_JOBS` | `min(4, CPUs)` (or `[runners].jobs`) | Overrides parallel Tier-1 sandbox worker count (`1..=16`; CLI `--jobs` takes precedence). |
| `REBUT_DISABLE_PY_BATCH` | unset | Set `1`/`true`/`yes` to disable the default `python_inprocess` single-process batch engine and fall back to subprocess pytest execution. |
| `REBUT_DISABLE_RUST_SCHEMATA` | unset | Set `1`/`true`/`yes` to disable Rust compile-once function-body schemata and force sequential Cargo runs. |
| `REBUT_CARGO_MUT_TARGET_DIR` | OS cache (`<cache>/rebut/mut_target/<sha12>`) | Overrides the isolated Cargo target directory for Rust mutation builds. |
| `REBUT_KEEP_SANDBOX` | unset | Set `1`/`true`/`yes` to keep temporary mutation workspaces and copied schemata binaries on disk. |
| `REBUT_MAX_SANDBOX_FILE_MB` | `32` | Overrides the per-file size limit (MiB) copied into mutation workspaces. |
| `REBUT_DEBUG` | unset | Verbose subsystem logs (`1`, `*`, `all`, `true`, or comma-separated `cache,hooks,sandbox`). |
