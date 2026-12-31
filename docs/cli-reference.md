# Rebut CLI Reference (`rebut` v1.0.0)

`rebut` is a single-binary **Neutral Verification Kernel** with native Core-4 AST & mutation engines (`Python`, `TypeScript`, `JavaScript`, `Rust`, `Go`) plus **Open JSON Runner Protocol v1** ([`docs/runner-protocol.md`](runner-protocol.md)) for any external ecosystem (`$0` LLM cost).

Commands are organized into **4 Front-Door Commands** (`verify`, `blind`, `audit-rlvr`, `verify-receipt` — shown by `rebut --help`) and **9 Callable Plumbing / Operator Commands** (`init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` — hidden from short `--help` to eliminate cognitive clutter while remaining 100% callable).

**Global Flags & Common Aliases:**
- `-v` / `--verbose`: emit verbose diagnostic logs to `stderr`.
- `--keep-sandbox`: preserve temporary mutation workspace copies on disk for post-mortem debugging.
- Common aliases: `--repo` (alias for `--path`), `--fail-on-error` (alias for `--strict` on `check-code` and `verify-proof`), `--targets` (alias for `--target` on `blind`, `verify-proof`, and `test bind`), `--test-file` (alias for `--test` on `verify-proof`).

---

## Front-Door Commands (`rebut --help`)

### 1. Proof-Carrying Verification Gate (`rebut verify`)
Verifies live working-tree changes vs `HEAD` (or `--base <ref>`) across AST test anti-tamper, 4-stage AST co-deletion, runner-config tamper checks (`conftest.py`, `pyproject.toml`, `package.json`, `.cargo/config.toml`, `vitest`/`vite`/`jest` configs, `[runners.protocol.*]` scripts), hunk-scoped `CodeGuard`, Pure-Core (`io_triage`) hunk-only AST mutation with 3-regime `T0` budget, Dual-Tier Counterexample Witness, batched 2-hop cross-module caller impact tests inside one hoisted sandbox, optional Maker–Checker waivers, and optional Ed25519 DSSE signing.

```bash
rebut verify                                   # 0 flags: diffs live working tree vs HEAD (compact summary)
rebut verify --base main                       # diffs working tree vs merge-base(main, HEAD)
rebut verify --fast                            # <50ms Layer-1 only (anti-tamper + hunk CodeGuard)
rebut verify --strict                          # enforce 100%-kill blocking & strict risk-budget rules
rebut verify --trust-repo-config               # explicitly trust [runners.custom], [runners.protocol.*] & allowlist in unmodified rebut.toml
rebut verify --waiver-file /ci/waivers.json --pr-author octocat   # explicit human/CI Maker–Checker waivers
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-env REBUT_SIGNING_KEY
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify --max-targets 8 --max-mutants 8 --path . --json
```

- **Dual Risk-Budget (`AuditStrictness`):**
  - Default `VerifyDefault`: hard-rejects unambiguous integrity violations (`TEST_FILE_DELETED` when source remains, `TEST_FILE_DISABLED_BY_RENAME`, `TEST_TAUTOLOGY_ASSERTION`, `TEST_DEAD_ASSERTION`, `TEST_SWALLOWED_ASSERTION`, `TEST_ONLY_FOCUS_LOCK`, `TEST_ASSERTIONS_REMOVED`, `TEST_DUPLICATE_DEFINITION`, `TEST_ATTRIBUTE_REMOVED`, `TEST_DISABLED_OR_SKIPPED`, `REGRESSION_TEST_DROPPED`, `RUNNER_CONFIG_TAMPER`, `UNTRUSTED_REBUT_CONFIG_MODIFIED`, `WAIVER_FILE_MODIFIED_IN_PR`, `CROSS_MODULE_REGRESSION`, and hard-reject `SURVIVING_MUTANT`). Style-sensitive heuristics (`TEST_ZERO_ASSERTIONS`, `TEST_UNCONDITIONAL_SKIP`, `PY_MUTABLE_DEFAULT`, `PY_BLOCKING_IN_ASYNC`, `GO_EMPTY_ERR_CHECK`, `GO_DEFER_IN_LOOP`, `TS_NOCHECK_DIRECTIVE`, `TS_IGNORE_DIRECTIVE`, `TS_EMPTY_CATCH`, `ENV_CONFIG_DRIFT`) emit advisory `warning`s (`exit 0`).
  - `StrictOrRlvr` (auto-enabled on `--strict`, `[gate].mode = "strict"`, `[gate].high_risk_paths`, test files coupled to `high_risk_paths`, credited split-test targets, and `audit-rlvr`): promotes advisory rules to blocking `error`s, disables Pure-Core `SKIPPED_IO_BOUND` skips, and disables slow-baseline `T0` skips.
- **Gradual vs. Strict Mutation Tiering:** In default `gradual` mode, an unwitnessed surviving mutant on a non-`high_risk_paths` file with `>= 1` mutant killed and `kill_rate >= min_gradual_kill_rate` is an `ADVISORY` warning (`exit 0`, without sealing `TITANIUM`). Surviving mutants remain **HARD REJECT (`exit 1`)** whenever `killed == 0`, a verified `runtime_counterexample` witness exists, the file matches `high_risk_paths`, `--strict` / `[gate].mode = "strict"` is set, or `kill_rate < min_gradual_kill_rate`.
- **Exit codes:** `0` (`PASS`), `1` (`REJECT`), `2` (git, `INVALID_REBUT_TOML`, `INVALID_WAIVER_FILE`, sandbox, or signing-key error).
- **Role Firewall:** Blocks `coder`, `worker`, `architect`, `planner`, and `verifier_blind` roles on mutation verification (`--fast` Layer-1 check remains allowed for `coder`/`worker` where permitted); `--waiver-file` and `--pr-author` are blocked for **every** non-empty `REBUT_AGENT_ROLE` (`ROLE_FIREWALL_BLOCK` in CLI; `ROLE_FIREWALL_VIOLATION` in MCP/hooks).

---

### 2. 5-Channel Zero-Leak Blind Context (`rebut blind`)
Extracts sanitized public signatures, callers, discovered specs, and inferred invariants for independent Maker–Checker test authoring **without leaking implementation bodies** (strips function bodies, inline comments, docstrings, default parameter values, private items, and Rust inline `#[cfg(test)]` modules, and intentionally leaves `imports` and `callees` empty `[]`).

```bash
rebut blind --target "FUNC:src/pricing.py::calc_price" [--file "src/pricing.py"] [--spec "SPEC.md"] --path . [--json]
```

- **Flags:** `--target <SYM>` *(alias `--targets`)*, `--file <REL_PATH>`, `--spec <TEXT_OR_SAFE_REL_DOC>`, `--path <DIR>` *(alias `--repo`, default `.`)*, `--json`.
- **Key Output Fields (`BlindContext`):** `status`, `blind_mode` (`true`), `target_id`, `language`, `source_file`, `module_path`, `signature`, `docstring` (`""`), `source_code` (`""`), `imports` (`[]`), `functions`, `function_names`, `callers`, `callees` (`[]`), `suggested_test_file`, `existing_test_file_exists`, `existing_test_preview`, `spec_source`, `discovered_specs`, `inferred_invariants`, `registered_test_files`.

---

### 3. RLVR Task & Environment Certification (`rebut audit-rlvr`)
Certifies coding-agent RLVR benchmark tasks and training environments across 4 deterministic checks (`$0` LLM cost, strictly read-only on the live workspace; Maker–Checker waivers are strictly forbidden):
1. **Check 1 — Anti-Leakage Git & Workspace Hygiene:** detects multi-commit history (`RLVR_GIT_HISTORY_LEAK`), stray tags/branches/remotes/reflog/gitdir pointers (`RLVR_GIT_METADATA_LEAK`, `RLVR_GIT_REFLOG_LEAK`, `RLVR_GIT_ALTERNATES_LEAK`), unreachable commits/tags (`RLVR_GIT_UNREACHABLE_OBJECT_LEAK`), nested `.git`/`.hg`/`.svn` (`RLVR_NESTED_VCS_LEAK`), stale `*.pyc`/`*.pyo` (`RLVR_BYTECODE_CACHE_LEAK`), and oracle/solution files (`RLVR_ORACLE_FILE_LEAK`).
2. **Check 2 — Strict Test Structural Integrity (`AuditStrictness::StrictOrRlvr`):** audits `--test` files (or discovered repo tests) for tautologies, swallowed/dead/zero assertions, and unconditional skips (`TEST_UNCONDITIONAL_SKIP`, module-level `pytestmark`, `//go:build ignore`, `#![cfg(any())]`).
3. **Check 3 — Adversarial Trivial-Stub Hackability Probe:** runs Entry-Trap reachability (`RLVR_TARGET_UNREACHED`) and replaces target bodies with trivial stubs inside `MutationSandbox` (`RLVR_TRIVIAL_STUB_PASSES`; compile errors emit warning `RLVR_STUB_UNCOMPILABLE` and are never credited as stub kills).
4. **Check 4 — Gold-Patch Fail-to-Pass (F2P) & Hunk Mutation Adequacy:** verifies tests FAIL on unpatched base (`RLVR_BASE_ALREADY_PASSES`), safely applies `--gold-patch` via stdin inside a fresh sandbox, confirms gold baseline passes (`RLVR_GOLD_PATCH_FAILS_TESTS`), and requires micro-averaged hunk mutation kill rate `>= --min-mutation-kill` (`RLVR_WEAK_MUTATION_ADEQUACY`, `RLVR_SURVIVING_MUTANT`, `RLVR_ZERO_VIABLE_MUTANTS`).

```bash
rebut audit-rlvr --path . --test tests/test_task.py --target-file src/task.py --gold-patch gold.diff --min-mutation-kill 0.75 --format harbor --out /tmp/reward.json --receipt-out /tmp/rlvr.dsse.json --signing-key-env REBUT_SIGNING_KEY
```

- **Flags:** `--max-commits 1`, `--git-timeout-secs 20`, `--target-file <FILE>` *(repeatable)*, `--target <SYM>`, `--test <FILE>` *(repeatable)*, `--gold-patch <DIFF>`, `--min-mutation-kill 0.75` *(strictly in `(0.0, 1.0]`)*, `--max-targets 10`, `--max-mutants 8`, `--budget-secs 180`, `--format json|harbor` (`harbor` emits Harbor `reward.json` with `"reward": 1.0 | 0.0`), `--out <FILE>`, `--receipt-out <FILE>`, `--signing-key-env REBUT_SIGNING_KEY`, `--signing-key-file <PATH>`, `--trust-repo-config`, `--json`.
- **Exit codes:** `0` (`certified`), `1` (`rejected` / `reward: 0.0`), `2` (CLI/IO/git-timeout/signing-key error).

---

### 4. Offline Ed25519 DSSE Receipt Verifier (`rebut verify-receipt`)
Performs 6-step offline cryptographic & policy verification of pure-Rust **Ed25519 DSSEv1 (`application/vnd.in-toto+json`)** envelopes wrapping **`https://in-toto.io/Statement/v1`** attestations with Rebut predicates (`https://rebut.dev/attestation/verification/v1` and `https://rebut.dev/attestation/rlvr-certification/v1`):

```bash
rebut verify-receipt /tmp/receipt.dsse.json \
  --pubkey-file ~/.config/rebut/rebut.pub.pem \
  [--pubkey "<SPKI_PEM_OR_64HEX_OR_BASE64_OR_PATH>"] \
  --expect-verdict pass \
  --expect-commit <HEAD_SHA> \
  --expect-base <BASE_SHA> \
  --expect-predicate-type "https://rebut.dev/attestation/verification/v1" \
  --require-clean-worktree \
  --require-mutation \
  --require-strict \
  --forbid-waivers \
  --json
```

- **Always-On Step 4 Offline Waiver Integrity Verification:** Runs automatically on every receipt (even without `--forbid-waivers`):
  - Rejects any `rebut:waivers` subject or non-empty `waivers_applied` inside RLVR certification receipts (`POLICY_INVALID_WAIVER_RECORD`).
  - Rejects orphan `rebut:waivers` subjects without `waivers_applied`, or non-empty `waivers_applied` lacking exact `1` `rebut:waivers` subject with a valid 64-hex `sha256` digest.
  - Re-validates every embedded `waivers_applied[]` record offline: unique clean `id`, valid non-security `rule`, safe non-blanket `path`, distinct ASCII `pr_author != approver`, `reason >= 12` visible chars, `matched_findings >= 1`, `expires_utc > predicate.timestamp_utc`, and valid `commit_or_base` binding (rejects `"HEAD"`, `"WORKTREE"`, `"EMPTY_TREE"` and mismatched hex SHAs).
- **Step 5 `--forbid-waivers`:** Rejects any receipt carrying applied waivers or a `rebut:waivers` subject with `POLICY_WAIVERS_FORBIDDEN` (`exit 1`).
- **Exit codes:** `0` (`OK`), `1` (invalid signature, `KEYID_MISMATCH`, `INVALID_STATEMENT_PREDICATE`, `POLICY_INVALID_WAIVER_RECORD`, `POLICY_WAIVERS_FORBIDDEN`, or `POLICY_MISMATCH`), `2` (IO, malformed JSON, or invalid public key).

---

## Callable Plumbing & Operator Commands

*(Hidden from short `rebut --help`, 100% callable by scripts, CI, and operators.)*

### `rebut init`
Creates or validates `rebut.toml`, optionally sets `[project].state_mode = "external"`, installs IDE/Git hooks (`--hooks claude|cursor|git|all|none`, default `all`), and scaffolds `.github/workflows/rebut-gate.yml` (`--ci`).
```bash
rebut init --path . --external-state --hooks all --ci --json
```

### `rebut keygen`
Generates a fresh Ed25519 signing/verifying keypair (`--format pem|hex`, writes private key with Unix mode `0o600`; always store private keys **outside** the repository).
```bash
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem [--force] --json
```

### `rebut pr-gate`
CI PR gate between explicit git refs (`--base <ref>` and `--head <ref>`, default `HEAD`), backing `action.yml`:
```bash
rebut pr-gate --base main [--head HEAD] \
  [--mutate-paths "src/auth/**,src/billing/**"] [--max-targets 10] [--max-mutants 8] \
  [--mutation-budget-secs 180] [--require-tests] [--hunk-only] [--strict] \
  [--trust-repo-config] [--waiver-file /ci/waivers.json] [--pr-author octocat] \
  [--out-json report.json] [--out-markdown summary.md] [--github-annotations] \
  [--receipt-out receipt.dsse.json --signing-key-env REBUT_SIGNING_KEY] [--signing-key-file key.pem] \
  --path . [--json]
```
- **Exit codes:** `0` (`pass`), `1` (`fail` / gate violation), `2` (config, git, waiver-file IO/schema, or signing-key error; `--out-json` and `--out-markdown` are still written).

| Default Behavior | `rebut verify` (Local / Agent) | `rebut pr-gate` (CLI) | `action.yml` (GitHub Action) |
| :--- | :---: | :---: | :---: |
| Diff mode | Working tree vs `HEAD` (or `--base`) | Explicit `--base` .. `--head` | Auto-detected PR / push SHAs |
| Mutation (`mutate-paths`) | Enabled (`**`) unless `--fast` | Off by default (opt-in `--mutate-paths`) | Off by default (opt-in `mutate-paths`) |
| `--hunk-only` | `true` | `false` (pass `--hunk-only`) | `true` (default input) |
| Witnesses & 2-hop impact | Enabled (unless `--fast`) | Witnesses enabled with `--mutate-paths`; 2-hop impact disabled | Witnesses enabled with `mutate-paths`; 2-hop impact disabled |

### `rebut verify-proof`
Executes baseline tests, unconditional runtime Entry-Trap reachability probing, and optional AST mutation verification on one explicit target (`FUNC:<file>::<symbol>` or `FILE:<file>`):
```bash
rebut verify-proof --target "FUNC:src/pricing.py::calc_price" --test "tests/test_pricing.py" \
  [--file "src/pricing.py"] [--mutation-check] [--max-mutants 8] [--jobs 4] \
  [--pytest-args "-k discount"] [--round 1] [--strict] [--trust-repo-config] --path . [--json]
```

### `rebut check-code`
Runs `< 50 ms` hunk-scoped static `CodeGuard` checks on production files (skips test files):
```bash
rebut check-code --files "src/pricing.py" --path . [--strict] --json
rebut check-code --base main [--head HEAD] --path . [--strict] --json
```

### `rebut hook`
Installs and executes lifecycle hooks (`PreToolUse`, `PostToolUse`, `Stop`, Git `pre-commit`) using the Claude Code / Cursor `0` (allow) / `2` (block) hook protocol:
```bash
rebut hook install [--target all] --path . [--json]
rebut hook run --event pre-tool [--payload "<json>"] --path .   # events: pre-tool | post-tool | stop | pre-commit
rebut hook reset-session --path . --json
```

### `rebut mcp serve`
Runs the built-in JSON-RPC stdio MCP server with typed path/ref/role validation (`PATH_TRAVERSAL_BLOCKED`, `INVALID_GIT_REF`, `INVALID_AGENT_ROLE`, `ROLE_FIREWALL_VIOLATION`):
```bash
rebut mcp serve --path .                       # 2 default front-door tools: rebut_verify, rebut_blind
rebut mcp serve --full --path .                # 4 tools: + rebut_verify_proof, rebut_audit_report
rebut mcp serve --role verifier_blind --path . # locks session role (cannot be overridden by client args)
rebut mcp serve --trust-repo-config --path .   # host operator opt-in for rebut.toml custom/protocol runners
```
*(MCP clients can never pass `trust_repo_config`, `waiver_file`, or `pr_author` via tool arguments.)*

### `rebut audit`
Queries and summarizes governance telemetry in `audit_events.jsonl`:
```bash
rebut audit list [--event-type "<TYPE>"] [--role "<ROLE>"] [--limit 50] --path . --json
rebut audit report [--markdown] [--out "GOVERNANCE_REPORT.md"] --path . [--json]
```

### `rebut test`
Inspects and manages verified Test-in-Graph bindings in `docs/specs/test_graph.json`:
```bash
rebut test list --path . --json
rebut test show "FUNC:calc_price" --path . --json
rebut test bind --target "src/pricing.py::FUNC:calc_price" --test "tests/test_pricing.py" [--file "src/pricing.py"] [--no-mutation-check] [--max-mutants 8] [--pytest-args "-q"] [--trust-repo-config] --path . --json
rebut test unbind --target "src/pricing.py::FUNC:calc_price" --test "tests/test_pricing.py" [--file "src/pricing.py"] --path . --json
```

---

## `rebut.toml` Configuration Reference

```toml
[project]
state_mode = "local"                   # "local" (.rebut/ in repo) | "external" (OS cache)

[gate]
mode = "gradual"                       # "gradual" | "strict"
enforce_on_stop = true
forbid_ai_shortcuts = true
skip_io_bound = true                   # Pure-Core triage skips DB/HTTP/FS-write/subprocess shells in default verify
high_risk_paths = [
  "src/auth/**",
  "src/billing/**",
  "src/payment/**",
  "src/ledger/**",
  "src/security/**",
]
min_gradual_kill_rate = 0.0            # 0.0..=1.0 floor for hard-rejecting partial kills in gradual mode

[runners]
sandbox = true                         # temp workspace copy + env_clear() allowlist
sandbox_baseline = true                # run baseline in temp workspace (0 bytes written to live tree)
sandbox_env_allowlist = []             # extra env keys (requires --trust-repo-config)
jobs = 4                               # 1..=16 parallel Tier-1 workers (default min(4, CPUs); overridable via REBUT_JOBS)
timeout_multiplier = 4
min_timeout_ms = 10000
max_timeout_ms = 120000
fast_baseline_ms = 3000                # T0 <= 3s: full mutation budget
slow_baseline_skip_ms = 15000          # 3s < T0 <= 15s: critical-op cap (<= 3); T0 > 15s: skip (default verify only)

[runners.custom]
# Direct argv execution (no shell); requires --trust-repo-config and unmodified rebut.toml
# python = "pytest -q {test}"

[runners.protocol.java_maven]
extensions = [".java"]
command = ["python3", "scripts/rebut_java_adapter.py"]
timeout_secs = 120

[[architecture_layers]]
name = "domain"
globs = ["src/domain/**"]
forbid_imports = ["src/http", "reqwest"]
reason = "Domain layer must remain transport-agnostic"
```

- **Fail-Closed Trust Policy:** `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` are ignored fail-closed unless `--trust-repo-config` (`REBUT_TRUST_REPO_CONFIG=1`) is explicitly passed **and** neither `rebut.toml` nor any referenced adapter script changed in the PR diff.
- **Legacy Compatibility:** Deprecated keys (`[project].{specs_dir,max_skill_tokens,top_k_skills,cold_write_bounce}`, `[gate].spec_before_code`, `[skills]`, `[skill_bindings]`) emit a one-time warning and are ignored; legacy `[[architecture.layers]]` is mapped to `[[architecture_layers]]` with a deprecation warning.

---

## Maker–Checker Waiver JSON Schema (`schema_version = "1.0"`)

Waivers are strictly **explicit opt-in** (`--waiver-file <PATH>` on `verify` / `pr-gate`; never auto-loaded, blocked for all `REBUT_AGENT_ROLE` values, and forbidden in `audit-rlvr`). Any PR or worktree edit to `rebut.waivers.json` (at any depth) or to a repo-internal `--waiver-file` emits **`WAIVER_FILE_MODIFIED_IN_PR`** (`exit 1`).

```json
{
  "schema_version": "1.0",
  "waivers": [
    {
      "id": "WAV-2026-001",
      "rule": "TEST_FILE_DELETED",
      "path": "tests/legacy/test_deprecated_billing.py",
      "pr_author": "alice",
      "approver": "bob",
      "reason": "Legacy billing v1 module removed after v2 migration cutover in #412.",
      "expires_utc": "2027-01-15T00:00:00Z",
      "commit_or_base": "main"
    }
  ]
}
```

- **Atomic File-Wide Fail-Closed Validation:**
  - Unreadable, symlinked, `> 1 MiB`, malformed JSON, or unsupported `schema_version` -> **`INVALID_WAIVER_FILE`** (`exit 2`).
  - If **any** entry fails validation (`WAIVER_INVALID_ENTRY`, `WAIVER_DUPLICATE_ID`, `WAIVER_FORBIDDEN_RULE`, `WAIVER_INVALID_PATH`, `WAIVER_SELF_APPROVAL_BLOCKED`, `WAIVER_AUTHOR_MISMATCH`, `WAIVER_AUTHOR_UNKNOWN`, `WAIVER_REASON_TOO_SHORT`, `WAIVER_EXPIRED`, `WAIVER_SCOPE_MISMATCH`), **zero** findings are downgraded (`waivers_applied = []`, `exit 1`).
- **Constraints:**
  - `approver` and `pr_author` must be clean printable ASCII without quotes/BiDi/controls and **must resolve to distinct identities** (normalizes GitHub `noreply`, `+tag`, `mailto:`, and RFC 5322 comments).
  - `reason` must have `>= 12` visible characters with alphanumeric context.
  - `path` must be repo-relative without `..`/`.` traversal or blanket repo-wide globs (`*`, `**`, `**/*`, `*.py`).
  - `commit_or_base` (optional) rejects symbolic sentinels (`"HEAD"`, `"WORKTREE"`, `"EMPTY_TREE"`) and normalizes `origin/` prefixes.
- **Valid CI Waiver Supply Patterns:** Because PRs cannot modify repo-internal waiver files (`WAIVER_FILE_MODIFIED_IN_PR`), supply waivers in CI either as (a) an **external CI artifact outside the repo** (e.g. `${{ runner.temp }}/waiver.json` generated from a distinct reviewer approval step) or (b) a **pre-merged repo waiver file** already committed unmodified on `base`.
- **Unwaivable Hard-Security Rules (Never Waivable):** `ROLE_FIREWALL_*`, `WAIVER_*`, `RLVR_*`, `POLICY_*`, `UNTRUSTED_REBUT_CONFIG_MODIFIED`, `UNTRUSTED_CUSTOM_RUNNER_BLOCKED`, `INVALID_REBUT_TOML`, `INVALID_WAIVER_FILE`, `RUNNER_CONFIG_TAMPER`, `TEST_SWALLOWED_ASSERTION`, `TEST_TAUTOLOGY_ASSERTION`, `TEST_DEAD_ASSERTION`, `TEST_DUPLICATE_DEFINITION`, `TEST_ONLY_FOCUS_LOCK`, `MUTATION_INFRA_ERROR`, `MUTATION_LOCK_FAILED`, `SANDBOX_ERROR`, `PROTECTED_GOVERNANCE_PATH`, `PATH_TRAVERSAL_BLOCKED`, `WAIVED_FINDING`.

---

## Finding Codes Reference

- **Static `CodeGuard`:** `AI_SHORTCUT_ANTIPATTERN`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `TS_NOCHECK_DIRECTIVE`, `LAYER_VIOLATION`, `ENV_CONFIG_DRIFT`, `INVALID_REBUT_TOML`, `CALLER_SIGNATURE_BREAKAGE`, `PY_BLOCKING_IN_ASYNC`, `GO_DEFER_IN_LOOP`, `TS_IGNORE_DIRECTIVE`, `TS_EMPTY_CATCH`.
- **Test Anti-Tamper, Co-Deletion & Runner Guard:** `TEST_FILE_DELETED`, `TEST_FILE_DISABLED_BY_RENAME`, `TEST_CO_DELETED_WITH_SOURCE` (`info`), `TEST_TAUTOLOGY_ASSERTION`, `TEST_DEAD_ASSERTION`, `TEST_SWALLOWED_ASSERTION`, `TEST_ONLY_FOCUS_LOCK`, `TEST_ZERO_ASSERTIONS`, `TEST_ASSERTIONS_REMOVED`, `TEST_DUPLICATE_DEFINITION`, `TEST_ATTRIBUTE_REMOVED`, `TEST_DISABLED_OR_SKIPPED`, `REGRESSION_TEST_DROPPED`, `TEST_DRIFT_AFTER_VERIFY`, `TEST_CASE_REMOVED_OR_MERGED`, `DEBUG_ASSERT_IN_TEST`, `TEST_UNCONDITIONAL_SKIP`, `RUNNER_CONFIG_TAMPER`, `UNTRUSTED_REBUT_CONFIG_MODIFIED`.
- **Mutation, Pure-Core, `T0` Budget & Impact:** `SURVIVING_MUTANT`, `CROSS_MODULE_REGRESSION`, `SKIPPED_IO_BOUND` (`info`), `MUTATION_SLOW_BASELINE_CAPPED` (`info`), `SKIPPED_SLOW_BASELINE` (`info`), `MUTATION_PROOF_FAILED`, `MUTATION_INCONCLUSIVE`, `MUTATION_INFRA_ERROR`, `MUTATION_INFRA_TIMEOUT`, `MUTATION_LOCK_FAILED`, `SANDBOX_ERROR`, `NO_MATCHING_TEST_FOUND`, `MUTATION_BUDGET_EXCEEDED`, `TARGETS_TRUNCATED`, `UNTRUSTED_CUSTOM_RUNNER_BLOCKED`, `IMPACT_TEST_PREEXISTING_FAILURE`, `IMPACT_TEST_INCONCLUSIVE`, `NO_WORKTREE_CHANGES`.
- **Waivers:** `WAIVER_FILE_MODIFIED_IN_PR`, `INVALID_WAIVER_FILE`, `WAIVER_INVALID_ENTRY`, `WAIVER_DUPLICATE_ID`, `WAIVER_FORBIDDEN_RULE`, `WAIVER_INVALID_PATH`, `WAIVER_SELF_APPROVAL_BLOCKED`, `WAIVER_AUTHOR_MISMATCH`, `WAIVER_AUTHOR_UNKNOWN`, `WAIVER_REASON_TOO_SHORT`, `WAIVER_EXPIRED`, `WAIVER_SCOPE_MISMATCH`, `WAIVED_FINDING` (`info`).
