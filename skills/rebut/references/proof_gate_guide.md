# Runtime Execution, Pure-Core Triage & AST Mutation Gate Guide

## Why Line Coverage Is Not Enough
Traditional line coverage only checks whether a line was *executed* during a test run. An agent can write `def test_foo(): foo(1); assert True` to achieve 100% line coverage while catching 0% of actual bugs.

Rebut's Layer-2 AST mutation engine (`src/analyzers/mutation/`) combines **Pure-Core `io_triage`**, a **3-Regime `T0` Baseline Budget**, **Unconditional Entry-Trap Reachability**, and **6-Family AST Mutation** across Core-4 native languages (`Python`, `TypeScript/JS`, `Rust`, `Go`) plus **Open JSON Runner Protocol v1** (`[runners.protocol.<name>]`).

---

## Stage 1: Pure-Core Triage, `T0` Budget & Entry-Trap Reachability

1. **Path Security:** Both `--test` and `--file` must reside inside the repository root (symlink escape and `..` traversal are rejected) and must not start with `-`.
2. **Pure-Core `io_triage` (Default `verify` / `pr-gate`):** Before mutating a Core-4 function, Rebut runs static import-gated, dead-branch-safe, 1-hop AST analysis to separate pure logic from stateful/I/O shells (DB/ORM, HTTP/network, FS writes/deletes, subprocesses; logging and read-only ops are exempt). In default mode (`[gate].skip_io_bound = true`), I/O-bound shells emit `SKIPPED_IO_BOUND` (`info`) without burning mutation slots. `--strict`, `[gate].mode = "strict"`, and `[gate].high_risk_paths` disable I/O skipping.
3. **3-Regime Wall-Clock `T0` Baseline Budget:** Rebut measures pure wall-clock baseline time `T0` (excluding one-time Rust `cargo test --no-run` warmup):
   - **`T0 <= fast_baseline_ms` (default `3000 ms`):** Full mutation budget (`--max-mutants`).
   - **`fast_baseline_ms < T0 <= slow_baseline_skip_ms` (default `15000 ms`):** Caps mutants to `<= 3` prioritized critical operators (`MUTATION_SLOW_BASELINE_CAPPED`).
   - **`T0 > slow_baseline_skip_ms`:** Skips mutation in default `verify` (`SKIPPED_SLOW_BASELINE`), **except** on `--strict`, `high_risk_paths`, `audit-rlvr`, or when the test file itself was modified in the PR (preventing slow-test spoofing).
4. **Native Core-4 & Open JSON Runner Protocol v1:** Executes `python -B -m pytest` / `python_inprocess` batch runner, `cargo test --quiet` / `rust_schemata`, `go test`, local `node_modules/.bin/{vitest,jest,mocha,tsx,ts-node}` / `node --test`, or any trusted `[runners.protocol.<name>]` stdio JSON adapter ([`../../docs/runner-protocol.md`](../../docs/runner-protocol.md)) directly without a shell.
5. **Unconditional Runtime Entry-Trap Probe:** For every function with a probeable body, Rebut unconditionally injects a 1-shot sandboxed runtime Entry-Trap probe inside an isolated `MutationSandbox` to prove tests actually invoke the target at runtime — catching mocked-out SUTs even when the symbol name appears in the test file.

---

## Stage 2: AST Mutation Gate (`--mutation-check` / `rebut verify`)

Rebut's Tree-sitter AST mutator generates up to `--max-mutants` (default `8`) compile-safe, deterministic `1-per-line` round-robin mutants across 6 operator families (with compile-error `UNVIABLE` classification and automatic backfill):
1. **`ROR` Boundary & Equality:** `<`<->`<=`, `>`<->`>=`, Rust `a..b`<->`a..=b`, `==`<->`!=`, `===`<->`!==`, Python `is`/`in`, Rust `.is_some()`<->`.is_none()` / `.is_ok()`<->`.is_err()`, TS `??`->`||`.
2. **`LCR` Guard-Bypass & Clause Subsumption:** early-exit guard -> `false && (cond)`, positive allow-block -> `true || (cond)`, `RemExpCond` (`&&`/`||` clause reduction), compile-safe on Rust `if let`, Go `if init; cond`, Python `:=`, and TS narrowing predicates.
3. **`SBR/SDL` Void Side-Effect & Branch Deletion:** removes void calls/field mutations, Python `raise`->`pass`, safe `else`/Rust `match` arm removal.
4. **Type-Safe Return & Same-Type Chaining Omission:** safe empty/zero returns and strict same-type chaining omission allowlists.
5. **`AOR` Arithmetic, Bitwise & Self-Assign:** `+`<->`-`, `*`<->`/`/`//`, `%`->`*`, `+=`<->`-=`/`=`, `&`<->`|`, `^`->`&`, `<<`<->`>>`.
6. **`UOI` Unary, Boolean & Loop-Safe Control:** `!`/`not` removal, `-x`->`x`, `true`<->`false`, ternary branch selection, safe `continue`<->`break`.

### Crash-Safe Isolated Sandboxing (`MutationSandbox` + `FileRestoreGuard`)
By default (`[runners].sandbox = true`), Rebut runs Entry-Trap and AST mutation trials inside an isolated temporary workspace copy (linking `node_modules`/`.venv`, isolating Python editable `.pth` resolution via closure-local `sitecustomize.py`, and isolating Cargo targets in OS cache `<cache>/rebut/mut_target/<sha12>`) with `env_clear()` allowlisting and unconditional secret scrubbing so `0` bytes are written to your live working tree. When running unsandboxed (`--trust-repo-config` + `sandbox = false`), `RepoMutationLockGuard` + `FileRestoreGuard` guarantee atomic restoration on panic or timeout.

---

## Understanding Proof Grades
- **`TITANIUM`** (`proof_status: "pass"`): Tests pass, target execution is confirmed by Entry-Trap/invocation, and **100% of viable AST mutants are killed** with zero infrastructure timeouts. Always passes `Stop`.
- **`SILVER`** (`proof_status: "pass"`): Tests pass with partial mutant kills (`> 0` killed and `> 0` survived), or infrastructure timeouts occurred with `0` surviving mutants. Survived mutants include `causal_reflexion` diagnostics. Passes `Stop` **only when `mutation_score >= 0.80`** (sub-80% `SILVER` blocks at `Stop`).
- **`NO_MUTANTS`**: Target has 0 mutable AST operators. Qualifies only when `risk_tier != HIGH`, real assertions exist, and runtime Entry-Trap confirmed invocation.
- **`INCONCLUSIVE`** (`proof_status: "fail"`): All generated mutants hit compile errors (`UNVIABLE`) even after backfill; never sealed as passing.
- **`BRONZE`** (`proof_status: "fail"`): `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a mutatable function, or `0` assertions. Never sealed; always blocks `Stop`.
- **`NONE` / `FAILED`** (`proof_status: "fail"`): `FAILED` on baseline test failure; `NONE` when baseline passes without invoking the target (including mocked-out SUT caught by Entry-Trap).
