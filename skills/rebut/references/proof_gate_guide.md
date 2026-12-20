# Runtime Execution & AST Mutation Gate Guide

## Why Line Coverage Is Not Enough
Traditional coverage tools only check whether a line of code was *executed* during a test run. An agent can write `def test_foo(): foo(1); assert True` to achieve 100% line coverage while catching 0% of actual bugs.

Rebut enforces a 2-Stage Verification Gate (`src/mutation_gate.rs`):

---

## Stage 1: Execution & Static Invocation Proof
When you run:
```bash
rebut verify-proof --target "FUNC:calculate_total" --test "tests/test_billing.py" --json
```
Rebut verifies:
1. **Path Security**: Both `--test` and `--file` must reside inside the repository root (symlink escape and `..` path traversal are strictly rejected) and must not start with `-` (argument injection prevention).
2. **Test Suite Execution**: Runs the language-appropriate test runner (`python -B -m pytest`, `cargo test --quiet`, `go test`, `node` / `npx --no-install jest`) without a shell (`Command::new`) so shell metacharacters cannot execute arbitrary commands.
3. **Body & Transitive Invocation Proof**: Parses the test file (stripping comments, docstrings, and `import`/`from`/`use` statements) to verify the target symbol is invoked directly or within `<= 6` transitive call-graph hops. If static traversal returns `false` after baseline tests pass, Rebut runs a **1-shot sandboxed runtime entry-trap probe** inside an isolated `MutationSandbox` (never mutating the working tree) to confirm indirect/framework handler execution (such as web route callbacks) before mutation testing.

---

## Stage 2: AST Mutation Gate (`--mutation-check`)
When `--mutation-check` is enabled:
```bash
rebut verify-proof --target "FUNC:calculate_total" --test "tests/test_billing.py" --mutation-check --max-mutants 8 --json
```
Rebut's Tree-sitter AST mutator generates up to `--max-mutants` (default `8`, clamped to `>= 1`) compile-safe, deterministic `1-per-line` round-robin mutants across 6 Google-ordered operator families (with compile-error `UNVIABLE` classification and automatic backfill):
1. **`ROR` Boundary & Equality**: `<`↔`<=`, `>`↔`>=`, Rust `a..b`↔`a..=b`, `==`↔`!=`, `===`↔`!==`, Python `is`/`in`, Rust `.is_some()`↔`.is_none()` / `.is_ok()`↔`.is_err()`, TS `??`→`||`.
2. **`LCR` Guard-Bypass & Clause Subsumption**: early-exit guard → `false && (cond)`, positive allow-block → `true || (cond)`, `RemExpCond` (`&&`/`||` clause reduction), compile-safe on Rust `if let`, Go `if init; cond`, Python `:=`, and TS narrowing predicates.
3. **`SBR/SDL` Void Side-Effect & Branch Deletion**: removes void calls/field mutations, Python `raise`→`pass`, safe `else`/Rust `match` arm removal.
4. **Type-Safe Return & Same-Type Chaining Omission**: safe empty/zero returns and strict same-type chaining omission allowlists.
5. **`AOR` Arithmetic, Bitwise & Self-Assign**: `+`↔`-`, `*`↔`/`/`//`, `%`→`*`, `+=`↔`-=`/`=`, `&`↔`|`, `^`→`&`, `<<`↔`>>`.
6. **`UOI` Unary, Boolean & Loop-Safe Control**: `!`/`not` removal, `-x`→`x`, `true`↔`false`, ternary branch selection, safe `continue`↔`break`.

### Crash-Safe Isolated Sandboxing (`MutationSandbox` + `FileRestoreGuard`)
By default (`[runners].sandbox = true`), Rebut runs Entry-Trap and AST mutation trials inside an isolated temporary sandbox (linking `node_modules`/`.venv` and isolating Cargo targets under `.rebut/mut_target`) so the working tree is never modified in-place. When running in non-sandbox mode, `RepoMutationLockGuard` + `FileRestoreGuard` guarantee atomic restoration on panic or timeout.

---

## Understanding Proof Grades
- **`TITANIUM`** (`proof_status: "pass"`): Tests pass, target execution is confirmed by Entry-Trap/invocation, and **100% of viable AST mutants are killed** with zero infrastructure timeouts. Always passes `Stop`.
- **`SILVER`** (`proof_status: "pass"`): Tests pass with partial mutant kills (`> 0` killed and `> 0` survived). Survived mutants are diagnosed (`causal_reflexion`) and recorded in `memory.json`. Passes `Stop` **only when `mutation_score >= 0.80`** (sub-80% `SILVER` blocks at `Stop`).
- **`NO_MUTANTS`**: Target has 0 mutable AST operators. Qualifies only when `risk_tier != HIGH`, real assertions exist, and runtime Entry-Trap confirmed invocation.
- **`INCONCLUSIVE`** (`proof_status: "fail"`): All generated mutants hit compile errors (`UNVIABLE`) even after backfill; never sealed as passing.
- **`BRONZE`** (`proof_status: "fail"`): `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a mutatable function, or `0` assertions. Never sealed; always blocks `Stop`.
- **`NONE` / `FAILED`** (`proof_status: "fail"`): `FAILED` on baseline test failure; `NONE` when baseline passes without invoking the target (including mocked-out SUT caught by Entry-Trap).
