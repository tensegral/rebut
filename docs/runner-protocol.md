# Open JSON Runner Protocol v1 (`[runners.protocol.<name>]`)

Rebut ships **Core-4 native AST & mutation runners** (`Python`, `TypeScript/JavaScript`, `Rust`, `Go`) inside a single Rust binary. To run isolated hunk-scoped mutation testing on **C-style external ecosystems** — Java (`mvn` / `./gradlew`), C# (`dotnet test`), C/C++ (`ctest` / `clang` / `cmake`), Zig, Kotlin, Swift, or custom build runners (or to override a Core-4 runner) — implement a tiny **Open JSON Runner Protocol v1** adapter over `stdin`/`stdout`.

Rebut owns sandboxing, hunk mutation, wall-clock `T0` timing, secret scrubbing, verdict enforcement, and Ed25519 DSSE receipt signing; your adapter only executes the target test command inside `workspace_dir` and returns one structured JSON object.

> **Core-4 vs. Non-Core-4 Scope:**
> - **Core-4 (`Python`, `TypeScript/JS`, `Rust`, `Go`) overridden by `[runners.protocol.*]`:** Runs full Tree-sitter AST function extraction, 6-family AST mutation, Pure-Core `io_triage`, and Entry-Trap reachability (`phase: "probe"`).
> - **Non-Core-4 extensions (e.g., `.java`, `.cs`, `.cpp`, `.zig`, `.kt`):** Runs at whole-file (`FILE:`) granularity using Rebut's C-style (`//`, `/* */`) comment/string-masked lexical hunk mutator (`<=`/`>=`/`==`/`!=`/`&&`/`||`, `true`/`false`, whitespace-delimited `<`/`>`/`+`/`-`/`*`/`/`). Rebut invokes `phase: "baseline"` and `phase: "mutant"` (not `phase: "probe"` or `io_triage`).
> - **Windows `PATH` note:** `command[0]` is resolved directly via `PATH` without a shell; use `"python"` instead of `"python3"` on Windows hosts where `python3` is absent or aliased to the Store stub.

---

## 1. Configuration in `rebut.toml`

Declare one or more adapters under `[runners.protocol.<name>]` in `rebut.toml`:

```toml
[runners]
# Optional global allowlist of extra environment variables forwarded to runners
# (requires explicit --trust-repo-config or REBUT_TRUST_REPO_CONFIG=1).
sandbox_env_allowlist = ["JAVA_HOME", "MAVEN_OPTS"]

[runners.protocol.java_maven]
extensions = [".java"]
command = ["python3", "scripts/rebut_java_adapter.py"]
timeout_secs = 120
```

### Exact Schema & Fail-Closed Validation (`INVALID_REBUT_TOML`, Exit `2`)

| Field | Type | Required | Constraints |
| :--- | :--- | :---: | :--- |
| `<name>` | TOML table key | Yes | Unique, non-empty ASCII alphanumeric, `_`, or `-` (no surrounding whitespace). |
| `extensions` | `string[]` | Yes | Non-empty list of plain file extensions (normalized to lowercase with leading `.`, e.g. `".java"`, `".cs"`, `".cpp"`). Each extension may only be claimed by **one** `[runners.protocol.*]` runner. Characters limited to `[A-Za-z0-9_+-]`; `..` is forbidden. |
| `command` | `string[]` | Yes | Direct `argv` list executed **without a shell** (`Command::new(command[0]).args(&command[1..])`). `command[0]` must be non-empty without surrounding whitespace. ASCII control characters (`< 0x20`, `0x7F`) and parent-directory traversal (`..` path segments or `=..` suffixes) are forbidden in every element. |
| `timeout_secs` | integer | No (default `120`) | Must be in `1..=3600`. Effective per-run timeout is `min(timeout_secs * 1000, phase_timeout_ms)`. |

*(Environment allowlisting is configured globally via `[runners].sandbox_env_allowlist`, not per protocol table.)*

---

## 2. Wire Contract (`stdin` JSON -> `stdout` JSON)

Rebut spawns your adapter directly with `current_dir = workspace_dir`, writes **one UTF-8 JSON object** to `stdin` and closes `stdin`, then reads up to **`4 MiB`** from `stdout`.

### Request (`stdin`)

```json
{
  "protocol_version": "1",
  "phase": "mutant",
  "workspace_dir": "/tmp/rebut_sb_12345_0",
  "target_file": "src/main/java/com/acme/Pricing.java",
  "test_file": "src/test/java/com/acme/PricingTest.java",
  "target_symbol": "Pricing",
  "mutant_id": 1,
  "timeout_ms": 15000
}
```

| Field | Type | Description |
| :--- | :--- | :--- |
| `protocol_version` | `"1"` | Protocol version string. Reject unknown versions fail-closed. |
| `phase` | `"baseline" \| "probe" \| "mutant"` | Execution phase (`baseline` = unmutated control run; `probe` = runtime Entry-Trap reachability check, invoked only for Core-4 targets; `mutant` = mutated workspace trial). |
| `workspace_dir` | `string` | Absolute path to the isolated temporary workspace copy (also set as process `cwd`). Never modify files outside `workspace_dir`. |
| `target_file` | `string` | Repository-relative production source file under test. |
| `test_file` | `string` | Repository-relative test file selected for this target. |
| `target_symbol` | `string \| null` | Target symbol or stem (`null` when omitted). |
| `mutant_id` | `integer \| null` | 1-based mutant index during `phase = "mutant"`, otherwise `null`. |
| `timeout_ms` | `integer` | Effective wall-clock budget in milliseconds enforced by Rebut's outer process killer. |

### Response (`stdout`)

Write **only one JSON object** to `stdout` (capture all build/test tool logs internally or route diagnostics to `stderr`) and exit `0` whenever the adapter itself successfully completed and produced a valid protocol response:

```json
{
  "protocol_version": "1",
  "status": "failed",
  "tests_executed": 4,
  "duration_ms": 842,
  "failure_excerpt": "expected:<100> but was:<90>"
}
```

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `protocol_version` | `"1"` | **Yes** | Must equal `"1"`. Any other value is treated as `infra_error`. |
| `status` | `string` | **Yes** | One of `"passed"`, `"failed"`, `"compile_error"`, `"timeout"`, `"infra_error"`. |
| `tests_executed` | `integer` | **Yes** | Exact number of test cases actually executed (`>= 1` required for `"passed"` or `"failed"`). |
| `duration_ms` | `integer` | **Yes** | Adapter-measured test execution duration in milliseconds (informational; Rebut independently measures pure wall-clock `T0` for budget control). |
| `failure_excerpt` | `string \| null` | No | Optional short diagnostic snippet (Rebut trims and clamps to `2048` characters; falls back to bounded `stderr` when omitted). |

---

## 3. Fail-Closed Classification Matrix

Rebut **never** credits an infrastructure error, crash, timeout, zero-test run, or uncompilable mutant as a killed mutant:

| Adapter Response / Process Condition | Rebut `ProtocolStatus` | Effect in Mutation Gate |
| :--- | :---: | :--- |
| `status = "passed"`, `tests_executed >= 1`, exit code `0` | `Passed` | Baseline **PASS** · Mutant **SURVIVED** (test failed to catch bug) |
| `status = "failed"`, `tests_executed >= 1` | `Failed` | Baseline **FAIL** (`MUTATION_PROOF_FAILED`) · Mutant **KILLED** |
| `status = "compile_error"` | `CompileError` | Mutant marked **`UNVIABLE`** (stillborn — **never** counted as killed; triggers candidate backfill) |
| `status = "passed"` with non-zero process exit code | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** (blocks PR; never counted as killed) |
| `status = "passed"` or `"failed"` with `tests_executed == 0` | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** (blocks empty-collection greenwashing) |
| `status = "timeout"` or outer `timeout_ms` exceeded (exit `124`) | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** (never counted as killed) |
| `status = "infra_error"` or unknown `status` | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** |
| Invalid JSON, missing required field, or `protocol_version != "1"` | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** |
| `stdout > 4 MiB` (`STDOUT_OVERFLOW_EXIT_CODE`) | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** |
| Spawn failure, Unix signal, or Windows negative NTSTATUS crash | `InfraError` | **Fail-closed `MUTATION_INFRA_ERROR`** |

---

## 4. Security & Trust Model

1. **Explicit Host Opt-In:** `[runners.protocol.*]` entries in `rebut.toml` are **ignored fail-closed** unless the host operator passes `--trust-repo-config` or sets `REBUT_TRUST_REPO_CONFIG=1` (`UNTRUSTED_CUSTOM_RUNNER_BLOCKED`).
2. **PR Config & Adapter Supply-Chain Lock:** Trust is **automatically revoked** (fail-closed) whenever `rebut.toml` is modified/deleted in the PR (`UNTRUSTED_REBUT_CONFIG_MODIFIED`) **OR** any repository-local script/executable referenced in `[runners.protocol.*].command` is modified in the PR (`RUNNER_CONFIG_TAMPER`).
3. **Unconditional Env Scrubbing:** Even if `[runners].sandbox = false`, Rebut unconditionally runs `env_clear()` + strict allowlisting + code-injection env blocklist (`PYTEST_*`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `LD_*`, `DYLD_*`, `DOTNET_STARTUP_HOOKS`, etc.) and strips all sensitive control vars (`REBUT_SIGNING_KEY`, `REBUT_TRUST_REPO_CONFIG`, `REBUT_AGENT_ROLE`, active `--signing-key-env`) before spawning your adapter.
4. **Pure Outer Wall-Clock `T0`:** Rebut always measures baseline `T0` from its own monotonic clock (ignoring `duration_ms` from the adapter for budget decisions) so a compromised adapter cannot spoof slow-baseline skips.

---

## 5. Reference Adapter & Ecosystem Templates

### Runnable Reference Adapter (`examples/protocol_adapter_python.py`)

This repository ships a complete, zero-dependency Python 3 reference adapter at [`examples/protocol_adapter_python.py`](../examples/protocol_adapter_python.py). You can smoke-test it standalone against any existing workspace and test file (replace `<workspace>`, `<target_file>`, `<test_file>` with real paths in your repo; use `python` on Windows):

```bash
printf '{"protocol_version":"1","phase":"baseline","workspace_dir":"<workspace>","target_file":"<target_file>","test_file":"<test_file>","target_symbol":"solve","mutant_id":null,"timeout_ms":15000}\n' \
  | python3 examples/protocol_adapter_python.py
```

And wire it into `rebut.toml` (remember to pass `--trust-repo-config` on a repo with unmodified `rebut.toml` and adapter script; use `"python"` on Windows if `python3` is not on `PATH`):

```toml
[runners.protocol.py_ref]
extensions = [".py"]
command = ["python3", "examples/protocol_adapter_python.py"]
timeout_secs = 120
```

### Adapting to Tier-2 Ecosystems (Copy-Paste Commands)

Copy `examples/protocol_adapter_python.py` into your repo (for example `scripts/rebut_adapter.py`), swap `build_runner_command()`, `parse_pytest_counts()`, and `looks_like_compile_or_collection_error()`, and commit it to your default branch before enabling `--trust-repo-config`:

| Ecosystem | `extensions` | Example `build_runner_command()` | `compile_error` Signal | `tests_executed` Signal |
| :--- | :--- | :--- | :--- | :--- |
| **Java (Maven)** | `[".java"]` | `["mvn", "-q", "-Dtest=" + Path(test_file).stem, "test"]` | `COMPILATION ERROR` / `Compilation failure` | `Tests run: (\d+)` |
| **Java (Gradle)** | `[".java", ".kt"]` | `["./gradlew", "--quiet", "test", "--tests", Path(test_file).stem]` | `compileJava FAILED` / `error:` | XML report under `build/test-results/test/TEST-*.xml` |
| **C# (.NET)** | `[".cs"]` | `["dotnet", "test", "--nologo", "--verbosity", "minimal", "--filter", Path(test_file).stem]` | `error CS\d+:` / `Build FAILED` | `Total tests:\s*(\d+)` (or TRX logger XML) |
| **C / C++ (CMake/CTest)** | `[".c", ".cc", ".cpp", ".cxx"]` | `["ctest", "--test-dir", "build", "--output-on-failure"]` *(after `cmake --build build`)* | Non-zero `cmake --build` exit code | `(\d+)% tests passed, (\d+) tests failed out of (\d+)` |

> **Tip for Compiled Ecosystems:** Always distinguish build/compilation failures (`"status": "compile_error"`) from test assertion failures (`"status": "failed"`). Returning `"compile_error"` tells Rebut the mutant is stillborn (`UNVIABLE`) and triggers backfill to the next viable AST mutant instead of falsely crediting a broken build as a killed mutant.
