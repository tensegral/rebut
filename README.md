# Rebut

**Rebut AI-written tests before production does.**

`rebut` is a single polyglot Rust binary (`v1.0.0-rc.1`, MSRV `1.85`) from **Tensegral** that delivers **Tree-sitter anti-tamper test guardrails**, **hunk-scoped zero-FP static `CodeGuard`**, **sandboxed AST mutation testing**, **real failure memory**, and **function-level call-graph skill routing** — through three interfaces: **GitHub Action**, **Agent Skill + MCP**, and **Standalone CLI**.

---

## Architecture: One Rust Binary, Three Clean Interfaces

| Interface | Target Audience | How You Use It |
| :--- | :--- | :--- |
| **GitHub Action (`action.yml`)** | Teams & CI/CD merge gates | `uses: tensegral/rebut@v1` |
| **Agent Plugin (`skills/rebut/` + MCP)** | Claude Code, Cursor, Antigravity, Codex, Windsurf | `npx skills add tensegral/rebut` · `rebut mcp serve` |
| **Standalone CLI (`rebut`)** | Local workflows & pre-commit | `cargo install --git https://github.com/tensegral/rebut` |

---

## Polyglot Language Support

Built on an embedded 9-language `tree-sitter` parser inside a single zero-runtime-dependency binary:

- **Tier-1 (CI-Verified Built-In Sandbox Runners):** `Rust`, `Python`, `TypeScript / JavaScript`, `Go`
- **Tier-2 (AST Call-Graph + Anti-Tamper + `[runners.custom]`):** `Java`, `C#`, `C`, `C++`

---

## Quick Start

### 1. Day-1 Zero-Config GitHub Action (`<10s`, 0 Runtime Deps)
Add `.github/workflows/rebut-gate.yml` (or run `rebut init --ci`):
```yaml
name: Rebut PR Gate

on:
  pull_request:
  push:
    branches: [ main, master ]

permissions:
  contents: read
  pull-requests: write

jobs:
  rebut-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: tensegral/rebut@v1
        # Optional Layer-2 opt-in AST mutation testing on critical paths:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   max-targets: "10"
        #   max-mutants: "8"
```
Downloads the SHA-256 verified prebuilt binary (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`), checks only changed hunks and test diffs strictly read-only, emits GitHub Annotations, and upserts one idempotent PR comment (`<!-- rebut-pr-gate -->`).

> **Security Note:** Never trigger `action.yml` on `pull_request_target` with `mutate-paths` enabled.

### 2. Install the Agent Skill / Plugin
```bash
npx skills add tensegral/rebut
# Or install globally:
npx skills add tensegral/rebut -g
```

### 3. Standalone CLI
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.0-rc.1
# Initialize config, hooks, and optional CI workflow:
rebut init --path . --hooks all --ci --json

# Run Day-1 PR Gate locally against main:
rebut pr-gate --base main --head HEAD --path . --json

# Run hunk-scoped CodeGuard or target mutation verification:
rebut check-code --base main --strict --path . --json
rebut verify-proof --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" --mutation-check --json
```

---

## Dogfood Results on `tensegral/rebut` (`v1.0.0-rc.1`)

Measured directly with the release binary (`rebut 1.0.0-rc.1`) against the `tensegral/rebut` codebase itself:

| Check | Scope | Result | Errors (FP) | Warnings | Wall Time |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `rebut check-code --strict` | All `37` `src/**/*.rs` production files | `pass` (exit `0`) | **0** | 2 | `4.72 s` |
| `rebut pr-gate --base 0a172c6 --head HEAD` | `36` changed files (`22` code, `7` test, `21` inline-Rust) | `pass` (exit `0`) | **0** | 0 | `5.62 s` |
| Live dogfood real-bug catch | Pre-release `pr-gate` on `skills/rebut/scripts/_rust_bridge.py` | Caught `AI_SHORTCUT_ANTIPATTERN` (`except Exception: pass` on line 52) before release | 1 true positive (fixed) | 0 | `<6 s` |
| `cargo clippy --all-targets -- -D warnings` | Full crate + all integration & adversarial test suites (MSRV `1.85`) | `pass` (exit `0`) | **0** | 0 | — |

See [docs/quickstart.md](docs/quickstart.md) and [docs/cli-reference.md](docs/cli-reference.md) for full command documentation.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Built by **[Tensegral](https://github.com/tensegral)** — *understanding structure in a universe full of noise.*
