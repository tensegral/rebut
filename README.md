<div align="center">

<img src="docs/assets/rebut-banner.svg" alt="Rebut by Tensegral — Rebut AI-written tests before production does." width="100%" />

<br />

A zero-dependency verification gate by [Tensegral](https://github.com/tensegral) for pull requests and coding agents.

9 languages · Single binary · `< 6 s` on PRs

[Quick Start](#quick-start) · [GitHub Action](#1-day-1-zero-config-github-action-10s-0-runtime-deps) · [CLI Reference](docs/cli-reference.md) · [Dogfood](#dogfood-results-on-tensegralrebut-v100-rc2)

</div>

---

| **Anti-Tamper** | **CodeGuard** | **Mutation Gate** |
| :--- | :--- | :--- |
| Catches deleted, skipped, or fake tests on every PR diff and agent edit. | Flags high-signal AI bugs on changed lines only — `0` false-positive errors. | Mutates changed code in an isolated sandbox to prove assertions actually hold. |

---

## Three Interfaces, One Native Binary

| Interface | Target Audience | How You Use It |
| :--- | :--- | :--- |
| **GitHub Action (`action.yml`)** | Teams & CI/CD merge gates | `uses: tensegral/rebut@v1` |
| **Agent Plugin (`skills/rebut/` + MCP)** | Claude Code, Cursor, Antigravity, Codex, Windsurf | `npx skills add tensegral/rebut` · `rebut mcp serve` |
| **Standalone CLI (`rebut`)** | Local workflows & pre-commit | `cargo install --git https://github.com/tensegral/rebut` |

> **Languages (embedded 9-language parser, 0 runtime deps):** Tier-1 built-in sandbox runners (`Rust`, `Python`, `TypeScript / JavaScript`, `Go`) · Tier-2 AST + `[runners.custom]` (`Java`, `C#`, `C`, `C++`).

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
- **Layer 1 (default, `<10s`, 0 runtime deps):** downloads the SHA-256 verified binary, runs anti-tamper on test diffs + zero-FP `CodeGuard` on added lines only, emits GitHub Annotations, and upserts one idempotent PR comment (`<!-- rebut-pr-gate -->`).
- **Layer 2 (opt-in via `mutate-paths`):** runs isolated AST mutation testing on changed functions in critical paths to catch weak assertions, off-by-one bugs, and mocked SUTs *(requires your repo's test runner installed in the job)*.

> **Security Note:** Never trigger `action.yml` on `pull_request_target` with `mutate-paths` enabled.

### 2. Install the Agent Plugin / Skill
```bash
# Codex, Cursor, Windsurf, OpenClaw (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut
/plugin install rebut@tensegral
```
Also ships native `plugin.json` (Antigravity) and `.cursor-plugin/plugin.json` (Cursor) manifests wrapping `skills/rebut/`. Catches hidden bugs while the agent is coding — pre-edit Spec Lock, lifecycle hooks (`rebut init --hooks all`), blind testing, failure memory, and mandatory mutation verification via CLI or `rebut mcp serve`.

### 3. Standalone CLI
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.0-rc.2
# Initialize config, hooks, and optional CI workflow:
rebut init --path . --hooks all --ci --json

# Run Day-1 PR Gate locally against main:
rebut pr-gate --base main --head HEAD --path . --json

# Run hunk-scoped CodeGuard or target mutation verification:
rebut check-code --base main --strict --path . --json
rebut verify-proof --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" --mutation-check --json
```

---

## Dogfood Results on `tensegral/rebut` (`v1.0.0-rc.2`)

Measured directly with the release binary (`rebut 1.0.0-rc.2`) against the `tensegral/rebut` codebase itself:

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
