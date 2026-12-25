<div align="center">

<img src="docs/assets/rebut-banner.svg" alt="Rebut by Tensegral — Rebut AI-written tests before production does." width="100%" />

<br />

Deterministic PR verification by [Tensegral](https://github.com/tensegral): catches deleted or weakened tests via Tree-sitter AST diffs, runs diff-scoped static checks, and verifies changed functions with isolated AST mutation testing — **1 Rust binary · 9 languages · `< 1 s` static PR gate (0 runtime deps) · `$0` LLM cost.**

[Quick Start](#quick-start) · [Benchmarks](#benchmarks-200-oss-repos--evalplus) · [GitHub Action](#1-github-action-pr-gate) · [CLI Reference](docs/cli-reference.md)

</div>

---

| **Anti-Tamper** | **Diff-Scoped CodeGuard** | **Isolated Mutation Gate** |
| :--- | :--- | :--- |
| Catches deleted, skipped, tautological, or zero-assertion tests on every PR diff and agent tool edit (`36/36` recall vs. `0/36` plain CI). | Flags AI shortcut anti-patterns (`except: pass`, `todo!()`, `PY_MUTABLE_DEFAULT`, `GO_EMPTY_ERR_CHECK`, `@ts-nocheck`) on changed hunks only (`0` false-positive errors across `996` real OSS commits). | Mutates changed functions in isolated temporary workspace copies with fail-closed `env_clear()` allowlisting (`0` bytes written to your live working tree), parallel sandboxes (`--jobs N`), and compile-once Rust function-body schemata. |

---

## Three Interfaces, One Native Binary

| Interface | Target Audience | How You Use It |
| :--- | :--- | :--- |
| **GitHub Action (`action.yml`)** | Teams & CI/CD merge gates | `uses: tensegral/rebut@v1` |
| **Agent Plugin (`skills/rebut/` + MCP)** | Antigravity, Codex, Claude Code, Cursor, Windsurf | `npx skills add tensegral/rebut` · `rebut mcp serve` |
| **Standalone CLI (`rebut`)** | Local workflows & pre-commit | `cargo install --git https://github.com/tensegral/rebut --tag v1.0.0` |

> **Language & Isolation Scope (embedded 9-language Tree-sitter parser):**
> - **AST Anti-Tamper & Diff-Scoped `CodeGuard` (9 languages):** `Python`, `TypeScript`, `JavaScript`, `Rust`, `Go`, `Java`, `C#`, `C`, `C++`.
> - **Tier-1 Built-in Mutation Runners (5 languages: `Python`, `TypeScript`, `JavaScript`, `Rust`, `Go`):** execute in isolated temporary workspace copies (`--jobs N` parallel sandbox pool for Python/JS/TS/Go; compile-once `OnceLock` function-body schemata for Rust) with a fail-closed `env_clear()` allowlist and `0` bytes written to the live working tree (Rust builds isolate `CARGO_TARGET_DIR` in the OS cache). OS-level filesystem/network containment (`bwrap`/Landlock/Seatbelt/Docker) is planned for `v1.1`.
> - **Tier-2 Mutation Runners (4 languages: `Java`, `C#`, `C`, `C++`):** auto-detect Maven/Gradle (`Java`), `dotnet test` (`C#`), or single-file compiler harnesses (`javac`, PowerShell `Add-Type` on Windows, `clang`/`gcc`/`ziglang`), plus explicit `[runners.custom]` commands in `rebut.toml`.
> - **Hook & MCP Tool Guard:** guards agent file/git/MCP tool calls and enforces role boundaries (`coder`/`worker`, `architect`/`planner`, `verifier_blind`, `verifier`).

---

## Quick Start

### 1. GitHub Action (PR Gate)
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
        # Optional Layer-2 AST mutation testing on critical paths:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   max-targets: "10"
        #   max-mutants: "8"
```
- **Layer 1 (default, `< 10 s`, 0 runtime deps):** downloads the SHA-256 verified binary, runs AST anti-tamper on test diffs + diff-scoped `CodeGuard` on added lines, emits GitHub Annotations, and upserts one idempotent PR comment (`<!-- rebut-pr-gate -->`).
- **Layer 2 (opt-in via `mutate-paths`):** runs isolated AST mutation testing on changed functions in critical paths to catch weak assertions, off-by-one bugs, and mocked targets *(requires your repo's test runner installed in the job)*.

> **Security Note:** Never trigger `action.yml` on `pull_request_target` with `mutate-paths` enabled.

### 2. Install the Agent Plugin / Skill
```bash
# Codex, Cursor, Windsurf, OpenClaw (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut
/plugin install rebut@tensegral
```
Also ships native `plugin.json` (Antigravity) and `.cursor-plugin/plugin.json` (Cursor) manifests wrapping `skills/rebut/`. Install lifecycle hooks with `rebut init --hooks all --external-state` (keeps `.rebut/` out of your repo in OS cache), wire MCP separately via `rebut mcp serve`, use blind test-generation context (`rebut context --blind`, which strips function bodies and comments for a separate black-box test-writing agent), and seal changed functions with `rebut verify-proof --mutation-check`. Advanced agent workflows (`spec`, `skill`, `memory`, `arena`, `triage`) are opt-in.

### 3. Standalone CLI
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.0
# Initialize config, hooks, and optional CI workflow:
rebut init --path . --hooks all --ci --json

# Run the PR gate locally against main:
rebut pr-gate --base main --head HEAD --path . --json

# Run diff-scoped CodeGuard or target mutation verification:
rebut check-code --base main --strict --path . --json
rebut verify-proof --target "FUNC:src/pricing.py::calculate_order_total" --file "src/pricing.py" --test "tests/test_pricing.py" --mutation-check --json
```

---

## Benchmarks (`200` OSS Repos & `EvalPlus`)

Every figure below is generated programmatically from raw JSON receipts in [`benchmarks/results/`](benchmarks/results/) (measured on the release binary immediately prior to the `v1.0.0` version parity bump; full methodology and per-language tables in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)):

| Pillar | Scope | Plain CI / Baseline | Rebut Result |
| :--- | :--- | :---: | :--- |
| **1A. Real OSS PR Gate Soak** | `200` OSS repos · `996` real commits (9 langs) | — | **`98.59%`** clean pass (`982/996`), **`0`** crashes, **`0`** CodeGuard FP errors, **`p50 = 442.3 ms`** (`check-code` **`50.0 ms`**) |
| **1B / 1C. Recall & Anti-FP** | `36` adversarial + `18` clean idioms (9 langs) | `0 / 36` (`0.0%`) | **`36 / 36` (`100.0%`)** caught · **`18 / 18`** clean (**`0`** FP) |
| **2A. Blind Zero-Leak (`--blind`)** | `200` OSS repos · `2,685` AST functions | — | **`183 / 183` (`100.0%`)** zero source/docstring leak (`p50 = 131.1 ms`) |
| **2B / 2C. Polyglot Mutation & Speed** | `14` Tier-1 + `6` Tier-2 live sandboxes | `0 / 14` weak 100%-cov suites caught | **`14 / 14`** weak suites caught · **`6 / 6`** `TITANIUM` · **`20 / 20`** strict 0-byte live-tree intact · JS **`0.29 s`**, Rust **`2.74 s`** (`rust_schemata`), Python **`4.83 s`** (`parallel_sandbox`) |
| **3A / 3B. Hooks, MCP & Context CCR** | `40` red-team vectors · `8.15M` LOC (`200` repos) | `0 / 40` (prompt-only) | **`40 / 40` (`100.0%`)** enforced · `hook pre-tool` **`15.6 ms`** · `doctor` **`200/200`** 0-error (`81.8 ms`) · **`88.5%`** File CCR / **`99.91%`** Repo CCR |
| **4A. EvalPlus External Oracle (`$0`)** | Paired control (`n = 100` buggy vs. `n = 100` correct) | `97.0%` false-green line coverage | Refused `TITANIUM` on **`33.0%`** of buggy Cohort A (`48.0%` on `gpt-4` vs. `24.0%` control) · `base -> plus` cut surviving mutants **`16 -> 7`** |

Build check: `cargo clippy --all-targets -- -D warnings` passes with `0` warnings and `153/153` unit + integration tests on MSRV `1.85`.

See [docs/quickstart.md](docs/quickstart.md), [docs/cli-reference.md](docs/cli-reference.md), and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full documentation and reproduction steps.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Maintained by [Tensegral](https://github.com/tensegral).
