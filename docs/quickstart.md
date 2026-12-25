# Quickstart Guide (`rebut` v1.0.0)

Choose the adoption tier that fits your workflow:
1. **Tier 1 (CI PR Gate):** Add the GitHub Action (`< 10 s` static anti-tamper + diff-scoped `CodeGuard`, 0 runtime deps).
2. **Tier 2 (Standalone CLI & Mutation Gate):** Install `rebut` locally and run `pr-gate` / `verify-proof --mutation-check`.
3. **Tier 3 (Optional Agent Workflows):** Enable hooks, MCP (`rebut mcp serve`), specs, skill routing, or blind test-generation subagents.

---

## Option A: GitHub Action (Recommended for Teams)
Drop `.github/workflows/rebut-gate.yml` into any repository (or generate it via `rebut init --ci`):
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
Downloads the SHA-256 verified prebuilt binary and runs Layer-1 anti-tamper and diff-scoped `CodeGuard` checks with 0 runtime dependencies. Add `mutate-paths: "src/auth/**"` for opt-in Layer-2 AST mutation testing (requires your project's test runner in the job).

---

## Option B: Install as an Agent Skill via `npx`
```bash
npx skills add tensegral/rebut
# Or globally:
npx skills add tensegral/rebut -g
```
On first invocation, the thin Python wrapper in `skills/rebut/scripts/` downloads the SHA-256 verified prebuilt `rebut` release binary for your OS/CPU (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`) or falls back to `cargo` if offline. To also use `rebut` directly on your shell `PATH`, install via Option C below.

---

## Option C: Standalone CLI (`rebut` on `PATH`)
Requires Rust toolchain (`cargo` / `rustc` 1.85+):
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.0
# Or from a local clone:
cargo build --release --locked
./target/release/rebut --version
```

### Step 1: Initialize `rebut.toml` and Optional Hooks (Standalone CLI)
```bash
rebut init --path . --hooks all --ci --json
# Or keep `.rebut/` local cache outside the repo in OS cache:
rebut init --path . --external-state --hooks all --json
```
- Omit `--ci` to skip generating `.github/workflows/rebut-gate.yml`.
- `--hooks all` writes lifecycle hooks for Claude Code (`.claude/settings.json`), Cursor (`.cursor/hooks.json`), and Git (`.git/hooks/pre-commit`); use `--hooks none` to skip hook installation.
- By default, `rebut.toml` sets `[gate].mode = "gradual"` (strict checks on `high_risk_paths` and deleted tests; non-blocking on ordinary edits). Configure custom test runners under `[runners.custom]` and workspace isolation under `[runners]`.

### Step 2: Run the Local PR Gate & Mutation Verification
```bash
# Layer 1: AST anti-tamper + diff-scoped CodeGuard against main
rebut pr-gate --base main --head HEAD --path . --json

# Layer 2 (optional): run isolated AST mutation testing on a target function
# Target syntax: `FUNC:<rel_file>::<symbol>` (or `FILE:<rel_file>`)
rebut verify-proof \
  --target "FUNC:src/pricing.py::calculate_order_total" \
  --test "tests/test_pricing.py" \
  --file "src/pricing.py" \
  --mutation-check \
  --json
```
**Proof grades returned by `verify-proof --mutation-check`:**
- **`TITANIUM`**: `100%` of viable mutants killed with `0` infrastructure timeouts (seals `docs/specs/.snapshots/` and `docs/specs/test_graph.json`).
- **`SILVER`**: Partial kills (`>= 80%` qualifies and seals `.snapshots/`; `< 80%` still records `test_graph.json` but returns `consolidated_verdict.verdict = "REJECT"` and blocks at `Stop`). Also assigned if timeouts occurred with `0` surviving mutants.
- **`BRONZE`**: `0` mutants killed (with `0` timeouts) or `--mutation-check` omitted on a mutatable function.
- **`NO_MUTANTS`**: `0` mutatable AST operators exist in the function (qualifies only on non-`HIGH` risk paths with real assertions).

*(Note: By default `docs/specs/test_graph.json` and `.snapshots/` live under `docs/specs/` so teams can version-control them. Set `REBUT_STATE_DIR=/tmp/rebut-state` to relocate both `.rebut/` and `docs/specs/` outside the repository.)*

---

## Optional: Advanced Agent Workflows
Only needed if you opt into Rebut's function specs, function-level skill routing, blind test-generation subagents, or drift auditing (see [CLI Reference](docs/cli-reference.md) and [SKILL.md](../skills/rebut/SKILL.md)):
- **Manual skill install from a local `tensegral/rebut` clone:**
  ```bash
  python skills/rebut/scripts/install_skill.py --target all
  ```
  Installs into `~/.claude/skills/rebut` and `~/.openclaw/skills/rebut` (user home) plus `.agents/skills/rebut` and `.windsurf/skills/rebut` (current working directory).
- **Blind context for a separate test-writing subagent:** run `rebut context --target "FUNC:src/pricing.py::calculate_order_total" --file "src/pricing.py" --blind --path . --json` so the test writer sees only the sanitized signature and contract (never the implementation body or comments).
- **Audit graph drift and update failure memory (`$0` LLM cost):**
  ```bash
  rebut doctor audit --path . --json
  rebut sleep --force --evolve-skills --path . --json
  ```
