# Quickstart Guide (`rebut` v1.0.0-rc.2)

## Option A: Day-1 Zero-Config GitHub Action (Recommended for Teams)
Drop `.github/workflows/rebut-gate.yml` into any repository (or generate it via `rebut init --ci`):
```yaml
name: Rebut PR Gate
on:
  pull_request:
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
```
Downloads the SHA-256 verified prebuilt binary in `<3s` and runs hunk-scoped anti-tamper + zero-FP `CodeGuard` with zero runtime dependencies (add `mutate-paths: "src/auth/**"` for opt-in Layer-2 AST mutation testing).

---

## Option B: Install as an Agent Skill via `npx`
```bash
npx skills add tensegral/rebut
# Or globally:
npx skills add tensegral/rebut -g
```
On first invocation, the skill wrapper downloads the SHA-256 verified prebuilt `rebut` release binary for your OS/CPU (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`) or falls back to `cargo` if offline.

---

## Option C: Build or Install the Standalone CLI
- **Rust Toolchain** (`cargo` / `rustc` 1.85+)

```bash
cargo install --git https://github.com/tensegral/rebut
# Or from a local clone:
cargo build --release
./target/release/rebut --version
```

---

## Step 1: Initialize Project Config, Graphs & Lifecycle Hooks
```bash
rebut init --path . --hooks all [--ci] --json
```
By default `rebut.toml` uses **`[gate].mode = "gradual"`** (low-friction capture: injects Blueprints non-blockingly and auto-drafts `[LEGACY_UNVERIFIED]` specs on ordinary edits while keeping strict PreToolUse gates on `high_risk_paths` and blocking `REGRESSION_TEST_DROPPED`). Set `mode = "strict"` to require 8-field specs before editing any non-trivial file.

You can also customize per-language runners under `[runners.custom]` and sandbox execution (`sandbox = true` default) inside `rebut.toml`.

---

## Step 2: Install Agent Skill Wrappers (Optional Standalone Setup)
Copy the `rebut` skill into your coding agent directories (`.claude/skills/rebut`, `.agents/skills/rebut`, `.windsurf/skills/rebut`, `.openclaw/skills/rebut`):
```bash
python skills/rebut/scripts/install_skill.py --target all
```

---

## Step 3: Run the Verification Workflow

### 1. Inspect Blueprint & Route Function-Level Skills
```bash
rebut blueprint --file "src/pricing.py" --symbol "FUNC:calculate_order_total" --path . --json
rebut skill show "<chosen_skill_id>" --path . --json
```

### 2. Static Guard & Two-Phase Blind Spec Context
```bash
rebut check-code --files "src/pricing.py" --path . --json
rebut context --target "FUNC:calculate_order_total" --file "src/pricing.py" --blind --path . --json
rebut context --target "FUNC:calculate_order_total" --file "src/pricing.py" --path . --json
```

### 3. Run Tests & Isolated AST Mutation Verification
```bash
rebut verify-proof \
  --target "FUNC:calculate_order_total" \
  --test "tests/test_pricing.py" \
  --file "src/pricing.py" \
  --mutation-check \
  --json
```
If `proof_grade` is `"SILVER"`, inspect `mutation_proof.details` for surviving mutants and add assertions until `proof_grade` reaches `"TITANIUM"` (`0` surviving mutants), sealing `.snapshots/` and `docs/specs/test_graph.json`.

### 4. Audit Drift & Evolve Learned Pitfalls
```bash
rebut doctor audit [--fix] --path . --json
rebut sleep --force --evolve-skills --path . --json
```
