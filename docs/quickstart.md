# Quickstart Guide (`rebut` v1.0.0)

Choose the adoption tier that fits your workflow:
1. **Tier 1 (CI PR Gate):** Add the GitHub Action (`< 10 s` static anti-tamper + 4-stage co-deletion + hunk `CodeGuard`, 0 runtime deps).
2. **Tier 2 (Zero-Config Local Verification):** Install `rebut` locally and run `rebut verify` (0 flags required).
3. **Tier 3 (Agent Skill, Blind Maker–Checker & Focused MCP):** Install `skills/rebut/`, wire `rebut mcp serve` (`2` default tools or `--full` for `4`), and run `rebut blind` for independent zero-leak test authoring.

---

## Option A: GitHub Action (Recommended for Teams)
Add `.github/workflows/rebut-gate.yml` (or scaffold it via `rebut init --ci --hooks none`, which also writes default `rebut.toml` and `.rebut/.gitignore`):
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
        #   strict: "false"
        #   waiver-file: "${{ runner.temp }}/waiver.json" # optional external CI Maker–Checker waiver artifact (auto-populates pr-author on pull_request)
```
Downloads the prebuilt binary (SHA-256 verified against release `SHA256SUMS.txt`) and runs Layer-1 AST anti-tamper, 4-stage co-deletion, runner-config tamper detection, and diff-scoped `CodeGuard` checks with `0` runtime dependencies. Add `mutate-paths: "src/auth/**"` for opt-in Layer-2 Pure-Core AST mutation testing *(requires your project's test runner in the job)*.

`action.yml` fails closed (`exit 2`) if `mutate-paths`, `trust-repo-config`, `waiver-file`, or `pr-author` is configured under privileged triggers (`pull_request_target`, `workflow_run`, `issue_comment`), OR if `receipt-out` and `mutate-paths` are combined on untrusted PR runs.

> **Supplying Maker–Checker Waivers in CI:** Because PRs can never modify repo-internal waiver files (`WAIVER_FILE_MODIFIED_IN_PR`), supply `waiver-file` either as (a) an **external CI artifact outside the repo** (e.g. `${{ runner.temp }}/waiver.json` generated from a distinct reviewer approval step) or (b) a **pre-merged repo waiver file** already committed unmodified on `base`.

> **Signed Ed25519 DSSE Receipts in CI:** Emit signed receipts (`receipt-out: "rebut-receipt.dsse.json"` with `env: REBUT_SIGNING_KEY: ${{ secrets.REBUT_SIGNING_KEY }}`) on trusted **`push` / `merge_group`** workflows (or Layer-1 static-only gates with no PR test execution) — never alongside `mutate-paths` on untrusted `pull_request` runs.

---

## Option B: Install as an Agent Skill via `npx`
```bash
npx skills add tensegral/rebut
# Or globally:
npx skills add tensegral/rebut -g
```
Installs `skills/rebut/SKILL.md` (which invokes bare `rebut verify` and `rebut blind` directly on `PATH` for zero wrapper overhead) plus optional auto-bootstrap/`--schema` plumbing shims in `skills/rebut/scripts/`. Install the standalone CLI via **Option C** below.

---

## Option C: Standalone CLI (`rebut` on `PATH`)
Download a prebuilt release binary (SHA-256 verified against `SHA256SUMS.txt`) from [GitHub Releases (`v1.0.0`)](https://github.com/tensegral/rebut/releases/tag/v1.0.0) (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`) and place it on your `PATH`, or build from source (requires Rust `1.88+`):
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.0
# Or from a local clone:
cargo build --release --locked
./target/release/rebut --version
```

### Step 1: Run Zero-Config Verification (`rebut verify`)
```bash
# Default: diff live working tree vs HEAD (anti-tamper + hunk CodeGuard + Pure-Core hunk AST mutation + witness + 2-hop impact)
rebut verify

# Diff working tree vs a branch, run <50ms Layer-1 only, or enforce strict 100%-kill mode:
rebut verify --base main
rebut verify --fast
rebut verify --strict
rebut verify --json

# 5-channel zero-leak blind context for an independent test-writing agent:
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json
```

### Step 2: Signed Ed25519 DSSE Receipts & Maker–Checker Waivers
```bash
# Generate Ed25519 keypair (always keep private keys OUTSIDE the repo):
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem

# Emit signed receipt (optionally with an external Maker–Checker waiver file approved by someone != pr-author):
rebut verify \
  --waiver-file /ci/approved-waivers.json \
  --pr-author alice \
  --receipt-out /tmp/receipt.dsse.json \
  --signing-key-file ~/.config/rebut/rebut.key.pem

# Verify offline (Always-On Step 4 checks embedded waiver integrity; add --forbid-waivers for zero-waiver release gates):
rebut verify-receipt /tmp/receipt.dsse.json \
  --pubkey-file ~/.config/rebut/rebut.pub.pem \
  --expect-verdict pass \
  --require-mutation \
  --forbid-waivers
```

### Step 3: Certify an RLVR Environment (`rebut audit-rlvr`)
```bash
rebut audit-rlvr --path . --test tests/test_task.py --target-file src/task.py --gold-patch gold.diff --format harbor --out reward.json
```

### Step 4: Optional Repo Setup (`rebut init`) & Non-Core-4 Languages
```bash
# Non-invasive config & external cache state (no IDE/Git hook writes):
rebut init --path . --external-state --hooks none --ci --json

# Opt into Claude Code, Cursor, and Git pre-commit hooks when ready:
rebut init --path . --external-state --hooks all --json
```
- **Non-Core-4 Languages (Java, C#, C/C++, Zig, Kotlin, custom build systems):** Configure an **Open JSON Runner Protocol v1** adapter under `[runners.protocol.<name>]` in `rebut.toml` — see [`docs/runner-protocol.md`](runner-protocol.md) and [`examples/protocol_adapter_python.py`](../examples/protocol_adapter_python.py).
- **MCP Integration:** Run `rebut mcp serve --path .` (advertises `2` default tools: `rebut_verify`, `rebut_blind`; pass `--full` for `4` tools: `+ rebut_verify_proof`, `rebut_audit_report`, and `--role <role>` to lock session role).

### Plumbing & Targeted Mutation Verification (`pr-gate`, `verify-proof`)
```bash
# CI PR gate between explicit git refs:
rebut pr-gate --base main --head HEAD --path . --json

# Explicit single-target mutation verification (`FUNC:<rel_file>::<symbol>` or `FILE:<rel_file>`):
rebut verify-proof \
  --target "FUNC:src/pricing.py::calc_price" \
  --test "tests/test_pricing.py" \
  --file "src/pricing.py" \
  --mutation-check \
  --json
```
**Proof grades returned by `verify-proof --mutation-check`:**
- **`TITANIUM`**: `100%` of viable mutants killed with `0` infrastructure timeouts (seals `docs/specs/test_graph.json`).
- **`SILVER`**: Partial kills (`>= 80%` qualifies; `< 80%` records `test_graph.json` but returns `consolidated_verdict.verdict = "REJECT"` and blocks at `Stop`). Also assigned if timeouts occurred with `0` surviving mutants.
- **`BRONZE`**: `0` mutants killed (with `0` timeouts) or `--mutation-check` omitted on a mutatable function.
- **`NO_MUTANTS`**: `0` mutatable AST operators exist in the function (qualifies only on non-`HIGH` risk paths with real assertions).

*(By default `docs/specs/test_graph.json` lives under `docs/specs/` so teams can version-control it. Set `REBUT_STATE_DIR=/tmp/rebut-state` to relocate both `.rebut/` and `docs/specs/` outside the repository.)*
