# Quickstart Guide (`rebut` v1.0.1)

Choose the adoption tier that fits your workflow:
1. **Tier 1 (CI PR Gate):** Add the GitHub Action (`< 10 s` static anti-tamper + 4-stage co-deletion + hunk `CodeGuard`, 0 runtime deps).
2. **Tier 2 (Zero-Config Local Verification):** Install `rebut` locally and run `rebut verify` (0 flags required).
3. **Tier 3 (Agent Skill, Blind Maker–Checker & Focused MCP):** Install `skills/rebut/`, wire `rebut mcp serve` (`2` default tools or `--full` for `4`), and run `rebut blind` for independent zero-leak test authoring.

---

## Option A: GitHub Action (Recommended for Teams)
Add `.github/workflows/rebut-gate.yml` (or scaffold the baseline workflow via `rebut init --ci --hooks none`, which also writes default `rebut.toml` and `.rebut/.gitignore`; `pull_request_review` + `auto-waive-from-reviews` below is an opt-in governance upgrade):
```yaml
name: Rebut PR Gate

on:
  pull_request:
  pull_request_review:
    types: [submitted, dismissed]
  push:
    branches: [ main, master ]

concurrency:
  group: rebut-pr-gate-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions:
  contents: read
  pull-requests: write

jobs:
  rebut-gate:
    if: github.event_name != 'pull_request_review' || (github.event.pull_request.state == 'open' && github.event.review.state != 'commented')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request && format('refs/pull/{0}/head', github.event.pull_request.number) || '' }}
          fetch-depth: 0
      - uses: tensegral/rebut@v1
        # Optional Layer-2 AST mutation testing & Automated Maker-Checker Review Waivers:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   max-targets: "10"
        #   max-mutants: "8"
        #   strict: "false"
        #   auto-waive-from-reviews: "true"   # opt-in (requires Python 3.9+): accepts /rebut-waive inside fresh, unedited APPROVED reviews on exact PR head SHA
        #   waiver-approvers: "alice,bob"     # required for Organization repos (personal repos default to OWNER only)
```
Downloads the prebuilt binary (SHA-256 verified against release `SHA256SUMS.txt`) and runs Layer-1 AST anti-tamper, 4-stage co-deletion, runner-config tamper detection, and diff-scoped `CodeGuard` checks with `0` runtime dependencies. Add `mutate-paths: "src/auth/**"` for opt-in Layer-2 Pure-Core AST mutation testing *(requires your project's test runner in the job)*.

`action.yml` fails closed (`exit 2`) if `mutate-paths`, `trust-repo-config`, `waiver-file`, `pr-author`, `auto-waive-from-reviews`, or `waiver-approvers` is configured under privileged triggers (`pull_request_target`, `workflow_run`, `issue_comment`), OR if `receipt-out` (or ambient `REBUT_SIGNING_KEY`) and `mutate-paths` are combined on untrusted PR runs.

> **Automated GitHub Maker–Checker Waivers (`auto-waive-from-reviews: "true"`):** Requires Python `3.9+` on the runner. A distinct authorized reviewer (**repo `OWNER` on personal repos**, or an explicit login listed in **`waiver-approvers` — required for Organization repos**, never read-only org `MEMBER`s or `triage` collaborators) can submit a **fresh, unedited Approve** review on the exact current commit containing `/rebut-waive <RULE> path=<PATH> reason="<reason >= 12 chars>"` (Rebut's PR comment prints a ready-to-copy collapsible hint strictly for waivable errors). Edited reviews (`lastEditedAt != null`) are rejected fail-closed via GitHub GraphQL to prevent collaborator review-body forgery, any authorized reviewer's active `CHANGES_REQUESTED` vetoes waivers, and waivers expire 24h after `submittedAt` (non-rolling). Reviewers who also authored/committed commits on the PR branch cannot waive their own PR (`WAIVER_SELF_APPROVAL_BLOCKED`). Alternatively, supply a pre-generated external `waiver-file` artifact or unmodified merge-base waiver file.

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
Download a prebuilt release binary (SHA-256 verified against `SHA256SUMS.txt`) from [GitHub Releases (`v1.0.1`)](https://github.com/tensegral/rebut/releases/tag/v1.0.1) (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`) and place it on your `PATH`, or build from source (requires Rust `1.88+`):
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.0.1
# Or from a local clone:
cargo build --release --locked
./target/release/rebut --version
```

### Step 1: Run Zero-Config Verification (`rebut verify`)
```bash
# Default: diff live working tree vs HEAD (anti-tamper + hunk CodeGuard + Pure-Core hunk AST mutation + witness + 2-hop impact)
rebut verify

# Diff working tree vs a branch, run ~300ms Layer-1 only, or enforce strict 100%-kill mode:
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
rebut audit-rlvr --path . --test tests/test_task.py --target-file src/task.py --gold-patch /verifier/gold.diff --format harbor --out reward.json
```
For drop-in **Harbor** (`Dockerfile` + `verifier/test.sh`), **Modal** (`modal>=1.0`), and **Daytona** (`daytona>=0.20`) templates — plus a 10-second zero-cloud-key smoke test — see [`examples/rlvr_starter/`](../examples/rlvr_starter/README.md).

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
