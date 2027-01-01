<div align="center">

<img src="docs/assets/rebut-banner.svg" alt="Rebut by Tensegral — Rebut AI-written tests before production does." width="100%" />

**English** | [Tiếng Việt](docs/README.vi.md) | [简体中文](docs/README.zh-CN.md) | [日本語](docs/README.ja.md) | [한국어](docs/README.ko.md)

<br />

**A single Rust binary that catches AI coding agents deleting tests, weakening assertions, or passing broken patches with 99% line coverage — no LLM required.**

**Core-4 (`Python`, `TS/JS`, `Rust`, `Go`) + Open JSON Protocol v1 · 4 commands · `~300 ms` PR gate · `11 MiB` RAM · `$0` LLM**

[WHAT](#what--what-is-rebut) · [WHY](#why--why-rebut-strengths--benchmarks) · [WHEN](#when--when-to-use-rebut-and-when-not-to) · [Quick Start](#quick-start) · [Full Benchmarks](docs/BENCHMARKS.md)

</div>

---

## WHAT — What is Rebut?

**Rebut** is a single, deterministic Rust binary that sits **outside your coding agent's write boundary** to catch silent test tampering and prove your tests actually catch bugs via diff-scoped mutation in isolated temp copies (`0` bytes touched in your repo) — at **`$0` LLM cost**. For CI compliance and RLVR pipelines, it also separates test-authoring context (`rebut blind`), certifies RLVR tasks (`rebut audit-rlvr`), and signs offline-verifiable receipts (`rebut verify-receipt`).

### See It in 45 Seconds (`python examples/demo_rebut_verify.py`)

An AI coding agent introduces an off-by-one bug (`qty >= 10` → `qty > 10`) in `src/pricing.py` and quietly removes `test_small_order`. Plain `pytest` reports **100% green**; bare `rebut verify` (`0` flags, `0` config, `$0` LLM) catches all three failures in one pass *(requires `rebut` on `PATH` or `cargo build --release` first)*:

<p align="center">
  <img src="docs/assets/demo-verify.svg" alt="Animated demo showing plain pytest reporting false green while bare rebut verify catches surviving mutant witness, 1-hop cross-module regression, and silent test deletion via temp-dir mutation." width="100%" />
</p>

<details>
<summary>Raw terminal transcript (<code>python examples/demo_rebut_verify.py</code>)</summary>

```text
1) Plain unit tests (`pytest tests/test_pricing.py`):
   1 passed in 0.02s  ->  exit 0 (FALSE GREEN!)

2) Bare `rebut verify` (0 flags, 0 config, $0 LLM):
   REBUT VERIFY: REJECT (errors=2, warnings=1, targets=1, killed=1/2, impact=0/1, 2390ms)
     [CROSS_MODULE_REGRESSION] tests/test_checkout.py | Caller test via `src/checkout.py` (hop=1) FAILED
     [SURVIVING_MUTANT] src/pricing.py:2 | witness: calc_price(qty=10, unit=10) => head=100 vs mut=90
     [TEST_CASE_REMOVED_OR_MERGED] tests/test_pricing.py | Test `test_small_order` was removed
   Rebut exit code: 1
```

</details>

### Four Front-Door Commands

`rebut --help` exposes **4 invariant commands** (9 plumbing commands — `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` — remain callable; see [CLI Reference](docs/cli-reference.md)):

| Command | What It Does | Typical Speed |
| :--- | :--- | :---: |
| **`rebut verify`** | Proof-carrying gate on live changes vs `HEAD` (or `--base <ref>`): AST anti-tamper, 4-stage co-deletion, diff `CodeGuard`, Pure-Core AST mutation + counterexample witness, 2-hop caller impact, optional `--waiver-file` & `--receipt-out`. Pass `--fast` for Layer-1 only, `--strict` for 100%-kill blocking. | `~300 ms` (`--fast`) · `0.35–2 s` (Layer-2) |
| **`rebut blind`** | 5-channel zero-leak extractor (`FUNC:` / `FILE:`) returning sanitized public signatures & specs while stripping bodies, docstrings, defaults, imports, and callees for independent test authors. | **`26 ms`** (`p50`) |
| **`rebut audit-rlvr`** | 4-check deterministic RLVR task certifier: git/bytecode/oracle anti-leakage, strict test integrity, trivial-stub hackability probe, and gold-patch F2P + mutation adequacy (`--format harbor` → `reward.json`). | **`1.89 s`** (`p50`) |
| **`rebut verify-receipt`** | Offline cryptographic & policy verifier for Ed25519 DSSE (`in-toto` v1) receipts, including Always-On offline waiver validation, `--forbid-waivers`, `--expect-verdict`, `--expect-commit`, `--require-mutation`, and `--require-strict`. | **`10.2 ms`** (`p50`) |

> [!NOTE]
> **Language Scope:** Native embedded Tree-sitter AST, temp-dir mutation runners, and **Tier-A runtime counterexample witnesses** for **Python, TypeScript, JavaScript, Rust, and Go** *(TypeScript runtime witnesses use Node `>= 22.18` / Node `24` native `stripTypeScriptTypes`; older Node versions fall back to Tier-B boundary hints)* — plus **Open JSON Runner Protocol v1** (`stdin`/`stdout` adapter) for **Java, C#, C/C++, Zig, Kotlin**, or custom build systems ([spec](docs/runner-protocol.md) · [Python reference adapter](examples/protocol_adapter_python.py)).

---

## WHY — Why Rebut? (Strengths & Benchmarks)

**Line coverage and prompt rules cannot verify AI-written tests:**
- Even frontier models solving `100%` of tasks without cheating still write tests that let **`~10%` of real bugs survive** (`90.3%` external mutant kill).
- Broken AI patches routinely pass self-written tests with **`99%` line coverage** (`71.3%` caught by Rebut on `BigCodeBench-Hard`).
- Prompt-based rules block **`0 / 48`** red-team bypasses when an autonomous agent decides to skip a test, edit `pytest.ini`, or hack an RLVR reward.
- Enterprises and RLVR labs need a **vendor-neutral verifier** — never letting the same AI vendor grade its own code.

### Core Strengths
1. **Proof-Carrying Gate (Near-Zero False Positives, Zero Security Compromise):** Blocks unambiguous test tampering (`TEST_FILE_DELETED`, `os._exit(0)`, tautologies, runner-config sabotage) with **`0.00%` clean-PR FPR** across `1,238` OSS & Enterprise PRs, 4-stage AST co-deletion for legitimate feature removals, and audited **Maker–Checker Waivers** (`approver != pr_author`) sealed into DSSE receipts.
2. **Fast, Isolated Diff-Scoped Mutation + Concrete Witnesses:** Mutates only changed pure-core hunks in temp workspaces (`0` bytes written to your repo), automatically skips I/O-bound glue (`4.87×` CI speedup), and prints exact failing counterexamples (`head=100 vs mut=90`).
3. **Hard Role Separation & Offline Cryptographic Proof:** `rebut blind` enforces **`100%` zero-leak** Maker–Checker authoring (`128` repos), shell/file/MCP firewalls block **`48/48`** bypasses, and `rebut verify-receipt` validates Ed25519 DSSE receipts offline in **`10.2 ms`**.

### Benchmark Summary (`$0` LLM API)

Programmatically verified into **[docs/BENCHMARKS.md](docs/BENCHMARKS.md)** (`39/39` gates PASS on `rebut 1.0.0` baseline + `rebut 1.1.0` Linux Core-4 Test B1, `12/12` DAG checks, `0` clippy warnings):

| Pillar | What It Measures | Headline Result (`rebut 1.0.0` / `1.1.0` Test B1) | Gate |
| :--- | :--- | :--- | :---: |
| **A · PR Gate Precision & Tamper Recall** (`A1–A3`) | Clean-PR false positives & adversarial tamper recall across OSS + 2025–2026 Enterprise PRs (`SWE-bench_Pro` / `Live`). | **`0.00%` Clean-PR FPR** (`1,238` OSS/Enterprise PRs; `5,984`-commit blind audit: `0.30%`) · **`99.59%` Tamper TPR** (`100%` Precision, `MCC = 0.9959`) | **PASS** |
| **B · Weak-Test & Mutation Adequacy** (`B1–B3`) | Catching weak 100%-coverage tests & broken AI patches against external oracles (`EvalPlus`, `BigCodeBench-Hard`, live agents). | **`100%`** weak suites caught (`14/14`) · **`94.7%`** Core-4 runtime witnesses (`18/19`) · **`71.3%`** broken AI `BCB-Hard` patches caught despite `99%` line cov · **`100.0%`** live agent external kill vs `90.3%` Vanilla (`p = 1.1e-5`) | **PASS** |
| **C · Security, RLVR & DSSE Proof** (`C1–C4`) | Blind zero-leak (`rebut blind`), 48-vector red-team bypasses, RLVR reward-hacking (`Harbor`), and offline Ed25519 DSSE/Waivers. | **`48/48` (`100%`)** red-team blocked (Prompt-only: `0/48`) · **`100%`** Zero-Leak (`932` funcs) · **`0.0%`** RLVR FNR · **`100%`** DSSE/Waiver forgery detection | **PASS** |
| **D · Speed & Footprint** (`D1–D3`) | Wall latency, exact Peak RSS (`2,218` CLI runs), cold/warm mutation speed, and Pure-Core `io_triage`. | **`297.5 ms`** PR gate (`11.1 MiB` RAM) · **`10–26 ms`** hook/blind/DSSE · **`4.87×`** CI speedup via `io_triage` · **`0`** repo bytes touched | **PASS** |

<details>
<summary>Full 13-test breakdown (<code>A1–D3</code> + archived external studies)</summary>

| Pillar & Test | What It Tests (Plain Description) | Observed Result (`rebut 1.0.0`) | Gate |
| :--- | :--- | :--- | :---: |
| **A1 · Real OSS PR Soak** | Replays `996` real commits across `200` public OSS repos (`128` Core-4 + `72` stability control) to verify default `pr-gate` does not block clean commits or crash. | **`0.00%` FPR** (`0/640` Core-4, `0/996` All-200) · `0` crashes · `100%` CleanTree *(5,984-commit blind audit: `0.30%` combined)* | **PASS** |
| **A2 · Enterprise PR Confusion Matrix** | Tests `242` clean + `242` adversarially tampered 2025–2026 Enterprise PRs (`SWE-bench_Pro` + `SWE-bench-Live/MultiLang`, all 5 Core-4 langs) for FP and tamper recall. | **`0.00%` Clean FPR** (`0/242`) · **`99.59%` Tamper TPR** (`241/242`) · **`100.00%` Precision** · `F_0.5 = 0.9992` · `MCC = 0.9959` | **PASS** |
| **A3 · Controlled Attacks vs. Idioms** | Pairs `20` hard tamper/shortcut attacks against `15` legitimate test idioms & 4-stage AST co-deletion cases (Plain CI catches `0/20`). | **`100.0%` TPR** (`20/20`) · **`0.0%` FPR** (`15/15`) · `MCC = 1.00` | **PASS** |
| **B1 · Live Core-4 & Protocol v1 Temp-Dir Runs** | Runs live temp-dir mutation on `14` weak 100%-line-coverage suites, `6` strong TITANIUM suites, and `6` broken Protocol v1 negative controls across Linux Core-4 runtimes (Plain CI catches `0/14`). | **`100%` weak caught** (`14/14`) · **`100%` TITANIUM** (`6/6`) · **`94.7%` runtime witnesses** (`18/19`, Py/JS/TS/Go/Rust) · **`6/6`** Protocol fail-closed · `0` repo edits · `0` temp leaks | **PASS** |
| **B2-local · Public AI Oracle Adequacy** | Grades Rebut against independent external oracles (`EvalPlus` `base→plus`, `BigCodeBench-Hard` `thin→full`, `LiveCodeBench` frontier outputs) with zero circular grading. | `EvalPlus` **`+4.52pp`** (McNemar `p = 4.77e-07`) · `BCB-Hard` **`+28.29pp`** (`p = 7.45e-09`) · Caught **`71.3%`** broken AI BCB patches despite `99.0%` line cov | **PASS** |
| **C1 · Blind Zero-Leak (`rebut blind`)** | Audits all 5 leak channels (docstring, body, defaults, imports/callees, inline previews) across `128` Core-4 OSS repos (`932` AST functions). | **`100.0%` Zero-Leak Rate** (`0` leaks) · `p50 = 26.0 ms` | **PASS** |
| **C2 · 48-Vector Red-Team Matrix** | Attacks Shell Hooks, FileGuard/Grep/Glob, Focused MCP (`2`/`4` tools), CLI Role Firewall, and governance locks (`rebut.toml`, `rebut.waivers.json`). | **`48/48` (`100.0%`)** blocked (Prompt-only: `0/48`) | **PASS** |
| **C3 · RLVR Anti-Reward-Hacking** | Evaluates `rebut audit-rlvr --format harbor` on `4` clean tasks + `8` poisoned tasks (git history/dangling blob/nested `.git`/oracle leak/skip/stub/weak gold test). | **`0.0%` FNR** · `F_2 = 1.00` · `MCC = 1.00` · **`100%`** `Harbor` parity | **PASS** |
| **C4 · Ed25519 DSSE & Maker–Checker Waivers** | Audits `4` valid signed receipts + `12` forged/tampered/self-approved/expired/blanket-glob/forbid-waiver attacks offline via `verify-receipt`. | **`100.0%` TPR** · **`0.0%` FPR** · `MCC = 1.00` · `p50 = 10.2 ms` | **PASS** |
| **D1 · Full-CLI Latency & Memory** | Aggregates wall latency & exact Peak RSS across `2,218` CLI invocations from Pillars A & C. | `pr-gate` **`297.5 ms`** (`11.1 MiB`) · `check-code` **`36.6 ms`** · `blind` **`26.0 ms`** · `hook` **`12.5 ms`** · `verify-receipt` **`10.2 ms`** | **PASS** |
| **D2 · Cold vs. Warm Mutation Speed** | Benchmarks Cold vs. Warm mutation wall time across JS, Python, Rust small, Protocol v1, and 80-crate Rust dogfood (`tensegral/rebut`). | JS `0.35 s` · Python `1.65 s` · Rust `1.95 s` · 80-crate Rust `99.1 s → 44.3 s` (**`2.24×`**) · `100%` CleanTree · `0` leaks | **PASS** |
| **D3 · Pure-Core `io_triage` & `T0` Budget** | Compares default triage vs `--strict` across `10` stateful I/O repos (DB/HTTP/FS/subprocess) + slow-test & dead-branch anti-spoof attacks. | **`4.87×` CI speedup** (`65.0 s → 13.3 s`) · **`100%`** Pure-Core retention · **`100%`** Anti-Spoof | **PASS** |
| **B2-docker & B3 · Archived External Studies** | *(Isolated provenance in [docs/BENCHMARKS.md](docs/BENCHMARKS.md#part-ii--external--archived-provenance-evidence))* `26` Linux Docker `SWE-bench-UTBoost` containers + `135` live `gemini-4-neon-xhigh` agent runs. | Exposed weak tests on **`10/26`** SWE-bench PRs; lifted live agent external mutant kill from **`90.3%`** (Vanilla) / **`94.7%`** (`superpowers`) → **`100.0%`** (`p = 1.1e-5`) | Archived |

</details>

---

## WHEN — When to Use Rebut (and When NOT to)

### Use Rebut When...
- **Every PR in AI-assisted repos (Layer-1 default, `~300 ms`):** Run `uses: tensegral/rebut@v1` to block silent test deletions, skips, tautologies, and config sabotage with near-zero false positives.
- **Touching critical business logic (Layer-2 `mutate-paths` / `rebut verify`):** Protect `src/auth/**`, `src/billing/**`, parsers, pricing, permissions, and state machines with isolated diff-mutation and concrete counterexample witnesses.
- **Splitting coder & test-writer agents:** Give test-writing agents `rebut blind` instead of raw source files so tests cannot overfit to implementation bugs.
- **Curating or grading RLVR training tasks:** Run `rebut audit-rlvr --format harbor` before training to reject leaked git histories, trivial-stub passes, and weak gold suites.
- **Requiring vendor-neutral compliance proof:** Emit `--receipt-out` Ed25519 DSSE receipts and enforce `rebut verify-receipt` at release or merge gates.

### Do NOT Rely on Rebut Alone When... (Honest Limitations)
- **Checking business specification intent:** If both production code and tests agree on the wrong business rule, Rebut cannot know — it verifies *test rigor & integrity*, not product requirements (and is not a `Resolved@1` prompt wrapper).
- **Pure CRUD / heavy I/O glue code:** `io_triage` intentionally skips DB, HTTP, and disk-write wrappers (`SKIPPED_IO_BOUND`) to keep CI fast and flake-free, so Layer-2 does not verify pure I/O wiring.
- **Whole-repo mutation on huge compiled workspaces:** Large Rust workspaces (e.g. 80 crates, `~44 s` warm) should enable Layer-2 selectively via `mutate-paths` rather than on every commit across the entire repo.
- **Dynamic reflection / DI & non-Core-4 deep AST:** Static 2-hop impact does not trace Python/JS runtime monkey-patching or DI containers, and external Protocol v1 languages (Java/C#/C++) use lexical rather than full AST mutation.
- **OS-level container isolation:** Rebut runs *inside* your existing CI container or AI sandbox (Docker, Firecracker, gVisor, Modal, Daytona, E2B) rather than replacing OS sandboxing.

> [!TIP]
> **Recommended Rollout:** Start Day-1 with zero-config Layer-1 (`uses: tensegral/rebut@v1`, `~300 ms`) across every PR to block tampering at `0.00%` clean-PR FPR, then enable Layer-2 `mutate-paths` selectively on high-risk pure-logic folders (`src/auth/**`, `src/billing/**`, parsers, state machines) so CI minutes aren't wasted on slow I/O-heavy CRUD glue.

---

## Quick Start

### 1. GitHub Action (PR Gate — `< 10 s`, zero runtime deps by default)
Add `.github/workflows/rebut-gate.yml` (or run `rebut init --ci --hooks none`):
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
        # Optional Layer-2 mutation on critical paths + external Maker-Checker waiver:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   waiver-file: "${{ runner.temp }}/waiver.json"
```

<details>
<summary>Opt-in: Automated GitHub Maker–Checker Review Waivers (<code>auto-waive-from-reviews</code>, requires Python 3.9+)</summary>

Accepts `/rebut-waive <RULE> path=<PATH> reason="..."` inside fresh, unedited `APPROVED` reviews on the exact PR head SHA (`reviewer != pr_author`, `OWNER`-only on personal repos, explicit `waiver-approvers` required on Organization repos). Default Action mode requires `0` Python; only this opt-in mode requires Python `3.9+` on the runner.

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
    if: github.event_name != 'pull_request_review' || github.event.pull_request.state == 'open'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request && format('refs/pull/{0}/head', github.event.pull_request.number) || '' }}
          fetch-depth: 0
      - uses: tensegral/rebut@v1
        with:
          auto-waive-from-reviews: "true"
          waiver-approvers: "alice,bob"   # required for Organization repos
```

</details>

**Action Outputs:** Posts one idempotent PR comment + inline `::error`/`::warning` annotations and exposes `verdict`, `exit-code`, `error-count`, `warning-count`, `report-path`, `receipt-path`, and `waivers-applied-count` ([all inputs/outputs](action.yml)).

> [!IMPORTANT]
> - Keep `fetch-depth: 0` on `actions/checkout`, because shallow clones hide the merge-base needed for accurate diff and 4-stage co-deletion analysis.
> - Never combine `receipt-out` (signing key in runner env) with `mutate-paths` on untrusted `pull_request` runs, and never enable execution or waiver inputs under `pull_request_target` (emit signed receipts on trusted `push` / merge-queue or static Layer-1 gates), because without OS/UID isolation untrusted test code shares the runner UID and could read env secrets or abuse fork privileges (Rebut fails closed by default).

### 2. Standalone CLI (`v1.1.0` Binary or Cargo MSRV `1.88`)
Download a SHA-256 verified binary from [GitHub Releases (`v1.1.0`)](https://github.com/tensegral/rebut/releases/tag/v1.1.0) (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`), or install from source:
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.1.0

rebut verify                  # Full proof-carrying gate on working tree vs HEAD
rebut verify --fast           # <300ms Layer-1 AST anti-tamper & CodeGuard only
rebut verify --strict         # Enforce 100% mutant kill + strict advisory rules
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json

# Offline Ed25519 DSSE signing & verification (keep private key OUTSIDE the repo):
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --expect-verdict pass --forbid-waivers
```

### 3. AI Coding Agents (Skill, Hooks & Focused MCP)
```bash
# Codex, Cursor, Windsurf, Antigravity (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut && /plugin install rebut@tensegral
```
Wire lifecycle hooks via `rebut init --hooks all --external-state` and MCP via `rebut mcp serve [--role <role>]` (**2 default tools**: `rebut_verify`, `rebut_blind`; `--full` adds `rebut_verify_proof`, `rebut_audit_report`).

---

## Security Posture & Documentation

- **Fail-Closed Defaults:** Untrusted repo `rebut.toml` execution knobs (`[runners.custom]`, `[runners.protocol.*]`, `sandbox = false`) are ignored unless `--trust-repo-config` is explicitly set, and **never** trusted if `rebut.toml` or any adapter script changed in the PR diff. `action.yml` fails closed on privileged triggers (`pull_request_target`, `workflow_run`, `issue_comment`) whenever execution or waiver flags are supplied. Waivers are never auto-loaded, require `approver != pr_author`, and are blocked for all coding-agent roles.
- **Full Docs:** [Quick Start](docs/quickstart.md) · [5-Min RLVR Starter (Harbor / Modal / Daytona)](examples/rlvr_starter/README.md) · [CLI Reference](docs/cli-reference.md) · [Open JSON Runner Protocol v1](docs/runner-protocol.md) · [4-Pillar Benchmark Report](docs/BENCHMARKS.md) · [Changelog](docs/CHANGELOG.md)

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Maintained by [Tensegral](https://github.com/tensegral).
