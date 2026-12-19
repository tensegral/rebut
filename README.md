# Rebut

**Rebut AI-written tests before production does.**

`rebut` is a single polyglot Rust binary from **Tensegral** that closes the verification loop for AI-assisted engineering: **anti-tamper test guardrails**, **sandboxed AST mutation testing**, **real failure memory**, and **function-level call-graph skill routing** — delivered cleanly as a **GitHub Action**, **Agent Plugin / Skill + MCP**, and **Standalone CLI**.

> **Status:** `v0.1.0` clean commercial baseline (pre-hardening). Hardening waves for incremental graph caching, AST-node off-by-one mutation, Tier-1 sandboxing, anti-tamper AST enforcement, and prebuilt CI PR gating are tracked for `v1.0.0`.

---

## Architecture: One Rust Binary, Three Clean Interfaces

| Interface | Target Audience | How You Use It |
| :--- | :--- | :--- |
| **GitHub Action (`action.yml`)** | Teams & CI/CD merge gates | `uses: tensegral/rebut@v1` |
| **Agent Plugin (`skills/rebut/` + MCP)** | Claude Code, Cursor, Antigravity, Codex, Windsurf | `npx skills add tensegral/rebut` · `rebut mcp serve` |
| **Standalone CLI (`rebut`)** | Local workflows & pre-commit | `cargo install rebut` |

---

## Polyglot Language Support

Built on a native 9-language `tree-sitter` parser inside a single zero-runtime-dependency binary:

- **Tier-1 (CI-Verified Built-In Runners):** `Rust`, `Python`, `TypeScript / JavaScript`, `Go`
- **Tier-2 (AST Call-Graph + Custom `--test-cmd` / `[runners.custom]`):** `Java`, `C#`, `C`, `C++`

---

## Quick Start

### 1. Install the Agent Plugin / Skill
```bash
npx skills add tensegral/rebut
# Or install globally:
npx skills add tensegral/rebut -g
```

### 2. Build or Install the CLI
```bash
cargo install --git https://github.com/tensegral/rebut
# Or from a local checkout:
cargo build --release
```

### 3. Initialize in a Repository
```bash
rebut init --path . --hooks all --json
```

### 4. Core Verification Loop
```bash
# 1. Pre-edit blueprint & function-level skill routing
rebut blueprint --file "src/pricing.py" --symbol "FUNC:calculate_order_total" --path . --json

# 2. Static guardrail check
rebut check-code --files "src/pricing.py" --path . --json

# 3. Sandboxed reachability + mutation verification
rebut verify-proof \
  --target "FUNC:calculate_order_total" \
  --test "tests/test_pricing.py" \
  --file "src/pricing.py" \
  --mutation-check \
  --json

# 4. Evolve recurring failure lessons into symbol-bound micro-skills
rebut sleep --force --evolve-skills --path . --json
```

See [docs/quickstart.md](docs/quickstart.md) and [docs/cli-reference.md](docs/cli-reference.md) for full command documentation.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Built by **[Tensegral](https://github.com/tensegral)** — *understanding structure in a universe full of noise.*
