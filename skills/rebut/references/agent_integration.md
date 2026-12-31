# Agent Integration Guide (v1.0.0)

This guide explains how autonomous coding agents (Antigravity, Claude Code, Cursor, Codex, Windsurf, OpenClaw) integrate with **Rebut (`rebut`)** for zero-config verification, blind Maker–Checker handoffs, IDE/Git lifecycle hooks, and focused MCP serving.

---

## 1. Installing the Skill & CLI

```bash
# Codex, Cursor, Windsurf, OpenClaw (Agent Skill):
npx skills add tensegral/rebut
# Or globally:
npx skills add tensegral/rebut -g

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut
/plugin install rebut@tensegral
```

Also place the compiled `rebut` (`v1.0.0`) binary on your `PATH` (prebuilt release binary verified against `SHA256SUMS.txt` or `cargo install --git https://github.com/tensegral/rebut --tag v1.0.0`). Native manifests are included at `plugin.json` (Antigravity) and `.cursor-plugin/plugin.json` (Cursor).

---

## 2. Direct Binary vs. Thin Python Wrappers

All verification logic is compiled into the single Rust binary (`rebut` / `rebut.exe`):

1. **Direct Rust CLI (recommended, zero wrapper overhead):**
   ```bash
   rebut verify
   rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json
   rebut audit-rlvr --path . --test tests/test_task.py --target-file src/task.py --gold-patch gold.diff --json
   rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --forbid-waivers --json
   ```
2. **Optional Auto-Bootstrap / `--schema` Plumbing Shims (`skills/rebut/scripts/*.py`):**
   ```bash
   python skills/rebut/scripts/pr_gate.py --base main --path . --json
   python skills/rebut/scripts/verify_runtime_proof.py --target "FUNC:src/pricing.py::calc_price" --test "tests/test_pricing.py" --mutation-check --json
   python skills/rebut/scripts/check_code.py --base main --path . --json
   python skills/rebut/scripts/audit.py report --markdown --path .
   ```

Every wrapper script supports `--schema` for machine-readable introspection. For `REBUT_*` environment variables and multi-seat enforcement, see [`scripts_api_reference.md`](scripts_api_reference.md).

---

## 3. Focused MCP Server (`2` Default / `4` `--full` Tools)

Start the built-in JSON-RPC stdio MCP server:

```bash
rebut mcp serve --path .                       # 2 default front-door tools: rebut_verify, rebut_blind
rebut mcp serve --full --path .                # 4 tools: + rebut_verify_proof, rebut_audit_report
rebut mcp serve --role verifier_blind --path . # locks session role (cannot be overridden by client args)
rebut mcp serve --trust-repo-config --path .   # host operator opt-in for rebut.toml custom/protocol runners
```

- All MCP arguments enforce repo-relative path jailing (`PATH_TRAVERSAL_BLOCKED`), strict git-ref validation (`INVALID_GIT_REF`), and strict role allowlisting (`INVALID_AGENT_ROLE`, `ROLE_FIREWALL_VIOLATION`).
- MCP clients can never pass `trust_repo_config`, `waiver_file`, or `pr_author` through tool arguments.

---

## 4. Lifecycle Hooks & Role Firewall

Install opt-in PreToolUse / PostToolUse / Stop / Git pre-commit hooks with:

```bash
rebut init --external-state --hooks all --path . --json
# Or install hooks directly:
rebut hook install --target all --path . --json
```

**Always-On Governance Protection (even in single-agent mode with `REBUT_AGENT_ROLE` unset):**
- Protected governance and runner-config paths (`rebut.toml`, `rebut.waivers.json`, `docs/specs/test_graph.json`, `docs/specs/.snapshots/**`, `.rebut/**`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, `.git/config`, `.github/workflows/**`, `.cargo/config*`, `sitecustomize.py`, `usercustomize.py`) are always write-protected by hooks.
- Shell hook rules always block `REBUT_*=` env overrides, `rebut --waiver-file` / `--pr-author` flags, governance CLI subcommands (`rebut init`, `rebut hook`, `rebut mcp`, `rebut keygen`), and tampering with protected files via shell redirection or inline interpreters.

**When `REBUT_AGENT_ROLE` is set (`coder`, `worker`, `architect`, `planner`, `verifier_blind`, `verifier`):**
- Maker–Checker waivers (`--waiver-file`, `--pr-author`) are strictly blocked for all agent roles (`ROLE_FIREWALL_BLOCK` in CLI; `ROLE_FIREWALL_VIOLATION` in MCP and hooks).
- Role-specific read/write/certification boundaries are enforced uniformly across CLI, MCP, and hooks (e.g., `verifier_blind` cannot read production files or certify proofs; `coder`/`worker`/`architect`/`planner` cannot certify mutation proofs).
