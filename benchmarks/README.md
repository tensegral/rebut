# Rebut 200-Repository Benchmark Suite

Reproducible, zero-API-cost empirical benchmark suite evaluating **Rebut** across **200 public open-source GitHub repositories** (all **9 supported languages**) across all three product surfaces:

| Suite | Script | What It Measures |
| :--- | :--- | :--- |
| **Suite 1 — PR Gate & CodeGuard** | [`suite1_pr_gate_200repos.py`](suite1_pr_gate_200repos.py) | 200-repo × 5-commit (`~1,000` real PRs) OSS soak + 200-repo single-file `check-code --strict` latency + 36-case 9-language Adversarial Recall + 18-case Clean Anti-FP |
| **Suite 2 — Mutation Engine & Isolation** | [`suite2_mutation_engine.py`](suite2_mutation_engine.py) | 200-repo 9-language AST function extraction & `--blind` zero-leak audit + 20 live polyglot sandbox mutation projects (100%-coverage illusion busting & 0-byte live-tree SHA-256 isolation) + cold vs. warm speed (including 80-crate Rust dogfood) |
| **Suite 3 — Plugin, Hooks, MCP & Agent Perf** | [`suite3_plugin_hooks_mcp.py`](suite3_plugin_hooks_mcp.py) | 36-vector Red-Team security & governance matrix (Shell Bypass Firewall, Anti-Tamper Hooks, MCP Role Firewall, Spec/Memory/Plugin manifests) + 200-repo `hook pre-tool` / `doctor` / `blueprint` latency & Context Compression Ratio (CCR) |

## Quick Reproduce

```bash
# 1. Build the release binary
cargo build --release --locked

# 2. Run all 3 suites across all 200 OSS repositories and regenerate docs/BENCHMARKS.md
python benchmarks/run_all.py --commits-per-repo 5 --workers 4

# Optional: quick smoke run on first 20 repos
python benchmarks/run_all.py --limit 20 --commits-per-repo 3 --workers 4

# Optional: regenerate docs/BENCHMARKS.md from saved JSON receipts only
python benchmarks/run_all.py --report-only
```

## Artifacts
- Curated 200-repo catalog: [`catalog_200_repos.json`](catalog_200_repos.json)
- Raw JSON results: [`results/`](results/)
- Generated Markdown report: [`../docs/BENCHMARKS.md`](../docs/BENCHMARKS.md)
