# Rebut 4-Pillar Empirical Benchmark Suite (`A` / `B` / `C` / `D`)

Reproducible, `$0`-LLM-cost, hypothesis-driven empirical evaluation suite for **Rebut v1.0.0**, organized into **4 Evaluation Pillars (`A`–`D`)** with formal statistical metrics in [`_metrics.py`](_metrics.py) (Wilson 95% CIs, Confusion Matrices, `F_0.5` / `F_2` / `MCC`, exact McNemar & Fisher tests, Peak RSS, and sandbox-leak tracking).

| Pillar | Script(s) | Sub-Tests & Scope |
| :---: | :--- | :--- |
| **A**<br/>*Accuracy & Anti-Tamper* | [`pillar_a_accuracy.py`](pillar_a_accuracy.py) | **Test A1** (`200` OSS repos / ~`996` commits: `128` Core-4 + `72` control) · **Test A2** (`250` clean + `250` tampered 2025–2026 Enterprise Core-4 PRs) · **Test A3** (`20` attacks + `15` clean idioms & 4-stage AST co-deletion) |
| **B**<br/>*Mutation & Oracle Adequacy* | [`pillar_b_mutation.py`](pillar_b_mutation.py), [`pillar_b_evalplus.py`](pillar_b_evalplus.py), [`pillar_b_frontier.py`](pillar_b_frontier.py), [`pillar_b_utboost_docker.py`](pillar_b_utboost_docker.py) | **Test B1** (`14` Core-4 + `2` Open JSON Runner Protocol v1 + `6` fail-closed controls) · **Test B2** (EvalPlus, BigCodeBench-Hard, LiveCodeBench v5+v6 + archived UTBoost Docker) · **Test B3** (archived 135-run live coding agent study) |
| **C**<br/>*Security, Trust & RLVR* | [`pillar_c_security_trust.py`](pillar_c_security_trust.py) | **Test C1** (`128` Core-4 OSS repos 5-channel `rebut blind` zero-leak audit) · **Test C2** (`48` Red-Team security & role-firewall vectors) · **Test C3** (`12` `rebut audit-rlvr` Harbor scenarios) · **Test C4** (`16` Ed25519 DSSE & Maker–Checker waiver scenarios) |
| **D**<br/>*Performance & Scalability* | [`pillar_d_performance.py`](pillar_d_performance.py) + [`run_all.py`](run_all.py) | **Test D1** (Full-CLI latency, throughput & Peak RSS auto-aggregated from Pillars A & C) · **Test D2** (Cold vs Warm mutation speed & isolation incl. 80-crate Rust dogfood) · **Test D3** (`10` `io_triage` & `T0` budget scalability & anti-spoof scenarios) |

## Quick Reproduce

```bash
# 1. Build the release binary
cargo build --release --locked

# 2. Run all 4 fresh deterministic Pillars ($0 API) and regenerate docs/BENCHMARKS.md
python benchmarks/run_all.py --pillars c,d,b,a --commits-per-repo 5 --per-lang 50 --workers 4

# 3. Regenerate docs/BENCHMARKS.md from saved JSON receipts only (auto-aggregates Test D1)
python benchmarks/run_all.py --report-only
```

## Artifacts
- Curated 200-repo OSS catalog: [`catalog_200_repos.json`](catalog_200_repos.json)
- Raw JSON receipts: [`results/`](results/)
- Legacy experimental LLM scripts (archived): [`archive/`](archive/)
- Generated Markdown report: [`../docs/BENCHMARKS.md`](../docs/BENCHMARKS.md)
