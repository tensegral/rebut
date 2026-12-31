# Contributing to Rebut

Thanks for your interest in improving **Rebut**!

## Prerequisites

- **Rust `>= 1.88`** (`edition = "2024"`, MSRV enforced in CI)
- `git` (and `python3` / `node` / `go` if running cross-language sandbox tests)

## Required Checks Before Opening a PR

Run the same gates enforced by `.github/workflows/ci.yml`:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

`cargo test --workspace` includes `tests/arch_dag_test.rs`, which enforces Rebut's strict layered DAG dependencies and module size budgets.

## Contribution Guidelines

1. **Zero-Compromise Precision (`0.00%` Clean-PR FPR goal):**
   - Bug fixes for false positives must include a regression test **and** must not weaken anti-tamper detection.
   - Default `rebut verify` `REJECT` rules follow **Proof-Carrying Rejection** (syntax-unambiguous sabotage or concrete execution proof); stylistic heuristics belong behind `--strict` or `audit-rlvr`.
2. **Adding New Languages (Open JSON Runner Protocol v1):**
   - Embedded native AST & mutation runners stay scoped to **Core-4** (`Python`, `TypeScript/JavaScript`, `Rust`, `Go`).
   - Support for Java, C#, C/C++, Zig, Kotlin, or custom build systems belongs in external adapters implementing [docs/runner-protocol.md](../docs/runner-protocol.md) (reference implementation: [examples/protocol_adapter_python.py](../examples/protocol_adapter_python.py)).
3. **Keep the Repository Root Clean:**
   - Place documentation under `docs/`, examples under `examples/`, and GitHub metadata under `.github/`.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Rebut is dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE), without any additional terms or conditions.
