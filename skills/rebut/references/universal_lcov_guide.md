# Polyglot Verification Guide (9 Languages: Python, Rust, TypeScript, JavaScript, Go, Java, C, C++, C#)

Rebut (`rebut`) natively parses and verifies **9 programming languages** via embedded `tree-sitter` grammars (`src/ts_parser.rs`, `src/ast_graph.rs`, `src/test_integrity.rs`, `src/mutation_gate/`) without external coverage servers or language daemons.

---

## Supported Languages & Test Runners

| Tier | Language | File Extensions | Native Test Runner Invoked by `verify-proof` |
| :--- | :--- | :--- | :--- |
| **Tier-1** | **Rust** | `.rs` | `cargo test --quiet` (isolated `.rebut/mut_target` + 1-shot warmup) |
| **Tier-1** | **Python** | `.py` | `python -B -m pytest <test_file> -q` (with `pyshim` sandbox redirect) |
| **Tier-1** | **TypeScript / JavaScript** | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | Auto-detected `vitest` / `jest` / `node --test` / `node` |
| **Tier-1** | **Go** | `.go` | `go test -vet=off <pkg_dir>` (with nearest `go.mod` resolution) |
| **Tier-2** | **Java / C / C++ / C#** | `.java`, `.c`, `.cpp`, `.cc`, `.cxx`, `.h`, `.hpp`, `.cs` | Custom runner configured via `[runners.custom]` in `rebut.toml` |

---

## Polyglot AST Parsing & Compile-Safe Mutation
1. **Incremental Parallel AST Indexing**: `build_repo_graph_parallel` parses all 9 languages in parallel via `rayon` with SHA-256 incremental caching (`.rebut/graph_cache.json`).
2. **Tree-sitter AST Anti-Tamper & Mutation**: Both test-integrity checks and the 6-family AST mutator (`ROR`, `LCR`, `SBR/SDL`, Return/Chaining, `AOR`, `UOI`) operate on real Tree-sitter AST nodes, immune to comments, raw strings, generics, and URLs, with automatic `UNVIABLE` compile-error classification and backfill.
