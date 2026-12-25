# Polyglot Verification Guide (9 Languages: Python, Rust, TypeScript, JavaScript, Go, Java, C, C++, C#)

Rebut (`rebut`) natively parses and verifies **9 programming languages** via embedded `tree-sitter` grammars (`src/ts_parser.rs`, `src/ast_graph.rs`, `src/test_integrity.rs`, `src/mutation_gate/`) without external coverage servers or language daemons.

---

## Supported Languages & Test Runners

| Tier | Language | File Extensions | Native Test Runner Invoked by `verify-proof` |
| :--- | :--- | :--- | :--- |
| **Tier-1** | **Rust** | `.rs` | Compile-once function-body mutant schemata (`cargo test --no-run --message-format=json` into OS-cache `<cache>/rebut/mut_target/<sha12>` + direct binary execution, with clean sequential fallback) |
| **Tier-1** | **Python** | `.py` | `python -B -m pytest <test_file> -q` (with `pyshim` sandbox redirect and parallel Tier-1 sandbox pool via `[runners].jobs`) |
| **Tier-1** | **TypeScript / JavaScript** | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | Auto-detected `vitest` / `jest` / `mocha` / `node --test` / `node` |
| **Tier-1** | **Go** | `.go` | `go test -count=1 -vet=off <pkg_dir>` (with nearest `go.mod` resolution and parallel Tier-1 sandbox pool) |
| **Tier-2** | **Java / C / C++ / C#** | `.java`, `.c`, `.cpp`, `.cc`, `.cxx`, `.h`, `.hpp`, `.cs` | Auto-detected `mvn`/`gradle` (Java), `dotnet test`/Windows `Add-Type` (C#), direct compiler (`clang`/`gcc`/`zig cc` for single-file C/C++), or `[runners.custom]` in `rebut.toml` |

---

## Polyglot AST Parsing & Compile-Safe Mutation
1. **Incremental Parallel AST Indexing**: `build_repo_graph_parallel` parses all 9 languages in parallel via `rayon` with SHA-256 incremental caching (`.rebut/graph_cache.json`).
2. **Tree-sitter AST Anti-Tamper & Mutation**: Both test-integrity checks and the 6-family AST mutator (`ROR`, `LCR`, `SBR/SDL`, Return/Chaining, `AOR`, `UOI`) operate on real Tree-sitter AST nodes, immune to comments, raw strings, generics, and URLs, with automatic `UNVIABLE` compile-error classification and backfill.
