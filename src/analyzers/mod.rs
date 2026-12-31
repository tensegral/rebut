//! Layer 1 Analyzers — deterministic Core-4 static analysis, diff parsing, AST indexing,
//! test integrity, code guard, and 4-stage AST co-deletion.
//!
//! Strict 3-tier intra-layer DAG enforced by `tests/arch_dag_test.rs`:
//! - Tier 1A (`0` cross-subsystem intra-L1 deps): `git_diff`, `test_graph`, `ts_parser`
//! - Tier 1B (`foundation` + Tier 1A only): `ast_index`, `test_integrity`
//! - Tier 1C (`foundation` + Tier 1A + Tier 1B only): `code_guard`, `co_deletion`, `mutation`

pub mod ast_index;
pub mod co_deletion;
pub mod code_guard;
pub mod git_diff;
pub mod mutation;
pub mod test_graph;
pub mod test_integrity;
pub mod ts_parser;
