//! Layer 0 Foundation — dependency-free shared primitives for the Rebut Verification Kernel.
//!
//! Enforced acyclic intra-layer tiers (`tests/arch_dag_test.rs`):
//! - Tier 0A (`0` internal deps): `diag`, `text`, `git_exec`, `ts_lang`
//! - Tier 0B (imports Tier 0A): `fs_util`, `types`
//! - Tier 0C (imports Tier 0A–0B): `config`
//! - Tier 0D (imports Tier 0A–0C): `audit`

pub mod audit;
pub mod config;
pub mod diag;
pub mod fs_util;
pub mod git_exec;
pub mod text;
pub mod ts_lang;
pub mod types;
