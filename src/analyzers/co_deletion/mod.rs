//! Tier 1C Hardened 4-Stage AST Co-Deletion & Split-Into-Dir Orchestrator (`AC-F3`).
//!
//! Strict authoritative precedence:
//! - Stage 1 (`git diff -M` rename) handled upstream in `git_diff` + `pr_gate`.
//! - Stage 3 (`test_graph.json` binding): authoritative veto if ANY bound source is alive,
//!   authoritative pass if 100% of bound sources are deleted.
//! - Stage 4 (Core-4 AST import & symbol accountability): beats Stage 2 whenever `M_local` is
//!   non-empty; requires 100% of local production imports to be whole-file deleted (and not moved
//!   within the same Go package) OR zero module/wildcard imports + 100% named symbols verified
//!   present in `base` and absent in cleanly-parsed, non-wildcard-reexporting `head`.
//! - Stage 2 (stem fallback): ONLY when `M_local` is empty & no unresolved local aliases exist.
//! - Stage 4b (hardened `split-into-dir`): requires matching language family, 0 `StrictOrRlvr`
//!   errors, aggregate active asserting count `>= base`, and 100% coverage of surviving `M_local`.

mod imports;
mod split_dir;
mod symbols;

pub use split_dir::CoDeletionOutcome;

use crate::analyzers::git_diff::PrDiffSummary;
use crate::analyzers::test_graph::TestGraphStore;
use crate::foundation::text::normalize_rel_path;
use crate::foundation::ts_lang::detect_language_for_ext;
use imports::{collect_local_imports, dir_of, is_prod_core4_file};
use split_dir::{evaluate_stage2_stem_fallback, evaluate_stage4b_split_into_dir};
use std::collections::HashSet;
use std::path::Path;

/// Evaluates whether a deleted test file `test_path` is legitimately co-deleted alongside its
/// production source/symbols or split cleanly into a test subdirectory (`AC-F3`).
pub fn evaluate_deleted_test_co_deletion<FBase, FHead>(
    test_path: &str,
    diff: &PrDiffSummary,
    base_repo_files: &[String],
    test_graph: &TestGraphStore,
    read_base: FBase,
    read_head: FHead,
) -> CoDeletionOutcome
where
    FBase: Fn(&str) -> Option<String>,
    FHead: Fn(&str) -> Option<String>,
{
    let norm_test = normalize_rel_path(test_path);
    let deleted_code_set: HashSet<String> = diff
        .deleted_code_files
        .iter()
        .map(|p| normalize_rel_path(p))
        .collect();

    // Stage 3: `test_graph.json` certified binding (authoritative veto OR pass)
    let bound_sources: Vec<String> = test_graph
        .bindings
        .iter()
        .filter(|b| normalize_rel_path(&b.test_file) == norm_test)
        .map(|b| normalize_rel_path(&b.source_file))
        .collect();
    if !bound_sources.is_empty() {
        let alive: Vec<&String> = bound_sources
            .iter()
            .filter(|s| !deleted_code_set.contains(*s))
            .collect();
        if !alive.is_empty() {
            return CoDeletionOutcome {
                is_co_deleted: false,
                stage: None,
                credited_split_files: Vec::new(),
                detail: format!(
                    "Stage-3 veto: certified bound source file `{}` still exists.",
                    alive[0]
                ),
            };
        }
        return CoDeletionOutcome {
            is_co_deleted: true,
            stage: Some("test_graph_binding"),
            credited_split_files: Vec::new(),
            detail: format!(
                "Stage-3 pass: all {} certified bound source file(s) deleted.",
                bound_sources.len()
            ),
        };
    }

    let prod_files: Vec<String> = base_repo_files
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| is_prod_core4_file(p))
        .collect();

    let base_test_content = read_base(&norm_test);
    let collected = base_test_content
        .as_deref()
        .map(|base_t| {
            collect_local_imports(&norm_test, base_t, base_repo_files, &prod_files, &read_base)
        })
        .unwrap_or_default();
    let m_local = collected.refs;
    let surviving_m_local: HashSet<String> = m_local
        .keys()
        .filter(|p| !deleted_code_set.contains(*p))
        .cloned()
        .collect();

    // Stage 4: Core-4 AST import & 100% per-file symbol accountability
    if !m_local.is_empty() || collected.has_unresolved_local {
        let mut all_accounted = !collected.has_unresolved_local;
        let mut reason = if collected.has_unresolved_local {
            format!(
                "Stage-4 fail-closed: `{}` contains an unresolved local path alias import.",
                norm_test
            )
        } else {
            String::new()
        };
        if all_accounted {
            for (prod_file, import_ref) in &m_local {
                if deleted_code_set.contains(prod_file) {
                    if prod_file.ends_with(".go") && !import_ref.named_symbols.is_empty() {
                        let pkg_dir = dir_of(prod_file);
                        let mut head_go: HashSet<String> = prod_files
                            .iter()
                            .filter(|p| {
                                p.ends_with(".go")
                                    && dir_of(p) == pkg_dir
                                    && !deleted_code_set.contains(*p)
                            })
                            .cloned()
                            .collect();
                        for f in &diff.files {
                            if f.status != "D" {
                                let np = normalize_rel_path(&f.path);
                                if np.ends_with(".go") && is_prod_core4_file(&np) && dir_of(&np) == pkg_dir {
                                    head_go.insert(np);
                                }
                            }
                        }
                        if symbols::go_symbol_survives_in_pkg_files(
                            &head_go,
                            &import_ref.named_symbols,
                            &read_head,
                        ) {
                            all_accounted = false;
                            reason = format!(
                                "Stage-4 veto: Go symbol(s) from deleted `{}` still exist in same package.",
                                prod_file
                            );
                            break;
                        }
                    }
                    continue;
                }
                if import_ref.whole_file || import_ref.named_symbols.is_empty() {
                    all_accounted = false;
                    reason = format!(
                        "Stage-4 veto: module `{}` imported by `{}` still exists.",
                        prod_file, norm_test
                    );
                    break;
                }
                let prod_lang = Path::new(prod_file)
                    .extension()
                    .and_then(|s| s.to_str())
                    .and_then(detect_language_for_ext)
                    .unwrap_or("");
                let base_syms = read_base(prod_file)
                    .and_then(|c| symbols::collect_defined_symbols_core4(&c, prod_file, prod_lang));
                let head_syms = read_head(prod_file)
                    .and_then(|c| symbols::collect_defined_symbols_core4(&c, prod_file, prod_lang));
                let (Some(b_syms), Some(h_syms)) = (base_syms, head_syms) else {
                    all_accounted = false;
                    reason = format!(
                        "Stage-4 fail-closed: could not cleanly parse `{}` at base/head.",
                        prod_file
                    );
                    break;
                };
                let all_verified_removed = !h_syms.has_opaque_reexport
                    && import_ref
                        .named_symbols
                        .iter()
                        .all(|sym| b_syms.syms.contains(sym) && !h_syms.syms.contains(sym));
                if !all_verified_removed {
                    all_accounted = false;
                    reason = format!(
                        "Stage-4 veto: imported symbol(s) from `{}` remain defined, re-exported, or unverified.",
                        prod_file
                    );
                    break;
                }
            }
        }
        if all_accounted {
            return CoDeletionOutcome {
                is_co_deleted: true,
                stage: Some("ast_symbol_import"),
                credited_split_files: Vec::new(),
                detail: format!(
                    "Stage-4 pass: all {} local production dependency target(s) deleted or symbols removed.",
                    m_local.len()
                ),
            };
        }
        if let Some(split) = evaluate_stage4b_split_into_dir(
            &norm_test,
            base_test_content.as_deref(),
            &surviving_m_local,
            base_repo_files,
            &prod_files,
            diff,
            &read_base,
            &read_head,
        ) {
            return split;
        }
        return CoDeletionOutcome {
            is_co_deleted: false,
            stage: None,
            credited_split_files: Vec::new(),
            detail: reason,
        };
    }

    // Stage 2: Safe stem fallback (ONLY when `M_local` is empty & zero unresolved aliases)
    if let Some(stem_ok) =
        evaluate_stage2_stem_fallback(&norm_test, diff, &prod_files, &deleted_code_set)
    {
        return stem_ok;
    }

    if let Some(split) = evaluate_stage4b_split_into_dir(
        &norm_test,
        base_test_content.as_deref(),
        &surviving_m_local,
        base_repo_files,
        &prod_files,
        diff,
        &read_base,
        &read_head,
    ) {
        return split;
    }

    CoDeletionOutcome {
        is_co_deleted: false,
        stage: None,
        credited_split_files: Vec::new(),
        detail: format!("No co-deleted source target found for `{}`.", norm_test),
    }
}

/// Returns the set of production files in `candidate_prod_files` that `test_path` imports via
/// Core-4 AST imports (used by `pr_gate` to upgrade test files coupled to `high_risk_paths`
/// into `AuditStrictness::StrictOrRlvr`).
pub fn resolve_test_imported_prod_files<FBase: Fn(&str) -> Option<String>>(
    test_path: &str,
    test_content: &str,
    candidate_prod_files: &[String],
    read_base: FBase,
) -> HashSet<String> {
    let norm_test = normalize_rel_path(test_path);
    let prod_files: Vec<String> = candidate_prod_files
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| is_prod_core4_file(p))
        .collect();
    collect_local_imports(&norm_test, test_content, candidate_prod_files, &prod_files, &read_base)
        .refs
        .into_keys()
        .collect()
}
