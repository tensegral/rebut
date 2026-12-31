//! Layer 1A (changed/deleted/renamed test files) & Layer 1B (inline Rust `#[test]`) anti-tamper
//! regression audit under Dual Risk-Budget `AuditStrictness` (`<= 6/6` fan-out).

use super::diff_setup::PreparedPrContext;
use super::layer1_co_deletion::{CoDeletionPassResult, run_co_deletion_pass};
use super::types::{PrGateFinding, doctor_issue_to_finding};
use crate::analyzers::git_diff::{
    git_show_file_at_ref, is_supported_code_file, lang_family_for_path, normalized_test_stem,
    source_stem,
};
use crate::analyzers::test_integrity::{
    AuditStrictness, audit_test_diff_regression_with_strictness, extract_rust_inline_test_cases,
};
use crate::foundation::config::is_high_risk_path;
use std::collections::HashSet;

fn audit_changed_test_files(
    ctx: &PreparedPrContext,
    co_del: &CoDeletionPassResult,
    high_risk_candidates: &[String],
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
) {
    let verified_bindings = &ctx.test_graph_store.bindings;
    for entry in &ctx.diff.files {
        if entry.is_binary || !entry.is_test {
            continue;
        }
        let base_path = entry.old_path.as_deref().unwrap_or(&entry.path);
        let baseline = if entry.status == "A" {
            None
        } else {
            ctx.git_blobs
                .get(&(ctx.diff.merge_base.clone(), base_path.to_string()))
                .cloned()
                .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, base_path))
        };
        let proposed = if entry.status == "D" {
            None
        } else if ctx.effective_worktree_mode {
            co_del.read_safe_worktree(ctx, &entry.path)
        } else {
            ctx.git_blobs
                .get(&(ctx.diff.head_resolved.clone(), entry.path.clone()))
                .cloned()
                .or_else(|| {
                    git_show_file_at_ref(&ctx.repo_root, &ctx.diff.head_resolved, &entry.path)
                })
                .or_else(|| co_del.read_safe_worktree(ctx, &entry.path))
        };
        let renamed_to_non_test = if entry.renamed_test_to_non_test {
            Some(entry.path.as_str())
        } else {
            None
        };
        let audit_rel = if entry.renamed_test_to_non_test {
            base_path
        } else {
            entry.path.as_str()
        };
        let norm_audit_rel = CoDeletionPassResult::norm_path(audit_rel);
        let co_del_outcome = if entry.status == "D" {
            co_del.co_deletion_map.get(&norm_audit_rel)
        } else {
            None
        };
        let effective_source_also_deleted =
            co_del_outcome.map_or(entry.source_also_deleted, |o| o.is_co_deleted);
        let effective_bindings = if co_del_outcome
            .is_some_and(|o| o.is_co_deleted && o.stage == Some("test_graph_binding"))
        {
            &[][..]
        } else {
            verified_bindings.as_slice()
        };

        let bound_to_high_risk = verified_bindings.iter().any(|b| {
            CoDeletionPassResult::norm_path(&b.test_file) == norm_audit_rel
                && is_high_risk_path(&ctx.cfg, &b.source_file)
        });
        let coupled_to_high_risk = !high_risk_candidates.is_empty() && {
            let t_stem = normalized_test_stem(&norm_audit_rel);
            let t_fam = lang_family_for_path(&norm_audit_rel);
            let stem_hit = !t_stem.is_empty()
                && high_risk_candidates
                    .iter()
                    .any(|hr| lang_family_for_path(hr) == t_fam && source_stem(hr) == t_stem);
            stem_hit
                || co_del.test_imports_any_high_risk(
                    ctx,
                    &norm_audit_rel,
                    baseline.as_deref(),
                    proposed.as_deref(),
                    high_risk_candidates,
                )
        };
        let test_strictness = if global_strict
            || is_high_risk_path(&ctx.cfg, &norm_audit_rel)
            || co_del.credited_split_files.contains(&norm_audit_rel)
            || bound_to_high_risk
            || coupled_to_high_risk
        {
            AuditStrictness::StrictOrRlvr
        } else {
            AuditStrictness::VerifyDefault
        };

        let issues = audit_test_diff_regression_with_strictness(
            audit_rel,
            baseline.as_deref(),
            proposed.as_deref(),
            effective_source_also_deleted,
            renamed_to_non_test,
            effective_bindings,
            Some(&ctx.repo_root),
            test_strictness,
        );
        for iss in issues {
            findings.push(doctor_issue_to_finding(audit_rel, iss));
        }
    }
}

fn audit_inline_rust_tests(
    ctx: &PreparedPrContext,
    co_del: &CoDeletionPassResult,
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
) {
    let verified_bindings = &ctx.test_graph_store.bindings;
    for entry in &ctx.diff.files {
        if entry.is_binary || !entry.is_rust_inline_candidate {
            continue;
        }
        let base_path = entry.old_path.as_deref().unwrap_or(&entry.path);
        let baseline = if entry.status == "A" {
            None
        } else {
            ctx.git_blobs
                .get(&(ctx.diff.merge_base.clone(), base_path.to_string()))
                .cloned()
                .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, base_path))
        };
        let proposed = if entry.status == "D" {
            None
        } else if ctx.effective_worktree_mode {
            co_del.read_safe_worktree(ctx, &entry.path)
        } else {
            ctx.git_blobs
                .get(&(ctx.diff.head_resolved.clone(), entry.path.clone()))
                .cloned()
                .or_else(|| {
                    git_show_file_at_ref(&ctx.repo_root, &ctx.diff.head_resolved, &entry.path)
                })
                .or_else(|| co_del.read_safe_worktree(ctx, &entry.path))
        };
        let may_have_inline = |s: &str| s.contains("test");
        let base_has_inline = baseline.as_deref().is_some_and(|b| {
            may_have_inline(b) && !extract_rust_inline_test_cases(b, base_path).is_empty()
        });
        let prop_has_inline = proposed.as_deref().is_some_and(|p| {
            may_have_inline(p) && !extract_rust_inline_test_cases(p, &entry.path).is_empty()
        });
        if !base_has_inline && !prop_has_inline {
            continue;
        }
        let renamed_rs_to_non_rs = entry.status == "R"
            && base_path.to_ascii_lowercase().ends_with(".rs")
            && !entry.path.to_ascii_lowercase().ends_with(".rs")
            && base_has_inline;
        let renamed_arg = if renamed_rs_to_non_rs {
            Some(entry.path.as_str())
        } else {
            None
        };
        let audit_rel = if renamed_rs_to_non_rs {
            base_path
        } else {
            entry.path.as_str()
        };
        let inline_strictness = if global_strict || is_high_risk_path(&ctx.cfg, audit_rel) {
            AuditStrictness::StrictOrRlvr
        } else {
            AuditStrictness::VerifyDefault
        };
        let issues = audit_test_diff_regression_with_strictness(
            audit_rel,
            baseline.as_deref(),
            proposed.as_deref(),
            entry.status == "D",
            renamed_arg,
            verified_bindings,
            Some(&ctx.repo_root),
            inline_strictness,
        );
        for iss in issues {
            findings.push(doctor_issue_to_finding(&entry.path, iss));
        }
    }
}

pub(super) fn run_layer1_test_audit(
    ctx: &PreparedPrContext,
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
) {
    let co_del = run_co_deletion_pass(ctx, findings);

    let mut high_risk_candidate_set: HashSet<String> = ctx
        .diff
        .changed_code_files
        .iter()
        .chain(ctx.diff.deleted_code_files.iter())
        .filter(|p| is_high_risk_path(&ctx.cfg, p))
        .map(|p| CoDeletionPassResult::norm_path(p))
        .collect();
    for p in &co_del.base_repo_files {
        if is_supported_code_file(p) && is_high_risk_path(&ctx.cfg, p) {
            high_risk_candidate_set.insert(CoDeletionPassResult::norm_path(p));
        }
    }
    let high_risk_candidates: Vec<String> = high_risk_candidate_set.into_iter().collect();

    audit_changed_test_files(ctx, &co_del, &high_risk_candidates, global_strict, findings);
    audit_inline_rust_tests(ctx, &co_del, global_strict, findings);
}
