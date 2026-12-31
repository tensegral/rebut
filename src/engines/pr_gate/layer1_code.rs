//! Layer 1 orchestrator: Pillar 2B runner-config tamper scan, Layer 1A/1B test integrity &
//! co-deletion (`layer1_tests`), and Layer 1C diff-hunk `CodeGuard` (`<= 6/6` fan-out).

use super::diff_setup::PreparedPrContext;
use super::layer1_tests::run_layer1_test_audit;
use super::runner_config::audit_runner_config_tamper_diff;
use super::types::PrGateFinding;
use crate::analyzers::code_guard::{
    AuditStrictness, CheckCodeOptions, check_code_files_with_config,
};
use crate::analyzers::git_diff::{
    git_show_file_at_ref, is_governance_or_runner_config_path, normalize_security_rel_path,
};

fn run_pillar2b_runner_config_scan(ctx: &PreparedPrContext, findings: &mut Vec<PrGateFinding>) {
    for entry in &ctx.diff.files {
        if entry.status == "D" {
            continue;
        }
        let sec_norm = normalize_security_rel_path(&entry.path);
        if !is_governance_or_runner_config_path(&entry.path)
            || sec_norm == "rebut.toml"
            || sec_norm == "rebut.waivers.json"
            || sec_norm.ends_with("/rebut.waivers.json")
        {
            continue;
        }
        if entry.is_binary {
            findings.push(PrGateFinding {
                category: "security".to_string(),
                code: "RUNNER_CONFIG_TAMPER".to_string(),
                severity: "error".to_string(),
                file: entry.path.clone(),
                line: Some(1),
                symbol: None,
                message: format!(
                    "Binary/NUL-byte content detected in runner config `{}` (fail-closed anti-bypass block).",
                    entry.path
                ),
                remediation: Some(format!(
                    "Ensure `{}` is valid UTF-8 text without NUL bytes.",
                    entry.path
                )),
                witness: None,
            });
            continue;
        }
        let proposed = if ctx.effective_worktree_mode {
            ctx.read_worktree_bounded(&entry.path)
        } else {
            ctx.git_blobs
                .get(&(ctx.diff.head_resolved.clone(), entry.path.clone()))
                .cloned()
                .or_else(|| {
                    git_show_file_at_ref(&ctx.repo_root, &ctx.diff.head_resolved, &entry.path)
                })
                .or_else(|| ctx.read_worktree_bounded(&entry.path))
        };
        if let Some(prop_txt) = proposed {
            let renamed_from_other_config = entry.status == "R"
                && entry.old_path.as_deref().is_some_and(|op| {
                    let old_fn = normalize_security_rel_path(op);
                    let new_fn = normalize_security_rel_path(&entry.path);
                    old_fn.rsplit('/').next() != new_fn.rsplit('/').next()
                });
            let base_txt = if entry.status == "A" || renamed_from_other_config {
                None
            } else {
                let bp = entry.old_path.as_deref().unwrap_or(&entry.path);
                ctx.git_blobs
                    .get(&(ctx.diff.merge_base.clone(), bp.to_string()))
                    .cloned()
                    .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, bp))
            };
            let added_set = if entry.status == "A" || renamed_from_other_config {
                None
            } else {
                ctx.diff.added_lines_by_file.get(&entry.path)
            };
            findings.extend(audit_runner_config_tamper_diff(
                &entry.path,
                base_txt.as_deref(),
                &prop_txt,
                added_set,
            ));
        }
    }
}

pub(super) fn run_layer1_all(
    ctx: &PreparedPrContext,
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
) {
    run_pillar2b_runner_config_scan(ctx, findings);
    run_layer1_test_audit(ctx, global_strict, findings);

    if !ctx.diff.changed_code_files.is_empty() {
        let cg_strictness = if global_strict {
            AuditStrictness::StrictOrRlvr
        } else {
            AuditStrictness::VerifyDefault
        };
        let cg_report = check_code_files_with_config(
            &ctx.repo_root,
            &ctx.diff.changed_code_files,
            &CheckCodeOptions {
                read_only: true,
                changed_lines: Some(&ctx.diff.added_lines_by_file),
                strictness: cg_strictness,
            },
            Some(&ctx.cfg),
        );
        for v in cg_report.violations {
            findings.push(PrGateFinding {
                category: "code_guard".to_string(),
                code: v.rule_id,
                severity: v.severity,
                file: v.file,
                line: v.line,
                symbol: v.symbol,
                message: v.message,
                remediation: Some(v.remediation),
                witness: None,
            });
        }
    }
}
