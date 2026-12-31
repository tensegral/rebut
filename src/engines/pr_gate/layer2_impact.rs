//! Layer 2A 2-hop cross-module caller impact tests, `TEST_DRIFT_AFTER_VERIFY` suppression,
//! and atomic `SessionState` seal commits (gated on `errors == 0 && waivers_applied.is_empty()`).

use super::diff_setup::PreparedPrContext;
use super::types::{PrGateFinding, PrGateOptions};
use crate::analyzers::mutation::{MutationSandbox, run_caller_impact_tests};
use crate::foundation::config::SessionState;
use crate::foundation::text::normalize_rel_path;
use crate::foundation::types::ImpactTestRun;
use std::collections::HashSet;

pub(super) type PendingSessionSeal = (String, String, String, String, String, bool);

#[allow(clippy::too_many_arguments)]
pub(super) fn run_layer2_impact_and_drift(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    hoisted_sandbox: Option<&MutationSandbox>,
    impact_seed_files: &[String],
    already_run_tests: &HashSet<String>,
    reverified_passed_tests: &HashSet<String>,
    reverified_failed_tests: &HashSet<String>,
    findings: &mut Vec<PrGateFinding>,
) -> Vec<ImpactTestRun> {
    let impact_test_results = if opts.enable_impact_tests && !impact_seed_files.is_empty() {
        let runs = run_caller_impact_tests(
            &ctx.repo_root,
            hoisted_sandbox,
            &ctx.cfg.runners,
            impact_seed_files,
            &ctx.diff.changed_hunk_lines_by_file,
            already_run_tests,
            Some(&ctx.diff.merge_base),
            &ctx.diff.files,
            5,
            60_000,
        );
        for r in &runs {
            if !r.passed {
                let snippet = r.failure_snippet.as_deref().unwrap_or("test failed");
                if r.preexisting_failure {
                    findings.push(PrGateFinding {
                        category: "impact".to_string(),
                        code: "IMPACT_TEST_PREEXISTING_FAILURE".to_string(),
                        severity: "warning".to_string(),
                        file: r.test_file.clone(),
                        line: None,
                        symbol: Some(r.caller_module.clone()),
                        message: format!(
                            "Caller impact test `{}` (via `{}`, hop={}) also fails on base `{}` (pre-existing or missing test env; exit {}): {}",
                            r.test_file,
                            r.caller_module,
                            r.hop_distance,
                            ctx.diff.merge_base.chars().take(10).collect::<String>(),
                            r.exit_code,
                            snippet
                        ),
                        remediation: Some(format!(
                            "Verify `{}` on the base branch to separate pre-existing failures from PR regressions.",
                            r.test_file
                        )),
                        witness: None,
                    });
                } else if r.inconclusive {
                    findings.push(PrGateFinding {
                        category: "impact".to_string(),
                        code: "IMPACT_TEST_INCONCLUSIVE".to_string(),
                        severity: "warning".to_string(),
                        file: r.test_file.clone(),
                        line: None,
                        symbol: Some(r.caller_module.clone()),
                        message: format!(
                            "Caller impact test `{}` (via `{}`, hop={}) was inconclusive (exit {}): {}",
                            r.test_file, r.caller_module, r.hop_distance, r.exit_code, snippet
                        ),
                        remediation: Some(format!(
                            "Re-run `{}` locally to confirm no cross-module regression.",
                            r.test_file
                        )),
                        witness: None,
                    });
                } else {
                    findings.push(PrGateFinding {
                        category: "impact".to_string(),
                        code: "CROSS_MODULE_REGRESSION".to_string(),
                        severity: "error".to_string(),
                        file: r.test_file.clone(),
                        line: None,
                        symbol: Some(r.caller_module.clone()),
                        message: format!(
                            "Cross-module caller test `{}` (via `{}`, hop={}) FAILED (exit {}): {}",
                            r.test_file, r.caller_module, r.hop_distance, r.exit_code, snippet
                        ),
                        remediation: Some(format!(
                            "Fix the breaking behavior affecting caller `{}` and verify `{}` passes.",
                            r.caller_module, r.test_file
                        )),
                        witness: None,
                    });
                }
            }
        }
        runs
    } else {
        Vec::new()
    };

    if ctx.effective_worktree_mode
        && !opts.mutate_paths.is_empty()
        && !reverified_passed_tests.is_empty()
    {
        findings.retain(|f| {
            if f.code != "TEST_DRIFT_AFTER_VERIFY" {
                return true;
            }
            let nf = normalize_rel_path(&f.file);
            !(reverified_passed_tests.contains(&nf) && !reverified_failed_tests.contains(&nf))
        });
    }

    impact_test_results
}

/// Commits `SessionState` seals ATOMICALLY only when ALL layers passed (`errors == 0`),
/// ZERO waivers were applied (`waivers_applied_empty`), and an active session exists on disk.
pub(super) fn commit_session_seals_if_clean(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    errors: usize,
    waivers_applied_empty: bool,
    pending_seals: Vec<PendingSessionSeal>,
) {
    if errors == 0
        && waivers_applied_empty
        && opts.record_session_if_present
        && !pending_seals.is_empty()
        && SessionState::exists_on_disk(&ctx.repo_root)
    {
        let mut state = SessionState::load(&ctx.repo_root);
        for (norm_src, short_sym, full_name, grade_tag, ast_sha, is_file_tgt) in pending_seals {
            let sealed = format!("{}:{}", grade_tag, ast_sha);
            state
                .verified_targets
                .insert(format!("{}::{}", norm_src, short_sym), sealed.clone());
            state
                .verified_targets
                .insert(format!("{}::{}", norm_src, full_name), sealed.clone());
            if is_file_tgt {
                state.verified_targets.insert(norm_src, sealed);
            }
        }
        let _ = state.save(&ctx.repo_root);
    }
}
