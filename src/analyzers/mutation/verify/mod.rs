//! Thin orchestrator for `verify_proof_with_verify_options` (`<= 270` prod LOC, `<= 220`L fn).

mod baseline;
mod fast_paths;
mod finalize;
mod ledger;
mod resolve;

use crate::analyzers::ast_index::{read_bounded_source_file, resolve_source_file};
use crate::analyzers::mutation::eval::evaluate_mutations_with_sandbox;
use crate::analyzers::mutation::eval_types::{
    EvalMutationsArgs, VerifyProofOptions, build_verify_proof_consolidated_verdict,
    expand_hunk_lines, is_rust_test_target, load_effective_mutation_config, sandbox_tier_label,
    verify_proof_error,
};
use crate::analyzers::mutation::invocation::test_content_has_assertions;
use crate::analyzers::mutation::probe::build_entry_trap_source;
use crate::analyzers::mutation::py_batch::is_py_batch_disabled;
use crate::analyzers::mutation::runners::has_external_runner;
use crate::analyzers::mutation::sandbox::{MutationSandbox, RepoMutationLockGuard};
use crate::analyzers::mutation::t0_budget::{T0BudgetDecision, evaluate_t0_budget};
use crate::foundation::fs_util::sanitize_repo_relative_path;
use crate::foundation::types::VerifyProofResult;
use baseline::run_structured_baseline;
use fast_paths::{VerifyFastPathsArgs, run_verify_fast_paths};
use finalize::{FinalizeProofArgs, finalize_verify_proof_result};
use ledger::record_none_grade_audit;
use resolve::resolve_proof_target_meta;
use std::collections::HashSet;
use std::path::Path;

fn build_skip_slow_baseline_result(
    target_id: &str,
    test_target: &str,
    sb_tier: Option<String>,
    t0_budget_note: Option<String>,
) -> VerifyProofResult {
    let note = t0_budget_note.clone().unwrap_or_default();
    let mut res = VerifyProofResult {
        status: "success".to_string(),
        track: "rust_native".to_string(),
        proof_status: "pass".to_string(),
        proof_grade: "SKIPPED_SLOW_BASELINE".to_string(),
        target_id: target_id.to_string(),
        test_target: test_target.to_string(),
        pytest_passed: true,
        pytest_returncode: 0,
        message: format!("SKIPPED_SLOW_BASELINE: {}", note),
        covered_fraction: 0.0,
        covered_lines: Vec::new(),
        covered_line_count: 0,
        function_line_count: 1,
        mutation_proof: None,
        sandbox_tier: sb_tier,
        consolidated_verdict: None,
        t0_budget_note,
    };
    res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
    res
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_proof_with_verify_options(
    repo_path: &Path,
    target_id: &str,
    test_target: &str,
    source_file: Option<&str>,
    mutation_check: bool,
    max_mutants: usize,
    pytest_args: Option<&str>,
    opts: VerifyProofOptions<'_>,
) -> VerifyProofResult {
    if let Some(explicit_src) = source_file
        && !explicit_src.trim().is_empty()
        && sanitize_repo_relative_path(repo_path, explicit_src).is_none()
    {
        return verify_proof_error(
            target_id, test_target, false, 1,
            format!("Security boundary violation: rejected unsafe source_file path '{}'", explicit_src),
        );
    }
    let raw_test_file = test_target.split("::").next().unwrap_or(test_target);
    let Some(safe_test_rel) = sanitize_repo_relative_path(repo_path, raw_test_file) else {
        return verify_proof_error(
            target_id, test_target, false, 1,
            format!("Security boundary violation: rejected unsafe test_target path '{}'", test_target),
        );
    };

    let cfg = match load_effective_mutation_config(repo_path, opts.trust_repo_config, opts.config_override) {
        Ok(c) => c,
        Err(err) => {
            return verify_proof_error(target_id, test_target, false, 1, format!("INVALID_REBUT_TOML: {}", err));
        }
    };
    let sb_tier = sandbox_tier_label(&cfg.runners);
    let _repo_lock = if cfg.runners.sandbox {
        None
    } else {
        match RepoMutationLockGuard::try_acquire(repo_path) {
            Ok(guard) => Some(guard),
            Err(err) => {
                let mut res = verify_proof_error(target_id, test_target, false, 1, format!("LOCK_ERROR (fail-closed): {}", err));
                res.sandbox_tier = sb_tier;
                return res;
            }
        }
    };
    let resolved_source = resolve_source_file(repo_path, target_id, source_file).unwrap_or_default();

    let use_sandbox_baseline = cfg.runners.sandbox && cfg.runners.sandbox_baseline;
    let mut owned_sandbox: Option<MutationSandbox> =
        if use_sandbox_baseline && opts.shared_sandbox.is_none() {
            match MutationSandbox::create(repo_path) {
                Ok(sb) => Some(sb),
                Err(err) => {
                    let mut res = verify_proof_error(
                        target_id, test_target, false, 1,
                        format!("SANDBOX_ERROR (fail-closed, live tree untouched): {}", err),
                    );
                    res.sandbox_tier = sb_tier;
                    return res;
                }
            }
        } else {
            None
        };

    let (mut baseline_ms, runner_notes) = if let Some(cached_ms) = opts.cached_baseline_ms {
        (cached_ms.max(1), Vec::new())
    } else {
        match run_structured_baseline(
            repo_path, target_id, test_target, source_file, &resolved_source, pytest_args,
            &cfg.runners, use_sandbox_baseline, opts.shared_sandbox.or(owned_sandbox.as_ref()),
            sb_tier.clone(), opts.read_only, opts.apply_t0_budget,
        ) {
            Ok(pair) => pair,
            Err(err_res) => return *err_res,
        }
    };

    let mut effective_max_mutants = max_mutants.max(1);
    let mut effective_prioritize_critical = opts.prioritize_critical;
    let mut t0_budget_note: Option<String> = None;
    if opts.apply_t0_budget && mutation_check {
        let decision = evaluate_t0_budget(baseline_ms, effective_max_mutants, &cfg.runners, opts.strictness);
        t0_budget_note = decision.format_note();
        match decision {
            T0BudgetDecision::Full { .. } => {}
            T0BudgetDecision::Capped { effective_max_mutants: cap, prioritize_critical: prio, .. } => {
                effective_max_mutants = cap;
                effective_prioritize_critical = effective_prioritize_critical || prio;
            }
            T0BudgetDecision::SkipSlowBaseline { .. } => {
                return build_skip_slow_baseline_result(target_id, test_target, sb_tier, t0_budget_note);
            }
        }
    }

    let test_content = read_bounded_source_file(&repo_path.join(&safe_test_rel)).unwrap_or_default();
    let mut meta = resolve_proof_target_meta(
        repo_path, target_id, &resolved_source, &safe_test_rel, &test_content, &cfg.runners, mutation_check,
    );
    let can_run_entry_probe = !meta.is_file_target
        && !meta.is_protocol_fallback
        && meta.src_content_opt.as_deref().zip(meta.matched_fn.as_ref()).is_some_and(|(sc, fn_span)| {
            build_entry_trap_source(sc, &resolved_source, &meta.lang, fn_span).is_some()
        });
    let needs_shared_sandbox = cfg.runners.sandbox && (can_run_entry_probe || mutation_check);
    if needs_shared_sandbox && opts.shared_sandbox.is_none() && owned_sandbox.is_none() {
        match MutationSandbox::create(repo_path) {
            Ok(sb) => owned_sandbox = Some(sb),
            Err(err) => {
                let mut res = verify_proof_error(
                    target_id, test_target, true, 0,
                    format!("SANDBOX_ERROR (fail-closed, live tree untouched): {}", err),
                );
                res.sandbox_tier = sb_tier;
                return res;
            }
        }
    }
    let shared_sandbox = opts.shared_sandbox.or(owned_sandbox.as_ref());
    let ext_runner = has_external_runner(
        &cfg.runners,
        if resolved_source.is_empty() { source_file } else { Some(resolved_source.as_str()) },
        test_target,
    );
    let expanded_hunk_for_fn: Option<HashSet<usize>> = meta
        .src_content_opt
        .as_deref()
        .zip(meta.matched_fn.as_ref())
        .and_then(|(sc, fn_span)| expand_hunk_lines(opts.allowed_lines, sc, fn_span.start, fn_span.end));

    let fp = run_verify_fast_paths(&VerifyFastPathsArgs {
        repo_path, target_id, resolved_source: &resolved_source, test_target,
        lang: &meta.lang, is_file_target: meta.is_file_target, is_rust_test: is_rust_test_target(test_target),
        ext_runner, py_batch_enabled: !is_py_batch_disabled(), mutation_check, needs_shared_sandbox,
        can_run_entry_probe, read_only: opts.read_only, enable_witness: opts.enable_witness,
        prioritize_critical: effective_prioritize_critical, max_mutants: effective_max_mutants,
        jobs_override: opts.jobs_override, pytest_args, runners_cfg: &cfg.runners,
        sb_tier: sb_tier.clone(), shared_sandbox, src_content: meta.src_content_opt.as_deref(),
        matched_fn: meta.matched_fn.as_ref(), expanded_hunk: expanded_hunk_for_fn.as_ref(), baseline_ms,
    });
    if let Some(err) = fp.fatal_error {
        let mut res = verify_proof_error(target_id, test_target, true, 0, err);
        res.sandbox_tier = sb_tier;
        return res;
    }
    baseline_ms = fp.baseline_ms;
    if let Some(inv) = fp.target_invoked_override {
        meta.target_invoked = inv;
    }

    if !meta.target_invoked {
        let none_msg = if fp.pseudosweep_rejected {
            format!("Runtime proof FAILED (PSEUDOSWEEP): Test '{}' passed even with entry-trap injected into target '{}' — target was never executed at runtime (mocked SUT or unreachable branch).", test_target, target_id)
        } else {
            format!("Runtime proof FAILED: Test '{}' passed but did NOT invoke target '{}' (directly, within 6 call-graph hops, or via runtime entry-trap probe).", test_target, target_id)
        };
        if !opts.read_only {
            record_none_grade_audit(repo_path, &resolved_source, source_file, target_id, test_target, &none_msg);
        }
        let mut res = VerifyProofResult {
            status: "success".to_string(), track: "rust_native".to_string(),
            proof_status: "fail".to_string(), proof_grade: "NONE".to_string(),
            target_id: target_id.to_string(), test_target: test_target.to_string(),
            pytest_passed: true, pytest_returncode: 0, message: none_msg,
            covered_fraction: 0.0, covered_lines: Vec::new(), covered_line_count: 0,
            function_line_count: 1, mutation_proof: None, sandbox_tier: sb_tier,
            consolidated_verdict: None, t0_budget_note,
        };
        res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
        return res;
    }

    let Some(src_content) = meta.src_content_opt else {
        let mut res = verify_proof_error(target_id, test_target, true, 0, format!("Source file not found or exceeds 1MB limit for target '{}'.", target_id));
        res.sandbox_tier = sb_tier;
        return res;
    };
    if !meta.is_protocol_fallback
        && ((target_id.trim().starts_with("FUNC:") && meta.matched_fn.is_none())
            || (!meta.is_file_target && meta.matched_fn.is_none() && !meta.has_class))
    {
        let mut res = verify_proof_error(target_id, test_target, true, 0, format!("Target '{}' not found in source file '{}'.", target_id, resolved_source));
        res.sandbox_tier = sb_tier;
        return res;
    }

    let mutation_res = mutation_check.then(|| {
        fp.precomputed_result.unwrap_or_else(|| {
            evaluate_mutations_with_sandbox(EvalMutationsArgs {
                repo_path, target_id, source_file: &resolved_source, test_target,
                max_mutants: effective_max_mutants, pytest_args, baseline_ms_opt: Some(baseline_ms),
                shared_sandbox, rust_sandbox_warmed: fp.rust_sandbox_warmed,
                entry_trap_passed: meta.target_invoked, read_only: opts.read_only,
                jobs_override: opts.jobs_override, allow_rust_schemata: false,
                allowed_lines: opts.allowed_lines, enable_witness: opts.enable_witness,
                shared_worker_pool: opts.shared_worker_pool, trust_repo_config: opts.trust_repo_config,
                prioritize_critical: effective_prioritize_critical, config_override: Some(&cfg),
            })
        })
    });

    finalize_verify_proof_result(FinalizeProofArgs {
        repo_path, cfg: &cfg, target_id, resolved_source: &resolved_source, safe_test_rel: &safe_test_rel,
        test_target, lang: &meta.lang, short_sym: &meta.short_sym, is_file_target: meta.is_file_target,
        is_protocol_fallback: meta.is_protocol_fallback, matched_fn: meta.matched_fn.as_ref(),
        src_content: &src_content, test_content: &test_content,
        has_assertions: test_content_has_assertions(&test_content, &safe_test_rel),
        target_invoked: meta.target_invoked, entry_trap_confirmed: fp.entry_trap_confirmed,
        transitive_slice_info: meta.transitive_slice_info.as_ref(), allowed_lines: opts.allowed_lines,
        mutation_res, runner_notes: &runner_notes, sb_tier, t0_budget_note, read_only: opts.read_only,
    })
}
