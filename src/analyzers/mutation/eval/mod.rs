//! Thin mutation-evaluation orchestrator (`<= 270` prod LOC, `<= 220`L fn): coordinates target
//! prep, Rust schemata, parallel sandbox pool, sequential/Protocol v1 loop, and finalization.

mod finalize;
mod pool;
mod py_fast;
mod rust_fast;
mod seq;
mod target;

use crate::analyzers::ast_index::read_bounded_source_file;
use crate::analyzers::mutation::eval_types::{
    EvalMutationsArgs, is_rust_test_target, mutation_gate_error, resolve_effective_jobs,
};
use crate::analyzers::mutation::invocation::test_content_has_assertions;
use crate::analyzers::mutation::operators::{
    collect_fallback_mutants_for_protocol, collect_mutants_for_target_prioritized,
};
use crate::analyzers::mutation::probe::{
    effective_min_timeout_for_lang, evaluate_entry_trap_verdict,
};
use crate::analyzers::mutation::runners::{
    ProtocolStatus, RunnerPhase, has_external_runner, has_protocol_runner_for_ext,
    is_vitest_runner_for_test_target, run_test_runner_structured,
};
use crate::analyzers::mutation::sandbox::{
    FileRestoreGuard, MutationSandbox, RepoMutationLockGuard,
};
use crate::foundation::fs_util::sanitize_repo_relative_path;
use crate::foundation::types::{MutantSpec, MutationGateResult};
use pool::{ParallelPoolCtx, try_run_parallel_pool};
use seq::{SequentialEvalCtx, run_sequential_eval};
use std::collections::VecDeque;
use std::path::Path;
use std::time::Instant;
use target::{PreparedEvalTarget, build_zero_mutants_result, prepare_eval_target};

pub(crate) use finalize::finalize_mutation_gate_result;
pub(crate) use py_fast::{PyFastOutcome, run_python_inprocess_batch_eval};
pub(crate) use rust_fast::{
    RustSchemataRawOutcome, run_rust_schemata_raw, warmup_rust_sandbox_and_measure_baseline,
};

fn resolve_eval_baseline_ms(
    args: &EvalMutationsArgs<'_>,
    prep: &PreparedEvalTarget,
    active_sandbox: Option<&MutationSandbox>,
    run_root: &Path,
    ext_runner: bool,
) -> Result<u64, Box<MutationGateResult>> {
    if let Some(sb) = active_sandbox
        && !prep.is_protocol_fallback
        && is_rust_test_target(args.test_target)
        && !ext_runner
        && !args.rust_sandbox_warmed
    {
        return warmup_rust_sandbox_and_measure_baseline(
            sb,
            args.repo_path,
            args.test_target,
            args.pytest_args,
            &prep.cfg.runners,
        )
        .map_err(|err| Box::new(mutation_gate_error("sandbox_error", err, prep.sb_tier.clone(), None)));
    }
    if let Some(ms) = args.baseline_ms_opt {
        return Ok(ms.max(1));
    }
    let t0 = Instant::now();
    let b_res = run_test_runner_structured(
        run_root,
        args.repo_path,
        args.test_target,
        Some(&prep.safe_source_rel),
        prep.target_symbol_hint.as_deref(),
        None,
        args.pytest_args,
        &prep.cfg.runners,
        Some(prep.cfg.runners.max_timeout_ms),
        RunnerPhase::Baseline,
        active_sandbox,
    );
    if b_res.protocol_status == Some(ProtocolStatus::InfraError) {
        return Err(Box::new(mutation_gate_error(
            "infra_error",
            format!("PROTOCOL_BASELINE_INFRA_ERROR: {}", b_res.output),
            prep.sb_tier.clone(),
            Some("sequential"),
        )));
    }
    if !b_res.passed {
        return Err(Box::new(mutation_gate_error(
            "baseline_failed",
            format!(
                "BASELINE_FAILED (exit {}): {}",
                b_res.exit_code,
                b_res.output.lines().take(4).collect::<Vec<_>>().join(" | ")
            ),
            prep.sb_tier.clone(),
            Some("sequential"),
        )));
    }
    Ok((t0.elapsed().as_millis() as u64).max(1))
}

pub(crate) fn evaluate_mutations_with_sandbox(args: EvalMutationsArgs<'_>) -> MutationGateResult {
    let prep = match prepare_eval_target(
        args.repo_path, args.target_id, args.source_file, args.allowed_lines,
        args.trust_repo_config, args.config_override, has_protocol_runner_for_ext,
    ) {
        Ok(p) => p,
        Err(err_res) => return *err_res,
    };

    let effective_max = args.max_mutants.max(1);
    let max_total_runs = effective_max.saturating_mul(2);
    let specs: Vec<MutantSpec> = if prep.is_protocol_fallback {
        collect_fallback_mutants_for_protocol(
            &prep.original_code, prep.start_line, prep.end_line,
            effective_max, prep.expanded_hunk.as_ref(), args.prioritize_critical,
        )
    } else {
        collect_mutants_for_target_prioritized(
            &prep.original_code, Some(&prep.safe_source_rel), prep.src_lang,
            prep.start_line, prep.end_line, effective_max,
            prep.expanded_hunk.as_ref(), args.prioritize_critical,
        )
    };

    if specs.is_empty() {
        let raw_tf = args.test_target.split("::").next().unwrap_or(args.test_target);
        let has_assertions = sanitize_repo_relative_path(args.repo_path, raw_tf)
            .and_then(|safe_tf| {
                read_bounded_source_file(&args.repo_path.join(&safe_tf))
                    .map(|tc| test_content_has_assertions(&tc, &safe_tf))
            })
            .unwrap_or(false);
        return build_zero_mutants_result(&prep, has_assertions, args.entry_trap_passed);
    }

    let _repo_lock = if prep.cfg.runners.sandbox {
        None
    } else {
        match RepoMutationLockGuard::try_acquire(args.repo_path) {
            Ok(guard) => Some(guard),
            Err(err) => {
                return mutation_gate_error("lock_error", format!("LOCK_ERROR (fail-closed): {}", err), prep.sb_tier, None);
            }
        }
    };
    let owned_sandbox = if prep.cfg.runners.sandbox && args.shared_sandbox.is_none() {
        match MutationSandbox::create(args.repo_path) {
            Ok(sb) => Some(sb),
            Err(err) => {
                return mutation_gate_error("sandbox_error", format!("SANDBOX_ERROR (fail-closed, live tree untouched): {}", err), prep.sb_tier, None);
            }
        }
    } else {
        None
    };
    let active_sandbox: Option<&MutationSandbox> = args.shared_sandbox.or(owned_sandbox.as_ref());
    let ext_runner = has_external_runner(&prep.cfg.runners, Some(&prep.safe_source_rel), args.test_target);

    if args.allow_rust_schemata
        && !prep.is_protocol_fallback
        && prep.lang == "rust"
        && is_rust_test_target(args.test_target)
        && !ext_runner
        && !prep.is_file_target
        && let (Some(sb), Some(fn_span)) = (active_sandbox, prep.matched_fn.as_ref())
    {
        match run_rust_schemata_raw(
            sb, args.repo_path, &prep.safe_source_rel, args.test_target,
            &prep.original_code, fn_span, &specs, false, &prep.cfg.runners, evaluate_entry_trap_verdict,
        ) {
            RustSchemataRawOutcome::Completed { acc, compile_ms, bin_baseline_ms, bin_timeout_ms, .. } => {
                return finalize_mutation_gate_result(
                    args.repo_path, args.target_id, &prep.safe_source_rel, args.test_target,
                    "rust", &prep.original_code, Some(fn_span), args.read_only, prep.sb_tier,
                    "rust_schemata", bin_baseline_ms, Some(compile_ms), bin_timeout_ms, Some(sb),
                    &prep.cfg.runners, args.enable_witness, acc,
                );
            }
            RustSchemataRawOutcome::FatalError(err) => {
                return mutation_gate_error("sandbox_error", err, prep.sb_tier, None);
            }
            RustSchemataRawOutcome::Fallback | RustSchemataRawOutcome::Pseudosweep => {}
        }
    }

    let _restore_guard = active_sandbox.is_none().then(|| {
        FileRestoreGuard::new(prep.abs_source.clone(), prep.original_code.clone())
    });
    let run_root: &Path = active_sandbox.map(MutationSandbox::path).unwrap_or(args.repo_path);
    let mut_source_path = run_root.join(&prep.safe_source_rel);

    let baseline_ms = match resolve_eval_baseline_ms(&args, &prep, active_sandbox, run_root, ext_runner) {
        Ok(ms) => ms,
        Err(err_res) => return *err_res,
    };
    let effective_min_ms = effective_min_timeout_for_lang(&prep.lang, &prep.cfg.runners);
    let mutant_timeout_ms = baseline_ms
        .saturating_mul(prep.cfg.runners.timeout_multiplier)
        .clamp(effective_min_ms, prep.cfg.runners.max_timeout_ms);

    let mut queue: VecDeque<MutantSpec> = specs.into();
    let effective_jobs = resolve_effective_jobs(prep.cfg.runners.jobs, args.jobs_override);
    let can_parallel_tier1 = effective_jobs > 1
        && active_sandbox.is_some()
        && !prep.is_protocol_fallback
        && matches!(prep.lang.as_str(), "python" | "javascript" | "typescript" | "go")
        && !is_rust_test_target(args.test_target)
        && !ext_runner
        && active_sandbox.is_none_or(|sb| !is_vitest_runner_for_test_target(sb.path(), args.test_target))
        && queue.len() > 1;

    if can_parallel_tier1 && let Some(primary_sb) = active_sandbox {
        let pool_ctx = ParallelPoolCtx {
            repo_path: args.repo_path, primary_sb, shared_worker_pool: args.shared_worker_pool,
            safe_source_rel: &prep.safe_source_rel, original_code: &prep.original_code,
            src_lang: prep.src_lang, lang: &prep.lang, start_line: prep.start_line,
            end_line: prep.end_line, expanded_hunk: prep.expanded_hunk.as_ref(),
            test_target: args.test_target, pytest_args: args.pytest_args,
            runners_cfg: &prep.cfg.runners, sb_tier: prep.sb_tier.clone(), effective_jobs,
            effective_max, max_total_runs, baseline_ms, mutant_timeout_ms,
            prioritize_critical: args.prioritize_critical,
        };
        match try_run_parallel_pool(&pool_ctx, &mut queue) {
            Ok(Some(acc)) => {
                return finalize_mutation_gate_result(
                    args.repo_path, args.target_id, &prep.safe_source_rel, args.test_target,
                    &prep.lang, &prep.original_code, prep.matched_fn.as_ref(), args.read_only,
                    prep.sb_tier, "parallel_sandbox", baseline_ms, None, mutant_timeout_ms,
                    active_sandbox, &prep.cfg.runners, args.enable_witness, acc,
                );
            }
            Ok(None) => {}
            Err(err_res) => return *err_res,
        }
    }

    let seq_ctx = SequentialEvalCtx {
        repo_path: args.repo_path, run_root, active_sandbox, safe_source_rel: &prep.safe_source_rel,
        mut_source_path: &mut_source_path, original_code: &prep.original_code, src_lang: prep.src_lang,
        lang: &prep.lang, is_protocol_fallback: prep.is_protocol_fallback,
        target_symbol: prep.target_symbol_hint.as_deref(), start_line: prep.start_line,
        end_line: prep.end_line, expanded_hunk: prep.expanded_hunk.as_ref(),
        test_target: args.test_target, pytest_args: args.pytest_args, runners_cfg: &prep.cfg.runners,
        sb_tier: prep.sb_tier.clone(), effective_max, max_total_runs, baseline_ms,
        mutant_timeout_ms, prioritize_critical: args.prioritize_critical,
    };
    let acc = match run_sequential_eval(&seq_ctx, &mut queue) {
        Ok(a) => a,
        Err(err_res) => return *err_res,
    };
    finalize_mutation_gate_result(
        args.repo_path, args.target_id, &prep.safe_source_rel, args.test_target,
        &prep.lang, &prep.original_code, prep.matched_fn.as_ref(), args.read_only,
        prep.sb_tier, "sequential", baseline_ms, None, mutant_timeout_ms, active_sandbox,
        &prep.cfg.runners, args.enable_witness, acc,
    )
}
