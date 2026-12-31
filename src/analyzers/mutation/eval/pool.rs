//! Parallel Tier-1 sandbox worker pool (`Python`, `JS/TS` excl. Vitest, `Go`) with
//! sequential timeout re-verification to eliminate CPU-contention false kills (`<= 6/6`).

use crate::analyzers::mutation::eval_types::MutantEvalAccumulator;
use crate::analyzers::mutation::operators::collect_mutants_for_target_prioritized;
use crate::analyzers::mutation::runners::{RunnerPhase, run_test_runner_with_phase};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{MutantSpec, MutationGateResult};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::Instant;

pub(crate) struct ParallelPoolCtx<'a> {
    pub(crate) repo_path: &'a Path,
    pub(crate) primary_sb: &'a MutationSandbox,
    pub(crate) shared_worker_pool: Option<&'a [MutationSandbox]>,
    pub(crate) safe_source_rel: &'a str,
    pub(crate) original_code: &'a str,
    pub(crate) src_lang: Option<&'static str>,
    pub(crate) lang: &'a str,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) expanded_hunk: Option<&'a HashSet<usize>>,
    pub(crate) test_target: &'a str,
    pub(crate) pytest_args: Option<&'a str>,
    pub(crate) runners_cfg: &'a RunnersConfig,
    pub(crate) sb_tier: Option<String>,
    pub(crate) effective_jobs: usize,
    pub(crate) effective_max: usize,
    pub(crate) max_total_runs: usize,
    pub(crate) baseline_ms: u64,
    pub(crate) mutant_timeout_ms: u64,
    pub(crate) prioritize_critical: bool,
}

fn sandbox_err(
    acc: MutantEvalAccumulator,
    sb_tier: Option<String>,
    msg: String,
) -> Box<MutationGateResult> {
    Box::new(MutationGateResult {
        status: "error".to_string(),
        mutation_gate_status: "sandbox_error".to_string(),
        mutants_total: acc.viable_count,
        mutants_killed: acc.killed,
        mutants_survived: acc.survived,
        mutation_score: None,
        proof_grade: "FAILED".to_string(),
        message: msg,
        details: acc.details,
        causal_reflexion: None,
        sandbox_tier: sb_tier,
        execution_mode: Some("parallel_sandbox".to_string()),
        t0_budget_note: None,
    })
}

fn build_worker_slots<'a>(
    ctx: &ParallelPoolCtx<'a>,
    queue_len: usize,
    owned_extra: &'a mut Vec<MutationSandbox>,
) -> Vec<&'a MutationSandbox> {
    let target_pool = ctx.effective_jobs.min(ctx.effective_max).min(queue_len);
    if let Some(ext_pool) = ctx.shared_worker_pool {
        return std::iter::once(ctx.primary_sb)
            .chain(ext_pool.iter().take(target_pool.saturating_sub(1)))
            .collect();
    }
    owned_extra.reserve(target_pool.saturating_sub(1));
    for _ in 1..target_pool {
        let t_clone = Instant::now();
        match MutationSandbox::create(ctx.repo_path) {
            Ok(sb) => {
                let clone_ms = t_clone.elapsed().as_millis();
                owned_extra.push(sb);
                if clone_ms > 500 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    std::iter::once(ctx.primary_sb)
        .chain(owned_extra.iter())
        .collect()
}

/// Runs parallel Tier-1 sandbox mutation when `>= 2` worker slots are available.
/// Returns `Ok(None)` when only 1 slot is available so caller falls through to `eval/seq.rs`.
pub(crate) fn try_run_parallel_pool(
    ctx: &ParallelPoolCtx<'_>,
    queue: &mut VecDeque<MutantSpec>,
) -> Result<Option<MutantEvalAccumulator>, Box<MutationGateResult>> {
    let mut owned_extra: Vec<MutationSandbox> = Vec::new();
    let slots = build_worker_slots(ctx, queue.len(), &mut owned_extra);
    if slots.len() <= 1 {
        return Ok(None);
    }

    let mut acc = MutantEvalAccumulator::default();
    let mut seen_candidates: HashSet<(usize, String, String)> = HashSet::new();
    let mut backfill_loaded = false;

    while acc.viable_count < ctx.effective_max && acc.runs_executed < ctx.max_total_runs {
        let batch_cap = slots
            .len()
            .min(ctx.effective_max - acc.viable_count)
            .min(ctx.max_total_runs - acc.runs_executed);
        let mut batch: Vec<MutantSpec> = Vec::with_capacity(batch_cap);
        while batch.len() < batch_cap {
            let Some(spec) = queue.pop_front() else {
                if !backfill_loaded && acc.stillborn > 0 {
                    backfill_loaded = true;
                    let backfill_pool = collect_mutants_for_target_prioritized(
                        ctx.original_code,
                        Some(ctx.safe_source_rel),
                        ctx.src_lang,
                        ctx.start_line,
                        ctx.end_line,
                        ctx.max_total_runs,
                        ctx.expanded_hunk,
                        ctx.prioritize_critical,
                    );
                    queue.extend(backfill_pool);
                    continue;
                }
                break;
            };
            let cand_key = (spec.line, spec.mutation.clone(), spec.mutated_line.clone());
            if !seen_candidates.insert(cand_key) {
                continue;
            }
            batch.push(spec);
        }
        if batch.is_empty() {
            break;
        }

        type ParallelRunOutcome = Result<(u64, bool, i32, String), (&'static str, String)>;
        let batch_results: Vec<ParallelRunOutcome> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(batch.len());
            for (slot_idx, spec) in batch.iter().enumerate() {
                let sb = slots[slot_idx];
                handles.push(scope.spawn(move || {
                    if let Err(err) = sb.overwrite_rel(ctx.safe_source_rel, &spec.mutated_source) {
                        return Err(("SANDBOX_WRITE_ERROR", err));
                    }
                    let t_mut = Instant::now();
                    let (passed, code, output) = run_test_runner_with_phase(
                        sb.path(),
                        ctx.repo_path,
                        ctx.test_target,
                        ctx.pytest_args,
                        ctx.runners_cfg,
                        Some(ctx.mutant_timeout_ms),
                        RunnerPhase::ParallelMutant,
                        Some(sb),
                    );
                    let duration_ms = t_mut.elapsed().as_millis() as u64;
                    if let Err(err) = sb.restore_rel(ctx.safe_source_rel, ctx.original_code) {
                        return Err(("SANDBOX_RESTORE_ERROR", err));
                    }
                    Ok((duration_ms, passed, code, output))
                }));
            }
            handles
                .into_iter()
                .map(|h| match h.join() {
                    Ok(r) => r,
                    Err(_) => Err((
                        "SANDBOX_WORKER_PANIC",
                        "Parallel sandbox worker thread panicked".to_string(),
                    )),
                })
                .collect()
        });

        for (spec, outcome) in batch.into_iter().zip(batch_results) {
            let (mut duration_ms, mut passed, mut code, mut output) = match outcome {
                Ok(v) => v,
                Err((tag, err)) => {
                    return Err(sandbox_err(
                        acc,
                        ctx.sb_tier.clone(),
                        format!("{} (fail-closed): {}", tag, err),
                    ));
                }
            };
            if code == 124 {
                if let Err(err) = ctx
                    .primary_sb
                    .overwrite_rel(ctx.safe_source_rel, &spec.mutated_source)
                {
                    return Err(sandbox_err(
                        acc,
                        ctx.sb_tier.clone(),
                        format!("SANDBOX_WRITE_ERROR (fail-closed): {}", err),
                    ));
                }
                let t_recheck = Instant::now();
                let (r_pass, r_code, r_out) = run_test_runner_with_phase(
                    ctx.primary_sb.path(),
                    ctx.repo_path,
                    ctx.test_target,
                    ctx.pytest_args,
                    ctx.runners_cfg,
                    Some(ctx.mutant_timeout_ms),
                    RunnerPhase::Mutant,
                    Some(ctx.primary_sb),
                );
                duration_ms = t_recheck.elapsed().as_millis() as u64;
                if let Err(err) = ctx
                    .primary_sb
                    .restore_rel(ctx.safe_source_rel, ctx.original_code)
                {
                    return Err(sandbox_err(
                        acc,
                        ctx.sb_tier.clone(),
                        format!("SANDBOX_RESTORE_ERROR (fail-closed): {}", err),
                    ));
                }
                passed = r_pass;
                code = r_code;
                output = r_out;
            }
            acc.record_outcome(
                &spec,
                ctx.lang,
                ctx.test_target,
                duration_ms,
                passed,
                code,
                &output,
                ctx.baseline_ms,
                ctx.mutant_timeout_ms,
            );
        }
    }

    Ok(Some(acc))
}
