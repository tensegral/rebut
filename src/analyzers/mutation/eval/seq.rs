//! Sequential & Open JSON Runner Protocol v1 mutant evaluation loop (`<= 6/6` fan-out).
//!
//! Short-circuits immediately (fail-fast) on the first `ProtocolStatus::InfraError` so
//! broken adapters never burn time or get credited as mutant kills.

use crate::analyzers::mutation::eval_types::MutantEvalAccumulator;
use crate::analyzers::mutation::operators::{
    collect_fallback_mutants_for_protocol, collect_mutants_for_target_prioritized,
};
use crate::analyzers::mutation::runners::{RunnerPhase, run_test_runner_structured};
use crate::analyzers::mutation::sandbox::{MutationSandbox, write_file_replacing};
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{MutantSpec, MutationGateResult};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::Instant;

pub(crate) struct SequentialEvalCtx<'a> {
    pub(crate) repo_path: &'a Path,
    pub(crate) run_root: &'a Path,
    pub(crate) active_sandbox: Option<&'a MutationSandbox>,
    pub(crate) safe_source_rel: &'a str,
    pub(crate) mut_source_path: &'a Path,
    pub(crate) original_code: &'a str,
    pub(crate) src_lang: Option<&'static str>,
    pub(crate) lang: &'a str,
    pub(crate) is_protocol_fallback: bool,
    pub(crate) target_symbol: Option<&'a str>,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) expanded_hunk: Option<&'a HashSet<usize>>,
    pub(crate) test_target: &'a str,
    pub(crate) pytest_args: Option<&'a str>,
    pub(crate) runners_cfg: &'a RunnersConfig,
    pub(crate) sb_tier: Option<String>,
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
        execution_mode: Some("sequential".to_string()),
        t0_budget_note: None,
    })
}

pub(crate) fn run_sequential_eval(
    ctx: &SequentialEvalCtx<'_>,
    queue: &mut VecDeque<MutantSpec>,
) -> Result<MutantEvalAccumulator, Box<MutationGateResult>> {
    let mut acc = MutantEvalAccumulator::default();
    let mut seen_candidates: HashSet<(usize, String, String)> = HashSet::new();
    let mut backfill_loaded = false;

    while acc.viable_count < ctx.effective_max && acc.runs_executed < ctx.max_total_runs {
        let Some(spec) = queue.pop_front() else {
            if !backfill_loaded && acc.stillborn > 0 {
                backfill_loaded = true;
                let backfill_pool = if ctx.is_protocol_fallback {
                    collect_fallback_mutants_for_protocol(
                        ctx.original_code,
                        ctx.start_line,
                        ctx.end_line,
                        ctx.max_total_runs,
                        ctx.expanded_hunk,
                        ctx.prioritize_critical,
                    )
                } else {
                    collect_mutants_for_target_prioritized(
                        ctx.original_code,
                        Some(ctx.safe_source_rel),
                        ctx.src_lang,
                        ctx.start_line,
                        ctx.end_line,
                        ctx.max_total_runs,
                        ctx.expanded_hunk,
                        ctx.prioritize_critical,
                    )
                };
                queue.extend(backfill_pool);
                continue;
            }
            break;
        };

        let cand_key = (spec.line, spec.mutation.clone(), spec.mutated_line.clone());
        if !seen_candidates.insert(cand_key) {
            continue;
        }

        let write_res = if let Some(sb) = ctx.active_sandbox {
            sb.overwrite_rel(ctx.safe_source_rel, &spec.mutated_source)
                .map(|_| ())
        } else {
            write_file_replacing(ctx.mut_source_path, &spec.mutated_source)
        };
        if let Err(err) = write_res {
            return Err(sandbox_err(
                acc,
                ctx.sb_tier.clone(),
                format!("SANDBOX_WRITE_ERROR (fail-closed): {}", err),
            ));
        }

        let t_mut = Instant::now();
        let exec_res = run_test_runner_structured(
            ctx.run_root,
            ctx.repo_path,
            ctx.test_target,
            Some(ctx.safe_source_rel),
            ctx.target_symbol,
            Some(spec.mutant_id),
            ctx.pytest_args,
            ctx.runners_cfg,
            Some(ctx.mutant_timeout_ms),
            RunnerPhase::Mutant,
            ctx.active_sandbox,
        );
        let duration_ms = t_mut.elapsed().as_millis() as u64;

        let restore_res = if let Some(sb) = ctx.active_sandbox {
            sb.restore_rel(ctx.safe_source_rel, ctx.original_code)
                .map(|_| ())
        } else {
            write_file_replacing(ctx.mut_source_path, ctx.original_code)
        };
        if let Err(err) = restore_res {
            return Err(sandbox_err(
                acc,
                ctx.sb_tier.clone(),
                format!("SANDBOX_RESTORE_ERROR (fail-closed): {}", err),
            ));
        }

        let is_protocol_infra = acc.record_structured_outcome(
            &spec,
            ctx.lang,
            ctx.test_target,
            duration_ms,
            &exec_res,
            ctx.baseline_ms,
            ctx.mutant_timeout_ms,
        );
        if is_protocol_infra {
            break;
        }
    }

    Ok(acc)
}
