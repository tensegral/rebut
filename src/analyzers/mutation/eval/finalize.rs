//! Finalizes `MutantEvalAccumulator` into `MutationGateResult` (`infra_error`, `all_stillborn`,
//! `infra_timeout`, `BRONZE`, `SILVER`, `TITANIUM`) with lazy witness enrichment (`<= 6/6`).

use crate::analyzers::mutation::classify::diagnose_surviving_mutant;
use crate::analyzers::mutation::eval_types::MutantEvalAccumulator;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::analyzers::mutation::witness::enrich_surviving_mutants;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{FunctionSpan, MutationGateResult};
use std::path::Path;

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_mutation_gate_result(
    repo_path: &Path,
    target_id: &str,
    safe_source_rel: &str,
    test_target: &str,
    lang: &str,
    original_code: &str,
    matched_fn: Option<&FunctionSpan>,
    _read_only: bool,
    sb_tier: Option<String>,
    execution_mode: &'static str,
    baseline_ms: u64,
    rust_compile_ms: Option<u64>,
    mutant_timeout_ms: u64,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    enable_witness: bool,
    acc: MutantEvalAccumulator,
) -> MutationGateResult {
    let MutantEvalAccumulator {
        mut details,
        surviving_sources,
        killed,
        survived,
        infra_timeouts,
        infra_errors,
        stillborn,
        viable_count: valid_total,
        first_stillborn_snippet,
        first_infra_error,
        ..
    } = acc;

    if enable_witness
        && survived > 0
        && infra_errors == 0
        && let Err(restore_err) = enrich_surviving_mutants(
            repo_path,
            sandbox,
            runners_cfg,
            safe_source_rel,
            lang,
            original_code,
            matched_fn,
            test_target,
            baseline_ms,
            rust_compile_ms,
            &mut details,
            &surviving_sources,
        )
    {
        return MutationGateResult {
            status: "error".to_string(),
            mutation_gate_status: "sandbox_error".to_string(),
            mutants_total: valid_total,
            mutants_killed: killed,
            mutants_survived: survived,
            mutation_score: None,
            proof_grade: "FAILED".to_string(),
            message: restore_err,
            details,
            causal_reflexion: None,
            sandbox_tier: sb_tier,
            execution_mode: Some(execution_mode.to_string()),
            t0_budget_note: None,
        };
    }

    let score = if valid_total > 0 {
        Some(((killed as f64 / valid_total as f64) * 100.0).round() / 100.0)
    } else {
        None
    };

    if infra_errors > 0 {
        let snippet_note = first_infra_error
            .as_deref()
            .map(|s| format!("\nRunner snippet:\n{}", s))
            .unwrap_or_default();
        let proof_grade = if valid_total == 0 {
            "FAILED"
        } else {
            "INCONCLUSIVE"
        };
        return MutationGateResult {
            status: "error".to_string(),
            mutation_gate_status: "infra_error".to_string(),
            mutants_total: valid_total,
            mutants_killed: killed,
            mutants_survived: survived,
            mutation_score: score,
            proof_grade: proof_grade.to_string(),
            message: format!(
                "INFRA_ERROR: {} mutant run(s) failed due to runner/protocol infrastructure error (killed={}/{}).{}",
                infra_errors, killed, valid_total, snippet_note
            ),
            details,
            causal_reflexion: None,
            sandbox_tier: sb_tier,
            execution_mode: Some(execution_mode.to_string()),
            t0_budget_note: None,
        };
    }

    if stillborn > 0 && valid_total == 0 {
        let snippet_note = first_stillborn_snippet
            .as_deref()
            .map(|s| format!("\nCompiler snippet:\n{}", s))
            .unwrap_or_default();
        return MutationGateResult {
            status: "error".to_string(),
            mutation_gate_status: "all_stillborn".to_string(),
            mutants_total: 0,
            mutants_killed: 0,
            mutants_survived: 0,
            mutation_score: None,
            proof_grade: "INCONCLUSIVE".to_string(),
            message: format!(
                "INCONCLUSIVE: All {} candidate mutant(s) failed to compile/load (0 viable mutants evaluated).{}",
                stillborn, snippet_note
            ),
            details,
            causal_reflexion: None,
            sandbox_tier: sb_tier,
            execution_mode: Some(execution_mode.to_string()),
            t0_budget_note: None,
        };
    }

    let mut causal_reflexion = None;
    let (gate_status, proof_grade, message) =
        if let Some(first_survived) = details.iter().find(|d| d.status == "survived") {
            let reflexion = diagnose_surviving_mutant(target_id, first_survived);
            causal_reflexion = Some(reflexion);
            if killed == 0 && infra_timeouts == 0 {
                (
                    "weak_assertions".to_string(),
                    "BRONZE".to_string(),
                    format!(
                        "BRONZE (0/{} mutants killed): All {} mutant(s) SURVIVED at line {} ({}: `{}`).",
                        valid_total,
                        survived,
                        first_survived.line,
                        first_survived.mutation,
                        first_survived.original_code
                    ),
                )
            } else {
                (
                    "weak_assertions".to_string(),
                    "SILVER".to_string(),
                    format!(
                        "WEAK ASSERTION DETECTED: {}/{} mutant(s) SURVIVED at line {} ({}: `{}`).",
                        survived,
                        valid_total,
                        first_survived.line,
                        first_survived.mutation,
                        first_survived.original_code
                    ),
                )
            }
        } else if infra_timeouts > 0 {
            (
                "infra_timeout".to_string(),
                "SILVER".to_string(),
                format!(
                    "INFRA_TIMEOUT: {}/{} mutant(s) hit timeout near baseline latency ({}ms vs {}ms cap). Increase [runners].max_timeout_ms in rebut.toml.",
                    infra_timeouts, valid_total, baseline_ms, mutant_timeout_ms
                ),
            )
        } else {
            let stillborn_note = if stillborn > 0 {
                format!(" ({} unviable/stillborn excluded)", stillborn)
            } else {
                String::new()
            };
            (
                "passed".to_string(),
                "TITANIUM".to_string(),
                format!(
                    "TITANIUM PROOF CONFIRMED: All {}/{} mutants were KILLED!{}",
                    killed, valid_total, stillborn_note
                ),
            )
        };

    let result_status = if matches!(proof_grade.as_str(), "BRONZE" | "INCONCLUSIVE" | "FAILED") {
        "error".to_string()
    } else {
        "success".to_string()
    };

    MutationGateResult {
        status: result_status,
        mutation_gate_status: gate_status,
        mutants_total: valid_total,
        mutants_killed: killed,
        mutants_survived: survived,
        mutation_score: score,
        proof_grade,
        message,
        details,
        causal_reflexion,
        sandbox_tier: sb_tier,
        execution_mode: Some(execution_mode.to_string()),
        t0_budget_note: None,
    }
}
