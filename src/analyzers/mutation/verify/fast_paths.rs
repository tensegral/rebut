//! Fused Rust schemata, Python single-process batch, legacy Rust warmup, and Entry-Trap
//! fast-path runner for `verify_proof_with_verify_options` (`<= 6/6` fan-out, every fn `<= 140`L).

use crate::analyzers::mutation::eval::{
    PyFastOutcome, RustSchemataRawOutcome, finalize_mutation_gate_result,
    run_python_inprocess_batch_eval, run_rust_schemata_raw, warmup_rust_sandbox_and_measure_baseline,
};
use crate::analyzers::mutation::operators::collect_mutants_for_target_prioritized;
use crate::analyzers::mutation::probe::{
    evaluate_entry_trap_verdict, run_runtime_entry_trap_probe_with_sandbox,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{FunctionSpan, MutationGateResult};
use std::collections::HashSet;
use std::path::Path;

pub(crate) struct VerifyFastPathsArgs<'a> {
    pub(crate) repo_path: &'a Path,
    pub(crate) target_id: &'a str,
    pub(crate) resolved_source: &'a str,
    pub(crate) test_target: &'a str,
    pub(crate) lang: &'a str,
    pub(crate) is_file_target: bool,
    pub(crate) is_rust_test: bool,
    pub(crate) ext_runner: bool,
    pub(crate) py_batch_enabled: bool,
    pub(crate) mutation_check: bool,
    pub(crate) needs_shared_sandbox: bool,
    pub(crate) can_run_entry_probe: bool,
    pub(crate) read_only: bool,
    pub(crate) enable_witness: bool,
    pub(crate) prioritize_critical: bool,
    pub(crate) max_mutants: usize,
    pub(crate) jobs_override: Option<usize>,
    pub(crate) pytest_args: Option<&'a str>,
    pub(crate) runners_cfg: &'a RunnersConfig,
    pub(crate) sb_tier: Option<String>,
    pub(crate) shared_sandbox: Option<&'a MutationSandbox>,
    pub(crate) src_content: Option<&'a str>,
    pub(crate) matched_fn: Option<&'a FunctionSpan>,
    pub(crate) expanded_hunk: Option<&'a HashSet<usize>>,
    pub(crate) baseline_ms: u64,
}

pub(crate) struct VerifyFastPathsOutcome {
    pub(crate) baseline_ms: u64,
    pub(crate) rust_sandbox_warmed: bool,
    pub(crate) target_invoked_override: Option<bool>,
    pub(crate) entry_trap_confirmed: bool,
    pub(crate) pseudosweep_rejected: bool,
    pub(crate) precomputed_result: Option<MutationGateResult>,
    pub(crate) fatal_error: Option<String>,
}

fn try_rust_schemata_fast(a: &VerifyFastPathsArgs<'_>, out: &mut VerifyFastPathsOutcome) -> bool {
    if !(a.mutation_check
        && a.runners_cfg.sandbox
        && a.lang == "rust"
        && a.is_rust_test
        && !a.ext_runner
        && !a.is_file_target)
    {
        return false;
    }
    let (Some(sb), Some(sc), Some(fn_span)) = (a.shared_sandbox, a.src_content, a.matched_fn)
    else {
        return false;
    };
    let specs = collect_mutants_for_target_prioritized(
        sc,
        Some(a.resolved_source),
        Some("rust"),
        fn_span.start,
        fn_span.end,
        a.max_mutants.max(1),
        a.expanded_hunk,
        a.prioritize_critical,
    );
    if specs.is_empty() {
        return false;
    }
    match run_rust_schemata_raw(
        sb,
        a.repo_path,
        a.resolved_source,
        a.test_target,
        sc,
        fn_span,
        &specs,
        a.can_run_entry_probe,
        a.runners_cfg,
        evaluate_entry_trap_verdict,
    ) {
        RustSchemataRawOutcome::Completed {
            acc,
            compile_ms,
            bin_baseline_ms,
            bin_timeout_ms,
            entry_trap_confirmed: et_ok,
        } => {
            if et_ok {
                out.target_invoked_override = Some(true);
                out.entry_trap_confirmed = true;
            }
            out.precomputed_result = Some(finalize_mutation_gate_result(
                a.repo_path,
                a.target_id,
                a.resolved_source,
                a.test_target,
                "rust",
                sc,
                Some(fn_span),
                a.read_only,
                a.sb_tier.clone(),
                "rust_schemata",
                bin_baseline_ms,
                Some(compile_ms),
                bin_timeout_ms,
                Some(sb),
                a.runners_cfg,
                a.enable_witness,
                acc,
            ));
            true
        }
        RustSchemataRawOutcome::Pseudosweep => {
            out.target_invoked_override = Some(false);
            out.pseudosweep_rejected = true;
            true
        }
        RustSchemataRawOutcome::FatalError(err) => {
            out.fatal_error = Some(err);
            true
        }
        RustSchemataRawOutcome::Fallback => false,
    }
}

fn try_py_batch_fast(a: &VerifyFastPathsArgs<'_>, out: &mut VerifyFastPathsOutcome) -> bool {
    if !(a.mutation_check
        && a.runners_cfg.sandbox
        && a.lang == "python"
        && a.jobs_override.is_none()
        && a.py_batch_enabled
        && !a.ext_runner
        && !a.is_file_target)
    {
        return false;
    }
    let (Some(sb), Some(sc), Some(fn_span)) = (a.shared_sandbox, a.src_content, a.matched_fn)
    else {
        return false;
    };
    let max_v = a.max_mutants.max(1);
    let primary_specs = collect_mutants_for_target_prioritized(
        sc,
        Some(a.resolved_source),
        Some("python"),
        fn_span.start,
        fn_span.end,
        max_v,
        a.expanded_hunk,
        a.prioritize_critical,
    );
    let primary_count = primary_specs.len();
    let mut all_specs = primary_specs;
    if primary_count > 0 {
        let mut seen_keys: HashSet<(usize, String, String)> = all_specs
            .iter()
            .map(|s| (s.line, s.mutation.clone(), s.mutated_line.clone()))
            .collect();
        let backfill = collect_mutants_for_target_prioritized(
            sc,
            Some(a.resolved_source),
            Some("python"),
            fn_span.start,
            fn_span.end,
            max_v.saturating_mul(2),
            a.expanded_hunk,
            a.prioritize_critical,
        );
        for b in backfill {
            if seen_keys.insert((b.line, b.mutation.clone(), b.mutated_line.clone())) {
                all_specs.push(b);
            }
        }
    }
    if all_specs.is_empty() {
        return false;
    }
    match run_python_inprocess_batch_eval(
        sb,
        a.repo_path,
        a.resolved_source,
        a.test_target,
        sc,
        fn_span,
        &all_specs,
        primary_count,
        max_v,
        a.can_run_entry_probe,
        a.pytest_args,
        a.runners_cfg,
        out.baseline_ms,
    ) {
        PyFastOutcome::Completed {
            acc,
            per_run_timeout_ms,
            entry_trap_confirmed: et_ok,
        } => {
            if et_ok {
                out.target_invoked_override = Some(true);
                out.entry_trap_confirmed = true;
            }
            out.precomputed_result = Some(finalize_mutation_gate_result(
                a.repo_path,
                a.target_id,
                a.resolved_source,
                a.test_target,
                "python",
                sc,
                Some(fn_span),
                a.read_only,
                a.sb_tier.clone(),
                "python_inprocess",
                out.baseline_ms,
                None,
                per_run_timeout_ms,
                Some(sb),
                a.runners_cfg,
                a.enable_witness,
                acc,
            ));
            true
        }
        PyFastOutcome::TceNoMutants {
            entry_trap_confirmed: et_ok,
            tce_pruned,
        } => {
            if et_ok {
                out.target_invoked_override = Some(true);
                out.entry_trap_confirmed = true;
            }
            let gate_st = if et_ok {
                "verified_no_mutants"
            } else {
                "no_mutants"
            };
            out.precomputed_result = Some(MutationGateResult {
                status: "passed".to_string(),
                mutation_gate_status: gate_st.to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: None,
                proof_grade: "NO_MUTANTS".to_string(),
                message: format!(
                    "NO_MUTANTS: {} candidate mutant(s) were provably bytecode-equivalent/duplicate (TCE pruned at 0.0% FP).",
                    tce_pruned
                ),
                details: Vec::new(),
                causal_reflexion: None,
                sandbox_tier: a.sb_tier.clone(),
                execution_mode: Some("python_inprocess".to_string()),
                t0_budget_note: None,
            });
            true
        }
        PyFastOutcome::Pseudosweep => {
            out.target_invoked_override = Some(false);
            out.pseudosweep_rejected = true;
            true
        }
        PyFastOutcome::FatalError(err) => {
            out.fatal_error = Some(err);
            true
        }
        PyFastOutcome::Fallback => false,
    }
}

pub(crate) fn run_verify_fast_paths(a: &VerifyFastPathsArgs<'_>) -> VerifyFastPathsOutcome {
    let mut out = VerifyFastPathsOutcome {
        baseline_ms: a.baseline_ms,
        rust_sandbox_warmed: false,
        target_invoked_override: None,
        entry_trap_confirmed: false,
        pseudosweep_rejected: false,
        precomputed_result: None,
        fatal_error: None,
    };

    if try_rust_schemata_fast(a, &mut out) || try_py_batch_fast(a, &mut out) {
        return out;
    }

    if a.needs_shared_sandbox
        && let Some(sb) = a.shared_sandbox
        && a.is_rust_test
        && !a.ext_runner
    {
        match warmup_rust_sandbox_and_measure_baseline(
            sb,
            a.repo_path,
            a.test_target,
            a.pytest_args,
            a.runners_cfg,
        ) {
            Ok(sb_ms) => {
                out.baseline_ms = sb_ms;
                out.rust_sandbox_warmed = true;
            }
            Err(err) => {
                out.fatal_error = Some(err);
                return out;
            }
        }
    }

    if a.can_run_entry_probe
        && let (Some(sc), Some(fn_span)) = (a.src_content, a.matched_fn)
    {
        match run_runtime_entry_trap_probe_with_sandbox(
            a.shared_sandbox,
            a.repo_path,
            a.resolved_source,
            a.lang,
            sc,
            fn_span,
            a.test_target,
            a.pytest_args,
            a.runners_cfg,
            out.baseline_ms,
        ) {
            Ok(true) => {
                out.target_invoked_override = Some(true);
                out.entry_trap_confirmed = true;
            }
            Ok(false) => {
                out.target_invoked_override = Some(false);
                out.pseudosweep_rejected = true;
            }
            Err(err) => {
                out.fatal_error = Some(format!("SANDBOX_PROBE_ERROR (fail-closed): {}", err));
            }
        }
    }

    out
}
