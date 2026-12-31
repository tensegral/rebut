//! Rust compile-once function-body schemata & Cargo sandbox warmup executor (`<= 6/6` fan-out).

use crate::analyzers::mutation::eval_types::MutantEvalAccumulator;
use crate::analyzers::mutation::runners::{
    RUNNER_SPAWN_ERROR_EXIT_CODE, RunnerPhase, RustSchemataCompileFailure,
    compile_rust_schemata_and_find_test_bin, run_compiled_rust_test_bin,
    run_test_runner_with_phase, rust_output_ran_zero_tests, warmup_rust_mut_target,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::analyzers::mutation::schemata::build_rust_function_schemata;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{FunctionSpan, MutantSpec};
use std::path::Path;
use std::time::Instant;

pub(crate) enum RustSchemataRawOutcome {
    Fallback,
    Pseudosweep,
    Completed {
        acc: MutantEvalAccumulator,
        compile_ms: u64,
        bin_baseline_ms: u64,
        bin_timeout_ms: u64,
        entry_trap_confirmed: bool,
    },
    FatalError(String),
}

/// Runs a single Cargo warmup (`cargo test --no-run` into external OS-cache `mut_target/<sha12>`)
/// and then measures `sandbox_baseline_ms` on the unmodified sandbox.
pub(crate) fn warmup_rust_sandbox_and_measure_baseline(
    sandbox: &MutationSandbox,
    repo_path: &Path,
    test_target: &str,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
) -> Result<u64, String> {
    let (w_ok, w_code, w_out) =
        warmup_rust_mut_target(sandbox.path(), repo_path, test_target, runners_cfg, None);
    if !w_ok {
        let tail: Vec<&str> = w_out.lines().rev().take(6).collect();
        let snippet = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("CARGO_WARMUP_FAILED (exit {}): {}", w_code, snippet));
    }

    let sb_t0 = Instant::now();
    let (sb_ok, sb_code, sb_out) = run_test_runner_with_phase(
        sandbox.path(),
        repo_path,
        test_target,
        pytest_args,
        runners_cfg,
        Some(runners_cfg.max_timeout_ms),
        RunnerPhase::Mutant,
        Some(sandbox),
    );
    let sandbox_baseline_ms = (sb_t0.elapsed().as_millis() as u64).max(1);
    if !sb_ok {
        let tail: Vec<&str> = sb_out.lines().rev().take(6).collect();
        let snippet = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!(
            "SANDBOX_BASELINE_FAILED (exit {}): {}",
            sb_code, snippet
        ));
    }
    Ok(sandbox_baseline_ms)
}

/// Unified 1B Rust compile-once function-body schemata runner shared by both
/// `verify_proof_with_verify_options` (fused probe + mutants) and `evaluate_mutations_with_sandbox`.
/// Restores sandbox source immediately after compilation finishes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_rust_schemata_raw(
    sb: &MutationSandbox,
    repo_path: &Path,
    safe_source_rel: &str,
    test_target: &str,
    original_code: &str,
    matched_fn: &FunctionSpan,
    specs: &[MutantSpec],
    include_probe: bool,
    runners_cfg: &RunnersConfig,
    eval_probe_verdict: fn(&str, bool, i32, &str) -> bool,
) -> RustSchemataRawOutcome {
    let Some(plan) = build_rust_function_schemata(
        original_code,
        safe_source_rel,
        sb.path(),
        matched_fn,
        specs,
        include_probe,
    ) else {
        return RustSchemataRawOutcome::Fallback;
    };

    if let Err(err) = sb.overwrite_rel(safe_source_rel, &plan.schemata_source) {
        return RustSchemataRawOutcome::FatalError(format!(
            "SANDBOX_WRITE_ERROR (fail-closed): {}",
            err
        ));
    }

    let compile_t0 = Instant::now();
    let compile_res =
        compile_rust_schemata_and_find_test_bin(sb.path(), repo_path, test_target, runners_cfg);
    let compile_ms = compile_t0.elapsed().as_millis() as u64;
    let restore_res = sb.restore_rel(safe_source_rel, original_code);
    let bin = match compile_res {
        Ok(b) => {
            if let Err(r_err) = restore_res {
                return RustSchemataRawOutcome::FatalError(format!(
                    "SANDBOX_RESTORE_ERROR (fail-closed): {}",
                    r_err
                ));
            }
            b
        }
        Err(
            RustSchemataCompileFailure::CompileTimeout(err)
            | RustSchemataCompileFailure::InfraError(err),
        ) => {
            if let Err(r_err) = restore_res {
                return RustSchemataRawOutcome::FatalError(format!(
                    "SANDBOX_RESTORE_ERROR (fail-closed): {} (during compile failure: {})",
                    r_err, err
                ));
            }
            return RustSchemataRawOutcome::FatalError(err);
        }
        Err(
            RustSchemataCompileFailure::CompileFailed(_)
            | RustSchemataCompileFailure::AmbiguousOrMissingExecutable(_),
        ) => {
            if let Err(r_err) = restore_res {
                return RustSchemataRawOutcome::FatalError(format!(
                    "SANDBOX_RESTORE_ERROR (fail-closed): {}",
                    r_err
                ));
            }
            return RustSchemataRawOutcome::Fallback;
        }
    };

    // Step A: Baseline sanity check on `REBUT_MUTANT_ID=0`
    let t_s = Instant::now();
    let (s_ok, s_code, s_out) =
        run_compiled_rust_test_bin(&bin, runners_cfg, "0", runners_cfg.max_timeout_ms);
    if s_code == RUNNER_SPAWN_ERROR_EXIT_CODE {
        return RustSchemataRawOutcome::FatalError(format!(
            "SANDBOX_EXEC_ERROR (fail-closed): {}",
            s_out
        ));
    }
    if !s_ok || rust_output_ran_zero_tests(&s_out) {
        return RustSchemataRawOutcome::Fallback;
    }
    let bin_baseline_ms = (t_s.elapsed().as_millis() as u64).max(1);
    let preferred_min_ms = if runners_cfg.min_timeout_ms > 10_000 {
        runners_cfg.min_timeout_ms
    } else {
        5_000
    };
    let bin_min_ms = preferred_min_ms.min(runners_cfg.max_timeout_ms);
    let bin_timeout_ms = bin_baseline_ms
        .saturating_mul(runners_cfg.timeout_multiplier)
        .clamp(bin_min_ms, runners_cfg.max_timeout_ms);

    // Step B: Mandatory fused Entry-Trap probe (`REBUT_MUTANT_ID=probe`) when requested
    let mut entry_trap_confirmed = false;
    if plan.includes_probe {
        let (p_ok, p_code, p_out) =
            run_compiled_rust_test_bin(&bin, runners_cfg, "probe", bin_timeout_ms);
        if p_code == RUNNER_SPAWN_ERROR_EXIT_CODE {
            return RustSchemataRawOutcome::FatalError(format!(
                "SANDBOX_PROBE_ERROR (fail-closed): {}",
                p_out
            ));
        }
        if p_code == 124 {
            return RustSchemataRawOutcome::FatalError(format!(
                "SANDBOX_PROBE_ERROR (fail-closed): ENTRY_TRAP_TIMEOUT (exceeded {}ms)",
                bin_timeout_ms
            ));
        }
        if p_out.contains("__REBUT_PROBE__") && eval_probe_verdict("rust", p_ok, p_code, &p_out) {
            entry_trap_confirmed = true;
        } else if p_ok {
            return RustSchemataRawOutcome::Pseudosweep;
        } else {
            return RustSchemataRawOutcome::Fallback;
        }
    }

    // Step C: Execute all compiled mutant arms sequentially
    let mut acc = MutantEvalAccumulator::default();
    for arm in &plan.arms {
        let spec = &specs[arm.spec_idx];
        let t_mut = Instant::now();
        let (passed, code, output) = run_compiled_rust_test_bin(
            &bin,
            runners_cfg,
            &arm.mutant_id.to_string(),
            bin_timeout_ms,
        );
        if code == RUNNER_SPAWN_ERROR_EXIT_CODE {
            return RustSchemataRawOutcome::FatalError(format!(
                "SANDBOX_EXEC_ERROR (fail-closed): {}",
                output
            ));
        }
        let duration_ms = t_mut.elapsed().as_millis() as u64;
        acc.record_outcome(
            spec,
            "rust",
            test_target,
            duration_ms,
            passed,
            code,
            &output,
            bin_baseline_ms,
            bin_timeout_ms,
        );
    }

    RustSchemataRawOutcome::Completed {
        acc,
        compile_ms,
        bin_baseline_ms,
        bin_timeout_ms,
        entry_trap_confirmed,
    }
}
