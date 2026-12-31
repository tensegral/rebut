//! Single-process Python batch + Bytecode TCE fast path (`<= 5/6` fan-out).

use crate::analyzers::mutation::eval_types::MutantEvalAccumulator;
use crate::analyzers::mutation::py_batch::{PyBatchRawOutcome, run_python_inprocess_batch_raw};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{FunctionSpan, MutantSpec};
use std::path::Path;

pub(crate) enum PyFastOutcome {
    Fallback,
    Pseudosweep,
    FatalError(String),
    TceNoMutants {
        entry_trap_confirmed: bool,
        tce_pruned: usize,
    },
    Completed {
        acc: MutantEvalAccumulator,
        per_run_timeout_ms: u64,
        entry_trap_confirmed: bool,
    },
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_python_inprocess_batch_eval(
    sb: &MutationSandbox,
    repo_path: &Path,
    safe_source_rel: &str,
    test_target: &str,
    original_code: &str,
    matched_fn: &FunctionSpan,
    all_specs: &[MutantSpec],
    primary_count: usize,
    max_viable: usize,
    can_run_entry_probe: bool,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    baseline_ms: u64,
) -> PyFastOutcome {
    match run_python_inprocess_batch_raw(
        sb,
        repo_path,
        safe_source_rel,
        test_target,
        original_code,
        matched_fn,
        all_specs,
        primary_count,
        max_viable,
        can_run_entry_probe,
        pytest_args,
        runners_cfg,
        baseline_ms,
    ) {
        PyBatchRawOutcome::Pseudosweep => PyFastOutcome::Pseudosweep,
        PyBatchRawOutcome::FatalError(err) => PyFastOutcome::FatalError(err),
        PyBatchRawOutcome::Fallback => PyFastOutcome::Fallback,
        PyBatchRawOutcome::Completed {
            entry_trap_confirmed,
            tce_pruned,
            per_run_timeout_ms,
            results,
        } => {
            let mut acc = MutantEvalAccumulator::default();
            for item in &results {
                if item.tce_equivalent || item.tce_duplicate {
                    continue;
                }
                let Some(spec) = all_specs.get(item.idx) else {
                    continue;
                };
                acc.record_outcome(
                    spec,
                    "python",
                    test_target,
                    item.duration_ms,
                    item.passed,
                    item.rc,
                    &item.output,
                    baseline_ms,
                    per_run_timeout_ms,
                );
            }
            if acc.viable_count == 0 && acc.stillborn == 0 && tce_pruned > 0 {
                return PyFastOutcome::TceNoMutants {
                    entry_trap_confirmed,
                    tce_pruned,
                };
            }
            PyFastOutcome::Completed {
                acc,
                per_run_timeout_ms,
                entry_trap_confirmed,
            }
        }
    }
}
