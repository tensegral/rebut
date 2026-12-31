//! Batched & pinpointed execution of discovered cross-module caller impact tests (`<= 5/6` fan-out).

use super::discover::{
    ImpactCandidate, compact_failure_snippet, is_inconclusive_runner_exit, norm_impact_path,
};
use crate::analyzers::mutation::runners::{
    BatchedImpactOutcome, RunnerPhase, run_batched_impact_tests, run_test_runner_with_phase,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::ImpactTestRun;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Instant;

const WARM_PINPOINT_GRACE_MS: u64 = 15_000;

#[allow(clippy::too_many_arguments)]
fn execute_pinpoint_group(
    run_root: &Path,
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    lang: &str,
    group: &[ImpactCandidate],
    started: Instant,
    budget_ms: u64,
    batch_exit_code: i32,
    batch_snip: &str,
) -> Vec<ImpactTestRun> {
    let mut any_real_fail = false;
    let mut group_runs: Vec<ImpactTestRun> = Vec::with_capacity(group.len());
    for c in group {
        let rem_i = budget_ms
            .saturating_sub(started.elapsed().as_millis() as u64)
            .max(WARM_PINPOINT_GRACE_MS);
        let ti = Instant::now();
        let (ok_i, code_i, out_i) = run_test_runner_with_phase(
            run_root,
            repo_path,
            &c.test_file,
            None,
            runners_cfg,
            Some(rem_i),
            RunnerPhase::Baseline,
            sandbox,
        );
        let dur_i = ti.elapsed().as_millis() as u64;
        let inc_i = !ok_i && is_inconclusive_runner_exit(lang, code_i, &out_i);
        if !ok_i && !inc_i {
            any_real_fail = true;
        }
        let snip_i = if ok_i {
            None
        } else {
            let s = compact_failure_snippet(&out_i);
            if s.is_empty() { None } else { Some(s) }
        };
        group_runs.push(ImpactTestRun {
            test_file: c.test_file.clone(),
            caller_module: c.caller_module.clone(),
            hop_distance: c.hop_distance,
            passed: ok_i,
            inconclusive: inc_i,
            preexisting_failure: false,
            exit_code: code_i,
            duration_ms: dur_i,
            failure_snippet: snip_i,
        });
    }
    if !any_real_fail
        && let Some(first) = group_runs.first_mut()
    {
        first.passed = false;
        first.inconclusive = false;
        first.exit_code = batch_exit_code;
        if !batch_snip.is_empty() {
            first.failure_snippet = Some(batch_snip.to_string());
        }
    }
    group_runs
}

#[allow(clippy::too_many_arguments)]
fn execute_lang_group(
    run_root: &Path,
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    lang: &str,
    group: Vec<ImpactCandidate>,
    started: Instant,
    budget_ms: u64,
    results: &mut Vec<ImpactTestRun>,
) {
    let rem_ms = budget_ms.saturating_sub(started.elapsed().as_millis() as u64);
    if rem_ms == 0 {
        for c in group {
            results.push(ImpactTestRun {
                test_file: c.test_file,
                caller_module: c.caller_module,
                hop_distance: c.hop_distance,
                passed: false,
                inconclusive: true,
                preexisting_failure: false,
                exit_code: 124,
                duration_ms: 0,
                failure_snippet: Some(format!("Impact test budget exhausted ({}ms)", budget_ms)),
            });
        }
        return;
    }

    let batch_files: Vec<String> = group.iter().map(|c| c.test_file.clone()).collect();
    let t0 = Instant::now();
    let outcome = run_batched_impact_tests(
        run_root,
        repo_path,
        lang,
        &batch_files,
        runners_cfg,
        rem_ms,
        sandbox,
    );
    let batch_ms = t0.elapsed().as_millis() as u64;

    match outcome {
        BatchedImpactOutcome::Sequential(per_file) => {
            let by_file: HashMap<String, (bool, i32, String, u64)> = per_file
                .into_iter()
                .map(|(tf, ok, code, out, dur)| (norm_impact_path(&tf), (ok, code, out, dur)))
                .collect();
            for c in group {
                if let Some((ok, code, out, dur)) = by_file.get(&c.test_file) {
                    let inc = !*ok && is_inconclusive_runner_exit(lang, *code, out);
                    let snip = if *ok {
                        None
                    } else {
                        let s = compact_failure_snippet(out);
                        if s.is_empty() { None } else { Some(s) }
                    };
                    results.push(ImpactTestRun {
                        test_file: c.test_file,
                        caller_module: c.caller_module,
                        hop_distance: c.hop_distance,
                        passed: *ok,
                        inconclusive: inc,
                        preexisting_failure: false,
                        exit_code: *code,
                        duration_ms: *dur,
                        failure_snippet: snip,
                    });
                }
            }
        }
        BatchedImpactOutcome::Batched {
            passed,
            exit_code,
            output,
        } => {
            if passed {
                let per_ms = batch_ms / (group.len().max(1) as u64);
                for c in group {
                    results.push(ImpactTestRun {
                        test_file: c.test_file,
                        caller_module: c.caller_module,
                        hop_distance: c.hop_distance,
                        passed: true,
                        inconclusive: false,
                        preexisting_failure: false,
                        exit_code: 0,
                        duration_ms: per_ms,
                        failure_snippet: None,
                    });
                }
                return;
            }

            let is_infra_err = is_inconclusive_runner_exit(lang, exit_code, &output);
            let batch_snip = compact_failure_snippet(&output);
            if group.len() == 1 || is_infra_err {
                for c in group {
                    results.push(ImpactTestRun {
                        test_file: c.test_file,
                        caller_module: c.caller_module,
                        hop_distance: c.hop_distance,
                        passed: false,
                        inconclusive: is_infra_err,
                        preexisting_failure: false,
                        exit_code,
                        duration_ms: batch_ms,
                        failure_snippet: if batch_snip.is_empty() {
                            None
                        } else {
                            Some(batch_snip.clone())
                        },
                    });
                }
                return;
            }

            results.extend(execute_pinpoint_group(
                run_root,
                repo_path,
                sandbox,
                runners_cfg,
                lang,
                &group,
                started,
                budget_ms,
                exit_code,
                &batch_snip,
            ));
        }
    }
}

pub(super) fn execute_impact_candidates(
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    candidates: Vec<ImpactCandidate>,
    budget_ms: u64,
) -> Vec<ImpactTestRun> {
    let started = Instant::now();
    let run_root: &Path = sandbox.map(MutationSandbox::path).unwrap_or(repo_path);
    let mut results: Vec<ImpactTestRun> = Vec::with_capacity(candidates.len());
    let mut by_lang: BTreeMap<String, Vec<ImpactCandidate>> = BTreeMap::new();
    for c in candidates {
        by_lang.entry(c.lang.clone()).or_default().push(c);
    }
    for (lang, group) in by_lang {
        execute_lang_group(
            run_root,
            repo_path,
            sandbox,
            runners_cfg,
            &lang,
            group,
            started,
            budget_ms,
            &mut results,
        );
    }
    results
}
