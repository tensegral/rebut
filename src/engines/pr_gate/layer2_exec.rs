//! Layer 2B mutation execution orchestrator: shared `MutationSandbox` & worker pool, cached
//! baseline with Rust `--no-run` warmup exclusion, 3-regime `T0` budget & PR-modified slow-test
//! anti-spoof, survivor/witness/infra-error reporting, and delegation to Layer 2A impact tests.

use super::diff_setup::PreparedPrContext;
use super::discover::discover_test_file_for_target;
use super::layer2_impact::{
    PendingSessionSeal, commit_session_seals_if_clean, run_layer2_impact_and_drift,
};
use super::layer2_targets::{MutationCandidate, collect_mutation_candidates};
use super::types::{
    ImpactTestRun, PrGateFinding, PrGateOptions, PrGateReport, PrGateSummary, build_error_report,
};
use crate::analyzers::mutation::{
    AuditStrictness, MIN_CARGO_WARMUP_TIMEOUT_MS, MicroMutationGate, MutationSandbox,
    ProtocolStatus, RepoMutationLockGuard, RunnerPhase, T0BudgetDecision, VerifyProofOptions,
    build_rust_cargo_test_plan, evaluate_t0_budget, has_external_runner,
    has_protocol_runner_for_path, is_protocol_test_file_path, is_py_batch_disabled,
    run_test_runner_structured, warmup_rust_baseline_no_run,
};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub(super) struct Layer2RunOutcome {
    pub(super) summary: PrGateSummary,
    pub(super) impact_test_results: Vec<ImpactTestRun>,
    pub(super) executed_test_files: Vec<String>,
    pub(super) pending_session_seals: Vec<PendingSessionSeal>,
}

pub(super) fn finalize_session_seals(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    errors: usize,
    waivers_applied_empty: bool,
    pending_seals: Vec<PendingSessionSeal>,
) {
    commit_session_seals_if_clean(ctx, opts, errors, waivers_applied_empty, pending_seals);
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_run_baseline_ms(
    ctx: &PreparedPrContext,
    cand: &MutationCandidate,
    test_file: &str,
    norm_tf: &str,
    hoisted_sandbox: Option<&MutationSandbox>,
    baseline_cache: &mut HashMap<String, Result<u64, (i32, String)>>,
    summary: &mut PrGateSummary,
    findings: &mut Vec<PrGateFinding>,
    reverified_failed_tests: &mut HashSet<String>,
) -> Option<u64> {
    let is_rs_test = test_file.to_ascii_lowercase().ends_with(".rs");
    let ext_runner = has_external_runner(&ctx.cfg.runners, Some(&cand.rel), test_file);
    let base_cache_key = if is_rs_test && !ext_runner {
        let base_root = hoisted_sandbox
            .map(MutationSandbox::path)
            .unwrap_or(&ctx.repo_root);
        let plan = build_rust_cargo_test_plan(base_root, norm_tf, "");
        if plan.selector.is_none() && !plan.target_args.is_empty() {
            format!(
                "rust::{}::{}",
                plan.manifest_dir.to_string_lossy(),
                plan.target_args.join(" ")
            )
        } else {
            norm_tf.to_string()
        }
    } else {
        norm_tf.to_string()
    };

    if let Some(entry) = baseline_cache.get(&base_cache_key) {
        return match entry {
            Ok(ms) => Some(*ms),
            Err((code, snip)) => {
                summary.targets_mutated += 1;
                findings.push(PrGateFinding {
                    category: "mutation".to_string(),
                    code: "MUTATION_PROOF_FAILED".to_string(),
                    severity: "error".to_string(),
                    file: cand.rel.clone(),
                    line: Some(cand.fn_span.start),
                    symbol: Some(cand.fn_span.name.clone()),
                    message: format!("Baseline test `{}` failed (exit {}): {}", test_file, code, snip),
                    remediation: Some(format!(
                        "Fix failing baseline tests in `{}` before re-running.",
                        test_file
                    )),
                    witness: None,
                });
                reverified_failed_tests.insert(norm_tf.to_string());
                None
            }
        };
    }

    let use_sb_base = ctx.cfg.runners.sandbox && ctx.cfg.runners.sandbox_baseline;
    let _unsandboxed_lock = if !use_sb_base {
        match RepoMutationLockGuard::try_acquire(&ctx.repo_root) {
            Ok(guard) => Some(guard),
            Err(lock_err) => {
                findings.push(PrGateFinding {
                    category: "mutation".to_string(),
                    code: "MUTATION_LOCK_FAILED".to_string(),
                    severity: "error".to_string(),
                    file: cand.rel.clone(),
                    line: Some(cand.fn_span.start),
                    symbol: Some(cand.fn_span.name.clone()),
                    message: format!(
                        "Could not acquire unsandboxed repo mutation lock: {}",
                        lock_err
                    ),
                    remediation: Some(
                        "Wait for concurrent `rebut` run to finish or enable `sandbox_baseline = true`."
                            .to_string(),
                    ),
                    witness: None,
                });
                return None;
            }
        }
    } else {
        None
    };
    let base_sb = if use_sb_base { hoisted_sandbox } else { None };
    let base_root = base_sb.map(MutationSandbox::path).unwrap_or(&ctx.repo_root);

    // W4-D3: Exclude one-time Rust cold compile warmup from `T0_ms` baseline measurement.
    if is_rs_test && !ext_runner {
        let warmup_to = ctx
            .cfg
            .runners
            .max_timeout_ms
            .max(MIN_CARGO_WARMUP_TIMEOUT_MS);
        let (w_ok, w_code, w_out) = warmup_rust_baseline_no_run(
            base_root,
            &ctx.repo_root,
            test_file,
            &ctx.cfg.runners,
            Some(warmup_to),
        );
        if !w_ok {
            let tail: Vec<&str> = w_out
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .rev()
                .take(3)
                .collect();
            let snip = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
            baseline_cache.insert(base_cache_key, Err((w_code, snip.clone())));
            summary.targets_mutated += 1;
            findings.push(PrGateFinding {
                category: "mutation".to_string(),
                code: "MUTATION_PROOF_FAILED".to_string(),
                severity: "error".to_string(),
                file: cand.rel.clone(),
                line: Some(cand.fn_span.start),
                symbol: Some(cand.fn_span.name.clone()),
                message: format!(
                    "Cargo baseline compile warmup for `{}` failed (exit {}): {}",
                    test_file, w_code, snip
                ),
                remediation: Some(format!(
                    "Fix failing compilation in `{}` before re-running.",
                    test_file
                )),
                witness: None,
            });
            reverified_failed_tests.insert(norm_tf.to_string());
            return None;
        }
    }

    let tb = Instant::now();
    let b_res = run_test_runner_structured(
        base_root,
        &ctx.repo_root,
        test_file,
        Some(&cand.rel),
        Some(&cand.fn_span.name),
        None,
        None,
        &ctx.cfg.runners,
        Some(ctx.cfg.runners.max_timeout_ms),
        RunnerPhase::Baseline,
        base_sb,
    );
    let b_ms = (tb.elapsed().as_millis() as u64).max(1);
    let tail_snip = |out: &str| -> String {
        let tail: Vec<&str> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .rev()
            .take(3)
            .collect();
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
    };

    if b_res.protocol_status == Some(ProtocolStatus::InfraError) {
        let snip = tail_snip(&b_res.output);
        summary.targets_mutated += 1;
        findings.push(PrGateFinding {
            category: "mutation".to_string(),
            code: "MUTATION_INFRA_ERROR".to_string(),
            severity: "error".to_string(),
            file: cand.rel.clone(),
            line: Some(cand.fn_span.start),
            symbol: Some(cand.fn_span.name.clone()),
            message: format!(
                "Protocol baseline runner infrastructure error for `{}` (exit {}): {}",
                test_file, b_res.exit_code, snip
            ),
            remediation: Some(
                "Verify protocol adapter JSON v1 output (`protocol_version`, `status`, `tests_executed >= 1`, `duration_ms`) and environment."
                    .to_string(),
            ),
            witness: None,
        });
        reverified_failed_tests.insert(norm_tf.to_string());
        None
    } else if b_res.passed {
        baseline_cache.insert(base_cache_key, Ok(b_ms));
        Some(b_ms)
    } else {
        let snip = tail_snip(&b_res.output);
        baseline_cache.insert(base_cache_key, Err((b_res.exit_code, snip.clone())));
        summary.targets_mutated += 1;
        findings.push(PrGateFinding {
            category: "mutation".to_string(),
            code: "MUTATION_PROOF_FAILED".to_string(),
            severity: "error".to_string(),
            file: cand.rel.clone(),
            line: Some(cand.fn_span.start),
            symbol: Some(cand.fn_span.name.clone()),
            message: format!(
                "Baseline test `{}` failed (exit {}): {}",
                test_file, b_res.exit_code, snip
            ),
            remediation: Some(format!(
                "Fix failing baseline tests in `{}` before re-running.",
                test_file
            )),
            witness: None,
        });
        reverified_failed_tests.insert(norm_tf.to_string());
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_mutation_target(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    effective_trust: bool,
    cand: &MutationCandidate,
    test_file: &str,
    norm_tf: &str,
    cached_ms: u64,
    max_muts: usize,
    hoisted_sandbox: &mut Option<MutationSandbox>,
    hoisted_worker_pool: &mut Vec<MutationSandbox>,
    summary: &mut PrGateSummary,
    findings: &mut Vec<PrGateFinding>,
    reverified_passed_tests: &mut HashSet<String>,
    reverified_failed_tests: &mut HashSet<String>,
    pending_session_seals: &mut Vec<PendingSessionSeal>,
) -> bool {
    let is_strict_target =
        opts.strict_mutation || ctx.cfg.gate.mode == "strict" || ctx.is_high_risk(&cand.rel);
    let target_strictness = if is_strict_target {
        AuditStrictness::StrictOrRlvr
    } else {
        AuditStrictness::VerifyDefault
    };
    let test_modified_in_pr = ctx
        .diff
        .changed_test_files
        .iter()
        .any(|tf| PreparedPrContext::norm(tf) == norm_tf)
        || ctx
            .diff
            .files
            .iter()
            .any(|e| !e.is_binary && e.status != "D" && PreparedPrContext::norm(&e.path) == norm_tf);
    let t0_budget_strictness = if test_modified_in_pr {
        AuditStrictness::StrictOrRlvr
    } else {
        target_strictness
    };

    let t0_decision = evaluate_t0_budget(cached_ms, max_muts, &ctx.cfg.runners, t0_budget_strictness);
    let (target_max_muts, prioritize_critical) = match t0_decision {
        T0BudgetDecision::Full {
            effective_max_mutants,
            ..
        } => (effective_max_mutants, false),
        T0BudgetDecision::Capped {
            effective_max_mutants,
            prioritize_critical: prio,
            ..
        } => {
            findings.push(PrGateFinding {
                category: "mutation".to_string(),
                code: "MUTATION_SLOW_BASELINE_CAPPED".to_string(),
                severity: "info".to_string(),
                file: cand.rel.clone(),
                line: Some(cand.fn_span.start),
                symbol: Some(cand.fn_span.name.clone()),
                message: t0_decision.format_note().unwrap_or_default(),
                remediation: None,
                witness: None,
            });
            (effective_max_mutants, prio)
        }
        T0BudgetDecision::SkipSlowBaseline { .. } => {
            summary.targets_skipped_budget += 1;
            findings.push(PrGateFinding {
                category: "mutation".to_string(),
                code: "SKIPPED_SLOW_BASELINE".to_string(),
                severity: "info".to_string(),
                file: cand.rel.clone(),
                line: Some(cand.fn_span.start),
                symbol: Some(cand.fn_span.name.clone()),
                message: t0_decision.format_note().unwrap_or_default(),
                remediation: None,
                witness: None,
            });
            return false;
        }
    };

    let target_id = if cand.is_file_target {
        format!("FILE:{}", cand.rel)
    } else {
        format!("{}::FUNC:{}", cand.rel, cand.fn_span.name)
    };
    let allowed_lines = if opts.hunk_only_mutation {
        ctx.diff.changed_hunk_lines_by_file.get(&cand.rel)
    } else {
        None
    };
    let res = MicroMutationGate::verify_proof_with_verify_options(
        &ctx.repo_root,
        &target_id,
        test_file,
        Some(&cand.rel),
        true,
        target_max_muts,
        None,
        VerifyProofOptions {
            read_only: true,
            jobs_override: None,
            allowed_lines,
            enable_witness: opts.enable_witness,
            shared_sandbox: hoisted_sandbox.as_ref(),
            shared_worker_pool: if hoisted_sandbox.is_some() {
                Some(hoisted_worker_pool.as_slice())
            } else {
                None
            },
            cached_baseline_ms: Some(cached_ms),
            trust_repo_config: effective_trust,
            prioritize_critical,
            apply_t0_budget: false,
            strictness: target_strictness,
            config_override: Some(&ctx.cfg),
        },
    );
    summary.targets_mutated += 1;

    if res.message.contains("SANDBOX_RESTORE_ERROR") {
        *hoisted_sandbox = None;
        hoisted_worker_pool.clear();
        return true;
    }

    let mut recorded_surviving = false;
    let mut recorded_blocking_surviving = false;
    if let Some(ref mp) = res.mutation_proof {
        record_survivor_and_infra_findings(
            ctx,
            cand,
            test_file,
            is_strict_target,
            mp,
            summary,
            findings,
            &mut recorded_surviving,
            &mut recorded_blocking_surviving,
        );
    }

    let is_infra_timeout = res
        .mutation_proof
        .as_ref()
        .is_some_and(|mp| mp.mutation_gate_status == "infra_timeout");
    let is_infra_error = res
        .mutation_proof
        .as_ref()
        .is_some_and(|mp| mp.mutation_gate_status == "infra_error");

    if res.proof_status != "pass" && !recorded_blocking_surviving && !is_infra_error {
        let sev = if res.proof_grade == "INCONCLUSIVE" {
            "warning"
        } else {
            "error"
        };
        findings.push(PrGateFinding {
            category: "mutation".to_string(),
            code: if res.proof_grade == "INCONCLUSIVE" {
                "MUTATION_INCONCLUSIVE".to_string()
            } else {
                "MUTATION_PROOF_FAILED".to_string()
            },
            severity: sev.to_string(),
            file: cand.rel.clone(),
            line: Some(cand.fn_span.start),
            symbol: Some(cand.fn_span.name.clone()),
            message: format!(
                "Mutation proof for `{}::{}` against `{}` finished with grade `{}`: {}",
                cand.rel,
                cand.fn_span.name,
                test_file,
                res.proof_grade,
                res.message.lines().next().unwrap_or(&res.message)
            ),
            remediation: Some(format!(
                "Fix test execution or strengthen assertions in `{}`.",
                test_file
            )),
            witness: None,
        });
        reverified_failed_tests.insert(norm_tf.to_string());
    } else if res.proof_status == "pass"
        && !recorded_surviving
        && !is_infra_timeout
        && !is_infra_error
    {
        reverified_passed_tests.insert(norm_tf.to_string());
        if opts.record_session_if_present {
            let grade_tag = if res
                .mutation_proof
                .as_ref()
                .is_some_and(|mp| mp.mutation_gate_status == "hunk_no_mutants")
            {
                "HUNK_NO_MUTANTS".to_string()
            } else {
                res.proof_grade.clone()
            };
            let short_sym = cand
                .fn_span
                .name
                .split('.')
                .next_back()
                .unwrap_or(&cand.fn_span.name)
                .to_string();
            let ast_sha = PreparedPrContext::ast_sha256(&cand.fn_span.source, &cand.lang);
            pending_session_seals.push((
                PreparedPrContext::norm(&cand.rel),
                short_sym,
                cand.fn_span.name.clone(),
                grade_tag,
                ast_sha,
                cand.is_file_target,
            ));
        }
    } else if recorded_surviving || is_infra_timeout || is_infra_error {
        reverified_failed_tests.insert(norm_tf.to_string());
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn record_survivor_and_infra_findings(
    ctx: &PreparedPrContext,
    cand: &MutationCandidate,
    test_file: &str,
    is_strict_target: bool,
    mp: &crate::analyzers::mutation::MutationGateResult,
    summary: &mut PrGateSummary,
    findings: &mut Vec<PrGateFinding>,
    recorded_surviving: &mut bool,
    recorded_blocking_surviving: &mut bool,
) {
    summary.mutants_killed += mp.mutants_killed;
    summary.mutants_survived += mp.mutants_survived;
    let zero_kill_target = mp.mutants_killed == 0 && mp.mutants_total > 0;
    let below_gradual_floor = ctx.cfg.gate.min_gradual_kill_rate > 0.0
        && mp.mutants_total > 0
        && (mp.mutants_killed as f64 / mp.mutants_total as f64)
            < ctx.cfg.gate.min_gradual_kill_rate;
    for det in &mp.details {
        if det.status == "survived" {
            *recorded_surviving = true;
            let has_runtime_witness = det
                .counterexample_witness
                .as_ref()
                .is_some_and(|w| w.kind == "runtime_counterexample");
            let is_blocking = is_strict_target
                || has_runtime_witness
                || zero_kill_target
                || below_gradual_floor;
            if is_blocking {
                *recorded_blocking_surviving = true;
            }
            let severity = if is_blocking { "error" } else { "warning" };
            let remediation = if det.counterexample_witness.is_some() && is_blocking {
                None
            } else if is_blocking {
                Some(format!(
                    "Strengthen behavioral assertions in `{}` to kill this mutant at `{}:{}`.",
                    test_file, cand.rel, det.line
                ))
            } else {
                Some(format!(
                    "Advisory: strengthen behavioral assertions in `{}` to kill this mutant at `{}:{}` (pass `--strict` to enforce 100% kill).",
                    test_file, cand.rel, det.line
                ))
            };
            findings.push(PrGateFinding {
                category: "mutation".to_string(),
                code: "SURVIVING_MUTANT".to_string(),
                severity: severity.to_string(),
                file: cand.rel.clone(),
                line: Some(det.line),
                symbol: Some(cand.fn_span.name.clone()),
                message: format!(
                    "Mutant SURVIVED in `{}` ({}): `{}` -> `{}` (tested by `{}`).",
                    cand.fn_span.name, det.mutation, det.original_code, det.mutated_code, test_file
                ),
                remediation,
                witness: det.counterexample_witness.clone(),
            });
        }
    }
    if mp.mutation_gate_status == "infra_error" {
        findings.push(PrGateFinding {
            category: "mutation".to_string(),
            code: "MUTATION_INFRA_ERROR".to_string(),
            severity: "error".to_string(),
            file: cand.rel.clone(),
            line: Some(cand.fn_span.start),
            symbol: Some(cand.fn_span.name.clone()),
            message: mp.message.clone(),
            remediation: Some(
                "Verify protocol adapter JSON v1 output (`protocol_version`, `status`, `tests_executed >= 1`, `duration_ms`) and runner environment.".to_string(),
            ),
            witness: None,
        });
    } else if mp.mutation_gate_status == "infra_timeout" && !*recorded_surviving {
        findings.push(PrGateFinding {
            category: "mutation".to_string(),
            code: "MUTATION_INFRA_TIMEOUT".to_string(),
            severity: "warning".to_string(),
            file: cand.rel.clone(),
            line: Some(cand.fn_span.start),
            symbol: Some(cand.fn_span.name.clone()),
            message: format!(
                "Mutation run for `{}::{}` hit infrastructure timeout (killed={}/{}).",
                cand.rel, cand.fn_span.name, mp.mutants_killed, mp.mutants_total
            ),
            remediation: Some(
                "Increase [runners].max_timeout_ms in rebut.toml and re-run.".to_string(),
            ),
            witness: None,
        });
    }
}

pub(super) fn run_layer2_all(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    global_strict: bool,
    effective_trust: bool,
    t0: Instant,
    findings: &mut Vec<PrGateFinding>,
) -> Result<Layer2RunOutcome, Box<PrGateReport>> {
    let (candidates, truncated_targets_count) =
        collect_mutation_candidates(ctx, opts, global_strict, findings);

    let mut impact_seed_files: Vec<String> = ctx.diff.changed_code_files.clone();
    for d in &ctx.diff.deleted_code_files {
        if !impact_seed_files.contains(d) {
            impact_seed_files.push(d.clone());
        }
    }

    let wants_layer2 =
        !candidates.is_empty() || (opts.enable_impact_tests && !impact_seed_files.is_empty());
    let mut hoisted_sandbox: Option<MutationSandbox> = if wants_layer2 && ctx.cfg.runners.sandbox {
        Some(MutationSandbox::create(&ctx.repo_root).map_err(|err| {
            build_error_report(
                t0,
                "SANDBOX_ERROR",
                ".",
                format!("SANDBOX_ERROR (fail-closed, live tree untouched): {}", err),
                "Verify filesystem permissions and temporary directory availability.".to_string(),
            )
        })?)
    } else {
        None
    };

    let mut hoisted_worker_pool: Vec<MutationSandbox> = Vec::new();
    let py_batch_disabled = is_py_batch_disabled();
    let needs_worker_pool = opts.max_mutants > 1
        && candidates.iter().any(|c| {
            !c.is_file_target
                && !has_protocol_runner_for_path(&ctx.cfg.runners, &c.rel)
                && (matches!(c.lang.as_str(), "javascript" | "typescript" | "go")
                    || (c.lang == "python" && py_batch_disabled))
        });
    if hoisted_sandbox.is_some() && needs_worker_pool && ctx.cfg.runners.jobs > 1 {
        let extra_cap = ctx.cfg.runners.jobs.clamp(1, 16).saturating_sub(1).min(3);
        for _ in 0..extra_cap {
            let tc = Instant::now();
            match MutationSandbox::create(&ctx.repo_root) {
                Ok(sb) => {
                    hoisted_worker_pool.push(sb);
                    if tc.elapsed().as_millis() > 500 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    let mut summary = PrGateSummary {
        targets_skipped_budget: truncated_targets_count,
        ..PrGateSummary::default()
    };
    let mut already_run_tests: HashSet<String> = HashSet::new();
    let mut reverified_passed_tests: HashSet<String> = HashSet::new();
    let mut reverified_failed_tests: HashSet<String> = HashSet::new();
    let mut baseline_cache: HashMap<String, Result<u64, (i32, String)>> = HashMap::new();
    let mut pending_session_seals: Vec<PendingSessionSeal> = Vec::new();
    let mut sandbox_tainted = false;

    if !candidates.is_empty() {
        let mut_start = Instant::now();
        let mut budget_exceeded_emitted = false;
        let max_muts = opts.max_mutants.clamp(1, 256);

        for cand in &candidates {
            if sandbox_tainted {
                break;
            }
            if mut_start.elapsed().as_secs() >= opts.mutation_budget_secs {
                summary.targets_skipped_budget += 1;
                if !budget_exceeded_emitted {
                    budget_exceeded_emitted = true;
                    findings.push(PrGateFinding {
                        category: "mutation".to_string(),
                        code: "MUTATION_BUDGET_EXCEEDED".to_string(),
                        severity: "warning".to_string(),
                        file: cand.rel.clone(),
                        line: Some(cand.fn_span.start),
                        symbol: Some(cand.fn_span.name.clone()),
                        message: format!(
                            "Mutation budget ({}s) reached; remaining changed target(s) skipped.",
                            opts.mutation_budget_secs
                        ),
                        remediation: Some(
                            "Narrow `--mutate-paths` or raise `--mutation-budget-secs`.".to_string(),
                        ),
                        witness: None,
                    });
                }
                continue;
            }

            let Some(test_file) = discover_test_file_for_target(
                &ctx.repo_root,
                &cand.rel,
                &cand.lang,
                &cand.fn_span,
                &ctx.test_graph_store.bindings,
                &ctx.diff,
                &is_protocol_test_file_path,
            ) else {
                findings.push(PrGateFinding {
                    category: "mutation".to_string(),
                    code: "NO_MATCHING_TEST_FOUND".to_string(),
                    severity: if opts.require_tests {
                        "error".to_string()
                    } else {
                        "warning".to_string()
                    },
                    file: cand.rel.clone(),
                    line: Some(cand.fn_span.start),
                    symbol: Some(cand.fn_span.name.clone()),
                    message: format!(
                        "No matching test file discovered for changed target `{}::{}`.",
                        cand.rel, cand.fn_span.name
                    ),
                    remediation: Some(
                        "Add a test covering this function or register it in `docs/specs/test_graph.json`."
                            .to_string(),
                    ),
                    witness: None,
                });
                continue;
            };

            let norm_tf = PreparedPrContext::norm(&test_file);
            already_run_tests.insert(norm_tf.clone());

            let Some(cached_ms) = resolve_or_run_baseline_ms(
                ctx,
                cand,
                &test_file,
                &norm_tf,
                hoisted_sandbox.as_ref(),
                &mut baseline_cache,
                &mut summary,
                findings,
                &mut reverified_failed_tests,
            ) else {
                continue;
            };

            if evaluate_single_mutation_target(
                ctx,
                opts,
                effective_trust,
                cand,
                &test_file,
                &norm_tf,
                cached_ms,
                max_muts,
                &mut hoisted_sandbox,
                &mut hoisted_worker_pool,
                &mut summary,
                findings,
                &mut reverified_passed_tests,
                &mut reverified_failed_tests,
                &mut pending_session_seals,
            ) {
                sandbox_tainted = true;
            }
        }
    }

    if sandbox_tainted {
        return Err(Box::new(build_error_report(
            t0,
            "SANDBOX_ERROR",
            ".",
            "SANDBOX_RESTORE_ERROR (fail-closed): hoisted sandbox tainted during mutation; aborted remaining targets and impact tests.".to_string(),
            "Verify disk space/permissions and re-run `rebut verify`.".to_string(),
        )));
    }

    let impact_test_results = run_layer2_impact_and_drift(
        ctx,
        opts,
        hoisted_sandbox.as_ref(),
        &impact_seed_files,
        &already_run_tests,
        &reverified_passed_tests,
        &reverified_failed_tests,
        findings,
    );

    let mut executed_test_files: Vec<String> = already_run_tests.into_iter().collect();
    for r in &impact_test_results {
        let nf = PreparedPrContext::norm(&r.test_file);
        if !executed_test_files.contains(&nf) {
            executed_test_files.push(nf);
        }
    }
    executed_test_files.sort();

    Ok(Layer2RunOutcome {
        summary,
        impact_test_results,
        executed_test_files,
        pending_session_seals,
    })
}
