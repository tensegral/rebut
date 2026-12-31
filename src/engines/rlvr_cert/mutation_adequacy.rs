//! Check 4d: Gold-Patch Hunk Mutation Adequacy (Core-4 + non-Core-4 Open JSON Runner Protocol v1,
//! multi-`--test` reachability & secondary survivor re-testing, RAII temp Rust target cleanup).

use super::exec::{TempRustTargetCleanupGuard, rank_tests_for_target};
use super::types::{
    PrGateFinding, RlvrCertOptions, RlvrCertRunOutput, push_rlvr_finding, rlvr_infra_error,
    rlvr_target_matches,
};
use crate::analyzers::ast_index::{
    FunctionSpan, detect_language_for_ext, parse_source_content, read_bounded_source_file,
};
use crate::analyzers::mutation::{
    AuditStrictness, MicroMutationGate, MutationGateResult, MutationSandbox, ProtocolStatus,
    RunnerPhase, SPAWN_ERROR_EXIT_CODE, STDOUT_OVERFLOW_EXIT_CODE, VerifyProofOptions,
    has_protocol_runner_for_ext, is_compile_error_output, run_test_runner_structured,
    write_file_replacing,
};
use crate::foundation::config::RebutConfig;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::time::Instant;

pub(super) struct MutationAdequacyOutcome {
    pub(super) mutation_kill_rate: Option<f64>,
    pub(super) mutants_killed: usize,
    pub(super) mutants_total: usize,
    pub(super) mutants_survived: usize,
}

#[allow(clippy::too_many_arguments)]
fn retest_survivors_with_secondary_tests(
    mut_sb: &MutationSandbox,
    patched_sb: &MutationSandbox,
    cfg: &RebutConfig,
    tgt_rel: &str,
    lang_str: &str,
    gold_src: &str,
    fn_span: &FunctionSpan,
    ranked_tests: &[String],
    primary_idx: usize,
    mp: MutationGateResult,
    findings: &mut Vec<PrGateFinding>,
) -> (usize, usize, usize) {
    let mut target_killed = mp.mutants_killed;
    let mut target_survived = 0usize;
    let mut surviving_details = Vec::new();

    for d in mp.details {
        if d.status.eq_ignore_ascii_case("survived") {
            let mut killed_by_secondary = false;
            if ranked_tests.len() > 1 {
                let lines: Vec<&str> = gold_src.lines().collect();
                if d.line >= 1
                    && d.line <= lines.len()
                    && lines[d.line - 1].contains(&d.original_code)
                {
                    let mut mutated_lines: Vec<String> =
                        lines.iter().map(|s| (*s).to_string()).collect();
                    mutated_lines[d.line - 1] =
                        lines[d.line - 1].replacen(&d.original_code, &d.mutated_code, 1);
                    let mut mutated_src = mutated_lines.join("\n");
                    if gold_src.ends_with('\n') {
                        mutated_src.push('\n');
                    }
                    let sb_file = mut_sb.path().join(tgt_rel);
                    if write_file_replacing(&sb_file, &mutated_src).is_ok() {
                        for (e_idx, extra_tf) in ranked_tests.iter().enumerate() {
                            if e_idx == primary_idx {
                                continue;
                            }
                            let exec = run_test_runner_structured(
                                mut_sb.path(),
                                patched_sb.path(),
                                extra_tf,
                                Some(tgt_rel),
                                Some(&fn_span.name),
                                Some(d.mutant_id),
                                None,
                                &cfg.runners,
                                None,
                                RunnerPhase::Mutant,
                                Some(mut_sb),
                            );
                            if matches!(exec.protocol_status, Some(ProtocolStatus::InfraError))
                                || (exec.protocol_status.is_none()
                                    && matches!(
                                        exec.exit_code,
                                        SPAWN_ERROR_EXIT_CODE | STDOUT_OVERFLOW_EXIT_CODE
                                    ))
                            {
                                push_rlvr_finding(
                                    findings,
                                    "rlvr_mutation",
                                    "RLVR_MUTATION_PROOF_ERROR",
                                    "error",
                                    extra_tf.clone(),
                                    Some(d.line),
                                    Some(fn_span.name.clone()),
                                    format!(
                                        "Secondary test runner hit infra/protocol error on mutant #{}: {}",
                                        d.mutant_id,
                                        exec.output.lines().take(3).collect::<Vec<_>>().join(" | ")
                                    ),
                                    "Fix secondary test runner infrastructure before certifying this task.",
                                );
                                break;
                            }
                            let killed_here = match exec.protocol_status {
                                Some(ProtocolStatus::Failed) => true,
                                Some(_) => false,
                                None => {
                                    !exec.passed
                                        && exec.exit_code != 124
                                        && exec.exit_code != SPAWN_ERROR_EXIT_CODE
                                        && !is_compile_error_output(lang_str, &exec.output)
                                }
                            };
                            if killed_here {
                                killed_by_secondary = true;
                                break;
                            }
                        }
                        let _ = write_file_replacing(&sb_file, gold_src);
                    }
                }
            }
            if killed_by_secondary {
                target_killed += 1;
            } else {
                target_survived += 1;
                surviving_details.push(d);
            }
        }
    }

    for d in surviving_details {
        findings.push(PrGateFinding {
            category: "rlvr_mutation".to_string(),
            code: "RLVR_SURVIVING_MUTANT".to_string(),
            severity: "warning".to_string(),
            file: tgt_rel.to_string(),
            line: Some(d.line),
            symbol: Some(fn_span.name.clone()),
            message: format!(
                "Surviving gold-patch mutant on line {}: `{}` -> `{}`.",
                d.line,
                d.original_code.trim(),
                d.mutated_code.trim()
            ),
            remediation: Some(
                "Add a targeted assertion in the RLVR evaluation test suite to kill this mutant."
                    .to_string(),
            ),
            witness: d.counterexample_witness,
        });
    }

    (mp.mutants_total, target_killed, target_survived)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_rlvr_mutation_target(
    mut_sb: &MutationSandbox,
    patched_sb: &MutationSandbox,
    opts: &RlvrCertOptions,
    cfg: &RebutConfig,
    tgt_rel: &str,
    lang_str: &str,
    gold_src: &str,
    fn_span: &FunctionSpan,
    hunk_lines_opt: Option<&HashSet<usize>>,
    resolved_tests: &[String],
    effective_trust: bool,
    mut_start: Instant,
    budget_deadline_ms: u64,
    budget_exceeded: &mut bool,
    findings: &mut Vec<PrGateFinding>,
) -> (usize, usize, usize) {
    let ranked_tests =
        rank_tests_for_target(patched_sb.path(), tgt_rel, &fn_span.name, resolved_tests);
    let mut primary_idx = 0usize;
    let mut chosen_res = None;
    for (t_idx, cand_test) in ranked_tests.iter().enumerate() {
        if t_idx > 0 && (mut_start.elapsed().as_millis() as u64) >= budget_deadline_ms {
            *budget_exceeded = true;
            break;
        }
        let cand_res = MicroMutationGate::verify_proof_with_verify_options(
            patched_sb.path(),
            &fn_span.function_id,
            cand_test,
            Some(tgt_rel),
            true,
            opts.max_mutants,
            None,
            VerifyProofOptions {
                read_only: true,
                jobs_override: Some(1),
                allowed_lines: hunk_lines_opt,
                enable_witness: true,
                shared_sandbox: Some(mut_sb),
                shared_worker_pool: None,
                cached_baseline_ms: None,
                trust_repo_config: effective_trust,
                prioritize_critical: false,
                apply_t0_budget: true,
                strictness: AuditStrictness::StrictOrRlvr,
                config_override: Some(cfg),
            },
        );
        let unreached = cand_res.proof_grade == "NONE" && cand_res.mutation_proof.is_none();
        primary_idx = t_idx;
        chosen_res = Some(cand_res);
        if !unreached {
            break;
        }
    }
    let Some(res) = chosen_res else {
        return (0, 0, 0);
    };
    if let Some(ref note) = res.t0_budget_note {
        push_rlvr_finding(
            findings,
            "rlvr_mutation",
            "MUTATION_SLOW_BASELINE_CAPPED",
            "info",
            tgt_rel,
            Some(fn_span.start),
            Some(fn_span.name.clone()),
            note.clone(),
            "Optimize test suite startup or tune `[runners].fast_baseline_ms` in rebut.toml.",
        );
    }
    let Some(mp) = res.mutation_proof else {
        if res.proof_status != "pass" {
            push_rlvr_finding(
                findings,
                "rlvr_mutation",
                "RLVR_MUTATION_PROOF_ERROR",
                "error",
                tgt_rel,
                Some(fn_span.start),
                Some(fn_span.name.clone()),
                format!(
                    "Mutation verification failed for `{}` (status={}): {}",
                    fn_span.function_id, res.proof_grade, res.message
                ),
                "Check test execution and target reachability under `--gold-patch`.",
            );
        }
        return (0, 0, 0);
    };
    if matches!(
        mp.mutation_gate_status.as_str(),
        "sandbox_error"
            | "infra_timeout"
            | "infra_error"
            | "all_stillborn"
            | "lock_error"
            | "no_assertions"
            | "high_risk_no_mutants"
            | "unverified_no_mutants"
    ) || (mp.status == "error" && mp.mutants_total == 0)
    {
        push_rlvr_finding(
            findings,
            "rlvr_mutation",
            "RLVR_MUTATION_PROOF_ERROR",
            "error",
            tgt_rel,
            Some(fn_span.start),
            Some(fn_span.name.clone()),
            format!(
                "Mutation gate failed for `{}` ({}): {}",
                fn_span.function_id, mp.mutation_gate_status, mp.message
            ),
            "Check test runner, assertions, timeout, and viable mutants for this target.",
        );
        return (0, 0, 0);
    }
    retest_survivors_with_secondary_tests(
        mut_sb,
        patched_sb,
        cfg,
        tgt_rel,
        lang_str,
        gold_src,
        fn_span,
        &ranked_tests,
        primary_idx,
        mp,
        findings,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_check4d_mutation_adequacy(
    repo_path: &Path,
    opts: &RlvrCertOptions,
    cfg: &RebutConfig,
    effective_targets: &[String],
    resolved_tests: &[String],
    patch_hunks: &BTreeMap<String, HashSet<usize>>,
    patched_sandbox_opt: Option<&MutationSandbox>,
    gold_patch_baseline_ok: Option<bool>,
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    test_integrity_ok: bool,
    base_f2p_ok: Option<bool>,
    audited_files_set: &BTreeSet<String>,
    gold_patch_bytes: &Option<Vec<u8>>,
    effective_trust: bool,
    findings: &mut Vec<PrGateFinding>,
) -> Result<MutationAdequacyOutcome, Box<RlvrCertRunOutput>> {
    let (Some(patched_sb), Some(true)) = (patched_sandbox_opt, gold_patch_baseline_ok) else {
        return Ok(MutationAdequacyOutcome {
            mutation_kill_rate: None,
            mutants_killed: 0,
            mutants_total: 0,
            mutants_survived: 0,
        });
    };
    if resolved_tests.is_empty() {
        return Ok(MutationAdequacyOutcome {
            mutation_kill_rate: None,
            mutants_killed: 0,
            mutants_total: 0,
            mutants_survived: 0,
        });
    }

    let _temp_rust_target_cleanup =
        TempRustTargetCleanupGuard::for_ephemeral_repo(patched_sb.path());
    let mut_sb = match MutationSandbox::create_with_extra_orig_repo(
        patched_sb.path(),
        Some(repo_path),
    ) {
        Ok(sb) => sb,
        Err(e) => {
            push_rlvr_finding(
                findings, "rlvr_mutation", "SANDBOX_CREATE_ERROR", "error", ".", None, None,
                format!("Failed to create Check 4d mutation sandbox: {}", e),
                "Check filesystem permissions and disk space.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(),
                gold_patch_bytes.clone(), effective_trust,
            )));
        }
    };

    let mut_start = Instant::now();
    let budget_deadline_ms = opts.budget_secs.max(1) * 1000;
    let mut targets_run = 0usize;
    let mut truncated_targets = 0usize;
    let mut budget_exceeded = false;
    let mut mutants_killed = 0usize;
    let mut mutants_total = 0usize;
    let mut mutants_survived = 0usize;

    for tgt_rel in effective_targets {
        let Some(gold_src) = read_bounded_source_file(&patched_sb.path().join(tgt_rel)) else {
            continue;
        };
        let ext = Path::new(tgt_rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let (lang_str, functions): (&str, Vec<FunctionSpan>) =
            if let Some(core_lang) = detect_language_for_ext(&ext) {
                (core_lang, parse_source_content(&gold_src, tgt_rel, core_lang).functions)
            } else if has_protocol_runner_for_ext(&cfg.runners, &ext) {
                let stem = Path::new(tgt_rel)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(tgt_rel.as_str())
                    .to_string();
                let total_lines = gold_src.lines().count().max(1);
                (ext.as_str(), vec![FunctionSpan {
                    function_id: format!("FILE:{}", tgt_rel),
                    name: stem,
                    start: 1,
                    end: total_lines,
                    signature: tgt_rel.clone(),
                    docstring: String::new(),
                    source: gold_src.clone(),
                    language: ext.clone(),
                    calls: Vec::new(),
                    uses: Vec::new(),
                }])
            } else {
                continue;
            };
        let hunk_lines_opt = patch_hunks.get(tgt_rel);
        for fn_span in &functions {
            if let Some(ref sym) = opts.target_symbol {
                if !rlvr_target_matches(sym, tgt_rel, fn_span) {
                    continue;
                }
            } else if let Some(hlines) = hunk_lines_opt
                && !hlines.iter().any(|&ln| ln >= fn_span.start && ln <= fn_span.end)
            {
                continue;
            }
            if targets_run >= opts.max_targets {
                truncated_targets += 1;
                continue;
            }
            if (mut_start.elapsed().as_millis() as u64) >= budget_deadline_ms {
                budget_exceeded = true;
                truncated_targets += 1;
                continue;
            }
            targets_run += 1;
            let (t_total, t_killed, t_survived) = evaluate_rlvr_mutation_target(
                &mut_sb, patched_sb, opts, cfg, tgt_rel, lang_str, &gold_src, fn_span,
                hunk_lines_opt, resolved_tests, effective_trust, mut_start, budget_deadline_ms,
                &mut budget_exceeded, findings,
            );
            mutants_total += t_total;
            mutants_killed += t_killed;
            mutants_survived += t_survived;
        }
    }

    if budget_exceeded {
        push_rlvr_finding(
            findings, "rlvr_mutation", "RLVR_MUTATION_BUDGET_EXCEEDED", "error", ".", None, None,
            format!("Check 4d mutation budget ({}s) expired with {} unevaluated gold-patch target(s) (fail-closed).", opts.budget_secs, truncated_targets),
            "Increase `--budget-secs` so all gold-patch targets are verified.",
        );
    } else if truncated_targets > 0 {
        push_rlvr_finding(
            findings, "rlvr_mutation", "RLVR_TARGETS_TRUNCATED", "error", ".", None, None,
            format!("{} gold-patch target function(s) exceeded `--max-targets {}` (fail-closed).", truncated_targets, opts.max_targets),
            "Increase `--max-targets` so all modified gold-patch functions are certified.",
        );
    }

    let mutation_kill_rate = if mutants_total == 0 {
        push_rlvr_finding(
            findings, "rlvr_mutation", "RLVR_ZERO_VIABLE_MUTANTS", "error",
            effective_targets.first().cloned().unwrap_or_else(|| ".".to_string()), None, None,
            "0 viable AST mutants were generated across the `--gold-patch` hunks (cannot certify mutation adequacy).",
            "Ensure `--gold-patch` modifies executable logic covered by `--test`.",
        );
        Some(0.0)
    } else {
        let rate = mutants_killed as f64 / mutants_total as f64;
        if rate + 1e-9 < opts.min_mutation_kill {
            push_rlvr_finding(
                findings, "rlvr_mutation", "RLVR_WEAK_MUTATION_ADEQUACY", "error",
                resolved_tests[0].clone(), None, None,
                format!("Gold-patch mutation kill rate {:.1}% ({}/{}) is below required threshold {:.1}% ({} surviving mutant(s)).", rate * 100.0, mutants_killed, mutants_total, opts.min_mutation_kill * 100.0, mutants_survived),
                "Add assertions killing surviving mutants (see RLVR_SURVIVING_MUTANT findings and witnesses).",
            );
        }
        Some(rate)
    };

    Ok(MutationAdequacyOutcome {
        mutation_kill_rate,
        mutants_killed,
        mutants_total,
        mutants_survived,
    })
}
