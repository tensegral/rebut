//! Shared Tier-M3 mutation evaluation options, accumulator, config-trust loader,
//! and verdict builders (`<= 6/6` internal fan-out).

use super::classify::{MutantOutcomeKind, classify_mutant_outcome, extract_output_snippet};
use super::runners::{ProtocolStatus, RunnerExecResult, collect_external_runner_script_paths};
use super::sandbox::MutationSandbox;
use crate::analyzers::git_diff::{
    are_repo_paths_dirty_in_worktree, is_rebut_toml_dirty_in_worktree,
};
use crate::foundation::config::{RebutConfig, RunnersConfig};
use crate::foundation::types::{
    AuditStrictness, ConsolidatedVerdict, MIN_QUALIFYING_SILVER_SCORE, MutantEvalDetail,
    MutantSpec, MutationGateResult, VerdictItem, VerifyProofResult,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(crate) struct VerifyProofOptions<'a> {
    pub(crate) read_only: bool,
    pub(crate) jobs_override: Option<usize>,
    pub(crate) allowed_lines: Option<&'a HashSet<usize>>,
    pub(crate) enable_witness: bool,
    pub(crate) shared_sandbox: Option<&'a MutationSandbox>,
    /// Optional pre-hoisted extra worker sandboxes reused across targets in `rebut verify`
    /// so parallel Tier-1 runs never re-clone the full repository per changed function.
    pub(crate) shared_worker_pool: Option<&'a [MutationSandbox]>,
    pub(crate) cached_baseline_ms: Option<u64>,
    pub(crate) trust_repo_config: bool,
    /// When `true` (e.g. `T0` slow baseline regime), prioritize critical ROR/LCR/Return mutants.
    pub(crate) prioritize_critical: bool,
    /// When `true` (`rlvr_cert`), apply `t0_budget::evaluate_t0_budget` inside `verify_proof`.
    pub(crate) apply_t0_budget: bool,
    /// Strictness mode controlling whether `T0 > slow_baseline_skip_ms` skips or caps.
    pub(crate) strictness: AuditStrictness,
    /// Optional pre-validated `RebutConfig` from `pr_gate`/`rlvr_cert` so inner verification
    /// never reloads a tampered live `rebut.toml` from disk.
    pub(crate) config_override: Option<&'a RebutConfig>,
}

impl Default for VerifyProofOptions<'_> {
    fn default() -> Self {
        Self {
            read_only: false,
            jobs_override: None,
            allowed_lines: None,
            enable_witness: false,
            shared_sandbox: None,
            shared_worker_pool: None,
            cached_baseline_ms: None,
            trust_repo_config: false,
            prioritize_critical: false,
            apply_t0_budget: false,
            strictness: AuditStrictness::VerifyDefault,
            config_override: None,
        }
    }
}

/// Loads `RebutConfig` (honoring an already-validated `config_override` when present) and
/// applies trust policy fail-closed whenever `rebut.toml` or any referenced external runner
/// adapter script is dirty in the worktree (`wave4_mutation_plan.md` §4.2).
pub(crate) fn load_effective_mutation_config(
    repo_path: &Path,
    trust_repo_config: bool,
    config_override: Option<&RebutConfig>,
) -> Result<RebutConfig, String> {
    if let Some(cfg) = config_override {
        return Ok(cfg.clone());
    }
    let mut cfg = RebutConfig::load_strict(repo_path)?;
    let dirty_toml = is_rebut_toml_dirty_in_worktree(repo_path);
    let adapter_scripts = collect_external_runner_script_paths(repo_path, &cfg.runners);
    let dirty_adapter = !adapter_scripts.is_empty()
        && are_repo_paths_dirty_in_worktree(repo_path, &adapter_scripts);
    let effective_trust = trust_repo_config && !dirty_toml && !dirty_adapter;
    let _ = cfg.runners.apply_trust_policy(effective_trust);
    Ok(cfg)
}

fn is_control_flow_header_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("if ")
        || t.starts_with("if(")
        || t.starts_with("elif ")
        || t.starts_with("else if ")
        || t.starts_with("else if(")
        || t.starts_with("while ")
        || t.starts_with("while(")
        || t.starts_with("for ")
        || t.starts_with("for(")
        || t.starts_with("match ")
}

pub(crate) fn expand_hunk_lines(
    allowed_lines: Option<&HashSet<usize>>,
    src: &str,
    start_line: usize,
    end_line: usize,
) -> Option<HashSet<usize>> {
    let raw_lines = allowed_lines?;
    if raw_lines.is_empty() {
        return None;
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut clamped: HashSet<usize> = HashSet::new();
    for &ln in raw_lines {
        if ln >= start_line && ln <= end_line {
            clamped.insert(ln);
            if ln > start_line
                && let Some(prev) = lines.get(ln - 2)
                && is_control_flow_header_line(prev)
            {
                clamped.insert(ln - 1);
            }
        }
    }
    Some(clamped)
}

pub(crate) fn is_rust_test_target(test_target: &str) -> bool {
    let file_part = test_target.trim().split("::").next().unwrap_or(test_target);
    Path::new(file_part)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
}

pub(crate) fn sandbox_tier_label(runners_cfg: &RunnersConfig) -> Option<String> {
    Some(
        if runners_cfg.sandbox {
            "workspace_allowlist"
        } else {
            "unsandboxed"
        }
        .to_string(),
    )
}

pub(crate) fn resolve_effective_jobs(cfg_jobs: usize, jobs_override: Option<usize>) -> usize {
    jobs_override
        .or_else(|| {
            std::env::var("REBUT_JOBS")
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
        })
        .unwrap_or(cfg_jobs)
        .clamp(1, 16)
}

pub(crate) fn tail_non_empty_lines(output: &str, max_lines: usize, max_chars: usize) -> String {
    let mut kept: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(max_lines)
        .collect();
    kept.reverse();
    let joined = kept.join(" | ");
    if joined.chars().count() <= max_chars {
        joined
    } else {
        let mut s: String = joined.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

pub(crate) fn build_verify_proof_consolidated_verdict(
    result: &VerifyProofResult,
    round: usize,
) -> ConsolidatedVerdict {
    let is_infra_error = result.proof_grade == "FAILED"
        || !result.pytest_passed
        || result
            .mutation_proof
            .as_ref()
            .is_some_and(|mp| mp.mutation_gate_status == "infra_error");
    let is_sub_threshold_silver = result.proof_grade.eq_ignore_ascii_case("SILVER")
        && !result
            .mutation_proof
            .as_ref()
            .and_then(|mp| mp.mutation_score)
            .is_some_and(|s| s >= MIN_QUALIFYING_SILVER_SCORE);
    let verdict = if is_infra_error {
        "ERROR"
    } else if result.proof_status == "pass" && !is_sub_threshold_silver {
        "APPROVE"
    } else {
        "REJECT"
    };

    let mut items = Vec::new();
    let mut warning_count = 0usize;
    if let Some(ref mp) = result.mutation_proof {
        for d in mp.details.iter().filter(|d| d.status == "survived") {
            let sev = if verdict == "APPROVE" {
                warning_count += 1;
                "warning"
            } else {
                "error"
            };
            let action = if let Some(ref w) = d.counterexample_witness {
                w.to_compact_action(d.line)
            } else {
                format!(
                    "Kill surviving {} mutant (`{}` -> `{}`).",
                    d.mutation,
                    d.original_code.trim(),
                    d.mutated_code.trim()
                )
            };
            items.push(VerdictItem {
                code: "MUTANT_SURVIVED".to_string(),
                severity: sev.to_string(),
                location: format!("{}:{}", result.target_id, d.line),
                action,
            });
        }
    }
    if verdict != "APPROVE" && items.is_empty() {
        items.push(VerdictItem {
            code: if is_infra_error {
                "VERIFY_PROOF_ERROR".to_string()
            } else {
                format!("PROOF_{}", result.proof_grade)
            },
            severity: "error".to_string(),
            location: result.target_id.clone(),
            action: result
                .message
                .lines()
                .next()
                .unwrap_or(&result.message)
                .to_string(),
        });
    }
    let blocking_count = if verdict == "APPROVE" {
        0
    } else {
        items.len().max(1)
    };
    ConsolidatedVerdict::build(verdict, round, 3, blocking_count, warning_count, items)
}

pub(crate) fn verify_proof_error(
    target_id: &str,
    test_target: &str,
    pytest_passed: bool,
    pytest_returncode: i32,
    message: String,
) -> VerifyProofResult {
    let mut res = VerifyProofResult {
        status: "error".to_string(),
        track: "rust_native".to_string(),
        proof_status: "fail".to_string(),
        proof_grade: "FAILED".to_string(),
        target_id: target_id.to_string(),
        test_target: test_target.to_string(),
        pytest_passed,
        pytest_returncode,
        message,
        covered_fraction: 0.0,
        covered_lines: Vec::new(),
        covered_line_count: 0,
        function_line_count: 0,
        mutation_proof: None,
        sandbox_tier: None,
        consolidated_verdict: None,
        t0_budget_note: None,
    };
    res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
    res
}

pub(crate) fn mutation_gate_error(
    gate_status: &str,
    message: String,
    sb_tier: Option<String>,
    execution_mode: Option<&str>,
) -> MutationGateResult {
    MutationGateResult {
        status: "error".to_string(),
        mutation_gate_status: gate_status.to_string(),
        mutants_total: 0,
        mutants_killed: 0,
        mutants_survived: 0,
        mutation_score: None,
        proof_grade: "FAILED".to_string(),
        message,
        details: Vec::new(),
        causal_reflexion: None,
        sandbox_tier: sb_tier,
        execution_mode: execution_mode.map(ToString::to_string),
        t0_budget_note: None,
    }
}

#[derive(Default)]
pub(crate) struct MutantEvalAccumulator {
    pub(crate) details: Vec<MutantEvalDetail>,
    pub(crate) surviving_sources: HashMap<usize, String>,
    pub(crate) killed: usize,
    pub(crate) survived: usize,
    pub(crate) infra_timeouts: usize,
    pub(crate) infra_errors: usize,
    pub(crate) stillborn: usize,
    pub(crate) viable_count: usize,
    pub(crate) runs_executed: usize,
    pub(crate) first_stillborn_snippet: Option<String>,
    pub(crate) first_infra_error: Option<String>,
}

impl MutantEvalAccumulator {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_outcome(
        &mut self,
        spec: &MutantSpec,
        lang: &str,
        test_target: &str,
        duration_ms: u64,
        passed: bool,
        code: i32,
        output: &str,
        baseline_ms: u64,
        mutant_timeout_ms: u64,
    ) {
        self.runs_executed += 1;
        let (kind, status, verdict, kill_reason) =
            classify_mutant_outcome(lang, passed, code, output, baseline_ms, mutant_timeout_ms);
        let output_snippet = if matches!(
            kind,
            MutantOutcomeKind::Unviable
                | MutantOutcomeKind::InfraTimeout
                | MutantOutcomeKind::InfraError
        ) || !passed
        {
            extract_output_snippet(output, 400)
        } else {
            None
        };

        match kind {
            MutantOutcomeKind::Survived => {
                self.survived += 1;
                self.viable_count += 1;
                self.surviving_sources
                    .insert(self.runs_executed, spec.mutated_source.clone());
            }
            MutantOutcomeKind::Killed => {
                self.killed += 1;
                self.viable_count += 1;
            }
            MutantOutcomeKind::InfraTimeout => {
                self.infra_timeouts += 1;
                self.viable_count += 1;
            }
            MutantOutcomeKind::InfraError => {
                self.infra_errors += 1;
                if self.first_infra_error.is_none() {
                    self.first_infra_error = extract_output_snippet(output, 500)
                        .or_else(|| Some("Runner infrastructure error".to_string()));
                }
            }
            MutantOutcomeKind::Unviable => {
                self.stillborn += 1;
                if self.first_stillborn_snippet.is_none() {
                    self.first_stillborn_snippet = extract_output_snippet(output, 500);
                }
            }
        }

        self.details.push(MutantEvalDetail {
            mutant_id: self.runs_executed,
            persona: spec.persona.clone(),
            line: spec.line,
            mutation: spec.mutation.clone(),
            original_code: spec.original_line.clone(),
            mutated_code: spec.mutated_line.clone(),
            status: status.to_string(),
            verdict: verdict.to_string(),
            kill_reason: Some(kill_reason.to_string()),
            duration_ms: Some(duration_ms),
            output_snippet,
            command: Some(test_target.to_string()),
            counterexample_witness: None,
        });
    }

    /// Records a structured `RunnerExecResult`. For Open JSON Runner Protocol v1 outcomes
    /// (`protocol_status.is_some()`), maps directly from `ProtocolStatus` WITHOUT invoking
    /// Core-4 `classify_mutant_outcome` so `InfraError` NEVER increments `killed`/`viable_count`.
    /// Returns `true` when `ProtocolStatus::InfraError` occurred (signaling fail-fast stop).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_structured_outcome(
        &mut self,
        spec: &MutantSpec,
        lang: &str,
        test_target: &str,
        duration_ms: u64,
        exec_res: &RunnerExecResult,
        baseline_ms: u64,
        mutant_timeout_ms: u64,
    ) -> bool {
        let Some(pstatus) = exec_res.protocol_status else {
            self.record_outcome(
                spec,
                lang,
                test_target,
                duration_ms,
                exec_res.passed,
                exec_res.exit_code,
                &exec_res.output,
                baseline_ms,
                mutant_timeout_ms,
            );
            return false;
        };

        self.runs_executed += 1;
        let reported_ms = exec_res.duration_ms.unwrap_or(duration_ms);
        let (status, verdict, kill_reason, output_snippet, is_infra) = match pstatus {
            ProtocolStatus::Passed => {
                self.survived += 1;
                self.viable_count += 1;
                self.surviving_sources
                    .insert(self.runs_executed, spec.mutated_source.clone());
                ("survived", "SURVIVED", "SURVIVED", None, false)
            }
            ProtocolStatus::Failed => {
                self.killed += 1;
                self.viable_count += 1;
                (
                    "killed",
                    "KILLED",
                    "PROTOCOL_TEST_FAILED",
                    extract_output_snippet(&exec_res.output, 400),
                    false,
                )
            }
            ProtocolStatus::CompileError => {
                self.stillborn += 1;
                if self.first_stillborn_snippet.is_none() {
                    self.first_stillborn_snippet = extract_output_snippet(&exec_res.output, 500);
                }
                (
                    "stillborn",
                    "UNVIABLE",
                    "PROTOCOL_COMPILE_ERROR",
                    extract_output_snippet(&exec_res.output, 400),
                    false,
                )
            }
            ProtocolStatus::InfraError => {
                self.infra_errors += 1;
                if self.first_infra_error.is_none() {
                    self.first_infra_error = extract_output_snippet(&exec_res.output, 500)
                        .or_else(|| Some("Protocol runner infrastructure error".to_string()));
                }
                (
                    "infra_error",
                    "INFRA_ERROR",
                    "PROTOCOL_INFRA_ERROR",
                    extract_output_snippet(&exec_res.output, 400),
                    true,
                )
            }
        };

        self.details.push(MutantEvalDetail {
            mutant_id: self.runs_executed,
            persona: spec.persona.clone(),
            line: spec.line,
            mutation: spec.mutation.clone(),
            original_code: spec.original_line.clone(),
            mutated_code: spec.mutated_line.clone(),
            status: status.to_string(),
            verdict: verdict.to_string(),
            kill_reason: Some(kill_reason.to_string()),
            duration_ms: Some(reported_ms),
            output_snippet,
            command: Some(test_target.to_string()),
            counterexample_witness: None,
        });
        is_infra
    }
}

pub(crate) struct EvalMutationsArgs<'a> {
    pub(crate) repo_path: &'a Path,
    pub(crate) target_id: &'a str,
    pub(crate) source_file: &'a str,
    pub(crate) test_target: &'a str,
    pub(crate) max_mutants: usize,
    pub(crate) pytest_args: Option<&'a str>,
    pub(crate) baseline_ms_opt: Option<u64>,
    pub(crate) shared_sandbox: Option<&'a MutationSandbox>,
    pub(crate) rust_sandbox_warmed: bool,
    pub(crate) entry_trap_passed: bool,
    pub(crate) read_only: bool,
    pub(crate) jobs_override: Option<usize>,
    pub(crate) allow_rust_schemata: bool,
    pub(crate) allowed_lines: Option<&'a HashSet<usize>>,
    pub(crate) enable_witness: bool,
    pub(crate) shared_worker_pool: Option<&'a [MutationSandbox]>,
    pub(crate) trust_repo_config: bool,
    pub(crate) prioritize_critical: bool,
    pub(crate) config_override: Option<&'a RebutConfig>,
}
