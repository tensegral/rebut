pub(crate) mod classify;
pub(crate) mod impact;
pub(crate) mod operators;
pub(crate) mod probe;
pub(crate) mod process;
pub(crate) mod runners;
pub(crate) mod sandbox;
pub(crate) mod schemata;
pub(crate) mod witness;

#[derive(Default)]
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

fn expand_hunk_lines(
    allowed_lines: Option<&HashSet<usize>>,
    src: &str,
    start_line: usize,
    end_line: usize,
) -> Option<HashSet<usize>> {
    let raw = allowed_lines?;
    if raw.is_empty() {
        return None;
    }
    let lines: Vec<&str> = src.lines().collect();
    // Clamp strictly to the changed hunk lines inside `start_line..=end_line` (pure-deletion
    // hunks already include their `±1` anchor lines from `git_diff.rs`), and include ONLY an
    // immediately preceding control-flow header line (`if`/`elif`/`while`/`for`/`match`) so
    // editing a branch body still verifies its guard without bleeding onto untouched sibling
    // statements in large OSS constructors/functions!
    let mut clamped: HashSet<usize> = HashSet::new();
    for &ln in raw {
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

pub use classify::{has_real_test_execution_failure, is_compile_error_output};
pub use probe::{
    build_entry_trap_source, evaluate_entry_trap_verdict, find_c_cpp_include_insert_offset,
};
pub use runners::sanitize_pytest_extra_args;
pub use sandbox::{FileRestoreGuard, MutationSandbox, RepoMutationLockGuard};

use crate::arena::CausalReflexionEngine;
use crate::ast_graph::{
    ParsedFileSummary, detect_language_for_ext, find_matching_function, is_brace_language_source,
    is_declaration_file, is_noisy_dir, is_test_file_path, mask_brace_line, mask_python_line,
    parse_source_content, read_bounded_source_file, resolve_source_file,
    sanitize_repo_relative_path, strip_python_string_prefix, update_triple_quote_state,
};
use crate::config::{RebutConfig, RunnersConfig, normalized_ast_sha256};
use crate::memory_cls::GraphMemoryManager;
use crate::models::{
    ConsolidatedVerdict, MutantEvalDetail, MutantSpec, MutationGateResult, VerdictItem,
    VerifyProofResult, is_proof_qualifying,
};
use classify::{MutantOutcomeKind, classify_mutant_outcome, extract_output_snippet};
use rayon::prelude::*;
use regex::Regex;
use runners::RunnerPhase;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

fn is_rust_test_target(test_target: &str) -> bool {
    let file_part = test_target.trim().split("::").next().unwrap_or(test_target);
    Path::new(file_part)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
}

/// Runs a single Cargo warmup (`cargo test --no-run` into external OS-cache `mut_target/<sha12>`
/// under per-repo `<sha12>.lock` and `CARGO_ENCODED_RUSTFLAGS`, compile timeout >= 300s) and then
/// measures `sandbox_baseline_ms` on the unmodified sandbox so Entry-Trap and mutant timeouts
/// reflect warm test execution latency rather than cold compilation time.
fn warmup_rust_sandbox_and_measure_baseline(
    sandbox: &MutationSandbox,
    repo_path: &Path,
    test_target: &str,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
) -> Result<u64, String> {
    let (w_ok, w_code, w_out) =
        runners::warmup_rust_mut_target(sandbox.path(), repo_path, test_target, runners_cfg, None);
    if !w_ok {
        let tail: Vec<&str> = w_out.lines().rev().take(6).collect();
        let snippet = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("CARGO_WARMUP_FAILED (exit {}): {}", w_code, snippet));
    }

    let sb_t0 = Instant::now();
    let (sb_ok, sb_code, sb_out) = runners::run_test_runner_with_phase(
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

    crate::diag::debug(
        "sandbox",
        format!(
            "Rust Cargo warmup succeeded; measured sandbox_baseline_ms={}ms",
            sandbox_baseline_ms
        ),
    );
    Ok(sandbox_baseline_ms)
}

fn sandbox_tier_label(runners_cfg: &RunnersConfig) -> Option<String> {
    Some(
        if runners_cfg.sandbox {
            "workspace_allowlist"
        } else {
            "unsandboxed"
        }
        .to_string(),
    )
}

fn resolve_effective_jobs(cfg_jobs: usize, jobs_override: Option<usize>) -> usize {
    jobs_override
        .or_else(|| {
            std::env::var("REBUT_JOBS")
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
        })
        .unwrap_or(cfg_jobs)
        .clamp(1, 16)
}

fn tail_non_empty_lines(output: &str, max_lines: usize, max_chars: usize) -> String {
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
    let is_infra_error = result.proof_grade == "FAILED" || !result.pytest_passed;
    let is_sub_threshold_silver = result.proof_grade.eq_ignore_ascii_case("SILVER")
        && !result
            .mutation_proof
            .as_ref()
            .and_then(|mp| mp.mutation_score)
            .is_some_and(|s| s >= crate::models::MIN_QUALIFYING_SILVER_SCORE);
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

fn verify_proof_error(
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
    };
    res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
    res
}

#[derive(Default)]
struct MutantEvalAccumulator {
    details: Vec<MutantEvalDetail>,
    surviving_sources: HashMap<usize, String>,
    killed: usize,
    survived: usize,
    infra_timeouts: usize,
    stillborn: usize,
    viable_count: usize,
    runs_executed: usize,
    first_stillborn_snippet: Option<String>,
}

impl MutantEvalAccumulator {
    #[allow(clippy::too_many_arguments)]
    fn record_outcome(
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
            MutantOutcomeKind::Unviable | MutantOutcomeKind::InfraTimeout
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
}

enum RustSchemataOutcome {
    Fallback,
    Pseudosweep,
    Completed {
        result: Box<MutationGateResult>,
        entry_trap_confirmed: bool,
    },
    FatalError(String),
}

/// Checks whether a test file actually invokes or references `short_sym` in executable test code
/// (ignoring `#` / `//` / `/*...*/` comments, multi-line `"""`/`'''` docstrings, multi-line
/// `from ... import (...)`, `import { ... }`, `use ...` blocks, and `def test_...` function headers).
fn is_target_invoked_in_test(test_content: &str, short_sym: &str) -> bool {
    let trimmed_sym = short_sym.trim();
    if trimmed_sym.is_empty() {
        return false;
    }
    let escaped = regex::escape(trimmed_sym);
    let Ok(sym_re) = Regex::new(&format!(r"\b{}\b", escaped)) else {
        return false;
    };
    let is_brace = is_brace_language_source(test_content);
    let mut in_triple: Option<&str> = None;
    let mut in_block_comment = false;
    let mut in_multiline_import = false;
    let mut import_paren_depth: i32 = 0;

    for line in test_content.lines() {
        if !is_brace {
            let was_triple = in_triple.is_some();
            in_triple = update_triple_quote_state(line, in_triple);
            if was_triple || in_triple.is_some() {
                continue;
            }
        }

        let code_only = if is_brace {
            mask_brace_line(line, &mut in_block_comment)
        } else {
            mask_python_line(line)
        };
        let code_trim = code_only.trim();
        let trimmed = line.trim();
        let stripped_prefix = strip_python_string_prefix(trimmed);

        if code_trim.is_empty()
            || (!is_brace && trimmed.starts_with('#'))
            || (is_brace && trimmed.starts_with("//"))
            || trimmed.starts_with("def test_")
            || trimmed.starts_with("async def test_")
            || trimmed.starts_with("fn test_")
            || trimmed.starts_with("pub fn test_")
            || trimmed.starts_with("async fn test_")
            || (!is_brace
                && (stripped_prefix.starts_with("\"\"\"") || stripped_prefix.starts_with("'''")))
        {
            continue;
        }

        if in_multiline_import {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth <= 0 && !code_trim.ends_with('\\') {
                in_multiline_import = false;
            }
            continue;
        }

        if code_trim.starts_with("import ")
            || code_trim.starts_with("from ")
            || (is_brace && code_trim.starts_with("use "))
        {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth > 0 || code_trim.ends_with('\\') {
                in_multiline_import = true;
            }
            continue;
        }

        if code_trim.contains("if False")
            || code_trim.contains("if false")
            || code_trim.contains("if (false)")
            || code_trim.contains("if 0:")
        {
            continue;
        }

        if sym_re.is_match(code_trim) {
            return true;
        }
    }
    false
}

pub fn test_content_has_assertions(test_content: &str, rel_test_file: &str) -> bool {
    let extracted = crate::test_graph::extract_verified_test_functions(test_content, rel_test_file);
    if extracted.is_empty() {
        crate::test_graph::body_contains_assertions(test_content)
    } else {
        extracted.iter().any(|f| f.has_assertions)
    }
}

pub struct MicroMutationGate;

impl MicroMutationGate {
    /// Generate 3-Persona Red Team AST Mutants:
    /// - Red 1 (Boundary Hunter): comparison & arithmetic operators
    /// - Red 2 (Side-Effect Nullifier): boolean literals & state assignments
    /// - Red 3 (Chaos Poisoner): guard conditions & exception branches
    pub fn collect_mutants_for_target(
        source_code: &str,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        operators::collect_mutants_for_target(source_code, start_line, end_line, max_mutants)
    }

    /// Context-aware variant of `collect_mutants_for_target` that uses Tree-sitter to mask
    /// non-executable syntax (comments, strings, generics `<T>`/`>>`, type annotations, and headers).
    pub fn collect_mutants_for_target_with_context(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        operators::collect_mutants_for_target_with_context(
            source_code,
            rel_path,
            lang,
            start_line,
            end_line,
            max_mutants,
        )
    }

    /// Hunk-filtered variant restricting AST mutant candidates to `allowed_lines` BEFORE round-robin
    /// selection so mutation budgets concentrate on modified diff hunks.
    pub(crate) fn collect_mutants_for_target_with_hunk_lines(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
        allowed_lines: Option<&HashSet<usize>>,
    ) -> Vec<MutantSpec> {
        operators::collect_mutants_for_target_with_lines(
            source_code,
            rel_path,
            lang,
            start_line,
            end_line,
            max_mutants,
            allowed_lines,
        )
    }

    pub fn evaluate_mutations(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> MutationGateResult {
        Self::evaluate_mutations_internal(
            repo_path,
            target_id,
            source_file,
            test_target,
            max_mutants,
            pytest_args,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_mutations_internal(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
        baseline_ms_opt: Option<u64>,
    ) -> MutationGateResult {
        Self::evaluate_mutations_with_sandbox(
            repo_path,
            target_id,
            source_file,
            test_target,
            max_mutants,
            pytest_args,
            baseline_ms_opt,
            None,
            false,
            true,
            false,
            None,
            true,
            None,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_mutation_gate_result(
        repo_path: &Path,
        target_id: &str,
        safe_source_rel: &str,
        test_target: &str,
        lang: &str,
        original_code: &str,
        matched_fn: Option<&crate::models::FunctionSpan>,
        read_only: bool,
        sb_tier: Option<String>,
        execution_mode: &'static str,
        baseline_ms: u64,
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
            stillborn,
            viable_count: valid_total,
            first_stillborn_snippet,
            ..
        } = acc;

        if enable_witness && survived > 0 {
            witness::enrich_surviving_mutants(
                repo_path,
                sandbox,
                runners_cfg,
                safe_source_rel,
                lang,
                original_code,
                matched_fn,
                test_target,
                &mut details,
                &surviving_sources,
            );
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
            };
        }

        let score = if valid_total > 0 {
            Some(((killed as f64 / valid_total as f64) * 100.0).round() / 100.0)
        } else {
            None
        };

        let mut causal_reflexion = None;
        let (gate_status, proof_grade, message) = if let Some(first_survived) =
            details.iter().find(|d| d.status == "survived")
        {
            let reflexion = CausalReflexionEngine::diagnose(target_id, first_survived);
            let fn_src_slice = matched_fn
                .map(|f| f.source.as_str())
                .unwrap_or(original_code);
            let target_ast_sha = normalized_ast_sha256(fn_src_slice, lang);
            if !read_only {
                let _lesson_lock = RepoMutationLockGuard::acquire(repo_path);
                let _ = GraphMemoryManager::pin_lesson_with_metadata(
                    repo_path,
                    target_id,
                    &reflexion.actionable_directive,
                    &reflexion.failure_mode,
                    &first_survived.mutation,
                    Some(test_target),
                    Some(&target_ast_sha),
                );
            }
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

        let result_status = if matches!(proof_grade.as_str(), "BRONZE" | "INCONCLUSIVE" | "FAILED")
        {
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
        }
    }

    /// Unified 1B Rust compile-once function-body schemata runner shared by both
    /// `verify_proof_with_options` (fused probe + mutants) and direct `evaluate_mutations_with_sandbox`.
    ///
    /// Restores the sandbox source file IMMEDIATELY after compilation finishes (single restore
    /// site), so `CARGO_MANIFEST_DIR` always holds clean original code during binary execution.
    #[allow(clippy::too_many_arguments)]
    fn try_run_rust_schemata(
        sb: &MutationSandbox,
        repo_path: &Path,
        target_id: &str,
        safe_source_rel: &str,
        test_target: &str,
        original_code: &str,
        matched_fn: &crate::models::FunctionSpan,
        specs: &[MutantSpec],
        include_probe: bool,
        read_only: bool,
        runners_cfg: &RunnersConfig,
        sb_tier: Option<String>,
        enable_witness: bool,
    ) -> RustSchemataOutcome {
        let Some(plan) = schemata::build_rust_function_schemata(
            original_code,
            safe_source_rel,
            sb.path(),
            matched_fn,
            specs,
            include_probe,
        ) else {
            return RustSchemataOutcome::Fallback;
        };

        if let Err(err) = sb.overwrite_rel(safe_source_rel, &plan.schemata_source) {
            return RustSchemataOutcome::FatalError(format!(
                "SANDBOX_WRITE_ERROR (fail-closed): {}",
                err
            ));
        }

        let compile_res = runners::compile_rust_schemata_and_find_test_bin(
            sb.path(),
            repo_path,
            test_target,
            runners_cfg,
        );

        // Single restore point: restore original source immediately after compilation finishes
        // so tests reading files under `CARGO_MANIFEST_DIR` never see rewritten schemata code.
        let restore_res = sb.restore_rel(safe_source_rel, original_code);
        let bin = match compile_res {
            Ok(b) => {
                if let Err(r_err) = restore_res {
                    return RustSchemataOutcome::FatalError(format!(
                        "SANDBOX_RESTORE_ERROR (fail-closed): {}",
                        r_err
                    ));
                }
                b
            }
            Err(
                runners::RustSchemataCompileFailure::CompileTimeout(err)
                | runners::RustSchemataCompileFailure::InfraError(err),
            ) => {
                if let Err(r_err) = restore_res {
                    return RustSchemataOutcome::FatalError(format!(
                        "SANDBOX_RESTORE_ERROR (fail-closed): {} (during compile failure: {})",
                        r_err, err
                    ));
                }
                return RustSchemataOutcome::FatalError(err);
            }
            Err(
                runners::RustSchemataCompileFailure::CompileFailed(err)
                | runners::RustSchemataCompileFailure::AmbiguousOrMissingExecutable(err),
            ) => {
                crate::diag::debug("schemata", format!("Rust schemata fallback: {}", err));
                if let Err(r_err) = restore_res {
                    return RustSchemataOutcome::FatalError(format!(
                        "SANDBOX_RESTORE_ERROR (fail-closed): {}",
                        r_err
                    ));
                }
                return RustSchemataOutcome::Fallback;
            }
        };

        // Step A: Baseline sanity check on `REBUT_MUTANT_ID=0`
        let t_s = Instant::now();
        let (s_ok, s_code, s_out) = runners::run_compiled_rust_test_bin(
            &bin,
            runners_cfg,
            "0",
            runners_cfg.max_timeout_ms,
        );
        if s_code == process::SPAWN_ERROR_EXIT_CODE {
            return RustSchemataOutcome::FatalError(format!(
                "SANDBOX_EXEC_ERROR (fail-closed): {}",
                s_out
            ));
        }
        if !s_ok || runners::rust_output_ran_zero_tests(&s_out) {
            crate::diag::debug(
                "schemata",
                "Rust schemata sanity check '0' failed or ran 0 tests; falling back to sequential.",
            );
            return RustSchemataOutcome::Fallback;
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
                runners::run_compiled_rust_test_bin(&bin, runners_cfg, "probe", bin_timeout_ms);
            if p_code == process::SPAWN_ERROR_EXIT_CODE {
                return RustSchemataOutcome::FatalError(format!(
                    "SANDBOX_PROBE_ERROR (fail-closed): {}",
                    p_out
                ));
            }
            if p_code == 124 {
                return RustSchemataOutcome::FatalError(format!(
                    "SANDBOX_PROBE_ERROR (fail-closed): ENTRY_TRAP_TIMEOUT (exceeded {}ms)",
                    bin_timeout_ms
                ));
            }
            if p_out.contains("__REBUT_PROBE__")
                && probe::evaluate_entry_trap_verdict("rust", p_ok, p_code, &p_out)
            {
                entry_trap_confirmed = true;
            } else if p_ok {
                return RustSchemataOutcome::Pseudosweep;
            } else {
                crate::diag::debug(
                    "schemata",
                    "Rust schemata probe failed without __REBUT_PROBE__ marker; falling back to standalone probe + sequential.",
                );
                return RustSchemataOutcome::Fallback;
            }
        }

        // Step C: Execute all compiled mutant arms sequentially (`~5-50ms` each, 0 CWD races)
        let mut acc = MutantEvalAccumulator::default();
        for arm in &plan.arms {
            let spec = &specs[arm.spec_idx];
            let t_mut = Instant::now();
            let (passed, code, output) = runners::run_compiled_rust_test_bin(
                &bin,
                runners_cfg,
                &arm.mutant_id.to_string(),
                bin_timeout_ms,
            );
            if code == process::SPAWN_ERROR_EXIT_CODE {
                return RustSchemataOutcome::FatalError(format!(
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

        let result = Self::finalize_mutation_gate_result(
            repo_path,
            target_id,
            safe_source_rel,
            test_target,
            "rust",
            original_code,
            Some(matched_fn),
            read_only,
            sb_tier,
            "rust_schemata",
            bin_baseline_ms,
            bin_timeout_ms,
            Some(sb),
            runners_cfg,
            enable_witness,
            acc,
        );
        RustSchemataOutcome::Completed {
            result: Box::new(result),
            entry_trap_confirmed,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_mutations_with_sandbox(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
        baseline_ms_opt: Option<u64>,
        shared_sandbox: Option<&MutationSandbox>,
        rust_sandbox_warmed: bool,
        entry_trap_passed: bool,
        read_only: bool,
        jobs_override: Option<usize>,
        allow_rust_schemata: bool,
        allowed_lines: Option<&HashSet<usize>>,
        enable_witness: bool,
        shared_worker_pool: Option<&[MutationSandbox]>,
    ) -> MutationGateResult {
        let Some(safe_source_rel) = sanitize_repo_relative_path(repo_path, source_file) else {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "rejected".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: None,
                proof_grade: "FAILED".to_string(),
                message: format!(
                    "Security boundary violation: rejected unsafe source_file path '{}'",
                    source_file
                ),
                details: Vec::new(),
                causal_reflexion: None,
                sandbox_tier: None,
                execution_mode: None,
            };
        };

        let cfg = match RebutConfig::load_strict(repo_path) {
            Ok(c) => c,
            Err(err) => {
                crate::diag::warn("config", &err);
                return MutationGateResult {
                    status: "error".to_string(),
                    mutation_gate_status: "error".to_string(),
                    mutants_total: 0,
                    mutants_killed: 0,
                    mutants_survived: 0,
                    mutation_score: None,
                    proof_grade: "FAILED".to_string(),
                    message: format!("INVALID_REBUT_TOML: {}", err),
                    details: Vec::new(),
                    causal_reflexion: None,
                    sandbox_tier: None,
                    execution_mode: None,
                };
            }
        };
        let sb_tier = sandbox_tier_label(&cfg.runners);
        let abs_source = repo_path.join(&safe_source_rel);
        let Some(original_code) = read_bounded_source_file(&abs_source) else {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "error".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: None,
                proof_grade: "FAILED".to_string(),
                message: format!(
                    "Source file not found or exceeds 1MB limit: {}",
                    safe_source_rel
                ),
                details: Vec::new(),
                causal_reflexion: None,
                sandbox_tier: sb_tier,
                execution_mode: None,
            };
        };

        let ext = abs_source
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed = parse_source_content(&original_code, &safe_source_rel, lang);

        let clean_sym = target_id
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| target_id.trim().strip_prefix("CLASS:"))
            .or_else(|| target_id.trim().strip_prefix("FILE:"))
            .unwrap_or(target_id.trim());
        let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym);
        let is_file_target = target_id.trim().starts_with("FILE:")
            || Path::new(after_file)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext)
                .is_some();
        let short_sym = after_file.split('.').next_back().unwrap_or(after_file);
        let has_class = parsed
            .classes
            .iter()
            .any(|c| c == short_sym || c == after_file);

        let matched_fn = find_matching_function(&parsed.functions, target_id);
        if (target_id.trim().starts_with("FUNC:") && matched_fn.is_none())
            || (!is_file_target && matched_fn.is_none() && !has_class)
        {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "error".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: None,
                proof_grade: "FAILED".to_string(),
                message: format!(
                    "Target '{}' not found in source file '{}'",
                    target_id, safe_source_rel
                ),
                details: Vec::new(),
                causal_reflexion: None,
                sandbox_tier: sb_tier,
                execution_mode: None,
            };
        }

        let (start_line, end_line) = matched_fn
            .map(|f| (f.start, f.end))
            .unwrap_or((1, original_code.lines().count().max(1)));

        let src_lang = Path::new(&safe_source_rel)
            .extension()
            .and_then(|s| s.to_str())
            .and_then(detect_language_for_ext);
        let expanded_hunk = expand_hunk_lines(allowed_lines, &original_code, start_line, end_line);
        let effective_max = max_mutants.max(1);
        let max_total_runs = effective_max.saturating_mul(2);
        let specs = Self::collect_mutants_for_target_with_hunk_lines(
            &original_code,
            Some(&safe_source_rel),
            src_lang,
            start_line,
            end_line,
            effective_max,
            expanded_hunk.as_ref(),
        );

        let raw_tf = test_target.split("::").next().unwrap_or(test_target);
        let has_assertions = sanitize_repo_relative_path(repo_path, raw_tf)
            .and_then(|safe_tf| {
                read_bounded_source_file(&repo_path.join(&safe_tf))
                    .map(|tc| test_content_has_assertions(&tc, &safe_tf))
            })
            .unwrap_or(false);

        if specs.is_empty() {
            if has_assertions {
                if expanded_hunk.is_some() && entry_trap_passed {
                    return MutationGateResult {
                        status: "passed".to_string(),
                        mutation_gate_status: "hunk_no_mutants".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "NO_MUTANTS".to_string(),
                        message: "HUNK_NO_MUTABLE_OPS: Changed hunk contains 0 mutatable AST operators; real assertions and invocation/entry-trap confirmed.".to_string(),
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
                let risk_tier = crate::blueprint::assess_file_risk_tier(
                    repo_path,
                    &safe_source_rel,
                    Some(&original_code),
                    0,
                );
                if is_proof_qualifying("NO_MUTANTS", None, &risk_tier, true, entry_trap_passed) {
                    return MutationGateResult {
                        status: "passed".to_string(),
                        mutation_gate_status: "verified_no_mutants".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "NO_MUTANTS".to_string(),
                        message: "NO_MUTANTS: No mutatable AST operators found in target; real assertions and invocation/entry-trap confirmed.".to_string(),
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
                let gate_status = if risk_tier.eq_ignore_ascii_case("HIGH") {
                    "high_risk_no_mutants"
                } else {
                    "unverified_no_mutants"
                };
                return MutationGateResult {
                    status: "error".to_string(),
                    mutation_gate_status: gate_status.to_string(),
                    mutants_total: 0,
                    mutants_killed: 0,
                    mutants_survived: 0,
                    mutation_score: None,
                    proof_grade: "NO_MUTANTS".to_string(),
                    message: format!(
                        "NO_MUTANTS rejected (risk_tier={}, entry_trap_passed={}): target has 0 mutatable AST operators and cannot qualify on HIGH-risk paths or without entry-trap confirmation.",
                        risk_tier, entry_trap_passed
                    ),
                    details: Vec::new(),
                    causal_reflexion: None,
                    sandbox_tier: sb_tier,
                    execution_mode: None,
                };
            }
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "no_assertions".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: None,
                proof_grade: "BRONZE".to_string(),
                message: "BRONZE: No mutatable AST operators found and test has zero assertions."
                    .to_string(),
                details: Vec::new(),
                causal_reflexion: None,
                sandbox_tier: sb_tier,
                execution_mode: None,
            };
        }

        let _repo_lock = if cfg.runners.sandbox {
            None
        } else {
            match RepoMutationLockGuard::try_acquire(repo_path) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    return MutationGateResult {
                        status: "error".to_string(),
                        mutation_gate_status: "lock_error".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "FAILED".to_string(),
                        message: format!("LOCK_ERROR (fail-closed): {}", err),
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
            }
        };

        let owned_sandbox = if cfg.runners.sandbox && shared_sandbox.is_none() {
            match MutationSandbox::create(repo_path) {
                Ok(sb) => Some(sb),
                Err(err) => {
                    return MutationGateResult {
                        status: "error".to_string(),
                        mutation_gate_status: "sandbox_error".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "FAILED".to_string(),
                        message: format!(
                            "SANDBOX_ERROR (fail-closed, live tree untouched): {}",
                            err
                        ),
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
            }
        } else {
            None
        };
        let active_sandbox: Option<&MutationSandbox> = shared_sandbox.or(owned_sandbox.as_ref());

        // 1B: Direct Rust compile-once function-body schemata (checked BEFORE legacy warmup!)
        if allow_rust_schemata
            && lang == "rust"
            && is_rust_test_target(test_target)
            && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
            && !is_file_target
            && let (Some(sb), Some(fn_span)) = (active_sandbox, matched_fn)
        {
            match Self::try_run_rust_schemata(
                sb,
                repo_path,
                target_id,
                &safe_source_rel,
                test_target,
                &original_code,
                fn_span,
                &specs,
                false,
                read_only,
                &cfg.runners,
                sb_tier.clone(),
                enable_witness,
            ) {
                RustSchemataOutcome::Completed { result, .. } => return *result,
                RustSchemataOutcome::FatalError(err) => {
                    return MutationGateResult {
                        status: "error".to_string(),
                        mutation_gate_status: "sandbox_error".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "FAILED".to_string(),
                        message: err,
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
                RustSchemataOutcome::Fallback | RustSchemataOutcome::Pseudosweep => {}
            }
        }

        let _restore_guard = if active_sandbox.is_none() {
            Some(FileRestoreGuard::new(
                abs_source.clone(),
                original_code.clone(),
            ))
        } else {
            None
        };

        let run_root: &Path = active_sandbox.map(MutationSandbox::path).unwrap_or(repo_path);
        let mut_source_path = run_root.join(&safe_source_rel);

        let warmed_rust_baseline_ms = if let Some(sb) = active_sandbox
            && is_rust_test_target(test_target)
            && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
            && !rust_sandbox_warmed
        {
            match warmup_rust_sandbox_and_measure_baseline(
                sb,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
            ) {
                Ok(ms) => Some(ms),
                Err(err) => {
                    return MutationGateResult {
                        status: "error".to_string(),
                        mutation_gate_status: "sandbox_error".to_string(),
                        mutants_total: 0,
                        mutants_killed: 0,
                        mutants_survived: 0,
                        mutation_score: None,
                        proof_grade: "FAILED".to_string(),
                        message: err,
                        details: Vec::new(),
                        causal_reflexion: None,
                        sandbox_tier: sb_tier,
                        execution_mode: None,
                    };
                }
            }
        } else {
            None
        };

        let baseline_ms = if let Some(ms) = warmed_rust_baseline_ms.or(baseline_ms_opt) {
            ms.max(1)
        } else {
            let t0 = Instant::now();
            let _ = runners::run_test_runner_with_phase(
                run_root,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
                Some(cfg.runners.max_timeout_ms),
                if active_sandbox.is_some() {
                    RunnerPhase::Mutant
                } else {
                    RunnerPhase::Baseline
                },
                active_sandbox,
            );
            (t0.elapsed().as_millis() as u64).max(1)
        };
        let effective_min_ms = probe::effective_min_timeout_for_lang(lang, &cfg.runners);
        let mutant_timeout_ms = baseline_ms
            .saturating_mul(cfg.runners.timeout_multiplier)
            .clamp(effective_min_ms, cfg.runners.max_timeout_ms);

        let mut acc = MutantEvalAccumulator::default();
        let mut seen_candidates: HashSet<(usize, String, String)> = HashSet::new();
        let mut queue: std::collections::VecDeque<MutantSpec> = specs.into();
        let mut backfill_loaded = false;

        // 1A: Parallel Tier-1 Sandbox Pool (`Python`, `JS/TS` excl. Vitest, `Go`) via `std::thread::scope`
        let effective_jobs = resolve_effective_jobs(cfg.runners.jobs, jobs_override);
        let can_parallel_tier1 = effective_jobs > 1
            && active_sandbox.is_some()
            && matches!(lang, "python" | "javascript" | "typescript" | "go")
            && !is_rust_test_target(test_target)
            && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
            && active_sandbox
                .is_none_or(|sb| !runners::is_vitest_runner_for_test_target(sb.path(), test_target))
            && queue.len() > 1;
        if can_parallel_tier1 && let Some(primary_sb) = active_sandbox {
            let target_pool = effective_jobs.min(effective_max).min(queue.len());
            let mut owned_extra_sandboxes: Vec<MutationSandbox> = Vec::new();
            let slots: Vec<&MutationSandbox> = if let Some(ext_pool) = shared_worker_pool {
                std::iter::once(primary_sb)
                    .chain(ext_pool.iter().take(target_pool.saturating_sub(1)))
                    .collect()
            } else {
                owned_extra_sandboxes.reserve(target_pool.saturating_sub(1));
                for _ in 1..target_pool {
                    let t_clone = Instant::now();
                    match MutationSandbox::create(repo_path) {
                        Ok(sb) => {
                            let clone_ms = t_clone.elapsed().as_millis();
                            owned_extra_sandboxes.push(sb);
                            if clone_ms > 500 {
                                crate::diag::debug(
                                    "sandbox",
                                    format!(
                                        "Throttling parallel sandbox pool at {} slots (clone took {}ms > 500ms)",
                                        owned_extra_sandboxes.len() + 1,
                                        clone_ms
                                    ),
                                );
                                break;
                            }
                        }
                        Err(err) => {
                            crate::diag::debug(
                                "sandbox",
                                format!("Stopping parallel sandbox pool expansion: {}", err),
                            );
                            break;
                        }
                    }
                }
                std::iter::once(primary_sb)
                    .chain(owned_extra_sandboxes.iter())
                    .collect()
            };

            if slots.len() > 1 {

                while acc.viable_count < effective_max && acc.runs_executed < max_total_runs {
                    let batch_cap = slots
                        .len()
                        .min(effective_max - acc.viable_count)
                        .min(max_total_runs - acc.runs_executed);
                    let mut batch: Vec<MutantSpec> = Vec::with_capacity(batch_cap);
                    while batch.len() < batch_cap {
                        let Some(spec) = queue.pop_front() else {
                            if !backfill_loaded && acc.stillborn > 0 {
                                backfill_loaded = true;
                                let backfill_pool =
                                    Self::collect_mutants_for_target_with_hunk_lines(
                                        &original_code,
                                        Some(&safe_source_rel),
                                        src_lang,
                                        start_line,
                                        end_line,
                                        max_total_runs,
                                        expanded_hunk.as_ref(),
                                    );
                                queue.extend(backfill_pool);
                                continue;
                            }
                            break;
                        };
                        let cand_key =
                            (spec.line, spec.mutation.clone(), spec.mutated_line.clone());
                        if !seen_candidates.insert(cand_key) {
                            continue;
                        }
                        batch.push(spec);
                    }
                    if batch.is_empty() {
                        break;
                    }

                    type ParallelRunOutcome =
                        Result<(u64, bool, i32, String), (&'static str, String)>;
                    let batch_results: Vec<ParallelRunOutcome> = std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(batch.len());
                        for (slot_idx, spec) in batch.iter().enumerate() {
                            let sb = slots[slot_idx];
                            let safe_rel = &safe_source_rel;
                            let orig_src = &original_code;
                            let runners_cfg = &cfg.runners;
                            handles.push(scope.spawn(move || {
                                if let Err(err) = sb.overwrite_rel(safe_rel, &spec.mutated_source) {
                                    return Err(("SANDBOX_WRITE_ERROR", err));
                                }
                                let t_mut = Instant::now();
                                let (passed, code, output) = runners::run_test_runner_with_phase(
                                    sb.path(),
                                    repo_path,
                                    test_target,
                                    pytest_args,
                                    runners_cfg,
                                    Some(mutant_timeout_ms),
                                    RunnerPhase::ParallelMutant,
                                    Some(sb),
                                );
                                let duration_ms = t_mut.elapsed().as_millis() as u64;
                                if let Err(err) = sb.restore_rel(safe_rel, orig_src) {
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
                                return MutationGateResult {
                                    status: "error".to_string(),
                                    mutation_gate_status: "sandbox_error".to_string(),
                                    mutants_total: acc.viable_count,
                                    mutants_killed: acc.killed,
                                    mutants_survived: acc.survived,
                                    mutation_score: None,
                                    proof_grade: "FAILED".to_string(),
                                    message: format!("{} (fail-closed): {}", tag, err),
                                    details: acc.details,
                                    causal_reflexion: None,
                                    sandbox_tier: sb_tier,
                                    execution_mode: Some("parallel_sandbox".to_string()),
                                };
                            }
                        };
                        // Re-verify parallel timeouts once sequentially to eliminate CPU-contention
                        // false-positive `TIMEOUT_KILLED` verdicts.
                        if code == 124 {
                            if let Err(err) =
                                primary_sb.overwrite_rel(&safe_source_rel, &spec.mutated_source)
                            {
                                return MutationGateResult {
                                    status: "error".to_string(),
                                    mutation_gate_status: "sandbox_error".to_string(),
                                    mutants_total: acc.viable_count,
                                    mutants_killed: acc.killed,
                                    mutants_survived: acc.survived,
                                    mutation_score: None,
                                    proof_grade: "FAILED".to_string(),
                                    message: format!("SANDBOX_WRITE_ERROR (fail-closed): {}", err),
                                    details: acc.details,
                                    causal_reflexion: None,
                                    sandbox_tier: sb_tier,
                                    execution_mode: Some("parallel_sandbox".to_string()),
                                };
                            }
                            let t_recheck = Instant::now();
                            let (r_pass, r_code, r_out) = runners::run_test_runner_with_phase(
                                primary_sb.path(),
                                repo_path,
                                test_target,
                                pytest_args,
                                &cfg.runners,
                                Some(mutant_timeout_ms),
                                RunnerPhase::Mutant,
                                Some(primary_sb),
                            );
                            duration_ms = t_recheck.elapsed().as_millis() as u64;
                            if let Err(err) =
                                primary_sb.restore_rel(&safe_source_rel, &original_code)
                            {
                                return MutationGateResult {
                                    status: "error".to_string(),
                                    mutation_gate_status: "sandbox_error".to_string(),
                                    mutants_total: acc.viable_count,
                                    mutants_killed: acc.killed,
                                    mutants_survived: acc.survived,
                                    mutation_score: None,
                                    proof_grade: "FAILED".to_string(),
                                    message: format!(
                                        "SANDBOX_RESTORE_ERROR (fail-closed): {}",
                                        err
                                    ),
                                    details: acc.details,
                                    causal_reflexion: None,
                                    sandbox_tier: sb_tier,
                                    execution_mode: Some("parallel_sandbox".to_string()),
                                };
                            }
                            passed = r_pass;
                            code = r_code;
                            output = r_out;
                        }
                        acc.record_outcome(
                            &spec,
                            lang,
                            test_target,
                            duration_ms,
                            passed,
                            code,
                            &output,
                            baseline_ms,
                            mutant_timeout_ms,
                        );
                    }
                }

                return Self::finalize_mutation_gate_result(
                    repo_path,
                    target_id,
                    &safe_source_rel,
                    test_target,
                    lang,
                    &original_code,
                    matched_fn,
                    read_only,
                    sb_tier,
                    "parallel_sandbox",
                    baseline_ms,
                    mutant_timeout_ms,
                    active_sandbox,
                    &cfg.runners,
                    enable_witness,
                    acc,
                );
            }
        }

        while acc.viable_count < effective_max && acc.runs_executed < max_total_runs {
            let Some(spec) = queue.pop_front() else {
                if !backfill_loaded && acc.stillborn > 0 {
                    backfill_loaded = true;
                    let backfill_pool = Self::collect_mutants_for_target_with_hunk_lines(
                        &original_code,
                        Some(&safe_source_rel),
                        src_lang,
                        start_line,
                        end_line,
                        max_total_runs,
                        expanded_hunk.as_ref(),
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

            let write_res = if let Some(sb) = active_sandbox {
                sb.overwrite_rel(&safe_source_rel, &spec.mutated_source)
                    .map(|_| ())
            } else {
                sandbox::write_file_replacing(&mut_source_path, &spec.mutated_source)
            };
            if let Err(err) = write_res {
                return MutationGateResult {
                    status: "error".to_string(),
                    mutation_gate_status: "sandbox_error".to_string(),
                    mutants_total: acc.viable_count,
                    mutants_killed: acc.killed,
                    mutants_survived: acc.survived,
                    mutation_score: None,
                    proof_grade: "FAILED".to_string(),
                    message: format!("SANDBOX_WRITE_ERROR (fail-closed): {}", err),
                    details: acc.details,
                    causal_reflexion: None,
                    sandbox_tier: sb_tier,
                    execution_mode: Some("sequential".to_string()),
                };
            }

            let t_mut = Instant::now();
            let (passed, code, output) = runners::run_test_runner_with_phase(
                run_root,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
                Some(mutant_timeout_ms),
                RunnerPhase::Mutant,
                active_sandbox,
            );
            let duration_ms = t_mut.elapsed().as_millis() as u64;

            let restore_res = if let Some(sb) = active_sandbox {
                sb.restore_rel(&safe_source_rel, &original_code).map(|_| ())
            } else {
                sandbox::write_file_replacing(&mut_source_path, &original_code)
            };
            if let Err(err) = restore_res {
                return MutationGateResult {
                    status: "error".to_string(),
                    mutation_gate_status: "sandbox_error".to_string(),
                    mutants_total: acc.viable_count,
                    mutants_killed: acc.killed,
                    mutants_survived: acc.survived,
                    mutation_score: None,
                    proof_grade: "FAILED".to_string(),
                    message: format!("SANDBOX_RESTORE_ERROR (fail-closed): {}", err),
                    details: acc.details,
                    causal_reflexion: None,
                    sandbox_tier: sb_tier,
                    execution_mode: Some("sequential".to_string()),
                };
            }

            acc.record_outcome(
                &spec,
                lang,
                test_target,
                duration_ms,
                passed,
                code,
                &output,
                baseline_ms,
                mutant_timeout_ms,
            );
        }

        Self::finalize_mutation_gate_result(
            repo_path,
            target_id,
            &safe_source_rel,
            test_target,
            lang,
            &original_code,
            matched_fn,
            read_only,
            sb_tier,
            "sequential",
            baseline_ms,
            mutant_timeout_ms,
            active_sandbox,
            &cfg.runners,
            enable_witness,
            acc,
        )
    }

    pub fn verify_proof(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> VerifyProofResult {
        Self::verify_proof_with_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof_with_read_only(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        read_only: bool,
    ) -> VerifyProofResult {
        Self::verify_proof_with_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            read_only,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof_with_options(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        read_only: bool,
        jobs_override: Option<usize>,
    ) -> VerifyProofResult {
        Self::verify_proof_with_verify_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            VerifyProofOptions {
                read_only,
                jobs_override,
                ..VerifyProofOptions::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_proof_with_verify_options(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        opts: VerifyProofOptions<'_>,
    ) -> VerifyProofResult {
        let read_only = opts.read_only;
        let jobs_override = opts.jobs_override;
        let allowed_lines = opts.allowed_lines;
        let enable_witness = opts.enable_witness;
        let external_sandbox = opts.shared_sandbox;
        let external_worker_pool = opts.shared_worker_pool;
        let cached_baseline_ms = opts.cached_baseline_ms;
        if let Some(explicit_src) = source_file
            && !explicit_src.trim().is_empty()
            && sanitize_repo_relative_path(repo_path, explicit_src).is_none()
        {
            return verify_proof_error(
                target_id,
                test_target,
                false,
                1,
                format!(
                    "Security boundary violation: rejected unsafe source_file path '{}'",
                    explicit_src
                ),
            );
        }

        // Validate test_target path BEFORE creating any sandbox copy!
        let raw_test_file = test_target.split("::").next().unwrap_or(test_target);
        let Some(safe_test_rel) = sanitize_repo_relative_path(repo_path, raw_test_file) else {
            return verify_proof_error(
                target_id,
                test_target,
                false,
                1,
                format!(
                    "Security boundary violation: rejected unsafe test_target path '{}'",
                    test_target
                ),
            );
        };

        let cfg = match RebutConfig::load_strict(repo_path) {
            Ok(c) => c,
            Err(err) => {
                crate::diag::warn("config", &err);
                return verify_proof_error(
                    target_id,
                    test_target,
                    false,
                    1,
                    format!("INVALID_REBUT_TOML: {}", err),
                );
            }
        };
        let sb_tier = sandbox_tier_label(&cfg.runners);
        let _repo_lock = if cfg.runners.sandbox {
            None
        } else {
            match RepoMutationLockGuard::try_acquire(repo_path) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    let mut res = verify_proof_error(
                        target_id,
                        test_target,
                        false,
                        1,
                        format!("LOCK_ERROR (fail-closed): {}", err),
                    );
                    res.sandbox_tier = sb_tier;
                    return res;
                }
            }
        };
        let resolved_source =
            resolve_source_file(repo_path, target_id, source_file).unwrap_or_default();

        let use_sandbox_baseline = cfg.runners.sandbox && cfg.runners.sandbox_baseline;
        let mut owned_sandbox: Option<MutationSandbox> =
            if use_sandbox_baseline && external_sandbox.is_none() {
                match MutationSandbox::create(repo_path) {
                    Ok(sb) => Some(sb),
                    Err(err) => {
                        let mut res = verify_proof_error(
                            target_id,
                            test_target,
                            false,
                            1,
                            format!(
                                "SANDBOX_ERROR (fail-closed, live tree untouched): {}",
                                err
                            ),
                        );
                        res.sandbox_tier = sb_tier;
                        return res;
                    }
                }
            } else {
                None
            };

        let mut baseline_ms: u64;
        let runner_notes: Vec<String>;
        if let Some(cached_ms) = cached_baseline_ms {
            baseline_ms = cached_ms.max(1);
            runner_notes = Vec::new();
        } else {
            let active_sb_baseline: Option<&MutationSandbox> =
                external_sandbox.or(owned_sandbox.as_ref());
            let baseline_run_root = active_sb_baseline
                .map(MutationSandbox::path)
                .unwrap_or(repo_path);
            let baseline_timeout_ms = if use_sandbox_baseline
                && is_rust_test_target(test_target)
                && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
                && !runners::resolve_rust_mut_target_dir(repo_path, None)
                    .join("debug")
                    .exists()
            {
                cfg.runners
                    .max_timeout_ms
                    .max(runners::MIN_CARGO_WARMUP_TIMEOUT_MS)
            } else {
                cfg.runners.max_timeout_ms
            };

            let t0 = Instant::now();
            let (passed, code, output) = runners::run_test_runner_with_phase(
                baseline_run_root,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
                Some(baseline_timeout_ms),
                RunnerPhase::Baseline,
                active_sb_baseline,
            );
            baseline_ms = (t0.elapsed().as_millis() as u64).max(1);

            if !passed {
                let tail_snippet = tail_non_empty_lines(&output, 3, 400);
                let mut err_msg = if code == 124 {
                    format!(
                        "BASELINE_TIMEOUT: Test runner exceeded {}ms ([runners].max_timeout_ms). Output: {}",
                        baseline_timeout_ms, tail_snippet
                    )
                } else {
                    format!(
                        "Test runner failed with exit code {}. Output: {}",
                        code, tail_snippet
                    )
                };
                if use_sandbox_baseline {
                    if output.to_ascii_lowercase().contains("not a git repository") {
                        err_msg.push_str(
                            "\n[rebut hint: test requires .git; set [runners] sandbox_baseline = false in rebut.toml]",
                        );
                    }
                    err_msg.push_str(
                        "\n[rebut hint: Tier-1 sandbox scrubbed env vars for safety; if this test requires DATABASE_URL/REDIS_URL/proxy/custom env, add those keys to [runners].sandbox_env_allowlist in rebut.toml]",
                    );
                }
                let audit_file = if resolved_source.is_empty() {
                    source_file
                } else {
                    Some(resolved_source.as_str())
                };
                if !read_only {
                    crate::audit::record_audit_event(
                        repo_path,
                        "BASELINE_BUG_CAUGHT",
                        audit_file,
                        Some(target_id),
                        &err_msg,
                        Some(json!({
                            "test_target": test_target,
                            "returncode": code,
                        })),
                    );
                }
                let mut res = verify_proof_error(target_id, test_target, false, code, err_msg);
                res.sandbox_tier = sb_tier;
                return res;
            }

            runner_notes = output
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("[rebut note:"))
                .map(ToString::to_string)
                .collect();
        }

        // Verify that the test actually references/invokes the target symbol in executable code
        let clean_sym = target_id
            .strip_prefix("FUNC:")
            .or_else(|| target_id.strip_prefix("CLASS:"))
            .or_else(|| target_id.strip_prefix("FILE:"))
            .unwrap_or(target_id);
        let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym);
        let is_file_target = target_id.trim().starts_with("FILE:")
            || Path::new(after_file)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext)
                .is_some();
        let short_sym = if is_file_target {
            Path::new(after_file)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(after_file)
        } else {
            after_file.split('.').next_back().unwrap_or(after_file)
        };
        let test_path = repo_path.join(&safe_test_rel);
        let test_content = read_bounded_source_file(&test_path).unwrap_or_default();

        let abs_src = repo_path.join(&resolved_source);
        let src_content_opt = if resolved_source.is_empty() {
            None
        } else {
            read_bounded_source_file(&abs_src)
        };

        let ext = abs_src.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed_opt = src_content_opt
            .as_deref()
            .map(|sc| parse_source_content(sc, &resolved_source, lang));
        let matched_fn_owned = parsed_opt
            .as_ref()
            .and_then(|p| find_matching_function(&p.functions, target_id).cloned());

        let mut target_invoked = is_target_invoked_in_test(&test_content, short_sym);
        let mut transitive_slice_info: Option<(String, usize)> = None;
        let mut entry_trap_confirmed = false;
        if !target_invoked
            && short_sym.starts_with("__")
            && short_sym.ends_with("__")
            && let Some((cls_prefix, _)) = after_file.rsplit_once('.')
        {
            let cls_short = cls_prefix.split('.').next_back().unwrap_or(cls_prefix);
            target_invoked = is_target_invoked_in_test(&test_content, cls_short);
        }
        if !target_invoked
            && is_file_target
            && let Some(ref p) = parsed_opt
        {
            target_invoked = p.functions.iter().any(|f| {
                let s = f.name.split('.').next_back().unwrap_or(&f.name);
                is_target_invoked_in_test(&test_content, s)
            }) || p
                .classes
                .iter()
                .any(|c| is_target_invoked_in_test(&test_content, c));
        }
        if !target_invoked
            && !is_file_target
            && !short_sym.is_empty()
            && src_content_opt.is_some()
            && let Some(found_slice) = Self::find_transitive_caller_invoked_in_test(
                repo_path,
                &resolved_source,
                &safe_test_rel,
                target_id,
                after_file,
                short_sym,
                &test_content,
                6,
            )
        {
            target_invoked = true;
            transitive_slice_info = Some(found_slice);
        }
        // Unconditional runtime Entry-Trap for every function with a probeable body
        // (static fallback ONLY for FILE:/CLASS:, Rust `const fn`, or bodyless traits/interfaces).
        let can_run_entry_probe = !is_file_target
            && src_content_opt
                .as_deref()
                .zip(matched_fn_owned.as_ref())
                .is_some_and(|(sc, fn_span)| {
                    probe::build_entry_trap_source(sc, &resolved_source, lang, fn_span).is_some()
                });
        let needs_shared_sandbox = cfg.runners.sandbox && (can_run_entry_probe || mutation_check);
        // Keep `rust_sandbox_warmed = false` because `Baseline` compiles without `--cap-lints=allow`,
        // whereas `Probe`/`Mutant` compile with `--cap-lints=allow` (distinct Cargo fingerprint).
        // The fused 1B happy path still skips legacy warmup at zero extra cost via
        // `precomputed_schemata_result.is_none() && !pseudosweep_rejected`.
        let mut rust_sandbox_warmed = false;
        if needs_shared_sandbox && external_sandbox.is_none() && owned_sandbox.is_none() {
            match MutationSandbox::create(repo_path) {
                Ok(sb) => owned_sandbox = Some(sb),
                Err(err) => {
                    let mut res = verify_proof_error(
                        target_id,
                        test_target,
                        true,
                        0,
                        format!(
                            "SANDBOX_ERROR (fail-closed, live tree untouched): {}",
                            err
                        ),
                    );
                    res.sandbox_tier = sb_tier;
                    return res;
                }
            }
        }
        let shared_sandbox: Option<&MutationSandbox> =
            external_sandbox.or(owned_sandbox.as_ref());

        let mut pseudosweep_rejected = false;
        let mut precomputed_schemata_result: Option<MutationGateResult> = None;

        // 1B: Fused 1-Compile Rust Function-Body Schemata (Entry-Trap + 1..=M Mutants in 1 build!)
        if mutation_check
            && cfg.runners.sandbox
            && lang == "rust"
            && is_rust_test_target(test_target)
            && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
            && !is_file_target
            && let (Some(sb), Some(sc), Some(fn_span)) = (
                shared_sandbox,
                src_content_opt.as_deref(),
                matched_fn_owned.as_ref(),
            )
        {
            let expanded_hunk = expand_hunk_lines(allowed_lines, sc, fn_span.start, fn_span.end);
            let specs = Self::collect_mutants_for_target_with_hunk_lines(
                sc,
                Some(&resolved_source),
                Some("rust"),
                fn_span.start,
                fn_span.end,
                max_mutants.max(1),
                expanded_hunk.as_ref(),
            );
            if !specs.is_empty() {
                match Self::try_run_rust_schemata(
                    sb,
                    repo_path,
                    target_id,
                    &resolved_source,
                    test_target,
                    sc,
                    fn_span,
                    &specs,
                    can_run_entry_probe,
                    read_only,
                    &cfg.runners,
                    sb_tier.clone(),
                    enable_witness,
                ) {
                    RustSchemataOutcome::Completed {
                        result,
                        entry_trap_confirmed: et_ok,
                    } => {
                        if et_ok {
                            target_invoked = true;
                            entry_trap_confirmed = true;
                        }
                        precomputed_schemata_result = Some(*result);
                    }
                    RustSchemataOutcome::Pseudosweep => {
                        target_invoked = false;
                        pseudosweep_rejected = true;
                    }
                    RustSchemataOutcome::FatalError(err) => {
                        let mut res = verify_proof_error(target_id, test_target, true, 0, err);
                        res.sandbox_tier = sb_tier;
                        return res;
                    }
                    RustSchemataOutcome::Fallback => {}
                }
            }
        }

        // Only run legacy warmup if schemata did not complete AND was not short-circuited by PSEUDOSWEEP.
        if precomputed_schemata_result.is_none()
            && !pseudosweep_rejected
            && needs_shared_sandbox
            && !rust_sandbox_warmed
            && let Some(sb) = shared_sandbox
            && is_rust_test_target(test_target)
            && !runners::has_custom_runner_for_test_target(&cfg.runners, test_target)
        {
            match warmup_rust_sandbox_and_measure_baseline(
                sb,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
            ) {
                Ok(sb_ms) => {
                    baseline_ms = sb_ms;
                    rust_sandbox_warmed = true;
                }
                Err(err) => {
                    let mut res = verify_proof_error(target_id, test_target, true, 0, err);
                    res.sandbox_tier = sb_tier;
                    return res;
                }
            }
        }

        if precomputed_schemata_result.is_none()
            && !pseudosweep_rejected
            && can_run_entry_probe
            && let (Some(sc), Some(fn_span)) =
                (src_content_opt.as_deref(), matched_fn_owned.as_ref())
        {
            match probe::run_runtime_entry_trap_probe_with_sandbox(
                shared_sandbox,
                repo_path,
                &resolved_source,
                lang,
                sc,
                fn_span,
                test_target,
                pytest_args,
                &cfg.runners,
                baseline_ms,
            ) {
                Ok(true) => {
                    target_invoked = true;
                    entry_trap_confirmed = true;
                }
                Ok(false) => {
                    // Short-circuit immediately (PSEUDOSWEEP): target was never executed at runtime
                    // (e.g. mocked/patched SUT or dead code path). Do NOT waste time running mutants.
                    target_invoked = false;
                    pseudosweep_rejected = true;
                }
                Err(err) => {
                    return verify_proof_error(
                        target_id,
                        test_target,
                        true,
                        0,
                        format!("SANDBOX_PROBE_ERROR (fail-closed): {}", err),
                    );
                }
            }
        }
        if !target_invoked {
            let none_msg = if pseudosweep_rejected {
                format!(
                    "Runtime proof FAILED (PSEUDOSWEEP): Test '{}' passed even with entry-trap injected into target '{}' — target was never executed at runtime (mocked SUT or unreachable branch).",
                    test_target, target_id
                )
            } else {
                format!(
                    "Runtime proof FAILED: Test '{}' passed but did NOT invoke target '{}' (directly, within 6 call-graph hops, or via runtime entry-trap probe).",
                    test_target, target_id
                )
            };
            if !read_only {
                crate::audit::record_audit_event(
                    repo_path,
                    "MUTATION_PROOF_RECORDED",
                    if resolved_source.is_empty() {
                        source_file
                    } else {
                        Some(resolved_source.as_str())
                    },
                    Some(target_id),
                    &none_msg,
                    Some(json!({
                        "proof_grade": "NONE",
                        "mutants_killed": 0,
                        "mutants_total": 0,
                        "mutation_score": serde_json::Value::Null,
                        "test_target": test_target,
                    })),
                );
            }
            let mut res = VerifyProofResult {
                status: "success".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "NONE".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: none_msg,
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 1,
                mutation_proof: None,
                sandbox_tier: sb_tier,
                consolidated_verdict: None,
            };
            res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
            return res;
        }

        let (Some(src_content), Some(parsed)) = (src_content_opt, parsed_opt) else {
            let mut res = verify_proof_error(
                target_id,
                test_target,
                true,
                0,
                format!(
                    "Source file not found or exceeds 1MB limit for target '{}'.",
                    target_id
                ),
            );
            res.sandbox_tier = sb_tier;
            return res;
        };

        let matched = matched_fn_owned.as_ref();
        let has_class = parsed
            .classes
            .iter()
            .any(|c| c == short_sym || c == after_file);
        if (target_id.trim().starts_with("FUNC:") && matched.is_none())
            || (!is_file_target && matched.is_none() && !has_class)
        {
            let mut res = verify_proof_error(
                target_id,
                test_target,
                true,
                0,
                format!(
                    "Target '{}' not found in source file '{}'.",
                    target_id, resolved_source
                ),
            );
            res.sandbox_tier = sb_tier;
            return res;
        }

        let (start_l, end_l) = matched
            .map(|f| (f.start, f.end))
            .unwrap_or((1, src_content.lines().count().max(1)));
        let covered_lines: Vec<usize> = (start_l..=end_l).collect();
        let fn_len = covered_lines.len().max(1);

        let has_assertions = test_content_has_assertions(&test_content, &safe_test_rel);
        let proof_grade;
        let mut mutation_res = None;
        let mut msg = if let Some((via_caller, hop)) = transitive_slice_info {
            format!(
                "Runtime proof CONFIRMED (transitive {}-hop slice via {}): {} -> {} (100% execution verified).",
                hop, via_caller, test_target, target_id
            )
        } else if entry_trap_confirmed {
            format!(
                "Runtime proof CONFIRMED (sandboxed entry-trap probe): {} -> {} (100% execution verified).",
                test_target, target_id
            )
        } else {
            format!(
                "Runtime proof CONFIRMED: {} -> {} (100% execution verified).",
                test_target, target_id
            )
        };

        let risk_tier = crate::blueprint::assess_file_risk_tier(
            repo_path,
            &resolved_source,
            Some(&src_content),
            0,
        );
        let mut no_mutants_gate_status: Option<String> = None;

        if mutation_check {
            let m_res = if let Some(pre) = precomputed_schemata_result {
                pre
            } else {
                Self::evaluate_mutations_with_sandbox(
                    repo_path,
                    target_id,
                    &resolved_source,
                    test_target,
                    max_mutants.max(1),
                    pytest_args,
                    Some(baseline_ms),
                    shared_sandbox,
                    rust_sandbox_warmed,
                    target_invoked,
                    read_only,
                    jobs_override,
                    false,
                    allowed_lines,
                    enable_witness,
                    external_worker_pool,
                )
            };
            proof_grade = m_res.proof_grade.clone();
            no_mutants_gate_status = Some(m_res.mutation_gate_status.clone());
            msg.push('\n');
            msg.push_str(&m_res.message);
            mutation_res = Some(m_res);
        } else {
            let src_lang_opt = Path::new(&resolved_source)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext);
            let expanded_hunk = expand_hunk_lines(allowed_lines, &src_content, start_l, end_l);
            let probe_mutants = Self::collect_mutants_for_target_with_hunk_lines(
                &src_content,
                Some(&resolved_source),
                src_lang_opt,
                start_l,
                end_l,
                1,
                expanded_hunk.as_ref(),
            );
            if !probe_mutants.is_empty() || !has_assertions {
                proof_grade = "BRONZE".to_string();
                msg.push_str("\nBRONZE: Target has mutatable AST operators or test lacks assertions; re-run with `--mutation-check` to achieve SILVER/TITANIUM.");
            } else {
                proof_grade = "NO_MUTANTS".to_string();
                if expanded_hunk.is_some() && target_invoked {
                    no_mutants_gate_status = Some("hunk_no_mutants".to_string());
                    msg.push_str("\nHUNK_NO_MUTABLE_OPS: Changed hunk has 0 mutatable AST operators; assertions and invocation confirmed.");
                } else if is_proof_qualifying("NO_MUTANTS", None, &risk_tier, true, target_invoked) {
                    no_mutants_gate_status = Some("verified_no_mutants".to_string());
                    msg.push_str("\nNO_MUTANTS: Target has 0 mutatable AST operators; assertions and invocation confirmed.");
                } else {
                    no_mutants_gate_status = Some("high_risk_no_mutants".to_string());
                    msg.push_str(&format!(
                        "\nNO_MUTANTS rejected on risk_tier={}: HIGH-risk paths require killed mutants.",
                        risk_tier
                    ));
                }
            }
        }

        for note in &runner_notes {
            if !msg.contains(note.as_str()) {
                msg.push('\n');
                msg.push_str(note);
            }
        }

        let eval_score: Option<f64> = mutation_res.as_ref().and_then(|m| m.mutation_score);
        let hunk_safe_skip = no_mutants_gate_status.as_deref() == Some("hunk_no_mutants");
        let entry_ok_for_no_mutants =
            no_mutants_gate_status.as_deref() == Some("verified_no_mutants");
        let qualifies = hunk_safe_skip
            || is_proof_qualifying(
                &proof_grade,
                eval_score,
                &risk_tier,
                has_assertions,
                entry_ok_for_no_mutants,
            );
        let proof_status = if qualifies || proof_grade == "SILVER" {
            "pass".to_string()
        } else {
            "fail".to_string()
        };

        let norm_src = crate::config::normalize_rel_path(&resolved_source);
        if !read_only && proof_status == "pass" {
            let _ledger_lock = RepoMutationLockGuard::acquire(repo_path);
            let fn_src_slice = matched
                .map(|f| f.source.as_str())
                .unwrap_or(src_content.as_str());
            let norm_ast_sha = normalized_ast_sha256(fn_src_slice, lang);

            if qualifies {
                let sealed_grade_tag = if hunk_safe_skip {
                    "HUNK_NO_MUTANTS"
                } else {
                    proof_grade.as_str()
                };
                let sealed_grade_val = format!("{}:{}", sealed_grade_tag, norm_ast_sha);

                let mut state = crate::config::SessionState::load(repo_path);
                state.verified_targets.insert(
                    format!("{}::{}", norm_src, short_sym),
                    sealed_grade_val.clone(),
                );
                if let Some(m) = matched {
                    state.verified_targets.insert(
                        format!("{}::{}", norm_src, m.name),
                        sealed_grade_val.clone(),
                    );
                }
                if is_file_target {
                    state
                        .verified_targets
                        .insert(norm_src.clone(), sealed_grade_val);
                }
                state.breaking_approved_targets.retain(|entry| {
                    !crate::test_graph::is_target_breaking_approved(
                        std::slice::from_ref(entry),
                        &norm_src,
                        short_sym,
                        target_id,
                    )
                });
                let _ = state.save(repo_path);
            }

            let (mutants_killed, mutants_total, mutation_score) = mutation_res
                .as_ref()
                .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
                .unwrap_or((0, 0, None));
            let canonical_sym = matched.map(|m| m.name.as_str()).unwrap_or(short_sym);
            let _ = crate::test_graph::record_verified_test_binding_with_status(
                repo_path,
                target_id,
                &norm_src,
                canonical_sym,
                &safe_test_rel,
                fn_src_slice,
                &test_content,
                &proof_grade,
                mutants_killed,
                mutants_total,
                mutation_score,
                no_mutants_gate_status.as_deref(),
            );

            if qualifies
                && (mutation_check || proof_grade == "NO_MUTANTS")
                && matches!(proof_grade.as_str(), "TITANIUM" | "SILVER" | "NO_MUTANTS")
            {
                crate::spec_manager::seal_verified_snapshot(
                    repo_path,
                    &norm_src,
                    short_sym,
                    fn_src_slice,
                    &proof_grade,
                );
            }
            if proof_grade == "TITANIUM" {
                GraphMemoryManager::resolve_lessons_for_verified_pair(
                    repo_path,
                    target_id,
                    short_sym,
                    &safe_test_rel,
                );
            }
        }

        let (audit_killed, audit_total, audit_score) = mutation_res
            .as_ref()
            .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
            .unwrap_or((0, 0, None));
        if !read_only {
            crate::audit::record_audit_event(
                repo_path,
                "MUTATION_PROOF_RECORDED",
                Some(&norm_src),
                Some(target_id),
                msg.lines().next().unwrap_or(&proof_grade),
                Some(json!({
                    "proof_grade": proof_grade,
                    "proof_status": proof_status,
                    "mutants_killed": audit_killed,
                    "mutants_total": audit_total,
                    "mutation_score": audit_score,
                    "test_target": test_target,
                })),
            );
        }

        let mut res = VerifyProofResult {
            status: if proof_status == "pass" {
                "success".to_string()
            } else {
                "error".to_string()
            },
            track: "rust_native".to_string(),
            proof_status,
            proof_grade,
            target_id: target_id.to_string(),
            test_target: test_target.to_string(),
            pytest_passed: true,
            pytest_returncode: 0,
            message: msg,
            covered_fraction: 1.0,
            covered_lines,
            covered_line_count: fn_len,
            function_line_count: fn_len,
            mutation_proof: mutation_res,
            sandbox_tier: sb_tier,
            consolidated_verdict: None,
        };
        res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
        res
    }

    pub fn with_verdict_round(mut result: VerifyProofResult, round: usize) -> VerifyProofResult {
        result.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&result, round));
        result
    }

    /// Searches file-qualified reverse `calls` / `instantiates` edges up to `max_hops` (`1..=6`)
    /// to check whether `test_content` invokes an ancestor caller leading to `target_id`,
    /// preserving distinct nodes when multiple files or classes define the same symbol name.
    #[allow(clippy::too_many_arguments)]
    fn find_transitive_caller_invoked_in_test(
        repo_path: &Path,
        resolved_source: &str,
        safe_test_rel: &str,
        target_id: &str,
        after_file: &str,
        short_sym: &str,
        test_content: &str,
        max_hops: usize,
    ) -> Option<(String, usize)> {
        struct QualifiedGraphNode {
            rel_path: String,
            dir_rel: String,
            parent_dir: String,
            file_stem: String,
            language: String,
            is_class: bool,
            node_id: String,
            name: String,
            short_name: String,
            class_prefix: Option<String>,
            imports_text: String,
            calls: Vec<String>,
            uses: Vec<String>,
        }

        let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
        let walker = WalkDir::new(repo_path)
            .max_depth(16)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    if e.depth() == 0 {
                        return true;
                    }
                    let name = e.file_name().to_string_lossy();
                    let rel = e
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(e.path())
                        .to_string_lossy();
                    return !is_noisy_dir(&name, &rel);
                }
                true
            });

        for entry in walker.flatten() {
            if entry.file_type().is_file()
                && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && let Some(lang) = detect_language_for_ext(ext)
            {
                let rel = entry
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if !is_declaration_file(&rel) && !is_test_file_path(&rel) {
                    source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                }
            }
        }
        source_files.sort_by(|a, b| a.1.cmp(&b.1));

        let summaries: Vec<ParsedFileSummary> = source_files
            .par_iter()
            .filter_map(|(abs_p, rel_p, lang)| {
                let content = read_bounded_source_file(abs_p)?;
                Some(parse_source_content(&content, rel_p, lang))
            })
            .collect();

        let mut nodes: Vec<QualifiedGraphNode> = Vec::new();
        for summary in &summaries {
            let p = Path::new(&summary.rel_path);
            let dir_rel = p
                .parent()
                .and_then(|d| d.to_str())
                .unwrap_or("")
                .replace('\\', "/");
            let parent_dir = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let file_stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let imports_text = summary.imports.join("\n");

            for cls in &summary.classes {
                nodes.push(QualifiedGraphNode {
                    rel_path: summary.rel_path.clone(),
                    dir_rel: dir_rel.clone(),
                    parent_dir: parent_dir.clone(),
                    file_stem: file_stem.clone(),
                    language: summary.language.clone(),
                    is_class: true,
                    node_id: format!("CLASS:{}", cls),
                    name: cls.clone(),
                    short_name: cls.clone(),
                    class_prefix: Some(cls.clone()),
                    imports_text: imports_text.clone(),
                    calls: Vec::new(),
                    uses: Vec::new(),
                });
            }
            for fn_span in &summary.functions {
                let (cls_opt, short) = if let Some((cls, meth)) = fn_span.name.rsplit_once('.') {
                    (
                        Some(cls.split('.').next_back().unwrap_or(cls).to_string()),
                        meth.to_string(),
                    )
                } else {
                    (None, fn_span.name.clone())
                };
                nodes.push(QualifiedGraphNode {
                    rel_path: summary.rel_path.clone(),
                    dir_rel: dir_rel.clone(),
                    parent_dir: parent_dir.clone(),
                    file_stem: file_stem.clone(),
                    language: summary.language.clone(),
                    is_class: false,
                    node_id: fn_span.function_id.clone(),
                    name: fn_span.name.clone(),
                    short_name: short,
                    class_prefix: cls_opt,
                    imports_text: imports_text.clone(),
                    calls: fn_span.calls.clone(),
                    uses: fn_span.uses.clone(),
                });
            }
        }

        if nodes.is_empty() {
            return None;
        }

        let mut short_files: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut short_classes: HashMap<&str, HashSet<Option<&str>>> = HashMap::new();
        let mut file_defined_shorts: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut file_short_classes: HashMap<(&str, &str), HashSet<Option<&str>>> = HashMap::new();

        for n in &nodes {
            if n.is_class {
                continue;
            }
            short_files
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.rel_path.as_str());
            short_classes
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.class_prefix.as_deref());
            file_defined_shorts
                .entry(n.rel_path.as_str())
                .or_default()
                .insert(n.short_name.as_str());
            file_short_classes
                .entry((n.rel_path.as_str(), n.short_name.as_str()))
                .or_default()
                .insert(n.class_prefix.as_deref());
        }

        let dot_suffix = format!(".{}", short_sym);
        let dot_after = format!(".{}", after_file);
        let after_has_dot = after_file.contains('.');
        let full_func_id = format!("FUNC:{}", after_file);
        let full_class_id = format!("CLASS:{}", after_file);
        let trimmed_tid = target_id.trim();

        let mut visited: HashSet<usize> = HashSet::new();
        let mut frontier: Vec<usize> = Vec::new();

        for (idx, node) in nodes.iter().enumerate() {
            if !resolved_source.is_empty() && node.rel_path != resolved_source {
                continue;
            }
            let matches_target = node.node_id == trimmed_tid
                || node.node_id == full_func_id
                || node.node_id == full_class_id
                || node.name == after_file
                || (after_has_dot && node.name.ends_with(&dot_after))
                || (!after_has_dot
                    && (node.short_name == short_sym || node.name.ends_with(&dot_suffix)));
            if matches_target && visited.insert(idx) {
                frontier.push(idx);
            }
        }

        if frontier.is_empty() {
            return None;
        }

        let test_dir = Path::new(safe_test_rel)
            .parent()
            .and_then(|d| d.to_str())
            .unwrap_or("")
            .replace('\\', "/");
        let test_no_comments: String = test_content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with('#') && !t.starts_with("//")
            })
            .collect::<Vec<_>>()
            .join("\n");

        for hop in 1..=max_hops {
            let mut next_frontier = Vec::new();
            for &callee_idx in &frontier {
                let callee = &nodes[callee_idx];
                let dot_callee = format!(".{}", callee.short_name);
                let qualified_mod_call = format!("{}.{}", callee.file_stem, callee.short_name);
                let callee_file_count = short_files
                    .get(callee.short_name.as_str())
                    .map_or(1, HashSet::len);

                for (caller_idx, caller) in nodes.iter().enumerate() {
                    if caller.is_class || visited.contains(&caller_idx) {
                        continue;
                    }
                    let raw_calls_callee = caller.calls.iter().any(|c| {
                        c == &callee.name || c == &callee.short_name || c.ends_with(&dot_callee)
                    }) || (callee.is_class
                        && caller
                            .uses
                            .iter()
                            .any(|u| u == &callee.name || u == &callee.short_name));
                    if !raw_calls_callee {
                        continue;
                    }

                    if caller.rel_path == callee.rel_path {
                        if let Some(ref callee_cls) = callee.class_prefix {
                            let same_file_cls_count = file_short_classes
                                .get(&(callee.rel_path.as_str(), callee.short_name.as_str()))
                                .map_or(1, HashSet::len);
                            if same_file_cls_count > 1
                                && caller.class_prefix.as_deref() != Some(callee_cls.as_str())
                                && !caller.calls.iter().any(|c| c == &callee.name)
                                && !caller.uses.iter().any(|u| u == callee_cls)
                            {
                                continue;
                            }
                        }
                    } else {
                        let mentions_callee_origin = caller.calls.iter().any(|c| {
                            c == &qualified_mod_call
                                || (callee.name.contains('.') && c == &callee.name)
                        }) || (!callee.file_stem.is_empty()
                            && caller.imports_text.contains(&callee.file_stem))
                            || (!callee.parent_dir.is_empty()
                                && !matches!(
                                    callee.parent_dir.as_str(),
                                    "src" | "lib" | "app" | "pkg" | "cmd" | "internal"
                                )
                                && caller.imports_text.contains(&callee.parent_dir))
                            || callee
                                .class_prefix
                                .as_ref()
                                .map(|cls| {
                                    caller.imports_text.contains(cls.as_str())
                                        || caller.uses.contains(cls)
                                })
                                .unwrap_or(false);

                        let caller_shadows_short = file_defined_shorts
                            .get(caller.rel_path.as_str())
                            .map(|s| s.contains(callee.short_name.as_str()))
                            .unwrap_or(false);
                        if caller_shadows_short && !mentions_callee_origin {
                            continue;
                        }
                        if callee_file_count > 1 && !mentions_callee_origin {
                            let same_pkg_no_import = caller.dir_rel == callee.dir_rel
                                && matches!(
                                    caller.language.as_str(),
                                    "go" | "java" | "csharp" | "cpp"
                                );
                            if !same_pkg_no_import {
                                continue;
                            }
                        }
                    }

                    let mut invoked = is_target_invoked_in_test(test_content, &caller.short_name);
                    if !invoked
                        && caller.short_name.starts_with("__")
                        && caller.short_name.ends_with("__")
                        && let Some(ref cls_short) = caller.class_prefix
                    {
                        invoked = is_target_invoked_in_test(test_content, cls_short);
                    }

                    if invoked {
                        let distinct_cls_count = short_classes
                            .get(caller.short_name.as_str())
                            .map_or(1, HashSet::len);
                        if distinct_cls_count > 1
                            && let Some(ref cls_short) = caller.class_prefix
                            && !is_target_invoked_in_test(test_content, cls_short)
                        {
                            invoked = false;
                        }

                        let distinct_file_count = short_files
                            .get(caller.short_name.as_str())
                            .map_or(1, HashSet::len);
                        if invoked && distinct_file_count > 1 {
                            let same_pkg_test =
                                !test_dir.is_empty() && test_dir == caller.dir_rel;
                            let test_mentions_origin = same_pkg_test
                                || (!caller.file_stem.is_empty()
                                    && test_no_comments.contains(&caller.file_stem))
                                || (!caller.parent_dir.is_empty()
                                    && !matches!(caller.parent_dir.as_str(), "src" | "lib" | "app")
                                    && test_no_comments.contains(&caller.parent_dir))
                                || caller
                                    .class_prefix
                                    .as_ref()
                                    .map(|cls| is_target_invoked_in_test(test_content, cls))
                                    .unwrap_or(false);
                            if !test_mentions_origin {
                                invoked = false;
                            }
                        }
                    }

                    if invoked {
                        return Some((caller.node_id.clone(), hop));
                    }

                    visited.insert(caller_idx);
                    next_frontier.push(caller_idx);
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            frontier = next_frontier;
        }

        None
    }

    pub fn select_go_gomaxprocs_and_race(
        go_test_src: &str,
        extra_args: Option<&str>,
    ) -> (&'static str, bool) {
        runners::select_go_gomaxprocs_and_race(go_test_src, extra_args)
    }

    pub fn is_go_race_cgo_unavailable_error(output: &str) -> bool {
        runners::is_go_race_cgo_unavailable_error(output)
    }
}

#[cfg(test)]
mod tests {
    use super::classify::is_probe_syntax_or_compile_error;
    use super::probe::build_entry_trap_source;
    use super::runners::src_dir_shadows_python_stdlib;
    use super::*;
    use crate::models::FunctionSpan;

    #[test]
    fn test_entry_trap_source_across_languages() {
        let py_src = "def calc(x):\n    \"\"\"Docstring.\"\"\"\n    return x + 1\n";
        let py_span = FunctionSpan {
            function_id: "FUNC:calc".to_string(),
            name: "calc".to_string(),
            start: 1,
            end: 3,
            signature: "def calc(x)".to_string(),
            docstring: "Docstring.".to_string(),
            source: py_src.to_string(),
            language: "python".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_py, tag) =
            build_entry_trap_source(py_src, "app.py", "python", &py_span).expect("py trap");
        assert_eq!(tag, "python");
        assert!(trapped_py.contains("__import__(\"sys\").stderr.write(\"__REBUT_PROBE__\\n\")"));
        assert!(trapped_py.contains("raise RuntimeError(\"__REBUT_PROBE__\")\n    return x + 1"));

        let py_one = "def f(x): return x * 2\n";
        let py_one_span = FunctionSpan {
            start: 1,
            end: 1,
            source: py_one.to_string(),
            ..py_span.clone()
        };
        let (trapped_one, _) =
            build_entry_trap_source(py_one, "one.py", "python", &py_one_span).expect("py one trap");
        assert!(trapped_one.contains("__import__(\"sys\").stderr.write(\"__REBUT_PROBE__\\n\")"));
        assert!(trapped_one.contains("raise RuntimeError(\"__REBUT_PROBE__\")"));
        assert!(trapped_one.contains("\n    return x * 2"));

        let ts_arrow = "export const doubleIt = (x: number): number => x * 2;\n";
        let ts_span = FunctionSpan {
            function_id: "FUNC:doubleIt".to_string(),
            name: "doubleIt".to_string(),
            start: 1,
            end: 1,
            signature: "doubleIt(x: number)".to_string(),
            docstring: String::new(),
            source: ts_arrow.to_string(),
            language: "typescript".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_ts, ts_tag) =
            build_entry_trap_source(ts_arrow, "app.ts", "typescript", &ts_span).expect("ts trap");
        assert_eq!(ts_tag, "typescript");
        assert!(trapped_ts.contains("(globalThis as any)?.console?.error?.(\"__REBUT_PROBE__\")"));
        assert!(trapped_ts.contains("throw new Error(\"__REBUT_PROBE__\");"));

        let c_src = "#pragma once\nint add(int a, int b) {\n    return a + b;\n}\n";
        let c_span = FunctionSpan {
            function_id: "FUNC:add".to_string(),
            name: "add".to_string(),
            start: 2,
            end: 4,
            signature: "int add(int a, int b)".to_string(),
            docstring: String::new(),
            source: "int add(int a, int b) {\n    return a + b;\n}".to_string(),
            language: "cpp".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_c, c_tag) =
            build_entry_trap_source(c_src, "math.c", "cpp", &c_span).expect("c trap");
        assert_eq!(c_tag, "c");
        assert!(trapped_c.starts_with("#pragma once\n#include <stdio.h>\n#include <stdlib.h>\n"));
        assert!(trapped_c.contains("fputs(\"__REBUT_PROBE__\\n\", stderr);"));
        assert!(trapped_c.contains("abort();"));
    }

    #[test]
    fn test_probe_error_classification_and_assertion_fallback() {
        assert!(!is_probe_syntax_or_compile_error(
            "python",
            "FAILED test_api.py - AssertionError: assert 500 == 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "python",
            "IndentationError: unexpected indent"
        ));
        assert!(!is_probe_syntax_or_compile_error(
            "typescript",
            "AssertionError: expected 500 to equal 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "typescript",
            "src/app.ts(3,5): error TS1005: ';' expected."
        ));

        assert!(test_content_has_assertions(
            "from app import calc\nassert calc(2) == 4\n",
            "tests/script_check.py"
        ));
        assert!(!test_content_has_assertions(
            "def test_empty():\n    x = 1\n",
            "tests/test_empty.py"
        ));

        let tmp = tempfile::tempdir().expect("tempdir");
        let clean_src = tmp.path().join("src");
        std::fs::create_dir_all(&clean_src).expect("mkdir src");
        std::fs::write(clean_src.join("rebate.py"), "x = 1\n").expect("write rebate.py");
        assert!(!src_dir_shadows_python_stdlib(&clean_src));

        std::fs::write(clean_src.join("math.py"), "x = 2\n").expect("write math.py");
        assert!(src_dir_shadows_python_stdlib(&clean_src));
    }

    #[test]
    fn test_compiled_language_timeout_floor_respects_max_cap() {
        let def_cfg = crate::config::RunnersConfig::default();
        assert_eq!(probe::effective_min_timeout_for_lang("rust", &def_cfg), 45_000);
        assert_eq!(probe::effective_min_timeout_for_lang("go", &def_cfg), 25_000);
        assert_eq!(probe::effective_min_timeout_for_lang("python", &def_cfg), 10_000);

        let tight_cfg = crate::config::RunnersConfig {
            min_timeout_ms: 1_500,
            max_timeout_ms: 5_000,
            ..crate::config::RunnersConfig::default()
        };
        assert_eq!(probe::effective_min_timeout_for_lang("rust", &tight_cfg), 5_000);
        assert_eq!(probe::effective_min_timeout_for_lang("go", &tight_cfg), 5_000);
        assert_eq!(probe::effective_min_timeout_for_lang("python", &tight_cfg), 1_500);
    }
}
