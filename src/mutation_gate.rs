pub(crate) mod classify;
pub(crate) mod operators;
pub(crate) mod probe;
pub(crate) mod process;
pub(crate) mod runners;
pub(crate) mod sandbox;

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
    MutantEvalDetail, MutantSpec, MutationGateResult, VerifyProofResult, is_proof_qualifying,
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

fn has_custom_rust_runner(runners_cfg: &RunnersConfig) -> bool {
    runners_cfg
        .custom
        .get("rust")
        .or_else(|| runners_cfg.custom.get("rs"))
        .is_some_and(|s| !s.trim().is_empty())
}

/// Runs a single Cargo warmup (`cargo test --no-run` into `.rebut/mut_target` under
/// `.cargo_mut_target.lock` and `CARGO_ENCODED_RUSTFLAGS`, compile timeout >= 180s) and then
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

fn verify_proof_error(
    target_id: &str,
    test_target: &str,
    pytest_passed: bool,
    pytest_returncode: i32,
    message: String,
) -> VerifyProofResult {
    VerifyProofResult {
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
    }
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
        )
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
                };
            }
        };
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
            };
        }

        let (start_line, end_line) = matched_fn
            .map(|f| (f.start, f.end))
            .unwrap_or((1, original_code.lines().count().max(1)));

        let src_lang = Path::new(&safe_source_rel)
            .extension()
            .and_then(|s| s.to_str())
            .and_then(detect_language_for_ext);
        let effective_max = max_mutants.max(1);
        let max_total_runs = effective_max.saturating_mul(2);
        let specs = Self::collect_mutants_for_target_with_context(
            &original_code,
            Some(&safe_source_rel),
            src_lang,
            start_line,
            end_line,
            effective_max,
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
                    };
                }
            }
        } else {
            None
        };
        let active_sandbox: Option<&MutationSandbox> = shared_sandbox.or(owned_sandbox.as_ref());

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
            && !has_custom_rust_runner(&cfg.runners)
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

        let mut details = Vec::new();
        let mut killed = 0usize;
        let mut survived = 0usize;
        let mut infra_timeouts = 0usize;
        let mut stillborn = 0usize;
        let mut viable_count = 0usize;
        let mut runs_executed = 0usize;
        let mut first_stillborn_snippet: Option<String> = None;
        let mut seen_candidates: HashSet<(usize, String, String)> = HashSet::new();
        let mut queue: std::collections::VecDeque<MutantSpec> = specs.into();
        let mut backfill_loaded = false;

        while viable_count < effective_max && runs_executed < max_total_runs {
            let Some(spec) = queue.pop_front() else {
                if !backfill_loaded && stillborn > 0 {
                    backfill_loaded = true;
                    let backfill_pool = Self::collect_mutants_for_target_with_context(
                        &original_code,
                        Some(&safe_source_rel),
                        src_lang,
                        start_line,
                        end_line,
                        max_total_runs,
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
                    mutants_total: viable_count,
                    mutants_killed: killed,
                    mutants_survived: survived,
                    mutation_score: None,
                    proof_grade: "FAILED".to_string(),
                    message: format!("SANDBOX_WRITE_ERROR (fail-closed): {}", err),
                    details,
                    causal_reflexion: None,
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
                    mutants_total: viable_count,
                    mutants_killed: killed,
                    mutants_survived: survived,
                    mutation_score: None,
                    proof_grade: "FAILED".to_string(),
                    message: format!("SANDBOX_RESTORE_ERROR (fail-closed): {}", err),
                    details,
                    causal_reflexion: None,
                };
            }

            runs_executed += 1;
            let (kind, status, verdict, kill_reason) = classify_mutant_outcome(
                lang,
                passed,
                code,
                &output,
                baseline_ms,
                mutant_timeout_ms,
            );
            let output_snippet = if matches!(
                kind,
                MutantOutcomeKind::Unviable | MutantOutcomeKind::InfraTimeout
            ) || !passed
            {
                extract_output_snippet(&output, 400)
            } else {
                None
            };

            match kind {
                MutantOutcomeKind::Survived => {
                    survived += 1;
                    viable_count += 1;
                }
                MutantOutcomeKind::Killed => {
                    killed += 1;
                    viable_count += 1;
                }
                MutantOutcomeKind::InfraTimeout => {
                    infra_timeouts += 1;
                    viable_count += 1;
                }
                MutantOutcomeKind::Unviable => {
                    stillborn += 1;
                    if first_stillborn_snippet.is_none() {
                        first_stillborn_snippet = extract_output_snippet(&output, 500);
                    }
                }
            }

            details.push(MutantEvalDetail {
                mutant_id: runs_executed,
                persona: spec.persona,
                line: spec.line,
                mutation: spec.mutation,
                original_code: spec.original_line,
                mutated_code: spec.mutated_line,
                status: status.to_string(),
                verdict: verdict.to_string(),
                kill_reason: Some(kill_reason.to_string()),
                duration_ms: Some(duration_ms),
                output_snippet,
                command: Some(test_target.to_string()),
            });
        }

        let valid_total = viable_count;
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
                .unwrap_or(original_code.as_str());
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
        }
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
        Self::verify_proof_with_read_only(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            false,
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
        if let Some(explicit_src) = source_file
            && !explicit_src.trim().is_empty()
            && sanitize_repo_relative_path(repo_path, explicit_src).is_none()
        {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: false,
                pytest_returncode: 1,
                message: format!(
                    "Security boundary violation: rejected unsafe source_file path '{}'",
                    explicit_src
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        }

        let cfg = match RebutConfig::load_strict(repo_path) {
            Ok(c) => c,
            Err(err) => {
                crate::diag::warn("config", &err);
                return VerifyProofResult {
                    status: "error".to_string(),
                    track: "rust_native".to_string(),
                    proof_status: "fail".to_string(),
                    proof_grade: "FAILED".to_string(),
                    target_id: target_id.to_string(),
                    test_target: test_target.to_string(),
                    pytest_passed: false,
                    pytest_returncode: 1,
                    message: format!("INVALID_REBUT_TOML: {}", err),
                    covered_fraction: 0.0,
                    covered_lines: Vec::new(),
                    covered_line_count: 0,
                    function_line_count: 0,
                    mutation_proof: None,
                };
            }
        };
        let _repo_lock = if cfg.runners.sandbox {
            None
        } else {
            match RepoMutationLockGuard::try_acquire(repo_path) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    return verify_proof_error(
                        target_id,
                        test_target,
                        false,
                        1,
                        format!("LOCK_ERROR (fail-closed): {}", err),
                    );
                }
            }
        };
        let resolved_source =
            resolve_source_file(repo_path, target_id, source_file).unwrap_or_default();
        let t0 = Instant::now();
        let (passed, code, output) = runners::run_test_runner_with_phase(
            repo_path,
            repo_path,
            test_target,
            pytest_args,
            &cfg.runners,
            Some(cfg.runners.max_timeout_ms),
            RunnerPhase::Baseline,
            None,
        );
        let mut baseline_ms = (t0.elapsed().as_millis() as u64).max(1);

        if !passed {
            let err_msg = if code == 124 {
                format!(
                    "BASELINE_TIMEOUT: Test runner exceeded {}ms ([runners].max_timeout_ms). Output: {}",
                    cfg.runners.max_timeout_ms,
                    output.lines().last().unwrap_or("")
                )
            } else {
                format!(
                    "Test runner failed with exit code {}. Output: {}",
                    code,
                    output.lines().last().unwrap_or("")
                )
            };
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
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: false,
                pytest_returncode: code,
                message: err_msg,
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        }

        let runner_notes: Vec<String> = output
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("[rebut note:"))
            .map(ToString::to_string)
            .collect();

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
        let raw_test_file = test_target.split("::").next().unwrap_or(test_target);
        let Some(safe_test_rel) = sanitize_repo_relative_path(repo_path, raw_test_file) else {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: false,
                pytest_returncode: 1,
                message: format!(
                    "Security boundary violation: rejected unsafe test_target path '{}'",
                    test_target
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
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
        let mut rust_sandbox_warmed = false;
        let shared_sandbox = if needs_shared_sandbox {
            let sb = match MutationSandbox::create(repo_path) {
                Ok(sb) => sb,
                Err(err) => {
                    return verify_proof_error(
                        target_id,
                        test_target,
                        true,
                        0,
                        format!(
                            "SANDBOX_ERROR (fail-closed, live tree untouched): {}",
                            err
                        ),
                    );
                }
            };
            if is_rust_test_target(test_target) && !has_custom_rust_runner(&cfg.runners) {
                match warmup_rust_sandbox_and_measure_baseline(
                    &sb,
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
                        return verify_proof_error(target_id, test_target, true, 0, err);
                    }
                }
            }
            Some(sb)
        } else {
            None
        };

        let mut pseudosweep_rejected = false;
        if can_run_entry_probe
            && let (Some(sc), Some(fn_span)) =
                (src_content_opt.as_deref(), matched_fn_owned.as_ref())
        {
            match probe::run_runtime_entry_trap_probe_with_sandbox(
                shared_sandbox.as_ref(),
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
            return VerifyProofResult {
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
            };
        }

        let (Some(src_content), Some(parsed)) = (src_content_opt, parsed_opt) else {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: format!(
                    "Source file not found or exceeds 1MB limit for target '{}'.",
                    target_id
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        };

        let matched = matched_fn_owned.as_ref();
        let has_class = parsed
            .classes
            .iter()
            .any(|c| c == short_sym || c == after_file);
        if (target_id.trim().starts_with("FUNC:") && matched.is_none())
            || (!is_file_target && matched.is_none() && !has_class)
        {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: format!(
                    "Target '{}' not found in source file '{}'.",
                    target_id, resolved_source
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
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
            let m_res = Self::evaluate_mutations_with_sandbox(
                repo_path,
                target_id,
                &resolved_source,
                test_target,
                max_mutants.max(1),
                pytest_args,
                Some(baseline_ms),
                shared_sandbox.as_ref(),
                rust_sandbox_warmed,
                target_invoked,
                read_only,
            );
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
            let probe_mutants = Self::collect_mutants_for_target_with_context(
                &src_content,
                Some(&resolved_source),
                src_lang_opt,
                start_l,
                end_l,
                1,
            );
            if !probe_mutants.is_empty() || !has_assertions {
                proof_grade = "BRONZE".to_string();
                msg.push_str("\nBRONZE: Target has mutatable AST operators or test lacks assertions; re-run with `--mutation-check` to achieve SILVER/TITANIUM.");
            } else {
                proof_grade = "NO_MUTANTS".to_string();
                if is_proof_qualifying("NO_MUTANTS", None, &risk_tier, true, target_invoked) {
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
        let entry_ok_for_no_mutants =
            no_mutants_gate_status.as_deref() == Some("verified_no_mutants");
        let qualifies = is_proof_qualifying(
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
                let sealed_grade_val = format!("{}:{}", proof_grade, norm_ast_sha);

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

        VerifyProofResult {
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
        }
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
