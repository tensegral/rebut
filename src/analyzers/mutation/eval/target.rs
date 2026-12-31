//! Target preparation and 0-mutant qualification for mutation evaluation (`<= 6/6` fan-out).

use crate::analyzers::ast_index::{
    find_matching_function, parse_source_content, read_bounded_source_file,
};
use crate::analyzers::mutation::eval_types::{
    expand_hunk_lines, load_effective_mutation_config, mutation_gate_error, sandbox_tier_label,
};
use crate::foundation::config::{RebutConfig, RunnersConfig, assess_file_risk_tier_with_config};
use crate::foundation::fs_util::sanitize_repo_relative_path;
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{FunctionSpan, MutationGateResult, is_proof_qualifying};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(crate) struct PreparedEvalTarget {
    pub(crate) cfg: RebutConfig,
    pub(crate) sb_tier: Option<String>,
    pub(crate) safe_source_rel: String,
    pub(crate) abs_source: PathBuf,
    pub(crate) original_code: String,
    pub(crate) lang: String,
    pub(crate) src_lang: Option<&'static str>,
    pub(crate) is_file_target: bool,
    pub(crate) is_protocol_fallback: bool,
    pub(crate) matched_fn: Option<FunctionSpan>,
    pub(crate) target_symbol_hint: Option<String>,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) expanded_hunk: Option<HashSet<usize>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_eval_target(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    allowed_lines: Option<&HashSet<usize>>,
    trust_repo_config: bool,
    config_override: Option<&RebutConfig>,
    has_protocol_for_ext: fn(&RunnersConfig, &str) -> bool,
) -> Result<PreparedEvalTarget, Box<MutationGateResult>> {
    let Some(safe_source_rel) = sanitize_repo_relative_path(repo_path, source_file) else {
        return Err(Box::new(mutation_gate_error(
            "rejected",
            format!(
                "Security boundary violation: rejected unsafe source_file path '{}'",
                source_file
            ),
            None,
            None,
        )));
    };

    let cfg = match load_effective_mutation_config(repo_path, trust_repo_config, config_override) {
        Ok(c) => c,
        Err(err) => {
            return Err(Box::new(mutation_gate_error(
                "error",
                format!("INVALID_REBUT_TOML: {}", err),
                None,
                None,
            )));
        }
    };
    let sb_tier = sandbox_tier_label(&cfg.runners);
    let abs_source = repo_path.join(&safe_source_rel);
    let Some(original_code) = read_bounded_source_file(&abs_source) else {
        return Err(Box::new(mutation_gate_error(
            "error",
            format!(
                "Source file not found or exceeds 1MB limit: {}",
                safe_source_rel
            ),
            sb_tier,
            None,
        )));
    };

    let ext_raw = abs_source
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let src_lang = detect_language_for_ext(ext_raw);
    let is_protocol_fallback = src_lang.is_none() && has_protocol_for_ext(&cfg.runners, ext_raw);
    let lang = src_lang
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if is_protocol_fallback {
                ext_raw.to_ascii_lowercase()
            } else {
                "python".to_string()
            }
        });

    let clean_sym = target_id
        .trim()
        .strip_prefix("FUNC:")
        .or_else(|| target_id.trim().strip_prefix("CLASS:"))
        .or_else(|| target_id.trim().strip_prefix("FILE:"))
        .unwrap_or(target_id.trim());
    let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym);

    if is_protocol_fallback {
        let total_lines = original_code.lines().count().max(1);
        let expanded_hunk = expand_hunk_lines(allowed_lines, &original_code, 1, total_lines);
        return Ok(PreparedEvalTarget {
            cfg,
            sb_tier,
            safe_source_rel,
            abs_source,
            original_code,
            lang,
            src_lang: None,
            is_file_target: true,
            is_protocol_fallback: true,
            matched_fn: None,
            target_symbol_hint: Some(after_file.to_string()),
            start_line: 1,
            end_line: total_lines,
            expanded_hunk,
        });
    }

    let parsed = parse_source_content(&original_code, &safe_source_rel, &lang);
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

    let matched_fn = find_matching_function(&parsed.functions, target_id).cloned();
    if (target_id.trim().starts_with("FUNC:") && matched_fn.is_none())
        || (!is_file_target && matched_fn.is_none() && !has_class)
    {
        return Err(Box::new(mutation_gate_error(
            "error",
            format!(
                "Target '{}' not found in source file '{}'",
                target_id, safe_source_rel
            ),
            sb_tier,
            None,
        )));
    }

    let (start_line, end_line) = matched_fn
        .as_ref()
        .map(|f| (f.start, f.end))
        .unwrap_or((1, original_code.lines().count().max(1)));
    let expanded_hunk = expand_hunk_lines(allowed_lines, &original_code, start_line, end_line);
    let target_symbol_hint = matched_fn
        .as_ref()
        .map(|f| f.name.clone())
        .or_else(|| Some(short_sym.to_string()));

    Ok(PreparedEvalTarget {
        cfg,
        sb_tier,
        safe_source_rel,
        abs_source,
        original_code,
        lang,
        src_lang,
        is_file_target,
        is_protocol_fallback: false,
        matched_fn,
        target_symbol_hint,
        start_line,
        end_line,
        expanded_hunk,
    })
}

pub(crate) fn build_zero_mutants_result(
    prep: &PreparedEvalTarget,
    has_assertions: bool,
    entry_trap_passed: bool,
) -> MutationGateResult {
    if has_assertions {
        if prep.expanded_hunk.is_some() && entry_trap_passed {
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
                sandbox_tier: prep.sb_tier.clone(),
                execution_mode: None,
                t0_budget_note: None,
            };
        }
        let risk_tier = assess_file_risk_tier_with_config(
            &prep.cfg,
            &prep.safe_source_rel,
            Some(&prep.original_code),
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
                sandbox_tier: prep.sb_tier.clone(),
                execution_mode: None,
                t0_budget_note: None,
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
            sandbox_tier: prep.sb_tier.clone(),
            execution_mode: None,
            t0_budget_note: None,
        };
    }
    MutationGateResult {
        status: "error".to_string(),
        mutation_gate_status: "no_assertions".to_string(),
        mutants_total: 0,
        mutants_killed: 0,
        mutants_survived: 0,
        mutation_score: None,
        proof_grade: "BRONZE".to_string(),
        message: "BRONZE: No mutatable AST operators found and test has zero assertions.".to_string(),
        details: Vec::new(),
        causal_reflexion: None,
        sandbox_tier: prep.sb_tier.clone(),
        execution_mode: None,
        t0_budget_note: None,
    }
}
