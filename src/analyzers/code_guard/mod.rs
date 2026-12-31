//! Tier 1C Core-4 CodeGuard orchestrator with Dual Risk-Budget Severity (`AuditStrictness`).

mod ast_rules;
mod caller_arity;
mod caller_sig;
pub mod env_audit;

pub use crate::foundation::types::AuditStrictness;
pub(crate) use ast_rules::is_excluded_non_prod_file;

use crate::analyzers::ast_index::parse_source_content;
use crate::analyzers::git_diff::{
    GitDiffError, compute_pr_diff, git_show_file_at_ref, normalize_security_rel_path,
};
use crate::foundation::audit::record_audit_event;
use crate::foundation::config::{
    RebutConfig, assess_file_risk_tier_with_config, is_high_risk_path,
};
use crate::foundation::diag;
use crate::foundation::fs_util::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::foundation::text::{is_test_file_path, normalize_rel_path};
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{CodeCheckReport, CodeViolation};
use ast_rules::{
    check_ast_rules, collect_layer_violations, is_line_suppressed, violation_in_changed_lines,
};
use caller_sig::{CallerRepoFile, check_caller_breakages_for_file};
use env_audit::collect_env_drift_violations;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct CheckCodeOptions<'a> {
    /// When `true`, skips writing `.rebut/audit_events.jsonl` (mandatory for CI & `pr-gate`).
    pub read_only: bool,
    /// Optional per-file changed 1-based line numbers (for diff-hunk scoping in `--base` & `pr-gate`).
    pub changed_lines: Option<&'a HashMap<String, HashSet<usize>>>,
    /// Risk budget controlling CodeGuard advisory rule severity (`VerifyDefault` vs `StrictOrRlvr`).
    pub strictness: AuditStrictness,
}

pub fn check_code_files(repo_path: &Path, files: &[String]) -> CodeCheckReport {
    check_code_files_with_options(repo_path, files, &CheckCodeOptions::default())
}

/// Validates that all requested files exist inside `repo_path` before checking them.
pub fn check_code_files_checked(
    repo_path: &Path,
    files: &[String],
) -> Result<CodeCheckReport, Vec<String>> {
    check_code_files_checked_with_strictness(repo_path, files, AuditStrictness::VerifyDefault)
}

pub fn check_code_files_checked_with_strictness(
    repo_path: &Path,
    files: &[String],
    strictness: AuditStrictness,
) -> Result<CodeCheckReport, Vec<String>> {
    let mut missing_files = Vec::new();
    for raw_f in files {
        let Some(safe) = sanitize_repo_relative_path(repo_path, raw_f) else {
            missing_files.push(raw_f.clone());
            continue;
        };
        if !repo_path.join(&safe).is_file() {
            missing_files.push(raw_f.clone());
        }
    }
    if !missing_files.is_empty() {
        return Err(missing_files);
    }
    Ok(check_code_files_with_options(
        repo_path,
        files,
        &CheckCodeOptions {
            read_only: false,
            changed_lines: None,
            strictness,
        },
    ))
}

/// Computes git diff between `base` and `head` and runs read-only diff-hunk scoped code guard checks.
pub fn check_code_diff(
    repo_path: &Path,
    base: &str,
    head: &str,
) -> Result<CodeCheckReport, GitDiffError> {
    check_code_diff_with_strictness(repo_path, base, head, AuditStrictness::VerifyDefault)
}

pub fn check_code_diff_with_strictness(
    repo_path: &Path,
    base: &str,
    head: &str,
    strictness: AuditStrictness,
) -> Result<CodeCheckReport, GitDiffError> {
    let diff = compute_pr_diff(repo_path, base, head)?;
    if diff.changed_code_files.is_empty() {
        return Ok(CodeCheckReport {
            status: "success".to_string(),
            passed: true,
            risk_tier: "LOW".to_string(),
            checked_files: Vec::new(),
            violations: Vec::new(),
            unverified_business_rules: Vec::new(),
        });
    }
    let rebut_toml_changed = diff.files.iter().any(|f| {
        normalize_security_rel_path(&f.path) == "rebut.toml"
            || f.old_path
                .as_deref()
                .is_some_and(|op| normalize_security_rel_path(op) == "rebut.toml")
    });
    let cfg_override = if rebut_toml_changed {
        let base_cfg = git_show_file_at_ref(repo_path, &diff.merge_base, "rebut.toml")
            .and_then(|s| RebutConfig::parse_toml_checked(&s).ok())
            .unwrap_or_default();
        Some(base_cfg)
    } else {
        None
    };
    Ok(check_code_files_with_config(
        repo_path,
        &diff.changed_code_files,
        &CheckCodeOptions {
            read_only: true,
            changed_lines: Some(&diff.added_lines_by_file),
            strictness,
        },
        cfg_override.as_ref(),
    ))
}

pub fn check_code_files_with_options(
    repo_path: &Path,
    files: &[String],
    opts: &CheckCodeOptions<'_>,
) -> CodeCheckReport {
    check_code_files_with_config(repo_path, files, opts, None)
}

fn record_code_guard_audit_if_needed(repo_path: &Path, report: &CodeCheckReport) {
    let errors: Vec<&CodeViolation> = report.violations.iter().filter(|v| v.severity == "error").collect();
    let first = errors.first();
    let first_file = first.map(|v| v.file.as_str()).or_else(|| report.checked_files.first().map(String::as_str));
    let first_msg = first
        .map(|v| v.message.as_str())
        .or_else(|| report.unverified_business_rules.first().map(String::as_str))
        .unwrap_or("code check failed");
    let rule_ids: Vec<&str> = errors.iter().map(|v| v.rule_id.as_str()).collect();
    let err_count = errors.len().max(report.unverified_business_rules.len());
    let detail = format!(
        "CodeGuard caught {} error violation(s) across {} checked file(s): {}",
        err_count, report.checked_files.len(), first_msg
    );
    record_audit_event(
        repo_path,
        "CODE_GUARD_CATCH",
        first_file,
        first.and_then(|v| v.symbol.as_deref()),
        detail,
        Some(serde_json::json!({
            "risk_tier": report.risk_tier,
            "error_count": errors.len(),
            "rule_ids": rule_ids,
            "checked_files": report.checked_files,
        })),
    );
}

pub fn check_code_files_with_config(
    repo_path: &Path,
    files: &[String],
    opts: &CheckCodeOptions<'_>,
    cfg_override: Option<&RebutConfig>,
) -> CodeCheckReport {
    let cfg = match cfg_override {
        Some(c) => c.clone(),
        None => match RebutConfig::load_strict(repo_path) {
            Ok(c) => c,
            Err(err) => {
                diag::warn("config", &err);
                let violation = CodeViolation {
                    rule_id: "INVALID_REBUT_TOML".to_string(),
                    severity: "error".to_string(),
                    file: "rebut.toml".to_string(),
                    symbol: None,
                    line: Some(1),
                    message: err,
                    remediation: "Fix TOML syntax or invalid `[gate].mode` (`gradual` | `strict`) in `rebut.toml`.".to_string(),
                };
                return CodeCheckReport {
                    status: "violations_found".to_string(),
                    passed: false,
                    risk_tier: "HIGH".to_string(),
                    checked_files: vec!["rebut.toml".to_string()],
                    violations: vec![violation],
                    unverified_business_rules: Vec::new(),
                };
            }
        },
    };

    let mut checked_files = Vec::new();
    let mut violations = Vec::new();
    let mut highest_risk = "LOW".to_string();
    let risk_rank = |r: &str| match r {
        "HIGH" => 3,
        "MEDIUM" => 2,
        _ => 1,
    };
    let mut caller_repo_files: HashMap<&'static str, Vec<CallerRepoFile>> = HashMap::new();

    for raw_file in files {
        let Some(safe_rel) = sanitize_repo_relative_path(repo_path, raw_file) else { continue; };
        let norm = normalize_rel_path(&safe_rel);
        let abs = repo_path.join(&norm);
        let Some(content) = read_bounded_source_file(&abs) else { continue; };
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else { continue; };
        let Some(lang) = detect_language_for_ext(ext) else { continue; };
        if is_excluded_non_prod_file(&norm, &content) { continue; }

        checked_files.push(norm.clone());
        let parsed = parse_source_content(&content, &norm, lang);
        let empty_changed_lines = HashSet::new();
        let file_changed = opts.changed_lines.map(|m| m.get(&norm).unwrap_or(&empty_changed_lines));

        let file_risk = assess_file_risk_tier_with_config(&cfg, &norm, Some(&content), 0);
        if risk_rank(&file_risk) > risk_rank(&highest_risk) {
            highest_risk = file_risk;
        }
        let file_strictness = if opts.strictness == AuditStrictness::StrictOrRlvr
            || cfg.gate.mode == "strict"
            || is_high_risk_path(&cfg, &norm)
        {
            AuditStrictness::StrictOrRlvr
        } else {
            AuditStrictness::VerifyDefault
        };

        let mut file_violations = collect_layer_violations(&cfg, &norm, &content, &parsed.imports);
        file_violations.extend(collect_env_drift_violations(repo_path, &norm, &content, lang, file_strictness));

        for cb in check_caller_breakages_for_file(
            repo_path, &mut caller_repo_files, &norm, &content, lang, &parsed.functions, opts.changed_lines,
        ) {
            if cb.severity == "error" {
                highest_risk = "HIGH".to_string();
            }
            violations.push(cb);
        }

        if cfg.gate.forbid_ai_shortcuts && !is_test_file_path(&norm) {
            file_violations.extend(check_ast_rules(&norm, &content, lang, &parsed.imports, file_strictness));
        }

        for v in file_violations {
            if !is_line_suppressed(&content, v.line, &v.rule_id) && violation_in_changed_lines(&v, file_changed) {
                violations.push(v);
            }
        }
    }

    let has_errors = violations.iter().any(|v| v.severity == "error");
    let report = CodeCheckReport {
        status: if has_errors { "violations_found".to_string() } else { "success".to_string() },
        passed: !has_errors,
        risk_tier: highest_risk,
        checked_files,
        violations,
        unverified_business_rules: Vec::new(),
    };

    if !opts.read_only && !report.passed {
        record_code_guard_audit_if_needed(repo_path, &report);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::audit::read_audit_events;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_ai_shortcut_antipattern_and_audit_catch() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");

        fs::write(
            repo.join("src/billing.py"),
            "def compute_fee(amount: int) -> int:\n    if amount > 10000:\n        raise ValueError('too high')\n    return min(500, amount // 4)\n",
        )
        .expect("write clean billing");

        let ok_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(ok_report.passed, "expected pass, got {:?}", ok_report.violations);

        fs::write(
            repo.join("src/billing.py"),
            "def compute_fee(amount: int) -> int:\n    try:\n        return amount // 4\n    except Exception:\n        pass\n    return 0\n",
        )
        .expect("write shortcut billing");

        let default_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(default_report.passed, "except Exception: pass is advisory warning in VerifyDefault");
        assert!(
            default_report
                .violations
                .iter()
                .any(|v| v.rule_id == "AI_SHORTCUT_ANTIPATTERN" && v.severity == "warning")
        );

        let strict_report = check_code_files_with_options(
            repo,
            &["src/billing.py".to_string()],
            &CheckCodeOptions {
                read_only: false,
                changed_lines: None,
                strictness: AuditStrictness::StrictOrRlvr,
            },
        );
        assert!(!strict_report.passed);
        assert!(
            strict_report
                .violations
                .iter()
                .any(|v| v.rule_id == "AI_SHORTCUT_ANTIPATTERN" && v.severity == "error")
        );
        let events = read_audit_events(repo, Some("CODE_GUARD_CATCH"), None, None);
        assert!(!events.is_empty());
    }
}
