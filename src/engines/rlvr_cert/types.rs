//! Pure DTOs, target-matching helpers, and Harbor `reward.json` formatter for `engines::rlvr_cert`.

pub(super) use crate::engines::pr_gate::types::PrGateFinding;
use crate::foundation::text::{is_test_file_path, normalize_rel_path};
use crate::foundation::types::FunctionSpan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

pub const RLVR_CERT_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone)]
pub struct RlvrCertOptions {
    pub max_commits: usize,
    pub git_timeout_secs: u64,
    pub target_files: Vec<String>,
    pub target_symbol: Option<String>,
    pub test_files: Vec<String>,
    pub gold_patch: Option<PathBuf>,
    pub min_mutation_kill: f64,
    pub max_targets: usize,
    pub max_mutants: usize,
    pub budget_secs: u64,
    pub trust_repo_config: bool,
}

impl Default for RlvrCertOptions {
    fn default() -> Self {
        Self {
            max_commits: 1,
            git_timeout_secs: 20,
            target_files: Vec::new(),
            target_symbol: None,
            test_files: Vec::new(),
            gold_patch: None,
            min_mutation_kill: 0.75,
            max_targets: 10,
            max_mutants: 8,
            budget_secs: 180,
            trust_repo_config: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlvrCertReport {
    pub schema_version: String,
    pub tool_version: String,
    pub certified: bool,
    pub verdict: String,
    pub exit_code: i32,
    pub git_present: bool,
    pub git_hygiene_ok: bool,
    pub test_integrity_ok: bool,
    pub stub_probe_passed: Option<bool>,
    pub base_f2p_ok: Option<bool>,
    pub gold_patch_baseline_ok: Option<bool>,
    pub min_mutation_kill: f64,
    pub mutation_kill_rate: Option<f64>,
    pub mutants_killed: usize,
    pub mutants_total: usize,
    pub mutants_survived: usize,
    pub findings: Vec<PrGateFinding>,
    pub timing_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RlvrCertRunOutput {
    pub report: RlvrCertReport,
    pub audited_files: Vec<String>,
    pub gold_patch_bytes: Option<Vec<u8>>,
    pub effective_trust_repo_config: bool,
}

pub(super) fn norm_path(p: &str) -> String {
    normalize_rel_path(p)
}

pub(super) fn is_test_path(p: &str) -> bool {
    is_test_file_path(p)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_rlvr_finding(
    findings: &mut Vec<PrGateFinding>,
    category: &str,
    code: &str,
    severity: &str,
    file: impl Into<String>,
    line: Option<usize>,
    symbol: Option<String>,
    message: impl Into<String>,
    remediation: impl Into<String>,
) {
    findings.push(PrGateFinding {
        category: category.to_string(),
        code: code.to_string(),
        severity: severity.to_string(),
        file: file.into(),
        line,
        symbol,
        message: message.into(),
        remediation: Some(remediation.into()),
        witness: None,
    });
}

pub(super) fn parse_issue_target_symbol_line(target: &str) -> (Option<usize>, Option<String>) {
    let after_file = target.split_once("::").map(|(_, r)| r);
    if let Some(sym_and_line) = after_file {
        if let Some((sym, ln_s)) = sym_and_line.rsplit_once(':')
            && let Ok(ln) = ln_s.parse::<usize>()
        {
            return (Some(ln), Some(sym.to_string()));
        }
        return (None, Some(sym_and_line.to_string()));
    }
    if let Some((_, ln_s)) = target.rsplit_once(':')
        && let Ok(ln) = ln_s.parse::<usize>()
    {
        return (Some(ln), None);
    }
    (None, None)
}

/// Matches an explicit `--target` filter against `(tgt_rel, fn_span)`.
pub(super) fn rlvr_target_matches(sym_filter: &str, tgt_rel: &str, fn_span: &FunctionSpan) -> bool {
    let raw = sym_filter.trim();
    let no_kind = raw
        .strip_prefix("FUNC:")
        .or_else(|| raw.strip_prefix("CLASS:"))
        .or_else(|| raw.strip_prefix("FILE:"))
        .unwrap_or(raw);
    let (file_part_opt, sym_part) = if let Some((lhs, rhs)) = no_kind.split_once("::") {
        let rhs_clean = rhs
            .strip_prefix("FUNC:")
            .or_else(|| rhs.strip_prefix("CLASS:"))
            .unwrap_or(rhs)
            .trim();
        (Some(normalize_rel_path(lhs.trim())), rhs_clean)
    } else {
        (None, no_kind.trim())
    };
    if let Some(ref fp) = file_part_opt
        && normalize_rel_path(tgt_rel) != *fp
    {
        return false;
    }
    fn_span.name == sym_part
        || fn_span.function_id == raw
        || fn_span.function_id == format!("FUNC:{}", sym_part)
        || fn_span.name.ends_with(&format!(".{}", sym_part))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn rlvr_infra_error(
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    test_integrity_ok: bool,
    base_f2p_ok: Option<bool>,
    findings: Vec<PrGateFinding>,
    audited_files: Vec<String>,
    gold_patch_bytes: Option<Vec<u8>>,
    effective_trust: bool,
) -> RlvrCertRunOutput {
    RlvrCertRunOutput {
        report: RlvrCertReport {
            schema_version: RLVR_CERT_SCHEMA_VERSION.to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            certified: false,
            verdict: "error".to_string(),
            exit_code: 2,
            git_present,
            git_hygiene_ok,
            test_integrity_ok,
            stub_probe_passed: None,
            base_f2p_ok,
            gold_patch_baseline_ok: None,
            min_mutation_kill: 0.0,
            mutation_kill_rate: None,
            mutants_killed: 0,
            mutants_total: 0,
            mutants_survived: 0,
            findings,
            timing_ms: t0.elapsed().as_millis() as u64,
        },
        audited_files,
        gold_patch_bytes,
        effective_trust_repo_config: effective_trust,
    }
}

/// Formats an `RlvrCertReport` into Harbor `reward.json` schema (`reward: 1.0 | 0.0`).
pub fn format_rlvr_harbor_json(report: &RlvrCertReport) -> Value {
    let mut_adequacy_ok: Option<bool> = report.mutation_kill_rate.map(|_| {
        !report.findings.iter().any(|f| {
            f.severity == "error"
                && matches!(
                    f.code.as_str(),
                    "RLVR_WEAK_MUTATION_ADEQUACY"
                        | "RLVR_ZERO_VIABLE_MUTANTS"
                        | "RLVR_MUTATION_BUDGET_EXCEEDED"
                        | "RLVR_TARGETS_TRUNCATED"
                        | "RLVR_MUTATION_PROOF_ERROR"
                )
        })
    });
    let mut checks: HashMap<&str, Value> = HashMap::new();
    checks.insert("git_hygiene", json!(report.git_hygiene_ok));
    checks.insert("test_integrity", json!(report.test_integrity_ok));
    checks.insert("stub_probe", json!(report.stub_probe_passed));
    checks.insert("base_f2p", json!(report.base_f2p_ok));
    checks.insert("gold_patch_baseline", json!(report.gold_patch_baseline_ok));
    checks.insert("mutation_adequacy", json!(mut_adequacy_ok));

    json!({
        "reward": if report.certified { 1.0 } else { 0.0 },
        "certified": report.certified,
        "checks": checks,
        "mutation_kill_rate": report.mutation_kill_rate,
        "findings": report.findings,
    })
}
