//! Pure DTOs, options, waiver schema types, and error/verdict builders for `engines::pr_gate`.
//! Zero sibling (`super::*`) dependencies so `types <-> waivers` cycles are structurally impossible.

use crate::foundation::text::normalize_rel_path;
pub(super) use crate::foundation::types::ImpactTestRun;
use crate::foundation::types::{
    ConsolidatedVerdict, CounterexampleWitness, DoctorIssue, VerdictItem,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const PR_GATE_SCHEMA_VERSION: &str = "1.0";
pub const PR_GATE_COMMENT_MARKER: &str = "<!-- rebut-pr-gate -->";
pub const PR_GATE_MAX_MARKDOWN_BYTES: usize = 55_000;
pub const PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY: usize = 10;
pub const PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD: usize = 7;

#[derive(Debug, Clone)]
pub struct PrGateOptions {
    pub base: String,
    pub head: String,
    pub mutate_paths: Vec<String>,
    pub max_targets: usize,
    pub max_mutants: usize,
    pub mutation_budget_secs: u64,
    pub require_tests: bool,
    pub worktree_mode: bool,
    pub worktree_base: Option<String>,
    pub hunk_only_mutation: bool,
    pub enable_witness: bool,
    pub enable_impact_tests: bool,
    pub record_session_if_present: bool,
    /// Enforce 100%-kill blocking on every surviving mutant (default `false`: gradual tiering
    /// downgrades unwitnessed survivors on targets with `mutants_killed >= 1` to ADVISORY warning
    /// on non-high-risk paths while keeping 0%-kill, runtime witnesses, high_risk_paths, tamper,
    /// and cross-module regressions as HARD_REJECT).
    pub strict_mutation: bool,
    /// Explicit host operator opt-in to trust `[runners.custom]`, `[runners.protocol.*]`,
    /// `[runners].sandbox_env_allowlist`, and `[runners].sandbox = false` in `rebut.toml`.
    /// Forced back to `false` whenever `rebut.toml` or adapter scripts changed in the PR diff!
    pub trust_repo_config: bool,
    /// Explicit opt-in Maker–Checker waiver JSON file (`--waiver-file`). Never auto-loaded.
    pub waiver_file: Option<PathBuf>,
    /// Explicit PR author identity (`--pr-author`) for Maker–Checker self-approval enforcement.
    pub pr_author: Option<String>,
}

impl PrGateOptions {
    /// Canonical clamped preset for `rebut verify` (CLI & MCP single source of truth).
    pub fn for_verify(
        base: Option<String>,
        fast: bool,
        max_targets: usize,
        max_mutants: usize,
    ) -> Self {
        Self::for_verify_with_options(base, fast, max_targets, max_mutants, false, false)
    }

    pub fn for_verify_with_options(
        base: Option<String>,
        fast: bool,
        max_targets: usize,
        max_mutants: usize,
        strict_mutation: bool,
        trust_repo_config: bool,
    ) -> Self {
        Self {
            worktree_mode: true,
            worktree_base: base,
            mutate_paths: if fast {
                Vec::new()
            } else {
                vec!["**".to_string()]
            },
            max_targets: max_targets.min(100),
            max_mutants: max_mutants.clamp(1, 256),
            hunk_only_mutation: true,
            enable_witness: !fast,
            enable_impact_tests: !fast,
            record_session_if_present: true,
            strict_mutation,
            trust_repo_config,
            ..Self::default()
        }
    }
}

impl Default for PrGateOptions {
    fn default() -> Self {
        Self {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: Vec::new(),
            max_targets: 10,
            max_mutants: 8,
            mutation_budget_secs: 180,
            require_tests: false,
            worktree_mode: false,
            worktree_base: None,
            hunk_only_mutation: false,
            enable_witness: false,
            enable_impact_tests: false,
            record_session_if_present: false,
            strict_mutation: false,
            trust_repo_config: false,
            waiver_file: None,
            pr_author: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WaiverFile {
    pub schema_version: String,
    #[serde(default)]
    pub waivers: Vec<WaiverEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WaiverEntry {
    pub id: String,
    pub rule: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_author: Option<String>,
    pub approver: String,
    pub reason: String,
    pub expires_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_or_base: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedWaiverRecord {
    pub id: String,
    pub rule: String,
    pub path: String,
    pub pr_author: String,
    pub approver: String,
    pub reason: String,
    pub expires_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_or_base: Option<String>,
    pub matched_findings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrDiffReport {
    pub base: String,
    pub head: String,
    pub merge_base: String,
    pub files_changed: usize,
    pub changed_code_files: Vec<String>,
    pub changed_test_files: Vec<String>,
    pub rust_inline_test_files: Vec<String>,
    pub binary_files_skipped: Vec<String>,
    pub is_docs_or_non_code_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrGateSummary {
    pub errors: usize,
    pub warnings: usize,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    pub targets_mutated: usize,
    pub targets_skipped_budget: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrGateFinding {
    pub category: String,
    pub code: String,
    pub severity: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<CounterexampleWitness>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrGateReport {
    pub schema_version: String,
    pub tool_version: String,
    pub verdict: String,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<PrDiffReport>,
    pub summary: PrGateSummary,
    pub findings: Vec<PrGateFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impact_test_results: Vec<ImpactTestRun>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_test_files: Vec<String>,
    #[serde(default)]
    pub waivers_applied: Vec<AppliedWaiverRecord>,
    pub timing_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consolidated_verdict: Option<ConsolidatedVerdict>,
}

/// Exact cryptographic signing metadata captured directly inside `run_pr_gate_with_meta`
/// so signed DSSE receipts NEVER re-read live worktree `rebut.toml`/waivers or lose git anchoring.
#[derive(Debug, Clone)]
pub struct PrGateSigningMeta {
    pub repo_root: PathBuf,
    pub effective_mode: String,
    pub effective_trust_repo_config: bool,
    pub effective_config_bytes: Option<Vec<u8>>,
    pub waiver_file_bytes: Option<Vec<u8>>,
    pub diff_entries: Vec<(String, String)>,
    pub effective_worktree_mode: bool,
}

impl PrGateSigningMeta {
    pub(crate) fn fallback(repo_path: &Path) -> Self {
        Self {
            repo_root: repo_path.to_path_buf(),
            effective_mode: "gradual".to_string(),
            effective_trust_repo_config: false,
            effective_config_bytes: None,
            waiver_file_bytes: None,
            diff_entries: Vec::new(),
            effective_worktree_mode: false,
        }
    }
}

pub(super) fn build_pr_gate_consolidated_verdict(
    exit_code: i32,
    summary: &PrGateSummary,
    findings: &[PrGateFinding],
) -> ConsolidatedVerdict {
    let verdict = if exit_code == 2 {
        "ERROR"
    } else if summary.errors == 0 {
        "APPROVE"
    } else {
        "REJECT"
    };
    let items: Vec<VerdictItem> = findings
        .iter()
        .filter(|f| f.severity == "error" || exit_code == 2)
        .map(|f| {
            let action = if let Some(ref w) = f.witness {
                w.to_compact_action(f.line.unwrap_or(0))
            } else {
                f.remediation
                    .clone()
                    .unwrap_or_else(|| f.message.clone())
            };
            VerdictItem {
                code: f.code.clone(),
                severity: f.severity.clone(),
                location: match f.line {
                    Some(ln) => format!("{}:{}", f.file, ln),
                    None => f.file.clone(),
                },
                action,
            }
        })
        .collect();
    ConsolidatedVerdict::build(verdict, 1, 3, summary.errors, summary.warnings, items)
}

pub(super) fn parse_issue_target_location(
    default_file: &str,
    target: &str,
) -> (String, Option<usize>, Option<String>) {
    let norm_default = normalize_rel_path(default_file);
    let mut file = norm_default;
    let mut line = None;
    let mut symbol = None;

    let mut rest = target.trim();
    if let Some((prefix, tail)) = rest.rsplit_once(':')
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
        && let Ok(ln) = tail.parse::<usize>()
    {
        line = Some(ln);
        rest = prefix;
    }

    if let Some((f_part, sym_part)) = rest.split_once("::") {
        let nf = normalize_rel_path(f_part);
        if !nf.is_empty() {
            file = nf;
        }
        if !sym_part.trim().is_empty() {
            symbol = Some(sym_part.trim().to_string());
        }
    } else if !rest.is_empty() {
        let nf = normalize_rel_path(rest);
        if !nf.is_empty() {
            file = nf;
        }
    }

    (file, line, symbol)
}

pub(super) fn doctor_issue_to_finding(default_file: &str, issue: DoctorIssue) -> PrGateFinding {
    let (file, line, symbol) = parse_issue_target_location(default_file, &issue.target);
    PrGateFinding {
        category: "test_integrity".to_string(),
        code: issue.code,
        severity: issue.severity,
        file,
        line,
        symbol,
        message: issue.message,
        remediation: issue.suggested_fix,
        witness: None,
    }
}

pub fn build_error_report(
    t0: Instant,
    code: &str,
    file: &str,
    message: String,
    remediation: String,
) -> PrGateReport {
    let findings = vec![PrGateFinding {
        category: "config".to_string(),
        code: code.to_string(),
        severity: "error".to_string(),
        file: file.to_string(),
        line: None,
        symbol: None,
        message,
        remediation: Some(remediation),
        witness: None,
    }];
    let summary = PrGateSummary {
        errors: 1,
        ..Default::default()
    };
    let consolidated = build_pr_gate_consolidated_verdict(2, &summary, &findings);
    PrGateReport {
        schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        verdict: "error".to_string(),
        exit_code: 2,
        diff: None,
        summary,
        findings,
        impact_test_results: Vec::new(),
        executed_test_files: Vec::new(),
        waivers_applied: Vec::new(),
        timing_ms: t0.elapsed().as_millis() as u64,
        consolidated_verdict: Some(consolidated),
    }
}
