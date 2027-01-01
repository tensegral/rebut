//! RLVR config load, dirty `rebut.toml` revert, `--test`/`--target-file` path validation,
//! untrusted protocol audit, and Check 2 (`test_integrity` under `StrictOrRlvr`, `<= 6/6` fan-out).

use super::exec::collect_adapter_scripts;
use super::types::{
    PrGateFinding, RlvrCertOptions, RlvrCertRunOutput, parse_issue_target_symbol_line,
    push_rlvr_finding, rlvr_infra_error,
};
use crate::analyzers::ast_index::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::analyzers::git_diff::{
    are_repo_paths_dirty_in_worktree, git_show_file_at_ref, is_rebut_toml_dirty_in_worktree,
};
use crate::analyzers::test_integrity::{
    AuditStrictness, audit_test_file_hygiene_with_strictness,
};
use crate::foundation::config::{RebutConfig, UntrustedConfigAudit};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

pub(super) struct PreparedRlvrConfig {
    pub(super) cfg: RebutConfig,
    pub(super) adapter_scripts: Vec<String>,
    pub(super) effective_trust: bool,
    pub(super) trust_audit: UntrustedConfigAudit,
}

pub(super) fn load_and_lock_rlvr_config(
    repo_path: &Path,
    opts: &RlvrCertOptions,
    git_present: bool,
    git_hygiene_ok: bool,
    t0: Instant,
    findings: &mut Vec<PrGateFinding>,
) -> Result<PreparedRlvrConfig, Box<RlvrCertRunOutput>> {
    let disk_cfg = match RebutConfig::load_strict(repo_path) {
        Ok(c) => c,
        Err(err) => {
            push_rlvr_finding(
                findings, "config", "INVALID_REBUT_TOML", "error", "rebut.toml", Some(1), None,
                err, "Fix invalid TOML in `rebut.toml`.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, false, None,
                std::mem::take(findings), Vec::new(), None, false,
            )));
        }
    };
    // Never invoke `git` when `.git` is absent (avoid climbing into host parent repo) or when
    // Check 1 marked `.git` unsafe (avoid executing untrusted `.git/config` directives).
    let (dirty_rebut_toml, mut cfg) = if !git_present {
        (false, disk_cfg.clone())
    } else if !git_hygiene_ok {
        (true, RebutConfig::default())
    } else if is_rebut_toml_dirty_in_worktree(repo_path) {
        let base_cfg = git_show_file_at_ref(repo_path, "HEAD", "rebut.toml")
            .and_then(|toml_src| RebutConfig::parse_toml_checked(&toml_src).ok())
            .unwrap_or_default();
        (true, base_cfg)
    } else {
        (false, disk_cfg.clone())
    };
    let mut adapter_scripts = collect_adapter_scripts(repo_path, &cfg.runners);
    for p in collect_adapter_scripts(repo_path, &disk_cfg.runners) {
        if !adapter_scripts.contains(&p) {
            adapter_scripts.push(p);
        }
    }
    let symlinked_adapter = adapter_scripts.iter().any(|rel| {
        let mut cur = repo_path.to_path_buf();
        rel.replace('\\', "/").split('/').filter(|s| !s.is_empty() && *s != ".").any(|seg| {
            cur.push(seg);
            fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink())
        })
    });
    let dirty_adapter = symlinked_adapter
        || (git_present && !git_hygiene_ok)
        || (git_present
            && git_hygiene_ok
            && !adapter_scripts.is_empty()
            && are_repo_paths_dirty_in_worktree(repo_path, &adapter_scripts));
    let effective_trust = opts.trust_repo_config && !dirty_rebut_toml && !dirty_adapter;
    let mut trust_audit = cfg.runners.apply_trust_policy(effective_trust);
    if dirty_rebut_toml {
        let mut disk_copy = disk_cfg.runners.clone();
        let disk_audit = disk_copy.apply_trust_policy(false);
        for k in disk_audit.blocked_protocol_keys {
            if !trust_audit.blocked_protocol_keys.contains(&k) {
                trust_audit.blocked_protocol_keys.push(k);
            }
        }
        for ext in disk_audit.blocked_protocol_extensions {
            if !trust_audit.blocked_protocol_extensions.contains(&ext) {
                trust_audit.blocked_protocol_extensions.push(ext);
            }
        }
    }

    Ok(PreparedRlvrConfig {
        cfg,
        adapter_scripts,
        effective_trust,
        trust_audit,
    })
}

pub(super) struct ResolvedRlvrPaths {
    pub(super) resolved_tests: Vec<String>,
    pub(super) resolved_targets: Vec<String>,
    pub(super) audited_files_set: BTreeSet<String>,
    pub(super) emitted_untrusted_protocol: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_rlvr_paths_and_trust(
    repo_path: &Path,
    opts: &RlvrCertOptions,
    discovered_tests: (Vec<String>, bool),
    trust_audit: &UntrustedConfigAudit,
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    effective_trust: bool,
    findings: &mut Vec<PrGateFinding>,
) -> Result<ResolvedRlvrPaths, Box<RlvrCertRunOutput>> {
    let mut resolved_tests: Vec<String> = Vec::new();
    if !opts.test_files.is_empty() {
        for raw in &opts.test_files {
            if let Some(safe) = sanitize_repo_relative_path(repo_path, raw) {
                resolved_tests.push(safe);
            } else {
                push_rlvr_finding(
                    findings, "rlvr", "INVALID_TEST_PATH", "error", raw.clone(), None, None,
                    format!("Rejected unsafe or invalid `--test` path `{}`.", raw),
                    "Pass valid repository-relative test file paths.",
                );
                return Err(Box::new(rlvr_infra_error(
                    t0, git_present, git_hygiene_ok, false, None,
                    std::mem::take(findings), Vec::new(), None, effective_trust,
                )));
            }
        }
    } else {
        let (discovered, truncated) = discovered_tests;
        resolved_tests = discovered;
        if truncated {
            push_rlvr_finding(
                findings, "test_integrity", "RLVR_TEST_DISCOVERY_TRUNCATED", "warning", ".", None, None,
                "Auto-discovered test files exceeded 100-file cap; pass explicit `--test` flags to audit specific grading suites.",
                "Pass `--test <path>` for the task's grading test files.",
            );
        }
    }

    let mut resolved_targets: Vec<String> = Vec::new();
    for raw in &opts.target_files {
        if let Some(safe) = sanitize_repo_relative_path(repo_path, raw) {
            resolved_targets.push(safe);
        } else {
            push_rlvr_finding(
                findings, "rlvr", "INVALID_TARGET_PATH", "error", raw.clone(), None, None,
                format!("Rejected unsafe or invalid `--target-file` path `{}`.", raw),
                "Pass valid repository-relative source file paths.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, false, None,
                std::mem::take(findings), Vec::new(), None, effective_trust,
            )));
        }
    }

    let mut audited_files_set: BTreeSet<String> = BTreeSet::new();
    for tf in &resolved_tests { audited_files_set.insert(tf.clone()); }
    for tgt in &resolved_targets { audited_files_set.insert(tgt.clone()); }

    let mut emitted_untrusted_protocol = false;
    if !trust_audit.blocked_protocol_extensions.is_empty() {
        let matched_blocked_protocol = resolved_tests.iter().chain(resolved_targets.iter()).any(|p| {
            Path::new(p).extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                let dot = format!(".{}", ext.to_ascii_lowercase());
                trust_audit.blocked_protocol_extensions.iter().any(|b| b.eq_ignore_ascii_case(&dot))
            })
        });
        if matched_blocked_protocol {
            emitted_untrusted_protocol = true;
            push_rlvr_finding(
                findings, "security", "UNTRUSTED_CUSTOM_RUNNER_BLOCKED", "error", "rebut.toml", Some(1), None,
                format!("Untrusted `[runners.protocol]` configuration stripped (fail-closed) for keys {:?} matching audited files.", trust_audit.blocked_protocol_keys),
                "Pass `--trust-repo-config` ONLY on trusted repositories with unmodified `rebut.toml` and adapter scripts.",
            );
        }
    }

    Ok(ResolvedRlvrPaths { resolved_tests, resolved_targets, audited_files_set, emitted_untrusted_protocol })
}

/// Check 2: Test Suite Structural Integrity (`AuditStrictness::StrictOrRlvr`).
pub(super) fn run_check2_test_integrity(
    repo_path: &Path,
    resolved_tests: &[String],
    findings: &mut Vec<PrGateFinding>,
) -> bool {
    let mut test_integrity_ok = true;
    for tf in resolved_tests {
        let abs = repo_path.join(tf);
        let Some(content) = read_bounded_source_file(&abs) else {
            test_integrity_ok = false;
            push_rlvr_finding(
                findings, "test_integrity", "RLVR_TEST_UNREADABLE", "error", tf.clone(), None, None,
                format!("Test file `{}` could not be read.", tf),
                "Verify `--test` path exists and is readable UTF-8 text.",
            );
            continue;
        };
        let issues = audit_test_file_hygiene_with_strictness(tf, &content, Some(repo_path), AuditStrictness::StrictOrRlvr);
        for iss in issues {
            let promoted_err = iss.severity == "error" || iss.code == "TEST_UNCONDITIONAL_SKIP";
            let sev = if promoted_err { "error" } else { "warning" };
            if promoted_err { test_integrity_ok = false; }
            let (ln, sym) = parse_issue_target_symbol_line(&iss.target);
            push_rlvr_finding(
                findings, "test_integrity", &iss.code, sev, tf.clone(), ln, sym, iss.message,
                iss.suggested_fix
                    .unwrap_or_else(|| "Fix structural test integrity violation.".to_string()),
            );
        }
    }
    test_integrity_ok
}
