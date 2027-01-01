//! Ed25519 DSSE `in-toto` v1 signing for PR Gate verification (with `waivers_applied[]` &
//! `rebut:waivers` SHA-256 subject) and RLVR certification (`<= 4/6` fan-out).

use super::keys::{
    git_head_commit_sha, is_git_worktree_dirty, is_hex_commit_sha, keyid_for_verifying_key,
};
use super::types::{
    DSSE_PAYLOAD_TYPE, DsseEnvelope, DsseSignature, IN_TOTO_STATEMENT_TYPE, InTotoStatement,
    InTotoSubject, PrGateOptions, PrGateReport, PrGateSigningMeta, REBUT_RLVR_PREDICATE_TYPE,
    REBUT_VERIFICATION_PREDICATE_TYPE, RlvrCertReport, RlvrPredicate, VerificationPredicate,
    dsse_pae,
};
use crate::analyzers::git_diff::git_show_bytes_at_ref;
use crate::foundation::text::{normalize_rel_path, now_utc_iso8601, sha256_hex};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

fn sign_statement<P: Serialize>(
    statement: &InTotoStatement<P>,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, String> {
    let raw_payload = serde_json::to_vec(statement)
        .map_err(|e| format!("Failed to serialize in-toto statement: {}", e))?;
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &raw_payload);
    let sig: Signature = signing_key.sign(&pae);
    let vk = signing_key.verifying_key();
    Ok(DsseEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE.to_string(),
        payload: BASE64_STD.encode(&raw_payload),
        signatures: vec![DsseSignature {
            keyid: keyid_for_verifying_key(&vk),
            sig: BASE64_STD.encode(sig.to_bytes()),
        }],
    })
}

fn read_raw_file_or_ref(
    repo_path: &Path,
    head_ref: Option<&str>,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let norm = normalize_rel_path(rel_path);
    match head_ref {
        Some(r) if !r.is_empty() && r != "WORKTREE" => git_show_bytes_at_ref(repo_path, r, &norm),
        _ => fs::read(repo_path.join(&norm)).ok(),
    }
}

fn append_domain_file_digest(buf: &mut Vec<u8>, bytes_opt: Option<&[u8]>) {
    match bytes_opt {
        Some(b) => {
            buf.extend_from_slice(b"present\0");
            buf.extend_from_slice(sha256_hex(b).as_bytes());
            buf.push(0);
        }
        None => {
            buf.extend_from_slice(b"absent\0\0");
        }
    }
}

fn make_subject(name: &str, alg: &str, value: String) -> InTotoSubject {
    let mut digest = BTreeMap::new();
    digest.insert(alg.to_string(), value);
    InTotoSubject {
        name: name.to_string(),
        digest,
    }
}

/// Signs a `PrGateReport` (`exit_code` 0 or 1) using exact `PrGateSigningMeta` captured inside
/// `run_pr_gate_with_meta`. Embeds `waivers_applied[]` and binds `rebut:waivers` SHA-256 subject
/// over exact raw waiver bytes whenever waivers were applied.
pub fn sign_pr_gate_report_with_meta(
    report: &PrGateReport,
    opts: &PrGateOptions,
    meta: &PrGateSigningMeta,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, String> {
    let repo_root = meta.repo_root.as_path();
    let report_bytes = serde_json::to_vec(report)
        .map_err(|e| format!("Failed to serialize PrGateReport: {}", e))?;
    let report_sha256 = sha256_hex(&report_bytes);

    let mut subjects: Vec<InTotoSubject> = Vec::new();
    let diff_head_sha = report
        .diff
        .as_ref()
        .map(|d| d.head.trim())
        .filter(|h| !h.is_empty() && *h != "WORKTREE" && is_hex_commit_sha(h))
        .map(ToString::to_string);
    let checked_out_head = git_head_commit_sha(repo_root, false);
    if let Some(h) = diff_head_sha.as_ref().or(checked_out_head.as_ref()) {
        subjects.push(make_subject("git:head", "gitCommit", h.clone()));
    }
    if let Some(ref d) = report.diff
        && is_hex_commit_sha(&d.merge_base)
    {
        subjects.push(make_subject("git:base", "gitCommit", d.merge_base.clone()));
    }

    let head_ref_opt = if meta.effective_worktree_mode {
        None
    } else {
        report.diff.as_ref().map(|d| d.head.as_str())
    };

    let mut diff_entries_sorted: BTreeSet<(String, String)> = BTreeSet::new();
    for (st, p) in &meta.diff_entries {
        diff_entries_sorted.insert((st.clone(), normalize_rel_path(p)));
    }
    if diff_entries_sorted.is_empty()
        && let Some(ref d) = report.diff
    {
        for p in &d.changed_code_files {
            diff_entries_sorted.insert(("M".to_string(), normalize_rel_path(p)));
        }
        for p in &d.changed_test_files {
            diff_entries_sorted.insert(("M".to_string(), normalize_rel_path(p)));
        }
    }
    let mut diff_tree_buf: Vec<u8> = Vec::new();
    for (st, p) in &diff_entries_sorted {
        diff_tree_buf.extend_from_slice(st.as_bytes());
        diff_tree_buf.push(0);
        diff_tree_buf.extend_from_slice(p.as_bytes());
        diff_tree_buf.push(0);
        let bytes = if st == "D" {
            None
        } else {
            read_raw_file_or_ref(repo_root, head_ref_opt, p)
        };
        append_domain_file_digest(&mut diff_tree_buf, bytes.as_deref());
    }
    subjects.push(make_subject(
        "rebut:diff_tree",
        "sha256",
        sha256_hex(&diff_tree_buf),
    ));

    let mut test_paths: BTreeSet<String> = BTreeSet::new();
    for t in &report.executed_test_files {
        test_paths.insert(normalize_rel_path(t));
    }
    if let Some(ref d) = report.diff {
        for t in &d.changed_test_files {
            test_paths.insert(normalize_rel_path(t));
        }
    }
    let mut tests_buf: Vec<u8> = Vec::new();
    for t in &test_paths {
        tests_buf.extend_from_slice(t.as_bytes());
        tests_buf.push(0);
        let bytes = read_raw_file_or_ref(repo_root, head_ref_opt, t);
        append_domain_file_digest(&mut tests_buf, bytes.as_deref());
    }
    subjects.push(make_subject(
        "rebut:tests",
        "sha256",
        sha256_hex(&tests_buf),
    ));

    let mut cfg_buf: Vec<u8> = Vec::new();
    append_domain_file_digest(&mut cfg_buf, meta.effective_config_bytes.as_deref());
    subjects.push(make_subject("rebut:config", "sha256", sha256_hex(&cfg_buf)));

    if !report.waivers_applied.is_empty() {
        let Some(wb) = meta.waiver_file_bytes.as_deref() else {
            return Err(
                "Cannot sign verification receipt with applied waivers without raw waiver file bytes (fail-closed)."
                    .to_string(),
            );
        };
        subjects.push(make_subject("rebut:waivers", "sha256", sha256_hex(wb)));
    }

    subjects.push(make_subject(
        "rebut:report",
        "sha256",
        report_sha256.clone(),
    ));

    let mut worktree_dirty = is_git_worktree_dirty(repo_root, false);
    if !meta.effective_worktree_mode
        && let (Some(dh), Some(ch)) = (diff_head_sha.as_deref(), checked_out_head.as_deref())
        && !dh.eq_ignore_ascii_case(ch)
    {
        worktree_dirty = true;
    }

    let clean_mutate_paths: Vec<String> = opts
        .mutate_paths
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let fast_only = clean_mutate_paths.is_empty();
    let impact_tests_passed = report
        .impact_test_results
        .iter()
        .filter(|r| r.passed)
        .count();
    let impact_tests_failed = report
        .impact_test_results
        .iter()
        .filter(|r| !r.passed)
        .count();
    let witness_count = report
        .findings
        .iter()
        .filter(|f| f.witness.is_some())
        .count();

    let predicate = VerificationPredicate {
        tool_name: "rebut".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp_utc: now_utc_iso8601(),
        verdict: report.verdict.clone(),
        exit_code: report.exit_code,
        mode: meta.effective_mode.clone(),
        worktree_dirty,
        fast_only,
        strict_mutation: !fast_only
            && (opts.strict_mutation || meta.effective_mode == "strict"),
        mutate_paths: clean_mutate_paths,
        trust_repo_config: meta.effective_trust_repo_config,
        summary: report.summary.clone(),
        impact_tests_passed,
        impact_tests_failed,
        witness_count,
        report_sha256,
        waivers_applied: report.waivers_applied.clone(),
    };

    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE.to_string(),
        subject: subjects,
        predicate_type: REBUT_VERIFICATION_PREDICATE_TYPE.to_string(),
        predicate,
    };
    sign_statement(&stmt, signing_key)
}

/// Backward-compatible wrapper for direct library callers (sets `waiver_file_bytes: None`,
/// failing closed if `report.waivers_applied` is non-empty).
pub fn sign_pr_gate_report(
    repo_path: &Path,
    report: &PrGateReport,
    opts: &PrGateOptions,
    effective_mode: &str,
    effective_trust_repo_config: bool,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, String> {
    let meta = PrGateSigningMeta {
        repo_root: repo_path.to_path_buf(),
        effective_mode: effective_mode.to_string(),
        effective_trust_repo_config,
        effective_config_bytes: fs::read(repo_path.join("rebut.toml")).ok(),
        waiver_file_bytes: None,
        diff_entries: Vec::new(),
        effective_worktree_mode: opts.worktree_mode,
    };
    sign_pr_gate_report_with_meta(report, opts, &meta, signing_key)
}

/// Signs an `RlvrCertReport` (`exit_code` 0 or 1) into a DSSE `in-toto` v1 envelope.
pub fn sign_rlvr_report(
    repo_path: &Path,
    report: &RlvrCertReport,
    audited_files: &[String],
    gold_patch_bytes: Option<&[u8]>,
    effective_trust_repo_config: bool,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, String> {
    let report_bytes = serde_json::to_vec(report)
        .map_err(|e| format!("Failed to serialize RlvrCertReport: {}", e))?;
    let report_sha256 = sha256_hex(&report_bytes);

    let mut subjects: Vec<InTotoSubject> = Vec::new();
    if report.git_present
        && report.git_hygiene_ok
        && let Some(h) = git_head_commit_sha(repo_path, true)
    {
        subjects.push(make_subject("git:head", "gitCommit", h));
    }
    let sorted_files: BTreeSet<String> = audited_files
        .iter()
        .map(|f| normalize_rel_path(f))
        .collect();
    let mut ws_buf: Vec<u8> = Vec::new();
    for f in &sorted_files {
        ws_buf.extend_from_slice(f.as_bytes());
        ws_buf.push(0);
        let bytes = fs::read(repo_path.join(f)).ok();
        append_domain_file_digest(&mut ws_buf, bytes.as_deref());
    }
    subjects.push(make_subject(
        "rlvr:workspace",
        "sha256",
        sha256_hex(&ws_buf),
    ));
    if let Some(gp_bytes) = gold_patch_bytes {
        subjects.push(make_subject(
            "rlvr:gold_patch",
            "sha256",
            sha256_hex(gp_bytes),
        ));
    }
    subjects.push(make_subject(
        "rlvr:report",
        "sha256",
        report_sha256.clone(),
    ));

    let worktree_dirty = if report.git_present && report.git_hygiene_ok {
        is_git_worktree_dirty(repo_path, true)
    } else {
        true
    };

    let predicate = RlvrPredicate {
        tool_name: "rebut".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp_utc: now_utc_iso8601(),
        certified: report.certified,
        verdict: report.verdict.clone(),
        exit_code: report.exit_code,
        git_present: report.git_present,
        worktree_dirty,
        git_hygiene_ok: report.git_hygiene_ok,
        test_integrity_ok: report.test_integrity_ok,
        stub_probe_passed: report.stub_probe_passed,
        base_f2p_ok: report.base_f2p_ok,
        gold_patch_baseline_ok: report.gold_patch_baseline_ok,
        min_mutation_kill: report.min_mutation_kill,
        mutation_kill_rate: report.mutation_kill_rate,
        mutants_killed: report.mutants_killed,
        mutants_total: report.mutants_total,
        mutants_survived: report.mutants_survived,
        trust_repo_config: effective_trust_repo_config,
        report_sha256,
    };

    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE.to_string(),
        subject: subjects,
        predicate_type: REBUT_RLVR_PREDICATE_TYPE.to_string(),
        predicate,
    };
    sign_statement(&stmt, signing_key)
}
