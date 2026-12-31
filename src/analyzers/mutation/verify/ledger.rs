//! Proof-seal ledger persistence (`SessionState`, `test_integrity` binding, and audit events)
//! for `verify_proof_with_verify_options` (`<= 6/6` fan-out).

use crate::analyzers::mutation::sandbox::RepoMutationLockGuard;
use crate::analyzers::test_integrity::record_verified_test_binding_with_status;
use crate::foundation::audit::record_audit_event;
use crate::foundation::config::SessionState;
use crate::foundation::text::{normalize_rel_path, normalized_ast_sha256};
use crate::foundation::types::{FunctionSpan, MutationGateResult};
use serde_json::json;
use std::path::Path;

pub(crate) fn record_none_grade_audit(
    repo_path: &Path,
    resolved_source: &str,
    source_file: Option<&str>,
    target_id: &str,
    test_target: &str,
    none_msg: &str,
) {
    record_audit_event(
        repo_path,
        "MUTATION_PROOF_RECORDED",
        if resolved_source.is_empty() {
            source_file
        } else {
            Some(resolved_source)
        },
        Some(target_id),
        none_msg,
        Some(json!({
            "proof_grade": "NONE",
            "mutants_killed": 0,
            "mutants_total": 0,
            "mutation_score": serde_json::Value::Null,
            "test_target": test_target,
        })),
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_proof_ledger_and_audit(
    repo_path: &Path,
    target_id: &str,
    resolved_source: &str,
    safe_test_rel: &str,
    test_target: &str,
    lang: &str,
    short_sym: &str,
    is_file_target: bool,
    matched: Option<&FunctionSpan>,
    src_content: &str,
    test_content: &str,
    proof_grade: &str,
    proof_status: &str,
    qualifies: bool,
    hunk_safe_skip: bool,
    no_mutants_gate_status: Option<&str>,
    mutation_res: Option<&MutationGateResult>,
    msg: &str,
) {
    let norm_src = normalize_rel_path(resolved_source);
    if proof_status == "pass" {
        let _ledger_lock = RepoMutationLockGuard::acquire(repo_path);
        let fn_src_slice = matched
            .map(|f| f.source.as_str())
            .unwrap_or(src_content);
        let norm_ast_sha = normalized_ast_sha256(fn_src_slice, lang);

        if qualifies {
            let sealed_grade_tag = if hunk_safe_skip {
                "HUNK_NO_MUTANTS"
            } else {
                proof_grade
            };
            let sealed_grade_val = format!("{}:{}", sealed_grade_tag, norm_ast_sha);

            let mut state = SessionState::load(repo_path);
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
            let _ = state.save(repo_path);
        }

        let (mutants_killed, mutants_total, mutation_score) = mutation_res
            .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
            .unwrap_or((0, 0, None));
        let canonical_sym = matched.map(|m| m.name.as_str()).unwrap_or(short_sym);
        let _ = record_verified_test_binding_with_status(
            repo_path,
            target_id,
            &norm_src,
            canonical_sym,
            safe_test_rel,
            fn_src_slice,
            test_content,
            proof_grade,
            mutants_killed,
            mutants_total,
            mutation_score,
            no_mutants_gate_status,
        );
    }

    let (audit_killed, audit_total, audit_score) = mutation_res
        .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
        .unwrap_or((0, 0, None));
    record_audit_event(
        repo_path,
        "MUTATION_PROOF_RECORDED",
        Some(&norm_src),
        Some(target_id),
        msg.lines().next().unwrap_or(proof_grade),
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
