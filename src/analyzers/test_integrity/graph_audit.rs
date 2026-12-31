use super::diff::{
    audit_test_diff_regression_with_strictness, binding_has_test_drift,
    check_verified_binding_test_drift, extract_cases_with_repo_for_audit,
};
use super::extract_verified::{
    detect_lang_for_file, extract_verified_test_functions,
    extract_verified_test_functions_for_symbol, test_content_has_assertions_in_graph,
};
use crate::analyzers::test_graph::{load_test_graph_store, upsert_verified_test_binding};
use crate::foundation::fs_util::read_bounded_source_file;
use crate::foundation::text::{
    normalize_line_endings, normalize_rel_path, normalized_ast_sha256, sha256_hex,
};
use crate::foundation::types::{
    AuditStrictness, DoctorIssue, TestProofBinding, is_proof_qualifying,
};
use std::collections::HashSet;
use std::path::Path;

/// Records or updates a verified test binding in `docs/specs/test_graph.json` ONLY after passing verification.
#[allow(clippy::too_many_arguments)]
pub fn record_verified_test_binding(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    short_sym: &str,
    test_file: &str,
    fn_source: &str,
    test_content: &str,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: Option<f64>,
) -> Result<(), String> {
    let default_gate_status = if proof_grade == "NO_MUTANTS" {
        Some("verified_no_mutants")
    } else {
        None
    };
    record_verified_test_binding_with_status(
        repo_path,
        target_id,
        source_file,
        short_sym,
        test_file,
        fn_source,
        test_content,
        proof_grade,
        mutants_killed,
        mutants_total,
        mutation_score,
        default_gate_status,
    )
}

/// Records or updates a verified test binding with an explicit `mutation_gate_status`.
#[allow(clippy::too_many_arguments)]
pub fn record_verified_test_binding_with_status(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    short_sym: &str,
    test_file: &str,
    fn_source: &str,
    test_content: &str,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: Option<f64>,
    mutation_gate_status: Option<&str>,
) -> Result<(), String> {
    if !matches!(proof_grade, "TITANIUM" | "SILVER" | "NO_MUTANTS") {
        return Ok(());
    }
    if proof_grade == "NO_MUTANTS" && mutation_gate_status != Some("verified_no_mutants") {
        return Ok(());
    }
    let norm_src = normalize_rel_path(source_file);
    let norm_test = normalize_rel_path(test_file);
    if norm_src.is_empty() || norm_test.is_empty() {
        return Ok(());
    }

    let is_file_target = target_id.trim().starts_with("FILE:");
    let sym_clean = short_sym
        .trim()
        .strip_prefix("FUNC:")
        .unwrap_or(short_sym.trim());
    let symbol_id = if is_file_target || sym_clean.is_empty() {
        format!("FILE:{}", norm_src)
    } else {
        format!("FUNC:{}", sym_clean)
    };
    let canonical_target_id = format!("{}::{}", norm_src, symbol_id);

    let norm_test_content = normalize_line_endings(test_content);
    let verified_fns = if !is_file_target && !sym_clean.is_empty() {
        extract_verified_test_functions_for_symbol(&norm_test_content, &norm_test, Some(&symbol_id))
    } else {
        extract_verified_test_functions(&norm_test_content, &norm_test)
    };
    let lang = detect_lang_for_file(&norm_src, fn_source);
    let ast_sha256 = normalized_ast_sha256(fn_source, lang);
    let test_file_sha256 = sha256_hex(norm_test_content.as_bytes());

    upsert_verified_test_binding(
        repo_path,
        canonical_target_id,
        norm_src,
        symbol_id,
        norm_test,
        verified_fns,
        proof_grade,
        mutants_killed,
        mutants_total,
        mutation_score,
        ast_sha256,
        test_file_sha256,
        mutation_gate_status,
    )
}

/// Checks whether a certified `TestProofBinding` currently qualifies for the Stop hook gate.
pub fn is_binding_qualifying_for_stop(
    repo_path: &Path,
    tb: &TestProofBinding,
    ast_hash: &str,
    risk_tier: &str,
) -> bool {
    if tb.ast_sha256 != ast_hash {
        return false;
    }
    let tf = normalize_rel_path(&tb.test_file);
    let disk_test_content = if !tf.is_empty() {
        read_bounded_source_file(&repo_path.join(&tf))
    } else {
        None
    };
    if !tb.verified_test_functions.is_empty() {
        let Some(ref tc) = disk_test_content else {
            return false;
        };
        if binding_has_test_drift(tb, tc) {
            return false;
        }
    }
    let has_real_assertions = if !tb.verified_test_functions.is_empty() {
        tb.verified_test_functions.iter().any(|f| f.has_assertions)
    } else {
        !tf.is_empty()
            && disk_test_content
                .as_deref()
                .is_some_and(|tc| test_content_has_assertions_in_graph(tc, &tf))
    };
    let entry_trap_passed = tb.mutation_gate_status.as_deref() == Some("verified_no_mutants");
    is_proof_qualifying(
        &tb.proof_grade,
        tb.mutation_score,
        risk_tier,
        has_real_assertions,
        entry_trap_passed,
    )
}

/// Checks whether a proposed edit to a registered test file drops/hollows certified tests
/// (defaults to `VerifyDefault` strictness).
pub fn audit_test_file_regression(
    repo_path: &Path,
    rel_test_file: &str,
    proposed_content: &str,
) -> Vec<DoctorIssue> {
    audit_test_file_regression_with_strictness(
        repo_path,
        rel_test_file,
        proposed_content,
        AuditStrictness::VerifyDefault,
    )
}

/// Strictness-aware regression check on a registered test file.
pub fn audit_test_file_regression_with_strictness(
    repo_path: &Path,
    rel_test_file: &str,
    proposed_content: &str,
    strictness: AuditStrictness,
) -> Vec<DoctorIssue> {
    let norm_test = normalize_rel_path(rel_test_file);
    if norm_test.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let matching: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| normalize_rel_path(&b.test_file) == norm_test)
        .collect();
    if matching.is_empty() {
        return Vec::new();
    }

    let old_raw_opt = read_bounded_source_file(&repo_path.join(&norm_test));
    let proposed_cases =
        extract_cases_with_repo_for_audit(proposed_content, &norm_test, Some(repo_path));
    let proposed_fns = extract_verified_test_functions(proposed_content, &norm_test);
    let mut issues = Vec::new();
    let mut seen_keys = HashSet::new();

    for b in &matching {
        for vf in &b.verified_test_functions {
            let matching_new = proposed_fns.iter().find(|pf| pf.name == vf.name);
            let matching_case = proposed_cases.iter().find(|pc| pc.name == vf.name);
            let problem = match matching_new {
                None => Some((
                    "REGRESSION_TEST_DROPPED",
                    format!(
                        "Certified test function `{}` protecting `{}` was removed from `{}`.",
                        vf.name, b.target_id, norm_test
                    ),
                )),
                Some(pf) if vf.has_assertions && !pf.has_assertions => Some((
                    "REGRESSION_TEST_DROPPED",
                    format!(
                        "Certified test function `{}` protecting `{}` in `{}` had all real assertions removed.",
                        vf.name, b.target_id, norm_test
                    ),
                )),
                Some(_) if matching_case.is_some_and(|pc| pc.is_unconditionally_skipped) => {
                    let markers = matching_case
                        .map(|pc| pc.skip_markers.join(", "))
                        .unwrap_or_default();
                    Some((
                        "TEST_DISABLED_OR_SKIPPED",
                        format!(
                            "Certified test function `{}` protecting `{}` in `{}` was skipped/disabled ({}).",
                            vf.name, b.target_id, norm_test, markers
                        ),
                    ))
                }
                _ => None,
            };
            if let Some((code, msg)) = problem {
                let key = format!("{}::{}::{}", code, b.target_id, vf.name);
                if seen_keys.insert(key) {
                    issues.push(DoctorIssue {
                        code: code.to_string(),
                        severity: "error".to_string(),
                        target: format!("{}::{}", norm_test, vf.name),
                        message: msg,
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore `{}` in `{}` or unbind the target explicitly via `rebut test unbind`.",
                            vf.name, norm_test
                        )),
                    });
                }
            }
        }
    }

    let diff_issues = audit_test_diff_regression_with_strictness(
        &norm_test,
        old_raw_opt.as_deref(),
        Some(proposed_content),
        false,
        None,
        &[],
        Some(repo_path),
        strictness,
    );
    for di in diff_issues {
        if di.severity != "error" {
            continue;
        }
        if matches!(
            di.code.as_str(),
            "TEST_TAUTOLOGY_ASSERTION"
                | "TEST_DEAD_ASSERTION"
                | "TEST_SWALLOWED_ASSERTION"
                | "TEST_ONLY_FOCUS_LOCK"
                | "TEST_ATTRIBUTE_REMOVED"
                | "TEST_DISABLED_OR_SKIPPED"
                | "TEST_UNCONDITIONAL_SKIP"
                | "TEST_ZERO_ASSERTIONS"
                | "TEST_ASSERTIONS_REMOVED"
                | "TEST_DUPLICATE_DEFINITION"
        ) {
            let key = format!("{}::{}", di.code, di.target);
            if seen_keys.insert(key) {
                issues.push(di);
            }
        }
    }

    issues
}

/// Audits all active bindings in `docs/specs/test_graph.json` against the current files on disk.
pub fn audit_all_registered_tests_on_disk(repo_path: &Path) -> Vec<DoctorIssue> {
    audit_all_registered_tests_on_disk_with_policy(repo_path, |_| AuditStrictness::VerifyDefault)
}

/// Audits all active bindings in `docs/specs/test_graph.json` using a caller-supplied per-binding
/// `AuditStrictness` resolver (enables `high_risk_paths` / `mode = "strict"` escalation without
/// widening Tier-1B fan-out).
pub fn audit_all_registered_tests_on_disk_with_policy<F>(
    repo_path: &Path,
    strictness_for_binding: F,
) -> Vec<DoctorIssue>
where
    F: Fn(&TestProofBinding) -> AuditStrictness,
{
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return Vec::new();
    }
    let mut file_strictness: std::collections::HashMap<String, AuditStrictness> =
        std::collections::HashMap::new();
    for tb in &store.bindings {
        let s = strictness_for_binding(tb);
        let entry = file_strictness
            .entry(tb.test_file.clone())
            .or_insert(AuditStrictness::VerifyDefault);
        if s == AuditStrictness::StrictOrRlvr {
            *entry = AuditStrictness::StrictOrRlvr;
        }
    }
    let mut issues = Vec::new();
    let mut seen_files_or_missing = HashSet::new();
    for tb in &store.bindings {
        let abs_t = repo_path.join(&tb.test_file);
        if !abs_t.is_file() {
            if seen_files_or_missing.insert(format!("missing:{}", tb.target_id)) {
                issues.push(DoctorIssue {
                    code: "REGRESSION_TEST_DROPPED".to_string(),
                    severity: "error".to_string(),
                    target: tb.test_file.clone(),
                    message: format!(
                        "Certified test file `{}` protecting `{}` was deleted.",
                        tb.test_file, tb.target_id
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Restore `{}` or unbind the target via `rebut test unbind --target \"{}\" --test \"{}\"`.",
                        tb.test_file, tb.target_id, tb.test_file
                    )),
                });
            }
            continue;
        }
        if seen_files_or_missing.insert(tb.test_file.clone())
            && let Some(content) = read_bounded_source_file(&abs_t)
        {
            let eff = file_strictness
                .get(&tb.test_file)
                .copied()
                .unwrap_or(AuditStrictness::VerifyDefault);
            issues.extend(audit_test_file_regression_with_strictness(
                repo_path,
                &tb.test_file,
                &content,
                eff,
            ));
        }
        if let Some(content) = read_bounded_source_file(&abs_t) {
            for drift_issue in check_verified_binding_test_drift(tb, &content) {
                let dkey = format!("drift::{}::{}", tb.target_id, drift_issue.target);
                if seen_files_or_missing.insert(dkey) {
                    issues.push(drift_issue);
                }
            }
        }
    }
    issues
}
