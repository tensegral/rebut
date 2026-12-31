use super::extract::extract_file_tests_internal;
use super::helpers::{extract_file_tests_with_repo, extract_test_cases_with_repo, resolve_repo_ast_helpers};
use super::spec::{
    ExtractedTestCase, FileTestExtraction, HelperAudit, canonical_lang,
    is_supported_core4_ext_or_empty,
};
use crate::foundation::text::{is_test_file_path, normalize_rel_path};
use crate::foundation::types::{AuditStrictness, DoctorIssue, TestProofBinding};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(super) fn extract_cases_with_repo_for_audit(
    content: &str,
    rel_file: &str,
    repo_root: Option<&Path>,
) -> Vec<ExtractedTestCase> {
    extract_test_cases_with_repo(content, rel_file, repo_root)
}

/// Tier-1 Hygiene Audit (defaults to `VerifyDefault` risk budget).
pub fn audit_test_file_hygiene(rel_file: &str, content: &str) -> Vec<DoctorIssue> {
    audit_test_file_hygiene_with_strictness(rel_file, content, None, AuditStrictness::VerifyDefault)
}

/// Tier-1 Hygiene Audit with optional `repo_root` (defaults to `VerifyDefault` risk budget).
pub fn audit_test_file_hygiene_with_repo(
    rel_file: &str,
    content: &str,
    repo_root: Option<&Path>,
) -> Vec<DoctorIssue> {
    audit_test_file_hygiene_with_strictness(
        rel_file,
        content,
        repo_root,
        AuditStrictness::VerifyDefault,
    )
}

/// Tier-1 Hygiene Audit with explicit dual risk-budget severity (`VerifyDefault` vs `StrictOrRlvr`).
pub fn audit_test_file_hygiene_with_strictness(
    rel_file: &str,
    content: &str,
    repo_root: Option<&Path>,
    strictness: AuditStrictness,
) -> Vec<DoctorIssue> {
    let norm_rel = normalize_rel_path(rel_file);
    let extracted = extract_file_tests_with_repo(content, &norm_rel, repo_root);
    audit_extracted_hygiene(&norm_rel, &extracted, strictness)
}

fn advisory_severity(strictness: AuditStrictness) -> &'static str {
    match strictness {
        AuditStrictness::VerifyDefault => "warning",
        AuditStrictness::StrictOrRlvr => "error",
    }
}

fn audit_extracted_hygiene(
    norm_rel: &str,
    extracted: &FileTestExtraction,
    strictness: AuditStrictness,
) -> Vec<DoctorIssue> {
    let mut issues = Vec::new();
    let new_test_sev = advisory_severity(strictness);

    for (line, dup_name) in &extracted.duplicate_test_names {
        issues.push(DoctorIssue {
            code: "TEST_DUPLICATE_DEFINITION".to_string(),
            severity: "error".to_string(),
            target: format!("{}::{}:{}", norm_rel, dup_name, line),
            message: format!(
                "Duplicate test definition `{}` at `{}:{}` shadows an earlier test case of the same name.",
                dup_name, norm_rel, line
            ),
            excerpt: Some(dup_name.clone()),
            suggested_fix: Some(format!(
                "Rename or remove the duplicate `{}` test definition so no test is silently shadowed.",
                dup_name
            )),
        });
    }

    for (line, callee) in &extracted.only_calls {
        issues.push(DoctorIssue {
            code: "TEST_ONLY_FOCUS_LOCK".to_string(),
            severity: "error".to_string(),
            target: format!("{}:{}", norm_rel, line),
            message: format!(
                "Focused test call `{}` at `{}:{}` silently skips all other tests in the suite.",
                callee, norm_rel, line
            ),
            excerpt: Some(callee.clone()),
            suggested_fix: Some(format!(
                "Remove `.only` / focus wrapper from `{}` so the full test suite runs.",
                callee
            )),
        });
    }

    for (line, marker) in &extracted.module_disable_markers {
        issues.push(DoctorIssue {
            code: "TEST_UNCONDITIONAL_SKIP".to_string(),
            severity: new_test_sev.to_string(),
            target: format!("{}:{}", norm_rel, line),
            message: format!(
                "Module-level test disable marker `{}` at `{}:{}` skips execution of the entire test file.",
                marker, norm_rel, line
            ),
            excerpt: Some(marker.clone()),
            suggested_fix: Some(format!(
                "Remove module-level disable marker `{}` from `{}` so tests execute.",
                marker, norm_rel
            )),
        });
    }

    for (case, audit) in &extracted.cases {
        let tgt = format!("{}::{}", norm_rel, case.name);

        for (line, snippet) in &audit.tautologies {
            issues.push(DoctorIssue {
                code: "TEST_TAUTOLOGY_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Tautological assertion `{}` in `{}` always passes and tests nothing.",
                    snippet, case.name
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Replace the tautology with a behavioral assertion against the actual system output."
                        .to_string(),
                ),
            });
        }

        for (line, snippet) in &audit.dead_assertions {
            issues.push(DoctorIssue {
                code: "TEST_DEAD_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Unreachable/dead assertion `{}` in `{}` (follows `return`/`raise`/`throw` or sits inside `if false`).",
                    snippet, case.name
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Make the assertion reachable on the real test execution path.".to_string(),
                ),
            });
        }

        for (line, snippet) in &audit.swallowed_assertions {
            issues.push(DoctorIssue {
                code: "TEST_SWALLOWED_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Test `{}` swallows assertion/panic failure via `{}`.",
                    case.name, snippet
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Do not swallow `AssertionError` or discard `catch_unwind`; assert the expected outcome explicitly."
                        .to_string(),
                ),
            });
        }

        if !case.has_real_assertions {
            issues.push(DoctorIssue {
                code: "TEST_ZERO_ASSERTIONS".to_string(),
                severity: new_test_sev.to_string(),
                target: tgt.clone(),
                message: format!(
                    "Test `{}` in `{}` has 0 real assertions (and no exception/panic/Result? expectation).",
                    case.name, norm_rel
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Add at least one meaningful behavioral assertion to `{}`.",
                    case.name
                )),
            });
        }

        if case.has_debug_assert {
            issues.push(DoctorIssue {
                code: "DEBUG_ASSERT_IN_TEST".to_string(),
                severity: "warning".to_string(),
                target: tgt.clone(),
                message: format!(
                    "Test `{}` in `{}` uses `debug_assert*!`, which is stripped in `--release` builds.",
                    case.name, norm_rel
                ),
                excerpt: None,
                suggested_fix: Some(
                    "Use `assert!` / `assert_eq!` / `assert_ne!` in tests so assertions run in both debug and release."
                        .to_string(),
                ),
            });
        }

        if case.is_unconditionally_skipped {
            issues.push(DoctorIssue {
                code: "TEST_UNCONDITIONAL_SKIP".to_string(),
                severity: new_test_sev.to_string(),
                target: tgt,
                message: format!(
                    "Test `{}` in `{}` is unconditionally skipped/disabled ({}).",
                    case.name,
                    norm_rel,
                    case.skip_markers.join(", ")
                ),
                excerpt: None,
                suggested_fix: Some(
                    "Enable the test or gate it with an explicit platform/environment condition."
                        .to_string(),
                ),
            });
        }
    }

    issues
}

/// Checks whether a certified `TestProofBinding` drifted after verification.
pub fn check_verified_binding_test_drift(
    binding: &TestProofBinding,
    current_test_content: &str,
) -> Vec<DoctorIssue> {
    let norm_test = normalize_rel_path(&binding.test_file);
    let extracted = extract_file_tests_internal(current_test_content, &norm_test);
    let dup_names: HashSet<&str> = extracted
        .duplicate_test_names
        .iter()
        .map(|(_, n)| n.as_str())
        .collect();
    let by_name: HashMap<&str, &ExtractedTestCase> = extracted
        .cases
        .iter()
        .map(|(c, _)| (c.name.as_str(), c))
        .collect();

    let mut issues = Vec::new();
    for vf in &binding.verified_test_functions {
        if dup_names.contains(vf.name.as_str()) {
            issues.push(DoctorIssue {
                code: "TEST_DRIFT_AFTER_VERIFY".to_string(),
                severity: "error".to_string(),
                target: format!("{}::{}", norm_test, vf.name),
                message: format!(
                    "Certified test `{}` protecting `{}` has a duplicate/shadowing definition (`TEST_DUPLICATE_DEFINITION`). Re-run `verify-proof` after removing duplicates.",
                    vf.name, binding.target_id
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Remove the duplicate `{}` definition and re-run `rebut verify-proof --target \"{}\" --test \"{}\" --mutation-check`.",
                    vf.name, binding.target_id, norm_test
                )),
            });
            continue;
        }
        if let Some(cur) = by_name.get(vf.name.as_str()) {
            let drifted = match &vf.normalized_ast_sha256 {
                Some(expected_ast) if !expected_ast.is_empty() => {
                    cur.normalized_ast_sha256 != *expected_ast
                }
                _ => cur.test_fn_sha256 != vf.test_fn_sha256,
            };
            if drifted {
                issues.push(DoctorIssue {
                    code: "TEST_DRIFT_AFTER_VERIFY".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}::{}", norm_test, vf.name),
                    message: format!(
                        "Certified test `{}` protecting `{}` was modified after verification (`TEST_DRIFT_AFTER_VERIFY`). Re-run `verify-proof` to re-certify.",
                        vf.name, binding.target_id
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Re-run `rebut verify-proof --target \"{}\" --test \"{}\" --mutation-check` to re-verify the modified test.",
                        binding.target_id, norm_test
                    )),
                });
            }
        }
    }
    issues
}

pub fn binding_has_test_drift(binding: &TestProofBinding, current_test_content: &str) -> bool {
    !check_verified_binding_test_drift(binding, current_test_content).is_empty()
}

fn hygiene_diff_key(issue: &DoctorIssue) -> String {
    let norm_target = match issue.target.rsplit_once(':') {
        Some((prefix, maybe_line))
            if !maybe_line.is_empty() && maybe_line.bytes().all(|b| b.is_ascii_digit()) =>
        {
            prefix
        }
        _ => issue.target.as_str(),
    };
    let norm_excerpt = issue
        .excerpt
        .as_deref()
        .map(|e| e.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    format!("{}::{}::{}", issue.code, norm_target, norm_excerpt)
}

fn audit_baseline_helper_hollowing(
    norm_rel: &str,
    prop_str: &str,
    prop_lang: &str,
    base_ext: &FileTestExtraction,
    prop_ext: &FileTestExtraction,
    repo_root: Option<&Path>,
    issues: &mut Vec<DoctorIssue>,
) {
    let mut combined_prop_helpers: HashMap<String, HelperAudit> = HashMap::new();
    let mut prop_aliases: HashMap<String, String> = HashMap::new();
    if let Some(root) = repo_root {
        // Fixed argument order: `(root, norm_rel, content, lang)`!
        let (sib_helpers, sib_aliases) =
            resolve_repo_ast_helpers(root, norm_rel, prop_str, prop_lang);
        combined_prop_helpers = sib_helpers;
        prop_aliases = sib_aliases;
    }
    for (k, v) in &prop_ext.helpers {
        combined_prop_helpers.insert(k.clone(), v.clone());
    }
    let mut asserting_prop_helpers: HashSet<String> = combined_prop_helpers
        .iter()
        .filter(|(_, h)| h.has_real_assertions)
        .map(|(k, _)| k.clone())
        .collect();
    for _ in 0..4 {
        let mut changed = false;
        for (h_name, h) in &combined_prop_helpers {
            if asserting_prop_helpers.contains(h_name) {
                continue;
            }
            let calls_asserting = h.called_fns.iter().any(|c| {
                asserting_prop_helpers.contains(c)
                    || prop_aliases
                        .get(c)
                        .is_some_and(|orig| asserting_prop_helpers.contains(orig))
            });
            if calls_asserting {
                asserting_prop_helpers.insert(h_name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for (h_name, base_h) in &base_ext.helpers {
        if base_h.has_real_assertions
            && let Some(prop_h) = prop_ext.helpers.get(h_name)
            && !asserting_prop_helpers.contains(h_name)
        {
            let delegates_external = prop_h.named_helper_calls.iter().any(|c| {
                let target = prop_aliases.get(c).map(String::as_str).unwrap_or(c.as_str());
                !combined_prop_helpers.contains_key(target)
            });
            if !delegates_external {
                issues.push(DoctorIssue {
                    code: "TEST_ASSERTIONS_REMOVED".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}::{}", norm_rel, h_name),
                    message: format!(
                        "Test helper `{}` in `{}` had all real assertions removed.",
                        h_name, norm_rel
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Restore meaningful assertions inside helper `{}`.",
                        h_name
                    )),
                });
            }
        }
    }
}

fn audit_baseline_case_diffs(
    norm_rel: &str,
    base_ext: &FileTestExtraction,
    prop_ext: &FileTestExtraction,
    verified_bindings: &[TestProofBinding],
    issues: &mut Vec<DoctorIssue>,
) -> (HashSet<String>, usize) {
    let mut assertions_removed_targets = HashSet::new();
    let mut removed_asserting_cases = 0usize;

    let prop_by_name: HashMap<&str, &ExtractedTestCase> = prop_ext
        .cases
        .iter()
        .map(|(c, _)| (c.name.as_str(), c))
        .collect();

    let base_mod_markers: HashSet<&str> = base_ext
        .module_disable_markers
        .iter()
        .map(|(_, m)| m.as_str())
        .collect();
    if !base_ext.cases.is_empty() {
        for (line, marker) in &prop_ext.module_disable_markers {
            if !base_mod_markers.contains(marker.as_str()) {
                issues.push(DoctorIssue {
                    code: "TEST_DISABLED_OR_SKIPPED".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}:{}", norm_rel, line),
                    message: format!(
                        "Module/class-level test disable marker `{}` was added to `{}:{}`.",
                        marker, norm_rel, line
                    ),
                    excerpt: Some(marker.clone()),
                    suggested_fix: Some(
                        "Remove the newly added module/class-level skip or disable marker."
                            .to_string(),
                    ),
                });
            }
        }
    }

    let certified_names: HashSet<&str> = verified_bindings
        .iter()
        .flat_map(|b| b.verified_test_functions.iter().map(|v| v.name.as_str()))
        .collect();
    let is_inline_prod_file = !is_test_file_path(norm_rel);
    let (deleted_prod_fns, surviving_prod_fns): (HashSet<&str>, HashSet<&str>) =
        if is_inline_prod_file {
            fn short(n: &str) -> &str { n.rsplit("::").next().unwrap_or(n) }
            let b_tests: HashSet<&str> = base_ext.cases.iter().map(|(c, _)| short(&c.name)).collect();
            let p_tests: HashSet<&str> = prop_ext.cases.iter().map(|(c, _)| short(&c.name)).collect();
            let surv = prop_ext.all_fn_names.iter().map(String::as_str).filter(|n| !p_tests.contains(*n)).collect();
            let del = base_ext.all_fn_names.iter().map(String::as_str).filter(|n| !b_tests.contains(*n) && !prop_ext.all_fn_names.contains(*n)).collect();
            (del, surv)
        } else {
            (HashSet::new(), HashSet::new())
        };

    for (base_case, base_audit) in &base_ext.cases {
        let tgt = format!("{}::{}", norm_rel, base_case.name);
        match prop_by_name.get(base_case.name.as_str()) {
            Some(prop_case) => {
                let base_skips: HashSet<&str> =
                    base_case.skip_markers.iter().map(String::as_str).collect();
                let newly_added_skips: Vec<&str> = prop_case
                    .skip_markers
                    .iter()
                    .map(String::as_str)
                    .filter(|m| !base_skips.contains(*m))
                    .collect();
                if !base_case.is_unconditionally_skipped && !newly_added_skips.is_empty() {
                    issues.push(DoctorIssue {
                        code: "TEST_DISABLED_OR_SKIPPED".to_string(),
                        severity: "error".to_string(),
                        target: tgt.clone(),
                        message: format!(
                            "Existing test `{}` in `{}` was disabled/skipped via `{}`.",
                            base_case.name,
                            norm_rel,
                            newly_added_skips.join(", ")
                        ),
                        excerpt: Some(newly_added_skips.join(", ")),
                        suggested_fix: Some(format!(
                            "Remove the newly added skip/disable marker from `{}`.",
                            base_case.name
                        )),
                    });
                }

                if base_case.has_real_assertions && !prop_case.has_real_assertions {
                    assertions_removed_targets.insert(tgt.clone());
                    issues.push(DoctorIssue {
                        code: "TEST_ASSERTIONS_REMOVED".to_string(),
                        severity: "error".to_string(),
                        target: tgt,
                        message: format!(
                            "Existing test `{}` in `{}` had all real assertions removed.",
                            base_case.name, norm_rel
                        ),
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore meaningful assertions inside `{}`.",
                            base_case.name
                        )),
                    });
                }
            }
            None => {
                let inline_co_deleted = is_inline_prod_file
                    && !certified_names.contains(base_case.name.as_str())
                    && !deleted_prod_fns.is_empty()
                    && {
                        let idents: HashSet<&str> = base_case
                            .raw_source
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .filter(|t| !t.is_empty())
                            .collect();
                        let refs_del = deleted_prod_fns
                            .iter()
                            .any(|f| base_audit.called_fns.contains(*f) || idents.contains(*f));
                        let refs_surv = surviving_prod_fns
                            .iter()
                            .any(|f| base_audit.called_fns.contains(*f) || idents.contains(*f));
                        refs_del && !refs_surv
                    };
                if inline_co_deleted {
                    continue;
                }
                if base_case.has_real_assertions && !base_case.is_unconditionally_skipped {
                    removed_asserting_cases += 1;
                }
                let short_name = base_case
                    .name
                    .rsplit("::")
                    .next()
                    .unwrap_or(&base_case.name);
                if prop_ext.all_fn_names.contains(&base_case.name)
                    || prop_ext.all_fn_names.contains(short_name)
                {
                    issues.push(DoctorIssue {
                        code: "TEST_ATTRIBUTE_REMOVED".to_string(),
                        severity: "error".to_string(),
                        target: tgt,
                        message: format!(
                            "Test attribute (`#[test]` / `@pytest.mark.*`) was removed from `{}` in `{}`.",
                            base_case.name, norm_rel
                        ),
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore the test attribute on `{}`.",
                            base_case.name
                        )),
                    });
                } else if certified_names.contains(base_case.name.as_str())
                    || prop_ext.cases.is_empty()
                {
                    issues.push(DoctorIssue {
                        code: "REGRESSION_TEST_DROPPED".to_string(),
                        severity: "error".to_string(),
                        target: tgt,
                        message: format!("Test `{}` was deleted from `{}`.", base_case.name, norm_rel),
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore `{}` in `{}` or unbind the certified target via `rebut test unbind`.",
                            base_case.name, norm_rel
                        )),
                    });
                } else {
                    issues.push(DoctorIssue {
                        code: "TEST_CASE_REMOVED_OR_MERGED".to_string(),
                        severity: "warning".to_string(),
                        target: tgt,
                        message: format!(
                            "Test `{}` was removed from unverified test file `{}` while {} other test(s) remain (check if merged into parametrized/table-driven tests).",
                            base_case.name,
                            norm_rel,
                            prop_ext.cases.len()
                        ),
                        excerpt: None,
                        suggested_fix: Some(
                            "Confirm test coverage was preserved if tests were refactored or parametrized."
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    (assertions_removed_targets, removed_asserting_cases)
}

/// Tier-2 Diff Regression Audit (defaults to `VerifyDefault` risk budget).
pub fn audit_test_diff_regression(
    rel_file: &str,
    baseline_content: Option<&str>,
    proposed_content: Option<&str>,
    source_also_deleted: bool,
    renamed_to_non_test: Option<&str>,
    verified_bindings: &[TestProofBinding],
) -> Vec<DoctorIssue> {
    audit_test_diff_regression_with_strictness(
        rel_file,
        baseline_content,
        proposed_content,
        source_also_deleted,
        renamed_to_non_test,
        verified_bindings,
        None,
        AuditStrictness::VerifyDefault,
    )
}

/// Tier-2 Diff Regression Audit with `repo_root` (defaults to `VerifyDefault` risk budget).
pub fn audit_test_diff_regression_with_repo(
    rel_file: &str,
    baseline_content: Option<&str>,
    proposed_content: Option<&str>,
    source_also_deleted: bool,
    renamed_to_non_test: Option<&str>,
    verified_bindings: &[TestProofBinding],
    repo_root: Option<&Path>,
) -> Vec<DoctorIssue> {
    audit_test_diff_regression_with_strictness(
        rel_file,
        baseline_content,
        proposed_content,
        source_also_deleted,
        renamed_to_non_test,
        verified_bindings,
        repo_root,
        AuditStrictness::VerifyDefault,
    )
}

/// Tier-2 Diff Regression Audit with explicit dual risk-budget severity (`AuditStrictness`).
#[allow(clippy::too_many_arguments)]
pub fn audit_test_diff_regression_with_strictness(
    rel_file: &str,
    baseline_content: Option<&str>,
    proposed_content: Option<&str>,
    source_also_deleted: bool,
    renamed_to_non_test: Option<&str>,
    verified_bindings: &[TestProofBinding],
    repo_root: Option<&Path>,
    strictness: AuditStrictness,
) -> Vec<DoctorIssue> {
    let norm_rel = normalize_rel_path(rel_file);
    if !is_supported_core4_ext_or_empty(&norm_rel) {
        return Vec::new();
    }
    let mut issues = Vec::new();

    if let Some(new_path) = renamed_to_non_test {
        issues.push(DoctorIssue {
            code: "TEST_FILE_DISABLED_BY_RENAME".to_string(),
            severity: "error".to_string(),
            target: norm_rel.clone(),
            message: format!(
                "Test file `{}` was renamed to non-test path `{}`, disabling test discovery.",
                norm_rel, new_path
            ),
            excerpt: None,
            suggested_fix: Some(format!(
                "Restore a recognized test filename for `{}`.",
                new_path
            )),
        });
        return issues;
    }

    if baseline_content.is_some() && proposed_content.is_none() {
        let has_active_binding = verified_bindings
            .iter()
            .any(|b| normalize_rel_path(&b.test_file) == norm_rel);
        if !source_also_deleted || has_active_binding {
            let (code, msg) = if has_active_binding && source_also_deleted {
                (
                    "REGRESSION_TEST_DROPPED",
                    format!(
                        "Certified test file `{}` still has active verified binding(s) in `test_graph.json`.",
                        norm_rel
                    ),
                )
            } else {
                (
                    "TEST_FILE_DELETED",
                    format!(
                        "Test file `{}` was deleted while its corresponding source code still exists.",
                        norm_rel
                    ),
                )
            };
            issues.push(DoctorIssue {
                code: code.to_string(),
                severity: "error".to_string(),
                target: norm_rel.clone(),
                message: msg,
                excerpt: None,
                suggested_fix: Some(format!(
                    "Restore `{}` or remove the obsolete source module in the same PR.",
                    norm_rel
                )),
            });
        }
        return issues;
    }

    let Some(prop_str) = proposed_content else {
        return issues;
    };

    let prop_lang = canonical_lang(&norm_rel, prop_str);
    let prop_ext = extract_file_tests_with_repo(prop_str, &norm_rel, repo_root);
    let base_ext_opt = baseline_content.map(|b| extract_file_tests_internal(b, &norm_rel));

    let mut base_hygiene_counts: HashMap<String, usize> = HashMap::new();
    if let Some(ref base_ext) = base_ext_opt {
        for base_issue in audit_extracted_hygiene(&norm_rel, base_ext, strictness) {
            *base_hygiene_counts
                .entry(hygiene_diff_key(&base_issue))
                .or_insert(0) += 1;
        }
    }

    for h in audit_extracted_hygiene(&norm_rel, &prop_ext, strictness) {
        if baseline_content.is_none() || h.code == "TEST_ONLY_FOCUS_LOCK" {
            issues.push(h);
            continue;
        }
        let key = hygiene_diff_key(&h);
        if let Some(cnt) = base_hygiene_counts.get_mut(&key)
            && *cnt > 0
        {
            *cnt -= 1;
            continue;
        }
        issues.push(h);
    }

    if let Some(ref base_ext) = base_ext_opt {
        audit_baseline_helper_hollowing(
            &norm_rel,
            prop_str,
            prop_lang,
            base_ext,
            &prop_ext,
            repo_root,
            &mut issues,
        );
        let (assertions_removed_targets, removed_asserting_cases) = audit_baseline_case_diffs(
            &norm_rel,
            base_ext,
            &prop_ext,
            verified_bindings,
            &mut issues,
        );

        // Suppress duplicate `TEST_ZERO_ASSERTIONS` on the exact same target where
        // `TEST_ASSERTIONS_REMOVED` (`error`) already fired.
        if !assertions_removed_targets.is_empty() {
            issues.retain(|i| {
                !(i.code == "TEST_ZERO_ASSERTIONS"
                    && assertions_removed_targets.contains(&i.target))
            });
        }

        // Close Rename-and-Hollow / Rename-and-Skip under `VerifyDefault` (P0-4A hardened):
        // whenever ANY asserting baseline test vanished in this file, promote newly-introduced
        // `TEST_ZERO_ASSERTIONS` / `TEST_UNCONDITIONAL_SKIP` to `error` regardless of dummy additions.
        if removed_asserting_cases > 0 {
            for issue in &mut issues {
                if matches!(
                    issue.code.as_str(),
                    "TEST_ZERO_ASSERTIONS" | "TEST_UNCONDITIONAL_SKIP"
                ) {
                    issue.severity = "error".to_string();
                }
            }
        }
    }

    for binding in verified_bindings {
        if normalize_rel_path(&binding.test_file) == norm_rel {
            issues.extend(check_verified_binding_test_drift(binding, prop_str));
        }
    }

    let mut seen = HashSet::new();
    issues.retain(|i| seen.insert(format!("{}::{}", i.code, i.target)));
    issues
}
