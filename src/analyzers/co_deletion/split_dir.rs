use super::imports::{collect_local_imports, dir_of};
use crate::analyzers::git_diff::{
    PrDiffSummary, is_discoverable_test_file, lang_family_for_path, normalized_test_stem,
    source_stem,
};
use crate::analyzers::test_integrity::{
    AuditStrictness, audit_test_file_hygiene_with_strictness, extract_test_cases,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
pub struct CoDeletionOutcome {
    pub is_co_deleted: bool,
    pub stage: Option<&'static str>,
    pub credited_split_files: Vec<String>,
    pub detail: String,
}

const GENERIC_STEMS: &[&str] = &[
    "index", "mod", "lib", "main", "__init__", "utils", "util", "helpers", "helper", "common",
    "types", "errors", "config", "constants",
];

/// Stage-2 safe stem fallback (invoked ONLY when `M_local` is empty & zero unresolved aliases).
pub(super) fn evaluate_stage2_stem_fallback(
    norm_test: &str,
    diff: &PrDiffSummary,
    prod_files: &[String],
    deleted_code_set: &HashSet<String>,
) -> Option<CoDeletionOutcome> {
    let t_stem = normalized_test_stem(norm_test);
    let t_fam = lang_family_for_path(norm_test);
    if t_stem.is_empty() || t_fam.is_empty() {
        return None;
    }
    let is_generic = GENERIC_STEMS.contains(&t_stem.as_str());
    let matching_deleted: Vec<&String> = diff
        .deleted_code_files
        .iter()
        .filter(|d| lang_family_for_path(d) == t_fam && source_stem(d) == t_stem)
        .collect();
    if matching_deleted.is_empty() {
        return None;
    }
    let safe_match = if !is_generic {
        true
    } else {
        let t_dir = dir_of(norm_test);
        matching_deleted.iter().any(|d| {
            let d_dir = dir_of(d);
            let dir_aligned =
                d_dir == t_dir || (!d_dir.is_empty() && t_dir.ends_with(&format!("/{}", d_dir)));
            let living_sibling = prod_files.iter().any(|p| {
                !deleted_code_set.contains(p)
                    && dir_of(p) == d_dir
                    && lang_family_for_path(p) == t_fam
                    && source_stem(p) == t_stem
            });
            dir_aligned && !living_sibling
        })
    };
    if safe_match {
        Some(CoDeletionOutcome {
            is_co_deleted: true,
            stage: Some("stem_match"),
            credited_split_files: Vec::new(),
            detail: format!(
                "Stage-2 stem match: `{}` co-deleted with `{}`.",
                norm_test, matching_deleted[0]
            ),
        })
    } else {
        None
    }
}

/// Hardened Stage-4b `split-into-dir` resolver (`P0-1` hardened):
/// Requires matching language family, zero `StrictOrRlvr` errors in replacement files, aggregate
/// active asserting test count `>= base_asserting_active`, and 100% coverage of surviving
/// `M_local` imports when non-empty.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_stage4b_split_into_dir<FBase, FHead>(
    norm_test: &str,
    base_test_content: Option<&str>,
    surviving_m_local: &HashSet<String>,
    base_repo_files: &[String],
    prod_files: &[String],
    diff: &PrDiffSummary,
    read_base: &FBase,
    read_head: &FHead,
) -> Option<CoDeletionOutcome>
where
    FBase: Fn(&str) -> Option<String>,
    FHead: Fn(&str) -> Option<String>,
{
    let split_prefix = norm_test
        .to_ascii_lowercase()
        .rsplit_once('.')
        .map(|(stem, _)| format!("{}/", stem))?;
    let expected_fam = lang_family_for_path(norm_test);
    let (base_asserting_active, base_total_assertions) = base_test_content
        .map(|c| {
            let cases = extract_test_cases(c, norm_test);
            let active: Vec<_> = cases
                .into_iter()
                .filter(|tc| !tc.is_unconditionally_skipped && tc.has_real_assertions)
                .collect();
            let total_asserts: usize = active.iter().map(|tc| tc.assertion_count.max(1)).sum();
            (active.len(), total_asserts)
        })
        .unwrap_or((0, 0));

    let mut credited = Vec::new();
    let mut total_asserting_active = 0usize;
    let mut total_assertions = 0usize;
    let mut covered_imports: HashSet<String> = HashSet::new();

    for f in &diff.files {
        if f.status != "A"
            || f.is_binary
            || f.lines_added == 0
            || !is_discoverable_test_file(&f.path)
            || !f.path.to_ascii_lowercase().starts_with(&split_prefix)
            || (!expected_fam.is_empty() && lang_family_for_path(&f.path) != expected_fam)
        {
            continue;
        }
        let Some(content) = read_head(&f.path) else {
            continue;
        };
        let cases = extract_test_cases(&content, &f.path);
        let active_cases: Vec<_> = cases
            .iter()
            .filter(|c| !c.is_unconditionally_skipped && c.has_real_assertions)
            .collect();
        if active_cases.is_empty() {
            continue;
        }
        let hygiene = audit_test_file_hygiene_with_strictness(
            &f.path,
            &content,
            None,
            AuditStrictness::StrictOrRlvr,
        );
        if hygiene.iter().any(|i| i.severity == "error") {
            continue;
        }
        if !surviving_m_local.is_empty() {
            let split_imp =
                collect_local_imports(&f.path, &content, base_repo_files, prod_files, read_base);
            covered_imports.extend(split_imp.refs.into_keys());
        }
        total_asserting_active += active_cases.len();
        total_assertions += active_cases
            .iter()
            .map(|c| c.assertion_count.max(1))
            .sum::<usize>();
        credited.push(f.path.clone());
    }

    let preserves_coverage = total_asserting_active >= base_asserting_active.max(1)
        || (base_total_assertions > 0 && total_assertions >= base_total_assertions);
    if credited.is_empty() || !preserves_coverage {
        return None;
    }
    if !surviving_m_local.is_empty()
        && !surviving_m_local.iter().all(|m| covered_imports.contains(m))
    {
        return None;
    }

    Some(CoDeletionOutcome {
        is_co_deleted: true,
        stage: Some("split_into_dir"),
        detail: format!(
            "Deleted test `{}` was cleanly split into asserting replacement file(s): {}",
            norm_test,
            credited.join(", ")
        ),
        credited_split_files: credited,
    })
}
