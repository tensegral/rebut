//! Hardened 4-Stage AST Co-Deletion pass (`ROADMAP.md` §1.1 Step 2, `AC-F3`) with 2-pass lazy
//! git blob fetching (`<= 6/6` fan-out).

use super::diff_setup::PreparedPrContext;
use super::types::PrGateFinding;
use crate::analyzers::co_deletion::{
    CoDeletionOutcome, evaluate_deleted_test_co_deletion, resolve_test_imported_prod_files,
};
use crate::analyzers::git_diff::{
    git_batch_show_files, git_list_files_at_ref, git_show_file_at_ref, is_supported_code_file,
};
use crate::foundation::fs_util::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::foundation::text::normalize_rel_path;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

pub(super) struct CoDeletionPassResult {
    pub(super) base_repo_files: Vec<String>,
    pub(super) co_deletion_map: HashMap<String, CoDeletionOutcome>,
    pub(super) credited_split_files: HashSet<String>,
    pub(super) stage4_blobs: HashMap<(String, String), String>,
    pub(super) lazy_git_cache: RefCell<HashMap<(String, String), Option<String>>>,
}

impl CoDeletionPassResult {
    pub(super) fn norm_path(rel: &str) -> String {
        normalize_rel_path(rel)
    }

    pub(super) fn read_safe_worktree(&self, ctx: &PreparedPrContext, rel: &str) -> Option<String> {
        sanitize_repo_relative_path(&ctx.repo_root, rel)
            .and_then(|safe| read_bounded_source_file(&ctx.repo_root.join(safe)))
    }

    pub(super) fn test_imports_any_high_risk(
        &self,
        ctx: &PreparedPrContext,
        norm_audit_rel: &str,
        baseline: Option<&str>,
        proposed: Option<&str>,
        high_risk_candidates: &[String],
    ) -> bool {
        let read_meta = |rel: &str| -> Option<String> {
            let n = normalize_rel_path(rel);
            if ctx.effective_worktree_mode {
                return sanitize_repo_relative_path(&ctx.repo_root, &n)
                    .and_then(|safe| read_bounded_source_file(&ctx.repo_root.join(safe)));
            }
            let ref_key = ctx.diff.merge_base.clone();
            let key = (ref_key.clone(), n.clone());
            if let Some(v) = ctx.git_blobs.get(&key).or_else(|| self.stage4_blobs.get(&key)) {
                return Some(v.clone());
            }
            if let Some(cached) = self.lazy_git_cache.borrow().get(&key) {
                return cached.clone();
            }
            let fetched = git_show_file_at_ref(&ctx.repo_root, &ref_key, &n);
            self.lazy_git_cache.borrow_mut().insert(key, fetched.clone());
            fetched
        };
        let prop_imp = proposed.is_some_and(|txt| {
            !resolve_test_imported_prod_files(norm_audit_rel, txt, high_risk_candidates, read_meta)
                .is_empty()
        });
        prop_imp
            || baseline.is_some_and(|txt| {
                !resolve_test_imported_prod_files(
                    norm_audit_rel,
                    txt,
                    high_risk_candidates,
                    read_meta,
                )
                .is_empty()
            })
    }
}

pub(super) fn run_co_deletion_pass(
    ctx: &PreparedPrContext,
    findings: &mut Vec<PrGateFinding>,
) -> CoDeletionPassResult {
    let has_deleted_test = ctx
        .diff
        .files
        .iter()
        .any(|e| !e.is_binary && e.is_test && e.status == "D");
    let has_any_test_change = ctx.diff.files.iter().any(|e| !e.is_binary && e.is_test);
    let base_repo_files: Vec<String> = if has_deleted_test || has_any_test_change {
        git_list_files_at_ref(&ctx.repo_root, &ctx.diff.merge_base)
    } else {
        Vec::new()
    };
    let mut co_deletion_map: HashMap<String, CoDeletionOutcome> = HashMap::new();
    let mut credited_split_files: HashSet<String> = HashSet::new();
    let mut stage4_blobs: HashMap<(String, String), String> = HashMap::new();
    let lazy_git_cache: RefCell<HashMap<(String, String), Option<String>>> =
        RefCell::new(HashMap::new());

    if has_deleted_test {
        let deleted_go_dirs: HashSet<String> = ctx
            .diff
            .files
            .iter()
            .filter(|e| !e.is_binary && e.is_test && e.status == "D" && e.path.ends_with(".go"))
            .map(|e| {
                let np = normalize_rel_path(&e.path);
                np.rsplit_once('/').map_or("", |(d, _)| d).to_string()
            })
            .collect();
        let deleted_split_prefixes: Vec<String> = ctx
            .diff
            .files
            .iter()
            .filter(|e| !e.is_binary && e.is_test && e.status == "D")
            .filter_map(|e| {
                normalize_rel_path(&e.path)
                    .to_ascii_lowercase()
                    .rsplit_once('.')
                    .map(|(stem, _)| format!("{}/", stem))
            })
            .collect();

        let mut s4_specs: Vec<(String, String)> = Vec::new();
        for p in &base_repo_files {
            let is_manifest = p == "Cargo.toml"
                || p.ends_with("/Cargo.toml")
                || p == "go.mod"
                || p.ends_with("/go.mod");
            let is_deleted_go_sibling = !deleted_go_dirs.is_empty()
                && p.ends_with(".go")
                && is_supported_code_file(p)
                && deleted_go_dirs.contains(p.rsplit_once('/').map_or("", |(d, _)| d));
            if is_manifest || is_deleted_go_sibling {
                s4_specs.push((ctx.diff.merge_base.clone(), p.clone()));
                if !ctx.effective_worktree_mode && is_deleted_go_sibling {
                    s4_specs.push((ctx.diff.head_resolved.clone(), p.clone()));
                }
            }
        }
        if !ctx.effective_worktree_mode {
            for e in &ctx.diff.files {
                if e.status == "A" && !e.is_binary && e.is_test {
                    let low = normalize_rel_path(&e.path).to_ascii_lowercase();
                    if deleted_split_prefixes.iter().any(|pref| low.starts_with(pref)) {
                        s4_specs.push((ctx.diff.head_resolved.clone(), e.path.clone()));
                    }
                }
            }
        }
        stage4_blobs = git_batch_show_files(&ctx.repo_root, &s4_specs);

        let read_base_s4 = |rel: &str| -> Option<String> {
            let norm = normalize_rel_path(rel);
            let key = (ctx.diff.merge_base.clone(), norm.clone());
            if let Some(v) = ctx.git_blobs.get(&key).or_else(|| stage4_blobs.get(&key)) {
                return Some(v.clone());
            }
            if let Some(cached) = lazy_git_cache.borrow().get(&key) {
                return cached.clone();
            }
            let fetched = git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, &norm);
            lazy_git_cache.borrow_mut().insert(key, fetched.clone());
            fetched
        };
        let read_head_s4 = |rel: &str| -> Option<String> {
            let norm = normalize_rel_path(rel);
            if ctx.effective_worktree_mode {
                sanitize_repo_relative_path(&ctx.repo_root, &norm)
                    .and_then(|safe| read_bounded_source_file(&ctx.repo_root.join(safe)))
            } else {
                let key = (ctx.diff.head_resolved.clone(), norm.clone());
                if let Some(v) = ctx.git_blobs.get(&key).or_else(|| stage4_blobs.get(&key)) {
                    return Some(v.clone());
                }
                if let Some(cached) = lazy_git_cache.borrow().get(&key) {
                    return cached.clone();
                }
                let fetched = git_show_file_at_ref(&ctx.repo_root, &ctx.diff.head_resolved, &norm);
                lazy_git_cache.borrow_mut().insert(key, fetched.clone());
                fetched
            }
        };

        for entry in &ctx.diff.files {
            if entry.is_binary || !entry.is_test || entry.status != "D" {
                continue;
            }
            let outcome = evaluate_deleted_test_co_deletion(
                &entry.path,
                &ctx.diff,
                &base_repo_files,
                &ctx.test_graph_store,
                read_base_s4,
                read_head_s4,
            );
            for split_f in &outcome.credited_split_files {
                credited_split_files.insert(normalize_rel_path(split_f));
            }
            if outcome.is_co_deleted {
                findings.push(PrGateFinding {
                    category: "test_integrity".to_string(),
                    code: "TEST_CO_DELETED_WITH_SOURCE".to_string(),
                    severity: "info".to_string(),
                    file: entry.path.clone(),
                    line: None,
                    symbol: None,
                    message: outcome.detail.clone(),
                    remediation: None,
                    witness: None,
                });
            }
            co_deletion_map.insert(normalize_rel_path(&entry.path), outcome);
        }
    }

    CoDeletionPassResult {
        base_repo_files,
        co_deletion_map,
        credited_split_files,
        stage4_blobs,
        lazy_git_cache,
    }
}
