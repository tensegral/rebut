//! Step 1 PR gate bootstrap: git toplevel anchoring, `RebutConfig` strict load, `test_graph.json`
//! hoisting + merge-base wipe lock, git diff computation, and single-call git blob batching.

use super::types::{PrDiffReport, PrGateOptions, PrGateReport, build_error_report};
use crate::analyzers::git_diff::{
    PrDiffSummary, compute_pr_diff_with_registered, compute_worktree_diff_with_registered,
    git_batch_show_files, git_show_file_at_ref,
    is_governance_or_runner_config_path, normalize_security_rel_path, resolve_git_toplevel,
};
use crate::analyzers::mutation::collect_external_runner_script_paths;
use crate::analyzers::test_graph::{TestGraphStore, load_test_graph_store};
use crate::foundation::config::{RebutConfig, is_high_risk_path};
use crate::foundation::text::{glob_matches, normalize_rel_path, normalized_ast_sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(super) struct PreparedPrContext {
    pub(super) repo_root: PathBuf,
    pub(super) cfg: RebutConfig,
    pub(super) test_graph_store: TestGraphStore,
    pub(super) effective_worktree_mode: bool,
    pub(super) diff: PrDiffSummary,
    pub(super) diff_entries: Vec<(String, String)>,
    pub(super) diff_report: PrDiffReport,
    pub(super) has_protocol_file_in_diff: bool,
    pub(super) has_adapter_script_in_diff: bool,
    pub(super) head_rebut_toml_bytes: Option<Vec<u8>>,
    pub(super) git_blobs: HashMap<(String, String), String>,
}

impl PreparedPrContext {
    /// Batch-fetches ALL git baseline/head blobs needed for Layer 1A, 1B, and Pillar 2 in one pipe,
    /// and applies Pillar 2A-0 (`docs/specs/test_graph.json` PR-wipe lock).
    pub(super) fn populate_layer1_blobs_and_lock_test_graph(&mut self) {
        let mut batch_specs: Vec<(String, String)> = Vec::new();
        for entry in &self.diff.files {
            let is_gov_or_runner = is_governance_or_runner_config_path(&entry.path)
                || entry
                    .old_path
                    .as_deref()
                    .is_some_and(is_governance_or_runner_config_path);
            if entry.is_binary
                || (!entry.is_test && !entry.is_rust_inline_candidate && !is_gov_or_runner)
            {
                continue;
            }
            let base_path = entry.old_path.as_deref().unwrap_or(&entry.path);
            if entry.status != "A" {
                batch_specs.push((self.diff.merge_base.clone(), base_path.to_string()));
            }
            if entry.status != "D" && !self.effective_worktree_mode {
                batch_specs.push((self.diff.head_resolved.clone(), entry.path.clone()));
            }
        }
        self.git_blobs = git_batch_show_files(&self.repo_root, &batch_specs);

        // Pillar 2A-0: Lock `docs/specs/test_graph.json` against PR wipe/tamper.
        let test_graph_modified_in_diff = self.diff.files.iter().any(|e| {
            normalize_security_rel_path(&e.path) == "docs/specs/test_graph.json"
                || e.old_path.as_deref().is_some_and(|op| {
                    normalize_security_rel_path(op) == "docs/specs/test_graph.json"
                })
        });
        if test_graph_modified_in_diff
            && let Some(base_tg_raw) = git_show_file_at_ref(
                &self.repo_root,
                &self.diff.merge_base,
                "docs/specs/test_graph.json",
            )
            && let Ok(base_tg) = serde_json::from_str::<TestGraphStore>(&base_tg_raw)
        {
            self.test_graph_store = base_tg;
        }
    }

    pub(super) fn read_worktree_bounded(&self, rel: &str) -> Option<String> {
        let norm = normalize_rel_path(rel);
        if norm.is_empty()
            || norm.starts_with("..")
            || norm.contains("/../")
            || norm.contains('\0')
            || norm.contains(':')
        {
            return None;
        }
        let abs = self.repo_root.join(&norm);
        let meta = std::fs::symlink_metadata(&abs).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return None;
        }
        std::fs::read_to_string(&abs).ok()
    }

    pub(super) fn is_high_risk(&self, rel: &str) -> bool {
        is_high_risk_path(&self.cfg, rel)
    }

    pub(super) fn matches_any_glob(globs: &[String], rel: &str) -> bool {
        globs.iter().any(|g| glob_matches(g.trim(), rel))
    }

    pub(super) fn norm(rel: &str) -> String {
        normalize_rel_path(rel)
    }

    pub(super) fn ast_sha256(src: &str, lang: &str) -> String {
        normalized_ast_sha256(src, lang)
    }
}

pub(super) fn prepare_pr_context(
    repo_path: &Path,
    opts: &PrGateOptions,
    t0: Instant,
) -> Result<PreparedPrContext, Box<PrGateReport>> {
    if !repo_path.is_dir() {
        return Err(Box::new(build_error_report(
            t0,
            "INVALID_REPO_PATH",
            ".",
            format!(
                "Repository path `{}` does not exist or is not a directory.",
                repo_path.display()
            ),
            "Pass a valid git repository directory via `--path <dir>`.".to_string(),
        )));
    }

    let repo_root = if repo_path.join(".git").is_dir() {
        repo_path.to_path_buf()
    } else {
        resolve_git_toplevel(repo_path).unwrap_or_else(|| repo_path.to_path_buf())
    };

    let mut cfg = RebutConfig::load_strict(&repo_root).map_err(|err| {
        Box::new(build_error_report(
            t0,
            "INVALID_REBUT_TOML",
            "rebut.toml",
            err,
            "Fix TOML syntax or invalid `[gate].mode` (`gradual` | `strict`) in `rebut.toml`."
                .to_string(),
        ))
    })?;

    let test_graph_store = load_test_graph_store(&repo_root);
    let registered_test_paths: HashSet<String> = test_graph_store
        .bindings
        .iter()
        .map(|b| normalize_rel_path(&b.test_file))
        .collect();

    let mut effective_worktree_mode = opts.worktree_mode;
    let diff = if opts.worktree_mode {
        compute_worktree_diff_with_registered(
            &repo_root,
            opts.worktree_base.as_deref(),
            &registered_test_paths,
        )
        .map_err(|err| Box::new(build_error_report(t0, &err.code, ".", err.message, err.remediation)))?
    } else {
        match compute_pr_diff_with_registered(
            &repo_root,
            &opts.base,
            &opts.head,
            &registered_test_paths,
        ) {
            Ok(d) => {
                if opts.head.trim() == "HEAD"
                    && d.files.is_empty()
                    && d.merge_base == d.head_resolved
                {
                    match compute_worktree_diff_with_registered(
                        &repo_root,
                        Some(&opts.base),
                        &registered_test_paths,
                    ) {
                        Ok(wt) if !wt.files.is_empty() => {
                            effective_worktree_mode = true;
                            wt
                        }
                        _ => d,
                    }
                } else {
                    d
                }
            }
            Err(err) => {
                return Err(Box::new(build_error_report(
                    t0,
                    &err.code,
                    ".",
                    err.message,
                    err.remediation,
                )));
            }
        }
    };

    let rebut_toml_in_diff = diff.files.iter().any(|e| {
        normalize_security_rel_path(&e.path) == "rebut.toml"
            || e.old_path.as_deref().is_some_and(|op| normalize_security_rel_path(op) == "rebut.toml")
    });
    let head_rebut_toml_bytes: Option<Vec<u8>> = if !effective_worktree_mode {
        let skip_head_show = opts.head.trim() == "HEAD" && !rebut_toml_in_diff && !repo_root.join("rebut.toml").exists();
        if !skip_head_show && let Some(head_toml) = git_show_file_at_ref(&repo_root, &diff.head_resolved, "rebut.toml") {
            cfg = RebutConfig::parse_toml_checked(&head_toml).map_err(|err| {
                Box::new(build_error_report(t0, "INVALID_REBUT_TOML", "rebut.toml", err, "Fix TOML syntax or invalid settings in `rebut.toml` at HEAD.".to_string()))
            })?;
            Some(head_toml.into_bytes())
        } else {
            cfg = RebutConfig::default();
            None
        }
    } else {
        std::fs::read(repo_root.join("rebut.toml")).ok()
    };

    let has_protocol_file_in_diff = !cfg.runners.protocol.is_empty()
        && diff.files.iter().any(|e| {
            !e.is_binary
                && e.status != "D"
                && Path::new(&e.path)
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| {
                        let dot_ext = format!(".{}", ext.to_ascii_lowercase());
                        cfg.runners.protocol.values().any(|p| {
                            p.extensions.iter().any(|x| x.eq_ignore_ascii_case(&dot_ext))
                        })
                    })
        });

    let pre_adapter_scripts = collect_external_runner_script_paths(&repo_root, &cfg.runners);
    let has_adapter_script_in_diff = !pre_adapter_scripts.is_empty()
        && pre_adapter_scripts.iter().any(|script_rel| {
            let sec_script = normalize_security_rel_path(script_rel);
            diff.files.iter().any(|e| {
                normalize_security_rel_path(&e.path) == sec_script
                    || e.old_path
                        .as_deref()
                        .is_some_and(|op| normalize_security_rel_path(op) == sec_script)
            })
        });

    let diff_entries: Vec<(String, String)> = diff
        .files
        .iter()
        .map(|e| (e.status.clone(), normalize_rel_path(&e.path)))
        .collect();

    let diff_report = PrDiffReport {
        base: diff.base_resolved.clone(),
        head: diff.head_resolved.clone(),
        merge_base: diff.merge_base.clone(),
        files_changed: diff.files.len(),
        changed_code_files: diff.changed_code_files.clone(),
        changed_test_files: diff.changed_test_files.clone(),
        rust_inline_test_files: diff.rust_inline_test_files.clone(),
        binary_files_skipped: diff.binary_files_skipped.clone(),
        is_docs_or_non_code_only: diff.is_docs_or_non_code_only
            && !has_protocol_file_in_diff
            && !has_adapter_script_in_diff,
    };

    Ok(PreparedPrContext {
        repo_root,
        cfg,
        test_graph_store,
        effective_worktree_mode,
        diff,
        diff_entries,
        diff_report,
        has_protocol_file_in_diff,
        has_adapter_script_in_diff,
        head_rebut_toml_bytes,
        git_blobs: HashMap::new(),
    })
}
