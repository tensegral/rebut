//! Tier 1A Git diff, tree-listing, and Core-4 diff-path classification.

mod git_io;
mod parse;
mod paths;

pub use crate::foundation::git_exec::is_safe_git_ref;

pub use git_io::{
    git_batch_show_files, git_list_files_at_ref, git_show_file_at_ref, resolve_base_ref,
    resolve_git_toplevel,
};
pub(crate) use git_io::{
    are_repo_paths_dirty_in_worktree, git_show_bytes_at_ref, is_rebut_toml_dirty_in_worktree,
};

pub use parse::{
    compute_pr_diff, compute_pr_diff_with_registered, compute_worktree_diff,
    compute_worktree_diff_with_registered, parse_unified_zero_hunk_header,
};

pub use paths::{
    FileDiffEntry, GIT_EMPTY_TREE_SHA, GitDiffError, LineRange, PrDiffSummary,
    is_discoverable_test_file, is_governance_or_runner_config_path, is_supported_code_file,
};
pub(crate) use paths::{
    lang_family_for_path, normalize_security_rel_path, normalized_test_stem, source_stem,
};
