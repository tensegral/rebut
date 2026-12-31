//! 2-Hop Read-Only Cross-Module Caller Impact Testing (`ROADMAP.md` §1.1 step 5).

mod discover;
mod overlay;
mod run;

use crate::analyzers::ast_index::build_repo_graph_read_only;
use crate::analyzers::git_diff::FileDiffEntry;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::analyzers::test_graph::load_test_graph_store;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::ImpactTestRun;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[allow(unused_imports)]
pub(crate) use discover::is_non_entrypoint_test_helper;

const MAX_READ_ONLY_GRAPH_FILES: usize = 2_500;

/// Discovers and executes up to `max_tests` (default 5) 1-to-2-hop cross-module caller tests
/// inside the shared `MutationSandbox`, batched per language, with base-ref counterchecking.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_caller_impact_tests(
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    changed_prod_files: &[String],
    changed_hunk_lines_by_file: &HashMap<String, HashSet<usize>>,
    already_run_tests: &HashSet<String>,
    base_ref: Option<&str>,
    diff_files: &[FileDiffEntry],
    max_tests: usize,
    budget_ms: u64,
) -> Vec<ImpactTestRun> {
    if changed_prod_files.is_empty() || max_tests == 0 || budget_ms == 0 {
        return Vec::new();
    }

    let test_store = load_test_graph_store(repo_path);
    let candidates = if let Some(graph) =
        build_repo_graph_read_only(repo_path, MAX_READ_ONLY_GRAPH_FILES)
    {
        discover::discover_candidates_from_graph(
            repo_path,
            &graph,
            &test_store.bindings,
            changed_prod_files,
            changed_hunk_lines_by_file,
            already_run_tests,
            max_tests,
        )
    } else {
        discover::discover_candidates_from_bindings(
            repo_path,
            &test_store.bindings,
            changed_prod_files,
            already_run_tests,
            max_tests,
        )
    };

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut results =
        run::execute_impact_candidates(repo_path, sandbox, runners_cfg, candidates, budget_ms);
    if let (Some(sb), Some(bref)) = (sandbox, base_ref) {
        overlay::countercheck_failures_against_base(
            repo_path,
            sb,
            runners_cfg,
            bref,
            diff_files,
            &mut results,
        );
    }
    results
}
