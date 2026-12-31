//! Tier 1B Core-4 repository AST indexing, incremental cache, symbol resolution, and call graph.

pub mod cache;
mod call_graph;
mod imports;
mod resolve;

pub use crate::foundation::fs_util::{
    MAX_SOURCE_FILE_BYTES, is_noisy_dir, read_bounded_source_file, sanitize_repo_relative_path,
};
pub use crate::foundation::git_exec::is_safe_git_ref;
pub use crate::foundation::text::{
    import_line_targets_file, is_declaration_file, is_test_file_path, module_path_from_rel,
    strip_python_string_prefix,
};
pub use crate::foundation::ts_lang::{detect_language_for_ext, is_brace_language_source};
pub use crate::foundation::types::{FunctionSpan, ParsedFileSummary};

pub use call_graph::{GraphAdjacency, build_repo_graph_from_cached};
pub(crate) use imports::collect_callers_for_symbol;
pub use imports::match_import_edges_indexed;
pub use resolve::{
    find_matching_function, parse_source_content, resolve_source_file, suggest_test_file,
};

use crate::foundation::config::ensure_rebut_gitignore;
use crate::foundation::fs_util::walk_repo_files;
use crate::foundation::types::RepoGraph;
use cache::{CachedFileSummary, load_or_update_graph_inputs};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

pub fn build_repo_graph_parallel(repo_path: &Path) -> RepoGraph {
    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();

    for entry in walk_repo_files(repo_path, Some(16), false) {
        if let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
            && let Some(lang) = detect_language_for_ext(ext)
        {
            let rel = entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if !is_declaration_file(&rel) {
                source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
            }
        }
    }

    source_files.sort_by(|a, b| a.1.cmp(&b.1));

    let loaded = load_or_update_graph_inputs(repo_path, &source_files);
    if loaded.stats.wrote_cache {
        ensure_rebut_gitignore(repo_path);
    }
    build_repo_graph_from_cached(&loaded.summaries, &loaded.git_commits)
}

/// Strictly read-only in-memory repository graph builder for `rebut verify` 2-hop impact analysis.
///
/// Guarantees ZERO disk writes (never creates `.rebut/graph_cache.json`), ZERO `git log` spawns,
/// and returns `None` immediately when the repository exceeds `max_files`.
pub(crate) fn build_repo_graph_read_only(repo_path: &Path, max_files: usize) -> Option<RepoGraph> {
    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
    for entry in walk_repo_files(repo_path, Some(16), false) {
        if let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
            && let Some(lang) = detect_language_for_ext(ext)
        {
            let rel = entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if !is_declaration_file(&rel) {
                source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                if source_files.len() > max_files {
                    return None;
                }
            }
        }
    }

    source_files.sort_by(|a, b| a.1.cmp(&b.1));
    let summaries: Vec<CachedFileSummary> = source_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let content = read_bounded_source_file(abs_p)?;
            let parsed = parse_source_content(&content, rel_p, lang);
            Some(CachedFileSummary::from_parsed(&parsed))
        })
        .collect();

    Some(build_repo_graph_from_cached(&summaries, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::types::FunctionSpan;
    use serde_json::Value;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_sanitize_abs_nonexistent_and_noisy_dirs_and_pass2_match() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");

        let abs_new = repo.join("src").join("nested").join("new_mod.py");
        let rel = sanitize_repo_relative_path(repo, &abs_new.to_string_lossy())
            .expect("abs non-existent inside repo must normalize");
        assert_eq!(rel, "src/nested/new_mod.py");

        let outside = repo.parent().expect("parent").join("outside.py");
        assert!(sanitize_repo_relative_path(repo, &outside.to_string_lossy()).is_none());

        assert!(is_noisy_dir("env", "env"));
        assert!(is_noisy_dir("build", "build"));
        assert!(is_noisy_dir("node_modules", "src/node_modules"));
        assert!(is_noisy_dir("target", "rust/target"));
        assert!(!is_noisy_dir("env", "src/env"));

        let fns = vec![FunctionSpan {
            function_id: "FUNC:ClassB.process".to_string(),
            name: "ClassB.process".to_string(),
            start: 1,
            end: 3,
            signature: "def process(self)".to_string(),
            docstring: String::new(),
            source: "def process(self):\n    return 1".to_string(),
            language: "python".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        }];
        assert!(find_matching_function(&fns, "FUNC:ClassB.process").is_some());
        assert!(find_matching_function(&fns, "FUNC:ClassA.process").is_none());
        assert!(find_matching_function(&fns, "FUNC:process").is_some());
    }

    #[test]
    fn test_file_imports_ast_index_invalidation_and_core4_extensions() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/helper.py"),
            "def calc(x: int) -> int:\n    return x + 1\n",
        )
        .expect("write helper");
        fs::write(
            repo.join("src/app.py"),
            "from src.helper import calc\n\ndef run(x: int) -> int:\n    return calc(x)\n",
        )
        .expect("write app");

        let graph = build_repo_graph_parallel(repo);
        assert!(graph.edges.iter().any(|e| {
            e.src == "FILE:src/app.py"
                && e.dst == "FILE:src/helper.py"
                && e.relation == "imports"
        }));

        let resolved1 = resolve_source_file(repo, "FUNC:calc", None).expect("resolve 1");
        assert_eq!(resolved1, "src/helper.py");
        let idx_raw = fs::read_to_string(repo.join(".rebut/ast_index.json")).expect("read idx");
        let idx_val: Value = serde_json::from_str(&idx_raw).expect("parse idx");
        assert_eq!(idx_val["schema_version"], "1.1");

        assert_eq!(detect_language_for_ext("mts"), Some("typescript"));
        assert_eq!(detect_language_for_ext("cjs"), Some("javascript"));
        assert_eq!(detect_language_for_ext("java"), None);
        assert_eq!(detect_language_for_ext("cs"), None);
        assert_eq!(detect_language_for_ext("cpp"), None);
        assert_eq!(detect_language_for_ext("c"), None);

        assert_eq!(suggest_test_file("src/pkg/calc.py"), "tests/pkg/test_calc.py");
        assert_eq!(suggest_test_file("src/engine.rs"), "tests/engine_test.rs");
        assert_eq!(suggest_test_file("src/app.ts"), "tests/app.test.ts");
        assert_eq!(suggest_test_file("pkg/billing/foo.go"), "pkg/billing/foo_test.go");
    }
}
