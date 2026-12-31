//! Read-only 1-to-2-hop AST call-graph caller-test discovery (`<= 6/6` fan-out).

use crate::analyzers::ast_index::{detect_language_for_ext, read_bounded_source_file};
use crate::analyzers::git_diff::is_discoverable_test_file;
use crate::analyzers::mutation::runners::{
    RUNNER_SPAWN_ERROR_EXIT_CODE, build_rust_cargo_test_plan,
};
use crate::analyzers::test_integrity::extract_rust_inline_test_cases;
use crate::foundation::text::normalize_rel_path;
use crate::foundation::types::{GraphNode, RepoGraph, TestProofBinding};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub(super) struct ImpactCandidate {
    pub priority: u8,
    pub hop_distance: usize,
    pub caller_module: String,
    pub test_file: String,
    pub lang: String,
}

pub(super) fn file_lang(rel: &str) -> String {
    let ext = Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    detect_language_for_ext(ext).unwrap_or("python").to_string()
}

fn lang_family(lang: &str) -> &str {
    match lang {
        "typescript" | "javascript" => "js_ts",
        other => other,
    }
}

fn file_stem_lower(rel: &str) -> String {
    Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Filters out test support/fixture/barrel modules that should never be invoked as standalone
/// impact test entrypoints (`mod.rs`, `conftest.py`, `helpers.*`, `fixtures.*`, `setup.*`).
pub(crate) fn is_non_entrypoint_test_helper(rel: &str) -> bool {
    let stem = file_stem_lower(&normalize_rel_path(rel));
    matches!(
        stem.as_str(),
        "mod"
            | "conftest"
            | "helpers"
            | "helper"
            | "test_helpers"
            | "test_helper"
            | "fixtures"
            | "fixture"
            | "setup"
            | "test_utils"
            | "testutils"
            | "__init__"
    )
}

fn is_generic_module_stem(stem: &str) -> bool {
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "mod" | "lib" | "index" | "__init__" | "main" | "utils" | "types" | "common"
    )
}

fn is_rust_integration_entrypoint(repo_path: &Path, rel: &str) -> bool {
    let norm = normalize_rel_path(rel);
    if !norm.ends_with(".rs") {
        return false;
    }
    let plan = build_rust_cargo_test_plan(repo_path, &norm, "");
    plan.target_args.len() == 2 && plan.target_args[0] == "--test"
}

pub(super) fn is_discoverable_impact_test(repo_path: &Path, rel: &str) -> bool {
    if is_non_entrypoint_test_helper(rel) || !is_discoverable_test_file(rel) {
        return false;
    }
    let norm = normalize_rel_path(rel);
    if norm.ends_with(".rs") {
        return is_rust_integration_entrypoint(repo_path, &norm);
    }
    true
}

pub(super) fn is_inconclusive_runner_exit(lang: &str, exit_code: i32, output: &str) -> bool {
    if exit_code == 124
        || exit_code == RUNNER_SPAWN_ERROR_EXIT_CODE
        || exit_code == -126
        || output.contains("PROTOCOL_INFRA_ERROR:")
    {
        return true;
    }
    let low = output.to_ascii_lowercase();
    if lang == "python"
        && (matches!(exit_code, 3..=5) || low.contains("no module named pytest"))
    {
        return true;
    }
    if lang == "rust" && low.contains("no test target named") {
        return true;
    }
    false
}

pub(super) fn compact_failure_snippet(output: &str) -> String {
    let mut lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() > 3 {
        let interesting: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| {
                let low = l.to_ascii_lowercase();
                low.contains("assert")
                    || low.contains("failed")
                    || low.contains("error")
                    || low.contains("panic")
                    || low.contains("not ok")
            })
            .take(3)
            .collect();
        if !interesting.is_empty() {
            lines = interesting;
        } else {
            lines.truncate(3);
        }
    }
    let joined = lines.join(" | ");
    if joined.chars().count() <= 120 {
        joined
    } else {
        let trunc: String = joined.chars().take(117).collect();
        format!("{}...", trunc)
    }
}

pub(super) fn norm_impact_path(p: &str) -> String {
    normalize_rel_path(p)
}

struct GraphReverseIndex<'a> {
    nodes_by_file: HashMap<String, Vec<&'a GraphNode>>,
    tests_by_lang_stem: HashMap<(String, String), Vec<String>>,
    sym_rev: HashMap<&'a str, Vec<(&'a str, &'a str)>>,
    file_rev: HashMap<String, HashSet<String>>,
}

fn build_graph_reverse_index<'a>(repo_path: &Path, graph: &'a RepoGraph) -> GraphReverseIndex<'a> {
    let mut nodes_by_file: HashMap<String, Vec<&'a GraphNode>> = HashMap::new();
    let mut tests_by_lang_stem: HashMap<(String, String), Vec<String>> = HashMap::new();

    for node in graph.nodes.values() {
        let Some(ref raw_rel) = node.defined_in else {
            continue;
        };
        let norm = normalize_rel_path(raw_rel);
        if node.node_type == "File" {
            if is_discoverable_impact_test(repo_path, &norm) {
                let lf = lang_family(&file_lang(&norm)).to_string();
                let stem = file_stem_lower(&norm);
                tests_by_lang_stem.entry((lf, stem)).or_default().push(norm);
            }
        } else if matches!(node.node_type.as_str(), "Function" | "Class") {
            nodes_by_file.entry(norm).or_default().push(node);
        }
    }
    for v in tests_by_lang_stem.values_mut() {
        v.sort();
        v.dedup();
    }

    let mut sym_rev: HashMap<&'a str, Vec<(&'a str, &'a str)>> = HashMap::new();
    let mut file_rev: HashMap<String, HashSet<String>> = HashMap::new();

    for edge in &graph.edges {
        if !matches!(
            edge.relation.as_str(),
            "imports" | "calls" | "instantiates" | "uses"
        ) {
            continue;
        }
        let (Some(src_node), Some(dst_node)) =
            (graph.nodes.get(&edge.src), graph.nodes.get(&edge.dst))
        else {
            continue;
        };
        let (Some(src_file), Some(dst_file)) =
            (src_node.defined_in.as_deref(), dst_node.defined_in.as_deref())
        else {
            continue;
        };
        let norm_src = normalize_rel_path(src_file);
        let norm_dst = normalize_rel_path(dst_file);
        if norm_src == norm_dst {
            continue;
        }
        file_rev.entry(norm_dst).or_default().insert(norm_src);
        if matches!(edge.relation.as_str(), "calls" | "instantiates" | "uses") {
            sym_rev
                .entry(edge.dst.as_str())
                .or_default()
                .push((src_file, edge.src.as_str()));
        }
    }

    GraphReverseIndex {
        nodes_by_file,
        tests_by_lang_stem,
        sym_rev,
        file_rev,
    }
}

pub(super) fn discover_candidates_from_bindings(
    repo_path: &Path,
    bindings: &[TestProofBinding],
    changed_prod_files: &[String],
    already_run_tests: &HashSet<String>,
    max_tests: usize,
) -> Vec<ImpactCandidate> {
    let changed_set: HashSet<String> = changed_prod_files
        .iter()
        .map(|f| normalize_rel_path(f))
        .collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for b in bindings {
        let s = normalize_rel_path(&b.source_file);
        let t = normalize_rel_path(&b.test_file);
        if changed_set.contains(&s)
            && !already_run_tests.contains(&t)
            && is_discoverable_impact_test(repo_path, &t)
            && repo_path.join(&t).is_file()
            && seen.insert(t.clone())
        {
            out.push(ImpactCandidate {
                priority: 2,
                hop_distance: 1,
                caller_module: s,
                lang: file_lang(&t),
                test_file: t,
            });
            if out.len() >= max_tests {
                break;
            }
        }
    }
    out
}

pub(super) fn discover_candidates_from_graph(
    repo_path: &Path,
    graph: &RepoGraph,
    bindings: &[TestProofBinding],
    changed_prod_files: &[String],
    changed_hunk_lines_by_file: &HashMap<String, HashSet<usize>>,
    already_run_tests: &HashSet<String>,
    max_tests: usize,
) -> Vec<ImpactCandidate> {
    let changed_set: HashSet<String> = changed_prod_files
        .iter()
        .map(|f| normalize_rel_path(f))
        .collect();
    let idx = build_graph_reverse_index(repo_path, graph);
    let mut rust_inline_cache: HashMap<String, bool> = HashMap::new();

    let mut has_rust_inline_cached = |rel: &str| -> bool {
        if !rel.ends_with(".rs") {
            return false;
        }
        if let Some(&cached) = rust_inline_cache.get(rel) {
            return cached;
        }
        let has = read_bounded_source_file(&repo_path.join(rel))
            .map(|c| !extract_rust_inline_test_cases(&c, rel).is_empty())
            .unwrap_or(false);
        rust_inline_cache.insert(rel.to_string(), has);
        has
    };

    let mut bound_tests_by_src: HashMap<String, Vec<String>> = HashMap::new();
    for b in bindings {
        let s = normalize_rel_path(&b.source_file);
        let t = normalize_rel_path(&b.test_file);
        if is_discoverable_impact_test(repo_path, &t) && repo_path.join(&t).is_file() {
            bound_tests_by_src.entry(s).or_default().push(t);
        }
    }

    let mut best_by_test: HashMap<String, ImpactCandidate> = HashMap::new();
    let mut record_candidate =
        |priority: u8, hop_distance: usize, caller_module: &str, test_file: &str, is_inline_rs: bool| {
            let norm_tf = normalize_rel_path(test_file);
            if already_run_tests.contains(&norm_tf)
                || changed_set.contains(&norm_tf)
                || !repo_path.join(&norm_tf).is_file()
            {
                return;
            }
            if !is_inline_rs && !is_discoverable_impact_test(repo_path, &norm_tf) {
                return;
            }
            let cand = ImpactCandidate {
                priority,
                hop_distance,
                caller_module: normalize_rel_path(caller_module),
                test_file: norm_tf.clone(),
                lang: file_lang(&norm_tf),
            };
            match best_by_test.get(&norm_tf) {
                Some(prev)
                    if (prev.priority, prev.hop_distance) <= (cand.priority, cand.hop_distance) => {}
                _ => {
                    best_by_test.insert(norm_tf, cand);
                }
            }
        };

    let mut hop1_prod_callers: HashMap<String, u8> = HashMap::new();
    let mut hop1_expandable: HashSet<String> = HashSet::new();

    for raw_prod in changed_prod_files {
        let prod_rel = normalize_rel_path(raw_prod);
        let hunk_lines = changed_hunk_lines_by_file.get(&prod_rel);
        let mut seeded_symbols: Vec<&str> = Vec::new();
        if let Some(file_nodes) = idx.nodes_by_file.get(&prod_rel) {
            for node in file_nodes {
                let overlaps = match (hunk_lines, node.start_line, node.end_line) {
                    (Some(lines), Some(s), Some(e)) if !lines.is_empty() => lines
                        .iter()
                        .any(|&ln| ln.saturating_add(2) >= s && ln.saturating_sub(2) <= e),
                    _ => true,
                };
                if overlaps {
                    seeded_symbols.push(node.id.as_str());
                }
            }
        }

        let mut found_sym_callers = false;
        for sym_id in &seeded_symbols {
            if let Some(callers) = idx.sym_rev.get(sym_id) {
                for &(src_file_raw, _) in callers {
                    let src_file = normalize_rel_path(src_file_raw);
                    if changed_set.contains(&src_file) {
                        continue;
                    }
                    found_sym_callers = true;
                    if is_discoverable_impact_test(repo_path, &src_file) {
                        record_candidate(1, 1, &prod_rel, &src_file, false);
                    } else if !is_discoverable_test_file(&src_file) {
                        hop1_prod_callers
                            .entry(src_file.clone())
                            .and_modify(|p| *p = (*p).min(1))
                            .or_insert(1);
                        hop1_expandable.insert(src_file);
                    }
                }
            }
        }

        if let Some(importers) = idx.file_rev.get(&prod_rel) {
            for imp_file in importers {
                if changed_set.contains(imp_file) {
                    continue;
                }
                if is_discoverable_impact_test(repo_path, imp_file) {
                    record_candidate(3, 1, &prod_rel, imp_file, false);
                } else if !found_sym_callers && !is_discoverable_test_file(imp_file) {
                    hop1_prod_callers
                        .entry(imp_file.clone())
                        .and_modify(|p| *p = (*p).min(3))
                        .or_insert(3);
                    hop1_expandable.insert(imp_file.clone());
                }
            }
        }
    }

    let mut collect_tests_for_caller = |caller_rel: &str, base_prio: u8, hop: usize| {
        if has_rust_inline_cached(caller_rel) {
            record_candidate(base_prio, hop, caller_rel, caller_rel, true);
        }
        if let Some(bound) = bound_tests_by_src.get(caller_rel) {
            let prio = if hop == 1 { base_prio.min(2) } else { base_prio };
            for tf in bound {
                record_candidate(prio, hop, caller_rel, tf, false);
            }
        }
        if let Some(rev_callers) = idx.file_rev.get(caller_rel) {
            for rc in rev_callers {
                if is_discoverable_impact_test(repo_path, rc) {
                    record_candidate(base_prio, hop, caller_rel, rc, false);
                }
            }
        }
        let stem = file_stem_lower(caller_rel);
        if !stem.is_empty() && !is_generic_module_stem(&stem) {
            let lf = lang_family(&file_lang(caller_rel)).to_string();
            for variant in [
                format!("test_{}", stem),
                format!("{}_test", stem),
                format!("{}.test", stem),
                format!("{}.spec", stem),
                format!("{}test", stem),
                format!("{}tests", stem),
            ] {
                if let Some(matches) = idx.tests_by_lang_stem.get(&(lf.clone(), variant)) {
                    for tf in matches {
                        record_candidate(base_prio.max(3), hop, caller_rel, tf, false);
                    }
                }
            }
        }
    };

    for (caller1, prio1) in &hop1_prod_callers {
        collect_tests_for_caller(caller1, *prio1, 1);
    }

    let mut hop2_prod_callers: HashSet<String> = HashSet::new();
    let mut hop2_direct_tests: Vec<(String, String)> = Vec::new();
    for caller1 in &hop1_expandable {
        if let Some(callers2) = idx.file_rev.get(caller1) {
            for c2 in callers2 {
                if changed_set.contains(c2) || hop1_prod_callers.contains_key(c2) {
                    continue;
                }
                if is_discoverable_impact_test(repo_path, c2) {
                    hop2_direct_tests.push((caller1.clone(), c2.clone()));
                } else if !is_discoverable_test_file(c2) {
                    hop2_prod_callers.insert(c2.clone());
                }
            }
        }
    }
    for caller2 in &hop2_prod_callers {
        collect_tests_for_caller(caller2, 4, 2);
    }
    for (caller1, c2) in hop2_direct_tests {
        record_candidate(4, 2, &caller1, &c2, false);
    }

    let mut ranked: Vec<ImpactCandidate> = best_by_test.into_values().collect();
    ranked.sort_by(|a, b| {
        (a.priority, a.hop_distance, &a.test_file).cmp(&(b.priority, b.hop_distance, &b.test_file))
    });
    ranked.truncate(max_tests);
    ranked
}
