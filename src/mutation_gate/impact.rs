use crate::ast_graph::{
    build_repo_graph_read_only, detect_language_for_ext, read_bounded_source_file,
};
use crate::config::{RunnersConfig, normalize_rel_path};
use crate::git_diff::is_discoverable_test_file;
use crate::models::{GraphNode, ImpactTestRun, RepoGraph};
use crate::mutation_gate::process;
use crate::mutation_gate::runners::{self, BatchedImpactOutcome, RunnerPhase};
use crate::mutation_gate::sandbox::MutationSandbox;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

const MAX_READ_ONLY_GRAPH_FILES: usize = 2_500;
const WARM_PINPOINT_GRACE_MS: u64 = 15_000;

#[derive(Debug, Clone)]
struct ImpactCandidate {
    priority: u8,
    hop_distance: usize,
    caller_module: String,
    test_file: String,
    lang: String,
}

fn file_lang(rel: &str) -> String {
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
    let plan = runners::build_rust_cargo_test_plan(repo_path, &norm, "");
    plan.target_args.len() == 2 && plan.target_args[0] == "--test"
}

fn is_discoverable_impact_test(repo_path: &Path, rel: &str) -> bool {
    if is_non_entrypoint_test_helper(rel) {
        return false;
    }
    if !is_discoverable_test_file(rel) {
        return false;
    }
    let norm = normalize_rel_path(rel);
    if norm.ends_with(".rs") {
        return is_rust_integration_entrypoint(repo_path, &norm);
    }
    true
}

fn is_inconclusive_runner_exit(lang: &str, exit_code: i32, output: &str) -> bool {
    if exit_code == 124 || exit_code == process::SPAWN_ERROR_EXIT_CODE {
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

fn compact_failure_snippet(output: &str) -> String {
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

fn discover_candidates_from_graph(
    repo_path: &Path,
    graph: &RepoGraph,
    changed_prod_files: &[String],
    changed_hunk_lines_by_file: &HashMap<String, HashSet<usize>>,
    already_run_tests: &HashSet<String>,
    max_tests: usize,
) -> Vec<ImpactCandidate> {
    let changed_set: HashSet<String> = changed_prod_files
        .iter()
        .map(|f| normalize_rel_path(f))
        .collect();

    // Single pass over graph nodes: group symbols by defined_in & index discoverable test files by (lang_family, stem).
    let mut nodes_by_file: HashMap<String, Vec<&GraphNode>> = HashMap::new();
    let mut tests_by_lang_stem: HashMap<(String, String), Vec<String>> = HashMap::new();
    let mut rust_inline_cache: HashMap<String, bool> = HashMap::new();

    for node in graph.nodes.values() {
        let Some(ref raw_rel) = node.defined_in else {
            continue;
        };
        let norm = normalize_rel_path(raw_rel);
        if node.node_type == "File" {
            if is_discoverable_impact_test(repo_path, &norm) {
                let lf = lang_family(&file_lang(&norm)).to_string();
                let stem = file_stem_lower(&norm);
                tests_by_lang_stem
                    .entry((lf, stem))
                    .or_default()
                    .push(norm);
            }
        } else if matches!(node.node_type.as_str(), "Function" | "Class") {
            nodes_by_file.entry(norm).or_default().push(node);
        }
    }
    for v in tests_by_lang_stem.values_mut() {
        v.sort();
        v.dedup();
    }

    let mut has_rust_inline_cached = |rel: &str| -> bool {
        if !rel.ends_with(".rs") {
            return false;
        }
        if let Some(&cached) = rust_inline_cache.get(rel) {
            return cached;
        }
        let has = read_bounded_source_file(&repo_path.join(rel))
            .map(|c| !crate::test_integrity::extract_rust_inline_test_cases(&c, rel).is_empty())
            .unwrap_or(false);
        rust_inline_cache.insert(rel.to_string(), has);
        has
    };

    // Project RepoGraph edges into symbol-level & file-level reverse maps using GraphNode.defined_in.
    let mut sym_rev: HashMap<&str, Vec<(&str, &str)>> = HashMap::new();
    let mut file_rev: HashMap<String, HashSet<String>> = HashMap::new();

    for edge in &graph.edges {
        if !matches!(
            edge.relation.as_str(),
            "imports" | "calls" | "instantiates" | "uses"
        ) {
            continue;
        }
        let Some(src_node) = graph.nodes.get(&edge.src) else {
            continue;
        };
        let Some(dst_node) = graph.nodes.get(&edge.dst) else {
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
        file_rev
            .entry(norm_dst)
            .or_default()
            .insert(norm_src);

        if matches!(edge.relation.as_str(), "calls" | "instantiates" | "uses") {
            sym_rev
                .entry(edge.dst.as_str())
                .or_default()
                .push((src_file, edge.src.as_str()));
        }
    }

    // Load test_graph.json bindings (read-only) to map caller modules -> bound test files.
    let test_store = crate::test_graph::load_test_graph_store(repo_path);
    let mut bound_tests_by_src: HashMap<String, Vec<String>> = HashMap::new();
    for b in &test_store.bindings {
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

    // Deduplicated 1-hop production callers: map caller -> best priority (1=sym caller, 3=file importer fallback)
    let mut hop1_prod_callers: HashMap<String, u8> = HashMap::new();
    let mut hop1_expandable: HashSet<String> = HashSet::new();

    for raw_prod in changed_prod_files {
        let prod_rel = normalize_rel_path(raw_prod);
        let hunk_lines = changed_hunk_lines_by_file.get(&prod_rel);

        // Seed strictly from changed Function/Class nodes overlapping diff hunk (+-2 lines).
        let mut seeded_symbols: Vec<&str> = Vec::new();
        if let Some(file_nodes) = nodes_by_file.get(&prod_rel) {
            for node in file_nodes {
                let overlaps = match (hunk_lines, node.start_line, node.end_line) {
                    (Some(lines), Some(s), Some(e)) if !lines.is_empty() => lines
                        .iter()
                        .any(|&ln| ln.saturating_add(2) >= s && ln.saturating_sub(2) <= e),
                    (Some(lines), _, _) if !lines.is_empty() => true,
                    _ => true,
                };
                if overlaps {
                    seeded_symbols.push(node.id.as_str());
                }
            }
        }

        // Priority 1: Direct callers of changed symbols
        let mut found_sym_callers = false;
        for sym_id in &seeded_symbols {
            if let Some(callers) = sym_rev.get(sym_id) {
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

        // Direct test files importing `prod_rel` (Priority 3); production file-level fallback ONLY when
        // no symbol-level callers resolved (avoids fanning out from unrelated helpers in `utils.py`!).
        if let Some(importers) = file_rev.get(&prod_rel) {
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

    // Collect tests for deduplicated hop-1 production callers (O(unique_callers), O(1) stem lookup).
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
        if let Some(rev_callers) = file_rev.get(caller_rel) {
            for rc in rev_callers {
                if is_discoverable_impact_test(repo_path, rc) {
                    record_candidate(base_prio, hop, caller_rel, rc, false);
                }
            }
        }
        let stem = file_stem_lower(caller_rel);
        if !stem.is_empty() && !is_generic_module_stem(&stem) {
            let lf = lang_family(&file_lang(caller_rel)).to_string();
            let stem_variants = [
                format!("test_{}", stem),
                format!("{}_test", stem),
                format!("{}.test", stem),
                format!("{}.spec", stem),
                format!("{}test", stem),
                format!("{}tests", stem),
            ];
            for variant in stem_variants {
                if let Some(matches) = tests_by_lang_stem.get(&(lf.clone(), variant)) {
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

    // Hop 2: Expand deduplicated production callers ONLY (never expanding test nodes).
    let mut hop2_prod_callers: HashSet<String> = HashSet::new();
    let mut hop2_direct_tests: Vec<(String, String)> = Vec::new();
    for caller1 in &hop1_expandable {
        if let Some(callers2) = file_rev.get(caller1) {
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

/// Discovers and executes up to `max_tests` (default 5) 1-to-2-hop cross-module caller tests
/// inside the shared `MutationSandbox`, batched per language.
///
/// Strictly read-only (zero `.rebut/graph_cache.json` writes, zero `git log` spawns) and runs
/// AFTER Layer 2B so `already_run_tests` is fully populated and Rust `mut_target` is warmed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_caller_impact_tests(
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    changed_prod_files: &[String],
    changed_hunk_lines_by_file: &HashMap<String, HashSet<usize>>,
    already_run_tests: &HashSet<String>,
    max_tests: usize,
    budget_ms: u64,
) -> Vec<ImpactTestRun> {
    if changed_prod_files.is_empty() || max_tests == 0 || budget_ms == 0 {
        return Vec::new();
    }

    let started = Instant::now();
    let candidates = if let Some(graph) =
        build_repo_graph_read_only(repo_path, MAX_READ_ONLY_GRAPH_FILES)
    {
        discover_candidates_from_graph(
            repo_path,
            &graph,
            changed_prod_files,
            changed_hunk_lines_by_file,
            already_run_tests,
            max_tests,
        )
    } else {
        let store = crate::test_graph::load_test_graph_store(repo_path);
        let changed_set: HashSet<String> = changed_prod_files
            .iter()
            .map(|f| normalize_rel_path(f))
            .collect();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for b in &store.bindings {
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
    };

    if candidates.is_empty() {
        return Vec::new();
    }

    let run_root: &Path = sandbox.map(MutationSandbox::path).unwrap_or(repo_path);
    let mut results: Vec<ImpactTestRun> = Vec::with_capacity(candidates.len());

    let mut by_lang: BTreeMap<String, Vec<ImpactCandidate>> = BTreeMap::new();
    for c in candidates {
        by_lang.entry(c.lang.clone()).or_default().push(c);
    }

    for (lang, group) in by_lang {
        let rem_ms = budget_ms.saturating_sub(started.elapsed().as_millis() as u64);
        if rem_ms == 0 {
            for c in group {
                results.push(ImpactTestRun {
                    test_file: c.test_file,
                    caller_module: c.caller_module,
                    hop_distance: c.hop_distance,
                    passed: false,
                    inconclusive: true,
                    exit_code: 124,
                    duration_ms: 0,
                    failure_snippet: Some(format!("Impact test budget exhausted ({}ms)", budget_ms)),
                });
            }
            continue;
        }

        let batch_files: Vec<String> = group.iter().map(|c| c.test_file.clone()).collect();
        let t0 = Instant::now();
        let outcome = runners::run_batched_impact_tests(
            run_root,
            repo_path,
            &lang,
            &batch_files,
            runners_cfg,
            rem_ms,
            sandbox,
        );
        let batch_ms = t0.elapsed().as_millis() as u64;

        match outcome {
            BatchedImpactOutcome::Sequential(per_file) => {
                let by_file: HashMap<String, (bool, i32, String, u64)> = per_file
                    .into_iter()
                    .map(|(tf, ok, code, out, dur)| (normalize_rel_path(&tf), (ok, code, out, dur)))
                    .collect();
                for c in group {
                    if let Some((ok, code, out, dur)) = by_file.get(&c.test_file) {
                        let inc = !*ok && is_inconclusive_runner_exit(&lang, *code, out);
                        let snip = if *ok {
                            None
                        } else {
                            let s = compact_failure_snippet(out);
                            if s.is_empty() { None } else { Some(s) }
                        };
                        results.push(ImpactTestRun {
                            test_file: c.test_file,
                            caller_module: c.caller_module,
                            hop_distance: c.hop_distance,
                            passed: *ok,
                            inconclusive: inc,
                            exit_code: *code,
                            duration_ms: *dur,
                            failure_snippet: snip,
                        });
                    }
                }
            }
            BatchedImpactOutcome::Batched {
                passed,
                exit_code,
                output,
            } => {
                if passed {
                    let per_ms = batch_ms / (group.len().max(1) as u64);
                    for c in group {
                        results.push(ImpactTestRun {
                            test_file: c.test_file,
                            caller_module: c.caller_module,
                            hop_distance: c.hop_distance,
                            passed: true,
                            inconclusive: false,
                            exit_code: 0,
                            duration_ms: per_ms,
                            failure_snippet: None,
                        });
                    }
                    continue;
                }

                let is_infra_err = is_inconclusive_runner_exit(&lang, exit_code, &output);
                let batch_snip = compact_failure_snippet(&output);
                if group.len() == 1 || is_infra_err {
                    for c in group {
                        results.push(ImpactTestRun {
                            test_file: c.test_file,
                            caller_module: c.caller_module,
                            hop_distance: c.hop_distance,
                            passed: false,
                            inconclusive: is_infra_err,
                            exit_code,
                            duration_ms: batch_ms,
                            failure_snippet: if batch_snip.is_empty() {
                                None
                            } else {
                                Some(batch_snip.clone())
                            },
                        });
                    }
                    continue;
                }

                // Confirmed real failure in a multi-file batch: pinpoint each file cleanly.
                // If the main budget already elapsed (e.g. cold Cargo build took >60s), grant a
                // bounded warm grace timeout instead of downgrading a proven regression to PASS!
                let mut any_real_fail = false;
                let mut group_runs: Vec<ImpactTestRun> = Vec::with_capacity(group.len());
                for c in &group {
                    let rem_i = budget_ms
                        .saturating_sub(started.elapsed().as_millis() as u64)
                        .max(WARM_PINPOINT_GRACE_MS);
                    let ti = Instant::now();
                    let (ok_i, code_i, out_i) = runners::run_test_runner_with_phase(
                        run_root,
                        repo_path,
                        &c.test_file,
                        None,
                        runners_cfg,
                        Some(rem_i),
                        RunnerPhase::Baseline,
                        sandbox,
                    );
                    let dur_i = ti.elapsed().as_millis() as u64;
                    let inc_i = !ok_i && is_inconclusive_runner_exit(&lang, code_i, &out_i);
                    if !ok_i && !inc_i {
                        any_real_fail = true;
                    }
                    let snip_i = if ok_i {
                        None
                    } else {
                        let s = compact_failure_snippet(&out_i);
                        if s.is_empty() { None } else { Some(s) }
                    };
                    group_runs.push(ImpactTestRun {
                        test_file: c.test_file.clone(),
                        caller_module: c.caller_module.clone(),
                        hop_distance: c.hop_distance,
                        passed: ok_i,
                        inconclusive: inc_i,
                        exit_code: code_i,
                        duration_ms: dur_i,
                        failure_snippet: snip_i,
                    });
                }
                // Preserve confirmed batch failure if pinpoint timed out on every candidate.
                if !any_real_fail
                    && let Some(first) = group_runs.first_mut()
                {
                    first.passed = false;
                    first.inconclusive = false;
                    first.exit_code = exit_code;
                    if !batch_snip.is_empty() {
                        first.failure_snippet = Some(batch_snip);
                    }
                }
                results.extend(group_runs);
            }
        }
    }

    results
}
