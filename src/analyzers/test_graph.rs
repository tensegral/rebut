//! Tier 1A persistent test-proof binding store (`docs/specs/test_graph.json`).
//!
//! Pure persistence, lookup, unbind, and graph injection — zero intra-Layer-1 dependencies.
//! AST-backed test extraction and regression/drift audits live in Tier 1B `analyzers::test_integrity`.

use crate::foundation::audit::record_audit_event;
use crate::foundation::config::{
    RebutConfig, current_agent_role, read_specs_roots, rebut_specs_dir,
};
use crate::foundation::diag::warn;
use crate::foundation::fs_util::{FileLockGuard, atomic_write_locked};
use crate::foundation::text::{
    module_path_from_rel, normalize_rel_path, now_utc_iso8601, symbols_match,
};
pub use crate::foundation::types::is_proof_qualifying;
use crate::foundation::types::{GraphEdge, GraphNode, RepoGraph, TestProofBinding, VerifiedTestFn};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TestGraphStore {
    pub schema_version: String,
    #[serde(default)]
    pub bindings: Vec<TestProofBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived: Vec<TestProofBinding>,
}

impl Default for TestGraphStore {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            bindings: Vec::new(),
            archived: Vec::new(),
        }
    }
}

pub fn test_graph_store_path(repo_path: &Path) -> PathBuf {
    let cfg = RebutConfig::load(repo_path);
    rebut_specs_dir(repo_path, &cfg).join("test_graph.json")
}

pub fn load_test_graph_store(repo_path: &Path) -> TestGraphStore {
    let cfg = RebutConfig::load(repo_path);
    for root in read_specs_roots(repo_path, &cfg) {
        let p = root.join("test_graph.json");
        match fs::read_to_string(&p) {
            Ok(raw_json) => match serde_json::from_str::<TestGraphStore>(&raw_json) {
                Ok(parsed) => return parsed,
                Err(e) => warn(
                    "state",
                    format!("Corrupt test graph store {}: {}", p.display(), e),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn(
                "state",
                format!("Failed to read test graph store {}: {}", p.display(), e),
            ),
        }
    }
    TestGraphStore::default()
}

pub fn save_test_graph_store(repo_path: &Path, store: &TestGraphStore) -> Result<(), String> {
    let p = test_graph_store_path(repo_path);
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| format!("Failed to serialize test_graph.json: {}", e))?;
    atomic_write_locked(repo_path, ".test_graph.lock", &p, &body)
}

pub(crate) fn parse_symbol_ref(raw: &str, default_file: Option<&str>) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((f_part, s_part)) = trimmed.split_once("::") {
        let file = normalize_rel_path(f_part.strip_prefix("FILE:").unwrap_or(f_part));
        let sym = s_part
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| s_part.trim().strip_prefix("CLASS:"))
            .unwrap_or(s_part.trim())
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else if let Some(df) = default_file {
        let file = normalize_rel_path(df);
        let sym = trimmed
            .strip_prefix("FUNC:")
            .or_else(|| trimmed.strip_prefix("CLASS:"))
            .unwrap_or(trimmed)
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else {
        None
    }
}

/// Atomically upserts a pre-extracted verified test binding under `.test_graph.lock`.
#[allow(clippy::too_many_arguments)]
pub fn upsert_verified_test_binding(
    repo_path: &Path,
    canonical_target_id: String,
    norm_src: String,
    symbol_id: String,
    norm_test: String,
    verified_fns: Vec<VerifiedTestFn>,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: Option<f64>,
    ast_sha256: String,
    test_file_sha256: String,
    mutation_gate_status: Option<&str>,
) -> Result<(), String> {
    let now = now_utc_iso8601();
    let _lock = FileLockGuard::try_acquire(repo_path, ".test_graph.lock")?;
    let mut store = load_test_graph_store(repo_path);
    store.archived.retain(|a| {
        !(normalize_rel_path(&a.source_file) == norm_src
            && normalize_rel_path(&a.test_file) == norm_test
            && symbols_match(&a.symbol_id, &symbol_id))
    });

    if let Some(existing) = store.bindings.iter_mut().find(|b| {
        normalize_rel_path(&b.source_file) == norm_src
            && normalize_rel_path(&b.test_file) == norm_test
            && (b.symbol_id == symbol_id || symbols_match(&b.symbol_id, &symbol_id))
    }) {
        let next_run_count = if existing.ast_sha256 == ast_sha256 {
            existing.run_count.max(1) + 1
        } else {
            1
        };
        existing.target_id = canonical_target_id;
        existing.symbol_id = symbol_id;
        existing.verified_test_functions = verified_fns;
        existing.proof_grade = proof_grade.to_string();
        existing.mutants_killed = mutants_killed;
        existing.mutants_total = mutants_total;
        existing.mutation_score = mutation_score;
        existing.ast_sha256 = ast_sha256;
        existing.test_file_sha256 = test_file_sha256;
        existing.verified_at_utc = now;
        existing.run_count = next_run_count;
        existing.mutation_gate_status = mutation_gate_status.map(ToString::to_string);
    } else {
        store.bindings.push(TestProofBinding {
            target_id: canonical_target_id,
            source_file: norm_src,
            symbol_id,
            test_file: norm_test,
            verified_test_functions: verified_fns,
            proof_grade: proof_grade.to_string(),
            mutants_killed,
            mutants_total,
            mutation_score,
            ast_sha256,
            test_file_sha256,
            verified_at_utc: now,
            lineage_note: None,
            run_count: 1,
            mutation_gate_status: mutation_gate_status.map(ToString::to_string),
        });
    }

    save_test_graph_store(repo_path, &store)
}

pub fn get_registered_test_files(
    repo_path: &Path,
    source_file: &str,
    short_sym: Option<&str>,
) -> Vec<String> {
    let norm_src = normalize_rel_path(source_file);
    if norm_src.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for b in &store.bindings {
        if normalize_rel_path(&b.source_file) != norm_src {
            continue;
        }
        let sym_ok = match short_sym {
            Some(s) if !s.trim().is_empty() => {
                symbols_match(&b.symbol_id, s) || b.symbol_id == format!("FILE:{}", norm_src)
            }
            _ => true,
        };
        if sym_ok {
            let tf = normalize_rel_path(&b.test_file);
            if !tf.is_empty() && seen.insert(tf.clone()) {
                out.push(tf);
            }
        }
    }
    out
}

pub fn is_registered_test_file(repo_path: &Path, rel_file: &str) -> bool {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() {
        return false;
    }
    let store = load_test_graph_store(repo_path);
    store
        .bindings
        .iter()
        .any(|b| normalize_rel_path(&b.test_file) == norm)
}

pub fn list_test_graph_json(repo_path: &Path) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    let store_path = test_graph_store_path(repo_path);
    json!({
        "status": "success",
        "store_file": store_path
            .strip_prefix(repo_path)
            .unwrap_or(&store_path)
            .to_string_lossy()
            .replace('\\', "/"),
        "binding_count": store.bindings.len(),
        "archived_count": store.archived.len(),
        "bindings": store.bindings,
        "archived": store.archived,
    })
}

pub fn show_test_bindings_json(repo_path: &Path, query: &str) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    let q = query.trim();
    let q_norm = normalize_rel_path(q);
    let q_sym = q
        .rsplit("::")
        .next()
        .unwrap_or(q)
        .strip_prefix("FUNC:")
        .unwrap_or(q.rsplit("::").next().unwrap_or(q));

    let matched: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| {
            q.is_empty()
                || b.target_id == q
                || normalize_rel_path(&b.source_file) == q_norm
                || normalize_rel_path(&b.test_file) == q_norm
                || symbols_match(&b.symbol_id, q_sym)
        })
        .collect();

    json!({
        "status": if matched.is_empty() { "not_found" } else { "success" },
        "query": query,
        "count": matched.len(),
        "bindings": matched,
    })
}

pub fn unbind_test_json(
    repo_path: &Path,
    target: &str,
    test_file: &str,
    source_file: Option<&str>,
) -> serde_json::Value {
    if let Some(role) = current_agent_role()
        && !matches!(role.as_str(), "architect" | "planner")
    {
        let msg = format!(
            "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may unbind regression tests (`{}`).",
            role, target
        );
        record_audit_event(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            source_file,
            Some(target),
            &msg,
            Some(json!({ "action": "unbind_test", "role": role, "test_file": test_file })),
        );
        return json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": msg,
        });
    }

    let _lock = match FileLockGuard::try_acquire(repo_path, ".test_graph.lock") {
        Ok(g) => g,
        Err(e) => return json!({ "status": "error", "message": e }),
    };
    let mut store = load_test_graph_store(repo_path);
    let norm_test = normalize_rel_path(test_file);
    let norm_src_opt = source_file.map(normalize_rel_path).filter(|s| !s.is_empty());
    let parsed_ref = parse_symbol_ref(target, norm_src_opt.as_deref());

    let before = store.bindings.len();
    store.bindings.retain(|b| {
        let same_test = norm_test.is_empty() || normalize_rel_path(&b.test_file) == norm_test;
        let same_target = match &parsed_ref {
            Some((src, sym)) => {
                normalize_rel_path(&b.source_file) == *src && symbols_match(&b.symbol_id, sym)
            }
            None => {
                b.target_id == target
                    || symbols_match(&b.symbol_id, target)
                    || normalize_rel_path(&b.source_file) == normalize_rel_path(target)
            }
        };
        !(same_test && same_target)
    });
    let removed = before.saturating_sub(store.bindings.len());
    if removed > 0
        && let Err(e) = save_test_graph_store(repo_path, &store)
    {
        return json!({ "status": "error", "message": e });
    }
    json!({
        "status": "success",
        "removed_count": removed,
        "target": target,
        "test_file": norm_test,
    })
}

pub(crate) fn resolve_graph_target_node(
    graph: &RepoGraph,
    src_file: Option<&str>,
    sym_or_target: &str,
) -> Option<String> {
    let clean = sym_or_target.trim();
    if let Some((parsed_file, parsed_sym)) = parse_symbol_ref(clean, src_file) {
        let sym_short = parsed_sym.split('.').next_back().unwrap_or(&parsed_sym);
        if let Some(found) = graph.nodes.values().find(|n| {
            n.node_type == "Function"
                && n.defined_in.as_deref().map(normalize_rel_path).as_deref()
                    == Some(parsed_file.as_str())
                && (n.name == parsed_sym
                    || n.name.split('.').next_back().unwrap_or(&n.name) == sym_short)
        }) {
            return Some(found.id.clone());
        }
        let file_id = format!("FILE:{}", parsed_file);
        if graph.nodes.contains_key(&file_id) {
            return Some(file_id);
        }
    }

    let bare = clean
        .rsplit("::")
        .next()
        .unwrap_or(clean)
        .strip_prefix("FUNC:")
        .unwrap_or(clean.rsplit("::").next().unwrap_or(clean));
    let bare_short = bare.split('.').next_back().unwrap_or(bare);
    if let Some(found) = graph.nodes.values().find(|n| {
        n.node_type == "Function"
            && (n.name == bare || n.name.split('.').next_back().unwrap_or(&n.name) == bare_short)
    }) {
        return Some(found.id.clone());
    }

    let file_norm = normalize_rel_path(clean.strip_prefix("FILE:").unwrap_or(clean));
    let file_id = format!("FILE:{}", file_norm);
    if graph.nodes.contains_key(&file_id) {
        return Some(file_id);
    }
    None
}

/// Injects verified `TEST` nodes and `VERIFIES_SYMBOL` edges from `docs/specs/test_graph.json`.
pub fn inject_test_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return;
    }

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    for b in &store.bindings {
        let tf = normalize_rel_path(&b.test_file);
        if tf.is_empty() {
            continue;
        }
        let test_node_id = format!("TEST:{}", tf);
        let fn_list: Vec<String> = b
            .verified_test_functions
            .iter()
            .map(|f| f.name.clone())
            .collect();
        graph.nodes.insert(
            test_node_id.clone(),
            GraphNode {
                id: test_node_id.clone(),
                node_type: "TEST".to_string(),
                name: tf.clone(),
                kind: b.proof_grade.to_lowercase(),
                is_project_defined: true,
                defined_in: Some(tf.clone()),
                module: Some(module_path_from_rel(&tf)),
                start_line: b.verified_test_functions.first().map(|f| f.line_start),
                end_line: b.verified_test_functions.last().map(|f| f.line_end),
                signature: if fn_list.is_empty() {
                    Some(format!(
                        "{} ({}/{})",
                        b.proof_grade, b.mutants_killed, b.mutants_total
                    ))
                } else {
                    Some(fn_list.join(", "))
                },
            },
        );

        if let Some(dst_id) = resolve_graph_target_node(graph, Some(&b.source_file), &b.symbol_id)
            && existing_edges.insert((
                test_node_id.clone(),
                dst_id.clone(),
                "VERIFIES_SYMBOL".to_string(),
            ))
        {
            graph.edges.push(GraphEdge {
                src: test_node_id,
                dst: dst_id,
                relation: "VERIFIES_SYMBOL".to_string(),
            });
        }
    }
}
