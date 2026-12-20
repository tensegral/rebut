use rebut::ast_graph::{
    build_repo_graph_parallel, import_line_targets_file, match_import_edges_indexed,
    module_path_from_rel, parse_source_content,
};
use rebut::doctor::run_doctor_with_roots;
use rebut::graph_cache::{
    CachedFileSummary, GRAPH_CACHE_SCHEMA_VERSION, GraphCacheFile, PARSER_FINGERPRINT,
    graph_cache_path, load_or_update_graph_inputs, resolve_git_head_key,
};
use rebut::graph_rag::CodeGraphRAG;
use rebut::skill_graph::{SkillInspectionContext, add_skill_to_graph_with_roots};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn stem_of(rel: &str) -> String {
    Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

fn brute_force_import_edges(summaries: &[CachedFileSummary]) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for src in summaries {
        let src_id = format!("FILE:{}", src.rel_path);
        for imp in &src.imports {
            for dst in summaries {
                if dst.rel_path == src.rel_path {
                    continue;
                }
                let dst_mod = module_path_from_rel(&dst.rel_path);
                let dst_stem = stem_of(&dst.rel_path);
                if import_line_targets_file(imp, &src.rel_path, &dst.rel_path, &dst_mod, &dst_stem)
                {
                    out.insert((src_id.clone(), format!("FILE:{}", dst.rel_path)));
                }
            }
        }
    }
    out
}

fn make_summary(rel_path: &str, language: &str, imports: &[&str]) -> CachedFileSummary {
    CachedFileSummary {
        rel_path: rel_path.to_string(),
        language: language.to_string(),
        imports: imports.iter().map(|s| (*s).to_string()).collect(),
        classes: Vec::new(),
        class_signatures: Default::default(),
        class_uses: Default::default(),
        functions: Vec::new(),
    }
}

#[test]
fn test_w1_4_nine_language_import_index_parity_with_bruteforce() {
    let summaries = vec![
        // Python: absolute, relative, __init__.py, wildcard
        make_summary("src/pkg/__init__.py", "python", &[]),
        make_summary("src/pkg/core.py", "python", &[]),
        make_summary("src/pkg/sub/__init__.py", "python", &[]),
        make_summary("src/pkg/sub/helper.py", "python", &[]),
        make_summary(
            "src/pkg/sub/consumer.py",
            "python",
            &[
                "from . import helper",
                "from . import *",
                "from .. import core",
                "from ..core import run",
                "from pkg.sub import helper",
                "import src.pkg.core as c",
            ],
        ),
        // Rust: module file, mod.rs, braced group, std ignored
        make_summary("src/billing/mod.rs", "rust", &[]),
        make_summary("src/billing/ops.rs", "rust", &[]),
        make_summary("src/billing/tax.rs", "rust", &[]),
        make_summary(
            "src/engine.rs",
            "rust",
            &[
                "use std::collections::HashMap;",
                "use crate::billing::ops;",
                "use crate::billing::{tax};",
                "use crate::billing::something;",
            ],
        ),
        // TypeScript & JavaScript: index.ts, .mts, .cts, .cjs, non-relative
        make_summary("src/ui/index.ts", "typescript", &[]),
        make_summary("src/utils/calc.mts", "typescript", &[]),
        make_summary("src/utils/legacy.cjs", "javascript", &[]),
        make_summary("packages/shared/net.ts", "typescript", &[]),
        make_summary(
            "src/app/main.ts",
            "typescript",
            &[
                "import { Button } from '../ui';",
                "import { sum } from '../utils/calc';",
                "import { oldFn } from '../utils/legacy';",
                "import { fetchJson } from 'shared/net';",
            ],
        ),
        // Go: package directory match
        make_summary("pkg/auth/guard.go", "go", &[]),
        make_summary("pkg/auth/token.go", "go", &[]),
        make_summary(
            "cmd/server/main.go",
            "go",
            &["import \"github.com/acme/repo/pkg/auth\""],
        ),
        // Java: class import & static import
        make_summary("src/main/java/com/acme/Invoice.java", "java", &[]),
        make_summary(
            "src/main/java/com/acme/Service.java",
            "java",
            &[
                "import com.acme.Invoice;",
                "import static com.acme.Invoice.ZERO;",
            ],
        ),
        // C#: present in polyglot repo
        make_summary("src/Services/Order.cs", "csharp", &["using System;"]),
        // C / C++: quoted relative, angle bracket, .cxx
        make_summary("include/net/sock.h", "cpp", &[]),
        make_summary("src/core/vec.hpp", "cpp", &[]),
        make_summary(
            "src/core/engine.cxx",
            "cpp",
            &[
                "#include \"vec.hpp\"",
                "#include <net/sock.h>",
                "#include \"../../include/net/sock.h\"",
            ],
        ),
    ];

    let indexed: BTreeSet<(String, String)> =
        match_import_edges_indexed(&summaries).into_iter().collect();
    let expected = brute_force_import_edges(&summaries);

    assert_eq!(
        indexed, expected,
        "O(N) candidate index must match brute-force import_line_targets_file edge-for-edge"
    );

    // Spot-check key language edges are genuinely present
    assert!(indexed.contains(&(
        "FILE:src/pkg/sub/consumer.py".to_string(),
        "FILE:src/pkg/sub/helper.py".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/pkg/sub/consumer.py".to_string(),
        "FILE:src/pkg/core.py".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/engine.rs".to_string(),
        "FILE:src/billing/mod.rs".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/engine.rs".to_string(),
        "FILE:src/billing/ops.rs".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/engine.rs".to_string(),
        "FILE:src/billing/tax.rs".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/app/main.ts".to_string(),
        "FILE:src/ui/index.ts".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/app/main.ts".to_string(),
        "FILE:src/utils/calc.mts".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/app/main.ts".to_string(),
        "FILE:src/utils/legacy.cjs".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:cmd/server/main.go".to_string(),
        "FILE:pkg/auth/guard.go".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/main/java/com/acme/Service.java".to_string(),
        "FILE:src/main/java/com/acme/Invoice.java".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/core/engine.cxx".to_string(),
        "FILE:src/core/vec.hpp".to_string()
    )));
    assert!(indexed.contains(&(
        "FILE:src/core/engine.cxx".to_string(),
        "FILE:include/net/sock.h".to_string()
    )));
}

#[test]
fn test_w1_4_graph_cache_hit_invalidation_add_delete_and_compact_storage() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();

    fs::write(
        repo.join("src/a.py"),
        r#"def alpha(x: int) -> int:
    """UNIQUE_DOCSTRING_BLOB_DO_NOT_CACHE"""
    unique_body_marker = "UNIQUE_SOURCE_BLOB_DO_NOT_CACHE"
    return x + len(unique_body_marker)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/b.py"),
        "from src.a import alpha\n\ndef beta(y: int) -> int:\n    return alpha(y)\n",
    )
    .unwrap();

    // 1. Cold build populates graph_cache.json without source/docstring blobs
    let g1 = build_repo_graph_parallel(repo);
    assert!(g1.nodes.contains_key("FUNC:alpha"));
    assert!(g1.nodes.contains_key("FUNC:beta"));

    let cache_p = graph_cache_path(repo);
    assert!(cache_p.is_file(), "graph_cache.json must be written");
    let raw_cache = fs::read_to_string(&cache_p).unwrap();
    assert!(
        !raw_cache.contains("UNIQUE_DOCSTRING_BLOB_DO_NOT_CACHE"),
        "cache must omit docstring blobs"
    );
    assert!(
        !raw_cache.contains("UNIQUE_SOURCE_BLOB_DO_NOT_CACHE"),
        "cache must omit function source blobs"
    );
    let parsed_cache: GraphCacheFile = serde_json::from_str(&raw_cache).unwrap();
    assert_eq!(parsed_cache.schema_version, GRAPH_CACHE_SCHEMA_VERSION);
    assert_eq!(parsed_cache.rebut_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed_cache.parser_fingerprint, PARSER_FINGERPRINT);
    assert_eq!(parsed_cache.files.len(), 2);

    // 2. Second unchanged call hits cache with ZERO write fast path
    let src_files = vec![
        (repo.join("src/a.py"), "src/a.py".to_string(), "python".to_string()),
        (repo.join("src/b.py"), "src/b.py".to_string(), "python".to_string()),
    ];
    let second = load_or_update_graph_inputs(repo, &src_files);
    assert_eq!(second.stats.hits, 2);
    assert_eq!(second.stats.misses, 0);
    assert!(!second.stats.wrote_cache, "unchanged repo must skip cache write");

    // 3. Add a colliding function in src/c.py -> RAM relinking disambiguates IDs
    fs::write(
        repo.join("src/c.py"),
        "def alpha(z: int) -> int:\n    return z * 2\n",
    )
    .unwrap();
    let g2 = build_repo_graph_parallel(repo);
    assert!(g2.nodes.contains_key("FUNC:src/a.py::alpha"));
    assert!(g2.nodes.contains_key("FUNC:src/c.py::alpha"));
    assert!(!g2.nodes.contains_key("FUNC:alpha"));

    // 4. Delete src/c.py -> removed from cache and RAM relinking restores short ID
    fs::remove_file(repo.join("src/c.py")).unwrap();
    let g3 = build_repo_graph_parallel(repo);
    assert!(g3.nodes.contains_key("FUNC:alpha"));
    assert!(!g3.nodes.contains_key("FILE:src/c.py"));
    let cache_after_del: GraphCacheFile =
        serde_json::from_str(&fs::read_to_string(&cache_p).unwrap()).unwrap();
    assert_eq!(cache_after_del.files.len(), 2);
}

#[test]
fn test_w1_4_racy_mtime_window_catches_same_size_edit_via_sha256() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    let fpath = repo.join("src/racy.py");

    // Same exact byte length for before and after!
    let v1 = "def first_fn(x: int) -> int:\n    return x + 1\n";
    let v2 = "def secnd_fn(x: int) -> int:\n    return x + 1\n";
    assert_eq!(v1.len(), v2.len());

    fs::write(&fpath, v1).unwrap();
    let g1 = build_repo_graph_parallel(repo);
    assert!(g1.nodes.contains_key("FUNC:first_fn"));

    // Overwrite immediately (inside the 2s racy-mtime window) with identical byte size
    fs::write(&fpath, v2).unwrap();
    let g2 = build_repo_graph_parallel(repo);
    assert!(
        g2.nodes.contains_key("FUNC:secnd_fn"),
        "racy-mtime SHA-256 fallback must detect same-size edit within 2s window"
    );
    assert!(!g2.nodes.contains_key("FUNC:first_fn"));
}

#[test]
fn test_w1_4_corrupt_cache_json_and_version_mismatch_rebuild_gracefully() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/ok.py"), "def healthy() -> int:\n    return 1\n").unwrap();

    // Seed corrupt JSON
    let cache_p = graph_cache_path(repo);
    fs::create_dir_all(cache_p.parent().unwrap()).unwrap();
    fs::write(&cache_p, "{corrupt json").unwrap();

    // Run CLI binary to verify stderr warning on corrupt cache JSON + clean rebuild
    let bin = env!("CARGO_BIN_EXE_rebut");
    let out = Command::new(bin)
        .args(["impact", "--target", "FUNC:healthy", "--json", "--path"])
        .arg(repo)
        .output()
        .expect("run rebut graph");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[rebut][WARN][state]"),
        "corrupt graph cache must emit [rebut][WARN][state], got: {}",
        stderr
    );

    // Cache file must now be repaired and valid JSON
    let repaired: GraphCacheFile =
        serde_json::from_str(&fs::read_to_string(&cache_p).unwrap()).unwrap();
    assert_eq!(repaired.schema_version, GRAPH_CACHE_SCHEMA_VERSION);
    assert!(repaired.files.contains_key("src/ok.py"));

    // Mutate parser_fingerprint to force graceful invalidation rebuild
    let mut bad_fp = repaired;
    bad_fp.parser_fingerprint = "stale_fingerprint".to_string();
    fs::write(&cache_p, serde_json::to_string(&bad_fp).unwrap()).unwrap();

    let g = build_repo_graph_parallel(repo);
    assert!(g.nodes.contains_key("FUNC:healthy"));
    let rebuilt: GraphCacheFile =
        serde_json::from_str(&fs::read_to_string(&cache_p).unwrap()).unwrap();
    assert_eq!(rebuilt.parser_fingerprint, PARSER_FINGERPRINT);
}

#[test]
fn test_w1_4_rebut_state_dir_isolation_for_graph_cache() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let state_dir = dir.path().join("isolated_state");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_rebut");
    let out = Command::new(bin)
        .env("REBUT_STATE_DIR", &state_dir)
        .args(["impact", "--target", "FUNC:add", "--json", "--path"])
        .arg(&repo)
        .output()
        .expect("run rebut graph with REBUT_STATE_DIR");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        state_dir.join("graph_cache.json").is_file(),
        "graph_cache.json must be written into REBUT_STATE_DIR"
    );
    assert!(
        !repo.join(".rebut").exists(),
        "repo/.rebut must NOT be created when REBUT_STATE_DIR is set"
    );
}

#[test]
fn test_w1_4_git_commit_cache_keyed_by_head_and_filters_deleted_nodes() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/live.py"), "def live() -> int:\n    return 1\n").unwrap();
    fs::write(repo.join("src/gone.py"), "def gone() -> int:\n    return 2\n").unwrap();

    // Without .git, resolve_git_head_key is None and skips gracefully
    assert!(resolve_git_head_key(repo).is_none());

    // Initialize git repo and commit both files
    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(repo)
            .output()
            .expect("git command");
        assert!(
            status.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&status.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "dev@example.com"]);
    run_git(&["config", "user.name", "Dev One"]);
    run_git(&["add", "src/live.py", "src/gone.py"]);
    run_git(&["commit", "-m", "initial commit"]);

    let head1 = resolve_git_head_key(repo);
    assert!(head1.is_some());

    // Delete src/gone.py in working tree before building graph
    fs::remove_file(repo.join("src/gone.py")).unwrap();

    let g1 = build_repo_graph_parallel(repo);
    assert!(
        g1.edges
            .iter()
            .any(|e| e.relation == "modifies" && e.dst == "FILE:src/live.py"),
        "live file must retain git modifies edge"
    );
    assert!(
        !g1.edges
            .iter()
            .any(|e| e.relation == "modifies" && e.dst == "FILE:src/gone.py"),
        "deleted file must be filtered out of cached git modifies edges"
    );

    // Second load with same HEAD hits git cache with zero write
    let src_files = vec![(
        repo.join("src/live.py"),
        "src/live.py".to_string(),
        "python".to_string(),
    )];
    let hit = load_or_update_graph_inputs(repo, &src_files);
    assert!(hit.stats.git_cache_hit);
    assert!(!hit.stats.wrote_cache);

    // New commit changes HEAD key and refreshes cached commits
    fs::write(repo.join("src/live.py"), "def live() -> int:\n    return 99\n").unwrap();
    run_git(&["add", "src/live.py"]);
    run_git(&["commit", "-m", "second commit"]);
    let head2 = resolve_git_head_key(repo);
    assert_ne!(head1, head2);

    let miss = load_or_update_graph_inputs(repo, &src_files);
    assert!(!miss.stats.git_cache_hit);
    assert_eq!(miss.git_commits.len(), 2);
}

#[test]
fn test_w1_4_build_adjacency_and_weighted_callgraph_bfs() {
    let dir = tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/chain.py"),
        r#"def leaf(x: int) -> int:
    return x + 1

def mid(x: int) -> int:
    return leaf(x)

def top(x: int) -> int:
    return mid(x)
"#,
    )
    .unwrap();

    let graph = build_repo_graph_parallel(repo);
    let adj = graph.build_adjacency();
    assert!(
        adj.outgoing_edges("FUNC:top")
            .iter()
            .any(|e| e.dst == "FUNC:mid" && e.relation == "calls")
    );
    assert!(
        adj.incoming_edges("FUNC:leaf")
            .iter()
            .any(|e| e.src == "FUNC:mid" && e.relation == "calls")
    );

    let attn = CodeGraphRAG::extract_subgraph_attention(repo, "FUNC:top", 3, 6, "topological");
    assert_eq!(attn.engine, "weighted_callgraph_bfs");
    assert!(attn.attended_nodes.iter().any(|n| n.symbol == "FUNC:mid"));
    assert!(attn.attended_nodes.iter().any(|n| n.symbol == "FUNC:leaf"));
}

#[test]
fn test_w1_4_skill_inspection_context_reused_and_doctor_preserves_global_roots() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let global_root = dir.path().join("global_skills");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(global_root.join("sync-only")).unwrap();
    fs::create_dir_all(global_root.join("async-only")).unwrap();

    fs::write(
        global_root.join("sync-only/SKILL.md"),
        "---\nname: sync-only\ndescription: Enforce sync IO\nconflicts_with: [async-only]\n---\nAlways use synchronous blocking calls; never use async.\n",
    )
    .unwrap();
    fs::write(
        global_root.join("async-only/SKILL.md"),
        "---\nname: async-only\ndescription: Enforce async IO\n---\nAlways use async/await; never block the event loop.\n",
    )
    .unwrap();

    fs::write(
        repo.join("src/pay.py"),
        "def charge(amount: int) -> int:\n    return amount\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/refund.py"),
        "def refund(amount: int) -> int:\n    return amount\n",
    )
    .unwrap();

    // Register & bind both global skills to src/pay.py using custom global_root
    let r1 = add_skill_to_graph_with_roots(
        &repo,
        "sync-only",
        false,
        Some("src/pay.py"),
        None,
        Some("explicit test binding"),
        std::slice::from_ref(&global_root),
    );
    assert_eq!(r1["status"], "success", "{}", r1);
    let r2 = add_skill_to_graph_with_roots(
        &repo,
        "async-only",
        false,
        Some("src/pay.py"),
        None,
        Some("explicit test binding"),
        std::slice::from_ref(&global_root),
    );
    assert_eq!(r2["status"], "success", "{}", r2);

    // Reusable SkillInspectionContext honors global_roots across multiple files
    let ctx = SkillInspectionContext::with_global_roots(&repo, Some(std::slice::from_ref(&global_root)));
    let pay_insp = ctx.inspect_target("src/pay.py", None);
    let bound_ids: Vec<&str> = pay_insp
        .file_bound_skills
        .iter()
        .map(|s| s.skill_id.as_str())
        .collect();
    assert!(bound_ids.contains(&"sync-only"), "got {:?}", bound_ids);
    assert!(bound_ids.contains(&"async-only"), "got {:?}", bound_ids);

    let refund_insp = ctx.inspect_target("src/refund.py", None);
    assert!(refund_insp.file_bound_skills.is_empty());

    // doctor must preserve global_roots when checking SKILL_CONFLICT!
    let report = run_doctor_with_roots(&repo, false, Some(std::slice::from_ref(&global_root)));
    assert!(
        report.issues.iter().any(|i| i.code == "SKILL_CONFLICT"),
        "doctor must detect SKILL_CONFLICT for skills discovered from custom global_roots: {:?}",
        report.issues
    );
}

#[test]
fn test_w1_4_parse_source_content_populates_cached_summary() {
    let parsed = parse_source_content(
        "def f(x: int) -> int:\n    \"\"\"doc\"\"\"\n    return x\n",
        "src/f.py",
        "python",
    );
    let cached = CachedFileSummary::from_parsed(&parsed);
    assert_eq!(cached.rel_path, "src/f.py");
    assert_eq!(cached.functions.len(), 1);
    assert_eq!(cached.functions[0].name, "f");
}
