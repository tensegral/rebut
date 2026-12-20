use rebut::ast_graph::build_repo_graph_parallel;
use rebut::blueprint::generate_blueprint;
use rebut::config::rebut_dot_dir;
use rebut::doctor::run_doctor;
use rebut::graph_cache::{
    RACY_MTIME_WINDOW_SECS, file_git_log_cache_path, graph_cache_path, recent_git_commits_for_file,
};
use rebut::oracle::discover_target_specs;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const FILES_PER_LANG_SRC: usize = 51; // 51 * 4 = 204 production source files
const FILES_PER_LANG_TEST: usize = 4; // 4 * 4 = 16 test files -> 220 total source/test files
const EXPECTED_MIN_SOURCE_FILES: usize = 200;
const EXPECTED_TOTAL_CODE_FILES: usize = (FILES_PER_LANG_SRC + FILES_PER_LANG_TEST) * 4;

const DOCTOR_SLA_MS: u128 = 500;
const BLUEPRINT_SLA_MS: u128 = 50;
// Unoptimized debug profile (`cargo test` without `--release`) incurs ~3x serde/tree-sitter
// overhead on 220-file JSON deserialization; release profile enforces the strict `< 50ms` SLA
// for both library and CLI subprocess, while debug enforces a tight regression guard.
const BLUEPRINT_DEBUG_LIB_MAX_MS: u128 = 250;
const BLUEPRINT_DEBUG_CLI_MAX_MS: u128 = 300;

struct FixtureInfo {
    _temp_dir: TempDir,
    repo_root: PathBuf,
    total_code_files: usize,
    source_files: usize,
    sample_target_file: String,
    sample_target_symbol: String,
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let abs = root.join(rel);
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent).expect("create fixture parent directory");
    }
    fs::write(&abs, content).expect("write fixture file");
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_polyglot_220_fixture() -> FixtureInfo {
    let temp_dir = TempDir::new().expect("create temp dir for 220-file polyglot fixture");
    let root = temp_dir.path().to_path_buf();

    // Minimal valid config and README
    write_file(
        &root,
        "rebut.toml",
        "[project]\nmax_skill_tokens = 800\ntop_k_skills = 3\ncold_write_bounce = true\nspecs_dir = \"docs/specs\"\n\n[gate]\nmode = \"gradual\"\nenforce_on_stop = true\nspec_before_code = true\nforbid_ai_shortcuts = true\n",
    );
    write_file(
        &root,
        "README.md",
        "# Polyglot 220-File Benchmark Fixture\n\nDeterministic multi-language repository spanning Rust, Python, TypeScript, and Go.\n",
    );

    // 3 realistic skills in .agents/skills/
    write_file(
        &root,
        ".agents/skills/rust-safety/SKILL.md",
        "---\nname: rust-safety\ndescription: Enforce explicit bounds validation and Result propagation in Rust modules.\nglobs:\n  - \"src/rust_mod/**/*.rs\"\ntags: [rust, validation]\n---\n\n# Rust Safety Rules\n\n- Validate non-negative amounts before applying ledger adjustments.\n- Return `Result<i64, String>` instead of panicking on invalid inputs.\n",
    );
    write_file(
        &root,
        ".agents/skills/python-service-standards/SKILL.md",
        "---\nname: python-service-standards\ndescription: Require explicit request guards and deterministic rounding in Python services.\nglobs:\n  - \"src/py_pkg/**/*.py\"\ntags: [python, service]\n---\n\n# Python Service Standards\n\n- Always validate incoming payload bounds via `validate_request`.\n- Avoid hidden mutable defaults across service handlers.\n",
    );
    write_file(
        &root,
        ".agents/skills/polyglot-api-guards/SKILL.md",
        "---\nname: polyglot-api-guards\ndescription: Consistent quota and rate-limit guards for TypeScript and Go services.\nglobs:\n  - \"src/ts_pkg/**/*.ts\"\n  - \"pkg/go_svc/**/*.go\"\ntags: [typescript, golang, api]\n---\n\n# Polyglot API Guards\n\n- Enforce `ensure_quota` before executing downstream mutations.\n- Keep handler functions small and composable.\n",
    );

    let mut source_count = 0usize;
    let mut test_count = 0usize;

    // 1. Rust production files (51) + test files (4) = 55
    for i in 0..FILES_PER_LANG_SRC {
        let import_line = if i > 0 {
            format!(
                "use crate::rust_mod::mod_{:02}::compute_rust_{:02};\n\n",
                i - 1,
                i - 1
            )
        } else {
            String::new()
        };
        let call_expr = if i > 0 {
            format!("compute_rust_{:02}(adjusted)", i - 1)
        } else {
            "adjusted * 2".to_string()
        };
        let content = format!(
            "{import_line}pub fn validate_request_rust_{i:02}(amount: i64) -> Result<i64, String> {{\n    if amount < 0 {{\n        return Err(\"negative amount\".to_string());\n    }}\n    Ok(amount)\n}}\n\npub fn compute_rust_{i:02}(value: i64) -> i64 {{\n    let adjusted = value + {offset};\n    {call_expr}\n}}\n\npub fn handle_rust_{i:02}(amount: i64, fee: i64) -> Result<i64, String> {{\n    let checked = validate_request_rust_{i:02}(amount)?;\n    if fee < 0 {{\n        return Err(\"negative fee\".to_string());\n    }}\n    Ok(compute_rust_{i:02}(checked) - fee)\n}}\n",
            offset = (i % 7) + 1
        );
        write_file(&root, &format!("src/rust_mod/mod_{i:02}.rs"), &content);
        source_count += 1;
    }
    for i in 0..FILES_PER_LANG_TEST {
        let content = format!(
            "use crate::rust_mod::mod_{i:02}::handle_rust_{i:02};\n\n#[test]\nfn test_rust_mod_{i:02}_happy() {{\n    let out = handle_rust_{i:02}(10, 1).expect(\"valid\");\n    assert!(out > 0);\n}}\n\n#[test]\nfn test_rust_mod_{i:02}_rejects_negative() {{\n    assert!(handle_rust_{i:02}(-5, 1).is_err());\n}}\n"
        );
        write_file(&root, &format!("tests/rust_mod_{i:02}_test.rs"), &content);
        test_count += 1;
    }

    // 2. Python production files (51) + test files (4) = 55
    for i in 0..FILES_PER_LANG_SRC {
        let import_line = if i > 0 {
            format!(
                "from src.py_pkg.service_{:02} import compute_py_{:02}\n\n",
                i - 1,
                i - 1
            )
        } else {
            String::new()
        };
        let call_expr = if i > 0 {
            format!("compute_py_{:02}(adjusted)", i - 1)
        } else {
            "adjusted * 2".to_string()
        };
        let content = format!(
            "{import_line}def validate_request_py_{i:02}(amount: int) -> int:\n    if amount < 0:\n        raise ValueError(\"negative amount\")\n    return amount\n\n\ndef compute_py_{i:02}(value: int) -> int:\n    adjusted = value + {offset}\n    return {call_expr}\n\n\ndef handle_py_{i:02}(amount: int, fee: int) -> int:\n    checked = validate_request_py_{i:02}(amount)\n    if fee < 0:\n        raise ValueError(\"negative fee\")\n    return compute_py_{i:02}(checked) - fee\n",
            offset = (i % 5) + 1
        );
        write_file(&root, &format!("src/py_pkg/service_{i:02}.py"), &content);
        source_count += 1;
    }
    for i in 0..FILES_PER_LANG_TEST {
        let content = format!(
            "from src.py_pkg.service_{i:02} import handle_py_{i:02}\n\n\ndef test_py_service_{i:02}_happy():\n    assert handle_py_{i:02}(10, 1) > 0\n\n\ndef test_py_service_{i:02}_zero():\n    assert handle_py_{i:02}(0, 0) >= 0\n"
        );
        write_file(&root, &format!("tests/test_py_service_{i:02}.py"), &content);
        test_count += 1;
    }

    // 3. TypeScript production files (51) + test files (4) = 55
    for i in 0..FILES_PER_LANG_SRC {
        let import_line = if i > 0 {
            format!(
                "import {{ computeTs{prev:02} }} from \"./handler_{prev:02}\";\n\n",
                prev = i - 1
            )
        } else {
            String::new()
        };
        let call_expr = if i > 0 {
            format!("computeTs{:02}(adjusted)", i - 1)
        } else {
            "adjusted * 2".to_string()
        };
        let content = format!(
            "{import_line}export function ensureQuotaTs{i:02}(amount: number): number {{\n  if (amount < 0) {{\n    throw new Error(\"negative amount\");\n  }}\n  return amount;\n}}\n\nexport function computeTs{i:02}(value: number): number {{\n  const adjusted = value + {offset};\n  return {call_expr};\n}}\n\nexport function handleTs{i:02}(amount: number, fee: number): number {{\n  const checked = ensureQuotaTs{i:02}(amount);\n  if (fee < 0) {{\n    throw new Error(\"negative fee\");\n  }}\n  return computeTs{i:02}(checked) - fee;\n}}\n",
            offset = (i % 9) + 1
        );
        write_file(&root, &format!("src/ts_pkg/handler_{i:02}.ts"), &content);
        source_count += 1;
    }
    for i in 0..FILES_PER_LANG_TEST {
        let content = format!(
            "import {{ handleTs{i:02} }} from \"../src/ts_pkg/handler_{i:02}\";\n\nexport function testTsHandler{i:02}(): boolean {{\n  return handleTs{i:02}(10, 1) > 0;\n}}\n"
        );
        write_file(
            &root,
            &format!("tests/ts_handler_{i:02}.test.ts"),
            &content,
        );
        test_count += 1;
    }

    // 4. Go production files (51) + test files (4) = 55
    for i in 0..FILES_PER_LANG_SRC {
        let call_expr = if i > 0 {
            format!("ComputeGo{:02}(adjusted)", i - 1)
        } else {
            "adjusted * 2".to_string()
        };
        let content = format!(
            "package go_svc\n\nimport \"errors\"\n\nfunc EnsureQuotaGo{i:02}(amount int) (int, error) {{\n\tif amount < 0 {{\n\t\treturn 0, errors.New(\"negative amount\")\n\t}}\n\treturn amount, nil\n}}\n\nfunc ComputeGo{i:02}(value int) int {{\n\tadjusted := value + {offset}\n\treturn {call_expr}\n}}\n\nfunc HandleGo{i:02}(amount int, fee int) (int, error) {{\n\tchecked, err := EnsureQuotaGo{i:02}(amount)\n\tif err != nil {{\n\t\treturn 0, err\n\t}}\n\tif fee < 0 {{\n\t\treturn 0, errors.New(\"negative fee\")\n\t}}\n\treturn ComputeGo{i:02}(checked) - fee, nil\n}}\n",
            offset = (i % 6) + 1
        );
        write_file(&root, &format!("pkg/go_svc/worker_{i:02}.go"), &content);
        source_count += 1;
    }
    for i in 0..FILES_PER_LANG_TEST {
        let content = format!(
            "package go_svc\n\nimport \"testing\"\n\nfunc TestWorkerGo{i:02}(t *testing.T) {{\n\tv, err := HandleGo{i:02}(10, 1)\n\tif err != nil || v <= 0 {{\n\t\tt.Fatalf(\"unexpected result: %d, %v\", v, err)\n\t}}\n}}\n"
        );
        write_file(
            &root,
            &format!("pkg/go_svc/worker_{i:02}_test.go"),
            &content,
        );
        test_count += 1;
    }

    // Initialize real git repository with initial commit so `.git/HEAD` exists
    run_git(&root, &["init", "-q"]);
    run_git(&root, &["add", "."]);
    run_git(
        &root,
        &[
            "-c",
            "user.name=RebutBench",
            "-c",
            "user.email=bench@tensegral.local",
            "commit",
            "-q",
            "-m",
            "chore: initial 220-file polyglot benchmark fixture",
        ],
    );
    assert!(
        root.join(".git").join("HEAD").is_file(),
        ".git/HEAD must exist after initial commit"
    );

    let total_code_files = source_count + test_count;
    assert_eq!(total_code_files, EXPECTED_TOTAL_CODE_FILES);
    assert!(source_count > EXPECTED_MIN_SOURCE_FILES);

    FixtureInfo {
        _temp_dir: temp_dir,
        repo_root: root,
        total_code_files,
        source_files: source_count,
        sample_target_file: "src/rust_mod/mod_25.rs".to_string(),
        sample_target_symbol: "handle_rust_25".to_string(),
    }
}

fn rebut_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rebut")
}

fn run_rebut_cli(repo: &Path, args: &[&str]) -> (std::process::Output, Duration) {
    let start = Instant::now();
    let out = Command::new(rebut_bin())
        .args(args)
        .current_dir(repo)
        .env_remove("REBUT_STATE_DIR")
        .output()
        .expect("spawn rebut binary");
    let elapsed = start.elapsed();
    (out, elapsed)
}

fn parse_json_stdout(out: &std::process::Output, label: &str) -> Value {
    assert!(
        out.status.success(),
        "{} exited with {:?}; stderr:\n{}\nstdout:\n{}",
        label,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{} did not emit valid JSON: {}\nraw stdout:\n{}",
            label,
            e,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn wave1_polyglot_220_file_perf_benchmark_doctor_and_blueprint() {
    let fixture = build_polyglot_220_fixture();
    let repo = &fixture.repo_root;
    let repo_str = repo.to_string_lossy().to_string();

    // 0. Measure empty CLI spawn overhead baseline (`rebut --version`)
    let (ver_out, cli_spawn_baseline) = run_rebut_cli(repo, &["--version"]);
    assert!(ver_out.status.success(), "rebut --version must succeed");

    // 1. Pass 1 (Cold): build graph -> populates `.rebut/graph_cache.json`
    let cache_path = graph_cache_path(repo);
    assert!(
        !cache_path.exists(),
        "graph_cache.json must not exist before cold pass"
    );

    let graph_cold_start = Instant::now();
    let graph = build_repo_graph_parallel(repo);
    let graph_cold_ms = graph_cold_start.elapsed().as_millis();

    assert!(
        cache_path.is_file(),
        "cold pass must create {}",
        cache_path.display()
    );
    assert_eq!(cache_path, rebut_dot_dir(repo).join("graph_cache.json"));

    let file_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "File")
        .count();
    let fn_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "Function")
        .count();
    assert_eq!(
        file_nodes, fixture.total_code_files,
        "graph must index all {} polyglot source+test files",
        fixture.total_code_files
    );
    assert!(
        file_nodes > EXPECTED_MIN_SOURCE_FILES,
        "expected >{} file nodes, got {}",
        EXPECTED_MIN_SOURCE_FILES,
        file_nodes
    );
    assert!(
        fn_nodes >= fixture.source_files * 3,
        "expected >= {} function nodes, got {}",
        fixture.source_files * 3,
        fn_nodes
    );

    // Let mtimes age past RACY_MTIME_WINDOW_SECS (2s) so Pass 2 exercises true steady-state
    // FastHit caching rather than racy-mtime SHA-256 re-hashing of freshly-created files.
    thread::sleep(Duration::from_millis(RACY_MTIME_WINDOW_SECS * 1000 + 150));

    // Pass 2 (Warm): graph cache fast-path hit
    let graph_warm_start = Instant::now();
    let graph_warm = build_repo_graph_parallel(repo);
    let graph_warm_ms = graph_warm_start.elapsed().as_millis();
    assert_eq!(graph_warm.nodes.len(), graph.nodes.len());
    assert!(
        graph_warm_ms < graph_cold_ms,
        "warm graph cache ({}ms) must beat cold build ({}ms)",
        graph_warm_ms,
        graph_cold_ms
    );

    // 2. CLI `rebut doctor --json` — Pass 1 & Pass 2 (warm)
    let (doc_p1_out, doc_p1_dur) =
        run_rebut_cli(repo, &["doctor", "--path", &repo_str, "--json"]);
    let doc_p1_json = parse_json_stdout(&doc_p1_out, "rebut doctor (pass 1)");
    assert_eq!(doc_p1_json["status"], "healthy");
    assert_eq!(doc_p1_json["error_count"], 0);

    let (doc_p2_out, doc_p2_dur) =
        run_rebut_cli(repo, &["doctor", "--path", &repo_str, "--json"]);
    let doc_p2_json = parse_json_stdout(&doc_p2_out, "rebut doctor (pass 2 warm)");
    assert_eq!(doc_p2_json["status"], "healthy");
    assert_eq!(doc_p2_json["error_count"], 0);

    let doc_lib_start = Instant::now();
    let doc_lib = run_doctor(repo, false);
    let doc_lib_ms = doc_lib_start.elapsed().as_millis();
    assert_eq!(doc_lib.status, "healthy");
    assert_eq!(doc_lib.error_count, 0);

    // 3. CLI `rebut blueprint --json` — Pass 1 (populates file_git_log_cache) & Pass 2 (warm)
    let (bp_p1_out, bp_p1_dur) = run_rebut_cli(
        repo,
        &[
            "blueprint",
            "--file",
            &fixture.sample_target_file,
            "--symbol",
            &fixture.sample_target_symbol,
            "--path",
            &repo_str,
            "--json",
        ],
    );
    let bp_p1_json = parse_json_stdout(&bp_p1_out, "rebut blueprint (pass 1)");
    assert_eq!(bp_p1_json["status"], "success");
    assert_eq!(bp_p1_json["target_file"], fixture.sample_target_file);
    assert!(
        file_git_log_cache_path(repo).is_file(),
        "Pass 1 blueprint must populate HEAD-keyed file_git_log_cache.json"
    );

    let (bp_p2_out, bp_p2_dur) = run_rebut_cli(
        repo,
        &[
            "blueprint",
            "--file",
            &fixture.sample_target_file,
            "--symbol",
            &fixture.sample_target_symbol,
            "--path",
            &repo_str,
            "--json",
        ],
    );
    let bp_p2_json = parse_json_stdout(&bp_p2_out, "rebut blueprint (pass 2 warm)");
    assert_eq!(bp_p2_json["status"], "success");
    assert_eq!(bp_p2_json["target_file"], fixture.sample_target_file);
    assert!(
        bp_p2_json["skill_map"]["all_skills_summary"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["skill_id"] == "rust-safety")),
        "blueprint must match rust-safety skill for src/rust_mod/mod_25.rs; got: {}",
        bp_p2_json["skill_map"]
    );
    assert!(
        bp_p2_json["discovered_specs"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["source"] == "git_commit")),
        "warm blueprint must preserve git_commit spec from HEAD-keyed cache"
    );

    // Verify warm discover_target_specs hits HEAD-keyed cache without spawning git
    let specs_warm_start = Instant::now();
    let specs_warm = discover_target_specs(
        repo,
        &fixture.sample_target_file,
        &fixture.sample_target_symbol,
        "",
        None,
        &[],
    );
    let specs_warm_ms = specs_warm_start.elapsed().as_millis();
    assert!(
        specs_warm.iter().any(|s| s.source == "git_commit"),
        "cached discover_target_specs must return git_commit entry"
    );
    assert!(
        specs_warm_ms < 20,
        "warm discover_target_specs should hit file_git_log_cache without spawning git, took {}ms",
        specs_warm_ms
    );

    let bp_lib_start = Instant::now();
    let bp_lib = generate_blueprint(
        repo,
        &fixture.sample_target_file,
        Some(&fixture.sample_target_symbol),
        "edit",
        None,
    );
    let bp_lib_ms = bp_lib_start.elapsed().as_millis();
    assert_eq!(bp_lib.status, "success");

    // 4. Verify `rebut scan --json` functional correctness (>200 production files) on clean repo
    let (scan_out, scan_dur) = run_rebut_cli(repo, &["scan", "--path", &repo_str, "--json"]);
    let scan_json = parse_json_stdout(&scan_out, "rebut scan");
    assert_eq!(scan_json["status"], "success");
    let scanned_file_count = scan_json["changed_files"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    assert_eq!(scanned_file_count, fixture.source_files);

    // 5. Pass 3: Modify 1 of 220 files -> verify incremental cache invalidation reflects the edit
    let edited_abs = repo.join(&fixture.sample_target_file);
    let mut edited_src = fs::read_to_string(&edited_abs).expect("read target file for Pass 3 edit");
    edited_src.push_str(
        "\npub fn audit_added_fn_25(x: i64) -> i64 {\n    compute_rust_25(x) + 42\n}\n",
    );
    fs::write(&edited_abs, &edited_src).expect("write Pass 3 edited file");

    let graph_p3_start = Instant::now();
    let graph_p3 = build_repo_graph_parallel(repo);
    let graph_p3_ms = graph_p3_start.elapsed().as_millis();
    assert!(
        graph_p3
            .nodes
            .values()
            .any(|n| n.node_type == "Function" && n.name == "audit_added_fn_25"),
        "Pass 3 incremental cache invalidation must reflect newly added function `audit_added_fn_25`"
    );
    assert_eq!(
        graph_p3.nodes.len(),
        graph.nodes.len() + 1,
        "Pass 3 must add exactly 1 function node"
    );
    assert!(
        graph_p3_ms < graph_cold_ms,
        "Pass 3 1-file invalidation ({}ms) must remain faster than cold build ({}ms)",
        graph_p3_ms,
        graph_cold_ms
    );

    let (bp_p3_out, bp_p3_dur) = run_rebut_cli(
        repo,
        &[
            "blueprint",
            "--file",
            &fixture.sample_target_file,
            "--symbol",
            "audit_added_fn_25",
            "--path",
            &repo_str,
            "--json",
        ],
    );
    let bp_p3_json = parse_json_stdout(&bp_p3_out, "rebut blueprint (pass 3 after 1-file edit)");
    assert_eq!(bp_p3_json["status"], "success");
    assert_eq!(bp_p3_json["target_symbol"], "audit_added_fn_25");

    eprintln!(
        "[wave1-perf-bench] debug={} files={} (src={}) fn_nodes={} | cli_spawn={}ms | graph_cold={}ms graph_warm={}ms graph_p3_1edit={}ms | specs_warm={}ms | doctor_cli_p1={}ms doctor_cli_p2={}ms doctor_lib={}ms | blueprint_cli_p1={}ms blueprint_cli_p2={}ms blueprint_lib={}ms blueprint_p3={}ms | scan_cli={}ms",
        cfg!(debug_assertions),
        file_nodes,
        fixture.source_files,
        fn_nodes,
        cli_spawn_baseline.as_millis(),
        graph_cold_ms,
        graph_warm_ms,
        graph_p3_ms,
        specs_warm_ms,
        doc_p1_dur.as_millis(),
        doc_p2_dur.as_millis(),
        doc_lib_ms,
        bp_p1_dur.as_millis(),
        bp_p2_dur.as_millis(),
        bp_lib_ms,
        bp_p3_dur.as_millis(),
        scan_dur.as_millis(),
    );

    // Unconditional Wave 1 Exit Gate SLA assertions
    assert!(
        doc_lib_ms < DOCTOR_SLA_MS,
        "Wave 1 Exit Gate SLA violation: in-process warm doctor took {}ms (limit < {}ms)",
        doc_lib_ms,
        DOCTOR_SLA_MS
    );
    assert!(
        doc_p2_dur.as_millis() < DOCTOR_SLA_MS,
        "Wave 1 Exit Gate SLA violation: CLI warm `rebut doctor` took {}ms (limit < {}ms)",
        doc_p2_dur.as_millis(),
        DOCTOR_SLA_MS
    );

    if cfg!(debug_assertions) {
        assert!(
            bp_lib_ms < BLUEPRINT_DEBUG_LIB_MAX_MS,
            "Debug warm blueprint regression: took {}ms (debug guard < {}ms)",
            bp_lib_ms,
            BLUEPRINT_DEBUG_LIB_MAX_MS
        );
        assert!(
            bp_p2_dur.as_millis() < BLUEPRINT_DEBUG_CLI_MAX_MS,
            "Debug CLI warm `rebut blueprint` regression: took {}ms (debug guard < {}ms)",
            bp_p2_dur.as_millis(),
            BLUEPRINT_DEBUG_CLI_MAX_MS
        );
    } else {
        assert!(
            bp_lib_ms < BLUEPRINT_SLA_MS,
            "Wave 1 Exit Gate SLA violation: release in-process warm blueprint took {}ms (limit < {}ms)",
            bp_lib_ms,
            BLUEPRINT_SLA_MS
        );
        assert!(
            bp_p2_dur.as_millis() < BLUEPRINT_SLA_MS,
            "Wave 1 Exit Gate SLA violation: release CLI warm `rebut blueprint` took {}ms (limit < {}ms)",
            bp_p2_dur.as_millis(),
            BLUEPRINT_SLA_MS
        );
    }
}

#[test]
fn wave1_file_git_log_cache_head_invalidation_corrupt_recovery_and_state_dir() {
    let dir = TempDir::new().expect("tempdir");
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    write_file(&repo, "src/item.rs", "pub fn item() -> i64 { 1 }\n");

    // 1. Without `.git`, returns empty without creating cache file
    assert!(recent_git_commits_for_file(&repo, "src/item.rs", 3).is_empty());
    assert!(!file_git_log_cache_path(&repo).exists());

    // 2. Initialize git + first commit -> populates cache
    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["add", "."]);
    run_git(
        &repo,
        &[
            "-c",
            "user.name=Bench",
            "-c",
            "user.email=bench@local",
            "commit",
            "-q",
            "-m",
            "feat: initial item",
        ],
    );
    let c1 = recent_git_commits_for_file(&repo, "src/item.rs", 3);
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].1, "feat: initial item");
    assert!(file_git_log_cache_path(&repo).is_file());

    // 3. New commit changes `.git/HEAD` -> invalidates cache and surfaces new commit
    write_file(&repo, "src/item.rs", "pub fn item() -> i64 { 2 }\n");
    run_git(&repo, &["add", "."]);
    run_git(
        &repo,
        &[
            "-c",
            "user.name=Bench",
            "-c",
            "user.email=bench@local",
            "commit",
            "-q",
            "-m",
            "fix: bump item return",
        ],
    );
    let c2 = recent_git_commits_for_file(&repo, "src/item.rs", 3);
    assert_eq!(c2.len(), 2);
    assert_eq!(c2[0].1, "fix: bump item return");

    // 4. Corrupt cache JSON + REBUT_STATE_DIR isolation via CLI subprocess
    let isolated_state = dir.path().join("isolated_state");
    fs::create_dir_all(&isolated_state).unwrap();
    let corrupt_cache = isolated_state.join("file_git_log_cache.json");
    fs::write(&corrupt_cache, "{corrupt json").unwrap();

    let out = Command::new(rebut_bin())
        .env("REBUT_STATE_DIR", &isolated_state)
        .args([
            "blueprint",
            "--file",
            "src/item.rs",
            "--symbol",
            "item",
            "--path",
            &repo.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run rebut blueprint with REBUT_STATE_DIR");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[rebut][WARN][state]"),
        "corrupt file_git_log_cache.json must emit [rebut][WARN][state], got: {}",
        stderr
    );
    let repaired_raw = fs::read_to_string(&corrupt_cache).expect("read repaired cache");
    let repaired: Value = serde_json::from_str(&repaired_raw).expect("repaired valid JSON");
    assert!(repaired["files"]["src/item.rs"].is_array());
}
