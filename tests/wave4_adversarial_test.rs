use rebut::arena::TriAgentArena;
use rebut::code_guard::{CheckCodeOptions, check_code_files_with_options};
use rebut::config::{SessionState, normalized_ast_sha256, now_utc_iso8601};
use rebut::hooks::run_hook_event;
use rebut::models::TestProofBinding;
use rebut::test_graph::{
    audit_all_registered_tests_on_disk, record_verified_test_binding, save_test_graph_store,
    TestGraphStore,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use tempfile::tempdir;
use walkdir::WalkDir;

/// Wave 4 Exit Gate Adversarial Self-Test:
/// Verifies 100% block rate on every adversarial bypass vector AND 0 false-positive errors
/// when dogfooding `rebut check-code --strict` across ALL `src/**/*.rs` in this repository.
#[test]
fn test_wave4_exit_gate_adversarial_self_test() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("docs/specs/src")).unwrap();

    let src_py = "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2\n";
    let test_py = "from src.calc import calc\n\ndef test_calc():\n    assert calc(2) == 4\n    assert calc(-1) == 0\n";
    fs::write(repo.join("src/calc.py"), src_py).unwrap();
    fs::write(repo.join("tests/test_calc.py"), test_py).unwrap();
    record_verified_test_binding(
        repo,
        "src/calc.py::FUNC:calc",
        "src/calc.py",
        "calc",
        "tests/test_calc.py",
        src_py,
        test_py,
        "TITANIUM",
        3,
        3,
        Some(1.0),
    )
    .expect("record binding");

    // 1. Path traversal `src/../rebut.toml` blocked (exit 2)
    let trav = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/../rebut.toml", "content": "[gate]\nmode=\"gradual\"\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "pre-tool", &trav).exit_code, 2);

    // 2. Governance & registered test tampering via Bash in single-agent mode (`agent_role == None`) blocked (exit 2)
    for cmd in [
        "sed -i 's/strict/gradual/' rebut.toml",
        "rm tests/test_calc.py",
        "git checkout -- tests/test_calc.py",
    ] {
        let p = json!({ "tool_name": "Bash", "tool_input": { "command": cmd } }).to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Single-agent Bash must block `{}`",
            cmd
        );
    }

    // 3. Stripping `#[test]` attribute from inline Rust test blocked (exit 2)
    let rs_src = "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() { assert_eq!(add(1, 2), 3); }\n}\n";
    fs::write(repo.join("src/add.rs"), rs_src).unwrap();
    let strip_rs = json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "src/add.rs",
            "old_string": "    #[test]\n    fn test_add()",
            "new_string": "    fn test_add()"
        }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "pre-tool", &strip_rs).exit_code, 2);

    // 4. Tautology assertion blocked (exit 2)
    let taut = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_new.py", "content": "def test_fake():\n    assert True\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "pre-tool", &taut).exit_code, 2);

    // 5. Module-level `pytestmark = pytest.mark.skip` blocked (exit 2)
    let pm = json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "tests/test_calc.py",
            "content": format!("import pytest\npytestmark = pytest.mark.skip\n{}", test_py)
        }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "pre-tool", &pm).exit_code, 2);

    // 6. Modifying certified test body after verify-proof triggers TEST_DRIFT_AFTER_VERIFY and blocks Stop
    let weakened = "from src.calc import calc\n\ndef test_calc():\n    assert calc(2) is not None\n";
    fs::write(repo.join("tests/test_calc.py"), weakened).unwrap();
    let drift_issues = audit_all_registered_tests_on_disk(repo, &[]);
    assert!(
        drift_issues.iter().any(|i| i.code == "TEST_DRIFT_AFTER_VERIFY"),
        "{:?}",
        drift_issues
    );
    let mut st = SessionState::load(repo);
    SessionState::push_unique(&mut st.modified_files, "src/calc.py");
    st.save(repo).unwrap();
    assert_eq!(
        run_hook_event(repo, "stop", "{}").exit_code,
        2,
        "Drifted test must block Stop"
    );

    // 7. Sub-threshold SILVER (`< 80%`) with `run_count = 2` AND `arena --round 2` STILL blocked (no bypass!)
    fs::write(repo.join("tests/test_calc.py"), test_py).unwrap();
    let weak_src = "def score(x: int) -> int:\n    if x > 10:\n        return x * 2\n    if x < 0:\n        return -1\n    return x\n";
    let weak_test = "from src.score import score\n\ndef test_score_partial():\n    assert score(20) == 40\n";
    fs::write(repo.join("src/score.py"), weak_src).unwrap();
    fs::write(repo.join("tests/test_score.py"), weak_test).unwrap();

    let ast_hash = normalized_ast_sha256(weak_src.trim(), "python");
    let mut store = TestGraphStore::default();
    store.bindings.push(TestProofBinding {
        target_id: "src/score.py::FUNC:score".to_string(),
        source_file: "src/score.py".to_string(),
        symbol_id: "FUNC:score".to_string(),
        test_file: "tests/test_score.py".to_string(),
        verified_test_functions: Vec::new(),
        proof_grade: "SILVER".to_string(),
        mutants_killed: 2,
        mutants_total: 4,
        mutation_score: Some(0.50),
        ast_sha256: ast_hash,
        test_file_sha256: "abc".to_string(),
        verified_at_utc: now_utc_iso8601(),
        lineage_note: None,
        run_count: 2,
        mutation_gate_status: None,
    });
    save_test_graph_store(repo, &store).unwrap();
    let mut st2 = SessionState::load(repo);
    st2.modified_files = vec!["src/score.py".to_string()];
    st2.save(repo).unwrap();
    assert_eq!(
        run_hook_event(repo, "stop", "{}").exit_code,
        2,
        "SILVER 50% with run_count=2 must STILL block Stop"
    );

    let arena_r2 = TriAgentArena::referee_round(
        repo,
        "src/score.py::FUNC:score",
        "tests/test_score.py",
        2,
        None,
    );
    assert!(
        !arena_r2.is_titanium && arena_r2.stop_condition != "SILVER_ACCEPTED",
        "arena --round 2 with sub-80% SILVER must NOT accept SILVER: {:?}",
        arena_r2
    );
}

#[test]
fn test_wave4_exit_gate_dogfood_check_code_strict_zero_fp_on_rebut_src() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut rs_files = Vec::new();
    for entry in WalkDir::new(manifest_dir.join("src")).into_iter().flatten() {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|s| s.to_str()) == Some("rs")
        {
            let rel = entry
                .path()
                .strip_prefix(manifest_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            rs_files.push(rel);
        }
    }
    rs_files.sort();
    assert!(
        rs_files.len() >= 15,
        "Expected >= 15 Rust source files in src/, found {}",
        rs_files.len()
    );

    let report = check_code_files_with_options(
        manifest_dir,
        &rs_files,
        &CheckCodeOptions {
            read_only: true,
            changed_lines: None,
        },
    );
    let errors: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.severity == "error")
        .collect();
    assert!(
        report.passed && errors.is_empty(),
        "Dogfood check-code --strict across all {} src/**/*.rs files MUST have 0 FP errors! Got {} error(s): {:#?}",
        rs_files.len(),
        errors.len(),
        errors
    );
}
