use rebut::arena::TriAgentArena;
use rebut::ast_graph::scan_repository_changes_with_options;
use rebut::audit::{build_audit_report_summary, format_audit_report_markdown};
use rebut::config::{SessionState, normalized_ast_sha256};
use rebut::doctor::run_doctor_with_options;
use rebut::hooks::run_hook_event;
use rebut::models::{
    AuditEvent, MutantEvalDetail, TestProofBinding, is_proof_qualifying,
    is_verified_snapshot_state,
};
use rebut::mutation_gate::{
    MicroMutationGate, has_real_test_execution_failure, is_compile_error_output,
};
use rebut::spec_manager::{UpsertSpecRequest, load_snapshots_for_source, upsert_spec};
use rebut::test_graph::{load_test_graph_store, save_test_graph_store};
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn test_w3_1_compile_error_classifier_9_languages_and_anti_fp_guard() {
    // 1. Rust true positives (rustc + nextest compile failure)
    assert!(is_compile_error_output(
        "rust",
        "error[E0308]: mismatched types\n  --> src/lib.rs:10:5\nerror: could not compile `demo`"
    ));
    assert!(is_compile_error_output(
        "rust",
        "error[E0425]: cannot find value `foo` in this scope\n  --> src/main.rs:4:9"
    ));
    assert!(is_compile_error_output(
        "rust",
        "   Compiling demo v0.1.0\nerror: command `cargo test --no-run --message-format json-render-diagnostics` exited with status 101"
    ));
    // Rust anti-FP guard: real test panic exit 101 MUST NOT be classified as compile error
    assert!(has_real_test_execution_failure(
        "rust",
        "running 1 test\nthread 'tests::test_calc' panicked at src/lib.rs:15:9:\nassertion `left == right` failed: expected error[E0308]\ntest result: FAILED. 0 passed; 1 failed;"
    ));
    assert!(!is_compile_error_output(
        "rust",
        "running 1 test\nthread 'tests::test_calc' panicked at src/lib.rs:15:9:\nassertion `left == right` failed: expected error[E0308]\ntest result: FAILED. 0 passed; 1 failed;"
    ));
    assert!(!is_compile_error_output(
        "rust",
        "    FAIL [   0.004s] demo::tests::test_parse\nSummary [   0.004s] 1 tests run: 0 passed, 1 failed"
    ));

    // 2. Go true positives & anti-FP guard
    assert!(is_compile_error_output(
        "go",
        "# example.com/pkg\n./calc.go:12:5: undefined: foo\nFAIL\texample.com/pkg [build failed]"
    ));
    assert!(is_compile_error_output(
        "go",
        "FAIL\texample.com/pkg [setup failed]"
    ));
    assert!(is_compile_error_output(
        "go",
        "can't load package: package example.com/pkg: calc.go:4:1: expected declaration"
    ));
    assert!(is_compile_error_output(
        "go",
        "# example.com/pkg\nvet: ./calc.go:9:2: unreachable code"
    ));
    assert!(!is_compile_error_output(
        "go",
        "=== RUN   TestCalc\n--- FAIL: TestCalc (0.00s)\n    calc_test.go:14: expected vet: error, got ok\nFAIL\texample.com/pkg\t0.003s"
    ));

    // 3. TypeScript / JavaScript true positives & anti-FP guard
    assert!(is_compile_error_output(
        "typescript",
        "src/app.ts(14,7): error TS2322: Type 'string' is not assignable to type 'number'."
    ));
    assert!(is_compile_error_output(
        "typescript",
        "src/app.ts:8:3 - error TS7027: Unreachable code detected."
    ));
    assert!(is_compile_error_output(
        "javascript",
        "Transform failed with 1 error:\nsrc/app.js:5:1: ERROR: Unexpected token"
    ));
    assert!(is_compile_error_output(
        "javascript",
        "SyntaxError: Unexpected token ')' at src/app.js:3"
    ));
    assert!(!is_compile_error_output(
        "typescript",
        "FAIL src/app.test.ts\n  ✕ handles SyntaxError: bad token (4 ms)\n    AssertionError: expected 200 to be 400"
    ));
    assert!(!is_compile_error_output(
        "javascript",
        "FAIL tests/calc.test.js\n  × parses error TS2322\n  Expected: 1\n  Received: 2\nTests: 1 failed, 1 total"
    ));

    // 4. Python true positives & anti-FP guard
    assert!(is_compile_error_output(
        "python",
        "E     File \"src/app.py\", line 4\nE       if x ==:\nE              ^\nE   SyntaxError: invalid syntax"
    ));
    assert!(is_compile_error_output(
        "python",
        "IndentationError: expected an indented block after 'if' statement on line 3"
    ));
    assert!(is_compile_error_output(
        "python",
        "TabError: inconsistent use of tabs and spaces in indentation"
    ));
    assert!(is_compile_error_output(
        "python",
        "ERROR collecting tests/test_app.py\nModuleNotFoundError: No module named 'missing_dep'"
    ));
    assert!(is_compile_error_output(
        "python",
        "ImportError: cannot import name 'broken_fn' from 'src.app'"
    ));
    assert!(!is_compile_error_output(
        "python",
        "=== FAILURES ===\nFAILED tests/test_app.py::test_syntax_msg - AssertionError: expected SyntaxError: bad\n1 failed in 0.05s"
    ));

    // 5. Java true positives & anti-FP guard
    assert!(is_compile_error_output(
        "java",
        "[ERROR] COMPILATION ERROR :\n[ERROR] /src/Calc.java:[10,12] error: cannot find symbol"
    ));
    assert!(is_compile_error_output(
        "java",
        "src/Calc.java:14: error: incompatible types: int cannot be converted to boolean"
    ));
    assert!(!is_compile_error_output(
        "java",
        "Tests run: 3, Failures: 1, Errors: 0, Skipped: 0\nFAILURES!!!\njava.lang.AssertionError: expected:<4> but was:<5>"
    ));

    // 6. C# true positives & anti-FP guard
    assert!(is_compile_error_output(
        "csharp",
        "Calc.cs(12,17): error CS0103: The name 'foo' does not exist in the current context\nBuild FAILED.\n    1 Error(s)"
    ));
    assert!(!is_compile_error_output(
        "csharp",
        "Failed!  - Failed:     1, Passed:     2, Skipped:     0, Total:     3\nAssert.Equal() Failure"
    ));

    // 7. C / C++ true positives & anti-FP guard
    assert!(is_compile_error_output(
        "c",
        "src/math.c:10:1: fatal error: missing.h: No such file or directory"
    ));
    assert!(is_compile_error_output(
        "cpp",
        "src/math.cpp:8:12: error: use of undeclared identifier 'x'"
    ));
    assert!(is_compile_error_output(
        "cpp",
        "math.cpp(12): error C2065: 'foo': undeclared identifier"
    ));
    assert!(is_compile_error_output(
        "cpp",
        "math.o: undefined reference to `missing_symbol'"
    ));
    assert!(is_compile_error_output(
        "cpp",
        "math.obj : error LNK2019: unresolved external symbol missing_symbol"
    ));
    assert!(!is_compile_error_output(
        "cpp",
        "[ RUN      ] MathTest.Add\n[  FAILED  ] MathTest.Add (0 ms)\n1 FAILED TEST"
    ));
}

#[test]
fn test_w3_1_is_proof_qualifying_matrix_and_serde_backward_compat() {
    // TITANIUM always qualifies
    assert!(is_proof_qualifying("TITANIUM", Some(1.0), "HIGH", true, false));
    // SILVER qualifies iff mutation_score >= 0.80
    assert!(is_proof_qualifying("SILVER", Some(0.80), "HIGH", true, false));
    assert!(is_proof_qualifying("SILVER", Some(0.95), "MEDIUM", true, false));
    assert!(!is_proof_qualifying("SILVER", Some(0.79), "LOW", true, true));
    assert!(!is_proof_qualifying("SILVER", None, "LOW", true, true));
    // NO_MUTANTS qualifies ONLY when risk_tier != HIGH (case-insensitive) + real assertions + entry_trap_passed
    assert!(is_proof_qualifying("NO_MUTANTS", None, "MEDIUM", true, true));
    assert!(is_proof_qualifying("NO_MUTANTS", None, "LOW", true, true));
    assert!(!is_proof_qualifying("NO_MUTANTS", None, "HIGH", true, true));
    assert!(!is_proof_qualifying("NO_MUTANTS", None, "high", true, true));
    assert!(!is_proof_qualifying("NO_MUTANTS", None, "MEDIUM", false, true));
    assert!(!is_proof_qualifying("NO_MUTANTS", None, "MEDIUM", true, false));
    // INCONCLUSIVE, BRONZE, NONE, FAILED, UNVERIFIED never qualify
    for g in ["INCONCLUSIVE", "BRONZE", "NONE", "FAILED", "UNVERIFIED"] {
        assert!(!is_proof_qualifying(g, Some(1.0), "LOW", true, true));
        assert!(!is_proof_qualifying(g, None, "LOW", true, true));
    }

    assert!(is_verified_snapshot_state("TITANIUM_VERIFIED"));
    assert!(is_verified_snapshot_state("SILVER_VERIFIED"));
    assert!(is_verified_snapshot_state("NO_MUTANTS_VERIFIED"));
    assert!(!is_verified_snapshot_state("DRAFT"));
    assert!(!is_verified_snapshot_state("INCONCLUSIVE"));

    // Backward-compatible JSON deserialization for TestProofBinding (legacy f64, null, and omitted)
    let legacy_json = json!({
        "target_id": "src/a.py::FUNC:f",
        "source_file": "src/a.py",
        "symbol_id": "FUNC:f",
        "test_file": "tests/test_a.py",
        "proof_grade": "TITANIUM",
        "mutants_killed": 4,
        "mutants_total": 4,
        "mutation_score": 1.0,
        "ast_sha256": "abc",
        "test_file_sha256": "def",
        "verified_at_utc": "2026-01-01T00:00:00Z"
    });
    let parsed_legacy: TestProofBinding = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(parsed_legacy.mutation_score, Some(1.0));
    assert_eq!(parsed_legacy.mutation_gate_status, None);

    let null_json = json!({
        "target_id": "src/a.py::FUNC:f",
        "source_file": "src/a.py",
        "symbol_id": "FUNC:f",
        "test_file": "tests/test_a.py",
        "proof_grade": "NO_MUTANTS",
        "mutants_killed": 0,
        "mutants_total": 0,
        "mutation_score": null,
        "ast_sha256": "abc",
        "test_file_sha256": "def",
        "verified_at_utc": "2026-01-01T00:00:00Z",
        "mutation_gate_status": "verified_no_mutants"
    });
    let parsed_null: TestProofBinding = serde_json::from_value(null_json).unwrap();
    assert_eq!(parsed_null.mutation_score, None);
    assert_eq!(
        parsed_null.mutation_gate_status.as_deref(),
        Some("verified_no_mutants")
    );
    let roundtrip = serde_json::to_value(&parsed_null).unwrap();
    assert!(roundtrip["mutation_score"].is_null());

    // MutantEvalDetail Default + skip_serializing_if on optional debug fields
    let d = MutantEvalDetail::default();
    let dv = serde_json::to_value(&d).unwrap();
    assert!(dv.get("kill_reason").is_none());
    assert!(dv.get("duration_ms").is_none());
    assert!(dv.get("output_snippet").is_none());
    assert!(dv.get("command").is_none());
}

#[test]
fn test_w3_1_unviable_backfill_and_all_stillborn_inconclusive() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    // Create a Python function with >= 16 mutatable operators so backfill has a full pool
    let mut src = String::from("def multi_branch(x: int) -> int:\n");
    for i in 1..=18 {
        src.push_str(&format!("    if x == {}:\n        return {}\n", i * 10, i));
    }
    src.push_str("    return 0\n");
    fs::write(root.join("src/many.py"), &src).unwrap();
    fs::write(
        root.join("tests/test_many.py"),
        "from src.many import multi_branch\n\ndef test_many():\n    assert multi_branch(10) == 1\n",
    )
    .unwrap();

    // Custom runner script that passes on baseline (unmodified source), emits a Python SyntaxError
    // on the first 2 mutant runs (stillborn/UNVIABLE), and emits real pytest test failures on subsequent runs.
    let orig_snapshot = root.join("orig_many.py");
    fs::write(&orig_snapshot, &src).unwrap();
    let counter_file = root.join("runner_counter.txt");
    let runner_script = root.join("sim_runner.py");
    fs::write(
        &runner_script,
        format!(
            r#"import pathlib, sys
counter_path = pathlib.Path(r"{}")
orig_src = pathlib.Path(r"{}").read_text(encoding="utf-8")
cur_src = pathlib.Path("src/many.py").read_text(encoding="utf-8")
if cur_src == orig_src:
    print("1 passed in 0.01s")
    sys.exit(0)
if "__REBUT_PROBE__" in cur_src:
    sys.stderr.write("__REBUT_PROBE__\n")
    sys.exit(1)
n = int(counter_path.read_text().strip()) if counter_path.exists() else 0
n += 1
counter_path.write_text(str(n))
if n <= 2:
    sys.stderr.write("  File \"src/many.py\", line 2\nSyntaxError: invalid syntax\n")
    sys.exit(1)
print("=== FAILURES ===\nFAILED tests/test_many.py::test_many - AssertionError: assert 0 == 1")
sys.exit(1)
"#,
            counter_file.display(),
            orig_snapshot.display()
        ),
    )
    .unwrap();

    fs::write(
        root.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.custom]\npython = \"python {} {{test_target}}\"\n",
            runner_script.display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();

    let res = MicroMutationGate::verify_proof(
        root,
        "FUNC:multi_branch",
        "tests/test_many.py",
        Some("src/many.py"),
        true,
        8,
        None,
    );
    assert_eq!(res.proof_grade, "TITANIUM", "{}", res.message);
    assert_eq!(res.proof_status, "pass");
    let mp = res.mutation_proof.as_ref().unwrap();
    // 2 unviable excluded from numerator & denominator, 8 viable backfilled & killed => 8/8 = 1.0
    assert_eq!(mp.mutants_killed, 8);
    assert_eq!(mp.mutants_total, 8);
    assert_eq!(mp.mutation_score, Some(1.0));
    assert_eq!(mp.details.len(), 10, "expected 2 stillborn + 8 viable backfilled");
    let unviable_count = mp.details.iter().filter(|d| d.status == "unviable").count();
    assert_eq!(unviable_count, 2);
    assert!(
        mp.details
            .iter()
            .filter(|d| d.status == "unviable")
            .all(|d| d.kill_reason.as_deref() == Some("compile_error")
                && d.output_snippet.as_deref().is_some_and(|s| s.contains("SyntaxError"))
                && d.duration_ms.is_some()
                && d.command.is_some())
    );
    assert!(
        mp.details
            .iter()
            .filter(|d| d.status == "killed")
            .all(|d| d.kill_reason.as_deref() == Some("test_failure"))
    );

    // Now test ALL STILLBORN -> INCONCLUSIVE (hard-capped at 2 * max_mutants = 16 runs)
    let dir2 = tempdir().unwrap();
    let root2 = dir2.path();
    fs::create_dir_all(root2.join("src")).unwrap();
    fs::create_dir_all(root2.join("tests")).unwrap();
    fs::write(root2.join("src/many.py"), &src).unwrap();
    fs::write(
        root2.join("tests/test_many.py"),
        "from src.many import multi_branch\n\ndef test_many():\n    assert multi_branch(10) == 1\n",
    )
    .unwrap();
    let orig_snapshot2 = root2.join("orig_many.py");
    fs::write(&orig_snapshot2, &src).unwrap();
    let all_stillborn_runner = root2.join("stillborn_runner.py");
    fs::write(
        &all_stillborn_runner,
        format!(
            r#"import pathlib, sys
orig_src = pathlib.Path(r"{}").read_text(encoding="utf-8")
cur_src = pathlib.Path("src/many.py").read_text(encoding="utf-8")
if cur_src == orig_src:
    print("1 passed")
    sys.exit(0)
if "__REBUT_PROBE__" in cur_src:
    sys.stderr.write("__REBUT_PROBE__\n")
    sys.exit(1)
sys.stderr.write("  File \"src/many.py\", line 2\nSyntaxError: simulated compiler failure\n")
sys.exit(1)
"#,
            orig_snapshot2.display()
        ),
    )
    .unwrap();
    fs::write(
        root2.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.custom]\npython = \"python {} {{test_target}}\"\n",
            all_stillborn_runner.display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();

    let inc = MicroMutationGate::verify_proof(
        root2,
        "FUNC:multi_branch",
        "tests/test_many.py",
        Some("src/many.py"),
        true,
        8,
        None,
    );
    assert_eq!(inc.proof_grade, "INCONCLUSIVE", "{}", inc.message);
    assert_eq!(inc.proof_status, "fail");
    let mp_inc = inc.mutation_proof.as_ref().unwrap();
    assert_eq!(mp_inc.mutation_gate_status, "all_stillborn");
    assert_eq!(mp_inc.mutants_total, 0);
    assert_eq!(mp_inc.mutants_killed, 0);
    assert_eq!(mp_inc.mutation_score, None);
    assert_eq!(mp_inc.details.len(), 16, "hard cap must stop at 2 * 8 = 16 runs");
    assert!(
        mp_inc.message.contains("SyntaxError: simulated compiler failure"),
        "INCONCLUSIVE message must include compiler snippet: {}",
        mp_inc.message
    );
    let mp_json = serde_json::to_value(mp_inc).unwrap();
    assert!(mp_json["mutation_score"].is_null());
    assert!(
        load_test_graph_store(root2).bindings.is_empty(),
        "INCONCLUSIVE must never be recorded in test_graph.json"
    );
}

#[test]
fn test_w3_1_no_mutants_risk_tier_sync_and_run_count_bypass_deleted() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/utils")).unwrap();
    fs::create_dir_all(root.join("src/auth")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    // 1. Non-HIGH risk path with 0 mutatable operators -> NO_MUTANTS passes & seals everywhere
    let util_src = "def default_port() -> int:\n    return 8080\n";
    fs::write(root.join("src/utils/cfg.py"), util_src).unwrap();
    fs::write(
        root.join("tests/test_cfg.py"),
        "from src.utils.cfg import default_port\n\ndef test_port():\n    assert default_port() == 8080\n",
    )
    .unwrap();
    let up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/utils/cfg.py".to_string(),
            symbol: "default_port".to_string(),
            domain: Some("Config".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def default_port() -> int".to_string(),
            intent: "Return default HTTP port".to_string(),
            inputs: Vec::new(),
            returns: "int".to_string(),
            raises: Some("none".to_string()),
            guards: Vec::new(),
            constants: vec!["8080".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["default_port() == 8080".to_string()],
            reason: Some("Initial".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up["status"], "success", "{}", up);

    let nm_ok = MicroMutationGate::verify_proof(
        root,
        "FUNC:default_port",
        "tests/test_cfg.py",
        Some("src/utils/cfg.py"),
        true,
        8,
        None,
    );
    assert_eq!(nm_ok.proof_grade, "NO_MUTANTS", "{}", nm_ok.message);
    assert_eq!(nm_ok.proof_status, "pass");
    let mp_ok = nm_ok.mutation_proof.as_ref().unwrap();
    assert_eq!(mp_ok.mutation_gate_status, "verified_no_mutants");
    assert_eq!(mp_ok.mutation_score, None);
    assert!(serde_json::to_value(mp_ok).unwrap()["mutation_score"].is_null());

    // Snapshot sealed as NO_MUTANTS_VERIFIED
    let snaps = load_snapshots_for_source(root, "src/utils/cfg.py");
    assert_eq!(
        snaps.last().map(|s| s.verification_state.as_str()),
        Some("NO_MUTANTS_VERIFIED")
    );

    // Hooks Stop gate accepts qualifying NO_MUTANTS on non-HIGH risk path
    let mut st = SessionState::load(root);
    SessionState::push_unique(&mut st.modified_files, "src/utils/cfg.py");
    st.save(root).unwrap();
    let stop_payload = json!({ "agent_role": "verifier" }).to_string();
    let stop_ok = run_hook_event(root, "stop", &stop_payload);
    assert_eq!(stop_ok.exit_code, 0, "{:?}", stop_ok.stdout_json);

    // Arena accepts qualifying NO_MUTANTS on non-HIGH risk path
    let arena_nm = TriAgentArena::referee_round(
        root,
        "FUNC:default_port",
        "tests/test_cfg.py",
        1,
        None,
    );
    assert_eq!(arena_nm.proof_grade, "NO_MUTANTS");
    assert_eq!(arena_nm.mutation_score, None);
    assert_eq!(arena_nm.stop_condition, "NO_MUTANTS_ACCEPTED");

    // `rebut scan` recognizes NO_MUTANTS as certified (excludes from missing_coverage)
    let scan_res = scan_repository_changes_with_options(root, "main", "HEAD", true);
    let missing = scan_res["missing_coverage"].as_array().unwrap();
    assert!(
        !missing.iter().any(|m| m["symbol"] == "FUNC:default_port"),
        "Qualifying NO_MUTANTS must be excluded from missing_coverage: {:?}",
        missing
    );

    // Doctor detects CODE_DRIFT_AFTER_VERIFY when NO_MUTANTS_VERIFIED function changes
    fs::write(
        root.join("src/utils/cfg.py"),
        "def default_port() -> int:\n    return 9090\n",
    )
    .unwrap();
    let doc_drift = run_doctor_with_options(root, false, false);
    assert!(
        doc_drift
            .issues
            .iter()
            .any(|i| i.code == "CODE_DRIFT_AFTER_VERIFY" && i.target.contains("default_port")),
        "Doctor must detect drift on NO_MUTANTS_VERIFIED: {:?}",
        doc_drift.issues
    );
    // Restore cfg.py
    fs::write(root.join("src/utils/cfg.py"), util_src).unwrap();

    // 2. HIGH-risk path (`src/auth/**`) with 0 mutants -> NO_MUTANTS MUST BE REJECTED!
    let auth_src = "def default_role() -> str:\n    return \"guest\"\n";
    fs::write(root.join("src/auth/roles.py"), auth_src).unwrap();
    fs::write(
        root.join("tests/test_roles.py"),
        "from src.auth.roles import default_role\n\ndef test_role():\n    assert default_role() == \"guest\"\n",
    )
    .unwrap();
    let nm_high = MicroMutationGate::verify_proof(
        root,
        "FUNC:default_role",
        "tests/test_roles.py",
        Some("src/auth/roles.py"),
        true,
        8,
        None,
    );
    assert_eq!(nm_high.proof_grade, "NO_MUTANTS", "{}", nm_high.message);
    assert_eq!(nm_high.proof_status, "fail", "HIGH-risk NO_MUTANTS must fail");
    assert_eq!(
        nm_high.mutation_proof.as_ref().unwrap().mutation_gate_status,
        "high_risk_no_mutants"
    );
    assert_eq!(nm_high.mutation_proof.as_ref().unwrap().mutation_score, None);

    // Even if someone hand-forges a NO_MUTANTS or INCONCLUSIVE binding on HIGH-risk path in test_graph.json,
    // both Doctor and Hooks Stop MUST reject it!
    let mut store = load_test_graph_store(root);
    store.bindings.push(TestProofBinding {
        target_id: "src/auth/roles.py::FUNC:default_role".to_string(),
        source_file: "src/auth/roles.py".to_string(),
        symbol_id: "FUNC:default_role".to_string(),
        test_file: "tests/test_roles.py".to_string(),
        verified_test_functions: Vec::new(),
        proof_grade: "NO_MUTANTS".to_string(),
        mutants_killed: 0,
        mutants_total: 0,
        mutation_score: None,
        ast_sha256: normalized_ast_sha256(auth_src.trim_end(), "python"),
        test_file_sha256: "abc".to_string(),
        verified_at_utc: "2026-01-01T00:00:00Z".to_string(),
        lineage_note: None,
        run_count: 2,
        mutation_gate_status: Some("verified_no_mutants".to_string()),
    });
    save_test_graph_store(root, &store).unwrap();
    let doc_unqual = run_doctor_with_options(root, false, false);
    assert!(
        doc_unqual
            .issues
            .iter()
            .any(|i| i.code == "UNQUALIFIED_PROOF_BINDING" && i.target.contains("default_role")),
        "Doctor must flag forged HIGH-risk NO_MUTANTS binding: {:?}",
        doc_unqual.issues
    );

    let mut st2 = SessionState::load(root);
    SessionState::push_unique(&mut st2.modified_files, "src/auth/roles.py");
    st2.save(root).unwrap();
    let stop_high = run_hook_event(root, "stop", &stop_payload);
    assert_eq!(
        stop_high.exit_code, 2,
        "Hooks Stop must reject NO_MUTANTS on HIGH-risk path: {:?}",
        stop_high.stdout_json
    );

    // 3. Audit summary & markdown include NO_MUTANTS and INCONCLUSIVE buckets
    let events = vec![
        AuditEvent {
            timestamp_utc: "2026-01-01T00:00:00Z".to_string(),
            event_type: "MUTATION_PROOF_RECORDED".to_string(),
            role: Some("verifier".to_string()),
            seat_id: None,
            file: Some("src/utils/cfg.py".to_string()),
            symbol: Some("FUNC:default_port".to_string()),
            detail: "NO_MUTANTS".to_string(),
            metadata: Some(json!({ "proof_grade": "NO_MUTANTS", "mutation_score": null })),
        },
        AuditEvent {
            timestamp_utc: "2026-01-01T00:01:00Z".to_string(),
            event_type: "MUTATION_PROOF_RECORDED".to_string(),
            role: Some("verifier".to_string()),
            seat_id: None,
            file: Some("src/broken.py".to_string()),
            symbol: Some("FUNC:broken".to_string()),
            detail: "INCONCLUSIVE".to_string(),
            metadata: Some(json!({ "proof_grade": "INCONCLUSIVE", "mutation_score": null })),
        },
    ];
    let summary = build_audit_report_summary(&events);
    assert_eq!(summary["proof_grade_distribution"]["NO_MUTANTS"], 1);
    assert_eq!(summary["proof_grade_distribution"]["INCONCLUSIVE"], 1);
    let md = format_audit_report_markdown(root, &events);
    assert!(md.contains("`NO_MUTANTS` | 1"));
    assert!(md.contains("`INCONCLUSIVE` | 1"));
}
