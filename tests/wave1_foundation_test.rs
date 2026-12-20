use rebut::code_guard::check_code_files;
use rebut::config::RebutConfig;
use rebut::doctor::run_doctor;
use rebut::hooks::run_hook_event;
use rebut::mutation_gate::MicroMutationGate;
use rebut::skill_graph::{bind_skill_with_symbol, unbind_skill_with_symbol};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_w1_1_fail_closed_rebut_toml_across_gates_and_mutators() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(repo.join("src/calc.py"), "def add(a: int, b: int) -> int:\n    return a + b\n")
        .expect("write calc");
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    )
    .expect("write test");

    // 1. Typo in gate.mode ("strcit") must fail closed across load_strict, hooks, code_guard, mutation_gate, skill_graph
    let typo_toml = "[gate]\nmode = \"strcit\"\n";
    fs::write(repo.join("rebut.toml"), typo_toml).expect("write typo toml");

    assert!(RebutConfig::load_strict(repo).is_err());

    let hook = run_hook_event(
        repo,
        "pre-tool",
        r#"{"tool_name":"Write","tool_input":{"file_path":"src/calc.py","content":"def add(a,b): return a+b"}}"#,
    );
    assert_eq!(hook.exit_code, 2, "Hook must fail-closed on invalid gate.mode");
    assert_eq!(
        hook.stdout_json
            .as_ref()
            .and_then(|v| v.get("code"))
            .and_then(|v| v.as_str()),
        Some("INVALID_REBUT_TOML")
    );

    let cg = check_code_files(repo, &["src/calc.py".to_string()]);
    assert!(!cg.passed, "CodeGuard must fail-closed on invalid gate.mode");
    assert!(cg.violations.iter().any(|v| v.rule_id == "INVALID_REBUT_TOML"));

    let vp = MicroMutationGate::verify_proof(
        repo,
        "FUNC:add",
        "tests/test_calc.py",
        Some("src/calc.py"),
        false,
        3,
        None,
    );
    assert_eq!(vp.status, "error");
    assert_eq!(vp.proof_grade, "FAILED");
    assert!(vp.message.contains("INVALID_REBUT_TOML"), "{}", vp.message);

    // 2. skill_graph bind/unbind must NOT overwrite malformed rebut.toml
    let broken_toml = "[gate\nbroken_syntax = ";
    fs::write(repo.join("rebut.toml"), broken_toml).expect("write broken toml");

    let bind_res = bind_skill_with_symbol(
        repo,
        "custom-rule",
        "src/calc.py",
        None,
        true,
        Some("test bind"),
    );
    assert_eq!(bind_res["status"], "error", "{}", bind_res);
    assert_eq!(
        fs::read_to_string(repo.join("rebut.toml")).expect("read broken toml"),
        broken_toml,
        "bind_skill_with_symbol must never wipe malformed rebut.toml"
    );

    let unbind_res = unbind_skill_with_symbol(repo, "custom-rule", "src/calc.py", None);
    assert_eq!(unbind_res["status"], "error", "{}", unbind_res);
    assert_eq!(
        fs::read_to_string(repo.join("rebut.toml")).expect("read broken toml after unbind"),
        broken_toml,
        "unbind_skill_with_symbol must never wipe malformed rebut.toml"
    );

    // 3. doctor reports INVALID_REBUT_TOML as severity = "error"
    let doc = run_doctor(repo, false);
    assert!(
        doc.issues
            .iter()
            .any(|i| i.code == "INVALID_REBUT_TOML" && i.severity == "error"),
        "Doctor must report INVALID_REBUT_TOML as error: {:?}",
        doc.issues
    );
}

#[test]
fn test_w1_2_arena_populates_target_ast_sha256_and_axiom_synthesis_uses_real_lessons() {
    use rebut::arena::TriAgentArena;
    use rebut::config::normalized_ast_sha256;
    use rebut::memory_cls::GraphMemoryManager;
    use rebut::models::AxiomEntry;

    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

    let src = "def clamp_score(x: int) -> int:\n    if x < 0:\n        return 0\n    if x > 100:\n        return 100\n    return x\n";
    fs::write(repo.join("src/score.py"), src).expect("write score");
    fs::write(
        repo.join("tests/test_score.py"),
        "from src.score import clamp_score\n\ndef test_mid():\n    assert clamp_score(50) is not None\n",
    )
    .expect("write test_score");

    let r3 = TriAgentArena::referee_round(repo, "FUNC:clamp_score", "tests/test_score.py", 3, None);
    assert_eq!(r3.stop_condition, "MAX_ROUNDS_EXCEEDED_VULNERABILITY");

    let expected_sha = normalized_ast_sha256(src.trim_end(), "python");
    let lessons = GraphMemoryManager::get_pinned_lessons(repo, Some("FUNC:clamp_score"));
    assert!(
        lessons
            .iter()
            .any(|l| l.failure_mode == "VULNERABILITY"
                && l.target_ast_sha256.as_deref() == Some(expected_sha.as_str())),
        "Arena MAX_ROUNDS_EXCEEDED vulnerability lesson must include target_ast_sha256: {:?}",
        lessons
    );

    // Pin a second distinct lesson for same failure_mode and verify axiom synthesizes both texts
    GraphMemoryManager::pin_lesson(
        repo,
        "FUNC:clamp_score",
        "Assert upper bound clamp_score(100) == 100 and clamp_score(101) == 100",
        "WEAK_ASSERTION",
        "Gt -> GtE",
    );
    let sleep = GraphMemoryManager::consolidate_axioms(repo, 1, true);
    assert_eq!(sleep.status, "success");
    let raw_ax =
        fs::read_to_string(GraphMemoryManager::axioms_json_file(repo)).expect("read axioms.json");
    let axioms: Vec<AxiomEntry> = serde_json::from_str(&raw_ax).expect("parse axioms.json");
    let weak_ax = axioms
        .iter()
        .find(|a| a.failure_mode == "WEAK_ASSERTION")
        .expect("WEAK_ASSERTION axiom");
    assert!(
        weak_ax
            .axiom
            .contains("Assert upper bound clamp_score(100) == 100"),
        "Synthesized axiom must incorporate actual lesson text: {:?}",
        weak_ax
    );
}

#[test]
fn test_w1_1_load_strict_directory_rebut_toml_and_unbind_save_failure() {
    // 1. Directory at `rebut.toml` must fail closed in `load_strict` and warn in `load_diagnostic`
    let dir_toml = tempdir().expect("tempdir");
    let repo_toml = dir_toml.path();
    fs::create_dir_all(repo_toml.join("rebut.toml")).expect("mkdir rebut.toml");

    let strict_res = RebutConfig::load_strict(repo_toml);
    assert!(
        strict_res.is_err(),
        "load_strict must fail closed when rebut.toml is a directory"
    );
    let (_, diag_warn) = RebutConfig::load_diagnostic(repo_toml);
    assert!(
        diag_warn.is_some(),
        "load_diagnostic must report warning when rebut.toml is a directory"
    );

    // 2. unbind_skill_with_symbol must propagate save_skill_graph_store failure instead of swallowing it
    let dir_unbind = tempdir().expect("tempdir");
    let repo_unbind = dir_unbind.path();
    fs::create_dir_all(repo_unbind.join("docs/specs/skill_graph.json"))
        .expect("mkdir skill_graph.json dir to force save error");
    let unbind_res = unbind_skill_with_symbol(repo_unbind, "custom-rule", "src/calc.py", None);
    assert_eq!(
        unbind_res["status"], "error",
        "unbind_skill_with_symbol must propagate save failure: {}",
        unbind_res
    );
}
