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
