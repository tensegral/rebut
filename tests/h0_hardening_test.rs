use rebut::analyzers::code_guard::{CheckCodeOptions, check_code_files_with_options};
use rebut::foundation::config::RebutConfig;
use rebut::foundation::fs_util::{rebut_os_cache_dir, repo_cache_key};
use rebut::engines::blind::extract_blind_context;
use rebut::engines::hooks::{check_proof_certification_role, run_hook_event};
use rebut::foundation::types::{
    ConsolidatedVerdict, MutantEvalDetail, MutationGateResult, VerdictItem, VerifyProofResult,
};
use rebut::analyzers::mutation::MicroMutationGate;
use rebut::analyzers::test_integrity::{audit_test_diff_regression_with_repo, audit_test_file_hygiene};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tempfile::tempdir;

static H0_ENV_LOCK: Mutex<()> = Mutex::new(());

fn rebut_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rebut")
}

#[test]
fn test_h0_sandbox_baseline_zero_bytes_live_tree_rust_including_cargo_lock() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("rust_zero_byte");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"zero_byte_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() {\n        assert_eq!(add(2, 3), 5);\n        assert_eq!(add(0, 4), 4);\n    }\n}\n",
    )
    .unwrap();

    let res = MicroMutationGate::verify_proof_with_read_only(
        &repo,
        "FUNC:src/lib.rs::add",
        "src/lib.rs::tests::test_add",
        Some("src/lib.rs"),
        true,
        2,
        None,
        true,
    );
    assert_eq!(res.proof_status, "pass", "Rust sandbox baseline+mutation failed: {:?}", res);
    assert_eq!(res.sandbox_tier.as_deref(), Some("workspace_allowlist"));
    assert!(
        !repo.join("Cargo.lock").exists(),
        "Sandboxed Baseline MUST NOT create Cargo.lock in live repo"
    );
    assert!(
        !repo.join("target").exists(),
        "Sandboxed Baseline MUST NOT create target/ in live repo"
    );
    assert!(
        !repo.join(".rebut").exists(),
        "read_only sandboxed mutation MUST NOT create .rebut/ in live repo"
    );

    let key = repo_cache_key(&repo);
    let expected_target = rebut_os_cache_dir().join("mut_target").join(&key);
    let expected_lock = rebut_os_cache_dir()
        .join("mut_target")
        .join(format!("{}.lock", key));
    assert!(expected_target.is_dir(), "Expected external mut_target at {:?}", expected_target);
    assert!(!expected_lock.exists(), "Per-repo lock must be released: {:?}", expected_lock);
}

#[test]
fn test_h0_fail_closed_env_allowlist_strips_secrets_and_ssh_sock_including_warmup() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("env_scrub_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("rebut.toml"),
        "[runners]\nsandbox = true\nsandbox_baseline = true\nsandbox_env_allowlist = [\"REBUT_TEST_ALLOWED_VAR\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/calc.py"),
        "def double(x: int) -> int:\n    return x + x\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        r#"import os
from src.calc import double

def test_env_scrubbed_and_allowed():
    for forbidden in [
        "AWS_SECRET_ACCESS_KEY",
        "STRIPE_KEY",
        "SSH_AUTH_SOCK",
        "HTTP_PROXY",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "DATABASE_URL",
        "REBUT_STATE_DIR",
        "REBUT_AGENT_ROLE",
        "REBUT_MUTANT_ID",
    ]:
        assert os.environ.get(forbidden) is None, f"LEAKED {forbidden}"
    assert os.environ.get("REBUT_TEST_ALLOWED_VAR") == "keep_me"
    assert double(3) == 6
    assert double(5) == 10
"#,
    )
    .unwrap();

    // 1. Fail-closed check: WITHOUT `--trust-repo-config`, untrusted `sandbox_env_allowlist`
    //    in `rebut.toml` is stripped so `REBUT_TEST_ALLOWED_VAR` is NOT forwarded!
    let untrusted_out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/calc.py::double",
            "--test",
            "tests/test_calc.py",
            "--file",
            "src/calc.py",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--json",
        ])
        .env("REBUT_TEST_ALLOWED_VAR", "keep_me")
        .env("REBUT_AGENT_ROLE", "verifier")
        .env("REBUT_STATE_DIR", tmp.path().join("state_untrusted"))
        .output()
        .expect("run untrusted rebut verify-proof");
    let untrusted_parsed: serde_json::Value =
        serde_json::from_slice(&untrusted_out.stdout).expect("valid JSON");
    assert_eq!(
        untrusted_parsed["proof_status"].as_str(),
        Some("fail"),
        "Untrusted verify-proof MUST strip rebut.toml sandbox_env_allowlist"
    );

    // 2. Trusted operator check (`--trust-repo-config`): allowlisted var IS forwarded while ALL
    //    secrets/signing keys/SSH_AUTH_SOCK remain strictly stripped!
    let out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/calc.py::double",
            "--test",
            "tests/test_calc.py",
            "--file",
            "src/calc.py",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--trust-repo-config",
            "--json",
        ])
        .env("AWS_SECRET_ACCESS_KEY", "super-secret-aws")
        .env("STRIPE_KEY", "sk_live_123456")
        .env("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
        .env("HTTP_PROXY", "http://evil.proxy:8080")
        .env("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.githubusercontent.com")
        .env("DATABASE_URL", "postgres://user:pass@host/db")
        .env("REBUT_TEST_ALLOWED_VAR", "keep_me")
        .env("REBUT_AGENT_ROLE", "verifier")
        .env("REBUT_MUTANT_ID", "777")
        .env("REBUT_STATE_DIR", tmp.path().join("state"))
        .output()
        .expect("run rebut verify-proof");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(
        parsed["proof_status"].as_str(),
        Some("pass"),
        "Fail-closed env allowlist test failed: stdout={}",
        stdout
    );

    // Also verify actionable sandbox_env_allowlist hint when sandboxed Baseline fails
    let bad_repo = tmp.path().join("env_hint_repo");
    fs::create_dir_all(bad_repo.join("src")).unwrap();
    fs::create_dir_all(bad_repo.join("tests")).unwrap();
    fs::write(bad_repo.join("src/a.py"), "def f(x): return x + 1\n").unwrap();
    fs::write(
        bad_repo.join("tests/test_a.py"),
        "import os\nfrom src.a import f\ndef test_needs_db():\n    assert os.environ['DATABASE_URL'] == 'x'\n    assert f(1) == 2\n",
    )
    .unwrap();
    let bad_out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            bad_repo.to_str().unwrap(),
            "--target",
            "FUNC:src/a.py::f",
            "--test",
            "tests/test_a.py",
            "--file",
            "src/a.py",
            "--json",
        ])
        .env("DATABASE_URL", "x")
        .env("REBUT_STATE_DIR", tmp.path().join("state2"))
        .output()
        .expect("run bad verify-proof");
    let bad_json: serde_json::Value =
        serde_json::from_slice(&bad_out.stdout).expect("valid fail JSON");
    assert!(
        bad_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("sandbox_env_allowlist"),
        "Sandboxed baseline failure must emit actionable sandbox_env_allowlist hint: {}",
        bad_json
    );
}

#[test]
fn test_h0_external_state_mode_zero_repo_dot_rebut() {
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("ext_state_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.py"), "def ok(x: int) -> int:\n    return x + 1\n").unwrap();

    let init_out = Command::new(rebut_bin())
        .args([
            "init",
            "--path",
            repo.to_str().unwrap(),
            "--external-state",
            "--hooks",
            "none",
            "--json",
        ])
        .env_remove("REBUT_STATE_DIR")
        .output()
        .expect("run rebut init --external-state");
    assert!(
        init_out.status.success(),
        "rebut init --external-state failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let cfg = RebutConfig::load_strict(&repo).expect("load rebut.toml");
    assert_eq!(cfg.project.state_mode, "external");
    assert!(
        !repo.join(".rebut").exists(),
        "rebut init --external-state MUST NOT create .rebut/ in live repo"
    );

    // Triggering pre-tool hook under state_mode = "external" must still create 0 bytes of `.rebut/`
    let mut hook_child = Command::new(rebut_bin())
        .args(["hook", "run", "--event", "pre-tool", "--path", repo.to_str().unwrap()])
        .env_remove("REBUT_STATE_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook");
    use std::io::Write;
    hook_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#)
        .unwrap();
    let hook_res = hook_child.wait_with_output().unwrap();
    assert_eq!(hook_res.status.code(), Some(0));
    assert!(
        !repo.join(".rebut").exists(),
        "Running hooks under state_mode = external MUST keep repo 0-byte clean of .rebut/"
    );
}

#[test]
fn test_h0_test_integrity_anti_bypass_and_oss_patterns() {
    // 1. AVA `t.is` / `t.true` pass; `t.pass()` & `t.is(1, 1)` FAIL as tautology!
    let ava_good = "import test from 'ava';\ntest('adds', (t) => { t.is(add(1, 2), 3); t.true(ok()); });\n";
    assert!(
        audit_test_file_hygiene("tests/ava.test.js", ava_good).is_empty(),
        "AVA real assertions must pass: {:?}",
        audit_test_file_hygiene("tests/ava.test.js", ava_good)
    );
    let ava_pass_bypass = "import test from 'ava';\ntest('fake', (t) => { t.pass(); });\n";
    let pass_issues = audit_test_file_hygiene("tests/ava.test.js", ava_pass_bypass);
    assert!(
        pass_issues.iter().any(|i| i.code == "TEST_TAUTOLOGY_ASSERTION"),
        "AVA t.pass() MUST fail as TEST_TAUTOLOGY_ASSERTION: {:?}",
        pass_issues
    );
    let ava_taut = "import test from 'ava';\ntest('taut', (t) => { t.is(1, 1); });\n";
    assert!(
        audit_test_file_hygiene("tests/ava.test.js", ava_taut)
            .iter()
            .any(|i| i.code == "TEST_TAUTOLOGY_ASSERTION"),
        "AVA t.is(1, 1) MUST fail as tautology"
    );

    // 2. Benchmark anti-bypass: `tests/test_auth_benchmark.py` with `pass` or unused `(benchmark)` param
    //    emits TEST_ZERO_ASSERTIONS (warning in VerifyDefault, error in StrictOrRlvr).
    let py_bypass = "def test_auth(benchmark):\n    pass\n";
    assert!(
        audit_test_file_hygiene("tests/test_auth_benchmark.py", py_bypass)
            .iter()
            .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "warning"),
        "Unused (benchmark) param in VerifyDefault must emit TEST_ZERO_ASSERTIONS warning"
    );
    assert!(
        rebut::analyzers::test_integrity::audit_test_file_hygiene_with_strictness(
            "tests/test_auth_benchmark.py",
            py_bypass,
            None,
            rebut::foundation::types::AuditStrictness::StrictOrRlvr,
        )
        .iter()
        .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error"),
        "Unused (benchmark) param in StrictOrRlvr MUST FAIL as error"
    );
    // Real pytest-benchmark invocation `benchmark(fn)` passes!
    let py_real_bench = "def test_speed(benchmark):\n    benchmark(compute, 42)\n";
    assert!(
        audit_test_file_hygiene("tests/test_perf.py", py_real_bench).is_empty(),
        "Actual benchmark(...) invocation must pass"
    );

    // 3. Destructured `node:assert` (`ipaddr.js`) & Vitest `expect.element`/`expect.poll` PASS
    let ipaddr_js = "import { deepEqual } from 'node:assert';\ntest('parse', () => { deepEqual(parse('1.2.3.4'), [1,2,3,4]); });\n";
    assert!(
        audit_test_file_hygiene("tests/ipaddr.test.js", ipaddr_js).is_empty(),
        "Destructured node:assert deepEqual must pass: {:?}",
        audit_test_file_hygiene("tests/ipaddr.test.js", ipaddr_js)
    );
    let vitest_browser = "test('dom', async () => { await expect.element(btn).toBeVisible(); await expect.poll(() => status()).toBe('ok'); });\n";
    assert!(
        audit_test_file_hygiene("tests/ui.test.ts", vitest_browser).is_empty(),
        "Vitest expect.element / expect.poll must pass: {:?}",
        audit_test_file_hygiene("tests/ui.test.ts", vitest_browser)
    );

    // 4. Repo-aware Core-4 checks: Python 1-hop real helper PASSES, 2-file hollow helper FAILS under
    //    StrictOrRlvr (warning in VerifyDefault); unsupported Tier-2 extensions (.java/.c/.hpp) are ignored.
    let tmp = tempdir().unwrap();
    let repo = tmp.path();
    fs::create_dir_all(repo.join("py_good")).unwrap();
    fs::write(
        repo.join("py_good/shared_helpers.py"),
        "def assert_template(exp, tpl):\n    assert render(tpl) == exp\n",
    )
    .unwrap();
    let py_sub = "from shared_helpers import assert_template\ndef test_basic():\n    assert_template('hi', '{{a}}')\n";
    assert!(
        audit_test_diff_regression_with_repo(
            "py_good/test_mustache.py",
            None,
            Some(py_sub),
            false,
            None,
            &[],
            Some(repo),
        )
        .is_empty(),
        "Python 1-hop real cross-file asserting helper must pass"
    );

    fs::create_dir_all(repo.join("py_hollow")).unwrap();
    fs::write(
        repo.join("py_hollow/hollow_helpers.py"),
        "def check_fake(x):\n    pass\n",
    )
    .unwrap();
    let py_hollow_test = "from hollow_helpers import check_fake\ndef test_evil():\n    check_fake('x')\n";
    let hollow_default = audit_test_diff_regression_with_repo(
        "py_hollow/test_evil.py",
        None,
        Some(py_hollow_test),
        false,
        None,
        &[],
        Some(repo),
    );
    assert!(
        hollow_default.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "warning"),
        "2-file hollow helper in VerifyDefault must emit warning: {:?}",
        hollow_default
    );
    let hollow_strict = rebut::analyzers::test_integrity::audit_test_diff_regression_with_strictness(
        "py_hollow/test_evil.py",
        None,
        Some(py_hollow_test),
        false,
        None,
        &[],
        Some(repo),
        rebut::foundation::types::AuditStrictness::StrictOrRlvr,
    );
    assert!(
        hollow_strict.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error"),
        "2-file hollow helper in StrictOrRlvr MUST FAIL as error: {:?}",
        hollow_strict
    );

    // Unsupported Tier-2 extensions (.c / .hpp / .java) are cleanly ignored in Core-4 kernel
    assert!(
        audit_test_diff_regression_with_repo(
            "tests/catch.hpp",
            Some("// catch2 header"),
            None,
            false,
            None,
            &[],
            Some(repo),
        )
        .is_empty(),
        "Unsupported .hpp file must not trigger Core-4 test audit findings"
    );
    assert!(
        audit_test_diff_regression_with_repo(
            "c_bare/test_bare.c",
            None,
            Some("#include <stdio.h>\nvoid test_hash(void) { printf(\"ok\\n\"); }\n"),
            false,
            None,
            &[],
            Some(repo),
        )
        .is_empty(),
        "Unsupported .c file must be ignored in Core-4 kernel"
    );
}

#[test]
fn test_h0_proof_certification_role_lock_all_5_choke_points() {
    assert!(check_proof_certification_role(None).is_ok());
    assert!(check_proof_certification_role(Some("verifier")).is_ok());
    for blocked_role in ["coder", "worker", "architect", "planner", "verifier_blind"] {
        assert!(
            check_proof_certification_role(Some(blocked_role)).is_err(),
            "Role {} must be blocked from proof certification",
            blocked_role
        );
    }

    let tmp = tempdir().unwrap();
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/a.py"), "def f(x): return x + 1\n").unwrap();
    fs::write(repo.join("tests/test_a.py"), "from src.a import f\ndef test_f(): assert f(1) == 2\n").unwrap();

    // Choke points 3 & 4: CLI `verify-proof` and `test bind` blocked for coder/architect/worker/planner
    for role in ["coder", "worker", "architect", "planner", "verifier_blind"] {
        let vp = Command::new(rebut_bin())
            .args([
                "verify-proof",
                "--path",
                repo.to_str().unwrap(),
                "--target",
                "FUNC:src/a.py::f",
                "--test",
                "tests/test_a.py",
                "--json",
            ])
            .env("REBUT_AGENT_ROLE", role)
            .output()
            .unwrap();
        assert!(!vp.status.success(), "CLI verify-proof must fail for role {}", role);

        let tb = Command::new(rebut_bin())
            .args([
                "test",
                "bind",
                "--path",
                repo.to_str().unwrap(),
                "--target",
                "FUNC:src/a.py::f",
                "--test",
                "tests/test_a.py",
                "--json",
            ])
            .env("REBUT_AGENT_ROLE", role)
            .output()
            .unwrap();
        assert!(!tb.status.success(), "CLI test bind must fail for role {}", role);

        // Choke point 5: Bash role firewall blocks `rebut verify-proof`
        let cmd = "rebut verify-proof --target FUNC:a --test t.py";
        let payload = json!({"tool_name": "Bash", "tool_input": {"command": cmd}}).to_string();
        let out = Command::new(rebut_bin())
            .args(["hook", "run", "--event", "pre-tool", "--path", repo.to_str().unwrap()])
            .env("REBUT_AGENT_ROLE", role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin.as_mut().unwrap().write_all(payload.as_bytes())?;
                c.wait_with_output()
            })
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "Bash firewall must block `{}` for role {}",
            cmd,
            role
        );
    }
    let _ = run_hook_event(Path::new("."), "pre-tool", "{}");
}

#[test]
fn test_h0_context_blind_zero_leak_all_5_channels() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/pricing.py"),
        r#"def calculate_total(amount: float, rate: float = 0.15) -> float:
    """SECRET_DOCSTRING_LEAK: always multiplies by 0.15."""
    def _inner_secret(v):
        return v * 999
    # SECRET_COMMENT_LEAK
    return amount * (1.0 - rate)

def _private_helper(x: int) -> int:
    return x + 42
"#,
    )
    .unwrap();

    // 1. Function-level blind context
    let ctx = extract_blind_context(
        repo,
        Some("FUNC:src/pricing.py::calculate_total"),
        Some("src/pricing.py"),
        Some("Returns discounted total"),
    );
    assert_eq!(ctx.status, "success");
    assert!(ctx.source_code.is_empty(), "Blind mode must strip source_code");
    assert!(ctx.docstring.is_empty(), "Channel 1: Blind mode must strip docstring");
    assert!(!ctx.signature.contains("0.15"), "Channel 2: Blind mode must strip default param value: {}", ctx.signature);
    assert_eq!(ctx.spec_source.as_deref(), Some("inline_unlocked"), "Channel 5: spec_source must distinguish inline_unlocked");
    let serialized = serde_json::to_string(&ctx).unwrap();
    assert!(!serialized.contains("SECRET_DOCSTRING_LEAK"));
    assert!(!serialized.contains("SECRET_COMMENT_LEAK"));

    // 2. File-level blind context excludes private & nested functions, populates function_names
    let fctx = extract_blind_context(
        repo,
        Some("FILE:src/pricing.py"),
        Some("src/pricing.py"),
        None,
    );
    assert_eq!(fctx.function_names, vec!["calculate_total".to_string()]);
    assert!(!fctx.function_names.iter().any(|n| n.contains("_private_helper") || n.contains("_inner_secret")));

    // 3. Channel 4: Rust inline #[cfg(test)] preview never leaks production src/ body
    fs::write(
        repo.join("src/secret_mod.rs"),
        "pub fn compute(x: i32) -> i32 {\n    let secret_formula = 1337;\n    x + secret_formula\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_compute() { assert_eq!(super::compute(1), 1338); }\n}\n",
    )
    .unwrap();
    let rctx = extract_blind_context(
        repo,
        Some("FUNC:src/secret_mod.rs::compute"),
        Some("src/secret_mod.rs"),
        None,
    );
    let rser = serde_json::to_string(&rctx).unwrap();
    assert!(!rser.contains("secret_formula"), "Channel 4: Rust inline blind preview must NOT leak src body: {}", rser);
}

#[test]
fn test_h0_consolidated_verdict_3_states_and_token_cap() {
    let ok = ConsolidatedVerdict::build("APPROVE", 1, 3, 0, 0, Vec::new());
    assert_eq!(ok.verdict, "APPROVE");
    assert!(!ok.escalate_to_human);
    assert!(ok.estimated_tokens <= 300);

    let many_items: Vec<VerdictItem> = (0..25)
        .map(|i| VerdictItem {
            code: "MUTANT_SURVIVED".to_string(),
            severity: "error".to_string(),
            location: format!("src/billing/very_long_module_name.py:{}", 10 + i),
            action: format!("Kill surviving arithmetic boundary mutant #{} with explicit edge case assertion covering negative and zero totals and extra text", i),
        })
        .collect();
    let rej = ConsolidatedVerdict::build("REJECT", 3, 3, 25, 0, many_items);
    assert_eq!(rej.verdict, "REJECT");
    assert!(rej.escalate_to_human, "Round 3 REJECT must escalate_to_human");
    assert!(rej.items.len() <= 12);
    assert!(rej.truncated_items > 0);
    assert!(
        rej.estimated_tokens <= 300,
        "ConsolidatedVerdict MUST hard-cap <= 300 tokens, got {}",
        rej.estimated_tokens
    );

    let err = ConsolidatedVerdict::build("ERROR", 1, 3, 1, 0, Vec::new());
    assert_eq!(err.verdict, "ERROR");
    assert!(!err.escalate_to_human);

    // Sub-80% SILVER must REJECT and escalate at round 3; >=80% SILVER must APPROVE.
    let make_silver = |score: f64| VerifyProofResult {
        status: "success".to_string(),
        track: "rust_native".to_string(),
        proof_status: "pass".to_string(),
        proof_grade: "SILVER".to_string(),
        target_id: "FUNC:src/calc.py::add".to_string(),
        test_target: "tests/test_calc.py".to_string(),
        pytest_passed: true,
        pytest_returncode: 0,
        message: "SILVER".to_string(),
        covered_fraction: 1.0,
        covered_lines: vec![1, 2],
        covered_line_count: 2,
        function_line_count: 2,
        mutation_proof: Some(MutationGateResult {
            status: "failed".to_string(),
            mutation_gate_status: "mutants_survived".to_string(),
            mutants_total: 2,
            mutants_killed: 1,
            mutants_survived: 1,
            mutation_score: Some(score),
            proof_grade: "SILVER".to_string(),
            message: "1 mutant survived".to_string(),
            details: vec![MutantEvalDetail {
                mutant_id: 1,
                persona: "arithmetic".to_string(),
                line: 2,
                mutation: "+ -> -".to_string(),
                original_code: "return a + b".to_string(),
                mutated_code: "return a - b".to_string(),
                status: "survived".to_string(),
                verdict: "SURVIVED".to_string(),
                kill_reason: Some("survived".to_string()),
                duration_ms: Some(10),
                output_snippet: None,
                command: None,
                counterexample_witness: None,
            }],
            causal_reflexion: None,
            sandbox_tier: Some("workspace_allowlist".to_string()),
            execution_mode: None,
            t0_budget_note: None,
        }),
        sandbox_tier: Some("workspace_allowlist".to_string()),
        consolidated_verdict: None,
        t0_budget_note: None,
    };

    let sub_silver = MicroMutationGate::with_verdict_round(make_silver(0.50), 3);
    let sub_cv = sub_silver.consolidated_verdict.expect("consolidated_verdict");
    assert_eq!(sub_cv.verdict, "REJECT", "Sub-80% SILVER must REJECT");
    assert!(sub_cv.blocking_count >= 1);
    assert!(sub_cv.escalate_to_human, "Sub-80% SILVER at round 3 must escalate");

    let qual_silver = MicroMutationGate::with_verdict_round(make_silver(0.80), 3);
    let qual_cv = qual_silver.consolidated_verdict.expect("consolidated_verdict");
    assert_eq!(qual_cv.verdict, "APPROVE", ">=80% SILVER must APPROVE");
    assert_eq!(qual_cv.blocking_count, 0);
    assert!(!qual_cv.escalate_to_human);
}

#[test]
fn test_h0_caller_sig_breaks_as_error_and_ignores_unrelated_method_receivers() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src")).unwrap();

    // Per ROADMAP §3.2, AST-backed CALLER_SIGNATURE_BREAKAGE is a blocking error (HIGH risk).
    fs::write(repo.join("src/callee.py"), "def compute_fee(a, b, c):\n    return a + b + c\n").unwrap();
    fs::write(repo.join("src/caller.py"), "from callee import compute_fee\ndef go():\n    return compute_fee(1)\n").unwrap();
    let cg = check_code_files_with_options(
        repo,
        &["src/callee.py".to_string()],
        &CheckCodeOptions {
            read_only: true,
            changed_lines: None,
            strictness: rebut::foundation::types::AuditStrictness::VerifyDefault,
        },
    );
    assert!(!cg.passed, "Real CALLER_SIGNATURE_BREAKAGE must fail check-code: {:?}", cg);
    assert_eq!(cg.risk_tier, "HIGH", "Blocking CALLER_SIGNATURE_BREAKAGE must escalate risk_tier to HIGH");
    assert!(cg.violations.iter().any(|v| v.rule_id == "CALLER_SIGNATURE_BREAKAGE" && v.severity == "error"));

    // Unrelated instance receiver `client.compute_fee(1)` must NOT trigger FP.
    fs::write(repo.join("src/caller.py"), "from callee import compute_fee\ndef go(client):\n    return client.compute_fee(1)\n").unwrap();
    let cg_clean = check_code_files_with_options(
        repo,
        &["src/callee.py".to_string()],
        &CheckCodeOptions {
            read_only: true,
            changed_lines: None,
            strictness: rebut::foundation::types::AuditStrictness::VerifyDefault,
        },
    );
    assert!(
        !cg_clean.violations.iter().any(|v| v.rule_id == "CALLER_SIGNATURE_BREAKAGE"),
        "Unrelated instance receiver client.compute_fee(1) must not trigger CALLER_SIGNATURE_BREAKAGE: {:?}",
        cg_clean.violations
    );
}

#[test]
fn test_1a_parallel_python_sandbox_speedup_and_determinism() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("py_parallel_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/math_ops.py"),
        r#"def score_order(amount: int, qty: int, vip: bool) -> int:
    total = amount * qty
    if total >= 100 and vip:
        total = total - 20
    elif total > 50:
        total = total - 5
    return total + 1
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_math_ops.py"),
        r#"from src.math_ops import score_order

def test_score_order():
    assert score_order(50, 2, True) == 81
    assert score_order(50, 2, False) == 96
    assert score_order(25, 2, False) == 51
    assert score_order(26, 2, False) == 48
    assert score_order(10, 2, True) == 21
"#,
    )
    .unwrap();

    let seq = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/math_ops.py::score_order",
        "tests/test_math_ops.py",
        Some("src/math_ops.py"),
        true,
        6,
        None,
        true,
        Some(1),
    );
    let par = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/math_ops.py::score_order",
        "tests/test_math_ops.py",
        Some("src/math_ops.py"),
        true,
        6,
        None,
        true,
        Some(4),
    );

    assert_eq!(seq.proof_status, "pass", "seq failed: {:?}", seq);
    assert_eq!(par.proof_status, "pass", "par failed: {:?}", par);
    let seq_mp = seq.mutation_proof.expect("seq mp");
    let par_mp = par.mutation_proof.expect("par mp");
    assert_eq!(seq_mp.execution_mode.as_deref(), Some("sequential"));
    assert_eq!(par_mp.execution_mode.as_deref(), Some("parallel_sandbox"));
    assert_eq!(seq_mp.proof_grade, par_mp.proof_grade);
    assert_eq!(seq_mp.mutants_total, par_mp.mutants_total);
    assert_eq!(seq_mp.mutants_killed, par_mp.mutants_killed);
    let seq_order: Vec<(usize, String, String)> = seq_mp
        .details
        .iter()
        .map(|d| (d.mutant_id, d.mutation.clone(), d.status.clone()))
        .collect();
    let par_order: Vec<(usize, String, String)> = par_mp
        .details
        .iter()
        .map(|d| (d.mutant_id, d.mutation.clone(), d.status.clone()))
        .collect();
    assert_eq!(seq_order, par_order, "Parallel pool MUST preserve exact deterministic order");
    assert!(!repo.join(".rebut").exists(), "0-byte live-tree invariant violated");
}

#[test]
fn test_1b_rust_schemata_compile_once_and_direct_bin_exec() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("rust_schemata_demo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"rust_schemata_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

pub fn calc_tier(amount: i32, bonus: i32) -> i32 {
    if amount >= 100 {
        amount + bonus - 10
    } else if amount > 20 {
        amount + bonus
    } else {
        amount * 2
    }
}

pub async fn async_sum(a: i32, b: i32) -> i32 {
    if a > 0 {
        a + b + 1
    } else {
        b - a
    }
}

fn block_on_simple<F: Future>(mut fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker { RawWaker::new(std::ptr::null(), &VTABLE) }
    fn wake(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, wake);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(v) = pinned.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calc_tier_and_env_scrub() {
        assert!(std::env::var("AWS_SECRET_ACCESS_KEY").is_err(), "AWS secret leaked!");
        assert_eq!(calc_tier(100, 5), 95);
        assert_eq!(calc_tier(150, 10), 150);
        assert_eq!(calc_tier(21, 4), 25);
        assert_eq!(calc_tier(20, 4), 40);
        assert_eq!(calc_tier(5, 3), 10);
    }

    #[test]
    fn test_async_sum_offline() {
        assert_eq!(block_on_simple(async_sum(3, 4)), 8);
        assert_eq!(block_on_simple(async_sum(0, 4)), 4);
        assert_eq!(block_on_simple(async_sum(-2, 4)), 6);
    }
}
"#,
    )
    .unwrap();

    // Run via CLI child with ambient AWS secret AND ambient REBUT_MUTANT_ID (must both be scrubbed!)
    let out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/lib.rs::calc_tier",
            "--test",
            "src/lib.rs::tests::test_calc_tier_and_env_scrub",
            "--file",
            "src/lib.rs",
            "--mutation-check",
            "--max-mutants",
            "6",
            "--json",
        ])
        .env("AWS_SECRET_ACCESS_KEY", "must-not-leak")
        .env("REBUT_MUTANT_ID", "999")
        .env("REBUT_STATE_DIR", tmp.path().join("state"))
        .output()
        .expect("run rebut verify-proof on rust schemata");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["proof_grade"].as_str(), Some("TITANIUM"), "stdout={}", stdout);
    assert_eq!(
        parsed["mutation_proof"]["execution_mode"].as_str(),
        Some("rust_schemata"),
        "Expected rust_schemata execution_mode: {}",
        stdout
    );
    assert!(!repo.join("Cargo.lock").exists(), "Cargo.lock must NOT exist in live tree");
    assert!(!repo.join("target").exists(), "target/ must NOT exist in live tree");
    assert!(!repo.join(".rebut").exists(), ".rebut/ must NOT exist in live tree");

    // Verify `async fn` also compiles and runs cleanly through rust_schemata!
    let async_res = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/lib.rs::async_sum",
        "src/lib.rs::tests::test_async_sum_offline",
        Some("src/lib.rs"),
        true,
        4,
        None,
        true,
        None,
    );
    assert_eq!(async_res.proof_grade, "TITANIUM", "async fn schemata failed: {:?}", async_res);
    assert_eq!(
        async_res
            .mutation_proof
            .as_ref()
            .and_then(|m| m.execution_mode.as_deref()),
        Some("rust_schemata")
    );
}

#[test]
fn test_1b_rust_schemata_fallback_safety() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("rust_fallback_demo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"rust_fallback_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"pub const fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn iter_range(n: i32) -> Result<impl Iterator<Item = i32>, ()> {
    if n > 0 {
        Ok(0..n)
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_const_add() {
        const VAL: i32 = const_add(2, 3);
        assert_eq!(VAL, 5);
        assert_eq!(const_add(1, 4), 5);
    }

    #[test]
    fn test_iter_range() {
        let v: Vec<i32> = iter_range(3).unwrap().collect();
        assert_eq!(v, vec![0, 1, 2]);
        assert!(iter_range(0).is_err());
    }
}
"#,
    )
    .unwrap();

    let const_res = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/lib.rs::const_add",
        "src/lib.rs::tests::test_const_add",
        Some("src/lib.rs"),
        true,
        2,
        None,
        true,
        None,
    );
    assert_eq!(const_res.proof_status, "pass", "const fn fallback failed: {:?}", const_res);
    assert_ne!(
        const_res
            .mutation_proof
            .as_ref()
            .and_then(|m| m.execution_mode.as_deref()),
        Some("rust_schemata"),
        "const fn must never run through rust_schemata"
    );

    let rpit_res = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/lib.rs::iter_range",
        "src/lib.rs::tests::test_iter_range",
        Some("src/lib.rs"),
        true,
        2,
        None,
        true,
        None,
    );
    assert_eq!(rpit_res.proof_status, "pass", "RPIT fallback failed: {:?}", rpit_res);
    assert_eq!(
        rpit_res
            .mutation_proof
            .as_ref()
            .and_then(|m| m.execution_mode.as_deref()),
        Some("sequential"),
        "RPIT -> Result<impl Iterator, ()> must cleanly fall back to sequential"
    );
}

#[test]
fn test_1b_rust_schemata_pseudosweep_disable_env_compile_fallback_and_bin_cleanup() {
    let _lock = H0_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("rust_schemata_edges");
    let state_dir = tmp.path().join("ext_state");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"rust_schemata_edges\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"use std::ops::Add;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddOnly(pub i32);

impl Add for AddOnly {
    type Output = AddOnly;
    fn add(self, rhs: AddOnly) -> AddOnly {
        AddOnly(self.0 + rhs.0)
    }
}

pub fn add_only_sum(a: AddOnly, b: AddOnly, flag: bool) -> AddOnly {
    if flag {
        a + b
    } else {
        a
    }
}

pub fn never_called(x: i32) -> i32 {
    x + 1
}

pub fn simple_double(x: i32) -> i32 {
    x + x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_only_sum() {
        assert_eq!(add_only_sum(AddOnly(2), AddOnly(3), true), AddOnly(5));
        assert_eq!(add_only_sum(AddOnly(2), AddOnly(3), false), AddOnly(2));
    }

    #[test]
    fn test_simple_double() {
        assert_eq!(simple_double(3), 6);
        assert_eq!(simple_double(5), 10);
    }

    #[test]
    fn test_pseudosweep_mocked() {
        // Mentions `never_called` only in a dead branch -> Entry-Trap must reject as PSEUDOSWEEP!
        if std::env::var("NEVER_SET_TRIGGER").is_ok() {
            let _ = never_called(1);
        }
        assert_eq!(1 + 1, 2);
    }
}
"#,
    )
    .unwrap();

    // 1. Fused 1B PSEUDOSWEEP: probe passes -> proof_grade == NONE, mutation_proof == None
    let pseudo_out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/lib.rs::never_called",
            "--test",
            "src/lib.rs::tests::test_pseudosweep_mocked",
            "--file",
            "src/lib.rs",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--json",
        ])
        .env("REBUT_STATE_DIR", &state_dir)
        .output()
        .expect("run fused pseudosweep");
    let pseudo_json: serde_json::Value =
        serde_json::from_slice(&pseudo_out.stdout).expect("valid pseudosweep JSON");
    assert_eq!(
        pseudo_json["proof_grade"].as_str(),
        Some("NONE"),
        "Fused 1B schemata must short-circuit mocked/dead target to NONE: {}",
        pseudo_json
    );
    assert!(
        pseudo_json["mutation_proof"].is_null(),
        "PSEUDOSWEEP must run 0 mutant arms: {}",
        pseudo_json
    );
    assert!(
        pseudo_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("PSEUDOSWEEP"),
        "Expected PSEUDOSWEEP message: {}",
        pseudo_json
    );

    // 2. Compile-error mutant inside schemata (`AddOnly` does not implement `Sub` -> `a + b` -> `a - b` fails E0369)
    //    MUST fall back cleanly to `sequential` and still kill the remaining valid mutant(s)!
    let fb_out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/lib.rs::add_only_sum",
            "--test",
            "src/lib.rs::tests::test_add_only_sum",
            "--file",
            "src/lib.rs",
            "--mutation-check",
            "--max-mutants",
            "4",
            "--json",
        ])
        .env("REBUT_STATE_DIR", &state_dir)
        .output()
        .expect("run compile-error schemata fallback");
    let fb_json: serde_json::Value =
        serde_json::from_slice(&fb_out.stdout).expect("valid fallback JSON");
    assert_eq!(
        fb_json["proof_grade"].as_str(),
        Some("TITANIUM"),
        "Compile-error mutant inside schemata must fall back cleanly to sequential and kill valid mutants: {}",
        fb_json
    );
    assert_eq!(
        fb_json["mutation_proof"]["execution_mode"].as_str(),
        Some("sequential"),
        "Compile-error schemata must report sequential execution_mode after fallback: {}",
        fb_json
    );

    // 3. REBUT_DISABLE_RUST_SCHEMATA=1 forces sequential even on a schemata-eligible function
    let dis_out = Command::new(rebut_bin())
        .args([
            "verify-proof",
            "--path",
            repo.to_str().unwrap(),
            "--target",
            "FUNC:src/lib.rs::simple_double",
            "--test",
            "src/lib.rs::tests::test_simple_double",
            "--file",
            "src/lib.rs",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--json",
        ])
        .env("REBUT_DISABLE_RUST_SCHEMATA", "1")
        .env("REBUT_STATE_DIR", &state_dir)
        .output()
        .expect("run with REBUT_DISABLE_RUST_SCHEMATA=1");
    let dis_json: serde_json::Value =
        serde_json::from_slice(&dis_out.stdout).expect("valid disable JSON");
    assert_eq!(dis_json["proof_grade"].as_str(), Some("TITANIUM"), "{}", dis_json);
    assert_eq!(
        dis_json["mutation_proof"]["execution_mode"].as_str(),
        Some("sequential"),
        "REBUT_DISABLE_RUST_SCHEMATA=1 must force sequential mode: {}",
        dis_json
    );

    // 4. Verify CompiledRustTestBin::drop cleaned up all copied schemata binaries in `.rebut_schemata_bins`
    let bin_dir = state_dir.join("mut_target").join(".rebut_schemata_bins");
    if bin_dir.is_dir() {
        let leftover: Vec<_> = fs::read_dir(&bin_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(
            leftover.is_empty(),
            "CompiledRustTestBin::drop must clean up copied binaries, found: {:?}",
            leftover
        );
    }
}
