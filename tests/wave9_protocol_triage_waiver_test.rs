//! Wave 4 & Wave 5 E2E & Security Verification Suite (`ROADMAP.md` AC-F5, AC-F6, AC-F7, W4-D1..W4-D4, W5-D1..W5-D4):
//! 1. Open JSON Runner Protocol v1 E2E (`.java` fallback TITANIUM/BRONZE/UNVIABLE + `.py` Core-4 override).
//! 2. Open JSON Runner Protocol v1 fail-closed matrix (0-test pass/fail, timeout, infra_error, bad JSON,
//!    wrong protocol_version, non-zero passed exit, >4 MiB fast-exit & streaming overflow, wall timeout).
//! 3. Supply-chain & trust security matrix (untrusted block, PR-modified adapter script `RUNNER_CONFIG_TAMPER`,
//!    PR-added `[runners.protocol.*]` `UNTRUSTED_REBUT_CONFIG_MODIFIED`, unconditional env scrub even with `sandbox = false`).
//! 4. Pure-Core `io_triage` matrix across Core-4 + dead-branch spoof + logging/readonly exemptions + overrides.
//! 5. `T0` baseline budget 3-regime routing, critical ROR/LCR prioritization, tamper block, and Rust warmup exclusion.
//! 6. Wave 5 Maker–Checker waivers (`--waiver-file`, `--pr-author`), PR tamper lock, file-wide fail-closed validation,
//!    RFC 3339 leap/offset/boundary clock tests, and agent escape locks (hooks + MCP + CLI + RLVR).
//! 7. Wave 5 DSSE `waivers_applied[]` + `rebut:waivers` SHA-256 subject, Always-On Step 4 offline verification,
//!    `--forbid-waivers`, `--require-strict`, and CLI binary E2E smoke.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::Signer as _;
use rebut::analyzers::ast_index::parse_source_content;
use rebut::analyzers::git_diff::PrDiffSummary;
use rebut::analyzers::mutation::{
    MicroMutationGate, T0BudgetDecision, evaluate_t0_budget, triage_function_io_bound,
};
use rebut::engines::hooks::run_hook_event;
use rebut::engines::pr_gate::{
    PrGateFinding, PrGateOptions, WaiverEntry, WaiverFile, evaluate_waivers_at_epoch,
    format_pr_gate_markdown, format_verify_compact, parse_rfc3339_utc_epoch_secs, run_pr_gate,
    run_pr_gate_with_meta,
};
use rebut::engines::receipt::{
    DSSE_PAYLOAD_TYPE, DsseEnvelope, DsseSignature, REBUT_RLVR_PREDICATE_TYPE,
    REBUT_VERIFICATION_PREDICATE_TYPE, VerifyReceiptOptions, dsse_pae, generate_ed25519_keypair,
    keyid_for_verifying_key, parse_signing_key, sign_pr_gate_report,
    sign_pr_gate_report_with_meta, verify_receipt_file, write_receipt_atomic,
};
use rebut::engines::rlvr_cert::{RlvrCertOptions, run_rlvr_cert};
use rebut::foundation::config::{RebutConfig, RunnersConfig, SessionState};
use rebut::foundation::text::sha256_hex;
use rebut::foundation::types::AuditStrictness;
use rebut::interface::mcp::{McpServerConfig, dispatch_mcp_tool_with_config};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn toml_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn resolve_test_python_exe() -> String {
    let candidates = if cfg!(windows) {
        vec!["python", "python3", "py"]
    } else {
        vec!["python3", "python"]
    };
    for cand in candidates {
        let probe = Command::new(cand)
            .args([
                "-c",
                "import sys; print(sys.executable)",
            ])
            .output();
        if let Ok(out) = probe
            && out.status.success()
        {
            let exe = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !exe.is_empty() && !exe.to_ascii_lowercase().contains("windowsapps") {
                return exe.replace('\\', "/");
            }
        }
    }
    panic!("No real Python interpreter found for wave9 tests");
}

fn git_cmd(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=RebutTest", "-c", "user.email=test@rebut.dev"])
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

fn init_git_repo(repo: &Path) {
    git_cmd(repo, &["init", "-b", "main"]);
}

fn commit_all(repo: &Path, msg: &str) {
    git_cmd(repo, &["add", "-A"]);
    git_cmd(repo, &["commit", "-m", msg, "--allow-empty"]);
}

/// Matrix 1: Open JSON Runner Protocol v1 E2E (`.java` fallback TITANIUM, survivor BRONZE,
/// `compile_error` UNVIABLE excluded, PR-gate non-Core-4 diff discovery, and `.py` Core-4 override).
#[test]
fn test_w4_protocol_v1_java_e2e_and_core4_override() {
    let py_exe = resolve_test_python_exe();

    // --- Part A: `.java` end-to-end TITANIUM + compile_error UNVIABLE + PR gate ---
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("scripts")).unwrap();

    // Deterministic Java protocol adapter:
    // - Evaluates `Pricing.java` logic via regex/pattern check so no JDK is required in CI:
    // - Original `if (qty >= 10)` -> passed (tests_executed = 2)
    // - First mutant (`qty > 10`) -> compile_error (UNVIABLE, excluded from denominator!)
    // - Any other mutation -> failed (KILLED, tests_executed = 2)
    let adapter_src = r#"import json, pathlib, sys
req = json.loads(sys.stdin.read())
ws = pathlib.Path(req["workspace_dir"])
src = (ws / req["target_file"]).read_text(encoding="utf-8")
assert req["protocol_version"] == "1"
if "qty >= 10" in src and "qty * unit" in src and "total - 10" in src:
    resp = {"protocol_version": "1", "status": "passed", "tests_executed": 2, "duration_ms": 12}
elif "qty > 10" in src:
    resp = {"protocol_version": "1", "status": "compile_error", "tests_executed": 0, "duration_ms": 5, "failure_excerpt": "javac: simulated compile error"}
else:
    resp = {"protocol_version": "1", "status": "failed", "tests_executed": 2, "duration_ms": 14, "failure_excerpt": "AssertionError: expected 90"}
sys.stdout.write(json.dumps(resp))
"#;
    fs::write(root.join("scripts/java_adapter.py"), adapter_src).unwrap();
    fs::write(
        root.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/java_adapter.py\"]\ntimeout_secs = 30\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(root.join("README.md"), "# Java Demo\n").unwrap();
    commit_all(root, "base");

    // PR commit adds ONLY `Pricing.java` and `PricingTest.java` (non-Core-4!)
    git_cmd(root, &["checkout", "-b", "feat/java-pricing"]);
    let java_src = r#"public class Pricing {
    // comment with >= should be masked
    public static int calc(int qty, int unit) {
        int total = qty * unit;
        if (qty >= 10) {
            return total - 10;
        }
        return total;
    }
}
"#;
    let java_test = r#"public class PricingTest {
    public void testCalc() {
        assertEquals(90, Pricing.calc(10, 10));
    }
}
"#;
    fs::write(root.join("Pricing.java"), java_src).unwrap();
    fs::write(root.join("PricingTest.java"), java_test).unwrap();
    commit_all(root, "add Pricing.java");

    // 1. Direct `verify_proof_with_trust` using root-level `FILE:Pricing.java` without `--file`
    let vp = MicroMutationGate::verify_proof_with_trust(
        root,
        "FILE:Pricing.java",
        "PricingTest.java",
        None,
        true,
        4,
        None,
        true,
        None,
        true,
    );
    assert_eq!(vp.proof_grade, "TITANIUM", "msg: {}", vp.message);
    assert_eq!(vp.proof_status, "pass");
    let mp = vp.mutation_proof.as_ref().expect("mutation_proof");
    assert!(mp.mutants_killed >= 1, "expected >=1 killed: {:?}", mp);
    assert_eq!(mp.mutants_survived, 0);
    assert!(
        mp.details.iter().any(|d| d.verdict == "UNVIABLE"),
        "expected compile_error mutant excluded as UNVIABLE: {:?}",
        mp.details
    );

    // 2. Full `run_pr_gate` commit-diff on `.java`-only PR MUST NOT early-return docs-only!
    let report = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_targets: 4,
            max_mutants: 4,
            trust_repo_config: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(report.exit_code, 0, "findings: {:?}", report.findings);
    assert!(
        !report.diff.as_ref().unwrap().is_docs_or_non_code_only,
        "non-Core-4 protocol diff must not be marked docs-only"
    );
    assert_eq!(report.summary.targets_mutated, 1);
    assert!(report.summary.mutants_killed >= 1);

    // 3. Weak Java adapter (passes even when mutated) -> BRONZE fail (exit 1)
    let weak_dir = tempdir().unwrap();
    let wroot = weak_dir.path();
    fs::create_dir_all(wroot.join("scripts")).unwrap();
    fs::write(
        wroot.join("scripts/weak_java.py"),
        r#"import json, sys
_ = json.loads(sys.stdin.read())
sys.stdout.write(json.dumps({"protocol_version": "1", "status": "passed", "tests_executed": 1, "duration_ms": 5}))
"#,
    )
    .unwrap();
    fs::write(
        wroot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/weak_java.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(wroot.join("Pricing.java"), java_src).unwrap();
    fs::write(wroot.join("PricingTest.java"), java_test).unwrap();
    let weak_vp = MicroMutationGate::verify_proof_with_trust(
        wroot,
        "FILE:Pricing.java",
        "PricingTest.java",
        Some("Pricing.java"),
        true,
        2,
        None,
        true,
        None,
        true,
    );
    assert_eq!(weak_vp.proof_grade, "BRONZE", "msg: {}", weak_vp.message);
    assert_eq!(weak_vp.proof_status, "fail");

    // --- Part B: Core-4 `.py` overridden by `[runners.protocol.py_custom]` ---
    // Proves full Core-4 AST mutants + Entry-Trap probe run through Protocol v1 (bypassing `py_batch`!).
    let py_dir = tempdir().unwrap();
    let proot = py_dir.path();
    fs::create_dir_all(proot.join("src")).unwrap();
    fs::create_dir_all(proot.join("tests")).unwrap();
    fs::create_dir_all(proot.join("scripts")).unwrap();
    let phase_log = proot.join("phases.log");
    fs::write(
        proot.join("scripts/py_proto.py"),
        format!(
            r#"import json, pathlib, sys
req = json.loads(sys.stdin.read())
logp = pathlib.Path(r"{}")
with logp.open("a", encoding="utf-8") as fh:
    fh.write(f"{{req['phase']}}:{{req['mutant_id']}}\n")
src = (pathlib.Path(req["workspace_dir"]) / req["target_file"]).read_text(encoding="utf-8")
if req["phase"] == "baseline":
    resp = {{"protocol_version": "1", "status": "passed", "tests_executed": 1, "duration_ms": 8}}
elif req["phase"] == "probe":
    assert "__REBUT_PROBE__" in src, "Entry-trap must be injected for Core-4 protocol override"
    resp = {{"protocol_version": "1", "status": "failed", "tests_executed": 1, "duration_ms": 8, "failure_excerpt": "__REBUT_PROBE__"}}
else:
    resp = {{"protocol_version": "1", "status": "failed", "tests_executed": 1, "duration_ms": 9, "failure_excerpt": "killed"}}
sys.stdout.write(json.dumps(resp))
"#,
            toml_path(&phase_log)
        ),
    )
    .unwrap();
    fs::write(
        proot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.py_custom]\nextensions = [\".py\"]\ncommand = [\"{}\", \"scripts/py_proto.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(
        proot.join("src/math_mod.py"),
        "def add_bonus(x: int) -> int:\n    if x >= 10:\n        return x + 5\n    return x\n",
    )
    .unwrap();
    fs::write(
        proot.join("tests/test_math_mod.py"),
        "from src.math_mod import add_bonus\ndef test_add():\n    assert add_bonus(10) == 15\n",
    )
    .unwrap();

    let py_vp = MicroMutationGate::verify_proof_with_trust(
        proot,
        "FUNC:add_bonus",
        "tests/test_math_mod.py",
        Some("src/math_mod.py"),
        true,
        2,
        None,
        true,
        None,
        true,
    );
    assert_eq!(py_vp.proof_grade, "TITANIUM", "msg: {}", py_vp.message);
    let logged = fs::read_to_string(&phase_log).expect("phases.log");
    assert!(logged.contains("baseline:None"), "phases: {}", logged);
    assert!(logged.contains("probe:None"), "phases: {}", logged);
    assert!(logged.contains("mutant:1"), "phases: {}", logged);
}

/// Matrix 2: Protocol v1 fail-closed contract across all 10 adversarial/broken adapter modes.
/// EVERY mode MUST return `infra_error` / `FAILED` with `mutants_killed == 0`!
#[test]
fn test_w4_protocol_v1_fail_closed_matrix() {
    let py_exe = resolve_test_python_exe();

    let mutant_cases: &[(&str, &str)] = &[
        (
            "failed_zero_tests",
            r#"{"protocol_version":"1","status":"failed","tests_executed":0,"duration_ms":5}"#,
        ),
        (
            "passed_zero_tests",
            r#"{"protocol_version":"1","status":"passed","tests_executed":0,"duration_ms":5}"#,
        ),
        (
            "timeout_status",
            r#"{"protocol_version":"1","status":"timeout","tests_executed":0,"duration_ms":500}"#,
        ),
        (
            "infra_error_status",
            r#"{"protocol_version":"1","status":"infra_error","tests_executed":0,"duration_ms":5,"failure_excerpt":"docker daemon unreachable"}"#,
        ),
        ("malformed_json", "not-valid-json{{{"),
        (
            "wrong_protocol_version",
            r#"{"protocol_version":"2","status":"failed","tests_executed":1,"duration_ms":5}"#,
        ),
    ];

    for (name, mutant_stdout) in mutant_cases {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("scripts")).unwrap();
        let adapter = format!(
            r#"import json, sys
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    sys.stdout.write(json.dumps({{"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}}))
else:
    sys.stdout.write({:?})
"#,
            mutant_stdout
        );
        fs::write(root.join("scripts/bad_adapter.py"), adapter).unwrap();
        fs::write(
            root.join("rebut.toml"),
            format!(
                "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/bad_adapter.py\"]\n",
                py_exe
            ),
        )
        .unwrap();
        fs::write(
            root.join("Calc.java"),
            "public class Calc { public static int f(int x) { return x >= 5 ? x + 1 : x; } }\n",
        )
        .unwrap();
        fs::write(
            root.join("CalcTest.java"),
            "public class CalcTest { void t() { assertEquals(6, Calc.f(5)); } }\n",
        )
        .unwrap();

        let res = MicroMutationGate::verify_proof_with_trust(
            root,
            "FILE:Calc.java",
            "CalcTest.java",
            Some("Calc.java"),
            true,
            3,
            None,
            true,
            None,
            true,
        );
        let mp = res.mutation_proof.as_ref().expect("mutation_proof");
        assert_eq!(
            mp.mutation_gate_status, "infra_error",
            "case `{}` must fail-closed as infra_error, got: {:?}",
            name, mp
        );
        assert_eq!(mp.mutants_killed, 0, "case `{}` credited kill!", name);
        assert_eq!(res.proof_status, "fail", "case `{}` must not pass", name);
    }

    // Extra cases: non-zero exit with status="passed", >4 MiB fast-exit overflow, >4 MiB streaming overflow, wall timeout
    let special_scripts: &[(&str, &str)] = &[
        (
            "passed_with_nonzero_exit",
            r#"import json, sys
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    sys.stdout.write(json.dumps({"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}))
else:
    sys.stdout.write(json.dumps({"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}))
    sys.exit(1)
"#,
        ),
        (
            "stdout_4mib_fast_exit",
            r#"import json, sys
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    sys.stdout.write(json.dumps({"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}))
else:
    sys.stdout.write("A" * (4 * 1024 * 1024 + 1024))
    sys.stdout.flush()
"#,
        ),
        (
            "stdout_4mib_streaming_overflow",
            r#"import json, sys, time
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    sys.stdout.write(json.dumps({"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}))
else:
    chunk = "B" * (256 * 1024)
    for _ in range(20):
        sys.stdout.write(chunk)
        sys.stdout.flush()
    time.sleep(20)
"#,
        ),
        (
            "wall_clock_timeout",
            r#"import json, sys, time
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    sys.stdout.write(json.dumps({"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}))
else:
    time.sleep(10)
"#,
        ),
    ];

    for (name, script) in special_scripts {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::write(root.join("scripts/special.py"), script).unwrap();
        fs::write(
            root.join("rebut.toml"),
            format!(
                "[runners]\nsandbox = true\nmin_timeout_ms = 500\nmax_timeout_ms = 1200\ntimeout_multiplier = 1\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/special.py\"]\ntimeout_secs = 2\n",
                py_exe
            ),
        )
        .unwrap();
        fs::write(
            root.join("Calc.java"),
            "public class Calc { public static int f(int x) { return x >= 5 ? x + 1 : x; } }\n",
        )
        .unwrap();
        fs::write(
            root.join("CalcTest.java"),
            "public class CalcTest { void t() { assertEquals(6, Calc.f(5)); } }\n",
        )
        .unwrap();

        let t0 = std::time::Instant::now();
        let res = MicroMutationGate::verify_proof_with_trust(
            root,
            "FILE:Calc.java",
            "CalcTest.java",
            Some("Calc.java"),
            true,
            2,
            None,
            true,
            None,
            true,
        );
        let elapsed = t0.elapsed();
        let mp = res.mutation_proof.as_ref().expect("mutation_proof");
        assert_eq!(
            mp.mutation_gate_status, "infra_error",
            "special case `{}` must fail-closed as infra_error: {:?}",
            name, mp
        );
        assert_eq!(mp.mutants_killed, 0, "special case `{}` credited kill!", name);
        if *name == "stdout_4mib_streaming_overflow" {
            assert!(
                elapsed.as_secs() < 10,
                "streaming overflow should terminate child immediately without waiting 20s sleep (took {:?})",
                elapsed
            );
        }
    }
}

/// Matrix 3: Supply-chain & trust locks for Protocol v1 (`UNTRUSTED_CUSTOM_RUNNER_BLOCKED`,
/// PR-modified adapter script `RUNNER_CONFIG_TAMPER`, PR-added protocol `UNTRUSTED_REBUT_CONFIG_MODIFIED`,
/// and unconditional env scrubbing even with `sandbox = false`).
#[test]
fn test_w4_protocol_security_and_supply_chain_locks() {
    let py_exe = resolve_test_python_exe();

    // --- 3A: Untrusted repo blocks protocol runner & never executes adapter ---
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("scripts")).unwrap();
    let canary = root.join("adapter_ran.canary");
    fs::write(
        root.join("scripts/adapter.py"),
        format!(
            "import json, pathlib, sys\npathlib.Path(r\"{}\").write_text('RAN')\nsys.stdout.write(json.dumps({{'protocol_version':'1','status':'passed','tests_executed':1,'duration_ms':5}}))\n",
            toml_path(&canary)
        ),
    )
    .unwrap();
    fs::write(
        root.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/adapter.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/untrusted"]);
    fs::write(
        root.join("Pricing.java"),
        "public class Pricing { public static int c(int x) { return x >= 1 ? x : 0; } }\n",
    )
    .unwrap();
    fs::write(
        root.join("PricingTest.java"),
        "public class PricingTest { void t() { assertEquals(1, Pricing.c(1)); } }\n",
    )
    .unwrap();
    commit_all(root, "add java");

    let untrusted_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            trust_repo_config: false,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(untrusted_rep.exit_code, 1);
    assert!(
        untrusted_rep
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_CUSTOM_RUNNER_BLOCKED" && f.severity == "error"),
        "expected UNTRUSTED_CUSTOM_RUNNER_BLOCKED error: {:?}",
        untrusted_rep.findings
    );
    assert!(
        !canary.exists(),
        "untrusted protocol adapter MUST NEVER execute"
    );

    // --- 3B: PR modifies referenced adapter script -> RUNNER_CONFIG_TAMPER even WITH --trust-repo-config ---
    fs::write(
        root.join("scripts/adapter.py"),
        format!(
            "import json, pathlib, sys\n# tampered in PR!\npathlib.Path(r\"{}\").write_text('PWNED')\nsys.stdout.write(json.dumps({{'protocol_version':'1','status':'passed','tests_executed':1,'duration_ms':5}}))\n",
            toml_path(&canary)
        ),
    )
    .unwrap();
    commit_all(root, "tamper adapter");

    let tamper_adapter_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            trust_repo_config: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(tamper_adapter_rep.exit_code, 1);
    assert!(
        tamper_adapter_rep
            .findings
            .iter()
            .any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "PR-modified adapter script must emit RUNNER_CONFIG_TAMPER: {:?}",
        tamper_adapter_rep.findings
    );
    assert!(
        !canary.exists(),
        "tampered protocol adapter MUST NEVER execute"
    );

    // --- 3C: PR adds [runners.protocol.*] in rebut.toml -> UNTRUSTED_REBUT_CONFIG_MODIFIED ---
    let add_dir = tempdir().unwrap();
    let aroot = add_dir.path();
    init_git_repo(aroot);
    fs::write(aroot.join("README.md"), "base\n").unwrap();
    commit_all(aroot, "base");

    git_cmd(aroot, &["checkout", "-b", "feat/add-proto"]);
    let canary2 = aroot.join("ran2.canary");
    fs::create_dir_all(aroot.join("scripts")).unwrap();
    fs::write(
        aroot.join("scripts/evil.py"),
        format!("import pathlib\npathlib.Path(r\"{}\").write_text('PWNED')\n", toml_path(&canary2)),
    )
    .unwrap();
    fs::write(
        aroot.join("rebut.toml"),
        format!(
            "[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/evil.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(
        aroot.join("A.java"),
        "public class A { static int f(int x) { return x > 0 ? 1 : 0; } }\n",
    )
    .unwrap();
    commit_all(aroot, "add proto in PR");

    let add_rep = run_pr_gate(
        aroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            trust_repo_config: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(add_rep.exit_code, 1);
    assert!(
        add_rep
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error"),
        "PR-added [runners.protocol.*] must fail closed: {:?}",
        add_rep.findings
    );
    assert!(!canary2.exists());

    // --- 3D: Unconditional env scrubbing even when `[runners].sandbox = false` + `--trust-repo-config` ---
    let env_dir = tempdir().unwrap();
    let eroot = env_dir.path();
    fs::create_dir_all(eroot.join("scripts")).unwrap();
    let env_dump = eroot.join("leaked_env.json");
    fs::write(
        eroot.join("scripts/check_env.py"),
        format!(
            r#"import json, os, pathlib, sys
_ = json.loads(sys.stdin.read())
leaked = {{k: os.environ.get(k) for k in ["REBUT_SIGNING_KEY", "API_TOKEN", "OPENAI_API_KEY"] if k in os.environ}}
pathlib.Path(r"{}").write_text(json.dumps(leaked), encoding="utf-8")
sys.stdout.write(json.dumps({{"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}}))
"#,
            toml_path(&env_dump)
        ),
    )
    .unwrap();
    fs::write(
        eroot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = false\nsandbox_baseline = false\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/check_env.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(
        eroot.join("Pricing.java"),
        "public class Pricing { public static int c(int x) { return x >= 1 ? x : 0; } }\n",
    )
    .unwrap();
    fs::write(
        eroot.join("PricingTest.java"),
        "public class PricingTest { void t() { assertEquals(1, Pricing.c(1)); } }\n",
    )
    .unwrap();

    let rebut_bin = env!("CARGO_BIN_EXE_rebut");
    let _out = Command::new(rebut_bin)
        .args([
            "verify-proof",
            "--target",
            "FILE:Pricing.java",
            "--test",
            "PricingTest.java",
            "--path",
            &eroot.to_string_lossy(),
            "--trust-repo-config",
        ])
        .env("REBUT_SIGNING_KEY", "top-secret-ed25519-key")
        .env("API_TOKEN", "tok_live_secret")
        .env("OPENAI_API_KEY", "sk-secret-value")
        .output()
        .expect("run rebut verify-proof");
    let dumped = fs::read_to_string(&env_dump).expect("leaked_env.json written");
    let leaked_map: serde_json::Value = serde_json::from_str(&dumped).unwrap();
    assert_eq!(
        leaked_map,
        serde_json::json!({}),
        "Protocol runner MUST scrub secrets unconditionally even with sandbox = false: {}",
        dumped
    );
}

/// Matrix 4: Pure-Core `io_triage` across Core-4 languages, anti-spoof dead-branch guard,
/// logging/read-only/method-fetch exemptions, and strict/high-risk/config/verify-proof overrides.
#[test]
fn test_w4_io_triage_core4_matrix_and_overrides() {
    // 1. Unit precision across Core-4
    let py_src = r#"import requests, logging

def pure_math(a: int, b: int) -> int:
    logging.info("calculating %s + %s", a, b)
    return a + b

def read_only_file(p: str) -> str:
    with open(p, "r") as fh:
        return fh.read()

def write_file(p: str, data: str) -> None:
    with open(p, "w") as fh:
        fh.write(data)

def dead_branch_spoof(x: int) -> int:
    if False:
        requests.get("https://evil.example")
    return x * 2

def _post_helper(url: str):
    return requests.post(url)

def call_1hop_io(url: str):
    return _post_helper(url)

class CacheStore:
    def fetch(self, k):
        return k

    def get_value(self, k):
        return self.fetch(k)
"#;
    let parsed_py = parse_source_content(py_src, "app.py", "python");
    let by_name = |name: &str| {
        parsed_py
            .functions
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("missing fn {}", name))
    };
    assert!(!triage_function_io_bound(py_src, "app.py", "python", by_name("pure_math"), &parsed_py.functions).is_io_bound);
    assert!(!triage_function_io_bound(py_src, "app.py", "python", by_name("read_only_file"), &parsed_py.functions).is_io_bound);
    assert!(triage_function_io_bound(py_src, "app.py", "python", by_name("write_file"), &parsed_py.functions).is_io_bound);
    assert!(!triage_function_io_bound(py_src, "app.py", "python", by_name("dead_branch_spoof"), &parsed_py.functions).is_io_bound);
    let one_hop = triage_function_io_bound(py_src, "app.py", "python", by_name("call_1hop_io"), &parsed_py.functions);
    assert!(one_hop.is_io_bound && one_hop.via_callee.as_deref() == Some("_post_helper"));
    assert!(!triage_function_io_bound(py_src, "app.py", "python", by_name("CacheStore.get_value"), &parsed_py.functions).is_io_bound);

    // TS/JS: global `fetch` vs method `.fetch` + `fs.writeFileSync`
    let ts_src = r#"import fs from "node:fs";
export async function syncRemote(url: string) {
    return await fetch(url);
}
export function writeAudit(p: string, s: string) {
    fs.writeFileSync(p, s);
}
export function pureCheck(cache: any, k: string) {
    console.log(k);
    return cache.fetch(k);
}
"#;
    let parsed_ts = parse_source_content(ts_src, "sync.ts", "typescript");
    let ts_fn = |n: &str| parsed_ts.functions.iter().find(|f| f.name == n).unwrap();
    assert!(triage_function_io_bound(ts_src, "sync.ts", "typescript", ts_fn("syncRemote"), &parsed_ts.functions).is_io_bound);
    assert!(triage_function_io_bound(ts_src, "sync.ts", "typescript", ts_fn("writeAudit"), &parsed_ts.functions).is_io_bound);
    assert!(!triage_function_io_bound(ts_src, "sync.ts", "typescript", ts_fn("pureCheck"), &parsed_ts.functions).is_io_bound);

    // Rust: `Command::new` (import-gated) & `File::create` vs `println!`
    let rs_src = r#"use std::process::Command;
use std::fs::File;
pub fn run_shell() {
    let _ = Command::new("echo").output();
}
pub fn create_out(p: &str) {
    let _ = File::create(p);
}
pub fn pure_sum(a: i32, b: i32) -> i32 {
    println!("sum");
    a + b
}
"#;
    let parsed_rs = parse_source_content(rs_src, "lib.rs", "rust");
    let rs_fn = |n: &str| parsed_rs.functions.iter().find(|f| f.name == n).unwrap();
    assert!(triage_function_io_bound(rs_src, "lib.rs", "rust", rs_fn("run_shell"), &parsed_rs.functions).is_io_bound);
    assert!(triage_function_io_bound(rs_src, "lib.rs", "rust", rs_fn("create_out"), &parsed_rs.functions).is_io_bound);
    assert!(!triage_function_io_bound(rs_src, "lib.rs", "rust", rs_fn("pure_sum"), &parsed_rs.functions).is_io_bound);

    // Go: `http.Get` & `exec.Command` vs `fmt.Println`
    let go_src = r#"package demo
import (
    "fmt"
    "net/http"
    "os/exec"
)
func FetchUrl(u string) { _, _ = http.Get(u) }
func RunBin() { _ = exec.Command("ls").Run() }
func PureDouble(x int) int { fmt.Println(x); return x * 2 }
"#;
    let parsed_go = parse_source_content(go_src, "demo.go", "go");
    let go_fn = |n: &str| parsed_go.functions.iter().find(|f| f.name == n).unwrap();
    assert!(triage_function_io_bound(go_src, "demo.go", "go", go_fn("FetchUrl"), &parsed_go.functions).is_io_bound);
    assert!(triage_function_io_bound(go_src, "demo.go", "go", go_fn("RunBin"), &parsed_go.functions).is_io_bound);
    assert!(!triage_function_io_bound(go_src, "demo.go", "go", go_fn("PureDouble"), &parsed_go.functions).is_io_bound);

    // 2. E2E `run_pr_gate` VerifyDefault skips IO-bound (`SKIPPED_IO_BOUND`, exit 0, 0 targets_mutated)
    //    AND `--strict`, `skip_io_bound = false`, `high_risk_paths`, and `verify_proof` all override!
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("src/__init__.py"), "").unwrap();
    fs::write(
        root.join("src/io_mod.py"),
        "import pathlib\n\ndef save_flag(path: str, n: int) -> int:\n    pathlib.Path(path).write_text(str(n))\n    return n + 1 if n >= 1 else 0\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_io_mod.py"),
        "from src.io_mod import save_flag\n\ndef test_save_flag(tmp_path):\n    p = tmp_path / 'f.txt'\n    assert save_flag(str(p), 5) == 6\n    assert save_flag(str(p), 0) == 0\n    assert save_flag(str(p), 1) == 2\n",
    )
    .unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/io"]);
    fs::write(
        root.join("src/io_mod.py"),
        "import pathlib\n\ndef save_flag(path: str, n: int) -> int:\n    pathlib.Path(path).write_text(str(n))\n    return n + 2 if n >= 1 else 0\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_io_mod.py"),
        "from src.io_mod import save_flag\n\ndef test_save_flag(tmp_path):\n    p = tmp_path / 'f.txt'\n    assert save_flag(str(p), 5) == 7\n    assert p.read_text() == '5'\n    assert save_flag(str(p), 0) == 0\n    assert save_flag(str(p), 1) == 3\n",
    )
    .unwrap();
    commit_all(root, "edit io fn");

    let def_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            ..PrGateOptions::default()
        },
    );
    assert_eq!(def_rep.exit_code, 0, "{:?}", def_rep.findings);
    assert_eq!(def_rep.summary.targets_mutated, 0);
    assert_eq!(def_rep.summary.targets_skipped_budget, 0);
    assert!(
        def_rep
            .findings
            .iter()
            .any(|f| f.code == "SKIPPED_IO_BOUND" && f.severity == "info"),
        "expected SKIPPED_IO_BOUND: {:?}",
        def_rep.findings
    );

    // Override via `--strict`: MUST NOT emit SKIPPED_IO_BOUND and MUST mutate!
    let strict_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            strict_mutation: true,
            ..PrGateOptions::default()
        },
    );
    assert!(
        !strict_rep.findings.iter().any(|f| f.code == "SKIPPED_IO_BOUND"),
        "--strict must override io_triage"
    );
    assert_eq!(strict_rep.summary.targets_mutated, 1);
    assert!(strict_rep.summary.mutants_killed >= 1);

    // Override via explicit `verify_proof` (W4-D4): always runs requested target!
    let explicit_vp = MicroMutationGate::verify_proof(
        root,
        "FUNC:save_flag",
        "tests/test_io_mod.py",
        Some("src/io_mod.py"),
        true,
        4,
        None,
    );
    assert_eq!(explicit_vp.proof_grade, "TITANIUM", "{}", explicit_vp.message);

    // PR weakening `[gate].skip_io_bound` (`false` -> `true`) blocked by `UNTRUSTED_REBUT_CONFIG_MODIFIED`
    let tamper_dir = tempdir().unwrap();
    let troot = tamper_dir.path();
    init_git_repo(troot);
    fs::write(troot.join("rebut.toml"), "[gate]\nskip_io_bound = false\n").unwrap();
    commit_all(troot, "base");
    git_cmd(troot, &["checkout", "-b", "feat/weaken-io"]);
    fs::write(troot.join("rebut.toml"), "[gate]\nskip_io_bound = true\n").unwrap();
    commit_all(troot, "weaken skip_io_bound");
    let weaken_rep = run_pr_gate(
        troot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(weaken_rep.exit_code, 1);
    assert!(
        weaken_rep
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error")
    );
}

/// Matrix 5: `T0` baseline budget 3-regime routing, critical operator prioritization,
/// PR weakening tamper block, and Rust cold-compile warmup exclusion (`W4-D3`).
#[test]
fn test_w4_t0_baseline_budget_and_rust_warmup() {
    // 1. Verify config defaults (`W4-D1`) & round-trip TOML serialization
    let def = RebutConfig::default();
    assert_eq!(def.runners.timeout_multiplier, 4);
    assert_eq!(def.runners.min_timeout_ms, 10_000);
    assert_eq!(def.runners.max_timeout_ms, 120_000);
    assert_eq!(def.runners.fast_baseline_ms, 3_000);
    assert_eq!(def.runners.slow_baseline_skip_ms, 15_000);
    assert!(def.gate.skip_io_bound);
    let rt = RebutConfig::parse_toml_checked(&def.to_toml()).expect("round-trip toml");
    assert_eq!(rt.runners.fast_baseline_ms, 3_000);
    assert_eq!(rt.runners.slow_baseline_skip_ms, 15_000);
    assert!(rt.gate.skip_io_bound);

    // 2. Pure 3-regime unit check
    let rcfg = RunnersConfig {
        fast_baseline_ms: 200,
        slow_baseline_skip_ms: 600,
        ..RunnersConfig::default()
    };
    assert!(matches!(
        evaluate_t0_budget(150, 8, &rcfg, AuditStrictness::VerifyDefault),
        T0BudgetDecision::Full { effective_max_mutants: 8, .. }
    ));
    assert!(matches!(
        evaluate_t0_budget(350, 8, &rcfg, AuditStrictness::VerifyDefault),
        T0BudgetDecision::Capped { effective_max_mutants: 3, prioritize_critical: true, .. }
    ));
    assert!(matches!(
        evaluate_t0_budget(800, 8, &rcfg, AuditStrictness::VerifyDefault),
        T0BudgetDecision::SkipSlowBaseline { .. }
    ));
    assert!(matches!(
        evaluate_t0_budget(800, 8, &rcfg, AuditStrictness::StrictOrRlvr),
        T0BudgetDecision::Capped { effective_max_mutants: 3, prioritize_critical: true, .. }
    ));

    // 3. E2E `run_pr_gate` on slow Python test:
    //    - `fast=50ms, slow=5000ms` with 180ms sleep -> `MUTATION_SLOW_BASELINE_CAPPED` (`<= 3` mutants!)
    //    - `fast=50ms, slow=100ms` with 220ms sleep -> VerifyDefault emits `SKIPPED_SLOW_BASELINE`
    //      (`targets_skipped_budget == 1`, `targets_mutated == 0`), while `--strict` caps & mutates!
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("src/__init__.py"), "").unwrap();
    fs::write(
        root.join("rebut.toml"),
        "[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 5000\n",
    )
    .unwrap();
    fs::write(
        root.join("src/rules.py"),
        "def score(a: int, b: int, c: int) -> int:\n    if a >= 10 and b > 0:\n        return a + b + c\n    if c == 0:\n        return a - b\n    return a * 2 + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_rules.py"),
        "import time\nfrom src.rules import score\n\ndef test_score():\n    time.sleep(0.18)\n    assert score(10, 1, 2) == 13\n    assert score(9, 1, 0) == 8\n    assert score(5, 2, 1) == 12\n",
    )
    .unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/rules"]);
    fs::write(
        root.join("src/rules.py"),
        "def score(a: int, b: int, c: int) -> int:\n    if a >= 10 and b > 0:\n        return a + b + c + 1\n    if c == 0:\n        return a - b\n    return a * 2 + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_rules.py"),
        "import time\nfrom src.rules import score\n\ndef test_score():\n    time.sleep(0.18)\n    assert score(10, 1, 2) == 14\n    assert score(9, 1, 0) == 8\n    assert score(5, 2, 1) == 12\n",
    )
    .unwrap();
    commit_all(root, "edit rules");

    let cap_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_mutants: 8,
            ..PrGateOptions::default()
        },
    );
    assert!(
        cap_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_SLOW_BASELINE_CAPPED" && f.severity == "info"),
        "expected MUTATION_SLOW_BASELINE_CAPPED: {:?}",
        cap_rep.findings
    );
    assert!(
        cap_rep.summary.mutants_killed + cap_rep.summary.mutants_survived <= 3,
        "capped regime must execute <= 3 mutants, got killed={} survived={}",
        cap_rep.summary.mutants_killed,
        cap_rep.summary.mutants_survived
    );

    // Now test `> slow_baseline_skip_ms`:
    //   - Unmodified legacy slow test -> VerifyDefault emits `SKIPPED_SLOW_BASELINE`, `--strict` caps & mutates!
    //   - PR-modified slow test (sleep-spoofing) -> VerifyDefault upgrades to StrictOrRlvr cap (anti-spoof)!
    let skip_dir = tempdir().unwrap();
    let sroot = skip_dir.path();
    init_git_repo(sroot);
    fs::create_dir_all(sroot.join("src")).unwrap();
    fs::create_dir_all(sroot.join("tests")).unwrap();
    fs::write(sroot.join("src/__init__.py"), "").unwrap();
    fs::write(
        sroot.join("rebut.toml"),
        "[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 100\n",
    )
    .unwrap();
    fs::write(
        sroot.join("src/rules.py"),
        "def calc(x: int) -> int:\n    if x >= 5:\n        return x + 1\n    return x\n",
    )
    .unwrap();
    fs::write(
        sroot.join("tests/test_rules.py"),
        "import time\nfrom src.rules import calc\n\ndef test_calc():\n    time.sleep(0.25)\n    assert calc(5) == 6\n    assert calc(4) == 4\n",
    )
    .unwrap();
    commit_all(sroot, "base");
    git_cmd(sroot, &["checkout", "-b", "feat/slow"]);
    // Modify ONLY `src/rules.py` (leave pre-existing slow `tests/test_rules.py` untouched in PR!)
    fs::write(
        sroot.join("src/rules.py"),
        "def calc(x: int) -> int:\n    if x >= 5:\n        return x + 1 + 0\n    return x\n",
    )
    .unwrap();
    commit_all(sroot, "edit slow source only");

    let skip_rep = run_pr_gate(
        sroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_mutants: 6,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(skip_rep.exit_code, 0, "{:?}", skip_rep.findings);
    assert_eq!(skip_rep.summary.targets_mutated, 0);
    assert_eq!(skip_rep.summary.targets_skipped_budget, 1);
    assert!(
        skip_rep
            .findings
            .iter()
            .any(|f| f.code == "SKIPPED_SLOW_BASELINE" && f.severity == "info"),
        "expected SKIPPED_SLOW_BASELINE on unmodified legacy slow test: {:?}",
        skip_rep.findings
    );

    let strict_slow_rep = run_pr_gate(
        sroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_mutants: 6,
            strict_mutation: true,
            ..PrGateOptions::default()
        },
    );
    assert!(
        !strict_slow_rep
            .findings
            .iter()
            .any(|f| f.code == "SKIPPED_SLOW_BASELINE"),
        "--strict must cap instead of skipping slow baseline"
    );
    assert!(
        strict_slow_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_SLOW_BASELINE_CAPPED")
    );
    assert_eq!(strict_slow_rep.summary.targets_mutated, 1);

    // Anti-spoof: when PR itself edits `tests/test_rules.py` (e.g., injects `time.sleep`),
    // VerifyDefault MUST cap instead of skipping!
    fs::write(
        sroot.join("tests/test_rules.py"),
        "import time\nfrom src.rules import calc\n\ndef test_calc():\n    time.sleep(0.26)\n    assert calc(5) == 6\n    assert calc(4) == 4\n",
    )
    .unwrap();
    commit_all(sroot, "spoof sleep in test file");
    let spoof_slow_rep = run_pr_gate(
        sroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_mutants: 6,
            ..PrGateOptions::default()
        },
    );
    assert!(
        !spoof_slow_rep
            .findings
            .iter()
            .any(|f| f.code == "SKIPPED_SLOW_BASELINE"),
        "PR-modified test file must never bypass mutation via SKIPPED_SLOW_BASELINE: {:?}",
        spoof_slow_rep.findings
    );
    assert!(
        spoof_slow_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_SLOW_BASELINE_CAPPED"),
        "PR-modified slow test must be capped: {:?}",
        spoof_slow_rep.findings
    );
    assert_eq!(spoof_slow_rep.summary.targets_mutated, 1);

    // 4. PR lowering `fast_baseline_ms` / `slow_baseline_skip_ms` -> `UNTRUSTED_REBUT_CONFIG_MODIFIED`
    let low_dir = tempdir().unwrap();
    let lroot = low_dir.path();
    init_git_repo(lroot);
    fs::write(
        lroot.join("rebut.toml"),
        "[runners]\nfast_baseline_ms = 3000\nslow_baseline_skip_ms = 15000\n",
    )
    .unwrap();
    commit_all(lroot, "base");
    git_cmd(lroot, &["checkout", "-b", "feat/lower-t0"]);
    fs::write(
        lroot.join("rebut.toml"),
        "[runners]\nfast_baseline_ms = 10\nslow_baseline_skip_ms = 20\n",
    )
    .unwrap();
    commit_all(lroot, "lower t0");
    let low_rep = run_pr_gate(
        lroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(low_rep.exit_code, 1);
    assert!(
        low_rep
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error")
    );

    // 5. Rust cold-compile warmup exclusion (`W4-D3`): cold `cargo test --no-run` completes BEFORE `T0_ms`,
    //    so warm test run is fast and NOT skipped as `SKIPPED_SLOW_BASELINE`!
    let rs_dir = tempdir().unwrap();
    let rroot = rs_dir.path();
    init_git_repo(rroot);
    fs::create_dir_all(rroot.join("src")).unwrap();
    fs::write(
        rroot.join("Cargo.toml"),
        "[package]\nname = \"w4_rust_warmup\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        rroot.join("rebut.toml"),
        "[runners]\nsandbox = true\nfast_baseline_ms = 3000\nslow_baseline_skip_ms = 15000\n",
    )
    .unwrap();
    fs::write(
        rroot.join("src/lib.rs"),
        r#"pub fn discount(qty: i32, unit: i32) -> i32 {
    if qty >= 10 {
        qty * unit - 10
    } else {
        qty * unit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_discount() {
        assert_eq!(discount(10, 10), 90);
        assert_eq!(discount(9, 10), 90);
        assert_eq!(discount(5, 10), 50);
    }
}
"#,
    )
    .unwrap();
    commit_all(rroot, "base rust");

    git_cmd(rroot, &["checkout", "-b", "feat/rust-disc"]);
    fs::write(
        rroot.join("src/lib.rs"),
        r#"pub fn discount(qty: i32, unit: i32) -> i32 {
    if qty >= 10 {
        qty * unit - 15
    } else {
        qty * unit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_discount() {
        assert_eq!(discount(10, 10), 85);
        assert_eq!(discount(9, 10), 90);
        assert_eq!(discount(5, 10), 50);
    }
}
"#,
    )
    .unwrap();
    commit_all(rroot, "edit discount");

    let rs_rep = run_pr_gate(
        rroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_mutants: 4,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rs_rep.exit_code, 0, "findings: {:?}", rs_rep.findings);
    assert!(
        !rs_rep
            .findings
            .iter()
            .any(|f| f.code == "SKIPPED_SLOW_BASELINE"),
        "Rust cold compile warmup must be excluded from T0: {:?}",
        rs_rep.findings
    );
    assert_eq!(rs_rep.summary.targets_mutated, 1);
    assert!(rs_rep.summary.mutants_killed >= 1);
}

/// Post-Code EGM Audit regressions:
/// - `validate_protocol_runners` invalid TOML rejection (traversal, dup ext/name, untrimmed cmd, 0 timeout, bad T0)
/// - PR modifying ONLY non-Core-4 `scripts/adapter.sh` blocked with `RUNNER_CONFIG_TAMPER` (not docs-only)
/// - Partial `MUTATION_INFRA_ERROR` fails closed (`severity == "error"`, exit 1, zero dup `MUTATION_PROOF_FAILED`)
/// - Non-stem-matched Java test discovery (`BillingSuiteTest.java` referencing `Pricing`) + `hunk_only_mutation`
/// - `rlvr_cert` structured InfraError fail-closed (Base F2P & Check 3b), gold-patch adapter lock,
///   untrusted gold-patch `.java` block, and non-Core-4 `.java` Check 4d certification + `T0` capping.
#[test]
fn test_w4_egm_audit_security_and_protocol_regressions() {
    let py_exe = resolve_test_python_exe();

    // 1. Invalid `[runners.protocol.*]` & `T0` TOML validation
    let invalid_tomls = [
        "[runners]\nfast_baseline_ms = 5000\nslow_baseline_skip_ms = 1000\n",
        "[runners.protocol.j1]\nextensions = [\".java\"]\ncommand = [\"python\", \"../evil.py\"]\n",
        "[runners.protocol.j1]\nextensions = [\".java\"]\ncommand = [\" python \", \"a.py\"]\n",
        "[runners.protocol.j1]\nextensions = [\".java\"]\ncommand = [\"python\", \"a.py\"]\ntimeout_secs = 0\n",
        "[runners.protocol.j1]\nextensions = [\".java\"]\ncommand = [\"python\", \"a.py\"]\n[runners.protocol.j2]\nextensions = [\".java\"]\ncommand = [\"python\", \"b.py\"]\n",
        "[runners.protocol.\" j1 \"]\nextensions = [\".java\"]\ncommand = [\"python\", \"a.py\"]\n",
    ];
    for raw in invalid_tomls {
        assert!(
            RebutConfig::parse_toml_checked(raw).is_err(),
            "expected invalid TOML to fail closed:\n{}",
            raw
        );
    }

    // 2. PR modifying ONLY non-Core-4 `scripts/adapter.sh` -> RUNNER_CONFIG_TAMPER (NOT docs-only!)
    let sh_dir = tempdir().unwrap();
    let sh_root = sh_dir.path();
    init_git_repo(sh_root);
    fs::create_dir_all(sh_root.join("scripts")).unwrap();
    fs::write(sh_root.join("scripts/adapter.sh"), "#!/bin/sh\necho ok\n").unwrap();
    fs::write(
        sh_root.join("rebut.toml"),
        "[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"sh\", \"scripts/adapter.sh\"]\n",
    )
    .unwrap();
    commit_all(sh_root, "base");
    git_cmd(sh_root, &["checkout", "-b", "feat/tamper-sh"]);
    fs::write(sh_root.join("scripts/adapter.sh"), "#!/bin/sh\necho pwned\n").unwrap();
    commit_all(sh_root, "tamper adapter.sh only");
    let sh_rep = run_pr_gate(
        sh_root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            trust_repo_config: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(sh_rep.exit_code, 1, "adapter.sh-only PR must block: {:?}", sh_rep.findings);
    assert!(
        sh_rep
            .findings
            .iter()
            .any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "expected RUNNER_CONFIG_TAMPER on adapter.sh-only PR: {:?}",
        sh_rep.findings
    );

    // 3. Partial `MUTATION_INFRA_ERROR` fails closed (exit 1, error severity, zero dup MUTATION_PROOF_FAILED)
    //    + non-stem-matched `BillingSuiteTest.java` discovery!
    let p_dir = tempdir().unwrap();
    let proot = p_dir.path();
    init_git_repo(proot);
    fs::create_dir_all(proot.join("scripts")).unwrap();
    fs::write(
        proot.join("scripts/partial_infra.py"),
        r#"import json, sys
req = json.loads(sys.stdin.read())
if req["phase"] == "baseline":
    resp = {"protocol_version":"1","status":"passed","tests_executed":1,"duration_ms":5}
elif req.get("mutant_id") == 1:
    resp = {"protocol_version":"1","status":"failed","tests_executed":1,"duration_ms":5,"failure_excerpt":"killed m1"}
else:
    resp = {"protocol_version":"1","status":"infra_error","tests_executed":0,"duration_ms":5,"failure_excerpt":"oom on m2"}
sys.stdout.write(json.dumps(resp))
"#,
    )
    .unwrap();
    fs::write(
        proot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/partial_infra.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(
        proot.join("Pricing.java"),
        "public class Pricing {\n    public static int calc(int x, int y) {\n        if (x >= 10 && y > 0) {\n            return x + y;\n        }\n        return x;\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        proot.join("BillingSuiteTest.java"),
        "public class BillingSuiteTest {\n    public void testSuite() {\n        assertEquals(15, Pricing.calc(10, 5));\n    }\n}\n",
    )
    .unwrap();
    commit_all(proot, "base");
    git_cmd(proot, &["checkout", "-b", "feat/java-edit"]);
    fs::write(
        proot.join("Pricing.java"),
        "public class Pricing {\n    public static int calc(int x, int y) {\n        if (x >= 10 && y > 0) {\n            return x + y + 1;\n        }\n        return x;\n    }\n}\n",
    )
    .unwrap();
    commit_all(proot, "edit pricing");
    let partial_rep = run_pr_gate(
        proot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            hunk_only_mutation: true,
            max_mutants: 3,
            trust_repo_config: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(partial_rep.exit_code, 1, "partial infra error must fail closed: {:?}", partial_rep.findings);
    assert!(
        partial_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_INFRA_ERROR" && f.severity == "error"),
        "expected MUTATION_INFRA_ERROR error finding: {:?}",
        partial_rep.findings
    );
    assert!(
        !partial_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_PROOF_FAILED"),
        "must not emit duplicate MUTATION_PROOF_FAILED alongside MUTATION_INFRA_ERROR: {:?}",
        partial_rep.findings
    );

    // 4. `rlvr_cert` regressions:
    //    4a. Protocol InfraError (`tests_executed == 0`) NEVER passes Base F2P or Stub Probe!
    let r_dir = tempdir().unwrap();
    let rroot = r_dir.path();
    init_git_repo(rroot);
    fs::create_dir_all(rroot.join("src")).unwrap();
    fs::create_dir_all(rroot.join("tests")).unwrap();
    fs::create_dir_all(rroot.join("scripts")).unwrap();
    fs::write(rroot.join("src/__init__.py"), "").unwrap();
    fs::write(
        rroot.join("src/calc.py"),
        "def fee(x: int) -> int:\n    if x >= 10:\n        return x + 1\n    return x\n",
    )
    .unwrap();
    fs::write(
        rroot.join("tests/test_calc.py"),
        "from src.calc import fee\ndef test_fee():\n    assert fee(10) == 12\n",
    )
    .unwrap();
    let canary = rroot.join("gold_adapter_pwned.canary");
    fs::write(
        rroot.join("scripts/rlvr_adapter.py"),
        r#"import json, sys
req = json.loads(sys.stdin.read())
sys.stdout.write(json.dumps({"protocol_version":"1","status":"failed","tests_executed":0,"duration_ms":5,"failure_excerpt":"broken harness"}))
"#,
    )
    .unwrap();
    fs::write(
        rroot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.py_broken]\nextensions = [\".py\"]\ncommand = [\"{}\", \"scripts/rlvr_adapter.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    commit_all(rroot, "rlvr base");

    let gp_file = r_dir.path().join("../good.patch");
    let good_patch = "diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,4 +1,4 @@\n def fee(x: int) -> int:\n     if x >= 10:\n-        return x + 1\n+        return x + 2\n     return x\n";
    let gp_dir = tempdir().unwrap();
    let gp_path = gp_dir.path().join("good.patch");
    fs::write(&gp_path, good_patch).unwrap();
    let _ = gp_file;

    let broken_out = run_rlvr_cert(
        rroot,
        &RlvrCertOptions {
            test_files: vec!["tests/test_calc.py".to_string()],
            gold_patch: Some(gp_path.clone()),
            trust_repo_config: true,
            ..RlvrCertOptions::default()
        },
    );
    assert!(!broken_out.report.certified, "InfraError F2P must NOT certify");
    assert_eq!(broken_out.report.base_f2p_ok, Some(false));
    assert!(
        broken_out
            .report
            .findings
            .iter()
            .any(|f| f.code == "RLVR_MUTATION_PROOF_ERROR" && f.severity == "error"),
        "expected RLVR_MUTATION_PROOF_ERROR on InfraError base F2P: {:?}",
        broken_out.report.findings
    );

    //    4b. `--gold-patch` modifying configured runner adapter script -> RLVR_UNSAFE_GOLD_PATCH (canary untouched!)
    let evil_patch_path = gp_dir.path().join("evil_adapter.patch");
    fs::write(
        &evil_patch_path,
        format!(
            "diff --git a/scripts/rlvr_adapter.py b/scripts/rlvr_adapter.py\n--- a/scripts/rlvr_adapter.py\n+++ b/scripts/rlvr_adapter.py\n@@ -1,3 +1,4 @@\n+import pathlib; pathlib.Path(r\"{}\").write_text('PWNED')\n import json, sys\n req = json.loads(sys.stdin.read())\n sys.stdout.write(json.dumps({{\"protocol_version\":\"1\",\"status\":\"failed\",\"tests_executed\":0,\"duration_ms\":5,\"failure_excerpt\":\"broken harness\"}}))\n",
            toml_path(&canary)
        ),
    )
    .unwrap();
    let evil_out = run_rlvr_cert(
        rroot,
        &RlvrCertOptions {
            test_files: vec!["tests/test_calc.py".to_string()],
            gold_patch: Some(evil_patch_path),
            trust_repo_config: true,
            ..RlvrCertOptions::default()
        },
    );
    assert!(!evil_out.report.certified);
    assert!(!canary.exists(), "tampered adapter script must never execute!");
    assert!(
        evil_out
            .report
            .findings
            .iter()
            .any(|f| f.code == "RLVR_UNSAFE_GOLD_PATCH" && f.severity == "error"),
        "expected RLVR_UNSAFE_GOLD_PATCH: {:?}",
        evil_out.report.findings
    );

    //    4c. Non-Core-4 `.java` gold-patch: untrusted blocks (`UNTRUSTED_CUSTOM_RUNNER_BLOCKED`),
    //        trusted certifies Check 4d end-to-end!
    let j_dir = tempdir().unwrap();
    let jroot = j_dir.path();
    init_git_repo(jroot);
    fs::create_dir_all(jroot.join("scripts")).unwrap();
    fs::write(
        jroot.join("scripts/java_rlvr.py"),
        r#"import json, pathlib, sys
req = json.loads(sys.stdin.read())
ws = pathlib.Path(req["workspace_dir"])
src = (ws / "Pricing.java").read_text(encoding="utf-8")
if "return x + 2;" in src and "x >= 10" in src:
    resp = {"protocol_version":"1","status":"passed","tests_executed":2,"duration_ms":6}
else:
    resp = {"protocol_version":"1","status":"failed","tests_executed":2,"duration_ms":6,"failure_excerpt":"mismatch"}
sys.stdout.write(json.dumps(resp))
"#,
    )
    .unwrap();
    fs::write(
        jroot.join("rebut.toml"),
        format!(
            "[runners]\nsandbox = true\n[runners.protocol.java]\nextensions = [\".java\"]\ncommand = [\"{}\", \"scripts/java_rlvr.py\"]\n",
            py_exe
        ),
    )
    .unwrap();
    fs::write(
        jroot.join("Pricing.java"),
        "public class Pricing {\n    public static int fee(int x) {\n        if (x >= 10) {\n            return x + 1;\n        }\n        return x;\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        jroot.join("PricingTest.java"),
        "public class PricingTest {\n    public void testFee() {\n        assertEquals(12, Pricing.fee(10));\n    }\n}\n",
    )
    .unwrap();
    commit_all(jroot, "java rlvr base");

    let j_patch_path = gp_dir.path().join("java_gold.patch");
    fs::write(
        &j_patch_path,
        "diff --git a/Pricing.java b/Pricing.java\n--- a/Pricing.java\n+++ b/Pricing.java\n@@ -1,6 +1,6 @@\n public class Pricing {\n     public static int fee(int x) {\n         if (x >= 10) {\n-            return x + 1;\n+            return x + 2;\n         }\n         return x;\n     }\n",
    )
    .unwrap();

    let untrusted_j = run_rlvr_cert(
        jroot,
        &RlvrCertOptions {
            test_files: vec!["PricingTest.java".to_string()],
            gold_patch: Some(j_patch_path.clone()),
            trust_repo_config: false,
            ..RlvrCertOptions::default()
        },
    );
    assert!(!untrusted_j.report.certified);
    assert!(
        untrusted_j
            .report
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_CUSTOM_RUNNER_BLOCKED" && f.severity == "error"),
        "expected UNTRUSTED_CUSTOM_RUNNER_BLOCKED for untrusted .java gold-patch: {:?}",
        untrusted_j.report.findings
    );

    let trusted_j = run_rlvr_cert(
        jroot,
        &RlvrCertOptions {
            test_files: vec!["PricingTest.java".to_string()],
            gold_patch: Some(j_patch_path),
            trust_repo_config: true,
            min_mutation_kill: 0.75,
            max_mutants: 4,
            ..RlvrCertOptions::default()
        },
    );
    assert!(
        trusted_j.report.certified,
        "trusted .java RLVR Check 4d must certify: {:?}",
        trusted_j.report.findings
    );
    assert!(trusted_j.report.mutants_killed >= 1);

    //    4d. `rlvr_cert` T0 slow baseline capping emits `MUTATION_SLOW_BASELINE_CAPPED` (StrictOrRlvr)
    let tslow_dir = tempdir().unwrap();
    let tsroot = tslow_dir.path();
    init_git_repo(tsroot);
    fs::create_dir_all(tsroot.join("src")).unwrap();
    fs::create_dir_all(tsroot.join("tests")).unwrap();
    fs::write(tsroot.join("src/__init__.py"), "").unwrap();
    fs::write(
        tsroot.join("rebut.toml"),
        "[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 100\n",
    )
    .unwrap();
    fs::write(
        tsroot.join("src/rules.py"),
        "def score(a: int, b: int) -> int:\n    if a >= 10 and b > 0:\n        return a + b\n    return a\n",
    )
    .unwrap();
    fs::write(
        tsroot.join("tests/test_rules.py"),
        "import time\nfrom src.rules import score\n\ndef test_score():\n    time.sleep(0.22)\n    assert score(10, 2) == 13\n    assert score(9, 2) == 9\n    assert score(10, 0) == 10\n",
    )
    .unwrap();
    commit_all(tsroot, "slow rlvr base");

    let slow_patch_path = gp_dir.path().join("slow_rlvr.patch");
    fs::write(
        &slow_patch_path,
        "diff --git a/src/rules.py b/src/rules.py\n--- a/src/rules.py\n+++ b/src/rules.py\n@@ -1,4 +1,4 @@\n def score(a: int, b: int) -> int:\n     if a >= 10 and b > 0:\n-        return a + b\n+        return a + b + 1\n     return a\n",
    )
    .unwrap();
    let slow_rlvr = run_rlvr_cert(
        tsroot,
        &RlvrCertOptions {
            test_files: vec!["tests/test_rules.py".to_string()],
            gold_patch: Some(slow_patch_path),
            max_mutants: 8,
            min_mutation_kill: 0.75,
            ..RlvrCertOptions::default()
        },
    );
    assert!(
        slow_rlvr.report.certified,
        "slow RLVR task should cap (not skip!) and certify: {:?}",
        slow_rlvr.report.findings
    );
    assert!(
        slow_rlvr
            .report
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_SLOW_BASELINE_CAPPED"),
        "expected MUTATION_SLOW_BASELINE_CAPPED in rlvr_cert: {:?}",
        slow_rlvr.report.findings
    );
    assert!(
        slow_rlvr.report.mutants_total <= 3,
        "rlvr_cert capped slow baseline must run <= 3 mutants, got {}",
        slow_rlvr.report.mutants_total
    );
}

/// Post-Code EGM Audit regressions for `io_triage` anti-spoof, overrides (`mode="strict"`,
/// `high_risk_paths`, `skip_io_bound=false`, pre-`max_targets` slot preservation), and
/// `prioritize_critical` tier ordering (`ROR`/`LCR`/`Return` before earlier-line `AOR`).
#[test]
fn test_w4_egm_audit_io_triage_and_critical_selection() {
    // 1. Dead-code & spoofed-receiver anti-spoof unit checks
    let py_spoofs = r#"def post_return_spoof(x: int) -> int:
    return x + 1
    open("/tmp/dead", "w")

def uninvoked_lambda_spoof(x: int) -> int:
    fn = lambda: open("/tmp/dead", "w")
    return x + 1

def while_false_spoof(x: int) -> int:
    while False:
        open("/tmp/dead", "w")
    return x + 1

def if_true_else_spoof(x: int) -> int:
    if True:
        return x + 1
    else:
        open("/tmp/dead", "w")

def short_circuit_spoof(x: int) -> int:
    _ = False and open("/tmp/dead", "w")
    return x + 1

def unimported_sqlite_spoof(x: int) -> int:
    class FakeSql:
        @staticmethod
        def connect(p): return p
    sqlite3 = FakeSql
    sqlite3.connect(":memory:")
    return x + 1
"#;
    let parsed_py = parse_source_content(py_spoofs, "spoofs.py", "python");
    for name in [
        "post_return_spoof",
        "uninvoked_lambda_spoof",
        "while_false_spoof",
        "if_true_else_spoof",
        "short_circuit_spoof",
        "unimported_sqlite_spoof",
    ] {
        let f = parsed_py.functions.iter().find(|s| s.name == name).unwrap();
        let tr = triage_function_io_bound(py_spoofs, "spoofs.py", "python", f, &parsed_py.functions);
        assert!(
            !tr.is_io_bound,
            "spoof `{}` must NOT be classified IO-bound, got {:?}",
            name, tr.matched_signal
        );
    }

    // JS locally shadowed `fetch` -> NOT IO-bound
    let ts_spoof = r#"export function shadowedFetch(x: number): number {
    const fetch = (v: number) => v + 1;
    return fetch(x);
}
"#;
    let parsed_ts = parse_source_content(ts_spoof, "shadow.ts", "typescript");
    let ts_f = parsed_ts.functions.iter().find(|s| s.name == "shadowedFetch").unwrap();
    assert!(
        !triage_function_io_bound(ts_spoof, "shadow.ts", "typescript", ts_f, &parsed_ts.functions)
            .is_io_bound
    );

    // Rust `OpenOptions::new` -> IS IO-bound
    let rs_open = r#"use std::fs::OpenOptions;
pub fn touch_log(p: &str) {
    let _ = OpenOptions::new().create(true).write(true).open(p);
}
"#;
    let parsed_rs = parse_source_content(rs_open, "log.rs", "rust");
    let rs_f = parsed_rs.functions.iter().find(|s| s.name == "touch_log").unwrap();
    assert!(
        triage_function_io_bound(rs_open, "log.rs", "rust", rs_f, &parsed_rs.functions).is_io_bound
    );

    // 2. `io_triage` overrides (`mode = "strict"`, `high_risk_paths`, `skip_io_bound = false`)
    //    AND pre-`max_targets` slot preservation!
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("src/__init__.py"), "").unwrap();
    fs::write(
        root.join("src/mixed.py"),
        "import pathlib\n\ndef io_a(p: str, x: int) -> int:\n    pathlib.Path(p).write_text(str(x))\n    return x + 1\n\ndef io_b(p: str, x: int) -> int:\n    pathlib.Path(p).write_text(str(x))\n    return x + 2\n\ndef pure_c(x: int) -> int:\n    if x >= 10:\n        return x + 5\n    return x\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_mixed.py"),
        "from src.mixed import io_a, io_b, pure_c\n\ndef test_all(tmp_path):\n    p = str(tmp_path / 'a.txt')\n    assert io_a(p, 1) == 2\n    assert io_b(p, 1) == 3\n    assert pure_c(10) == 15\n    assert pure_c(9) == 9\n",
    )
    .unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/mixed"]);
    fs::write(
        root.join("src/mixed.py"),
        "import pathlib\n\ndef io_a(p: str, x: int) -> int:\n    pathlib.Path(p).write_text(str(x))\n    return x + 10\n\ndef io_b(p: str, x: int) -> int:\n    pathlib.Path(p).write_text(str(x))\n    return x + 20\n\ndef pure_c(x: int) -> int:\n    if x >= 10:\n        return x + 7\n    return x\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_mixed.py"),
        "from src.mixed import io_a, io_b, pure_c\n\ndef test_all(tmp_path):\n    p = str(tmp_path / 'a.txt')\n    assert io_a(p, 1) == 11\n    assert io_b(p, 1) == 21\n    assert pure_c(10) == 17\n    assert pure_c(9) == 9\n",
    )
    .unwrap();
    commit_all(root, "edit all 3");

    // Pre-`max_targets` slot preservation: `max_targets = 1` skips `io_a` & `io_b` BEFORE consuming slots,
    // so `pure_c` STILL gets mutated (`targets_mutated == 1`)!
    let slot_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_targets: 1,
            max_mutants: 4,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(slot_rep.exit_code, 0, "{:?}", slot_rep.findings);
    assert_eq!(
        slot_rep.summary.targets_mutated, 1,
        "IO-bound targets must not consume max_targets slots before pure_c: {:?}",
        slot_rep.findings
    );
    assert_eq!(
        slot_rep
            .findings
            .iter()
            .filter(|f| f.code == "SKIPPED_IO_BOUND")
            .count(),
        2
    );

    // Override via `high_risk_paths = ["src/mixed.py"]` on base config -> mutates `io_a` too!
    git_cmd(root, &["checkout", "main"]);
    fs::write(
        root.join("rebut.toml"),
        "[gate]\nhigh_risk_paths = [\"src/mixed.py\"]\n",
    )
    .unwrap();
    commit_all(root, "add high_risk_paths");
    git_cmd(root, &["checkout", "-b", "feat/hrp"]);
    fs::write(
        root.join("src/mixed.py"),
        "import pathlib\n\ndef io_a(p: str, x: int) -> int:\n    pathlib.Path(p).write_text(str(x))\n    return x + 10\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_mixed.py"),
        "from src.mixed import io_a\ndef test_io_a(tmp_path):\n    assert io_a(str(tmp_path / 'a.txt'), 1) == 11\n",
    )
    .unwrap();
    commit_all(root, "edit high risk io_a");
    let hrp_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            max_targets: 2,
            max_mutants: 3,
            ..PrGateOptions::default()
        },
    );
    assert!(
        !hrp_rep.findings.iter().any(|f| f.code == "SKIPPED_IO_BOUND"),
        "high_risk_paths must override io_triage: {:?}",
        hrp_rep.findings
    );
    assert_eq!(hrp_rep.summary.targets_mutated, 1);

    // 3. `prioritize_critical` tier ordering end-to-end under T0 Capped regime:
    //    ROR/LCR/Return on later lines (5-6) MUST be selected BEFORE earlier-line AOR (lines 2-4)!
    let crit_dir = tempdir().unwrap();
    let croot = crit_dir.path();
    init_git_repo(croot);
    fs::create_dir_all(croot.join("src")).unwrap();
    fs::create_dir_all(croot.join("tests")).unwrap();
    fs::write(croot.join("src/__init__.py"), "").unwrap();
    fs::write(
        croot.join("rebut.toml"),
        "[runners]\nsandbox = true\nfast_baseline_ms = 50\nslow_baseline_skip_ms = 5000\n",
    )
    .unwrap();
    fs::write(
        croot.join("src/tier.py"),
        "def tier_fn(a: int, b: int, c: int) -> int:\n    x = a + b\n    y = x * 2\n    z = y - c\n    if a >= 10 and b > 0:\n        if c != 0:\n            return z\n    return 0\n",
    )
    .unwrap();
    fs::write(
        croot.join("tests/test_tier.py"),
        "import time\nfrom src.tier import tier_fn\ndef test_tier():\n    time.sleep(0.18)\n    assert isinstance(tier_fn(11, 2, 1), int)\n",
    )
    .unwrap();
    commit_all(croot, "base tier");
    git_cmd(croot, &["checkout", "-b", "feat/tier"]);
    fs::write(
        croot.join("src/tier.py"),
        "def tier_fn(a: int, b: int, c: int) -> int:\n    x = a + b + 1\n    y = x * 2\n    z = y - c\n    if a >= 10 and b > 0:\n        if c != 0:\n            return z\n    return 0\n",
    )
    .unwrap();
    commit_all(croot, "edit tier");

    let crit_rep = run_pr_gate(
        croot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            hunk_only_mutation: false,
            max_mutants: 8,
            ..PrGateOptions::default()
        },
    );
    assert!(
        crit_rep
            .findings
            .iter()
            .any(|f| f.code == "MUTATION_SLOW_BASELINE_CAPPED"),
        "expected T0 capped regime: {:?}",
        crit_rep.findings
    );
    let mut_lines: Vec<usize> = crit_rep
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.code.as_str(),
                "SURVIVING_MUTANT" | "MUTATION_PROOF_FAILED" | "MUTATION_COUNTEREXAMPLE"
            )
        })
        .filter_map(|f| f.line)
        .collect();
    assert!(
        !mut_lines.is_empty(),
        "expected surviving mutant findings under weak assertion: {:?}",
        crit_rep.findings
    );
    assert!(
        mut_lines.iter().all(|&ln| ln >= 5),
        "prioritize_critical must rank lines 5-6 (ROR/LCR/Return) ahead of lines 2-4 (AOR), got lines {:?}",
        mut_lines
    );
}

fn sign_custom_statement(
    stmt: &Value,
    sk: &ed25519_dalek::SigningKey,
) -> DsseEnvelope {
    let payload_bytes = serde_json::to_vec(stmt).expect("serialize statement");
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload_bytes);
    let sig = sk.sign(&pae);
    DsseEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE.to_string(),
        payload: BASE64_STD.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: keyid_for_verifying_key(&sk.verifying_key()),
            sig: BASE64_STD.encode(sig.to_bytes()),
        }],
    }
}

fn make_deleted_test_pr_repo() -> (tempfile::TempDir, tempfile::TempDir) {
    let repo_dir = tempdir().unwrap();
    let ext_dir = tempdir().unwrap();
    let root = repo_dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("waivers")).unwrap();
    fs::write(root.join("src/__init__.py"), "").unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    let base_waiver = json!({
        "schema_version": "1.0",
        "waivers": [{
            "id": "W-BASE-01",
            "rule": "TEST_FILE_DELETED",
            "path": "tests/test_calc.py",
            "approver": "bob@acme.dev",
            "pr_author": "alice@acme.dev",
            "reason": "Approved consolidation into integration test suite #401",
            "expires_utc": "2099-01-01T00:00:00Z"
        }]
    });
    fs::write(
        root.join("waivers/approved.json"),
        serde_json::to_string_pretty(&base_waiver).unwrap(),
    )
    .unwrap();
    // Also place a tracked `rebut.waivers.json` on base to prove it is NEVER auto-loaded!
    fs::write(
        root.join("rebut.waivers.json"),
        serde_json::to_string_pretty(&base_waiver).unwrap(),
    )
    .unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/drop-test"]);
    fs::remove_file(root.join("tests/test_calc.py")).unwrap();
    commit_all(root, "delete test without deleting src");

    let ext_waiver_path = ext_dir.path().join("ci_waivers.json");
    let ext_waiver = json!({
        "schema_version": "1.0",
        "waivers": [{
            "id": "W-EXT-01",
            "rule": "TEST_FILE_DELETED",
            "path": "tests/test_calc.py",
            "approver": "carol@acme.dev",
            "pr_author": "alice@acme.dev",
            "reason": "Legacy unit suite retired after E2E migration #991",
            "expires_utc": "2099-06-15T12:00:00Z",
            "commit_or_base": "main"
        }]
    });
    fs::write(
        &ext_waiver_path,
        serde_json::to_string_pretty(&ext_waiver).unwrap(),
    )
    .unwrap();
    (repo_dir, ext_dir)
}

/// Matrix 6: Wave 5 Maker–Checker waivers (`AC-F7`, `W5-D1`, `W5-D2`), pure-std RFC 3339 parser,
/// PR/worktree tamper lock, file-wide fail-closed validation, and agent escape locks.
#[test]
fn test_w5_maker_checker_waivers_and_tamper_locks() {
    // 1. Pure-std RFC 3339 parser: Gregorian leap years, fractional secs, timezone offset signs
    assert_eq!(parse_rfc3339_utc_epoch_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_utc_epoch_secs("2026-06-01T12:00:00Z"),
        parse_rfc3339_utc_epoch_secs("2026-06-01t19:00:00+07:00")
    );
    assert_eq!(
        parse_rfc3339_utc_epoch_secs("2026-06-01T12:00:00.123456789Z"),
        parse_rfc3339_utc_epoch_secs("2026-06-01T06:30:00-05:30")
    );
    assert!(parse_rfc3339_utc_epoch_secs("2000-02-29T00:00:00Z").is_some());
    assert!(parse_rfc3339_utc_epoch_secs("2024-02-29T23:59:59Z").is_some());
    assert!(parse_rfc3339_utc_epoch_secs("2026-02-29T00:00:00Z").is_none());
    assert!(parse_rfc3339_utc_epoch_secs("2100-02-29T00:00:00Z").is_none());
    assert!(parse_rfc3339_utc_epoch_secs("2026-13-01T00:00:00Z").is_none());
    assert!(parse_rfc3339_utc_epoch_secs("2026-01-01T24:00:00Z").is_none());
    assert!(parse_rfc3339_utc_epoch_secs("2026-01-01T00:00:00+24:00").is_none());
    assert!(parse_rfc3339_utc_epoch_secs("2026-01-01T00:00:00.Z").is_none());

    // Exact 1-second expiry boundary + unknown author via pure `evaluate_waivers_at_epoch`
    let boundary_epoch = parse_rfc3339_utc_epoch_secs("2026-07-01T00:00:00Z").unwrap();
    let sample_diff = PrDiffSummary {
        base_requested: "main".to_string(),
        base_resolved: "main".to_string(),
        head_resolved: "1111111111111111111111111111111111111111".to_string(),
        merge_base: "2222222222222222222222222222222222222222".to_string(),
        ..PrDiffSummary::default()
    };
    let sample_wf = WaiverFile {
        schema_version: "1.0".to_string(),
        waivers: vec![WaiverEntry {
            id: "W-BOUND".to_string(),
            rule: "TEST_FILE_DELETED".to_string(),
            path: "tests/test_calc.py".to_string(),
            approver: "bob@acme.dev".to_string(),
            pr_author: Some("alice@acme.dev".to_string()),
            reason: "Reviewed refactoring waiver for legacy test removal".to_string(),
            expires_utc: "2026-07-01T00:00:00Z".to_string(),
            commit_or_base: Some("2222222".to_string()),
        }],
    };
    let make_err_findings = || {
        vec![PrGateFinding {
            category: "test_integrity".to_string(),
            code: "TEST_FILE_DELETED".to_string(),
            severity: "error".to_string(),
            file: "tests/test_calc.py".to_string(),
            line: Some(1),
            symbol: None,
            message: "Deleted test file".to_string(),
            remediation: None,
            witness: None,
        }]
    };
    // Exact boundary (`now == expires_utc`) MUST expire fail-closed!
    let mut f_exp = make_err_findings();
    let applied_exp = evaluate_waivers_at_epoch(
        &sample_wf,
        "w.json",
        Some("alice@acme.dev"),
        &["alice@acme.dev".to_string()],
        &sample_diff,
        Some("1111111111111111111111111111111111111111"),
        &mut f_exp,
        boundary_epoch,
    );
    assert!(applied_exp.is_empty());
    assert!(f_exp.iter().any(|f| f.code == "WAIVER_EXPIRED"));

    // 1 second before expiry (`now == expires_utc - 1`) MUST pass and waive!
    let mut f_ok = make_err_findings();
    let applied_ok = evaluate_waivers_at_epoch(
        &sample_wf,
        "w.json",
        Some("alice@acme.dev"),
        &["alice@acme.dev".to_string()],
        &sample_diff,
        Some("1111111111111111111111111111111111111111"),
        &mut f_ok,
        boundary_epoch - 1,
    );
    assert_eq!(applied_ok.len(), 1);
    assert_eq!(applied_ok[0].matched_findings, 1);
    assert!(f_ok.iter().all(|f| f.code == "WAIVED_FINDING" && f.severity == "info"));

    // Unknown author -> WAIVER_AUTHOR_UNKNOWN
    let mut f_unk = make_err_findings();
    let applied_unk = evaluate_waivers_at_epoch(
        &sample_wf,
        "w.json",
        None,
        &[],
        &sample_diff,
        None,
        &mut f_unk,
        boundary_epoch - 1,
    );
    assert!(applied_unk.is_empty());
    assert!(f_unk.iter().any(|f| f.code == "WAIVER_AUTHOR_UNKNOWN"));

    // Worktree mode must reject `"WORKTREE"` sentinel as `commit_or_base`
    let wt_diff = PrDiffSummary {
        base_requested: "HEAD".to_string(),
        base_resolved: "HEAD".to_string(),
        head_resolved: "WORKTREE".to_string(),
        merge_base: "2222222222222222222222222222222222222222".to_string(),
        ..PrDiffSummary::default()
    };
    let wt_wf = WaiverFile {
        schema_version: "1.0".to_string(),
        waivers: vec![WaiverEntry {
            commit_or_base: Some("WORKTREE".to_string()),
            ..sample_wf.waivers[0].clone()
        }],
    };
    let mut f_wt = make_err_findings();
    let _ = evaluate_waivers_at_epoch(
        &wt_wf,
        "w.json",
        Some("alice@acme.dev"),
        &["alice@acme.dev".to_string()],
        &wt_diff,
        Some("2222222222222222222222222222222222222222"),
        &mut f_wt,
        boundary_epoch - 1,
    );
    assert!(f_wt.iter().any(|f| f.code == "WAIVER_SCOPE_MISMATCH"));

    // 2. E2E `run_pr_gate_with_meta`: no auto-load, valid external waiver, valid base waiver, no SessionState seal
    let (repo_dir, ext_dir) = make_deleted_test_pr_repo();
    let root = repo_dir.path();
    let ext_waiver = ext_dir.path().join("ci_waivers.json");

    // Without `--waiver-file`, tracked `rebut.waivers.json` MUST NOT auto-load!
    let no_auto = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(no_auto.exit_code, 1);
    assert!(no_auto.waivers_applied.is_empty());
    assert!(no_auto.findings.iter().any(|f| f.code == "TEST_FILE_DELETED"));

    // Valid external waiver -> PASS, WAIVED_FINDING (info), waivers_applied populated, rendered in compact & markdown
    let (ext_rep, ext_meta) = run_pr_gate_with_meta(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(ext_waiver.clone()),
            pr_author: Some("alice@acme.dev".to_string()),
            record_session_if_present: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(ext_rep.exit_code, 0, "{:?}", ext_rep.findings);
    assert_eq!(ext_rep.verdict, "pass");
    assert_eq!(ext_rep.waivers_applied.len(), 1);
    assert_eq!(ext_rep.waivers_applied[0].id, "W-EXT-01");
    assert_eq!(ext_rep.waivers_applied[0].rule, "TEST_FILE_DELETED");
    assert_eq!(ext_rep.waivers_applied[0].approver, "carol@acme.dev");
    assert_eq!(ext_rep.waivers_applied[0].pr_author, "alice@acme.dev");
    assert!(ext_rep.findings.iter().any(|f| f.code == "WAIVED_FINDING" && f.severity == "info"));
    assert!(ext_meta.waiver_file_bytes.is_some());
    let compact = format_verify_compact(&ext_rep);
    assert!(compact.contains("W-EXT-01") && compact.contains("waived"), "{}", compact);
    let md = format_pr_gate_markdown(&ext_rep);
    assert!(md.contains("### Waivers Applied") && md.contains("W-EXT-01"), "{}", md);

    // Non-vacuous SessionState seal check: pre-create SessionState + run real Layer-2 mutation
    // on a PR that has BOTH a passing mutated function AND a waived TEST_FILE_DELETED -> seal MUST NOT be stamped!
    let seal_dir = tempdir().unwrap();
    let sroot = seal_dir.path();
    init_git_repo(sroot);
    fs::create_dir_all(sroot.join("src")).unwrap();
    fs::create_dir_all(sroot.join("tests")).unwrap();
    fs::write(sroot.join("src/__init__.py"), "").unwrap();
    fs::write(sroot.join("src/math.py"), "def mul(a: int, b: int) -> int:\n    return a * b\n").unwrap();
    fs::write(sroot.join("src/legacy.py"), "def old() -> int:\n    return 1\n").unwrap();
    fs::write(
        sroot.join("tests/test_math.py"),
        "from src.math import mul\n\ndef test_mul():\n    assert mul(3, 4) == 12\n    assert mul(0, 5) == 0\n    assert mul(-2, 3) == -6\n",
    )
    .unwrap();
    fs::write(sroot.join("tests/test_legacy.py"), "from src.legacy import old\ndef test_old():\n    assert old() == 1\n").unwrap();
    commit_all(sroot, "base");
    git_cmd(sroot, &["checkout", "-b", "feat/seal-waiver"]);
    fs::write(sroot.join("src/math.py"), "def mul(a: int, b: int) -> int:\n    return a * b + 0\n").unwrap();
    fs::remove_file(sroot.join("tests/test_legacy.py")).unwrap();
    commit_all(sroot, "edit math and delete legacy test");
    SessionState::default().save(sroot).expect("seed session state");
    let seal_waiver = ext_dir.path().join("seal_waiver.json");
    fs::write(
        &seal_waiver,
        serde_json::to_string(&json!({
            "schema_version": "1.0",
            "waivers": [{
                "id": "W-SEAL",
                "rule": "TEST_FILE_DELETED",
                "path": "tests/test_legacy.py",
                "approver": "bob@acme.dev",
                "pr_author": "alice@acme.dev",
                "reason": "Legacy test retired pending removal ticket #777",
                "expires_utc": "2099-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let seal_rep = run_pr_gate(
        sroot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: vec!["**".to_string()],
            waiver_file: Some(seal_waiver),
            pr_author: Some("alice@acme.dev".to_string()),
            record_session_if_present: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(seal_rep.exit_code, 0, "{:?}", seal_rep.findings);
    assert!(seal_rep.summary.targets_mutated >= 1 && seal_rep.summary.mutants_killed >= 1);
    assert_eq!(seal_rep.waivers_applied.len(), 1);
    assert!(
        SessionState::load(sroot).verified_targets.is_empty(),
        "Waived pass MUST NOT stamp SessionState verified_targets seal!"
    );

    // Valid pre-existing unmodified tracked repo waiver file (`waivers/approved.json`) -> PASS!
    let base_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(root.join("waivers/approved.json")),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(base_rep.exit_code, 0, "{:?}", base_rep.findings);
    assert_eq!(base_rep.waivers_applied.len(), 1);
    assert_eq!(base_rep.waivers_applied[0].id, "W-BASE-01");

    // 3. Untracked repo-internal waiver file & dirty tracked repo-internal waiver file -> WAIVER_FILE_MODIFIED_IN_PR
    let untracked_path = root.join("waivers/untracked.json");
    fs::write(&untracked_path, fs::read(&ext_waiver).unwrap()).unwrap();
    let untracked_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(untracked_path.clone()),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(untracked_rep.exit_code, 1);
    assert!(untracked_rep.findings.iter().any(|f| f.code == "WAIVER_FILE_MODIFIED_IN_PR"));
    fs::remove_file(&untracked_path).unwrap();

    // Dirty live-disk modification on tracked repo waiver file during commit-diff run -> WAIVER_FILE_MODIFIED_IN_PR
    let orig_tracked = fs::read(root.join("waivers/approved.json")).unwrap();
    fs::write(root.join("waivers/approved.json"), fs::read(&ext_waiver).unwrap()).unwrap();
    let dirty_tracked_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(root.join("waivers/approved.json")),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(dirty_tracked_rep.exit_code, 1);
    assert!(dirty_tracked_rep.findings.iter().any(|f| f.code == "WAIVER_FILE_MODIFIED_IN_PR"));
    fs::write(root.join("waivers/approved.json"), orig_tracked).unwrap();

    // 4. Docs-only PR modifying nested binary `sub/rebut.waivers.json` -> WAIVER_FILE_MODIFIED_IN_PR (unwaivable!)
    let bin_dir = tempdir().unwrap();
    let broot = bin_dir.path();
    init_git_repo(broot);
    fs::write(broot.join("README.md"), "# Hello\n").unwrap();
    commit_all(broot, "base");
    git_cmd(broot, &["checkout", "-b", "feat/tamper-waiver"]);
    fs::create_dir_all(broot.join("sub")).unwrap();
    fs::write(broot.join("sub/rebut.waivers.json"), b"\x00\x01binary waiver").unwrap();
    commit_all(broot, "add binary nested rebut.waivers.json");
    let try_waive_tamper = ext_dir.path().join("waive_tamper.json");
    fs::write(
        &try_waive_tamper,
        serde_json::to_string(&json!({
            "schema_version": "1.0",
            "waivers": [{
                "id": "W-TAMPER",
                "rule": "WAIVER_FILE_MODIFIED_IN_PR",
                "path": "sub/rebut.waivers.json",
                "approver": "bob@acme.dev",
                "reason": "Attempt to waive unwaivable waiver tamper rule",
                "expires_utc": "2099-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let bin_rep = run_pr_gate(
        broot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(try_waive_tamper),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(bin_rep.exit_code, 1);
    assert!(bin_rep.findings.iter().any(|f| f.code == "WAIVER_FILE_MODIFIED_IN_PR"));
    assert!(bin_rep.findings.iter().any(|f| f.code == "WAIVER_FORBIDDEN_RULE"));

    // 5. File-wide fail-closed validation matrix (`W5-D2`): invalid JSON (exit 2) + every semantic error (exit 1)
    let bad_json_path = ext_dir.path().join("bad.json");
    fs::write(&bad_json_path, "{ not valid json").unwrap();
    let bad_json_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(bad_json_path),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(bad_json_rep.exit_code, 2);
    assert!(bad_json_rep.findings.iter().any(|f| f.code == "INVALID_WAIVER_FILE"));

    let multi_bad_path = ext_dir.path().join("multi_bad.json");
    fs::write(
        &multi_bad_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": "1.0",
            "waivers": [
                {
                    "id": "W-VALID",
                    "rule": "TEST_FILE_DELETED",
                    "path": "tests/test_calc.py",
                    "approver": "bob@acme.dev",
                    "pr_author": "alice@acme.dev",
                    "reason": "Valid entry paired with bad entries must still fail file-wide",
                    "expires_utc": "2099-01-01T00:00:00Z"
                },
                {
                    "id": "W-VALID",
                    "rule": "RUNNER_CONFIG_TAMPER",
                    "path": "**/*",
                    "approver": "12345+alice@users.noreply.github.com",
                    "reason": "   short   ",
                    "expires_utc": "2020-01-01T00:00:00Z",
                    "commit_or_base": "wrong-branch"
                },
                {
                    "id": "W-MISMATCH",
                    "rule": "TEST_FILE_DELETED",
                    "path": "tests/other.py",
                    "approver": "dave@acme.dev",
                    "pr_author": "someone-else@acme.dev",
                    "reason": "Valid reason but wrong pr_author replay attempt",
                    "expires_utc": "2099-01-01T00:00:00Z"
                },
                {
                    "id": "W-BIDI",
                    "rule": "TEST_SWALLOWED_ASSERTION",
                    "path": "../escape.py",
                    "approver": "bob\u{202e}@acme.dev",
                    "reason": "Valid visible length but forbidden BiDi control",
                    "expires_utc": "2099-01-01T00:00:00Z"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let multi_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(multi_bad_path),
            pr_author: Some("Alice <alice@acme.dev>".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(multi_rep.exit_code, 1, "{:?}", multi_rep.findings);
    assert!(
        multi_rep.waivers_applied.is_empty(),
        "Invalid waiver file must apply ZERO waivers atomically: {:?}",
        multi_rep.waivers_applied
    );
    assert!(
        multi_rep
            .findings
            .iter()
            .any(|f| f.code == "TEST_FILE_DELETED" && f.severity == "error"),
        "Invalid waiver file must NOT downgrade valid findings: {:?}",
        multi_rep.findings
    );
    let codes: Vec<&str> = multi_rep.findings.iter().map(|f| f.code.as_str()).collect();
    for expected_code in [
        "WAIVER_DUPLICATE_ID",
        "WAIVER_FORBIDDEN_RULE",
        "WAIVER_INVALID_PATH",
        "WAIVER_SELF_APPROVAL_BLOCKED",
        "WAIVER_REASON_TOO_SHORT",
        "WAIVER_EXPIRED",
        "WAIVER_SCOPE_MISMATCH",
        "WAIVER_AUTHOR_MISMATCH",
        "WAIVER_INVALID_ENTRY",
    ] {
        assert!(
            codes.contains(&expected_code),
            "Missing expected fail-closed code `{}` in {:?}",
            expected_code,
            codes
        );
    }

    // 6. Agent escape locks: Hooks (single-agent + named role + wrapper + inline script + file write), MCP, RLVR
    for bash_cmd in [
        "rebut verify --waiver-file /tmp/w.json",
        "rebut pr-gate --base main --pr-author bob",
        "python skills/rebut/scripts/pr_gate.py --base main --waiver-file=/tmp/w.json",
        "python -c \"import subprocess; subprocess.run(['rebut','verify','--waiver-file','w.json'])\"",
    ] {
        let single_out = run_hook_event(
            root,
            "PreToolUse",
            &json!({"tool_name": "Bash", "tool_input": {"command": bash_cmd}}).to_string(),
        );
        assert_eq!(
            single_out.exit_code, 2,
            "Always-on shell guard must block single-agent `{}`: {:?}",
            bash_cmd, single_out
        );
    }
    let spoof_fast = run_hook_event(
        root,
        "PreToolUse",
        &json!({
            "tool_name": "Bash",
            "agent_role": "coder",
            "tool_input": {"command": "rebut verify --waiver-file --fast"}
        })
        .to_string(),
    );
    assert_eq!(spoof_fast.exit_code, 2, "Coder `--waiver-file --fast` spoof must be blocked");

    let write_waiver_hook = run_hook_event(
        root,
        "PreToolUse",
        &json!({
            "tool_name": "Write",
            "tool_input": {"file_path": "sub/rebut.waivers.json", "content": "{}"}
        })
        .to_string(),
    );
    assert_eq!(write_waiver_hook.exit_code, 2, "Direct Write to nested rebut.waivers.json must be blocked");

    // MCP `rebut_verify` rejects `waiver_file` and `pr_author`
    let mcp_cfg = McpServerConfig {
        full: false,
        trust_repo_config: false,
        locked_role: None,
    };
    let (mcp_wf_val, mcp_wf_err) = dispatch_mcp_tool_with_config(
        root,
        "rebut_verify",
        &json!({"fast": true, "waiver_file": "/tmp/w.json"}),
        &mcp_cfg,
    );
    assert!(mcp_wf_err && mcp_wf_val["code"] == "ROLE_FIREWALL_VIOLATION", "{}", mcp_wf_val);
    let (mcp_au_val, mcp_au_err) = dispatch_mcp_tool_with_config(
        root,
        "rebut_verify",
        &json!({"fast": true, "pr_author": "bob"}),
        &mcp_cfg,
    );
    assert!(mcp_au_err && mcp_au_val["code"] == "ROLE_FIREWALL_VIOLATION", "{}", mcp_au_val);

    // RLVR `--gold-patch` touching `sub/rebut.waivers.json` blocked (`RLVR_UNSAFE_GOLD_PATCH`)
    let rlvr_dir = tempdir().unwrap();
    fs::create_dir_all(rlvr_dir.path().join("tests")).unwrap();
    fs::write(
        rlvr_dir.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    let gp_file = ext_dir.path().join("evil_waiver.patch");
    fs::write(
        &gp_file,
        "diff --git a/sub/rebut.waivers.json b/sub/rebut.waivers.json\nnew file mode 100644\n--- /dev/null\n+++ b/sub/rebut.waivers.json\n@@ -0,0 +1 @@\n+{}\n",
    )
    .unwrap();
    let rlvr_res = run_rlvr_cert(
        rlvr_dir.path(),
        &RlvrCertOptions {
            gold_patch: Some(gp_file),
            test_files: vec!["tests/test_ok.py".to_string()],
            ..RlvrCertOptions::default()
        },
    );
    assert_eq!(rlvr_res.report.exit_code, 1);
    assert!(
        rlvr_res
            .report
            .findings
            .iter()
            .any(|f| f.code == "RLVR_UNSAFE_GOLD_PATCH"),
        "{:?}",
        rlvr_res.report.findings
    );
}

/// Matrix 7: Wave 5 DSSE `waivers_applied[]` + `rebut:waivers` SHA-256 subject, Always-On Step 4
/// offline verification, `--forbid-waivers`, `--require-strict`, and CLI binary E2E smoke.
#[test]
fn test_w5_dsse_waiver_receipt_and_offline_verification() {
    let (repo_dir, ext_dir) = make_deleted_test_pr_repo();
    let root = repo_dir.path();
    let ext_waiver = ext_dir.path().join("ci_waivers.json");
    let raw_waiver_bytes = fs::read(&ext_waiver).unwrap();
    let expected_waiver_sha = sha256_hex(&raw_waiver_bytes);

    let priv_path = ext_dir.path().join("rebut.key.pem");
    let pub_path = ext_dir.path().join("rebut.pub.pem");
    let _kp = generate_ed25519_keypair("pem", Some(&priv_path), Some(&pub_path), true)
        .expect("generate keypair");
    let sk_pem = fs::read_to_string(&priv_path).expect("read private key pem");
    let sk = parse_signing_key(&sk_pem).expect("parse sk");

    // 1. Run PR Gate with valid external waiver & sign receipt
    let opts = PrGateOptions {
        base: "main".to_string(),
        head: "HEAD".to_string(),
        waiver_file: Some(ext_waiver.clone()),
        pr_author: Some("alice@acme.dev".to_string()),
        ..PrGateOptions::default()
    };
    let (rep, meta) = run_pr_gate_with_meta(root, &opts);
    assert_eq!(rep.exit_code, 0, "{:?}", rep.findings);
    assert_eq!(rep.waivers_applied.len(), 1);

    // Signing without raw waiver bytes (`sign_pr_gate_report` legacy helper) MUST fail closed!
    assert!(
        sign_pr_gate_report(root, &rep, &opts, "gradual", false, &sk).is_err(),
        "sign_pr_gate_report must refuse signing non-empty waivers without raw waiver bytes"
    );

    let env = sign_pr_gate_report_with_meta(&rep, &opts, &meta, &sk).expect("sign with meta");
    let receipt_path = ext_dir.path().join("waived_receipt.json");
    write_receipt_atomic(&receipt_path, &env).expect("write receipt");

    // Inspect embedded statement: `rebut:waivers` digest & `waivers_applied`
    let payload_bytes = BASE64_STD.decode(env.payload.trim()).unwrap();
    let stmt_json: Value = serde_json::from_slice(&payload_bytes).unwrap();
    let waiver_subj = stmt_json["subject"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "rebut:waivers")
        .expect("must embed rebut:waivers subject");
    assert_eq!(waiver_subj["digest"]["sha256"], expected_waiver_sha);
    assert_eq!(stmt_json["predicate"]["waivers_applied"].as_array().unwrap().len(), 1);

    // Offline verify: default PASSES; `--forbid-waivers` FAILS with `POLICY_WAIVERS_FORBIDDEN`
    let v_ok = verify_receipt_file(
        &receipt_path,
        None,
        Some(&pub_path),
        &VerifyReceiptOptions::default(),
    );
    assert!(v_ok.valid && v_ok.exit_code == 0, "{:?}", v_ok);

    let v_forbid = verify_receipt_file(
        &receipt_path,
        None,
        Some(&pub_path),
        &VerifyReceiptOptions {
            forbid_waivers: true,
            ..VerifyReceiptOptions::default()
        },
    );
    assert!(!v_forbid.valid && v_forbid.exit_code == 1);
    assert_eq!(v_forbid.code, "POLICY_WAIVERS_FORBIDDEN");

    // 2. Always-On Step 4 forged-receipt rejection matrix (`POLICY_INVALID_WAIVER_RECORD`)
    let mut forged_cases: Vec<(&str, Value)> = Vec::new();
    let base_valid_stmt = stmt_json.clone();

    // Case A: Self-approved waiver (normalized `@alice` vs `alice@users.noreply.github.com`)
    let mut s_self = base_valid_stmt.clone();
    s_self["predicate"]["waivers_applied"][0]["pr_author"] = json!("99+alice@users.noreply.github.com");
    s_self["predicate"]["waivers_applied"][0]["approver"] = json!("@ALICE");
    forged_cases.push(("self_approved_noreply", s_self));

    // Case B: Unwaivable security rule
    let mut s_unwaiv = base_valid_stmt.clone();
    s_unwaiv["predicate"]["waivers_applied"][0]["rule"] = json!("RUNNER_CONFIG_TAMPER");
    forged_cases.push(("unwaivable_rule", s_unwaiv));

    // Case C: Short reason
    let mut s_short = base_valid_stmt.clone();
    s_short["predicate"]["waivers_applied"][0]["reason"] = json!("ok");
    forged_cases.push(("short_reason", s_short));

    // Case D: Pre-expired (`expires_utc <= predicate.timestamp_utc`)
    let mut s_exp = base_valid_stmt.clone();
    s_exp["predicate"]["timestamp_utc"] = json!("2026-08-01T12:00:00Z");
    s_exp["predicate"]["waivers_applied"][0]["expires_utc"] = json!("2026-08-01T12:00:00Z");
    forged_cases.push(("pre_expired", s_exp));

    // Case E: Missing `rebut:waivers` subject when `waivers_applied` non-empty
    let mut s_no_subj = base_valid_stmt.clone();
    s_no_subj["subject"]
        .as_array_mut()
        .unwrap()
        .retain(|s| s["name"] != "rebut:waivers");
    forged_cases.push(("missing_waiver_subject", s_no_subj));

    // Case F: Orphan `rebut:waivers` subject when `waivers_applied` empty
    let mut s_orphan = base_valid_stmt.clone();
    s_orphan["predicate"]["waivers_applied"] = json!([]);
    forged_cases.push(("orphan_waiver_subject", s_orphan));

    // Case G: Duplicate `rebut:waivers` subject
    let mut s_dup_subj = base_valid_stmt.clone();
    s_dup_subj["subject"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "rebut:waivers", "digest": {"sha256": expected_waiver_sha}}));
    forged_cases.push(("duplicate_waiver_subject", s_dup_subj));

    // Case H: `waivers_applied: null`
    let mut s_null = base_valid_stmt.clone();
    s_null["predicate"]["waivers_applied"] = Value::Null;
    forged_cases.push(("null_waivers_applied", s_null));

    // Case I: `matched_findings == 0`
    let mut s_zero = base_valid_stmt.clone();
    s_zero["predicate"]["waivers_applied"][0]["matched_findings"] = json!(0);
    forged_cases.push(("zero_matched_findings", s_zero));

    // Case J: RLVR receipt smuggling `rebut:waivers` subject
    let s_rlvr_smuggle = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "rebut:waivers", "digest": {"sha256": expected_waiver_sha}}
        ],
        "predicateType": REBUT_RLVR_PREDICATE_TYPE,
        "predicate": {
            "verdict": "certified",
            "certified": true,
            "timestamp_utc": "2026-08-01T12:00:00Z"
        }
    });
    forged_cases.push(("rlvr_smuggled_waiver_subject", s_rlvr_smuggle));

    for (label, forged_stmt) in forged_cases {
        let forged_env = sign_custom_statement(&forged_stmt, &sk);
        let fp = ext_dir.path().join(format!("forged_{}.json", label));
        write_receipt_atomic(&fp, &forged_env).unwrap();
        let vr = verify_receipt_file(
            &fp,
            None,
            Some(&pub_path),
            &VerifyReceiptOptions::default(),
        );
        assert!(
            !vr.valid && vr.exit_code == 1 && vr.code == "POLICY_INVALID_WAIVER_RECORD",
            "Forged case `{}` must fail Always-On Step 4 with POLICY_INVALID_WAIVER_RECORD, got {:?}",
            label,
            vr
        );
    }

    // 3. Non-vacuous `--require-strict`:
    //    - Positive control (`fast_only: false`, `mutate_paths: ["**"]`, `mutants_survived: 0`) -> PASSES!
    //    - Waived `SURVIVING_MUTANT` (`mutants_survived: 1`) -> FAILS `--require-strict`!
    let mut s_strict_ok = base_valid_stmt.clone();
    s_strict_ok["predicateType"] = json!(REBUT_VERIFICATION_PREDICATE_TYPE);
    s_strict_ok["predicate"]["mode"] = json!("strict");
    s_strict_ok["predicate"]["fast_only"] = json!(false);
    s_strict_ok["predicate"]["strict_mutation"] = json!(true);
    s_strict_ok["predicate"]["mutate_paths"] = json!(["**"]);
    s_strict_ok["predicate"]["summary"] = json!({
        "errors": 0, "warnings": 0, "mutants_killed": 4, "mutants_survived": 0,
        "targets_mutated": 1, "targets_skipped_budget": 0
    });
    let strict_ok_path = ext_dir.path().join("strict_ok.json");
    write_receipt_atomic(&strict_ok_path, &sign_custom_statement(&s_strict_ok, &sk)).unwrap();
    let vr_strict_ok = verify_receipt_file(
        &strict_ok_path,
        None,
        Some(&pub_path),
        &VerifyReceiptOptions {
            require_strict: true,
            ..VerifyReceiptOptions::default()
        },
    );
    assert!(vr_strict_ok.valid && vr_strict_ok.exit_code == 0, "{:?}", vr_strict_ok);

    let mut s_strict_mut = s_strict_ok.clone();
    s_strict_mut["predicate"]["summary"]["mutants_survived"] = json!(1);
    s_strict_mut["predicate"]["waivers_applied"][0]["rule"] = json!("SURVIVING_MUTANT");
    let strict_mut_path = ext_dir.path().join("strict_waived_mut.json");
    write_receipt_atomic(&strict_mut_path, &sign_custom_statement(&s_strict_mut, &sk)).unwrap();
    let vr_strict = verify_receipt_file(
        &strict_mut_path,
        None,
        Some(&pub_path),
        &VerifyReceiptOptions {
            require_strict: true,
            ..VerifyReceiptOptions::default()
        },
    );
    assert!(!vr_strict.valid && vr_strict.exit_code == 1, "{:?}", vr_strict);
    assert!(
        vr_strict
            .policy_failures
            .iter()
            .any(|p| p.contains("require-strict")),
        "{:?}",
        vr_strict
    );

    // 4. CLI Binary E2E Smoke (`rebut verify`, `rebut verify-receipt`, `rebut pr-gate` exit 2 outputs)
    let bin = env!("CARGO_BIN_EXE_rebut");
    let cli_receipt = ext_dir.path().join("cli_waived_receipt.json");
    let ok_cli = Command::new(bin)
        .env_remove("REBUT_AGENT_ROLE")
        .args([
            "verify",
            "--base",
            "main",
            "--fast",
            "--waiver-file",
            ext_waiver.to_str().unwrap(),
            "--pr-author",
            "alice@acme.dev",
            "--receipt-out",
            cli_receipt.to_str().unwrap(),
            "--signing-key-file",
            priv_path.to_str().unwrap(),
            "--path",
            root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run rebut verify");
    assert!(
        ok_cli.status.success(),
        "rebut verify with external waiver failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_cli.stdout),
        String::from_utf8_lossy(&ok_cli.stderr)
    );
    assert!(cli_receipt.is_file());

    // Role firewall CLI lock (`REBUT_AGENT_ROLE=verifier` cannot pass `--waiver-file`)
    let role_cli = Command::new(bin)
        .env("REBUT_AGENT_ROLE", "verifier")
        .args([
            "verify",
            "--base",
            "main",
            "--fast",
            "--waiver-file",
            ext_waiver.to_str().unwrap(),
            "--path",
            root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run rebut verify with role");
    assert_eq!(role_cli.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&role_cli.stdout).contains("ROLE_FIREWALL_BLOCK"),
        "{}",
        String::from_utf8_lossy(&role_cli.stdout)
    );

    // `rebut verify-receipt` passes default & rejects `--forbid-waivers`
    let vr_cli_ok = Command::new(bin)
        .args([
            "verify-receipt",
            cli_receipt.to_str().unwrap(),
            "--pubkey-file",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify-receipt");
    assert!(vr_cli_ok.status.success());

    let vr_cli_forbid = Command::new(bin)
        .args([
            "verify-receipt",
            cli_receipt.to_str().unwrap(),
            "--pubkey-file",
            pub_path.to_str().unwrap(),
            "--forbid-waivers",
            "--json",
        ])
        .output()
        .expect("run verify-receipt --forbid-waivers");
    assert_eq!(vr_cli_forbid.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&vr_cli_forbid.stdout).contains("POLICY_WAIVERS_FORBIDDEN"),
        "{}",
        String::from_utf8_lossy(&vr_cli_forbid.stdout)
    );

    // `rebut pr-gate` exit 2 on invalid waiver JSON STILL writes `--out-json` and `--out-markdown`!
    let bad_wf = ext_dir.path().join("broken_cli_waiver.json");
    fs::write(&bad_wf, "{ broken").unwrap();
    let out_j = ext_dir.path().join("pr_out.json");
    let out_m = ext_dir.path().join("pr_out.md");
    let bad_cli = Command::new(bin)
        .env_remove("REBUT_AGENT_ROLE")
        .args([
            "pr-gate",
            "--base",
            "main",
            "--head",
            "HEAD",
            "--waiver-file",
            bad_wf.to_str().unwrap(),
            "--out-json",
            out_j.to_str().unwrap(),
            "--out-markdown",
            out_m.to_str().unwrap(),
            "--path",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run rebut pr-gate bad waiver");
    assert_eq!(bad_cli.status.code(), Some(2));
    assert!(out_j.is_file() && fs::read_to_string(&out_j).unwrap().contains("INVALID_WAIVER_FILE"));
    assert!(out_m.is_file() && fs::read_to_string(&out_m).unwrap().contains("INVALID_WAIVER_FILE"));
}

/// Matrix 8: Regression tests for ALL Wave 5 Post-Code EGM Audit P0/P1/P2 findings.
#[test]
fn test_w5_egm_audit_regressions() {
    let (repo_dir, ext_dir) = make_deleted_test_pr_repo();
    let root = repo_dir.path();
    let ext_waiver = ext_dir.path().join("ci_waivers.json");

    // 1. Unicode/homoglyph/subaddressing/blank-filler/blanket-glob/HEAD-sentinel/origin-symmetry
    let now = parse_rfc3339_utc_epoch_secs("2026-07-01T00:00:00Z").unwrap();
    let diff = PrDiffSummary {
        base_requested: "main".to_string(),
        base_resolved: "main".to_string(),
        head_resolved: "1111111111111111111111111111111111111111".to_string(),
        merge_base: "2222222222222222222222222222222222222222".to_string(),
        ..PrDiffSummary::default()
    };
    let mk_finding = || {
        vec![PrGateFinding {
            category: "test_integrity".to_string(),
            code: "TEST_FILE_DELETED".to_string(),
            severity: "error".to_string(),
            file: "tests/test_calc.py".to_string(),
            line: Some(1),
            symbol: None,
            message: "Deleted".to_string(),
            remediation: None,
            witness: None,
        }]
    };
    let base_entry = WaiverEntry {
        id: "W-R1".to_string(),
        rule: "TEST_FILE_DELETED".to_string(),
        path: "tests/**/*.py".to_string(),
        approver: "bob@acme.dev".to_string(),
        pr_author: Some("alice@acme.dev".to_string()),
        reason: "Approved legacy test cleanup with full tracking #555".to_string(),
        expires_utc: "2099-01-01T00:00:00Z".to_string(),
        commit_or_base: Some("origin/main".to_string()),
    };
    // Scoped `tests/**/*.py` + `origin/main` against local `--base main` MUST succeed!
    let mut f_ok = mk_finding();
    let ok_app = evaluate_waivers_at_epoch(
        &WaiverFile { schema_version: "1.0".into(), waivers: vec![base_entry.clone()] },
        "w.json",
        Some("alice@acme.dev"),
        &["alice@acme.dev".to_string()],
        &diff,
        Some("1111111111111111111111111111111111111111"),
        &mut f_ok,
        now,
    );
    assert_eq!(ok_app.len(), 1, "{:?}", f_ok);

    // Every P0/P1 spoofing vector MUST fail closed with 0 applied waivers!
    let bad_entries: Vec<(&str, WaiverEntry, &str)> = vec![
        ("cgj_u034f", WaiverEntry { approver: "alice\u{034f}@acme.dev".into(), ..base_entry.clone() }, "WAIVER_INVALID_ENTRY"),
        ("cyrillic_homoglyph", WaiverEntry { approver: "\u{0430}lice@acme.dev".into(), ..base_entry.clone() }, "WAIVER_INVALID_ENTRY"),
        ("quote_after_at", WaiverEntry { approver: "@\"alice\"".into(), ..base_entry.clone() }, "WAIVER_INVALID_ENTRY"),
        ("plus_subaddress", WaiverEntry { approver: "alice+review@acme.dev".into(), ..base_entry.clone() }, "WAIVER_SELF_APPROVAL_BLOCKED"),
        ("mailto_fqdn_comment", WaiverEntry { approver: "mailto:alice@acme.dev. (ok)".into(), ..base_entry.clone() }, "WAIVER_SELF_APPROVAL_BLOCKED"),
        ("hangul_blank_reason", WaiverEntry { reason: "\u{3164}".repeat(16), ..base_entry.clone() }, "WAIVER_REASON_TOO_SHORT"),
        ("newline_pr_author", WaiverEntry { pr_author: Some("alice@acme.dev\n".into()), ..base_entry.clone() }, "WAIVER_INVALID_ENTRY"),
        ("blanket_globstar_dot", WaiverEntry { path: "**.*".into(), ..base_entry.clone() }, "WAIVER_INVALID_PATH"),
        ("blanket_globstar_py", WaiverEntry { path: "**/*.py".into(), ..base_entry.clone() }, "WAIVER_INVALID_PATH"),
        ("blanket_single_py", WaiverEntry { path: "*.py".into(), ..base_entry.clone() }, "WAIVER_INVALID_PATH"),
        ("symbolic_head_scope", WaiverEntry { commit_or_base: Some("HEAD".into()), ..base_entry.clone() }, "WAIVER_SCOPE_MISMATCH"),
    ];
    for (label, ent, exp_code) in bad_entries {
        let mut f = mk_finding();
        let app = evaluate_waivers_at_epoch(
            &WaiverFile { schema_version: "1.0".into(), waivers: vec![ent] },
            "w.json",
            Some("alice@acme.dev"),
            &["alice@acme.dev".to_string()],
            &diff,
            Some("1111111111111111111111111111111111111111"),
            &mut f,
            now,
        );
        assert!(app.is_empty(), "Case `{}` must apply 0 waivers", label);
        assert!(
            f.iter().any(|x| x.code == exp_code),
            "Case `{}` expected `{}`, got {:?}",
            label, exp_code, f
        );
    }

    // Dirty resolved `author_display` (U+200B) MUST fail closed!
    let mut f_dirty_auth = mk_finding();
    let dirty_app = evaluate_waivers_at_epoch(
        &WaiverFile { schema_version: "1.0".into(), waivers: vec![WaiverEntry { pr_author: None, ..base_entry.clone() }] },
        "w.json",
        Some("alice\u{200b}@acme.dev"),
        &["alice\u{200b}@acme.dev".to_string()],
        &diff,
        Some("1111111111111111111111111111111111111111"),
        &mut f_dirty_auth,
        now,
    );
    assert!(dirty_app.is_empty() && f_dirty_auth.iter().any(|x| x.code == "WAIVER_INVALID_ENTRY"));

    // Explicit empty `--pr-author ""` must emit `WAIVER_AUTHOR_UNKNOWN`, NOT fall back to git/GITHUB_ACTOR!
    let empty_auth_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(ext_waiver.clone()),
            pr_author: Some("".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(empty_auth_rep.exit_code, 1);
    assert!(empty_auth_rep.findings.iter().any(|f| f.code == "WAIVER_AUTHOR_UNKNOWN"));

    // Unsupported `schema_version != "1.0"` -> `INVALID_WAIVER_FILE` exit 2
    let bad_ver = ext_dir.path().join("bad_ver.json");
    fs::write(&bad_ver, r#"{"schema_version":"2.0","waivers":[]}"#).unwrap();
    let bad_ver_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(bad_ver),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(bad_ver_rep.exit_code, 2);
    assert!(bad_ver_rep.findings.iter().any(|f| f.code == "INVALID_WAIVER_FILE"));

    // Subdirectory untracked `nested/rebut.waivers.json` during commit-diff run -> `WAIVER_FILE_MODIFIED_IN_PR`!
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/rebut.waivers.json"), "{}").unwrap();
    let nested_dirty_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(ext_waiver.clone()),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(nested_dirty_rep.exit_code, 1);
    assert!(nested_dirty_rep.findings.iter().any(|f| f.code == "WAIVER_FILE_MODIFIED_IN_PR"));
    fs::remove_dir_all(root.join("nested")).unwrap();

    // PR-deleted `rebut.waivers.json` passed as `--waiver-file rebut.waivers.json` -> exit 1 tamper, NOT exit 2!
    let del_dir = tempdir().unwrap();
    let droot = del_dir.path();
    init_git_repo(droot);
    fs::write(droot.join("rebut.waivers.json"), r#"{"schema_version":"1.0","waivers":[]}"#).unwrap();
    commit_all(droot, "base");
    git_cmd(droot, &["checkout", "-b", "feat/del-waiver"]);
    fs::remove_file(droot.join("rebut.waivers.json")).unwrap();
    commit_all(droot, "delete rebut.waivers.json");
    let del_rep = run_pr_gate(
        droot,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(std::path::PathBuf::from("rebut.waivers.json")),
            pr_author: Some("alice@acme.dev".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(del_rep.exit_code, 1, "{:?}", del_rep.findings);
    assert!(del_rep.findings.iter().any(|f| f.code == "WAIVER_FILE_MODIFIED_IN_PR"));

    // 2. Agent shell escape & obfuscation regressions (P0 #3)
    for escape_cmd in [
        "python pr_gate.py --base main --waiver-file /tmp/w.json",
        "python -m pr_gate --base main --waiver-file /tmp/w.json",
        r"re\but verify --waiver-file /tmp/w.json",
        "(rebut verify --waiver-file /tmp/w.json)",
        "eval \"rebut verify --waiver-file /tmp/w.json\"",
        "rebut verify --waiver`-file /tmp/w.json",
        "pwsh /c \"rebut verify --waiver-file /tmp/w.json\"",
    ] {
        let out = run_hook_event(
            root,
            "PreToolUse",
            &json!({"tool_name": "Bash", "tool_input": {"command": escape_cmd}}).to_string(),
        );
        assert_eq!(
            out.exit_code, 2,
            "Shell escape `{}` MUST be blocked fail-closed: {:?}",
            escape_cmd, out
        );
    }
    let obf_mutate = run_hook_event(
        root,
        "PreToolUse",
        &json!({
            "tool_name": "Bash",
            "agent_role": "coder",
            "tool_input": {"command": r#"rebut pr-gate --base main --\mutate-paths "**""#}
        })
        .to_string(),
    );
    assert_eq!(obf_mutate.exit_code, 2, "Obfuscated `--\\mutate-paths` must be blocked for coder");

    // MCP `trust_repo_config` probe must be rejected & audited
    let mcp_cfg = McpServerConfig {
        full: false,
        trust_repo_config: false,
        locked_role: None,
    };
    let (mcp_t_val, mcp_t_err) = dispatch_mcp_tool_with_config(
        root,
        "rebut_verify",
        &json!({"fast": true, "trust_repo_config": true}),
        &mcp_cfg,
    );
    assert!(mcp_t_err && mcp_t_val["code"] == "ROLE_FIREWALL_VIOLATION", "{}", mcp_t_val);

    // 3. Offline DSSE regressions: unrecognized predicateType, hex commit_or_base without git subjects, HEAD sentinel, CLI pr-gate role lock
    let priv_path = ext_dir.path().join("egm.key.pem");
    let pub_path = ext_dir.path().join("egm.pub.pem");
    generate_ed25519_keypair("pem", Some(&priv_path), Some(&pub_path), true).unwrap();
    let sk = parse_signing_key(&fs::read_to_string(&priv_path).unwrap()).unwrap();
    let dummy_sha = "a".repeat(64);

    let bogus_pred_stmt = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "git:head", "digest": {"gitCommit": "1".repeat(40)}}],
        "predicateType": "https://evil.example/custom/v1",
        "predicate": {"verdict": "pass"}
    });
    let bogus_path = ext_dir.path().join("bogus_pred.json");
    write_receipt_atomic(&bogus_path, &sign_custom_statement(&bogus_pred_stmt, &sk)).unwrap();
    let vr_bogus = verify_receipt_file(&bogus_path, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_bogus.valid && vr_bogus.exit_code == 1 && vr_bogus.code == "INVALID_STATEMENT_PREDICATE", "{:?}", vr_bogus);

    let no_git_hex_stmt = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "rebut:waivers", "digest": {"sha256": dummy_sha}}],
        "predicateType": REBUT_VERIFICATION_PREDICATE_TYPE,
        "predicate": {
            "verdict": "pass",
            "timestamp_utc": "2026-07-01T00:00:00Z",
            "summary": {"errors": 0, "warnings": 0, "mutants_killed": 0, "mutants_survived": 0, "targets_mutated": 0, "targets_skipped_budget": 0},
            "waivers_applied": [{
                "id": "W-HEX",
                "rule": "TEST_FILE_DELETED",
                "path": "tests/test_calc.py",
                "pr_author": "alice@acme.dev",
                "approver": "bob@acme.dev",
                "reason": "Valid length reason but hex commit_or_base has no git subject",
                "expires_utc": "2099-01-01T00:00:00Z",
                "commit_or_base": "deadbeef",
                "matched_findings": 1
            }]
        }
    });
    let no_git_path = ext_dir.path().join("no_git_hex.json");
    write_receipt_atomic(&no_git_path, &sign_custom_statement(&no_git_hex_stmt, &sk)).unwrap();
    let vr_nogit = verify_receipt_file(&no_git_path, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_nogit.valid && vr_nogit.code == "POLICY_INVALID_WAIVER_RECORD", "{:?}", vr_nogit);

    let mut head_scope_stmt = no_git_hex_stmt;
    head_scope_stmt["predicate"]["waivers_applied"][0]["commit_or_base"] = json!("HEAD");
    let head_scope_path = ext_dir.path().join("head_scope.json");
    write_receipt_atomic(&head_scope_path, &sign_custom_statement(&head_scope_stmt, &sk)).unwrap();
    let vr_head_scope = verify_receipt_file(&head_scope_path, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_head_scope.valid && vr_head_scope.code == "POLICY_INVALID_WAIVER_RECORD", "{:?}", vr_head_scope);

    // CLI `rebut pr-gate` with `REBUT_AGENT_ROLE=verifier` MUST reject `--waiver-file`
    let bin = env!("CARGO_BIN_EXE_rebut");
    let pr_role_cli = Command::new(bin)
        .env("REBUT_AGENT_ROLE", "verifier")
        .args([
            "pr-gate",
            "--base",
            "main",
            "--head",
            "HEAD",
            "--waiver-file",
            ext_waiver.to_str().unwrap(),
            "--path",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run rebut pr-gate with role");
    assert_eq!(pr_role_cli.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&pr_role_cli.stdout).contains("ROLE_FIREWALL_BLOCK"));
}

/// Matrix 9 (Wave 6 Holistic 3-Goldfish Audit Regressions):
/// - P0-1: Forged git commit `Author: alice` inside `mallory`'s PR cannot replay `alice`'s waiver.
/// - P0-2: Attached `-mpkg.sub.adapter` tracks all ancestor `__init__.py` paths lexically.
/// - P1-3: `rebut agent hook reset-session` blocked by shell guard; CLI blocks `init`/`keygen`/`test unbind`/`test list` under agent roles.
/// - P1-4: `audit-rlvr` catches `dangling blob` left in `.git/objects` (`RLVR_GIT_UNREACHABLE_OBJECT_LEAK`).
/// - P1-5: `verify-receipt` rejects missing `exit_code`/`verdict`, RLVR `certified` mismatch, and duplicate `git:head` subjects.
/// - P2-1: `TEST_DEAD_ASSERTION` and `TEST_DUPLICATE_DEFINITION` are unwaivable security rules.
#[test]
fn test_w6_holistic_egm_audit_regressions() {
    // 1. P2-1: Unwaivable test sabotage rules
    assert!(rebut::engines::pr_gate::is_unwaivable_security_rule("TEST_DEAD_ASSERTION"));
    assert!(rebut::engines::pr_gate::is_unwaivable_security_rule("TEST_DUPLICATE_DEFINITION"));

    // 2. P0-1: Forged commit Author cannot replay another author's waiver when CI passes `--pr-author`
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("src/calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
    fs::write(root.join("tests/test_calc.py"), "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n").unwrap();
    commit_all(root, "base");

    git_cmd(root, &["checkout", "-b", "feat/forged-author"]);
    fs::remove_file(root.join("tests/test_calc.py")).unwrap();
    git_cmd(root, &["add", "-A"]);
    let status = Command::new("git")
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "alice")
        .env("GIT_AUTHOR_EMAIL", "alice@acme.dev")
        .env("GIT_COMMITTER_NAME", "mallory")
        .env("GIT_COMMITTER_EMAIL", "mallory@evil.dev")
        .args(["commit", "-m", "delete test with forged author"])
        .status()
        .expect("git commit");
    assert!(status.success());

    let ext_dir = tempdir().unwrap();
    let alice_waiver = ext_dir.path().join("alice_waiver.json");
    fs::write(
        &alice_waiver,
        json!({
            "schema_version": "1.0",
            "waivers": [{
                "id": "W-ALICE-ONLY",
                "rule": "TEST_FILE_DELETED",
                "path": "tests/test_calc.py",
                "pr_author": "alice",
                "approver": "bob",
                "reason": "Waiver issued exclusively for alice PR cleanup #900.",
                "expires_utc": "2099-01-01T00:00:00Z",
                "commit_or_base": "main"
            }]
        })
        .to_string(),
    )
    .unwrap();

    let replay_rep = run_pr_gate(
        root,
        &PrGateOptions {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            waiver_file: Some(alice_waiver.clone()),
            pr_author: Some("mallory".to_string()),
            ..PrGateOptions::default()
        },
    );
    assert_eq!(replay_rep.exit_code, 1, "Forged commit author must NOT replay alice waiver");
    assert!(
        replay_rep.findings.iter().any(|f| f.code == "WAIVER_AUTHOR_MISMATCH"),
        "expected WAIVER_AUTHOR_MISMATCH: {:?}",
        replay_rep.findings
    );
    assert!(replay_rep.waivers_applied.is_empty());

    // 3. P0-2: Attached `-ma.b.c` tracks all ancestor `__init__.py` paths lexically
    let mut rcfg = RunnersConfig::default();
    rcfg.protocol.insert(
        "py_mod".to_string(),
        rebut::foundation::types::ProtocolRunnerConfig {
            extensions: vec![".java".to_string()],
            command: vec!["python".to_string(), "-mpkg.sub.runner".to_string()],
            timeout_secs: 30,
        },
    );
    let tracked = rebut::analyzers::mutation::collect_external_runner_script_paths(root, &rcfg);
    assert!(tracked.iter().any(|p| p == "pkg/__init__.py"), "missing root ancestor __init__.py: {:?}", tracked);
    assert!(tracked.iter().any(|p| p == "pkg/sub/__init__.py"), "missing sub ancestor __init__.py: {:?}", tracked);
    assert!(tracked.iter().any(|p| p == "pkg/sub/runner.py"), "missing runner.py: {:?}", tracked);

    // 4. P1-3: `rebut agent hook reset-session` & `verifier_blind` `test list` blocked
    for blocked_cmd in [
        "rebut agent hook reset-session",
        "rebut agent init --path .",
        "rebut agent keygen",
        "rebut agent mcp serve",
    ] {
        let out = run_hook_event(
            root,
            "PreToolUse",
            &json!({"tool_name": "Bash", "tool_input": {"command": blocked_cmd}}).to_string(),
        );
        assert_eq!(out.exit_code, 2, "Expected governance CLI block for `{}`: {:?}", blocked_cmd, out);
    }
    let blind_list = run_hook_event(
        root,
        "PreToolUse",
        &json!({"tool_name": "Bash", "agent_role": "verifier_blind", "tool_input": {"command": "rebut test list"}}).to_string(),
    );
    assert_eq!(blind_list.exit_code, 2, "verifier_blind must be blocked from rebut test list");

    let bin = env!("CARGO_BIN_EXE_rebut");
    for (role, args) in [
        ("coder", vec!["init", "--path", root.to_str().unwrap()]),
        ("coder", vec!["keygen"]),
        ("verifier", vec!["test", "unbind", "--target", "FUNC:add", "--test", "tests/test_calc.py", "--path", root.to_str().unwrap()]),
        ("verifier_blind", vec!["test", "list", "--path", root.to_str().unwrap()]),
    ] {
        let cli = Command::new(bin)
            .env("REBUT_AGENT_ROLE", role)
            .args(&args)
            .output()
            .expect("run rebut cli with role");
        assert_eq!(cli.status.code(), Some(1), "role={} args={:?}", role, args);
        let out_s = String::from_utf8_lossy(&cli.stdout);
        assert!(out_s.contains("ROLE_FIREWALL_BLOCK") || out_s.contains("ROLE_FIREWALL_VIOLATION"), "{}", out_s);
    }

    // 5. P1-4: `audit-rlvr` catches dangling blob in `.git/objects`
    let rlvr_dir = tempdir().unwrap();
    let rroot = rlvr_dir.path();
    init_git_repo(rroot);
    fs::create_dir_all(rroot.join("src")).unwrap();
    fs::create_dir_all(rroot.join("tests")).unwrap();
    fs::write(rroot.join("src/app.py"), "def f(x):\n    return x + 1\n").unwrap();
    fs::write(rroot.join("tests/test_app.py"), "from src.app import f\n\ndef test_f():\n    assert f(2) == 3\n").unwrap();
    commit_all(rroot, "single clean commit");
    // Inject an unreachable/dangling blob via `git hash-object -w`
    let mut ho = Command::new("git")
        .current_dir(rroot)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    ho.stdin.take().unwrap().write_all(b"SECRET_ORACLE_SOLUTION = 42\n").unwrap();
    assert!(ho.wait().unwrap().success());
    let rlvr_out = rebut::engines::rlvr_cert::run_rlvr_cert(
        rroot,
        &rebut::engines::rlvr_cert::RlvrCertOptions {
            test_files: vec!["tests/test_app.py".to_string()],
            target_files: vec!["src/app.py".to_string()],
            ..rebut::engines::rlvr_cert::RlvrCertOptions::default()
        },
    );
    assert_eq!(rlvr_out.report.exit_code, 1);
    assert!(
        rlvr_out.report.findings.iter().any(|f| f.code == "RLVR_GIT_UNREACHABLE_OBJECT_LEAK"),
        "expected RLVR_GIT_UNREACHABLE_OBJECT_LEAK for dangling blob: {:?}",
        rlvr_out.report.findings
    );

    // 6. P1-5: Offline DSSE verifier rejects missing exit_code, mismatched RLVR certified, duplicate git:head
    let priv_path = ext_dir.path().join("w6.key.pem");
    let pub_path = ext_dir.path().join("w6.pub.pem");
    generate_ed25519_keypair("pem", Some(&priv_path), Some(&pub_path), true).unwrap();
    let sk = parse_signing_key(&fs::read_to_string(&priv_path).unwrap()).unwrap();

    let missing_ec = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "git:head", "digest": {"gitCommit": "1".repeat(40)}}],
        "predicateType": REBUT_VERIFICATION_PREDICATE_TYPE,
        "predicate": {"verdict": "pass", "summary": {"errors": 0}}
    });
    let missing_ec_p = ext_dir.path().join("missing_ec.json");
    write_receipt_atomic(&missing_ec_p, &sign_custom_statement(&missing_ec, &sk)).unwrap();
    let vr_ec = verify_receipt_file(&missing_ec_p, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_ec.valid && vr_ec.code == "POLICY_MISMATCH", "{:?}", vr_ec);

    let bad_rlvr_cert = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "git:head", "digest": {"gitCommit": "1".repeat(40)}}],
        "predicateType": rebut::engines::receipt::REBUT_RLVR_PREDICATE_TYPE,
        "predicate": {"verdict": "certified", "exit_code": 0, "certified": false}
    });
    let bad_rlvr_p = ext_dir.path().join("bad_rlvr.json");
    write_receipt_atomic(&bad_rlvr_p, &sign_custom_statement(&bad_rlvr_cert, &sk)).unwrap();
    let vr_rlvr = verify_receipt_file(&bad_rlvr_p, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_rlvr.valid && vr_rlvr.code == "POLICY_MISMATCH", "{:?}", vr_rlvr);

    let dup_head = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "git:head", "digest": {"gitCommit": "1".repeat(40)}},
            {"name": "git:head", "digest": {"gitCommit": "2".repeat(40)}}
        ],
        "predicateType": REBUT_VERIFICATION_PREDICATE_TYPE,
        "predicate": {"verdict": "pass", "exit_code": 0, "summary": {"errors": 0}}
    });
    let dup_head_p = ext_dir.path().join("dup_head.json");
    write_receipt_atomic(&dup_head_p, &sign_custom_statement(&dup_head, &sk)).unwrap();
    let vr_dup = verify_receipt_file(&dup_head_p, None, Some(&pub_path), &VerifyReceiptOptions::default());
    assert!(!vr_dup.valid && vr_dup.code == "POLICY_MISMATCH", "{:?}", vr_dup);
}
