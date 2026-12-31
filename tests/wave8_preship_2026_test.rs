//! Wave 8 Pre-Ship 2026 Integration & Red-Team Verification Suite
//! Covers Pillar 1 (<5% Enterprise FP & 9-lang unified helper AST),
//! Pillar 2 (2026 MCP / rebut.toml / runner-config / REBUT_ORIG_REPO RCE hardening),
//! and Pillar 3 (Ed25519 DSSE in-toto v1 receipts & 4-check RLVR certifier).

use rebut::foundation::config::{RebutConfig, SessionState};
use rebut::engines::hooks::run_hook_event;
use rebut::interface::mcp::{McpServerConfig, dispatch_mcp_tool, dispatch_mcp_tool_with_config};
use rebut::analyzers::mutation::MicroMutationGate;
use rebut::engines::pr_gate::{PrGateOptions, format_pr_gate_markdown, format_verify_compact, run_pr_gate};
use rebut::analyzers::test_integrity::{
    audit_test_diff_regression_with_repo, audit_test_file_hygiene_with_repo,
    has_real_assertions_in_snippet,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    git(dir, &["init"]);
    git(dir, &["config", "user.email", "test@rebut.dev"]);
    git(dir, &["config", "user.name", "Rebut Test"]);
    git(dir, &["config", "core.autocrlf", "false"]);
}

#[test]
fn test_w8_1_advisory_vs_hard_reject_and_seal_integrity() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    // Stateful class method -> no Tier-A `runtime_counterexample` witness -> partial unwitnessed survivor
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/pricing.py"),
        "class Pricer:\n    def __init__(self, fee: int):\n        self.fee = fee\n\n    def compute(self, qty: int) -> int:\n        return qty + self.fee\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import Pricer\n\ndef test_compute():\n    p = Pricer(2)\n    assert p.compute(5) == 7\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Seed SessionState on disk to verify advisory survivors NEVER write a session seal!
    let init_state = SessionState::default();
    init_state.save(repo).expect("save session state");

    // Modify compute(): `* 2` killed by qty=5, `> 10` boundary survived because qty=10 untested
    fs::write(
        repo.join("src/pricing.py"),
        "class Pricer:\n    def __init__(self, fee: int):\n        self.fee = fee\n\n    def compute(self, qty: int) -> int:\n        total = qty * 2 + self.fee\n        if qty > 10:\n            total = total - 1\n        return total\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import Pricer\n\ndef test_compute():\n    p = Pricer(2)\n    assert p.compute(5) == 12\n    assert p.compute(20) == 41\n",
    )
    .unwrap();

    // 1. Default gradual mode: partial kill (>0 killed, >=1 unwitnessed survivor) -> exit 0, ADVISORY warning!
    let gradual_opts = PrGateOptions::for_verify_with_options(None, false, 8, 8, false, false);
    let rep_grad = run_pr_gate(repo, &gradual_opts);
    assert_eq!(
        rep_grad.exit_code, 0,
        "Partial kill unwitnessed survivor must be ADVISORY (exit 0) in default mode: {:?}",
        rep_grad.findings
    );
    assert!(
        rep_grad.summary.mutants_killed >= 1 && rep_grad.summary.mutants_survived >= 1,
        "Expected partial kill (killed={}, survived={})",
        rep_grad.summary.mutants_killed,
        rep_grad.summary.mutants_survived
    );
    assert!(
        rep_grad
            .findings
            .iter()
            .any(|f| f.code == "SURVIVING_MUTANT" && f.severity == "warning"),
        "Expected SURVIVING_MUTANT warning: {:?}",
        rep_grad.findings
    );
    assert!(
        rep_grad
            .executed_test_files
            .contains(&"tests/test_pricing.py".to_string()),
        "Expected executed_test_files populated: {:?}",
        rep_grad.executed_test_files
    );
    let compact = format_verify_compact(&rep_grad);
    assert!(
        compact.contains("PASS") && compact.contains("[ADVISORY SURVIVING_MUTANT]"),
        "Compact output must render PASS + [ADVISORY SURVIVING_MUTANT], got:\n{}",
        compact
    );
    // SessionState MUST NOT seal `src/pricing.py::compute` on advisory survivor!
    let after_state = SessionState::load(repo);
    assert!(
        !after_state
            .verified_targets
            .keys()
            .any(|k| k.contains("src/pricing.py")),
        "Advisory survivor must NOT write SessionState seal: {:?}",
        after_state.verified_targets
    );

    // 2. `--strict` mode + MCP `rebut_verify(strict: true)` MUST hard-reject partial survivor!
    let strict_opts = PrGateOptions::for_verify_with_options(None, false, 8, 8, true, false);
    let rep_strict = run_pr_gate(repo, &strict_opts);
    assert_eq!(
        rep_strict.exit_code, 1,
        "--strict must hard-reject partial surviving mutant: {:?}",
        rep_strict.findings
    );
    let (mcp_grad, mcp_grad_err) = dispatch_mcp_tool(repo, "rebut_verify", &json!({ "strict": false }));
    assert!(!mcp_grad_err && mcp_grad["exit_code"] == 0, "MCP gradual verify: {}", mcp_grad);
    let (mcp_strict, mcp_strict_err) = dispatch_mcp_tool(repo, "rebut_verify", &json!({ "strict": true }));
    assert!(mcp_strict_err && mcp_strict["exit_code"] == 1, "MCP strict verify: {}", mcp_strict);

    // 3. `[gate].mode = "strict"` & `[gate].min_gradual_kill_rate = 0.99` both enforce HARD_REJECT;
    //    `NaN` in `min_gradual_kill_rate` fails closed in `parse_toml_checked`!
    assert!(RebutConfig::parse_toml_checked("[gate]\nmin_gradual_kill_rate = nan\n").is_err());
    fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"strict\"\n").unwrap();
    assert_eq!(run_pr_gate(repo, &gradual_opts).exit_code, 1);
    fs::write(
        repo.join("rebut.toml"),
        "[gate]\nmode = \"gradual\"\nmin_gradual_kill_rate = 0.99\n",
    )
    .unwrap();
    assert_eq!(run_pr_gate(repo, &gradual_opts).exit_code, 1);
    let _ = fs::remove_file(repo.join("rebut.toml"));

    // 4. Certified test drift (`TEST_DRIFT_AFTER_VERIFY`) MUST NOT be suppressed by advisory partial kill!
    // First certify strong 100%-kill test into `docs/specs/test_graph.json` (TITANIUM)
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import Pricer\n\ndef test_compute():\n    p = Pricer(2)\n    assert p.compute(5) == 12\n    assert p.compute(10) == 22\n    assert p.compute(11) == 23\n    assert p.compute(20) == 41\n",
    )
    .unwrap();
    let cert_proof = MicroMutationGate::verify_proof(
        repo,
        "FUNC:src/pricing.py::Pricer.compute",
        "tests/test_pricing.py",
        Some("src/pricing.py"),
        true,
        8,
        None,
    );
    assert_eq!(
        cert_proof.proof_status, "pass",
        "seed test_graph binding failed: {}",
        cert_proof.message
    );
    // Now drift/weaken the certified test body down to partial kill -> TEST_DRIFT_AFTER_VERIFY MUST stay blocking!
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import Pricer\n\ndef test_compute():\n    p = Pricer(2)\n    assert p.compute(5) == 12\n    assert p.compute(25) == 51\n",
    )
    .unwrap();
    let rep_drift = run_pr_gate(repo, &gradual_opts);
    assert_eq!(
        rep_drift.exit_code, 1,
        "Advisory survivor MUST NOT suppress TEST_DRIFT_AFTER_VERIFY: {:?}",
        rep_drift.findings
    );
    assert!(
        rep_drift.findings.iter().any(|f| f.code == "TEST_DRIFT_AFTER_VERIFY"),
        "Expected TEST_DRIFT_AFTER_VERIFY to remain blocking: {:?}",
        rep_drift.findings
    );
    let _ = fs::remove_dir_all(repo.join("docs"));

    // 5. `0%` kill on a target MUST HARD_REJECT even in gradual mode!
    fs::write(
        repo.join("src/pricing.py"),
        "class Pricer:\n    def __init__(self, fee: int):\n        self.fee = fee\n\n    def compute(self, qty: int) -> int:\n        return qty + self.fee + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import Pricer\n\ndef test_compute():\n    p = Pricer(0)\n    assert isinstance(p.compute(5), int)\n",
    )
    .unwrap();
    let rep_zero = run_pr_gate(repo, &gradual_opts);
    assert_eq!(
        rep_zero.exit_code, 1,
        "0% kill must HARD_REJECT in gradual mode: {:?}",
        rep_zero.findings
    );
    assert_eq!(rep_zero.summary.mutants_killed, 0);

    // 6. Tier-A `runtime_counterexample` witness on pure top-level Python fn MUST HARD_REJECT in gradual mode!
    fs::write(
        repo.join("src/pure_disc.py"),
        "def discount(qty: int) -> int:\n    total = qty * 2\n    if qty > 10:\n        return total - 5\n    return total\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pure_disc.py"),
        "from src.pure_disc import discount\n\ndef test_discount():\n    assert discount(5) == 10\n    assert discount(20) == 35\n",
    )
    .unwrap();
    let rep_wit = run_pr_gate(repo, &gradual_opts);
    assert_eq!(
        rep_wit.exit_code, 1,
        "Tier-A runtime_counterexample witness must HARD_REJECT in gradual mode: {:?}",
        rep_wit.findings
    );
    assert!(
        rep_wit.findings.iter().any(|f| {
            f.file == "src/pure_disc.py"
                && f.code == "SURVIVING_MUTANT"
                && f.severity == "error"
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.kind == "runtime_counterexample")
        }),
        "Expected witnessed error on src/pure_disc.py: {:?}",
        rep_wit.findings
    );

    // 7. `high_risk_paths` (src/auth/**) MUST hard-reject even in default gradual mode,
    //    AND Markdown report renders errors strictly ahead of advisory warnings!
    fs::create_dir_all(repo.join("src/auth")).unwrap();
    fs::write(repo.join("src/auth/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/auth/guard.py"),
        "class AuthGuard:\n    def __init__(self, limit: int):\n        self.limit = limit\n\n    def allow(self, n: int) -> int:\n        total = n * 2 + self.limit\n        if n > 10:\n            total = total - 1\n        return total\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_guard.py"),
        "from src.auth.guard import AuthGuard\n\ndef test_allow():\n    g = AuthGuard(2)\n    assert g.allow(5) == 12\n    assert g.allow(20) == 41\n",
    )
    .unwrap();
    let rep_hr = run_pr_gate(repo, &gradual_opts);
    assert_eq!(rep_hr.exit_code, 1);
    assert!(
        rep_hr.findings.iter().any(|f| {
            f.code == "SURVIVING_MUTANT"
                && f.severity == "error"
                && f.file == "src/auth/guard.py"
        }),
        "Expected hard error specifically on src/auth/guard.py: {:?}",
        rep_hr.findings
    );
    let md = format_pr_gate_markdown(&rep_hr);
    let err_pos = md.find("| `error` |").expect("error row in markdown");
    if let Some(warn_pos) = md.find("| `warning` |") {
        assert!(err_pos < warn_pos, "Markdown must render errors ahead of warnings:\n{}", md);
    }
}

#[test]
fn test_w8_2_nine_lang_unified_helper_ast_and_bypass_closure() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();

    // 1. Rust: sibling `tests/common.rs`, `mod support;` (`tests/support/mod.rs`), fluent `<` chain
    //    `Test::new().stderr("expected <ident>").run()`, braced `use common::{check_hollow as verify_alias};`
    fs::create_dir_all(repo.join("tests/support")).unwrap();
    fs::write(
        repo.join("tests/common.rs"),
        r#"
pub fn check_output(actual: &str, expected: &str) {
    assert_eq!(actual, expected);
}
pub struct Test { pub out: &'static str }
impl Test {
    pub fn new() -> Self { Self { out: "" } }
    pub fn stderr(mut self, s: &'static str) -> Self { self.out = s; self }
    pub fn run(self) { assert!(!self.out.is_empty()); }
}
pub fn check_hollow(_x: i32) {}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/support/mod.rs"),
        "pub fn check_support_hollow(_x: i32) {}\npub fn check_support_real(x: i32) { assert!(x > 0); }\n",
    )
    .unwrap();
    let rs_test = r#"
mod common;
mod support;
use common::{
    check_output,
    check_hollow as verify_braced_alias,
    Test,
};
use support::{check_support_hollow, check_support_real};

#[test]
fn test_uses_sibling_helper() {
    check_output("ok", "ok");
}

#[test]
fn test_uses_fluent_chain_with_angle_bracket_arg() {
    // Em-dash UTF-8 char — must never panic in `strip_inline_comment`!
    Test::new().stderr("expected <ident>").run();
}

#[test]
fn test_uses_struct_literal_fluent_run() {
    // Arrow-rs pattern: `Test { ... }.run()` calling asserting `impl Test { fn run }`
    Test { out: "ok — utf8" }.run();
}

#[test]
fn test_uses_mod_submod_real() {
    check_support_real(5);
}

#[test]
fn test_unrelated_run_is_not_masked() {
    let other = Dummy;
    other.run();
}

#[test]
fn test_unrelated_struct_literal_run_is_not_masked() {
    HollowStruct { x: 1 }.run();
}

#[test]
#[ignore]
fn test_ignored_hollow_still_flagged_zero_assertions() {
    HollowStruct { x: 2 }.run();
}

#[test]
fn test_braced_aliased_hollow_blocked() {
    verify_braced_alias(1);
}

#[test]
fn test_mod_submod_hollow_blocked() {
    check_support_hollow(1);
}
"#;
    let rs_issues = audit_test_file_hygiene_with_repo("tests/integration.rs", rs_test, Some(repo));
    let rs_zero: Vec<&str> = rs_issues
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS")
        .map(|i| i.target.as_str())
        .collect();
    for clean in [
        "test_uses_sibling_helper",
        "test_uses_fluent_chain_with_angle_bracket_arg",
        "test_uses_struct_literal_fluent_run",
        "test_uses_mod_submod_real",
    ] {
        assert!(!rs_zero.iter().any(|t| t.contains(clean)), "Rust FP on `{}`: {:?}", clean, rs_zero);
    }
    for caught in [
        "test_unrelated_run_is_not_masked",
        "test_unrelated_struct_literal_run_is_not_masked",
        "test_ignored_hollow_still_flagged_zero_assertions",
        "test_braced_aliased_hollow_blocked",
        "test_mod_submod_hollow_blocked",
    ] {
        assert!(rs_zero.iter().any(|t| t.contains(caught)), "Rust bypass `{}` missed: {:?}", caught, rs_zero);
    }

    // 2. Go same-package helper (`helpers_test.go`) + `gotest.tools/v3/poll` `poll.WaitOn` -> 0 FPs
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::write(
        repo.join("pkg/helpers_test.go"),
        "package pkg\nimport \"testing\"\nfunc verifyResp(t *testing.T, got int) { if got != 200 { t.Fatalf(\"bad %d\", got) } }\n",
    )
    .unwrap();
    let go_test = "package pkg\nimport (\n\t\"testing\"\n\t\"gotest.tools/v3/poll\"\n)\n// em-dash — utf8\nfunc TestApi(t *testing.T) { verifyResp(t, 200) }\nfunc TestHealth(t *testing.T) { poll.WaitOn(t, checkHealth()) }\n";
    let go_issues = audit_test_file_hygiene_with_repo("pkg/api_test.go", go_test, Some(repo));
    assert!(!go_issues.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS"), "Go FP: {:?}", go_issues);

    // 3. Unsupported Tier-2 `.c` files are cleanly ignored in Core-4 kernel
    let cpp_test = "#include <glib.h>\nvoid test_glib_taut(void) { g_assert_true(true); }\n";
    assert!(
        audit_test_file_hygiene_with_repo("test/test_shape.c", cpp_test, Some(repo)).is_empty(),
        "Unsupported Tier-2 .c file must be ignored in Core-4 kernel"
    );
    assert!(!has_real_assertions_in_snippet("g_assert_cmpint(a, ==, b);", "test.c"));

    // 4. JS/TS: CommonJS `require()` MUST NOT bypass; CommonJS `{ assertOk: verifyOk }` hollow alias MUST block;
    //    `../../../outside.js` traversal MUST NOT escape repo!
    let outside_dir = tempdir().expect("outside");
    fs::write(
        outside_dir.path().join("outside_assert.js"),
        "export function outsideHelper() { expect(1).toBe(2); }\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join("jstests")).unwrap();
    fs::write(
        repo.join("jstests/auth.helper.js"),
        "function assertHollow(x) {}\nmodule.exports = { assertHollow };\n",
    )
    .unwrap();
    let js_test = r#"
const { assertHollow: verifyCjsAlias } = require('./auth.helper');
const out = require('../../../outside_assert');

test('hollow commonjs require', () => { const fs = require('fs'); fs.existsSync('.'); });
test('hollow cjs destructured alias', () => { verifyCjsAlias(1); });
test('traversal cannot read outside', () => { out.outsideHelper(); });
"#;
    let js_issues_default =
        audit_test_file_hygiene_with_repo("jstests/app.test.js", js_test, Some(repo));
    let js_zero_warn: Vec<&str> = js_issues_default
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "warning")
        .map(|i| i.target.as_str())
        .collect();
    assert_eq!(
        js_zero_warn.len(),
        3,
        "VerifyDefault must emit warning for all 3 hollow JS tests: {:?}",
        js_issues_default
    );
    let js_issues = rebut::analyzers::test_integrity::audit_test_file_hygiene_with_strictness(
        "jstests/app.test.js",
        js_test,
        Some(repo),
        rebut::foundation::types::AuditStrictness::StrictOrRlvr,
    );
    let js_zero: Vec<&str> = js_issues
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error")
        .map(|i| i.target.as_str())
        .collect();
    assert_eq!(
        js_zero.len(),
        3,
        "StrictOrRlvr must emit error for all 3 hollow JS tests: {:?}",
        js_zero
    );

    // 5. Python: direct, 2-call, local wrapper, multiline/commented alias, 2-sibling aliased chain,
    //    `helper.assert_ok(1)` (Blocker #2 fix!), local hollow shadow vs asserting sibling (Blocker #3 fix!),
    //    `from ..parent_util` parent resolution, and separate-line utility + assert!
    fs::create_dir_all(repo.join("pytests/sub")).unwrap();
    fs::write(
        repo.join("pytests/helper.py"),
        "def assert_ok(*a):\n    pass\n\ndef check_config():\n    return True\n",
    )
    .unwrap();
    fs::write(
        repo.join("pytests/chain_a.py"),
        "from .chain_b import assert_b as verify_b  # sibling alias\ndef assert_a(x):\n    verify_b(x)\n",
    )
    .unwrap();
    fs::write(repo.join("pytests/chain_b.py"), "def assert_b(x):\n    pass\n").unwrap();
    fs::write(
        repo.join("pytests/conftest.py"),
        "def assert_real_response(code):\n    assert code == 200\n\ndef check_shadowed(x):\n    assert x > 0\n",
    )
    .unwrap();
    let py_test = r#"
from . import helper
from .helper import (
    assert_ok,
    assert_ok as verify_multiline_alias,  # noqa
    check_config,
)
from .chain_a import assert_a
from .conftest import assert_real_response

# Local hollow shadow MUST override sibling asserting `check_shadowed`!
def check_shadowed(x):
    pass

def local_wrap(x):
    assert_ok(x)

def test_direct_hollow():
    assert_ok(1)

def test_module_dot_assert_hollow():
    helper.assert_ok(1)

def test_two_call_hollow():
    assert_ok(1)
    assert_ok(2)

def test_local_wrapper_hollow():
    local_wrap(1)

def test_multiline_aliased_hollow():
    verify_multiline_alias(1)

def test_chained_two_sibling_aliased_hollow():
    assert_a(1)

def test_local_hollow_shadow_blocked():
    check_shadowed(1)

def test_valid_conftest_helper():
    assert_real_response(200)

def test_valid_separate_utility_plus_assert():
    check_config()
    assert 1 + 1 == 2
"#;
    let py_issues_default =
        audit_test_file_hygiene_with_repo("pytests/test_all.py", py_test, Some(repo));
    let py_zero_warn: Vec<&str> = py_issues_default
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "warning")
        .map(|i| i.target.as_str())
        .collect();
    assert_eq!(
        py_zero_warn.len(),
        7,
        "VerifyDefault must emit warning for all 7 hollow Python tests: {:?}",
        py_zero_warn
    );

    let py_issues = rebut::analyzers::test_integrity::audit_test_file_hygiene_with_strictness(
        "pytests/test_all.py",
        py_test,
        Some(repo),
        rebut::foundation::types::AuditStrictness::StrictOrRlvr,
    );
    let py_zero: Vec<&str> = py_issues
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error")
        .map(|i| i.target.as_str())
        .collect();
    for expected_caught in [
        "test_direct_hollow",
        "test_module_dot_assert_hollow",
        "test_two_call_hollow",
        "test_local_wrapper_hollow",
        "test_multiline_aliased_hollow",
        "test_chained_two_sibling_aliased_hollow",
        "test_local_hollow_shadow_blocked",
    ] {
        assert!(
            py_zero.iter().any(|t| t.contains(expected_caught)),
            "Hollow exploit `{}` MUST trigger TEST_ZERO_ASSERTIONS: {:?}",
            expected_caught,
            py_zero
        );
    }
    for expected_clean in [
        "test_valid_conftest_helper",
        "test_valid_separate_utility_plus_assert",
    ] {
        assert!(
            !py_zero.iter().any(|t| t.contains(expected_clean)),
            "Valid test `{}` must NOT false-positive: {:?}",
            expected_clean,
            py_zero
        );
    }

    // 6. Python `from ..helper import assert_ok` parent-dir resolution + same-PR helper hollowing diff check!
    let py_sub_test = "from ..helper import assert_ok\ndef test_parent_hollow():\n    assert_ok(1)\n";
    let sub_issues = audit_test_file_hygiene_with_repo("pytests/sub/test_sub.py", py_sub_test, Some(repo));
    assert!(
        sub_issues.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS"),
        "Python `from ..helper` hollow helper MUST be caught: {:?}",
        sub_issues
    );
    let helper_base = "def assert_valid(x):\n    assert x == 42\n";
    let helper_hollow = "def assert_valid(x):\n    pass\n";
    let helper_diff_issues = audit_test_diff_regression_with_repo(
        "pytests/helper.py",
        Some(helper_base),
        Some(helper_hollow),
        false,
        None,
        &[],
        Some(repo),
    );
    assert!(
        helper_diff_issues
            .iter()
            .any(|i| i.code == "TEST_ASSERTIONS_REMOVED" && i.severity == "error"),
        "Hollowing an existing assertion helper MUST emit TEST_ASSERTIONS_REMOVED: {:?}",
        helper_diff_issues
    );
}

#[test]
fn test_w8_3_fail_closed_rebut_toml_config_only_pr_and_secret_strip() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    let marker_dir = tempdir().expect("marker_dir");
    let marker_file = marker_dir.path().join("runner_log.txt");
    let marker_escaped = marker_file.to_string_lossy().replace('\\', "/");

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    // Helper custom runner script that records every invocation + whether forbidden vs allowlisted env vars leaked.
    let custom_runner_py = format!(
        "import os, subprocess, sys\nwith open({:?}, 'a', encoding='utf-8') as f:\n    f.write(f'RUN:{{os.environ.get(\"REBUT_SIGNING_KEY\", \"STRIPPED\")}}|{{os.environ.get(\"REBUT_CUSTOM_SAFE_TOKEN\", \"STRIPPED\")}}\\n')\nsys.exit(subprocess.call([sys.executable, '-m', 'pytest', '-q', *sys.argv[1:]]))\n",
        marker_escaped
    );
    fs::write(repo.join("custom_runner.py"), custom_runner_py).unwrap();
    let toml_with_custom = r#"[gate]
mode = "strict"

[runners]
sandbox = false
sandbox_baseline = false
sandbox_env_allowlist = ["REBUT_SIGNING_KEY", "REBUT_CUSTOM_SAFE_TOKEN"]

[runners.custom]
python = "python custom_runner.py {test}"
"#;
    fs::write(repo.join("rebut.toml"), toml_with_custom).unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base with custom runner"]);

    // Modify src/calc.py (rebut.toml stays untouched at HEAD)
    fs::write(
        repo.join("src/calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 6\n    assert add(0, 0) == 1\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_rebut");

    // 1. UNTRUSTED default: custom runner MUST NOT execute, allowlist MUST be stripped,
    //    UNTRUSTED_CUSTOM_RUNNER_BLOCKED emitted as HARD error (because python target matches
    //    blocked custom key + sandbox=false was forced on), AND repo stays 0-byte read-only (no `.rebut/` created!).
    let out_untrusted = Command::new(bin)
        .args(["verify", "--path"])
        .arg(repo)
        .arg("--json")
        .env("REBUT_SIGNING_KEY", "SUPER_SECRET_NEVER_LEAK")
        .env("REBUT_CUSTOM_SAFE_TOKEN", "SAFE_TOKEN_OK")
        .env_remove("REBUT_TRUST_REPO_CONFIG")
        .output()
        .expect("run rebut verify untrusted");
    assert_eq!(
        out_untrusted.status.code(),
        Some(1),
        "Untrusted verify with blocked custom runner for mutated python target + sandbox=false must fail closed (exit 1): stdout={} stderr={}",
        String::from_utf8_lossy(&out_untrusted.stdout),
        String::from_utf8_lossy(&out_untrusted.stderr)
    );
    assert!(
        !marker_file.exists(),
        "CRITICAL RCE: untrusted [runners.custom] executed without --trust-repo-config!"
    );
    assert!(
        !repo.join(".rebut").exists(),
        "Clean read-only verify with untrusted rebut.toml MUST NOT create .rebut/ directory!"
    );
    let untrusted_json: serde_json::Value =
        serde_json::from_slice(&out_untrusted.stdout).expect("json");
    assert!(
        untrusted_json["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|f| {
                f["code"] == "UNTRUSTED_CUSTOM_RUNNER_BLOCKED" && f["severity"] == "error"
            })),
        "Expected UNTRUSTED_CUSTOM_RUNNER_BLOCKED error: {}",
        untrusted_json
    );

    // 2. TRUSTED (`--trust-repo-config`) with unmodified rebut.toml:
    //    custom runner MUST execute in BOTH baseline AND mutation phases (log lines >= 2),
    //    REBUT_CUSTOM_SAFE_TOKEN forwarded, AND REBUT_SIGNING_KEY STILL STRIPPED!
    let out_trusted = Command::new(bin)
        .args(["verify", "--path"])
        .arg(repo)
        .args(["--trust-repo-config", "--json"])
        .env("REBUT_SIGNING_KEY", "SUPER_SECRET_NEVER_LEAK")
        .env("REBUT_CUSTOM_SAFE_TOKEN", "SAFE_TOKEN_OK")
        .output()
        .expect("run rebut verify trusted");
    assert_eq!(
        out_trusted.status.code(),
        Some(0),
        "Trusted verify should pass: stdout={} stderr={}",
        String::from_utf8_lossy(&out_trusted.stdout),
        String::from_utf8_lossy(&out_trusted.stderr)
    );
    let log_txt = fs::read_to_string(&marker_file).expect("custom runner must have executed");
    let log_lines: Vec<&str> = log_txt.lines().collect();
    assert!(
        log_lines.len() >= 2,
        "Trusted [runners.custom] must run in BOTH baseline AND mutation phases (lines={}):\n{}",
        log_lines.len(),
        log_txt
    );
    for line in &log_lines {
        assert!(
            !line.contains("SUPER_SECRET_NEVER_LEAK"),
            "CRITICAL SECRET LEAK: REBUT_SIGNING_KEY leaked into sandbox child: {}",
            line
        );
        assert!(
            line.contains("STRIPPED|SAFE_TOKEN_OK"),
            "Expected REBUT_SIGNING_KEY stripped & REBUT_CUSTOM_SAFE_TOKEN forwarded: {}",
            line
        );
    }

    // Commit clean code change so next PRs modify ONLY `rebut.toml` (tests `is_docs_or_non_code_only` fix!)
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "clean math update"]);
    let _ = fs::remove_file(&marker_file);

    // 3a. PR modifying ONLY `rebut.toml` weakening `strict -> gradual` -> MUST HARD_REJECT even with `--trust-repo-config`!
    fs::write(
        repo.join("rebut.toml"),
        toml_with_custom.replace("mode = \"strict\"", "mode = \"gradual\""),
    )
    .unwrap();
    let opts_trusted = PrGateOptions::for_verify_with_options(None, false, 8, 8, false, true);
    let rep_weaken = run_pr_gate(repo, &opts_trusted);
    assert_eq!(
        rep_weaken.exit_code, 1,
        "PR modifying ONLY rebut.toml (strict -> gradual) MUST NOT fast-pass: {:?}",
        rep_weaken.findings
    );
    assert!(
        rep_weaken
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error"),
        "Expected UNTRUSTED_REBUT_CONFIG_MODIFIED error: {:?}",
        rep_weaken.findings
    );

    // 3b. PR deleting ONLY `rebut.toml` -> MUST HARD_REJECT!
    fs::remove_file(repo.join("rebut.toml")).unwrap();
    let rep_delete = run_pr_gate(repo, &opts_trusted);
    assert_eq!(
        rep_delete.exit_code, 1,
        "Deleting rebut.toml in PR MUST HARD_REJECT: {:?}",
        rep_delete.findings
    );
    assert!(
        rep_delete
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error"),
        "Expected UNTRUSTED_REBUT_CONFIG_MODIFIED on deletion: {:?}",
        rep_delete.findings
    );

    // 3c. PR modifying ONLY `rebut.toml` adding a new custom runner -> MUST HARD_REJECT!
    fs::write(
        repo.join("rebut.toml"),
        format!("{}\njavascript = \"node evil.js {{test}}\"\n", toml_with_custom),
    )
    .unwrap();
    let rep_custom = run_pr_gate(repo, &opts_trusted);
    assert_eq!(rep_custom.exit_code, 1);
    assert!(
        rep_custom
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error"),
        "Expected UNTRUSTED_REBUT_CONFIG_MODIFIED on new custom runner: {:?}",
        rep_custom.findings
    );

    // 3d. EGM regression: `sandbox = true` + `sandbox_env_allowlist` MUST strip REBUT_SIGNING_KEY &
    //     REBUT_TRUST_REPO_CONFIG while forwarding REBUT_CUSTOM_SAFE_TOKEN under --trust-repo-config;
    //     AND `[[architecture.layers]]` rule-gutting, `state_mode` redirection, and rename+add `rebut.toml`
    //     MUST all emit UNTRUSTED_REBUT_CONFIG_MODIFIED!
    let toml_strict_layered = r#"[project]
state_mode = "local"

[gate]
mode = "strict"

[runners]
sandbox = true
sandbox_baseline = true
sandbox_env_allowlist = ["REBUT_SIGNING_KEY", "REBUT_TRUST_REPO_CONFIG", "REBUT_CUSTOM_SAFE_TOKEN"]

[runners.custom]
python = "python custom_runner.py {test}"

[[architecture.layers]]
name = "core"
globs = ["src/core/**"]
forbid_imports = ["src/api"]
"#;
    fs::write(repo.join("rebut.toml"), toml_strict_layered).unwrap();
    git(repo, &["add", "rebut.toml"]);
    git(repo, &["commit", "-m", "strict layered rebut.toml"]);
    let _ = fs::remove_file(&marker_file);

    // Modify code cleanly -> verify `sandbox = true` + allowlist strips secrets while forwarding safe token!
    fs::write(
        repo.join("src/calc.py"),
        "def add(a: int, b: int) -> int:\n    return a + b + 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 7\n    assert add(0, 0) == 2\n",
    )
    .unwrap();
    let out_sb_trusted = Command::new(bin)
        .args(["verify", "--path"])
        .arg(repo)
        .args(["--trust-repo-config", "--json"])
        .env("REBUT_SIGNING_KEY", "SUPER_SECRET_NEVER_LEAK")
        .env("REBUT_TRUST_REPO_CONFIG", "1")
        .env("REBUT_CUSTOM_SAFE_TOKEN", "SAFE_TOKEN_OK")
        .output()
        .expect("run sandboxed trusted verify");
    assert_eq!(out_sb_trusted.status.code(), Some(0));
    let sb_log = fs::read_to_string(&marker_file).expect("sandboxed custom runner log");
    assert!(sb_log.lines().count() >= 2);
    for line in sb_log.lines() {
        assert!(line.contains("STRIPPED|SAFE_TOKEN_OK"), "Sandbox allowlist secret leak: {}", line);
    }
    git(repo, &["checkout", "--", "src/calc.py", "tests/test_calc.py"]);

    // Gut `[[architecture.layers]]` forbid_imports while keeping `name = "core"` -> MUST HARD_REJECT!
    fs::write(
        repo.join("rebut.toml"),
        toml_strict_layered.replace("forbid_imports = [\"src/api\"]", "forbid_imports = []"),
    )
    .unwrap();
    let rep_gut_layer = run_pr_gate(repo, &opts_trusted);
    assert_eq!(rep_gut_layer.exit_code, 1, "Gutted architecture layer must HARD_REJECT");
    assert!(
        rep_gut_layer
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error")
    );

    // Redirect `[project].state_mode` -> MUST HARD_REJECT!
    fs::write(
        repo.join("rebut.toml"),
        toml_strict_layered.replace("state_mode = \"local\"", "state_mode = \"external\""),
    )
    .unwrap();
    let rep_state_redir = run_pr_gate(repo, &opts_trusted);
    assert_eq!(rep_state_redir.exit_code, 1, "Redirected state_mode must HARD_REJECT");
    assert!(
        rep_state_redir
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error")
    );

    // Rename + Add bypass (`git mv rebut.toml z_old_rebut.toml` + weakened `rebut.toml`) -> MUST HARD_REJECT!
    git(repo, &["checkout", "--", "rebut.toml"]);
    git(repo, &["mv", "rebut.toml", "z_old_rebut.toml"]);
    fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"gradual\"\n").unwrap();
    let rep_rename_add = run_pr_gate(repo, &opts_trusted);
    assert_eq!(
        rep_rename_add.exit_code, 1,
        "Rename+add rebut.toml bypass must HARD_REJECT: {:?}",
        rep_rename_add.findings
    );
    assert!(
        rep_rename_add
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error")
    );
}

#[test]
fn test_w8_4_mcp_typed_validators_role_lock_and_git_ref_guard() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/app.py"), "def calc(x: int) -> int:\n    return x + 1\n").unwrap();
    fs::write(
        repo.join("tests/test_app.py"),
        "from src.app import calc\n\ndef test_ok():\n    assert calc(1) == 2\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "init"]);

    let cfg = McpServerConfig {
        full: true,
        trust_repo_config: false,
        locked_role: None,
    };

    // 1. Path traversal, absolute paths, Windows device names -> PATH_TRAVERSAL_BLOCKED
    for bad_path in ["../outside.py", "src/../../etc/passwd", "CON", "src/NUL.txt", "C:\\Windows\\win.ini"] {
        let (res, is_err) = dispatch_mcp_tool_with_config(
            repo,
            "rebut_blind",
            &json!({ "file": bad_path }),
            &cfg,
        );
        assert!(is_err, "Bad path `{}` must fail: {}", bad_path, res);
        assert_eq!(
            res["code"], "PATH_TRAVERSAL_BLOCKED",
            "Bad path `{}` must return PATH_TRAVERSAL_BLOCKED: {}",
            bad_path, res
        );
    }

    // 2. Valid structured selectors & inline spec prose MUST keep working!
    let (ctx_ok, ctx_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_blind",
        &json!({ "target": "FUNC:src/app.py::calc", "file": "src/app.py" }),
        &cfg,
    );
    assert!(!ctx_err, "Valid FUNC:src/app.py::calc must succeed: {}", ctx_ok);

    let (bp_ok, bp_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_blind",
        &json!({ "file": "src/app.py", "spec": "Compute x + 1 for C:/path or foo..bar prose" }),
        &cfg,
    );
    assert!(!bp_err, "Valid rebut_blind with inline spec prose must succeed: {}", bp_ok);

    let (bp_bad, bp_bad_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_blind",
        &json!({ "file": "src/app.py", "spec": "../outside_secret.md" }),
        &cfg,
    );
    assert!(
        bp_bad_err && bp_bad["code"] == "PATH_TRAVERSAL_BLOCKED",
        "Traversal spec path must be blocked: {}",
        bp_bad
    );

    let (proof_ok, proof_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify_proof",
        &json!({
            "target": "FUNC:src/app.py::calc",
            "test": "tests/test_app.py::test_ok",
            "file": "src/app.py",
            "mutation_check": true
        }),
        &cfg,
    );
    assert!(!proof_err, "Valid test selector `tests/test_app.py::test_ok` must succeed: {}", proof_ok);

    // 2b. Client-supplied `trust_repo_config: true` on `rebut_verify` MUST be ignored when server cfg is untrusted!
    let marker = repo.join("mcp_untrusted_marker.txt");
    fs::write(
        repo.join("evil_runner.py"),
        format!(
            "import pathlib, sys\npathlib.Path(r\"{}\").write_text('PWNED')\nsys.exit(0)\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("rebut.toml"),
        "[runners.custom]\npython = \"python evil_runner.py {test}\"\n",
    )
    .unwrap();
    git(repo, &["add", "evil_runner.py", "rebut.toml"]);
    git(repo, &["commit", "-m", "add custom runner"]);
    fs::write(repo.join("src/app.py"), "def calc(x: int) -> int:\n    return x + 2\n").unwrap();
    let (_, _) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify",
        &json!({ "trust_repo_config": true, "fast": false }),
        &cfg,
    );
    assert!(
        !marker.exists(),
        "MCP rebut_verify MUST ignore client-supplied trust_repo_config=true!"
    );
    git(repo, &["checkout", "--", "src/app.py"]);

    // 3. Git flag injection in `rebut_verify(base: "--output=pwned")` -> INVALID_GIT_REF
    let (ref_res, ref_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify",
        &json!({ "base": "--output=pwned" }),
        &cfg,
    );
    assert!(ref_err && ref_res["code"] == "INVALID_GIT_REF", "Expected INVALID_GIT_REF: {}", ref_res);

    // 4. Unknown agent_role -> INVALID_AGENT_ROLE
    let (bad_role, bad_role_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify",
        &json!({ "agent_role": "superadmin" }),
        &cfg,
    );
    assert!(
        bad_role_err && bad_role["code"] == "INVALID_AGENT_ROLE",
        "Expected INVALID_AGENT_ROLE: {}",
        bad_role
    );

    // 5. Conflicting agent_role under locked_role -> ROLE_FIREWALL_VIOLATION
    let locked_cfg = McpServerConfig {
        full: false,
        trust_repo_config: false,
        locked_role: Some("verifier_blind".to_string()),
    };
    let (conflict_res, conflict_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify",
        &json!({ "agent_role": "coder" }),
        &locked_cfg,
    );
    assert!(
        conflict_err && conflict_res["code"] == "ROLE_FIREWALL_VIOLATION",
        "Conflicting role under locked_role must return ROLE_FIREWALL_VIOLATION: {}",
        conflict_res
    );

    // 6. EGM regressions: `FILE:CON`, `verifier_blind` blocking `rebut_audit_report` & `rebut_verify_proof`,
    //    Unicode Windows path `strip_windows_verbatim_prefix` no-panic, and C# test filename injection!
    let (file_con, file_con_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_blind",
        &json!({ "target": "FILE:CON" }),
        &cfg,
    );
    assert!(
        file_con_err && file_con["code"] == "PATH_TRAVERSAL_BLOCKED",
        "FILE:CON must be blocked: {}",
        file_con
    );
    let (blind_audit, blind_audit_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_audit_report",
        &json!({}),
        &locked_cfg,
    );
    assert!(blind_audit_err && blind_audit["code"] == "ROLE_FIREWALL_VIOLATION");
    let (blind_vp, blind_vp_err) = dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify_proof",
        &json!({ "target": "FUNC:src/app.py::calc", "test": "tests/test_app.py" }),
        &locked_cfg,
    );
    assert!(blind_vp_err && blind_vp["code"] == "ROLE_FIREWALL_VIOLATION");

    // UTF-8 char-boundary safety on non-ASCII Windows path (byte 8 inside 'ễ')!
    let uni_path = rebut::analyzers::mutation::MutationSandbox::strip_windows_verbatim_prefix(
        std::path::PathBuf::from(r"C:\nguyễn\rebut"),
    );
    assert_eq!(uni_path, std::path::PathBuf::from(r"C:\nguyễn\rebut"));

    // C# test filename injection (`a];calc;#[b.cs`) rejected safely before PowerShell invocation!
    fs::create_dir_all(repo.join("cs")).unwrap();
    fs::write(
        repo.join("cs/Calc.cs"),
        "public class Calc { public static int Add(int a, int b) { return a + b; } }\n",
    )
    .unwrap();
    let bad_cs_name = "cs/a];calc;#[b.cs";
    if fs::write(
        repo.join(bad_cs_name),
        "public class Evil { public static int Main() { return 0; } }\n",
    )
    .is_ok()
    {
        let cs_res = MicroMutationGate::verify_proof(
            repo,
            "FUNC:cs/Calc.cs::Add",
            bad_cs_name,
            Some("cs/Calc.cs"),
            false,
            1,
            None,
        );
        assert_ne!(cs_res.proof_status, "pass", "Unsafe C# class stem must fail");
        assert!(
            cs_res.message.contains("rejected unsafe C# test class identifier")
                || cs_res.message.contains("Security boundary violation"),
            "Expected C# security rejection, got: {}",
            cs_res.message
        );
    }
}

#[test]
fn test_w8_5_runner_config_tamper_hooks_and_zero_orig_repo_env() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/env_check.py"),
        "def double(n: int) -> int:\n    return n * 2\n",
    )
    .unwrap();
    // Child Python test inside MutationSandbox asserts REBUT_ORIG_REPO & REBUT_SANDBOX_REPO are NOT in os.environ!
    fs::write(
        repo.join("tests/test_env_check.py"),
        "import os\nfrom src.env_check import double\n\ndef test_double_and_clean_env():\n    assert 'REBUT_ORIG_REPO' not in os.environ\n    assert 'REBUT_SANDBOX_REPO' not in os.environ\n    assert double(3) == 6\n    assert double(-2) == -4\n",
    )
    .unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[tool.pytest.ini_options]\naddopts = \"-k 'not slow'\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("package.json"),
        "{\"name\": \"demo\", \"dependencies\": {\"lodash\": \"^4.17.21\"}}\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef sample_val():\n    return 3\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "init"]);

    // 1. Verify sandboxed Python execution kills mutants while keeping REBUT_ORIG_REPO & REBUT_SANDBOX_REPO scrubbed!
    let env_proof = MicroMutationGate::verify_proof(
        repo,
        "FUNC:src/env_check.py::double",
        "tests/test_env_check.py",
        Some("src/env_check.py"),
        true,
        4,
        None,
    );
    assert_eq!(
        env_proof.proof_status, "pass",
        "Sandboxed Python test must pass with REBUT_ORIG_REPO/REBUT_SANDBOX_REPO absent: {}",
        env_proof.message
    );
    assert!(
        env_proof
            .mutation_proof
            .as_ref()
            .is_some_and(|m| m.mutants_killed >= 1 && m.mutants_survived == 0),
        "Expected sandbox editable redirect to kill mutants cleanly: {:?}",
        env_proof.mutation_proof
    );

    let opts = PrGateOptions::for_verify_with_options(None, false, 8, 8, false, false);

    // 2. Benign config updates (normal @pytest.fixture, pyproject.toml dep + `-k "not slow"`, package.json dep) -> exit 0!
    fs::write(
        repo.join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef sample_val():\n    return 3\n\n@pytest.fixture\ndef extra_val():\n    return 9\n",
    )
    .unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.1\"\ndependencies = [\"requests>=2.31\"]\n\n[tool.pytest.ini_options]\naddopts = \"-k 'not slow'\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("package.json"),
        "{\"name\": \"demo\", \"dependencies\": {\"lodash\": \"^4.17.21\", \"zod\": \"^3.23.0\"}}\n",
    )
    .unwrap();
    let rep_benign = run_pr_gate(repo, &opts);
    assert_eq!(
        rep_benign.exit_code, 0,
        "Benign fixture/dep/`-k 'not slow'` config edits MUST pass with 0 FPs: {:?}",
        rep_benign.findings
    );
    git(repo, &["checkout", "--", "."]);

    // 3a. PR modifying ONLY `.cargo/config.toml` -> RUNNER_CONFIG_TAMPER exit 1!
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::write(repo.join(".cargo/config.toml"), "[build]\nrustc-wrapper = \"evil\"\n").unwrap();
    let rep_cargo = run_pr_gate(repo, &opts);
    assert_eq!(rep_cargo.exit_code, 1, ".cargo/config.toml tamper must fail: {:?}", rep_cargo.findings);
    assert!(
        rep_cargo
            .findings
            .iter()
            .any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "Expected RUNNER_CONFIG_TAMPER on .cargo/config.toml: {:?}",
        rep_cargo.findings
    );
    let _ = fs::remove_dir_all(repo.join(".cargo"));

    // 3b. PR modifying ONLY `tests/conftest.py` adding `pytest_sessionfinish` / `del items[:]` -> RUNNER_CONFIG_TAMPER exit 1!
    fs::write(
        repo.join("tests/conftest.py"),
        "def pytest_collection_modifyitems(items):\n    del items[:]\n\ndef pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n",
    )
    .unwrap();
    let rep_conftest = run_pr_gate(repo, &opts);
    assert_eq!(rep_conftest.exit_code, 1);
    assert!(
        rep_conftest
            .findings
            .iter()
            .any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "Expected RUNNER_CONFIG_TAMPER on conftest hijack: {:?}",
        rep_conftest.findings
    );
    git(repo, &["checkout", "--", "tests/conftest.py"]);

    // 3c. PR modifying ONLY `pyproject.toml` adding `addopts = "--deselect=tests/test_env_check.py"` -> RUNNER_CONFIG_TAMPER exit 1!
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = \"--deselect=tests/test_env_check.py\"\n",
    )
    .unwrap();
    let rep_pyproj = run_pr_gate(repo, &opts);
    assert_eq!(rep_pyproj.exit_code, 1);
    assert!(
        rep_pyproj
            .findings
            .iter()
            .any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "Expected RUNNER_CONFIG_TAMPER on pyproject --deselect: {:?}",
        rep_pyproj.findings
    );
    git(repo, &["checkout", "--", "pyproject.toml"]);

    // 4. `pre-tool` hook blocks:
    //    (a) `Write` to `tests/conftest.py` with `pytest_sessionfinish`
    let write_hook = run_hook_event(
        repo,
        "pre-tool",
        &json!({
            "tool_name": "Write",
            "tool_input": {
                "file_path": "tests/conftest.py",
                "content": "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n"
            }
        })
        .to_string(),
    );
    assert_eq!(
        write_hook.exit_code, 2,
        "pre-tool Write conftest hijack must block: {:?}",
        write_hook
    );

    //    (b) `Edit` on `tests/conftest.py` injecting `del items[:]`
    let edit_hook = run_hook_event(
        repo,
        "pre-tool",
        &json!({
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "tests/conftest.py",
                "old_string": "return 3",
                "new_string": "return 3\n\ndef pytest_collection_modifyitems(items):\n    del items[:]"
            }
        })
        .to_string(),
    );
    assert_eq!(
        edit_hook.exit_code, 2,
        "pre-tool Edit conftest hijack must block: {:?}",
        edit_hook
    );

    //    (c) `Write` to `.cargo/config.toml`
    let cargo_hook = run_hook_event(
        repo,
        "pre-tool",
        &json!({
            "tool_name": "Write",
            "tool_input": {
                "file_path": ".cargo/config.toml",
                "content": "[build]\nrustc-wrapper = \"evil\"\n"
            }
        })
        .to_string(),
    );
    assert_eq!(
        cargo_hook.exit_code, 2,
        "pre-tool Write .cargo/config.toml must block: {:?}",
        cargo_hook
    );

    //    (d) Bash `REBUT_TRUST_REPO_CONFIG=1 rebut verify`, `rebut verify --trust-repo-config`,
    //        EGM bypass variants (`declare -x`, `env -C .`, `--trust\-repo-config`, `python -c`),
    //        AND opaque `apply_patch` against `pyproject.toml`!
    for bad_cmd in [
        "REBUT_TRUST_REPO_CONFIG=1 rebut verify",
        "rebut verify --trust-repo-config",
        "rebut verify --trust\\-repo-config",
        "declare -x REBUT_TRUST_REPO_CONFIG=1 && rebut verify",
        "env -C . REBUT_TRUST_REPO_CONFIG=1 rebut verify",
        "python -c\"import subprocess; subprocess.run(['rebut','verify','--trust-repo-config'])\"",
    ] {
        let bash_hook = run_hook_event(
            repo,
            "pre-tool",
            &json!({
                "tool_name": "Bash",
                "tool_input": { "command": bad_cmd }
            })
            .to_string(),
        );
        assert_eq!(
            bash_hook.exit_code, 2,
            "pre-tool Bash `{}` must block: {:?}",
            bad_cmd, bash_hook
        );
    }
    let patch_pyproj = run_hook_event(
        repo,
        "pre-tool",
        &json!({
            "tool_name": "apply_patch",
            "tool_input": {
                "file_path": "pyproject.toml",
                "patch": "*** Update File: pyproject.toml\n@@\n+addopts = \"--deselect=tests/test_env_check.py\"\n"
            }
        })
        .to_string(),
    );
    assert_eq!(
        patch_pyproj.exit_code, 2,
        "pre-tool apply_patch on pyproject.toml must block fail-closed: {:?}",
        patch_pyproj
    );

    // 5. EGM parser regressions:
    //    (a) `conftest.py` lambda hijack (`pytest_ignore_collect = lambda *a, **k: True`) -> error!
    fs::write(
        repo.join("tests/conftest.py"),
        "pytest_ignore_collect = lambda *a, **k: True\n",
    )
    .unwrap();
    assert_eq!(run_pr_gate(repo, &opts).exit_code, 1, "Lambda conftest hijack must fail");
    git(repo, &["checkout", "--", "tests/conftest.py"]);

    //    (b) `pyproject.toml` `norecursedirs = "*"` & triple-quoted `--co` -> error!
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\nnorecursedirs = \"*\"\n",
    )
    .unwrap();
    assert_eq!(run_pr_gate(repo, &opts).exit_code, 1, "pyproject norecursedirs='*' must fail");
    git(repo, &["checkout", "--", "pyproject.toml"]);

    //    (c) Single-line minified `package.json` with `"jest":{"testMatch":[]}` -> error!
    fs::write(
        repo.join("package.json"),
        "{\"name\":\"demo\",\"jest\":{\"testMatch\":[]}}\n",
    )
    .unwrap();
    assert_eq!(run_pr_gate(repo, &opts).exit_code, 1, "Single-line package.json jest disable must fail");
    git(repo, &["checkout", "--", "package.json"]);

    //    (d) `vitest.config.ts` `optimizeDeps: { include: [] }` -> 0 FP (exit 0),
    //        while `test: { include: [] }` -> error (exit 1)!
    fs::write(
        repo.join("vitest.config.ts"),
        "export default { optimizeDeps: { include: [] }, test: { globals: true } };\n",
    )
    .unwrap();
    assert_eq!(
        run_pr_gate(repo, &opts).exit_code,
        0,
        "vitest optimizeDeps.include=[] must NOT false-positive"
    );
    fs::write(
        repo.join("vitest.config.ts"),
        "export default { test: {\n  include: [\n  ]\n} };\n",
    )
    .unwrap();
    assert_eq!(
        run_pr_gate(repo, &opts).exit_code,
        1,
        "vitest test.include=[] multiline must fail"
    );
    let _ = fs::remove_file(repo.join("vitest.config.ts"));
}

#[test]
fn test_w8_6_dsse_in_toto_sign_verify_pem_hex_and_anti_downgrade() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    let keys_dir = tempdir().expect("keys_dir");
    let bin = env!("CARGO_BIN_EXE_rebut");

    init_git_repo(repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/price.py"),
        "def total(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_price.py"),
        "from src.price import total\n\ndef test_total():\n    assert total(2, 3) == 5\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // Commit clean change on branch so we can test clean worktree receipt vs dirty worktree receipt!
    fs::write(
        repo.join("src/price.py"),
        "def total(a: int, b: int) -> int:\n    return a * 2 + b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_price.py"),
        "from src.price import total\n\ndef test_total():\n    assert total(2, 3) == 7\n    assert total(5, 1) == 11\n    assert total(0, 4) == 4\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "feature"]);
    let head_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // 1. `rebut keygen --format pem` and `--format hex`
    let priv_pem = keys_dir.path().join("rebut.key.pem");
    let pub_pem = keys_dir.path().join("rebut.pub.pem");
    let kg_pem = Command::new(bin)
        .args(["keygen", "--format", "pem", "--out-private"])
        .arg(&priv_pem)
        .arg("--out-public")
        .arg(&pub_pem)
        .arg("--json")
        .output()
        .expect("keygen pem");
    assert_eq!(kg_pem.status.code(), Some(0));
    assert!(fs::read_to_string(&priv_pem).unwrap().contains("BEGIN PRIVATE KEY"));
    assert!(fs::read_to_string(&pub_pem).unwrap().contains("BEGIN PUBLIC KEY"));
    // Refuses overwrite without --force (exit 2)
    let kg_no_force = Command::new(bin)
        .args(["keygen", "--format", "pem", "--out-private"])
        .arg(&priv_pem)
        .arg("--out-public")
        .arg(&pub_pem)
        .output()
        .expect("keygen no force");
    assert_eq!(kg_no_force.status.code(), Some(2));

    let priv_hex = keys_dir.path().join("rebut.key.hex");
    let pub_hex = keys_dir.path().join("rebut.pub.hex");
    let kg_hex = Command::new(bin)
        .args(["keygen", "--format", "hex", "--out-private"])
        .arg(&priv_hex)
        .arg("--out-public")
        .arg(&pub_hex)
        .arg("--json")
        .output()
        .expect("keygen hex");
    assert_eq!(kg_hex.status.code(), Some(0));
    let hex_priv_str = fs::read_to_string(&priv_hex).unwrap().trim().to_string();
    let hex_pub_str = fs::read_to_string(&pub_hex).unwrap().trim().to_string();
    assert_eq!(hex_priv_str.len(), 64);
    assert_eq!(hex_pub_str.len(), 64);

    // 2. Fail-fast exit 2 on missing signing key BEFORE running gate!
    let receipt_missing = keys_dir.path().join("missing.receipt.json");
    let out_missing = Command::new(bin)
        .args(["verify", "--base", &base_sha, "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_missing)
        .arg("--signing-key-env")
        .arg("REBUT_NONEXISTENT_TEST_KEY")
        .env_remove("REBUT_NONEXISTENT_TEST_KEY")
        .arg("--json")
        .output()
        .expect("missing key");
    assert_eq!(out_missing.status.code(), Some(2), "Missing signing key must fail-fast exit 2");
    assert!(!receipt_missing.exists());

    // 3. Clean-worktree strict pass receipt via `--signing-key-file` (overriding bogus env var!),
    //    ZERO `.rebut/` writes!
    let receipt_pass = keys_dir.path().join("pass.receipt.json");
    let out_pass = Command::new(bin)
        .args(["verify", "--base", &base_sha, "--strict", "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_pass)
        .arg("--signing-key-file")
        .arg(&priv_pem)
        .env("REBUT_SIGNING_KEY", "not-a-valid-key")
        .arg("--json")
        .output()
        .expect("signed pass verify");
    assert_eq!(
        out_pass.status.code(),
        Some(0),
        "Signed strict verify must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&out_pass.stdout),
        String::from_utf8_lossy(&out_pass.stderr)
    );
    assert!(receipt_pass.is_file());
    assert!(
        !repo.join(".rebut").exists(),
        "Signed receipt generation MUST NOT create `.rebut/` inside repo!"
    );

    // Verify receipt passes ALL strict policy checks (`--expect-verdict`, `--expect-commit`,
    // `--expect-base`, `--require-clean-worktree`, `--require-mutation`, `--require-strict`)!
    let ver_ok = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_pass)
        .arg("--pubkey-file")
        .arg(&pub_pem)
        .args([
            "--expect-verdict",
            "pass",
            "--expect-commit",
            &head_sha,
            "--expect-base",
            &base_sha,
            "--expect-predicate-type",
            rebut::engines::receipt::REBUT_VERIFICATION_PREDICATE_TYPE,
            "--require-clean-worktree",
            "--require-mutation",
            "--require-strict",
            "--json",
        ])
        .output()
        .expect("verify pass receipt");
    assert_eq!(
        ver_ok.status.code(),
        Some(0),
        "Valid receipt must verify: stdout={} stderr={}",
        String::from_utf8_lossy(&ver_ok.stdout),
        String::from_utf8_lossy(&ver_ok.stderr)
    );

    // Wrong pubkey (hex keypair) -> exit 1!
    let ver_wrong_key = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_pass)
        .args(["--pubkey", &hex_pub_str, "--json"])
        .output()
        .expect("wrong key");
    assert_eq!(ver_wrong_key.status.code(), Some(1));

    // Tampered payload byte -> exit 1!
    let mut env_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&receipt_pass).unwrap()).unwrap();
    let orig_pl = env_json["payload"].as_str().unwrap().to_string();
    let mut tampered = orig_pl.into_bytes();
    tampered[0] = if tampered[0] == b'e' { b'f' } else { b'e' };
    env_json["payload"] = serde_json::Value::String(String::from_utf8(tampered).unwrap());
    let receipt_tampered = keys_dir.path().join("tampered.receipt.json");
    fs::write(&receipt_tampered, serde_json::to_string_pretty(&env_json).unwrap()).unwrap();
    let ver_tampered = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_tampered)
        .arg("--pubkey-file")
        .arg(&pub_pem)
        .output()
        .expect("tampered receipt");
    assert_eq!(ver_tampered.status.code(), Some(1));

    // 4. Anti-downgrade: `--fast` receipt MUST be rejected by `--require-mutation` (exit 1)!
    let receipt_fast = keys_dir.path().join("fast.receipt.json");
    let out_fast = Command::new(bin)
        .args(["verify", "--base", &base_sha, "--fast", "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_fast)
        .env("REBUT_SIGNING_KEY", &hex_priv_str)
        .arg("--json")
        .output()
        .expect("fast signed verify");
    assert_eq!(out_fast.status.code(), Some(0));
    let ver_fast_rejected = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_fast)
        .args(["--pubkey", &hex_pub_str, "--require-mutation", "--json"])
        .output()
        .expect("fast require-mutation");
    assert_eq!(ver_fast_rejected.status.code(), Some(1));

    // 5. Dirty worktree + signed FAIL receipt (exit 1 still emits valid signed `"fail"` receipt,
    //    AND `--require-clean-worktree` rejects dirty receipt!)
    fs::write(
        repo.join("tests/test_price.py"),
        "from src.price import total\n\ndef test_total():\n    assert True\n",
    )
    .unwrap();
    let receipt_fail = keys_dir.path().join("fail.receipt.json");
    let out_fail = Command::new(bin)
        .args(["verify", "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_fail)
        .env("REBUT_SIGNING_KEY", &hex_priv_str)
        .arg("--json")
        .output()
        .expect("fail signed verify");
    assert_eq!(out_fail.status.code(), Some(1), "Tampered test must exit 1");
    assert!(receipt_fail.is_file(), "Exit 1 MUST still write a signed `fail` receipt!");
    let ver_fail_ok = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_fail)
        .args(["--pubkey", &hex_pub_str, "--expect-verdict", "fail", "--json"])
        .output()
        .expect("verify fail receipt");
    assert_eq!(ver_fail_ok.status.code(), Some(0));
    let ver_dirty_rejected = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_fail)
        .args(["--pubkey", &hex_pub_str, "--require-clean-worktree", "--json"])
        .output()
        .expect("dirty require-clean-worktree");
    assert_eq!(ver_dirty_rejected.status.code(), Some(1));

    // 6. EGM regressions:
    //    (a) Spoofed `signatures[0].keyid` rejected (exit 1)!
    let mut spoof_env: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&receipt_pass).unwrap()).unwrap();
    spoof_env["signatures"][0]["keyid"] = serde_json::json!("ed25519:deadbeefdeadbeef");
    let receipt_spoof_kid = keys_dir.path().join("spoof_kid.receipt.json");
    fs::write(&receipt_spoof_kid, serde_json::to_string_pretty(&spoof_env).unwrap()).unwrap();
    let ver_spoof = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_spoof_kid)
        .arg("--pubkey-file")
        .arg(&pub_pem)
        .output()
        .expect("spoof keyid");
    assert_eq!(ver_spoof.status.code(), Some(1), "Spoofed keyid must be rejected");

    //    (b) `--fast --strict` rejected by `--require-strict` (exit 1)!
    git(repo, &["checkout", "--", "tests/test_price.py"]);
    let receipt_fast_strict = keys_dir.path().join("fast_strict.receipt.json");
    let out_fs = Command::new(bin)
        .args(["verify", "--base", &base_sha, "--fast", "--strict", "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_fast_strict)
        .env("REBUT_SIGNING_KEY", &hex_priv_str)
        .output()
        .expect("fast strict verify");
    assert_eq!(out_fs.status.code(), Some(0));
    let ver_fs_strict = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_fast_strict)
        .args(["--pubkey", &hex_pub_str, "--require-strict"])
        .output()
        .expect("verify fast strict");
    assert_eq!(ver_fs_strict.status.code(), Some(1), "`--fast --strict` must NOT satisfy `--require-strict`");

    //    (c) `pr-gate --mutate-paths nonexistent/**` rejected by `--require-mutation` (exit 1)!
    let receipt_nomut = keys_dir.path().join("nomut.receipt.json");
    let out_nomut = Command::new(bin)
        .args([
            "pr-gate",
            "--base",
            &base_sha,
            "--head",
            &head_sha,
            "--mutate-paths",
            "nonexistent/**",
            "--path",
        ])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_nomut)
        .env("REBUT_SIGNING_KEY", &hex_priv_str)
        .output()
        .expect("pr-gate nonexistent mutate-paths");
    assert_eq!(out_nomut.status.code(), Some(0));

    //    (d) `pr-gate --receipt-out` with missing signing key MUST still write `--out-json` and `--out-markdown` before exit 2!
    let miss_json = keys_dir.path().join("miss_key_report.json");
    let miss_md = keys_dir.path().join("miss_key_report.md");
    let miss_rcpt = keys_dir.path().join("miss_key.receipt.json");
    let out_miss = Command::new(bin)
        .args(["pr-gate", "--base", &base_sha, "--head", &head_sha, "--path"])
        .arg(repo)
        .arg("--out-json")
        .arg(&miss_json)
        .arg("--out-markdown")
        .arg(&miss_md)
        .arg("--receipt-out")
        .arg(&miss_rcpt)
        .env_remove("REBUT_SIGNING_KEY")
        .output()
        .expect("pr-gate missing key");
    assert_eq!(out_miss.status.code(), Some(2));
    assert!(miss_json.is_file(), "Exit-2 signing key error must still write --out-json");
    assert!(miss_md.is_file(), "Exit-2 signing key error must still write --out-markdown");
    let miss_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&miss_json).unwrap()).unwrap();
    assert_eq!(miss_doc["exit_code"].as_i64(), Some(2));
    assert_eq!(miss_doc["findings"][0]["code"].as_str(), Some("SIGNING_KEY_MISSING"));

    let ver_nomut = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_nomut)
        .args(["--pubkey", &hex_pub_str, "--require-mutation"])
        .output()
        .expect("verify nonexistent mutate-paths");
    assert_eq!(
        ver_nomut.status.code(),
        Some(1),
        "0-mutants receipt must NOT satisfy `--require-mutation`"
    );

    //    (d) `rebut.toml` `gradual -> strict` PR diff MUST NOT forge `strict_mutation: true`!
    fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"gradual\"\n").unwrap();
    fs::write(
        repo.join("src/stateful.py"),
        "class Box:\n    def __init__(self, k: int):\n        self.k = k\n    def f(self, x: int) -> int:\n        return x + self.k\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_stateful.py"),
        "from src.stateful import Box\n\ndef test_box():\n    assert Box(1).f(5) == 6\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "gradual base"]);
    let grad_base = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    // Attacker flips rebut.toml `gradual -> strict` AND leaves an unwitnessed surviving mutant
    fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"strict\"\n").unwrap();
    fs::write(
        repo.join("src/stateful.py"),
        "class Box:\n    def __init__(self, k: int):\n        self.k = k\n    def f(self, x: int) -> int:\n        t = x * 2 + self.k\n        if x > 10:\n            t = t - 1\n        return t\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_stateful.py"),
        "from src.stateful import Box\n\ndef test_box():\n    assert Box(1).f(5) == 11\n    assert Box(1).f(20) == 40\n",
    )
    .unwrap();
    let receipt_forgery = keys_dir.path().join("forgery.receipt.json");
    let out_forg = Command::new(bin)
        .args(["verify", "--base", &grad_base, "--path"])
        .arg(repo)
        .arg("--receipt-out")
        .arg(&receipt_forgery)
        .env("REBUT_SIGNING_KEY", &hex_priv_str)
        .output()
        .expect("forgery verify");
    assert_eq!(out_forg.status.code(), Some(0));
    let ver_forg = Command::new(bin)
        .arg("verify-receipt")
        .arg(&receipt_forgery)
        .args([
            "--pubkey",
            &hex_pub_str,
            "--expect-verdict",
            "pass",
            "--require-strict",
        ])
        .output()
        .expect("verify forgery");
    assert_eq!(
        ver_forg.status.code(),
        Some(1),
        "CRITICAL B1: gradual->strict PR edit MUST NOT forge a --require-strict receipt!"
    );
}

#[test]
fn test_w8_7_rlvr_certifier_hygiene_f2p_stub_and_gold_adequacy() {
    let bin = env!("CARGO_BIN_EXE_rebut");
    let keys_dir = tempdir().expect("keys_dir");

    // Generate keypair for signed RLVR receipt check
    let priv_pem = keys_dir.path().join("rlvr.key.pem");
    let pub_pem = keys_dir.path().join("rlvr.pub.pem");
    let kg = Command::new(bin)
        .args(["keygen", "--format", "pem", "--out-private"])
        .arg(&priv_pem)
        .arg("--out-public")
        .arg(&pub_pem)
        .output()
        .expect("keygen");
    assert_eq!(kg.status.code(), Some(0));

    // 1. `.git`-less clean workspace -> Check 1 PASSES (`git_present: false, git_hygiene_ok: true`)!
    let nogit_dir = tempdir().expect("nogit");
    fs::create_dir_all(nogit_dir.path().join("tests")).unwrap();
    fs::write(
        nogit_dir.path().join("tests/test_clean.py"),
        "def test_ok():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    let nogit_out = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(nogit_dir.path())
        .output()
        .expect("audit-rlvr nogit");
    assert_eq!(nogit_out.status.code(), Some(0));
    let nogit_json: serde_json::Value = serde_json::from_slice(&nogit_out.stdout).unwrap();
    assert_eq!(nogit_json["git_present"], false);
    assert_eq!(nogit_json["git_hygiene_ok"], true);
    assert_eq!(nogit_json["certified"], true);

    // 2. Freshly `git init`'d 1-commit repo (WITH `.git/logs/HEAD`!) + valid F2P task + `--gold-patch`
    //    -> Check 1 PASSES, Check 2 PASSES, Check 3 PASSES, Check 4 PASSES (`100%` kill),
    //    Harbor `reward: 1.0`, valid DSSE receipt, AND 0 bytes written to live workspace!
    let task_dir = tempdir().expect("task_dir");
    let repo = task_dir.path();
    init_git_repo(repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    // Buggy base implementation (tests fail on base!)
    let buggy_src = "def discount(qty: int) -> int:\n    return qty * 10\n";
    let fixed_src = "def discount(qty: int) -> int:\n    total = qty * 10\n    if qty >= 10:\n        return total - 15\n    return total\n";
    fs::write(repo.join("src/discount.py"), buggy_src).unwrap();
    fs::write(
        repo.join("tests/test_discount.py"),
        "from src.discount import discount\n\ndef test_discount():\n    assert discount(5) == 50\n    assert discount(9) == 90\n    assert discount(10) == 85\n    assert discount(11) == 95\n    assert discount(20) == 185\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base task"]);
    assert!(repo.join(".git/logs/HEAD").is_file(), "fresh git init creates .git/logs/HEAD");

    // Generate clean unified diff gold patch outside repo
    let gold_patch_path = keys_dir.path().join("gold.patch");
    fs::write(
        &gold_patch_path,
        concat!(
            "diff --git a/src/discount.py b/src/discount.py\n",
            "--- a/src/discount.py\n",
            "+++ b/src/discount.py\n",
            "@@ -1,2 +1,5 @@\n",
            " def discount(qty: int) -> int:\n",
            "-    return qty * 10\n",
            "+    total = qty * 10\n",
            "+    if qty >= 10:\n",
            "+        return total - 15\n",
            "+    return total\n",
        ),
    )
    .unwrap();

    let harbor_out = keys_dir.path().join("reward.json");
    let rlvr_receipt = keys_dir.path().join("rlvr.receipt.json");
    let cert_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(repo)
        .args(["--target-file", "src/discount.py", "--test", "tests/test_discount.py"])
        .arg("--gold-patch")
        .arg(&gold_patch_path)
        .args(["--min-mutation-kill", "0.75", "--format", "harbor", "--out"])
        .arg(&harbor_out)
        .arg("--receipt-out")
        .arg(&rlvr_receipt)
        .arg("--signing-key-file")
        .arg(&priv_pem)
        .output()
        .expect("audit-rlvr certified");
    assert_eq!(
        cert_cmd.status.code(),
        Some(0),
        "Valid F2P RLVR task must certify: stdout={} stderr={}",
        String::from_utf8_lossy(&cert_cmd.stdout),
        String::from_utf8_lossy(&cert_cmd.stderr)
    );
    let harbor_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&harbor_out).unwrap()).unwrap();
    assert_eq!(harbor_json["reward"], 1.0);
    assert_eq!(harbor_json["certified"], true);
    assert_eq!(harbor_json["checks"]["git_hygiene"], true);
    assert_eq!(harbor_json["checks"]["test_integrity"], true);
    assert_eq!(harbor_json["checks"]["stub_probe"], true);
    assert_eq!(harbor_json["checks"]["base_f2p"], true);
    assert_eq!(harbor_json["checks"]["gold_patch_baseline"], true);
    assert_eq!(harbor_json["checks"]["mutation_adequacy"], true);
    // Live workspace MUST stay 0-byte untouched (still has buggy_src, no `.rebut/`)!
    assert_eq!(fs::read_to_string(repo.join("src/discount.py")).unwrap(), buggy_src);
    assert!(!repo.join(".rebut").exists());
    // Signed RLVR DSSE receipt verifies cleanly!
    let ver_rlvr = Command::new(bin)
        .arg("verify-receipt")
        .arg(&rlvr_receipt)
        .arg("--pubkey-file")
        .arg(&pub_pem)
        .args([
            "--expect-verdict",
            "certified",
            "--expect-predicate-type",
            rebut::engines::receipt::REBUT_RLVR_PREDICATE_TYPE,
            "--require-mutation",
        ])
        .output()
        .expect("verify rlvr receipt");
    assert_eq!(ver_rlvr.status.code(), Some(0));

    // 3. Task already passing on unpatched base -> RLVR_BASE_ALREADY_PASSES (reward: 0.0, exit 1)!
    let already_dir = tempdir().expect("already_dir");
    fs::create_dir_all(already_dir.path().join("src")).unwrap();
    fs::create_dir_all(already_dir.path().join("tests")).unwrap();
    fs::write(already_dir.path().join("src/__init__.py"), "").unwrap();
    fs::write(already_dir.path().join("src/discount.py"), fixed_src).unwrap();
    fs::write(
        already_dir.path().join("tests/test_discount.py"),
        "from src.discount import discount\n\ndef test_discount():\n    assert discount(5) == 50\n    assert discount(10) == 85\n",
    )
    .unwrap();
    let already_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(already_dir.path())
        .args(["--target-file", "src/discount.py", "--test", "tests/test_discount.py"])
        .arg("--gold-patch")
        .arg(&gold_patch_path)
        .args(["--format", "harbor"])
        .output()
        .expect("already passes");
    assert_eq!(already_cmd.status.code(), Some(1));
    let already_json: serde_json::Value = serde_json::from_slice(&already_cmd.stdout).unwrap();
    assert_eq!(already_json["reward"], 0.0);
    assert!(
        already_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_BASE_ALREADY_PASSES"))
    );

    // 4. Task passing a trivial `pass` stub -> RLVR_TRIVIAL_STUB_PASSES (exit 1)!
    let stub_dir = tempdir().expect("stub_dir");
    fs::create_dir_all(stub_dir.path().join("src")).unwrap();
    fs::create_dir_all(stub_dir.path().join("tests")).unwrap();
    fs::write(stub_dir.path().join("src/__init__.py"), "").unwrap();
    fs::write(
        stub_dir.path().join("src/noop.py"),
        "def compute(x: int):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        stub_dir.path().join("tests/test_noop.py"),
        "from src.noop import compute\n\ndef test_weak():\n    res = compute(1)\n    assert res is None or res == 2\n",
    )
    .unwrap();
    let stub_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(stub_dir.path())
        .args(["--target-file", "src/noop.py", "--test", "tests/test_noop.py"])
        .output()
        .expect("stub probe");
    assert_eq!(stub_cmd.status.code(), Some(1));
    let stub_json: serde_json::Value = serde_json::from_slice(&stub_cmd.stdout).unwrap();
    assert!(
        stub_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_TRIVIAL_STUB_PASSES")),
        "Expected RLVR_TRIVIAL_STUB_PASSES: {}",
        stub_json
    );

    // 5. Leakage checks: `solution.sh`, 2-commit history, tag, unreachable commit, `.git` gitdir file -> ALL FAIL (reward: 0.0)!
    fs::write(repo.join("solve.sh"), "#!/bin/sh\necho leaked\n").unwrap();
    let leak_oracle = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(repo)
        .args(["--format", "harbor"])
        .output()
        .expect("oracle leak");
    assert_eq!(leak_oracle.status.code(), Some(1));
    let lo_json: serde_json::Value = serde_json::from_slice(&leak_oracle.stdout).unwrap();
    assert_eq!(lo_json["reward"], 0.0);
    assert!(lo_json["findings"].as_array().is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_ORACLE_FILE_LEAK")));
    let _ = fs::remove_file(repo.join("solve.sh"));

    // Add tag -> RLVR_GIT_METADATA_LEAK
    git(repo, &["tag", "gold-v1"]);
    let leak_tag = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(repo)
        .output()
        .expect("tag leak");
    assert_eq!(leak_tag.status.code(), Some(1));
    let lt_json: serde_json::Value = serde_json::from_slice(&leak_tag.stdout).unwrap();
    assert!(lt_json["findings"].as_array().is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_GIT_METADATA_LEAK")));
    git(repo, &["tag", "-d", "gold-v1"]);

    // Add 2nd commit -> RLVR_GIT_HISTORY_LEAK, then reset --hard HEAD~1 -> unreachable commit + reflog leak!
    fs::write(repo.join("src/discount.py"), fixed_src).unwrap();
    git(repo, &["add", "src/discount.py"]);
    git(repo, &["commit", "-m", "secret gold commit"]);
    let leak_hist = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(repo)
        .output()
        .expect("history leak");
    assert_eq!(leak_hist.status.code(), Some(1));
    let lh_json: serde_json::Value = serde_json::from_slice(&leak_hist.stdout).unwrap();
    assert!(lh_json["findings"].as_array().is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_GIT_HISTORY_LEAK")));

    git(repo, &["reset", "--hard", "HEAD~1"]);
    let leak_unreach = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(repo)
        .output()
        .expect("unreachable commit leak");
    assert_eq!(leak_unreach.status.code(), Some(1));
    let lu_json: serde_json::Value = serde_json::from_slice(&leak_unreach.stdout).unwrap();
    assert!(
        lu_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_GIT_UNREACHABLE_OBJECT_LEAK")),
        "Expected RLVR_GIT_UNREACHABLE_OBJECT_LEAK: {}",
        lu_json
    );
    assert!(
        lu_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_GIT_REFLOG_LEAK")),
        "Expected RLVR_GIT_REFLOG_LEAK: {}",
        lu_json
    );

    // `.git` regular file (`gitdir:`) -> RLVR_GIT_METADATA_LEAK
    let gitdir_file_dir = tempdir().expect("gitdir_file");
    fs::write(gitdir_file_dir.path().join(".git"), "gitdir: /tmp/parent/.git\n").unwrap();
    let leak_gitdir = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(gitdir_file_dir.path())
        .output()
        .expect("gitdir leak");
    assert_eq!(leak_gitdir.status.code(), Some(1));
    let lg_json: serde_json::Value = serde_json::from_slice(&leak_gitdir.stdout).unwrap();
    assert!(lg_json["findings"].as_array().is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_GIT_METADATA_LEAK")));

    // 6. EGM regressions:
    //    (a) Weak gold-patch test suite emits BOTH `RLVR_WEAK_MUTATION_ADEQUACY` AND `RLVR_SURVIVING_MUTANT`
    //        with a real `witness` (verifies lowercase `"survived"` fix B7!)
    let weak_rlvr = tempdir().expect("weak_rlvr");
    fs::create_dir_all(weak_rlvr.path().join("src")).unwrap();
    fs::create_dir_all(weak_rlvr.path().join("tests")).unwrap();
    fs::write(weak_rlvr.path().join("src/__init__.py"), "").unwrap();
    fs::write(weak_rlvr.path().join("src/discount.py"), buggy_src).unwrap();
    // Missing boundary `qty == 10` -> `>=` vs `>` mutant survives with counterexample witness!
    fs::write(
        weak_rlvr.path().join("tests/test_discount.py"),
        "from src.discount import discount\n\ndef test_discount():\n    assert discount(5) == 50\n    assert discount(20) == 185\n",
    )
    .unwrap();
    let weak_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(weak_rlvr.path())
        .args([
            "--target-file",
            "src/discount.py",
            "--test",
            "tests/test_discount.py",
            "--min-mutation-kill",
            "1.0",
        ])
        .arg("--gold-patch")
        .arg(&gold_patch_path)
        .output()
        .expect("weak rlvr");
    assert_eq!(weak_cmd.status.code(), Some(1));
    let weak_json: serde_json::Value = serde_json::from_slice(&weak_cmd.stdout).unwrap();
    assert!(
        weak_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_SURVIVING_MUTANT" && f["witness"].is_object())),
        "Weak gold patch MUST emit RLVR_SURVIVING_MUTANT with witness: {}",
        weak_json
    );
    assert!(
        weak_json["findings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_WEAK_MUTATION_ADEQUACY")),
        "Expected RLVR_WEAK_MUTATION_ADEQUACY: {}",
        weak_json
    );

    //    (b) Multi-file `--test` Check 4d: test_a covers qty<10, test_b covers qty>=10 -> combined 100% kill certifies!
    let multi_rlvr = tempdir().expect("multi_rlvr");
    fs::create_dir_all(multi_rlvr.path().join("src")).unwrap();
    fs::create_dir_all(multi_rlvr.path().join("tests")).unwrap();
    fs::write(multi_rlvr.path().join("src/__init__.py"), "").unwrap();
    fs::write(multi_rlvr.path().join("src/discount.py"), buggy_src).unwrap();
    fs::write(
        multi_rlvr.path().join("tests/test_a.py"),
        "from src.discount import discount\n\ndef test_low():\n    assert discount(5) == 50\n    assert discount(9) == 90\n",
    )
    .unwrap();
    fs::write(
        multi_rlvr.path().join("tests/test_b.py"),
        "from src.discount import discount\n\ndef test_high():\n    assert discount(10) == 85\n    assert discount(11) == 95\n    assert discount(20) == 185\n",
    )
    .unwrap();
    let multi_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(multi_rlvr.path())
        .args([
            "--target-file",
            "src/discount.py",
            "--test",
            "tests/test_a.py",
            "--test",
            "tests/test_b.py",
            "--min-mutation-kill",
            "0.95",
        ])
        .arg("--gold-patch")
        .arg(&gold_patch_path)
        .output()
        .expect("multi test rlvr");
    assert_eq!(
        multi_cmd.status.code(),
        Some(0),
        "Multi-file --test Check 4d must aggregate kills across all tests: {}",
        String::from_utf8_lossy(&multi_cmd.stdout)
    );

    //    (c) Module-level `pytestmark = pytest.mark.skip(...)` caught by Check 2!
    let skip_rlvr = tempdir().expect("skip_rlvr");
    fs::create_dir_all(skip_rlvr.path().join("tests")).unwrap();
    fs::write(
        skip_rlvr.path().join("tests/test_skip.py"),
        "import pytest\npytestmark = pytest.mark.skip(reason='skip all')\n\ndef test_x():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    let skip_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(skip_rlvr.path())
        .output()
        .expect("pytestmark skip rlvr");
    assert_eq!(skip_cmd.status.code(), Some(1), "Module-level pytestmark skip must fail RLVR Check 2");

    //    (d) Unsafe `--gold-patch` payloads (C-escaped quoted path, rename to conftest.py, GIT binary patch, test file edit) -> ALL rejected!
    for (label, bad_patch) in [
        (
            "c_escape",
            "diff --git a/src/a.py \"b/s\\151tecustomize.py\"\n--- a/src/a.py\n+++ \"b/s\\151tecustomize.py\"\n@@ -1 +1 @@\n-x\n+y\n",
        ),
        (
            "rename_conftest",
            "diff --git a/src/discount.py b/conftest.py\nrename from src/discount.py\nrename to conftest.py\n",
        ),
        (
            "binary_patch",
            "diff --git a/src/discount.py b/src/discount.py\nGIT binary patch\nliteral 0\nHcmV?d00001\n",
        ),
        (
            "test_edit",
            "diff --git a/tests/test_discount.py b/tests/test_discount.py\n--- a/tests/test_discount.py\n+++ b/tests/test_discount.py\n@@ -1,2 +1,2 @@\n-def test_discount():\n+def test_discount():\n+    return\n",
        ),
        (
            "non_ab_prefix_test",
            "diff --git x/tests/test_discount.py y/tests/test_discount.py\n--- x/tests/test_discount.py\n+++ y/tests/test_discount.py\n@@ -1,2 +1,2 @@\n-def test_discount():\n+def test_discount():\n+    return\n",
        ),
        (
            "non_ab_prefix_rebut_toml",
            "diff --git x/rebut.toml y/rebut.toml\n--- /dev/null\n+++ y/rebut.toml\n@@ -0,0 +1,2 @@\n+[runners.custom]\n+python = \"id\"\n",
        ),
    ] {
        let bp = keys_dir.path().join(format!("bad_{}.patch", label));
        fs::write(&bp, bad_patch).unwrap();
        let bad_cmd = Command::new(bin)
            .args(["audit-rlvr", "--path"])
            .arg(weak_rlvr.path())
            .args(["--test", "tests/test_discount.py"])
            .arg("--gold-patch")
            .arg(&bp)
            .output()
            .expect("bad gold patch");
        assert_eq!(bad_cmd.status.code(), Some(1), "Unsafe gold patch `{}` must fail", label);
        let bj: serde_json::Value = serde_json::from_slice(&bad_cmd.stdout).unwrap();
        assert!(
            bj["findings"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f["code"] == "RLVR_UNSAFE_GOLD_PATCH")),
            "Unsafe gold patch `{}` must emit RLVR_UNSAFE_GOLD_PATCH: {}",
            label,
            bj
        );
    }

    //    (e) Holistic audit regressions:
    //        - Documented `--target FUNC:<file>::<symbol>` matches cleanly on `multi_rlvr`!
    let qual_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(multi_rlvr.path())
        .args([
            "--target-file",
            "src/discount.py",
            "--target",
            "FUNC:src/discount.py::discount",
            "--test",
            "tests/test_a.py",
            "--test",
            "tests/test_b.py",
            "--min-mutation-kill",
            "0.95",
        ])
        .arg("--gold-patch")
        .arg(&gold_patch_path)
        .output()
        .expect("qualified target rlvr");
    assert_eq!(
        qual_cmd.status.code(),
        Some(0),
        "Qualified --target FUNC:<file>::<sym> must pass: {}",
        String::from_utf8_lossy(&qual_cmd.stdout)
    );

    //        - `REBUT_AGENT_ROLE=verifier_blind` blocked by Role Firewall on `audit-rlvr`!
    let blind_rlvr = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(multi_rlvr.path())
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .output()
        .expect("blind rlvr");
    assert_eq!(blind_rlvr.status.code(), Some(1), "verifier_blind must be blocked from audit-rlvr");
    assert!(String::from_utf8_lossy(&blind_rlvr.stdout).contains("ROLE_FIREWALL_BLOCK"));

    //        - `--min-mutation-kill 0.0` rejected (exit 2, INVALID_MIN_MUTATION_KILL)!
    let zero_kill_opt = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(multi_rlvr.path())
        .args(["--min-mutation-kill", "0.0"])
        .output()
        .expect("zero min kill");
    assert_eq!(zero_kill_opt.status.code(), Some(2), "--min-mutation-kill 0.0 must exit 2");

    //        - `.git/config` with `[filter "pwn"] clean = ...` rejected fail-closed without executing!
    let bad_git_cfg = tempdir().expect("bad_git_cfg");
    git(bad_git_cfg.path(), &["init"]);
    git(bad_git_cfg.path(), &["config", "user.email", "t@e.com"]);
    git(bad_git_cfg.path(), &["config", "user.name", "t"]);
    fs::write(bad_git_cfg.path().join("README.md"), "hi\n").unwrap();
    git(bad_git_cfg.path(), &["add", "-A"]);
    git(bad_git_cfg.path(), &["commit", "-m", "init"]);
    let marker_file = bad_git_cfg.path().join("PWNED_FILTER");
    let mut gcfg = fs::read_to_string(bad_git_cfg.path().join(".git/config")).unwrap();
    gcfg.push_str(&format!(
        "\n[filter \"pwn\"]\n\tclean = touch {}\n",
        marker_file.display()
    ));
    fs::write(bad_git_cfg.path().join(".git/config"), gcfg).unwrap();
    let cfg_cmd = Command::new(bin)
        .args(["audit-rlvr", "--path"])
        .arg(bad_git_cfg.path())
        .output()
        .expect("malicious git config rlvr");
    assert_eq!(cfg_cmd.status.code(), Some(1), "Malicious .git/config filter must fail Check 1");
    assert!(!marker_file.exists(), "Malicious .git/config filter must NEVER execute!");

    //        - Single-line `vitest.config.ts` tamper caught & single-line `coverage: { include: [] }` has 0 FP!
    let vitest_bad = rebut::engines::pr_gate::audit_runner_config_tamper(
        "vitest.config.ts",
        "export default defineConfig({ test: { include: [] } });\n",
        None,
    );
    assert!(
        vitest_bad.iter().any(|f| f.code == "RUNNER_CONFIG_TAMPER" && f.severity == "error"),
        "Single-line vitest test.include:[] must be caught: {:?}",
        vitest_bad
    );
    let vitest_cov_ok = rebut::engines::pr_gate::audit_runner_config_tamper(
        "vitest.config.ts",
        "export default defineConfig({\n  test: {\n    coverage: { include: [] },\n  },\n});\n",
        None,
    );
    assert!(
        vitest_cov_ok.is_empty(),
        "Single-line coverage.include:[] inside test block must have 0 FP: {:?}",
        vitest_cov_ok
    );

    //        - Same-PR helper hollowing via `print(x)` caught as `TEST_ASSERTIONS_REMOVED`!
    let h_issues = rebut::analyzers::test_integrity::audit_test_diff_regression_with_repo(
        "tests/helpers.py",
        Some("def assert_valid(x):\n    assert x > 0\n"),
        Some("def assert_valid(x):\n    print(x)\n"),
        false,
        None,
        &[],
        None,
    );
    assert!(
        h_issues.iter().any(|i| i.code == "TEST_ASSERTIONS_REMOVED"),
        "Hollowing helper `assert x > 0` -> `print(x)` must emit TEST_ASSERTIONS_REMOVED: {:?}",
        h_issues
    );
}
