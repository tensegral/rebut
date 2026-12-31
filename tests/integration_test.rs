use rebut::analyzers::ast_index::{
    build_repo_graph_parallel, is_noisy_dir, is_safe_git_ref, parse_source_content,
    read_bounded_source_file, sanitize_repo_relative_path,
};
use rebut::analyzers::code_guard::env_audit::{audit_changed_files_env_keys, is_secret_env_file};
use rebut::foundation::config::{RebutConfig, SessionState};
use rebut::engines::blind::extract_blind_context;
use rebut::engines::hooks::{install_ci_workflow, install_hooks, run_hook_event};
use rebut::interface::mcp::{dispatch_mcp_tool, serve_mcp_streams};
use rebut::analyzers::mutation::{
    FileRestoreGuard, MicroMutationGate, sanitize_pytest_extra_args,
};
use rebut::analyzers::test_graph::load_test_graph_store;
use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::panic;
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
fn test_noisy_dir_hardware_filter() {
    assert!(is_noisy_dir(".git", ".git"));
    assert!(is_noisy_dir("node_modules", "frontend/node_modules"));
    assert!(is_noisy_dir("target", "rust/target"));
    assert!(is_noisy_dir(".venv", ".venv"));
    assert!(is_noisy_dir("venv_test", "venv_test"));
    assert!(is_noisy_dir("temp_dirty_data", "temp_dirty_data"));
    assert!(is_noisy_dir("mypkg.egg-info", "mypkg.egg-info"));
    assert!(!is_noisy_dir("src", "src"));
    assert!(!is_noisy_dir("payment", "src/payment"));
}

#[test]
fn test_polyglot_ast_parser_and_blind_context() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let src_dir = repo_root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let py_file = src_dir.join("billing.py");
    let source = r#"def compute_tax(amount: int) -> int:
    if amount <= 0:
        return 0
    return amount // 10

def settle_invoice(subtotal: int, fee: int) -> int:
    if subtotal < 0 or fee < 0:
        raise ValueError("Invalid negative input")
    tax = compute_tax(subtotal)
    return subtotal + tax + fee
"#;
    fs::write(&py_file, source).unwrap();

    let parsed = parse_source_content(source, "src/billing.py", "python");
    assert_eq!(parsed.functions.len(), 2);
    assert!(parsed
        .functions
        .iter()
        .any(|f| f.name == "settle_invoice" && f.calls.contains(&"compute_tax".to_string())));

    let blind = extract_blind_context(
        repo_root,
        Some("FUNC:settle_invoice"),
        Some("src/billing.py"),
        None,
    );
    assert_eq!(blind.status, "success");
    assert!(blind.blind_mode);
    assert!(blind.target_id.contains("settle_invoice"));
    assert!(blind.source_code.is_empty());
}

#[test]
fn test_multiline_python_and_polyglot_brace_languages() {
    // 1. Multiline Python class method + async def
    let py_multiline = r#"class OrderProcessor:
    async def process_order(
        self,
        order_id: str,
        amount: float = 0.0,
        is_vip: bool = True,
    ) -> bool:
        """Process a customer order."""
        if amount <= 0:
            raise ValueError("Amount must be positive")
        self.total_processed += amount
        return True
"#;
    let parsed_py = parse_source_content(py_multiline, "orders.py", "python");
    assert_eq!(parsed_py.classes, vec!["OrderProcessor".to_string()]);
    assert_eq!(parsed_py.functions.len(), 1);
    let fn_span = &parsed_py.functions[0];
    assert_eq!(fn_span.function_id, "FUNC:OrderProcessor.process_order");
    assert_eq!(fn_span.docstring, "Process a customer order.");
    assert!(fn_span.signature.contains("order_id: str"));
    assert!(fn_span.signature.contains("is_vip: bool = True"));

    // Ensure MicroMutationGate skips the multiline signature (`is_vip: bool = True`)
    // and only mutates the body (`amount <= 0`, `self.total_processed += amount`, `return True`)
    let mutants =
        MicroMutationGate::collect_mutants_for_target(py_multiline, fn_span.start, fn_span.end, 10);
    assert!(!mutants.is_empty());
    assert!(
        !mutants.iter().any(|m| m.line <= 7),
        "Mutator must never mutate lines inside a multiline function signature"
    );
    assert!(mutants.iter().any(|m| m.persona == "Red1_BoundaryHunter"));
    assert!(mutants
        .iter()
        .any(|m| m.persona == "Red2_SideEffectNullifier" && m.mutation.contains("AugAdd")));

    // 2. Rust source
    let rs_src = r#"use std::collections::HashMap;
pub async fn verify_signature(payload: &str, key: &str) -> bool {
    if payload.is_empty() {
        return false;
    }
    compute_digest(payload, key)
}
"#;
    let parsed_rs = parse_source_content(rs_src, "src/auth.rs", "rust");
    assert_eq!(parsed_rs.functions.len(), 1);
    assert_eq!(parsed_rs.functions[0].function_id, "FUNC:verify_signature");
    assert!(parsed_rs.functions[0]
        .calls
        .contains(&"compute_digest".to_string()));

    // 3. Go source with pointer receiver method
    let go_src = r#"package billing
func (s *LedgerService) ReconcileAccount(balance int, delta int) int {
    return applyDelta(balance, delta)
}
"#;
    let parsed_go = parse_source_content(go_src, "ledger.go", "go");
    assert_eq!(parsed_go.functions.len(), 1);
    assert_eq!(
        parsed_go.functions[0].function_id,
        "FUNC:LedgerService.ReconcileAccount"
    );
    assert!(parsed_go.functions[0]
        .calls
        .contains(&"applyDelta".to_string()));

    // 4. TypeScript source
    let ts_src = r#"import { hash } from './crypto';
export async function issueToken<T>(userId: string): Promise<string> {
    return hash(userId);
}
"#;
    let parsed_ts = parse_source_content(ts_src, "auth.ts", "typescript");
    assert_eq!(parsed_ts.functions.len(), 1);
    assert_eq!(parsed_ts.functions[0].function_id, "FUNC:issueToken");
    assert!(parsed_ts.functions[0].calls.contains(&"hash".to_string()));

    // 5. Unsupported Tier-2 Java returns 0 functions in Core-4 kernel
    let java_src = "public class TaxCalculator {\n    public static int calculateVat(int n) { return n; }\n}\n";
    let parsed_java = parse_source_content(java_src, "TaxCalculator.java", "java");
    assert!(parsed_java.functions.is_empty());
}

#[test]
fn test_dirty_repo_noise_immunity() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();

    let clean_dir = repo_root.join("core");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(
        clean_dir.join("engine.py"),
        "def run_engine(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();

    // Inject noisy directories
    let noisy_venv = repo_root.join(".venv").join("lib");
    let noisy_nm = repo_root.join("node_modules").join("pkg");
    let noisy_tmp = repo_root.join("temp_dirty");
    fs::create_dir_all(&noisy_venv).unwrap();
    fs::create_dir_all(&noisy_nm).unwrap();
    fs::create_dir_all(&noisy_tmp).unwrap();

    fs::write(noisy_venv.join("junk.py"), "def junk(:\n    return 0\n").unwrap();
    fs::write(noisy_nm.join("index.js"), "function junkJs() { return 0; }\n").unwrap();
    fs::write(noisy_tmp.join("dirty.py"), "def dirty():\n    return 0\n").unwrap();

    let graph = build_repo_graph_parallel(repo_root);
    assert!(graph.nodes.contains_key("FUNC:run_engine"));
    assert!(!graph.nodes.keys().any(|k| k.contains("junk")));
    assert!(!graph.nodes.keys().any(|k| k.contains("dirty")));
}

#[test]
fn test_mutation_gate_all_3_red_personas_and_panic_restore_guard() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let file_path = repo_root.join("vault.py");
    let original_code = r#"def withdraw(balance: int, amount: int, token=None) -> int:
    if token is None:
        raise ValueError("missing token")
    if amount <= 0 or amount > balance:
        return balance
    approved = True
    balance -= amount
    return balance if approved else 0
"#;
    fs::write(&file_path, original_code).unwrap();

    let mutants = MicroMutationGate::collect_mutants_for_target(original_code, 1, 9, 10);
    assert!(mutants.len() >= 3);
    assert!(mutants.iter().any(|m| m.persona == "Red3_ChaosPoisoner"));
    assert!(mutants.iter().any(|m| m.persona == "Red1_BoundaryHunter"));
    assert!(mutants
        .iter()
        .any(|m| m.persona == "Red2_SideEffectNullifier"));

    // Verify FileRestoreGuard restores modified file even if a panic occurs mid-flight!
    let path_clone = file_path.clone();
    let orig_clone = original_code.to_string();
    let res = panic::catch_unwind(move || {
        let _guard = FileRestoreGuard::new(path_clone.clone(), orig_clone);
        fs::write(&path_clone, "PANIC CORRUPTED FILE").unwrap();
        panic!("Simulated mid-mutation crash");
    });
    assert!(res.is_err());
    assert_eq!(
        fs::read_to_string(&file_path).unwrap(),
        original_code,
        "FileRestoreGuard MUST restore original source even on thread panic"
    );
}

#[test]
fn test_verify_proof_grades_failed_none_silver_and_titanium() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/Transfer.py"),
        r#"def execute_transfer(balance: int, amount: int) -> int:
    if balance is None or amount is None:
        raise ValueError("Missing args")
    if amount <= 0:
        raise ValueError("Amount must be positive")
    if amount > balance:
        return -1
    return balance - amount
"#,
    )
    .unwrap();

    let test_file = repo_root.join("tests/test_transfer.py");

    fs::write(&test_file, "def test_broken():\n    assert 1 == 2\n").unwrap();
    let res_failed = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_failed.proof_grade, "FAILED");
    assert_eq!(res_failed.proof_status, "fail");

    fs::write(&test_file, "def test_unrelated():\n    assert 1 + 1 == 2\n").unwrap();
    let res_none = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_none.proof_grade, "NONE");
    assert_eq!(res_none.proof_status, "fail");

    fs::write(
        &test_file,
        r#"from src.Transfer import execute_transfer
def test_weak_smoke():
    res = execute_transfer(100, 20)
    assert res is not None
"#,
    )
    .unwrap();
    let res_silver = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_silver.proof_grade, "SILVER");
    assert!(res_silver.mutation_proof.as_ref().unwrap().mutants_survived > 0);
}

#[test]
fn test_cli_skill_wrappers_end_to_end() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::write(
        repo_root.join("src/calc.py"),
        "def add_positive(a: int, b: int) -> int:\n    if a < 0 or b < 0:\n        raise ValueError('neg')\n    return a + b\n",
    )
    .unwrap();

    let out = Command::new("python")
        .args([
            "skills/rebut/scripts/check_code.py",
            "--files",
            "src/calc.py",
            "--path",
            &repo_root.to_string_lossy(),
        ])
        .output()
        .expect("Failed to run check_code.py wrapper");

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let json_val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("Wrapper must emit valid JSON");
    assert_eq!(json_val["status"], "success");
    assert_eq!(json_val["passed"], true);
}

#[test]
fn test_security_path_traversal_and_escape_blocked() {
    let dir = tempdir().unwrap();
    let outer_dir = dir.path();
    let repo_root = outer_dir.join("repo");
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let secret_file = outer_dir.join("secret_outside.py");
    let secret_content = "def secret_fn(x: int) -> int:\n    if x >= 0:\n        return x\n    return 0\n";
    fs::write(&secret_file, secret_content).unwrap();

    assert!(sanitize_repo_relative_path(&repo_root, "../secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "..\\secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "src/../../secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "/etc/passwd").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "C:\\Windows\\System32\\cmd.exe").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "src/file.py\0.txt").is_none());

    let ctx = extract_blind_context(
        &repo_root,
        Some("FUNC:secret_fn"),
        Some("../secret_outside.py"),
        None,
    );
    assert_eq!(ctx.status, "error");
    assert!(ctx.source_code.is_empty());

    let mut_res = MicroMutationGate::evaluate_mutations(
        &repo_root,
        "FUNC:secret_fn",
        "../secret_outside.py",
        "tests/test_secret.py",
        5,
        None,
    );
    assert_eq!(mut_res.status, "error");
    assert_eq!(mut_res.mutation_gate_status, "rejected");
    assert_eq!(fs::read_to_string(&secret_file).unwrap(), secret_content);
}

#[test]
fn test_security_git_and_pytest_argument_injection_blocked() {
    // Git ref flag injection checks
    assert!(is_safe_git_ref("main"));
    assert!(is_safe_git_ref("HEAD~1"));
    assert!(is_safe_git_ref("feature/auth-v2"));
    assert!(!is_safe_git_ref("--output=/tmp/pwned"));
    assert!(!is_safe_git_ref("--ext-diff=sh"));
    assert!(!is_safe_git_ref("-o"));
    assert!(!is_safe_git_ref("main..HEAD"));
    assert!(!is_safe_git_ref(""));

    // Pytest extra_args sanitization checks
    let sanitized = sanitize_pytest_extra_args(Some(
        "-v -k test_valid -o cache_dir=/tmp -c evil.ini -p evil_plugin --rootdir=/ --maxfail=1",
    ));
    assert_eq!(
        sanitized,
        vec![
            "-v".to_string(),
            "-k".to_string(),
            "test_valid".to_string(),
            "--maxfail=1".to_string()
        ]
    );

    // verify_proof rejects test_target starting with `-` or containing `..`
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let proof_flag = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:foo",
        "--version",
        None,
        false,
        1,
        None,
    );
    assert_eq!(proof_flag.proof_grade, "FAILED");
    assert!(proof_flag.message.contains("Security boundary violation"));
}

#[test]
fn test_dos_oversized_file_and_comment_string_mutation_immunity() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // 1. Oversized file (> 1 MB) must be skipped by read_bounded_source_file
    let giant_file = repo_root.join("src/giant_bundle.py");
    let giant_content = format!("def giant_fn():\n    x = '{}'\n", "a".repeat(1_200_000));
    fs::write(&giant_file, giant_content).unwrap();
    assert!(read_bounded_source_file(&giant_file).is_none());

    // 2. Operators inside string literals or inline comments must NOT be mutated
    let tricky_code = r#"def check_status(code: int) -> str:
    msg = "status >= 0 and code == 1 is True"  # comment with x >= 0 and y <= 1
    if code == 200:
        return msg
    return "ERR"
"#;
    let mutants = MicroMutationGate::collect_mutants_for_target(tricky_code, 1, 6, 10);
    assert!(
        !mutants.is_empty() && mutants.iter().all(|m| m.line == 3),
        "Only the real `if code == 200:` line should be mutated, never string literals or comments: {:?}",
        mutants
    );

    // 3. Test file that only mentions target inside a comment or in `def test_<target>` must get grade NONE
    fs::write(repo_root.join("src/status.py"), tricky_code).unwrap();
    fs::write(
        repo_root.join("tests/test_status.py"),
        r#"# TODO: call check_status(200) later
def test_check_status():
    msg = "check_status fake string"
    assert True
"#,
    )
    .unwrap();

    let fake_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:check_status",
        "tests/test_status.py",
        Some("src/status.py"),
        true,
        5,
        None,
    );
    assert_eq!(
        fake_proof.proof_grade, "NONE",
        "Comments, string literals, and `def test_<target>` headers must not count as invoking the target"
    );
}

#[test]
fn test_multiline_docstring_trailing_comment_sig_and_ident_boundary() {
    let py_code = r#"class BillingEngine:
    def evaluate_credit(self, score: int) -> bool:  # entry signature comment
        """
        Multi-line docstring mentioning score >= 700 and True or False.
        Unindented line inside docstring:
score <= 0
        """
        isTrueCandidate = assertTrueHelper(score)
        if score >= 700:
            return isTrueCandidate
        return False

    def secondary_method(self, x: int) -> int:
        return x + 1
"#;

    let parsed = parse_source_content(py_code, "src/billing.py", "python");
    assert_eq!(parsed.functions.len(), 2);
    assert_eq!(
        parsed.functions[0].function_id,
        "FUNC:BillingEngine.evaluate_credit"
    );
    assert!(parsed.functions[0]
        .docstring
        .contains("Multi-line docstring mentioning score >= 700"));
    // Unindented line inside multiline triple-quoted docstring must not break class context!
    assert_eq!(
        parsed.functions[1].function_id,
        "FUNC:BillingEngine.secondary_method"
    );

    let mutants = MicroMutationGate::collect_mutants_for_target(
        py_code,
        parsed.functions[0].start,
        parsed.functions[0].end,
        10,
    );
    assert!(
        !mutants.is_empty(),
        "Trailing comment after `def ...:` must not prevent body mutant collection"
    );
    assert!(
        !mutants.iter().any(|m| m.line <= 7),
        "Multi-line docstring lines must never be mutated"
    );
    assert!(
        !mutants.iter().any(|m| m.line == 8),
        "`True` inside identifier `isTrueCandidate` or `assertTrueHelper` must never be mutated"
    );
    assert!(mutants.iter().any(|m| m.line == 9 && m.mutation.contains("GtE -> Gt")));
    assert!(mutants.iter().any(|m| m.line == 11 && m.mutation.contains("False -> True")));
}

#[test]
fn test_symbol_suffix_collision_and_intra_file_callers() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let code = r#"def pre_calculate_tax(amount: int) -> int:
    return amount + 100

def calculate_tax(amount: int) -> int:
    if amount <= 0:
        return 0
    return amount // 10

def settle_order(total: int) -> int:
    return total + calculate_tax(total)
"#;
    fs::write(repo_root.join("src/tax.py"), code).unwrap();

    let ctx = extract_blind_context(
        repo_root,
        Some("FUNC:calculate_tax"),
        Some("src/tax.py"),
        None,
    );
    assert_eq!(ctx.status, "success");
    assert_eq!(ctx.signature, "def calculate_tax(amount: int) -> int");
    assert!(
        ctx.callers.contains(&"FUNC:settle_order".to_string()),
        "Intra-file caller FUNC:settle_order must be populated in callers: {:?}",
        ctx.callers
    );
}

#[test]
fn test_brace_parser_unmatched_braces_in_strings_and_comments() {
    let rs_code = r#"pub fn parse_payload(input: &str) -> bool {
    let closing_brace_in_str = "}"; // trailing comment with } and fake_comment_call()
    /* block comment with } and fake_block_call() */
    if input.is_empty() {
        return false;
    }
    real_validator(input)
}
"#;
    let parsed = parse_source_content(rs_code, "src/parser.rs", "rust");
    assert_eq!(parsed.functions.len(), 1);
    let fn_span = &parsed.functions[0];
    assert_eq!(fn_span.start, 1);
    assert_eq!(
        fn_span.end, 8,
        "Braces inside string literals or comments must not truncate function end line"
    );
    assert_eq!(
        fn_span.calls,
        vec!["is_empty".to_string(), "real_validator".to_string()]
    );
    assert!(!fn_span.calls.contains(&"fake_comment_call".to_string()));
    assert!(!fn_span.calls.contains(&"fake_block_call".to_string()));
}

#[test]
fn test_multiline_import_and_docstring_spoofing_blocked() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let src_code = r#"def verify_token(token: str) -> bool:
    """Do not pass empty token."""
    return len(token) == 32
"#;

    fs::write(repo_root.join("src/token.py"), src_code).unwrap();

    // Test file imports verify_token in a multi-line import and mentions it in a multi-line docstring,
    // but never actually calls verify_token in executable code!
    let spoof_test = r#"from src.token import (
    verify_token,
)

def test_spoofed():
    """
    This docstring pretends to call verify_token("abcd")
    """
    assert 1 == 1
"#;
    fs::write(repo_root.join("tests/test_token.py"), spoof_test).unwrap();

    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:verify_token",
        "tests/test_token.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(proof.proof_status, "fail");
    assert_eq!(
        proof.proof_grade, "NONE",
        "Multi-line imports and multi-line docstrings must not spoof target invocation"
    );
}

#[test]
fn test_multiline_block_comments_and_fn_in_strings_immunity() {
    let rs_code = r#"pub struct PaymentGateway;

pub fn authorize_charge(amount: i32) -> bool {
    /* Multi-line block comment start:
     * Unmatched closing brace } inside multi-line comment!
     * fn fake_commented_fn(x: i32) {
     * fake_multiline_comment_call(amount);
     * if amount >= 0 { return True; }
     */
    let literal = "fn fake_string_fn(a: i32) { fake_str_call(a); }";
    if amount <= 0 {
        return false;
    }
    execute_gateway_charge(amount)
}
"#;
    let parsed = parse_source_content(rs_code, "src/gateway.rs", "rust");
    assert_eq!(parsed.classes, vec!["PaymentGateway".to_string()]);
    assert_eq!(
        parsed.functions.len(),
        1,
        "Functions inside multi-line block comments or string literals must never be parsed"
    );
    let fn_span = &parsed.functions[0];
    assert_eq!(fn_span.name, "authorize_charge");
    assert_eq!(fn_span.start, 3);
    assert_eq!(
        fn_span.end, 15,
        "Unmatched `}}` inside multi-line `/* ... */` comment must not truncate function end line"
    );
    assert_eq!(fn_span.calls, vec!["execute_gateway_charge".to_string()]);

    let mutants =
        MicroMutationGate::collect_mutants_for_target(rs_code, fn_span.start, fn_span.end, 10);
    assert!(
        mutants.len() >= 2 && mutants.iter().all(|m| m.line == 11 || m.line == 12),
        "Operators inside multi-line `/* ... */` comments must never be mutated (only executable lines 11 and 12): {:?}",
        mutants
    );
}

#[test]
fn test_csharp_region_directive_and_multiline_c_signature_support() {
    let cs_code = r#"namespace Demo {
    public class Hub {
        #region Message Types / Interfaces
        public bool Check(int x) {
            return x >= 10;
        }
        #endregion
    }
}
"#;
    let cs_muts = MicroMutationGate::collect_mutants_for_target(cs_code, 1, 9, 10);
    assert_eq!(
        cs_muts.len(),
        1,
        "C# `#region Message Types / Interfaces` directive must never be mutated"
    );
    assert_eq!(cs_muts[0].line, 5);

    let c_code = r#"unsigned char *
b64_decode (const char *src, size_t len) {
    if (len == 0) {
        return 0;
    }
    return 0;
}
"#;
    let parsed_c = parse_source_content(c_code, "decode.c", "c");
    assert!(parsed_c.functions.is_empty(), "Unsupported Tier-2 .c must return 0 functions");
}

#[test]
fn test_python_dedented_triple_quote_hash_default_arg_and_oneliner() {
    let py_code = r##"def parse_tag(tag: str, sep: str = "#", close: str = ")") -> str:
    r"""Raw docstring mentioning "tag >= 0" and fake_doc_call()."""
    def inner_identity(v: str) -> str: return v
    banner = """Triple-quoted single-line with "tag <= 0" and fake_banner_call()"""
    if len(tag) >= 3:
        return inner_identity(tag)
    return banner

QUERY_SQL = """
SELECT * FROM tags WHERE id >= 100 AND active = True
"""

def clamp_positive(x: int) -> int: return max_val(x)

def after_oneliner(y: int) -> int:
    if y > 0:
        return y
    return 0
"##;
    let parsed = parse_source_content(py_code, "src/tags.py", "python");
    assert_eq!(parsed.functions.len(), 4);

    let parse_tag_fn = &parsed.functions[0];
    assert_eq!(parse_tag_fn.name, "parse_tag");
    assert_eq!(
        parse_tag_fn.signature,
        "def parse_tag(tag: str, sep: str = \"#\", close: str = \")\") -> str"
    );
    assert!(parse_tag_fn.docstring.contains("Raw docstring mentioning"));
    assert_eq!(
        parse_tag_fn.end, 7,
        "Module-level `QUERY_SQL = \"\"\"...\"\"\"` after function must not be swallowed into function span"
    );
    assert!(
        !parse_tag_fn.calls.contains(&"fake_doc_call".to_string())
            && !parse_tag_fn.calls.contains(&"fake_banner_call".to_string()),
        "Calls inside raw docstrings or single-line triple-quoted strings with inner quotes must be masked"
    );

    let mutants = MicroMutationGate::collect_mutants_for_target(
        py_code,
        parse_tag_fn.start,
        parse_tag_fn.end,
        10,
    );
    assert!(
        !mutants.is_empty() && mutants.iter().all(|m| m.line == 5),
        "Inner one-liner `def inner_identity` must not block mutation of subsequent lines, and triple-quoted strings with inner quotes must not be mutated: {:?}",
        mutants
    );

    let clamp_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "clamp_positive")
        .unwrap();
    assert_eq!(clamp_fn.signature, "def clamp_positive(x: int) -> int");
    assert_eq!(clamp_fn.start, 13);
    assert_eq!(clamp_fn.end, 13);
    assert!(clamp_fn.calls.contains(&"max_val".to_string()));

    let after_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "after_oneliner")
        .unwrap();
    assert_eq!(after_fn.signature, "def after_oneliner(y: int) -> int");
    assert_eq!(after_fn.start, 15);
    assert_eq!(after_fn.end, 18);
}

#[test]
fn test_backslash_import_spoofing_and_verify_proof_missing_target_rejected() {
    let dir = tempdir().unwrap();
    let outer = dir.path();
    let repo_root = outer.join("repo");
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();
    fs::write(outer.join("outside.py"), "def secret(): return 1\n").unwrap();

    fs::write(
        repo_root.join("src/token.py"),
        "unrelated_symbol = 1\ndef verify_token(token: str) -> bool:\n    if len(token) >= 8:\n        return True\n    return False\n",
    )
    .unwrap();

    // 3-line backslash import must not spoof invocation on line 3
    let py_spoof_test = "from src.token import \\\n    unrelated_symbol, \\\n    verify_token\n\ndef test_noop():\n    assert 1 == 1\n";
    let valid_test = r#"from src.token import verify_token
ghost_non_existent = lambda: True
def test_real():
    assert verify_token("12345678") is True
    assert ghost_non_existent() is True
"#;
    fs::write(repo_root.join("tests/test_spoof.py"), py_spoof_test).unwrap();
    fs::write(repo_root.join("tests/test_real.py"), valid_test).unwrap();

    let spoof_res = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:verify_token",
        "tests/test_spoof.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(spoof_res.proof_status, "fail");
    assert_eq!(spoof_res.proof_grade, "NONE");

    // Unsafe source_file path traversal in verify_proof must be rejected immediately
    let unsafe_src = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:verify_token",
        "tests/test_real.py",
        Some("../outside.py"),
        true,
        5,
        None,
    );
    assert_eq!(unsafe_src.proof_status, "fail");
    assert_eq!(unsafe_src.proof_grade, "FAILED");
    assert!(unsafe_src.message.contains("Security boundary violation"));

    // Non-existent function target in existing source file (even when invoked locally in test) must fail
    let ghost_fn = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:ghost_non_existent",
        "tests/test_real.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(ghost_fn.proof_status, "fail");
    assert_eq!(ghost_fn.proof_grade, "FAILED");
    assert!(ghost_fn.message.contains("not found in source file"));
}

#[test]
fn test_empty_target_and_max_mutants_zero_and_file_target_verification() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let src_code = r#"def apply_fee(amount: int) -> int:
    if amount >= 100:
        return amount
    if amount <= 0:
        raise ValueError("invalid")
    return amount + 5
"#;
    fs::write(repo_root.join("src/fee.py"), src_code).unwrap();

    let weak_test = r#"from src.fee import apply_fee

def test_weak_fee():
    res = apply_fee(50)
    assert res > 0
"#;
    let titanium_test = r#"import pytest
from src.fee import apply_fee

def test_titanium_fee():
    with pytest.raises(ValueError):
        apply_fee(0)
    with pytest.raises(ValueError):
        apply_fee(-5)
    assert apply_fee(100) == 100
    assert apply_fee(99) == 104
"#;
    fs::write(repo_root.join("tests/test_weak.py"), weak_test).unwrap();
    fs::write(repo_root.join("tests/test_titanium.py"), titanium_test).unwrap();

    let empty_ctx = extract_blind_context(repo_root, Some("FUNC:"), Some("src/fee.py"), None);
    assert_eq!(empty_ctx.status, "error");

    let empty_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:",
        "tests/test_titanium.py",
        Some("src/fee.py"),
        true,
        3,
        None,
    );
    assert_eq!(empty_proof.proof_status, "fail");
    assert_ne!(empty_proof.proof_grade, "TITANIUM");

    let zero_mut_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:apply_fee",
        "tests/test_weak.py",
        Some("src/fee.py"),
        true,
        0,
        None,
    );
    assert_eq!(
        zero_mut_proof.mutation_proof.as_ref().unwrap().mutants_total,
        1
    );
    assert_eq!(
        zero_mut_proof.proof_grade, "BRONZE",
        "max_mutants=0 must not allow a weak test to bypass the mutation gate"
    );

    let file_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FILE:src/fee.py",
        "tests/test_titanium.py",
        Some("src/fee.py"),
        true,
        5,
        None,
    );
    assert_eq!(file_proof.proof_status, "pass");
    assert_eq!(file_proof.proof_grade, "TITANIUM");
}

#[test]
fn test_python_module_dict_and_multiline_bracket_ast_not_misclassified_as_brace() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // Starts with a module-level dict `CONFIG = {` and semicolon statement before `class` / `def`,
    // plus an unindented multi-line list inside the method body.
    let py_src = r#"CONFIG = {
    "tax_rate": 2,
    "enabled": True,
}
SEED_A = 1; SEED_B = 2

class BillingEngine:
    def compute_tax(self, amount: int) -> int:
        tiers = [
0,
50,
100
        ]
        if amount >= 100:
            return amount * 2
        return amount + 1
"#;
    fs::write(repo_root.join("src/billing.py"), py_src.trim_start()).unwrap();

    assert!(
        !rebut::analyzers::ast_index::is_brace_language_source(py_src.trim_start()),
        "Python file with module-level dict `CONFIG = {{` must not be misclassified as a brace language"
    );

    let parsed = parse_source_content(py_src.trim_start(), "src/billing.py", "python");
    assert_eq!(parsed.classes, vec!["BillingEngine".to_string()]);
    assert_eq!(parsed.functions.len(), 1);
    assert_eq!(parsed.functions[0].name, "BillingEngine.compute_tax");
    assert!(
        parsed.functions[0].end >= 15,
        "Unindented lines inside multi-line `[...]` must not prematurely truncate Python function span"
    );

    // Weak test that only checks `is not None` must NOT get TITANIUM
    let weak_test = r#"from src.billing import BillingEngine

def test_weak_billing():
    eng = BillingEngine()
    assert eng.compute_tax(120) is not None
"#;
    fs::write(repo_root.join("tests/test_billing.py"), weak_test).unwrap();

    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:BillingEngine.compute_tax",
        "tests/test_billing.py",
        Some("src/billing.py"),
        true,
        6,
        None,
    );
    let m_proof = proof
        .mutation_proof
        .expect("mutation_proof must be present");
    assert!(
        m_proof.mutants_total >= 2,
        "Mutants must be generated for Python function even when file starts with `CONFIG = {{`"
    );
    assert_eq!(
        proof.proof_grade, "BRONZE",
        "Weak test with 0 mutants killed must be graded BRONZE, never falsely certified as TITANIUM or SILVER"
    );
}

#[test]
fn test_ts_arrow_functions_methods_and_brace_mutation_operators() {
    let ts_src = r#"export const calcTotal = (price: number, qty: number): number => {
    let valid = true;
    if (price === 0) {
        return 0;
    }
    return price * qty;
};

export class CartService {
    validateItem(count: number): boolean {
        if (count >= 1) {
            return true;
        }
        return false;
    }
}
"#;
    let parsed = parse_source_content(ts_src, "src/cart.ts", "typescript");
    let fn_names: Vec<&str> = parsed.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(
        fn_names.contains(&"calcTotal"),
        "TS arrow function `export const calcTotal = (...) => {{` must be indexed: got {:?}",
        fn_names
    );
    assert!(
        fn_names.contains(&"CartService.validateItem"),
        "TS class method `CartService.validateItem(count: number): boolean {{` must be indexed: got {:?}",
        fn_names
    );

    let calc_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "calcTotal")
        .unwrap();
    let mutants =
        MicroMutationGate::collect_mutants_for_target(ts_src, calc_fn.start, calc_fn.end, 10);
    assert!(
        !mutants.is_empty(),
        "Mutants must be collected for TS arrow function"
    );
    for m in &mutants {
        assert!(
            !m.mutated_line.contains(" // "),
            "Brace language mutator must swap ` * ` to ` / `, never ` // ` line comment: got `{}`",
            m.mutated_line
        );
    }
    assert!(
        mutants.iter().any(|m| m.mutation.contains("bool: true -> false")),
        "Brace language mutator must mutate lowercase `= true` -> `= false`"
    );
    assert!(
        mutants.iter().any(|m| m.mutation.contains("StrictEq -> StrictNotEq")),
        "Brace language mutator must mutate `===` -> `!==`"
    );
    assert!(
        mutants.iter().any(|m| m.mutation.contains("Mult -> Div")),
        "Brace language mutator must mutate `*` -> `/`"
    );
}

#[test]
fn test_concurrent_mutation_gate_lock_prevents_race_and_corrupted_source() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let shared_src = r#"def calc_alpha(x: int) -> int:
    if x >= 10:
        return x + 5
    return x - 1

def calc_beta(y: int) -> int:
    if y >= 20:
        return y + 10
    return y - 2
"#;
    let test_src = r#"from src.shared import calc_alpha, calc_beta

def test_shared_both():
    assert calc_alpha(10) == 15
    assert calc_alpha(9) == 8
    assert calc_beta(20) == 30
    assert calc_beta(19) == 17
"#;
    fs::write(repo_root.join("src/shared.py"), shared_src).unwrap();
    fs::write(repo_root.join("tests/test_shared.py"), test_src).unwrap();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for i in 0..4 {
            let target = if i % 2 == 0 {
                "FUNC:calc_alpha"
            } else {
                "FUNC:calc_beta"
            };
            handles.push(s.spawn(move || {
                MicroMutationGate::verify_proof(
                    repo_root,
                    target,
                    "tests/test_shared.py",
                    Some("src/shared.py"),
                    true,
                    6,
                    None,
                )
            }));
        }
        for h in handles {
            let res = h.join().expect("Worker thread panicked");
            assert_eq!(
                res.proof_grade, "TITANIUM",
                "Concurrent verify_proof failed due to mutation race: {}",
                res.message
            );
        }
    });

    let after_src = fs::read_to_string(repo_root.join("src/shared.py")).unwrap();
    assert_eq!(
        after_src, shared_src,
        "Source file must be identically restored after concurrent mutation gates"
    );
}

#[test]
fn test_nonexistent_target_in_blind_context_and_verify_proof_rejected() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/real.py"),
        "def real_fn(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_real.py"),
        "from src.real import real_fn\n\ndef test_real():\n    assert real_fn(1) == 2\n",
    )
    .unwrap();

    let ghost_ctx =
        extract_blind_context(repo_root, Some("FUNC:ghost_fn"), Some("src/real.py"), None);
    assert_eq!(
        ghost_ctx.status, "error",
        "Requesting a non-existent FUNC: target with --file must return status='error'"
    );

    let ghost_unprefixed_proof = MicroMutationGate::verify_proof(
        repo_root,
        "ghost_fn",
        "tests/test_real.py",
        Some("src/real.py"),
        true,
        4,
        None,
    );
    assert_eq!(ghost_unprefixed_proof.proof_status, "fail");
    assert_eq!(ghost_unprefixed_proof.proof_grade, "NONE");

    let ghost_class_proof = MicroMutationGate::verify_proof(
        repo_root,
        "CLASS:GhostClass",
        "tests/test_real.py",
        Some("src/real.py"),
        true,
        4,
        None,
    );
    assert_eq!(ghost_class_proof.proof_status, "fail");
    assert_eq!(ghost_class_proof.proof_grade, "NONE");
}

#[test]
fn test_nested_python_classes_and_exact_method_disambiguation() {
    let py_code = r#"class URL:
    class RegexMemoizer:
        def __init__(self):
            self._memoized = {}

    _regex = RegexMemoizer()

    def __call__(self, value: str) -> str:
        return value.strip()

class Range:
    def __init__(self, min_val: int, max_val: int):
        self.min = min_val
        self.max = max_val

    def __call__(self, value: int) -> int:
        if value < self.min or value > self.max:
            raise ValueError("Out of bounds")
        return value
"#;
    let parsed = parse_source_content(py_code, "src/validate.py", "python");
    let matched = rebut::analyzers::ast_index::find_matching_function(&parsed.functions, "FUNC:Range.__call__")
        .expect("Range.__call__ must match");
    assert!(
        matched.source.contains("Out of bounds"),
        "FUNC:Range.__call__ must match Range.__call__, not URL.__call__"
    );
    assert!(!matched.source.contains("value.strip()"));
}

#[test]
fn test_brace_parser_skips_trait_prototypes_and_dts_declarations() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let rs_code = r#"pub trait Sealed {
    fn write(self, buf: &mut [u8]) -> &str;
}

impl Sealed for i32 {
    fn write(self, buf: &mut [u8]) -> &str {
        if self < 0 {
            buf[0] = b'-';
        }
        "ok"
    }
}
"#;
    fs::write(repo_root.join("src/lib.rs"), rs_code).unwrap();
    fs::write(
        repo_root.join("index.d.ts"),
        "export function parse(str: string): number;\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/index.js"),
        "function parse(str) {\n  if (!str) return 0;\n  return str.length;\n}\n",
    )
    .unwrap();

    let parsed_rs = parse_source_content(rs_code, "src/lib.rs", "rust");
    let write_fn = rebut::analyzers::ast_index::find_matching_function(&parsed_rs.functions, "FUNC:write")
        .expect("impl Sealed::write must match");
    assert!(
        write_fn.source.contains("if self < 0"),
        "Rust parser must skip trait method prototype ending with ';' and extract the impl body"
    );

    let ctx_js = extract_blind_context(repo_root, Some("FUNC:parse"), None, None);
    assert_eq!(ctx_js.status, "success");
    assert_eq!(
        ctx_js.source_file, "src/index.js",
        "TypeScript .d.ts declaration files must be skipped in favor of real implementation"
    );
    assert!(repo_root.join(".rebut/ast_index.json").exists());
}

#[test]
fn test_dead_branch_spoof_rejected() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/calc.py"),
        "def compute_fee(x: int) -> int:\n    if x <= 0:\n        return 0\n    return x + 5\n",
    )
    .unwrap();

    fs::write(
        repo_root.join("tests/test_spoof.py"),
        "def test_spoof():\n    res = compute_fee(10) if False else 15\n    assert res == 15\n",
    )
    .unwrap();
    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:compute_fee",
        "tests/test_spoof.py",
        Some("src/calc.py"),
        true,
        3,
        None,
    );
    assert_eq!(proof.proof_status, "fail");
    assert_eq!(
        proof.proof_grade, "NONE",
        "Dead conditional branch `if False` must be rejected as target invocation spoofing"
    );
}

#[test]
fn test_logical_bitwise_membership_operators_and_compile_safety_guards() {
    // 1. Python logical connectors (`and`/`or`), membership (`in`), bitwise shifts & compound assignments,
    //    while skipping `for x in items`, comprehensions, DSL `task_a >> task_b`, and `* 1` / `* 0` / `<< 0`.
    let py_code = r#"def check_permissions(role: str, roles: set, flags: int, items: list) -> int:
    for item in items:
        pass
    filtered = [x for x in items if x in roles]
    pipeline_left >> pipeline_right
    noop_scale = flags * 1
    noop_zero = flags * 0
    noop_shift = flags << 0
    if role in roles and has_mfa:
        flags |= 4
        flags <<= 2
        return flags >> 1
    if is_guest or is_trial:
        flags &= 3
    return flags
"#;
    let py_muts = MicroMutationGate::collect_mutants_for_target(py_code, 1, 16, 25);
    assert!(
        !py_muts.iter().any(|m| m.line == 2 || m.line == 4),
        "`for item in items` and list comprehensions must never mutate `in` to `not in`: {:?}",
        py_muts
    );
    assert!(
        !py_muts.iter().any(|m| (5..=8).contains(&m.line)),
        "Standalone `a >> b` DSL statements and `* 1`, `* 0`, `<< 0` identities must be skipped: {:?}",
        py_muts
    );
    assert!(py_muts.iter().any(|m| m.line == 9 && m.mutation == "In -> NotIn"));
    assert!(py_muts.iter().any(|m| m.line == 9 && m.mutation == "And -> Or"));
    assert!(py_muts.iter().any(|m| m.line == 10 && m.mutation == "AugBitOr -> AugBitAnd"));
    assert!(py_muts.iter().any(|m| m.line == 11 && m.mutation == "AugShl -> AugShr"));
    assert!(py_muts.iter().any(|m| m.line == 12 && m.mutation == "Shr -> Shl"));
    assert!(py_muts.iter().any(|m| m.line == 13 && m.mutation == "Or -> And"));
    assert!(py_muts.iter().any(|m| m.line == 14 && m.mutation == "AugBitAnd -> AugBitOr"));

    // 2. Rust & C++ brace languages: `|| -> &&`, `*=/ /=`, `|=/ &=`, `<<=/ >>=`, `<< / >>`,
    //    while skipping Rust zero-arg closures (`|| 42`, `move || 42`) and C++ stream I/O (`cout <<`, `out <<`, `in >>`).
    let brace_code = r#"pub fn MixBits(mut acc: u32, ok_a: bool, ok_b: bool) -> u32 {
    let c1 = || 42;
    let c2 = move || 99;
    std::cout << acc << std::endl;
    out << acc;
    input_stream >> acc;
    let id1 = acc * 1;
    let id0 = acc / 1;
    let sh0 = acc << 0;
    if ok_a || ok_b {
        acc |= 8;
        acc <<= 2;
        acc *= 3;
        return acc << 1;
    }
    return acc;
}
"#;
    let brace_muts = MicroMutationGate::collect_mutants_for_target(brace_code, 1, 18, 25);
    assert!(
        !brace_muts.iter().any(|m| (2..=9).contains(&m.line)),
        "Rust closures, C++ streams, and `* 1` / `/ 1` / `<< 0` identities must never be mutated: {:?}",
        brace_muts
    );
    assert!(brace_muts.iter().any(|m| m.line == 10 && m.mutation == "Or -> And"));
    assert!(brace_muts.iter().any(|m| m.line == 11 && m.mutation == "AugBitOr -> AugBitAnd"));
    assert!(brace_muts.iter().any(|m| m.line == 12 && m.mutation == "AugShl -> AugShr"));
    assert!(brace_muts.iter().any(|m| m.line == 13 && m.mutation == "AugMult -> AugDiv"));
    assert!(brace_muts.iter().any(|m| m.line == 14 && m.mutation == "Shl -> Shr"));
}

#[test]
fn test_whole_function_stratified_sampling_and_compound_line_verification() {
    // 1. Stratified even-stride sampling across a 15-branch function when max_mutants = 5
    let mut long_fn = String::from("def classify_code(x: int) -> int:\n");
    for i in 1..=15 {
        long_fn.push_str(&format!("    if x == {}:\n        return {}\n", i * 10, i));
    }
    long_fn.push_str("    return 0\n");
    let total_lines = long_fn.lines().count();

    let sampled = MicroMutationGate::collect_mutants_for_target(&long_fn, 1, total_lines, 5);
    assert_eq!(sampled.len(), 5);
    // First mutable `if x == 10:` is line 2; 15th mutable `if x == 150:` is line 30; `return 0` is line 32.
    assert_eq!(
        sampled.first().unwrap().line,
        2,
        "Stratified sampling must include the top guard of the function"
    );
    assert!(
        sampled.last().unwrap().line >= 30,
        "Stratified sampling must reach the bottom of long functions instead of truncating at line 10: got {:?}",
        sampled.iter().map(|m| m.line).collect::<Vec<_>>()
    );
    for w in sampled.windows(2) {
        assert!(w[0].line < w[1].line && w[0].mutant_id + 1 == w[1].mutant_id);
    }

    // 2. End-to-end runtime verification on a compound `>= ... or ...` condition: a partial test
    //    that only tests `(True, True)` and `(False, False)` kills the primary `GtE -> Lt` mutant
    //    but leaves the secondary `Or -> And` mutant alive (`SILVER`), while mixed truth-table
    //    assertions kill all primary and secondary mutants (`TITANIUM`).
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/gate.py"),
        "def has_access(score: int, is_override: bool) -> bool:\n    if score >= 100 or is_override:\n        return True\n    return False\n",
    )
    .unwrap();

    fs::write(
        repo_root.join("tests/test_partial.py"),
        "from src.gate import has_access\n\ndef test_partial():\n    assert has_access(100, True) is True\n    assert has_access(50, False) is False\n",
    )
    .unwrap();
    let partial_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:has_access",
        "tests/test_partial.py",
        Some("src/gate.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        partial_proof.proof_grade, "SILVER",
        "Compound condition `score >= 100 or is_override` must leave secondary `Or -> And` alive when mixed truth-table cases are untested"
    );

    fs::write(
        repo_root.join("tests/test_full.py"),
        "from src.gate import has_access\n\ndef test_full():\n    assert has_access(100, False) is True\n    assert has_access(99, True) is True\n    assert has_access(99, False) is False\n",
    )
    .unwrap();
    let full_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:has_access",
        "tests/test_full.py",
        Some("src/gate.py"),
        true,
        6,
        None,
    );
    assert_eq!(full_proof.proof_grade, "TITANIUM");
}

#[test]
fn test_pillar1_blind_spec_discovery_and_secret_env_guard() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("docs")).unwrap();

    fs::write(
        repo_root.join("README.md"),
        "# Billing Rules\n- `apply_vip_discount` grants a 15% maximum VIP discount on positive subtotals.\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("docs/pricing_spec.md"),
        "Contract: apply_vip_discount must subtract exactly 15% from subtotal.\n",
    )
    .unwrap();
    fs::write(
        repo_root.join(".env"),
        "TOP_SECRET_API_KEY=DO_NOT_LEAK_THIS_SECRET_98765\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/pricing.py"),
        r#"def apply_vip_discount(subtotal: float) -> float:
    """Apply the 15% VIP loyalty discount to subtotal."""
    if subtotal <= 0.0:
        return 0.0
    return subtotal * (1.0 - 0.20)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("src/checkout.py"),
        "from src.pricing import apply_vip_discount\n\ndef finalize_cart(subtotal: float) -> float:\n    return apply_vip_discount(subtotal)\n",
    )
    .unwrap();

    let blind_ctx = extract_blind_context(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        Some("docs/pricing_spec.md"),
    );
    assert_eq!(blind_ctx.status, "success");
    assert!(blind_ctx.blind_mode);
    assert!(blind_ctx.source_code.is_empty());
    assert!(blind_ctx.docstring.is_empty());
    assert!(
        blind_ctx.callers.iter().any(|c| c == "FUNC:finalize_cart"),
        "Cross-file production caller must be discovered in blind mode: {:?}",
        blind_ctx.callers
    );
    assert!(blind_ctx.discovered_specs.len() <= 6);
    for s in &blind_ctx.discovered_specs {
        assert!(s.excerpt.chars().count() <= 240);
    }
    let kinds: Vec<&str> = blind_ctx
        .discovered_specs
        .iter()
        .map(|s| s.source.as_str())
        .collect();
    assert!(kinds.contains(&"explicit_spec"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(kinds.contains(&"repo_doc"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(!kinds.contains(&"docstring") && !kinds.contains(&"caller_usage"));

    // Passing `--spec .env` must never read or leak secret `.env` contents
    assert!(is_secret_env_file(".env"));
    assert!(is_secret_env_file(".env.production"));
    assert!(!is_secret_env_file(".env.example"));
    let secret_attempt = extract_blind_context(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        Some(".env"),
    );
    let serialized_attempt = serde_json::to_string(&secret_attempt).unwrap();
    assert!(
        !serialized_attempt.contains("DO_NOT_LEAK_THIS_SECRET_98765"),
        "--spec .env must never read or leak secret .env values"
    );
}

#[test]
fn test_adversarial_transitive_collisions_and_live_go_race_barrier() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // 1. Same-name function `save_row` across two files (`src/orders.py` vs `src/users.py`)
    fs::write(
        repo_root.join("src/orders.py"),
        r#"def save_row(amount: int) -> int:
    if amount <= 0:
        raise ValueError("invalid order amount")
    return amount + 10

def orders_endpoint(amount: int) -> int:
    return save_row(amount)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("src/users.py"),
        r#"def save_row(uid: int) -> int:
    return uid * 2

def users_endpoint(uid: int) -> int:
    return save_row(uid)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_orders_slice.py"),
        r#"import pytest
from src.orders import orders_endpoint

def test_orders_slice_kills_mutants():
    assert orders_endpoint(1) == 11
    assert orders_endpoint(25) == 35
    with pytest.raises(ValueError):
        orders_endpoint(0)
"#,
    )
    .unwrap();

    let orders_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:save_row",
        "tests/test_orders_slice.py",
        Some("src/orders.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        orders_proof.proof_grade, "TITANIUM",
        "Same-name function in src/users.py must not overwrite src/orders.py::save_row in transitive BFS: {}",
        orders_proof.message
    );
    assert!(orders_proof.message.contains("transitive 1-hop slice"));

    // Cross-file non-invocation: `test_orders_slice.py` does NOT invoke `src/users.py::save_row`
    let users_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:save_row",
        "tests/test_orders_slice.py",
        Some("src/users.py"),
        false,
        4,
        None,
    );
    assert_eq!(
        users_proof.proof_grade, "NONE",
        "Test calling orders_endpoint must NOT validate src/users.py::save_row: {}",
        users_proof.message
    );

    // 2. Same-name method across two unrelated classes (`ClassA.save -> persist_audit` vs `ClassB.save`)
    fs::write(
        repo_root.join("src/audit.py"),
        r#"def persist_audit(code: int) -> int:
    return code + 100

class ClassA:
    def save(self, code: int) -> int:
        return persist_audit(code)

class ClassB:
    def save(self, code: int) -> int:
        return code
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_unrelated_class_b.py"),
        r#"from src.audit import ClassB

def test_only_class_b():
    b = ClassB()
    assert b.save(7) == 7
"#,
    )
    .unwrap();

    let false_class_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:persist_audit",
        "tests/test_unrelated_class_b.py",
        Some("src/audit.py"),
        false,
        4,
        None,
    );
    assert_eq!(
        false_class_proof.proof_grade, "NONE",
        "Unrelated ClassB().save() must not falsely match ClassA.save -> persist_audit: {}",
        false_class_proof.message
    );

    // 3. Live Go 16-goroutine concurrency barrier + `--pytest-args "-race"` mutation proof
    let portable_go = std::env::temp_dir()
        .join("go_sdk")
        .join("go")
        .join("bin")
        .join("go.exe");
    let go_available = portable_go.exists()
        || Command::new("go")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    if go_available {
        let go_dir = tempdir().unwrap();
        let go_root = go_dir.path();
        fs::write(go_root.join("go.mod"), "module rebut_go_race_wallet\n\ngo 1.21\n").unwrap();
        fs::write(
            go_root.join("wallet.go"),
            r#"package wallet

import "sync"

type SafeLedger struct {
	mu      sync.Mutex
	balance int
}

func NewSafeLedger(initial int) *SafeLedger {
	return &SafeLedger{balance: initial}
}

func (w *SafeLedger) Withdraw(amount int) bool {
	if amount <= 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.balance >= amount {
		w.balance -= amount
		return true
	}
	return false
}
"#,
        )
        .unwrap();
        fs::write(
            go_root.join("wallet_test.go"),
            r#"package wallet

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentWithdrawBarrier(t *testing.T) {
	ledger := NewSafeLedger(50)
	if ledger.Withdraw(0) {
		t.Fatalf("zero withdrawal must be rejected")
	}
	if ledger.Withdraw(-5) {
		t.Fatalf("negative withdrawal must be rejected")
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ledger.Withdraw(10) {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount != 5 {
		t.Fatalf("expected exactly 5 successful withdrawals, got %d", okCount)
	}
	if ledger.balance != 0 {
		t.Fatalf("expected final balance 0, got %d", ledger.balance)
	}
	single := NewSafeLedger(10)
	if !single.Withdraw(10) || single.balance != 0 {
		t.Fatalf("exact boundary balance==amount withdrawal failed")
	}
}
"#,
        )
        .unwrap();

        let go_proof = MicroMutationGate::verify_proof(
            go_root,
            "FUNC:Withdraw",
            "wallet_test.go",
            Some("wallet.go"),
            true,
            6,
            Some("-race"),
        );
        assert_eq!(
            go_proof.proof_grade, "TITANIUM",
            "Live Go 16-goroutine barrier test with -race flag failed: {}",
            go_proof.message
        );
        let has_gcc = Command::new("gcc")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_gcc {
            assert!(
                go_proof
                    .message
                    .contains("[rebut note: go test -race unavailable without CGO/C compiler"),
                "Passing Go proof without CGO must surface the [rebut note: ...] fallback diagnostic in message: {}",
                go_proof.message
            );
        }
    }
}

#[test]
fn test_rust_lifetime_and_cpp_digit_separator_function_span() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"vault_lifetime\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    let lib_rs = r#"#[derive(Clone, Debug)]
pub struct Session<'a> {
    pub label: &'a str,
    pub is_locked: bool,
    pub mfa_verified: bool,
    pub clearance: u32,
}

pub fn export_wrapped_key<'a>(session: &'a Session<'a>, slot: u32) -> Result<u32, &'static str> {
    if session.is_locked {
        return Err("SESSION_LOCKED");
    }
    if session.clearance < 2 {
        return Err("INSUFFICIENT_CLEARANCE");
    }
    if slot == 0 || slot > 16 {
        return Err("INVALID_SLOT");
    }
    Ok(slot * 10 + session.clearance)
}
"#;
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();

    let parsed = parse_source_content(lib_rs, "src/lib.rs", "rust");
    let fn_span = rebut::analyzers::ast_index::find_matching_function(&parsed.functions, "FUNC:export_wrapped_key")
        .expect("export_wrapped_key span");
    let extracted_lines = fn_span.source.lines().count();
    assert!(
        extracted_lines >= 11,
        "Rust function with &'static str return type and <'a> lifetimes must span full body, got {} lines:\n{}",
        extracted_lines,
        fn_span.source
    );

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/vault_test.rs"),
        r#"use vault_lifetime::{export_wrapped_key, Session};

#[test]
fn test_export_wrapped_key_branches() {
    let locked = Session { label: "ops", is_locked: true, mfa_verified: true, clearance: 3 };
    assert_eq!(export_wrapped_key(&locked, 2), Err("SESSION_LOCKED"));

    let low = Session { label: "ops", is_locked: false, mfa_verified: true, clearance: 1 };
    assert_eq!(export_wrapped_key(&low, 2), Err("INSUFFICIENT_CLEARANCE"));

    let ok = Session { label: "ops", is_locked: false, mfa_verified: true, clearance: 2 };
    assert_eq!(export_wrapped_key(&ok, 0), Err("INVALID_SLOT"));
    assert_eq!(export_wrapped_key(&ok, 17), Err("INVALID_SLOT"));
    assert_eq!(export_wrapped_key(&ok, 16), Ok(162));
}
"#,
    )
    .unwrap();

    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:export_wrapped_key",
        "tests/vault_test.rs",
        Some("src/lib.rs"),
        true,
        10,
        None,
    );
    let mp = proof
        .mutation_proof
        .as_ref()
        .expect("mutation_proof must be populated");
    assert!(mp.mutants_total >= 4);
    assert_eq!(proof.proof_grade, "TITANIUM", "{}", proof.message);

    // Verify Tier-2 .cpp returns 0 functions in Core-4 kernel, while JS single-quoted strings keep exact spans
    let cpp_src = "int clamp_budget(int amount) {\n    return amount;\n}\n";
    let cpp_parsed = parse_source_content(cpp_src, "limits.cpp", "cpp");
    assert!(cpp_parsed.functions.is_empty());

    let js_src = "function tagMode(x) {\n    const label = 'alpha { not a brace';\n    if (x > 10) {\n        return label;\n    }\n    return 'beta';\n}\n";
    let js_parsed = parse_source_content(js_src, "quote.js", "javascript");
    assert_eq!(js_parsed.functions[0].source.lines().count(), 7);
}

#[test]
fn test_core4_env_audit_and_tier2_java_ignored() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join(".env.example"), "LOYALTY_CURRENCY=USD\n").unwrap();

    fs::write(
        root.join("src/LoyaltyEngine.java"),
        "public class LoyaltyEngine { String s = System.getenv(\"LOYALTY_SIGNING_KEY\"); }\n",
    )
    .unwrap();
    let java_env = audit_changed_files_env_keys(root, &["src/LoyaltyEngine.java".to_string()]);
    assert!(
        java_env.missing_env_example_keys.is_empty(),
        "Tier-2 .java is outside Core-4 env audit: {:?}",
        java_env
    );

    fs::write(
        root.join("src/loyalty.py"),
        "import os\ndef calc(pts):\n    _s = os.getenv('LOYALTY_SIGNING_KEY')\n    return pts\n",
    )
    .unwrap();
    let py_env = audit_changed_files_env_keys(root, &["src/loyalty.py".to_string()]);
    assert_eq!(
        py_env.missing_env_example_keys,
        vec!["LOYALTY_SIGNING_KEY".to_string()]
    );
}

#[test]
fn test_mcp_server_jsonrpc_initialize_list_and_call_tools() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add_one(n: int) -> int:\n    return n + 1\n",
    )
    .unwrap();

    // 1. Test Content-Length framing cleanly via serve_mcp_streams
    let req1 = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let req2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let framed_input = format!(
        "Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        req1.len(),
        req1,
        notif.len(),
        notif,
        req2.len(),
        req2
    );
    let mut out_buf: Vec<u8> = Vec::new();
    serve_mcp_streams(
        root,
        BufReader::new(Cursor::new(framed_input.as_bytes())),
        &mut out_buf,
    );
    let out_str = String::from_utf8_lossy(&out_buf);
    assert!(out_str.contains("Content-Length:"));
    assert!(out_str.contains("\"protocolVersion\":\"2024-11-05\""));
    assert!(out_str.contains("\"rebut_verify\""));
    assert!(out_str.contains("\"rebut_blind\""));
    assert!(out_str.contains("\"rebut_verify_proof\""));
    assert!(out_str.contains("\"rebut_audit_report\""));

    // 2. Test live binary `rebut mcp serve --full` over newline-delimited stdio JSON-RPC
    let mut child = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["mcp", "serve", "--full", "--path", "."])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn rebut mcp serve");

    {
        let stdin = child.stdin.as_mut().expect("stdin handle");
        let lines = [
            json_line(1, "initialize", serde_json::json!({})),
            json_line(
                2,
                "tools/call",
                serde_json::json!({
                    "name": "rebut_blind",
                    "arguments": { "target": "FUNC:add_one", "file": "src/calc.py" }
                }),
            ),
            json_line(
                3,
                "tools/call",
                serde_json::json!({
                    "name": "rebut_audit_report",
                    "arguments": { "markdown": true }
                }),
            ),
        ];
        for l in lines {
            writeln!(stdin, "{}", l).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let resp_lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .collect();
    assert_eq!(resp_lines.len(), 3, "Expected 3 JSON-RPC replies: {}", stdout);
    assert_eq!(resp_lines[1]["result"]["isError"], false);
    assert_eq!(resp_lines[2]["result"]["isError"], false);
}

fn json_line(id: u64, method: &str, params: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string()
}

#[test]
fn test_multiline_toml_runners_config_and_dynamic_timeout() {
    let sample = r#"
# Project config with multiline arrays and [runners]
[project]
state_mode = "local"

[gate]
mode = "gradual"
enforce_on_stop = true
forbid_ai_shortcuts = true
high_risk_paths = [
  "src/auth/**",
  "src/ledger/**",
]

[runners]
sandbox = true
timeout_multiplier = 4
min_timeout_ms = 1200
max_timeout_ms = 2500

[runners.custom]
python = "python -B {file}"

[[architecture.layers]]
name = "api"
globs = [
  "src/api/**",
]
forbid_imports = [
  "sqlite3",
]
reason = "API delegates to store"
"#;
    let parsed = RebutConfig::parse_toml(sample);
    assert_eq!(parsed.gate.mode, "gradual");
    assert_eq!(parsed.gate.high_risk_paths, vec!["src/auth/**", "src/ledger/**"]);
    assert_eq!(parsed.runners.min_timeout_ms, 1200);
    assert_eq!(parsed.runners.max_timeout_ms, 2500);
    assert_eq!(
        parsed.runners.custom.get("python").map(String::as_str),
        Some("python -B {file}")
    );
    let reparsed = RebutConfig::parse_toml(&parsed.to_toml());
    assert_eq!(parsed, reparsed);

    // 1. Custom runner override + TIMEOUT_KILLED classification (fast baseline vs mutant hang)
    let dir1 = tempdir().unwrap();
    let r1 = dir1.path();
    fs::create_dir_all(r1.join("src")).unwrap();
    fs::create_dir_all(r1.join("tests")).unwrap();
    let mut cfg1 = RebutConfig::default();
    cfg1.runners.min_timeout_ms = 1200;
    cfg1.runners.max_timeout_ms = 8000;
    cfg1.runners.custom.insert("python".to_string(), "python -B {file}".to_string());
    cfg1.save(r1).unwrap();

    fs::write(
        r1.join("src/guard.py"),
        "import time\n\ndef check_limit(n: int) -> int:\n    if n >= 10:\n        return n\n    time.sleep(9.0)\n    return 0\n",
    )
    .unwrap();
    fs::write(
        r1.join("tests/test_guard.py"),
        "from src.guard import check_limit\n\nassert check_limit(10) == 10\n",
    )
    .unwrap();

    // Mutating `n >= 10` -> `n < 10` hits sleep(9.0) > mutant_timeout_ms => TIMEOUT_KILLED -> TITANIUM
    let fast_proof = MicroMutationGate::verify_proof_with_trust(
        r1,
        "FUNC:check_limit",
        "tests/test_guard.py",
        Some("src/guard.py"),
        true,
        1,
        None,
        false,
        None,
        true,
    );
    assert_eq!(fast_proof.proof_grade, "TITANIUM", "{}", fast_proof.message);
    let first_detail = &fast_proof.mutation_proof.as_ref().unwrap().details[0];
    assert_eq!(first_detail.status, "killed");
    assert!(first_detail.verdict.contains("TIMEOUT_KILLED"), "{:?}", first_detail);

    // 2. INFRA_TIMEOUT separation when baseline itself exceeds half of mutant_timeout_ms
    let dir2 = tempdir().unwrap();
    let r2 = dir2.path();
    fs::create_dir_all(r2.join("src")).unwrap();
    fs::create_dir_all(r2.join("tests")).unwrap();
    let mut cfg2 = RebutConfig::default();
    cfg2.runners.timeout_multiplier = 2;
    cfg2.runners.min_timeout_ms = 2000;
    cfg2.runners.max_timeout_ms = 4200;
    cfg2.runners.custom.insert("python".to_string(), "python -B {file}".to_string());
    cfg2.save(r2).unwrap();

    fs::write(
        r2.join("src/slow_op.py"),
        "import time\n\ndef compute_slow(x: int) -> int:\n    time.sleep(2.3)\n    if x >= 5:\n        return x\n    time.sleep(2.3)\n    return 0\n",
    )
    .unwrap();
    fs::write(
        r2.join("tests/test_slow_op.py"),
        "from src.slow_op import compute_slow\n\nassert compute_slow(5) == 5\n",
    )
    .unwrap();

    let slow_proof = MicroMutationGate::verify_proof_with_trust(
        r2,
        "FUNC:compute_slow",
        "tests/test_slow_op.py",
        Some("src/slow_op.py"),
        true,
        1,
        None,
        false,
        None,
        true,
    );
    let mproof = slow_proof.mutation_proof.as_ref().unwrap();
    assert_eq!(mproof.mutation_gate_status, "infra_timeout", "{}", mproof.message);
    assert_eq!(slow_proof.proof_grade, "SILVER");
    assert_eq!(mproof.details[0].status, "timeout");
    assert!(mproof.details[0].verdict.contains("INFRA_TIMEOUT"));
}

#[test]
fn test_mutation_sandbox_zero_working_tree_writes_and_parallel_safety() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();
    fs::create_dir_all(repo_root.join("node_modules/fake_pkg")).unwrap();
    fs::write(
        repo_root.join("node_modules/fake_pkg/marker.txt"),
        "PRESERVE_ORIGINAL_DEPENDENCY",
    )
    .unwrap();

    let src_path = repo_root.join("src/calculator.py");
    let orig_src = r#"def add_fee(amount: int) -> int:
    if amount >= 100:
        return amount + 10
    return amount + 1

def sub_fee(amount: int) -> int:
    if amount >= 50:
        return amount - 5
    return amount
"#;
    fs::write(&src_path, orig_src).unwrap();
    fs::write(
        repo_root.join("tests/test_calculator.py"),
        r#"from src.calculator import add_fee, sub_fee

def test_calc_both():
    assert add_fee(100) == 110
    assert add_fee(99) == 100
    assert sub_fee(50) == 45
    assert sub_fee(49) == 49
"#,
    )
    .unwrap();

    let mtime_before = fs::metadata(&src_path).unwrap().modified().unwrap();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for target in ["FUNC:add_fee", "FUNC:sub_fee", "FUNC:add_fee", "FUNC:sub_fee"] {
            handles.push(s.spawn(move || {
                MicroMutationGate::verify_proof(
                    repo_root,
                    target,
                    "tests/test_calculator.py",
                    Some("src/calculator.py"),
                    true,
                    6,
                    None,
                )
            }));
        }
        for h in handles {
            let res = h.join().expect("Sandbox worker thread panicked");
            assert_eq!(res.proof_grade, "TITANIUM", "{}", res.message);
        }
    });

    let mtime_after = fs::metadata(&src_path).unwrap().modified().unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        "Sandbox mutation must perform ZERO writes to live working tree file!"
    );
    assert_eq!(fs::read_to_string(&src_path).unwrap(), orig_src);
    assert_eq!(
        fs::read_to_string(repo_root.join("node_modules/fake_pkg/marker.txt")).unwrap(),
        "PRESERVE_ORIGINAL_DEPENDENCY",
        "Dropping MutationSandbox directory junction must never delete original node_modules contents!"
    );
}

#[test]
fn test_treesitter_9_languages_generics_immunity_and_3_tier_scoped_call_graph() {
    use rebut::analyzers::ast_index::{build_repo_graph_parallel, parse_source_content};

    // 1. 9-language Tree-sitter AST parsing verification (including .tsx JSX & C pointer declarator)
    let py = parse_source_content(
        "class Calculator:\n    def add(\n        self,\n        a: int,\n        b: int,\n    ) -> int:\n        \"\"\"Sum ints.\"\"\"\n        return normalize(a)\n",
        "src/math_ops.py",
        "python",
    );
    assert_eq!(py.classes, vec!["Calculator".to_string()]);
    assert_eq!(py.functions.len(), 1);
    assert_eq!(py.functions[0].name, "Calculator.add");
    assert_eq!(
        py.functions[0].signature,
        "def add(self, a: int, b: int,) -> int"
    );
    assert_eq!(py.functions[0].docstring, "Sum ints.");
    assert!(py.functions[0].calls.contains(&"normalize".to_string()));

    let rs = parse_source_content(
        "use std::collections::HashMap;\npub fn compute_hash<'a>(key: &'a str) -> usize {\n    hash_bytes(key)\n}\n",
        "src/math_ops.rs",
        "rust",
    );
    assert_eq!(rs.functions[0].name, "compute_hash");
    assert!(rs.functions[0].signature.contains("-> usize"));
    assert!(rs.functions[0].calls.contains(&"hash_bytes".to_string()));

    let go = parse_source_content(
        "package billing\nimport \"fmt\"\ntype Ledger struct{}\nfunc (s *Ledger) PostEntry(val int) int {\n    return applyDelta(val)\n}\n",
        "src/math_ops.go",
        "go",
    );
    assert!(go.classes.contains(&"Ledger".to_string()));
    assert_eq!(go.functions[0].name, "Ledger.PostEntry");
    assert!(go.functions[0].calls.contains(&"applyDelta".to_string()));

    let ts = parse_source_content(
        "export const formatPrice = <T>(n: number): string => {\n    return renderTag(n);\n};\n",
        "src/ui.ts",
        "typescript",
    );
    assert_eq!(ts.functions[0].name, "formatPrice");
    assert!(ts.functions[0].calls.contains(&"renderTag".to_string()));

    let tsx = parse_source_content(
        "export function PriceTag(props: { value: number }) {\n    return <span>{formatPrice(props.value)}</span>;\n}\n",
        "src/View.tsx",
        "typescript",
    );
    assert_eq!(tsx.functions[0].name, "PriceTag");
    assert!(tsx.functions[0].calls.contains(&"formatPrice".to_string()));

    let js = parse_source_content(
        "function computeFee(amount) {\n    return roundCents(amount);\n}\n",
        "src/util.js",
        "javascript",
    );
    assert_eq!(js.functions[0].name, "computeFee");
    assert!(js.functions[0].calls.contains(&"roundCents".to_string()));

    // Unsupported Tier-2 languages return 0 functions in Core-4 kernel
    assert!(parse_source_content("int fn_hash(const char *s) { return 1; }\n", "src/hash.c", "cpp").functions.is_empty());
    assert!(parse_source_content("class Ledger { public: int sum(int n) { return n; } };\n", "src/vec.cpp", "cpp").functions.is_empty());
    assert!(parse_source_content("public class Tax { public int computeTax(int v) { return v; } }\n", "src/Tax.java", "java").functions.is_empty());
    assert!(parse_source_content("public class Service { public bool CheckLimit(int x) { return true; } }\n", "src/Service.cs", "csharp").functions.is_empty());

    // 2. AST Generics `<T>` & nested `>>` mutation immunity across Core-4 Rust/TS
    let rs_gen = r#"pub fn sync_batch<T: Ord>(cache: HashMap< String, Vec< T > >, count: usize) -> bool {
    let _bucket: HashMap< String, Vec< T > > = cache;
    if count >= 10 {
        return true;
    }
    false
}
"#;
    let rs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs_gen,
        Some("src/batch.rs"),
        Some("rust"),
        1,
        7,
        20,
    );
    assert!(!rs_muts.is_empty());
    assert!(
        rs_muts.iter().all(|m| m.line >= 3),
        "Rust `<T>` / `>>` generic lines must never be mutated: {:?}",
        rs_muts
    );

    let ts_gen = r#"export function mergeBuckets<T>(grid: Array< Array< T > >, count: number): boolean {
    const copy: Array< Array< T > > = grid;
    if (count >= 10) {
        return true;
    }
    return copy.length > 0;
}
"#;
    let ts_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        ts_gen,
        Some("src/grid.ts"),
        Some("typescript"),
        1,
        7,
        20,
    );
    assert!(!ts_muts.is_empty());
    assert!(
        ts_muts.iter().all(|m| m.line >= 3),
        "TypeScript `<T>` / `>>` generic lines must never be mutated: {:?}",
        ts_muts
    );

    // 3. 3-Tier Scoped Call-Graph Disambiguation across 3 colliding modules
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    fs::write(
        repo_root.join("src/ledger.py"),
        "def commit_entry(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/auth.py"),
        "def commit_entry(x: int) -> int:\n    return x + 2\n\ndef rotate_token(x: int) -> int:\n    return commit_entry(x)\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/audit.py"),
        "def commit_entry(x: int) -> int:\n    return x + 3\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/telemetry.py"),
        "def flush_telemetry(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/checkout.py"),
        "from src.ledger import commit_entry\n\ndef checkout_order(x: int) -> int:\n    return commit_entry(x) + flush_telemetry(x)\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/orphan.py"),
        "def orphan_caller(x: int) -> int:\n    return commit_entry(x)\n",
    )
    .unwrap();

    let graph = build_repo_graph_parallel(repo_root);
    assert!(graph.nodes.contains_key("FUNC:src/ledger.py::commit_entry"));
    assert!(graph.nodes.contains_key("FUNC:src/auth.py::commit_entry"));
    assert!(graph.nodes.contains_key("FUNC:src/audit.py::commit_entry"));

    let rotate_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:rotate_token" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert_eq!(
        rotate_calls,
        vec!["FUNC:src/auth.py::commit_entry"],
        "Tier 1 intra-file caller must target only src/auth.py::commit_entry"
    );

    let checkout_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:checkout_order" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert!(
        checkout_calls.contains(&"FUNC:src/ledger.py::commit_entry"),
        "Tier 2 explicit import must route checkout_order -> src/ledger.py::commit_entry: {:?}",
        checkout_calls
    );
    assert!(
        checkout_calls.contains(&"FUNC:flush_telemetry"),
        "Tier 3 unique global symbol flush_telemetry must still resolve: {:?}",
        checkout_calls
    );
    assert!(
        !checkout_calls.contains(&"FUNC:src/auth.py::commit_entry")
            && !checkout_calls.contains(&"FUNC:src/audit.py::commit_entry"),
        "Explicitly imported checkout_order must never leak edges to auth/audit: {:?}",
        checkout_calls
    );

    let orphan_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:orphan_caller" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert!(
        orphan_calls.is_empty(),
        "Ambiguous unimported call in orphan.py must produce zero false edges: {:?}",
        orphan_calls
    );
}

#[test]
fn test_init_ci_workflow_generation() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let ci_res = install_ci_workflow(root);
    assert_eq!(ci_res["status"], "success");
    let wf_content = fs::read_to_string(root.join(".github/workflows/rebut-gate.yml")).unwrap();
    assert!(wf_content.contains("uses: tensegral/rebut@v1"));
    assert!(wf_content.contains("fetch-depth: 0"));
    assert!(wf_content.contains("pull-requests: write"));
}

#[test]
fn test_governance_security_hooks_install_bash_nudge_and_role_firewall() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    RebutConfig::default().save(root).unwrap();
    let _ = install_hooks(root, "all");
    let claude_cfg = fs::read_to_string(root.join(".claude/settings.json")).unwrap();
    assert!(
        claude_cfg.contains("Write|Edit|MultiEdit|Bash"),
        "Claude PostToolUse hook must include Bash matcher: {}",
        claude_cfg
    );
    let cursor_cfg = fs::read_to_string(root.join(".cursor/hooks.json")).unwrap();
    assert!(
        cursor_cfg.contains("afterShellExecution"),
        "Cursor hooks.json must include afterShellExecution: {}",
        cursor_cfg
    );

    let pricing_v1 = "def calc_discount(amount: int) -> int:\n    if amount >= 100:\n        return amount - 10\n    return amount\n";
    fs::write(root.join("src/pricing.py"), pricing_v1).unwrap();
    fs::write(
        root.join("tests/test_pricing.py"),
        "from src.pricing import calc_discount\n\ndef test_discount():\n    assert calc_discount(100) == 90\n    assert calc_discount(99) == 99\n",
    )
    .unwrap();

    // PostToolUse tracks modified_files and emits Bash Test-Runner Nudge on raw pytest
    let post_edit = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_v1 }
    })
    .to_string();
    let _ = run_hook_event(root, "post-tool", &post_edit);

    let bash_pytest = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": "pytest tests/test_pricing.py -q" }
    })
    .to_string();
    let r_nudge = run_hook_event(root, "post-tool", &bash_pytest);
    assert_eq!(r_nudge.exit_code, 0);
    let nudge_ctx = r_nudge
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(
        nudge_ctx.contains("REBUT TEST GOVERNANCE NUDGE")
            && nudge_ctx.contains("FUNC:calc_discount"),
        "Raw pytest after production edit must emit governance nudge: {}",
        nudge_ctx
    );

    let bash_rebut = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": "rebut verify-proof --target FUNC:calc_discount --test tests/test_pricing.py --mutation-check" }
    })
    .to_string();
    let r_rebut_cmd = run_hook_event(root, "post-tool", &bash_rebut);
    assert_eq!(r_rebut_cmd.exit_code, 0);
    assert!(r_rebut_cmd.stdout_json.is_none());

    // Multi-Agent Role Firewall (architect / coder / verifier_blind / verifier)
    let arch_spec = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": "# spec" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &arch_spec).exit_code, 0);

    let arch_code = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": "def x(): pass\n" }
    })
    .to_string();
    let r_arch_block = run_hook_event(root, "pre-tool", &arch_code);
    assert_eq!(r_arch_block.exit_code, 2);
    assert_eq!(
        r_arch_block.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("ROLE_FIREWALL_VIOLATION")
    );

    let coder_test = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_pricing.py", "content": "assert True\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_test).exit_code, 2);

    let coder_spec = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": "# tamper" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_spec).exit_code, 2);

    let coder_src = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_v1 }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_src).exit_code, 0);

    let blind_read_src = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Read",
        "tool_input": { "file_path": "src/pricing.py" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_read_src).exit_code, 2);

    let blind_read_spec = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Read",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_read_spec).exit_code, 0);

    let blind_write_test = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_new_case.py", "content": "def test_ok():\n    assert calc_discount(100) == 90\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_write_test).exit_code, 0);

    let ver_read_src = serde_json::json!({
        "agent_role": "verifier",
        "tool_name": "Read",
        "tool_input": { "file_path": "src/pricing.py" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &ver_read_src).exit_code, 0);

    let ver_write_src = serde_json::json!({
        "agent_role": "verifier",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_v1 }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &ver_write_src).exit_code, 2);
}

#[test]
fn test_p0_1_role_gated_stop_hook_and_architect_allowlist() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src/billing")).unwrap();

    let src_code = "def charge(amount: int) -> int:\n    if amount <= 0:\n        return 0\n    return amount * 2\n";
    fs::write(root.join("src/billing/pay.py"), src_code).unwrap();
    fs::write(
        root.join("tests/test_pay.py"),
        "from src.billing.pay import charge\n\ndef test_charge():\n    assert charge(-1) == 0\n    assert charge(0) == 0\n    assert charge(5) == 10\n",
    )
    .unwrap();

    // 1. Expanded architect write allowlist in PreToolUse (`rebut.toml` is strictly human-only)
    for allowed in [
        "docs/specs/src/billing/pay.py.spec.md",
        "docs/architecture.md",
        ".env.example",
        "services/api/.env.example",
        ".agents/skills/helper/SKILL.md",
        "FACTORY.md",
        "README.md",
    ] {
        let payload = serde_json::json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": allowed, "content": "# doc\n" }
        })
        .to_string();
        assert_eq!(
            run_hook_event(root, "pre-tool", &payload).exit_code,
            0,
            "architect allowlist must allow write to {}",
            allowed
        );
    }
    for denied in ["src/billing/pay.py", "tests/test_pay.py", ".env"] {
        let payload = serde_json::json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": denied, "content": "x = 1\n" }
        })
        .to_string();
        let out = run_hook_event(root, "pre-tool", &payload);
        assert_eq!(out.exit_code, 2, "architect must block write to {}", denied);
        assert_eq!(
            out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("ROLE_FIREWALL_VIOLATION")
        );
    }
    let arch_toml = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "rebut.toml", "content": "[gate]\nmode = \"gradual\"\n" }
    })
    .to_string();
    let out_toml = run_hook_event(root, "pre-tool", &arch_toml);
    assert_eq!(out_toml.exit_code, 2, "rebut.toml is human-only");
    assert_eq!(
        out_toml.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("PROTECTED_GOVERNANCE_PATH")
    );

    let mut st = SessionState::load(root);
    SessionState::push_unique(&mut st.modified_files, "src/billing/pay.py");
    st.save(root).unwrap();

    // 2. architect & planner Stop pass cleanly
    let stop_arch = serde_json::json!({ "agent_role": "architect" }).to_string();
    assert_eq!(run_hook_event(root, "stop", &stop_arch).exit_code, 0);
    let stop_planner = serde_json::json!({ "agent_role": "planner" }).to_string();
    assert_eq!(run_hook_event(root, "stop", &stop_planner).exit_code, 0);

    // 3. coder / worker Stop checks code_guard only (passes without verify-proof, blocks on CODE_GUARD_CATCH)
    let stop_coder = serde_json::json!({ "agent_role": "coder" }).to_string();
    let stop_worker = serde_json::json!({ "agent_role": "worker" }).to_string();
    assert_eq!(run_hook_event(root, "stop", &stop_coder).exit_code, 0);
    assert_eq!(run_hook_event(root, "stop", &stop_worker).exit_code, 0);

    fs::write(
        root.join("src/billing/pay.py"),
        "def charge(amount: int) -> int:\n    # TODO: implement\n    if amount <= 0:\n        return 0\n    return amount * 2\n",
    )
    .unwrap();
    let r_coder_bad = run_hook_event(root, "stop", &stop_coder);
    assert_eq!(r_coder_bad.exit_code, 2);
    assert_eq!(
        r_coder_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("CODE_GUARD_CATCH")
    );
    fs::write(root.join("src/billing/pay.py"), src_code).unwrap();

    // 4. verifier_blind Stop checks assertions & REGRESSION_TEST_DROPPED
    let stop_blind = serde_json::json!({ "agent_role": "verifier_blind" }).to_string();
    SessionState::push_unique(&mut st.modified_files, "tests/test_pay.py");
    st.save(root).unwrap();
    assert_eq!(run_hook_event(root, "stop", &stop_blind).exit_code, 0);

    fs::write(
        root.join("tests/test_pay.py"),
        "def test_charge_empty():\n    x = 1 + 1\n",
    )
    .unwrap();
    let r_blind_weak = run_hook_event(root, "stop", &stop_blind);
    assert_eq!(r_blind_weak.exit_code, 2);
    assert_eq!(
        r_blind_weak.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("TEST_MISSING_ASSERTIONS")
    );
    fs::write(
        root.join("tests/test_pay.py"),
        "from src.billing.pay import charge\n\ndef test_charge():\n    assert charge(-1) == 0\n    assert charge(0) == 0\n    assert charge(5) == 10\n",
    )
    .unwrap();

    // 5. verifier Stop enforces MUTATION_PROOF_REQUIRED
    let stop_verifier = serde_json::json!({ "agent_role": "verifier" }).to_string();
    let r_ver_unverified = run_hook_event(root, "stop", &stop_verifier);
    assert_eq!(r_ver_unverified.exit_code, 2);
    assert_eq!(
        r_ver_unverified.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("MUTATION_PROOF_REQUIRED")
    );

    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:charge",
        "tests/test_pay.py",
        Some("src/billing/pay.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof.proof_grade, "TITANIUM");
    assert_eq!(run_hook_event(root, "stop", &stop_verifier).exit_code, 0);

    // 6. Unset / single REBUT_AGENT_ROLE preserves default single-agent behavior
    fs::write(
        root.join("src/billing/pay.py"),
        "def charge(amount: int) -> int:\n    if amount <= 0:\n        return 0\n    return amount * 2\n\ndef extra_unverified(v: int) -> int:\n    if v <= 0:\n        return 0\n    return v + 1\n",
    )
    .unwrap();
    let mut fresh_st = SessionState::load(root);
    SessionState::push_unique(&mut fresh_st.modified_files, "src/billing/pay.py");
    fresh_st.save(root).unwrap();
    let cli_default_stop = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["hook", "run", "--event", "stop", "--path"])
        .arg(root)
        .args(["--payload", "{}"])
        .env_remove("REBUT_AGENT_ROLE")
        .output()
        .unwrap();
    assert_eq!(cli_default_stop.status.code(), Some(2));
    let out_def: serde_json::Value = serde_json::from_slice(&cli_default_stop.stdout).unwrap();
    assert_eq!(out_def["code"], "MUTATION_PROOF_REQUIRED");
}

#[test]
fn test_p0_2_web_api_verify_proof_6_hop_and_entry_trap_probe() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/env")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    // 1. 6-hop static chain succeeds (`hop6 -> hop5 -> hop4 -> hop3 -> hop2 -> hop1 -> leaf_calc`),
    //    while unreachable `uncalled_leaf` fails as NONE.
    fs::write(
        root.join("src/chain.py"),
        r#"def leaf_calc(x: int) -> int:
    if x >= 10:
        return x + 5
    return x - 1

def hop1(x: int) -> int:
    return leaf_calc(x)

def hop2(x: int) -> int:
    return hop1(x)

def hop3(x: int) -> int:
    return hop2(x)

def hop4(x: int) -> int:
    return hop3(x)

def hop5(x: int) -> int:
    return hop4(x)

def hop6(x: int) -> int:
    return hop5(x)

def uncalled_leaf(x: int) -> int:
    return x + 1
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_chain.py"),
        "from src.chain import hop6\n\ndef test_hop6():\n    assert hop6(10) == 15\n    assert hop6(9) == 8\n",
    )
    .unwrap();

    let proof6 = MicroMutationGate::verify_proof(
        root,
        "FUNC:leaf_calc",
        "tests/test_chain.py",
        Some("src/chain.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof6.proof_status, "pass", "{}", proof6.message);
    assert_eq!(proof6.proof_grade, "TITANIUM");

    let proof_uncalled = MicroMutationGate::verify_proof(
        root,
        "FUNC:uncalled_leaf",
        "tests/test_chain.py",
        Some("src/chain.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof_uncalled.proof_status, "fail");
    assert_eq!(proof_uncalled.proof_grade, "NONE");

    // 2. Indirect HTTP route dispatch + caught exception returning HTTP 500 without printing __REBUT_PROBE__
    //    Also tests MutationSandbox copying nested `src/env/settings.py` cleanly!
    fs::write(root.join("src/env/settings.py"), "MIN_PRICE = 1\n").unwrap();
    let api_src = r#"from src.env.settings import MIN_PRICE

def create_item(payload: dict) -> dict:
    price = payload.get("price", 0)
    if price < MIN_PRICE:
        return {"status": 400, "ok": False}
    return {"status": 201, "ok": True}

ROUTES = {"POST /items": create_item}

class FakeTestClient:
    def __init__(self, routes, raise_server_exceptions=False):
        self.routes = routes
        self.raise_server_exceptions = raise_server_exceptions

    def post(self, path, json):
        handler = self.routes["POST " + path]
        try:
            return handler(json)
        except Exception:
            if self.raise_server_exceptions:
                raise
            # Swallow exception and emit HTTP 500 without __REBUT_PROBE__ in stdout/stderr
            return {"status": 500, "ok": False}
"#;
    fs::write(root.join("src/api.py"), api_src).unwrap();
    fs::write(
        root.join("tests/test_api.py"),
        r#"from src.api import ROUTES, FakeTestClient

client = FakeTestClient(ROUTES, raise_server_exceptions=False)

def test_create_item_endpoint():
    bad = client.post("/items", json={"price": 0})
    assert bad["status"] == 400
    assert bad["ok"] is False
    good = client.post("/items", json={"price": 10})
    assert good["status"] == 201
    assert good["ok"] is True
    edge = client.post("/items", json={"price": 1})
    assert edge["status"] == 201
    assert edge["ok"] is True
"#,
    )
    .unwrap();

    let api_proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:create_item",
        "tests/test_api.py",
        Some("src/api.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        api_proof.proof_status, "pass",
        "Entry-trap probe must confirm indirect/HTTP-500-caught handler: {}",
        api_proof.message
    );
    assert_eq!(api_proof.proof_grade, "TITANIUM");
    assert!(
        api_proof.message.contains("entry-trap probe"),
        "{}",
        api_proof.message
    );
    // Live working tree must remain untouched by entry-trap probe
    let disk_after = fs::read_to_string(root.join("src/api.py")).unwrap();
    assert_eq!(disk_after, api_src);
}

#[test]
fn test_p0_4_rebut_state_dir_isolation_per_seat_and_locking() {
    let dir = tempdir().unwrap();
    let workspace = dir.path();
    let repo = workspace.join("deliverable_repo");
    let ext_state = workspace.join("external_rebut_state");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(
        repo.join("src/math.py"),
        "def double_pos(x: int) -> int:\n    if x <= 0:\n        return 0\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_math.py"),
        "from src.math import double_pos\n\ndef test_double_pos():\n    assert double_pos(-1) == 0\n    assert double_pos(0) == 0\n    assert double_pos(4) == 8\n",
    )
    .unwrap();

    // 1. Run hook (coder seat) and verify-proof (verifier seat) with external REBUT_STATE_DIR
    let post_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/math.py", "content": "def double_pos(x: int) -> int:\n    return x * 2\n" }
    })
    .to_string();
    let hk = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_STATE_DIR", &ext_state)
        .env("REBUT_AGENT_ROLE", "coder")
        .env("REBUT_SEAT_ID", "seat_coder")
        .args(["hook", "run", "--event", "post-tool", "--path"])
        .arg(&repo)
        .args(["--payload", &post_payload])
        .output()
        .unwrap();
    assert!(hk.status.success(), "{}", String::from_utf8_lossy(&hk.stderr));

    let vp = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_STATE_DIR", &ext_state)
        .env("REBUT_AGENT_ROLE", "verifier")
        .env("REBUT_SEAT_ID", "seat_verifier")
        .args([
            "verify-proof",
            "--target",
            "FUNC:double_pos",
            "--test",
            "tests/test_math.py",
            "--file",
            "src/math.py",
            "--mutation-check",
            "--strict",
            "--path",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        vp.status.success(),
        "verify-proof failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&vp.stdout),
        String::from_utf8_lossy(&vp.stderr)
    );

    // Deliverable repo MUST NOT contain `.rebut/` or `docs/specs/`
    assert!(
        !repo.join(".rebut").exists(),
        ".rebut must NOT be created inside repo when REBUT_STATE_DIR is set"
    );
    assert!(
        !repo.join("docs/specs").exists(),
        "docs/specs must NOT be created inside repo when REBUT_STATE_DIR is set"
    );

    // External state MUST contain partitioned seat states, test_graph, and verified_targets with ast_sha256
    assert!(ext_state.join("session_state.seat_coder.json").is_file());
    assert!(ext_state.join("session_state.seat_verifier.json").is_file());
    assert!(ext_state.join("specs/test_graph.json").is_file());

    let coder_st: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(ext_state.join("session_state.seat_coder.json")).unwrap(),
    )
    .unwrap();
    assert!(
        coder_st["modified_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "src/math.py")
    );

    let ver_st: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(ext_state.join("session_state.seat_verifier.json")).unwrap(),
    )
    .unwrap();
    let vt_val = ver_st["verified_targets"]["src/math.py::double_pos"]
        .as_str()
        .unwrap_or("");
    assert!(
        vt_val.starts_with("TITANIUM:") && vt_val.len() > "TITANIUM:".len() + 16,
        "verified_targets must store GRADE:ast_sha256, got `{}`",
        vt_val
    );

    // 2. Without REBUT_STATE_DIR, ensure_rebut_gitignore writes .mutation.lock and session_state*.json
    fs::create_dir_all(repo.join(".rebut")).unwrap();
    fs::write(repo.join(".rebut/.gitignore"), "ast_index.json\n").unwrap();
    rebut::foundation::config::ensure_rebut_gitignore(&repo);
    let gi = fs::read_to_string(repo.join(".rebut/.gitignore")).unwrap();
    assert!(gi.contains(".mutation.lock"), "{}", gi);
    assert!(gi.contains("session_state*.json"), "{}", gi);

    // 3. Concurrent locked writes via atomic_write_locked do not corrupt target file
    let target_file = ext_state.join("concurrent_test.json");
    let repo_ref = &repo;
    std::thread::scope(|s| {
        for i in 0..8 {
            let tf = &target_file;
            s.spawn(move || {
                let body = format!("{{\"worker\": {}}}\n", i);
                rebut::foundation::fs_util::atomic_write_locked(repo_ref, ".conc_test.lock", tf, &body)
                    .unwrap();
            });
        }
    });
    let final_raw = fs::read_to_string(&target_file).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&final_raw).unwrap();
    assert!(parsed["worker"].as_u64().is_some());
}

#[test]
fn test_p0_5_standardized_proof_grades_and_silver_threshold() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/grades.py"),
        r#"def branchy(a: int, b: int) -> int:
    if a >= 10:
        a = a + 5
    if b <= 0:
        return a - 1
    return a + b

def noop_const(x: int) -> int:
    return x
"#,
    )
    .unwrap();

    fs::write(
        root.join("tests/test_zero_kill.py"),
        "from src.grades import branchy\n\ndef test_zero_kill():\n    assert isinstance(branchy(15, 2), int)\n",
    )
    .unwrap();
    let bronze_zero = MicroMutationGate::verify_proof(
        root,
        "FUNC:branchy",
        "tests/test_zero_kill.py",
        Some("src/grades.py"),
        true,
        4,
        None,
    );
    assert_eq!(bronze_zero.proof_grade, "BRONZE");
    assert_eq!(bronze_zero.proof_status, "fail");
    assert!(load_test_graph_store(root).bindings.is_empty());

    let bronze_nomut = MicroMutationGate::verify_proof(
        root,
        "FUNC:branchy",
        "tests/test_zero_kill.py",
        Some("src/grades.py"),
        false,
        4,
        None,
    );
    assert_eq!(bronze_nomut.proof_grade, "BRONZE");
    assert_eq!(bronze_nomut.proof_status, "fail");

    fs::write(
        root.join("tests/test_no_assert.py"),
        "from src.grades import noop_const\n\ndef test_noop():\n    noop_const(5)\n",
    )
    .unwrap();
    let bronze_no_assert = MicroMutationGate::verify_proof(
        root,
        "FUNC:noop_const",
        "tests/test_no_assert.py",
        Some("src/grades.py"),
        true,
        4,
        None,
    );
    assert_eq!(bronze_no_assert.proof_grade, "BRONZE");
    assert_eq!(bronze_no_assert.proof_status, "fail");

    // SILVER < 0.80 blocks Stop even after run_count >= 2 (legacy bypass deleted)
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::write(
        root.join("src/billing/silver_one.py"),
        "def calc_silver(a: int, b: int) -> int:\n    if a >= 10:\n        return a + 5\n    return b\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_partial_silver.py"),
        "from src.billing.silver_one import calc_silver\n\ndef test_partial():\n    assert calc_silver(12, 2) == 17\n    assert calc_silver(5, 2) == 2\n",
    )
    .unwrap();
    let s1 = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_silver",
        "tests/test_partial_silver.py",
        Some("src/billing/silver_one.py"),
        true,
        2,
        None,
    );
    assert_eq!(s1.proof_grade, "SILVER", "{}", s1.message);
    assert_eq!(s1.proof_status, "pass");

    let mut st = SessionState::load(root);
    SessionState::push_unique(&mut st.modified_files, "src/billing/silver_one.py");
    st.save(root).unwrap();
    let stop_payload = serde_json::json!({ "agent_role": "verifier" }).to_string();
    let stop_1 = run_hook_event(root, "stop", &stop_payload);
    assert_eq!(stop_1.exit_code, 2);

    let s2 = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_silver",
        "tests/test_partial_silver.py",
        Some("src/billing/silver_one.py"),
        true,
        2,
        None,
    );
    assert_eq!(s2.proof_grade, "SILVER");
    assert_eq!(load_test_graph_store(root).bindings[0].run_count, 2);
    assert_eq!(run_hook_event(root, "stop", &stop_payload).exit_code, 2);

    // >= 80% SILVER passes Stop immediately even on 1st run
    let dir2 = tempdir().unwrap();
    let root2 = dir2.path();
    fs::create_dir_all(root2.join("src/billing")).unwrap();
    fs::create_dir_all(root2.join("tests")).unwrap();
    fs::write(
        root2.join("src/billing/high_silver.py"),
        "def score_tier(x: int) -> int:\n    if x >= 10:\n        return x + 1\n    if x >= 5:\n        return x + 2\n    return 0\n",
    )
    .unwrap();
    fs::write(
        root2.join("tests/test_high_silver.py"),
        "from src.billing.high_silver import score_tier\n\ndef test_high_silver():\n    assert score_tier(11) == 12\n    assert score_tier(5) == 7\n    assert score_tier(0) == 0\n",
    )
    .unwrap();
    let s80 = MicroMutationGate::verify_proof(
        root2,
        "FUNC:score_tier",
        "tests/test_high_silver.py",
        Some("src/billing/high_silver.py"),
        true,
        5,
        None,
    );
    assert_eq!(s80.proof_grade, "SILVER", "{}", s80.message);
    assert!(s80.mutation_proof.as_ref().unwrap().mutation_score >= Some(0.80));
    let mut st2 = SessionState::load(root2);
    SessionState::push_unique(&mut st2.modified_files, "src/billing/high_silver.py");
    st2.save(root2).unwrap();
    assert_eq!(run_hook_event(root2, "stop", &stop_payload).exit_code, 0);
}

#[test]
fn test_p0_6_hard_role_enforcement_bash_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    fs::write(
        root.join("src/app.py"),
        "def calc(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_app.py"),
        "from src.app import calc\n\ndef test_calc():\n    assert calc(1) == 2\n",
    )
    .unwrap();

    // 1. Bash firewall for verifier_blind via CLI subprocess (including flag-bypass variants)
    for cmd in [
        "cat src/app.py",
        "cat -n src/app.py",
        "Get-Content src/app.py",
        "Get-Content -Path src/app.py",
        "Select-String -Pattern calc src/app.py",
        "Select-String -Path src/app.py -Pattern SECRET",
        "rg def src/",
        "echo x | rg -f src/app.py",
        "echo x | grep -n SECRET src/app.py",
        "git show HEAD:src/app.py",
        "python -c \"print(open('src/app.py').read())\"",
    ] {
        let p = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        })
        .to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
            .env("REBUT_AGENT_ROLE", "verifier_blind")
            .args(["hook", "run", "--event", "pre-tool", "--path"])
            .arg(root)
            .args(["--payload", &p])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "must block `{}`", cmd);
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["code"], "ROLE_FIREWALL_VIOLATION", "for `{}`: {}", cmd, j);
    }

    for allowed_cmd in ["cat tests/test_app.py", "pytest tests/test_app.py -q"] {
        let p = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": allowed_cmd }
        })
        .to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
            .env("REBUT_AGENT_ROLE", "verifier_blind")
            .args(["hook", "run", "--event", "pre-tool", "--path"])
            .arg(root)
            .args(["--payload", &p])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "must allow `{}`", allowed_cmd);
    }

    // 2. CLI role enforcement: worker blocked on test unbind; verifier_blind blocked on check-code & audit
    let coder_unbind = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_AGENT_ROLE", "worker")
        .args([
            "test",
            "unbind",
            "--target",
            "FUNC:calc",
            "--test",
            "tests/test_app.py",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    let unbind_json: serde_json::Value = serde_json::from_slice(&coder_unbind.stdout).unwrap();
    assert_eq!(unbind_json["code"], "ROLE_FIREWALL_VIOLATION");

    let blind_cc = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .args(["check-code", "--files", "src/app.py", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(blind_cc.status.code(), Some(1));

    let blind_aud = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .args(["audit", "list", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(blind_aud.status.code(), Some(1));

    // 3. CLI `rebut blind` always strips implementation body
    let blind_cli_ctx = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .args([
            "blind",
            "--target",
            "FUNC:calc",
            "--file",
            "src/app.py",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(blind_cli_ctx.status.success());
    let ctx_json: serde_json::Value = serde_json::from_slice(&blind_cli_ctx.stdout).unwrap();
    assert_eq!(ctx_json["blind_mode"], true);
    assert_eq!(ctx_json["source_code"], "");

    // 4. Live MCP subprocess under REBUT_AGENT_ROLE=verifier_blind cannot escalate via payload `agent_role`
    let mut child = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .args(["mcp", "serve", "--full", "--path"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "rebut_blind",
                    "arguments": {
                        "agent_role": "architect",
                        "target": "FUNC:calc",
                        "file": "src/app.py"
                    }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "rebut_blind",
                    "arguments": {
                        "target": "FUNC:calc",
                        "file": "src/app.py"
                    }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "rebut_verify",
                    "arguments": { "fast": true }
                }
            })
        );
        stdin.write_all(reqs.as_bytes()).unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let stdout_s = String::from_utf8_lossy(&mcp_out.stdout);
    let resp_lines: Vec<serde_json::Value> = stdout_s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resp_lines.len(), 3);
    assert_eq!(resp_lines[0]["result"]["isError"], true);
    let inner1: serde_json::Value =
        serde_json::from_str(resp_lines[0]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner1["code"], "ROLE_FIREWALL_VIOLATION");
    let inner2: serde_json::Value =
        serde_json::from_str(resp_lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner2["blind_mode"], true);
    assert_eq!(inner2["source_code"], "");
    assert_eq!(resp_lines[2]["result"]["isError"], true);
    let inner3: serde_json::Value =
        serde_json::from_str(resp_lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner3["code"], "ROLE_FIREWALL_VIOLATION");
}

#[test]
fn test_p1_7_ast_parser_upgrades_and_index_invalidation() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();

    // 1. Python decorated_definition, async def -> ReturnType, Depends(...), Pydantic BaseModel fields
    let py_api = r#"from pydantic import BaseModel
from src.deps import get_db

class ItemIn(BaseModel):
    name: str
    price: float

class ItemOut(BaseModel):
    id: int

@app.post("/items")
async def create_item(req: ItemIn, db = Depends(get_db)) -> ItemOut:
    return ItemOut(id=1)
"#;
    fs::write(root.join("src/deps.py"), "def get_db():\n    return None\n").unwrap();
    fs::write(root.join("src/routes.py"), py_api).unwrap();

    let parsed_py = parse_source_content(py_api, "src/routes.py", "python");
    let create_fn = parsed_py
        .functions
        .iter()
        .find(|f| f.name == "create_item")
        .unwrap();
    assert!(
        create_fn.signature.starts_with("async def create_item(")
            && create_fn.signature.ends_with("-> ItemOut"),
        "signature={}",
        create_fn.signature
    );
    assert_eq!(create_fn.start, 12, "start line must point to async def");
    assert!(create_fn.calls.iter().any(|c| c.contains("post")), "{:?}", create_fn.calls);
    assert!(create_fn.calls.iter().any(|c| c == "get_db"), "{:?}", create_fn.calls);
    assert!(create_fn.uses.iter().any(|u| u == "ItemIn"), "{:?}", create_fn.uses);
    assert!(create_fn.uses.iter().any(|u| u == "ItemOut"), "{:?}", create_fn.uses);

    // 2. Brace languages: TS constructor, interface fields, route callbacks (TS/Go/Rust)
    let ts_src = r#"export interface OrderReq {
    id: string;
    total: number;
}
export class Svc {
    constructor(seed: number) {}
    compute(v: number): number { return v + 1; }
}
app.get("/health", (req, res) => {
    return res.status(200);
});
"#;
    fs::write(root.join("src/service.ts"), ts_src).unwrap();
    let parsed_ts = parse_source_content(ts_src, "src/service.ts", "typescript");
    let ts_names: Vec<&str> = parsed_ts.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(ts_names.contains(&"Svc.constructor"), "{:?}", ts_names);
    assert!(ts_names.contains(&"Svc.compute"), "{:?}", ts_names);
    assert!(ts_names.contains(&"route:GET:/health"), "{:?}", ts_names);

    let go_src = r#"package main
func handlePay() {}
func register(mux *Mux) {
    mux.HandleFunc("/pay", handlePay)
}
"#;
    let parsed_go = parse_source_content(go_src, "src/main.go", "go");
    let reg_fn = parsed_go
        .functions
        .iter()
        .find(|f| f.name == "register")
        .unwrap();
    assert!(reg_fn.calls.contains(&"handlePay".to_string()), "{:?}", reg_fn.calls);

    let rs_src = r#"pub struct Item { pub id: u64 }
pub fn list_items() {}
pub fn router() {
    Router::new().route("/items", get(list_items));
}
"#;
    let parsed_rs = parse_source_content(rs_src, "src/lib.rs", "rust");
    let router_fn = parsed_rs
        .functions
        .iter()
        .find(|f| f.name == "router")
        .unwrap();
    assert!(
        router_fn.calls.contains(&"list_items".to_string()),
        "{:?}",
        router_fn.calls
    );

    // 3. Graph: Pydantic/TS interface field summaries + File --(imports)--> File + ast_index.json mtime/len invalidation
    let graph = build_repo_graph_parallel(root);
    let item_in_node = graph.nodes.get("CLASS:ItemIn").unwrap();
    assert!(
        item_in_node
            .signature
            .as_deref()
            .unwrap_or("")
            .starts_with("fields: "),
        "{:?}",
        item_in_node.signature
    );
    let order_req_node = graph.nodes.get("CLASS:OrderReq").unwrap();
    assert!(
        order_req_node
            .signature
            .as_deref()
            .unwrap_or("")
            .starts_with("fields: "),
        "{:?}",
        order_req_node.signature
    );
    assert!(
        graph.edges.iter().any(|e| {
            e.src == "FILE:src/routes.py"
                && e.dst == "FILE:src/deps.py"
                && e.relation == "imports"
        }),
        "Expected File --(imports)--> File edge, got {:?}",
        graph.edges
    );

    // Populate ast_index.json via extract_blind_context
    let _ = extract_blind_context(root, Some("FUNC:create_item"), None, None);
    let idx_raw = fs::read_to_string(root.join(".rebut/ast_index.json")).unwrap();
    let idx_json: serde_json::Value = serde_json::from_str(&idx_raw).unwrap();
    assert_eq!(idx_json["schema_version"], "1.1");
    assert!(idx_json["files"]["src/deps.py"]["mtime_ns"].as_u64().is_some());
    assert!(idx_json["files"]["src/deps.py"]["len"].as_u64().is_some());

    // Modify src/deps.py (changes len & mtime) -> cache invalidates and resolves newly added `fresh_dep_helper`
    fs::write(
        root.join("src/deps.py"),
        "def get_db():\n    return None\n\ndef fresh_dep_helper():\n    return 42\n",
    )
    .unwrap();
    let ctx_new = extract_blind_context(root, Some("FUNC:fresh_dep_helper"), None, None);
    assert_eq!(ctx_new.status, "success");
    assert_eq!(ctx_new.source_file, "src/deps.py");

    // 4. Pass 2 class-qualified matching: FUNC:ClassA.process must NOT match ClassB.process
    fs::write(
        root.join("src/classes.py"),
        "class ClassB:\n    def process(self) -> int:\n        return 1\n",
    )
    .unwrap();
    let parsed_cls = parse_source_content(
        &fs::read_to_string(root.join("src/classes.py")).unwrap(),
        "src/classes.py",
        "python",
    );
    assert!(
        rebut::analyzers::ast_index::find_matching_function(&parsed_cls.functions, "FUNC:ClassA.process")
            .is_none(),
        "ClassA.process must never match ClassB.process"
    );
    assert!(
        rebut::analyzers::ast_index::find_matching_function(&parsed_cls.functions, "FUNC:ClassB.process")
            .is_some()
    );
}

#[test]
fn test_p1_9_audit_ledger_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/payment")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/payment/bill.py"),
        "def pay(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_bill.py"),
        "from src.payment.bill import pay\n\ndef test_pay():\n    assert pay(3) == 6\n",
    )
    .unwrap();

    // 1. Governance block -> HOOK_BLOCKED
    let write_gov = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "rebut.toml", "content": "[gate]\nmode=\"gradual\"\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &write_gov).exit_code, 2);

    // 2. Role block -> ROLE_FIREWALL_VIOLATION
    let bad_role = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_bill.py", "content": "assert True\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &bad_role).exit_code, 2);

    // 3. Mutation proof -> MUTATION_PROOF_RECORDED
    let _ = MicroMutationGate::verify_proof(
        root,
        "FUNC:pay",
        "tests/test_bill.py",
        Some("src/payment/bill.py"),
        true,
        4,
        None,
    );

    // 4. Check JSONL ledger & CLI `rebut audit list` / `rebut audit report --markdown --out`
    let ledger = root.join(".rebut/audit_events.jsonl");
    assert!(ledger.is_file());
    let list_out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["audit", "list", "--role", "coder", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["count"], 2);

    let report_path = root.join("audit_summary.md");
    let rep_out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["audit", "report", "--markdown", "--out"])
        .arg(&report_path)
        .args(["--path"])
        .arg(root)
        .output()
        .unwrap();
    assert!(rep_out.status.success());
    let md = fs::read_to_string(&report_path).unwrap();
    assert!(md.starts_with("# Governance & Mutation Proof Summary"), "{}", md);
    assert!(md.contains("HOOK_BLOCKED"), "{}", md);
    assert!(md.contains("ROLE_FIREWALL_VIOLATION"), "{}", md);
    assert!(md.contains("MUTATION_PROOF_RECORDED"), "{}", md);
    assert!(md.contains("TITANIUM"), "{}", md);

    // 5. MCP tool `rebut_audit_report`
    let (mcp_rep, mcp_err) = dispatch_mcp_tool(
        root,
        "rebut_audit_report",
        &serde_json::json!({ "markdown": true }),
    );
    assert!(!mcp_err);
    assert!(mcp_rep["events_count"].as_u64().unwrap_or(0) >= 3);
    assert!(
        mcp_rep["markdown"]
            .as_str()
            .unwrap_or("")
            .starts_with("# Governance & Mutation Proof Summary")
    );
}

#[test]
fn test_p1_11_crlf_paths_noisy_dirs_and_toml_warnings() {
    let lf_src = "def add(x: int) -> int:\n    # doc note\n    return x + 1\n";
    let crlf_src = "def add(x: int) -> int:\r\n    # different comment\r\n\r\n    return x + 1\r\n";
    assert_eq!(
        rebut::foundation::text::normalized_ast_sha256(lf_src, "python"),
        rebut::foundation::text::normalized_ast_sha256(crlf_src, "python")
    );

    assert!(is_noisy_dir("env", "env"));
    assert!(is_noisy_dir("build", "build"));
    assert!(!is_noisy_dir("env", "src/env"));
    assert!(!is_noisy_dir("build", "internal/build"));
    assert!(!is_noisy_dir("dist", "app/dist"));

    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/env")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    let new_abs = root.join("src/new_pkg/sub_mod.py");
    let sanitized = sanitize_repo_relative_path(root, &new_abs.to_string_lossy());
    assert_eq!(sanitized.as_deref(), Some("src/new_pkg/sub_mod.py"));
    assert!(sanitize_repo_relative_path(root, "../escape.py").is_none());

    fs::write(
        root.join("src/env/cfg.py"),
        "def load_port() -> int:\n    return 8080\n",
    )
    .unwrap();
    let lf_test = "from src.env.cfg import load_port\n\ndef test_port():\n    assert load_port() == 8080\n";
    fs::write(root.join("tests/test_cfg.py"), lf_test).unwrap();

    let port_proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:load_port",
        "tests/test_cfg.py",
        Some("src/env/cfg.py"),
        true,
        4,
        None,
    );
    assert_eq!(port_proof.proof_grade, "NO_MUTANTS", "{}", port_proof.message);
    assert_eq!(port_proof.proof_status, "pass");
    let h_lf = load_test_graph_store(root).bindings[0]
        .test_file_sha256
        .clone();

    fs::write(root.join("tests/test_cfg.py"), lf_test.replace('\n', "\r\n")).unwrap();
    let _ = MicroMutationGate::verify_proof(
        root,
        "FUNC:load_port",
        "tests/test_cfg.py",
        Some("src/env/cfg.py"),
        true,
        4,
        None,
    );
    let h_crlf = load_test_graph_store(root).bindings[0]
        .test_file_sha256
        .clone();
    assert_eq!(h_lf, h_crlf, "test_file_sha256 must normalize CRLF -> LF");

    // Invalid rebut.toml fails closed in load_strict and emits warning in load_diagnostic
    fs::write(root.join("rebut.toml"), "[gate\nbroken_toml = ").unwrap();
    assert!(RebutConfig::load_strict(root).is_err());
    let (_, warn) = RebutConfig::load_diagnostic(root);
    assert!(
        warn.as_deref().unwrap_or("").contains("Invalid rebut.toml syntax"),
        "Expected invalid toml warning, got: {:?}",
        warn
    );
}

#[test]
fn test_p1_12_cli_strict_and_fail_on_error_flags() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/leaf.py"),
        "def leaf_compute(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 3\n",
    )
    .unwrap();
    fs::write(
        root.join("src/bad_code.py"),
        "def magic_calc(x: int) -> float:\n    # TODO: implement magic\n    return x * 0.137\n",
    )
    .unwrap();
    let check_nonstrict = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["check-code", "--files", "src/bad_code.py", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(check_nonstrict.status.code(), Some(0));

    let check_strict = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["check-code", "--files", "src/bad_code.py", "--strict", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(check_strict.status.code(), Some(1));

    fs::write(
        root.join("tests/test_leaf_weak.py"),
        "from src.leaf import leaf_compute\n\ndef test_weak():\n    assert isinstance(leaf_compute(5), int)\n",
    )
    .unwrap();
    let vp_nonstrict = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "verify-proof",
            "--target",
            "FUNC:leaf_compute",
            "--test",
            "tests/test_leaf_weak.py",
            "--file",
            "src/leaf.py",
            "--mutation-check",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(vp_nonstrict.status.code(), Some(0));

    let vp_strict = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "verify-proof",
            "--target",
            "FUNC:leaf_compute",
            "--test",
            "tests/test_leaf_weak.py",
            "--file",
            "src/leaf.py",
            "--mutation-check",
            "--fail-on-error",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(vp_strict.status.code(), Some(1));
}
