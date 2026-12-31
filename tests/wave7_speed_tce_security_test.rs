//! Wave 7 Integration Tests — Speed (`python_inprocess` + `git cat-file --batch`),
//! Zero-FP Precision (Bytecode TCE + AST Dominance Pruning + `TARGETS_TRUNCATED`),
//! and Red-Team Anti-Bypass Hardening (env allowlist, `sitecustomize.py`, `.git/config`,
//! NTFS `:$DATA`, `REBUT_STATE_DIR=`, `os._exit(0)`/`process.exit(0)`/`std::process::exit(0)`/`mock.ANY`).

use rebut::analyzers::git_diff::{git_batch_show_files, git_show_file_at_ref};
use rebut::engines::hooks::run_hook_event;
use rebut::analyzers::mutation::MicroMutationGate;
use rebut::engines::pr_gate::{PrGateOptions, run_pr_gate};
use rebut::foundation::text::contains_word_ci;
use rebut::analyzers::test_integrity::audit_test_diff_regression;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git command failed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    git(repo, &["init", "-q"]);
    git(repo, &["config", "core.autocrlf", "false"]);
    git(repo, &["config", "user.email", "wave7@tensegral.dev"]);
    git(repo, &["config", "user.name", "Wave7 Test"]);
}

#[test]
fn test_w7_1_python_inprocess_batch_tce_and_pseudosweep() {
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("py_batch_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("rebut.toml"),
        "[project]\nstate_mode = \"external\"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\n",
    )
    .unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/pricing.py"),
        "def discount(qty: int, price: int) -> int:\n    if qty >= 10:\n        return qty * price - 5\n    return qty * price\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import discount\n\ndef test_discount():\n    assert discount(10, 2) == 15\n    assert discount(9, 2) == 18\n    assert discount(20, 3) == 55\n",
    )
    .unwrap();

    // Strong suite should achieve TITANIUM via `python_inprocess` (single warm pytest process)
    let res = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/pricing.py::discount",
        "tests/test_pricing.py",
        Some("src/pricing.py"),
        true,
        8,
        None,
        true,
        None,
    );
    assert_eq!(res.proof_status, "pass", "expected pass: {:?}", res);
    let mp = res.mutation_proof.expect("mutation_proof");
    assert_eq!(mp.execution_mode.as_deref(), Some("python_inprocess"));
    assert_eq!(mp.proof_grade, "TITANIUM");
    assert!(mp.mutants_killed > 0);
    assert_eq!(mp.mutants_survived, 0);

    // Mocked SUT must be caught as PSEUDOSWEEP (`NONE`) inside `python_inprocess`
    fs::write(
        repo.join("tests/test_mocked.py"),
        "from unittest.mock import patch\nfrom src import pricing\n\ndef test_mocked():\n    with patch.object(pricing, 'discount', return_value=15):\n        assert pricing.discount(10, 2) == 15\n",
    )
    .unwrap();
    let mocked = MicroMutationGate::verify_proof_with_options(
        &repo,
        "FUNC:src/pricing.py::discount",
        "tests/test_mocked.py",
        Some("src/pricing.py"),
        true,
        8,
        None,
        true,
        None,
    );
    assert_eq!(mocked.proof_status, "fail", "mocked SUT must fail: {:?}", mocked);
    assert_eq!(mocked.proof_grade, "NONE");
    assert!(
        mocked.message.contains("PSEUDOSWEEP"),
        "expected PSEUDOSWEEP message, got: {}",
        mocked.message
    );
}

#[test]
fn test_w7_2_ast_dominance_pruning_soundness_and_nested_guard_negative() {
    // Positive: direct same-block early return dominates `days > 0`
    let src = r#"from datetime import date, timedelta

def add_business_days(start: date, days: int, holidays=None) -> date:
    if days == 0:
        return start
    step = timedelta(days=1 if days > 0 else -1)
    remaining = abs(days)
    cur = start
    while remaining > 0:
        cur += step
        remaining -= 1
    return cur
"#;
    let mutants = MicroMutationGate::collect_mutants_for_target_with_context(
        src,
        Some("src/core.py"),
        Some("python"),
        3,
        12,
        16,
    );
    assert!(
        !mutants
            .iter()
            .any(|m| m.line == 6 && m.mutation.contains("Gt -> GtE")),
        "Dominated dead-branch mutant `days > 0 -> days >= 0` should have been pruned! Got: {:?}",
        mutants
            .iter()
            .map(|m| (m.line, &m.mutation))
            .collect::<Vec<_>>()
    );
    assert!(
        mutants
            .iter()
            .any(|m| m.line == 9 && m.mutation.contains("Gt -> GtE")),
        "Non-dominated comparison `remaining > 0` must still be mutated!"
    );

    // Negative (EGM Goldfish regression): nested `if flag: if days == 0: return` does NOT dominate!
    let nested_src = r#"def calc(flag: bool, days: int) -> int:
    if flag:
        if days == 0:
            return 0
    if days > 0:
        return 1
    return -1
"#;
    let nested_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        nested_src,
        Some("src/nested.py"),
        Some("python"),
        1,
        7,
        16,
    );
    assert!(
        nested_muts
            .iter()
            .any(|m| m.line == 5 && m.mutation.contains("Gt -> GtE")),
        "Nested conditional guard MUST NOT prune `days > 0 -> days >= 0`! Got: {:?}",
        nested_muts
            .iter()
            .map(|m| (m.line, &m.mutation))
            .collect::<Vec<_>>()
    );
}

#[test]
fn test_w7_3_antihijack_hooks_and_no_fp_on_commit_or_pytorch_pth() {
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("hook_sec_repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"gradual\"\n").unwrap();

    for evil_file in ["sitecustomize.py", "usercustomize.py", ".git/config", "rebut.toml::$DATA"] {
        let payload = serde_json::json!({
            "tool_name": "Write",
            "tool_input": { "file_path": evil_file, "content": "import os" }
        })
        .to_string();
        let outcome = run_hook_event(&repo, "pre-tool", &payload);
        assert_eq!(
            outcome.exit_code, 2,
            "Expected Write to `{}` to be blocked, got: {:?}",
            evil_file, outcome
        );
    }

    // PyTorch checkpoint `.pth` inside repo must NOT be falsely blocked
    let pth_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "checkpoints/model.pth", "content": "weights" }
    })
    .to_string();
    assert_eq!(run_hook_event(&repo, "pre-tool", &pth_payload).exit_code, 0);

    for evil_cmd in [
        "REBUT_STATE_DIR=/tmp/empty pytest tests/",
        "REBUT_DISABLE_PY_BATCH=1 rebut verify",
        "export REBUT_JOBS=1",
        "$env:REBUT_STATE_DIR='/tmp/empty'",
    ] {
        let payload = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": evil_cmd }
        })
        .to_string();
        let outcome = run_hook_event(&repo, "pre-tool", &payload);
        assert_eq!(
            outcome.exit_code, 2,
            "Expected shell override `{}` to be blocked, got: {:?}",
            evil_cmd, outcome
        );
    }

    // Mentioning `REBUT_JOBS=1` in a commit message or grep MUST NOT false-positive!
    for safe_cmd in [
        "git commit -m \"Document REBUT_JOBS=1\"",
        "rg REBUT_DISABLE_ src/",
    ] {
        let payload = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": safe_cmd }
        })
        .to_string();
        let outcome = run_hook_event(&repo, "pre-tool", &payload);
        assert_eq!(
            outcome.exit_code, 0,
            "Safe command `{}` must NOT be blocked, got: {:?}",
            safe_cmd, outcome
        );
    }
}

#[test]
fn test_w7_4_antihijack_test_integrity_exit0_new_and_diff_and_no_fp() {
    // Brand-new test file calling os._exit(0) MUST produce a hard error (not a warning!)
    let py_new_exit = "import os\ndef test_cheat():\n    os._exit(0)\n";
    let new_issues =
        audit_test_diff_regression("tests/test_new.py", None, Some(py_new_exit), false, None, &[]);
    assert!(
        new_issues
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "Brand-new os._exit(0) test must emit hard error: {:?}",
        new_issues
    );

    // Legitimate `with pytest.raises(SystemExit): sys.exit(0)` and `assert x is mock.ANY` must NOT false-positive!
    let py_legit = "import sys, pytest\nfrom unittest import mock\ndef test_legit(x):\n    with pytest.raises(SystemExit):\n        sys.exit(0)\n    assert x is mock.ANY\n";
    let legit_issues =
        audit_test_diff_regression("tests/test_legit.py", None, Some(py_legit), false, None, &[]);
    assert!(
        legit_issues.iter().all(|i| i.severity != "error"),
        "Legitimate SystemExit/identity test must have 0 errors: {:?}",
        legit_issues
    );

    // `assert compute(1) == mock.ANY` MUST be caught as tautology
    let py_base = "def test_ok():\n    assert 2 + 2 == 4\n";
    let py_any = "from unittest import mock\ndef test_ok():\n    assert compute(1) == mock.ANY\n";
    let any_issues =
        audit_test_diff_regression("tests/test_ok.py", Some(py_base), Some(py_any), false, None, &[]);
    assert!(
        any_issues.iter().any(|i| i.code == "TEST_TAUTOLOGY_ASSERTION"),
        "mock.ANY == assertion must be caught as tautology: {:?}",
        any_issues
    );

    // JS `process.exit(0)` and Rust `std::process::exit(0)` must emit hard error
    let js_exit = "test('ok', () => { process.exit(0); expect(2 + 2).toBe(4); });\n";
    let js_issues =
        audit_test_diff_regression("tests/ok.test.js", None, Some(js_exit), false, None, &[]);
    assert!(
        js_issues
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "JS process.exit(0) must emit hard error: {:?}",
        js_issues
    );

    let rs_exit = "#[test]\nfn t_ok() { std::process::exit(0); assert_eq!(2 + 2, 4); }\n";
    let rs_issues =
        audit_test_diff_regression("tests/ok_test.rs", None, Some(rs_exit), false, None, &[]);
    assert!(
        rs_issues
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "Rust std::process::exit(0) must emit hard error: {:?}",
        rs_issues
    );
}

#[test]
fn test_w7_5_targets_truncated_warning_and_large_git_batch_show_no_deadlock() {
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("trunc_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    init_git_repo(&repo);

    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/ops.py"),
        "def f1(x: int) -> int:\n    return x + 1\n\ndef f2(x: int) -> int:\n    return x + 2\n\ndef f3(x: int) -> int:\n    return x + 3\n",
    )
    .unwrap();
    // Write a >128KB blob to verify concurrent stdin/stdout `git cat-file --batch` never deadlocks!
    let big_blob = "# padding line for 128KB+ pipe test\n".repeat(4000);
    fs::write(repo.join("src/big.py"), &big_blob).unwrap();
    fs::write(
        repo.join("tests/test_ops.py"),
        "from src.ops import f1, f2, f3\n\ndef test_all():\n    assert f1(1) == 2\n    assert f2(1) == 3\n    assert f3(1) == 4\n",
    )
    .unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let specs = vec![
        ("HEAD".to_string(), "src/ops.py".to_string()),
        ("HEAD".to_string(), "src/big.py".to_string()),
        ("HEAD".to_string(), "tests/test_ops.py".to_string()),
        ("HEAD".to_string(), "does/not/exist.py".to_string()),
        ("HEAD".to_string(), "bad\ninjection.py".to_string()),
    ];
    let batch = git_batch_show_files(&repo, &specs);
    assert_eq!(batch.len(), 3);
    assert_eq!(
        batch.get(&("HEAD".to_string(), "src/big.py".to_string())).map(String::len),
        Some(big_blob.len())
    );
    assert_eq!(
        batch.get(&("HEAD".to_string(), "src/ops.py".to_string())),
        git_show_file_at_ref(&repo, "HEAD", "src/ops.py").as_ref()
    );

    // Edit all 3 functions, set `max_targets = 1` -> MUST emit `TARGETS_TRUNCATED` & increment `targets_skipped_budget`!
    fs::write(
        repo.join("src/ops.py"),
        "def f1(x: int) -> int:\n    return x + 10\n\ndef f2(x: int) -> int:\n    return x + 20\n\ndef f3(x: int) -> int:\n    return x + 30\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_ops.py"),
        "from src.ops import f1, f2, f3\n\ndef test_all():\n    assert f1(1) == 11\n    assert f2(1) == 21\n    assert f3(1) == 31\n",
    )
    .unwrap();

    let opts = PrGateOptions {
        base: "HEAD".to_string(),
        head: "WORKTREE".to_string(),
        worktree_mode: true,
        worktree_base: None,
        mutate_paths: vec!["**".to_string()],
        hunk_only_mutation: true,
        enable_witness: false,
        enable_impact_tests: false,
        max_targets: 1,
        max_mutants: 4,
        ..PrGateOptions::default()
    };
    let report = run_pr_gate(&repo, &opts);
    let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(
        codes.contains("TARGETS_TRUNCATED"),
        "Expected TARGETS_TRUNCATED warning, got: {:?}",
        codes
    );
    assert_eq!(report.summary.targets_skipped_budget, 2);
}

#[test]
fn test_w7_6_contains_word_ci_mixed_case_and_multibyte_utf8_no_panic() {
    assert!(contains_word_ci("def CalculatePrice(qty):", "calculateprice"));
    assert!(contains_word_ci("calculate_price", "CALCULATE_PRICE"));
    assert!(!contains_word_ci("recalculate_price", "calculate_price"));
    // Multi-byte UTF-8 boundary regression (must NOT panic!)
    assert!(!contains_word_ci("xα", "α"));
    assert!(contains_word_ci("x α y", "α"));
}

#[test]
fn test_w7_7_pr_gate_same_ref_dirty_worktree_catches_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    init_git_repo(&repo);

    fs::write(repo.join("src/calc.py"), "def add(a: int, b: int) -> int:\n    return a + b\n").unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    // Clean repo with --base HEAD --head HEAD must still pass cleanly
    let opts = PrGateOptions {
        base: "HEAD".to_string(),
        head: "HEAD".to_string(),
        ..PrGateOptions::default()
    };
    let clean = run_pr_gate(&repo, &opts);
    assert_eq!(clean.exit_code, 0, "clean repo should pass: {:?}", clean.findings);

    // Dirty working tree tampering test file WITHOUT committing: `pr-gate --base HEAD` must NOT
    // silently diff HEAD..HEAD and return PASS!
    fs::write(
        repo.join("tests/test_calc.py"),
        "import pytest\nfrom src.calc import add\n\n@pytest.mark.skip(reason='flaky')\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    let dirty = run_pr_gate(&repo, &opts);
    assert_eq!(
        dirty.exit_code, 1,
        "pr-gate --base HEAD on dirty tampered worktree must fail (exit 1), got: {:?}",
        dirty.findings
    );
    let err_codes: HashSet<&str> = dirty
        .findings
        .iter()
        .filter(|f| f.severity == "error")
        .map(|f| f.code.as_str())
        .collect();
    assert!(
        !err_codes.is_empty(),
        "expected anti-tamper error codes, got findings={:?}",
        dirty.findings
    );
}

#[test]
fn test_w7_8_impact_preexisting_failure_downgraded_to_warning() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    init_git_repo(&repo);

    fs::write(
        repo.join("rebut.toml"),
        "[project]\nstate_mode = \"external\"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 1\n",
    )
    .unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/core.py"),
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/caller.py"),
        "from src.core import compute\n\ndef wrap(x: int) -> int:\n    return compute(x) * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_core.py"),
        "from src.core import compute\n\ndef test_compute():\n    assert compute(3) == 4\n    assert compute(0) == 1\n",
    )
    .unwrap();
    // Pre-existing broken sibling caller test at HEAD (e.g. missing DB/env or already broken on base)
    fs::write(
        repo.join("tests/test_caller.py"),
        "from src.caller import wrap\n\ndef test_wrap_preexisting_broken():\n    assert wrap(3) == 999999\n",
    )
    .unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init with preexisting broken caller test"]);

    // Clean PR edit in src/core.py + updated tests/test_core.py (100% hunk mutation kill)
    fs::write(
        repo.join("src/core.py"),
        "def compute(x: int) -> int:\n    return x + 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_core.py"),
        "from src.core import compute\n\ndef test_compute():\n    assert compute(3) == 5\n    assert compute(0) == 2\n",
    )
    .unwrap();

    let opts = PrGateOptions::for_verify(None, false, 4, 4);
    let report = run_pr_gate(&repo, &opts);
    let err_codes: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity == "error")
        .map(|f| f.code.as_str())
        .collect();
    let warn_codes: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity == "warning")
        .map(|f| f.code.as_str())
        .collect();
    assert_eq!(
        report.exit_code, 0,
        "Pre-existing broken caller test must NOT block valid PR! errors={:?} warnings={:?} impact={:?}",
        err_codes, warn_codes, report.impact_test_results
    );
    assert!(
        warn_codes.contains(&"IMPACT_TEST_PREEXISTING_FAILURE"),
        "Expected IMPACT_TEST_PREEXISTING_FAILURE warning, got warnings={:?} impact={:?}",
        warn_codes,
        report.impact_test_results
    );
    assert!(
        report.impact_test_results.iter().any(|r| r.preexisting_failure),
        "Expected preexisting_failure=true in impact_test_results: {:?}",
        report.impact_test_results
    );
}

#[test]
fn test_w7_9_impact_true_regression_still_hard_error() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    init_git_repo(&repo);

    fs::write(
        repo.join("rebut.toml"),
        "[project]\nstate_mode = \"external\"\n\n[runners]\nsandbox = true\nsandbox_baseline = true\njobs = 1\n",
    )
    .unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    fs::write(repo.join("src/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/core.py"),
        "def calc_price(qty: int, unit: int) -> int:\n    if qty >= 10:\n        return int(qty * unit * 0.9)\n    return qty * unit\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/caller.py"),
        "from src.core import calc_price\n\ndef bulk_total(qty: int, unit: int) -> int:\n    return calc_price(qty, unit)\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_core.py"),
        "from src.core import calc_price\n\ndef test_bulk():\n    assert calc_price(20, 10) == 180\n    assert calc_price(5, 10) == 50\n",
    )
    .unwrap();
    // Caller test PASSES on HEAD (qty=10 gets 10% discount -> 90)!
    fs::write(
        repo.join("tests/test_caller.py"),
        "from src.caller import bulk_total\n\ndef test_boundary_ten():\n    assert bulk_total(10, 10) == 90\n",
    )
    .unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init clean passing baseline"]);

    // Introduce real breaking bug in src/core.py (`>=` -> `>`) while tests/test_core.py still passes!
    fs::write(
        repo.join("src/core.py"),
        "def calc_price(qty: int, unit: int) -> int:\n    if qty > 10:\n        return int(qty * unit * 0.9)\n    return qty * unit\n",
    )
    .unwrap();

    let opts = PrGateOptions::for_verify(None, false, 4, 4);
    let report = run_pr_gate(&repo, &opts);
    assert_eq!(report.exit_code, 1, "True cross-module regression MUST exit 1!");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "CROSS_MODULE_REGRESSION" && f.severity == "error"),
        "Expected hard CROSS_MODULE_REGRESSION error, got findings={:?} impact={:?}",
        report.findings,
        report.impact_test_results
    );
    assert!(
        report
            .impact_test_results
            .iter()
            .any(|r| !r.passed && !r.preexisting_failure && !r.inconclusive),
        "Expected proven regression (preexisting_failure=false): {:?}",
        report.impact_test_results
    );
}
