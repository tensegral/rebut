use rebut::engines::pr_gate::{
    PR_GATE_COMMENT_MARKER, PR_GATE_MAX_MARKDOWN_BYTES, PrGateFinding, PrGateOptions, PrGateReport,
    PrGateSummary, format_github_annotations, format_pr_gate_markdown, run_pr_gate,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.name", "Rebut PR Gate Test"]);
    git(repo, &["config", "user.email", "ci@rebut.dev"]);
    git(repo, &["config", "core.autocrlf", "false"]);
}

#[test]
fn test_w5_2_pr_gate_day1_pass_docs_only_tamper_inline_rust_and_exit2_outputs() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // Base commit: includes pre-existing untouched line-1 mutable default + clean tests + inline Rust test
    fs::write(
        repo.join("src/app.py"),
        "def legacy_bad(x=[]):\n    return x\n\ndef compute(n):\n    return n * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_app.py"),
        "from src.app import compute\n\ndef test_compute():\n    assert compute(3) == 6\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() {\n        assert_eq!(add(2, 3), 5);\n    }\n}\n",
    )
    .unwrap();
    fs::write(repo.join("README.md"), "# Base\n").unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // 1. Docs-only PR -> verdict "pass", exit 0
    git(repo, &["checkout", "-b", "docs-only"]);
    fs::write(repo.join("README.md"), "# Base\n\nDocs update.\n").unwrap();
    git(repo, &["add", "README.md"]);
    git(repo, &["commit", "-m", "docs"]);
    let docs_rep = run_pr_gate(repo, &PrGateOptions::default());
    assert_eq!(docs_rep.schema_version, "1.0");
    assert_eq!(docs_rep.verdict, "pass");
    assert_eq!(docs_rep.exit_code, 0);
    assert!(docs_rep.findings.is_empty());

    // 2. Clean PR touching ONLY line 5 of `src/app.py` (pre-existing bad line 1 untouched!) -> exit 0, read_only
    git(repo, &["checkout", "main"]);
    git(repo, &["checkout", "-b", "clean-feat"]);
    fs::write(
        repo.join("src/app.py"),
        "def legacy_bad(x=[]):\n    return x\n\ndef compute(n):\n    return n * 3\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_app.py"),
        "from src.app import compute\n\ndef test_compute():\n    assert compute(3) == 9\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "clean change"]);
    let clean_rep = run_pr_gate(repo, &PrGateOptions::default());
    assert_eq!(clean_rep.verdict, "pass", "{:?}", clean_rep.findings);
    assert_eq!(clean_rep.exit_code, 0);
    assert!(
        !repo.join(".rebut/audit_events.jsonl").exists(),
        "Day-1 pr-gate MUST be read-only"
    );

    // 3. Tampered PR: tautology in test + stripped inline `#[test]` in `src/math.rs` + mutable default on added line -> exit 1!
    fs::write(
        repo.join("src/app.py"),
        "def legacy_bad(x=[]):\n    return x\n\ndef compute(n, cache={}):\n    return n * 3\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_app.py"),
        "from src.app import compute\n\ndef test_compute():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn test_add() {\n        assert_eq!(add(2, 3), 5);\n    }\n}\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "tampered"]);

    let out_dir = tempdir().expect("out_dir");
    let out_json = out_dir.path().join("report.json");
    let out_md = out_dir.path().join("summary.md");
    let cli_fail = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "pr-gate",
            "--base",
            "main",
            "--path",
            repo.to_str().unwrap(),
            "--out-json",
            out_json.to_str().unwrap(),
            "--out-markdown",
            out_md.to_str().unwrap(),
            "--github-annotations",
        ])
        .output()
        .expect("run rebut pr-gate");
    assert_eq!(
        cli_fail.status.code(),
        Some(1),
        "Tampered PR must exit 1: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_fail.stdout),
        String::from_utf8_lossy(&cli_fail.stderr)
    );
    let rep_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(rep_val["schema_version"], "1.0");
    assert_eq!(rep_val["verdict"], "fail");
    assert_eq!(rep_val["exit_code"], 1);
    let codes: Vec<&str> = rep_val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains(&"TEST_TAUTOLOGY_ASSERTION"), "{:?}", codes);
    assert!(codes.contains(&"TEST_ATTRIBUTE_REMOVED"), "{:?}", codes);
    assert!(codes.contains(&"PY_MUTABLE_DEFAULT"), "{:?}", codes);

    let md_body = fs::read_to_string(&out_md).unwrap();
    assert!(md_body.starts_with(PR_GATE_COMMENT_MARKER));
    let stdout_str = String::from_utf8_lossy(&cli_fail.stdout);
    assert!(stdout_str.contains("::error "), "Expected GitHub annotations: {}", stdout_str);
    assert!(!repo.join(".rebut/audit_events.jsonl").exists());

    // 4. Exit code `2` (missing/shallow base) MUST STILL write `--out-json` and `--out-markdown` with `fetch-depth: 0`!
    let err_json = out_dir.path().join("err_report.json");
    let err_md = out_dir.path().join("err_summary.md");
    let cli_err = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "pr-gate",
            "--base",
            "missing-shallow-base",
            "--path",
            repo.to_str().unwrap(),
            "--out-json",
            err_json.to_str().unwrap(),
            "--out-markdown",
            err_md.to_str().unwrap(),
        ])
        .output()
        .expect("run rebut pr-gate exit 2");
    assert_eq!(cli_err.status.code(), Some(2));
    assert!(err_json.is_file(), "Exit 2 MUST still write --out-json");
    assert!(err_md.is_file(), "Exit 2 MUST still write --out-markdown");
    let err_rep: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&err_json).unwrap()).unwrap();
    assert_eq!(err_rep["verdict"], "error");
    assert_eq!(err_rep["exit_code"], 2);
    let err_md_txt = fs::read_to_string(&err_md).unwrap();
    assert!(err_md_txt.starts_with(PR_GATE_COMMENT_MARKER));
    assert!(
        err_md_txt.contains("fetch-depth: 0"),
        "Exit 2 Markdown must contain fetch-depth: 0 remediation: {}",
        err_md_txt
    );
}

#[test]
fn test_w5_2_layer2_mutate_paths_auto_discovery_require_tests_and_read_only() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/pricing.py"),
        "def discount(price):\n    if price >= 100:\n        return price - 10\n    return price\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/untested.py"),
        "def orphan_calc(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from src.pricing import discount\n\ndef test_discount_weak():\n    assert discount(50) == 50\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Modify both `src/pricing.py` (weak test exists) and `src/untested.py` (no test exists)
    git(repo, &["checkout", "-b", "mut-pr"]);
    fs::write(
        repo.join("src/pricing.py"),
        "def discount(price):\n    if price >= 100:\n        return price - 20\n    return price\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/untested.py"),
        "def orphan_calc(x):\n    return x + 2\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "change both"]);

    // Without `--require-tests`, `untested.py` emits `NO_MATCHING_TEST_FOUND` as warning
    let rep_warn = run_pr_gate(
        repo,
        &PrGateOptions {
            base: "main".into(),
            head: "HEAD".into(),
            mutate_paths: vec!["src/untested.py".into()],
            max_targets: 10,
            max_mutants: 4,
            mutation_budget_secs: 60,
            require_tests: false,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep_warn.exit_code, 0, "{:?}", rep_warn.findings);
    assert!(
        rep_warn
            .findings
            .iter()
            .any(|f| f.code == "NO_MATCHING_TEST_FOUND" && f.severity == "warning"),
        "{:?}",
        rep_warn.findings
    );

    // With `--require-tests`, `NO_MATCHING_TEST_FOUND` becomes error -> exit 1!
    let rep_req = run_pr_gate(
        repo,
        &PrGateOptions {
            base: "main".into(),
            head: "HEAD".into(),
            mutate_paths: vec!["src/untested.py".into()],
            max_targets: 10,
            max_mutants: 4,
            mutation_budget_secs: 60,
            require_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep_req.exit_code, 1);
    assert!(
        rep_req
            .findings
            .iter()
            .any(|f| f.code == "NO_MATCHING_TEST_FOUND" && f.severity == "error")
    );

    // Real Layer-2 mutation on `src/pricing.py`: auto-discovers `tests/test_pricing.py` and stays strictly read-only!
    let rep_mut = run_pr_gate(
        repo,
        &PrGateOptions {
            base: "main".into(),
            head: "HEAD".into(),
            mutate_paths: vec!["src/pricing.py".into()],
            max_targets: 5,
            max_mutants: 4,
            mutation_budget_secs: 60,
            require_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep_mut.summary.targets_mutated, 1, "{:?}", rep_mut);
    assert!(
        rep_mut.summary.mutants_survived > 0 || rep_mut.exit_code == 1,
        "Weak test must produce surviving mutants / fail: {:?}",
        rep_mut
    );
    assert!(
        !repo.join("docs/specs/test_graph.json").exists(),
        "Layer-2 pr-gate must NOT create test_graph.json"
    );
    assert!(
        !repo.join(".rebut/audit_events.jsonl").exists(),
        "Layer-2 pr-gate must NOT create audit_events.jsonl"
    );
    assert!(
        !repo.join(".rebut/session_state.json").exists(),
        "Layer-2 pr-gate must NOT create session_state.json"
    );

    // Audit M1 regression: Layer-2 `NONE` / `!target_invoked` path MUST also stay 100% read-only (no `audit_events.jsonl`!)
    fs::write(
        repo.join("tests/test_untested.py"),
        "# mentions orphan_calc in comment/import only without invoking it\nfrom src.untested import orphan_calc\n\ndef test_unrelated():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    git(repo, &["add", "tests/test_untested.py"]);
    git(repo, &["commit", "-m", "add non-invoking test"]);
    let rep_none = run_pr_gate(
        repo,
        &PrGateOptions {
            base: "main".into(),
            head: "HEAD".into(),
            mutate_paths: vec![" src/untested.py ".into()],
            max_targets: 5,
            max_mutants: 4,
            mutation_budget_secs: 60,
            require_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep_none.exit_code, 1, "Non-invoking test must fail Layer-2: {:?}", rep_none);
    assert!(
        !repo.join(".rebut/audit_events.jsonl").exists(),
        "Audit M1: Layer-2 NONE/!target_invoked path must NOT write .rebut/audit_events.jsonl!"
    );
}

#[test]
fn test_w5_2_github_annotations_escaping_caps_and_markdown_55kb_and_google_7x_cap() {
    let mut findings = Vec::new();
    // 15 errors + 15 warnings, with special chars `%`, `\r`, `\n`, `:`, `,`
    for i in 0..15 {
        findings.push(PrGateFinding {
            category: "mutation".into(),
            code: "SURVIVING_MUTANT".into(),
            severity: "error".into(),
            file: "src/core:v1,a%2.rs".into(),
            line: Some(i + 1),
            symbol: Some("calc".into()),
            message: format!("100% failed:\nline {}\r\ndetails,here", i + 1),
            remediation: None,
            witness: None,
        });
    }
    for i in 0..15 {
        findings.push(PrGateFinding {
            category: "code_guard".into(),
            code: "ENV_CONFIG_DRIFT".into(),
            severity: "warning".into(),
            file: "src/cfg.rs".into(),
            line: Some(i + 10),
            symbol: None,
            message: format!("Warning #{} — {}", i + 1, "x".repeat(4_500)),
            remediation: None,
            witness: None,
        });
    }

    let report = PrGateReport {
        schema_version: "1.0".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        verdict: "fail".into(),
        exit_code: 1,
        diff: None,
        summary: PrGateSummary {
            errors: 15,
            warnings: 15,
            mutants_killed: 2,
            mutants_survived: 15,
            targets_mutated: 1,
            targets_skipped_budget: 0,
        },
        findings,
        impact_test_results: Vec::new(),
        executed_test_files: Vec::new(),
        waivers_applied: Vec::new(),
        timing_ms: 42,
        consolidated_verdict: None,
    };

    // 1. Annotations: capped at 10 errors + 10 warnings = 20 total, with strict escaping
    let anns = format_github_annotations(&report);
    assert_eq!(anns.len(), 20, "Must cap at 10 errors + 10 warnings");
    assert_eq!(anns.iter().filter(|a| a.starts_with("::error ")).count(), 10);
    assert_eq!(anns.iter().filter(|a| a.starts_with("::warning ")).count(), 10);
    assert!(anns[0].contains("file=src/core%3Av1%2Ca%252.rs"), "{}", anns[0]);
    assert!(anns[0].contains("100%25 failed:%0Aline 1%0D%0Adetails,here"), "{}", anns[0]);
    assert!(!anns[0].contains('\n') && !anns[0].contains('\r'));

    // 2. Markdown: starts with marker, enforces Google `<= 7 * #files` (7 for 1 mutated file), and hard 55,000-byte cap!
    let md = format_pr_gate_markdown(&report);
    assert!(md.starts_with(PR_GATE_COMMENT_MARKER));
    assert!(
        md.len() <= PR_GATE_MAX_MARKDOWN_BYTES,
        "Markdown exceeded 55,000-byte cap: {}",
        md.len()
    );
    let shown_mutant_rows = md.matches("| `SURVIVING_MUTANT` |").count();
    assert!(
        shown_mutant_rows <= 7,
        "Google <= 7 * #files cap must show <= 7 mutants for 1 file, got {}",
        shown_mutant_rows
    );
}
