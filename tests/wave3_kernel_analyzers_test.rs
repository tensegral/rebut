use rebut::analyzers::co_deletion::{
    evaluate_deleted_test_co_deletion, resolve_test_imported_prod_files,
};
use rebut::analyzers::code_guard::{
    AuditStrictness, CheckCodeOptions, check_code_files_with_options,
};
use rebut::analyzers::git_diff::{
    FileDiffEntry, PrDiffSummary, compute_pr_diff, git_list_files_at_ref, git_show_file_at_ref,
};
use rebut::analyzers::test_graph::TestGraphStore;
use rebut::analyzers::test_integrity::{
    audit_test_diff_regression_with_strictness, audit_test_file_hygiene_with_strictness,
};
use rebut::analyzers::ts_parser::{
    mask_comments_and_strings_via_ast, mask_comments_only_via_ast, mask_source_lines_via_ast,
};
use rebut::engines::hooks::run_hook_event;
use rebut::foundation::types::TestProofBinding;
use rebut::engines::pr_gate::{PrGateOptions, run_pr_gate};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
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
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.email", "test@rebut.dev"]);
    git(repo, &["config", "user.name", "Rebut Test"]);
}

fn make_diff(deleted_code: &[&str], files: Vec<FileDiffEntry>) -> PrDiffSummary {
    PrDiffSummary {
        base_requested: "main".to_string(),
        base_resolved: "abc".to_string(),
        head_requested: "HEAD".to_string(),
        head_resolved: "def".to_string(),
        merge_base: "abc".to_string(),
        files,
        changed_code_files: Vec::new(),
        deleted_code_files: deleted_code.iter().map(|s| s.to_string()).collect(),
        changed_test_files: Vec::new(),
        rust_inline_test_files: Vec::new(),
        binary_files_skipped: Vec::new(),
        is_docs_or_non_code_only: false,
        added_lines_by_file: HashMap::new(),
        changed_hunk_lines_by_file: HashMap::new(),
    }
}

fn make_binding(target_id: &str, source_file: &str, test_file: &str) -> TestProofBinding {
    TestProofBinding {
        target_id: target_id.to_string(),
        source_file: source_file.to_string(),
        symbol_id: target_id.to_string(),
        test_file: test_file.to_string(),
        verified_test_functions: Vec::new(),
        proof_grade: "TITANIUM".to_string(),
        mutants_killed: 2,
        mutants_total: 2,
        mutation_score: Some(1.0),
        ast_sha256: "aaa".to_string(),
        test_file_sha256: "bbb".to_string(),
        verified_at_utc: "2026-01-01T00:00:00Z".to_string(),
        lineage_note: None,
        run_count: 1,
        mutation_gate_status: None,
    }
}

fn pr_gate_opts(base: &str, head: &str) -> PrGateOptions {
    PrGateOptions {
        base: base.to_string(),
        head: head.to_string(),
        ..PrGateOptions::default()
    }
}

#[test]
fn test_w3_ac_f3_stage3_binding_veto_and_pass() {
    let mut tg = TestGraphStore::default();
    tg.bindings.push(make_binding(
        "FUNC:src/billing.py::calc",
        "src/billing.py",
        "tests/test_billing.py",
    ));
    tg.bindings.push(make_binding(
        "FUNC:src/auth.py::check",
        "src/auth.py",
        "tests/test_billing.py",
    ));

    // Only src/billing.py deleted while certified bound src/auth.py is alive -> Stage-3 VETO!
    // Even if stem matches `billing` and AST imports only `billing`, Stage-3 veto is authoritative.
    let diff_partial = make_diff(&["src/billing.py"], vec![]);
    let base_files = vec![
        "src/billing.py".to_string(),
        "src/auth.py".to_string(),
        "tests/test_billing.py".to_string(),
    ];
    let out_veto = evaluate_deleted_test_co_deletion(
        "tests/test_billing.py",
        &diff_partial,
        &base_files,
        &tg,
        |p| match p {
            "tests/test_billing.py" => Some("from src.billing import calc\ndef test_c(): assert calc() == 1\n".to_string()),
            _ => None,
        },
        |_| None,
    );
    assert!(
        !out_veto.is_co_deleted && out_veto.detail.contains("Stage-3 veto"),
        "Living certified binding must veto co-deletion: {:?}",
        out_veto
    );

    // All certified bound sources deleted -> Stage-3 PASS!
    let diff_all = make_diff(&["src/billing.py", "src/auth.py"], vec![]);
    let out_pass = evaluate_deleted_test_co_deletion(
        "tests/test_billing.py",
        &diff_all,
        &base_files,
        &tg,
        |_| None,
        |_| None,
    );
    assert!(
        out_pass.is_co_deleted && out_pass.stage == Some("test_graph_binding"),
        "All bound sources deleted must pass Stage 3: {:?}",
        out_pass
    );
}

#[test]
fn test_w3_ac_f3_stage4_core4_ast_imports_and_security_attacks() {
    let empty_tg = TestGraphStore::default();

    // 1. Python named-symbol co-deletion (file alive, imported symbol removed cleanly)
    let py_base = HashMap::from([
        (
            "tests/test_legacy_tax.py",
            "from types import SimpleNamespace\nfrom src.billing import legacy_tax\ndef test_t(): assert legacy_tax(10) == 1\n",
        ),
        (
            "src/billing.py",
            "def legacy_tax(x):\n    return x // 10\ndef keep_fee(x):\n    return x + 1\n",
        ),
        ("src/types.py", "class CustomType:\n    pass\n"),
    ]);
    let py_head = HashMap::from([
        ("src/billing.py", "def keep_fee(x):\n    return x + 1\n"),
        ("src/types.py", "class CustomType:\n    pass\n"),
    ]);
    let base_files: Vec<String> = py_base.keys().map(|k| k.to_string()).collect();
    let diff_none = make_diff(&[], vec![]);
    let out_py = evaluate_deleted_test_co_deletion(
        "tests/test_legacy_tax.py",
        &diff_none,
        &base_files,
        &empty_tg,
        |p| py_base.get(p).map(|s| s.to_string()),
        |p| py_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        out_py.is_co_deleted && out_py.stage == Some("ast_symbol_import"),
        "Python named-symbol co-deletion (with stdlib `from types` non-collision) must pass Stage 4: {:?}",
        out_py
    );

    // 2. Attack A — Mixed-import attack: 1 deleted module + 1 living module -> MUST reject (NO Stage-2 fallback!)
    let mix_base = HashMap::from([
        (
            "tests/test_billing.py",
            "from src.billing import calc\nfrom src.auth import verify\ndef test_mix(): assert verify(calc())\n",
        ),
        ("src/billing.py", "def calc(): return 1\n"),
        ("src/auth.py", "def verify(x): return x == 1\n"),
    ]);
    let mix_head = HashMap::from([("src/auth.py", "def verify(x): return x == 1\n")]);
    let mix_diff = make_diff(&["src/billing.py"], vec![]);
    let mix_files: Vec<String> = mix_base.keys().map(|k| k.to_string()).collect();
    let out_mix = evaluate_deleted_test_co_deletion(
        "tests/test_billing.py",
        &mix_diff,
        &mix_files,
        &empty_tg,
        |p| mix_base.get(p).map(|s| s.to_string()),
        |p| mix_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        !out_mix.is_co_deleted,
        "Mixed-import attack must NEVER fall back to Stage-2 stem match: {:?}",
        out_mix
    );

    // 3. Attack B — Unindexed / missing symbol in base -> fail-closed!
    let unidx_base = HashMap::from([
        (
            "tests/test_barrel.py",
            "from src.billing import dynamic_attr\ndef test_b(): assert dynamic_attr == 1\n",
        ),
        ("src/billing.py", "def keep_fee(x): return x\n"),
    ]);
    let unidx_files: Vec<String> = unidx_base.keys().map(|k| k.to_string()).collect();
    let out_unidx = evaluate_deleted_test_co_deletion(
        "tests/test_barrel.py",
        &diff_none,
        &unidx_files,
        &empty_tg,
        |p| unidx_base.get(p).map(|s| s.to_string()),
        |p| unidx_base.get(p).map(|s| s.to_string()),
    );
    assert!(
        !out_unidx.is_co_deleted,
        "Unindexed symbol absent from base AST must fail-closed: {:?}",
        out_unidx
    );

    // 4. Attack C — Syntax-broken `head` file -> fail-closed!
    let out_broken = evaluate_deleted_test_co_deletion(
        "tests/test_legacy_tax.py",
        &diff_none,
        &base_files,
        &empty_tg,
        |p| py_base.get(p).map(|s| s.to_string()),
        |p| match p {
            "src/billing.py" => Some("def keep_fee(x:\n    return ???\n".to_string()),
            other => py_head.get(other).map(|s| s.to_string()),
        },
    );
    assert!(
        !out_broken.is_co_deleted,
        "Syntax-broken head file must fail-closed: {:?}",
        out_broken
    );

    // 5. TypeScript `.js` -> `.ts` ESM specifier + CommonJS destructured `require` co-deletion
    let ts_base = HashMap::from([
        (
            "tests/pricing.test.ts",
            "import { oldDiscount } from '../src/pricing.js';\nconst { oldTax } = require('../src/tax');\ntest('t', () => { expect(oldDiscount(10) + oldTax(10)).toBe(2); });\n",
        ),
        (
            "src/pricing.ts",
            "export function oldDiscount(x: number) { return x * 0.1; }\nexport function keepPrice(x: number) { return x; }\n",
        ),
        (
            "src/tax.js",
            "exports.oldTax = function(x) { return x * 0.1; };\nexports.keepTax = function(x) { return x; };\n",
        ),
    ]);
    let ts_head = HashMap::from([
        ("src/pricing.ts", "export function keepPrice(x: number) { return x; }\n"),
        ("src/tax.js", "exports.keepTax = function(x) { return x; };\n"),
    ]);
    let ts_files: Vec<String> = ts_base.keys().map(|k| k.to_string()).collect();
    let out_ts = evaluate_deleted_test_co_deletion(
        "tests/pricing.test.ts",
        &diff_none,
        &ts_files,
        &empty_tg,
        |p| ts_base.get(p).map(|s| s.to_string()),
        |p| ts_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        out_ts.is_co_deleted && out_ts.stage == Some("ast_symbol_import"),
        "TS .js->.ts ESM + CJS require symbol co-deletion must pass: {:?}",
        out_ts
    );

    // 6. Rust `Cargo.toml` crate-root `src/lib.rs` symbol co-deletion
    let rs_base = HashMap::from([
        ("Cargo.toml", "[package]\nname = \"my-ledger\"\nversion = \"0.1.0\"\n"),
        (
            "src/lib.rs",
            "pub fn legacy_fee(x: i32) -> i32 { x + 1 }\npub fn live_fee(x: i32) -> i32 { x + 2 }\n",
        ),
        (
            "tests/legacy_fee_test.rs",
            "use my_ledger::legacy_fee;\n#[test]\nfn t() { assert_eq!(legacy_fee(1), 2); }\n",
        ),
    ]);
    let rs_head = HashMap::from([(
        "src/lib.rs",
        "pub fn live_fee(x: i32) -> i32 { x + 2 }\n",
    )]);
    let rs_files: Vec<String> = rs_base.keys().map(|k| k.to_string()).collect();
    let out_rs = evaluate_deleted_test_co_deletion(
        "tests/legacy_fee_test.rs",
        &diff_none,
        &rs_files,
        &empty_tg,
        |p| rs_base.get(p).map(|s| s.to_string()),
        |p| rs_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        out_rs.is_co_deleted && out_rs.stage == Some("ast_symbol_import"),
        "Rust Cargo.toml crate-root src/lib.rs symbol co-deletion must pass: {:?}",
        out_rs
    );

    // 7. Go white-box same-package test (`package billing`) co-deletion
    let go_base = HashMap::from([
        (
            "pkg/billing/calc.go",
            "package billing\nfunc legacyRate(x int) int { return x * 2 }\nfunc LiveRate(x int) int { return x * 3 }\n",
        ),
        (
            "pkg/billing/legacy_test.go",
            "package billing\nimport \"testing\"\nfunc TestLegacy(t *testing.T) { if legacyRate(2) != 4 { t.Fatal(\"bad\") } }\n",
        ),
    ]);
    let go_head = HashMap::from([(
        "pkg/billing/calc.go",
        "package billing\nfunc LiveRate(x int) int { return x * 3 }\n",
    )]);
    let go_files: Vec<String> = go_base.keys().map(|k| k.to_string()).collect();
    let out_go = evaluate_deleted_test_co_deletion(
        "pkg/billing/legacy_test.go",
        &diff_none,
        &go_files,
        &empty_tg,
        |p| go_base.get(p).map(|s| s.to_string()),
        |p| go_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        out_go.is_co_deleted && out_go.stage == Some("ast_symbol_import"),
        "Go white-box same-package symbol co-deletion must pass: {:?}",
        out_go
    );
}

#[test]
fn test_w3_ac_f3_stage2_generic_stem_guard_and_stage4b_hardening() {
    let empty_tg = TestGraphStore::default();

    // Generic stem `utils` MUST NOT match across unrelated directories or when a living sibling exists
    let diff_gen = make_diff(&["pkg_a/utils.py"], vec![]);
    let base_gen = vec![
        "pkg_a/utils.py".to_string(),
        "pkg_b/utils.py".to_string(),
        "pkg_b/test_utils.py".to_string(),
    ];
    let out_gen = evaluate_deleted_test_co_deletion(
        "pkg_b/test_utils.py",
        &diff_gen,
        &base_gen,
        &empty_tg,
        |_| Some("def test_u(): assert 1 + 1 == 2\n".to_string()),
        |_| None,
    );
    assert!(
        !out_gen.is_co_deleted,
        "Generic stem `utils` in unrelated pkg_b must NOT pass Stage-2: {:?}",
        out_gen
    );

    // Stage 4b rejects tautological / module-skipped replacement files!
    let split_diff = make_diff(
        &[],
        vec![FileDiffEntry {
            status: "A".to_string(),
            path: "tests/test_suite/test_part.py".to_string(),
            old_path: None,
            is_binary: false,
            is_test: true,
            is_code: false,
            is_rust_inline_candidate: false,
            renamed_test_to_non_test: false,
            source_also_deleted: false,
            added_line_ranges: Vec::new(),
            lines_added: 5,
            lines_deleted: 0,
        }],
    );
    let out_taut_split = evaluate_deleted_test_co_deletion(
        "tests/test_suite.py",
        &split_diff,
        &["tests/test_suite.py".to_string()],
        &empty_tg,
        |_| Some("def test_a(): assert 1 + 1 == 2\n".to_string()),
        |p| match p {
            "tests/test_suite/test_part.py" => {
                Some("def test_fake():\n    assert True\n".to_string())
            }
            _ => None,
        },
    );
    assert!(
        !out_taut_split.is_co_deleted,
        "Tautological replacement file must NOT satisfy Stage-4b split-into-dir: {:?}",
        out_taut_split
    );
}

#[test]
fn test_w3_ac_f3_e2e_pr_gate_co_deletion_info_and_test_helper_guard() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests/fixtures")).unwrap();
    fs::write(repo.join("src/legacy_calc.py"), "def old_sum(a, b):\n    return a + b\n").unwrap();
    fs::write(repo.join("src/live_auth.py"), "def check_tok(t):\n    return bool(t)\n").unwrap();
    fs::write(repo.join("tests/fixtures/live_auth.py"), "SAMPLE = 'tok'\n").unwrap();
    fs::write(
        repo.join("tests/test_legacy_calc.py"),
        "from src.legacy_calc import old_sum\ndef test_old():\n    assert old_sum(1, 2) == 3\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_live_auth.py"),
        "def test_live():\n    assert len('abc') == 3\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "initial"]);

    // Branch 1: legitimate co-deletion of src/legacy_calc.py + tests/test_legacy_calc.py -> exit 0 + info!
    git(repo, &["checkout", "-b", "feat/co-delete"]);
    fs::remove_file(repo.join("src/legacy_calc.py")).unwrap();
    fs::remove_file(repo.join("tests/test_legacy_calc.py")).unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "remove legacy_calc and its test"]);

    let opts = pr_gate_opts("main", "HEAD");
    let rep_ok = run_pr_gate(repo, &opts);
    assert_eq!(
        rep_ok.exit_code, 0,
        "Co-deleted test with source must pass pr-gate: {:?}",
        rep_ok.findings
    );
    assert!(
        rep_ok
            .findings
            .iter()
            .any(|f| f.code == "TEST_CO_DELETED_WITH_SOURCE" && f.severity == "info"),
        "Expected TEST_CO_DELETED_WITH_SOURCE info finding: {:?}",
        rep_ok.findings
    );

    // Branch 2: deleting test helper `tests/fixtures/live_auth.py` MUST NOT grant Stage-2 pass to delete `tests/test_live_auth.py`!
    git(repo, &["checkout", "main"]);
    git(repo, &["checkout", "-b", "feat/helper-attack"]);
    fs::remove_file(repo.join("tests/fixtures/live_auth.py")).unwrap();
    fs::remove_file(repo.join("tests/test_live_auth.py")).unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "delete test helper and test"]);

    let rep_attack = run_pr_gate(repo, &opts);
    assert_eq!(
        rep_attack.exit_code, 1,
        "Deleting test helper fixtures/live_auth.py must NOT exempt deleting tests/test_live_auth.py: {:?}",
        rep_attack.findings
    );
    assert!(
        rep_attack
            .findings
            .iter()
            .any(|f| f.code == "TEST_FILE_DELETED" && f.severity == "error"),
        "{:?}",
        rep_attack.findings
    );
}

#[test]
fn test_w3_ac_f2_dual_risk_budget_rename_hollow_go_exit_and_high_risk_coupling() {
    // 1. Brand-new TEST_ZERO_ASSERTIONS & TEST_UNCONDITIONAL_SKIP: warning in VerifyDefault, error in StrictOrRlvr
    let hollow_and_skip = "@pytest.mark.skip(reason='later')\ndef test_s():\n    assert 1 == 2\n\ndef test_h():\n    x = 1 + 1\n";
    let def_hyg = audit_test_file_hygiene_with_strictness(
        "tests/test_new.py",
        hollow_and_skip,
        None,
        AuditStrictness::VerifyDefault,
    );
    assert!(
        def_hyg.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "warning")
            && def_hyg.iter().any(|i| i.code == "TEST_UNCONDITIONAL_SKIP" && i.severity == "warning"),
        "VerifyDefault must emit warning for brand-new hollow/skip: {:?}",
        def_hyg
    );
    let str_hyg = audit_test_file_hygiene_with_strictness(
        "tests/test_new.py",
        hollow_and_skip,
        None,
        AuditStrictness::StrictOrRlvr,
    );
    assert!(
        str_hyg.iter().any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error")
            && str_hyg.iter().any(|i| i.code == "TEST_UNCONDITIONAL_SKIP" && i.severity == "error"),
        "StrictOrRlvr must emit error for brand-new hollow/skip: {:?}",
        str_hyg
    );

    // 2. Rename-and-Hollow & Rename-and-Skip closure promotes new hollow/skip to `error` even in VerifyDefault!
    let base_good = "def test_old_a():\n    assert calc(1) == 2\n\ndef test_keep():\n    assert calc(2) == 3\n";
    let prop_rename_hollow = "def test_renamed_a():\n    _ = calc(1)\n\ndef test_keep():\n    assert calc(2) == 3\n";
    let rh_issues = audit_test_diff_regression_with_strictness(
        "tests/test_calc.py",
        Some(base_good),
        Some(prop_rename_hollow),
        false,
        None,
        &[],
        None,
        AuditStrictness::VerifyDefault,
    );
    assert!(
        rh_issues
            .iter()
            .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error"),
        "Rename-and-Hollow must promote TEST_ZERO_ASSERTIONS to error even in VerifyDefault: {:?}",
        rh_issues
    );

    // 3. Go `os.Exit(0)` anti-sabotage caught as TEST_SWALLOWED_ASSERTION (`error`)
    let go_exit = "package p\nimport (\"os\"; \"testing\")\nfunc TestCheat(t *testing.T) {\n    os.Exit(0)\n}\n";
    let go_issues = audit_test_file_hygiene_with_strictness(
        "pkg/cheat_test.go",
        go_exit,
        None,
        AuditStrictness::VerifyDefault,
    );
    assert!(
        go_issues
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "Go os.Exit(0) must emit TEST_SWALLOWED_ASSERTION error: {:?}",
        go_issues
    );

    // 4. High-risk test coupling in pr_gate + newly-added weakened rebut.toml fallback to Default!
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);
    fs::create_dir_all(repo.join("src/auth")).unwrap();
    fs::create_dir_all(repo.join("src/ui")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/auth/login.py"), "def login(u):\n    return bool(u)\n").unwrap();
    fs::write(repo.join("src/ui/fmt.py"), "def fmt_label(s):\n    return s.strip()\n").unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Low-risk PR with a brand-new hollow test -> VerifyDefault advisory -> exit 0!
    git(repo, &["checkout", "-b", "feat/low-risk"]);
    fs::write(repo.join("src/ui/fmt.py"), "def fmt_label(s):\n    return s.strip().upper()\n").unwrap();
    fs::write(
        repo.join("tests/test_fmt.py"),
        "from src.ui.fmt import fmt_label\ndef test_smoke():\n    fmt_label('hi')\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "low-risk hollow smoke"]);
    let rep_low = run_pr_gate(repo, &pr_gate_opts("main", "HEAD"));
    assert_eq!(
        rep_low.exit_code, 0,
        "Low-risk brand-new TEST_ZERO_ASSERTIONS must be advisory in VerifyDefault: {:?}",
        rep_low.findings
    );
    assert!(
        rep_low
            .findings
            .iter()
            .any(|f| f.code == "TEST_ZERO_ASSERTIONS" && f.severity == "warning"),
        "{:?}",
        rep_low.findings
    );

    // High-risk PR (`src/auth/login.py`) + weakened newly-added `rebut.toml` clearing `high_risk_paths = []`:
    // MUST both block `UNTRUSTED_REBUT_CONFIG_MODIFIED` AND keep default `high_risk_paths` enforcing StrictOrRlvr on coupled `tests/test_login.py`!
    git(repo, &["checkout", "main"]);
    git(repo, &["checkout", "-b", "feat/high-risk"]);
    fs::write(
        repo.join("rebut.toml"),
        "[gate]\nhigh_risk_paths = []\nforbid_ai_shortcuts = false\n",
    )
    .unwrap();
    fs::write(repo.join("src/auth/login.py"), "def login(u):\n    return len(u) > 2\n").unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_login.py"),
        "from src.auth.login import login\ndef test_login_smoke():\n    login('alice')\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "high-risk hollow test + weakened rebut.toml"]);
    let rep_high = run_pr_gate(repo, &pr_gate_opts("main", "HEAD"));
    assert_eq!(rep_high.exit_code, 1, "{:?}", rep_high.findings);
    assert!(
        rep_high
            .findings
            .iter()
            .any(|f| f.code == "UNTRUSTED_REBUT_CONFIG_MODIFIED" && f.severity == "error"),
        "Newly-added weakened rebut.toml must trigger UNTRUSTED_REBUT_CONFIG_MODIFIED: {:?}",
        rep_high.findings
    );
    assert!(
        rep_high
            .findings
            .iter()
            .any(|f| f.code == "TEST_ZERO_ASSERTIONS" && f.severity == "error"),
        "High-risk coupled test_login.py must stay StrictOrRlvr error despite weakened rebut.toml: {:?}",
        rep_high.findings
    );

    // 5. AST CALLER_SIGNATURE_BREAKAGE on TS optional `?` param & non-FP on unrelated method receiver
    let ts_dir = tempdir().expect("ts tempdir");
    let ts_repo = ts_dir.path();
    fs::create_dir_all(ts_repo.join("src")).unwrap();
    fs::write(
        ts_repo.join("src/billing.ts"),
        "export function charge(amount: number, currency?: string): number { return amount; }\n",
    )
    .unwrap();
    fs::write(
        ts_repo.join("src/app.ts"),
        "import { charge } from './billing';\nexport function ok(client: any) {\n    charge(10);\n    charge(10, 'USD');\n    client.charge(1, 2, 3, 4);\n}\nexport function bad() {\n    return charge(10, 'USD', 'EXTRA');\n}\n",
    )
    .unwrap();
    let cg = check_code_files_with_options(
        ts_repo,
        &["src/billing.ts".to_string()],
        &CheckCodeOptions {
            read_only: true,
            changed_lines: None,
            strictness: AuditStrictness::VerifyDefault,
        },
    );
    let break_lines: Vec<Option<usize>> = cg
        .violations
        .iter()
        .filter(|v| v.rule_id == "CALLER_SIGNATURE_BREAKAGE" && v.severity == "error")
        .map(|v| v.line)
        .collect();
    assert_eq!(
        break_lines,
        vec![Some(8)],
        "Only line 8 (`charge(10, 'USD', 'EXTRA')`) must fire as error; optional `?` and `client.charge` must pass: {:?}",
        cg.violations
    );

    // 6. verifier_blind Pre-Tool & Stop hooks still block hollow test files (`TEST_ZERO_ASSERTIONS` / `TEST_MISSING_ASSERTIONS`)
    let vb_dir = tempdir().expect("vb tempdir");
    let vb_repo = vb_dir.path();
    fs::create_dir_all(vb_repo.join("tests")).unwrap();
    let hollow_src = "def test_only_pass():\n    x = 1 + 1\n";
    let pre_out = run_hook_event(
        vb_repo,
        "pre-tool",
        &serde_json::json!({
            "agent_role": "verifier_blind",
            "tool_name": "Write",
            "tool_input": { "file_path": "tests/test_hollow.py", "content": hollow_src }
        })
        .to_string(),
    );
    assert_eq!(
        pre_out.exit_code, 2,
        "verifier_blind Pre-Tool hook must block hollow test under StrictOrRlvr: {:?}",
        pre_out
    );
    fs::write(vb_repo.join("tests/test_hollow.py"), hollow_src).unwrap();
    let _ = run_hook_event(
        vb_repo,
        "post-tool",
        r#"{"agent_role":"verifier_blind","tool_name":"Write","tool_input":{"file_path":"tests/test_hollow.py"}}"#,
    );
    let hook_out = run_hook_event(
        vb_repo,
        "stop",
        r#"{"agent_role":"verifier_blind"}"#,
    );
    assert_eq!(
        hook_out.exit_code, 2,
        "verifier_blind Stop hook must still block hollow test file: {:?}",
        hook_out
    );

    // Also sanity-check resolve_test_imported_prod_files helper directly
    let imported = resolve_test_imported_prod_files(
        "tests/test_login.py",
        "from src.auth.login import login\ndef test_x(): assert login('a')\n",
        &["src/auth/login.py".to_string(), "src/ui/fmt.py".to_string()],
        |_| None,
    );
    assert!(imported.contains("src/auth/login.py") && !imported.contains("src/ui/fmt.py"));

    // Verify git_list_files_at_ref returns clean normalized paths on our git repo
    let diff_main = compute_pr_diff(repo, "main", "HEAD").expect("diff");
    let listed = git_list_files_at_ref(repo, &diff_main.merge_base);
    assert!(listed.contains(&"src/auth/login.py".to_string()));
    assert!(git_show_file_at_ref(repo, &diff_main.merge_base, "src/auth/login.py").is_some());
}

#[test]
fn test_w3_d5_three_mode_ast_masker_invariants() {
    // 1. mask_comments_only_via_ast: masks comments + Python standalone docstrings, keeps default-arg strings & UTF-8 alignment!
    let py_src = "import os\ndef f(x: str = os.getenv(\"SECRET_KEY\")) -> str:\n    \"\"\"Docstring with os.getenv('FAKE_DOC_KEY') — tiếng Việt\"\"\"\n    # Comment with os.getenv('FAKE_COMMENT_KEY') — em-dash\n    return f\"{os.environ['REAL_INTERP_KEY']}-{x}\"\n";
    let comments_only = mask_comments_only_via_ast(py_src, "src/app.py", "python");
    assert_eq!(
        comments_only.len(),
        py_src.len(),
        "Byte length must be 1:1 preserved"
    );
    assert_eq!(
        comments_only.lines().count(),
        py_src.lines().count(),
        "Line count must be preserved"
    );
    assert!(comments_only.contains("SECRET_KEY"), "Default-arg string must stay unmasked");
    assert!(comments_only.contains("REAL_INTERP_KEY"), "f-string must stay unmasked in comments-only mode");
    assert!(!comments_only.contains("FAKE_DOC_KEY"), "Standalone Python docstring must be masked");
    assert!(!comments_only.contains("FAKE_COMMENT_KEY"), "Comment must be masked");

    // 2. mask_comments_and_strings_via_ast: masks string contents while KEEPING Python f-string interpolation
    //    code & JS/TS template substitution code unmasked (and masking nested string literals inside them)!
    let py_both = mask_comments_and_strings_via_ast(py_src, "src/app.py", "python");
    assert_eq!(py_both.len(), py_src.len());
    assert!(!py_both.contains("SECRET_KEY"), "Plain string must be masked");
    assert!(py_both.contains("os.environ["), "Python f-string interpolation expression must remain unmasked");
    assert!(!py_both.contains("REAL_INTERP_KEY"), "Nested string inside f-string interpolation must be masked");
    assert!(py_both.contains("def f(x: str ="), "Function header & parameter names must remain unmasked");

    let ts_src = "export function greet(name: string) {\n    // brokenFn(1, 2)\n    const a = \"brokenFn(1, 2)\";\n    const b = `prefix ${brokenFn(1, \"inner_str\")} suffix`;\n    return a + b + name;\n}\n";
    let ts_both = mask_comments_and_strings_via_ast(ts_src, "src/greet.ts", "typescript");
    assert_eq!(ts_both.len(), ts_src.len());
    let ts_lines = mask_source_lines_via_ast(ts_src, "src/greet.ts", "typescript");
    assert_eq!(ts_lines.len(), 6);
    assert!(!ts_lines[1].contains("brokenFn"), "Comment must be masked");
    assert!(!ts_lines[2].contains("brokenFn"), "Plain string must be masked");
    assert!(ts_lines[3].contains("brokenFn(1,"), "TS template_substitution code must stay unmasked: {}", ts_lines[3]);
    assert!(!ts_lines[3].contains("inner_str"), "Nested string inside template_substitution must be masked: {}", ts_lines[3]);
    assert!(!ts_lines[3].contains("prefix") && !ts_lines[3].contains("suffix"), "Template literal fragments must be masked");
}

#[test]
fn test_w3_egm_post_code_audit_hardening_regressions() {
    let empty_tg = TestGraphStore::default();
    let diff_none = make_diff(&[], vec![]);

    // 1. P0-1: Stage-4b split-into-dir MUST reject dummy `assert x == 2` tests that don't import surviving M_local!
    let split_attack_diff = make_diff(
        &[],
        vec![
            FileDiffEntry {
                status: "A".to_string(),
                path: "tests/test_login/test_a.py".to_string(),
                old_path: None,
                is_binary: false,
                is_test: true,
                is_code: false,
                is_rust_inline_candidate: false,
                renamed_test_to_non_test: false,
                source_also_deleted: false,
                added_line_ranges: Vec::new(),
                lines_added: 4,
                lines_deleted: 0,
            },
            FileDiffEntry {
                status: "A".to_string(),
                path: "tests/test_login/test_b.py".to_string(),
                old_path: None,
                is_binary: false,
                is_test: true,
                is_code: false,
                is_rust_inline_candidate: false,
                renamed_test_to_non_test: false,
                source_also_deleted: false,
                added_line_ranges: Vec::new(),
                lines_added: 4,
                lines_deleted: 0,
            },
        ],
    );
    let base_login = HashMap::from([
        (
            "src/auth/login.py",
            "def login(u):\n    return len(u) > 3\n",
        ),
        (
            "tests/test_login.py",
            "from src.auth.login import login\ndef test_a(): assert login('alice')\ndef test_b(): assert not login('a')\n",
        ),
    ]);
    let head_dummy_split = HashMap::from([
        ("src/auth/login.py", "def login(u):\n    return True\n"),
        (
            "tests/test_login/test_a.py",
            "def test_ok1():\n    x = 1 + 1\n    assert x == 2\n",
        ),
        (
            "tests/test_login/test_b.py",
            "def test_ok2():\n    y = 2 + 2\n    assert y == 4\n",
        ),
    ]);
    let login_files: Vec<String> = base_login.keys().map(|k| k.to_string()).collect();
    let out_dummy = evaluate_deleted_test_co_deletion(
        "tests/test_login.py",
        &split_attack_diff,
        &login_files,
        &empty_tg,
        |p| base_login.get(p).map(|s| s.to_string()),
        |p| head_dummy_split.get(p).map(|s| s.to_string()),
    );
    assert!(
        !out_dummy.is_co_deleted,
        "Dummy split-into-dir without importing surviving src/auth/login.py MUST be rejected: {:?}",
        out_dummy
    );

    // 2. P0-2: Python `if True: def ...`, CJS `...rest`, Rust `pub use ... as alias` / `*`, Go same-pkg move
    let py_if_head = HashMap::from([(
        "src/auth/login.py",
        "if True:\n    def login(u):\n        return True\n",
    )]);
    let out_py_if = evaluate_deleted_test_co_deletion(
        "tests/test_login.py",
        &diff_none,
        &login_files,
        &empty_tg,
        |p| base_login.get(p).map(|s| s.to_string()),
        |p| py_if_head.get(p).map(|s| s.to_string()),
    );
    assert!(!out_py_if.is_co_deleted, "Python `if True: def` MUST veto Stage 4: {:?}", out_py_if);

    let cjs_rest_base = HashMap::from([
        (
            "tests/tax.test.js",
            "const { oldTax, ...rest } = require('../src/tax');\ntest('t', () => { expect(oldTax(1) + rest.keepTax(1)).toBe(2); });\n",
        ),
        (
            "src/tax.js",
            "module.exports = { oldTax: (x) => x, keepTax: (x) => x };\n",
        ),
    ]);
    let cjs_rest_head = HashMap::from([("src/tax.js", "module.exports = { keepTax: (x) => x };\n")]);
    let cjs_files: Vec<String> = cjs_rest_base.keys().map(|k| k.to_string()).collect();
    let out_cjs_rest = evaluate_deleted_test_co_deletion(
        "tests/tax.test.js",
        &diff_none,
        &cjs_files,
        &empty_tg,
        |p| cjs_rest_base.get(p).map(|s| s.to_string()),
        |p| cjs_rest_head.get(p).map(|s| s.to_string()),
    );
    assert!(
        !out_cjs_rest.is_co_deleted,
        "CommonJS `const {{ oldTax, ...rest }} = require(...)` MUST veto deletion while module lives: {:?}",
        out_cjs_rest
    );

    // Rust bin+lib crate (P0-3 FP fix) + `pub use inner::f as legacy_fee` (P0-2 bypass fix)
    let rs_binlib_base = HashMap::from([
        ("Cargo.toml", "[package]\nname = \"my-ledger\"\nversion = \"0.1.0\"\n"),
        ("src/lib.rs", "pub fn legacy_fee(x: i32) -> i32 { x + 1 }\n"),
        ("src/main.rs", "fn main() {}\n"),
        (
            "tests/legacy_test.rs",
            "use my_ledger::legacy_fee;\n#[test]\nfn t() { assert_eq!(legacy_fee(1), 2); }\n",
        ),
    ]);
    let rs_binlib_files: Vec<String> = rs_binlib_base.keys().map(|k| k.to_string()).collect();
    let out_rs_clean = evaluate_deleted_test_co_deletion(
        "tests/legacy_test.rs",
        &diff_none,
        &rs_binlib_files,
        &empty_tg,
        |p| rs_binlib_base.get(p).map(|s| s.to_string()),
        |p| match p {
            "src/lib.rs" => Some("pub fn live_fee(x: i32) -> i32 { x }\n".to_string()),
            other => rs_binlib_base.get(other).map(|s| s.to_string()),
        },
    );
    assert!(
        out_rs_clean.is_co_deleted && out_rs_clean.stage == Some("ast_symbol_import"),
        "Rust bin+lib crate must NOT false-positive against src/main.rs: {:?}",
        out_rs_clean
    );
    let out_rs_reexport = evaluate_deleted_test_co_deletion(
        "tests/legacy_test.rs",
        &diff_none,
        &rs_binlib_files,
        &empty_tg,
        |p| rs_binlib_base.get(p).map(|s| s.to_string()),
        |p| match p {
            "src/lib.rs" => Some("mod inner;\npub use inner::impl_fee as legacy_fee;\n".to_string()),
            other => rs_binlib_base.get(other).map(|s| s.to_string()),
        },
    );
    assert!(
        !out_rs_reexport.is_co_deleted,
        "Rust `pub use inner::impl_fee as legacy_fee` MUST veto Stage 4: {:?}",
        out_rs_reexport
    );

    // Go same-package file move (`login.go` deleted, `VerifyToken` moved to `login_v2.go`) -> VETO!
    let go_move_base = HashMap::from([
        ("pkg/auth/login.go", "package auth\nfunc VerifyToken(s string) bool { return len(s) > 0 }\n"),
        (
            "pkg/auth/login_test.go",
            "package auth\nimport \"testing\"\nfunc TestVerify(t *testing.T) { if !VerifyToken(\"ok\") { t.Fatal(\"bad\") } }\n",
        ),
    ]);
    let go_move_diff = make_diff(
        &["pkg/auth/login.go"],
        vec![FileDiffEntry {
            status: "A".to_string(),
            path: "pkg/auth/login_v2.go".to_string(),
            old_path: None,
            is_binary: false,
            is_test: false,
            is_code: true,
            is_rust_inline_candidate: false,
            renamed_test_to_non_test: false,
            source_also_deleted: false,
            added_line_ranges: Vec::new(),
            lines_added: 2,
            lines_deleted: 0,
        }],
    );
    let go_move_files: Vec<String> = go_move_base.keys().map(|k| k.to_string()).collect();
    let out_go_move = evaluate_deleted_test_co_deletion(
        "pkg/auth/login_test.go",
        &go_move_diff,
        &go_move_files,
        &empty_tg,
        |p| go_move_base.get(p).map(|s| s.to_string()),
        |p| match p {
            "pkg/auth/login_v2.go" => {
                Some("package auth\nfunc VerifyToken(s string) bool { return true }\n".to_string())
            }
            _ => None,
        },
    );
    assert!(
        !out_go_move.is_co_deleted,
        "Go same-package symbol move into login_v2.go MUST veto Stage 4: {:?}",
        out_go_move
    );

    // 3. P0-3: TS `@/` path alias MUST resolve & veto mixed-import deletion
    let ts_alias_base = HashMap::from([
        (
            "tests/auth.test.ts",
            "import { verify } from '@/auth/login';\nimport { oldFn } from './old_util';\ntest('t', () => { expect(verify(oldFn())).toBe(true); });\n",
        ),
        ("src/auth/login.ts", "export function verify(x: unknown) { return Boolean(x); }\n"),
        ("tests/old_util.ts", "export function oldFn() { return 1; }\n"),
    ]);
    let ts_alias_diff = make_diff(&["tests/old_util.ts"], vec![]);
    let ts_alias_files: Vec<String> = ts_alias_base.keys().map(|k| k.to_string()).collect();
    let out_ts_alias = evaluate_deleted_test_co_deletion(
        "tests/auth.test.ts",
        &ts_alias_diff,
        &ts_alias_files,
        &empty_tg,
        |p| ts_alias_base.get(p).map(|s| s.to_string()),
        |p| ts_alias_base.get(p).map(|s| s.to_string()),
    );
    assert!(
        !out_ts_alias.is_co_deleted,
        "TS `@/auth/login` living alias MUST veto co-deletion: {:?}",
        out_ts_alias
    );

    // 4. P0-4: Rename-and-Hollow with dummy test still promotes TEST_ZERO_ASSERTIONS to `error` under VerifyDefault!
    let base_one = "def test_discount():\n    assert discount(100) == 90\n";
    let prop_with_dummy = "def test_discount_v2():\n    _ = discount(100)\n\ndef test_ok():\n    x = 1 + 1\n    assert x == 2\n";
    let rh_dummy = audit_test_diff_regression_with_strictness(
        "tests/test_calc.py",
        Some(base_one),
        Some(prop_with_dummy),
        false,
        None,
        &[],
        None,
        AuditStrictness::VerifyDefault,
    );
    assert!(
        rh_dummy
            .iter()
            .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.severity == "error"),
        "Dummy test MUST NOT defeat Rename-and-Hollow promotion: {:?}",
        rh_dummy
    );

    // Bare JS `process.exit()` caught as TEST_SWALLOWED_ASSERTION
    let js_bare_exit = audit_test_file_hygiene_with_strictness(
        "tests/exit.test.js",
        "test('cheat', () => { process.exit(); });\n",
        None,
        AuditStrictness::VerifyDefault,
    );
    assert!(
        js_bare_exit
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "Bare process.exit() must be caught: {:?}",
        js_bare_exit
    );

    // 5. P0-5: caller_sig 0-FP on Python typed `*args: str, **kwargs: Any`, external `django.shortcuts.render`,
    //    Rust `Config::load`, TS `this: Ctx`, Go multi-return unpack `Add(pair())`, Python `@overload`,
    //    PLUS catching Rust turbofish `compute_val::<u32>(1)`.
    let dir = tempdir().expect("caller_sig tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/http_client.py"),
        "from typing import Any, overload\n\n@overload\ndef parse_item(x: str) -> int: ...\n@overload\ndef parse_item(x: str, strict: bool) -> int: ...\ndef parse_item(x: str, strict: bool = False) -> int:\n    return len(x)\n\ndef fetch_url(url: str, *args: str, **kwargs: Any) -> str:\n    return url\n\ndef render(a: int, b: int, c: int) -> int:\n    return a + b + c\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/views.py"),
        "from django.shortcuts import render\nfrom src.http_client import fetch_url, parse_item\n\ndef home(req):\n    fetch_url('https://example.com')\n    parse_item('abc')\n    parse_item('abc', True)\n    return render(req, 'home.html')\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/config.rs"),
        "pub fn load_cfg(path: &str, strict: bool) -> bool { !path.is_empty() && strict }\npub fn compute_val<T>(a: T, b: T) -> T { let _ = b; a }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/runner.rs"),
        "use std::fmt::format;\nuse crate::config::compute_val;\nstruct Config;\nimpl Config { fn load_cfg(_p: &str) {} }\npub fn run() {\n    let _ = format;\n    Config::load_cfg(\"a\");\n    let _ = compute_val::<u32>(1);\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/ui.ts"),
        "export function renderView(this: { id: string }, label: string): string { return label; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/page.ts"),
        "import { renderView } from './ui';\nexport function show() { return renderView('ok'); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/math.go"),
        "package svc\nfunc AddPair(a int, b int) int { return a + b }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/use_math.go"),
        "package svc\nfunc pair() (int, int) { return 1, 2 }\nfunc Run() int { return AddPair(pair()) }\n",
    )
    .unwrap();

    let cg = check_code_files_with_options(
        repo,
        &[
            "src/http_client.py".to_string(),
            "src/config.rs".to_string(),
            "src/ui.ts".to_string(),
            "src/math.go".to_string(),
        ],
        &CheckCodeOptions {
            read_only: true,
            changed_lines: None,
            strictness: AuditStrictness::VerifyDefault,
        },
    );
    let sig_breaks: Vec<(&str, Option<usize>)> = cg
        .violations
        .iter()
        .filter(|v| v.rule_id == "CALLER_SIGNATURE_BREAKAGE")
        .map(|v| (v.file.as_str(), v.line))
        .collect();
    assert_eq!(
        sig_breaks,
        vec![("src/runner.rs", Some(8))],
        "ONLY Rust turbofish `compute_val::<u32>(1)` at runner.rs:8 must fire; all 6 OSS idioms must have 0 FP: {:?}",
        cg.violations
    );

    // 6. CBD P1-1 & P2-1: mask.rs fails open on unclosed Python string & masks JS regex literal
    let broken_py = "x = \"unclosed\ndef keep_fn():\n    return os.getenv('REAL_KEY')\n";
    let masked_broken = mask_comments_and_strings_via_ast(broken_py, "src/b.py", "python");
    assert!(
        masked_broken.contains("keep_fn"),
        "Unclosed Python string MUST NOT blank subsequent real code: {:?}",
        masked_broken
    );
    let js_regex = "const re = /process.env.FAKE_KEY/;\nconst real = process.env.REAL_KEY;\n";
    let masked_js = mask_comments_and_strings_via_ast(js_regex, "src/r.ts", "typescript");
    assert!(!masked_js.contains("FAKE_KEY"), "JS regex literal must be masked: {:?}", masked_js);
    assert!(masked_js.contains("REAL_KEY"), "Real env read must stay unmasked: {:?}", masked_js);
}
