use rebut::analyzers::git_diff::compute_worktree_diff;
use rebut::analyzers::mutation::MicroMutationGate;
use rebut::engines::pr_gate::{PrGateOptions, format_verify_compact, run_pr_gate};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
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
    git(repo, &["config", "user.name", "Rebut Wave6 Test"]);
    git(repo, &["config", "user.email", "wave6@rebut.dev"]);
    git(repo, &["config", "core.autocrlf", "false"]);
}

#[test]
fn test_w6_1_new_ai_bug_operators_and_guards() {
    // 1. Python `/` <-> `//` swaps on arithmetic, skips `Path(...) / "a" / "b"`
    let py_div = r#"from pathlib import Path

def avg(total: int, count: int) -> float:
    return total / count

def join_dir(base: Path) -> Path:
    return base / "a" / "b"
"#;
    let avg_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py_div,
        Some("src/calc.py"),
        Some("python"),
        3,
        4,
        16,
    );
    assert!(
        avg_muts
            .iter()
            .any(|m| m.mutation == "AOR (py_div_swap)" && m.mutated_line.contains("//")),
        "Expected `/` -> `//` swap on avg, got: {:?}",
        avg_muts.iter().map(|m| (&m.mutation, &m.mutated_line)).collect::<Vec<_>>()
    );
    let path_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py_div,
        Some("src/calc.py"),
        Some("python"),
        6,
        7,
        16,
    );
    assert!(
        !path_muts.iter().any(|m| m.mutation == "AOR (py_div_swap)"),
        "Must NOT emit py_div_swap on Path `/` string chain: {:?}",
        path_muts
    );

    // 2. `min` <-> `max` across Python, JS, Rust
    let py_mm = "def clamp(a, b):\n    return min(a, b)\n";
    let py_mm_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py_mm,
        Some("a.py"),
        Some("python"),
        1,
        2,
        8,
    );
    assert!(
        py_mm_muts
            .iter()
            .any(|m| m.mutation == "CALL (min_max_swap)" && m.mutated_line.contains("max(a, b)")),
        "Expected Python min->max swap: {:?}",
        py_mm_muts
    );

    let js_mm = "export function cap(a, b) {\n  return Math.min(a, b);\n}\n";
    let js_mm_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        js_mm,
        Some("a.mjs"),
        Some("javascript"),
        1,
        3,
        8,
    );
    assert!(
        js_mm_muts
            .iter()
            .any(|m| m.mutation == "CALL (min_max_swap)" && m.mutated_line.contains("Math.max")),
        "Expected JS Math.min->Math.max swap: {:?}",
        js_mm_muts
    );

    let rs_mm = "pub fn cap(a: i32, b: i32) -> i32 {\n    std::cmp::min(a, b)\n}\n";
    let rs_mm_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs_mm,
        Some("a.rs"),
        Some("rust"),
        1,
        3,
        8,
    );
    assert!(
        rs_mm_muts
            .iter()
            .any(|m| m.mutation == "CALL (min_max_swap)" && m.mutated_line.contains("std::cmp::max")),
        "Expected Rust std::cmp::min->max swap: {:?}",
        rs_mm_muts
    );

    // 3. Python 1-arg `range(n)` -> `range((n) - 1)` (skips `range(0)` and `range(*args)`) + slices
    let py_rs = r#"def scan(items, n):
    total = 0
    for i in range(n):
        total += i
    zero = list(range(0))
    a = items[1:]
    b = items[:-1]
    return total, a, b, zero
"#;
    let rs_slice_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py_rs,
        Some("scan.py"),
        Some("python"),
        1,
        8,
        24,
    );
    assert!(
        rs_slice_muts
            .iter()
            .any(|m| m.mutation == "BOUNDARY (py_range_slice)" && m.mutated_line.contains("(n) - 1")),
        "Expected range(n) -> range((n) - 1): {:?}",
        rs_slice_muts
    );
    assert!(
        !rs_slice_muts
            .iter()
            .any(|m| m.line == 5 && m.mutation == "BOUNDARY (py_range_slice)"),
        "Must skip range(0)"
    );
    assert!(
        rs_slice_muts
            .iter()
            .any(|m| m.line == 6 && m.mutated_line.contains("items[0:]")),
        "Expected [1:] -> [0:]: {:?}",
        rs_slice_muts
    );
    assert!(
        rs_slice_muts
            .iter()
            .any(|m| m.line == 7 && m.mutated_line.contains("items[:]")),
        "Expected [:-1] -> [:]: {:?}",
        rs_slice_muts
    );

    // 4. `break` -> `continue` preserves `is_finite_for_loop` (never mutates `while True: break`)
    let py_loop = r#"def loop_guard(items):
    while True:
        break
    for x in items:
        if x < 0:
            break
    return 0
"#;
    let loop_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py_loop,
        Some("l.py"),
        Some("python"),
        1,
        7,
        16,
    );
    assert!(
        !loop_muts
            .iter()
            .any(|m| m.line == 3 && m.mutation == "Break -> Continue"),
        "Must NEVER mutate break->continue inside `while True:`!"
    );
    assert!(
        loop_muts
            .iter()
            .any(|m| m.line == 6 && m.mutation == "Break -> Continue"),
        "Must mutate break->continue inside finite `for` loop: {:?}",
        loop_muts
    );
}

#[test]
fn test_w6_2_pure_deletion_hunk_and_high_risk_comment_safe_skip() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src/billing")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/billing/calc.py"),
        "def charge(amount: int) -> int:\n    # base comment\n    if amount < 0:\n        return 0\n    if amount >= 100:\n        return amount - 10\n    return amount\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "from src.billing.calc import charge\n\ndef test_charge():\n    assert charge(50) == 50\n    assert charge(100) == 90\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Case A: Pure deletion of `if amount < 0: return 0` -> `changed_hunk_lines_by_file` anchors at deletion line!
    fs::write(
        repo.join("src/billing/calc.py"),
        "def charge(amount: int) -> int:\n    # base comment\n    if amount >= 100:\n        return amount - 10\n    return amount\n",
    )
    .unwrap();
    let wt_diff = compute_worktree_diff(repo, None).expect("worktree diff");
    let hunk_lines = wt_diff
        .changed_hunk_lines_by_file
        .get("src/billing/calc.py")
        .expect("pure deletion must populate changed_hunk_lines_by_file");
    assert!(!hunk_lines.is_empty(), "pure deletion anchor must be present");

    // Case B: Comment-only edit inside HIGH-risk `src/billing/calc.py` far from executable ops -> HUNK_NO_MUTABLE_OPS safe pass!
    fs::write(
        repo.join("src/billing/calc.py"),
        "def charge(amount: int) -> int:\n    # comment line 1\n    # comment line 2\n    # comment line 3\n    # comment line 4\n    # comment line 5\n    # comment line 6\n    if amount >= 100:\n        return amount - 10\n    return amount\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "add padding comments"]);
    // Now edit ONLY line 2 (comment-only, >2 lines away from `if amount >= 100:` on line 8!)
    fs::write(
        repo.join("src/billing/calc.py"),
        "def charge(amount: int) -> int:\n    # updated comment only\n    # comment line 2\n    # comment line 3\n    # comment line 4\n    # comment line 5\n    # comment line 6\n    if amount >= 100:\n        return amount - 10\n    return amount\n",
    )
    .unwrap();

    let rep = run_pr_gate(
        repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(
        rep.exit_code, 0,
        "HIGH-risk comment-only edit must pass via HUNK_NO_MUTABLE_OPS: {:?}",
        rep.findings
    );
}

#[test]
fn test_w6_3_python_tier_a_witness_relative_import_purity_and_tier_b_hints() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pkg/__init__.py"), "").unwrap();
    fs::write(repo.join("pkg/tax.py"), "TAX_RATE = 1.0\n").unwrap();
    fs::write(
        repo.join("pkg/pricing.py"),
        r#"from .tax import TAX_RATE

def apply_discount(qty: int, unit_price: float) -> float:
    total = qty * unit_price * TAX_RATE
    if qty > 10:
        return total * 0.9
    return total

def load_and_check(flag: int) -> int:
    _ = open
    if flag > 5:
        return 1
    return 0

class Counter:
    def __init__(self, base: int):
        self.base = base

    def bump(self, n: int) -> int:
        if n > 10:
            return self.base + n
        return self.base
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        r#"from pkg.pricing import apply_discount, load_and_check, Counter

def test_pricing_weak_boundary():
    assert apply_discount(5, 5.0) == 25.0
    assert apply_discount(20, 5.0) == 90.0
    assert load_and_check(2) == 0
    assert load_and_check(9) == 1
    c = Counter(1)
    assert c.bump(2) == 1
    assert c.bump(20) == 21
"#,
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Modify all 3 functions in working tree to trigger hunk mutation + witness
    fs::write(
        repo.join("pkg/pricing.py"),
        r#"from .tax import TAX_RATE

def apply_discount(qty: int, unit_price: float) -> float:
    total = qty * unit_price * TAX_RATE
    if qty > 10:
        return total * 0.90
    return total

def load_and_check(flag: int) -> int:
    _ = open
    if flag > 5:
        return 1 + 0
    return 0

class Counter:
    def __init__(self, base: int):
        self.base = base

    def bump(self, n: int) -> int:
        if n > 10:
            return self.base + n + 0
        return self.base
"#,
    )
    .unwrap();

    let rep = run_pr_gate(
        repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            max_targets: 8,
            max_mutants: 4,
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep.exit_code, 1, "Weak boundary tests must fail: {:?}", rep);

    // 1. `apply_discount` (pure Python with relative import `from .tax import TAX_RATE`) gets Tier-A runtime_counterexample!
    let tier_a = rep.findings.iter().find(|f| {
        f.code == "SURVIVING_MUTANT"
            && f.symbol.as_deref() == Some("apply_discount")
            && f.witness
                .as_ref()
                .is_some_and(|w| w.kind == "runtime_counterexample")
    });
    assert!(
        tier_a.is_some(),
        "Expected Tier-A runtime_counterexample for apply_discount (with relative import), got: {:?}",
        rep.findings
    );
    let w_a = tier_a.unwrap().witness.as_ref().unwrap();
    assert!(
        w_a.inputs_repr.contains("10"),
        "Witness should pinpoint boundary qty=10: {:?}",
        w_a
    );

    // 2. `load_and_check` (references `open` -> blocked by purity pre-filter) gets Tier-B `boundary_gap_hint`
    let tier_b_io = rep.findings.iter().find(|f| {
        f.code == "SURVIVING_MUTANT"
            && f.symbol.as_deref() == Some("load_and_check")
            && f.witness
                .as_ref()
                .is_some_and(|w| w.kind == "boundary_gap_hint")
    });
    assert!(
        tier_b_io.is_some(),
        "Purity filter must route `open`-referencing fn to Tier B boundary_gap_hint: {:?}",
        rep.findings
    );

    // 3. `Counter.bump` (stateful method) gets Tier-B `boundary_gap_hint`
    let tier_b_cls = rep.findings.iter().find(|f| {
        f.code == "SURVIVING_MUTANT"
            && f.symbol.as_deref().is_some_and(|s| s.ends_with("bump"))
            && f.witness
                .as_ref()
                .is_some_and(|w| w.kind == "boundary_gap_hint")
    });
    assert!(
        tier_b_cls.is_some(),
        "Stateful class method must route to Tier B boundary_gap_hint: {:?}",
        rep.findings
    );

    // 4. Compact output stays crisp and includes `witness:`
    let compact = format_verify_compact(&rep);
    assert!(compact.contains("REBUT VERIFY: REJECT"), "{}", compact);
    assert!(compact.contains("witness:"), "{}", compact);
    assert!(!repo.join(".rebut").exists(), "Must leave 0 bytes in ungoverned repo");
}

#[test]
fn test_w6_4_read_only_2hop_caller_impact_python_and_js() {
    // --- Python 2-hop cross-module regression + conftest.py exclusion + 0-byte read-only ---
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("core")).unwrap();
    fs::create_dir_all(repo.join("services")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("core/__init__.py"), "").unwrap();
    fs::write(repo.join("services/__init__.py"), "").unwrap();
    fs::write(
        repo.join("core/pricing.py"),
        "def calc_price(qty: int, unit: int) -> int:\n    return qty * unit\n",
    )
    .unwrap();
    fs::write(
        repo.join("services/checkout.py"),
        "from core.pricing import calc_price\n\ndef checkout_total(qty: int, unit: int) -> int:\n    return calc_price(qty, unit) + 5\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        "# helper fixture file — must NOT be executed as standalone impact test\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from core.pricing import calc_price\n\ndef test_calc_price():\n    assert calc_price(2, 3) == 6\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_checkout.py"),
        "from services.checkout import checkout_total\n\ndef test_checkout():\n    assert checkout_total(2, 3) == 11\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Break `calc_price` AND update `test_pricing.py` to match new behavior (so local unit test + mutation PASS),
    // while `services/checkout.py` (`tests/test_checkout.py`) silently breaks!
    fs::write(
        repo.join("core/pricing.py"),
        "def calc_price(qty: int, unit: int) -> int:\n    return qty * unit + 100\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pricing.py"),
        "from core.pricing import calc_price\n\ndef test_calc_price():\n    assert calc_price(2, 3) == 106\n    assert calc_price(0, 5) == 100\n",
    )
    .unwrap();

    let rep = run_pr_gate(
        repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            max_targets: 8,
            max_mutants: 4,
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rep.exit_code, 1, "Must catch cross-module regression: {:?}", rep);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == "CROSS_MODULE_REGRESSION" && f.file == "tests/test_checkout.py"),
        "Expected CROSS_MODULE_REGRESSION on tests/test_checkout.py, got: {:?}",
        rep.findings
    );
    assert!(
        !rep.impact_test_results
            .iter()
            .any(|r| r.test_file.ends_with("conftest.py")),
        "Must exclude conftest.py from impact candidates"
    );
    assert!(
        !repo.join(".rebut/graph_cache.json").exists(),
        "Read-only impact graph MUST NOT write .rebut/graph_cache.json!"
    );

    // --- JS ESM 2-hop cross-module regression via `node --test` ---
    let js_dir = tempdir().expect("js tempdir");
    let js_repo = js_dir.path();
    init_git_repo(js_repo);
    fs::create_dir_all(js_repo.join("src/core")).unwrap();
    fs::create_dir_all(js_repo.join("src/services")).unwrap();
    fs::create_dir_all(js_repo.join("tests")).unwrap();
    fs::write(
        js_repo.join("src/core/format.mjs"),
        "export function fmtAmount(n) {\n  return `$${n}`;\n}\n",
    )
    .unwrap();
    fs::write(
        js_repo.join("src/services/report.mjs"),
        "import { fmtAmount } from '../core/format.mjs';\nexport function renderTotal(n) {\n  return `TOTAL:${fmtAmount(n)}`;\n}\n",
    )
    .unwrap();
    fs::write(
        js_repo.join("tests/format.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { fmtAmount } from '../src/core/format.mjs';\ntest('fmt', () => { assert.equal(fmtAmount(5), '$5'); });\n",
    )
    .unwrap();
    fs::write(
        js_repo.join("tests/report.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { renderTotal } from '../src/services/report.mjs';\ntest('report', () => { assert.equal(renderTotal(5), 'TOTAL:$5'); });\n",
    )
    .unwrap();
    git(js_repo, &["add", "-A"]);
    git(js_repo, &["commit", "-m", "base"]);

    fs::write(
        js_repo.join("src/core/format.mjs"),
        "export function fmtAmount(n) {\n  return `USD ${n}`;\n}\n",
    )
    .unwrap();
    fs::write(
        js_repo.join("tests/format.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { fmtAmount } from '../src/core/format.mjs';\ntest('fmt', () => { assert.equal(fmtAmount(5), 'USD 5'); });\n",
    )
    .unwrap();

    let js_rep = run_pr_gate(
        js_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            max_targets: 8,
            max_mutants: 4,
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(js_rep.exit_code, 1, "JS cross-module regression must fail: {:?}", js_rep);
    assert!(
        js_rep
            .findings
            .iter()
            .any(|f| f.code == "CROSS_MODULE_REGRESSION" && f.file == "tests/report.test.mjs"),
        "Expected CROSS_MODULE_REGRESSION on tests/report.test.mjs, got: {:?}",
        js_rep.findings
    );
}

#[test]
fn test_w6_5_porcelain_help_mcp_2_vs_4_and_d2_role_firewall() {
    let bin = env!("CARGO_BIN_EXE_rebut");

    // 1. `rebut --help` lists EXACTLY the 4 front-door commands (verify, blind, audit-rlvr, verify-receipt)
    let help = Command::new(bin).arg("--help").output().expect("rebut --help");
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    let commands_section = help_txt
        .split("Commands:")
        .nth(1)
        .unwrap_or(&help_txt)
        .split("Options:")
        .next()
        .unwrap_or("");
    let visible_cmds: Vec<&str> = commands_section
        .lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() {
                return None;
            }
            let first = trimmed.split_whitespace().next()?;
            if first == "help" { None } else { Some(first) }
        })
        .collect();
    assert_eq!(
        visible_cmds,
        vec!["verify", "blind", "audit-rlvr", "verify-receipt"],
        "Short --help must expose EXACTLY 4 front-door commands:\n{}",
        commands_section
    );
    for hidden in [
        "init",
        "keygen",
        "pr-gate",
        "verify-proof",
        "check-code",
        "hook",
        "mcp",
        "audit",
        "test",
    ] {
        assert!(
            !visible_cmds.contains(&hidden),
            "Hidden plumbing command `{}` leaked into short `--help`:\n{}",
            hidden,
            commands_section
        );
        // AC-F1: All 9 hidden plumbing commands remain callable
        let hid_help = Command::new(bin)
            .args([hidden, "--help"])
            .output()
            .expect("hidden cmd --help");
        assert!(
            hid_help.status.success(),
            "Hidden plumbing command `{}` must remain callable (--help failed: {})",
            hidden,
            String::from_utf8_lossy(&hid_help.stderr)
        );
    }
    // AC-F1: All 13 deleted legacy commands (plus `doc` alias) MUST be rejected by Clap
    for deleted in [
        "doctor",
        "context",
        "blueprint",
        "spec",
        "doc",
        "skill",
        "arena",
        "memory",
        "sleep",
        "triage",
        "scan",
        "refresh",
        "impact",
        "explain-attention",
    ] {
        let out = Command::new(bin)
            .args([deleted, "--help"])
            .output()
            .expect("deleted cmd");
        assert!(
            !out.status.success(),
            "Deleted legacy command `{}` must fail Clap parsing",
            deleted
        );
    }

    // 2. Clean repo `rebut verify` exits 0 with explicit NO_WORKTREE_CHANGES note & leaves 0 bytes
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);
    fs::write(repo.join("README.md"), "# Clean\n").unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "init"]);

    let clean = Command::new(bin)
        .args(["verify", "--path", repo.to_str().unwrap()])
        .output()
        .expect("rebut verify clean");
    assert_eq!(clean.status.code(), Some(0));
    let clean_out = String::from_utf8_lossy(&clean.stdout);
    assert!(clean_out.contains("REBUT VERIFY: PASS"), "{}", clean_out);
    assert!(
        clean_out.contains("0 working-tree changes vs HEAD"),
        "{}",
        clean_out
    );
    assert!(!repo.join(".rebut").exists());

    // 3. MCP default (`2` tools) vs `--full` (`4` tools)
    let run_mcp_list = |extra: &[&str]| -> Vec<String> {
        let mut child = Command::new(bin)
            .args(["mcp", "serve", "--path", repo.to_str().unwrap()])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp");
        {
            let stdin = child.stdin.as_mut().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
            )
            .unwrap();
        }
        let out = child.wait_with_output().expect("mcp wait");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let resp: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid json");
        resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(ToString::to_string))
            .collect()
    };
    let def_tools = run_mcp_list(&[]);
    assert_eq!(def_tools, vec!["rebut_verify", "rebut_blind"]);
    let full_tools = run_mcp_list(&["--full"]);
    assert_eq!(
        full_tools,
        vec![
            "rebut_verify",
            "rebut_blind",
            "rebut_verify_proof",
            "rebut_audit_report"
        ],
        "Expected exact 4 full MCP tools: {:?}",
        full_tools
    );

    // 4. D2 Role Firewall matrix across CLI, MCP, and Bash hook:
    //    - `verifier_blind`, `architect`, `planner`: blocked on BOTH fast & full!
    //    - `coder`, `worker`: ALLOWED `--fast` (without `--receipt-out`), BLOCKED full & `--receipt-out`!
    for role in ["architect", "planner", "verifier_blind"] {
        for fast in [false, true] {
            let mut args = vec!["verify", "--path", repo.to_str().unwrap(), "--json"];
            if fast {
                args.push("--fast");
            }
            let cli_res = Command::new(bin)
                .args(&args)
                .env("REBUT_AGENT_ROLE", role)
                .output()
                .expect("cli verify role");
            assert_eq!(
                cli_res.status.code(),
                Some(1),
                "CLI rebut verify(fast={}) must block role={}",
                fast,
                role
            );
            let cli_json: serde_json::Value =
                serde_json::from_slice(&cli_res.stdout).expect("json error");
            assert_eq!(cli_json["code"], "ROLE_FIREWALL_BLOCK");

            let (mcp_val, mcp_err) = rebut::interface::mcp::dispatch_mcp_tool(
                repo,
                "rebut_verify",
                &json!({"agent_role": role, "fast": fast}),
            );
            assert!(mcp_err, "MCP rebut_verify(fast={}) must block role={}", fast, role);
            assert_eq!(mcp_val["code"], "ROLE_FIREWALL_VIOLATION");
        }

        let mut hk = Command::new(bin)
            .args(["hook", "run", "--event", "pre-tool", "--path", repo.to_str().unwrap()])
            .env("REBUT_AGENT_ROLE", role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook spawn");
        {
            let stdin = hk.stdin.as_mut().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"tool_name":"Bash","tool_input":{"command":"rebut verify --fast"}})
            )
            .unwrap();
        }
        let hk_out = hk.wait_with_output().expect("hook wait");
        assert_eq!(
            hk_out.status.code(),
            Some(2),
            "Bash hook must block `rebut verify --fast` for role={}",
            role
        );
    }

    for role in ["coder", "worker"] {
        // Blocked on full (no --fast)
        let cli_full = Command::new(bin)
            .args(["verify", "--path", repo.to_str().unwrap(), "--json"])
            .env("REBUT_AGENT_ROLE", role)
            .output()
            .expect("cli verify full");
        assert_eq!(cli_full.status.code(), Some(1), "CLI full verify must block role={}", role);

        // Blocked on `--fast --receipt-out` (no signed receipt minting by coder/worker!)
        let cli_rcpt = Command::new(bin)
            .args([
                "verify",
                "--path",
                repo.to_str().unwrap(),
                "--fast",
                "--receipt-out",
                "out.dsse.json",
                "--json",
            ])
            .env("REBUT_AGENT_ROLE", role)
            .output()
            .expect("cli verify fast receipt-out");
        assert_eq!(
            cli_rcpt.status.code(),
            Some(1),
            "CLI --fast --receipt-out must block role={}",
            role
        );

        // Allowed on `--fast` (without `--receipt-out`)
        let cli_fast = Command::new(bin)
            .args(["verify", "--path", repo.to_str().unwrap(), "--fast", "--json"])
            .env("REBUT_AGENT_ROLE", role)
            .output()
            .expect("cli verify fast");
        assert_eq!(
            cli_fast.status.code(),
            Some(0),
            "CLI --fast must be allowed for role={}: {}",
            role,
            String::from_utf8_lossy(&cli_fast.stdout)
        );

        // MCP: fast=false blocked, fast=true allowed
        let (mcp_full, err_full) = rebut::interface::mcp::dispatch_mcp_tool(
            repo,
            "rebut_verify",
            &json!({"agent_role": role, "fast": false}),
        );
        assert!(err_full && mcp_full["code"] == "ROLE_FIREWALL_VIOLATION");
        let (mcp_fast, err_fast) = rebut::interface::mcp::dispatch_mcp_tool(
            repo,
            "rebut_verify",
            &json!({"agent_role": role, "fast": true}),
        );
        assert!(!err_fast, "MCP fast=true must pass for {}: {}", role, mcp_fast);
    }

    // `verifier` role IS allowed full
    let ver_ok = Command::new(bin)
        .args(["verify", "--path", repo.to_str().unwrap()])
        .env("REBUT_AGENT_ROLE", "verifier")
        .output()
        .expect("verifier role allowed");
    assert_eq!(ver_ok.status.code(), Some(0));

    // 5. Wave 2 audit regressions:
    //    - `rebut agent verify` hits ROLE_FIREWALL_VIOLATION (not PROTECTED_GOVERNANCE_PATH)
    //    - MCP default (non-full) blocks `rebut_verify_proof` and `rebut_audit_report` with MCP_TOOL_DISABLED
    //    - `rebut mcp serve --role verifier` cannot override locked `REBUT_AGENT_ROLE=verifier_blind`
    let agent_verify_out = rebut::engines::hooks::run_hook_event(
        repo,
        "pre-tool",
        &json!({
            "agent_role": "verifier_blind",
            "tool_name": "Bash",
            "tool_input": { "command": "rebut agent verify --fast" }
        })
        .to_string(),
    );
    assert_eq!(agent_verify_out.exit_code, 2);
    assert_eq!(
        agent_verify_out
            .stdout_json
            .as_ref()
            .and_then(|v| v["code"].as_str()),
        Some("ROLE_FIREWALL_VIOLATION")
    );

    let cfg_default = rebut::interface::mcp::McpServerConfig {
        full: false,
        trust_repo_config: false,
        locked_role: None,
    };
    let (res_vp, err_vp) = rebut::interface::mcp::dispatch_mcp_tool_with_config(
        repo,
        "rebut_verify_proof",
        &json!({ "target": "FUNC:x", "test": "tests/test_x.py" }),
        &cfg_default,
    );
    assert!(err_vp && res_vp["code"] == "MCP_TOOL_DISABLED", "{}", res_vp);
    let (res_aud, err_aud) = rebut::interface::mcp::dispatch_mcp_tool_with_config(
        repo,
        "rebut_audit_report",
        &json!({}),
        &cfg_default,
    );
    assert!(err_aud && res_aud["code"] == "MCP_TOOL_DISABLED", "{}", res_aud);

    let mcp_override = Command::new(bin)
        .args(["mcp", "serve", "--role", "verifier", "--path", repo.to_str().unwrap()])
        .env("REBUT_AGENT_ROLE", "verifier_blind")
        .output()
        .expect("mcp role override check");
    assert_eq!(
        mcp_override.status.code(),
        Some(1),
        "CLI `--role verifier` must NOT override REBUT_AGENT_ROLE=verifier_blind: {}",
        String::from_utf8_lossy(&mcp_override.stderr)
    );
}

#[test]
fn test_w6_6_rust_inline_impact_mod_rs_exclusion_and_session_state_compat() {
    // 1. Rust inline #[cfg(test)] cross-module impact + tests/common/mod.rs exclusion
    let rs_dir = tempdir().expect("rs tempdir");
    let rs_repo = rs_dir.path();
    init_git_repo(rs_repo);
    fs::create_dir_all(rs_repo.join("src")).unwrap();
    fs::create_dir_all(rs_repo.join("tests/common")).unwrap();
    fs::write(
        rs_repo.join("Cargo.toml"),
        "[package]\nname = \"w6_impact_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        rs_repo.join("src/lib.rs"),
        "pub mod core;\npub mod service;\n",
    )
    .unwrap();
    fs::write(
        rs_repo.join("src/core.rs"),
        "pub fn double(x: i32) -> i32 {\n    x * 2\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_double() {\n        assert_eq!(double(3), 6);\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        rs_repo.join("src/service.rs"),
        "use crate::core::double;\n\npub fn compute_fee(x: i32) -> i32 {\n    double(x) + 1\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_compute_fee() {\n        assert_eq!(compute_fee(3), 7);\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        rs_repo.join("tests/common/mod.rs"),
        "pub fn helper_only() -> i32 { 42 }\n",
    )
    .unwrap();
    git(rs_repo, &["add", "-A"]);
    git(rs_repo, &["commit", "-m", "base"]);

    // Change `core::double` AND update `core`'s own inline test so local mutation passes,
    // while `src/service.rs`'s inline test silently breaks!
    fs::write(
        rs_repo.join("src/core.rs"),
        "pub fn double(x: i32) -> i32 {\n    x * 3\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_double() {\n        assert_eq!(double(3), 9);\n        assert_eq!(double(0), 0);\n    }\n}\n",
    )
    .unwrap();

    let rs_rep = run_pr_gate(
        rs_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            max_targets: 4,
            max_mutants: 4,
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(rs_rep.exit_code, 1, "Must catch Rust inline caller regression: {:?}", rs_rep);
    assert!(
        rs_rep
            .findings
            .iter()
            .any(|f| f.code == "CROSS_MODULE_REGRESSION" && f.file == "src/service.rs"),
        "Expected CROSS_MODULE_REGRESSION on src/service.rs, got: {:?}",
        rs_rep.findings
    );
    assert!(
        !rs_rep
            .impact_test_results
            .iter()
            .any(|r| r.test_file.ends_with("mod.rs")),
        "Must exclude tests/common/mod.rs from impact candidates"
    );

    // 2. SessionState Stop-hook compatibility when `.rebut/` ALREADY exists vs 0-byte read-only without `.rebut/`
    let py_dir = tempdir().expect("py tempdir");
    let py_repo = py_dir.path();
    init_git_repo(py_repo);
    fs::create_dir_all(py_repo.join("src")).unwrap();
    fs::create_dir_all(py_repo.join("tests")).unwrap();
    fs::write(
        py_repo.join("src/math.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        py_repo.join("tests/test_math.py"),
        "from src.math import add\n\ndef test_add():\n    assert add(2, 3) == 5\n    assert add(-1, 4) == 3\n",
    )
    .unwrap();
    git(py_repo, &["add", "-A"]);
    git(py_repo, &["commit", "-m", "base"]);

    fs::write(
        py_repo.join("src/math.py"),
        "def add(a: int, b: int) -> int:\n    return a + b + 1\n",
    )
    .unwrap();
    fs::write(
        py_repo.join("tests/test_math.py"),
        "from src.math import add\n\ndef test_add():\n    assert add(2, 3) == 6\n    assert add(-1, 4) == 4\n    assert add(0, 0) == 1\n",
    )
    .unwrap();

    // Without `.rebut/`, `rebut verify` records nothing (0-byte read-only)
    let r_ro = run_pr_gate(
        py_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            record_session_if_present: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(r_ro.exit_code, 0, "{:?}", r_ro.findings);
    assert!(!py_repo.join(".rebut").exists());

    // CI checkout with tracked `.rebut/axioms.md` ONLY (no session_state.json) MUST stay 0-byte read-only!
    fs::create_dir_all(py_repo.join(".rebut")).unwrap();
    fs::write(py_repo.join(".rebut/axioms.md"), "# Team axioms\n").unwrap();
    let r_ci_axioms = run_pr_gate(
        py_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            record_session_if_present: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(r_ci_axioms.exit_code, 0, "{:?}", r_ci_axioms.findings);
    assert!(
        !rebut::foundation::config::SessionState::exists_on_disk(py_repo),
        "Tracked .rebut/axioms.md alone must NOT create session_state.json in CI!"
    );

    // Once `.rebut/session_state.json` exists (active hooked session), `rebut verify` updates
    // `verified_targets` ONLY when exit_code == 0!
    let seed_state = rebut::foundation::config::SessionState::default();
    seed_state.save(py_repo).unwrap();
    let r_gov = run_pr_gate(
        py_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            record_session_if_present: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(r_gov.exit_code, 0, "{:?}", r_gov.findings);
    let state = rebut::foundation::config::SessionState::load(py_repo);
    assert!(
        state.verified_targets.contains_key("src/math.py::add"),
        "Active governed session must update SessionState.verified_targets on PASS: {:?}",
        state.verified_targets
    );
}

#[test]
fn test_w6_7_egm_audit_regressions_witness_edge_cases_2hop_helper_compact_and_firewall() {
    let bin = env!("CARGO_BIN_EXE_rebut");

    // 1. Tier-A Witness: 0-arg fn (no crash), same-module @dataclass (no false counterexample),
    //    PEP 604 `int | None` (real counterexample), and 0 orphan `_rebut_wit_*` files in sandbox!
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/mod_a.py"),
        r#"from dataclasses import dataclass

@dataclass
class Quote:
    total: int

def zero_arg() -> int:
    return 5 + 2

def quote_tier(x: int | None) -> Quote:
    if x is None:
        return Quote(total=0)
    if x > 10:
        return Quote(total=x - 1)
    return Quote(total=x)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_mod_a.py"),
        r#"from src.mod_a import zero_arg, quote_tier, Quote

def test_mod_a():
    assert zero_arg() >= 0
    assert quote_tier(None) == Quote(total=0)
    assert quote_tier(5) == Quote(total=5)
    assert quote_tier(20) == Quote(total=19)
"#,
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    fs::write(
        repo.join("src/mod_a.py"),
        r#"from dataclasses import dataclass

@dataclass
class Quote:
    total: int

def zero_arg() -> int:
    return 5 + 3

def quote_tier(x: int | None) -> Quote:
    if x is None:
        return Quote(total=0)
    if x > 10:
        return Quote(total=x - 2)
    return Quote(total=x)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_mod_a.py"),
        r#"from src.mod_a import zero_arg, quote_tier, Quote

def test_mod_a():
    assert zero_arg() >= 0
    assert quote_tier(None) == Quote(total=0)
    assert quote_tier(5) == Quote(total=5)
    assert quote_tier(20) == Quote(total=18)
"#,
    )
    .unwrap();

    let rep = run_pr_gate(repo, &PrGateOptions::for_verify(None, false, 8, 4));
    assert_eq!(rep.exit_code, 1, "Weak assertions must fail: {:?}", rep);
    // Zero-arg witness succeeds cleanly without ValueError crash
    assert!(
        rep.findings.iter().any(|f| {
            f.symbol.as_deref() == Some("zero_arg")
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.kind == "runtime_counterexample")
        }),
        "0-arg pure fn must emit runtime_counterexample without crashing: {:?}",
        rep.findings
    );
    // PEP 604 `int | None` + same-module `@dataclass Quote`: witness must pinpoint x=10 with genuinely DIFFERENT Quote values!
    let qt_wit = rep
        .findings
        .iter()
        .find_map(|f| {
            if f.symbol.as_deref() == Some("quote_tier") {
                f.witness.as_ref().filter(|w| w.kind == "runtime_counterexample")
            } else {
                None
            }
        })
        .expect("PEP 604 int|None dataclass fn must get Tier-A witness");
    assert_ne!(
        qt_wit.head_outcome, qt_wit.mutant_outcome,
        "Same-module dataclass must NOT emit bogus identical-value counterexample: {:?}",
        qt_wit
    );

    // 2. True 2-hop impact chain (core -> mid -> app -> test_app) + non-conftest helper `tests/factories.py` ignored
    //    + subdirectory `--path src` works cleanly without false TEST_FILE_DELETED!
    let d2 = tempdir().expect("d2");
    let r2 = d2.path();
    init_git_repo(r2);
    fs::create_dir_all(r2.join("pkg")).unwrap();
    fs::create_dir_all(r2.join("tests")).unwrap();
    fs::write(r2.join("pkg/__init__.py"), "").unwrap();
    fs::write(r2.join("pkg/core.py"), "def base(x: int) -> int:\n    return x * 2\n").unwrap();
    fs::write(r2.join("pkg/mid.py"), "from pkg.core import base\ndef mid(x: int) -> int:\n    return base(x) + 1\n").unwrap();
    fs::write(r2.join("pkg/app.py"), "from pkg.mid import mid\ndef app(x: int) -> int:\n    return mid(x) + 10\n").unwrap();
    fs::write(r2.join("tests/factories.py"), "from pkg.core import base\ndef make_val():\n    return base(1)\n").unwrap();
    fs::write(r2.join("tests/test_core.py"), "from pkg.core import base\ndef test_base():\n    assert base(2) == 4\n    assert base(0) == 0\n").unwrap();
    fs::write(r2.join("tests/test_app.py"), "from pkg.app import app\ndef test_app():\n    assert app(2) == 15\n").unwrap();
    git(r2, &["add", "-A"]);
    git(r2, &["commit", "-m", "base"]);

    // Edit `pkg/core.py` + `tests/test_core.py` (clean local test, breaks 2-hop `tests/test_app.py`)
    fs::write(r2.join("pkg/core.py"), "def base(x: int) -> int:\n    return x * 3\n").unwrap();
    fs::write(r2.join("tests/test_core.py"), "from pkg.core import base\ndef test_base():\n    assert base(2) == 6\n    assert base(0) == 0\n").unwrap();

    // Run from subdirectory `r2/pkg` to verify git toplevel anchoring (no false TEST_FILE_DELETED!)
    let rep2 = run_pr_gate(&r2.join("pkg"), &PrGateOptions::for_verify(None, false, 8, 4));
    assert_eq!(rep2.exit_code, 1, "{:?}", rep2.findings);
    assert!(
        !rep2.findings.iter().any(|f| f.code == "TEST_FILE_DELETED"),
        "Subdirectory invocation must NOT false-trigger TEST_FILE_DELETED: {:?}",
        rep2.findings
    );
    assert!(
        rep2.findings
            .iter()
            .any(|f| f.code == "CROSS_MODULE_REGRESSION" && f.file == "tests/test_app.py"),
        "True 2-hop caller test_app.py must be caught: {:?}",
        rep2.findings
    );
    assert!(
        !rep2
            .impact_test_results
            .iter()
            .any(|r| r.test_file == "tests/factories.py"),
        "Helper file tests/factories.py must NOT be executed as impact test: {:?}",
        rep2.impact_test_results
    );

    // 3. Role Firewall closes `rebut agent verify`, `rebut test unbind`, `rebut pr-gate` (verifier_blind),
    //    and unrecognized REBUT_AGENT_ROLE fails closed!
    for (role, cmd_str) in [
        ("coder", "rebut agent verify"),
        ("coder", "rebut test unbind --target FUNC:a --test t.py"),
        ("verifier_blind", "rebut pr-gate --base main"),
    ] {
        let mut hk = Command::new(bin)
            .args(["hook", "run", "--event", "pre-tool", "--path", r2.to_str().unwrap()])
            .env("REBUT_AGENT_ROLE", role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook");
        {
            let stdin = hk.stdin.as_mut().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"tool_name":"Bash","tool_input":{"command":cmd_str}})
            )
            .unwrap();
        }
        let out = hk.wait_with_output().expect("wait hook");
        assert_eq!(
            out.status.code(),
            Some(2),
            "Bash firewall must block `{}` for role={}: stdout={} stderr={}",
            cmd_str,
            role,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let bad_role = Command::new(bin)
        .args(["verify", "--path", r2.to_str().unwrap(), "--fast"])
        .env("REBUT_AGENT_ROLE", "rogue_typo_role")
        .output()
        .expect("unknown role");
    assert_eq!(
        bad_role.status.code(),
        Some(1),
        "Unrecognized REBUT_AGENT_ROLE must fail closed!"
    );

    // 4. `format_verify_compact` renders blocking error strictly ahead of 6 preceding warnings
    let mut findings = Vec::new();
    for i in 0..6 {
        findings.push(rebut::engines::pr_gate::PrGateFinding {
            category: "mutation".into(),
            code: "NO_MATCHING_TEST_FOUND".into(),
            severity: "warning".into(),
            file: format!("src/u{}.py", i),
            line: Some(1),
            symbol: None,
            message: format!("No test for u{}", i),
            remediation: None,
            witness: None,
        });
    }
    findings.push(rebut::engines::pr_gate::PrGateFinding {
        category: "impact".into(),
        code: "CROSS_MODULE_REGRESSION".into(),
        severity: "error".into(),
        file: "tests/test_app.py".into(),
        line: None,
        symbol: Some("pkg/app.py".into()),
        message: "AssertionError: 21 != 15".into(),
        remediation: None,
        witness: None,
    });
    let synth = rebut::engines::pr_gate::PrGateReport {
        schema_version: "1.0".into(),
        tool_version: "1.0.0".into(),
        verdict: "fail".into(),
        exit_code: 1,
        diff: None,
        summary: rebut::engines::pr_gate::PrGateSummary {
            errors: 1,
            warnings: 6,
            ..Default::default()
        },
        findings,
        impact_test_results: Vec::new(),
        executed_test_files: Vec::new(),
        waivers_applied: Vec::new(),
        timing_ms: 10,
        consolidated_verdict: None,
    };
    let compact = format_verify_compact(&synth);
    assert!(
        compact.contains("[CROSS_MODULE_REGRESSION] tests/test_app.py"),
        "Blocking error MUST NEVER be hidden behind warnings:\n{}",
        compact
    );
    assert!(
        compact.contains("omitted"),
        "Truncated warnings must display omitted count:\n{}",
        compact
    );
}

#[test]
fn test_w6_8_suite6_noise_and_hunk_bleed_fixes() {
    // 1. Python `RemConvFunc` skips equivalent wrappers (`list`/`tuple`/`set`/`float`/`sorted`
    //    and `if bool(x):`) while preserving high-signal `abs(x)` and value-position `bool(x)`.
    let py_src = "\
def normalize(xs, x):
    a = list(xs)
    b = tuple(xs)
    c = set(xs)
    d = float(x)
    e = sorted(a)
    if bool(e):
        return abs(x)
    return bool(x)
";
    let muts = rebut::analyzers::mutation::MicroMutationGate::collect_mutants_for_target_with_context(
        py_src,
        Some("src/norm.py"),
        Some("python"),
        1,
        12,
        64,
    );
    let descs: Vec<&str> = muts.iter().map(|m| m.mutation.as_str()).collect();
    for noisy in ["Drop list", "Drop tuple", "Drop set", "Drop float", "Drop sorted"] {
        assert!(
            !descs.iter().any(|d| d.contains(noisy)),
            "Equivalent wrapper mutant `{}` must NOT be emitted: {:?}",
            noisy,
            descs
        );
    }
    assert!(
        descs.iter().any(|d| d.contains("Drop abs")),
        "High-signal `abs(x)` drop must remain: {:?}",
        descs
    );
    assert!(
        muts.iter()
            .any(|m| m.mutation.contains("Drop bool") && m.line == 9),
        "Value-position `return bool(x)` drop must remain: {:?}",
        muts
    );
    assert!(
        !muts
            .iter()
            .any(|m| m.mutation.contains("Drop bool") && m.line == 7),
        "Condition-position `if bool(e):` must NOT emit equivalent Drop bool: {:?}",
        muts
    );

    // 2. Adding 1 line in a JS constructor must NOT bleed onto untouched sibling lines `±2` away!
    let js_dir = tempdir().expect("js tempdir");
    let js_repo = js_dir.path();
    init_git_repo(js_repo);
    fs::create_dir_all(js_repo.join("lib")).unwrap();
    fs::create_dir_all(js_repo.join("tests")).unwrap();
    fs::write(
        js_repo.join("package.json"),
        "{\"name\":\"hunk-bleed-test\",\"type\":\"module\"}\n",
    )
    .unwrap();
    fs::write(
        js_repo.join("lib/cmd.js"),
        "\
export class Cmd {
  constructor() {
    this._a = false;
    this._b = null;
    this._c = 1;
    this._d = 2;
  }
  val() { return this._c + this._d; }
}
",
    )
    .unwrap();
    fs::write(
        js_repo.join("tests/cmd.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { Cmd } from '../lib/cmd.js';\ntest('val', () => {\n  const c = new Cmd();\n  assert.equal(c.val(), 3);\n});\n",
    )
    .unwrap();
    git(js_repo, &["add", "-A"]);
    git(js_repo, &["commit", "-m", "base"]);

    // Add 1 single line (`this._extra = 10;`) inside constructor; `_a`/`_b`/`_c`/`_d` untouched!
    fs::write(
        js_repo.join("lib/cmd.js"),
        "\
export class Cmd {
  constructor() {
    this._a = false;
    this._b = null;
    this._c = 1;
    this._extra = 10;
    this._d = 2;
  }
  val() { return this._c + this._d + this._extra; }
}
",
    )
    .unwrap();
    fs::write(
        js_repo.join("tests/cmd.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { Cmd } from '../lib/cmd.js';\ntest('val', () => {\n  const c = new Cmd();\n  assert.equal(c.val(), 13);\n  assert.equal(c._extra, 10);\n});\n",
    )
    .unwrap();

    let js_rep = run_pr_gate(
        js_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: false,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(
        js_rep.exit_code, 0,
        "Untouched constructor fields (`_a`, `_b`) must NOT cause false rejects: {:?}",
        js_rep.findings
    );

    // 3. New internal helper module (`mypkg/analyzer.py` re-exported from `mypkg/__init__.py`)
    //    discovers `tests/test_mypkg_v2.py` cleanly without `NO_MATCHING_TEST_FOUND`.
    let py_dir = tempdir().expect("py helper tempdir");
    let py_repo = py_dir.path();
    init_git_repo(py_repo);
    fs::create_dir_all(py_repo.join("mypkg")).unwrap();
    fs::create_dir_all(py_repo.join("tests")).unwrap();
    fs::write(py_repo.join("mypkg/__init__.py"), "def ping():\n    return 1\n").unwrap();
    fs::write(
        py_repo.join("tests/test_base.py"),
        "import mypkg\n\ndef test_ping():\n    assert mypkg.ping() == 1\n",
    )
    .unwrap();
    git(py_repo, &["add", "-A"]);
    git(py_repo, &["commit", "-m", "base"]);

    fs::write(
        py_repo.join("mypkg/analyzer.py"),
        "def _score(n: int) -> int:\n    return n * 2 + 1 if n > 0 else 0\n",
    )
    .unwrap();
    fs::write(
        py_repo.join("mypkg/__init__.py"),
        "from mypkg.analyzer import _score\n\ndef ping():\n    return 1\n\ndef analyze(n: int) -> int:\n    return _score(n)\n",
    )
    .unwrap();
    fs::write(
        py_repo.join("tests/test_mypkg_v2.py"),
        "import mypkg\n\ndef test_analyze():\n    assert mypkg.analyze(3) == 7\n    assert mypkg.analyze(0) == 0\n    assert mypkg.analyze(-2) == 0\n",
    )
    .unwrap();

    let py_rep = run_pr_gate(
        py_repo,
        &PrGateOptions {
            worktree_mode: true,
            mutate_paths: vec!["**".into()],
            hunk_only_mutation: true,
            enable_witness: true,
            enable_impact_tests: true,
            ..PrGateOptions::default()
        },
    );
    assert_eq!(py_rep.exit_code, 0, "{:?}", py_rep.findings);
    assert!(
        !py_rep
            .findings
            .iter()
            .any(|f| f.code == "NO_MATCHING_TEST_FOUND"),
        "Helper module re-exported via package must discover changed test file: {:?}",
        py_rep.findings
    );
}
