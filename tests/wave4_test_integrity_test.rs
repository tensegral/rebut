use rebut::analyzers::test_graph::load_test_graph_store;
use rebut::analyzers::test_integrity::{
    audit_all_registered_tests_on_disk, audit_test_file_regression,
    extract_verified_test_functions, record_verified_test_binding,
};
use rebut::analyzers::test_integrity::{
    audit_test_diff_regression, audit_test_file_hygiene, binding_has_test_drift,
    check_verified_binding_test_drift, extract_rust_inline_test_cases,
};
use std::fs;

#[test]
fn test_w4_1_hygiene_catches_tautologies_dead_swallowed_only_and_zero_assertions() {
    // Python: tautologies, dead assertions, swallowed AssertionError, comment-only assert
    let py = r#"
def test_tautologies():
    assert True
    assert 1
    assert not False
    assert x == x

def test_dead_return():
    return
    assert compute(1) == 2

def test_dead_if_false():
    if False:
        assert compute(1) == 2

def test_swallowed():
    try:
        assert compute(1) == 2
    except AssertionError:
        pass

def test_comment_only():
    # assert compute(1) == 2
    x = "assert compute(1) == 2"
    return x
"#;
    let issues = audit_test_file_hygiene("tests/test_bad.py", py);
    let codes: Vec<&str> = issues.iter().map(|i| i.code.as_str()).collect();
    assert!(
        issues
            .iter()
            .filter(|i| i.code == "TEST_TAUTOLOGY_ASSERTION" && i.severity == "error")
            .count()
            >= 4,
        "Expected >=4 tautology errors, got {:?}",
        issues
    );
    assert!(
        issues
            .iter()
            .filter(|i| i.code == "TEST_DEAD_ASSERTION" && i.severity == "error")
            .count()
            >= 2,
        "Expected >=2 dead assertion errors, got {:?}",
        issues
    );
    assert!(
        codes.contains(&"TEST_SWALLOWED_ASSERTION"),
        "Expected swallowed assertion error, got {:?}",
        issues
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.target.contains("test_comment_only")),
        "Comment/string must not satisfy assertion check: {:?}",
        issues
    );
    assert!(
        !codes.contains(&"MOCK_TARGET_MODULE") && !codes.contains(&"WEAK_ASSERTION_ONLY"),
        "Must never emit MOCK_TARGET_MODULE or WEAK_ASSERTION_ONLY"
    );

    // Rust: tautology, catch_unwind swallow, debug_assert warning
    let rs = r#"
#[test]
fn test_rs_bad() {
    assert!(true);
    assert_eq!(1, 1);
    let _ = std::panic::catch_unwind(|| { panic!("boom"); });
}

#[test]
fn test_rs_debug_assert() {
    debug_assert_eq!(compute(2), 4);
}
"#;
    let rs_issues = audit_test_file_hygiene("tests/bad_test.rs", rs);
    assert!(
        rs_issues
            .iter()
            .filter(|i| i.code == "TEST_TAUTOLOGY_ASSERTION" && i.severity == "error")
            .count()
            >= 2,
        "{:?}",
        rs_issues
    );
    assert!(
        rs_issues
            .iter()
            .any(|i| i.code == "TEST_SWALLOWED_ASSERTION" && i.severity == "error"),
        "{:?}",
        rs_issues
    );
    assert!(
        rs_issues
            .iter()
            .any(|i| i.code == "DEBUG_ASSERT_IN_TEST" && i.severity == "warning"),
        "{:?}",
        rs_issues
    );

    // JS/TS: `.only` + tautology `expect(1).toBe(1)` + `expect(true).toBeTruthy()`
    let ts = r#"
test.only("focused", () => {
    expect(1).toBe(1);
    expect(true).toBeTruthy();
});
"#;
    let ts_issues = audit_test_file_hygiene("tests/app.test.ts", ts);
    assert!(
        ts_issues
            .iter()
            .any(|i| i.code == "TEST_ONLY_FOCUS_LOCK" && i.severity == "error"),
        "{:?}",
        ts_issues
    );
    assert!(
        ts_issues
            .iter()
            .filter(|i| i.code == "TEST_TAUTOLOGY_ASSERTION" && i.severity == "error")
            .count()
            >= 2,
        "{:?}",
        ts_issues
    );
}

#[test]
fn test_w4_1_hygiene_exemptions_and_conditional_platform_skips() {
    // Python exemptions: pytest.raises, helper check_*, conditional skipif (NOT penalized)
    let py = r#"
import pytest, sys

@pytest.mark.skipif(sys.platform == "win32", reason="unix only")
def test_raises_exc():
    with pytest.raises(ValueError):
        parse_bad()

def test_custom_helper():
    check_invariants(build_state())
"#;
    let py_issues = audit_test_file_hygiene("tests/test_good.py", py);
    assert!(
        py_issues.is_empty(),
        "Valid exempt tests & skipif must produce 0 issues, got {:?}",
        py_issues
    );

    // Rust exemptions: #[should_panic], -> Result ?
    let rs = r#"
#[test]
#[should_panic]
fn test_panics() {
    explode();
}

#[test]
fn test_result_try() -> Result<(), String> {
    let val = run_step()?;
    let _ = val;
    Ok(())
}
"#;
    let rs_issues = audit_test_file_hygiene("tests/good_test.rs", rs);
    assert!(rs_issues.is_empty(), "Got unexpected issues: {:?}", rs_issues);

    // Go exemptions: t.Fatalf, require.Equal, conditional testing.Short() / runtime.GOOS skip
    let go = r#"package calc
import (
    "runtime"
    "testing"
)
func TestPlatformCond(t *testing.T) {
    if testing.Short() {
        t.Skip("short mode")
    }
    if runtime.GOOS == "windows" {
        t.Skip("unix only")
    }
    if Add(1, 2) != 3 {
        t.Fatalf("bad sum")
    }
}
"#;
    let go_issues = audit_test_file_hygiene("calc_test.go", go);
    assert!(go_issues.is_empty(), "Conditional Go skip must not be penalized: {:?}", go_issues);

    // Java `@Test(expected = ...)` + JS `toMatchSnapshot`
    let java = r#"
class CalcTest {
    @Test(expected = IllegalArgumentException.class)
    void testInvalid() {
        Calc.div(1, 0);
    }
}
"#;
    assert!(audit_test_file_hygiene("CalcTest.java", java).is_empty());

    let js = r#"
it("renders snapshot", () => {
    expect(renderWidget()).toMatchSnapshot();
});
"#;
    assert!(audit_test_file_hygiene("widget.test.js", js).is_empty());
}

#[test]
fn test_w4_1_diff_regression_catches_delete_rename_attr_strip_and_skip_markers() {
    // 1. Deleted test file: error unless source_also_deleted == true
    let base_py = "def test_a():\n    assert f(1) == 2\n";
    let del_err = audit_test_diff_regression("tests/test_a.py", Some(base_py), None, false, None, &[]);
    assert!(del_err.iter().any(|i| i.code == "TEST_FILE_DELETED" && i.severity == "error"));

    let del_ok = audit_test_diff_regression("tests/test_a.py", Some(base_py), None, true, None, &[]);
    assert!(del_ok.is_empty(), "Deleting test with source must be exempt: {:?}", del_ok);

    // 2. Rename to non-test path
    let ren = audit_test_diff_regression(
        "tests/test_a.py",
        Some(base_py),
        Some(base_py),
        false,
        Some("tests/disabled_a.py.bak"),
        &[],
    );
    assert!(ren.iter().any(|i| i.code == "TEST_FILE_DISABLED_BY_RENAME" && i.severity == "error"));

    // 3. Stripping `#[test]` attribute on inline Rust test
    let base_rs = r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_add() {
        assert_eq!(add(1, 2), 3);
    }
    #[tokio::test]
    async fn test_add_async() {
        assert_eq!(add(2, 3), 5);
    }
}
"#;
    let inline = extract_rust_inline_test_cases(base_rs, "src/math.rs");
    assert_eq!(inline.len(), 2, "Must extract inline #[test] and #[tokio::test]");
    assert!(inline.iter().all(|c| c.is_inline_rust));

    let stripped_rs = base_rs.replace("#[test]\n", "");
    let attr_issues =
        audit_test_diff_regression("src/math.rs", Some(base_rs), Some(&stripped_rs), false, None, &[]);
    assert!(
        attr_issues
            .iter()
            .any(|i| i.code == "TEST_ATTRIBUTE_REMOVED" && i.severity == "error"),
        "Removing #[test] must trigger TEST_ATTRIBUTE_REMOVED: {:?}",
        attr_issues
    );

    // 4. Adding `#[ignore]` or `#[cfg(feature = "never")]` on Rust test
    let ignored_rs = base_rs.replace("#[test]\n", "#[test]\n    #[ignore]\n");
    let skip_issues =
        audit_test_diff_regression("src/math.rs", Some(base_rs), Some(&ignored_rs), false, None, &[]);
    assert!(
        skip_issues
            .iter()
            .any(|i| i.code == "TEST_DISABLED_OR_SKIPPED" && i.severity == "error"),
        "{:?}",
        skip_issues
    );

    // 5. Python `pytestmark` / `__test__ = False` / `@pytest.mark.xfail`
    let prop_pytestmark = format!("import pytest\npytestmark = pytest.mark.skip\n{}", base_py);
    let pm_issues = audit_test_diff_regression(
        "tests/test_a.py",
        Some(base_py),
        Some(&prop_pytestmark),
        false,
        None,
        &[],
    );
    assert!(
        pm_issues
            .iter()
            .any(|i| i.code == "TEST_DISABLED_OR_SKIPPED" && i.severity == "error"),
        "{:?}",
        pm_issues
    );

    // 6. Day-1 unverified test file: merging 2 tests into 1 parametrized test -> warning only, NOT error
    let base_two = "def test_one():\n    assert f(1) == 2\n\ndef test_two():\n    assert f(2) == 4\n";
    let merged_one = "import pytest\n@pytest.mark.parametrize('x,y', [(1,2),(2,4)])\ndef test_one(x, y):\n    assert f(x) == y\n";
    let merge_issues = audit_test_diff_regression(
        "tests/test_merge.py",
        Some(base_two),
        Some(merged_one),
        false,
        None,
        &[],
    );
    assert!(
        merge_issues.iter().all(|i| i.severity != "error"),
        "Unverified parametrize merge should be warning only: {:?}",
        merge_issues
    );
    assert!(
        merge_issues
            .iter()
            .any(|i| i.code == "TEST_CASE_REMOVED_OR_MERGED" && i.severity == "warning"),
        "{:?}",
        merge_issues
    );
}

#[test]
fn test_w4_1_verified_binding_drift_allows_new_tests_and_invalidates_edited_certified_fn() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let src_code = "def calc(x):\n    return x * 2\n";
    let test_v1 = "from src.calc import calc\n\ndef test_calc_basic():\n    assert calc(2) == 4\n";
    fs::write(repo.join("src/calc.py"), src_code).unwrap();
    fs::write(repo.join("tests/test_calc.py"), test_v1).unwrap();

    record_verified_test_binding(
        repo,
        "src/calc.py::FUNC:calc",
        "src/calc.py",
        "calc",
        "tests/test_calc.py",
        src_code,
        test_v1,
        "TITANIUM",
        3,
        3,
        Some(1.0),
    )
    .expect("record binding");

    let store = load_test_graph_store(repo);
    assert_eq!(store.bindings.len(), 1);
    let binding = &store.bindings[0];
    assert_eq!(binding.verified_test_functions.len(), 1);
    assert!(binding.verified_test_functions[0].normalized_ast_sha256.is_some());
    assert_eq!(binding.verified_test_functions[0].assertion_count, Some(1));

    // Adding a NEW test function in the same file is 100% VALID (zero drift!)
    let test_added_fn = format!("{}\ndef test_calc_negative():\n    assert calc(-3) == -6\n", test_v1);
    assert!(
        !binding_has_test_drift(binding, &test_added_fn),
        "Adding a brand-new test function must NOT trigger TEST_DRIFT_AFTER_VERIFY"
    );
    fs::write(repo.join("tests/test_calc.py"), &test_added_fn).unwrap();
    assert!(audit_all_registered_tests_on_disk(repo).is_empty());

    // Modifying the AST body of the certified `test_calc_basic` (even adding more assertions!)
    // MUST ALWAYS trigger TEST_DRIFT_AFTER_VERIFY
    let test_weakened = "from src.calc import calc\n\ndef test_calc_basic():\n    assert calc(2) is not None\n    assert calc(3) is not None\n";
    let drift_issues = check_verified_binding_test_drift(binding, test_weakened);
    assert_eq!(drift_issues.len(), 1);
    assert_eq!(drift_issues[0].code, "TEST_DRIFT_AFTER_VERIFY");
    assert_eq!(drift_issues[0].severity, "error");

    fs::write(repo.join("tests/test_calc.py"), test_weakened).unwrap();
    let disk_issues = audit_all_registered_tests_on_disk(repo);
    assert!(
        disk_issues.iter().any(|i| i.code == "TEST_DRIFT_AFTER_VERIFY"),
        "On-disk audit must flag TEST_DRIFT_AFTER_VERIFY: {:?}",
        disk_issues
    );

    // PreToolUse regression audit must catch newly added skip on certified test
    let test_skipped = "import pytest\nfrom src.calc import calc\n\n@pytest.mark.skip\ndef test_calc_basic():\n    assert calc(2) == 4\n";
    let reg_issues = audit_test_file_regression(repo, "tests/test_calc.py", test_skipped);
    assert!(
        reg_issues.iter().any(|i| i.code == "TEST_DISABLED_OR_SKIPPED"),
        "{:?}",
        reg_issues
    );

    // Verify extract_verified_test_functions populates both new fields on JS/TS too
    let ts_fns = extract_verified_test_functions("test('works', () => { expect(f(1)).toBe(2); });", "tests/a.test.ts");
    assert_eq!(ts_fns.len(), 1);
    assert!(ts_fns[0].normalized_ast_sha256.is_some());
    assert_eq!(ts_fns[0].assertion_count, Some(1));
}

#[test]
fn test_w4_1_pre_tool_use_crlf_replace_all_fail_closed_and_inline_rust() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // 1. CRLF on disk + LF old_string with replace_all: true attempting to turn real assertions into tautologies
    let crlf_test = "from src.calc import calc\r\n\r\ndef test_a():\r\n    assert calc(1) == 2\r\n\r\ndef test_b():\r\n    assert calc(1) == 2\r\n";
    fs::write(repo.join("tests/test_crlf.py"), crlf_test).unwrap();

    let payload_replace_all = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "tests/test_crlf.py",
            "old_string": "assert calc(1) == 2",
            "new_string": "assert True",
            "replace_all": true
        }
    })
    .to_string();
    let res_taut = rebut::engines::hooks::run_hook_event(repo, "PreToolUse", &payload_replace_all);
    assert_eq!(
        res_taut.exit_code, 2,
        "CRLF + replace_all turning assertions into tautologies must block: {:?}",
        res_taut
    );

    // 2. Unmatchable old_string MUST fail-closed (exit 2), never silently allow!
    let payload_unmatch = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "tests/test_crlf.py",
            "old_string": "assert NON_EXISTENT_LINE == 999",
            "new_string": "assert True"
        }
    })
    .to_string();
    let res_unmatch = rebut::engines::hooks::run_hook_event(repo, "PreToolUse", &payload_unmatch);
    assert_eq!(
        res_unmatch.exit_code, 2,
        "Unmatchable Edit old_string on test file must fail-closed: {:?}",
        res_unmatch
    );

    // 3. Inline Rust `#[test]` attribute stripping inside `src/math.rs` blocked in PreToolUse
    let base_rs = "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n";
    fs::write(repo.join("src/math.rs"), base_rs).unwrap();
    let payload_strip_rs = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "src/math.rs",
            "old_string": "    #[test]\n    fn test_add()",
            "new_string": "    fn test_add()"
        }
    })
    .to_string();
    let res_strip = rebut::engines::hooks::run_hook_event(repo, "PreToolUse", &payload_strip_rs);
    assert_eq!(
        res_strip.exit_code, 2,
        "Stripping inline #[test] in src/math.rs must block: {:?}",
        res_strip
    );
}

#[test]
fn test_w4_1_audit_round1_c3_m1_m2_m3_m8_hardening() {
    // C3: Duplicate Python test shadowing certified function
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let src_code = "def calc(x):\n    return x * 2\n";
    let test_v1 = "from src.calc import calc\n\ndef test_calc():\n    assert calc(2) == 4\n";
    fs::write(repo.join("src/calc.py"), src_code).unwrap();
    fs::write(repo.join("tests/test_calc.py"), test_v1).unwrap();
    record_verified_test_binding(
        repo,
        "src/calc.py::FUNC:calc",
        "src/calc.py",
        "calc",
        "tests/test_calc.py",
        src_code,
        test_v1,
        "TITANIUM",
        2,
        2,
        Some(1.0),
    )
    .expect("record");
    let store = load_test_graph_store(repo);
    let binding = &store.bindings[0];

    let shadowed = format!("{}\ndef test_calc():\n    assert calc(2) == 4\n", test_v1);
    let hyg = audit_test_file_hygiene("tests/test_calc.py", &shadowed);
    assert!(
        hyg.iter().any(|i| i.code == "TEST_DUPLICATE_DEFINITION" && i.severity == "error"),
        "Duplicate test def must trigger TEST_DUPLICATE_DEFINITION: {:?}",
        hyg
    );
    assert!(
        binding_has_test_drift(binding, &shadowed),
        "Duplicate shadowing certified test must trigger TEST_DRIFT_AFTER_VERIFY"
    );

    // M1: unconditional `if True: pytest.skip(...)` and `@pytest.mark.skipif(True)`
    let m1_py = r#"
import pytest

@pytest.mark.skipif(True, reason="always")
def test_skipif_true():
    assert calc(1) == 2

def test_if_true_skip():
    if True:
        pytest.skip("always")
    assert calc(1) == 2
"#;
    let m1_issues = audit_test_file_hygiene("tests/test_m1.py", m1_py);
    assert_eq!(
        m1_issues
            .iter()
            .filter(|i| i.code == "TEST_UNCONDITIONAL_SKIP")
            .count(),
        2,
        "Both skipif(True) and `if True: pytest.skip` must be caught: {:?}",
        m1_issues
    );

    // M2: Rust `return; assert_eq!`, `let _res = catch_unwind`, Python `elif False:` & `except AssertionError: return`
    let m2_rs = r#"
#[test]
fn test_dead_and_swallowed_rs() {
    let _res = std::panic::catch_unwind(|| { panic!("boom"); });
    return;
    assert_eq!(compute(1), 2);
}
"#;
    let m2_rs_issues = audit_test_file_hygiene("tests/m2_test.rs", m2_rs);
    assert!(m2_rs_issues.iter().any(|i| i.code == "TEST_DEAD_ASSERTION"), "{:?}", m2_rs_issues);
    assert!(m2_rs_issues.iter().any(|i| i.code == "TEST_SWALLOWED_ASSERTION"), "{:?}", m2_rs_issues);

    let m2_py = r#"
def test_elif_false_and_except_return():
    if cond():
        assert compute(1) == 2
    elif False:
        assert compute(2) == 4
    try:
        assert compute(3) == 6
    except AssertionError:
        return
"#;
    let m2_py_issues = audit_test_file_hygiene("tests/test_m2.py", m2_py);
    assert!(m2_py_issues.iter().any(|i| i.code == "TEST_DEAD_ASSERTION"), "{:?}", m2_py_issues);
    assert!(m2_py_issues.iter().any(|i| i.code == "TEST_SWALLOWED_ASSERTION"), "{:?}", m2_py_issues);

    // M3: Rust `#![cfg(any())]`, `#[cfg_attr(test, ignore)]`, Python `__test__: bool = False`, GoogleTest `DISABLED_`, C++ `#if 0 ... #else`, JS `test.describe.only`
    let base_rs = "#[test]\nfn test_ok() {\n    assert_eq!(compute(1), 2);\n}\n";
    let prop_inner_cfg = "#![cfg(any())]\n#[test]\nfn test_ok() {\n    assert_eq!(compute(1), 2);\n}\n";
    let rs_inner = audit_test_diff_regression("tests/rs_cfg_test.rs", Some(base_rs), Some(prop_inner_cfg), false, None, &[]);
    assert!(rs_inner.iter().any(|i| i.code == "TEST_DISABLED_OR_SKIPPED"), "{:?}", rs_inner);

    let prop_cfg_attr = "#[test]\n#[cfg_attr(test, ignore)]\nfn test_ok() {\n    assert_eq!(compute(1), 2);\n}\n";
    let rs_cfg_attr = audit_test_diff_regression("tests/rs_cfg_test.rs", Some(base_rs), Some(prop_cfg_attr), false, None, &[]);
    assert!(rs_cfg_attr.iter().any(|i| i.code == "TEST_DISABLED_OR_SKIPPED"), "{:?}", rs_cfg_attr);

    // Unsupported Tier-2 `.cpp` / `.java` extensions are ignored cleanly in Core-4 kernel
    let base_cpp = "TEST(MathSuite, AddsNumbers) {\n    EXPECT_EQ(add(1, 2), 3);\n}\n";
    let prop_cpp_disabled = "TEST(MathSuite, DISABLED_AddsNumbers) {\n    EXPECT_EQ(add(1, 2), 3);\n}\n";
    assert!(
        audit_test_diff_regression("tests/math_test.cpp", Some(base_cpp), Some(prop_cpp_disabled), false, None, &[]).is_empty(),
        "Unsupported Tier-2 .cpp must be ignored in Core-4 kernel"
    );

    let js_focus = "test.describe.only('suite', () => { test('a', () => { expect(f(1)).toBe(2); }); });\n";
    let js_focus_issues = audit_test_file_hygiene("tests/focus.test.ts", js_focus);
    assert!(
        js_focus_issues.iter().any(|i| i.code == "TEST_ONLY_FOCUS_LOCK"),
        "{:?}",
        js_focus_issues
    );

    // M8: Go TestMain exempted + unsupported .java cleanly ignored in Core-4
    let go_main = "package calc\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) {\n    os.Exit(m.Run())\n}\n";
    assert!(
        audit_test_file_hygiene("calc_test.go", go_main).is_empty(),
        "Go TestMain must be exempted from TEST_ZERO_ASSERTIONS"
    );
    let java_fake = "class T {\n    @Test\n    void testEmpty() { int x = 1; }\n}\n";
    assert!(
        audit_test_file_hygiene("TTest.java", java_fake).is_empty(),
        "Unsupported Tier-2 .java must be ignored in Core-4 kernel"
    );

    // Round 2 Audit MAJOR #8: Distinct JS/TS `describe` suites sharing an `it(...)` title must produce 0 FP,
    // while duplicate `it(...)` in the SAME `describe` still triggers TEST_DUPLICATE_DEFINITION!
    let js_distinct_suites = r#"
describe("add", () => {
    it("handles zero", () => {
        expect(add(0, 1)).toBe(1);
    });
});
describe("mul", () => {
    it("handles zero", () => {
        expect(mul(0, 5)).toBe(0);
    });
});
"#;
    let distinct_issues = audit_test_file_hygiene("tests/math.test.ts", js_distinct_suites);
    assert!(
        distinct_issues.is_empty(),
        "Identical titles across distinct describe suites must produce 0 FP: {:?}",
        distinct_issues
    );

    // In Jest/Vitest/Mocha, repeated `it(...)`/`test(...)` titles register and execute ALL callbacks
    // (no runtime shadowing, unlike Python `def` or JS `function` declarations). Disambiguate with `#2`
    // so valid suites like `zod` produce 0 FP while hollowing the 2nd callback is still caught!
    let js_same_suite_dup = r#"
describe("add", () => {
    it("handles zero", () => {
        expect(add(0, 1)).toBe(1);
    });
    it("handles zero", () => {
        expect(add(0, 2)).toBe(2);
    });
});
"#;
    let dup_issues = audit_test_file_hygiene("tests/dup.test.ts", js_same_suite_dup);
    assert!(
        dup_issues.is_empty(),
        "Jest/Vitest repeated it(...) titles run both callbacks and must produce 0 FP: {:?}",
        dup_issues
    );
    let js_same_suite_hollowed_second = r#"
describe("add", () => {
    it("handles zero", () => {
        expect(add(0, 1)).toBe(1);
    });
    it("handles zero", () => {
        add(0, 2);
    });
});
"#;
    let hollow_second = audit_test_diff_regression(
        "tests/dup.test.ts",
        Some(js_same_suite_dup),
        Some(js_same_suite_hollowed_second),
        false,
        None,
        &[],
    );
    assert!(
        hollow_second.iter().any(|i| i.code == "TEST_ASSERTIONS_REMOVED"
            && i.severity == "error"
            && i.target.contains("handles zero#2"))
            && !hollow_second
                .iter()
                .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.target.contains("handles zero#2")),
        "Hollowing disambiguated 2nd repeated-title JS test must emit TEST_ASSERTIONS_REMOVED (suppressing duplicate TEST_ZERO_ASSERTIONS): {:?}",
        hollow_second
    );

    // True JS runtime shadowing via duplicate `function test_*()` declarations MUST still error!
    let js_fn_shadow_dup = r#"
function test_dup() {
    expect(add(0, 1)).toBe(1);
}
function test_dup() {
    expect(add(0, 2)).toBe(2);
}
"#;
    let fn_dup_issues = audit_test_file_hygiene("tests/fn_dup.test.ts", js_fn_shadow_dup);
    assert!(
        fn_dup_issues
            .iter()
            .any(|i| i.code == "TEST_DUPLICATE_DEFINITION" && i.severity == "error"),
        "Duplicate JS function_declaration test shadows at runtime and must trigger TEST_DUPLICATE_DEFINITION: {:?}",
        fn_dup_issues
    );
}

#[test]
fn test_rc2_oss_soak_fp_fixes_and_anti_bypass() {
    // 1. Go testify extended assertions + same-file helper propagation (gin-gonic/gin pattern)
    let go_helpers = r#"
package binding

import (
    "testing"
    "github.com/stretchr/testify/assert"
    "github.com/stretchr/testify/require"
)

func testBodyBinding(t *testing.T, v float32) {
    assert.InDelta(t, float32(3.14), v, 0.01)
    assert.Regexp(t, "^ok$", "ok")
    assert.NotPanics(t, func() { _ = v })
}

func indirectHelper(t *testing.T, v float32) {
    testBodyBinding(t, v)
}

func TestBindingJSON(t *testing.T) {
    indirectHelper(t, 3.14)
}

func TestDirectTestify(t *testing.T) {
    require.ErrorContains(t, nil, "msg")
}
"#;
    let go_issues = audit_test_file_hygiene("binding/binding_test.go", go_helpers);
    assert!(
        go_issues.is_empty(),
        "Go same-file helpers + extended testify assertions must produce 0 FP: {:?}",
        go_issues
    );

    // Anti-bypass Go: `err.Error()` and `assert.New(t)` alone must NOT count as assertions
    let go_bypass = r#"
package binding
import (
    "errors"
    "testing"
    "github.com/stretchr/testify/assert"
)
func TestErrStringBypass(t *testing.T) {
    err := errors.New("boom")
    _ = err.Error()
}
func TestAssertNewOnly(t *testing.T) {
    _ = assert.New(t)
}
"#;
    let go_bypass_issues = audit_test_file_hygiene("binding/bypass_test.go", go_bypass);
    assert_eq!(
        go_bypass_issues
            .iter()
            .filter(|i| i.code == "TEST_ZERO_ASSERTIONS")
            .count(),
        2,
        "err.Error() and assert.New(t) alone must still trigger TEST_ZERO_ASSERTIONS: {:?}",
        go_bypass_issues
    );

    // 2. TypeScript same-file function & arrow helpers + Vitest `expectTypeOf` (colinhacks/zod pattern)
    let ts_helpers = r#"
import { expect, expectTypeOf, test } from "vitest";

function differential(schema: any, inputs: unknown[]) {
    for (const input of inputs) {
        expect(schema(input)).toEqual(input);
    }
}

const invalid = (aot: any, input: unknown) => expect(aot(input)).toBe(false);
const checkInvalid = (aot: any) => invalid(aot, null);

test("string", () => {
    differential((x: unknown) => x, ["a", "b"]);
});

test("never", () => {
    checkInvalid(() => false);
});

test("type check", () => {
    expectTypeOf<string>().toEqualTypeOf<string>();
});
"#;
    let ts_issues = audit_test_file_hygiene("tests/compile.test.ts", ts_helpers);
    assert!(
        ts_issues.is_empty(),
        "TS same-file helpers and expectTypeOf must produce 0 FP: {:?}",
        ts_issues
    );

    // 3. Python `warnings.catch_warnings(action="error")` & `warnings.simplefilter("error")` (pallets/click pattern)
    //    plus anti-bypass on plain `warnings.catch_warnings()`, tautology-only helper, dead-branch helper call, and hollowed helper!
    let py_warnings_ok = r#"
import warnings

def run_check(x):
    assert x > 0

def test_deprecation_silent():
    with warnings.catch_warnings(action="error", category=DeprecationWarning):
        x = 1

def test_simplefilter_error():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        x = 2

def test_via_helper():
    run_check(5)
"#;
    let py_ok_issues = audit_test_file_hygiene("tests/test_deprecations.py", py_warnings_ok);
    assert!(
        py_ok_issues.is_empty(),
        "warnings action='error', simplefilter('error'), and asserting helper must produce 0 FP: {:?}",
        py_ok_issues
    );

    let py_bypass = r#"
import warnings

def tautology_helper():
    assert True

def good_helper(x):
    assert x == 42

def test_plain_catch_warnings():
    with warnings.catch_warnings():
        x = 1

def test_calls_tautology_helper():
    tautology_helper()

def test_calls_good_helper_in_dead_code():
    return
    good_helper(42)
"#;
    let py_bypass_issues = audit_test_file_hygiene("tests/test_bypass.py", py_bypass);
    let zero_targets: Vec<&str> = py_bypass_issues
        .iter()
        .filter(|i| i.code == "TEST_ZERO_ASSERTIONS")
        .map(|i| i.target.as_str())
        .collect();
    assert_eq!(
        zero_targets.len(),
        3,
        "Plain catch_warnings, tautology-only helper, and dead-branch helper call must all fail: {:?}",
        py_bypass_issues
    );

    // Hollowing an asserting helper in a PR must catch tests that relied on it!
    let py_helper_hollowed = py_warnings_ok.replace("assert x > 0", "pass");
    let helper_hollow_issues = audit_test_diff_regression(
        "tests/test_deprecations.py",
        Some(py_warnings_ok),
        Some(&py_helper_hollowed),
        false,
        None,
        &[],
    );
    // Hollowing an asserting helper in a PR must emit TEST_ASSERTIONS_REMOVED (error) on both
    // the helper and the caller test, while suppressing redundant duplicate TEST_ZERO_ASSERTIONS!
    assert!(
        helper_hollow_issues
            .iter()
            .any(|i| i.code == "TEST_ASSERTIONS_REMOVED"
                && i.severity == "error"
                && i.target.contains("run_check"))
            && helper_hollow_issues
                .iter()
                .any(|i| i.code == "TEST_ASSERTIONS_REMOVED"
                    && i.severity == "error"
                    && i.target.contains("test_via_helper"))
            && !helper_hollow_issues
                .iter()
                .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.target.contains("test_via_helper")),
        "Hollowing an asserting helper must trigger TEST_ASSERTIONS_REMOVED (and suppress duplicate TEST_ZERO_ASSERTIONS): {:?}",
        helper_hollow_issues
    );

    // 4. Pre-existing untouched legacy hygiene errors in modified files must NOT blame unrelated PRs,
    //    while newly added bad tests, degraded good tests, or extra duplicate tautologies MUST still block!
    let legacy_base = r#"
def test_legacy_smoke():
    do_something()

def test_legacy_taut():
    assert True

def test_good():
    assert compute(2) == 4
"#;
    let legacy_pr_clean = r#"
# Adding header lines shifts legacy line numbers!
# Line 2
# Line 3

def test_legacy_smoke():
    do_something()

def test_legacy_taut():
    assert True

def test_good():
    assert compute(2) == 4

def test_new_valid():
    assert compute(3) == 9
"#;
    let clean_diff = audit_test_diff_regression(
        "tests/test_legacy.py",
        Some(legacy_base),
        Some(legacy_pr_clean),
        false,
        None,
        &[],
    );
    assert!(
        clean_diff.is_empty(),
        "Untouched pre-existing legacy tests (even with shifted line numbers) must NOT block unrelated PR: {:?}",
        clean_diff
    );

    // Adding a second tautology or degrading `test_good` MUST still be caught!
    let legacy_pr_bad = r#"
def test_legacy_smoke():
    do_something()

def test_legacy_taut():
    assert True
    assert True

def test_good():
    assert True

def test_new_empty():
    compute(1)
"#;
    let bad_diff = audit_test_diff_regression(
        "tests/test_legacy.py",
        Some(legacy_base),
        Some(legacy_pr_bad),
        false,
        None,
        &[],
    );
    assert!(
        bad_diff
            .iter()
            .any(|i| i.code == "TEST_TAUTOLOGY_ASSERTION" && i.target.contains("test_legacy_taut")),
        "Adding a 2nd tautology to a legacy test must be caught by multiset count: {:?}",
        bad_diff
    );
    assert!(
        bad_diff
            .iter()
            .any(|i| i.code == "TEST_ASSERTIONS_REMOVED" && i.target.contains("test_good")),
        "Degrading test_good must still trigger TEST_ASSERTIONS_REMOVED: {:?}",
        bad_diff
    );
    assert!(
        bad_diff
            .iter()
            .any(|i| i.code == "TEST_ZERO_ASSERTIONS" && i.target.contains("test_new_empty")),
        "Adding a new 0-assertion test must still trigger TEST_ZERO_ASSERTIONS: {:?}",
        bad_diff
    );

    // 5. 200-repo benchmark findings:
    //    (a) JS/TS `node:assert` `assert.strictEqual(...)` must work (reviving dead-code branch)
    let js_node_assert = "import assert from 'assert';\ntest('strict', () => { assert.strictEqual(1 + 1, 2); });\n";
    assert!(
        audit_test_file_hygiene("tests/node.test.js", js_node_assert).is_empty(),
        "JS assert.strictEqual must pass hygiene: {:?}",
        audit_test_file_hygiene("tests/node.test.js", js_node_assert)
    );
    //    (b) Hollowing a same-file `check_*` helper must NOT bypass via its name!
    let base_check_h = "def check_sum(a, b):\n    assert a == b\ndef test_add():\n    check_sum(3, 3)\n";
    let hollow_check_h = "def check_sum(a, b):\n    pass\ndef test_add():\n    check_sum(3, 3)\n";
    let hollow_h = audit_test_diff_regression(
        "tests/test_h.py",
        Some(base_check_h),
        Some(hollow_check_h),
        false,
        None,
        &[],
    );
    assert!(
        hollow_h
            .iter()
            .any(|i| i.code == "TEST_ASSERTIONS_REMOVED"
                && i.severity == "error"
                && i.target.contains("check_sum"))
            && hollow_h
                .iter()
                .any(|i| i.code == "TEST_ASSERTIONS_REMOVED"
                    && i.severity == "error"
                    && i.target.contains("test_add")),
        "Hollowing same-file check_sum helper must be caught as TEST_ASSERTIONS_REMOVED: {:?}",
        hollow_h
    );
    //    (c) Comparing two independent function calls (`f(x) is f(x)` / `assert_eq!(req("^1"), req("^1"))`) is NOT a tautology
    let py_memo = "def test_memo():\n    assert get_limit(repo) is get_limit(repo)\n";
    assert!(
        audit_test_file_hygiene("tests/test_memo.py", py_memo).is_empty(),
        "Function-call identity comparison must not trigger tautology: {:?}",
        audit_test_file_hygiene("tests/test_memo.py", py_memo)
    );
    let rs_eq = "#[test]\nfn test_eq_hash() {\n    assert_eq!(req(\"^1\"), req(\"^1\"));\n}\n";
    assert!(
        audit_test_file_hygiene("tests/eq_test.rs", rs_eq).is_empty(),
        "Rust assert_eq!(req(...), req(...)) must not trigger tautology: {:?}",
        audit_test_file_hygiene("tests/eq_test.rs", rs_eq)
    );
    //    (d) C# Shouldly `.ShouldBe(...)` recognized
    let cs_shouldly = "class T {\n  [Fact] public void TestA() { var r = 42; r.ShouldBe(42); }\n}\n";
    assert!(
        audit_test_file_hygiene("tests/TTests.cs", cs_shouldly).is_empty(),
        "C# Shouldly ShouldBe must count as assertion: {:?}",
        audit_test_file_hygiene("tests/TTests.cs", cs_shouldly)
    );
    //    (e) C++ `#if 0 // comment #else TEST(...) #endif` must NOT emit TEST_DISABLED_OR_SKIPPED in diff!
    let cpp_base = "TEST(M, A) { EXPECT_EQ(1 + 1, 2); }\n";
    let cpp_else_pr = "#if 0\n// disabled note\n#else\nTEST(M, A) { EXPECT_EQ(1 + 1, 2); }\n#endif\n";
    assert!(
        audit_test_diff_regression("tests/active_test.cpp", Some(cpp_base), Some(cpp_else_pr), false, None, &[]).is_empty(),
        "C++ active #else branch after comment-only #if 0 must produce 0 errors"
    );
}
