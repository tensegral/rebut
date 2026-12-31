//! Tier 1B Core-4 AST test extraction, hygiene, diff-regression, and test-graph certification audits.

mod body_audit;
mod diff;
mod extract;
mod extract_case;
mod extract_js_go;
mod extract_verified;
mod graph_audit;
mod helpers;
mod spec;

pub use crate::foundation::types::AuditStrictness;
pub use diff::{
    audit_test_diff_regression, audit_test_diff_regression_with_repo,
    audit_test_diff_regression_with_strictness, audit_test_file_hygiene,
    audit_test_file_hygiene_with_repo, audit_test_file_hygiene_with_strictness,
    binding_has_test_drift, check_verified_binding_test_drift,
};
pub use extract::{
    extract_rust_inline_test_cases, extract_test_cases, has_real_assertions_in_snippet,
};
pub(crate) use extract::body_contains_assertions;
pub use extract_verified::{
    extract_verified_test_functions, extract_verified_test_functions_for_symbol,
    test_content_has_assertions_in_graph,
};
pub use graph_audit::{
    audit_all_registered_tests_on_disk, audit_all_registered_tests_on_disk_with_policy,
    audit_test_file_regression, audit_test_file_regression_with_strictness,
    is_binding_qualifying_for_stop, record_verified_test_binding,
    record_verified_test_binding_with_status,
};
pub use helpers::extract_test_cases_with_repo;
pub use spec::ExtractedTestCase;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_symbol_scoped_extraction_and_crlf_normalization() {
        let lf =
            "def test_alpha():\n    assert alpha(1) == 2\n\ndef test_beta():\n    assert beta(1) == 3\n";
        let crlf = lf.replace('\n', "\r\n");

        let alpha_fns = extract_verified_test_functions_for_symbol(
            lf,
            "tests/test_shared.py",
            Some("FUNC:alpha"),
        );
        assert_eq!(alpha_fns.len(), 1);
        assert_eq!(alpha_fns[0].name, "test_alpha");

        let alpha_crlf = extract_verified_test_functions_for_symbol(
            &crlf,
            "tests/test_shared.py",
            Some("FUNC:alpha"),
        );
        assert_eq!(alpha_fns[0].test_fn_sha256, alpha_crlf[0].test_fn_sha256);

        let http_test = "def test_post():\n    assert client.post('/items').status_code == 201\n\ndef test_get():\n    assert client.get('/items').status_code == 200\n";
        let fallback = extract_verified_test_functions_for_symbol(
            http_test,
            "tests/test_api.py",
            Some("FUNC:create_item"),
        );
        assert_eq!(fallback.len(), 2);
    }

    #[test]
    fn test_shared_file_regression_detects_dropped_certified_test() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::write(
            repo.join("src/app.py"),
            "def alpha(x):\n    return x + 1\n\ndef beta(x):\n    return x + 2\n",
        )
        .expect("write src");
        let test_src = "from src.app import alpha, beta\n\ndef test_alpha():\n    assert alpha(1) == 2\n\ndef test_beta():\n    assert beta(1) == 3\n";
        fs::write(repo.join("tests/test_shared.py"), test_src).expect("write test");

        record_verified_test_binding(
            repo,
            "src/app.py::FUNC:alpha",
            "src/app.py",
            "alpha",
            "tests/test_shared.py",
            "def alpha(x):\n    return x + 1",
            test_src,
            "TITANIUM",
            2,
            2,
            Some(1.0),
        )
        .expect("bind alpha");
        record_verified_test_binding(
            repo,
            "src/app.py::FUNC:beta",
            "src/app.py",
            "beta",
            "tests/test_shared.py",
            "def beta(x):\n    return x + 2",
            test_src,
            "TITANIUM",
            2,
            2,
            Some(1.0),
        )
        .expect("bind beta");

        let issues_ok = audit_test_file_regression(repo, "tests/test_shared.py", test_src);
        assert!(issues_ok.is_empty(), "Expected no issues, got {:?}", issues_ok);

        let updated_bad =
            "from src.app import alpha\n\ndef test_alpha():\n    assert alpha(1) == 2\n";
        let issues_bad = audit_test_file_regression(repo, "tests/test_shared.py", updated_bad);
        assert_eq!(issues_bad.len(), 1);
        assert_eq!(issues_bad[0].code, "REGRESSION_TEST_DROPPED");
    }
}
