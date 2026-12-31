//! Unified Layer-1 Tier-1C Mutation Verification Kernel (`ROADMAP.md` §3.1).
//!
//! Thin facade exposing Core-4 `trait LanguageRunner`, Open JSON Runner Protocol v1,
//! Pure-Core `io_triage`, `T0` baseline budget routing, and diff-scoped mutation proof verification.

pub(crate) mod ast_util;
pub(crate) mod classify;
pub(crate) mod eval;
pub(crate) mod eval_types;
pub(crate) mod impact;
pub(crate) mod invocation;
pub(crate) mod io_triage;
pub(crate) mod operators;
pub(crate) mod pipeline;
pub(crate) mod probe;
pub(crate) mod process;
pub(crate) mod py_batch;
pub(crate) mod runners;
pub(crate) mod sandbox;
pub(crate) mod schemata;
pub(crate) mod t0_budget;
pub(crate) mod verify;
pub(crate) mod witness;

pub(crate) use crate::foundation::types::{AuditStrictness, MutationGateResult};
pub use classify::{has_real_test_execution_failure, is_compile_error_output};
pub(crate) use eval_types::VerifyProofOptions;
pub(crate) use impact::run_caller_impact_tests;
pub use invocation::test_content_has_assertions;
pub use io_triage::{IoTriageResult, triage_function_io_bound};
pub use pipeline::{MicroMutationGate, MutationPipeline};
pub(crate) use probe::find_fn_ast_node;
pub use probe::{build_entry_trap_source, evaluate_entry_trap_verdict};
pub use process::register_never_forward_env_var;
pub(crate) use process::{
    SPAWN_ERROR_EXIT_CODE, STDOUT_OVERFLOW_EXIT_CODE, run_cmd_with_timeout_split,
};
pub(crate) use py_batch::is_py_batch_disabled;
pub use runners::{
    ProtocolStatus, collect_external_runner_script_paths, is_protocol_test_file_path,
    sanitize_pytest_extra_args,
};
pub(crate) use runners::{
    MIN_CARGO_WARMUP_TIMEOUT_MS, RunnerExecResult, RunnerPhase, build_rust_cargo_test_plan,
    has_external_runner, has_protocol_runner_for_ext, has_protocol_runner_for_path,
    resolve_rust_baseline_target_dir, resolve_rust_mut_target_dir,
    resolve_rust_mut_target_lock_path, run_test_runner_structured, warmup_rust_baseline_no_run,
};
pub(crate) use sandbox::write_file_replacing;
pub use sandbox::{FileRestoreGuard, MutationSandbox, RepoMutationLockGuard};
pub use t0_budget::{CRITICAL_MUTANT_CAP, T0BudgetDecision, evaluate_t0_budget};

#[cfg(test)]
mod tests {
    use super::classify::is_probe_syntax_or_compile_error;
    use super::probe::{build_entry_trap_source, effective_min_timeout_for_lang};
    use super::runners::src_dir_shadows_python_stdlib;
    use super::*;
    use crate::foundation::config::RunnersConfig;
    use crate::foundation::types::FunctionSpan;

    #[test]
    fn test_entry_trap_source_across_core4_languages() {
        let py_src = "def calc(x):\n    \"\"\"Docstring.\"\"\"\n    return x + 1\n";
        let py_span = FunctionSpan {
            function_id: "FUNC:calc".to_string(),
            name: "calc".to_string(),
            start: 1,
            end: 3,
            signature: "def calc(x)".to_string(),
            docstring: "Docstring.".to_string(),
            source: py_src.to_string(),
            language: "python".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_py, tag) =
            build_entry_trap_source(py_src, "app.py", "python", &py_span).expect("py trap");
        assert_eq!(tag, "python");
        assert!(trapped_py.contains("__import__(\"sys\").stderr.write(\"__REBUT_PROBE__\\n\")"));
        assert!(trapped_py.contains("raise RuntimeError(\"__REBUT_PROBE__\")\n    return x + 1"));

        let py_one = "def f(x): return x * 2\n";
        let py_one_span = FunctionSpan {
            start: 1,
            end: 1,
            source: py_one.to_string(),
            ..py_span.clone()
        };
        let (trapped_one, _) =
            build_entry_trap_source(py_one, "one.py", "python", &py_one_span).expect("py one trap");
        assert!(trapped_one.contains("raise RuntimeError(\"__REBUT_PROBE__\")"));
        assert!(trapped_one.contains("\n    return x * 2"));

        let ts_arrow = "export const doubleIt = (x: number): number => x * 2;\n";
        let ts_span = FunctionSpan {
            function_id: "FUNC:doubleIt".to_string(),
            name: "doubleIt".to_string(),
            start: 1,
            end: 1,
            signature: "doubleIt(x: number)".to_string(),
            docstring: String::new(),
            source: ts_arrow.to_string(),
            language: "typescript".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_ts, ts_tag) =
            build_entry_trap_source(ts_arrow, "app.ts", "typescript", &ts_span).expect("ts trap");
        assert_eq!(ts_tag, "typescript");
        assert!(trapped_ts.contains("throw new Error(\"__REBUT_PROBE__\");"));

        let rs_src = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
        let rs_span = FunctionSpan {
            function_id: "FUNC:add".to_string(),
            name: "add".to_string(),
            start: 1,
            end: 3,
            signature: "pub fn add(a: i32, b: i32) -> i32".to_string(),
            docstring: String::new(),
            source: rs_src.to_string(),
            language: "rust".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_rs, rs_tag) =
            build_entry_trap_source(rs_src, "src/math.rs", "rust", &rs_span).expect("rs trap");
        assert_eq!(rs_tag, "rust");
        assert!(trapped_rs.contains("__REBUT_PROBE__"));
        assert!(trapped_rs.contains("panic!"));
    }

    #[test]
    fn test_probe_error_classification_and_assertion_fallback() {
        assert!(!is_probe_syntax_or_compile_error(
            "python",
            "FAILED test_api.py - AssertionError: assert 500 == 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "python",
            "IndentationError: unexpected indent"
        ));
        assert!(!is_probe_syntax_or_compile_error(
            "typescript",
            "AssertionError: expected 500 to equal 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "typescript",
            "src/app.ts(3,5): error TS1005: ';' expected."
        ));

        assert!(test_content_has_assertions(
            "from app import calc\nassert calc(2) == 4\n",
            "tests/script_check.py"
        ));
        assert!(!test_content_has_assertions(
            "def test_empty():\n    x = 1\n",
            "tests/test_empty.py"
        ));
        assert!(test_content_has_assertions(
            "class PricingTest { void t() { assertEquals(100, Pricing.calc(10, 10)); } }",
            "PricingTest.java"
        ));
        assert!(!test_content_has_assertions(
            "class PricingTest { void t() { /* assertEquals(1, 1); */ // assertTrue(true); } }",
            "PricingTest.java"
        ));

        let tmp = tempfile::tempdir().expect("tempdir");
        let clean_src = tmp.path().join("src");
        std::fs::create_dir_all(&clean_src).expect("mkdir src");
        std::fs::write(clean_src.join("rebate.py"), "x = 1\n").expect("write rebate.py");
        assert!(!src_dir_shadows_python_stdlib(&clean_src));

        std::fs::write(clean_src.join("math.py"), "x = 2\n").expect("write math.py");
        assert!(src_dir_shadows_python_stdlib(&clean_src));
    }

    #[test]
    fn test_compiled_language_timeout_floor_respects_max_cap() {
        let def_cfg = RunnersConfig::default();
        assert_eq!(effective_min_timeout_for_lang("rust", &def_cfg), 45_000);
        assert_eq!(effective_min_timeout_for_lang("go", &def_cfg), 25_000);
        assert_eq!(effective_min_timeout_for_lang("python", &def_cfg), 10_000);

        let tight_cfg = RunnersConfig {
            min_timeout_ms: 1_500,
            max_timeout_ms: 5_000,
            ..RunnersConfig::default()
        };
        assert_eq!(effective_min_timeout_for_lang("rust", &tight_cfg), 5_000);
        assert_eq!(effective_min_timeout_for_lang("go", &tight_cfg), 5_000);
        assert_eq!(effective_min_timeout_for_lang("python", &tight_cfg), 1_500);
    }
}
