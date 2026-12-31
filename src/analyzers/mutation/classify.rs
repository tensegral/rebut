//! Core-4 compile-error classifier & mutant outcome taxonomy (`ROADMAP.md` §1.1 step 4f).

use crate::foundation::types::{CausalReflexionReport, MutantEvalDetail};

/// Returns `true` when combined test output contains clear evidence that real tests
/// actually executed and failed (anti-false-positive guard so runtime test failures
/// are NEVER misclassified as stillborn compile/load errors).
pub fn has_real_test_execution_failure(lang: &str, output: &str) -> bool {
    let norm_lang = lang.trim().to_ascii_lowercase();
    if output.starts_with(super::process::SPAWN_ERROR_PREFIX) {
        return false;
    }
    let lower = output.to_ascii_lowercase();

    match norm_lang.as_str() {
        "rust" | "rs" => {
            output.contains("test result: FAILED")
                || (output.contains("thread '") && output.contains("panicked at"))
                || output.contains("assertion `left == right` failed")
                || output.contains("assertion failed:")
                || (output.contains("FAIL [") && output.contains("Summary ["))
                || output.lines().any(|l| {
                    let t = l.trim_start();
                    t.starts_with("FAIL [") && t.contains("] ")
                })
        }
        "go" | "golang" => {
            output.contains("--- FAIL:")
                || (output.contains("panic:") && output.contains("goroutine "))
        }
        "javascript" | "typescript" | "tsx" | "jsx" | "js" | "ts" => {
            let has_jest_vitest_fail = output.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("FAIL ") || t.starts_with("❯ ") || t.starts_with("● ")
            }) && (output.contains('✕')
                || output.contains('×')
                || output.contains("AssertionError")
                || output.contains("Expected:")
                || output.contains("Received:")
                || output.contains("● ")
                || (output.contains("Tests:") && lower.contains("failed")));
            let has_node_test_fail = output.contains("not ok ") && lower.contains("# fail");
            output.contains("AssertionError")
                || (output.contains("expect(")
                    && (output.contains("Expected:") || output.contains("Received:")))
                || has_jest_vitest_fail
                || has_node_test_fail
        }
        "python" | "py" => {
            let has_pytest_failed_line = output.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("FAILED ")
                    && (t.contains("::") || t.contains(" - ") || t.contains("test"))
            });
            output.contains("=== FAILURES ===")
                || has_pytest_failed_line
                || output.contains("AssertionError")
                || output.contains("FAILED (failures=")
                || output.contains("FAILED (errors=")
        }
        _ => false,
    }
}

/// Returns `true` when combined `stdout` + `stderr` output indicates a Core-4 syntax,
/// type, link, or pre-test import/collection compilation error rather than a real test failure.
pub fn is_compile_error_output(lang: &str, output: &str) -> bool {
    if output.trim().is_empty() {
        return false;
    }
    if has_real_test_execution_failure(lang, output) {
        return false;
    }

    let norm_lang = lang.trim().to_ascii_lowercase();
    if output.starts_with(super::process::SPAWN_ERROR_PREFIX) {
        return true;
    }
    let lower = output.to_ascii_lowercase();

    match norm_lang.as_str() {
        "rust" | "rs" => {
            output.contains("error[E")
                || lower.contains("error: could not compile")
                || lower.contains("could not compile `")
                || lower.contains("error: aborting due to")
                || (lower.contains("cannot find ")
                    && (lower.contains("error") || output.contains("--> ")))
                || (lower.contains("mismatched types")
                    && (lower.contains("error") || output.contains("--> ")))
                || lower.contains("error: expected ")
                || lower.contains("error: unexpected ")
                || lower.contains("error: command `cargo test --no-run")
                || (lower.contains("nextest") && lower.contains("compilation failed"))
                || (output.contains("error:") && output.contains("--> ") && lower.contains(".rs:"))
        }
        "go" | "golang" => {
            lower.contains("[build failed]")
                || lower.contains("[setup failed]")
                || lower.contains("can't load package")
                || output.contains("vet:")
                || (lower.contains(".go:")
                    && (lower.contains("syntax error:")
                        || lower.contains("undefined:")
                        || lower.contains("cannot use ")
                        || lower.contains("mismatched types")
                        || lower.contains("declared and not used")
                        || lower.contains("imported and not used")
                        || lower.contains("not enough return values")
                        || lower.contains("too many return values")
                        || lower.contains("expected '")
                        || lower.contains("invalid operation:")))
        }
        "javascript" | "typescript" | "tsx" | "jsx" | "js" | "ts" => {
            output.contains("error TS")
                || output.contains("TS7027")
                || output.contains("TSError:")
                || output.contains("CACError:")
                || lower.contains("unknown option")
                || lower.contains("transform failed")
                || output.contains("SyntaxError:")
                || (lower.contains("cannot find name ") && lower.contains(".ts"))
                || lower.contains("failed to parse source for import analysis")
        }
        "python" | "py" => {
            output.contains("SyntaxError:")
                || output.contains("IndentationError:")
                || output.contains("TabError:")
                || output.contains("ModuleNotFoundError:")
                || output.contains("ImportError:")
                || output.contains("ERROR collecting")
        }
        _ => false,
    }
}

/// Checks whether an entry-trap probe failed due to syntax/compile errors instead of
/// hitting the injected `__REBUT_PROBE__` trap.
pub(crate) fn is_probe_syntax_or_compile_error(lang: &str, output: &str) -> bool {
    if output.contains("__REBUT_PROBE__") {
        return false;
    }
    is_compile_error_output(lang, output)
}

/// Extracts a concise UTF-8-safe snippet of compiler or test runner output for diagnostics.
pub(crate) fn extract_output_snippet(output: &str, max_chars: usize) -> Option<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() || max_chars == 0 {
        return None;
    }
    let relevant: Vec<&str> = trimmed
        .lines()
        .filter(|line| {
            let l = line.to_ascii_lowercase();
            l.contains("error")
                || l.contains("fail")
                || l.contains("panic")
                || l.contains("assert")
                || l.contains("vet:")
                || l.contains("--> ")
        })
        .take(12)
        .collect();
    let candidate = if relevant.is_empty() {
        trimmed.to_string()
    } else {
        relevant.join("\n")
    };
    let mut out = String::new();
    for (idx, ch) in candidate.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    Some(out)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MutantOutcomeKind {
    Survived,
    Killed,
    InfraTimeout,
    InfraError,
    Unviable,
}

/// Classifies a single native Core-4 mutant test run outcome into its kind, status string,
/// human-readable verdict, and machine-readable `kill_reason`.
/// (Open JSON Runner Protocol v1 outcomes are mapped directly via `ProtocolStatus`, NEVER here.)
pub(crate) fn classify_mutant_outcome(
    lang: &str,
    passed: bool,
    code: i32,
    output: &str,
    baseline_ms: u64,
    mutant_timeout_ms: u64,
) -> (MutantOutcomeKind, &'static str, &'static str, &'static str) {
    if passed {
        (
            MutantOutcomeKind::Survived,
            "survived",
            "SURVIVED (Weak assertion: Test passed buggy code)",
            "survived",
        )
    } else if code == 124 {
        if baseline_ms > mutant_timeout_ms / 2 {
            (
                MutantOutcomeKind::InfraTimeout,
                "timeout",
                "INFRA_TIMEOUT (Baseline near timeout ceiling; increase [runners].max_timeout_ms)",
                "timeout",
            )
        } else {
            (
                MutantOutcomeKind::Killed,
                "killed",
                "TIMEOUT_KILLED (Mutant introduced hang or infinite loop)",
                "timeout",
            )
        }
    } else if is_compile_error_output(lang, output) {
        (
            MutantOutcomeKind::Unviable,
            "unviable",
            "UNVIABLE (Stillborn mutant failed to compile/load; excluded from score)",
            "compile_error",
        )
    } else {
        (
            MutantOutcomeKind::Killed,
            "killed",
            "KILLED (Test caught the bug)",
            "test_failure",
        )
    }
}

/// Generates a structured failure diagnosis and fix directive for a surviving mutant.
pub(crate) fn diagnose_surviving_mutant(
    target_id: &str,
    survived_mutant: &MutantEvalDetail,
) -> CausalReflexionReport {
    let mut_desc = &survived_mutant.mutation;
    let orig = &survived_mutant.original_code;

    let (failure_mode, root_cause, directive) = if mut_desc.contains("bool:")
        || mut_desc.contains("Aug")
        || orig.contains("self.")
        || orig.contains("this.")
        || orig.contains(".append(")
        || orig.contains(".push(")
        || orig.contains(".insert(")
    {
        (
            "UNCHECKED_SIDE_EFFECT",
            format!(
                "Line {} (`{}`) mutated via {} but all assertions still passed.",
                survived_mutant.line, orig, mut_desc
            ),
            format!(
                "Add an assertion verifying the state mutation or boolean flag produced at line {}.",
                survived_mutant.line
            ),
        )
    } else if orig.contains("raise ")
        || orig.contains("throw ")
        || orig.contains("panic!(")
        || orig.contains("None")
        || orig.contains("null")
        || orig.contains("nil")
    {
        (
            "MISSING_EXCEPTION_CONTRACT",
            format!(
                "Guard condition at line {} (`{}`) was inverted ({}) without triggering a test failure.",
                survived_mutant.line, orig, mut_desc
            ),
            format!(
                "Add a test case passing invalid/boundary inputs or None to verify the guard/exception at line {}.",
                survived_mutant.line
            ),
        )
    } else if mut_desc == "And -> Or" || mut_desc == "Or -> And" {
        (
            "WEAK_ASSERTION",
            format!(
                "Logical connector at line {} (`{}`) was flipped ({}) and survived.",
                survived_mutant.line, orig, mut_desc
            ),
            format!(
                "Add test cases where one sub-condition is true and the other is false at line {}.",
                survived_mutant.line
            ),
        )
    } else if mut_desc == "In -> NotIn" || mut_desc == "NotIn -> In" {
        (
            "WEAK_ASSERTION",
            format!(
                "Membership check at line {} (`{}`) was inverted ({}) and survived.",
                survived_mutant.line, orig, mut_desc
            ),
            format!(
                "Add test cases covering both present and absent membership keys at line {}.",
                survived_mutant.line
            ),
        )
    } else {
        (
            "WEAK_ASSERTION",
            format!(
                "Boundary/arithmetic operator at line {} (`{}`) was mutated ({}) and survived.",
                survived_mutant.line, orig, mut_desc
            ),
            format!(
                "Add an exact boundary test (e.g. testing the exact threshold value at line {}) and assert exact return values.",
                survived_mutant.line
            ),
        )
    };

    let prompt = format!(
        "### CAUSAL REFLEXION [{}]\n- Target: `{}` (Line {})\n- Survived Mutant: `{}` ({})\n- Fix Directive: {}",
        failure_mode, target_id, survived_mutant.line, orig, mut_desc, directive
    );

    CausalReflexionReport {
        target_id: target_id.to_string(),
        failure_mode: failure_mode.to_string(),
        root_cause,
        actionable_directive: directive,
        reflexion_prompt: prompt,
    }
}
