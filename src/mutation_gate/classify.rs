/// Returns `true` when `output` indicates a language syntax or compilation error
/// rather than a test assertion or runtime failure.
pub(crate) fn is_compile_error_output(lang: &str, output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    match lang {
        "python" => {
            output.contains("SyntaxError:")
                || output.contains("IndentationError:")
                || output.contains("TabError:")
        }
        "javascript" | "typescript" | "tsx" => {
            output.contains("SyntaxError:")
                || output.contains("TSError:")
                || output.contains("error TS")
                || lower.contains("transform failed")
        }
        "rust" => output.contains("error[E") || lower.contains("could not compile"),
        "go" => {
            lower.contains("[build failed]")
                || (lower.contains(".go:") && lower.contains("syntax error:"))
        }
        "java" => {
            lower.contains("compilation error")
                || (output.contains(".java:") && output.contains(": error:"))
        }
        "csharp" => {
            output.contains("error CS") || lower.contains("compilation errors occurred")
        }
        "c" | "cpp" => {
            lower.contains("fatal error:")
                || lower.contains("error: expected")
                || lower.contains("use of undeclared")
                || lower.contains("[build failed]")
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

pub(crate) enum MutantOutcomeKind {
    Survived,
    Killed,
    InfraTimeout,
}

/// Classifies a single mutant test run outcome into its status and human-readable verdict.
pub(crate) fn classify_mutant_outcome(
    passed: bool,
    code: i32,
    baseline_ms: u64,
    mutant_timeout_ms: u64,
) -> (MutantOutcomeKind, &'static str, &'static str) {
    if passed {
        (
            MutantOutcomeKind::Survived,
            "survived",
            "SURVIVED (Weak assertion: Test passed buggy code)",
        )
    } else if code == 124 {
        if baseline_ms > mutant_timeout_ms / 2 {
            (
                MutantOutcomeKind::InfraTimeout,
                "timeout",
                "INFRA_TIMEOUT (Baseline near timeout ceiling; increase [runners].max_timeout_ms)",
            )
        } else {
            (
                MutantOutcomeKind::Killed,
                "killed",
                "TIMEOUT_KILLED (Mutant introduced hang or infinite loop)",
            )
        }
    } else {
        (
            MutantOutcomeKind::Killed,
            "killed",
            "KILLED (Test caught the bug)",
        )
    }
}
