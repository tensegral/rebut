//! Lazy Counterexample Witness enrichment (Tier-A Python runtime proof + Tier-B polyglot hints).

mod hints;
mod purity;
mod py_tier_a;

use crate::analyzers::mutation::runners::resolve_python_bin;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::analyzers::test_integrity::extract_rust_inline_test_cases;
use crate::foundation::config::RunnersConfig;
use crate::foundation::diag;
use crate::foundation::fs_util::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
use std::collections::HashMap;
use std::path::Path;

pub(crate) use hints::build_boundary_gap_hint;

/// Unified post-evaluation hook enriching surviving mutants with Tier-A runtime counterexamples
/// (pure Python, 1-process, `<200ms`) or Tier-B deterministic boundary gap hints (polyglot/stateful).
///
/// Strictly lazy: returns immediately in `0 ms` when `details` contains 0 surviving mutants.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enrich_surviving_mutants(
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    runners_cfg: &RunnersConfig,
    safe_source_rel: &str,
    lang: &str,
    original_code: &str,
    matched_fn: Option<&FunctionSpan>,
    test_target: &str,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) {
    if !details.iter().any(|d| d.status == "survived") {
        return;
    }

    if lang == "python"
        && let (Some(sb), Some(fn_span)) = (sandbox, matched_fn)
        && let Some(seeds) = purity::check_purity_and_harvest_seeds(original_code, fn_span)
    {
        let py_bin = resolve_python_bin(sb.path(), repo_path);
        if let Some(debug_msg) = py_tier_a::run_python_tier_a_witnesses(
            repo_path,
            sb,
            runners_cfg,
            &py_bin,
            safe_source_rel,
            fn_span,
            seeds,
            details,
            surviving_sources,
        ) {
            diag::debug("witness", debug_msg);
        }
    }

    let raw_tf = test_target.split("::").next().unwrap_or(test_target);
    let safe_tf = sanitize_repo_relative_path(repo_path, raw_tf)
        .unwrap_or_else(|| raw_tf.replace('\\', "/"));
    let raw_test_content =
        read_bounded_source_file(&repo_path.join(&safe_tf)).unwrap_or_default();
    let test_content = if lang == "rust" && safe_tf == safe_source_rel {
        let inline_cases = extract_rust_inline_test_cases(&raw_test_content, &safe_tf);
        if inline_cases.is_empty() {
            raw_test_content
        } else {
            inline_cases
                .into_iter()
                .map(|c| c.raw_source)
                .collect::<Vec<_>>()
                .join("\n")
        }
    } else {
        raw_test_content
    };

    for d in details.iter_mut() {
        if d.status == "survived" && d.counterexample_witness.is_none() {
            d.counterexample_witness = Some(build_boundary_gap_hint(d, &safe_tf, &test_content));
        }
    }
}
