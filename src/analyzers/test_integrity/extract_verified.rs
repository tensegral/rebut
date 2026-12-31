use super::extract::{body_contains_assertions, extract_test_cases};
use super::spec::canonical_lang;
use crate::analyzers::ts_parser::mask_source_lines_via_ast;
use crate::foundation::text::normalize_line_endings;
use crate::foundation::types::VerifiedTestFn;
use regex::Regex;

pub(super) fn detect_lang_for_file(rel_file: &str, content: &str) -> &'static str {
    canonical_lang(rel_file, content)
}

/// Extracts named test functions/cases along with raw & normalized-AST SHA-256 hashes and real assertion counts.
pub fn extract_verified_test_functions(
    test_content: &str,
    rel_test_file: &str,
) -> Vec<VerifiedTestFn> {
    extract_test_cases(test_content, rel_test_file)
        .into_iter()
        .map(|case| VerifiedTestFn {
            name: case.name,
            test_fn_sha256: case.test_fn_sha256,
            line_start: case.line_start,
            line_end: case.line_end,
            has_assertions: case.has_real_assertions,
            normalized_ast_sha256: Some(case.normalized_ast_sha256),
            assertion_count: Some(case.assertion_count),
        })
        .collect()
}

/// Checks whether a test file contains at least one real assertion (extracted test case or file body).
pub fn test_content_has_assertions_in_graph(test_content: &str, rel_test_file: &str) -> bool {
    let extracted = extract_verified_test_functions(test_content, rel_test_file);
    if extracted.is_empty() {
        body_contains_assertions(test_content)
    } else {
        extracted.iter().any(|f| f.has_assertions)
    }
}

fn symbol_needles_for_attribution(symbol_id: &str) -> Vec<String> {
    let trimmed = symbol_id.trim();
    if trimmed.is_empty() || trimmed.starts_with("FILE:") {
        return Vec::new();
    }
    let after_file = trimmed.rsplit("::").next().unwrap_or(trimmed);
    let clean = after_file
        .strip_prefix("FUNC:")
        .or_else(|| after_file.strip_prefix("CLASS:"))
        .unwrap_or(after_file)
        .trim();
    if clean.is_empty() {
        return Vec::new();
    }
    let mut needles = Vec::new();
    let short = clean.split('.').next_back().unwrap_or(clean);
    if !short.is_empty() {
        needles.push(short.to_string());
    }
    if clean != short {
        needles.push(clean.to_string());
    }
    if short.starts_with("__") && short.ends_with("__")
        && let Some((cls_prefix, _)) = clean.rsplit_once('.') {
            let cls_short = cls_prefix.split('.').next_back().unwrap_or(cls_prefix);
            if !cls_short.is_empty() && !needles.iter().any(|n| n == cls_short) {
                needles.push(cls_short.to_string());
            }
        }
    needles
}

/// Extracts verified test functions scoped to `target_symbol` (for `FUNC:...` targets),
/// masking the whole file ONCE via Tree-sitter (`mask_source_lines_via_ast`) before slicing
/// individual function bodies so indented Python blocks parse cleanly.
pub fn extract_verified_test_functions_for_symbol(
    test_content: &str,
    rel_test_file: &str,
    target_symbol: Option<&str>,
) -> Vec<VerifiedTestFn> {
    let all_fns = extract_verified_test_functions(test_content, rel_test_file);
    let Some(sym) = target_symbol.map(str::trim).filter(|s| !s.is_empty()) else {
        return all_fns;
    };
    if sym.starts_with("FILE:") {
        return all_fns;
    }
    let needles = symbol_needles_for_attribution(sym);
    if needles.is_empty() {
        return all_fns;
    }

    let norm_content = normalize_line_endings(test_content);
    let lang = canonical_lang(rel_test_file, &norm_content);
    let masked_lines = mask_source_lines_via_ast(&norm_content, rel_test_file, lang);
    let compiled_needles: Vec<Regex> = needles
        .iter()
        .filter_map(|n| Regex::new(&format!(r"\b{}\b", regex::escape(n))).ok())
        .collect();

    let matched: Vec<VerifiedTestFn> = all_fns
        .iter()
        .filter(|vf| {
            let s_idx = vf.line_start.saturating_sub(1);
            let e_idx = vf.line_end.min(masked_lines.len());
            if s_idx >= e_idx {
                return false;
            }
            let body_start = if !vf.name.starts_with("case:") && s_idx + 1 < e_idx {
                s_idx + 1
            } else {
                s_idx
            };
            let masked_body = masked_lines[body_start..e_idx].join("\n");
            compiled_needles.iter().any(|re| re.is_match(&masked_body))
        })
        .cloned()
        .collect();

    if matched.is_empty() {
        all_fns
    } else {
        matched
    }
}
