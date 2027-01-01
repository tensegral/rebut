//! Tier-B deterministic boundary gap hint generator (polyglot & stateful fallback).

use crate::foundation::types::{CounterexampleWitness, MutantEvalDetail};
use regex::Regex;

fn extract_boundary_literal(orig_line: &str) -> Option<String> {
    static NUM_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let num_re = NUM_RE.get_or_init(|| {
        Regex::new(r"(?:^|[^A-Za-z0-9_])(-?\d+(?:\.\d+)?)(?:[^A-Za-z0-9_]|$)")
            .expect("valid boundary number regex")
    });
    for cap in num_re.captures_iter(orig_line) {
        if let Some(m) = cap.get(1) {
            return Some(m.as_str().to_string());
        }
    }
    static STR_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let str_re = STR_RE.get_or_init(|| {
        Regex::new(r#"(?:==|!=|in)\s*(["'][^"']{1,24}["'])"#).expect("valid boundary string regex")
    });
    if let Some(cap) = str_re.captures(orig_line)
        && let Some(m) = cap.get(1)
    {
        return Some(m.as_str().to_string());
    }
    None
}

fn test_references_literal(test_content: &str, lit: &str) -> bool {
    if test_content.is_empty() || lit.is_empty() {
        return false;
    }
    if lit.starts_with('"') || lit.starts_with('\'') {
        return test_content.contains(lit);
    }
    let bytes = test_content.as_bytes();
    let needle = lit.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(pos) = test_content[start..].find(lit) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_word(bytes[abs - 1]);
        let right_idx = abs + needle.len();
        let right_ok = right_idx >= bytes.len() || !is_word(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Deterministic Tier-B fallback for stateful, I/O-bound, or custom-type targets across all languages.
pub(crate) fn build_boundary_gap_hint(
    detail: &MutantEvalDetail,
    test_file_rel: &str,
    test_content: &str,
) -> CounterexampleWitness {
    let orig = detail.original_code.trim();
    let mut_c = detail.mutated_code.trim();

    if let Some(lit) = extract_boundary_literal(orig)
        && !test_references_literal(test_content, &lit)
    {
        return CounterexampleWitness {
            kind: "boundary_gap_hint".to_string(),
            inputs_repr: format!("boundary literal {}", lit),
            head_outcome: None,
            mutant_outcome: None,
            hint: format!(
                "Boundary literal `{}` in `{}` -> `{}` is not referenced in `{}`; verify spec at exact boundary `{}` and add an assertion.",
                lit, orig, mut_c, test_file_rel, lit
            ),
        };
    }

    CounterexampleWitness {
        kind: "boundary_gap_hint".to_string(),
        inputs_repr: detail.mutation.clone(),
        head_outcome: None,
        mutant_outcome: None,
        hint: format!(
            "Mutant `{}` -> `{}` survived `{}`; verify whether this branch has an off-by-one/logic bug or add an explicit discriminating test.",
            orig, mut_c, test_file_rel
        ),
    }
}
