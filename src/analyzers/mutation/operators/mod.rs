//! Core-4 Tree-sitter AST mutant generator & non-Core-4 Protocol v1 fallback mutator.

mod aor_uoi;
mod arid;
mod fallback;
mod guards;
mod ror_lcr;
mod select;
mod stmt_return;
mod types;

use crate::analyzers::ts_parser::{select_ts_language, with_ts_parser};
use crate::foundation::types::MutantSpec;
use aor_uoi::collect_candidates_from_ast;
use arid::build_arid_node_set;
pub(crate) use fallback::collect_fallback_mutants_for_protocol;
use select::{select_critical_candidates, select_round_robin_candidates};
use std::collections::{HashMap, HashSet};
use types::{
    AstCandidate, GoScopeStats, apply_guarded_replacement, infer_language_tag, line_slice_for_byte,
};

fn materialize_candidates(source_code: &str, chosen: Vec<AstCandidate>) -> Vec<MutantSpec> {
    let mut mutants = Vec::with_capacity(chosen.len());
    for (idx, c) in chosen.into_iter().enumerate() {
        let Some(mutated_source) =
            apply_guarded_replacement(source_code, c.start_byte, c.end_byte, &c.replacement)
        else {
            continue;
        };
        if mutated_source == source_code {
            continue;
        }
        let orig_line = line_slice_for_byte(source_code, c.start_byte)
            .trim()
            .to_string();
        let mut_line = line_slice_for_byte(&mutated_source, c.start_byte)
            .trim()
            .to_string();
        mutants.push(MutantSpec {
            mutant_id: idx + 1,
            persona: c.persona.to_string(),
            line: c.line,
            mutation: c.desc,
            original_line: orig_line,
            mutated_line: mut_line,
            mutated_source,
        });
    }
    mutants
}

/// Generate 6-Group Google TSE'21 Productivity-Ordered AST Mutants across Core-4 languages.
pub(crate) fn collect_mutants_for_target(
    source_code: &str,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_with_context(
        source_code,
        None,
        None,
        start_line,
        end_line,
        max_mutants,
    )
}

/// Context-aware Tree-sitter AST mutant generator with 2-pass arid-node filtering,
/// compile-safety guards, digraph/CRLF/UTF-8 preservation, and deterministic `1-per-line` Round-Robin.
pub(crate) fn collect_mutants_for_target_with_context(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_with_lines(
        source_code,
        rel_path,
        lang,
        start_line,
        end_line,
        max_mutants,
        None,
    )
}

/// Hunk-filtered AST mutant generator (round-robin selection across groups 1..=6).
pub(crate) fn collect_mutants_for_target_with_lines(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
    allowed_lines: Option<&HashSet<usize>>,
) -> Vec<MutantSpec> {
    collect_mutants_for_target_prioritized(
        source_code,
        rel_path,
        lang,
        start_line,
        end_line,
        max_mutants,
        allowed_lines,
        false,
    )
}

/// Hunk-filtered AST mutant generator with optional `prioritize_critical` mode (for `T0` slow
/// baselines: strictly drains `[1 ROR, 2 LCR, 4 Return/Chain, 3 SBR/SDL, 5 AOR, 6 UOI]`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_mutants_for_target_prioritized(
    source_code: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
    start_line: usize,
    end_line: usize,
    max_mutants: usize,
    allowed_lines: Option<&HashSet<usize>>,
    prioritize_critical: bool,
) -> Vec<MutantSpec> {
    if max_mutants == 0 || source_code.is_empty() {
        return Vec::new();
    }
    let tag = infer_language_tag(source_code, rel_path, lang);
    let Some((ts_lang, resolved_tag)) = select_ts_language(rel_path.unwrap_or(""), tag) else {
        return Vec::new();
    };
    let Some(tree) =
        with_ts_parser(&ts_lang, |parser| parser.parse(source_code, None)).flatten()
    else {
        return Vec::new();
    };

    let root = tree.root_node();
    let arid = build_arid_node_set(root, source_code, resolved_tag);
    let mut go_stats_cache: HashMap<usize, GoScopeStats> = HashMap::new();
    let mut raw_candidates = Vec::new();
    collect_candidates_from_ast(
        root,
        root,
        source_code,
        resolved_tag,
        start_line.max(1),
        end_line.max(start_line.max(1)),
        &arid,
        &mut go_stats_cache,
        &mut raw_candidates,
    );
    if let Some(lines) = allowed_lines {
        raw_candidates.retain(|c| lines.contains(&c.line));
    }

    let chosen = if prioritize_critical {
        select_critical_candidates(raw_candidates, max_mutants)
    } else {
        select_round_robin_candidates(raw_candidates, max_mutants)
    };
    materialize_candidates(source_code, chosen)
}
