//! Layer 2B candidate extraction: Core-4 AST functions, Pure-Core `io_triage` pre-`max_targets`
//! slot preservation, and non-Core-4 Open JSON Runner Protocol v1 targets (`<= 5/6` fan-out).

use super::diff_setup::PreparedPrContext;
use super::types::{PrGateFinding, PrGateOptions};
use crate::analyzers::ast_index::{
    FunctionSpan, detect_language_for_ext, parse_source_content, read_bounded_source_file,
    sanitize_repo_relative_path,
};
use crate::analyzers::code_guard::is_excluded_non_prod_file;
use crate::analyzers::mutation::{
    has_protocol_runner_for_ext, is_protocol_test_file_path, triage_function_io_bound,
};
use std::path::Path;

pub(super) struct MutationCandidate {
    pub(super) rel: String,
    pub(super) lang: String,
    pub(super) fn_span: FunctionSpan,
    pub(super) is_file_target: bool,
}

fn collect_core4_candidates(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
    candidates: &mut Vec<MutationCandidate>,
) {
    for rel in &ctx.diff.changed_code_files {
        if !PreparedPrContext::matches_any_glob(&opts.mutate_paths, rel) {
            continue;
        }
        let hunk_lines_opt = ctx
            .diff
            .changed_hunk_lines_by_file
            .get(rel)
            .filter(|s| !s.is_empty())
            .or_else(|| ctx.diff.added_lines_by_file.get(rel));
        let Some(hunk_lines) = hunk_lines_opt else {
            continue;
        };
        if hunk_lines.is_empty() {
            continue;
        }
        let Some(safe_rel) = sanitize_repo_relative_path(&ctx.repo_root, rel) else {
            continue;
        };
        let abs = ctx.repo_root.join(&safe_rel);
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        if is_excluded_non_prod_file(rel, &content) {
            continue;
        }
        let allow_io_skip =
            !global_strict && ctx.cfg.gate.skip_io_bound && !ctx.is_high_risk(rel);
        let parsed = parse_source_content(&content, rel, lang);
        for fn_span in &parsed.functions {
            if !(fn_span.start..=fn_span.end).any(|ln| hunk_lines.contains(&ln)) {
                continue;
            }
            if allow_io_skip {
                let triage =
                    triage_function_io_bound(&content, rel, lang, fn_span, &parsed.functions);
                if triage.is_io_bound {
                    let cat = triage.category.unwrap_or("io");
                    let sig = triage.matched_signal.as_deref().unwrap_or("side_effect");
                    let via_note = triage
                        .via_callee
                        .as_deref()
                        .map(|c| format!(" via 1-hop helper `{}`", c))
                        .unwrap_or_default();
                    findings.push(PrGateFinding {
                        category: "mutation".to_string(),
                        code: "SKIPPED_IO_BOUND".to_string(),
                        severity: "info".to_string(),
                        file: rel.clone(),
                        line: Some(fn_span.start),
                        symbol: Some(fn_span.name.clone()),
                        message: format!(
                            "Skipped I/O-bound function `{}::{}` ({}: `{}`{}) under default Pure-Core triage (pass `--strict` or set `[gate].skip_io_bound = false` to mutate).",
                            rel, fn_span.name, cat, sig, via_note
                        ),
                        remediation: None,
                        witness: None,
                    });
                    continue;
                }
            }
            candidates.push(MutationCandidate {
                rel: rel.clone(),
                lang: lang.to_string(),
                fn_span: fn_span.clone(),
                is_file_target: false,
            });
        }
    }
}

fn collect_protocol_candidates(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    candidates: &mut Vec<MutationCandidate>,
) {
    if ctx.cfg.runners.protocol.is_empty() {
        return;
    }
    for e in &ctx.diff.files {
        if e.is_binary || e.status == "D" {
            continue;
        }
        let rel = PreparedPrContext::norm(&e.path);
        if is_protocol_test_file_path(&rel)
            || !PreparedPrContext::matches_any_glob(&opts.mutate_paths, &rel)
        {
            continue;
        }
        let Some(safe_rel) = sanitize_repo_relative_path(&ctx.repo_root, &rel) else {
            continue;
        };
        let abs = ctx.repo_root.join(&safe_rel);
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if detect_language_for_ext(ext).is_some()
            || !has_protocol_runner_for_ext(&ctx.cfg.runners, ext)
        {
            continue;
        }
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        if is_excluded_non_prod_file(&rel, &content) {
            continue;
        }
        if opts.hunk_only_mutation {
            let has_hunk = ctx
                .diff
                .changed_hunk_lines_by_file
                .get(&rel)
                .is_some_and(|s| !s.is_empty())
                || ctx
                    .diff
                    .added_lines_by_file
                    .get(&rel)
                    .is_some_and(|s| !s.is_empty());
            if !has_hunk {
                continue;
            }
        }
        let end_line = content.lines().count().max(1);
        let ext_lower = ext.to_ascii_lowercase();
        let file_stem = Path::new(&rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&rel)
            .to_string();
        let synthetic = FunctionSpan {
            function_id: format!("FILE:{}", rel),
            name: file_stem,
            start: 1,
            end: end_line,
            signature: rel.clone(),
            docstring: String::new(),
            source: content,
            language: ext_lower.clone(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        candidates.push(MutationCandidate {
            rel,
            lang: ext_lower,
            fn_span: synthetic,
            is_file_target: true,
        });
    }
}

/// Collects and truncates Layer 2B mutation candidates BEFORE creating any `MutationSandbox`.
/// Returns `(candidates, truncated_targets_count)`.
pub(super) fn collect_mutation_candidates(
    ctx: &PreparedPrContext,
    opts: &PrGateOptions,
    global_strict: bool,
    findings: &mut Vec<PrGateFinding>,
) -> (Vec<MutationCandidate>, usize) {
    if opts.mutate_paths.is_empty() || opts.max_targets == 0 {
        return (Vec::new(), 0);
    }
    let mut candidates = Vec::new();
    collect_core4_candidates(ctx, opts, global_strict, findings, &mut candidates);
    collect_protocol_candidates(ctx, opts, &mut candidates);

    candidates.sort_by(|a, b| a.rel.cmp(&b.rel).then_with(|| a.fn_span.start.cmp(&b.fn_span.start)));
    let mut truncated_targets_count = 0usize;
    if candidates.len() > opts.max_targets {
        let omitted: Vec<String> = candidates[opts.max_targets..]
            .iter()
            .map(|c| format!("{}:{} ({})", c.rel, c.fn_span.start, c.fn_span.name))
            .collect();
        truncated_targets_count = omitted.len();
        let preview = omitted.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        findings.push(PrGateFinding {
            category: "mutation_gate".to_string(),
            code: "TARGETS_TRUNCATED".to_string(),
            severity: "warning".to_string(),
            file: ".".to_string(),
            line: None,
            symbol: None,
            message: format!(
                "Mutation target cap (`--max-targets {}`) omitted {} changed function(s): {}{}",
                opts.max_targets,
                omitted.len(),
                preview,
                if omitted.len() > 5 { ", ..." } else { "" }
            ),
            remediation: Some(
                "Increase `--max-targets` or split large PRs so all changed functions receive mutation proof."
                    .to_string(),
            ),
            witness: None,
        });
        candidates.truncate(opts.max_targets);
    }

    (candidates, truncated_targets_count)
}
