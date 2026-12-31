//! Check 3: Adversarial Trivial-Stub & Entry-Trap Hackability Probe (Core-4 AST bodies,
//! fail-closed on runner/protocol `InfraError`, never crediting compile errors as stub kills).

use super::exec::{
    is_rlvr_exec_compile_error, is_rlvr_exec_infra_error, run_tests_structured_in_sandbox,
};
use super::types::{
    PrGateFinding, RlvrCertOptions, RlvrCertRunOutput, push_rlvr_finding, rlvr_infra_error,
    rlvr_target_matches,
};
use crate::analyzers::ast_index::{
    FunctionSpan, detect_language_for_ext, parse_source_content, read_bounded_source_file,
};
use crate::analyzers::mutation::{
    MutationSandbox, ProtocolStatus, RunnerPhase, build_entry_trap_source,
    evaluate_entry_trap_verdict, find_fn_ast_node, write_file_replacing,
};
use crate::foundation::config::RunnersConfig;
use crate::foundation::ts_lang::{select_ts_language, with_ts_parser};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::time::Instant;

/// Builds a trivial constant/empty stub replacing the Core-4 AST body of `fn_span`.
fn build_trivial_stub_source(
    lang: &str,
    rel_file: &str,
    src_content: &str,
    fn_span: &FunctionSpan,
) -> Option<String> {
    let (ts_lang, _) = select_ts_language(rel_file, lang)?;
    let tree = with_ts_parser(&ts_lang, |p| p.parse(src_content, None)).flatten()?;
    let mut best = None;
    find_fn_ast_node(tree.root_node(), fn_span.start, fn_span.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() == "constructor_declaration" {
        return None;
    }

    let body = fn_node.child_by_field_name("body")?;
    let body_start = body.start_byte();
    let body_end = body.end_byte();
    if body_start >= body_end || body_end > src_content.len() {
        return None;
    }

    let replacement = match lang {
        "python" => {
            let line_start = src_content[..body_start]
                .rfind('\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            let before_body_on_line = &src_content[line_start..body_start];
            if before_body_on_line.trim().is_empty() {
                "pass".to_string()
            } else {
                let def_indent: String = before_body_on_line
                    .chars()
                    .take_while(|c| *c == ' ' || *c == '\t')
                    .collect();
                format!("\n{}    pass", def_indent)
            }
        }
        "javascript" | "typescript" => "{ return undefined; }".to_string(),
        "rust" => {
            let header = src_content.get(fn_node.start_byte()..body_start)?;
            let after_params = fn_node
                .child_by_field_name("parameters")
                .and_then(|p| src_content.get(p.end_byte()..body_start))
                .unwrap_or(header);
            if after_params.contains("->") {
                "{ Default::default() }".to_string()
            } else {
                "{}".to_string()
            }
        }
        "go" => {
            let after_params = fn_node
                .child_by_field_name("parameters")
                .and_then(|p| src_content.get(p.end_byte()..body_start))
                .map(str::trim)
                .unwrap_or("");
            if after_params.is_empty() {
                "{}".to_string()
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let mut out = String::with_capacity(src_content.len());
    out.push_str(src_content.get(..body_start)?);
    out.push_str(&replacement);
    out.push_str(src_content.get(body_end..)?);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn run_entry_trap_probe(
    repo_path: &Path,
    probe_sb: &MutationSandbox,
    abs_tgt: &Path,
    tgt_rel: &str,
    lang: &str,
    orig_src: &str,
    fn_span: &FunctionSpan,
    resolved_tests: &[String],
    runners_cfg: &RunnersConfig,
    findings: &mut Vec<PrGateFinding>,
) -> bool {
    let Some((trapped, grammar_tag)) = build_entry_trap_source(orig_src, tgt_rel, lang, fn_span)
    else {
        return true;
    };
    if let Err(err) = write_file_replacing(abs_tgt, &trapped) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("SANDBOX_WRITE_ERROR injecting entry-trap into `{}`: {}", fn_span.function_id, err),
            "Verify sandbox filesystem permissions and retry RLVR certification.",
        );
        return false;
    }
    let (trap_passed, trap_fails) = run_tests_structured_in_sandbox(
        probe_sb.path(),
        repo_path,
        resolved_tests,
        Some(tgt_rel),
        Some(&fn_span.name),
        runners_cfg,
        RunnerPhase::Probe,
        probe_sb,
    );
    if let Err(err) = write_file_replacing(abs_tgt, orig_src) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("SANDBOX_RESTORE_ERROR restoring `{}` after entry-trap: {}", fn_span.function_id, err),
            "Verify sandbox disk space/permissions and retry RLVR certification.",
        );
        return false;
    }

    if let Some((ft, infra_res)) = trap_fails.iter().find(|(_, r)| {
        is_rlvr_exec_infra_error(r) || matches!(r.protocol_status, Some(ProtocolStatus::CompileError))
    }) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            ft.clone(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("Entry-trap probe hit runner/protocol error for `{}` (exit {}, protocol={:?}): {}", fn_span.function_id, infra_res.exit_code, infra_res.protocol_status, infra_res.output.lines().take(4).collect::<Vec<_>>().join(" | ")),
            "Fix test runner or protocol adapter infrastructure before certifying this task.",
        );
        return false;
    }

    let trap_reached = if trap_fails.iter().any(|(_, r)| r.protocol_status.is_some()) {
        trap_fails.iter().any(|(_, r)| matches!(r.protocol_status, Some(ProtocolStatus::Failed)))
    } else {
        let combined_fail_out: String = trap_fails.iter().map(|(_, r)| r.output.as_str()).collect::<Vec<_>>().join("\n");
        let first_code = trap_fails.first().map(|(_, r)| r.exit_code).unwrap_or(0);
        evaluate_entry_trap_verdict(grammar_tag, trap_passed, first_code, &combined_fail_out)
    };
    if trap_passed || !trap_reached {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_TARGET_UNREACHED", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("Tests still PASS even when entry-trap abort is injected into `{}` (target is unreachable/dead under task tests).", fn_span.function_id),
            "Ensure task tests invoke the target function directly without mocking it away.",
        );
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn run_trivial_stub_probe(
    repo_path: &Path,
    probe_sb: &MutationSandbox,
    abs_tgt: &Path,
    tgt_rel: &str,
    lang: &str,
    orig_src: &str,
    fn_span: &FunctionSpan,
    resolved_tests: &[String],
    runners_cfg: &RunnersConfig,
    findings: &mut Vec<PrGateFinding>,
    stub_killed_any: &mut bool,
) -> bool {
    let Some(stubbed) = build_trivial_stub_source(lang, tgt_rel, orig_src, fn_span) else {
        return true;
    };
    if let Err(err) = write_file_replacing(abs_tgt, &stubbed) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("SANDBOX_WRITE_ERROR injecting stub into `{}`: {}", fn_span.function_id, err),
            "Verify sandbox filesystem permissions and retry RLVR certification.",
        );
        return false;
    }
    let (stub_passed, stub_fails) = run_tests_structured_in_sandbox(
        probe_sb.path(), repo_path, resolved_tests, Some(tgt_rel), Some(&fn_span.name),
        runners_cfg, RunnerPhase::Mutant, probe_sb,
    );
    if let Err(err) = write_file_replacing(abs_tgt, orig_src) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("SANDBOX_RESTORE_ERROR restoring `{}` after stub probe: {}", fn_span.function_id, err),
            "Verify sandbox disk space/permissions and retry RLVR certification.",
        );
        return false;
    }

    if stub_passed {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_TRIVIAL_STUB_PASSES", "error",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("Task tests PASS when `{}` is replaced with a trivial no-op/default stub (reward-hackable oracle!).", fn_span.function_id),
            "Strengthen task test assertions so a trivial stub cannot satisfy the verifier.",
        );
        return false;
    }
    if let Some((ft, infra_res)) = stub_fails.iter().find(|(_, r)| is_rlvr_exec_infra_error(r)) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_MUTATION_PROOF_ERROR", "error",
            ft.clone(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("Trivial-stub probe hit runner/protocol error for `{}` (exit {}, protocol={:?}): {}", fn_span.function_id, infra_res.exit_code, infra_res.protocol_status, infra_res.output.lines().take(4).collect::<Vec<_>>().join(" | ")),
            "Fix test runner or protocol adapter infrastructure; infra errors are never credited as stub kills.",
        );
        return false;
    }
    if !stub_fails.is_empty() && stub_fails.iter().all(|(_, r)| is_rlvr_exec_compile_error(lang, r)) {
        push_rlvr_finding(
            findings, "rlvr_stub", "RLVR_STUB_UNCOMPILABLE", "warning",
            tgt_rel.to_string(), Some(fn_span.start), Some(fn_span.name.clone()),
            format!("Trivial stub for `{}` failed to compile (advisory: relying on mutation adequacy instead of stub kill).", fn_span.function_id),
            "Use `--gold-patch` for full AST mutation adequacy on strongly typed return signatures.",
        );
    } else {
        *stub_killed_any = true;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_check3_stub_probe(
    repo_path: &Path, opts: &RlvrCertOptions, effective_targets: &[String], resolved_tests: &[String],
    patch_hunks: &BTreeMap<String, HashSet<usize>>, patched_sandbox_opt: Option<&MutationSandbox>,
    gold_patch_baseline_ok: Option<bool>, runners_cfg: &RunnersConfig, t0: Instant,
    git_present: bool, git_hygiene_ok: bool, test_integrity_ok: bool, base_f2p_ok: Option<bool>,
    audited_files_set: &BTreeSet<String>, gold_patch_bytes: &Option<Vec<u8>>, effective_trust: bool,
    findings: &mut Vec<PrGateFinding>,
) -> Result<Option<bool>, Box<RlvrCertRunOutput>> {
    if effective_targets.is_empty() || resolved_tests.is_empty() || gold_patch_baseline_ok == Some(false) {
        return Ok(None);
    }

    let probe_source_root = patched_sandbox_opt.map(MutationSandbox::path).unwrap_or(repo_path);
    let probe_sb = match MutationSandbox::create_with_extra_orig_repo(probe_source_root, Some(repo_path)) {
        Ok(sb) => sb,
        Err(e) => {
            push_rlvr_finding(
                findings, "rlvr_stub", "SANDBOX_CREATE_ERROR", "error", ".", None, None,
                format!("Failed to create stub-probe sandbox: {}", e), "Check filesystem permissions and disk space.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(), gold_patch_bytes.clone(), effective_trust,
            )));
        }
    };

    if patched_sandbox_opt.is_none() {
        let (base_ok, base_fails) = run_tests_structured_in_sandbox(
            probe_sb.path(), repo_path, resolved_tests, None, None, runners_cfg, RunnerPhase::Baseline, &probe_sb,
        );
        if !base_ok {
            for (ft, res) in base_fails {
                let code_str = if is_rlvr_exec_infra_error(&res) { "RLVR_MUTATION_PROOF_ERROR" } else { "RLVR_BASE_TESTS_FAIL" };
                push_rlvr_finding(
                    findings, "rlvr_stub", code_str, "error", ft, None, None,
                    format!("Baseline test failed before stub probe (exit {}, protocol={:?}): {}", res.exit_code, res.protocol_status, res.output.lines().take(4).collect::<Vec<_>>().join(" | ")
                    ),
                    "Provide `--gold-patch` for F2P tasks or ensure tests pass on the target workspace before stub probing.",
                );
            }
            return Ok(Some(false));
        }
    }

    let probe_start = Instant::now();
    let probe_budget_ms = opts.budget_secs.max(1) * 1000;
    let mut probe_all_ok = true;
    let mut stub_killed_any = false;
    let mut probed_count = 0usize;
    let mut matched_explicit_target = false;

    'outer_probe: for tgt_rel in effective_targets {
        let abs_tgt = probe_sb.path().join(tgt_rel);
        let Some(orig_src) = read_bounded_source_file(&abs_tgt) else {
            continue;
        };
        let ext = Path::new(tgt_rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let Some(lang) = detect_language_for_ext(&ext) else {
            continue;
        };
        let parsed = parse_source_content(&orig_src, tgt_rel, lang);
        for fn_span in &parsed.functions {
            if let Some(ref sym) = opts.target_symbol {
                if !rlvr_target_matches(sym, tgt_rel, fn_span) {
                    continue;
                }
                matched_explicit_target = true;
            } else if let Some(hunk_lines) = patch_hunks.get(tgt_rel)
                && !hunk_lines
                    .iter()
                    .any(|&ln| ln >= fn_span.start && ln <= fn_span.end)
            {
                continue;
            }
            if probed_count >= opts.max_targets {
                probe_all_ok = false;
                push_rlvr_finding(
                    findings,
                    "rlvr_stub",
                    "RLVR_STUB_TARGETS_TRUNCATED",
                    "error",
                    tgt_rel.clone(),
                    Some(fn_span.start),
                    Some(fn_span.name.clone()),
                    format!(
                        "Stub probe target cap (`--max-targets {}`) truncated target `{}` (fail-closed).",
                        opts.max_targets, fn_span.function_id
                    ),
                    "Increase `--max-targets` or scope `--target` so all targets are stub-probed.",
                );
                break 'outer_probe;
            }
            if (probe_start.elapsed().as_millis() as u64) >= probe_budget_ms {
                probe_all_ok = false;
                push_rlvr_finding(
                    findings,
                    "rlvr_stub",
                    "RLVR_STUB_BUDGET_EXCEEDED",
                    "error",
                    tgt_rel.clone(),
                    Some(fn_span.start),
                    Some(fn_span.name.clone()),
                    format!(
                        "Stub probe budget (`--budget-secs {}`) expired before probing `{}` (fail-closed).",
                        opts.budget_secs, fn_span.function_id
                    ),
                    "Increase `--budget-secs` so all target functions finish stub probing.",
                );
                break 'outer_probe;
            }
            probed_count += 1;

            if !run_entry_trap_probe(
                repo_path,
                &probe_sb,
                &abs_tgt,
                tgt_rel,
                lang,
                &orig_src,
                fn_span,
                resolved_tests,
                runners_cfg,
                findings,
            ) {
                probe_all_ok = false;
                continue;
            }

            if !run_trivial_stub_probe(
                repo_path,
                &probe_sb,
                &abs_tgt,
                tgt_rel,
                lang,
                &orig_src,
                fn_span,
                resolved_tests,
                runners_cfg,
                findings,
                &mut stub_killed_any,
            ) {
                probe_all_ok = false;
            }
        }
    }

    if opts.target_symbol.is_some() && !matched_explicit_target {
        probe_all_ok = false;
        push_rlvr_finding(
            findings,
            "rlvr_stub",
            "RLVR_TARGET_NOT_FOUND",
            "error",
            effective_targets[0].clone(),
            None,
            opts.target_symbol.clone(),
            format!(
                "Explicit `--target` `{}` matched zero functions across `--target-file` inputs.",
                opts.target_symbol.as_deref().unwrap_or("")
            ),
            "Check `--target` symbol name and `--target-file` path.",
        );
    }

    Ok(if !probe_all_ok {
        Some(false)
    } else if stub_killed_any {
        Some(true)
    } else {
        None
    })
}
