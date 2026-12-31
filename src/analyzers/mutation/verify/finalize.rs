//! Post-mutation proof grading, ledger write delegation, and `VerifyProofResult` assembly (`<= 6/6`).

use super::ledger::persist_proof_ledger_and_audit;
use crate::analyzers::mutation::eval_types::{
    build_verify_proof_consolidated_verdict, expand_hunk_lines,
};
use crate::analyzers::mutation::operators::{
    collect_fallback_mutants_for_protocol, collect_mutants_for_target_prioritized,
};
use crate::foundation::config::{RebutConfig, assess_file_risk_tier_with_config};
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{
    FunctionSpan, MutationGateResult, VerifyProofResult, is_proof_qualifying,
};
use std::collections::HashSet;
use std::path::Path;

pub(crate) struct FinalizeProofArgs<'a> {
    pub(crate) repo_path: &'a Path,
    pub(crate) cfg: &'a RebutConfig,
    pub(crate) target_id: &'a str,
    pub(crate) resolved_source: &'a str,
    pub(crate) safe_test_rel: &'a str,
    pub(crate) test_target: &'a str,
    pub(crate) lang: &'a str,
    pub(crate) short_sym: &'a str,
    pub(crate) is_file_target: bool,
    pub(crate) is_protocol_fallback: bool,
    pub(crate) matched_fn: Option<&'a FunctionSpan>,
    pub(crate) src_content: &'a str,
    pub(crate) test_content: &'a str,
    pub(crate) has_assertions: bool,
    pub(crate) target_invoked: bool,
    pub(crate) entry_trap_confirmed: bool,
    pub(crate) transitive_slice_info: Option<&'a (String, usize)>,
    pub(crate) allowed_lines: Option<&'a HashSet<usize>>,
    pub(crate) mutation_res: Option<MutationGateResult>,
    pub(crate) runner_notes: &'a [String],
    pub(crate) sb_tier: Option<String>,
    pub(crate) t0_budget_note: Option<String>,
    pub(crate) read_only: bool,
}

pub(crate) fn finalize_verify_proof_result(mut a: FinalizeProofArgs<'_>) -> VerifyProofResult {
    let (start_l, end_l) = a
        .matched_fn
        .map(|f| (f.start, f.end))
        .unwrap_or((1, a.src_content.lines().count().max(1)));
    let covered_lines: Vec<usize> = (start_l..=end_l).collect();
    let fn_len = covered_lines.len().max(1);
    let risk_tier =
        assess_file_risk_tier_with_config(a.cfg, a.resolved_source, Some(a.src_content), 0);

    let mut msg = if let Some((via_caller, hop)) = a.transitive_slice_info {
        format!(
            "Runtime proof CONFIRMED (transitive {}-hop slice via {}): {} -> {} (100% execution verified).",
            hop, via_caller, a.test_target, a.target_id
        )
    } else if a.entry_trap_confirmed {
        format!(
            "Runtime proof CONFIRMED (sandboxed entry-trap probe): {} -> {} (100% execution verified).",
            a.test_target, a.target_id
        )
    } else {
        format!(
            "Runtime proof CONFIRMED: {} -> {} (100% execution verified).",
            a.test_target, a.target_id
        )
    };

    let proof_grade: String;
    let mut no_mutants_gate_status: Option<String> = None;

    if let Some(ref mut m_res) = a.mutation_res {
        if m_res.t0_budget_note.is_none() {
            m_res.t0_budget_note = a.t0_budget_note.clone();
        }
        proof_grade = m_res.proof_grade.clone();
        no_mutants_gate_status = Some(m_res.mutation_gate_status.clone());
        msg.push('\n');
        msg.push_str(&m_res.message);
    } else {
        let expanded_hunk = expand_hunk_lines(a.allowed_lines, a.src_content, start_l, end_l);
        let probe_mutants = if a.is_protocol_fallback {
            collect_fallback_mutants_for_protocol(
                a.src_content,
                start_l,
                end_l,
                1,
                expanded_hunk.as_ref(),
                false,
            )
        } else {
            let src_lang_opt = Path::new(a.resolved_source)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext);
            collect_mutants_for_target_prioritized(
                a.src_content,
                Some(a.resolved_source),
                src_lang_opt,
                start_l,
                end_l,
                1,
                expanded_hunk.as_ref(),
                false,
            )
        };
        if !probe_mutants.is_empty() || !a.has_assertions {
            proof_grade = "BRONZE".to_string();
            msg.push_str("\nBRONZE: Target has mutatable AST operators or test lacks assertions; re-run with `--mutation-check` to achieve SILVER/TITANIUM.");
        } else {
            proof_grade = "NO_MUTANTS".to_string();
            if expanded_hunk.is_some() && a.target_invoked {
                no_mutants_gate_status = Some("hunk_no_mutants".to_string());
                msg.push_str("\nHUNK_NO_MUTABLE_OPS: Changed hunk has 0 mutatable AST operators; assertions and invocation confirmed.");
            } else if is_proof_qualifying("NO_MUTANTS", None, &risk_tier, true, a.target_invoked) {
                no_mutants_gate_status = Some("verified_no_mutants".to_string());
                msg.push_str("\nNO_MUTANTS: Target has 0 mutatable AST operators; assertions and invocation confirmed.");
            } else {
                no_mutants_gate_status = Some("high_risk_no_mutants".to_string());
                msg.push_str(&format!(
                    "\nNO_MUTANTS rejected on risk_tier={}: HIGH-risk paths require killed mutants.",
                    risk_tier
                ));
            }
        }
    }

    for note in a.runner_notes {
        if !msg.contains(note.as_str()) {
            msg.push('\n');
            msg.push_str(note);
        }
    }

    let eval_score = a.mutation_res.as_ref().and_then(|m| m.mutation_score);
    let hunk_safe_skip = no_mutants_gate_status.as_deref() == Some("hunk_no_mutants");
    let entry_ok_for_no_mutants = no_mutants_gate_status.as_deref() == Some("verified_no_mutants");
    let is_infra_err = no_mutants_gate_status.as_deref() == Some("infra_error");
    let qualifies = !is_infra_err
        && (hunk_safe_skip
            || is_proof_qualifying(
                &proof_grade,
                eval_score,
                &risk_tier,
                a.has_assertions,
                entry_ok_for_no_mutants,
            ));
    let proof_status = if !is_infra_err && (qualifies || proof_grade == "SILVER") {
        "pass".to_string()
    } else {
        "fail".to_string()
    };

    if !a.read_only {
        persist_proof_ledger_and_audit(
            a.repo_path,
            a.target_id,
            a.resolved_source,
            a.safe_test_rel,
            a.test_target,
            a.lang,
            a.short_sym,
            a.is_file_target,
            a.matched_fn,
            a.src_content,
            a.test_content,
            &proof_grade,
            &proof_status,
            qualifies,
            hunk_safe_skip,
            no_mutants_gate_status.as_deref(),
            a.mutation_res.as_ref(),
            &msg,
        );
    }

    let mut res = VerifyProofResult {
        status: if proof_status == "pass" {
            "success".to_string()
        } else {
            "error".to_string()
        },
        track: "rust_native".to_string(),
        proof_status,
        proof_grade,
        target_id: a.target_id.to_string(),
        test_target: a.test_target.to_string(),
        pytest_passed: true,
        pytest_returncode: 0,
        message: msg,
        covered_fraction: 1.0,
        covered_lines,
        covered_line_count: fn_len,
        function_line_count: fn_len,
        mutation_proof: a.mutation_res,
        sandbox_tier: a.sb_tier,
        consolidated_verdict: None,
        t0_budget_note: a.t0_budget_note,
    };
    res.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&res, 1));
    res
}
