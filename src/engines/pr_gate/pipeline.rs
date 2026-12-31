//! Top-level 10-step PR Gate & `rebut verify` orchestrator (`ROADMAP.md` §1.1, `<= 6/6` fan-out).

use super::diff_setup::{PreparedPrContext, prepare_pr_context};
use super::layer1_code::run_layer1_all;
use super::layer2_exec::{finalize_session_seals, run_layer2_all};
use super::toml_lock::lock_config_and_enforce_trust;
use super::types::{
    PR_GATE_SCHEMA_VERSION, PrGateFinding, PrGateOptions, PrGateReport, PrGateSigningMeta,
    PrGateSummary, build_error_report, build_pr_gate_consolidated_verdict,
};
use super::waivers::{
    apply_waivers_to_findings, check_waiver_file_pr_tamper, find_dirty_or_untracked_waivers_json,
    load_waiver_file_fail_fast,
};
use std::path::Path;
use std::time::Instant;

/// Runs the Day-1 Zero-Config (and optional Layer-2 mutation) PR Gate strictly read-only.
///
/// Exit Code v1 contract:
/// - `0`: pass (0 error findings; warnings and valid waived findings allowed)
/// - `1`: gate violation (`summary.errors > 0`)
/// - `2`: config / git / waiver JSON / runtime error
pub fn run_pr_gate(repo_path: &Path, opts: &PrGateOptions) -> PrGateReport {
    run_pr_gate_with_meta(repo_path, opts).0
}

/// Runs `run_pr_gate` and returns exact enforced signing metadata (`PrGateSigningMeta`)
/// for tamper-proof DSSE `in-toto` receipt generation.
pub fn run_pr_gate_with_meta(
    repo_path: &Path,
    opts: &PrGateOptions,
) -> (PrGateReport, PrGateSigningMeta) {
    let t0 = Instant::now();

    // Step 1: Anchor git toplevel, strict load `rebut.toml`, hoist `test_graph.json`, compute diff
    // (overlap read-only waiver worktree status probe when `repo_path` is already the git root).
    let (ctx_res, pre_dirty_waivers) = if repo_path.join(".git").is_dir() {
        std::thread::scope(|s| {
            let h_w = s.spawn(|| find_dirty_or_untracked_waivers_json(repo_path));
            let c = prepare_pr_context(repo_path, opts, t0);
            (c, h_w.join().ok())
        })
    } else {
        (prepare_pr_context(repo_path, opts, t0), None)
    };
    let mut ctx: PreparedPrContext = match ctx_res {
        Ok(c) => c,
        Err(err_rep) => return (*err_rep, PrGateSigningMeta::fallback(repo_path)),
    };

    // Step 2: Waiver PR-diff & worktree tamper precheck (BEFORE loading `--waiver-file` and BEFORE
    // `docs_only` fast-return so deleting/corrupting `rebut.waivers.json` emits `exit 1` tamper!).
    let waiver_precheck = check_waiver_file_pr_tamper(
        &ctx.repo_root,
        &ctx.diff,
        ctx.effective_worktree_mode,
        opts.waiver_file.as_deref(),
        pre_dirty_waivers,
    );

    // Step 3: Fail-fast bounded single-read load of `--waiver-file` (`INVALID_WAIVER_FILE` -> exit 2).
    let loaded_waiver = if let Some(ref resolved_wf) = waiver_precheck.resolved_waiver_path
        && !waiver_precheck.waiver_file_tampered
    {
        match load_waiver_file_fail_fast(resolved_wf, waiver_precheck.preloaded_bytes) {
            Ok(loaded) => Some(loaded),
            Err(err_msg) => {
                let file_str = opts
                    .waiver_file
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "rebut.waivers.json".to_string());
                return (
                    build_error_report(
                        t0,
                        "INVALID_WAIVER_FILE",
                        &file_str,
                        err_msg,
                        "Fix JSON syntax, ensure regular non-symlink file <= 1 MiB, and set `schema_version` to \"1.0\"."
                            .to_string(),
                    ),
                    PrGateSigningMeta::fallback(&ctx.repo_root),
                );
            }
        }
    } else {
        None
    };

    // Step 4: `is_docs_or_non_code_only` fast-return ONLY when zero protocol files, zero adapter
    // scripts, zero waiver tampering, and no `--waiver-file` to validate upfront (`W5-D2`).
    if ctx.diff.is_docs_or_non_code_only
        && !ctx.has_protocol_file_in_diff
        && !ctx.has_adapter_script_in_diff
        && !waiver_precheck.has_waiver_tamper_in_diff
        && opts.waiver_file.is_none()
    {
        let summary = PrGateSummary::default();
        let mut info_findings = Vec::new();
        if opts.worktree_mode && ctx.diff.files.is_empty() {
            let msg = if opts
                .worktree_base
                .as_deref()
                .is_some_and(|b| !b.trim().is_empty())
            {
                format!("0 working-tree changes vs `{}`.", ctx.diff.base_requested)
            } else {
                "0 working-tree changes vs HEAD (pass --base <ref> to check committed branch/PR changes)."
                    .to_string()
            };
            info_findings.push(PrGateFinding {
                category: "diff".to_string(),
                code: "NO_WORKTREE_CHANGES".to_string(),
                severity: "info".to_string(),
                file: ".".to_string(),
                line: None,
                symbol: None,
                message: msg,
                remediation: None,
                witness: None,
            });
        }
        let eff_cfg_bytes = ctx.head_rebut_toml_bytes.clone();
        let consolidated = build_pr_gate_consolidated_verdict(0, &summary, &info_findings);
        return (
            PrGateReport {
                schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                verdict: "pass".to_string(),
                exit_code: 0,
                diff: Some(ctx.diff_report),
                summary,
                findings: info_findings,
                impact_test_results: Vec::new(),
                executed_test_files: Vec::new(),
                waivers_applied: Vec::new(),
                timing_ms: t0.elapsed().as_millis() as u64,
                consolidated_verdict: Some(consolidated),
            },
            PrGateSigningMeta {
                repo_root: ctx.repo_root,
                effective_mode: ctx.cfg.gate.mode,
                effective_trust_repo_config: opts.trust_repo_config,
                effective_config_bytes: eff_cfg_bytes,
                waiver_file_bytes: None,
                diff_entries: ctx.diff_entries,
                effective_worktree_mode: ctx.effective_worktree_mode,
            },
        );
    }

    if waiver_precheck.has_waiver_tamper_in_diff {
        ctx.diff_report.is_docs_or_non_code_only = false;
    }

    // Step 5: Batch git blobs, lock `docs/specs/test_graph.json`, Pillar 2A `rebut.toml` lock & trust.
    ctx.populate_layer1_blobs_and_lock_test_graph();
    let mut findings: Vec<PrGateFinding> = Vec::new();
    let locked = lock_config_and_enforce_trust(&mut ctx, opts, &mut findings);
    let global_strict = opts.strict_mutation || ctx.cfg.gate.mode == "strict";

    // Step 6: Pillar 2B runner-config scan, Layer 1A/1B test integrity & co-deletion, Layer 1C CodeGuard.
    run_layer1_all(&ctx, global_strict, &mut findings);

    // Step 7-8: Layer 2B mutation testing + Layer 2A 2-hop cross-module caller impact + drift cleanup.
    let layer2 = match run_layer2_all(
        &ctx,
        opts,
        global_strict,
        locked.effective_trust,
        t0,
        &mut findings,
    ) {
        Ok(out) => out,
        Err(err_rep) => return (*err_rep, PrGateSigningMeta::fallback(&ctx.repo_root)),
    };

    // Step 9: Maker–Checker Waiver Resolution (`W5-D1`, `W5-D2`).
    findings.extend(waiver_precheck.tamper_findings);
    let waivers_applied = if let Some(ref loaded) = loaded_waiver
        && !waiver_precheck.waiver_file_tampered
    {
        apply_waivers_to_findings(&ctx.repo_root, opts, &ctx.diff, loaded, &mut findings)
    } else {
        Vec::new()
    };

    // Step 10: Recompute summary, atomic SessionState seal (ONLY if clean & zero waivers!), verdict & signing meta.
    let mut summary = layer2.summary;
    summary.errors = findings.iter().filter(|f| f.severity == "error").count();
    summary.warnings = findings.iter().filter(|f| f.severity == "warning").count();

    finalize_session_seals(
        &ctx,
        opts,
        summary.errors,
        waivers_applied.is_empty(),
        layer2.pending_session_seals,
    );

    let (verdict, exit_code) = if summary.errors > 0 {
        ("fail".to_string(), 1)
    } else {
        ("pass".to_string(), 0)
    };
    let consolidated = build_pr_gate_consolidated_verdict(exit_code, &summary, &findings);
    let waiver_file_bytes = if !waivers_applied.is_empty() {
        loaded_waiver.map(|l| l.raw_bytes)
    } else {
        None
    };

    let signing_meta = PrGateSigningMeta {
        repo_root: ctx.repo_root,
        effective_mode: ctx.cfg.gate.mode,
        effective_trust_repo_config: locked.effective_trust,
        effective_config_bytes: locked.effective_config_bytes,
        waiver_file_bytes,
        diff_entries: ctx.diff_entries,
        effective_worktree_mode: ctx.effective_worktree_mode,
    };
    (
        PrGateReport {
            schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            verdict,
            exit_code,
            diff: Some(ctx.diff_report),
            summary,
            findings,
            impact_test_results: layer2.impact_test_results,
            executed_test_files: layer2.executed_test_files,
            waivers_applied,
            timing_ms: t0.elapsed().as_millis() as u64,
            consolidated_verdict: Some(consolidated),
        },
        signing_meta,
    )
}
