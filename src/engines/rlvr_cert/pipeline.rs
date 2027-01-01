//! Top-level 4-Check RLVR Environment & Task Certifier orchestrator (`<= 6/6` fan-out).

use super::gold_patch::run_check4_gold_patch;
use super::hygiene::{GitAuditErr, discover_repo_test_files, run_check1_hygiene};
use super::mutation_adequacy::run_check4d_mutation_adequacy;
use super::setup::{
    load_and_lock_rlvr_config, resolve_rlvr_paths_and_trust, run_check2_test_integrity,
};
use super::stub_probe::run_check3_stub_probe;
use super::types::{
    PrGateFinding, RLVR_CERT_SCHEMA_VERSION, RlvrCertOptions, RlvrCertReport, RlvrCertRunOutput,
    is_test_path, push_rlvr_finding, rlvr_infra_error,
};
use std::path::Path;
use std::time::Instant;

/// Runs the 4-Check Modular Deterministic RLVR Certifier on `repo_path` (strictly 0-byte read-only
/// on the live workspace!).
pub fn run_rlvr_cert(repo_path: &Path, opts: &RlvrCertOptions) -> RlvrCertRunOutput {
    let t0 = Instant::now();
    let mut findings: Vec<PrGateFinding> = Vec::new();

    if !repo_path.is_dir() {
        push_rlvr_finding(
            &mut findings,
            "rlvr",
            "INVALID_REPO_PATH",
            "error",
            ".",
            None,
            None,
            format!(
                "Repository path `{}` does not exist or is not a directory.",
                repo_path.display()
            ),
            "Pass a valid workspace directory via `--path <dir>`.",
        );
        return rlvr_infra_error(t0, false, false, false, None, findings, Vec::new(), None, false);
    }

    // Check 1: Anti-Leakage Git & Workspace Hygiene MUST run BEFORE any `git` call in config setup
    // so untrusted `.git/config` (e.g. `[include]` / `[filter]`) can never execute prior to audit!
    let (git_present, git_hygiene_ok, git_err_opt) =
        run_check1_hygiene(repo_path, opts.max_commits, opts.git_timeout_secs, &mut findings);
    if let Some(git_err) = git_err_opt {
        let (code, msg, rem) = match git_err {
            GitAuditErr::Timeout(m) => (
                "RLVR_GIT_AUDIT_TIMEOUT",
                format!("Bounded git hygiene audit timed out: {}", m),
                "Increase `--git-timeout-secs` or squash repository history before running `audit-rlvr`.",
            ),
            GitAuditErr::ExecError(m) => (
                "RLVR_GIT_AUDIT_ERROR",
                format!("Fail-closed git hygiene audit error: {}", m),
                "Ensure `git` is installed and `.git` is readable/valid before running `audit-rlvr`.",
            ),
        };
        push_rlvr_finding(
            &mut findings,
            "rlvr_hygiene",
            code,
            "error",
            ".git",
            None,
            None,
            msg,
            rem,
        );
        return rlvr_infra_error(
            t0,
            git_present,
            false,
            false,
            None,
            findings,
            Vec::new(),
            None,
            false,
        );
    }

    let prepared = match load_and_lock_rlvr_config(
        repo_path,
        opts,
        git_present,
        git_hygiene_ok,
        t0,
        &mut findings,
    ) {
        Ok(p) => p,
        Err(err_out) => return *err_out,
    };

    let discovered = if opts.test_files.is_empty() {
        discover_repo_test_files(repo_path)
    } else {
        (Vec::new(), false)
    };
    let mut paths = match resolve_rlvr_paths_and_trust(
        repo_path,
        opts,
        discovered,
        &prepared.trust_audit,
        t0,
        git_present,
        git_hygiene_ok,
        prepared.effective_trust,
        &mut findings,
    ) {
        Ok(p) => p,
        Err(err_out) => return *err_out,
    };

    // Check 2: Test Suite Structural Integrity (`StrictOrRlvr`)
    let test_integrity_ok =
        run_check2_test_integrity(repo_path, &paths.resolved_tests, &mut findings);

    if paths.resolved_tests.is_empty()
        && (opts.gold_patch.is_some() || !paths.resolved_targets.is_empty())
    {
        push_rlvr_finding(
            &mut findings,
            "rlvr_f2p",
            "RLVR_NO_TESTS_FOUND",
            "error",
            ".",
            None,
            None,
            "Zero evaluation tests found for `--gold-patch` / `--target-file` certification (fail-closed).",
            "Pass explicit grading test file(s) via `--test <path>`.",
        );
        return RlvrCertRunOutput {
            report: RlvrCertReport {
                schema_version: RLVR_CERT_SCHEMA_VERSION.to_string(),
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                certified: false,
                verdict: "rejected".to_string(),
                exit_code: 1,
                git_present,
                git_hygiene_ok,
                test_integrity_ok: false,
                stub_probe_passed: None,
                base_f2p_ok: opts.gold_patch.as_ref().map(|_| false),
                gold_patch_baseline_ok: None,
                min_mutation_kill: opts.min_mutation_kill,
                mutation_kill_rate: None,
                mutants_killed: 0,
                mutants_total: 0,
                mutants_survived: 0,
                findings,
                timing_ms: t0.elapsed().as_millis() as u64,
            },
            audited_files: paths.audited_files_set.into_iter().collect(),
            gold_patch_bytes: None,
            effective_trust_repo_config: prepared.effective_trust,
        };
    }

    // Check 4a/4b/4c: Gold-Patch F2P & Gold Baseline
    let gold = match run_check4_gold_patch(
        repo_path,
        opts,
        &paths.resolved_tests,
        &prepared.adapter_scripts,
        &prepared.cfg.runners,
        &prepared.trust_audit,
        paths.emitted_untrusted_protocol,
        t0,
        git_present,
        git_hygiene_ok,
        test_integrity_ok,
        prepared.effective_trust,
        &mut paths.audited_files_set,
        &mut findings,
    ) {
        Ok(g) => g,
        Err(err_out) => return *err_out,
    };

    let effective_targets: Vec<String> = if !paths.resolved_targets.is_empty() {
        paths.resolved_targets.clone()
    } else {
        gold.patch_hunks
            .keys()
            .filter(|f| !is_test_path(f))
            .cloned()
            .collect()
    };

    // Check 3: Entry-Trap & Trivial-Stub Probe
    let stub_probe_passed = match run_check3_stub_probe(
        repo_path,
        opts,
        &effective_targets,
        &paths.resolved_tests,
        &gold.patch_hunks,
        gold.patched_sandbox.as_ref(),
        gold.gold_patch_baseline_ok,
        &prepared.cfg.runners,
        t0,
        git_present,
        git_hygiene_ok,
        test_integrity_ok,
        gold.base_f2p_ok,
        &paths.audited_files_set,
        &gold.gold_patch_bytes,
        prepared.effective_trust,
        &mut findings,
    ) {
        Ok(v) => v,
        Err(err_out) => return *err_out,
    };

    // Check 4d: Gold-Patch Hunk Mutation Adequacy
    let mut_out = match run_check4d_mutation_adequacy(
        repo_path,
        opts,
        &prepared.cfg,
        &effective_targets,
        &paths.resolved_tests,
        &gold.patch_hunks,
        gold.patched_sandbox.as_ref(),
        gold.gold_patch_baseline_ok,
        t0,
        git_present,
        git_hygiene_ok,
        test_integrity_ok,
        gold.base_f2p_ok,
        &paths.audited_files_set,
        &gold.gold_patch_bytes,
        prepared.effective_trust,
        &mut findings,
    ) {
        Ok(m) => m,
        Err(err_out) => return *err_out,
    };

    let has_errors = findings.iter().any(|f| f.severity == "error");
    let certified = !has_errors && git_hygiene_ok && test_integrity_ok;
    let verdict = if certified { "certified" } else { "rejected" };
    let exit_code = if certified { 0 } else { 1 };

    RlvrCertRunOutput {
        report: RlvrCertReport {
            schema_version: RLVR_CERT_SCHEMA_VERSION.to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            certified,
            verdict: verdict.to_string(),
            exit_code,
            git_present,
            git_hygiene_ok,
            test_integrity_ok,
            stub_probe_passed,
            base_f2p_ok: gold.base_f2p_ok,
            gold_patch_baseline_ok: gold.gold_patch_baseline_ok,
            min_mutation_kill: opts.min_mutation_kill,
            mutation_kill_rate: mut_out.mutation_kill_rate,
            mutants_killed: mut_out.mutants_killed,
            mutants_total: mut_out.mutants_total,
            mutants_survived: mut_out.mutants_survived,
            findings,
            timing_ms: t0.elapsed().as_millis() as u64,
        },
        audited_files: paths.audited_files_set.into_iter().collect(),
        gold_patch_bytes: gold.gold_patch_bytes,
        effective_trust_repo_config: prepared.effective_trust,
    }
}
