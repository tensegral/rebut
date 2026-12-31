//! Structured baseline execution with `W4-D3` Rust cold-compile exclusion and
//! fail-closed Protocol v1 `InfraError` handling (`<= 6/6` fan-out).

use crate::analyzers::mutation::eval_types::{
    is_rust_test_target, tail_non_empty_lines, verify_proof_error,
};
use crate::analyzers::mutation::runners::{
    MIN_CARGO_WARMUP_TIMEOUT_MS, ProtocolStatus, RunnerPhase, has_external_runner,
    resolve_rust_mut_target_dir, run_test_runner_structured, warmup_rust_baseline_no_run,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::audit::record_audit_event;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::VerifyProofResult;
use serde_json::json;
use std::path::Path;
use std::time::Instant;

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_structured_baseline(
    repo_path: &Path,
    target_id: &str,
    test_target: &str,
    source_file: Option<&str>,
    resolved_source: &str,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    use_sandbox_baseline: bool,
    active_sb_baseline: Option<&MutationSandbox>,
    sb_tier: Option<String>,
    read_only: bool,
    apply_t0_budget: bool,
) -> Result<(u64, Vec<String>), Box<VerifyProofResult>> {
    let baseline_run_root = active_sb_baseline
        .map(MutationSandbox::path)
        .unwrap_or(repo_path);
    let target_file_opt = if resolved_source.is_empty() {
        source_file
    } else {
        Some(resolved_source)
    };
    let ext_runner = has_external_runner(runners_cfg, target_file_opt, test_target);

    // W4-D3: Exclude one-time Rust cold dependency compilation from `T0_ms` when T0 budget is active.
    if apply_t0_budget && is_rust_test_target(test_target) && !ext_runner {
        let warmup_timeout_ms = runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
        let (w_ok, w_code, w_out) = warmup_rust_baseline_no_run(
            baseline_run_root,
            repo_path,
            test_target,
            runners_cfg,
            Some(warmup_timeout_ms),
        );
        if !w_ok {
            let tail_snippet = tail_non_empty_lines(&w_out, 3, 400);
            let err_msg = if w_code == 124 {
                format!(
                    "BASELINE_COMPILE_TIMEOUT: Cargo baseline warmup exceeded {}ms. Output: {}",
                    warmup_timeout_ms, tail_snippet
                )
            } else {
                format!(
                    "Cargo baseline compilation failed with exit code {}. Output: {}",
                    w_code, tail_snippet
                )
            };
            if !read_only {
                record_audit_event(
                    repo_path,
                    "BASELINE_BUG_CAUGHT",
                    target_file_opt,
                    Some(target_id),
                    &err_msg,
                    Some(json!({
                        "test_target": test_target,
                        "returncode": w_code,
                    })),
                );
            }
            let mut res = verify_proof_error(target_id, test_target, false, w_code, err_msg);
            res.sandbox_tier = sb_tier;
            return Err(Box::new(res));
        }
    }

    let baseline_timeout_ms = if !apply_t0_budget
        && use_sandbox_baseline
        && is_rust_test_target(test_target)
        && !ext_runner
        && !resolve_rust_mut_target_dir(repo_path, None)
            .join("debug")
            .exists()
    {
        runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS)
    } else {
        runners_cfg.max_timeout_ms
    };
    let clean_sym = target_id
        .trim()
        .strip_prefix("FUNC:")
        .or_else(|| target_id.trim().strip_prefix("CLASS:"))
        .or_else(|| target_id.trim().strip_prefix("FILE:"))
        .unwrap_or(target_id.trim());
    let norm_target_symbol = clean_sym.rsplit("::").next().unwrap_or(clean_sym);

    let t0 = Instant::now();
    let exec_res = run_test_runner_structured(
        baseline_run_root,
        repo_path,
        test_target,
        target_file_opt,
        Some(norm_target_symbol),
        None,
        pytest_args,
        runners_cfg,
        Some(baseline_timeout_ms),
        RunnerPhase::Baseline,
        active_sb_baseline,
    );
    // Always measure wall-clock elapsed time for T0 budget and timeout ceiling so an
    // adapter cannot spoof `duration_ms` to bypass mutation or shrink timeouts (`P1-3`).
    let baseline_ms = (t0.elapsed().as_millis() as u64).max(1);

    let is_protocol_infra = exec_res.protocol_status == Some(ProtocolStatus::InfraError);
    if is_protocol_infra || !exec_res.passed {
        let tail_snippet = tail_non_empty_lines(&exec_res.output, 3, 400);
        let mut err_msg = if is_protocol_infra {
            format!("PROTOCOL_BASELINE_INFRA_ERROR: {}", tail_snippet)
        } else if exec_res.exit_code == 124 {
            format!(
                "BASELINE_TIMEOUT: Test runner exceeded {}ms ([runners].max_timeout_ms). Output: {}",
                baseline_timeout_ms, tail_snippet
            )
        } else {
            format!(
                "Test runner failed with exit code {}. Output: {}",
                exec_res.exit_code, tail_snippet
            )
        };
        if use_sandbox_baseline && !is_protocol_infra {
            if exec_res
                .output
                .to_ascii_lowercase()
                .contains("not a git repository")
            {
                err_msg.push_str(
                    "\n[rebut hint: test requires .git; set [runners] sandbox_baseline = false in rebut.toml]",
                );
            }
            err_msg.push_str(
                "\n[rebut hint: Tier-1 sandbox scrubbed env vars for safety; if this test requires DATABASE_URL/REDIS_URL/proxy/custom env, add those keys to [runners].sandbox_env_allowlist in rebut.toml]",
            );
        }
        if !read_only {
            record_audit_event(
                repo_path,
                "BASELINE_BUG_CAUGHT",
                target_file_opt,
                Some(target_id),
                &err_msg,
                Some(json!({
                    "test_target": test_target,
                    "returncode": exec_res.exit_code,
                })),
            );
        }
        let mut res = verify_proof_error(
            target_id,
            test_target,
            false,
            exec_res.exit_code,
            err_msg,
        );
        res.sandbox_tier = sb_tier;
        return Err(Box::new(res));
    }

    let runner_notes = exec_res
        .output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("[rebut note:"))
        .map(ToString::to_string)
        .collect();
    Ok((baseline_ms, runner_notes))
}
