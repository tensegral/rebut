//! Open JSON Runner Protocol v1 (`stdin`/`stdout`, `ROADMAP.md` §2.4, `AC-F5`, `W4-D2`).
//!
//! Replaces all legacy Tier-2 built-in runners (`mvn`, `gradle`, `javac`, `dotnet`, `clang`, `zig`)
//! with a fail-closed, env-scrubbed, `4 MiB` stdout-capped JSON protocol over stdio.

use super::common::{build_resolved_command_in_dir, canonicalize_clean_or_raw, effective_env_allowlist};
use super::types::{LanguageRunner, ProtocolStatus, RunnerExecResult, RunnerRequest};
use crate::analyzers::mutation::process::{
    MAX_PIPE_CAPTURE_BYTES, SPAWN_ERROR_EXIT_CODE, STDOUT_OVERFLOW_EXIT_CODE,
    apply_sandbox_env_allowlist, run_cmd_with_stdin_and_bounded_stdout,
};
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::ProtocolRunnerConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;

const PROTOCOL_VERSION_V1: &str = "1";
const MAX_FAILURE_EXCERPT_CHARS: usize = 2048;

#[derive(Debug, Serialize)]
struct ProtocolRequest<'a> {
    protocol_version: &'static str,
    phase: &'static str,
    workspace_dir: String,
    target_file: &'a str,
    test_file: &'a str,
    target_symbol: Option<&'a str>,
    mutant_id: Option<usize>,
    timeout_ms: u64,
}

/// Strictly required fields (`protocol_version`, `status`, `tests_executed`, `duration_ms`);
/// only `failure_excerpt` is optional.
#[derive(Debug, Deserialize)]
struct ProtocolResponse {
    protocol_version: String,
    status: String,
    tests_executed: usize,
    duration_ms: u64,
    #[serde(default)]
    failure_excerpt: Option<String>,
}

fn normalize_ext_with_dot(ext: &str) -> String {
    let t = ext.trim().to_ascii_lowercase();
    if t.starts_with('.') {
        t
    } else if t.is_empty() {
        String::new()
    } else {
        format!(".{}", t)
    }
}

fn ext_for_path(path_or_target: &str) -> String {
    let file_part = path_or_target
        .trim()
        .split("::")
        .next()
        .unwrap_or(path_or_target);
    Path::new(file_part)
        .extension()
        .and_then(|s| s.to_str())
        .map(normalize_ext_with_dot)
        .unwrap_or_default()
}

/// Looks up a trusted `[runners.protocol.<name>]` matching `ext` (with or without leading dot).
pub(crate) fn find_protocol_runner_for_ext<'a>(
    runners_cfg: &'a RunnersConfig,
    ext: &str,
) -> Option<(&'a str, &'a ProtocolRunnerConfig)> {
    if !runners_cfg.trust_repo_config || runners_cfg.protocol.is_empty() {
        return None;
    }
    let norm = normalize_ext_with_dot(ext);
    if norm.is_empty() {
        return None;
    }
    for (name, pcfg) in &runners_cfg.protocol {
        if pcfg.extensions.iter().any(|e| e.eq_ignore_ascii_case(&norm)) {
            return Some((name.as_str(), pcfg));
        }
    }
    None
}

pub(crate) fn has_protocol_runner_for_ext(runners_cfg: &RunnersConfig, ext: &str) -> bool {
    find_protocol_runner_for_ext(runners_cfg, ext).is_some()
}

pub(crate) fn has_protocol_runner_for_path(
    runners_cfg: &RunnersConfig,
    path_or_target: &str,
) -> bool {
    let ext = ext_for_path(path_or_target);
    !ext.is_empty() && has_protocol_runner_for_ext(runners_cfg, &ext)
}

/// Returns `true` for test files across Core-4 and non-Core-4 Open JSON Runner Protocol repos
/// (e.g., `PricingTest.java`, `TestPricing.java`, `calc_test.cpp`, `OrderSpec.cs`).
pub fn is_protocol_test_file_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("spec/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
    {
        return true;
    }
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = Path::new(fname)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let stem_low = stem.to_ascii_lowercase();
    if stem_low.starts_with("test_")
        || stem_low.ends_with("_test")
        || stem_low.ends_with("_tests")
        || stem_low.ends_with("_spec")
        || stem_low.ends_with(".test")
        || stem_low.ends_with(".spec")
    {
        return true;
    }
    if (stem.ends_with("Test") && stem.len() > 4)
        || (stem.ends_with("Tests") && stem.len() > 5)
        || (stem.ends_with("Spec") && stem.len() > 4)
    {
        return true;
    }
    stem.starts_with("Test")
        && stem.len() > 4
        && stem.as_bytes()[4].is_ascii_uppercase()
}

/// Extracts every repo-relative script/executable path referenced by `[runners.protocol.*]`
/// (for supply-chain lock against PR-modified adapter scripts).
pub fn collect_protocol_script_paths(
    repo_path: &Path,
    runners_cfg: &RunnersConfig,
) -> Vec<String> {
    let mut paths = Vec::new();
    for pcfg in runners_cfg.protocol.values() {
        super::common::collect_script_paths_from_tokens(repo_path, &pcfg.command, &mut paths);
    }
    paths
}

fn clamp_excerpt(raw_text: &str) -> String {
    let trimmed = raw_text.trim();
    if trimmed.chars().count() <= MAX_FAILURE_EXCERPT_CHARS {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(MAX_FAILURE_EXCERPT_CHARS).collect();
        s.push_str("...");
        s
    }
}

fn infra_error_result(exit_code: i32, msg: String, duration_ms: Option<u64>) -> RunnerExecResult {
    RunnerExecResult {
        passed: false,
        exit_code,
        output: msg,
        protocol_status: Some(ProtocolStatus::InfraError),
        tests_executed: Some(0),
        duration_ms,
    }
}

pub(crate) struct JsonProtocolRunner;

impl JsonProtocolRunner {
    pub(crate) fn find_for_request<'a>(
        req: &'a RunnerRequest<'a>,
    ) -> Option<(&'a str, &'a ProtocolRunnerConfig)> {
        if let Some(tgt) = req.target_file {
            let tgt_ext = ext_for_path(tgt);
            if let Some(hit) = find_protocol_runner_for_ext(req.runners_cfg, &tgt_ext) {
                return Some(hit);
            }
        }
        let test_ext = ext_for_path(req.safe_file_rel);
        find_protocol_runner_for_ext(req.runners_cfg, &test_ext)
    }
}

impl LanguageRunner for JsonProtocolRunner {
    fn name(&self) -> &'static str {
        "json_protocol_v1"
    }

    fn supports_ext(&self, _ext: &str) -> bool {
        true
    }

    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult {
        let Some((runner_name, pcfg)) = Self::find_for_request(req) else {
            return infra_error_result(
                1,
                format!(
                    "PROTOCOL_INFRA_ERROR: No trusted [runners.protocol.*] entry matches '{}'",
                    req.safe_file_rel
                ),
                None,
            );
        };
        let Some((prog, args)) = pcfg.command.split_first() else {
            return infra_error_result(
                1,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] command is empty",
                    runner_name
                ),
                None,
            );
        };

        let pcfg_timeout_ms = pcfg.timeout_secs.saturating_mul(1000).max(1_000);
        let eff_timeout_ms = req
            .timeout_override_ms
            .map(|t| t.min(pcfg_timeout_ms).max(1))
            .unwrap_or(pcfg_timeout_ms);

        let clean_ws = canonicalize_clean_or_raw(req.run_root)
            .to_string_lossy()
            .to_string();
        let target_file = req.target_file.unwrap_or(req.safe_file_rel);
        let payload = ProtocolRequest {
            protocol_version: PROTOCOL_VERSION_V1,
            phase: req.phase.protocol_phase_name(),
            workspace_dir: clean_ws,
            target_file,
            test_file: req.safe_file_rel,
            target_symbol: req.target_symbol,
            mutant_id: req.mutant_id,
            timeout_ms: eff_timeout_ms,
        };
        let Ok(stdin_json) = serde_json::to_vec(&payload) else {
            return infra_error_result(
                1,
                "PROTOCOL_INFRA_ERROR: Failed to serialize protocol request JSON".to_string(),
                None,
            );
        };

        let mut cmd = build_resolved_command_in_dir(prog, args, req.run_root);
        // Unconditional env scrubbing regardless of `runners_cfg.sandbox` (fail-closed security).
        apply_sandbox_env_allowlist(&mut cmd, effective_env_allowlist(req.runners_cfg));
        cmd.current_dir(req.run_root);

        let outcome = run_cmd_with_stdin_and_bounded_stdout(
            &mut cmd,
            Some(&stdin_json),
            eff_timeout_ms,
            MAX_PIPE_CAPTURE_BYTES,
        );

        if outcome.stdout_overflow {
            return infra_error_result(
                STDOUT_OVERFLOW_EXIT_CODE,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] exceeded 4 MiB stdout limit",
                    runner_name
                ),
                None,
            );
        }
        if outcome.exit_code == SPAWN_ERROR_EXIT_CODE {
            return infra_error_result(
                SPAWN_ERROR_EXIT_CODE,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] failed to spawn: {}",
                    runner_name,
                    clamp_excerpt(&outcome.stderr)
                ),
                None,
            );
        }
        if outcome.exit_code == 124 {
            return infra_error_result(
                124,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] timed out after {}ms",
                    runner_name, eff_timeout_ms
                ),
                None,
            );
        }
        let crashed_ntstatus = cfg!(windows) && outcome.exit_code < 0;
        if outcome.terminated_by_signal || crashed_ntstatus {
            return infra_error_result(
                outcome.exit_code,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] terminated abnormally (signal/NTSTATUS {}): {}",
                    runner_name,
                    outcome.exit_code,
                    clamp_excerpt(&outcome.stderr)
                ),
                None,
            );
        }

        let trimmed_out = outcome.stdout.trim();
        let resp: ProtocolResponse = match serde_json::from_str(trimmed_out) {
            Ok(r) => r,
            Err(e) => {
                return infra_error_result(
                    outcome.exit_code.max(1),
                    format!(
                        "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] emitted invalid JSON ({}): stderr={}",
                        runner_name,
                        e,
                        clamp_excerpt(&outcome.stderr)
                    ),
                    None,
                );
            }
        };

        if resp.protocol_version != PROTOCOL_VERSION_V1 {
            return infra_error_result(
                1,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] unsupported protocol_version {:?} (expected \"1\")",
                    runner_name, resp.protocol_version
                ),
                Some(resp.duration_ms),
            );
        }

        let excerpt = resp
            .failure_excerpt
            .as_deref()
            .map(clamp_excerpt)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| clamp_excerpt(&outcome.stderr));

        match resp.status.as_str() {
            "compile_error" => RunnerExecResult {
                passed: false,
                exit_code: 1,
                output: if excerpt.is_empty() {
                    "Protocol adapter reported compile_error".to_string()
                } else {
                    excerpt
                },
                protocol_status: Some(ProtocolStatus::CompileError),
                tests_executed: Some(resp.tests_executed),
                duration_ms: Some(resp.duration_ms),
            },
            "timeout" => infra_error_result(
                124,
                if excerpt.is_empty() {
                    format!(
                        "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] reported status=\"timeout\"",
                        runner_name
                    )
                } else {
                    format!("PROTOCOL_INFRA_ERROR (timeout): {}", excerpt)
                },
                Some(resp.duration_ms),
            ),
            "infra_error" => infra_error_result(
                1,
                if excerpt.is_empty() {
                    format!(
                        "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] reported status=\"infra_error\"",
                        runner_name
                    )
                } else {
                    format!("PROTOCOL_INFRA_ERROR: {}", excerpt)
                },
                Some(resp.duration_ms),
            ),
            "passed" => {
                if !outcome.ok {
                    return infra_error_result(
                        outcome.exit_code,
                        format!(
                            "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] returned status=\"passed\" with non-zero exit code {}",
                            runner_name, outcome.exit_code
                        ),
                        Some(resp.duration_ms),
                    );
                }
                if resp.tests_executed == 0 {
                    return infra_error_result(
                        1,
                        format!(
                            "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] reported status=\"passed\" with tests_executed == 0 (fail-closed)",
                            runner_name
                        ),
                        Some(resp.duration_ms),
                    );
                }
                RunnerExecResult {
                    passed: true,
                    exit_code: 0,
                    output: excerpt,
                    protocol_status: Some(ProtocolStatus::Passed),
                    tests_executed: Some(resp.tests_executed),
                    duration_ms: Some(resp.duration_ms),
                }
            }
            "failed" => {
                if resp.tests_executed == 0 {
                    return infra_error_result(
                        1,
                        format!(
                            "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] reported status=\"failed\" with tests_executed == 0 (never counted as killed)",
                            runner_name
                        ),
                        Some(resp.duration_ms),
                    );
                }
                RunnerExecResult {
                    passed: false,
                    exit_code: 1,
                    output: if excerpt.is_empty() {
                        "Protocol adapter reported test failure".to_string()
                    } else {
                        excerpt
                    },
                    protocol_status: Some(ProtocolStatus::Failed),
                    tests_executed: Some(resp.tests_executed),
                    duration_ms: Some(resp.duration_ms),
                }
            }
            other => infra_error_result(
                1,
                format!(
                    "PROTOCOL_INFRA_ERROR: [runners.protocol.{}] reported unknown status {:?}",
                    runner_name, other
                ),
                Some(resp.duration_ms),
            ),
        }
    }
}
