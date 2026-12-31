//! Shared structured sandbox runner helpers, RAII ephemeral Cargo target cleanup, and test ranking
//! for `engines::rlvr_cert` (`<= 4/6` fan-out).

use crate::analyzers::mutation::{
    MutationSandbox, ProtocolStatus, RunnerExecResult, RunnerPhase, SPAWN_ERROR_EXIT_CODE,
    STDOUT_OVERFLOW_EXIT_CODE, collect_external_runner_script_paths, is_compile_error_output,
    resolve_rust_baseline_target_dir, resolve_rust_mut_target_dir,
    resolve_rust_mut_target_lock_path, run_test_runner_structured,
};
use crate::foundation::config::RunnersConfig;
use crate::foundation::diag;
use crate::foundation::fs_util::read_bounded_source_file;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn collect_adapter_scripts(repo_path: &Path, runners_cfg: &RunnersConfig) -> Vec<String> {
    collect_external_runner_script_paths(repo_path, runners_cfg)
}

pub(super) fn is_rlvr_exec_infra_error(res: &RunnerExecResult) -> bool {
    matches!(res.protocol_status, Some(ProtocolStatus::InfraError))
        || (res.protocol_status.is_none()
            && matches!(
                res.exit_code,
                124 | SPAWN_ERROR_EXIT_CODE | STDOUT_OVERFLOW_EXIT_CODE
            ))
}

pub(super) fn is_rlvr_exec_compile_error(lang: &str, res: &RunnerExecResult) -> bool {
    matches!(res.protocol_status, Some(ProtocolStatus::CompileError))
        || (res.protocol_status.is_none()
            && !res.passed
            && is_compile_error_output(lang, &res.output))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_tests_structured_in_sandbox(
    sandbox_root: &Path,
    config_root: &Path,
    test_files: &[String],
    target_file: Option<&str>,
    target_symbol: Option<&str>,
    runners_cfg: &RunnersConfig,
    phase: RunnerPhase,
    sandbox: &MutationSandbox,
) -> (bool, Vec<(String, RunnerExecResult)>) {
    let mut failures = Vec::new();
    for tf in test_files {
        let res = run_test_runner_structured(
            sandbox_root,
            config_root,
            tf,
            target_file,
            target_symbol,
            None,
            None,
            runners_cfg,
            None,
            phase,
            Some(sandbox),
        );
        if !res.passed {
            failures.push((tf.clone(), res));
        }
    }
    (failures.is_empty(), failures)
}

/// RAII cleanup for ephemeral Cargo `mut_target` caches keyed on temporary `MutationSandbox` paths.
pub(super) struct TempRustTargetCleanupGuard {
    dirs: Vec<PathBuf>,
    locks: Vec<PathBuf>,
}

impl TempRustTargetCleanupGuard {
    pub(super) fn for_ephemeral_repo(ephemeral_repo: &Path) -> Self {
        if std::env::var_os("REBUT_CARGO_MUT_TARGET_DIR").is_some() {
            return Self {
                dirs: Vec::new(),
                locks: Vec::new(),
            };
        }
        let mut_dir = resolve_rust_mut_target_dir(ephemeral_repo, None);
        let base_dir = resolve_rust_baseline_target_dir(ephemeral_repo);
        let mut_lock = resolve_rust_mut_target_lock_path(ephemeral_repo, &mut_dir);
        let base_lock = resolve_rust_mut_target_lock_path(ephemeral_repo, &base_dir);
        Self {
            dirs: vec![mut_dir, base_dir],
            locks: vec![mut_lock, base_lock],
        }
    }
}

impl Drop for TempRustTargetCleanupGuard {
    fn drop(&mut self) {
        if diag::keep_sandbox() {
            return;
        }
        for d in &self.dirs {
            if d.exists() {
                let _ = fs::remove_dir_all(d);
            }
        }
        for l in &self.locks {
            if l.exists() {
                let _ = fs::remove_file(l);
            }
        }
    }
}

/// Orders `resolved_tests` so the test file most likely covering `(tgt_rel, fn_name)` runs first.
pub(super) fn rank_tests_for_target(
    sandbox_root: &Path,
    tgt_rel: &str,
    fn_name: &str,
    resolved_tests: &[String],
) -> Vec<String> {
    let stem = Path::new(tgt_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let short_fn = fn_name.rsplit('.').next().unwrap_or(fn_name);
    let mut scored: Vec<(i32, usize, String)> = resolved_tests
        .iter()
        .enumerate()
        .map(|(idx, tf)| {
            let mut score = 0i32;
            let tf_low = tf.to_ascii_lowercase();
            if !stem.is_empty() && tf_low.contains(&stem) {
                score += 4;
            }
            if let Some(txt) = read_bounded_source_file(&sandbox_root.join(tf)) {
                if !short_fn.is_empty() && txt.contains(short_fn) {
                    score += 5;
                }
                if !stem.is_empty() && txt.contains(&stem) {
                    score += 2;
                }
            }
            (score, idx, tf.clone())
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, tf)| tf).collect()
}
