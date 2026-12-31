//! Base-ref differential countercheck inside `MutationSandbox` (`<= 6/6` fan-out).

use crate::analyzers::git_diff::{FileDiffEntry, git_batch_show_files, git_show_file_at_ref};
use crate::analyzers::mutation::runners::{
    RUNNER_SPAWN_ERROR_EXIT_CODE, RunnerPhase, run_test_runner_with_phase,
};
use crate::analyzers::mutation::sandbox::{MutationSandbox, write_file_replacing};
use crate::foundation::config::RunnersConfig;
use crate::foundation::fs_util::sanitize_repo_relative_path;
use crate::foundation::types::ImpactTestRun;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const BASE_COUNTERCHECK_PER_TEST_MS: u64 = 25_000;
const BASE_COUNTERCHECK_TOTAL_MS: u64 = 60_000;
const BASE_COUNTERCHECK_MAX_DIFF_FILES: usize = 200;

struct SandboxOverlayGuard {
    backups: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl Drop for SandboxOverlayGuard {
    fn drop(&mut self) {
        for (abs_path, prev) in self.backups.drain(..).rev() {
            match prev {
                Some(bytes) => {
                    if let Some(parent) = abs_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Ok(s) = std::str::from_utf8(&bytes) {
                        let _ = write_file_replacing(&abs_path, s);
                    } else {
                        let _ = fs::write(&abs_path, &bytes);
                    }
                }
                None => {
                    let _ = fs::remove_file(&abs_path);
                }
            }
        }
    }
}

fn norm_rel_local(p: &str) -> String {
    let s = p.replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

fn is_inconclusive_base_exit(test_rel: &str, exit_code: i32, output: &str) -> bool {
    if exit_code == 124
        || exit_code == RUNNER_SPAWN_ERROR_EXIT_CODE
        || exit_code == -126
        || output.contains("PROTOCOL_INFRA_ERROR:")
    {
        return true;
    }
    let low = output.to_ascii_lowercase();
    let ext = Path::new(test_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "py" && (matches!(exit_code, 3..=5) || low.contains("no module named pytest")) {
        return true;
    }
    if ext == "rs" && low.contains("no test target named") {
        return true;
    }
    false
}

/// Differentially counter-checks failing caller impact tests against `base_ref` inside the
/// isolated `MutationSandbox`:
/// - `base PASS && head FAIL` -> proven `CROSS_MODULE_REGRESSION` (`preexisting_failure = false`)
/// - `base FAIL && head FAIL` -> pre-existing / missing CI env failure (`preexisting_failure = true`)
/// - `base TIMEOUT`           -> `inconclusive = true`
pub(super) fn countercheck_failures_against_base(
    repo_path: &Path,
    sandbox: &MutationSandbox,
    runners_cfg: &RunnersConfig,
    base_ref: &str,
    diff_files: &[FileDiffEntry],
    results: &mut [ImpactTestRun],
) {
    if base_ref.trim().is_empty()
        || diff_files.is_empty()
        || diff_files.len() > BASE_COUNTERCHECK_MAX_DIFF_FILES
    {
        return;
    }

    let added_files: HashSet<String> = diff_files
        .iter()
        .filter(|e| e.status == "A")
        .map(|e| norm_rel_local(&e.path))
        .collect();

    let failing_indices: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            !r.passed && !r.inconclusive && !added_files.contains(&norm_rel_local(&r.test_file))
        })
        .map(|(idx, _)| idx)
        .collect();
    if failing_indices.is_empty() {
        return;
    }

    let mut batch_specs: Vec<(String, String)> = Vec::new();
    for entry in diff_files {
        if entry.is_binary || entry.status == "A" {
            continue;
        }
        let base_rel = entry.old_path.as_deref().unwrap_or(&entry.path);
        batch_specs.push((base_ref.to_string(), base_rel.to_string()));
    }
    let base_blobs = git_batch_show_files(repo_path, &batch_specs);

    let sb_root = sandbox.path();
    let mut guard = SandboxOverlayGuard {
        backups: Vec::new(),
    };
    let mut touched: HashSet<PathBuf> = HashSet::new();

    for entry in diff_files {
        if entry.is_binary {
            continue;
        }
        if let Some(safe_new) = sanitize_repo_relative_path(sb_root, &entry.path) {
            let abs_new = sb_root.join(&safe_new);
            if touched.insert(abs_new.clone()) {
                guard.backups.push((abs_new.clone(), fs::read(&abs_new).ok()));
            }
            if entry.status == "A" || entry.status == "R" {
                let _ = fs::remove_file(&abs_new);
            } else if entry.status != "D" {
                let base_rel = entry.old_path.as_deref().unwrap_or(&entry.path);
                let blob = base_blobs
                    .get(&(base_ref.to_string(), base_rel.to_string()))
                    .cloned()
                    .or_else(|| git_show_file_at_ref(repo_path, base_ref, base_rel));
                if let Some(txt) = blob {
                    if let Some(parent) = abs_new.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = write_file_replacing(&abs_new, &txt);
                }
            }
        }
        if (entry.status == "D" || entry.status == "R")
            && let Some(base_rel) = entry.old_path.as_deref().or(Some(entry.path.as_str()))
            && let Some(safe_old) = sanitize_repo_relative_path(sb_root, base_rel)
        {
            let abs_old = sb_root.join(&safe_old);
            if touched.insert(abs_old.clone()) {
                guard.backups.push((abs_old.clone(), fs::read(&abs_old).ok()));
            }
            let blob = base_blobs
                .get(&(base_ref.to_string(), base_rel.to_string()))
                .cloned()
                .or_else(|| git_show_file_at_ref(repo_path, base_ref, base_rel));
            if let Some(txt) = blob {
                if let Some(parent) = abs_old.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_file_replacing(&abs_old, &txt);
            }
        }
    }

    let cc_started = Instant::now();
    for idx in failing_indices {
        let elapsed_cc = cc_started.elapsed().as_millis() as u64;
        if elapsed_cc >= BASE_COUNTERCHECK_TOTAL_MS {
            results[idx].inconclusive = true;
            continue;
        }
        let per_to = BASE_COUNTERCHECK_TOTAL_MS
            .saturating_sub(elapsed_cc)
            .min(BASE_COUNTERCHECK_PER_TEST_MS);
        let test_rel = results[idx].test_file.clone();
        let (base_ok, base_code, base_out) = run_test_runner_with_phase(
            sb_root,
            repo_path,
            &test_rel,
            None,
            runners_cfg,
            Some(per_to),
            RunnerPhase::Baseline,
            Some(sandbox),
        );
        if base_ok {
            results[idx].preexisting_failure = false;
        } else if is_inconclusive_base_exit(&test_rel, base_code, &base_out) {
            results[idx].inconclusive = true;
        } else {
            results[idx].preexisting_failure = true;
        }
    }

    drop(guard);
}
