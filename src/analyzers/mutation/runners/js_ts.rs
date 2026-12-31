//! JavaScript & TypeScript (`vitest` / `jest` / `node --test`) Core-4 `LanguageRunner`.

use super::common::{
    build_resolved_command, path_is_within_root, prep_runner_cmd, same_canonical_dir,
    strip_windows_verbatim_prefix,
};
use super::types::{BatchedImpactOutcome, LanguageRunner, RunnerExecResult, RunnerRequest};
use crate::analyzers::mutation::process::run_cmd_with_timeout;
use crate::foundation::config::RunnersConfig;
use crate::foundation::fs_util::sanitize_repo_relative_path;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) struct NodeRunnerPlan {
    pub(crate) bin: PathBuf,
    pub(crate) runner_name: &'static str,
    pub(crate) cwd: PathBuf,
    pub(crate) args: Vec<String>,
}

fn resolve_local_node_bin_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let bin_dir = dir.join("node_modules").join(".bin");
    #[cfg(windows)]
    let candidates = [
        bin_dir.join(format!("{}.cmd", name)),
        bin_dir.join(format!("{}.exe", name)),
        bin_dir.join(name),
    ];
    #[cfg(not(windows))]
    let candidates = [bin_dir.join(name)];
    candidates.into_iter().find(|p| p.is_file())
}

/// Walks upward from `safe_file_rel`'s directory up to `run_root` (inclusive) to find the
/// nearest `node_modules/.bin/<runner>` matching any runner in `names` (priority order within
/// each directory). Returns `(runner_name, bin_path, owner_dir)`.
pub(crate) fn resolve_node_bin_upward(
    run_root: &Path,
    safe_file_rel: &str,
    names: &[&'static str],
) -> Option<(&'static str, PathBuf, PathBuf)> {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let file_abs = clean_root.join(safe_file_rel);
    let mut cur = file_abs.parent();
    while let Some(dir) = cur {
        for &name in names {
            if let Some(bin) = resolve_local_node_bin_in_dir(dir, name) {
                return Some((name, bin, dir.to_path_buf()));
            }
        }
        if same_canonical_dir(dir, &clean_root) || !path_is_within_root(dir, &clean_root) {
            break;
        }
        cur = dir.parent();
    }
    for &name in names {
        if let Some(bin) = resolve_local_node_bin_in_dir(&clean_root, name) {
            return Some((name, bin, clean_root));
        }
    }
    None
}

fn is_safe_node_selector(selector: &str) -> bool {
    let trimmed = selector.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && !trimmed.chars().any(|c| {
            matches!(
                c,
                '\0' | '\r' | '\n' | '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '`' | '$' | ';'
            )
        })
}

pub(crate) fn build_js_ts_runner_plan(
    run_root: &Path,
    safe_file_rel: &str,
    selector_part: &str,
    is_ts: bool,
) -> Option<NodeRunnerPlan> {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let file_abs = clean_root.join(safe_file_rel);
    let selector = is_safe_node_selector(selector_part).then(|| selector_part.trim().to_string());

    if let Some((runner_name, bin, owner_dir)) =
        resolve_node_bin_upward(&clean_root, safe_file_rel, &["vitest", "jest", "mocha"])
    {
        let rel_file = file_abs
            .strip_prefix(&owner_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| safe_file_rel.replace('\\', "/"));

        let args = match runner_name {
            "vitest" => {
                let mut a = vec!["run".to_string(), rel_file];
                if let Some(sel) = selector {
                    a.push("-t".to_string());
                    a.push(sel);
                }
                a
            }
            "jest" => {
                let mut a = Vec::new();
                if let Some(sel) = selector {
                    a.push("-t".to_string());
                    a.push(sel);
                }
                a.push("--".to_string());
                a.push(rel_file);
                a
            }
            "mocha" => {
                let mut a = vec![rel_file];
                if let Some(sel) = selector {
                    a.push("--grep".to_string());
                    a.push(sel);
                }
                a
            }
            _ => vec![rel_file],
        };
        return Some(NodeRunnerPlan {
            bin,
            runner_name,
            cwd: owner_dir,
            args,
        });
    }

    if is_ts
        && let Some((runner_name, bin, owner_dir)) =
            resolve_node_bin_upward(&clean_root, safe_file_rel, &["tsx", "ts-node"])
    {
        let rel_file = file_abs
            .strip_prefix(&owner_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| safe_file_rel.replace('\\', "/"));
        return Some(NodeRunnerPlan {
            bin,
            runner_name,
            cwd: owner_dir,
            args: vec![rel_file],
        });
    }

    None
}

// ---------------------------------------------------------------------------
// Generic / Tier-2 Tooling Helpers
// ---------------------------------------------------------------------------


pub(crate) fn is_vitest_runner_for_test_target(run_root: &Path, test_target: &str) -> bool {
    let trimmed = test_target.trim();
    let mut parts = trimmed.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed);
    let selector_part = parts.next().unwrap_or("");
    let Some(safe_file_rel) = sanitize_repo_relative_path(run_root, file_part) else {
        return false;
    };
    let ext = Path::new(&safe_file_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(
        ext.as_str(),
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "mts" | "cts"
    ) {
        return false;
    }
    let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx" | "mts" | "cts");
    build_js_ts_runner_plan(run_root, &safe_file_rel, selector_part, is_ts)
        .is_some_and(|p| p.runner_name == "vitest")
}

pub(crate) struct JsTsRunner;

impl LanguageRunner for JsTsRunner {
    fn name(&self) -> &'static str {
        "js_ts"
    }

    fn supports_ext(&self, ext: &str) -> bool {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "mts" | "cts"
        )
    }

    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult {
        let ext = Path::new(req.safe_file_rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let to_ms = req.timeout_for(req.runners_cfg.min_timeout_ms);
        let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx" | "mts" | "cts");
        let res = if let Some(mut plan) =
            build_js_ts_runner_plan(req.run_root, req.safe_file_rel, req.selector_part, is_ts)
        {
            if req.phase.is_parallel_worker() && plan.runner_name == "jest" {
                plan.args.splice(
                    0..0,
                    ["--runInBand".to_string(), "--no-cache".to_string()],
                );
            }
            let mut c = build_resolved_command(&plan.bin.to_string_lossy(), &plan.args);
            prep_runner_cmd(&mut c, req.runners_cfg);
            c.current_dir(&plan.cwd);
            run_cmd_with_timeout(&mut c, to_ms)
        } else {
            let test_txt =
                fs::read_to_string(req.run_root.join(req.safe_file_rel)).unwrap_or_default();
            let uses_node_test = test_txt.contains("node:test");
            let mut c = Command::new("node");
            prep_runner_cmd(&mut c, req.runners_cfg);
            if uses_node_test {
                c.arg("--test");
                if is_safe_node_selector(req.selector_part) {
                    c.arg(format!("--test-name-pattern={}", req.selector_part.trim()));
                }
            }
            c.arg(req.safe_file_rel).current_dir(req.run_root);
            run_cmd_with_timeout(&mut c, to_ms)
        };
        RunnerExecResult::from_native(res)
    }
}

pub(crate) fn run_js_ts_impact_batch(
    run_root: &Path,
    safe_files: &[String],
    runners_cfg: &RunnersConfig,
    eff_timeout: u64,
) -> Option<BatchedImpactOutcome> {
    let plans: Vec<Option<NodeRunnerPlan>> = safe_files
        .iter()
        .map(|tf| {
            let ext = Path::new(tf)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx" | "mts" | "cts");
            build_js_ts_runner_plan(run_root, tf, "", is_ts)
        })
        .collect();

    if let Some(Some(p0)) = plans.first()
        && matches!(p0.runner_name, "vitest" | "jest")
        && plans.iter().all(|p| {
            p.as_ref().is_some_and(|pl| {
                pl.runner_name == p0.runner_name && pl.cwd == p0.cwd && pl.bin == p0.bin
            })
        })
    {
        let mut args = if p0.runner_name == "vitest" {
            vec!["run".to_string()]
        } else {
            vec!["--runInBand".to_string(), "--runTestsByPath".to_string()]
        };
        for p in plans.iter().flatten() {
            if let Some(last) = p.args.last() {
                args.push(last.clone());
            }
        }
        let mut cmd = build_resolved_command(&p0.bin.to_string_lossy(), &args);
        prep_runner_cmd(&mut cmd, runners_cfg);
        cmd.current_dir(&p0.cwd);
        let (passed, exit_code, output) = run_cmd_with_timeout(&mut cmd, eff_timeout);
        return Some(BatchedImpactOutcome::Batched {
            passed,
            exit_code,
            output,
        });
    }

    let all_node_test = plans.iter().all(Option::is_none)
        && safe_files.iter().all(|tf| {
            fs::read_to_string(run_root.join(tf))
                .map(|t| t.contains("node:test"))
                .unwrap_or(false)
        });
    if all_node_test {
        let mut cmd = Command::new("node");
        prep_runner_cmd(&mut cmd, runners_cfg);
        cmd.arg("--test").args(safe_files).current_dir(run_root);
        let (passed, exit_code, output) = run_cmd_with_timeout(&mut cmd, eff_timeout);
        return Some(BatchedImpactOutcome::Batched {
            passed,
            exit_code,
            output,
        });
    }
    None
}
