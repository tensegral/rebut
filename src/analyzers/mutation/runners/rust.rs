//! Rust (`cargo test` / compile-once schemata / `W4-D3` cold-compile warmup) Core-4 `LanguageRunner`.

use super::common::{
    build_resolved_command, canonicalize_clean_or_raw, effective_env_allowlist, prep_runner_cmd,
    same_canonical_dir,
};
use super::rust_manifest::{
    CompiledRustTestBin, RustCargoTestPlan, RustSchemataCompileFailure, acquire_cargo_mut_lock,
    artifact_matches_cargo_plan, build_cargo_encoded_rustflags, build_rust_cargo_test_plan,
    clean_windows_path, ensure_sandbox_cargo_paths_rewritten, resolve_rust_baseline_target_dir,
    resolve_rust_mut_target_dir, rust_output_ran_zero_tests, sanitize_rust_rel_path,
};
use super::types::{
    BatchedImpactOutcome, LanguageRunner, MIN_CARGO_WARMUP_TIMEOUT_MS,
    RUNNER_SPAWN_ERROR_EXIT_CODE, RunnerExecResult, RunnerPhase, RunnerRequest,
};
use crate::analyzers::mutation::process::{is_safe_sandbox_env_key, run_cmd_with_timeout};
use crate::foundation::config::RunnersConfig;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

static RUST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static REFRESHED_MTIME_SANDBOXES: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

pub(crate) fn refresh_sandbox_rs_mtimes(run_root: &Path, orig_repo: &Path) {
    if same_canonical_dir(run_root, orig_repo) {
        return;
    }
    let now = std::time::SystemTime::now();
    let skip_dirs = [
        ".git",
        "target",
        ".rebut",
        "mut_target",
        "node_modules",
        ".venv",
        "venv",
        "vendor",
    ];
    let walker = WalkDir::new(run_root)
        .max_depth(16)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let lower = e.file_name().to_string_lossy().to_ascii_lowercase();
                return !skip_dirs.iter().any(|s| lower == *s);
            }
            true
        });
    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            && let Ok(f) = fs::OpenOptions::new().write(true).open(entry.path())
        {
            let _ = f.set_modified(now);
        }
    }
}

/// Refreshes sandbox `.rs` file mtimes at most once per sandbox directory so Cargo cannot
/// reuse a stale mutated `.rlib` left in `mut_target/debug` from a prior run without forcing
/// redundant workspace recompilation when `Baseline` already refreshed this sandbox.
pub(crate) fn ensure_sandbox_rs_mtimes_refreshed_once(run_root: &Path, orig_repo: &Path) {
    if same_canonical_dir(run_root, orig_repo) {
        return;
    }
    let key = canonicalize_clean_or_raw(run_root);
    let cache = REFRESHED_MTIME_SANDBOXES.get_or_init(|| Mutex::new(HashSet::new()));
    let should_refresh = {
        let mut guard = match cache.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() > 512 {
            guard.clear();
        }
        guard.insert(key)
    };
    if should_refresh {
        refresh_sandbox_rs_mtimes(run_root, orig_repo);
    }
}

/// Runs a single warmup `cargo test --no-run` pass into the external OS-cache `mut_target` (with
/// compile timeout `>= 300s`, under per-repo `<sha12>.lock` acquired before starting the timer,
/// fail-closed env allowlist protecting `build.rs`, and preserved `CARGO_ENCODED_RUSTFLAGS` +
/// `--cap-lints=allow`) so subsequent Entry-Trap / mutant runs reuse compiled dependencies
/// without touching a single byte of the user's live working tree or `target/`.
pub(crate) fn warmup_rust_mut_target(
    run_root: &Path,
    orig_repo: &Path,
    test_target: &str,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
) -> (bool, i32, String) {
    let trimmed_target = test_target.trim();
    let mut parts = trimmed_target.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed_target);
    let selector_part = parts.next().unwrap_or("");
    let Some(safe_file_rel) = sanitize_rust_rel_path(run_root, file_part) else {
        return (
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        );
    };

    if let Err(err) = ensure_sandbox_cargo_paths_rewritten(run_root, orig_repo) {
        return (false, 1, err);
    }

    let plan = build_rust_cargo_test_plan(run_root, &safe_file_rel, selector_part);
    let warmup_args = plan.build_warmup_args();
    let mut_target = resolve_rust_mut_target_dir(orig_repo, None);
    let encoded_rustflags = build_cargo_encoded_rustflags(&plan.manifest_dir, run_root);
    let _cargo_lock = match acquire_cargo_mut_lock(orig_repo, &mut_target, runners_cfg) {
        Ok(guard) => guard,
        Err(err) => return (false, 1, err),
    };

    if mut_target.join("debug").exists() {
        ensure_sandbox_rs_mtimes_refreshed_once(run_root, orig_repo);
    }

    let mut cmd = build_resolved_command("cargo", &warmup_args);
    prep_runner_cmd(&mut cmd, runners_cfg);
    if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        cmd.env("CARGO_BUILD_JOBS", "4");
    }
    cmd.current_dir(&plan.cwd)
        .env("CARGO_TARGET_DIR", &mut_target)
        .env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
        .env_remove("RUSTFLAGS");

    let warmup_timeout_ms = timeout_override_ms
        .unwrap_or_else(|| runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS));
    run_cmd_with_timeout(&mut cmd, warmup_timeout_ms)
}

pub(crate) fn compile_rust_schemata_and_find_test_bin(
    sandbox_root: &Path,
    orig_repo: &Path,
    test_target: &str,
    runners_cfg: &RunnersConfig,
) -> Result<CompiledRustTestBin, RustSchemataCompileFailure> {
    let trimmed_target = test_target.trim();
    let mut parts = trimmed_target.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed_target);
    let selector_part = parts.next().unwrap_or("");
    let Some(safe_file_rel) = sanitize_rust_rel_path(sandbox_root, file_part) else {
        return Err(RustSchemataCompileFailure::InfraError(format!(
            "Security boundary violation: rejected unsafe test_target '{}'",
            test_target
        )));
    };

    if let Err(err) = ensure_sandbox_cargo_paths_rewritten(sandbox_root, orig_repo) {
        return Err(RustSchemataCompileFailure::InfraError(err));
    }

    let plan = build_rust_cargo_test_plan(sandbox_root, &safe_file_rel, selector_part);
    let mut args = plan.build_warmup_args();
    args.push("--message-format=json".to_string());

    let mut_target = resolve_rust_mut_target_dir(orig_repo, None);
    let encoded_rustflags = build_cargo_encoded_rustflags(&plan.manifest_dir, sandbox_root);
    let compile_timeout_ms = runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
    let _cargo_lock = acquire_cargo_mut_lock(orig_repo, &mut_target, runners_cfg)
        .map_err(RustSchemataCompileFailure::InfraError)?;

    if mut_target.join("debug").exists() {
        ensure_sandbox_rs_mtimes_refreshed_once(sandbox_root, orig_repo);
    }

    let mut cmd = build_resolved_command("cargo", &args);
    prep_runner_cmd(&mut cmd, runners_cfg);
    if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        cmd.env("CARGO_BUILD_JOBS", "4");
    }
    cmd.current_dir(&plan.cwd)
        .env("CARGO_TARGET_DIR", &mut_target)
        .env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
        .env_remove("RUSTFLAGS");

    let (ok, code, output) = run_cmd_with_timeout(&mut cmd, compile_timeout_ms);
    if code == 124 {
        return Err(RustSchemataCompileFailure::CompileTimeout(format!(
            "RUST_SCHEMATA_COMPILE_TIMEOUT: exceeded {}ms",
            compile_timeout_ms
        )));
    }
    if !ok {
        return Err(RustSchemataCompileFailure::CompileFailed(output));
    }

    let mut matched: Vec<PathBuf> = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-artifact") {
            continue;
        }
        if val
            .get("profile")
            .and_then(|p| p.get("test"))
            .and_then(|t| t.as_bool())
            != Some(true)
        {
            continue;
        }
        let Some(exe_str) = val
            .get("executable")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(manifest_str) = val.get("manifest_path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(manifest_parent) = Path::new(manifest_str).parent() else {
            continue;
        };
        if !same_canonical_dir(manifest_parent, &plan.manifest_dir) {
            continue;
        }
        let target_obj = val.get("target");
        let target_name = target_obj
            .and_then(|t| t.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        let kinds: Vec<String> = target_obj
            .and_then(|t| t.get("kind"))
            .and_then(|k| k.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if !artifact_matches_cargo_plan(&plan.target_args, &kinds, target_name) {
            continue;
        }
        let exe_path = clean_windows_path(PathBuf::from(exe_str));
        if !matched.iter().any(|p| p == &exe_path) {
            matched.push(exe_path);
        }
    }

    if matched.len() != 1 {
        return Err(RustSchemataCompileFailure::AmbiguousOrMissingExecutable(
            format!(
                "Expected 1 test artifact for '{}', found {}",
                test_target,
                matched.len()
            ),
        ));
    }
    let exe = matched.remove(0);
    if !exe.is_file() {
        return Err(RustSchemataCompileFailure::AmbiguousOrMissingExecutable(
            format!("Compiled test binary missing on disk: {}", exe.display()),
        ));
    }

    // Copy into an executable directory inside `mut_target/.rebut_schemata_bins` (never `/tmp`
    // which may be `noexec`, and never `sandbox_root` / `CARGO_MANIFEST_DIR` to avoid polluting
    // repo directory scans or fallback runs). Cleaned up on `CompiledRustTestBin::drop`.
    let bin_dir = mut_target.join(".rebut_schemata_bins");
    if let Err(e) = fs::create_dir_all(&bin_dir) {
        return Err(RustSchemataCompileFailure::InfraError(format!(
            "Failed to create schemata binary dir '{}': {}",
            bin_dir.display(),
            e
        )));
    }
    let seq = RUST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let local_bin = bin_dir.join(format!(
        "bin_{}_{}{}",
        std::process::id(),
        seq,
        exe_suffix
    ));
    if let Err(e) = fs::copy(&exe, &local_bin) {
        return Err(RustSchemataCompileFailure::InfraError(format!(
            "Failed to copy compiled schemata test binary '{}' -> '{}': {}",
            exe.display(),
            local_bin.display(),
            e
        )));
    }
    let deps_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| mut_target.join("debug").join("deps"));

    Ok(CompiledRustTestBin {
        executable: local_bin,
        deps_dir,
        manifest_dir: plan.manifest_dir,
        filter_args: plan.selector.into_iter().collect(),
    })
}

/// Runs a pre-compiled Rust schemata test binary with fail-closed env allowlist,
/// `CARGO_MANIFEST_DIR`, dynamic deps path, and explicit `REBUT_MUTANT_ID`.
pub(crate) fn run_compiled_rust_test_bin(
    bin: &CompiledRustTestBin,
    runners_cfg: &RunnersConfig,
    mutant_id: &str,
    timeout_ms: u64,
) -> (bool, i32, String) {
    let mut cmd = Command::new(&bin.executable);
    prep_runner_cmd(&mut cmd, runners_cfg);
    let test_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2)
        .to_string();
    cmd.current_dir(&bin.manifest_dir)
        .args(&bin.filter_args)
        .env("CARGO_MANIFEST_DIR", &bin.manifest_dir)
        .env("RUST_TEST_THREADS", &test_threads)
        .env("RAYON_NUM_THREADS", "2")
        .env("REBUT_MUTANT_ID", mutant_id);

    let dyn_var = if cfg!(windows) {
        "PATH"
    } else if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let mut paths = vec![bin.deps_dir.clone()];
    if let Some(target_debug_dir) = bin.deps_dir.parent()
        && target_debug_dir != bin.deps_dir
    {
        paths.push(target_debug_dir.to_path_buf());
    }
    let inherit_parent_dyn = !runners_cfg.sandbox
        || is_safe_sandbox_env_key(dyn_var, effective_env_allowlist(runners_cfg));
    if inherit_parent_dyn && let Some(existing) = std::env::var_os(dyn_var) {
        paths.extend(std::env::split_paths(&existing));
    }
    if let Ok(joined) = std::env::join_paths(paths) {
        cmd.env(dyn_var, joined);
    }

    run_cmd_with_timeout(&mut cmd, timeout_ms)
}

// ---------------------------------------------------------------------------
// Go Tier-1 Helpers
// ---------------------------------------------------------------------------


/// Marks `run_root` as already mtime-refreshed without touching files (used when
/// `warmup_rust_baseline_no_run` performs a cold compile into a new `mut_target/debug`
/// so the immediately following `RunnerPhase::Baseline` NEVER re-touches `.rs` mtimes!).
pub(crate) fn mark_sandbox_rs_mtimes_refreshed(run_root: &Path, orig_repo: &Path) {
    if same_canonical_dir(run_root, orig_repo) {
        return;
    }
    let key = canonicalize_clean_or_raw(run_root);
    let cache = REFRESHED_MTIME_SANDBOXES.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() > 512 {
        guard.clear();
    }
    guard.insert(key);
}

/// Runs a one-time `cargo test --no-run` baseline compile warmup (WITHOUT `--cap-lints=allow`,
/// preserving `#![deny(warnings)]`, and mirroring `use_isolated_target` 1:1 with `Baseline`)
/// so `T0_ms` measures warm test execution time rather than cold dependency compilation (`W4-D3`).
pub(crate) fn warmup_rust_baseline_no_run(
    run_root: &Path,
    orig_repo: &Path,
    test_target: &str,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
) -> (bool, i32, String) {
    let trimmed_target = test_target.trim();
    let mut parts = trimmed_target.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed_target);
    let selector_part = parts.next().unwrap_or("");
    let Some(safe_file_rel) = sanitize_rust_rel_path(run_root, file_part) else {
        return (
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        );
    };

    let use_isolated_target = !same_canonical_dir(run_root, orig_repo);
    if use_isolated_target
        && let Err(err) = ensure_sandbox_cargo_paths_rewritten(run_root, orig_repo)
    {
        return (false, 1, err);
    }

    let plan = build_rust_cargo_test_plan(run_root, &safe_file_rel, selector_part);
    let warmup_args = plan.build_warmup_args();
    let mut cmd = build_resolved_command("cargo", &warmup_args);
    prep_runner_cmd(&mut cmd, runners_cfg);
    if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        cmd.env("CARGO_BUILD_JOBS", "4");
    }
    cmd.current_dir(&plan.cwd);

    let _cargo_lock = if use_isolated_target {
        let base_target = resolve_rust_baseline_target_dir(orig_repo);
        let guard = match acquire_cargo_mut_lock(orig_repo, &base_target, runners_cfg) {
            Ok(g) => g,
            Err(err) => return (false, 1, err),
        };
        if base_target.join("debug").exists() {
            ensure_sandbox_rs_mtimes_refreshed_once(run_root, orig_repo);
        } else {
            mark_sandbox_rs_mtimes_refreshed(run_root, orig_repo);
        }
        cmd.env("CARGO_TARGET_DIR", &base_target);
        Some(guard)
    } else {
        None
    };

    let warmup_timeout_ms = timeout_override_ms
        .unwrap_or_else(|| runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS));
    run_cmd_with_timeout(&mut cmd, warmup_timeout_ms)
}

pub(crate) struct RustRunner;

impl LanguageRunner for RustRunner {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn supports_ext(&self, ext: &str) -> bool {
        ext.eq_ignore_ascii_case("rs")
    }

    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult {
        let use_isolated_target = req.phase.is_mutation_or_probe()
            || !same_canonical_dir(req.run_root, req.config_root);

        if use_isolated_target
            && let Err(err) = ensure_sandbox_cargo_paths_rewritten(req.run_root, req.config_root)
        {
            return RunnerExecResult::from_native((false, 1, err));
        }

        let plan = build_rust_cargo_test_plan(req.run_root, req.safe_file_rel, req.selector_part);
        let c_args = plan.build_test_args();
        let mut c = build_resolved_command("cargo", &c_args);
        prep_runner_cmd(&mut c, req.runners_cfg);
        if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
            c.env("CARGO_BUILD_JOBS", "4");
        }
        c.current_dir(&plan.cwd);

        let _cargo_lock = if use_isolated_target {
            let target_dir = if req.phase == RunnerPhase::Baseline {
                resolve_rust_baseline_target_dir(req.config_root)
            } else {
                resolve_rust_mut_target_dir(req.config_root, None)
            };
            let guard = match acquire_cargo_mut_lock(req.config_root, &target_dir, req.runners_cfg)
            {
                Ok(g) => g,
                Err(err) => return RunnerExecResult::from_native((false, 1, err)),
            };
            if req.phase == RunnerPhase::Baseline && target_dir.join("debug").exists() {
                ensure_sandbox_rs_mtimes_refreshed_once(req.run_root, req.config_root);
            }
            c.env("CARGO_TARGET_DIR", &target_dir);
            if req.phase.is_mutation_or_probe() {
                let encoded_rustflags =
                    build_cargo_encoded_rustflags(&plan.manifest_dir, req.run_root);
                c.env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
                    .env_remove("RUSTFLAGS");
            }
            Some(guard)
        } else {
            None
        };

        let mut res = run_cmd_with_timeout(&mut c, req.timeout_for(25_000));
        if res.0 && rust_output_ran_zero_tests(&res.2) {
            res.0 = false;
            res.1 = 1;
            res.2.push_str(&format!(
                "\n[rebut error: cargo test ran 0 tests (check test target or selector '{}')]",
                req.test_target
            ));
        }
        RunnerExecResult::from_native(res)
    }
}

pub(crate) fn run_rust_impact_batch(
    run_root: &Path,
    config_root: &Path,
    safe_files: &[String],
    runners_cfg: &RunnersConfig,
    eff_timeout: u64,
) -> Option<BatchedImpactOutcome> {
    let plans: Vec<RustCargoTestPlan> = safe_files
        .iter()
        .map(|tf| build_rust_cargo_test_plan(run_root, tf, ""))
        .collect();
    let same_manifest = plans
        .first()
        .map(|p0| plans.iter().all(|p| p.manifest_dir == p0.manifest_dir))
        .unwrap_or(false);
    let all_explicit_integration = plans
        .iter()
        .all(|p| p.target_args.len() == 2 && p.target_args[0] == "--test");
    if !(same_manifest && all_explicit_integration) {
        return None;
    }

    let use_isolated_target = !same_canonical_dir(run_root, config_root);
    if use_isolated_target
        && let Err(err) = ensure_sandbox_cargo_paths_rewritten(run_root, config_root)
    {
        return Some(BatchedImpactOutcome::Batched {
            passed: false,
            exit_code: RUNNER_SPAWN_ERROR_EXIT_CODE,
            output: err,
        });
    }
    let mut c_args: Vec<String> = vec!["test".to_string(), "--quiet".to_string()];
    if let Some(pkg) = plans[0].package_name.as_deref() {
        c_args.push("-p".to_string());
        c_args.push(pkg.to_string());
    }
    let mut seen_targets: HashSet<&str> = HashSet::new();
    for p in &plans {
        let tname = p.target_args[1].as_str();
        if seen_targets.insert(tname) {
            c_args.push("--test".to_string());
            c_args.push(tname.to_string());
        }
    }
    let mut cmd = build_resolved_command("cargo", &c_args);
    prep_runner_cmd(&mut cmd, runners_cfg);
    if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        cmd.env("CARGO_BUILD_JOBS", "4");
    }
    cmd.current_dir(&plans[0].cwd);
    let _cargo_lock = if use_isolated_target {
        let base_target = resolve_rust_baseline_target_dir(config_root);
        let guard = match acquire_cargo_mut_lock(config_root, &base_target, runners_cfg) {
            Ok(g) => g,
            Err(err) => {
                return Some(BatchedImpactOutcome::Batched {
                    passed: false,
                    exit_code: RUNNER_SPAWN_ERROR_EXIT_CODE,
                    output: err,
                });
            }
        };
        if base_target.join("debug").exists() {
            ensure_sandbox_rs_mtimes_refreshed_once(run_root, config_root);
        }
        cmd.env("CARGO_TARGET_DIR", &base_target);
        Some(guard)
    } else {
        None
    };
    let (passed, exit_code, output) = run_cmd_with_timeout(&mut cmd, eff_timeout);
    Some(BatchedImpactOutcome::Batched {
        passed,
        exit_code,
        output,
    })
}
