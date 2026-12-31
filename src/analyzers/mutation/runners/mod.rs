//! Thin orchestrator for Core-4 `trait LanguageRunner`, trusted `[runners.custom]`,
//! and Open JSON Runner Protocol v1 (`<= 300` prod LOC, zero Tier-2 built-in tool spawns).

mod common;
mod go;
mod js_ts;
mod json_protocol;
mod python;
mod rust;
mod rust_manifest;
mod types;

use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::fs_util::sanitize_repo_relative_path;
use std::path::Path;

#[allow(unused_imports)]
pub(crate) use common::{
    build_resolved_command, collect_custom_script_paths, has_custom_runner_for_test_target,
    path_is_within_root, prep_runner_cmd, prep_strict_witness_cmd, resolve_on_path,
    run_witness_cmd_with_timeout, same_canonical_dir,
};
#[allow(unused_imports)]
pub(crate) use go::{
    GoRunner, build_go_test_plan, find_nearest_go_mod_dir, go_output_ran_zero_tests,
    is_go_race_cgo_unavailable_error, resolve_go_bin, select_go_gomaxprocs_and_race,
};
#[allow(unused_imports)]
pub(crate) use js_ts::{
    JsTsRunner, build_js_ts_runner_plan, is_vitest_runner_for_test_target, resolve_node_bin_upward,
};
pub use json_protocol::{collect_protocol_script_paths, is_protocol_test_file_path};
#[allow(unused_imports)]
pub(crate) use json_protocol::{
    JsonProtocolRunner, find_protocol_runner_for_ext, has_protocol_runner_for_ext,
    has_protocol_runner_for_path,
};
pub use python::sanitize_pytest_extra_args;
#[allow(unused_imports)]
pub(crate) use python::{
    PythonRunner, apply_python_env, build_django_runtests_args, build_python_runner_env,
    build_safe_pythonpath, build_safe_pythonpath_with_pyshim, python_file_to_dotted_module,
    resolve_python_bin, should_disable_pytest_plugin_autoload, src_dir_shadows_python_stdlib,
};
#[allow(unused_imports)]
pub(crate) use rust::{
    RustRunner, compile_rust_schemata_and_find_test_bin, ensure_sandbox_rs_mtimes_refreshed_once,
    refresh_sandbox_rs_mtimes, run_compiled_rust_test_bin, warmup_rust_baseline_no_run,
    warmup_rust_mut_target,
};
#[allow(unused_imports)]
pub(crate) use rust_manifest::{
    CompiledRustTestBin, RustCargoTestPlan, RustSchemataCompileFailure,
    acquire_cargo_mut_lock_with_timeout, build_cargo_encoded_rustflags,
    build_cargo_encoded_rustflags_from, build_rust_cargo_test_plan,
    ensure_sandbox_cargo_paths_rewritten, is_safe_rust_selector,
    resolve_rust_baseline_target_dir, resolve_rust_mut_target_dir,
    resolve_rust_mut_target_lock_path, rewrite_cargo_toml_paths_in_str,
    rewrite_sandbox_cargo_toml_paths, rust_output_ran_zero_tests,
};
pub use types::ProtocolStatus;
pub(crate) use types::{
    BatchedImpactOutcome, LanguageRunner, MIN_CARGO_WARMUP_TIMEOUT_MS,
    RUNNER_SPAWN_ERROR_EXIT_CODE, RunnerExecResult, RunnerPhase, RunnerRequest,
};

pub(crate) fn has_external_runner(
    runners_cfg: &RunnersConfig,
    target_file: Option<&str>,
    test_target: &str,
) -> bool {
    has_custom_runner_for_test_target(runners_cfg, test_target)
        || target_file.is_some_and(|tf| has_protocol_runner_for_path(runners_cfg, tf))
        || has_protocol_runner_for_path(runners_cfg, test_target)
}

pub fn collect_external_runner_script_paths(
    repo_path: &Path,
    runners_cfg: &RunnersConfig,
) -> Vec<String> {
    let mut out = collect_protocol_script_paths(repo_path, runners_cfg);
    for p in collect_custom_script_paths(repo_path, runners_cfg) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_test_runner_structured(
    run_root: &Path,
    config_root: &Path,
    test_target: &str,
    target_file: Option<&str>,
    target_symbol: Option<&str>,
    mutant_id: Option<usize>,
    extra_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
    phase: RunnerPhase,
    sandbox: Option<&MutationSandbox>,
) -> RunnerExecResult {
    let (trimmed_target, safe_file_rel, selector_part) =
        match common::validate_test_target(run_root, test_target) {
            Ok(v) => v,
            Err(err_res) => return err_res,
        };
    let req = RunnerRequest {
        run_root,
        config_root,
        test_target: trimmed_target,
        safe_file_rel: &safe_file_rel,
        selector_part,
        target_file,
        target_symbol,
        mutant_id,
        extra_args,
        runners_cfg,
        timeout_override_ms,
        phase,
        sandbox,
    };

    if JsonProtocolRunner::find_for_request(&req).is_some() {
        return JsonProtocolRunner.run(&req);
    }
    let ext = Path::new(&safe_file_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(tmpl) = common::custom_runner_for_ext(runners_cfg, &ext) {
        let py_env = (ext == "py")
            .then(|| build_python_runner_env(run_root, config_root, true, sandbox));
        let mod_dotted = python_file_to_dotted_module(
            &safe_file_rel,
            selector_part,
            tmpl.contains("runtests.py"),
        );
        return common::run_custom_runner(
            &req,
            tmpl,
            &mod_dotted,
            py_env.as_ref().map(|e| &e.pythonpath),
        );
    }
    let core4: [&dyn LanguageRunner; 4] = [&PythonRunner, &JsTsRunner, &RustRunner, &GoRunner];
    for runner in core4 {
        if runner.supports_ext(&ext) {
            return runner.run(&req);
        }
    }
    RunnerExecResult::from_native((
        false,
        1,
        format!(
            "UNSUPPORTED_EXTENSION: No built-in Core-4 runner for '.{}' (`{}`). Configure `[runners.protocol.<name>]` in rebut.toml and pass `--trust-repo-config`.",
            ext, safe_file_rel
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_test_runner_with_phase(
    run_root: &Path,
    config_root: &Path,
    test_target: &str,
    extra_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
    phase: RunnerPhase,
    sandbox: Option<&MutationSandbox>,
) -> (bool, i32, String) {
    run_test_runner_structured(
        run_root,
        config_root,
        test_target,
        None,
        None,
        None,
        extra_args,
        runners_cfg,
        timeout_override_ms,
        phase,
        sandbox,
    )
    .into_tuple()
}

#[allow(dead_code)]
pub(crate) fn run_test_runner_with_config(
    run_root: &Path,
    config_root: &Path,
    test_target: &str,
    extra_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
) -> (bool, i32, String) {
    let phase = if same_canonical_dir(run_root, config_root) {
        RunnerPhase::Baseline
    } else {
        RunnerPhase::Mutant
    };
    run_test_runner_with_phase(
        run_root,
        config_root,
        test_target,
        extra_args,
        runners_cfg,
        timeout_override_ms,
        phase,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_batched_impact_tests(
    run_root: &Path,
    config_root: &Path,
    lang: &str,
    test_files: &[String],
    runners_cfg: &RunnersConfig,
    timeout_ms: u64,
    sandbox: Option<&MutationSandbox>,
) -> BatchedImpactOutcome {
    let safe_files: Vec<String> = test_files
        .iter()
        .filter_map(|tf| sanitize_repo_relative_path(run_root, tf))
        .collect();
    if safe_files.is_empty() {
        return BatchedImpactOutcome::Batched {
            passed: true,
            exit_code: 0,
            output: String::new(),
        };
    }
    let any_ext_runner = safe_files
        .iter()
        .any(|f| has_external_runner(runners_cfg, None, f));
    let eff_timeout = if lang == "rust"
        && !any_ext_runner
        && !resolve_rust_mut_target_dir(config_root, None)
            .join("debug")
            .exists()
    {
        timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS)
    } else {
        timeout_ms
    };
    if safe_files.len() > 1 && !any_ext_runner {
        let batched = match lang {
            "python" => python::run_python_impact_batch(run_root, config_root, &safe_files, runners_cfg, eff_timeout, sandbox),
            "javascript" | "typescript" => js_ts::run_js_ts_impact_batch(run_root, &safe_files, runners_cfg, eff_timeout),
            "rust" => rust::run_rust_impact_batch(run_root, config_root, &safe_files, runners_cfg, eff_timeout),
            _ => None,
        };
        if let Some(outcome) = batched {
            return outcome;
        }
    }
    common::run_sequential_impact_with_cb(
        &safe_files,
        eff_timeout,
        |tf| {
            if lang == "rust" && !has_external_runner(runners_cfg, None, tf) {
                let plan = build_rust_cargo_test_plan(run_root, tf, "");
                if plan.selector.is_none() && !plan.target_args.is_empty() && plan.target_args[0] != "--test" {
                    return Some((plan.manifest_dir, plan.target_args));
                }
            }
            None
        },
        |tf, rem| run_test_runner_with_phase(run_root, config_root, tf, None, runners_cfg, Some(rem), RunnerPhase::Baseline, sandbox),
    )
}
