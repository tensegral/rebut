//! Go (`go test`) Core-4 `LanguageRunner`.

use super::common::{
    build_resolved_command, path_is_within_root, prep_runner_cmd, resolve_on_path,
    same_canonical_dir, strip_windows_verbatim_prefix,
};
use super::types::{LanguageRunner, RunnerExecResult, RunnerPhase, RunnerRequest};
use crate::analyzers::mutation::process::run_cmd_with_timeout;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static GO_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn select_go_gomaxprocs_and_race(
    go_test_src: &str,
    extra_args: Option<&str>,
) -> (&'static str, bool) {
    let wants_race = extra_args
        .map(|a| a.split_whitespace().any(|tok| tok == "-race"))
        .unwrap_or(false);
    let uses_concurrency = wants_race
        || go_test_src.contains("sync.WaitGroup")
        || go_test_src.contains("go func")
        || go_test_src.contains("chan ")
        || go_test_src.contains("<-")
        || go_test_src.contains("sync.Mutex")
        || go_test_src.contains("sync.RWMutex")
        || go_test_src.contains("atomic.");
    let gomaxprocs = if uses_concurrency { "4" } else { "1" };
    (gomaxprocs, wants_race)
}

pub(crate) fn is_go_race_cgo_unavailable_error(output: &str) -> bool {
    if output.contains("WARNING: DATA RACE") {
        return false;
    }
    let lower = output.to_ascii_lowercase();
    lower.contains("-race requires cgo")
        || lower.contains("cgo: c compiler")
        || lower.contains("cgo_enabled=0")
        || (lower.contains("race") && lower.contains("cgo"))
        || (lower.contains("exec:") && lower.contains("executable file not found"))
}

/// Walks upward from `safe_file_rel`'s directory up to `run_root` (inclusive) to find the
/// nearest directory containing `go.mod`.
pub(crate) fn find_nearest_go_mod_dir(run_root: &Path, safe_file_rel: &str) -> Option<PathBuf> {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let file_abs = clean_root.join(safe_file_rel);
    let mut cur = file_abs.parent();
    while let Some(dir) = cur {
        if dir.join("go.mod").is_file() {
            return Some(dir.to_path_buf());
        }
        if same_canonical_dir(dir, &clean_root) || !path_is_within_root(dir, &clean_root) {
            break;
        }
        cur = dir.parent();
    }
    if clean_root.join("go.mod").is_file() {
        Some(clean_root)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GoTestPlan {
    pub(crate) cwd: PathBuf,
    pub(crate) pkg_arg: String,
    pub(crate) has_go_mod: bool,
    pub(crate) set_go111module_off: bool,
    pub(crate) args: Vec<String>,
    pub(crate) gomaxprocs: &'static str,
    pub(crate) wants_race: bool,
}

fn is_safe_go_selector(selector: &str) -> bool {
    !selector.is_empty()
        && !selector.starts_with('-')
        && selector
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '-'))
}

pub(crate) fn build_go_test_plan(
    run_root: &Path,
    safe_file_rel: &str,
    selector_part: &str,
    extra_args: Option<&str>,
    phase: RunnerPhase,
    use_race: bool,
) -> GoTestPlan {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let file_abs = clean_root.join(safe_file_rel);
    let file_dir = file_abs.parent().unwrap_or(&clean_root);

    let go_mod_dir = find_nearest_go_mod_dir(&clean_root, safe_file_rel);
    let has_go_mod = go_mod_dir.is_some();
    let cwd = go_mod_dir.unwrap_or_else(|| clean_root.clone());

    let pkg_arg = file_dir
        .strip_prefix(&cwd)
        .ok()
        .and_then(|rel| rel.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| format!("./{}", s.replace('\\', "/")))
        .unwrap_or_else(|| ".".to_string());

    let go_src = fs::read_to_string(&file_abs).unwrap_or_default();
    let (gomaxprocs, wants_race) = select_go_gomaxprocs_and_race(&go_src, extra_args);

    let run_filter = if is_safe_go_selector(selector_part) {
        if selector_part.contains('/') {
            let anchored: Vec<String> = selector_part
                .split('/')
                .filter(|seg| !seg.is_empty())
                .map(|seg| format!("^{}$", regex::escape(seg)))
                .collect();
            if anchored.is_empty() {
                None
            } else {
                Some(anchored.join("/"))
            }
        } else {
            Some(format!("^{}$", regex::escape(selector_part)))
        }
    } else {
        let mut go_test_fns: Vec<String> = Vec::new();
        for line in go_src.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("func Test") {
                let suffix: String = rest
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                    .collect();
                go_test_fns.push(format!("Test{}", suffix));
            }
        }
        if go_test_fns.is_empty() {
            None
        } else {
            Some(format!("^({})$", go_test_fns.join("|")))
        }
    };

    let mut args = vec!["test".to_string(), "-count=1".to_string()];
    if phase.is_mutation_or_probe() {
        args.push("-vet=off".to_string());
    }
    if use_race {
        args.push("-race".to_string());
    }
    args.push(pkg_arg.clone());
    if let Some(rf) = run_filter {
        args.push("-run".to_string());
        args.push(rf);
    }

    GoTestPlan {
        cwd,
        pkg_arg,
        has_go_mod,
        set_go111module_off: !has_go_mod,
        args,
        gomaxprocs,
        wants_race,
    }
}

/// Detects Go 0-test runs (`[no test files]`, `[no tests to run]`, or
/// `testing: warning: no tests to run` with zero passing tests).
pub(crate) fn go_output_ran_zero_tests(output: &str) -> bool {
    let mut has_dash_pass = false;
    let mut real_ok_lines = 0usize;
    let mut no_test_warnings = 0usize;
    let mut has_no_test_files = false;
    let mut has_bracket_no_tests = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("--- PASS:") {
            has_dash_pass = true;
        }
        if trimmed.contains("testing: warning: no tests to run") {
            no_test_warnings += 1;
        }
        if trimmed.contains("[no test files]") {
            has_no_test_files = true;
        }
        if trimmed.contains("[no tests to run]") {
            has_bracket_no_tests = true;
        }
        if (trimmed.starts_with("ok ") || trimmed.starts_with("ok\t"))
            && !trimmed.contains("[no tests to run]")
            && !trimmed.contains("[no test files]")
        {
            real_ok_lines += 1;
        }
    }

    if has_dash_pass {
        return false;
    }
    if no_test_warnings > 0 {
        return real_ok_lines <= no_test_warnings;
    }
    if has_no_test_files || has_bracket_no_tests {
        return real_ok_lines == 0;
    }
    false
}

// ---------------------------------------------------------------------------
// TS/JS Tier-1 Helpers
// ---------------------------------------------------------------------------

pub(crate) fn resolve_go_bin() -> String {
    if let Some(gr) = std::env::var_os("GOROOT") {
        let exe = if cfg!(windows) { "go.exe" } else { "go" };
        let p = PathBuf::from(gr).join("bin").join(exe);
        if p.is_file() {
            return p.to_string_lossy().to_string();
        }
    }
    if let Some(p) = resolve_on_path("go") {
        return p.to_string_lossy().to_string();
    }
    let std_candidates: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\Go\bin\go.exe"]
    } else {
        &["/usr/local/go/bin/go", "/opt/homebrew/bin/go"]
    };
    for c in std_candidates {
        if Path::new(c).is_file() {
            return (*c).to_string();
        }
    }
    let portable_go = std::env::temp_dir()
        .join("go_sdk")
        .join("go")
        .join("bin")
        .join(if cfg!(windows) { "go.exe" } else { "go" });
    if portable_go.is_file() {
        return portable_go.to_string_lossy().to_string();
    }
    "go".to_string()
}

// ---------------------------------------------------------------------------
pub(crate) struct GoRunner;

impl LanguageRunner for GoRunner {
    fn name(&self) -> &'static str {
        "go"
    }

    fn supports_ext(&self, ext: &str) -> bool {
        ext.eq_ignore_ascii_case("go")
    }

    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult {
        let parallel_worker = req.phase.is_parallel_worker();
        let go_bin = resolve_go_bin();
        let temp_parallel_gopath = if parallel_worker {
            let seq = GO_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            Some(
                std::env::temp_dir()
                    .join(format!("rebut_gopath_{}_{}", std::process::id(), seq)),
            )
        } else {
            None
        };
        let go_path = temp_parallel_gopath
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("go_path"));
        let base_plan = build_go_test_plan(
            req.run_root,
            req.safe_file_rel,
            req.selector_part,
            req.extra_args,
            req.phase,
            false,
        );

        let build_go_cmd = |use_race: bool| -> Command {
            let mut plan = if use_race {
                build_go_test_plan(
                    req.run_root,
                    req.safe_file_rel,
                    req.selector_part,
                    req.extra_args,
                    req.phase,
                    true,
                )
            } else {
                base_plan.clone()
            };
            if parallel_worker {
                if !plan.args.iter().any(|a| a.starts_with("-p=")) {
                    let insert_at =
                        usize::from(plan.args.first().map(String::as_str) == Some("test"));
                    plan.args.insert(insert_at, "-p=1".to_string());
                }
                if plan.gomaxprocs == "4" {
                    plan.gomaxprocs = "2";
                }
            }
            let mut cmd = build_resolved_command(&go_bin, &plan.args);
            prep_runner_cmd(&mut cmd, req.runners_cfg);
            if plan.set_go111module_off {
                cmd.env("GO111MODULE", "off");
            }
            cmd.env("GOMAXPROCS", plan.gomaxprocs)
                .current_dir(&plan.cwd);
            if !plan.has_go_mod
                && std::env::var_os("GOPATH").is_none()
                && std::env::var_os("GOMODCACHE").is_none()
            {
                cmd.env("GOPATH", &go_path);
            }
            cmd
        };

        static GO_RACE_CGO_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
        const GO_RACE_FALLBACK_NOTE: &str = "\n[rebut note: go test -race unavailable without CGO/C compiler; fell back to non-race execution]";

        let mut res = if base_plan.wants_race {
            if GO_RACE_CGO_UNAVAILABLE.load(Ordering::Relaxed) {
                let mut fb_cmd = build_go_cmd(false);
                let mut fb_res = run_cmd_with_timeout(&mut fb_cmd, req.timeout_for(25_000));
                fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                fb_res
            } else {
                let mut race_cmd = build_go_cmd(true);
                let race_res = run_cmd_with_timeout(&mut race_cmd, req.timeout_for(30_000));
                if !race_res.0 && is_go_race_cgo_unavailable_error(&race_res.2) {
                    GO_RACE_CGO_UNAVAILABLE.store(true, Ordering::Relaxed);
                    let mut fb_cmd = build_go_cmd(false);
                    let mut fb_res = run_cmd_with_timeout(&mut fb_cmd, req.timeout_for(25_000));
                    fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                    fb_res
                } else {
                    race_res
                }
            }
        } else {
            let mut c = build_go_cmd(false);
            run_cmd_with_timeout(&mut c, req.timeout_for(25_000))
        };

        if res.0 && go_output_ran_zero_tests(&res.2) {
            res.0 = false;
            res.1 = 1;
            res.2.push_str(&format!(
                "\n[rebut error: go test ran 0 tests (check test target or selector '{}')]",
                req.test_target
            ));
        }
        if let Some(ref tmp_gp) = temp_parallel_gopath {
            let _ = fs::remove_dir_all(tmp_gp);
        }
        RunnerExecResult::from_native(res)
    }
}
