//! Python (`pytest` / Django `runtests.py`) Core-4 `LanguageRunner`.

use super::common::{
    canonicalize_clean_or_raw, prep_runner_cmd, resolve_on_path, same_canonical_dir,
    strip_windows_verbatim_prefix,
};
use super::types::{
    BatchedImpactOutcome, LanguageRunner, RunnerExecResult, RunnerPhase, RunnerRequest,
};
use crate::analyzers::mutation::process::run_cmd_with_timeout;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn sanitize_pytest_extra_args(extra_args: Option<&str>) -> Vec<String> {
    let Some(raw) = extra_args else {
        return Vec::new();
    };
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut safe = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if matches!(tok, "-q" | "-v" | "-vv" | "-s" | "-x" | "--no-header") {
            safe.push(tok.to_string());
        } else if matches!(tok, "-k" | "-m") {
            if let Some(&val) = tokens.get(idx + 1)
                && !val.starts_with('-')
                && val
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '.'))
            {
                safe.push(tok.to_string());
                safe.push(val.to_string());
                idx += 1;
            }
        } else if (tok.starts_with("--tb=") || tok.starts_with("--maxfail="))
            && tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '=' | '_'))
        {
            safe.push(tok.to_string());
        }
        idx += 1;
    }
    safe
}


fn is_python_stdlib_top_module(name: &str) -> bool {
    const PY_STDLIB_TOP_MODULES: &[&str] = &[
        "_pytest",
        "_thread",
        "abc",
        "argparse",
        "array",
        "ast",
        "asyncio",
        "atexit",
        "base64",
        "bdb",
        "binascii",
        "bisect",
        "builtins",
        "bz2",
        "calendar",
        "cmath",
        "cmd",
        "code",
        "codecs",
        "codeop",
        "collections",
        "colorsys",
        "compileall",
        "concurrent",
        "configparser",
        "contextlib",
        "contextvars",
        "copy",
        "copyreg",
        "cProfile",
        "csv",
        "ctypes",
        "curses",
        "dataclasses",
        "datetime",
        "dbm",
        "decimal",
        "difflib",
        "dis",
        "doctest",
        "email",
        "encodings",
        "enum",
        "errno",
        "faulthandler",
        "fcntl",
        "filecmp",
        "fileinput",
        "fnmatch",
        "fractions",
        "ftplib",
        "functools",
        "gc",
        "getopt",
        "getpass",
        "gettext",
        "glob",
        "graphlib",
        "grp",
        "gzip",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "http",
        "idlelib",
        "imaplib",
        "importlib",
        "inspect",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "keyword",
        "linecache",
        "locale",
        "logging",
        "lzma",
        "mailbox",
        "marshal",
        "math",
        "mimetypes",
        "mmap",
        "modulefinder",
        "msvcrt",
        "multiprocessing",
        "netrc",
        "numbers",
        "opcode",
        "operator",
        "optparse",
        "os",
        "pathlib",
        "pdb",
        "pickle",
        "pickletools",
        "pkgutil",
        "platform",
        "plistlib",
        "pluggy",
        "poplib",
        "posix",
        "posixpath",
        "pprint",
        "profile",
        "pstats",
        "pty",
        "pwd",
        "py",
        "py_compile",
        "pyclbr",
        "pydoc",
        "pytest",
        "queue",
        "quopri",
        "random",
        "re",
        "readline",
        "reprlib",
        "resource",
        "rlcompleter",
        "runpy",
        "sched",
        "secrets",
        "select",
        "selectors",
        "shelve",
        "shlex",
        "shutil",
        "signal",
        "site",
        "smtplib",
        "socket",
        "socketserver",
        "sqlite3",
        "ssl",
        "stat",
        "statistics",
        "string",
        "stringprep",
        "struct",
        "subprocess",
        "symtable",
        "sys",
        "sysconfig",
        "syslog",
        "tabnanny",
        "tarfile",
        "tempfile",
        "termios",
        "test",
        "textwrap",
        "threading",
        "time",
        "timeit",
        "tkinter",
        "token",
        "tokenize",
        "tomllib",
        "trace",
        "traceback",
        "tracemalloc",
        "tty",
        "turtle",
        "types",
        "typing",
        "unicodedata",
        "unittest",
        "urllib",
        "uuid",
        "venv",
        "warnings",
        "wave",
        "weakref",
        "webbrowser",
        "winreg",
        "winsound",
        "wsgiref",
        "xml",
        "xmlrpc",
        "zipapp",
        "zipfile",
        "zipimport",
        "zlib",
        "zoneinfo",
    ];
    PY_STDLIB_TOP_MODULES.contains(&name)
}

pub(crate) fn src_dir_shadows_python_stdlib(src_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_file() {
            let is_py_mod = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| matches!(ext, "py" | "pyc" | "pyo" | "pyd" | "so"));
            if is_py_mod
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                let mod_name = stem.split('.').next().unwrap_or(stem);
                if is_python_stdlib_top_module(mod_name) {
                    return true;
                }
            }
        } else if p.is_dir()
            && let Some(dir_name) = p.file_name().and_then(|s| s.to_str())
            && is_python_stdlib_top_module(dir_name)
        {
            return true;
        }
    }
    false
}

/// Builds a safe `PYTHONPATH` with optional `pyshim_dir` prepended ahead of `run_root`
/// (and `run_root/src` when it does not shadow Python's stdlib).
pub(crate) fn build_safe_pythonpath_with_pyshim(
    run_root: &Path,
    pyshim_dir: Option<&Path>,
    preserve_existing: bool,
) -> OsString {
    let mut py_paths: Vec<PathBuf> = Vec::new();
    if let Some(pyshim) = pyshim_dir {
        py_paths.push(strip_windows_verbatim_prefix(pyshim.to_path_buf()));
    }
    let clean_run_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    py_paths.push(clean_run_root.clone());
    for sub in ["src", "lib"] {
        let sub_dir = clean_run_root.join(sub);
        if sub_dir.is_dir() && !src_dir_shadows_python_stdlib(&sub_dir) {
            py_paths.push(sub_dir);
        }
    }
    if preserve_existing
        && let Some(existing) = std::env::var_os("PYTHONPATH")
    {
        py_paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(&py_paths).unwrap_or_else(|_| clean_run_root.as_os_str().to_os_string())
}

#[allow(dead_code)]
pub(crate) fn build_safe_pythonpath(run_root: &Path, preserve_existing: bool) -> OsString {
    build_safe_pythonpath_with_pyshim(run_root, None, preserve_existing)
}

/// Python runner environment wiring (PYTHONPATH only; redirect paths are baked into closure
/// locals inside `sitecustomize.py` so `REBUT_ORIG_REPO` / `REBUT_SANDBOX_REPO` are NEVER exposed
/// in child process `os.environ`).
pub(crate) struct PythonRunnerEnv {
    pub(crate) pythonpath: OsString,
}

fn infer_sibling_pyshim_dir(sandbox_root: &Path) -> Option<PathBuf> {
    let clean = canonicalize_clean_or_raw(sandbox_root);
    let name = clean.file_name()?.to_str()?;
    let suffix = name.strip_prefix("rebut_mut_sandbox_")?;
    let parent = clean.parent()?;
    let candidate = parent.join(format!("rebut_mut_pyshim_{}", suffix));
    if candidate.join("sitecustomize.py").is_file() {
        Some(strip_windows_verbatim_prefix(candidate))
    } else {
        None
    }
}

/// Builds Python execution environment variables for baseline or sandbox runs.
/// When executing inside a `MutationSandbox` (either passed explicitly or detected via
/// `run_root != config_root`), prepends `pyshim` ahead of `sandbox_root` in `PYTHONPATH`
/// so editable installs (`uv`, `pip -e .`, `.pth`) always import mutated sandbox modules without
/// leaking host paths into `os.environ`.
pub(crate) fn build_python_runner_env(
    run_root: &Path,
    config_root: &Path,
    preserve_existing_pythonpath: bool,
    sandbox: Option<&MutationSandbox>,
) -> PythonRunnerEnv {
    let pyshim_dir = if let Some(sb) = sandbox {
        sb.pyshim_dir().map(Path::to_path_buf)
    } else if !same_canonical_dir(run_root, config_root) {
        let sand = canonicalize_clean_or_raw(run_root);
        infer_sibling_pyshim_dir(&sand)
    } else {
        None
    };

    let pythonpath = build_safe_pythonpath_with_pyshim(
        run_root,
        pyshim_dir.as_deref(),
        preserve_existing_pythonpath,
    );
    PythonRunnerEnv { pythonpath }
}

pub(crate) fn apply_python_env(cmd: &mut Command, py_env: &PythonRunnerEnv) {
    cmd.env("PYTHONPATH", &py_env.pythonpath)
        .env("PYTHONDONTWRITEBYTECODE", "1");
}

// ---------------------------------------------------------------------------
// Rust Tier-1 Helpers (Cargo 80-Crate Cache-Cliff Elimination & Targeting)
// ---------------------------------------------------------------------------


pub(crate) fn should_disable_pytest_plugin_autoload(run_root: &Path, test_rel: &str) -> bool {
    if std::env::var_os("PYTEST_DISABLE_PLUGIN_AUTOLOAD").is_some() {
        return false;
    }
    for cfg_name in ["pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"] {
        if let Ok(txt) = fs::read_to_string(run_root.join(cfg_name)) {
            let low = txt.to_ascii_lowercase();
            if low.contains("[tool.pytest")
                || low.contains("[pytest]")
                || low.contains("asyncio_mode")
                || low.contains("django_settings_module")
                || low.contains("addopts")
                || low.contains("pytest_plugins")
            {
                return false;
            }
        }
    }
    let mut check_paths = vec![run_root.join(test_rel)];
    if let Some(parent) = Path::new(test_rel).parent()
        && !parent.as_os_str().is_empty()
    {
        check_paths.push(run_root.join(parent).join("conftest.py"));
    }
    check_paths.push(run_root.join("conftest.py"));
    for p in check_paths {
        if let Ok(txt) = fs::read_to_string(&p)
            && (txt.contains("async def ")
                || txt.contains("pytest_plugins")
                || txt.contains("mark.asyncio")
                || txt.contains("mark.anyio")
                || txt.contains("mark.django")
                || txt.contains("mocker")
                || txt.contains("benchmark")
                || txt.contains("qtbot")
                || txt.contains("freezer")
                || txt.contains("responses"))
        {
            return false;
        }
    }
    true
}

pub(crate) fn resolve_python_bin(run_root: &Path, config_root: &Path) -> String {
    for base in [run_root, config_root] {
        let venv_candidates = [
            base.join(".venv").join("Scripts").join("python.exe"),
            base.join(".venv").join("bin").join("python"),
            base.join("venv").join("Scripts").join("python.exe"),
            base.join("venv").join("bin").join("python"),
        ];
        for cand in venv_candidates {
            if cand.is_file() {
                return strip_windows_verbatim_prefix(cand)
                    .to_string_lossy()
                    .to_string();
            }
        }
    }
    if let Some(p) = resolve_on_path("python") {
        return p.to_string_lossy().to_string();
    }
    if let Some(p) = resolve_on_path("python3") {
        return p.to_string_lossy().to_string();
    }
    "python".to_string()
}


pub(crate) fn python_file_to_dotted_module(
    safe_file_rel: &str,
    selector_part: &str,
    strip_leading_tests: bool,
) -> String {
    let norm = safe_file_rel.replace('\\', "/");
    let stripped = if strip_leading_tests {
        norm.strip_prefix("tests/").unwrap_or(&norm)
    } else {
        norm.as_str()
    };
    let no_ext = stripped.strip_suffix(".py").unwrap_or(stripped);
    let no_init = no_ext.strip_suffix("/__init__").unwrap_or(no_ext);
    let mut dotted = no_init.replace('/', ".");
    let clean_sel = selector_part.trim();
    if !clean_sel.is_empty()
        && clean_sel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
    {
        let sel_dotted = clean_sel.replace("::", ".");
        let sel_trimmed = sel_dotted.trim_matches('.');
        if !sel_trimmed.is_empty() {
            if !dotted.is_empty() {
                dotted.push('.');
            }
            dotted.push_str(sel_trimmed);
        }
    }
    dotted
}

/// Detects Django core repositories containing `tests/runtests.py` and builds native
/// `python -B ./tests/runtests.py --parallel=1 <dotted_label>` args for `tests/**/*.py`.
pub(crate) fn build_django_runtests_args(
    run_root: &Path,
    safe_file_rel: &str,
    selector_part: &str,
) -> Option<Vec<String>> {
    if !run_root.join("tests").join("runtests.py").is_file() {
        return None;
    }
    let norm = safe_file_rel.replace('\\', "/");
    if !norm.starts_with("tests/") || !norm.ends_with(".py") {
        return None;
    }
    let label = python_file_to_dotted_module(&norm, selector_part, true);
    if label.is_empty() {
        return None;
    }
    Some(vec![
        "-B".to_string(),
        "./tests/runtests.py".to_string(),
        "--parallel=1".to_string(),
        label,
    ])
}

pub(crate) struct PythonRunner;

impl LanguageRunner for PythonRunner {
    fn name(&self) -> &'static str {
        "python"
    }

    fn supports_ext(&self, ext: &str) -> bool {
        ext.eq_ignore_ascii_case("py")
    }

    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult {
        let parallel_worker = req.phase.is_parallel_worker();
        let py_bin = resolve_python_bin(req.run_root, req.config_root);
        let py_env = build_python_runner_env(req.run_root, req.config_root, true, req.sandbox);
        let to_ms = req.timeout_for(req.runners_cfg.min_timeout_ms);

        if let Some(django_args) =
            build_django_runtests_args(req.run_root, req.safe_file_rel, req.selector_part)
        {
            let mut c_dj = Command::new(&py_bin);
            prep_runner_cmd(&mut c_dj, req.runners_cfg);
            c_dj.args(&django_args).current_dir(req.run_root);
            apply_python_env(&mut c_dj, &py_env);
            return RunnerExecResult::from_native(run_cmd_with_timeout(&mut c_dj, to_ms));
        }

        let mut args: Vec<String> = vec![
            "-B".to_string(),
            "-m".to_string(),
            "pytest".to_string(),
            "-q".to_string(),
            "--no-header".to_string(),
            "-p".to_string(),
            "no:cacheprovider".to_string(),
        ];
        if parallel_worker {
            args.push("-p".to_string());
            args.push("no:xdist".to_string());
        }
        if req.phase == RunnerPhase::Mutant {
            args.push("-x".to_string());
        }
        args.extend(sanitize_pytest_extra_args(req.extra_args));
        args.push("--".to_string());
        args.push(req.test_target.to_string());

        let disable_autoload =
            should_disable_pytest_plugin_autoload(req.run_root, req.safe_file_rel);
        let spawn_pytest = |cmd_args: &[String], no_autoload: bool| -> (bool, i32, String) {
            let mut c = Command::new(&py_bin);
            prep_runner_cmd(&mut c, req.runners_cfg);
            c.args(cmd_args).current_dir(req.run_root);
            apply_python_env(&mut c, &py_env);
            if no_autoload {
                c.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
            }
            if parallel_worker {
                c.env("OMP_NUM_THREADS", "1")
                    .env("OPENBLAS_NUM_THREADS", "1")
                    .env("MKL_NUM_THREADS", "1")
                    .env("RAYON_NUM_THREADS", "1");
            }
            run_cmd_with_timeout(&mut c, to_ms)
        };

        let first = spawn_pytest(&args, disable_autoload);
        let first = if !first.0
            && disable_autoload
            && (first.2.contains("fixture '")
                || first.2.contains("unrecognized arguments")
                || first.2.contains("async def functions are not natively supported")
                || first.2.contains("PluginValidationError"))
        {
            spawn_pytest(&args, false)
        } else {
            first
        };

        let mut final_res = if !first.0 && first.2.contains("PluginValidationError") {
            let mut retry_args = vec![
                "-B".to_string(),
                "-m".to_string(),
                "pytest".to_string(),
                "-q".to_string(),
                "--no-header".to_string(),
                "-o".to_string(),
                "addopts=".to_string(),
                "-p".to_string(),
                "no:cacheprovider".to_string(),
                "--noconftest".to_string(),
            ];
            if parallel_worker {
                retry_args.push("-p".to_string());
                retry_args.push("no:xdist".to_string());
            }
            if req.phase == RunnerPhase::Mutant {
                retry_args.push("-x".to_string());
            }
            retry_args.extend(sanitize_pytest_extra_args(req.extra_args));
            retry_args.push("--".to_string());
            retry_args.push(req.test_target.to_string());
            spawn_pytest(&retry_args, false)
        } else {
            first
        };
        let py_low = final_res.2.to_ascii_lowercase();
        if final_res.0
            && (py_low.contains("no tests ran") || py_low.contains("collected 0 items"))
        {
            final_res.0 = false;
            final_res.1 = 1;
            final_res.2.push_str(&format!(
                "\n[rebut error: pytest ran 0 tests (check test target or selector '{}')]",
                req.test_target
            ));
        }
        RunnerExecResult::from_native(final_res)
    }
}

pub(crate) fn run_python_impact_batch(
    run_root: &Path,
    config_root: &Path,
    safe_files: &[String],
    runners_cfg: &RunnersConfig,
    eff_timeout: u64,
    sandbox: Option<&MutationSandbox>,
) -> Option<BatchedImpactOutcome> {
    if run_root.join("tests").join("runtests.py").is_file() {
        return None;
    }
    let py_bin = resolve_python_bin(run_root, config_root);
    let py_env = build_python_runner_env(run_root, config_root, true, sandbox);
    let disable_autoload = safe_files
        .iter()
        .all(|f| should_disable_pytest_plugin_autoload(run_root, f));
    let run_pytest = |noconftest: bool, no_autoload: bool| -> (bool, i32, String) {
        let mut args: Vec<String> = vec![
            "-B".to_string(),
            "-m".to_string(),
            "pytest".to_string(),
            "-q".to_string(),
            "--no-header".to_string(),
            "-p".to_string(),
            "no:cacheprovider".to_string(),
        ];
        if noconftest {
            args.push("--noconftest".to_string());
        }
        args.push("--".to_string());
        args.extend(safe_files.iter().cloned());
        let mut cmd = Command::new(&py_bin);
        prep_runner_cmd(&mut cmd, runners_cfg);
        cmd.args(&args).current_dir(run_root);
        apply_python_env(&mut cmd, &py_env);
        if no_autoload {
            cmd.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
        }
        run_cmd_with_timeout(&mut cmd, eff_timeout)
    };
    let first = run_pytest(false, disable_autoload);
    let first = if !first.0
        && disable_autoload
        && (first.2.contains("fixture '")
            || first.2.contains("unrecognized arguments")
            || first.2.contains("async def functions are not natively supported")
            || first.2.contains("PluginValidationError"))
    {
        run_pytest(false, false)
    } else {
        first
    };
    let (passed, exit_code, output) =
        if !first.0 && first.2.contains("PluginValidationError") {
            run_pytest(true, false)
        } else {
            first
        };
    Some(BatchedImpactOutcome::Batched {
        passed,
        exit_code,
        output,
    })
}
