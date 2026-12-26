use super::process::{apply_sandbox_env_allowlist, run_cmd_with_timeout};
use super::sandbox::{MutationSandbox, strip_windows_verbatim_prefix, write_file_replacing};
use crate::ast_graph::sanitize_repo_relative_path;
use crate::config::{
    FileLockGuard, RunnersConfig, rebut_os_cache_dir, rebut_state_dir, repo_cache_key,
};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

static RUNNER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static REWRITTEN_CARGO_SANDBOXES: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
static REFRESHED_MTIME_SANDBOXES: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

/// Minimum compile timeout (ms) for the Cargo mutation-target warmup pass (`cargo test --no-run`).
/// Kept >= 180s (300s) so cold 80-crate + C-grammar warmups under low `CARGO_BUILD_JOBS` never flake.
pub(crate) const MIN_CARGO_WARMUP_TIMEOUT_MS: u64 = 300_000;

/// Execution phase for a test runner invocation.
///
/// - `Baseline`: runs unmodified code (sandboxed by default with external OS-cache `mut_target`,
///   without `--cap-lints=allow`, Go `go vet` enabled, 0-test runs rejected).
/// - `Probe`: runs the Entry-Trap probe inside the mutation sandbox (Cargo isolated `mut_target`
///   + `--cap-lints=allow`, Go `-vet=off`, Python `pyshim`).
/// - `Mutant`: runs a generated mutant inside the mutation sandbox (same isolation as `Probe`).
/// - `ParallelMutant`: runs a generated mutant inside a `1A` parallel Tier-1 sandbox worker
///   with inner concurrency/cache caps (`--runInBand --no-cache`, `-p no:xdist`, `-p=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunnerPhase {
    Baseline,
    Probe,
    Mutant,
    ParallelMutant,
}

impl RunnerPhase {
    fn is_mutation_or_probe(self) -> bool {
        matches!(self, Self::Probe | Self::Mutant | Self::ParallelMutant)
    }

    fn is_parallel_worker(self) -> bool {
        matches!(self, Self::ParallelMutant)
    }
}

/// Sanitizes extra pytest arguments against flag injection (`-o`, `-c`, `-p`, `--rootdir`, etc.).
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

fn canonicalize_clean_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .map(strip_windows_verbatim_prefix)
        .unwrap_or_else(|_| strip_windows_verbatim_prefix(path.to_path_buf()))
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn path_is_within_root(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let p = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let r = root
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let r_trimmed = r.trim_end_matches('\\');
        if p == r_trimmed {
            return true;
        }
        p.starts_with(&format!(r"{}\", r_trimmed))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}

fn same_canonical_dir(a: &Path, b: &Path) -> bool {
    let ca = canonicalize_clean_or_raw(a);
    let cb = canonicalize_clean_or_raw(b);
    #[cfg(windows)]
    {
        ca.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(
                cb.to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\'),
            )
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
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

/// Python runner environment wiring (PYTHONPATH + sandbox redirect vars).
pub(crate) struct PythonRunnerEnv {
    pub(crate) pythonpath: OsString,
    pub(crate) extra_envs: Vec<(&'static str, String)>,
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
/// and sets `REBUT_ORIG_REPO` and `REBUT_SANDBOX_REPO` so editable installs (`uv`, `pip -e .`,
/// `.pth`) always import mutated sandbox modules.
pub(crate) fn build_python_runner_env(
    run_root: &Path,
    config_root: &Path,
    preserve_existing_pythonpath: bool,
    sandbox: Option<&MutationSandbox>,
) -> PythonRunnerEnv {
    let (pyshim_dir, extra_envs) = if let Some(sb) = sandbox {
        (sb.pyshim_dir().map(Path::to_path_buf), sb.python_env_vars())
    } else if !same_canonical_dir(run_root, config_root) {
        let orig = canonicalize_clean_or_raw(config_root);
        let sand = canonicalize_clean_or_raw(run_root);
        let pyshim = infer_sibling_pyshim_dir(&sand);
        let envs = vec![
            ("REBUT_ORIG_REPO", orig.to_string_lossy().to_string()),
            ("REBUT_SANDBOX_REPO", sand.to_string_lossy().to_string()),
        ];
        (pyshim, envs)
    } else {
        (None, Vec::new())
    };

    let pythonpath = build_safe_pythonpath_with_pyshim(
        run_root,
        pyshim_dir.as_deref(),
        preserve_existing_pythonpath,
    );
    PythonRunnerEnv {
        pythonpath,
        extra_envs,
    }
}

pub(crate) fn apply_python_env(cmd: &mut Command, py_env: &PythonRunnerEnv) {
    cmd.env("PYTHONPATH", &py_env.pythonpath)
        .env("PYTHONDONTWRITEBYTECODE", "1");
    for (k, v) in &py_env.extra_envs {
        cmd.env(k, v);
    }
}

// ---------------------------------------------------------------------------
// Rust Tier-1 Helpers (Cargo 80-Crate Cache-Cliff Elimination & Targeting)
// ---------------------------------------------------------------------------

fn rewrite_dep_table_paths(
    deps_table: &mut toml::map::Map<String, toml::Value>,
    orig_manifest_dir: &Path,
    canon_orig_repo: &Path,
) -> bool {
    let mut changed = false;
    for (_, dep_val) in deps_table.iter_mut() {
        let Some(dep_tbl) = dep_val.as_table_mut() else {
            continue;
        };
        let Some(path_val) = dep_tbl.get_mut("path") else {
            continue;
        };
        let Some(raw_path) = path_val.as_str() else {
            continue;
        };
        if raw_path.trim().is_empty() || Path::new(raw_path).is_absolute() {
            continue;
        }
        let joined = orig_manifest_dir.join(raw_path);
        let resolved = fs::canonicalize(&joined)
            .map(strip_windows_verbatim_prefix)
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(lexical_normalize_path(&joined)));
        if !path_is_within_root(&resolved, canon_orig_repo) {
            *path_val = toml::Value::String(resolved.to_string_lossy().to_string());
            changed = true;
        }
    }
    changed
}

/// Rewrites relative `path = "../..."` dependencies inside a single `Cargo.toml` string ONLY
/// when the resolved path escapes outside `orig_repo_root`. Internal workspace/sibling crate
/// relative paths inside `orig_repo_root` remain relative so sandbox mutations are never bypassed.
///
/// Returns `Ok(Some(rewritten_toml))` if at least one external path was rewritten, or `Ok(None)`
/// when the manifest needs no modification.
pub(crate) fn rewrite_cargo_toml_paths_in_str(
    manifest_content: &str,
    orig_manifest_dir: &Path,
    orig_repo_root: &Path,
) -> Result<Option<String>, String> {
    let mut doc: toml::Value = toml::from_str(manifest_content)
        .map_err(|e| format!("Failed parsing Cargo.toml for path rewrite: {}", e))?;
    let Some(root_tbl) = doc.as_table_mut() else {
        return Ok(None);
    };

    let canon_orig_repo = canonicalize_clean_or_raw(orig_repo_root);
    let canon_orig_manifest = canonicalize_clean_or_raw(orig_manifest_dir);
    let mut changed = false;

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = root_tbl.get_mut(section).and_then(toml::Value::as_table_mut)
            && rewrite_dep_table_paths(tbl, &canon_orig_manifest, &canon_orig_repo)
        {
            changed = true;
        }
    }

    if let Some(ws_deps) = root_tbl
        .get_mut("workspace")
        .and_then(toml::Value::as_table_mut)
        .and_then(|ws| ws.get_mut("dependencies"))
        .and_then(toml::Value::as_table_mut)
        && rewrite_dep_table_paths(ws_deps, &canon_orig_manifest, &canon_orig_repo)
    {
        changed = true;
    }

    if let Some(targets) = root_tbl
        .get_mut("target")
        .and_then(toml::Value::as_table_mut)
    {
        for (_, target_cfg) in targets.iter_mut() {
            let Some(cfg_tbl) = target_cfg.as_table_mut() else {
                continue;
            };
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(tbl) = cfg_tbl.get_mut(section).and_then(toml::Value::as_table_mut)
                    && rewrite_dep_table_paths(tbl, &canon_orig_manifest, &canon_orig_repo)
                {
                    changed = true;
                }
            }
        }
    }

    if let Some(patches) = root_tbl.get_mut("patch").and_then(toml::Value::as_table_mut) {
        for (_, patch_source) in patches.iter_mut() {
            if let Some(tbl) = patch_source.as_table_mut()
                && rewrite_dep_table_paths(tbl, &canon_orig_manifest, &canon_orig_repo)
            {
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(None);
    }

    let rendered = toml::to_string(&doc)
        .map_err(|e| format!("Failed serializing rewritten Cargo.toml: {}", e))?;
    Ok(Some(rendered))
}

/// Walks `sandbox_root` and rewrites any `Cargo.toml` relative `path` dependency that escapes
/// `orig_repo` to its canonical (non-verbatim) path on disk, keeping all internal workspace
/// relative paths untouched.
pub(crate) fn rewrite_sandbox_cargo_toml_paths(
    sandbox_root: &Path,
    orig_repo: &Path,
) -> Result<usize, String> {
    let clean_sandbox = canonicalize_clean_or_raw(sandbox_root);
    let clean_orig = canonicalize_clean_or_raw(orig_repo);
    if same_canonical_dir(&clean_sandbox, &clean_orig) {
        return Ok(0);
    }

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
    let mut rewritten_files = 0usize;

    let walker = WalkDir::new(&clean_sandbox)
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

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                crate::diag::warn(
                    "sandbox",
                    format!(
                        "Error walking sandbox '{}' for Cargo.toml rewrite: {}",
                        clean_sandbox.display(),
                        e
                    ),
                );
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.file_name().to_string_lossy() != "Cargo.toml" {
            continue;
        }
        let manifest_path = entry.path();
        let Some(sandbox_manifest_dir) = manifest_path.parent() else {
            continue;
        };
        let Ok(rel_dir) = sandbox_manifest_dir.strip_prefix(&clean_sandbox) else {
            continue;
        };
        let orig_manifest_dir = clean_orig.join(rel_dir);
        let content = fs::read_to_string(manifest_path).map_err(|e| {
            format!(
                "Failed reading sandbox manifest '{}': {}",
                manifest_path.display(),
                e
            )
        })?;
        match rewrite_cargo_toml_paths_in_str(&content, &orig_manifest_dir, &clean_orig) {
            Ok(Some(rewritten)) => {
                write_file_replacing(manifest_path, &rewritten)?;
                rewritten_files += 1;
            }
            Ok(None) => {}
            Err(err) => {
                crate::diag::warn(
                    "sandbox",
                    format!(
                        "Skipping Cargo.toml rewrite for '{}': {}",
                        manifest_path.display(),
                        err
                    ),
                );
            }
        }
    }

    Ok(rewritten_files)
}

fn ensure_sandbox_cargo_paths_rewritten(sandbox_root: &Path, orig_repo: &Path) -> Result<(), String> {
    if same_canonical_dir(sandbox_root, orig_repo) {
        return Ok(());
    }
    let key = canonicalize_clean_or_raw(sandbox_root);
    let cache = REWRITTEN_CARGO_SANDBOXES.get_or_init(|| Mutex::new(HashSet::new()));
    {
        let guard = match cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.contains(&key) {
            return Ok(());
        }
    }
    let count = rewrite_sandbox_cargo_toml_paths(sandbox_root, orig_repo)?;
    if count > 0 {
        crate::diag::debug(
            "sandbox",
            format!(
                "Rewrote external Cargo.toml path dependencies in {} manifest(s) under {}",
                count,
                key.display()
            ),
        );
    }
    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.insert(key);
    Ok(())
}

fn read_cargo_config_build_rustflags(search_start: &Path, stop_root: &Path) -> Vec<String> {
    let clean_start = canonicalize_clean_or_raw(search_start);
    let clean_stop = canonicalize_clean_or_raw(stop_root);
    let mut cur = Some(clean_start.as_path());
    while let Some(dir) = cur {
        for fname in ["config.toml", "config"] {
            let cfg_path = dir.join(".cargo").join(fname);
            if cfg_path.is_file()
                && let Ok(raw) = fs::read_to_string(&cfg_path)
                && let Ok(val) = toml::from_str::<toml::Value>(&raw)
                && let Some(rf) = val.get("build").and_then(|b| b.get("rustflags"))
            {
                let parsed: Vec<String> = match rf {
                    toml::Value::Array(arr) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect(),
                    toml::Value::String(s) => {
                        s.split_whitespace().map(ToString::to_string).collect()
                    }
                    _ => Vec::new(),
                };
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        if same_canonical_dir(dir, &clean_stop) || !path_is_within_root(dir, &clean_stop) {
            break;
        }
        cur = dir.parent();
    }
    Vec::new()
}

/// Constructs `CARGO_ENCODED_RUSTFLAGS` for sandbox/warmup/probe/mutant runs by preserving:
/// 1. existing `CARGO_ENCODED_RUSTFLAGS` (split on `\x1f`), else
/// 2. existing `RUSTFLAGS` (whitespace-split), else
/// 3. `build.rustflags` from the nearest `.cargo/config.toml` or `.cargo/config`,
///
/// and appends `--cap-lints=allow`, joined by `\x1f`.
pub(crate) fn build_cargo_encoded_rustflags_from(
    search_start: &Path,
    stop_root: &Path,
    existing_encoded: Option<&str>,
    existing_rustflags: Option<&str>,
) -> String {
    let mut flags: Vec<String> = if let Some(enc) = existing_encoded.filter(|s| !s.is_empty()) {
        enc.split('\x1f')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else if let Some(rf) = existing_rustflags.filter(|s| !s.trim().is_empty()) {
        rf.split_whitespace().map(ToString::to_string).collect()
    } else {
        read_cargo_config_build_rustflags(search_start, stop_root)
    };

    if flags.last().map(String::as_str) != Some("--cap-lints=allow") {
        flags.push("--cap-lints=allow".to_string());
    }
    flags.join("\x1f")
}

pub(crate) fn build_cargo_encoded_rustflags(search_start: &Path, stop_root: &Path) -> String {
    let existing_encoded = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
    let existing_rustflags = std::env::var("RUSTFLAGS").ok();
    build_cargo_encoded_rustflags_from(
        search_start,
        stop_root,
        existing_encoded.as_deref(),
        existing_rustflags.as_deref(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RustCargoTestPlan {
    pub(crate) cwd: PathBuf,
    pub(crate) manifest_dir: PathBuf,
    pub(crate) package_name: Option<String>,
    pub(crate) target_args: Vec<String>,
    pub(crate) selector: Option<String>,
}

impl RustCargoTestPlan {
    pub(crate) fn build_test_args(&self) -> Vec<String> {
        let mut args = vec!["test".to_string(), "--quiet".to_string()];
        if let Some(ref pkg) = self.package_name {
            args.push("-p".to_string());
            args.push(pkg.clone());
        }
        args.extend(self.target_args.iter().cloned());
        if let Some(ref sel) = self.selector {
            args.push(sel.clone());
        }
        args
    }

    pub(crate) fn build_warmup_args(&self) -> Vec<String> {
        let mut args = vec!["test".to_string(), "--no-run".to_string()];
        if let Some(ref pkg) = self.package_name {
            args.push("-p".to_string());
            args.push(pkg.clone());
        }
        args.extend(self.target_args.iter().cloned());
        args
    }
}

fn normalize_manifest_rel(p: &str) -> String {
    let norm = p.replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

fn find_nearest_cargo_manifest_dir(run_root: &Path, safe_file_rel: &str) -> Option<PathBuf> {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let file_abs = clean_root.join(safe_file_rel);
    let mut cur = file_abs.parent();
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        if same_canonical_dir(dir, &clean_root) || !path_is_within_root(dir, &clean_root) {
            break;
        }
        cur = dir.parent();
    }
    if clean_root.join("Cargo.toml").is_file() {
        Some(clean_root)
    } else {
        None
    }
}

fn find_enclosing_workspace_root(manifest_dir: &Path, run_root: &Path) -> Option<PathBuf> {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let mut cur = Some(manifest_dir);
    while let Some(dir) = cur {
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file()
            && let Ok(raw) = fs::read_to_string(&cargo_toml)
            && let Ok(doc) = toml::from_str::<toml::Value>(&raw)
            && doc.get("workspace").is_some()
        {
            return Some(dir.to_path_buf());
        }
        if same_canonical_dir(dir, &clean_root) || !path_is_within_root(dir, &clean_root) {
            break;
        }
        cur = dir.parent();
    }
    None
}

fn resolve_rust_target_args(
    manifest_dir: &Path,
    manifest_doc: Option<&toml::Value>,
    pkg_name: Option<&str>,
    rel_to_manifest: &str,
) -> Vec<String> {
    let norm_rel = normalize_manifest_rel(rel_to_manifest);

    // 1. Explicit [[test]] match in Cargo.toml
    if let Some(tests_arr) = manifest_doc
        .and_then(|d| d.get("test"))
        .and_then(toml::Value::as_array)
    {
        for entry in tests_arr {
            let Some(name) = entry.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let explicit_path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .map(normalize_manifest_rel);
            let default_path = format!("tests/{}.rs", name);
            if explicit_path.as_deref() == Some(norm_rel.as_str()) || norm_rel == default_path {
                return vec!["--test".to_string(), name.to_string()];
            }
        }
    }

    // 2. Conventional integration tests: `tests/<stem>.rs` or `tests/<subdir>/main.rs`
    if let Some(after_tests) = norm_rel.strip_prefix("tests/") {
        if !after_tests.contains('/') {
            if let Some(stem) = Path::new(after_tests).file_stem().and_then(|s| s.to_str()) {
                return vec!["--test".to_string(), stem.to_string()];
            }
        } else if let Some(subdir) = after_tests.strip_suffix("/main.rs")
            && !subdir.contains('/')
            && !subdir.is_empty()
        {
            return vec!["--test".to_string(), subdir.to_string()];
        }
    }

    // 3. Explicit [[bin]] match in Cargo.toml
    let bins_arr = manifest_doc
        .and_then(|d| d.get("bin"))
        .and_then(toml::Value::as_array);
    if let Some(bins) = bins_arr {
        for entry in bins {
            let Some(name) = entry.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let explicit_path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .map(normalize_manifest_rel);
            if explicit_path.as_deref() == Some(norm_rel.as_str()) {
                return vec!["--bin".to_string(), name.to_string()];
            }
        }
    }

    // 4. Conventional extra binaries: `src/bin/<stem>.rs` or `src/bin/<dir>/main.rs`
    if let Some(after_bin) = norm_rel.strip_prefix("src/bin/") {
        if !after_bin.contains('/') {
            if let Some(stem) = Path::new(after_bin).file_stem().and_then(|s| s.to_str()) {
                return vec!["--bin".to_string(), stem.to_string()];
            }
        } else if let Some(subdir) = after_bin.strip_suffix("/main.rs")
            && !subdir.contains('/')
            && !subdir.is_empty()
        {
            return vec!["--bin".to_string(), subdir.to_string()];
        }
    }

    let has_lib = manifest_doc.and_then(|d| d.get("lib")).is_some()
        || manifest_dir.join("src").join("lib.rs").is_file();

    let primary_bin_name = bins_arr
        .and_then(|bins| {
            bins.iter()
                .find(|entry| {
                    entry
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .map(normalize_manifest_rel)
                        .as_deref()
                        == Some("src/main.rs")
                })
                .and_then(|e| e.get("name"))
                .and_then(toml::Value::as_str)
                .map(ToString::to_string)
        })
        .or_else(|| {
            if manifest_dir.join("src").join("main.rs").is_file() {
                pkg_name.map(ToString::to_string)
            } else {
                None
            }
        })
        .or_else(|| {
            bins_arr.and_then(|bins| {
                bins.first()
                    .and_then(|e| e.get("name"))
                    .and_then(toml::Value::as_str)
                    .map(ToString::to_string)
            })
        });

    // 5. `src/main.rs` always targets the binary (even in mixed lib+bin crates)
    if norm_rel == "src/main.rs"
        && let Some(bin_name) = primary_bin_name
    {
        return vec!["--bin".to_string(), bin_name];
    }

    // 6. Library target if the crate actually defines a `[lib]` or `src/lib.rs`
    if has_lib {
        return vec!["--lib".to_string()];
    }

    // 7. Bin-only crate (no `[lib]` / `src/lib.rs`) — use `--bin <name>` so Cargo never fails with
    //    `no library targets found`
    if let Some(bin_name) = primary_bin_name {
        return vec!["--bin".to_string(), bin_name];
    }

    Vec::new()
}

pub(crate) fn is_safe_rust_selector(selector: &str) -> bool {
    !selector.is_empty()
        && !selector.starts_with('-')
        && selector
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-'))
}

pub(crate) fn build_rust_cargo_test_plan(
    run_root: &Path,
    safe_file_rel: &str,
    selector_part: &str,
) -> RustCargoTestPlan {
    let clean_root = strip_windows_verbatim_prefix(run_root.to_path_buf());
    let selector = if is_safe_rust_selector(selector_part) {
        Some(selector_part.to_string())
    } else {
        None
    };

    let Some(manifest_dir) = find_nearest_cargo_manifest_dir(&clean_root, safe_file_rel) else {
        return RustCargoTestPlan {
            cwd: clean_root.clone(),
            manifest_dir: clean_root,
            package_name: None,
            target_args: Vec::new(),
            selector,
        };
    };

    let manifest_doc = fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .ok()
        .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok());
    let pkg_name = manifest_doc
        .as_ref()
        .and_then(|d| d.get("package"))
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
        .map(ToString::to_string);

    let workspace_root = find_enclosing_workspace_root(&manifest_dir, &clean_root);
    let (cwd, package_name) = match workspace_root {
        Some(ws_root) => (ws_root, pkg_name.clone()),
        None => (manifest_dir.clone(), None),
    };

    let file_abs = clean_root.join(safe_file_rel);
    let rel_to_manifest = file_abs
        .strip_prefix(&manifest_dir)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| safe_file_rel.to_string());

    let target_args = resolve_rust_target_args(
        &manifest_dir,
        manifest_doc.as_ref(),
        pkg_name.as_deref(),
        &rel_to_manifest,
    );

    RustCargoTestPlan {
        cwd,
        manifest_dir,
        package_name,
        target_args,
        selector,
    }
}

/// Detects when `cargo test` executed 0 tests across all executed test suites.
///
/// Ignores `Doc-tests ...` `running 0 tests` suites when unit/integration suites ran >0 tests,
/// and returns `true` when total executed tests == 0.
pub(crate) fn rust_output_ran_zero_tests(output: &str) -> bool {
    let mut in_doctests = false;
    let mut saw_any_running = false;
    let mut any_total = 0usize;
    let mut saw_non_doc_running = false;
    let mut non_doc_total = 0usize;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Doc-tests ") {
            in_doctests = true;
            continue;
        }
        if trimmed.starts_with("Running ") {
            in_doctests = false;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("running ")
            && let Some(count_str) = rest
                .strip_suffix(" tests")
                .or_else(|| rest.strip_suffix(" test"))
            && let Ok(count) = count_str.trim().parse::<usize>()
        {
            saw_any_running = true;
            any_total = any_total.saturating_add(count);
            if !in_doctests {
                saw_non_doc_running = true;
                non_doc_total = non_doc_total.saturating_add(count);
            }
        }
    }

    if saw_non_doc_running {
        non_doc_total == 0 && any_total == 0
    } else if saw_any_running {
        any_total == 0
    } else {
        false
    }
}

fn prep_runner_cmd(cmd: &mut Command, runners_cfg: &RunnersConfig) {
    if runners_cfg.sandbox {
        apply_sandbox_env_allowlist(cmd, &runners_cfg.sandbox_env_allowlist);
    }
}

pub(crate) fn resolve_rust_mut_target_dir(
    orig_repo: &Path,
    target_dir_override: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = target_dir_override {
        return strip_windows_verbatim_prefix(dir.to_path_buf());
    }
    if let Some(env_override) = std::env::var_os("REBUT_CARGO_MUT_TARGET_DIR")
        && !env_override.is_empty()
    {
        return strip_windows_verbatim_prefix(PathBuf::from(env_override));
    }
    if let Some(state_dir) = rebut_state_dir(orig_repo) {
        return strip_windows_verbatim_prefix(state_dir.join("mut_target"));
    }
    strip_windows_verbatim_prefix(
        rebut_os_cache_dir()
            .join("mut_target")
            .join(repo_cache_key(orig_repo)),
    )
}

pub(crate) fn resolve_rust_mut_target_lock_path(orig_repo: &Path, mut_target: &Path) -> PathBuf {
    if let Some(state_dir) = rebut_state_dir(orig_repo) {
        let clean_state = strip_windows_verbatim_prefix(state_dir);
        if mut_target.starts_with(&clean_state) {
            return clean_state.join(".cargo_mut_target.lock");
        }
    }
    let stem = mut_target
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("mut_target");
    match mut_target.parent() {
        Some(parent) => parent.join(format!("{}.lock", stem)),
        None => rebut_os_cache_dir()
            .join("mut_target")
            .join(format!("{}.lock", repo_cache_key(orig_repo))),
    }
}

/// Refreshes sandbox `.rs` file mtimes so Cargo cannot reuse a stale mutated binary left in
/// `mut_target/debug` from a prior mutation run while preserving cached registry dependencies.
pub(crate) fn refresh_sandbox_rs_mtimes(run_root: &Path, orig_repo: &Path) {
    if same_canonical_dir(run_root, orig_repo) {
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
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
    let Some(safe_file_rel) = sanitize_repo_relative_path(run_root, file_part) else {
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
    let lock_path = resolve_rust_mut_target_lock_path(orig_repo, &mut_target);
    if let Err(e) = fs::create_dir_all(&mut_target) {
        return (
            false,
            1,
            format!(
                "Failed to create Cargo mutation target dir '{}': {}",
                mut_target.display(),
                e
            ),
        );
    }

    let encoded_rustflags = build_cargo_encoded_rustflags(&plan.manifest_dir, run_root);

    // CRITICAL: Acquire per-repo Cargo lock BEFORE starting the execution timer!
    let cargo_lock_timeout_ms = runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
    let _cargo_lock = match FileLockGuard::try_acquire_at_path_with_stale(
        lock_path,
        std::time::Duration::from_millis(cargo_lock_timeout_ms),
        std::time::Duration::from_secs(600),
    ) {
        Ok(guard) => guard,
        Err(err) => {
            return (
                false,
                1,
                format!("Failed to acquire Cargo mutation target lock: {}", err),
            );
        }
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

#[derive(Debug)]
pub(crate) struct CompiledRustTestBin {
    pub executable: PathBuf,
    pub deps_dir: PathBuf,
    pub manifest_dir: PathBuf,
    pub filter_args: Vec<String>,
}

impl Drop for CompiledRustTestBin {
    fn drop(&mut self) {
        if crate::diag::keep_sandbox() {
            return;
        }
        for attempt in 0u64..5 {
            match fs::remove_file(&self.executable) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    let retryable = {
                        #[cfg(windows)]
                        {
                            e.kind() == std::io::ErrorKind::PermissionDenied
                                || matches!(e.raw_os_error(), Some(5) | Some(32))
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = e;
                            false
                        }
                    };
                    if retryable && attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum RustSchemataCompileFailure {
    CompileFailed(String),
    AmbiguousOrMissingExecutable(String),
    CompileTimeout(String),
    InfraError(String),
}

fn artifact_matches_cargo_plan(
    target_args: &[String],
    kinds: &[String],
    target_name: &str,
) -> bool {
    if target_args.is_empty() {
        return true;
    }
    if target_args.len() == 1 && target_args[0] == "--lib" {
        return kinds.iter().any(|k| {
            matches!(
                k.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        });
    }
    if target_args.len() == 2 {
        match target_args[0].as_str() {
            "--test" => return target_name == target_args[1] && kinds.iter().any(|k| k == "test"),
            "--bin" => return target_name == target_args[1] && kinds.iter().any(|k| k == "bin"),
            _ => {}
        }
    }
    false
}

/// Compiles a Rust schemata source once via `cargo test --no-run --message-format=json`,
/// locates the unique matching test binary, copies it to a run-local path inside `sandbox_root`
/// while holding `<mut_target>.lock` (eliminating Windows `LNK1104` / cross-process races),
/// and releases the Cargo lock before returning.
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
    let Some(safe_file_rel) = sanitize_repo_relative_path(sandbox_root, file_part) else {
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
    let lock_path = resolve_rust_mut_target_lock_path(orig_repo, &mut_target);
    if let Err(e) = fs::create_dir_all(&mut_target) {
        return Err(RustSchemataCompileFailure::InfraError(format!(
            "Failed to create Cargo mutation target dir '{}': {}",
            mut_target.display(),
            e
        )));
    }

    let encoded_rustflags = build_cargo_encoded_rustflags(&plan.manifest_dir, sandbox_root);
    let compile_timeout_ms = runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
    let _cargo_lock = FileLockGuard::try_acquire_at_path_with_stale(
        lock_path,
        std::time::Duration::from_millis(compile_timeout_ms),
        std::time::Duration::from_secs(600),
    )
    .map_err(|err| {
        RustSchemataCompileFailure::InfraError(format!(
            "Failed to acquire Cargo mutation target lock: {}",
            err
        ))
    })?;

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
        let exe_path = strip_windows_verbatim_prefix(PathBuf::from(exe_str));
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
    let seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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
    cmd.current_dir(&bin.manifest_dir)
        .args(&bin.filter_args)
        .env("CARGO_MANIFEST_DIR", &bin.manifest_dir)
        .env("RUST_TEST_THREADS", "1")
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
        || super::process::is_safe_sandbox_env_key(dyn_var, &runners_cfg.sandbox_env_allowlist);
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
        || (lower.contains("gcc") && lower.contains("executable file not found"))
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

#[derive(Debug, Clone, PartialEq, Eq)]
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
        && !trimmed.contains('\0')
        && !trimmed.contains('\r')
        && !trimmed.contains('\n')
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

fn extract_rebut_compile_sources(repo_path: &Path, safe_file_rel: &str) -> Vec<String> {
    let mut extra = Vec::new();
    let test_path = repo_path.join(safe_file_rel);
    let Ok(content) = fs::read_to_string(&test_path) else {
        return extra;
    };
    for line in content.lines().take(30) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("// REBUT_COMPILE:") {
            for tok in rest.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                if !tok.is_empty()
                    && let Some(safe) = sanitize_repo_relative_path(repo_path, tok)
                {
                    extra.push(safe);
                }
            }
        }
    }
    extra
}

fn resolve_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(bin_name);
        if direct.is_file() {
            return Some(direct);
        }
        #[cfg(windows)]
        if Path::new(bin_name).extension().is_none() {
            for suffix in [".exe", ".cmd", ".bat"] {
                let cand = dir.join(format!("{}{}", bin_name, suffix));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn build_resolved_command(prog: &str, args: &[String]) -> Command {
    let prog_path = Path::new(prog);
    let resolved = if prog_path.is_file() {
        prog_path.to_path_buf()
    } else if prog.contains('/') || prog.contains('\\') {
        #[cfg(windows)]
        {
            let mut found = None;
            for suffix in [".exe", ".cmd", ".bat"] {
                let cand = PathBuf::from(format!("{}{}", prog, suffix));
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
            found.unwrap_or_else(|| prog_path.to_path_buf())
        }
        #[cfg(not(windows))]
        {
            prog_path.to_path_buf()
        }
    } else {
        resolve_on_path(prog).unwrap_or_else(|| prog_path.to_path_buf())
    };

    #[cfg(windows)]
    if resolved
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    {
        let mut c = Command::new("cmd");
        c.arg("/c").arg(&resolved).args(args);
        return c;
    }
    let mut c = Command::new(&resolved);
    c.args(args);
    c
}

fn split_shell_like_args(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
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

fn resolve_java_tool(tool: &str) -> String {
    let exe_name = if cfg!(windows) {
        format!("{}.exe", tool)
    } else {
        tool.to_string()
    };
    if let Some(jh) = std::env::var_os("JAVA_HOME") {
        let p = PathBuf::from(jh).join("bin").join(&exe_name);
        if p.is_file() {
            return p.to_string_lossy().to_string();
        }
    }
    if let Some(p) = resolve_on_path(tool) {
        return p.to_string_lossy().to_string();
    }
    let std_roots: &[&str] = if cfg!(windows) {
        &[
            r"C:\Java",
            r"C:\Program Files\Java",
            r"C:\Program Files\Eclipse Adoptium",
        ]
    } else {
        &["/usr/lib/jvm", "/Library/Java/JavaVirtualMachines"]
    };
    for base in std_roots {
        if let Ok(entries) = fs::read_dir(base) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            for d in dirs.into_iter().rev() {
                let direct = d.join("bin").join(&exe_name);
                if direct.is_file() {
                    return direct.to_string_lossy().to_string();
                }
                let mac_home = d.join("Contents").join("Home").join("bin").join(&exe_name);
                if mac_home.is_file() {
                    return mac_home.to_string_lossy().to_string();
                }
            }
        }
    }
    tool.to_string()
}

fn find_csproj_near_root(run_root: &Path) -> Option<PathBuf> {
    for entry in WalkDir::new(run_root)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("csproj"))
        {
            return Some(entry.path().to_path_buf());
        }
    }
    None
}

fn resolve_go_bin() -> String {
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
// Main Runner Entrypoints
// ---------------------------------------------------------------------------

/// Converts a Python test file path (e.g. `tests/template_tests/filter_tests/test_floatformat.py`)
/// plus optional selector (`FloatformatTests::test_zero`) into a Django `tests/runtests.py`
/// dotted test label (e.g. `template_tests.filter_tests.test_floatformat.FloatformatTests.test_zero`).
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

/// Executes the configured language test runner (backwards-compatible wrapper for callers that
/// do not yet pass explicit `RunnerPhase` and `Option<&MutationSandbox>`).
#[allow(dead_code)]
pub(crate) fn run_test_runner_with_config(
    run_root: &Path,
    config_root: &Path,
    test_target: &str,
    extra_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
) -> (bool, i32, String) {
    let inferred_phase = if same_canonical_dir(run_root, config_root) {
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
        inferred_phase,
        None,
    )
}

fn custom_runner_for_ext<'a>(runners_cfg: &'a RunnersConfig, ext: &str) -> Option<&'a str> {
    let lang_key = match ext {
        "py" => "python",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" | "jsx" | "mts" | "cts" => "typescript",
        "java" => "java",
        "cs" => "csharp",
        "c" => "c",
        "cpp" | "cc" | "cxx" => "cpp",
        "go" => "go",
        "rs" => "rust",
        _ => ext,
    };
    runners_cfg
        .custom
        .get(lang_key)
        .or_else(|| runners_cfg.custom.get(ext))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}

pub(crate) fn has_custom_runner_for_test_target(
    runners_cfg: &RunnersConfig,
    test_target: &str,
) -> bool {
    let file_part = test_target.trim().split("::").next().unwrap_or(test_target);
    let ext = Path::new(file_part)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py")
        .to_ascii_lowercase();
    custom_runner_for_ext(runners_cfg, &ext).is_some()
}

/// Returns `true` when `test_target` resolves to local `vitest` (`node_modules/.bin/vitest`),
/// which shares junctioned `orig_repo/node_modules/.vite` across `MutationSandbox` copies and
/// therefore stays sequential in `1A` to preserve 0-byte live-tree isolation.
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

/// Result of `run_batched_impact_tests`, distinguishing true single-process batched runs from
/// sequential per-file executions so callers never re-run already-isolated failures twice.
pub(crate) enum BatchedImpactOutcome {
    Batched {
        passed: bool,
        exit_code: i32,
        output: String,
    },
    Sequential(Vec<(String, bool, i32, String, u64)>),
}

#[allow(clippy::too_many_arguments)]
fn run_sequential_impact_files(
    run_root: &Path,
    config_root: &Path,
    lang: &str,
    safe_files: &[String],
    runners_cfg: &RunnersConfig,
    eff_timeout: u64,
    sandbox: Option<&MutationSandbox>,
) -> BatchedImpactOutcome {
    let started = std::time::Instant::now();
    let mut out: Vec<(String, bool, i32, String, u64)> = Vec::with_capacity(safe_files.len());
    // Deduplicate identical Rust `--lib` / `--bin` invocations within the same crate so editing
    // multiple `.rs` files never runs `cargo test --lib` 5x redundantly!
    type RustPlanCache =
        std::collections::HashMap<(PathBuf, Vec<String>), (bool, i32, String, u64)>;
    let mut rust_plan_cache: RustPlanCache = RustPlanCache::new();

    for tf in safe_files {
        if lang == "rust" && !has_custom_runner_for_test_target(runners_cfg, tf) {
            let plan = build_rust_cargo_test_plan(run_root, tf, "");
            if plan.selector.is_none()
                && !plan.target_args.is_empty()
                && plan.target_args[0] != "--test"
            {
                let key = (plan.manifest_dir.clone(), plan.target_args.clone());
                if let Some((ok, code, msg, _)) = rust_plan_cache.get(&key) {
                    out.push((tf.clone(), *ok, *code, msg.clone(), 0));
                    continue;
                }
                let rem = eff_timeout.saturating_sub(started.elapsed().as_millis() as u64);
                if rem == 0 {
                    out.push((
                        tf.clone(),
                        false,
                        124,
                        format!("Impact test budget exhausted ({}ms)", eff_timeout),
                        0,
                    ));
                    continue;
                }
                let t0 = std::time::Instant::now();
                let (ok, code, msg) = run_test_runner_with_phase(
                    run_root,
                    config_root,
                    tf,
                    None,
                    runners_cfg,
                    Some(rem),
                    RunnerPhase::Baseline,
                    sandbox,
                );
                let dur = t0.elapsed().as_millis() as u64;
                rust_plan_cache.insert(key, (ok, code, msg.clone(), dur));
                out.push((tf.clone(), ok, code, msg, dur));
                continue;
            }
        }

        let rem = eff_timeout.saturating_sub(started.elapsed().as_millis() as u64);
        if rem == 0 {
            out.push((
                tf.clone(),
                false,
                124,
                format!("Impact test budget exhausted ({}ms)", eff_timeout),
                0,
            ));
            continue;
        }
        let t0 = std::time::Instant::now();
        let (ok, code, msg) = run_test_runner_with_phase(
            run_root,
            config_root,
            tf,
            None,
            runners_cfg,
            Some(rem),
            RunnerPhase::Baseline,
            sandbox,
        );
        let dur = t0.elapsed().as_millis() as u64;
        out.push((tf.clone(), ok, code, msg, dur));
    }
    BatchedImpactOutcome::Sequential(out)
}

/// Executes up to N sibling/caller impact test files in a single batched process per language
/// inside the hoisted `MutationSandbox` (`pytest -- t1 t2`, `node --test t1 t2`,
/// `vitest run t1 t2`, `jest --runTestsByPath t1 t2`, `cargo test --quiet --test a --test b`),
/// falling back cleanly to deduplicated sequential runs when needed.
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

    let first_ext = Path::new(&safe_files[0])
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let eff_timeout = if lang == "rust"
        && !has_custom_runner_for_test_target(runners_cfg, &safe_files[0])
        && !resolve_rust_mut_target_dir(config_root, None)
            .join("debug")
            .exists()
    {
        timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS)
    } else {
        timeout_ms
    };

    if safe_files.len() == 1 || custom_runner_for_ext(runners_cfg, &first_ext).is_some() {
        return run_sequential_impact_files(
            run_root,
            config_root,
            lang,
            &safe_files,
            runners_cfg,
            eff_timeout,
            sandbox,
        );
    }

    match lang {
        "python" if !run_root.join("tests").join("runtests.py").is_file() => {
            let py_bin = resolve_python_bin(run_root, config_root);
            let py_env = build_python_runner_env(run_root, config_root, true, sandbox);
            let run_pytest = |noconftest: bool| -> (bool, i32, String) {
                let mut args: Vec<String> = vec![
                    "-B".to_string(),
                    "-m".to_string(),
                    "pytest".to_string(),
                    "-q".to_string(),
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
                run_cmd_with_timeout(&mut cmd, eff_timeout)
            };
            let first = run_pytest(false);
            let (passed, exit_code, output) =
                if !first.0 && first.2.contains("PluginValidationError") {
                    run_pytest(true)
                } else {
                    first
                };
            BatchedImpactOutcome::Batched {
                passed,
                exit_code,
                output,
            }
        }
        "javascript" | "typescript" => {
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

            // Batch vitest/jest when all files share the same local runner & cwd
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
                return BatchedImpactOutcome::Batched {
                    passed,
                    exit_code,
                    output,
                };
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
                cmd.arg("--test").args(&safe_files).current_dir(run_root);
                let (passed, exit_code, output) = run_cmd_with_timeout(&mut cmd, eff_timeout);
                return BatchedImpactOutcome::Batched {
                    passed,
                    exit_code,
                    output,
                };
            }

            run_sequential_impact_files(
                run_root,
                config_root,
                lang,
                &safe_files,
                runners_cfg,
                eff_timeout,
                sandbox,
            )
        }
        "rust" => {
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
            if same_manifest && all_explicit_integration {
                let use_isolated_target = !same_canonical_dir(run_root, config_root);
                if use_isolated_target
                    && let Err(err) = ensure_sandbox_cargo_paths_rewritten(run_root, config_root)
                {
                    return BatchedImpactOutcome::Batched {
                        passed: false,
                        exit_code: crate::mutation_gate::process::SPAWN_ERROR_EXIT_CODE,
                        output: err,
                    };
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
                    let mut_target = resolve_rust_mut_target_dir(config_root, None);
                    let lock_path = resolve_rust_mut_target_lock_path(config_root, &mut_target);
                    if let Err(e) = fs::create_dir_all(&mut_target) {
                        return BatchedImpactOutcome::Batched {
                            passed: false,
                            exit_code: crate::mutation_gate::process::SPAWN_ERROR_EXIT_CODE,
                            output: format!(
                                "Failed to create Cargo mutation target dir '{}': {}",
                                mut_target.display(),
                                e
                            ),
                        };
                    }
                    let cargo_lock_timeout_ms =
                        runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
                    let guard = match FileLockGuard::try_acquire_at_path_with_stale(
                        lock_path,
                        std::time::Duration::from_millis(cargo_lock_timeout_ms),
                        std::time::Duration::from_secs(600),
                    ) {
                        Ok(g) => g,
                        Err(err) => {
                            return BatchedImpactOutcome::Batched {
                                passed: false,
                                exit_code: crate::mutation_gate::process::SPAWN_ERROR_EXIT_CODE,
                                output: format!("Failed to acquire Cargo mutation target lock: {}", err),
                            };
                        }
                    };
                    if mut_target.join("debug").exists() {
                        ensure_sandbox_rs_mtimes_refreshed_once(run_root, config_root);
                    }
                    cmd.env("CARGO_TARGET_DIR", &mut_target);
                    Some(guard)
                } else {
                    None
                };
                let (passed, exit_code, output) = run_cmd_with_timeout(&mut cmd, eff_timeout);
                return BatchedImpactOutcome::Batched {
                    passed,
                    exit_code,
                    output,
                };
            }

            run_sequential_impact_files(
                run_root,
                config_root,
                lang,
                &safe_files,
                runners_cfg,
                eff_timeout,
                sandbox,
            )
        }
        _ => run_sequential_impact_files(
            run_root,
            config_root,
            lang,
            &safe_files,
            runners_cfg,
            eff_timeout,
            sandbox,
        ),
    }
}

/// Phase- and sandbox-aware test runner entrypoint.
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
    let parallel_worker = phase.is_parallel_worker();
    let trimmed_target = test_target.trim();
    let mut parts = trimmed_target.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed_target);
    let selector_part = parts.next().unwrap_or("");
    let unsafe_selector = selector_part.contains("..")
        || selector_part.contains('\0')
        || selector_part.contains('\r')
        || selector_part.contains('\n');
    let Some(safe_file_rel) = sanitize_repo_relative_path(run_root, file_part) else {
        return (
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        );
    };
    if trimmed_target.starts_with('-') || unsafe_selector {
        return (
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        );
    }

    let ext = Path::new(&safe_file_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py")
        .to_lowercase();

    let timeout_for = |default_ms: u64| -> u64 {
        timeout_override_ms.unwrap_or_else(|| {
            default_ms.clamp(runners_cfg.min_timeout_ms, runners_cfg.max_timeout_ms)
        })
    };

    // 1. Honor explicit [runners.custom] overrides configured in rebut.toml
    if let Some(tmpl) = custom_runner_for_ext(runners_cfg, &ext) {
        let lang_key = if ext == "py" { "python" } else { ext.as_str() };
        let tokens = split_shell_like_args(tmpl);
        if let Some((prog, raw_args)) = tokens.split_first() {
            let is_unsafe_interp = |s: &str| {
                s.chars()
                    .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$'))
            };
            if is_unsafe_interp(&safe_file_rel) || is_unsafe_interp(selector_part) {
                return (
                    false,
                    1,
                    "Security boundary violation: rejected unsafe placeholder substitution"
                        .to_string(),
                );
            }
            let module_dotted = python_file_to_dotted_module(
                &safe_file_rel,
                selector_part,
                tmpl.contains("runtests.py"),
            );
            let mut final_args: Vec<String> = Vec::with_capacity(raw_args.len() + 2);
            let mut substituted_test = false;
            for arg in raw_args {
                if arg.contains("{test}")
                    || arg.contains("{file}")
                    || arg.contains("{selector}")
                    || arg.contains("{module}")
                {
                    substituted_test = true;
                }
                final_args.push(
                    arg.replace("{test}", trimmed_target)
                        .replace("{file}", &safe_file_rel)
                        .replace("{selector}", selector_part)
                        .replace("{module}", &module_dotted),
                );
            }
            if !substituted_test {
                final_args.push(trimmed_target.to_string());
            }
            let mut cmd = build_resolved_command(prog, &final_args);
            prep_runner_cmd(&mut cmd, runners_cfg);
            cmd.current_dir(run_root);
            if lang_key == "python" {
                let py_env = build_python_runner_env(run_root, config_root, true, sandbox);
                apply_python_env(&mut cmd, &py_env);
            }
            return run_cmd_with_timeout(&mut cmd, timeout_for(runners_cfg.min_timeout_ms));
        }
    }

    match ext.as_str() {
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "mts" | "cts" => {
            let to_ms = timeout_for(runners_cfg.min_timeout_ms);
            let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx" | "mts" | "cts");
            if let Some(mut plan) =
                build_js_ts_runner_plan(run_root, &safe_file_rel, selector_part, is_ts)
            {
                if parallel_worker && plan.runner_name == "jest" {
                    plan.args.splice(
                        0..0,
                        ["--runInBand".to_string(), "--no-cache".to_string()],
                    );
                }
                let mut c = build_resolved_command(&plan.bin.to_string_lossy(), &plan.args);
                prep_runner_cmd(&mut c, runners_cfg);
                c.current_dir(&plan.cwd);
                run_cmd_with_timeout(&mut c, to_ms)
            } else {
                let test_txt =
                    fs::read_to_string(run_root.join(&safe_file_rel)).unwrap_or_default();
                let uses_node_test = test_txt.contains("node:test");
                let mut c = Command::new("node");
                prep_runner_cmd(&mut c, runners_cfg);
                if uses_node_test {
                    c.arg("--test");
                    if is_safe_node_selector(selector_part) {
                        c.arg(format!("--test-name-pattern={}", selector_part.trim()));
                    }
                }
                c.arg(&safe_file_rel).current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            }
        }
        "c" | "cpp" | "cc" | "cxx" => {
            // Tier-2 C/C++: single-file direct compiler harness (CMake/Meson projects configure
            // `[runners.custom]` explicitly — auto-running stale `build/CTestTestfile.cmake`
            // without re-compiling mutated sources is intentionally avoided).
            let extra_sources = extract_rebut_compile_sources(run_root, &safe_file_rel);
            let tmp_seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
            let out_exe = std::env::temp_dir().join(format!(
                "rebut_c_test_{}_{}{}",
                std::process::id(),
                tmp_seq,
                exe_suffix
            ));
            let preferred = if ext == "c" {
                ["clang", "gcc"]
            } else {
                ["clang++", "g++"]
            };
            let compiler_bin = preferred
                .iter()
                .find_map(|c| resolve_on_path(c))
                .map(|p| p.to_string_lossy().to_string());

            let mut compile_cmd = if let Some(bin) = compiler_bin {
                let mut c = Command::new(bin);
                c.args(["-O0", "-I."]);
                c
            } else {
                let py_bin = resolve_python_bin(run_root, config_root);
                let subcmd = if ext == "c" { "cc" } else { "c++" };
                let mut c = Command::new(py_bin);
                c.args(["-m", "ziglang", subcmd, "-O0", "-I."]);
                c
            };
            prep_runner_cmd(&mut compile_cmd, runners_cfg);

            let mut inc_dirs: Vec<String> = Vec::new();
            for src in &extra_sources {
                if let Some(p) = Path::new(src)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    let d = p.to_string_lossy().replace('\\', "/");
                    if !inc_dirs.contains(&d) {
                        inc_dirs.push(d);
                    }
                }
            }
            for d in &inc_dirs {
                compile_cmd.arg(format!("-I{}", d));
            }
            compile_cmd.arg(&safe_file_rel);
            for src in &extra_sources {
                compile_cmd.arg(src);
            }
            compile_cmd
                .arg("-o")
                .arg(&out_exe)
                .current_dir(run_root);
            let comp_res = run_cmd_with_timeout(&mut compile_cmd, timeout_for(20_000));
            if !comp_res.0 {
                let _ = fs::remove_file(&out_exe);
                return comp_res;
            }
            let mut run_cmd = Command::new(&out_exe);
            prep_runner_cmd(&mut run_cmd, runners_cfg);
            run_cmd.current_dir(run_root);
            let res = run_cmd_with_timeout(&mut run_cmd, timeout_for(runners_cfg.min_timeout_ms));
            let _ = fs::remove_file(&out_exe);
            res
        }
        "java" => {
            let class_stem = Path::new(&safe_file_rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("AbTest");
            let extra_sources = extract_rebut_compile_sources(run_root, &safe_file_rel);
            if extra_sources.is_empty() && run_root.join("pom.xml").is_file() {
                let mvnw = if cfg!(windows) {
                    run_root.join("mvnw.cmd")
                } else {
                    run_root.join("mvnw")
                };
                let mvn_prog = if mvnw.is_file() {
                    Some(mvnw.to_string_lossy().to_string())
                } else {
                    resolve_on_path("mvn").map(|p| p.to_string_lossy().to_string())
                };
                if let Some(mvn) = mvn_prog {
                    let mut c = build_resolved_command(
                        &mvn,
                        &[
                            "-q".to_string(),
                            "test".to_string(),
                            format!("-Dtest={}", class_stem),
                        ],
                    );
                    prep_runner_cmd(&mut c, runners_cfg);
                    c.current_dir(run_root);
                    return run_cmd_with_timeout(&mut c, timeout_for(30_000));
                }
            }
            if extra_sources.is_empty()
                && (run_root.join("build.gradle").is_file()
                    || run_root.join("build.gradle.kts").is_file())
            {
                let gradlew = if cfg!(windows) {
                    run_root.join("gradlew.bat")
                } else {
                    run_root.join("gradlew")
                };
                let gradle_prog = if gradlew.is_file() {
                    Some(gradlew.to_string_lossy().to_string())
                } else {
                    resolve_on_path("gradle").map(|p| p.to_string_lossy().to_string())
                };
                if let Some(gr) = gradle_prog {
                    let mut c = build_resolved_command(
                        &gr,
                        &[
                            "test".to_string(),
                            "--tests".to_string(),
                            format!("*{}", class_stem),
                        ],
                    );
                    prep_runner_cmd(&mut c, runners_cfg);
                    c.current_dir(run_root);
                    return run_cmd_with_timeout(&mut c, timeout_for(30_000));
                }
            }

            let javac_bin = resolve_java_tool("javac");
            let java_bin = resolve_java_tool("java");
            let tmp_seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let out_dir = std::env::temp_dir().join(format!(
                "rebut_java_classes_{}_{}",
                std::process::id(),
                tmp_seq
            ));
            let _ = fs::remove_dir_all(&out_dir);
            let _ = fs::create_dir_all(&out_dir);

            let mut source_roots: Vec<String> = vec![".".to_string()];
            if run_root.join("src").is_dir() {
                source_roots.push("src".to_string());
            }
            if run_root.join("src/main/java").is_dir() {
                source_roots.push("src/main/java".to_string());
            }
            for src in &extra_sources {
                let norm = src.replace('\\', "/");
                if let Some(idx) = norm.find("src/main/java/") {
                    let root_rel = norm[..idx + "src/main/java".len()].to_string();
                    if !source_roots.contains(&root_rel) {
                        source_roots.push(root_rel);
                    }
                } else if let Some(parent_rel) = Path::new(&norm)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    let p_str = parent_rel.to_string_lossy().replace('\\', "/");
                    if !source_roots.contains(&p_str) {
                        source_roots.push(p_str);
                    }
                }
            }
            let mut direct_cmd = Command::new(&javac_bin);
            prep_runner_cmd(&mut direct_cmd, runners_cfg);
            direct_cmd.arg("-d").arg(&out_dir).arg(&safe_file_rel);
            for src in &extra_sources {
                direct_cmd.arg(src);
            }
            direct_cmd.current_dir(run_root);
            let mut comp_res = run_cmd_with_timeout(&mut direct_cmd, timeout_for(20_000));
            if !comp_res.0 && !source_roots.is_empty() {
                let sep = if cfg!(windows) { ";" } else { ":" };
                let mut fb_cmd = Command::new(&javac_bin);
                prep_runner_cmd(&mut fb_cmd, runners_cfg);
                fb_cmd
                    .arg("-sourcepath")
                    .arg(source_roots.join(sep))
                    .arg("-d")
                    .arg(&out_dir)
                    .arg(&safe_file_rel);
                for src in &extra_sources {
                    fb_cmd.arg(src);
                }
                fb_cmd.current_dir(run_root);
                comp_res = run_cmd_with_timeout(&mut fb_cmd, timeout_for(20_000));
            }
            if !comp_res.0 {
                let _ = fs::remove_dir_all(&out_dir);
                return comp_res;
            }
            let pkg_prefix = fs::read_to_string(run_root.join(&safe_file_rel))
                .ok()
                .and_then(|txt| {
                    for line in txt.lines().take(30) {
                        let t = line.trim();
                        if let Some(rest) = t.strip_prefix("package ") {
                            let pkg = rest.trim_end_matches(';').trim();
                            if !pkg.is_empty() {
                                return Some(format!("{}.", pkg));
                            }
                        }
                    }
                    None
                })
                .unwrap_or_default();
            let fqcn = format!("{}{}", pkg_prefix, class_stem);
            let mut run_cmd = Command::new(&java_bin);
            prep_runner_cmd(&mut run_cmd, runners_cfg);
            run_cmd
                .arg("-ea")
                .arg("-cp")
                .arg(&out_dir)
                .arg(&fqcn)
                .current_dir(run_root);
            let res = run_cmd_with_timeout(&mut run_cmd, timeout_for(runners_cfg.min_timeout_ms));
            let _ = fs::remove_dir_all(&out_dir);
            res
        }
        "cs" => {
            let class_stem = Path::new(&safe_file_rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("AbTest");
            if let Some(csproj) = find_csproj_near_root(run_root)
                && resolve_on_path("dotnet").is_some()
            {
                let mut c = Command::new("dotnet");
                prep_runner_cmd(&mut c, runners_cfg);
                c.arg("test")
                    .arg(csproj)
                    .arg("--nologo")
                    .args(["--filter", &format!("FullyQualifiedName~{}", class_stem)])
                    .current_dir(run_root);
                return run_cmd_with_timeout(&mut c, timeout_for(30_000));
            }

            let extra_sources = extract_rebut_compile_sources(run_root, &safe_file_rel);
            if cfg!(windows) {
                let mut paths_expr =
                    format!("'{}'", safe_file_rel.replace('/', "\\").replace('\'', "''"));
                for src in &extra_sources {
                    paths_expr.push_str(&format!(
                        ", '{}'",
                        src.replace('/', "\\").replace('\'', "''")
                    ));
                }
                let ps_script = format!(
                    "$ErrorActionPreference = 'Stop'; try {{ Add-Type -IgnoreWarnings -Path @({}); $r = [{}]::Main(); if ($r -is [int] -and $r -ne 0) {{ exit $r }} }} catch {{ Write-Error $_; exit 1 }}",
                    paths_expr, class_stem
                );
                let mut run_cmd = Command::new("powershell");
                prep_runner_cmd(&mut run_cmd, runners_cfg);
                run_cmd
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                    .current_dir(run_root);
                let res = run_cmd_with_timeout(&mut run_cmd, timeout_for(15_000));
                if !res.0
                    && let Some(first_src) = extra_sources.first()
                    && let Some(parent_rel) = Path::new(first_src)
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                {
                    let parent_abs = run_root.join(parent_rel);
                    if let Ok(entries) = fs::read_dir(&parent_abs) {
                        let mut sibs: Vec<String> = Vec::new();
                        for ent in entries.flatten() {
                            let fname = ent.file_name().to_string_lossy().to_string();
                            if fname.ends_with(".cs")
                                && !fname.starts_with("AssemblyInfo")
                                && !fname.starts_with('_')
                            {
                                let rel_s = parent_rel
                                    .join(&fname)
                                    .to_string_lossy()
                                    .replace('/', "\\");
                                sibs.push(rel_s);
                            }
                        }
                        if sibs.len() > 1 && sibs.len() <= 35 {
                            let mut fb_expr = format!(
                                "'{}'",
                                safe_file_rel.replace('/', "\\").replace('\'', "''")
                            );
                            for s in &sibs {
                                fb_expr.push_str(&format!(", '{}'", s.replace('\'', "''")));
                            }
                            let fb_ps = format!(
                                "$ErrorActionPreference = 'Stop'; try {{ Add-Type -IgnoreWarnings -Path @({}); $r = [{}]::Main(); if ($r -is [int] -and $r -ne 0) {{ exit $r }} }} catch {{ Write-Error $_; exit 1 }}",
                                fb_expr, class_stem
                            );
                            let mut fb_cmd = Command::new("powershell");
                            prep_runner_cmd(&mut fb_cmd, runners_cfg);
                            fb_cmd
                                .args(["-NoProfile", "-NonInteractive", "-Command", &fb_ps])
                                .current_dir(run_root);
                            return run_cmd_with_timeout(&mut fb_cmd, timeout_for(15_000));
                        }
                    }
                }
                res
            } else {
                (
                    false,
                    1,
                    "No .csproj with `dotnet` SDK found for standalone C# test execution on non-Windows."
                        .to_string(),
                )
            }
        }
        "go" => {
            let go_bin = resolve_go_bin();
            let temp_parallel_gopath = if parallel_worker {
                let seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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
                run_root,
                &safe_file_rel,
                selector_part,
                extra_args,
                phase,
                false,
            );

            let build_go_cmd = |use_race: bool| -> Command {
                let mut plan = if use_race {
                    build_go_test_plan(
                        run_root,
                        &safe_file_rel,
                        selector_part,
                        extra_args,
                        phase,
                        true,
                    )
                } else {
                    base_plan.clone()
                };
                if parallel_worker {
                    if !plan.args.iter().any(|a| a.starts_with("-p=")) {
                        let insert_at = usize::from(plan.args.first().map(String::as_str) == Some("test"));
                        plan.args.insert(insert_at, "-p=1".to_string());
                    }
                    if plan.gomaxprocs == "4" {
                        plan.gomaxprocs = "2";
                    }
                }
                let mut cmd = build_resolved_command(&go_bin, &plan.args);
                prep_runner_cmd(&mut cmd, runners_cfg);
                if plan.set_go111module_off {
                    cmd.env("GO111MODULE", "off");
                }
                cmd.env("GOMAXPROCS", plan.gomaxprocs)
                    .current_dir(&plan.cwd);
                // Preserve system GOCACHE and developer's GOPATH / GOMODCACHE on real repos.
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
                    let mut fb_res = run_cmd_with_timeout(&mut fb_cmd, timeout_for(25_000));
                    fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                    fb_res
                } else {
                    let mut race_cmd = build_go_cmd(true);
                    let race_res = run_cmd_with_timeout(&mut race_cmd, timeout_for(30_000));
                    if !race_res.0 && is_go_race_cgo_unavailable_error(&race_res.2) {
                        GO_RACE_CGO_UNAVAILABLE.store(true, Ordering::Relaxed);
                        let mut fb_cmd = build_go_cmd(false);
                        let mut fb_res = run_cmd_with_timeout(&mut fb_cmd, timeout_for(25_000));
                        fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                        fb_res
                    } else {
                        race_res
                    }
                }
            } else {
                let mut c = build_go_cmd(false);
                run_cmd_with_timeout(&mut c, timeout_for(25_000))
            };

            if phase == RunnerPhase::Baseline && res.0 && go_output_ran_zero_tests(&res.2) {
                res.0 = false;
                res.1 = 1;
                res.2.push_str(&format!(
                    "\n[rebut error: go test ran 0 tests (check test target or selector '{}')]",
                    trimmed_target
                ));
            }
            if let Some(ref tmp_gp) = temp_parallel_gopath {
                let _ = fs::remove_dir_all(tmp_gp);
            }
            res
        }
        "rs" => {
            let use_isolated_target =
                phase.is_mutation_or_probe() || !same_canonical_dir(run_root, config_root);

            if use_isolated_target
                && let Err(err) = ensure_sandbox_cargo_paths_rewritten(run_root, config_root)
            {
                return (false, 1, err);
            }

            let plan = build_rust_cargo_test_plan(run_root, &safe_file_rel, selector_part);
            let c_args = plan.build_test_args();
            let mut c = build_resolved_command("cargo", &c_args);
            prep_runner_cmd(&mut c, runners_cfg);
            if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
                c.env("CARGO_BUILD_JOBS", "4");
            }
            c.current_dir(&plan.cwd);

            let _cargo_lock = if use_isolated_target {
                let mut_target = resolve_rust_mut_target_dir(config_root, None);
                let lock_path = resolve_rust_mut_target_lock_path(config_root, &mut_target);
                if let Err(e) = fs::create_dir_all(&mut_target) {
                    return (
                        false,
                        1,
                        format!(
                            "Failed to create Cargo mutation target dir '{}': {}",
                            mut_target.display(),
                            e
                        ),
                    );
                }
                // Acquire per-repo Cargo lock BEFORE mutating mtimes or starting the timer!
                let cargo_lock_timeout_ms =
                    runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
                let guard = match FileLockGuard::try_acquire_at_path_with_stale(
                    lock_path,
                    std::time::Duration::from_millis(cargo_lock_timeout_ms),
                    std::time::Duration::from_secs(600),
                ) {
                    Ok(g) => g,
                    Err(err) => {
                        return (
                            false,
                            1,
                            format!("Failed to acquire Cargo mutation target lock: {}", err),
                        );
                    }
                };
                if phase == RunnerPhase::Baseline && mut_target.join("debug").exists() {
                    ensure_sandbox_rs_mtimes_refreshed_once(run_root, config_root);
                }
                c.env("CARGO_TARGET_DIR", &mut_target);
                // Decouple CARGO_TARGET_DIR redirection from `--cap-lints=allow`:
                // NEVER inject `--cap-lints=allow` during `Baseline` so `#![deny(warnings)]`
                // fidelity is preserved.
                if phase.is_mutation_or_probe() {
                    let encoded_rustflags =
                        build_cargo_encoded_rustflags(&plan.manifest_dir, run_root);
                    c.env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
                        .env_remove("RUSTFLAGS");
                }
                Some(guard)
            } else {
                None
            };

            let mut res = run_cmd_with_timeout(&mut c, timeout_for(25_000));
            if phase == RunnerPhase::Baseline && res.0 && rust_output_ran_zero_tests(&res.2) {
                res.0 = false;
                res.1 = 1;
                res.2.push_str(&format!(
                    "\n[rebut error: cargo test ran 0 tests (check test target or selector '{}')]",
                    trimmed_target
                ));
            }
            res
        }
        _ => {
            let py_bin = resolve_python_bin(run_root, config_root);
            let py_env = build_python_runner_env(run_root, config_root, true, sandbox);
            let to_ms = timeout_for(runners_cfg.min_timeout_ms);

            // Auto-detect Django core repositories (`tests/runtests.py`) where plain `pytest`
            // fails with `ImproperlyConfigured` and dotted module labels are required.
            if let Some(django_args) =
                build_django_runtests_args(run_root, &safe_file_rel, selector_part)
            {
                let mut c_dj = Command::new(&py_bin);
                prep_runner_cmd(&mut c_dj, runners_cfg);
                c_dj.args(&django_args).current_dir(run_root);
                apply_python_env(&mut c_dj, &py_env);
                return run_cmd_with_timeout(&mut c_dj, to_ms);
            }

            let mut args: Vec<String> = vec![
                "-B".to_string(),
                "-m".to_string(),
                "pytest".to_string(),
                "-q".to_string(),
                "-p".to_string(),
                "no:cacheprovider".to_string(),
            ];
            if parallel_worker {
                args.push("-p".to_string());
                args.push("no:xdist".to_string());
            }
            args.extend(sanitize_pytest_extra_args(extra_args));
            args.push("--".to_string());
            args.push(trimmed_target.to_string());

            let mut c1 = Command::new(&py_bin);
            prep_runner_cmd(&mut c1, runners_cfg);
            c1.args(&args).current_dir(run_root);
            apply_python_env(&mut c1, &py_env);
            if parallel_worker {
                c1.env("OMP_NUM_THREADS", "1")
                    .env("OPENBLAS_NUM_THREADS", "1")
                    .env("MKL_NUM_THREADS", "1")
                    .env("RAYON_NUM_THREADS", "1");
            }
            let first = run_cmd_with_timeout(&mut c1, to_ms);

            if !first.0 && first.2.contains("PluginValidationError") {
                let mut retry_args = vec![
                    "-B".to_string(),
                    "-m".to_string(),
                    "pytest".to_string(),
                    "-q".to_string(),
                    "-p".to_string(),
                    "no:cacheprovider".to_string(),
                    "--noconftest".to_string(),
                ];
                if parallel_worker {
                    retry_args.push("-p".to_string());
                    retry_args.push("no:xdist".to_string());
                }
                retry_args.extend(sanitize_pytest_extra_args(extra_args));
                retry_args.push("--".to_string());
                retry_args.push(trimmed_target.to_string());
                let mut c2 = Command::new(&py_bin);
                prep_runner_cmd(&mut c2, runners_cfg);
                c2.args(&retry_args).current_dir(run_root);
                apply_python_env(&mut c2, &py_env);
                if parallel_worker {
                    c2.env("OMP_NUM_THREADS", "1")
                        .env("OPENBLAS_NUM_THREADS", "1")
                        .env("MKL_NUM_THREADS", "1")
                        .env("RAYON_NUM_THREADS", "1");
                }
                run_cmd_with_timeout(&mut c2, to_ms)
            } else {
                first
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_cargo_toml_rewrite_keeps_internal_and_rewrites_external_paths() {
        let outer = tempdir().unwrap();
        let outside_crate = outer.path().join("outside_dep");
        fs::create_dir_all(outside_crate.join("src")).unwrap();
        fs::write(
            outside_crate.join("Cargo.toml"),
            "[package]\nname = \"outside_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        let repo = outer.path().join("my_ws");
        let app_dir = repo.join("crates/app");
        let sibling_dir = repo.join("crates/sibling");
        fs::create_dir_all(app_dir.join("src")).unwrap();
        fs::create_dir_all(sibling_dir.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\", \"crates/sibling\"]\n",
        )
        .unwrap();
        fs::write(
            sibling_dir.join("Cargo.toml"),
            "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            app_dir.join("Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
sibling = { path = "../sibling" }
outside_dep = { path = "../../../outside_dep" }
"#,
        )
        .unwrap();

        let sandbox = MutationSandbox::create(&repo).expect("create sandbox");
        let rewritten_count =
            rewrite_sandbox_cargo_toml_paths(sandbox.path(), &repo).expect("rewrite");
        assert_eq!(rewritten_count, 1);

        let rewritten_raw =
            fs::read_to_string(sandbox.path().join("crates/app/Cargo.toml")).unwrap();
        let parsed: toml::Value = toml::from_str(&rewritten_raw).unwrap();
        let deps = parsed["dependencies"].as_table().unwrap();

        // Internal workspace sibling MUST stay relative!
        assert_eq!(deps["sibling"]["path"].as_str(), Some("../sibling"));

        // External dep MUST be rewritten to canonical stripped path!
        let ext_path = deps["outside_dep"]["path"].as_str().unwrap();
        assert!(
            !ext_path.starts_with(r"\\?\"),
            "External path must not contain Windows verbatim prefix: {}",
            ext_path
        );
        let expected_ext = canonicalize_clean_or_raw(&outside_crate);
        assert_eq!(PathBuf::from(ext_path), expected_ext);

        // Live repo Cargo.toml MUST remain completely untouched!
        let live_raw = fs::read_to_string(app_dir.join("Cargo.toml")).unwrap();
        assert!(live_raw.contains("../../../outside_dep"));
    }

    #[test]
    fn test_cargo_encoded_rustflags_preserves_env_and_cargo_config() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        fs::write(
            dir.path().join(".cargo/config.toml"),
            "[build]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=lld\", \"--cfg\", \"tokio_unstable\"]\n",
        )
        .unwrap();

        // 1. Neither env var set -> reads `.cargo/config.toml` + appends `--cap-lints=allow`
        let from_cfg = build_cargo_encoded_rustflags_from(dir.path(), dir.path(), None, None);
        assert_eq!(
            from_cfg,
            "-C\x1flink-arg=-fuse-ld=lld\x1f--cfg\x1ftokio_unstable\x1f--cap-lints=allow"
        );

        // 2. RUSTFLAGS set -> preserves RUSTFLAGS + appends `--cap-lints=allow`
        let from_rf = build_cargo_encoded_rustflags_from(
            dir.path(),
            dir.path(),
            None,
            Some("-C opt-level=1 --cfg custom_flag"),
        );
        assert_eq!(
            from_rf,
            "-C\x1fopt-level=1\x1f--cfg\x1fcustom_flag\x1f--cap-lints=allow"
        );

        // 3. CARGO_ENCODED_RUSTFLAGS set -> preserves it (precedence over RUSTFLAGS & config)
        let from_enc = build_cargo_encoded_rustflags_from(
            dir.path(),
            dir.path(),
            Some("-C\x1fdebuginfo=1"),
            Some("-C opt-level=3"),
        );
        assert_eq!(from_enc, "-C\x1fdebuginfo=1\x1f--cap-lints=allow");

        // 4. Already ends with `--cap-lints=allow` -> no duplicate
        let no_dup = build_cargo_encoded_rustflags_from(
            dir.path(),
            dir.path(),
            Some("-C\x1fdebuginfo=1\x1f--cap-lints=allow"),
            None,
        );
        assert_eq!(no_dup, "-C\x1fdebuginfo=1\x1f--cap-lints=allow");
    }

    #[test]
    fn test_rust_cargo_test_plan_targets_and_selectors_and_zero_tests() {
        // Bin-only crate
        let bin_dir = tempdir().unwrap();
        fs::create_dir_all(bin_dir.path().join("src")).unwrap();
        fs::write(
            bin_dir.path().join("Cargo.toml"),
            "[package]\nname = \"solo_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(bin_dir.path().join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(bin_dir.path().join("src/helper.rs"), "pub fn h() {}\n").unwrap();

        let bin_plan = build_rust_cargo_test_plan(bin_dir.path(), "src/main.rs", "tests::test_ok");
        assert_eq!(bin_plan.target_args, vec!["--bin", "solo_bin"]);
        assert_eq!(bin_plan.selector.as_deref(), Some("tests::test_ok"));
        assert_eq!(
            bin_plan.build_test_args(),
            vec!["test", "--quiet", "--bin", "solo_bin", "tests::test_ok"]
        );

        let helper_plan = build_rust_cargo_test_plan(bin_dir.path(), "src/helper.rs", "");
        assert_eq!(helper_plan.target_args, vec!["--bin", "solo_bin"]);

        // Mixed lib + integration test in workspace
        let ws_dir = tempdir().unwrap();
        fs::create_dir_all(ws_dir.path().join("crates/core/src")).unwrap();
        fs::create_dir_all(ws_dir.path().join("crates/core/tests")).unwrap();
        fs::write(
            ws_dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\"]\n",
        )
        .unwrap();
        fs::write(
            ws_dir.path().join("crates/core/Cargo.toml"),
            "[package]\nname = \"my_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws_dir.path().join("crates/core/src/lib.rs"), "").unwrap();
        fs::write(ws_dir.path().join("crates/core/tests/api_it.rs"), "").unwrap();

        let lib_plan = build_rust_cargo_test_plan(
            ws_dir.path(),
            "crates/core/src/lib.rs",
            "math::tests::test_add",
        );
        assert_eq!(lib_plan.package_name.as_deref(), Some("my_core"));
        assert_eq!(lib_plan.target_args, vec!["--lib"]);
        assert_eq!(
            lib_plan.build_test_args(),
            vec![
                "test",
                "--quiet",
                "-p",
                "my_core",
                "--lib",
                "math::tests::test_add"
            ]
        );
        assert_eq!(
            lib_plan.build_warmup_args(),
            vec!["test", "--no-run", "-p", "my_core", "--lib"]
        );

        let it_plan =
            build_rust_cargo_test_plan(ws_dir.path(), "crates/core/tests/api_it.rs", "test_get");
        assert_eq!(it_plan.package_name.as_deref(), Some("my_core"));
        assert_eq!(it_plan.target_args, vec!["--test", "api_it"]);

        // 0-test detection
        assert!(rust_output_ran_zero_tests(
            "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n"
        ));
        assert!(!rust_output_ran_zero_tests(
            "running 2 tests\n..\ntest result: ok. 2 passed; 0 failed;\n\nDoc-tests foo\nrunning 0 tests\n"
        ));
        assert!(rust_output_ran_zero_tests(
            "running 0 tests\n\nDoc-tests foo\nrunning 0 tests\n"
        ));
    }

    #[test]
    fn test_python_sandbox_env_prepends_pyshim_and_sets_redirect_vars() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("app.py"), "def f(): return 1\n").unwrap();
        let sb = MutationSandbox::create(dir.path()).expect("create sandbox");

        let py_env = build_python_runner_env(sb.path(), dir.path(), false, Some(&sb));
        let paths: Vec<PathBuf> = std::env::split_paths(&py_env.pythonpath).collect();
        assert!(paths.len() >= 2);
        assert_eq!(paths[0], sb.pyshim_dir().unwrap());
        assert_eq!(paths[1], sb.path());

        let orig = py_env
            .extra_envs
            .iter()
            .find(|(k, _)| *k == "REBUT_ORIG_REPO")
            .map(|(_, v)| v.as_str());
        let sand = py_env
            .extra_envs
            .iter()
            .find(|(k, _)| *k == "REBUT_SANDBOX_REPO")
            .map(|(_, v)| v.as_str());
        assert_eq!(orig, Some(sb.orig_repo().to_string_lossy().as_ref()));
        assert_eq!(sand, Some(sb.path().to_string_lossy().as_ref()));

        // Legacy fallback without explicit `&MutationSandbox` also detects sibling pyshim!
        let legacy_env = build_python_runner_env(sb.path(), dir.path(), false, None);
        let legacy_paths: Vec<PathBuf> = std::env::split_paths(&legacy_env.pythonpath).collect();
        assert_eq!(legacy_paths[0], sb.pyshim_dir().unwrap());
        assert_eq!(legacy_paths[1], sb.path());
    }

    #[test]
    fn test_ts_upward_node_modules_bin_and_selector_and_extensions() {
        let dir = tempdir().unwrap();
        let pkg_a = dir.path().join("packages/pkg-a");
        fs::create_dir_all(pkg_a.join("node_modules/.bin")).unwrap();
        fs::create_dir_all(pkg_a.join("src")).unwrap();
        fs::create_dir_all(pkg_a.join("tests")).unwrap();

        let vitest_name = if cfg!(windows) {
            "vitest.cmd"
        } else {
            "vitest"
        };
        let vitest_path = pkg_a.join("node_modules/.bin").join(vitest_name);
        fs::write(&vitest_path, "@echo off\n").unwrap();
        fs::write(pkg_a.join("tests/calc.test.mts"), "").unwrap();

        let plan = build_js_ts_runner_plan(
            dir.path(),
            "packages/pkg-a/tests/calc.test.mts",
            "adds numbers",
            true,
        )
        .expect("should resolve pkg-a vitest upward");
        assert_eq!(plan.runner_name, "vitest");
        assert_eq!(plan.bin, strip_windows_verbatim_prefix(vitest_path));
        assert_eq!(plan.cwd, strip_windows_verbatim_prefix(pkg_a));
        assert_eq!(
            plan.args,
            vec!["run", "tests/calc.test.mts", "-t", "adds numbers"]
        );
    }

    #[test]
    fn test_go_nearest_go_mod_count1_vet_off_by_phase_and_zero_tests() {
        let dir = tempdir().unwrap();
        let svc = dir.path().join("services/billing");
        let pkg = svc.join("pkg/calc");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(svc.join("go.mod"), "module example.com/billing\n\ngo 1.22\n").unwrap();
        fs::write(
            pkg.join("calc_test.go"),
            "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n",
        )
        .unwrap();

        // Baseline: nearest go.mod found -> NO GO111MODULE=off, HAS -count=1, NO -vet=off!
        let base_plan = build_go_test_plan(
            dir.path(),
            "services/billing/pkg/calc/calc_test.go",
            "",
            None,
            RunnerPhase::Baseline,
            false,
        );
        assert!(base_plan.has_go_mod);
        assert!(!base_plan.set_go111module_off);
        assert_eq!(base_plan.cwd, strip_windows_verbatim_prefix(svc.clone()));
        assert_eq!(base_plan.pkg_arg, "./pkg/calc");
        assert!(base_plan.args.contains(&"-count=1".to_string()));
        assert!(!base_plan.args.contains(&"-vet=off".to_string()));

        // Probe: HAS -count=1 AND -vet=off!
        let probe_plan = build_go_test_plan(
            dir.path(),
            "services/billing/pkg/calc/calc_test.go",
            "",
            None,
            RunnerPhase::Probe,
            false,
        );
        assert!(probe_plan.args.contains(&"-count=1".to_string()));
        assert!(probe_plan.args.contains(&"-vet=off".to_string()));

        // Mutant: HAS -count=1 AND -vet=off!
        let mut_plan = build_go_test_plan(
            dir.path(),
            "services/billing/pkg/calc/calc_test.go",
            "",
            None,
            RunnerPhase::Mutant,
            false,
        );
        assert!(mut_plan.args.contains(&"-count=1".to_string()));
        assert!(mut_plan.args.contains(&"-vet=off".to_string()));

        // Standalone repo with NO go.mod -> sets GO111MODULE=off
        let no_mod_dir = tempdir().unwrap();
        fs::write(
            no_mod_dir.path().join("math_test.go"),
            "package math\nfunc TestSub(t *testing.T) {}\n",
        )
        .unwrap();
        let no_mod_plan = build_go_test_plan(
            no_mod_dir.path(),
            "math_test.go",
            "",
            None,
            RunnerPhase::Baseline,
            false,
        );
        assert!(!no_mod_plan.has_go_mod);
        assert!(no_mod_plan.set_go111module_off);
        assert!(no_mod_plan.args.contains(&"-count=1".to_string()));

        // Go 0-test detection
        assert!(go_output_ran_zero_tests("?   \texample.com/pkg\t[no test files]\n"));
        assert!(go_output_ran_zero_tests(
            "testing: warning: no tests to run\nPASS\nok  \texample.com/pkg\t0.002s\n"
        ));
        assert!(go_output_ran_zero_tests(
            "ok  \texample.com/pkg\t0.002s [no tests to run]\n"
        ));
        assert!(!go_output_ran_zero_tests("ok  \texample.com/pkg\t0.004s\n"));
        assert!(!go_output_ran_zero_tests(
            "=== RUN   TestAdd\n--- PASS: TestAdd (0.00s)\nPASS\nok  \texample.com/pkg\t0.004s\n"
        ));
    }

    #[test]
    fn test_warmup_rust_mut_target_and_phase_probe_execution() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("tiny_warmup_crate");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"tiny_warmup\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub fn inc(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_inc() { assert_eq!(super::inc(2), 3); }\n}\n",
        )
        .unwrap();

        let sandbox = MutationSandbox::create(&repo).expect("sandbox");
        let cfg = RunnersConfig::default();

        let (warm_ok, warm_code, warm_out) = warmup_rust_mut_target(
            sandbox.path(),
            &repo,
            "src/lib.rs::tests::test_inc",
            &cfg,
            None,
        );
        assert!(
            warm_ok && warm_code == 0,
            "warmup_rust_mut_target failed (code={}): {}",
            warm_code,
            warm_out
        );
        let expected_mut_target = resolve_rust_mut_target_dir(&repo, None);
        let expected_lock = resolve_rust_mut_target_lock_path(&repo, &expected_mut_target);
        assert!(
            expected_mut_target.is_dir(),
            "warmup must create external OS-cache mut_target at {}",
            expected_mut_target.display()
        );
        assert!(
            !expected_lock.exists(),
            "warmup must release per-repo Cargo lock {}",
            expected_lock.display()
        );
        assert!(
            !repo.join(".rebut").exists(),
            "warmup must NOT create .rebut inside live repo"
        );

        let (probe_ok, probe_code, probe_out) = run_test_runner_with_phase(
            sandbox.path(),
            &repo,
            "src/lib.rs::tests::test_inc",
            None,
            &cfg,
            Some(30_000),
            RunnerPhase::Probe,
            Some(&sandbox),
        );
        assert!(
            probe_ok && probe_code == 0,
            "Probe phase run against warmed mut_target failed (code={}): {}",
            probe_code,
            probe_out
        );
    }

    #[test]
    fn test_django_runtests_autodetect_and_custom_module_placeholder() {
        assert_eq!(
            python_file_to_dotted_module(
                "tests/template_tests/filter_tests/test_floatformat.py",
                "FloatformatTests::test_zero",
                true
            ),
            "template_tests.filter_tests.test_floatformat.FloatformatTests.test_zero"
        );
        assert_eq!(
            python_file_to_dotted_module("tests/model_fields/__init__.py", "", true),
            "model_fields"
        );

        let non_django = tempdir().unwrap();
        fs::create_dir_all(non_django.path().join("tests")).unwrap();
        fs::write(non_django.path().join("tests/test_a.py"), "def test_a(): assert True\n").unwrap();
        assert!(build_django_runtests_args(non_django.path(), "tests/test_a.py", "").is_none());

        let django_repo = tempdir().unwrap();
        fs::create_dir_all(django_repo.path().join("tests/auth_tests")).unwrap();
        fs::write(
            django_repo.path().join("tests/auth_tests/test_forms.py"),
            "def test_ok(): pass\n",
        )
        .unwrap();
        fs::write(
            django_repo.path().join("tests/runtests.py"),
            "import sys\nassert '--parallel=1' in sys.argv\nassert 'auth_tests.test_forms.FormTests' in sys.argv, sys.argv\nassert not any(a.endswith('.py') and a != './tests/runtests.py' for a in sys.argv), sys.argv\nprint('DJANGO_OK')\n",
        )
        .unwrap();

        let args = build_django_runtests_args(
            django_repo.path(),
            "tests/auth_tests/test_forms.py",
            "FormTests",
        )
        .expect("should auto-detect Django tests/runtests.py");
        assert_eq!(
            args,
            vec![
                "-B",
                "./tests/runtests.py",
                "--parallel=1",
                "auth_tests.test_forms.FormTests"
            ]
        );

        let cfg = RunnersConfig::default();
        let (ok, code, out) = run_test_runner_with_phase(
            django_repo.path(),
            django_repo.path(),
            "tests/auth_tests/test_forms.py::FormTests",
            None,
            &cfg,
            Some(15_000),
            RunnerPhase::Baseline,
            None,
        );
        assert!(
            ok && code == 0 && out.contains("DJANGO_OK"),
            "Native Django tests/runtests.py auto-detect failed (code={}): {}",
            code,
            out
        );

        // Also verify `[runners.custom]` `{module}` placeholder does NOT append raw `.py` path
        let mut custom_cfg = RunnersConfig::default();
        custom_cfg.custom.insert(
            "python".to_string(),
            "python -B ./tests/runtests.py --parallel=1 {module}".to_string(),
        );
        let (ok2, code2, out2) = run_test_runner_with_phase(
            django_repo.path(),
            django_repo.path(),
            "tests/auth_tests/test_forms.py::FormTests",
            None,
            &custom_cfg,
            Some(15_000),
            RunnerPhase::Baseline,
            None,
        );
        assert!(
            ok2 && code2 == 0 && out2.contains("DJANGO_OK"),
            "Custom {{module}} placeholder failed (code={}): {}",
            code2,
            out2
        );
    }

    #[test]
    fn test_python_sandbox_rewrites_editable_sys_path_and_lib_layout() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("editable_lib_repo");
        fs::create_dir_all(repo.join("lib/mypkg")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(repo.join("lib/mypkg/__init__.py"), "").unwrap();
        fs::write(repo.join("lib/mypkg/calc.py"), "def val():\n    return 100\n").unwrap();
        fs::write(
            repo.join("tests/test_calc.py"),
            "import os, sys, mypkg.calc\n\n"
                .to_string()
                + "def test_imports_sandbox_copy():\n"
                + "    orig = os.path.normcase(os.path.realpath(os.environ['REBUT_ORIG_REPO']))\n"
                + "    sand = os.path.normcase(os.path.realpath(os.environ['REBUT_SANDBOX_REPO']))\n"
                + "    loaded = os.path.normcase(os.path.realpath(mypkg.calc.__file__))\n"
                + "    assert loaded.startswith(sand), f'leaked to live repo: {loaded}'\n"
                + "    assert not any(os.path.normcase(os.path.realpath(p)).startswith(orig) for p in sys.path if p), sys.path\n"
                + "    assert mypkg.calc.val() == 999\n",
        )
        .unwrap();

        let sb = MutationSandbox::create(&repo).expect("create sandbox");
        // Verify `lib/` is included in PYTHONPATH when it does not shadow stdlib
        let py_env = build_python_runner_env(sb.path(), &repo, false, Some(&sb));
        let paths: Vec<PathBuf> = std::env::split_paths(&py_env.pythonpath).collect();
        assert!(
            paths.iter().any(|p| p == &sb.path().join("lib")),
            "Expected sandbox/lib in PYTHONPATH, got: {:?}",
            paths
        );

        // Mutate ONLY sandbox copy (live repo still returns 100!)
        sb.overwrite_rel("lib/mypkg/calc.py", "def val():\n    return 999\n")
            .expect("overwrite sandbox copy");

        let cfg = RunnersConfig::default();
        let (ok, code, out) = run_test_runner_with_phase(
            sb.path(),
            &repo,
            "tests/test_calc.py",
            None,
            &cfg,
            Some(20_000),
            RunnerPhase::Mutant,
            Some(&sb),
        );
        assert!(
            ok && code == 0,
            "Editable lib/ sandbox redirect failed (code={}): {}",
            code,
            out
        );
        // Live repo remains untouched
        assert!(
            fs::read_to_string(repo.join("lib/mypkg/calc.py"))
                .unwrap()
                .contains("return 100")
        );
    }
}
