use super::process::run_cmd_with_timeout;
use crate::ast_graph::sanitize_repo_relative_path;
use crate::config::{RunnersConfig, ensure_rebut_gitignore, rebut_dot_dir};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use walkdir::WalkDir;

static RUNNER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

pub(crate) fn build_safe_pythonpath(
    run_root: &Path,
    preserve_existing: bool,
) -> std::ffi::OsString {
    let mut py_paths = vec![run_root.to_path_buf()];
    let src_dir = run_root.join("src");
    if src_dir.is_dir() && !src_dir_shadows_python_stdlib(&src_dir) {
        py_paths.push(src_dir);
    }
    if preserve_existing
        && let Some(existing) = std::env::var_os("PYTHONPATH")
    {
        py_paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(&py_paths).unwrap_or_else(|_| run_root.as_os_str().to_os_string())
}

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

fn resolve_python_bin(run_root: &Path) -> String {
    let venv_candidates = [
        run_root.join(".venv").join("Scripts").join("python.exe"),
        run_root.join(".venv").join("bin").join("python"),
        run_root.join("venv").join("Scripts").join("python.exe"),
        run_root.join("venv").join("bin").join("python"),
    ];
    for cand in venv_candidates {
        if cand.is_file() {
            return cand.to_string_lossy().to_string();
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

fn resolve_local_node_bin(run_root: &Path, name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates = [
        run_root
            .join("node_modules")
            .join(".bin")
            .join(format!("{}.cmd", name)),
        run_root
            .join("node_modules")
            .join(".bin")
            .join(format!("{}.exe", name)),
        run_root.join("node_modules").join(".bin").join(name),
    ];
    #[cfg(not(windows))]
    let candidates = [run_root.join("node_modules").join(".bin").join(name)];
    candidates.into_iter().find(|p| p.is_file())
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

pub(crate) fn run_test_runner_with_config(
    run_root: &Path,
    config_root: &Path,
    test_target: &str,
    extra_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    timeout_override_ms: Option<u64>,
) -> (bool, i32, String) {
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
    let lang_key = match ext.as_str() {
        "py" => "python",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" | "jsx" => "typescript",
        "java" => "java",
        "cs" => "csharp",
        "c" => "c",
        "cpp" | "cc" => "cpp",
        "go" => "go",
        "rs" => "rust",
        _ => ext.as_str(),
    };
    let custom_tmpl = runners_cfg
        .custom
        .get(lang_key)
        .or_else(|| runners_cfg.custom.get(ext.as_str()));
    if let Some(tmpl) = custom_tmpl
        && !tmpl.trim().is_empty()
    {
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
            let mut final_args: Vec<String> = Vec::with_capacity(raw_args.len() + 2);
            let mut substituted_test = false;
            for arg in raw_args {
                if arg.contains("{test}")
                    || arg.contains("{file}")
                    || arg.contains("{selector}")
                {
                    substituted_test = true;
                }
                final_args.push(
                    arg.replace("{test}", trimmed_target)
                        .replace("{file}", &safe_file_rel)
                        .replace("{selector}", selector_part),
                );
            }
            if !substituted_test {
                final_args.push(trimmed_target.to_string());
            }
            let mut cmd = build_resolved_command(prog, &final_args);
            cmd.current_dir(run_root);
            if lang_key == "python" {
                cmd.env("PYTHONPATH", build_safe_pythonpath(run_root, true));
                cmd.env("PYTHONDONTWRITEBYTECODE", "1");
            }
            return run_cmd_with_timeout(&mut cmd, timeout_for(runners_cfg.min_timeout_ms));
        }
    }

    match ext.as_str() {
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => {
            let to_ms = timeout_for(runners_cfg.min_timeout_ms);
            let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx");
            if let Some(vitest_bin) = resolve_local_node_bin(run_root, "vitest") {
                let mut c = build_resolved_command(
                    &vitest_bin.to_string_lossy(),
                    &["run".to_string(), safe_file_rel.clone()],
                );
                c.current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            } else if let Some(jest_bin) = resolve_local_node_bin(run_root, "jest") {
                let mut c = build_resolved_command(
                    &jest_bin.to_string_lossy(),
                    &["--".to_string(), safe_file_rel.clone()],
                );
                c.current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            } else if is_ts
                && let Some(tsx_bin) = resolve_local_node_bin(run_root, "tsx")
            {
                let mut c = build_resolved_command(
                    &tsx_bin.to_string_lossy(),
                    std::slice::from_ref(&safe_file_rel),
                );
                c.current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            } else if is_ts
                && let Some(ts_node_bin) = resolve_local_node_bin(run_root, "ts-node")
            {
                let mut c = build_resolved_command(
                    &ts_node_bin.to_string_lossy(),
                    std::slice::from_ref(&safe_file_rel),
                );
                c.current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            } else {
                let test_txt =
                    fs::read_to_string(run_root.join(&safe_file_rel)).unwrap_or_default();
                let uses_node_test = test_txt.contains("node:test");
                let mut c = Command::new("node");
                if uses_node_test {
                    c.arg("--test");
                }
                c.arg(&safe_file_rel).current_dir(run_root);
                run_cmd_with_timeout(&mut c, to_ms)
            }
        }
        "c" | "cpp" | "cc" => {
            if run_root.join("build").join("CTestTestfile.cmake").is_file()
                && resolve_on_path("ctest").is_some()
            {
                let mut c = Command::new("ctest");
                c.args(["--test-dir", "build", "--output-on-failure"])
                    .current_dir(run_root);
                return run_cmd_with_timeout(&mut c, timeout_for(runners_cfg.min_timeout_ms));
            }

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
                let py_bin = resolve_python_bin(run_root);
                let subcmd = if ext == "c" { "cc" } else { "c++" };
                let mut c = Command::new(py_bin);
                c.args(["-m", "ziglang", subcmd, "-O0", "-I."]);
                c
            };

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
            direct_cmd.arg("-d").arg(&out_dir).arg(&safe_file_rel);
            for src in &extra_sources {
                direct_cmd.arg(src);
            }
            direct_cmd.current_dir(run_root);
            let mut comp_res = run_cmd_with_timeout(&mut direct_cmd, timeout_for(20_000));
            if !comp_res.0 && !source_roots.is_empty() {
                let sep = if cfg!(windows) { ";" } else { ":" };
                let mut fb_cmd = Command::new(&javac_bin);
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
            let pkg_dir = Path::new(&safe_file_rel)
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .map(|s| format!("./{}", s.replace('\\', "/")))
                .unwrap_or_else(|| ".".to_string());
            let go_bin = resolve_go_bin();
            let go_cache = std::env::temp_dir().join("go_cache");
            let go_path = std::env::temp_dir().join("go_path");
            let go_src = fs::read_to_string(run_root.join(&safe_file_rel)).unwrap_or_default();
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
            let (gomaxprocs, wants_race) = select_go_gomaxprocs_and_race(&go_src, extra_args);
            let has_go_mod = run_root.join("go.mod").exists();
            let run_filter = if go_test_fns.is_empty() {
                None
            } else {
                Some(format!("^({})$", go_test_fns.join("|")))
            };

            let build_go_cmd = |use_race: bool| -> Command {
                let mut cmd = Command::new(&go_bin);
                cmd.arg("test");
                if use_race {
                    cmd.arg("-race");
                }
                cmd.arg(&pkg_dir);
                if let Some(ref rf) = run_filter {
                    cmd.args(["-run", rf]);
                }
                if !has_go_mod {
                    cmd.env("GO111MODULE", "off");
                }
                cmd.env("GOMAXPROCS", gomaxprocs).current_dir(run_root);
                if std::env::var_os("GOCACHE").is_none() {
                    cmd.env("GOCACHE", &go_cache);
                }
                // Preserve developer's GOPATH / GOMODCACHE on real module repos
                if !has_go_mod
                    && std::env::var_os("GOPATH").is_none()
                    && std::env::var_os("GOMODCACHE").is_none()
                {
                    cmd.env("GOPATH", &go_path);
                }
                cmd
            };

            static GO_RACE_CGO_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
            const GO_RACE_FALLBACK_NOTE: &str = "\n[rebut note: go test -race unavailable without CGO/C compiler; fell back to GOMAXPROCS=4 execution]";

            if wants_race {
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
            }
        }
        "rs" => {
            let mut c_args = vec!["test".to_string(), "--quiet".to_string()];
            if run_root.join("Cargo.toml").exists() {
                let norm_rel = safe_file_rel.replace('\\', "/");
                if let Some(after_tests) = norm_rel.strip_prefix("tests/") {
                    if !after_tests.contains('/')
                        && let Some(stem) = Path::new(after_tests)
                            .file_stem()
                            .and_then(|s| s.to_str())
                    {
                        c_args.push("--test".to_string());
                        c_args.push(stem.to_string());
                    }
                } else if let Some(after_crates) = norm_rel.strip_prefix("crates/") {
                    let parts: Vec<&str> = after_crates.split('/').collect();
                    if parts.len() == 3
                        && parts[1] == "tests"
                        && let Some(stem) = Path::new(parts[2]).file_stem().and_then(|s| s.to_str())
                    {
                        c_args.push("-p".to_string());
                        c_args.push(parts[0].to_string());
                        c_args.push("--test".to_string());
                        c_args.push(stem.to_string());
                    }
                }
                if !selector_part.is_empty()
                    && selector_part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    c_args.push(selector_part.to_string());
                }
            }
            let mut c = Command::new("cargo");
            c.args(&c_args)
                .env("CARGO_BUILD_JOBS", "1")
                .current_dir(run_root);
            if std::env::var_os("CARGO_TARGET_DIR").is_none()
                && (run_root != config_root || runners_cfg.sandbox)
            {
                let existing_target = config_root.join("target");
                if existing_target.is_dir() {
                    c.env("CARGO_TARGET_DIR", existing_target);
                } else {
                    ensure_rebut_gitignore(config_root);
                    let mut_target = rebut_dot_dir(config_root).join("mut_target");
                    let _ = fs::create_dir_all(&mut_target);
                    c.env("CARGO_TARGET_DIR", mut_target);
                }
            }
            run_cmd_with_timeout(&mut c, timeout_for(25_000))
        }
        _ => {
            let py_bin = resolve_python_bin(run_root);
            let py_path_env = build_safe_pythonpath(run_root, false);

            let mut args: Vec<String> = vec![
                "-B".to_string(),
                "-m".to_string(),
                "pytest".to_string(),
                "-q".to_string(),
                "-p".to_string(),
                "no:cacheprovider".to_string(),
            ];
            args.extend(sanitize_pytest_extra_args(extra_args));
            args.push("--".to_string());
            args.push(trimmed_target.to_string());

            let to_ms = timeout_for(runners_cfg.min_timeout_ms);
            let mut c1 = Command::new(&py_bin);
            c1.args(&args)
                .env("PYTHONPATH", &py_path_env)
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .current_dir(run_root);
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
                retry_args.extend(sanitize_pytest_extra_args(extra_args));
                retry_args.push("--".to_string());
                retry_args.push(trimmed_target.to_string());
                let mut c2 = Command::new(&py_bin);
                c2.args(&retry_args)
                    .env("PYTHONPATH", &py_path_env)
                    .env("PYTHONDONTWRITEBYTECODE", "1")
                    .current_dir(run_root);
                run_cmd_with_timeout(&mut c2, to_ms)
            } else {
                first
            }
        }
    }
}
