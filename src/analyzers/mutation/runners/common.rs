//! Shared runner path/command helpers, custom runner execution, and sequential impact runner.

use super::types::{BatchedImpactOutcome, RunnerExecResult, RunnerRequest};
use crate::analyzers::mutation::process::{
    apply_sandbox_env_allowlist, run_cmd_with_timeout, strip_never_forward_env_vars,
};
use crate::foundation::config::RunnersConfig;
pub(crate) use crate::foundation::fs_util::strip_windows_verbatim_prefix;
use crate::foundation::fs_util::sanitize_repo_relative_path;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Instant;

pub(crate) fn canonicalize_clean_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .map(strip_windows_verbatim_prefix)
        .unwrap_or_else(|_| strip_windows_verbatim_prefix(path.to_path_buf()))
}

pub(crate) fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn path_is_within_root(path: &Path, root: &Path) -> bool {
    let clean_path = canonicalize_clean_or_raw(path);
    let clean_root = canonicalize_clean_or_raw(root);
    #[cfg(windows)]
    {
        let p = clean_path.to_string_lossy().to_ascii_lowercase();
        let r = clean_root.to_string_lossy().to_ascii_lowercase();
        let r_trimmed = r.trim_end_matches(['\\', '/']);
        p == r_trimmed
            || p.starts_with(&format!(r"{}\", r_trimmed))
            || p.starts_with(&format!("{}/", r_trimmed))
    }
    #[cfg(not(windows))]
    {
        clean_path.starts_with(&clean_root)
    }
}

pub(crate) fn same_canonical_dir(a: &Path, b: &Path) -> bool {
    let ca = canonicalize_clean_or_raw(a);
    let cb = canonicalize_clean_or_raw(b);
    #[cfg(windows)]
    {
        ca.to_string_lossy()
            .eq_ignore_ascii_case(&cb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

pub(crate) fn effective_env_allowlist(runners_cfg: &RunnersConfig) -> &[String] {
    if runners_cfg.trust_repo_config {
        &runners_cfg.sandbox_env_allowlist
    } else {
        &[]
    }
}

pub(crate) fn prep_runner_cmd(cmd: &mut Command, runners_cfg: &RunnersConfig) {
    if runners_cfg.sandbox {
        apply_sandbox_env_allowlist(cmd, effective_env_allowlist(runners_cfg));
    } else {
        strip_never_forward_env_vars(cmd);
    }
}

/// Strict fail-closed environment scrubbing for pure Tier-A witness drivers: unconditionally
/// clears ambient/user allowlist env vars regardless of `runners_cfg.sandbox` or
/// `trust_repo_config`, and strips runtime injection hooks (`NODE_OPTIONS`, `RUSTC_WRAPPER`, `GOFLAGS`, etc.).
pub(crate) fn prep_strict_witness_cmd(cmd: &mut Command) {
    apply_sandbox_env_allowlist(cmd, &[]);
    for key in [
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_REPL_EXTERNAL_MODULE",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "GOFLAGS",
        "GOENV",
    ] {
        cmd.env_remove(key);
    }
}

pub(crate) fn run_witness_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
    run_cmd_with_timeout(cmd, timeout_ms)
}

pub(crate) fn resolve_on_path(bin_name: &str) -> Option<PathBuf> {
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

pub(crate) fn build_resolved_command(prog: &str, args: &[String]) -> Command {
    build_resolved_command_with_base(prog, args, None)
}

/// Resolves relative `prog` paths containing `/` or `\` against `base_dir` (e.g. sandbox `run_root`)
/// before falling back to process CWD / `PATH`.
pub(crate) fn build_resolved_command_in_dir(
    prog: &str,
    args: &[String],
    base_dir: &Path,
) -> Command {
    build_resolved_command_with_base(prog, args, Some(base_dir))
}

fn build_resolved_command_with_base(
    prog: &str,
    args: &[String],
    base_dir: Option<&Path>,
) -> Command {
    let prog_path = Path::new(prog);
    let resolved = if let Some(dir) = base_dir
        && !prog_path.is_absolute()
        && (prog.contains('/') || prog.contains('\\'))
    {
        let joined = dir.join(prog_path);
        if joined.is_file() {
            joined
        } else {
            #[cfg(windows)]
            {
                let mut found = None;
                for suffix in [".exe", ".cmd", ".bat"] {
                    let cand = PathBuf::from(format!("{}{}", joined.to_string_lossy(), suffix));
                    if cand.is_file() {
                        found = Some(cand);
                        break;
                    }
                }
                found.unwrap_or(joined)
            }
            #[cfg(not(windows))]
            {
                joined
            }
        }
    } else if prog.contains('/') || prog.contains('\\') {
        if prog_path.is_file() {
            prog_path.to_path_buf()
        } else {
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
        }
    } else {
        // Bare executable names resolve strictly via PATH (never CWD/run_root hijack).
        resolve_on_path(prog)
            .unwrap_or_else(|| PathBuf::from("__rebut_missing_executable_on_path__"))
    };

    #[cfg(windows)]
    if resolved
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    {
        let has_unsafe_cmd_arg = |s: &str| {
            if s.chars().any(|c| {
                matches!(
                    c,
                    '&' | '|' | '<' | '>' | '%' | '!' | '"' | '\r' | '\n' | '\0'
                )
            }) {
                return true;
            }
            if s.contains('^')
                && !s.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '_' | '.' | '/' | '^' | '$' | '(' | ')')
                })
            {
                return true;
            }
            false
        };
        if has_unsafe_cmd_arg(&resolved.to_string_lossy())
            || args.iter().any(|a| has_unsafe_cmd_arg(a))
        {
            return Command::new("__rebut_blocked_unsafe_cmd_argument__");
        }
        let mut c = Command::new("cmd");
        c.arg("/c").arg(&resolved).args(args);
        return c;
    }
    let mut c = Command::new(&resolved);
    c.args(args);
    c
}

pub(crate) fn split_shell_like_args(raw_args: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in raw_args.chars() {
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

pub(crate) fn custom_runner_for_ext<'a>(runners_cfg: &'a RunnersConfig, ext: &str) -> Option<&'a str> {
    if !runners_cfg.trust_repo_config {
        return None;
    }
    let lang_key = match ext {
        "py" => "python",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" | "jsx" | "mts" | "cts" => "typescript",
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

fn push_unique(out: &mut Vec<String>, p: String) {
    if !p.is_empty() && !out.contains(&p) {
        out.push(p);
    }
}

fn push_with_symlink_and_win_variants(repo_path: &Path, safe: String, out: &mut Vec<String>) {
    let abs = repo_path.join(&safe);
    if let Ok(canon_repo) = fs::canonicalize(repo_path)
        && let Ok(canon_target) = fs::canonicalize(&abs)
        && let Ok(rel_target) = canon_target.strip_prefix(&canon_repo)
    {
        let target_str = rel_target.to_string_lossy().replace('\\', "/");
        if target_str != safe {
            push_unique(out, target_str);
        }
    }
    push_unique(out, safe.clone());
    // Also lock implicit Windows `.exe`/`.cmd`/`.bat` resolutions for extensionless paths
    if Path::new(&safe).extension().is_none() {
        for suffix in [".exe", ".cmd", ".bat"] {
            let cand = format!("{}{}", safe, suffix);
            if repo_path.join(&cand).is_file() {
                push_unique(out, cand);
            }
        }
    }
}

fn lexical_safe_repo_rel(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.starts_with(['-', '/', '\\'])
        || t.contains([':', '{', '\0'])
        || t.bytes().any(|b| b < 0x20 || b == 0x7F)
        || Path::new(t).is_absolute()
    {
        return None;
    }
    let norm = t.replace('\\', "/");
    let mut segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." { continue; }
        if seg == ".." { return None; }
        segs.push(seg);
    }
    if segs.is_empty() { None } else { Some(segs.join("/")) }
}

/// Resolves a candidate command token into a normalized repo-relative script path lexically
/// (so symlinked/replaced adapter scripts are NEVER silently dropped by canonicalization).
pub(crate) fn sanitize_existing_or_rel_script_path(repo_path: &Path, token: &str) -> Option<String> {
    let trimmed = token.trim();
    let rel = lexical_safe_repo_rel(trimmed)?;
    let looks_like_script_path = trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with("./")
        || trimmed.starts_with(".\\")
        || fs::symlink_metadata(repo_path.join(&rel)).is_ok();
    if looks_like_script_path { Some(rel) } else { None }
}

fn push_python_module_paths(repo_path: &Path, dotted: &str, out: &mut Vec<String>) {
    if dotted.is_empty()
        || dotted.starts_with('-')
        || !dotted.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return;
    }
    let parts: Vec<&str> = dotted.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() { return; }
    let base_rel = parts.join("/");
    for cand in [format!("{}.py", base_rel), format!("{}/__main__.py", base_rel), format!("{}/__init__.py", base_rel)] {
        if let Some(rel) = lexical_safe_repo_rel(&cand) {
            push_with_symlink_and_win_variants(repo_path, rel, out);
        }
    }
    for depth in 1..parts.len() {
        let init_cand = format!("{}/__init__.py", parts[..depth].join("/"));
        if let Some(rel) = lexical_safe_repo_rel(&init_cand) {
            push_with_symlink_and_win_variants(repo_path, rel, out);
        }
    }
}

/// Extracts all repo-relative script, module, flag-embedded, Windows-variant, and symlink-target
/// paths referenced by a runner command token slice (`egm-design` P0-4 / Wave 6 P0-2).
pub(crate) fn collect_script_paths_from_tokens(
    repo_path: &Path,
    tokens: &[String],
    out: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        let trimmed = tokens[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if trimmed == "-m"
            && let Some(mod_tok) = tokens.get(i + 1)
        {
            push_python_module_paths(repo_path, mod_tok.trim(), out);
            i += 2;
            continue;
        }
        if let Some(attached_mod) = trimmed.strip_prefix("-m")
            && !attached_mod.is_empty()
        {
            push_python_module_paths(repo_path, attached_mod.trim(), out);
            i += 1;
            continue;
        }
        // Node `-r` / `--require` / `--import` / `--loader` next-arg script
        if matches!(trimmed, "-r" | "--require" | "--import" | "--loader")
            && let Some(next_tok) = tokens.get(i + 1)
        {
            if let Some(safe) = sanitize_existing_or_rel_script_path(repo_path, next_tok) {
                push_with_symlink_and_win_variants(repo_path, safe, out);
            }
            i += 2;
            continue;
        }
        // Flag-embedded paths like `--script=scripts/adapter.py` or `--require=./scripts/hook.js`
        if trimmed.starts_with('-') {
            if let Some((_, rhs)) = trimmed.split_once('=')
                && let Some(safe) = sanitize_existing_or_rel_script_path(repo_path, rhs)
            {
                push_with_symlink_and_win_variants(repo_path, safe, out);
            }
            i += 1;
            continue;
        }
        if let Some(safe) = sanitize_existing_or_rel_script_path(repo_path, trimmed) {
            push_with_symlink_and_win_variants(repo_path, safe, out);
        } else if i == 0 && (trimmed.contains('/') || trimmed.contains('\\')) {
            // Extensionless Windows executable like `scripts/adapter` -> `scripts/adapter.cmd`
            for suffix in [".exe", ".cmd", ".bat"] {
                let with_ext = format!("{}{}", trimmed, suffix);
                if let Some(safe) = sanitize_existing_or_rel_script_path(repo_path, &with_ext) {
                    push_with_symlink_and_win_variants(repo_path, safe, out);
                }
            }
        }
        i += 1;
    }
}

pub(crate) fn collect_custom_script_paths(
    repo_path: &Path,
    runners_cfg: &RunnersConfig,
) -> Vec<String> {
    let mut paths = Vec::new();
    for tmpl in runners_cfg.custom.values() {
        let toks = split_shell_like_args(tmpl);
        collect_script_paths_from_tokens(repo_path, &toks, &mut paths);
    }
    paths
}

pub(crate) fn run_custom_runner(
    req: &RunnerRequest<'_>,
    tmpl: &str,
    module_dotted: &str,
    pythonpath_override: Option<&OsString>,
) -> RunnerExecResult {
    let tokens = split_shell_like_args(tmpl);
    let Some((prog, raw_args)) = tokens.split_first() else {
        return RunnerExecResult::from_native((false, 1, "Empty [runners.custom] template".into()));
    };
    let is_unsafe_interp = |s: &str| {
        s.chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$'))
    };
    if is_unsafe_interp(req.safe_file_rel) || is_unsafe_interp(req.selector_part) {
        return RunnerExecResult::from_native((
            false,
            1,
            "Security boundary violation: rejected unsafe placeholder substitution".to_string(),
        ));
    }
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
            arg.replace("{test}", req.test_target)
                .replace("{file}", req.safe_file_rel)
                .replace("{selector}", req.selector_part)
                .replace("{module}", module_dotted),
        );
    }
    if !substituted_test {
        final_args.push(req.test_target.to_string());
    }
    let mut cmd = build_resolved_command_in_dir(prog, &final_args, req.run_root);
    prep_runner_cmd(&mut cmd, req.runners_cfg);
    cmd.current_dir(req.run_root);
    if let Some(pp) = pythonpath_override {
        cmd.env("PYTHONPATH", pp)
            .env("PYTHONDONTWRITEBYTECODE", "1");
    }
    let res = run_cmd_with_timeout(&mut cmd, req.timeout_for(req.runners_cfg.min_timeout_ms));
    RunnerExecResult::from_native(res)
}

/// Runs sequential impact test files with shared wall-clock budget and optional Rust dedup key.
pub(crate) fn run_sequential_impact_with_cb<K, FKey, FRun>(
    safe_files: &[String],
    eff_timeout: u64,
    mut dedup_key: FKey,
    mut run_one: FRun,
) -> BatchedImpactOutcome
where
    K: Eq + std::hash::Hash,
    FKey: FnMut(&str) -> Option<K>,
    FRun: FnMut(&str, u64) -> (bool, i32, String),
{
    let started = Instant::now();
    let mut out: Vec<(String, bool, i32, String, u64)> = Vec::with_capacity(safe_files.len());
    let mut cache: std::collections::HashMap<K, (bool, i32, String)> =
        std::collections::HashMap::new();

    for tf in safe_files {
        let key_opt = dedup_key(tf);
        if let Some(ref k) = key_opt
            && let Some((ok, code, msg)) = cache.get(k)
        {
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
        let t0 = Instant::now();
        let (ok, code, msg) = run_one(tf, rem);
        let dur = t0.elapsed().as_millis() as u64;
        if let Some(k) = key_opt {
            cache.insert(k, (ok, code, msg.clone()));
        }
        out.push((tf.clone(), ok, code, msg, dur));
    }
    BatchedImpactOutcome::Sequential(out)
}

fn has_unsafe_shell_metachars(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '\0' | '\r' | '\n'))
}

/// Validates and splits `test_target` (`<file>::<selector>`) fail-closed against traversal,
/// leading-dash flag injection, and shell metacharacters.
pub(crate) fn validate_test_target<'a>(
    run_root: &Path,
    test_target: &'a str,
) -> Result<(&'a str, String, &'a str), RunnerExecResult> {
    let trimmed = test_target.trim();
    let mut parts = trimmed.splitn(2, "::");
    let file_part = parts.next().unwrap_or(trimmed);
    let selector_part = parts.next().unwrap_or("");
    let unsafe_selector = selector_part.contains("..")
        || selector_part.contains('\0')
        || selector_part.contains('\r')
        || selector_part.contains('\n');
    let Some(safe_file_rel) = sanitize_repo_relative_path(run_root, file_part) else {
        return Err(RunnerExecResult::from_native((
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        )));
    };
    if trimmed.starts_with('-') || unsafe_selector || has_unsafe_shell_metachars(&safe_file_rel) {
        return Err(RunnerExecResult::from_native((
            false,
            1,
            format!(
                "Security boundary violation: rejected unsafe test_target '{}'",
                test_target
            ),
        )));
    }
    Ok((trimmed, safe_file_rel, selector_part))
}
