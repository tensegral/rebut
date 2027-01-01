//! Rust Cargo manifest path rewriting, `CARGO_ENCODED_RUSTFLAGS`, test target planning,
//! external `mut_target` locking, and `CompiledRustTestBin` RAII cleanup.

use super::common::{
    canonicalize_clean_or_raw, lexical_normalize_path, path_is_within_root, same_canonical_dir,
};
use super::types::MIN_CARGO_WARMUP_TIMEOUT_MS;
use crate::analyzers::mutation::sandbox::{strip_windows_verbatim_prefix, write_file_replacing};
use crate::foundation::config::RunnersConfig;
use crate::foundation::diag;
use crate::foundation::fs_util::{
    FileLockGuard, rebut_os_cache_dir, rebut_state_dir, repo_cache_key, sanitize_repo_relative_path,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

static REWRITTEN_CARGO_SANDBOXES: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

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
                diag::warn(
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
                diag::warn(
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

pub(crate) fn ensure_sandbox_cargo_paths_rewritten(sandbox_root: &Path, orig_repo: &Path) -> Result<(), String> {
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
        diag::debug(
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
                && let Ok(raw_toml) = fs::read_to_string(&cfg_path)
                && let Ok(val) = toml::from_str::<toml::Value>(&raw_toml)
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
            && let Ok(raw_toml) = fs::read_to_string(&cargo_toml)
            && let Ok(doc) = toml::from_str::<toml::Value>(&raw_toml)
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
        .and_then(|raw_toml| toml::from_str::<toml::Value>(&raw_toml).ok());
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


pub(crate) fn resolve_rust_baseline_target_dir(orig_repo: &Path) -> PathBuf {
    if let Some(env_override) = std::env::var_os("REBUT_CARGO_MUT_TARGET_DIR")
        && !env_override.is_empty()
    {
        return strip_windows_verbatim_prefix(PathBuf::from(env_override));
    }
    if let Some(state_dir) = rebut_state_dir(orig_repo) {
        return strip_windows_verbatim_prefix(state_dir.join("mut_target_base"));
    }
    strip_windows_verbatim_prefix(
        rebut_os_cache_dir()
            .join("mut_target")
            .join(format!("{}_base", repo_cache_key(orig_repo))),
    )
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
    let cache_mut_root = strip_windows_verbatim_prefix(rebut_os_cache_dir().join("mut_target"));
    if mut_target.starts_with(&cache_mut_root) {
        return cache_mut_root.join(format!("{}.lock", repo_cache_key(orig_repo)));
    }
    let stem = mut_target
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("mut_target");
    match mut_target.parent() {
        Some(parent) => parent.join(format!("{}.lock", stem)),
        None => cache_mut_root.join(format!("{}.lock", repo_cache_key(orig_repo))),
    }
}

pub(crate) struct CompiledRustTestBin {
    pub executable: PathBuf,
    pub deps_dir: PathBuf,
    pub manifest_dir: PathBuf,
    pub filter_args: Vec<String>,
}

impl Drop for CompiledRustTestBin {
    fn drop(&mut self) {
        if diag::keep_sandbox() {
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

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum RustSchemataCompileFailure {
    CompileFailed(String),
    AmbiguousOrMissingExecutable(String),
    CompileTimeout(String),
    InfraError(String),
}

pub(crate) fn artifact_matches_cargo_plan(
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

pub(crate) fn acquire_cargo_mut_lock_with_timeout(
    orig_repo: &Path,
    mut_target: &Path,
    timeout_ms: u64,
) -> Result<FileLockGuard, String> {
    if let Err(e) = fs::create_dir_all(mut_target) {
        return Err(format!(
            "Failed to create Cargo mutation target dir '{}': {}",
            mut_target.display(),
            e
        ));
    }
    let lock_path = resolve_rust_mut_target_lock_path(orig_repo, mut_target);
    FileLockGuard::try_acquire_at_path_with_stale(
        lock_path,
        std::time::Duration::from_millis(timeout_ms),
        std::time::Duration::from_secs(600),
    )
    .map_err(|err| format!("Failed to acquire Cargo mutation target lock: {}", err))
}

pub(crate) fn acquire_cargo_mut_lock(
    orig_repo: &Path,
    mut_target: &Path,
    runners_cfg: &RunnersConfig,
) -> Result<FileLockGuard, String> {
    let cargo_lock_timeout_ms = runners_cfg.max_timeout_ms.max(MIN_CARGO_WARMUP_TIMEOUT_MS);
    acquire_cargo_mut_lock_with_timeout(orig_repo, mut_target, cargo_lock_timeout_ms)
}

pub(crate) fn sanitize_rust_rel_path(run_root: &Path, file_part: &str) -> Option<String> {
    sanitize_repo_relative_path(run_root, file_part)
}

pub(crate) fn clean_windows_path(p: PathBuf) -> PathBuf {
    strip_windows_verbatim_prefix(p)
}
