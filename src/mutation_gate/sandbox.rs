use crate::config::FileLockGuard;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default per-file copy ceiling in MiB when creating a `MutationSandbox`.
pub const DEFAULT_MAX_SANDBOX_FILE_MB: u64 = 32;

const SITECUSTOMIZE_PY: &str = r#"import importlib.util
import os
import sys
import threading


class RebutSandboxMetaFinder:
    def __init__(self, orig_repo, sandbox_repo):
        self._orig_real = os.path.realpath(orig_repo)
        self._orig_norm = os.path.normcase(self._orig_real)
        self._orig_prefix = self._orig_norm.rstrip("\\/") + os.sep
        self._sandbox_real = os.path.realpath(sandbox_repo)
        self._in_find = threading.local()

    def _map_path(self, candidate_path, require_dir=False):
        if not candidate_path or candidate_path in ("built-in", "frozen", "namespace"):
            return None
        try:
            real_p = os.path.realpath(candidate_path)
            norm_p = os.path.normcase(real_p)
        except OSError:
            return None
        if norm_p == self._orig_norm:
            mapped = self._sandbox_real
        elif norm_p.startswith(self._orig_prefix):
            rel = os.path.relpath(real_p, self._orig_real)
            mapped = os.path.join(self._sandbox_real, rel)
        else:
            return None
        if require_dir:
            return mapped if os.path.isdir(mapped) else None
        return mapped if os.path.isfile(mapped) else None

    def find_spec(self, fullname, path, target=None):
        if getattr(self._in_find, "active", False):
            return None
        self._in_find.active = True
        try:
            spec = None
            for finder in list(sys.meta_path):
                if finder is self:
                    continue
                find_spec_fn = getattr(finder, "find_spec", None)
                if find_spec_fn is None:
                    continue
                try:
                    spec = find_spec_fn(fullname, path, target)
                except Exception:
                    continue
                if spec is not None:
                    break
            if spec is None:
                return None

            origin = getattr(spec, "origin", None)
            locs = getattr(spec, "submodule_search_locations", None)
            if origin is not None:
                sandbox_file = self._map_path(origin, require_dir=False)
                if sandbox_file is not None:
                    rewritten_locs = None
                    if locs is not None:
                        rewritten_locs = [
                            self._map_path(loc, require_dir=True) or loc
                            for loc in locs
                        ]
                    new_spec = importlib.util.spec_from_file_location(
                        fullname,
                        sandbox_file,
                        submodule_search_locations=rewritten_locs,
                    )
                    if new_spec is not None:
                        return new_spec
            elif locs is not None:
                changed = False
                rewritten_locs = []
                for loc in locs:
                    mapped = self._map_path(loc, require_dir=True)
                    if mapped is not None and mapped != loc:
                        rewritten_locs.append(mapped)
                        changed = True
                    else:
                        rewritten_locs.append(loc)
                if changed:
                    spec.submodule_search_locations = rewritten_locs
            return spec
        finally:
            self._in_find.active = False


def _rewrite_path_to_sandbox(candidate, orig_real, orig_norm, orig_prefix, sandbox_real):
    if not candidate:
        return None
    try:
        real_p = os.path.realpath(candidate)
        norm_p = os.path.normcase(real_p)
    except OSError:
        return None
    if norm_p == orig_norm:
        return sandbox_real
    if norm_p.startswith(orig_prefix):
        rel = os.path.relpath(real_p, orig_real)
        mapped = os.path.join(sandbox_real, rel)
        if os.path.exists(mapped):
            return mapped
    return None


def _install_rebut_sandbox_finder():
    orig_repo = os.environ.get("REBUT_ORIG_REPO", "").strip()
    sandbox_repo = os.environ.get("REBUT_SANDBOX_REPO", "").strip()
    if not orig_repo or not sandbox_repo:
        return
    try:
        orig_real = os.path.realpath(orig_repo)
        orig_norm = os.path.normcase(orig_real)
        sandbox_real = os.path.realpath(sandbox_repo)
        sandbox_norm = os.path.normcase(sandbox_real)
    except OSError:
        return
    if orig_norm == sandbox_norm:
        return
    orig_prefix = orig_norm.rstrip("\\/") + os.sep

    # 1. Rewrite editable `.pth` / `sys.path` entries pointing at `orig_repo` to `sandbox_repo`.
    new_sys_path = []
    for entry in sys.path:
        mapped = _rewrite_path_to_sandbox(entry, orig_real, orig_norm, orig_prefix, sandbox_real)
        new_sys_path.append(mapped if mapped is not None else entry)
    sys.path[:] = new_sys_path

    # 2. Rewrite or evict modules preloaded by `.pth` files from `orig_repo` before sitecustomize ran.
    to_evict = []
    for mod_name, mod in list(sys.modules.items()):
        if mod is None or mod_name == "__main__":
            continue
        mod_path = getattr(mod, "__path__", None)
        if mod_path is not None:
            try:
                rewritten_paths = []
                changed = False
                for p in list(mod_path):
                    m = _rewrite_path_to_sandbox(p, orig_real, orig_norm, orig_prefix, sandbox_real)
                    if m is not None and m != p:
                        rewritten_paths.append(m)
                        changed = True
                    else:
                        rewritten_paths.append(p)
                if changed:
                    mod.__path__[:] = rewritten_paths
            except Exception:
                pass
        mod_file = getattr(mod, "__file__", None)
        if mod_file and mod_file.endswith((".py", ".pyc", ".pyo")):
            if _rewrite_path_to_sandbox(mod_file, orig_real, orig_norm, orig_prefix, sandbox_real) is not None:
                to_evict.append(mod_name)
    for mod_name in to_evict:
        sys.modules.pop(mod_name, None)

    # 3. Install MetaPathFinder at index 0 to intercept PEP 660 editable finders too.
    if not any(type(f).__name__ == "RebutSandboxMetaFinder" for f in sys.meta_path):
        sys.meta_path.insert(0, RebutSandboxMetaFinder(orig_repo, sandbox_repo))


_install_rebut_sandbox_finder()
"#;

/// Strips Windows extended-length verbatim path prefixes (`\\?\UNC\...` -> `\\...`,
/// `\\?\C:\...` -> `C:\...`) produced by `fs::canonicalize` on Windows so relative symlinks,
/// `mklink`, `go`, `cargo`, and Python `REBUT_ORIG_REPO` receive clean standard paths.
pub(crate) fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    if let Some(s) = p.to_str() {
        if s.len() >= 8 && s[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{}", &s[8..]));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p
}

fn canonicalize_clean(p: &Path) -> Result<PathBuf, std::io::Error> {
    fs::canonicalize(p).map(strip_windows_verbatim_prefix)
}

fn path_starts_with_os(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let p = path.to_string_lossy().to_ascii_lowercase();
        let pre = prefix.to_string_lossy().to_ascii_lowercase();
        let pre_trimmed = pre.trim_end_matches(['\\', '/']);
        if p == pre_trimmed {
            return true;
        }
        p.starts_with(&format!(r"{}\", pre_trimmed)) || p.starts_with(&format!("{}/", pre_trimmed))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

fn clear_readonly_if_needed(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Safely replaces `path` by removing any existing file first (clearing read-only attributes on
/// Windows NTFS if needed) before writing `content`, so read-only or linked inodes are never
/// mutated in-place. Also guarantees strict mtime monotonicity when overwriting an existing file
/// so incremental build tools (Cargo/Make) never miss rapid back-to-back mutant writes.
pub(crate) fn write_file_replacing(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create parent directory '{}': {}",
                parent.display(),
                e
            )
        })?;
    }
    let prev_mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
    if fs::symlink_metadata(path).is_ok() {
        clear_readonly_if_needed(path);
        fs::remove_file(path).map_err(|e| {
            format!(
                "Failed to remove existing file '{}' before write: {}",
                path.display(),
                e
            )
        })?;
    }
    fs::write(path, content)
        .map_err(|e| format!("Failed to write file '{}': {}", path.display(), e))?;
    if let Some(prev) = prev_mtime
        && let Ok(cur_mtime) = fs::metadata(path).and_then(|m| m.modified())
        && cur_mtime <= prev
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
        if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.set_modified(SystemTime::now());
        }
    }
    Ok(())
}

fn remove_dir_all_force(dir: &Path) {
    if fs::remove_dir_all(dir).is_ok() {
        return;
    }
    // Windows NTFS cannot delete read-only files copied from the repository; clear read-only
    // attributes inside the sandbox copy and retry once.
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        clear_readonly_if_needed(entry.path());
    }
    let _ = fs::remove_dir_all(dir);
}

fn unlink_dir_links(junctions: &[PathBuf]) {
    for j in junctions.iter().rev() {
        #[cfg(windows)]
        {
            let _ = fs::remove_dir(j);
        }
        #[cfg(not(windows))]
        {
            if fs::remove_file(j).is_err() {
                let _ = fs::remove_dir(j);
            }
        }
    }
}

fn configured_max_sandbox_file_mb() -> u64 {
    std::env::var("REBUT_MAX_SANDBOX_FILE_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&mb| mb > 0)
        .unwrap_or(DEFAULT_MAX_SANDBOX_FILE_MB)
}

fn has_cargo_parent_dir(path: &Path, root: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    rel.parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(".cargo"))
}

fn has_node_modules_ancestor(path: &Path, root: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    let Some(parent) = rel.parent() else {
        return false;
    };
    parent.components().any(|comp| {
        matches!(comp, Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case("node_modules"))
    })
}

fn discover_node_modules_dirs(orig_repo: &Path) -> Result<Vec<PathBuf>, String> {
    let skip_during_nm_scan = [
        ".git",
        ".hg",
        ".svn",
        "target",
        ".rebut",
        ".venv",
        "venv",
        "vendor",
        "__pycache__",
        ".pytest_cache",
        ".cargo",
        "mut_target",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".idea",
        ".vscode",
        "site-packages",
    ];

    let mut found = Vec::new();
    // Parent depth <= 3 means:
    //   depth 1: node_modules
    //   depth 2: */node_modules
    //   depth 3: */*/node_modules
    //   depth 4: */*/*/node_modules
    let walker = WalkDir::new(orig_repo)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if !e.file_type().is_dir() {
                return false;
            }
            if has_node_modules_ancestor(e.path(), orig_repo) {
                return false;
            }
            let lower = e.file_name().to_string_lossy().to_ascii_lowercase();
            if lower == "node_modules" {
                return true;
            }
            !skip_during_nm_scan.iter().any(|s| lower == *s)
                && !lower.starts_with("venv_")
                && !lower.starts_with(".venv")
        });

    for entry_res in walker {
        let entry = entry_res.map_err(|e| {
            format!(
                "Failed scanning for node_modules under '{}': {}",
                orig_repo.display(),
                e
            )
        })?;
        if entry.depth() > 0
            && entry.file_type().is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("node_modules")
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    Ok(found)
}

fn inspect_node_modules_workspace_symlinks(
    orig_nm: &Path,
    orig_repo: &Path,
    sandbox_dir: &Path,
    warnings: &mut Vec<String>,
) {
    let Ok(top_entries) = fs::read_dir(orig_nm) else {
        return;
    };
    let mut pkg_candidates = Vec::new();
    for entry in top_entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name_str.starts_with('@') {
            if let Ok(scoped_entries) = fs::read_dir(&path) {
                for scoped in scoped_entries.flatten() {
                    pkg_candidates.push(scoped.path());
                }
            }
        } else {
            pkg_candidates.push(path);
        }
    }

    for pkg_path in pkg_candidates {
        let Ok(meta) = fs::symlink_metadata(&pkg_path) else {
            continue;
        };
        // On Windows, NTFS directory junctions return `is_symlink() == false` in std,
        // while `fs::read_link` succeeds for both symlinks and junctions.
        let is_link = meta.file_type().is_symlink() || fs::read_link(&pkg_path).is_ok();
        if !is_link {
            continue;
        }
        let Ok(resolved_target) = canonicalize_clean(&pkg_path) else {
            continue;
        };
        // Ignore internal store links (e.g. pnpm `node_modules/.pnpm/...`) that stay inside `node_modules`.
        let inside_orig_repo = path_starts_with_os(&resolved_target, orig_repo);
        let inside_this_nm = path_starts_with_os(&resolved_target, orig_nm);
        let inside_sandbox = path_starts_with_os(&resolved_target, sandbox_dir);
        let target_in_any_nm = resolved_target
            .strip_prefix(orig_repo)
            .ok()
            .is_some_and(|rel| {
                rel.components().any(|c| {
                    matches!(c, Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case("node_modules"))
                })
            });

        if inside_orig_repo && !inside_this_nm && !target_in_any_nm && !inside_sandbox {
            let msg = format!(
                "Workspace symlink/junction '{}' resolves into live repo '{}' outside sandbox '{}'; mutations to that workspace package may be bypassed by Node resolution",
                pkg_path.display(),
                resolved_target.display(),
                sandbox_dir.display()
            );
            crate::diag::warn("sandbox", &msg);
            warnings.push(msg);
        }
    }
}

/// Isolated temporary copy of repository source & config files so mutation testing
/// never writes to the user's live working tree and can execute across parallel workers.
pub struct MutationSandbox {
    orig_repo: PathBuf,
    sandbox_dir: PathBuf,
    pyshim_dir: Option<PathBuf>,
    junctions: Vec<PathBuf>,
    workspace_symlink_warnings: Vec<String>,
}

impl MutationSandbox {
    pub fn path(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn orig_repo(&self) -> &Path {
        &self.orig_repo
    }

    pub fn pyshim_dir(&self) -> Option<&Path> {
        self.pyshim_dir.as_deref()
    }

    pub fn python_env_vars(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "REBUT_ORIG_REPO",
                self.orig_repo.to_string_lossy().to_string(),
            ),
            (
                "REBUT_SANDBOX_REPO",
                self.sandbox_dir.to_string_lossy().to_string(),
            ),
        ]
    }

    pub fn workspace_symlink_warnings(&self) -> &[String] {
        &self.workspace_symlink_warnings
    }

    /// Strips Windows extended-length verbatim path prefixes (`\\?\` and `\\?\UNC\`).
    pub fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
        strip_windows_verbatim_prefix(p)
    }

    /// Runs a command with a wall-clock timeout and full OS process-tree termination.
    pub fn run_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
        super::process::run_cmd_with_timeout(cmd, timeout_ms)
    }

    /// Resolves a repository-relative path inside this sandbox, rejecting path traversal.
    fn resolve_sandbox_rel(&self, rel_path: &Path) -> Result<PathBuf, String> {
        if rel_path.is_absolute() {
            return Err(format!(
                "Sandbox relative path must not be absolute: '{}'",
                rel_path.display()
            ));
        }
        let mut clean = PathBuf::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "Sandbox relative path escapes sandbox root: '{}'",
                        rel_path.display()
                    ));
                }
            }
        }
        if clean.as_os_str().is_empty() {
            return Err("Sandbox relative path must not be empty".to_string());
        }
        Ok(self.sandbox_dir.join(clean))
    }

    /// Writes `content` to a relative path inside the sandbox, removing any existing file first
    /// so read-only or linked files are never mutated in-place.
    pub fn write_file(&self, rel_path: impl AsRef<Path>, content: &str) -> Result<PathBuf, String> {
        let dest = self.resolve_sandbox_rel(rel_path.as_ref())?;
        write_file_replacing(&dest, content)?;
        Ok(dest)
    }

    /// Overwrites a relative file inside the sandbox (removing any existing file first).
    pub fn overwrite_rel(
        &self,
        rel_path: impl AsRef<Path>,
        content: &str,
    ) -> Result<PathBuf, String> {
        self.write_file(rel_path, content)
    }

    /// Restores a relative file inside the sandbox to its original content (removing first).
    pub fn restore_rel(
        &self,
        rel_path: impl AsRef<Path>,
        original_content: &str,
    ) -> Result<PathBuf, String> {
        self.write_file(rel_path, original_content)
    }

    pub fn create(repo_path: &Path) -> Result<Self, String> {
        Self::create_with_max_mb(repo_path, configured_max_sandbox_file_mb())
    }

    pub fn create_with_max_mb(repo_path: &Path, max_file_mb: u64) -> Result<Self, String> {
        let res = Self::create_inner(repo_path, max_file_mb);
        if let Err(ref err) = res {
            crate::diag::warn("sandbox", err);
        }
        res
    }

    fn create_inner(repo_path: &Path, max_file_mb: u64) -> Result<Self, String> {
        let orig_repo = canonicalize_clean(repo_path).map_err(|e| {
            format!(
                "Failed to canonicalize repository path '{}': {}",
                repo_path.display(),
                e
            )
        })?;
        if !orig_repo.is_dir() {
            return Err(format!(
                "Repository path '{}' is not a directory",
                orig_repo.display()
            ));
        }

        let max_file_bytes = max_file_mb.max(1).saturating_mul(1024 * 1024);
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_base = strip_windows_verbatim_prefix(std::env::temp_dir());
        let raw_sandbox_dir = temp_base.join(format!(
            "rebut_mut_sandbox_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&raw_sandbox_dir).map_err(|e| {
            format!(
                "Failed to create mutation sandbox '{}': {}",
                raw_sandbox_dir.display(),
                e
            )
        })?;
        let sandbox_dir = canonicalize_clean(&raw_sandbox_dir).unwrap_or(raw_sandbox_dir);

        let raw_pyshim_dir = temp_base.join(format!(
            "rebut_mut_pyshim_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        let pyshim_dir = match fs::create_dir_all(&raw_pyshim_dir) {
            Ok(()) => {
                let clean_pyshim = canonicalize_clean(&raw_pyshim_dir).unwrap_or(raw_pyshim_dir);
                if let Err(e) = fs::write(clean_pyshim.join("sitecustomize.py"), SITECUSTOMIZE_PY) {
                    remove_dir_all_force(&clean_pyshim);
                    remove_dir_all_force(&sandbox_dir);
                    return Err(format!(
                        "Failed to write Python sandbox shim '{}': {}",
                        clean_pyshim.display(),
                        e
                    ));
                }
                clean_pyshim
            }
            Err(e) => {
                remove_dir_all_force(&sandbox_dir);
                return Err(format!(
                    "Failed to create Python sandbox shim dir '{}': {}",
                    raw_pyshim_dir.display(),
                    e
                ));
            }
        };

        let mut junctions: Vec<PathBuf> = Vec::new();
        let cleanup_partial = |sandbox: &Path, pyshim: &Path, links: &[PathBuf]| {
            unlink_dir_links(links);
            remove_dir_all_force(sandbox);
            remove_dir_all_force(pyshim);
        };

        let always_skip_dirs = [
            ".git",
            ".hg",
            ".svn",
            "target",
            ".rebut",
            "node_modules",
            "bower_components",
            ".venv",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
            ".nox",
            "mut_target",
            ".next",
            ".nuxt",
            ".svelte-kit",
            ".idea",
            ".vscode",
            "site-packages",
            "htmlcov",
        ];
        let root_only_skip_dirs = [
            "env",
            "venv",
            "build",
            "dist",
            "out",
            "vendor",
            "third_party",
            "data_output",
            "coverage",
        ];

        let walker = WalkDir::new(&orig_repo)
            .max_depth(16)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    let lower = name.to_ascii_lowercase();
                    // Preserve `.cargo/config.toml` and `.cargo/config` while skipping heavy caches.
                    if has_cargo_parent_dir(e.path(), &orig_repo)
                        && matches!(lower.as_str(), "registry" | "git" | "bin")
                    {
                        return false;
                    }
                    if always_skip_dirs.iter().any(|s| lower == *s)
                        || lower.ends_with(".egg-info")
                        || lower.starts_with("venv_")
                        || lower.starts_with(".venv")
                        || lower.starts_with("temp_dirty")
                    {
                        return false;
                    }
                    if e.depth() == 1 && root_only_skip_dirs.iter().any(|s| lower == *s) {
                        return false;
                    }
                }
                true
            });

        for entry_res in walker {
            let entry = match entry_res {
                Ok(ent) => ent,
                Err(e) => {
                    cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                    return Err(format!(
                        "Failed walking repository '{}' while building sandbox: {}",
                        orig_repo.display(),
                        e
                    ));
                }
            };
            if entry.file_type().is_file() {
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                        return Err(format!(
                            "Failed reading metadata for '{}': {}",
                            entry.path().display(),
                            e
                        ));
                    }
                };
                let rel = match entry.path().strip_prefix(&orig_repo) {
                    Ok(r) => r,
                    Err(e) => {
                        cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                        return Err(format!(
                            "Failed computing relative path for '{}': {}",
                            entry.path().display(),
                            e
                        ));
                    }
                };
                if meta.len() > max_file_bytes {
                    crate::diag::debug(
                        "sandbox",
                        format!(
                            "Skipping oversized file ({} bytes > {} MiB): {}",
                            meta.len(),
                            max_file_mb.max(1),
                            rel.display()
                        ),
                    );
                    continue;
                }
                let dest = sandbox_dir.join(rel);
                if let Some(parent) = dest.parent()
                    && let Err(e) = fs::create_dir_all(parent)
                {
                    cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                    return Err(format!(
                        "Failed creating sandbox directory '{}': {}",
                        parent.display(),
                        e
                    ));
                }
                if let Err(e) = fs::copy(entry.path(), &dest) {
                    cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                    return Err(format!(
                        "Failed copying '{}' into sandbox '{}': {}",
                        entry.path().display(),
                        dest.display(),
                        e
                    ));
                }
            }
        }

        // Link root environment directories (`.venv`, `venv`, `vendor`).
        for link_name in [".venv", "venv", "vendor"] {
            let orig_dir = orig_repo.join(link_name);
            let link_dest = sandbox_dir.join(link_name);
            if orig_dir.is_dir() && !link_dest.exists() && create_dir_link(&orig_dir, &link_dest) {
                junctions.push(link_dest);
            }
        }

        // Discover and link TS/JS monorepo `node_modules` directories at depth <= 3
        // (`node_modules`, `*/node_modules`, `*/*/node_modules`, `*/*/*/node_modules`).
        let mut workspace_symlink_warnings = Vec::new();
        let node_modules_dirs = match discover_node_modules_dirs(&orig_repo) {
            Ok(dirs) => dirs,
            Err(e) => {
                cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                return Err(e);
            }
        };
        for orig_nm in node_modules_dirs {
            inspect_node_modules_workspace_symlinks(
                &orig_nm,
                &orig_repo,
                &sandbox_dir,
                &mut workspace_symlink_warnings,
            );
            let Ok(rel_nm) = orig_nm.strip_prefix(&orig_repo) else {
                continue;
            };
            let link_dest = sandbox_dir.join(rel_nm);
            if let Some(parent) = link_dest.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                cleanup_partial(&sandbox_dir, &pyshim_dir, &junctions);
                return Err(format!(
                    "Failed creating parent directory for node_modules link '{}': {}",
                    parent.display(),
                    e
                ));
            }
            if !link_dest.exists() && create_dir_link(&orig_nm, &link_dest) {
                junctions.push(link_dest);
            }
        }

        crate::diag::debug(
            "sandbox",
            format!(
                "Created mutation sandbox={} (orig={}, pyshim={}, links={})",
                sandbox_dir.display(),
                orig_repo.display(),
                pyshim_dir.display(),
                junctions.len()
            ),
        );

        Ok(Self {
            orig_repo,
            sandbox_dir,
            pyshim_dir: Some(pyshim_dir),
            junctions,
            workspace_symlink_warnings,
        })
    }
}

impl Drop for MutationSandbox {
    fn drop(&mut self) {
        if crate::diag::keep_sandbox() {
            crate::diag::debug(
                "sandbox",
                format!(
                    "Keeping mutation sandbox (--keep-sandbox / REBUT_KEEP_SANDBOX): sandbox={}, pyshim={}",
                    self.sandbox_dir.display(),
                    self.pyshim_dir
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<none>".to_string())
                ),
            );
            return;
        }
        unlink_dir_links(&self.junctions);
        remove_dir_all_force(&self.sandbox_dir);
        if let Some(ref pyshim) = self.pyshim_dir {
            remove_dir_all_force(pyshim);
        }
    }
}

fn create_dir_link(orig_target: &Path, link_dest: &Path) -> bool {
    #[cfg(windows)]
    {
        // `cmd /c mklink /J` interprets forward slashes `/` as option flags; normalize to `\`.
        let link_win = link_dest.to_string_lossy().replace('/', "\\");
        let target_win = orig_target.to_string_lossy().replace('/', "\\");
        let junction_ok = Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(&link_win)
            .arg(&target_win)
            .output()
            .is_ok_and(|out| out.status.success() && link_dest.exists());
        if junction_ok {
            return true;
        }
        std::os::windows::fs::symlink_dir(&target_win, &link_win).is_ok() && link_dest.exists()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(orig_target, link_dest).is_ok()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (orig_target, link_dest);
        false
    }
}

/// Reentrant intra-process + inter-process lock guard ensuring concurrent threads or
/// subagent processes never mutate or test the same repository simultaneously.
/// Delegates locking, stale-lock recovery, and timeout warnings to `crate::config::FileLockGuard`.
pub struct RepoMutationLockGuard {
    _inner: FileLockGuard,
}

impl RepoMutationLockGuard {
    pub fn try_acquire(repo_path: &Path) -> Result<Self, String> {
        let inner = FileLockGuard::try_acquire(repo_path, ".mutation.lock")?;
        Ok(Self { _inner: inner })
    }

    pub fn acquire(repo_path: &Path) -> Self {
        Self {
            _inner: FileLockGuard::acquire(repo_path, ".mutation.lock"),
        }
    }
}

/// RAII Guard that guarantees restoration of the original source file even on panic.
pub struct FileRestoreGuard {
    path: PathBuf,
    original_content: String,
}

impl FileRestoreGuard {
    pub fn new(path: PathBuf, original_content: String) -> Self {
        Self {
            path,
            original_content,
        }
    }
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = write_file_replacing(&self.path, &self.original_content);
    }
}
