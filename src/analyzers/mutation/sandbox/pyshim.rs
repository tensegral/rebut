//! Python `sitecustomize.py` editable-install redirect shim and atomic file-replacement
//! helpers for `MutationSandbox`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;

/// Default per-file copy ceiling in MiB when creating a `MutationSandbox`.
pub const DEFAULT_MAX_SANDBOX_FILE_MB: u64 = 32;

const SITECUSTOMIZE_PY_TEMPLATE: &str = r#"import importlib.util
import os
import sys
import threading


def _install_rebut_sandbox_finder():
    raw_orig_repos = __REBUT_ORIG_REPOS_JSON__
    sandbox_repo = __REBUT_SANDBOX_REPO_JSON__
    if not raw_orig_repos or not sandbox_repo:
        return
    try:
        sandbox_real = os.path.realpath(sandbox_repo)
        sandbox_norm = os.path.normcase(sandbox_real)
    except OSError:
        return
    orig_entries = []
    seen_norms = set()
    for raw_orig in raw_orig_repos:
        if not raw_orig:
            continue
        try:
            o_real = os.path.realpath(raw_orig)
            o_norm = os.path.normcase(o_real)
        except OSError:
            continue
        if o_norm == sandbox_norm or o_norm in seen_norms:
            continue
        seen_norms.add(o_norm)
        orig_entries.append((o_real, o_norm, o_norm.rstrip("\\/") + os.sep))
    if not orig_entries:
        return
    dir_cache = {}
    in_find = threading.local()

    def resolve_real(candidate_path):
        parent, base = os.path.split(candidate_path)
        if parent and base:
            abs_parent = os.path.abspath(parent)
            cached_parent = dir_cache.get(abs_parent)
            if cached_parent is None:
                try:
                    cached_parent = os.path.realpath(abs_parent)
                except OSError:
                    return None
                dir_cache[abs_parent] = cached_parent
            joined = os.path.join(cached_parent, base)
            is_junc = getattr(os.path, "isjunction", None)
            if not os.path.islink(joined) and not (is_junc and is_junc(joined)):
                return joined
        try:
            return os.path.realpath(candidate_path)
        except OSError:
            return None

    def map_path(candidate_path, require_dir=False):
        if not candidate_path or candidate_path in ("built-in", "frozen", "namespace"):
            return None
        real_p = resolve_real(candidate_path)
        if not real_p:
            return None
        norm_p = os.path.normcase(real_p)
        mapped = None
        for orig_real, orig_norm, orig_prefix in orig_entries:
            if norm_p == orig_norm:
                mapped = sandbox_real
                break
            elif norm_p.startswith(orig_prefix):
                rel = os.path.relpath(real_p, orig_real)
                mapped = os.path.join(sandbox_real, rel)
                break
        if mapped is None:
            return None
        if require_dir:
            return mapped if os.path.isdir(mapped) else None
        return mapped if os.path.isfile(mapped) else None

    def rewrite_path(candidate):
        if not candidate:
            return None
        try:
            real_p = os.path.realpath(candidate)
            norm_p = os.path.normcase(real_p)
        except OSError:
            return None
        for orig_real, orig_norm, orig_prefix in orig_entries:
            if norm_p == orig_norm:
                return sandbox_real
            if norm_p.startswith(orig_prefix):
                rel = os.path.relpath(real_p, orig_real)
                mapped = os.path.join(sandbox_real, rel)
                if os.path.exists(mapped):
                    return mapped
        return None

    class RebutSandboxMetaFinder:
        __slots__ = ()

        def clear_cache(self):
            dir_cache.clear()

        def find_spec(self, fullname, path, target=None):
            if getattr(in_find, "active", False):
                return None
            in_find.active = True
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
                    sandbox_file = map_path(origin, require_dir=False)
                    if sandbox_file is not None:
                        rewritten_locs = None
                        if locs is not None:
                            rewritten_locs = [
                                map_path(loc, require_dir=True) or loc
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
                        mapped = map_path(loc, require_dir=True)
                        if mapped is not None and mapped != loc:
                            rewritten_locs.append(mapped)
                            changed = True
                        else:
                            rewritten_locs.append(loc)
                    if changed:
                        spec.submodule_search_locations = rewritten_locs
                return spec
            finally:
                in_find.active = False

    new_sys_path = []
    for entry in sys.path:
        mapped = rewrite_path(entry)
        new_sys_path.append(mapped if mapped is not None else entry)
    sys.path[:] = new_sys_path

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
                    m = rewrite_path(p)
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
            if rewrite_path(mod_file) is not None:
                to_evict.append(mod_name)
    for mod_name in to_evict:
        sys.modules.pop(mod_name, None)

    if not any(type(f).__name__ == "RebutSandboxMetaFinder" for f in sys.meta_path):
        sys.meta_path.insert(0, RebutSandboxMetaFinder())


_install_rebut_sandbox_finder()
del _install_rebut_sandbox_finder
"#;

pub(super) fn render_sitecustomize_py(orig_repos: &[PathBuf], sandbox_dir: &Path) -> String {
    let orig_list: Vec<String> = orig_repos
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let orig_json = serde_json::to_string(&orig_list).unwrap_or_else(|_| "[]".to_string());
    let sand_json = serde_json::to_string(&sandbox_dir.to_string_lossy().to_string())
        .unwrap_or_else(|_| "\"\"".to_string());
    SITECUSTOMIZE_PY_TEMPLATE
        .replace("__REBUT_ORIG_REPOS_JSON__", &orig_json)
        .replace("__REBUT_SANDBOX_REPO_JSON__", &sand_json)
}

/// Strips Windows extended-length verbatim path prefixes (`\\?\UNC\...` -> `\\...`,
/// `\\?\C:\...` -> `C:\...`) produced by `fs::canonicalize` on Windows.
pub(crate) fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    crate::foundation::fs_util::strip_windows_verbatim_prefix(p)
}

pub(super) fn canonicalize_clean(p: &Path) -> Result<PathBuf, std::io::Error> {
    fs::canonicalize(p).map(strip_windows_verbatim_prefix)
}

pub(super) fn path_starts_with_os(path: &Path, prefix: &Path) -> bool {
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

pub(super) fn clear_readonly_if_needed(path: &Path) {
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
/// Windows NTFS if needed) before writing `content`, ensuring strict mtime monotonicity.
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
    let prev_mtime = fs::symlink_metadata(path).ok().and_then(|m| m.modified().ok());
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
        && let Ok(cur_mtime) = fs::symlink_metadata(path).and_then(|m| m.modified())
        && cur_mtime <= prev
    {
        let now = SystemTime::now();
        let max_future = now + std::time::Duration::from_secs(2);
        let small_bump = prev
            .checked_add(std::time::Duration::from_millis(10))
            .unwrap_or(now)
            .min(max_future);
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(small_bump));
        let still_stale = fs::symlink_metadata(path)
            .and_then(|m| m.modified())
            .is_ok_and(|m| m <= prev);
        if still_stale {
            let coarse_bump = prev
                .checked_add(std::time::Duration::from_secs(1))
                .unwrap_or(now)
                .min(max_future);
            let ok = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|f| f.set_modified(coarse_bump))
                .is_ok();
            if !ok {
                std::thread::sleep(std::time::Duration::from_millis(2));
                if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
                    let _ = f.set_modified(SystemTime::now());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn remove_dir_all_force(dir: &Path) {
    if fs::remove_dir_all(dir).is_ok() {
        return;
    }
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        clear_readonly_if_needed(entry.path());
    }
    let _ = fs::remove_dir_all(dir);
}

pub(super) fn unlink_dir_links(junctions: &[PathBuf]) {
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

pub(super) fn configured_max_sandbox_file_mb() -> u64 {
    std::env::var("REBUT_MAX_SANDBOX_FILE_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&mb| mb > 0)
        .unwrap_or(DEFAULT_MAX_SANDBOX_FILE_MB)
}
