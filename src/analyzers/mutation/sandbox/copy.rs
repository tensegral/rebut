//! Workspace allowlist copy, `node_modules` symlink/junction audit, and `MutationSandbox`.

use super::pyshim::{
    canonicalize_clean, configured_max_sandbox_file_mb, path_starts_with_os, remove_dir_all_force,
    render_sitecustomize_py, strip_windows_verbatim_prefix, unlink_dir_links, write_file_replacing,
};
use crate::analyzers::mutation::process;
use crate::foundation::diag;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let walker = WalkDir::new(orig_repo)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if !e.file_type().is_dir() || has_node_modules_ancestor(e.path(), orig_repo) {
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
        let is_link = meta.file_type().is_symlink() || fs::read_link(&pkg_path).is_ok();
        if !is_link {
            continue;
        }
        let Ok(resolved_target) = canonicalize_clean(&pkg_path) else {
            continue;
        };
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
            diag::warn("sandbox", &msg);
            warnings.push(msg);
        }
    }
}

fn create_dir_link(orig_target: &Path, link_dest: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let link_win = link_dest.to_string_lossy().replace('/', "\\");
        let target_win = orig_target.to_string_lossy().replace('/', "\\");
        let is_safe_cmd_path = |s: &str| {
            !s.is_empty()
                && !s.chars().any(|c| {
                    matches!(
                        c,
                        '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n' | '\0'
                    )
                })
        };
        if is_safe_cmd_path(&link_win) && is_safe_cmd_path(&target_win) {
            let mut cmd = Command::new("cmd");
            cmd.env_clear();
            for var in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATH"] {
                if let Some(v) = std::env::var_os(var) {
                    cmd.env(var, v);
                }
            }
            cmd.raw_arg(format!("/c mklink /J \"{}\" \"{}\"", link_win, target_win));
            let junction_ok = cmd
                .output()
                .is_ok_and(|out| out.status.success() && link_dest.exists());
            if junction_ok {
                return true;
            }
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

fn copy_workspace_tree(
    orig_repo: &Path,
    sandbox_dir: &Path,
    max_file_mb: u64,
) -> Result<(), String> {
    let max_file_bytes = max_file_mb.max(1).saturating_mul(1024 * 1024);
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

    let walker = WalkDir::new(orig_repo)
        .max_depth(16)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let lower = e.file_name().to_string_lossy().to_ascii_lowercase();
                if has_cargo_parent_dir(e.path(), orig_repo)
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
        let entry = entry_res.map_err(|e| {
            format!(
                "Failed walking repository '{}' while building sandbox: {}",
                orig_repo.display(),
                e
            )
        })?;
        if entry.file_type().is_file() {
            let meta = entry.metadata().map_err(|e| {
                format!(
                    "Failed reading metadata for '{}': {}",
                    entry.path().display(),
                    e
                )
            })?;
            let rel = entry.path().strip_prefix(orig_repo).map_err(|e| {
                format!(
                    "Failed computing relative path for '{}': {}",
                    entry.path().display(),
                    e
                )
            })?;
            if meta.len() > max_file_bytes {
                diag::debug(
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
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed creating sandbox directory '{}': {}",
                        parent.display(),
                        e
                    )
                })?;
            }
            fs::copy(entry.path(), &dest).map_err(|e| {
                format!(
                    "Failed copying '{}' into sandbox '{}': {}",
                    entry.path().display(),
                    dest.display(),
                    e
                )
            })?;
        }
    }
    Ok(())
}

fn link_sandbox_env_dirs(
    orig_repo: &Path,
    sandbox_dir: &Path,
    junctions: &mut Vec<PathBuf>,
) -> Result<Vec<String>, String> {
    for link_name in [".venv", "venv", "vendor"] {
        let orig_dir = orig_repo.join(link_name);
        let link_dest = sandbox_dir.join(link_name);
        if orig_dir.is_dir() && !link_dest.exists() && create_dir_link(&orig_dir, &link_dest) {
            junctions.push(link_dest);
        }
    }

    let mut workspace_symlink_warnings = Vec::new();
    let node_modules_dirs = discover_node_modules_dirs(orig_repo)?;
    for orig_nm in node_modules_dirs {
        inspect_node_modules_workspace_symlinks(
            &orig_nm,
            orig_repo,
            sandbox_dir,
            &mut workspace_symlink_warnings,
        );
        let Ok(rel_nm) = orig_nm.strip_prefix(orig_repo) else {
            continue;
        };
        let link_dest = sandbox_dir.join(rel_nm);
        if let Some(parent) = link_dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed creating parent directory for node_modules link '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
        if !link_dest.exists() && create_dir_link(&orig_nm, &link_dest) {
            junctions.push(link_dest);
        }
    }
    Ok(workspace_symlink_warnings)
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

    pub fn workspace_symlink_warnings(&self) -> &[String] {
        &self.workspace_symlink_warnings
    }

    pub fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
        strip_windows_verbatim_prefix(p)
    }

    pub fn run_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
        process::run_cmd_with_timeout(cmd, timeout_ms)
    }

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

    pub fn write_file(&self, rel_path: impl AsRef<Path>, content: &str) -> Result<PathBuf, String> {
        let dest = self.resolve_sandbox_rel(rel_path.as_ref())?;
        write_file_replacing(&dest, content)?;
        Ok(dest)
    }

    pub fn overwrite_rel(
        &self,
        rel_path: impl AsRef<Path>,
        content: &str,
    ) -> Result<PathBuf, String> {
        self.write_file(rel_path, content)
    }

    pub fn restore_rel(
        &self,
        rel_path: impl AsRef<Path>,
        original_content: &str,
    ) -> Result<PathBuf, String> {
        let dest = self.resolve_sandbox_rel(rel_path.as_ref())?;
        let prev_mtime = fs::metadata(&dest).ok().and_then(|m| m.modified().ok());
        write_file_replacing(&dest, original_content)?;
        // Bump restored `.rs` file mtime past prior mtime so 1s-granularity filesystems never
        // let Cargo reuse a stale mutated `.rlib` on subsequent targets or Layer-2A impact runs.
        if dest
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        {
            let now = SystemTime::now();
            let target_mtime = match prev_mtime {
                Some(pm) if pm >= now => pm + std::time::Duration::from_secs(1),
                _ => now + std::time::Duration::from_millis(50),
            };
            if let Ok(f) = fs::OpenOptions::new().write(true).open(&dest) {
                let _ = f.set_modified(target_mtime);
            }
        }
        Ok(dest)
    }

    pub fn create(repo_path: &Path) -> Result<Self, String> {
        Self::create_with_max_mb(repo_path, configured_max_sandbox_file_mb())
    }

    pub fn create_with_extra_orig_repo(
        repo_path: &Path,
        extra_orig: Option<&Path>,
    ) -> Result<Self, String> {
        let res = Self::create_inner(repo_path, configured_max_sandbox_file_mb(), extra_orig);
        if let Err(ref err) = res {
            diag::warn("sandbox", err);
        }
        res
    }

    pub fn create_with_max_mb(repo_path: &Path, max_file_mb: u64) -> Result<Self, String> {
        let res = Self::create_inner(repo_path, max_file_mb, None);
        if let Err(ref err) = res {
            diag::warn("sandbox", err);
        }
        res
    }

    fn create_inner(
        repo_path: &Path,
        max_file_mb: u64,
        extra_orig: Option<&Path>,
    ) -> Result<Self, String> {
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
        let mut redirect_origins: Vec<PathBuf> = vec![orig_repo.clone()];
        if let Some(extra) = extra_orig
            && let Ok(clean_extra) = canonicalize_clean(extra)
            && clean_extra != orig_repo
        {
            redirect_origins.push(clean_extra);
        }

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
        fs::create_dir_all(&raw_pyshim_dir).map_err(|e| {
            remove_dir_all_force(&sandbox_dir);
            format!(
                "Failed to create Python sandbox shim dir '{}': {}",
                raw_pyshim_dir.display(),
                e
            )
        })?;
        let pyshim_dir = canonicalize_clean(&raw_pyshim_dir).unwrap_or(raw_pyshim_dir);
        let shim_path = pyshim_dir.join("sitecustomize.py");
        let shim_src = render_sitecustomize_py(&redirect_origins, &sandbox_dir);
        if let Err(e) = fs::write(&shim_path, shim_src) {
            remove_dir_all_force(&pyshim_dir);
            remove_dir_all_force(&sandbox_dir);
            return Err(format!(
                "Failed to write Python sandbox shim '{}': {}",
                pyshim_dir.display(),
                e
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o400));
        }

        let mut junctions: Vec<PathBuf> = Vec::new();
        if let Err(e) = copy_workspace_tree(&orig_repo, &sandbox_dir, max_file_mb) {
            unlink_dir_links(&junctions);
            remove_dir_all_force(&sandbox_dir);
            remove_dir_all_force(&pyshim_dir);
            return Err(e);
        }
        let workspace_symlink_warnings =
            match link_sandbox_env_dirs(&orig_repo, &sandbox_dir, &mut junctions) {
                Ok(w) => w,
                Err(e) => {
                    unlink_dir_links(&junctions);
                    remove_dir_all_force(&sandbox_dir);
                    remove_dir_all_force(&pyshim_dir);
                    return Err(e);
                }
            };

        diag::debug(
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
        if diag::keep_sandbox() {
            diag::debug(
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
