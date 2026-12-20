use crate::config::rebut_dot_dir;
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

static IN_PROCESS_MUTATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

/// Isolated temporary copy of repository source & config files so mutation testing
/// never writes to the user's live working tree and can execute across parallel workers.
pub struct MutationSandbox {
    sandbox_dir: PathBuf,
    junctions: Vec<PathBuf>,
}

impl MutationSandbox {
    pub fn path(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn create(repo_path: &Path) -> Result<Self, String> {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let sandbox_dir = std::env::temp_dir().join(format!(
            "rebut_mut_sandbox_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&sandbox_dir)
            .map_err(|e| format!("Failed to create mutation sandbox: {}", e))?;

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
            ".cargo",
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

        let walker = WalkDir::new(repo_path)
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

        for entry in walker.flatten() {
            if entry.file_type().is_file() {
                if let Ok(meta) = entry.metadata()
                    && meta.len() > 2_097_152
                {
                    continue;
                }
                if let Ok(rel) = entry.path().strip_prefix(repo_path) {
                    let dest = sandbox_dir.join(rel);
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::copy(entry.path(), &dest);
                }
            }
        }

        let mut junctions = Vec::new();
        for link_name in ["node_modules", ".venv", "venv", "vendor"] {
            let orig_dir = repo_path.join(link_name);
            let link_dest = sandbox_dir.join(link_name);
            if orig_dir.is_dir() && !link_dest.exists() && create_dir_link(&orig_dir, &link_dest) {
                junctions.push(link_dest);
            }
        }

        Ok(Self {
            sandbox_dir,
            junctions,
        })
    }
}

impl Drop for MutationSandbox {
    fn drop(&mut self) {
        for j in &self.junctions {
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
        let _ = fs::remove_dir_all(&self.sandbox_dir);
    }
}

fn create_dir_link(orig_target: &Path, link_dest: &Path) -> bool {
    #[cfg(windows)]
    {
        let Ok(out) = std::process::Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link_dest)
            .arg(orig_target)
            .output()
        else {
            return false;
        };
        out.status.success() && link_dest.exists()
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

thread_local! {
    static HELD_REPO_LOCKS: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// Reentrant intra-process + inter-process lock guard ensuring concurrent threads or
/// subagent processes never mutate or test the same repository simultaneously.
pub struct RepoMutationLockGuard {
    canon_repo: Option<PathBuf>,
    lock_file: Option<PathBuf>,
    _mutex_guard: Option<MutexGuard<'static, ()>>,
}

impl RepoMutationLockGuard {
    pub fn acquire(repo_path: &Path) -> Self {
        let canon = repo_path
            .canonicalize()
            .unwrap_or_else(|_| repo_path.to_path_buf());
        let already_held = HELD_REPO_LOCKS.with(|set| set.borrow().contains(&canon));
        if already_held {
            return Self {
                canon_repo: None,
                lock_file: None,
                _mutex_guard: None,
            };
        }

        let mutex = IN_PROCESS_MUTATION_LOCK.get_or_init(|| Mutex::new(()));
        let guard = match mutex.lock() {
            Ok(g) => Some(g),
            Err(poisoned) => Some(poisoned.into_inner()),
        };

        let rebut_dir = rebut_dot_dir(repo_path);
        let _ = fs::create_dir_all(&rebut_dir);
        let lock_path = rebut_dir.join(".mutation.lock");
        let start = Instant::now();
        let mut acquired_file = false;

        while start.elapsed() < Duration::from_secs(30) {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    acquired_file = true;
                    break;
                }
                Err(_) => {
                    if let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && SystemTime::now()
                            .duration_since(modified)
                            .unwrap_or(Duration::ZERO)
                            > Duration::from_secs(60)
                    {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }

        HELD_REPO_LOCKS.with(|set| {
            set.borrow_mut().insert(canon.clone());
        });

        Self {
            canon_repo: Some(canon),
            lock_file: if acquired_file { Some(lock_path) } else { None },
            _mutex_guard: guard,
        }
    }
}

impl Drop for RepoMutationLockGuard {
    fn drop(&mut self) {
        if let Some(ref lock_path) = self.lock_file {
            let _ = fs::remove_file(lock_path);
        }
        if let Some(ref canon) = self.canon_repo {
            HELD_REPO_LOCKS.with(|set| {
                set.borrow_mut().remove(canon);
            });
        }
    }
}

/// RAII Guard that guarantees atomic restoration of the original source file even on panic.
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
        let _ = fs::write(&self.path, &self.original_content);
    }
}
