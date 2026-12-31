//! Panic-safe RAII lock and file-restoration guards for unsandboxed mutation runs.

use super::pyshim::write_file_replacing;
use crate::foundation::fs_util::FileLockGuard;
use std::path::{Path, PathBuf};

/// Reentrant intra-process + inter-process lock guard ensuring concurrent threads or
/// subagent processes never mutate or test the same repository simultaneously.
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
