use super::diag;
use super::text::{normalize_rel_path, sha256_hex};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_SOURCE_FILE_BYTES: u64 = 1_048_576; // 1 MB DoS guard

pub fn read_bounded_source_file(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    (meta.is_file() && meta.len() <= MAX_SOURCE_FILE_BYTES)
        .then(|| fs::read_to_string(path).ok())
        .flatten()
}

pub fn resolve_state_dir(repo_path: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    Some(if p.is_absolute() { p } else { repo_path.join(p) })
}

pub fn rebut_state_dir(repo_path: &Path) -> Option<PathBuf> {
    resolve_state_dir(repo_path, &std::env::var("REBUT_STATE_DIR").ok()?)
}

/// Returns the platform-appropriate OS cache directory for external Rebut artifacts
/// (`mut_target/`, external `state/`, per-repo locks) so the live repo working tree stays 0-byte clean.
pub fn rebut_os_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("rebut");
        }
        std::env::temp_dir().join("rebut-cache")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("rebut");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".cache").join("rebut");
        }
        std::env::temp_dir().join("rebut-cache")
    }
}

fn normalized_repo_identity(repo_path: &Path) -> String {
    let resolved = strip_windows_verbatim_prefix(
        fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf()),
    );
    let forward = resolved.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_string();
    #[cfg(windows)]
    { forward.to_ascii_lowercase() }
    #[cfg(not(windows))]
    { forward }
}

/// Deterministic 12-hex-char cache key for a repository path (Windows `\\?\` & case-normalized).
pub fn repo_cache_key(repo_path: &Path) -> String {
    sha256_hex(normalized_repo_identity(repo_path).as_bytes())[..12].to_string()
}

type StateModeCacheEntry = (Option<(u128, u64)>, &'static str);
static STATE_MODE_CACHE: OnceLock<Mutex<HashMap<String, StateModeCacheEntry>>> = OnceLock::new();

fn cached_repo_state_mode(repo_path: &Path) -> &'static str {
    let toml_path = repo_path.join("rebut.toml");
    let sig = fs::metadata(&toml_path).ok().map(|m| {
        let mtime_ns = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
        (mtime_ns, m.len())
    });
    let repo_key = normalized_repo_identity(repo_path);
    let cache = STATE_MODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((cached_sig, cached_mode)) = guard.get(&repo_key)
            && *cached_sig == sig
        {
            return cached_mode;
        }
    }
    let mode: &'static str = if sig.is_some() {
        fs::read_to_string(&toml_path)
            .ok()
            .and_then(|raw_toml| toml::from_str::<toml::Value>(&raw_toml).ok())
            .and_then(|doc| doc.get("project")?.get("state_mode")?.as_str().map(|s| {
                if s.trim().eq_ignore_ascii_case("external") { "external" } else { "local" }
            }))
            .unwrap_or("local")
    } else {
        "local"
    };
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    if guard.len() >= 1024 {
        guard.clear();
    }
    guard.insert(repo_key, (sig, mode));
    mode
}

pub fn rebut_dot_dir(repo_path: &Path) -> PathBuf {
    if let Some(state_dir) = rebut_state_dir(repo_path) {
        return state_dir;
    }
    if cached_repo_state_mode(repo_path) == "external" {
        return rebut_os_cache_dir().join("state").join(repo_cache_key(repo_path));
    }
    repo_path.join(".rebut")
}

type IntraLockTable = (Mutex<HashMap<PathBuf, (ThreadId, usize)>>, Condvar);
static INTRA_FILE_LOCKS: OnceLock<IntraLockTable> = OnceLock::new();

/// Cross-platform reentrant intra-process + inter-process file lock guard.
///
/// # Security Contract
/// - Use [`FileLockGuard::try_acquire`] (fail-closed) for integrity-critical locks.
/// - [`FileLockGuard::acquire`] is intentionally fail-open on timeout (warns and continues
///   unlocked) for best-effort telemetry/session callers ONLY.
pub struct FileLockGuard {
    lock_key: PathBuf,
    lock_file: Option<PathBuf>,
    is_outer: bool,
    holds_intra: bool,
}

impl FileLockGuard {
    fn release_intra_lock(lock_key: &Path) {
        if let Some((table_lock, cvar)) = INTRA_FILE_LOCKS.get() {
            let mut guard = match table_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let should_notify = match guard.get(lock_key).copied() {
                Some((owner, depth)) if owner == thread::current().id() => {
                    if depth > 1 {
                        guard.insert(lock_key.to_path_buf(), (owner, depth - 1));
                        false
                    } else {
                        guard.remove(lock_key);
                        true
                    }
                }
                _ => false,
            };
            if should_notify {
                cvar.notify_all();
            }
        }
    }

    pub fn try_acquire_at_path(lock_path: PathBuf, timeout: Duration) -> Result<Self, String> {
        Self::try_acquire_at_path_with_stale(lock_path, timeout, Duration::from_secs(60))
    }

    pub fn try_acquire_at_path_with_stale(
        lock_path: PathBuf,
        timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, String> {
        let parent = lock_path
            .parent()
            .ok_or_else(|| format!("Lock path has no parent directory: {}", lock_path.display()))?;
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create lock directory {}: {}",
                parent.display(),
                e
            )
        })?;
        let canon_dir = parent.canonicalize().unwrap_or_else(|_| parent.to_path_buf());
        let clean_name = lock_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".rebut.lock");
        let lock_key = canon_dir.join(clean_name);
        let lock_path = parent.join(clean_name);

        let (table_lock, cvar) =
            INTRA_FILE_LOCKS.get_or_init(|| (Mutex::new(HashMap::new()), Condvar::new()));
        let tid = thread::current().id();
        let start = Instant::now();

        let is_outer = {
            let mut guard = match table_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                match guard.get(&lock_key).copied() {
                    Some((owner, _)) if owner != tid => {
                        let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                            let err_msg = format!(
                                "Timed out after {}ms waiting for intra-process lock {}",
                                timeout.as_millis(),
                                lock_path.display()
                            );
                            diag::warn("lock", &err_msg);
                            return Err(err_msg);
                        };
                        let wait_res = cvar.wait_timeout(guard, remaining);
                        guard = match wait_res {
                            Ok((g, _)) => g,
                            Err(poisoned) => poisoned.into_inner().0,
                        };
                    }
                    Some((_, depth)) => {
                        guard.insert(lock_key.clone(), (tid, depth + 1));
                        break false;
                    }
                    None => {
                        guard.insert(lock_key.clone(), (tid, 1));
                        break true;
                    }
                }
            }
        };

        if !is_outer {
            return Ok(Self {
                lock_key,
                lock_file: None,
                is_outer: false,
                holds_intra: true,
            });
        }

        let mut retries = 0u32;
        let last_err: std::io::Error = loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(Self {
                        lock_key,
                        lock_file: Some(lock_path),
                        is_outer: true,
                        holds_intra: true,
                    });
                }
                Err(e) => {
                    if let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && SystemTime::now()
                            .duration_since(modified)
                            .unwrap_or(Duration::ZERO)
                            > stale_after
                    {
                        diag::warn(
                            "lock",
                            format!(
                                "Removing stale lock file {} (>{}s old)",
                                lock_path.display(),
                                stale_after.as_secs()
                            ),
                        );
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if start.elapsed() >= timeout {
                        break e;
                    }
                    let wait_ms = (1u64 << (retries.min(4))).min(15);
                    retries = retries.saturating_add(1);
                    thread::sleep(Duration::from_millis(wait_ms));
                }
            }
        };

        Self::release_intra_lock(&lock_key);
        let err_msg = format!(
            "Timed out after {}ms waiting for file lock {} ({})",
            timeout.as_millis(),
            lock_path.display(),
            last_err
        );
        diag::warn("lock", &err_msg);
        Err(err_msg)
    }

    pub fn try_acquire_with_timeout(
        repo_path: &Path,
        lock_name: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        let dot_dir = rebut_dot_dir(repo_path);
        let clean_name = Path::new(lock_name)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".rebut.lock");
        Self::try_acquire_at_path(dot_dir.join(clean_name), timeout)
    }

    pub fn try_acquire(repo_path: &Path, lock_name: &str) -> Result<Self, String> {
        Self::try_acquire_with_timeout(repo_path, lock_name, Duration::from_secs(30))
    }

    pub fn acquire(repo_path: &Path, lock_name: &str) -> Self {
        match Self::try_acquire(repo_path, lock_name) {
            Ok(guard) => guard,
            Err(err) => {
                diag::warn(
                    "lock",
                    format!("{} — continuing unlocked for non-fallible caller", err),
                );
                Self {
                    lock_key: rebut_dot_dir(repo_path).join(lock_name),
                    lock_file: None,
                    is_outer: false,
                    holds_intra: false,
                }
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        if self.is_outer
            && let Some(ref lock_path) = self.lock_file
        {
            let _ = fs::remove_file(lock_path);
        }
        if self.holds_intra {
            Self::release_intra_lock(&self.lock_key);
        }
    }
}

/// Atomically writes text under a per-repo `.rebut/` file lock.
///
/// # Security Contract
/// Intended ONLY for locked internal `.rebut/` state files. For private keys, receipts, or
/// user-supplied output paths (requiring symlink refusal, `create_new`, and Unix `0o600`), use
/// [`write_bytes_atomic`].
pub fn atomic_write_locked(
    repo_path: &Path,
    lock_name: &str,
    target: &Path,
    content: &str,
) -> Result<(), String> {
    let _guard = FileLockGuard::try_acquire(repo_path, lock_name)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rebut_tmp");
    let tmp_name = format!("{}.tmp.{}.{}", base_name, std::process::id(), seq);
    let tmp_path = match target.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    fs::write(&tmp_path, content)
        .map_err(|e| format!("Failed to write temp file {}: {}", tmp_path.display(), e))?;

    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp_path, target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                // Retry on Windows ERROR_ACCESS_DENIED (5) and ERROR_SHARING_VIOLATION (32)
                let is_transient = e.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(e.raw_os_error(), Some(5) | Some(32));
                last_err = Some(e);
                if attempt < 4 && is_transient {
                    thread::sleep(Duration::from_millis(15 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    Err(format!(
        "Failed to rename temp file to {}: {}",
        target.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

static RECEIPT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Atomically writes arbitrary bytes to `out_path` using a unique `create_new` sibling temp file
/// in `out_path.parent()` (NEVER touching `.rebut/`!), refusing symlink destinations and enforcing
/// Unix `0o600` BEFORE writing when `is_private == true`.
pub fn write_bytes_atomic(out_path: &Path, bytes: &[u8], is_private: bool) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to write through symlink destination `{}`.",
            out_path.display()
        ));
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create output parent directory `{}`: {}",
                parent.display(),
                e
            )
        })?;
    }

    let parent_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rebut.out");

    let mut tmp_path = None;
    let mut open_file = None;
    for _ in 0..16 {
        let seq = RECEIPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cand = parent_dir.join(format!(
            ".{}.rebut_tmp_{}_{}_{}",
            file_name,
            std::process::id(),
            nanos,
            seq
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if is_private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&cand) {
            Ok(f) => {
                tmp_path = Some(cand);
                open_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to create temporary file `{}`: {}",
                    cand.display(),
                    e
                ));
            }
        }
    }

    let (tmp_path, mut f) = match (tmp_path, open_file) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(format!(
                "Failed to allocate unique temporary file for `{}`.",
                out_path.display()
            ));
        }
    };

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        if is_private {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                format!(
                    "Failed to enforce 0o600 permissions on private key temp file `{}`: {}",
                    tmp_path.display(),
                    e
                )
            })?;
        }
        #[cfg(not(unix))]
        let _ = is_private;
        f.write_all(bytes)
            .map_err(|e| format!("Failed writing `{}`: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing `{}`: {}", tmp_path.display(), e))?;
        Ok(())
    })();
    drop(f);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, out_path) {
        #[cfg(windows)]
        {
            if let Ok(meta) = fs::symlink_metadata(out_path)
                && !meta.file_type().is_symlink()
            {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(out_path, perms);
                }
                if fs::remove_file(out_path).is_ok() && fs::rename(&tmp_path, out_path).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to atomically rename into `{}`: {}",
            out_path.display(),
            e
        ));
    }

    Ok(())
}

fn has_windows_drive_prefix(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn sanitize_absolute_repo_path(repo_path: &Path, raw: &str) -> Option<String> {
    let cand_path = Path::new(raw);
    for comp in cand_path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }
    let canon_repo = repo_path.canonicalize().ok()?;
    let mut probe = cand_path;
    let mut trailing: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() && fs::symlink_metadata(probe).is_err() {
        let name = probe.file_name()?.to_os_string();
        trailing.push(name);
        probe = probe.parent()?;
    }
    let mut resolved = probe.canonicalize().ok()?;
    for part in trailing.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(&canon_repo) {
        return None;
    }
    let rel = resolved.strip_prefix(&canon_repo).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let cleaned = rel_str
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    if cleaned.is_empty() || cleaned.contains(':') || cleaned.contains('\0') {
        None
    } else {
        Some(cleaned)
    }
}

/// Security boundary: ensures `candidate` is a strictly relative path inside `repo_path`
/// with zero `..` traversal, zero external root escape, and no symlink escape outside `repo_path`
/// (failing closed even on dangling symlinks via `symlink_metadata`).
/// Absolute paths inside `repo_path` (including non-existent new files) are normalized to repo-relative.
pub fn sanitize_repo_relative_path(repo_path: &Path, candidate: &str) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    let cand_path = Path::new(trimmed);
    let is_rooted = cand_path.is_absolute()
        || norm.starts_with('/')
        || has_windows_drive_prefix(&norm)
        || cand_path
            .components()
            .next()
            .is_some_and(|c| matches!(c, Component::Prefix(_) | Component::RootDir));
    if is_rooted {
        return sanitize_absolute_repo_path(repo_path, trimmed);
    }
    if norm.contains(':') {
        return None;
    }
    let rel_path = Path::new(&norm);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let Ok(canon_repo) = repo_path.canonicalize() else {
        return None;
    };
    let mut current = repo_path.to_path_buf();
    for comp in rel_path.components() {
        if let Component::Normal(part) = comp {
            current.push(part);
            if fs::read_link(&current).is_ok() {
                let Ok(canon_cur) = current.canonicalize() else {
                    return None;
                };
                if !canon_starts_with_os(&canon_cur, &canon_repo) {
                    return None;
                }
            }
        }
    }
    let joined = repo_path.join(rel_path);
    let mut probe = joined.as_path();
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent == probe {
            break;
        }
        probe = parent;
    }
    if probe.exists() {
        let Ok(canon_probe) = probe.canonicalize() else {
            return None;
        };
        if !canon_starts_with_os(&canon_probe, &canon_repo) {
            return None;
        }
    }
    let parts: Vec<String> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let cleaned = parts.join("/");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedRepoPath {
    Inside(String),
    Outside(PathBuf),
    Unresolvable(String),
}

fn anchor_path(raw: &Path) -> PathBuf {
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(raw))
            .unwrap_or_else(|_| raw.to_path_buf())
    }
}

pub(crate) fn canonicalize_with_tail(raw_path: &Path) -> PathBuf {
    let anchored = anchor_path(raw_path);
    let mut cur = PathBuf::new();
    for comp in anchored.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Resolve symlinks on `cur` BEFORE applying `..` so `symlink/../target` follows the real symlink target!
                if cur.exists()
                    && let Ok(real) = cur.canonicalize()
                {
                    cur = real;
                }
                let can_pop = cur
                    .components()
                    .next_back()
                    .is_some_and(|c| matches!(c, Component::Normal(_)));
                if can_pop {
                    cur.pop();
                }
            }
            Component::Normal(part) => {
                cur.push(part);
                if cur.exists()
                    && let Ok(real) = cur.canonicalize()
                {
                    cur = real;
                }
            }
        }
    }
    cur
}

/// Resolves a raw path canonically (`canonicalize_with_tail` BEFORE `strip_prefix`) so
/// traversal vectors such as `src/../rebut.toml` normalize to `Inside("rebut.toml")` and
/// escapes such as `../../Cargo.toml` (even with `--path .`) or `symlink/../outside`
/// resolve to `Outside(...)` rather than failing open.
///
/// # Security Contract
/// Hook/shell path classifier ONLY — intentionally collapses `..`, strips shell quotes, leaves
/// NTFS ADS (`:$DATA`) for downstream governance matchers, and uses `Path::exists()` (dangling
/// symlinks return `Inside`). NEVER use as a file I/O write jail; use [`sanitize_repo_relative_path`].
pub(crate) fn resolve_canonical_repo_path(repo_path: &Path, raw_path: &str) -> ResolvedRepoPath {
    let trimmed = raw_path
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() || trimmed.contains('\0') {
        return ResolvedRepoPath::Unresolvable(trimmed.to_string());
    }
    let slash_norm = trimmed.replace('\\', "/");
    let candidate = Path::new(&slash_norm);
    let anchored_repo = anchor_path(repo_path);
    let abs_raw = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        anchored_repo.join(candidate)
    };
    let canon_repo = canonicalize_with_tail(&anchored_repo);
    let canon_cand = canonicalize_with_tail(&abs_raw);

    if let Ok(rel) = canon_cand.strip_prefix(&canon_repo) {
        let rel_str = normalize_rel_path(&rel.to_string_lossy());
        if rel_str.is_empty() {
            return ResolvedRepoPath::Inside(".".to_string());
        }
        return ResolvedRepoPath::Inside(rel_str);
    }
    ResolvedRepoPath::Outside(canon_cand)
}

/// Strips Windows extended-length verbatim path prefixes (`\\?\` and `\\?\UNC\`) produced by
/// `fs::canonicalize` on Windows so callers receive clean standard paths.
pub fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    if let Some(s) = p.to_str() {
        if s.as_bytes()
            .get(..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
        {
            return PathBuf::from(format!(r"\\{}", &s[8..]));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p
}

/// Case-aware canonical containment check (case-insensitive on Windows, exact on Unix).
pub fn canon_starts_with_os(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let p = strip_windows_verbatim_prefix(path.to_path_buf()).to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        let r = strip_windows_verbatim_prefix(root.to_path_buf()).to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        let r_trim = r.trim_end_matches('\\');
        p == r_trim || p.starts_with(&format!("{}\\", r_trim))
    }
    #[cfg(not(windows))]
    { path.starts_with(root) }
}

/// Case-aware repo-relative extraction for two canonicalized (or lexically normalized) paths.
pub fn canonical_rel_in_repo(canon_repo: &Path, canon_file: &Path) -> Option<String> {
    if !canon_starts_with_os(canon_file, canon_repo) {
        return None;
    }
    let f = strip_windows_verbatim_prefix(canon_file.to_path_buf()).to_string_lossy().replace('\\', "/");
    let r = strip_windows_verbatim_prefix(canon_repo.to_path_buf()).to_string_lossy().replace('\\', "/");
    let r_trim = r.trim_end_matches('/');
    #[cfg(windows)]
    let tail = {
        let (f_low, r_low) = (f.to_ascii_lowercase(), r_trim.to_ascii_lowercase());
        if f_low == r_low { "" } else if f_low.starts_with(&format!("{}/", r_low)) { &f[r_trim.len() + 1..] } else { return None; }
    };
    #[cfg(not(windows))]
    let tail = if f == r_trim { "" } else { f.strip_prefix(&format!("{}/", r_trim))? };
    let norm = normalize_rel_path(tail);
    if norm.is_empty() { None } else { Some(norm) }
}

fn normalize_lexical_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in strip_windows_verbatim_prefix(anchor_path(path)).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir if matches!(out.components().next_back(), Some(Component::Normal(_))) => { out.pop(); }
            Component::ParentDir => {}
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

/// Pure lexical (non-symlink-following) repo containment check for BOTH absolute and relative `target`.
pub fn lexical_rel_in_repo(repo_root: &Path, target: &Path) -> Option<String> {
    let lex_target = normalize_lexical_abs(target);
    canonical_rel_in_repo(&normalize_lexical_abs(repo_root), &lex_target).or_else(|| {
        canonical_rel_in_repo(&normalize_lexical_abs(&canonicalize_with_tail(&anchor_path(repo_root))), &lex_target)
    })
}

/// Fail-closed check detecting whether any symlink component along `raw_path` is dangling or
/// resolves outside canonical `repo_path`. Returns `true` when blocked/unsafe.
pub fn is_dangling_or_escaping_symlink(repo_path: &Path, raw_path: &str) -> bool {
    let trimmed = raw_path
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let Ok(canon_repo) = fs::canonicalize(repo_path) else {
        return true;
    };
    let slash_norm = trimmed.replace('\\', "/");
    let candidate = Path::new(&slash_norm);
    let anchored_repo = anchor_path(repo_path);
    let (mut cursor, rel_tail) = if !candidate.is_absolute() {
        (canon_repo.clone(), candidate.to_path_buf())
    } else if let Ok(r) = candidate.strip_prefix(&canon_repo) {
        (canon_repo.clone(), r.to_path_buf())
    } else if let Ok(r) = candidate.strip_prefix(&anchored_repo) {
        (canon_repo.clone(), r.to_path_buf())
    } else {
        (PathBuf::new(), candidate.to_path_buf())
    };
    let mut inside_repo = !cursor.as_os_str().is_empty();
    for comp in rel_tail.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                cursor.push(comp.as_os_str());
                if fs::read_link(&cursor).is_ok() {
                    match fs::canonicalize(&cursor) {
                        Ok(real) if canon_starts_with_os(&real, &canon_repo) => {
                            cursor = real;
                            inside_repo = true;
                        }
                        Ok(real) if !inside_repo && canon_starts_with_os(&canon_repo, &real) => {
                            cursor = real;
                        }
                        _ => return true,
                    }
                } else if !inside_repo && canon_starts_with_os(&cursor, &canon_repo) {
                    inside_repo = true;
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if fs::read_link(&cursor).is_ok() {
                    match fs::canonicalize(&cursor) {
                        Ok(real) if canon_starts_with_os(&real, &canon_repo) => cursor = real,
                        _ => return true,
                    }
                }
                cursor.pop();
                if inside_repo && !canon_starts_with_os(&cursor, &canon_repo) {
                    return true;
                }
            }
        }
    }
    false
}

const ALWAYS_NOISY_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", ".venv", ".env", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".nox", "node_modules", "bower_components", "target", ".next",
    ".nuxt", ".svelte-kit", "site-packages", ".rebut", "temp_dirty", ".idea", ".vscode",
    "htmlcov",
];

const ROOT_ONLY_NOISY_DIRS: &[&str] = &[
    "env", "venv", "build", "dist", "out", "vendor", "third_party", "data_output", "coverage",
];

const SOURCE_CONTAINER_DIRS: &[&str] = &["src", "internal", "app", "lib", "pkg"];

fn is_always_noisy_part(part: &str) -> bool {
    ALWAYS_NOISY_DIRS.contains(&part)
        || part.ends_with(".egg-info")
        || part.starts_with("venv_")
        || part.starts_with(".venv")
        || part.starts_with("temp_dirty")
}

pub(crate) fn is_noisy_rel_dir(rel_path: &str) -> bool {
    let norm = rel_path
        .replace('\\', "/")
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, &part) in parts.iter().enumerate() {
        if is_always_noisy_part(part) {
            return true;
        }
        if ROOT_ONLY_NOISY_DIRS.contains(&part) {
            let under_source_parent = parts[..idx]
                .iter()
                .any(|anc| SOURCE_CONTAINER_DIRS.contains(anc));
            if idx == 0 || !under_source_parent {
                return true;
            }
        }
    }
    false
}

pub fn is_noisy_dir(dir_name: &str, rel_path: &str) -> bool {
    let trimmed_rel = rel_path.trim();
    if trimmed_rel.is_empty() {
        let lower = dir_name.trim().to_ascii_lowercase();
        return is_always_noisy_part(&lower) || ROOT_ONLY_NOISY_DIRS.contains(&lower.as_str());
    }
    if is_noisy_rel_dir(trimmed_rel) {
        return true;
    }
    let lower_dir = dir_name.trim().to_ascii_lowercase();
    is_always_noisy_part(&lower_dir)
}

/// Walks regular files inside `repo_path` without following symlinks, pruning noisy build/cache
/// directories (`is_noisy_dir`) while never filtering regular files at root (e.g. `venv_helper.py`).
pub(crate) fn walk_repo_files(
    repo_path: &Path,
    max_depth: Option<usize>,
    sort_by_name: bool,
) -> impl Iterator<Item = walkdir::DirEntry> + '_ {
    let mut wd = walkdir::WalkDir::new(repo_path).follow_links(false);
    if let Some(d) = max_depth {
        wd = wd.max_depth(d);
    }
    if sort_by_name {
        wd = wd.sort_by_file_name();
    }
    wd.into_iter()
        .filter_entry(move |e| {
            if e.file_type().is_dir() && e.depth() > 0 {
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        })
        .filter_map(|res| res.ok())
        .filter(|e| e.file_type().is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_lock_reentrant_and_atomic_write() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        let _outer = FileLockGuard::acquire(repo, ".test.lock");
        let _inner = FileLockGuard::acquire(repo, ".test.lock");
        let target = repo.join(".rebut").join("sample.txt");
        atomic_write_locked(repo, ".test.lock", &target, "hello atomic").expect("atomic write");
        assert_eq!(fs::read_to_string(&target).expect("read"), "hello atomic");
        drop(_inner);
        drop(_outer);

        let contended = repo.join(".rebut").join(".contended.lock");
        fs::create_dir_all(repo.join(".rebut")).expect("mkdir .rebut");
        fs::write(&contended, "999999").expect("seed lock");
        let timeout_res = FileLockGuard::try_acquire_with_timeout(
            repo,
            ".contended.lock",
            Duration::from_millis(40),
        );
        assert!(timeout_res.is_err(), "Expected timeout Err when lock is held");
        let stale_keep_res = FileLockGuard::try_acquire_at_path_with_stale(
            contended.clone(),
            Duration::from_millis(40),
            Duration::from_secs(600),
        );
        assert!(
            stale_keep_res.is_err(),
            "Active lock younger than stale_after=600s must NOT be evicted"
        );
        let _ = fs::remove_file(&contended);
    }

    #[test]
    fn test_resolve_state_dir_and_walk_repo_files() {
        let repo = Path::new("repo_root");
        assert_eq!(resolve_state_dir(repo, ""), None);
        assert_eq!(
            resolve_state_dir(repo, "state/out"),
            Some(repo.join("state/out"))
        );

        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join("src/app.py"), "x = 1\n").unwrap();
        fs::write(root.join("venv_helper.py"), "y = 2\n").unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), "").unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let files: Vec<String> = walk_repo_files(root, Some(8), true)
            .map(|e| {
                normalize_rel_path(
                    &e.path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy(),
                )
            })
            .collect();
        assert_eq!(files, vec!["src/app.py", "venv_helper.py"]);
    }

    #[test]
    fn test_sanitize_repo_relative_path_and_noisy_dirs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        fs::create_dir_all(root.join("src/build")).unwrap();
        assert_eq!(
            sanitize_repo_relative_path(root, "src/new_file.py"),
            Some("src/new_file.py".to_string())
        );
        assert_eq!(sanitize_repo_relative_path(root, "../escape.py"), None);
        assert_eq!(sanitize_repo_relative_path(root, "src/app.py:$DATA"), None);
        // Rooted absolute path carrying NTFS ADS (`:`) must also fail closed
        let abs_ads = format!("{}/src/app.py:$DATA", root.display());
        assert_eq!(sanitize_repo_relative_path(root, &abs_ads), None);
        assert!(is_noisy_dir("build", "build"));
        assert!(!is_noisy_dir("build", "src/build"));
        assert!(is_noisy_dir("node_modules", "src/node_modules"));

        // Direct write_bytes_atomic & resolve_canonical_repo_path checks
        let out_file = root.join("sub").join("secret.key");
        write_bytes_atomic(&out_file, b"secret-bytes", true).expect("atomic private write");
        assert_eq!(fs::read(&out_file).unwrap(), b"secret-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            resolve_canonical_repo_path(root, "src/../rebut.toml"),
            ResolvedRepoPath::Inside("rebut.toml".to_string())
        );
        assert!(matches!(
            resolve_canonical_repo_path(root, "../../outside.txt"),
            ResolvedRepoPath::Outside(_)
        ));
    }
}
