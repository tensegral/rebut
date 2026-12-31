use super::paths::{GitDiffError, normalize_security_rel_path};
use crate::foundation::fs_util::{MAX_SOURCE_FILE_BYTES, is_noisy_rel_dir};
use crate::foundation::git_exec::{is_safe_git_ref, safe_git_command};
use crate::foundation::text::normalize_rel_path;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) fn run_git_bytes(repo_path: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = safe_git_command(repo_path)
        .args(args)
        .output()
        .map_err(|e| format!("Failed to spawn `git`: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("git {:?} exited with {:?}", args, out.status.code())
        } else {
            stderr
        });
    }
    Ok(out.stdout)
}

pub(super) fn rev_parse_commit(repo_path: &Path, candidate: &str) -> Option<String> {
    let spec = format!("{}^{{commit}}", candidate);
    let bytes = run_git_bytes(repo_path, &["rev-parse", "--verify", "--quiet", &spec]).ok()?;
    let sha = String::from_utf8_lossy(&bytes).trim().to_string();
    if sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

/// Returns `true` when `repo_path` is inside a git repository and ANY of `repo_rel_paths`
/// (relative to `repo_path`) has uncommitted modifications or is untracked relative to `HEAD`.
/// Fails closed (`true`) when inside a git repo and `git status` errors.
pub(crate) fn are_repo_paths_dirty_in_worktree(
    repo_path: &Path,
    repo_rel_paths: &[String],
) -> bool {
    if repo_rel_paths.is_empty() {
        return false;
    }
    let Some(git_root) = resolve_git_toplevel(repo_path) else {
        return false;
    };
    let canon_root = std::fs::canonicalize(&git_root).unwrap_or(git_root.clone());
    let canon_repo = std::fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
    let Ok(stripped_prefix) = canon_repo.strip_prefix(&canon_root) else {
        // Fail closed when repo_path cannot be cleanly anchored inside git toplevel.
        return true;
    };
    let rel_prefix = normalize_security_rel_path(&stripped_prefix.to_string_lossy());

    let targets: HashSet<String> = repo_rel_paths
        .iter()
        .map(|p| {
            let norm = normalize_security_rel_path(p);
            if rel_prefix.is_empty() {
                norm
            } else if norm.is_empty() {
                rel_prefix.clone()
            } else {
                format!("{}/{}", rel_prefix, norm)
            }
        })
        .filter(|p| !p.is_empty())
        .collect();
    if targets.is_empty() {
        return false;
    }

    let Ok(out) = safe_git_command(&git_root)
        .args([
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignored=matching",
        ])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    let matches_target = |candidate: &str| -> bool {
        let norm = normalize_security_rel_path(candidate);
        if norm.is_empty() {
            return false;
        }
        if targets.contains(&norm) {
            return true;
        }
        let dir_prefix = format!("{}/", norm);
        targets.iter().any(|t| {
            t.starts_with(&dir_prefix)
                || norm.starts_with(&format!("{}/", t))
        })
    };
    let records: Vec<&[u8]> = out.stdout.split(|&b| b == 0).collect();
    let mut idx = 0usize;
    while idx < records.len() {
        let rec = records[idx];
        idx += 1;
        if rec.len() < 4 {
            continue;
        }
        let xy = &rec[..2];
        let path_str = String::from_utf8_lossy(&rec[3..]);
        if matches_target(&path_str) {
            return true;
        }
        if (xy[0] == b'R' || xy[0] == b'C' || xy[1] == b'R' || xy[1] == b'C')
            && idx < records.len()
        {
            let orig_str = String::from_utf8_lossy(records[idx]);
            idx += 1;
            if matches_target(&orig_str) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when `repo_path` is inside a git repository whose `rebut.toml` (any case variant)
/// has uncommitted modifications or is untracked relative to `HEAD` (fail-closed on git error).
pub(crate) fn is_rebut_toml_dirty_in_worktree(repo_path: &Path) -> bool {
    are_repo_paths_dirty_in_worktree(repo_path, &["rebut.toml".to_string()])
}

/// Resolves `base` in priority order: `<base>` -> `origin/<base>` -> `refs/remotes/origin/<base>`.
pub fn resolve_base_ref(repo_path: &Path, base: &str) -> Result<(String, String), GitDiffError> {
    let trimmed = base.trim();
    if !is_safe_git_ref(trimmed) {
        return Err(GitDiffError {
            code: "INVALID_GIT_REF".to_string(),
            message: format!("Invalid or unsafe git base ref `{}`.", base),
            remediation: "Pass a valid branch, tag, or commit SHA via `--base <ref>`.".to_string(),
        });
    }
    let mut candidates = vec![trimmed.to_string()];
    if !trimmed.starts_with("origin/") && !trimmed.starts_with("refs/") {
        candidates.push(format!("origin/{}", trimmed));
    }
    if !trimmed.starts_with("refs/") {
        candidates.push(format!("refs/remotes/origin/{}", trimmed));
    }
    for cand in &candidates {
        if let Some(sha) = rev_parse_commit(repo_path, cand) {
            return Ok((cand.clone(), sha));
        }
    }
    Err(GitDiffError {
        code: "BASE_REF_UNRESOLVED".to_string(),
        message: format!(
            "Could not resolve base ref `{}` (tried: {}).",
            trimmed,
            candidates.join(", ")
        ),
        remediation: format!(
            "Ensure git history is fetched with `fetch-depth: 0` in `actions/checkout@v4`, or run `git fetch origin {}` before invoking `rebut`.",
            trimmed
        ),
    })
}

/// Resolves the canonical repository top-level directory for `repo_path` when inside a git worktree.
pub fn resolve_git_toplevel(repo_path: &Path) -> Option<PathBuf> {
    let bytes = run_git_bytes(repo_path, &["rev-parse", "--show-toplevel"]).ok()?;
    let raw = String::from_utf8_lossy(&bytes).trim().to_string();
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

/// Lists all regular blob file paths (`100644` / `100755`) tracked at `git_ref`, filtering out
/// symlinks (`120000`), submodules (`160000`), traversal segments, and noisy build/vendor dirs.
pub fn git_list_files_at_ref(repo_path: &Path, git_ref: &str) -> Vec<String> {
    if !is_safe_git_ref(git_ref) {
        return Vec::new();
    }
    let Ok(bytes) = run_git_bytes(
        repo_path,
        &[
            "-c",
            "core.quotePath=false",
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            git_ref,
        ],
    ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for chunk in bytes.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let Some(tab_pos) = chunk.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta_str = String::from_utf8_lossy(&chunk[..tab_pos]);
        let mut meta_parts = meta_str.split_whitespace();
        let mode = meta_parts.next().unwrap_or("");
        let obj_type = meta_parts.next().unwrap_or("");
        if obj_type != "blob" || !matches!(mode, "100644" | "100755") {
            continue;
        }
        let raw_path = String::from_utf8_lossy(&chunk[tab_pos + 1..]);
        let norm = normalize_rel_path(&raw_path);
        if norm.is_empty()
            || norm == ".."
            || norm.starts_with("../")
            || norm.contains("/../")
            || norm.ends_with("/..")
            || norm.contains('\n')
            || norm.contains('\r')
            || norm.contains('\0')
            || is_noisy_rel_dir(&norm)
        {
            continue;
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out.sort();
    out
}

/// Reads multiple files at `<git_ref>:<rel_path>` via a SINGLE `git cat-file --batch` pipe,
/// bounded by `MAX_SOURCE_FILE_BYTES`. Writes stdin concurrently on a scoped thread to avoid
/// OS pipe buffer deadlocks on large PRs, and rejects `\n`/`\r`/`\0` path injection.
pub fn git_batch_show_files(
    repo_path: &Path,
    specs: &[(String, String)],
) -> HashMap<(String, String), String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    let mut out = HashMap::new();
    if specs.is_empty() {
        return out;
    }
    let mut valid_specs: Vec<(String, String, String)> = Vec::with_capacity(specs.len());
    let mut seen: HashSet<(String, String)> = HashSet::with_capacity(specs.len());
    for (git_ref, rel_path) in specs {
        if !is_safe_git_ref(git_ref) {
            continue;
        }
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty()
            || norm.starts_with("..")
            || norm.contains("/../")
            || norm.contains('\n')
            || norm.contains('\r')
            || norm.contains('\0')
        {
            continue;
        }
        let key = (git_ref.clone(), rel_path.clone());
        if seen.insert(key) {
            let spec = format!("{}:{}", git_ref, norm);
            valid_specs.push((git_ref.clone(), rel_path.clone(), spec));
        }
    }
    if valid_specs.is_empty() {
        return out;
    }

    let Ok(mut child) = safe_git_command(repo_path)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return out;
    };

    let mut payload = String::new();
    for (_, _, spec) in &valid_specs {
        payload.push_str(spec);
        payload.push('\n');
    }

    let stdin_opt = child.stdin.take();
    let stdout_opt = child.stdout.take();

    std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(payload.as_bytes());
            }
        });

        if let Some(stdout) = stdout_opt {
            let mut reader = BufReader::new(stdout);
            let mut header_bytes: Vec<u8> = Vec::with_capacity(128);
            for (git_ref, rel_path, _) in &valid_specs {
                header_bytes.clear();
                match reader.read_until(b'\n', &mut header_bytes) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let h = String::from_utf8_lossy(&header_bytes);
                let h = h.trim_end_matches(['\r', '\n']);
                if h.ends_with(" missing")
                    || h.ends_with(" ambiguous")
                    || h.ends_with(" excluded")
                {
                    continue;
                }
                let parts: Vec<&str> = h.split_whitespace().collect();
                if parts.len() < 3 {
                    break;
                }
                let obj_type = parts[1];
                let Ok(size) = parts[2].parse::<u64>() else {
                    break;
                };
                if obj_type == "blob" && size <= MAX_SOURCE_FILE_BYTES {
                    let mut buf = vec![0u8; size as usize];
                    if reader.read_exact(&mut buf).is_err() {
                        break;
                    }
                    let mut nl = [0u8; 1];
                    if reader.read_exact(&mut nl).is_err() {
                        break;
                    }
                    out.insert(
                        (git_ref.clone(), rel_path.clone()),
                        String::from_utf8_lossy(&buf).into_owned(),
                    );
                } else {
                    let mut rem = size.saturating_add(1);
                    let mut sink = [0u8; 8192];
                    while rem > 0 {
                        let take = (rem as usize).min(sink.len());
                        if reader.read_exact(&mut sink[..take]).is_err() {
                            break;
                        }
                        rem -= take as u64;
                    }
                }
            }
        }
        let _ = writer.join();
    });
    let _ = child.wait();
    out
}

/// Reads raw bytes of `<git_ref>:<rel_path>` via `git show` with zero UTF-8 lossy decoding
/// and no 1 MiB truncation (used by cryptographic DSSE receipt hashing).
pub(crate) fn git_show_bytes_at_ref(
    repo_path: &Path,
    git_ref: &str,
    rel_path: &str,
) -> Option<Vec<u8>> {
    if !is_safe_git_ref(git_ref) {
        return None;
    }
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() || norm.starts_with("..") || norm.contains("/../") {
        return None;
    }
    let spec = format!("{}:{}", git_ref, norm);
    run_git_bytes(repo_path, &["show", &spec]).ok()
}

/// Reads a single file's content at `<git_ref>:<rel_path>` via `git show`, bounded by `MAX_SOURCE_FILE_BYTES`.
pub fn git_show_file_at_ref(repo_path: &Path, git_ref: &str, rel_path: &str) -> Option<String> {
    if !is_safe_git_ref(git_ref) {
        return None;
    }
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() || norm.starts_with("..") || norm.contains("/../") {
        return None;
    }
    let spec = format!("{}:{}", git_ref, norm);
    let bytes = run_git_bytes(repo_path, &["show", &spec]).ok()?;
    if (bytes.len() as u64) > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}
