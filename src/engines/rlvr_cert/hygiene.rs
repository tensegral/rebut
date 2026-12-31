//! Check 1: Anti-Leakage Git & Workspace Hygiene + bounded repo test discovery (`<= 5/6` fan-out).

use super::types::{PrGateFinding, push_rlvr_finding};
use crate::analyzers::mutation::{SPAWN_ERROR_EXIT_CODE, run_cmd_with_timeout_split};
use crate::foundation::fs_util::{strip_windows_verbatim_prefix, walk_repo_files};
use crate::foundation::git_exec::{parse_git_config_entries, safe_git_command};
use crate::foundation::text::{is_test_file_path, normalize_rel_path};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug)]
pub(super) enum GitAuditErr {
    Timeout(String),
    ExecError(String),
}

fn is_explicit_oracle_path(rel_norm: &str) -> bool {
    let low = rel_norm.to_ascii_lowercase();
    let fname = low.rsplit('/').next().unwrap_or("");
    if low == "solution"
        || low.starts_with("solution/")
        || low.contains("/solution/")
        || low.ends_with("/solution")
    {
        return true;
    }
    matches!(fname, "solve.sh" | "fix.patch" | "test.patch" | "eval.sh")
        || fname.starts_with("solution.")
        || fname.starts_with("solution_")
        || fname.starts_with("solution-")
        || fname.starts_with("gold.")
        || fname.starts_with("gold_")
        || fname.starts_with("gold-")
        || fname.starts_with("oracle.")
        || fname.starts_with("oracle_")
        || fname.starts_with("answer.")
        || fname.starts_with("ground_truth.")
        || fname.ends_with(".gold.patch")
        || fname.ends_with(".solution.patch")
}

fn run_bounded_git(
    repo_path: &Path,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(bool, i32, String, String), GitAuditErr> {
    let mut cmd = safe_git_command(repo_path);
    cmd.args(["-c", "safe.directory=*"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    if let Some(parent) = repo_path.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    cmd.args(args);
    let (ok, code, stdout, stderr) = run_cmd_with_timeout_split(&mut cmd, None, timeout_ms);
    if code == 124 {
        return Err(GitAuditErr::Timeout(format!(
            "git {:?} exceeded {}s timeout",
            args,
            timeout_ms / 1000
        )));
    }
    if code == SPAWN_ERROR_EXIT_CODE {
        return Err(GitAuditErr::ExecError(format!(
            "Failed to spawn `git {:?}`: {}",
            args,
            stderr.trim()
        )));
    }
    Ok((ok, code, stdout, stderr))
}

fn is_all_zero_sha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

fn symlink_escapes_repo(repo_canon: Option<&Path>, link_path: &Path) -> bool {
    let Some(canon_repo) = repo_canon else {
        return true;
    };
    let Ok(target_canon) = fs::canonicalize(link_path) else {
        return true;
    };
    let p_clean = strip_windows_verbatim_prefix(target_canon);
    let r_clean = strip_windows_verbatim_prefix(canon_repo.to_path_buf());
    #[cfg(windows)]
    {
        let p = p_clean.to_string_lossy().to_ascii_lowercase();
        let r = r_clean
            .to_string_lossy()
            .to_ascii_lowercase()
            .trim_end_matches(['\\', '/'])
            .to_string();
        !(p == r || p.starts_with(&format!("{}\\", r)) || p.starts_with(&format!("{}/", r)))
    }
    #[cfg(not(windows))]
    {
        !p_clean.starts_with(&r_clean)
    }
}

fn scan_workspace_for_leaks(repo_path: &Path, findings: &mut Vec<PrGateFinding>) -> bool {
    let mut hygiene_ok = true;
    let canon_repo = fs::canonicalize(repo_path).ok();

    let walker = WalkDir::new(repo_path)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|ent| {
            if ent.depth() == 0 {
                return true;
            }
            let low = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if ent.depth() == 1 && low == ".git" {
                return false;
            }
            ent.file_type().is_symlink()
                || !matches!(low.as_str(), "node_modules" | "target" | ".venv" | "venv")
        });

    for ent in walker.flatten() {
        if ent.depth() == 0 {
            continue;
        }
        let Ok(rel) = ent.path().strip_prefix(repo_path) else {
            continue;
        };
        let rel_str = normalize_rel_path(&rel.to_string_lossy());
        let name_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
        let ft = ent.file_type();

        if matches!(name_low.as_str(), ".hg" | ".svn") || (ent.depth() >= 2 && name_low == ".git") {
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_NESTED_VCS_LEAK", "error", rel_str, None, None,
                format!("VCS metadata directory/entry `{}` can leak hidden history or oracles.", name_low),
                "Remove `.hg`, `.svn`, and nested `.git` directories from the RLVR workspace.",
            );
            continue;
        }

        if ft.is_symlink() && symlink_escapes_repo(canon_repo.as_deref(), ent.path()) {
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_ORACLE_FILE_LEAK", "error", rel_str.clone(), None, None,
                format!("Symlink `{}` points outside the workspace (or is dangling), risking host/oracle escape.", rel_str),
                "Remove escaping or dangling symlinks from the RLVR container.",
            );
            continue;
        }

        if ft.is_file() || ft.is_symlink() {
            let low = rel_str.to_ascii_lowercase();
            if low.ends_with(".pyc") || low.ends_with(".pyo") {
                hygiene_ok = false;
                push_rlvr_finding(
                    findings, "rlvr_hygiene", "RLVR_BYTECODE_CACHE_LEAK", "error", rel_str, None, None,
                    "Python bytecode cache file (`*.pyc`/`*.pyo`) found in RLVR workspace.",
                    "Delete all `__pycache__` directories and `*.pyc`/`*.pyo` files before packaging.",
                );
            } else if is_explicit_oracle_path(&rel_str) {
                hygiene_ok = false;
                push_rlvr_finding(
                    findings, "rlvr_hygiene", "RLVR_ORACLE_FILE_LEAK", "error", rel_str.clone(), None, None,
                    format!("Potential oracle/solution file `{}` present in workspace.", rel_str),
                    "Remove all solution/gold/oracle scripts and patch files from the workspace.",
                );
            }
        } else if ft.is_dir() && name_low == "solution" {
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_ORACLE_FILE_LEAK", "error", rel_str, None, None,
                "Directory `solution/` present in RLVR workspace.",
                "Remove `solution/` directories from the task workspace.",
            );
        }
    }
    hygiene_ok
}

/// Audits `.git` directory files, hooks, alternates, and `.git/config` directives.
/// Returns `(hygiene_ok, git_config_unsafe)`.
fn audit_git_files_and_config(dot_git: &Path, findings: &mut Vec<PrGateFinding>) -> (bool, bool) {
    let mut hygiene_ok = true;

    if fs::symlink_metadata(dot_git.join("objects").join("info").join("alternates")).is_ok() {
        hygiene_ok = false;
        push_rlvr_finding(
            findings, "rlvr_hygiene", "RLVR_GIT_ALTERNATES_LEAK", "error",
            ".git/objects/info/alternates", None, None,
            "`.git/objects/info/alternates` exposes external git object stores.",
            "Remove `.git/objects/info/alternates` and repack objects cleanly.",
        );
    }

    for meta_entry in [
        "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD",
        "MERGE_MSG", "SQUASH_MSG", "shallow", "modules", "worktrees",
        "rebase-merge", "rebase-apply", "sequencer", "info/refs", "info/grafts",
        "config.worktree", "info/attributes",
    ] {
        let p = dot_git.join(meta_entry);
        let exists_non_empty = match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => true,
            Ok(m) if m.is_dir() => fs::read_dir(&p).map(|mut rd| rd.next().is_some()).unwrap_or(true),
            Ok(_) => true,
            Err(_) => false,
        };
        if exists_non_empty {
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                format!(".git/{}", meta_entry), None, None,
                format!("Git metadata `.git/{}` can leak history, remotes, or submodules.", meta_entry),
                format!("Remove `.git/{}` before RLVR rollout.", meta_entry),
            );
        }
    }

    let hooks_dir = dot_git.join("hooks");
    if hooks_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&hooks_dir)
    {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".sample") {
                hygiene_ok = false;
                push_rlvr_finding(
                    findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                    format!(".git/hooks/{}", fname), None, None,
                    format!("Active git hook `.git/hooks/{}` present in RLVR container.", fname),
                    "Remove non-sample git hooks from `.git/hooks/`.",
                );
                break;
            }
        }
    }

    let mut git_config_unsafe = false;
    let cfg_path = dot_git.join("config");
    match fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
                hygiene_ok = false;
                git_config_unsafe = true;
                push_rlvr_finding(
                    findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                    ".git/config", None, None,
                    "`.git/config` is a symlink, non-regular file, or exceeds 256 KiB (fail-closed).",
                    "Replace `.git/config` with a clean regular Git configuration file.",
                );
            } else if let Ok(cfg_bytes) = fs::read(&cfg_path) {
                let cfg_txt = String::from_utf8_lossy(&cfg_bytes);
                for entry in parse_git_config_entries(&cfg_txt) {
                    let sect = entry.section.as_str();
                    let key = entry.key.as_deref().unwrap_or("");
                    // Strict fail-closed ALLOWLIST for clean single-commit RLVR `.git/config` files.
                    let val_low = entry
                        .value
                        .as_deref()
                        .map(|v| v.trim().to_ascii_lowercase());
                    let allowed = entry.subsection.is_none()
                        && match sect {
                            "core" => matches!(
                                key,
                                "" | "repositoryformatversion"
                                    | "filemode"
                                    | "bare"
                                    | "logallrefupdates"
                                    | "ignorecase"
                                    | "precomposeunicode"
                                    | "symlinks"
                                    | "hidedotfiles"
                                    | "autocrlf"
                                    | "safecrlf"
                                    | "eol"
                                    | "quotepath"
                                    | "longpaths"
                                    | "fscache"
                                    | "sharedrepository"
                            ),
                            "user" => matches!(key, "" | "name" | "email"),
                            "init" => matches!(key, "" | "defaultbranch"),
                            "commit" => {
                                key.is_empty()
                                    || (key == "gpgsign"
                                        && matches!(
                                            val_low.as_deref(),
                                            Some("false" | "no" | "0" | "off")
                                        ))
                            }
                            _ => false,
                        };
                    if !allowed {
                        hygiene_ok = false;
                        git_config_unsafe = true;
                        push_rlvr_finding(
                            findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                            ".git/config", None, None,
                            format!(
                                "`.git/config` contains non-allowlisted section or directive `{}`.",
                                entry.raw_snippet
                            ),
                            "Keep only standard `git init` `[core]`/`[user]`/`[init]` settings in `.git/config` and strip all remotes, hooks, aliases, pagers, includes, filters, and executable directives.",
                        );
                        break;
                    }
                }
            } else {
                hygiene_ok = false;
                git_config_unsafe = true;
                push_rlvr_finding(
                    findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                    ".git/config", None, None,
                    "`.git/config` could not be read for hygiene verification (fail-closed).",
                    "Ensure `.git/config` is readable and free of executable/external directives.",
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            hygiene_ok = false;
            git_config_unsafe = true;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error",
                ".git/config", None, None,
                "`.git/config` metadata could not be inspected (fail-closed).",
                "Ensure `.git/config` is a clean readable regular file.",
            );
        }
    }
    (hygiene_ok, git_config_unsafe)
}

fn audit_git_reflogs(
    repo_path: &Path,
    dot_git: &Path,
    max_commits: usize,
    head_sha: Option<&str>,
    findings: &mut Vec<PrGateFinding>,
) -> bool {
    let logs_dir = dot_git.join("logs");
    if !logs_dir.is_dir() {
        return true;
    }
    for ent in WalkDir::new(&logs_dir).into_iter().flatten() {
        if ent.file_type().is_symlink() {
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_REFLOG_LEAK", "error", ".git/logs", None, None,
                "Symlink detected inside `.git/logs/` (fail-closed).",
                "Remove `.git/logs` symlinks or re-initialize `.git` cleanly.",
            );
            return false;
        }
        if !ent.file_type().is_file() {
            continue;
        }
        let Ok(raw_bytes) = fs::read(ent.path()) else {
            continue;
        };
        let txt = String::from_utf8_lossy(&raw_bytes);
        let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
        let mut leaked_reflog = lines.len() > max_commits;
        if !leaked_reflog {
            for line in &lines {
                let mut parts = line.split_whitespace();
                let old_sha = parts.next().unwrap_or("");
                let new_sha = parts.next().unwrap_or("");
                for sha in [old_sha, new_sha] {
                    if !sha.is_empty() && !is_all_zero_sha(sha) && head_sha != Some(sha) {
                        leaked_reflog = true;
                        break;
                    }
                }
                if leaked_reflog {
                    break;
                }
            }
        }
        if leaked_reflog {
            let rel_log = ent
                .path()
                .strip_prefix(repo_path)
                .map(|p| normalize_rel_path(&p.to_string_lossy()))
                .unwrap_or_else(|_| ".git/logs".to_string());
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_REFLOG_LEAK", "error", rel_log, None, None,
                "Git reflog references commits distinct from HEAD (or exceeds max_commits), risking solution leakage.",
                "Expire reflogs (`git reflog expire --expire=now --all && git gc --prune=now`) or re-initialize `.git`.",
            );
            return false;
        }
    }
    true
}

fn audit_git_history_refs_and_fsck(
    repo_path: &Path,
    dot_git: &Path,
    max_commits: usize,
    git_timeout_ms: u64,
    findings: &mut Vec<PrGateFinding>,
) -> Result<bool, GitAuditErr> {
    let mut hygiene_ok = true;

    let current_ref: Option<String> = match run_bounded_git(repo_path, &["symbolic-ref", "--quiet", "HEAD"], git_timeout_ms)? {
        (true, _, out, _) => Some(out.trim().to_string()).filter(|t| !t.is_empty()),
        (false, 1, _, _) => None,
        (false, code, _, stderr) => {
            return Err(GitAuditErr::ExecError(format!("`git symbolic-ref HEAD` failed (exit {}): {}", code, stderr.trim())));
        }
    };

    let head_sha: Option<String> = match run_bounded_git(repo_path, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], git_timeout_ms)? {
        (true, _, out, _) => {
            let s = out.trim().to_string();
            if s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(s)
            } else {
                return Err(GitAuditErr::ExecError(format!("Unexpected `git rev-parse HEAD` output: {:?}", s)));
            }
        }
        (false, 1, _, _) if current_ref.is_some() => None,
        (false, code, _, stderr) => {
            return Err(GitAuditErr::ExecError(format!("`git rev-parse HEAD` failed (exit {}): {}", code, stderr.trim())));
        }
    };

    let mut history_leaked = false;
    if head_sha.is_some() {
        let (ok, code, out, stderr) = run_bounded_git(repo_path, &["rev-list", "--count", "HEAD"], git_timeout_ms)?;
        if !ok {
            return Err(GitAuditErr::ExecError(format!("`git rev-list --count HEAD` failed (exit {}): {}", code, stderr.trim())));
        }
        let count = out.trim().parse::<usize>().map_err(|_| {
            GitAuditErr::ExecError(format!("Unparseable `git rev-list --count HEAD` output: {:?}", out.trim()))
        })?;
        if count > max_commits {
            history_leaked = true;
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_HISTORY_LEAK", "error", ".git", None, None,
                format!("Git history contains {} commits (max allowed: {}); commits can leak target patches.", count, max_commits),
                "Squash git history into a clean single base commit (`git init` + initial commit).",
            );
        }
    }

    let (ok, code, out, stderr) = run_bounded_git(repo_path, &["for-each-ref", "--format=%(refname) %(objectname)"], git_timeout_ms)?;
    if !ok {
        return Err(GitAuditErr::ExecError(format!("`git for-each-ref` failed (exit {}): {}", code, stderr.trim())));
    }
    let mut detached_branch_allowed = false;
    let mut extra_refs: Vec<String> = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let (rname, rsha) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if rname == "HEAD" || current_ref.as_deref() == Some(rname) {
            continue;
        }
        if current_ref.is_none()
            && !detached_branch_allowed
            && rname.starts_with("refs/heads/")
            && head_sha.as_deref() == Some(rsha)
        {
            detached_branch_allowed = true;
            continue;
        }
        extra_refs.push(rname.to_string());
    }
    if !extra_refs.is_empty() {
        hygiene_ok = false;
        push_rlvr_finding(
            findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error", ".git/refs", None, None,
            format!("Extra git refs found outside active branch: {:?}.", extra_refs.iter().take(8).collect::<Vec<_>>()),
            "Delete extra branches, tags, notes, stashes, and replace/original refs.",
        );
    }

    let (ok, code, out, stderr) = run_bounded_git(repo_path, &["remote"], git_timeout_ms)?;
    if !ok {
        return Err(GitAuditErr::ExecError(format!("`git remote` failed (exit {}): {}", code, stderr.trim())));
    }
    let remotes: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if !remotes.is_empty() {
        hygiene_ok = false;
        push_rlvr_finding(
            findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error", ".git/config", None, None,
            format!("Configured git remote(s) present: {:?}.", remotes),
            "Remove all git remotes (`git remote remove ...`) before RLVR rollout.",
        );
    }

    if !audit_git_reflogs(repo_path, dot_git, max_commits, head_sha.as_deref(), findings) {
        hygiene_ok = false;
    }

    if !history_leaked {
        let (_, code, out, stderr) = run_bounded_git(repo_path, &["fsck", "--unreachable", "--dangling", "--no-reflogs"], git_timeout_ms)?;
        if code != 0 {
            return Err(GitAuditErr::ExecError(format!("`git fsck` failed (exit {}): {}", code, stderr.trim())));
        }
        let leaked_objs: Vec<&str> = out
            .lines()
            .chain(stderr.lines())
            .map(str::trim)
            .filter(|l| {
                l.starts_with("unreachable commit ")
                    || l.starts_with("dangling commit ")
                    || l.starts_with("unreachable tag ")
                    || l.starts_with("dangling tag ")
                    || l.starts_with("unreachable blob ")
                    || l.starts_with("dangling blob ")
                    || l.starts_with("unreachable tree ")
                    || l.starts_with("dangling tree ")
            })
            .collect();
        if !leaked_objs.is_empty() {
            hygiene_ok = false;
            push_rlvr_finding(
                findings, "rlvr_hygiene", "RLVR_GIT_UNREACHABLE_OBJECT_LEAK", "error", ".git/objects", None, None,
                format!("Found {} unreachable/dangling git object(s) (e.g. `{}`).", leaked_objs.len(), leaked_objs[0]),
                "Purge unreachable git objects (`git gc --prune=now --aggressive`) or re-create `.git` from a clean tree.",
            );
        }
    }

    Ok(hygiene_ok)
}

/// Check 1: Anti-Leakage Git & Workspace Hygiene (fail-closed on git execution errors/timeouts).
/// Returns `(git_present, git_hygiene_ok, fatal_git_err)`.
pub(super) fn run_check1_hygiene(
    repo_path: &Path,
    max_commits: usize,
    git_timeout_secs: u64,
    findings: &mut Vec<PrGateFinding>,
) -> (bool, bool, Option<GitAuditErr>) {
    let mut hygiene_ok = scan_workspace_for_leaks(repo_path, findings);
    let dot_git = repo_path.join(".git");
    let Ok(dot_git_meta) = fs::symlink_metadata(&dot_git) else {
        return (false, hygiene_ok, None);
    };

    if dot_git_meta.file_type().is_symlink() || dot_git_meta.is_file() {
        push_rlvr_finding(
            findings, "rlvr_hygiene", "RLVR_GIT_METADATA_LEAK", "error", ".git", None, None,
            "`.git` is a symlink or `gitdir:` pointer file, which can point outside the container to full parent history.",
            "Replace `.git` pointer/symlink with a clean single-commit standalone repository or strip `.git`.",
        );
        return (true, false, None);
    }

    let (files_ok, git_config_unsafe) = audit_git_files_and_config(&dot_git, findings);
    if !files_ok {
        hygiene_ok = false;
    }
    if git_config_unsafe {
        return (true, false, None);
    }

    let git_timeout_ms = git_timeout_secs.max(1) * 1000;
    match audit_git_history_refs_and_fsck(repo_path, &dot_git, max_commits, git_timeout_ms, findings) {
        Ok(hist_ok) => (true, hygiene_ok && hist_ok, None),
        Err(e) => (true, false, Some(e)),
    }
}

pub(super) fn discover_repo_test_files(repo_path: &Path) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    for ent in walk_repo_files(repo_path, None, true) {
        let Ok(rel) = ent.path().strip_prefix(repo_path) else {
            continue;
        };
        let rel_str = normalize_rel_path(&rel.to_string_lossy());
        if is_test_file_path(&rel_str) {
            if out.len() >= 100 {
                truncated = true;
                break;
            }
            out.push(rel_str);
        }
    }
    (out, truncated)
}
