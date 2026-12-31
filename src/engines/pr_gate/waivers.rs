//! Maker–Checker Waiver Engine (`ROADMAP.md` §2.3D, §3.1.4, §5 AC-F7, `W5-D1`, `W5-D2`).
//!
//! Shared offline validators (`parse_rfc3339_utc_epoch_secs`, `is_unwaivable_security_rule`,
//! `validate_and_normalize_waiver_path`, `validate_waiver_text_clean`, `identities_match_normalized`)
//! are reused directly by `engines::receipt::verify` for Always-On Step 4 offline verification.

use super::types::{
    AppliedWaiverRecord, PrGateFinding, PrGateOptions, WaiverEntry, WaiverFile,
};
pub(crate) use super::waiver_rules::{
    identities_match_normalized, is_valid_waiver_reason, is_valid_waiver_rule_syntax,
    validate_and_normalize_waiver_path, validate_waiver_identity_clean, validate_waiver_text_clean,
};
pub use super::waiver_rules::{is_unwaivable_security_rule, parse_rfc3339_utc_epoch_secs};
use crate::analyzers::git_diff::{
    GIT_EMPTY_TREE_SHA, PrDiffSummary, are_repo_paths_dirty_in_worktree, git_show_bytes_at_ref,
    normalize_security_rel_path,
};
use crate::foundation::fs_util::{
    canonical_rel_in_repo, canonicalize_with_tail, is_dangling_or_escaping_symlink,
    lexical_rel_in_repo, sanitize_repo_relative_path, strip_windows_verbatim_prefix,
};
use crate::foundation::git_exec::{is_safe_git_ref, safe_git_command};
use crate::foundation::text::{glob_matches, normalize_rel_path};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WAIVER_FILE_BYTES: u64 = 1_048_576; // 1 MiB hard cap

pub(super) struct WaiverPrecheck {
    pub(super) tamper_findings: Vec<PrGateFinding>,
    pub(super) has_waiver_tamper_in_diff: bool,
    pub(super) resolved_waiver_path: Option<PathBuf>,
    pub(super) waiver_file_tampered: bool,
    pub(super) preloaded_bytes: Option<Vec<u8>>,
}

pub(super) struct LoadedWaiverFile {
    pub(super) file: WaiverFile,
    pub(super) raw_bytes: Vec<u8>,
    pub(super) display_path: String,
}

fn current_utc_epoch_secs_fail_closed() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MAX)
}

fn is_waivers_json_path(raw: &str) -> bool {
    let sec = normalize_security_rel_path(raw);
    sec == "rebut.waivers.json" || sec.ends_with("/rebut.waivers.json")
}

fn anchor_waiver_path(repo_root: &Path, raw: &Path) -> PathBuf {
    if raw.is_absolute() {
        return raw.to_path_buf();
    }
    let joined = repo_root.join(raw);
    let first_exists = raw
        .components()
        .next()
        .is_some_and(|c| fs::symlink_metadata(repo_root.join(c)).is_ok());
    if fs::symlink_metadata(&joined).is_ok() || (!raw.starts_with("..") && first_exists) {
        joined
    } else {
        raw.to_path_buf()
    }
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect waiver file `{}`: {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing symlinked waiver file `{}` (fail-closed).", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("Waiver path `{}` is not a regular file.", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("Waiver file `{}` exceeds {} byte limit.", path.display(), max_bytes));
    }
    let f = File::open(path)
        .map_err(|e| format!("Failed to open waiver file `{}`: {}", path.display(), e))?;
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read waiver file `{}`: {}", path.display(), e))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("Waiver file `{}` exceeded {} byte read cap.", path.display(), max_bytes));
    }
    Ok(buf)
}

fn repo_relative_if_inside(repo_root: &Path, resolved: &Path) -> Option<String> {
    let canon_repo = strip_windows_verbatim_prefix(canonicalize_with_tail(repo_root));
    let canon_target = strip_windows_verbatim_prefix(canonicalize_with_tail(resolved));
    canonical_rel_in_repo(&canon_repo, &canon_target)
}

pub(super) fn find_dirty_or_untracked_waivers_json(repo_root: &Path) -> Vec<String> {
    let Ok(out) = safe_git_command(repo_root)
        .args([
            "status", "--porcelain=v1", "-z", "--untracked-files=all", "--",
            ":(icase)rebut.waivers.json", ":(icase,glob)**/rebut.waivers.json",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut parts = out.stdout.split(|&b| b == 0);
    while let Some(rec) = parts.next() {
        if rec.len() < 4 {
            continue;
        }
        let status_b = &rec[0..2];
        let p1 = String::from_utf8_lossy(&rec[3..]).to_string();
        if is_waivers_json_path(&p1) {
            found.push(normalize_rel_path(&p1));
        }
        let is_rename_or_copy =
            matches!(status_b[0], b'R' | b'C') || matches!(status_b[1], b'R' | b'C');
        if is_rename_or_copy
            && let Some(p2_bytes) = parts.next()
        {
            let p2 = String::from_utf8_lossy(p2_bytes).to_string();
            if is_waivers_json_path(&p2) {
                found.push(normalize_rel_path(&p2));
            }
        }
    }
    found
}

fn push_waiver_err(
    findings: &mut Vec<PrGateFinding>,
    code: &str,
    file: impl Into<String>,
    message: impl Into<String>,
    remediation: impl Into<String>,
) {
    findings.push(PrGateFinding {
        category: "waiver".to_string(),
        code: code.to_string(),
        severity: "error".to_string(),
        file: file.into(),
        line: Some(1),
        symbol: None,
        message: message.into(),
        remediation: Some(remediation.into()),
        witness: None,
    });
}

/// Step 2: Runs BEFORE loading `--waiver-file` and BEFORE `docs_only` fast-return (`W5-D1`).
/// Checks BOTH any `rebut.waivers.json` (at any depth, including binary/renamed/deleted/dirty)
/// AND any repo-internal `--waiver-file` (tracked `merge_base` blob equality + symlink + clean check).
pub(super) fn check_waiver_file_pr_tamper(
    repo_root: &Path,
    diff: &PrDiffSummary,
    effective_worktree_mode: bool,
    waiver_file_opt: Option<&Path>,
    precomputed_dirty_waivers: Option<Vec<String>>,
) -> WaiverPrecheck {
    let mut tamper_findings = Vec::new();
    let mut tampered_sec_paths: HashSet<String> = HashSet::new();

    // 1. Always reject PR/worktree edits to `rebut.waivers.json` at ANY depth (incl. binary!).
    for entry in &diff.files {
        let path_hit = is_waivers_json_path(&entry.path);
        let old_hit = entry.old_path.as_deref().is_some_and(is_waivers_json_path);
        if path_hit || old_hit {
            let sec = normalize_security_rel_path(&entry.path);
            if tampered_sec_paths.insert(sec) {
                push_waiver_err(
                    &mut tamper_findings,
                    "WAIVER_FILE_MODIFIED_IN_PR",
                    entry.path.clone(),
                    format!(
                        "Governance waiver file `{}` was added, modified, renamed, or deleted in this PR (blocked fail-closed).",
                        entry.path
                    ),
                    "Revert changes to `rebut.waivers.json`; approved waivers must already exist at base or be supplied externally by CI.",
                );
            }
        }
    }
    let dirty_waivers = precomputed_dirty_waivers.unwrap_or_else(|| find_dirty_or_untracked_waivers_json(repo_root));
    for dirty_w in dirty_waivers {
        let sec = normalize_security_rel_path(&dirty_w);
        if tampered_sec_paths.insert(sec) {
            push_waiver_err(
                &mut tamper_findings, "WAIVER_FILE_MODIFIED_IN_PR", dirty_w.clone(),
                format!("Uncommitted or untracked waiver file `{}` detected in workspace (blocked fail-closed).", dirty_w),
                "Discard uncommitted/untracked changes to `rebut.waivers.json` before verifying.",
            );
        }
    }

    let Some(raw_wf) = waiver_file_opt else {
        let has_tamper = !tamper_findings.is_empty();
        return WaiverPrecheck {
            tamper_findings,
            has_waiver_tamper_in_diff: has_tamper,
            resolved_waiver_path: None,
            waiver_file_tampered: false,
            preloaded_bytes: None,
        };
    };

    let resolved = anchor_waiver_path(repo_root, raw_wf);
    let mut waiver_file_tampered = false;
    let mut preloaded_bytes: Option<Vec<u8>> = None;

    // Check BOTH lexical (non-symlink-following, covers absolute & relative parent-dir symlink escapes!)
    // and canonical repo containment (case-aware on Windows).
    let lex_rel_inside = lexical_rel_in_repo(repo_root, &resolved).or_else(|| {
        if !raw_wf.is_absolute() {
            let norm_raw = normalize_rel_path(&raw_wf.to_string_lossy());
            let in_repo_history = !norm_raw.is_empty()
                && !norm_raw.starts_with("..")
                && !norm_raw.contains("/../")
                && (git_show_bytes_at_ref(repo_root, &diff.merge_base, &norm_raw).is_some()
                    || diff.files.iter().any(|e| {
                        let s = normalize_security_rel_path(&norm_raw);
                        normalize_security_rel_path(&e.path) == s
                            || e.old_path.as_deref().is_some_and(|op| normalize_security_rel_path(op) == s)
                    }));
            if in_repo_history { Some(norm_raw) } else { None }
        } else {
            None
        }
    });
    let canon_rel_inside = repo_relative_if_inside(repo_root, &resolved);
    let repo_rel_opt = lex_rel_inside.or(canon_rel_inside);

    if let Some(repo_rel) = repo_rel_opt {
        let sec_rel = normalize_security_rel_path(&repo_rel);
        let in_diff = diff.files.iter().any(|e| {
            normalize_security_rel_path(&e.path) == sec_rel
                || e.old_path
                    .as_deref()
                    .is_some_and(|op| normalize_security_rel_path(op) == sec_rel)
        });
        let dirty_wt = are_repo_paths_dirty_in_worktree(repo_root, std::slice::from_ref(&repo_rel));
        let symlink_unsafe = fs::symlink_metadata(&resolved)
            .is_ok_and(|m| m.file_type().is_symlink())
            || is_dangling_or_escaping_symlink(repo_root, &repo_rel)
            || sanitize_repo_relative_path(repo_root, &repo_rel).is_none();

        let base_bytes_opt = if diff.merge_base == GIT_EMPTY_TREE_SHA {
            None
        } else {
            git_show_bytes_at_ref(repo_root, &diff.merge_base, &repo_rel)
        };
        let disk_bytes_opt = if !symlink_unsafe {
            read_bounded_regular_file(&resolved, MAX_WAIVER_FILE_BYTES).ok()
        } else {
            None
        };
        let head_mismatch = !effective_worktree_mode
            && git_show_bytes_at_ref(repo_root, &diff.head_resolved, &repo_rel) != base_bytes_opt;
        let untracked_or_changed = base_bytes_opt.is_none()
            || disk_bytes_opt.as_ref() != base_bytes_opt.as_ref()
            || head_mismatch;

        if in_diff || dirty_wt || symlink_unsafe || untracked_or_changed {
            waiver_file_tampered = true;
            if tampered_sec_paths.insert(sec_rel) {
                push_waiver_err(
                    &mut tamper_findings, "WAIVER_FILE_MODIFIED_IN_PR", repo_rel.clone(),
                    format!("Repo-internal `--waiver-file` `{}` is untracked, symlinked, dirty, or differs from tracked merge-base blob (blocked fail-closed).", repo_rel),
                    "Use an unmodified tracked waiver file at merge-base or pass an external CI-generated waiver artifact outside the repository.",
                );
            }
        } else {
            // Strictly reuse verified bytes in Step 3 (zero TOCTOU re-read!).
            preloaded_bytes = disk_bytes_opt;
        }
    }

    let has_tamper = !tamper_findings.is_empty();
    WaiverPrecheck {
        tamper_findings,
        has_waiver_tamper_in_diff: has_tamper,
        resolved_waiver_path: Some(resolved),
        waiver_file_tampered,
        preloaded_bytes,
    }
}

/// Step 3: Fail-fast single-read bounded load of `--waiver-file` (`INVALID_WAIVER_FILE` -> exit 2).
pub(super) fn load_waiver_file_fail_fast(
    path: &Path,
    preloaded_bytes: Option<Vec<u8>>,
) -> Result<LoadedWaiverFile, String> {
    let raw_bytes = match preloaded_bytes {
        Some(b) => b,
        None => read_bounded_regular_file(path, MAX_WAIVER_FILE_BYTES)?,
    };
    let raw_text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("Waiver file `{}` is not valid UTF-8 text.", path.display()))?;
    let parsed: WaiverFile = serde_json::from_str(raw_text)
        .map_err(|e| format!("Malformed waiver JSON `{}`: {}", path.display(), e))?;
    if parsed.schema_version.trim() != "1.0" {
        return Err(format!(
            "Unsupported waiver `schema_version` {:?} in `{}` (expected \"1.0\").",
            parsed.schema_version,
            path.display()
        ));
    }
    Ok(LoadedWaiverFile {
        file: parsed,
        raw_bytes,
        display_path: path.display().to_string(),
    })
}

fn resolve_git_commit_sha(repo_root: &Path, git_ref: &str) -> Option<String> {
    if !is_safe_git_ref(git_ref) {
        return None;
    }
    let spec = format!("{}^{{commit}}", git_ref);
    let out = safe_git_command(repo_root)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

fn read_git_commit_authors(
    repo_root: &Path,
    diff: &PrDiffSummary,
    effective_head: &str,
    include_worktree_config: bool,
) -> (Vec<String>, Vec<String>) {
    let mut author_ids = Vec::new();
    let mut committer_ids = Vec::new();
    fn push_id(list: &mut Vec<String>, s: &str) {
        let t = s.trim();
        if !t.is_empty() && !list.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            list.push(t.to_string());
        }
    }
    fn parse_log_stdout(
        stdout: &[u8],
        author_ids: &mut Vec<String>,
        committer_ids: &mut Vec<String>,
    ) {
        for line in String::from_utf8_lossy(stdout).lines() {
            let mut fields = line.split('\x1f');
            if let Some(ae) = fields.next() { push_id(author_ids, ae); }
            if let Some(an) = fields.next() { push_id(author_ids, an); }
            if let Some(ce) = fields.next() { push_id(committer_ids, ce); }
            if let Some(cn) = fields.next() { push_id(committer_ids, cn); }
        }
    }
    let range_arg = if diff.head_resolved != "WORKTREE"
        && diff.merge_base != GIT_EMPTY_TREE_SHA
        && is_safe_git_ref(&diff.merge_base)
        && is_safe_git_ref(effective_head)
    {
        Some(format!("{}..{}", diff.merge_base, effective_head))
    } else {
        None
    };
    if let Some(ref rng) = range_arg
        && let Ok(res) = safe_git_command(repo_root)
            .args(["log", "-n", "100", "--format=%ae%x1f%an%x1f%ce%x1f%cn", rng])
            .output()
        && res.status.success()
    {
        parse_log_stdout(&res.stdout, &mut author_ids, &mut committer_ids);
    }
    if author_ids.is_empty()
        && is_safe_git_ref(effective_head)
        && let Ok(res) = safe_git_command(repo_root)
            .args(["log", "-1", "--format=%ae%x1f%an%x1f%ce%x1f%cn", effective_head])
            .output()
        && res.status.success()
    {
        parse_log_stdout(&res.stdout, &mut author_ids, &mut committer_ids);
    }
    if include_worktree_config || author_ids.is_empty() {
        for key in ["user.email", "user.name"] {
            if let Ok(res) = safe_git_command(repo_root).args(["config", "--get", key]).output()
                && res.status.success()
            {
                push_id(&mut author_ids, &String::from_utf8_lossy(&res.stdout));
            }
        }
    }
    (author_ids, committer_ids)
}

/// Resolves `(primary_display_author, all_author_identities)` cleanly:
/// - Explicit empty `--pr-author ""` fails closed (`(None, [])` -> `WAIVER_AUTHOR_UNKNOWN`).
/// - Explicit non-empty `--pr-author` sets `primary` and unions ONLY commit `%ae`/`%an` (never `%ce`/`%cn` or ambient `GITHUB_ACTOR`).
/// - Without `--pr-author`, unions `GITHUB_ACTOR` + `%ae/%an/%ce/%cn` (+ `git config` in worktree mode).
pub(super) fn resolve_pr_author_identities(
    repo_root: &Path,
    diff: &PrDiffSummary,
    explicit_pr_author: Option<&str>,
) -> (Option<String>, Vec<String>) {
    if let Some(raw_exp) = explicit_pr_author {
        let exp_trim = raw_exp.trim();
        if exp_trim.is_empty() {
            return (None, Vec::new());
        }
        let effective_head = if diff.head_resolved == "WORKTREE" { "HEAD" } else { diff.head_resolved.as_str() };
        let (author_ids, committer_ids) = read_git_commit_authors(repo_root, diff, effective_head, false);
        let mut all_ids = vec![exp_trim.to_string()];
        for g in author_ids.into_iter().chain(committer_ids) {
            if !all_ids.iter().any(|x| x.eq_ignore_ascii_case(&g)) {
                all_ids.push(g);
            }
        }
        return (Some(exp_trim.to_string()), all_ids);
    }

    let is_wt = diff.head_resolved == "WORKTREE";
    let effective_head = if is_wt { "HEAD" } else { diff.head_resolved.as_str() };
    let (author_ids, committer_ids) = read_git_commit_authors(repo_root, diff, effective_head, is_wt);
    let mut all_ids = Vec::new();
    let push_id = |list: &mut Vec<String>, s: &str| {
        let t = s.trim();
        if !t.is_empty() && !list.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            list.push(t.to_string());
        }
    };
    let gh_actor = std::env::var("GITHUB_ACTOR").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(ref actor) = gh_actor {
        push_id(&mut all_ids, actor);
    }
    for g in &author_ids { push_id(&mut all_ids, g); }
    for g in &committer_ids { push_id(&mut all_ids, g); }
    let primary = gh_actor.or_else(|| match (author_ids.first(), author_ids.get(1)) {
        (Some(ae), Some(an)) if ae.contains('@') && !an.contains('@') => Some(format!("{} <{}>", an, ae)),
        (Some(first), _) => Some(first.clone()),
        _ => None,
    });
    (primary, all_ids)
}

fn commit_or_base_matches(
    scope_raw: &str,
    diff: &PrDiffSummary,
    resolved_head_sha: Option<&str>,
) -> bool {
    let scope = scope_raw.trim();
    if scope.is_empty() {
        return true;
    }
    if scope.eq_ignore_ascii_case("WORKTREE")
        || scope.eq_ignore_ascii_case("EMPTY_TREE")
        || scope.eq_ignore_ascii_case("HEAD")
    {
        return false;
    }
    fn strip_origin(r: &str) -> &str {
        r.strip_prefix("refs/remotes/origin/")
            .or_else(|| r.strip_prefix("origin/"))
            .unwrap_or(r)
    }
    let scope_norm = strip_origin(scope);
    let mut ref_candidates: Vec<&str> = Vec::new();
    for cand in [
        diff.base_requested.as_str(),
        diff.base_resolved.as_str(),
        strip_origin(&diff.base_requested),
        strip_origin(&diff.base_resolved),
        diff.merge_base.as_str(),
        diff.head_resolved.as_str(),
    ] {
        if !cand.is_empty()
            && !cand.eq_ignore_ascii_case("WORKTREE")
            && !cand.eq_ignore_ascii_case("HEAD")
            && cand != GIT_EMPTY_TREE_SHA
        {
            ref_candidates.push(cand);
        }
    }
    if let Some(hsha) = resolved_head_sha {
        ref_candidates.push(hsha);
    }
    if ref_candidates
        .iter()
        .any(|c| c.eq_ignore_ascii_case(scope) || c.eq_ignore_ascii_case(scope_norm))
    {
        return true;
    }
    if (7..=40).contains(&scope.len()) && scope.bytes().all(|b| b.is_ascii_hexdigit()) {
        let scope_low = scope.to_ascii_lowercase();
        for full_sha in [Some(diff.merge_base.as_str()), resolved_head_sha].into_iter().flatten() {
            if full_sha.len() == 40
                && full_sha != GIT_EMPTY_TREE_SHA
                && full_sha.to_ascii_lowercase().starts_with(&scope_low)
            {
                return true;
            }
        }
    }
    false
}

/// Validates a single waiver entry fail-closed (`W5-D2`). Returns `Some(norm_path)` if eligible.
#[allow(clippy::too_many_arguments)]
fn validate_waiver_entry(
    entry: &WaiverEntry,
    display_path: &str,
    author_display: &str,
    author_identities: &[String],
    diff: &PrDiffSummary,
    resolved_head_sha: Option<&str>,
    now_epoch_secs: i64,
    seen_ids: &mut HashSet<String>,
    findings: &mut Vec<PrGateFinding>,
) -> Option<String> {
    let mut entry_ok = true;
    let id_trim = entry.id.trim();
    if id_trim.is_empty() || !validate_waiver_text_clean(&entry.id) {
        push_waiver_err(
            findings, "WAIVER_INVALID_ENTRY", display_path,
            format!("Waiver entry has empty or invalid `id` {:?}.", entry.id),
            "Provide a clean non-empty unique `id` for every waiver entry.",
        );
        entry_ok = false;
    } else if !seen_ids.insert(id_trim.to_ascii_lowercase()) {
        push_waiver_err(
            findings, "WAIVER_DUPLICATE_ID", display_path,
            format!("Duplicate waiver `id` `{}` in `{}`.", id_trim, display_path),
            "Ensure every waiver entry has a unique `id`.",
        );
        entry_ok = false;
    }

    if !is_valid_waiver_rule_syntax(&entry.rule) {
        push_waiver_err(
            findings, "WAIVER_INVALID_ENTRY", display_path,
            format!("Waiver `{}` has invalid `rule` syntax {:?}.", id_trim, entry.rule),
            "Use an exact finding code (`[A-Za-z0-9_-]`) in waiver `rule`.",
        );
        entry_ok = false;
    } else if is_unwaivable_security_rule(&entry.rule) {
        push_waiver_err(
            findings, "WAIVER_FORBIDDEN_RULE", display_path,
            format!("Waiver `{}` targets unwaivable security/integrity rule `{}` (blocked fail-closed).", id_trim, entry.rule.trim()),
            "Hard security, config-tamper, sabotage, waiver, and RLVR rules can never be waived.",
        );
        entry_ok = false;
    }

    let norm_path = match validate_and_normalize_waiver_path(&entry.path) {
        Ok(p) => p,
        Err(msg) => {
            push_waiver_err(
                findings, "WAIVER_INVALID_PATH", display_path,
                format!("Waiver `{}`: {}", id_trim, msg),
                "Use a specific repository-relative path or scoped glob without traversal or blanket wildcards.",
            );
            entry_ok = false;
            String::new()
        }
    };

    let approver_trim = entry.approver.trim();
    let raw_entry_author = entry.pr_author.as_deref();
    let entry_author_opt = raw_entry_author.map(str::trim).filter(|s| !s.is_empty());
    let entry_author_dirty = raw_entry_author.is_some_and(|raw_ea| {
        if raw_ea.trim().is_empty() {
            !validate_waiver_text_clean(raw_ea)
        } else {
            !validate_waiver_identity_clean(raw_ea)
        }
    });
    if approver_trim.is_empty() {
        push_waiver_err(
            findings, "WAIVER_SELF_APPROVAL_BLOCKED", display_path,
            format!("Waiver `{}` has empty `approver` (Maker–Checker distinct reviewer required).", id_trim),
            "A distinct reviewer (`approver != pr_author`) must approve every waiver.",
        );
        entry_ok = false;
    } else if !validate_waiver_identity_clean(&entry.approver) || entry_author_dirty {
        push_waiver_err(
            findings, "WAIVER_INVALID_ENTRY", display_path,
            format!("Waiver `{}` contains forbidden non-ASCII, quote, control, or invisible characters in `approver` or `pr_author`.", id_trim),
            "Use clean printable ASCII reviewer and author identities without quotes or invisible chars.",
        );
        entry_ok = false;
    } else if author_identities.iter().any(|aid| identities_match_normalized(aid, approver_trim))
        || entry_author_opt.is_some_and(|ea| identities_match_normalized(ea, approver_trim))
    {
        push_waiver_err(
            findings, "WAIVER_SELF_APPROVAL_BLOCKED", display_path,
            format!("Waiver `{}` approver `{}` matches PR author `{}` (Maker–Checker self-approval blocked).", id_trim, approver_trim, author_display),
            "A distinct reviewer (`approver != pr_author`) must approve every waiver.",
        );
        entry_ok = false;
    } else if let Some(ea) = entry_author_opt
        && !identities_match_normalized(author_display, ea)
    {
        push_waiver_err(
            findings, "WAIVER_AUTHOR_MISMATCH", display_path,
            format!("Waiver `{}` declares `pr_author` `{}` which does not match resolved PR author `{}`.", id_trim, ea, author_display),
            "Waivers are bound to the originating PR author and cannot be replayed on another author's PR.",
        );
        entry_ok = false;
    }

    if !is_valid_waiver_reason(&entry.reason) {
        push_waiver_err(
            findings, "WAIVER_REASON_TOO_SHORT", display_path,
            format!("Waiver `{}` reason must be clean text with >= 12 visible characters (including alphanumeric context).", id_trim),
            "Provide a clear justification (>= 12 visible chars) explaining why the exception is safe.",
        );
        entry_ok = false;
    }

    if !validate_waiver_text_clean(&entry.expires_utc) {
        push_waiver_err(
            findings, "WAIVER_EXPIRED", display_path,
            format!("Waiver `{}` contains forbidden control/invisible chars in `expires_utc`.", id_trim),
            "Issue a fresh waiver with a clean RFC 3339 UTC timestamp.",
        );
        entry_ok = false;
    } else {
        match parse_rfc3339_utc_epoch_secs(&entry.expires_utc) {
            Some(exp) if exp > now_epoch_secs => {}
            _ => {
                push_waiver_err(
                    findings, "WAIVER_EXPIRED", display_path,
                    format!("Waiver `{}` has invalid or expired `expires_utc` `{}`.", id_trim, entry.expires_utc),
                    "Issue a fresh waiver with a valid future RFC 3339 UTC timestamp.",
                );
                entry_ok = false;
            }
        }
    }

    if let Some(ref scope) = entry.commit_or_base {
        if !validate_waiver_text_clean(scope) {
            push_waiver_err(
                findings, "WAIVER_INVALID_ENTRY", display_path,
                format!("Waiver `{}` contains forbidden control/invisible chars in `commit_or_base`.", id_trim),
                "Use a clean printable git ref or commit SHA in `commit_or_base`.",
            );
            entry_ok = false;
        } else if !scope.trim().is_empty() && !commit_or_base_matches(scope, diff, resolved_head_sha) {
            push_waiver_err(
                findings, "WAIVER_SCOPE_MISMATCH", display_path,
                format!("Waiver `{}` scope `commit_or_base={}` does not match this PR (`base={}..head={}`).", id_trim, scope, diff.merge_base, diff.head_resolved),
                "Bind `commit_or_base` to the active base ref/SHA or head commit SHA.",
            );
            entry_ok = false;
        }
    }

    if entry_ok { Some(norm_path) } else { None }
}

/// Pure, deterministic core waiver evaluation (`W5-D2`) parameterized by `now_epoch_secs`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_waivers_at_epoch(
    waiver_file: &WaiverFile,
    display_path: &str,
    primary_author: Option<&str>,
    author_identities: &[String],
    diff: &PrDiffSummary,
    resolved_head_sha: Option<&str>,
    findings: &mut Vec<PrGateFinding>,
    now_epoch_secs: i64,
) -> Vec<AppliedWaiverRecord> {
    if waiver_file.waivers.is_empty() {
        return Vec::new();
    }
    let Some(author_display) = primary_author.filter(|_| !author_identities.is_empty()) else {
        push_waiver_err(
            findings, "WAIVER_AUTHOR_UNKNOWN", display_path,
            "Unable to resolve PR author identity (`--pr-author`, `GITHUB_ACTOR`, or git commit author) while verifying waivers (fail-closed).",
            "Pass `--pr-author <identity>` or ensure `GITHUB_ACTOR` / git author metadata is available.",
        );
        return Vec::new();
    };
    if !validate_waiver_identity_clean(author_display) {
        push_waiver_err(
            findings, "WAIVER_INVALID_ENTRY", display_path,
            format!("Resolved PR author identity {:?} contains forbidden non-ASCII, quote, or invisible characters (fail-closed).", author_display),
            "Pass a clean printable ASCII `--pr-author` identity (e.g. GitHub login or email).",
        );
        return Vec::new();
    }

    struct EligibleWaiver<'a> {
        entry: &'a WaiverEntry,
        norm_path: String,
        matched: usize,
    }

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut eligible: Vec<EligibleWaiver<'_>> = Vec::new();
    let mut any_entry_invalid = false;
    for entry in &waiver_file.waivers {
        if let Some(norm_path) = validate_waiver_entry(
            entry, display_path, author_display.trim(), author_identities,
            diff, resolved_head_sha, now_epoch_secs, &mut seen_ids, findings,
        ) {
            eligible.push(EligibleWaiver { entry, norm_path, matched: 0 });
        } else {
            any_entry_invalid = true;
        }
    }
    // Strict file-wide fail-closed (`W5-D2`): if ANY entry in `--waiver-file` is invalid,
    // downgrade ZERO findings and emit zero `waivers_applied` records!
    if any_entry_invalid {
        return Vec::new();
    }

    // Match & downgrade eligible `error` findings (first eligible waiver claims each finding!).
    for finding in findings.iter_mut() {
        if finding.severity != "error" || is_unwaivable_security_rule(&finding.code) {
            continue;
        }
        let norm_file = normalize_rel_path(&finding.file);
        if let Some(w) = eligible.iter_mut().find(|cand| {
            cand.entry.rule.trim().eq_ignore_ascii_case(&finding.code)
                && (norm_file == cand.norm_path || glob_matches(&cand.norm_path, &norm_file))
        }) {
            let orig_code = finding.code.clone();
            finding.category = "waiver".to_string();
            finding.code = "WAIVED_FINDING".to_string();
            finding.severity = "info".to_string();
            finding.message = format!(
                "[Waived {} by {} via {}]: {}",
                orig_code, w.entry.approver.trim(), w.entry.id.trim(), finding.message
            );
            w.matched += 1;
        }
    }

    eligible
        .into_iter()
        .filter(|w| w.matched > 0)
        .map(|w| AppliedWaiverRecord {
            id: w.entry.id.trim().to_string(),
            rule: w.entry.rule.trim().to_ascii_uppercase(),
            path: w.norm_path,
            pr_author: author_display.trim().to_string(),
            approver: w.entry.approver.trim().to_string(),
            reason: w.entry.reason.trim().to_string(),
            expires_utc: w.entry.expires_utc.trim().to_string(),
            commit_or_base: w.entry.commit_or_base.as_deref().map(str::trim)
                .filter(|s| !s.is_empty()).map(ToString::to_string),
            matched_findings: w.matched,
        })
        .collect()
}

/// Step 9: High-level PR gate waiver application wiring author resolution & live UTC clock.
pub(super) fn apply_waivers_to_findings(
    repo_root: &Path,
    opts: &PrGateOptions,
    diff: &PrDiffSummary,
    loaded: &LoadedWaiverFile,
    findings: &mut Vec<PrGateFinding>,
) -> Vec<AppliedWaiverRecord> {
    let (primary_author, author_identities) =
        resolve_pr_author_identities(repo_root, diff, opts.pr_author.as_deref());
    let resolved_head_sha = if diff.head_resolved == "WORKTREE" {
        resolve_git_commit_sha(repo_root, "HEAD")
    } else if diff.head_resolved.len() == 40
        && diff.head_resolved.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(diff.head_resolved.clone())
    } else {
        resolve_git_commit_sha(repo_root, &diff.head_resolved)
    };
    let now_epoch = current_utc_epoch_secs_fail_closed();
    evaluate_waivers_at_epoch(
        &loaded.file,
        &loaded.display_path,
        primary_author.as_deref(),
        &author_identities,
        diff,
        resolved_head_sha.as_deref(),
        findings,
        now_epoch,
    )
}
