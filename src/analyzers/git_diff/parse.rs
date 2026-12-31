use super::git_io::{resolve_base_ref, rev_parse_commit, run_git_bytes};
use super::paths::{
    FileDiffEntry, GIT_EMPTY_TREE_SHA, GitDiffError, LineRange, PrDiffSummary,
    is_discoverable_test_file, is_governance_or_runner_config_path, is_supported_code_file,
    lang_family_for_path, normalized_test_stem, source_stem,
};
use crate::foundation::fs_util::{
    MAX_SOURCE_FILE_BYTES, is_noisy_rel_dir, read_bounded_source_file,
};
use crate::foundation::git_exec::is_safe_git_ref;
use crate::foundation::text::normalize_rel_path;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;

fn parse_name_status_z(bytes: &[u8]) -> Vec<(String, String, Option<String>)> {
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < parts.len() {
        if parts[i].is_empty() {
            i += 1;
            continue;
        }
        let raw_status = String::from_utf8_lossy(parts[i]).trim().to_string();
        let code = raw_status.chars().next().unwrap_or('M');
        if matches!(code, 'R' | 'C') {
            if i + 2 < parts.len() {
                let old_p = normalize_rel_path(&String::from_utf8_lossy(parts[i + 1]));
                let new_p = normalize_rel_path(&String::from_utf8_lossy(parts[i + 2]));
                if !new_p.is_empty() {
                    out.push((code.to_string(), new_p, Some(old_p)));
                }
            }
            i += 3;
        } else {
            if i + 1 < parts.len() {
                let p = normalize_rel_path(&String::from_utf8_lossy(parts[i + 1]));
                if !p.is_empty() {
                    out.push((code.to_string(), p, None));
                }
            }
            i += 2;
        }
    }
    out
}

/// Parses `git diff --numstat -M -z` output into `(path -> (is_binary, lines_added, lines_deleted))`.
fn parse_numstat_z(bytes: &[u8]) -> HashMap<String, (bool, usize, usize)> {
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut out = HashMap::new();
    let mut i = 0usize;
    while i < parts.len() {
        let rec = parts[i];
        if rec.is_empty() {
            i += 1;
            continue;
        }
        let text = String::from_utf8_lossy(rec);
        let mut fields = text.splitn(3, '\t');
        let Some(add_s) = fields.next() else {
            i += 1;
            continue;
        };
        let Some(del_s) = fields.next() else {
            i += 1;
            continue;
        };
        let Some(path_part) = fields.next() else {
            i += 1;
            continue;
        };
        let is_binary = add_s.trim() == "-" && del_s.trim() == "-";
        let added = add_s.trim().parse::<usize>().unwrap_or(0);
        let deleted = del_s.trim().parse::<usize>().unwrap_or(0);

        if path_part.is_empty() {
            if i + 2 < parts.len() {
                let new_p = normalize_rel_path(&String::from_utf8_lossy(parts[i + 2]));
                if !new_p.is_empty() {
                    out.insert(new_p, (is_binary, added, deleted));
                }
            }
            i += 3;
        } else {
            let p = normalize_rel_path(path_part);
            if !p.is_empty() {
                out.insert(p, (is_binary, added, deleted));
            }
            i += 1;
        }
    }
    out
}

/// Parses `@@ -a[,b] +c[,d] @@` hunk header into `Option<LineRange>` for the added/modified `+` side.
/// Pure deletion hunks (`+c,0`) return `None`.
pub fn parse_unified_zero_hunk_header(line: &str) -> Option<LineRange> {
    let rest = line.strip_prefix("@@ ")?;
    let header_body = rest.split(" @@").next()?;
    let plus_part = header_body
        .split_whitespace()
        .find(|tok| tok.starts_with('+'))?;
    let nums = plus_part.strip_prefix('+')?;
    let (start_s, count_s) = match nums.split_once(',') {
        Some((s, c)) => (s, Some(c)),
        None => (nums, None),
    };
    let start = start_s.parse::<usize>().ok()?;
    let count = match count_s {
        Some(c) => c.parse::<usize>().ok()?,
        None => 1,
    };
    if count == 0 || start == 0 {
        return None;
    }
    Some(LineRange {
        start,
        end: start.saturating_add(count - 1),
    })
}

fn parse_unified_zero_hunk_with_anchor(line: &str) -> Option<(Option<LineRange>, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let header_body = rest.split(" @@").next()?;
    let plus_part = header_body
        .split_whitespace()
        .find(|tok| tok.starts_with('+'))?;
    let nums = plus_part.strip_prefix('+')?;
    let (start_s, count_s) = match nums.split_once(',') {
        Some((s, c)) => (s, Some(c)),
        None => (nums, None),
    };
    let start = start_s.parse::<usize>().ok()?;
    let count = match count_s {
        Some(c) => c.parse::<usize>().ok()?,
        None => 1,
    };
    if count == 0 {
        return Some((None, start.max(1)));
    }
    if start == 0 {
        return None;
    }
    Some((
        Some(LineRange {
            start,
            end: start.saturating_add(count - 1),
        }),
        start,
    ))
}

fn parse_u0_hunk_ranges(
    diff_text: &str,
) -> (
    HashMap<String, Vec<LineRange>>,
    HashMap<String, HashSet<usize>>,
) {
    let mut map: HashMap<String, Vec<LineRange>> = HashMap::new();
    let mut hunk_lines: HashMap<String, HashSet<usize>> = HashMap::new();
    let mut current_file: Option<String> = None;

    for raw_line in diff_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("diff --git ") {
            current_file = None;
            continue;
        }
        if let Some(after) = line.strip_prefix("+++ ") {
            let trimmed = after.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(trimmed);
                let rel = unquoted.strip_prefix("b/").unwrap_or(unquoted);
                let norm = normalize_rel_path(rel);
                if !norm.is_empty() {
                    current_file = Some(norm);
                }
            }
            continue;
        }
        if line.starts_with("@@ ")
            && let Some(ref rel) = current_file
            && let Some((range_opt, anchor)) = parse_unified_zero_hunk_with_anchor(line)
        {
            let entry = hunk_lines.entry(rel.clone()).or_default();
            if let Some(range) = range_opt {
                for ln in range.start..=range.end {
                    entry.insert(ln);
                }
                map.entry(rel.clone()).or_default().push(range);
            } else {
                let lo = anchor.saturating_sub(1).max(1);
                let hi = anchor.saturating_add(1);
                for ln in lo..=hi {
                    entry.insert(ln);
                }
            }
        }
    }

    for ranges in map.values_mut() {
        ranges.sort_by_key(|r| (r.start, r.end));
        let mut merged: Vec<LineRange> = Vec::with_capacity(ranges.len());
        for r in ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && r.start <= last.end.saturating_add(1)
            {
                last.end = last.end.max(r.end);
            } else {
                merged.push(r);
            }
        }
        *ranges = merged;
    }
    (map, hunk_lines)
}

enum UntrackedFileKind {
    Skip,
    Binary,
    Text(usize),
}

fn inspect_untracked_file(abs_path: &Path) -> UntrackedFileKind {
    let Ok(meta) = fs::symlink_metadata(abs_path) else {
        return UntrackedFileKind::Skip;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return UntrackedFileKind::Skip;
    }
    if meta.len() > MAX_SOURCE_FILE_BYTES {
        return UntrackedFileKind::Skip;
    }
    let Ok(mut f) = fs::File::open(abs_path) else {
        return UntrackedFileKind::Skip;
    };
    let mut buf = [0u8; 8192];
    match f.read(&mut buf) {
        Ok(n) if buf[..n].contains(&0u8) => UntrackedFileKind::Binary,
        Ok(_) => {
            let line_count = read_bounded_source_file(abs_path)
                .map(|c| c.lines().count().max(1))
                .unwrap_or(1);
            UntrackedFileKind::Text(line_count)
        }
        Err(_) => UntrackedFileKind::Skip,
    }
}

/// Computes a hunk-aware git diff between `<base>` and `<head>` via `git merge-base`.
pub fn compute_pr_diff(
    repo_path: &Path,
    base: &str,
    head: &str,
) -> Result<PrDiffSummary, GitDiffError> {
    compute_pr_diff_with_registered(repo_path, base, head, &HashSet::new())
}

/// Computes a hunk-aware git diff between `<base>` and `<head>`, treating `registered_test_paths`
/// (from `test_graph.json`) as test files even if their names do not match default globs.
pub fn compute_pr_diff_with_registered(
    repo_path: &Path,
    base: &str,
    head: &str,
    registered_test_paths: &HashSet<String>,
) -> Result<PrDiffSummary, GitDiffError> {
    if !is_safe_git_ref(head) {
        return Err(GitDiffError {
            code: "INVALID_GIT_REF".to_string(),
            message: format!("Invalid or unsafe git head ref `{}`.", head),
            remediation: "Pass a valid branch, tag, or commit SHA via `--head <ref>`.".to_string(),
        });
    }

    let base_trim = base.trim();
    let head_trim = head.trim();
    let batch_pair = if is_safe_git_ref(base_trim) {
        let bspec = format!("{}^{{commit}}", base_trim);
        let hspec = format!("{}^{{commit}}", head_trim);
        run_git_bytes(repo_path, &["rev-parse", &bspec, &hspec]).ok().and_then(|out| {
            let text = String::from_utf8_lossy(&out);
            let ls: Vec<&str> = text.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
            if ls.len() == 2 && ls.iter().all(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit())) {
                Some((base_trim.to_string(), ls[0].to_string(), ls[1].to_string()))
            } else {
                None
            }
        })
    } else {
        None
    };
    let (base_resolved_ref, base_sha, head_sha) = if let Some(pair) = batch_pair {
        pair
    } else {
        let (br, bs) = match resolve_base_ref(repo_path, base) {
            Ok(res) => res,
            Err(err) => {
                if run_git_bytes(repo_path, &["rev-parse", "--is-inside-work-tree"]).is_err() {
                    return Err(GitDiffError {
                        code: "NOT_A_GIT_REPO".to_string(),
                        message: format!("Directory `{}` is not inside a git repository.", repo_path.display()),
                        remediation: "Run `rebut` inside a git checkout (with `fetch-depth: 0` in CI).".to_string(),
                    });
                }
                return Err(err);
            }
        };
        let hs = rev_parse_commit(repo_path, head_trim).ok_or_else(|| GitDiffError {
            code: "HEAD_REF_UNRESOLVED".to_string(),
            message: format!("Could not resolve head ref `{}`.", head_trim),
            remediation: "Pass a valid commit/branch to `--head` or ensure HEAD is checked out.".to_string(),
        })?;
        (br, bs, hs)
    };

    let merge_base_bytes = run_git_bytes(repo_path, &["merge-base", &base_sha, &head_sha])
        .map_err(|err| GitDiffError {
            code: "SHALLOW_OR_UNRELATED_HISTORY".to_string(),
            message: format!(
                "Could not compute `git merge-base` between `{}` ({}) and `{}` ({}): {}",
                base_resolved_ref,
                &base_sha[..base_sha.len().min(12)],
                head.trim(),
                &head_sha[..head_sha.len().min(12)],
                err
            ),
            remediation: "Use `fetch-depth: 0` in `actions/checkout@v4` (or run `git fetch --unshallow`) so full merge-base history is available.".to_string(),
        })?;
    let merge_base = String::from_utf8_lossy(&merge_base_bytes)
        .trim()
        .to_string();
    if merge_base.is_empty() {
        return Err(GitDiffError {
            code: "SHALLOW_OR_UNRELATED_HISTORY".to_string(),
            message: "Empty `git merge-base` output.".to_string(),
            remediation: "Use `fetch-depth: 0` in `actions/checkout@v4`.".to_string(),
        });
    }

    let (ns_res, num_res, u0_res) = std::thread::scope(|s| {
        let h_num = s.spawn(|| run_git_bytes(repo_path, &["diff", "--numstat", "-M", "-z", &merge_base, &head_sha]));
        let h_u0 = s.spawn(|| {
            run_git_bytes(
                repo_path,
                &["-c", "core.quotePath=false", "diff", "-U0", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "-M", &merge_base, &head_sha],
            )
        });
        let ns = run_git_bytes(repo_path, &["diff", "--name-status", "-M", "-z", &merge_base, &head_sha]);
        (ns, h_num.join().unwrap_or_else(|_| Err("numstat thread panicked".into())), h_u0.join().unwrap_or_else(|_| Err("u0 thread panicked".into())))
    });
    let git_err = |op: &str, err: String| GitDiffError {
        code: "GIT_COMMAND_FAILED".to_string(),
        message: format!("`{}` failed: {}", op, err),
        remediation: "Verify repository integrity and `fetch-depth: 0`.".to_string(),
    };
    let status_records = parse_name_status_z(&ns_res.map_err(|e| git_err("git diff --name-status", e))?);
    let numstat_map = parse_numstat_z(&num_res.map_err(|e| git_err("git diff --numstat", e))?);
    let (added_ranges_map, changed_hunk_lines_by_file) =
        parse_u0_hunk_ranges(&String::from_utf8_lossy(&u0_res.map_err(|e| git_err("git diff -U0", e))?));

    Ok(classify_diff_records(
        base.trim().to_string(),
        base_resolved_ref,
        head.trim().to_string(),
        head_sha,
        merge_base,
        status_records,
        &numstat_map,
        &added_ranges_map,
        changed_hunk_lines_by_file,
        registered_test_paths,
    ))
}

/// Computes a hunk-aware git diff against the live working tree (staged + unstaged + untracked).
pub fn compute_worktree_diff(
    repo_path: &Path,
    base: Option<&str>,
) -> Result<PrDiffSummary, GitDiffError> {
    compute_worktree_diff_with_registered(repo_path, base, &HashSet::new())
}

/// Computes a hunk-aware worktree diff with explicit registered test file paths.
pub fn compute_worktree_diff_with_registered(
    repo_path: &Path,
    base: Option<&str>,
    registered_test_paths: &HashSet<String>,
) -> Result<PrDiffSummary, GitDiffError> {
    let head_sha_opt = rev_parse_commit(repo_path, "HEAD");
    if head_sha_opt.is_none()
        && run_git_bytes(repo_path, &["rev-parse", "--is-inside-work-tree"]).is_err()
    {
        return Err(GitDiffError {
            code: "NOT_A_GIT_REPO".to_string(),
            message: format!(
                "Directory `{}` is not inside a git repository.",
                repo_path.display()
            ),
            remediation: "Run `rebut verify` inside a git checkout.".to_string(),
        });
    }
    let (base_requested, base_resolved_ref, diff_ref) =
        if let Some(raw_base) = base.map(str::trim).filter(|s| !s.is_empty()) {
            let (resolved_name, base_sha) = resolve_base_ref(repo_path, raw_base)?;
            let mb = if let Some(ref head_sha) = head_sha_opt {
                let mb_bytes = run_git_bytes(repo_path, &["merge-base", &base_sha, head_sha])
                    .map_err(|err| GitDiffError {
                        code: "SHALLOW_OR_UNRELATED_HISTORY".to_string(),
                        message: format!(
                            "Could not compute `git merge-base` between `{}` and HEAD: {}",
                            resolved_name, err
                        ),
                        remediation:
                            "Ensure full git history (`fetch-depth: 0`) or pass a reachable `--base <ref>`."
                                .to_string(),
                    })?;
                let s = String::from_utf8_lossy(&mb_bytes).trim().to_string();
                if s.is_empty() { base_sha } else { s }
            } else {
                base_sha
            };
            (raw_base.to_string(), resolved_name, mb)
        } else if let Some(head_sha) = head_sha_opt {
            ("HEAD".to_string(), "HEAD".to_string(), head_sha)
        } else {
            (
                "EMPTY_TREE".to_string(),
                "EMPTY_TREE".to_string(),
                GIT_EMPTY_TREE_SHA.to_string(),
            )
        };

    let ns_bytes = run_git_bytes(repo_path, &["diff", "--name-status", "-M", "-z", &diff_ref])
        .map_err(|err| GitDiffError {
            code: "GIT_COMMAND_FAILED".to_string(),
            message: format!("`git diff --name-status` failed: {}", err),
            remediation: "Verify git repository integrity.".to_string(),
        })?;
    let numstat_bytes = run_git_bytes(repo_path, &["diff", "--numstat", "-M", "-z", &diff_ref])
        .map_err(|err| GitDiffError {
            code: "GIT_COMMAND_FAILED".to_string(),
            message: format!("`git diff --numstat` failed: {}", err),
            remediation: "Verify git repository integrity.".to_string(),
        })?;
    let u0_bytes = run_git_bytes(
        repo_path,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "-U0",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-M",
            &diff_ref,
        ],
    )
    .map_err(|err| GitDiffError {
        code: "GIT_COMMAND_FAILED".to_string(),
        message: format!("`git diff -U0` failed: {}", err),
        remediation: "Verify git repository integrity.".to_string(),
    })?;

    let mut status_records = parse_name_status_z(&ns_bytes);
    let mut numstat_map = parse_numstat_z(&numstat_bytes);
    let u0_text = String::from_utf8_lossy(&u0_bytes);
    let (mut added_ranges_map, mut changed_hunk_lines_by_file) = parse_u0_hunk_ranges(&u0_text);

    if let Ok(untracked_bytes) = run_git_bytes(
        repo_path,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ) {
        let mut seen_paths: HashSet<String> =
            status_records.iter().map(|(_, p, _)| p.clone()).collect();
        for raw_chunk in untracked_bytes.split(|&b| b == 0) {
            if raw_chunk.is_empty() {
                continue;
            }
            let raw_p = String::from_utf8_lossy(raw_chunk);
            let rel = normalize_rel_path(&raw_p);
            if rel.is_empty() || is_noisy_rel_dir(&rel) || !seen_paths.insert(rel.clone()) {
                continue;
            }
            let abs = repo_path.join(&rel);
            match inspect_untracked_file(&abs) {
                UntrackedFileKind::Skip => continue,
                UntrackedFileKind::Binary => {
                    status_records.push(("A".to_string(), rel.clone(), None));
                    numstat_map.insert(rel, (true, 0, 0));
                }
                UntrackedFileKind::Text(line_count) => {
                    status_records.push(("A".to_string(), rel.clone(), None));
                    numstat_map.insert(rel.clone(), (false, line_count, 0));
                    added_ranges_map.insert(
                        rel.clone(),
                        vec![LineRange {
                            start: 1,
                            end: line_count,
                        }],
                    );
                    let line_set: HashSet<usize> = (1..=line_count).collect();
                    changed_hunk_lines_by_file.insert(rel, line_set);
                }
            }
        }
    }

    Ok(classify_diff_records(
        base_requested,
        base_resolved_ref,
        "WORKTREE".to_string(),
        "WORKTREE".to_string(),
        diff_ref,
        status_records,
        &numstat_map,
        &added_ranges_map,
        changed_hunk_lines_by_file,
        registered_test_paths,
    ))
}

#[allow(clippy::too_many_arguments)]
fn classify_diff_records(
    base_requested: String,
    base_resolved: String,
    head_requested: String,
    head_resolved: String,
    merge_base: String,
    status_records: Vec<(String, String, Option<String>)>,
    numstat_map: &HashMap<String, (bool, usize, usize)>,
    added_ranges_map: &HashMap<String, Vec<LineRange>>,
    mut changed_hunk_lines_by_file: HashMap<String, HashSet<usize>>,
    registered_test_paths: &HashSet<String>,
) -> PrDiffSummary {
    let mut deleted_source_stems: HashSet<(&'static str, String)> = HashSet::new();
    for (st, p, _) in &status_records {
        if st == "D" && is_supported_code_file(p) {
            let s = source_stem(p);
            if !s.is_empty() {
                deleted_source_stems.insert((lang_family_for_path(p), s));
            }
        }
    }

    let mut files = Vec::new();
    let mut changed_code_files = Vec::new();
    let mut deleted_code_files = Vec::new();
    let mut changed_test_files = Vec::new();
    let mut rust_inline_test_files = Vec::new();
    let mut binary_files_skipped = Vec::new();
    let mut added_lines_by_file: HashMap<String, HashSet<usize>> = HashMap::new();

    for (status, path, old_path) in status_records {
        let (is_binary, lines_added, lines_deleted) =
            numstat_map.get(&path).copied().unwrap_or((false, 0, 0));
        if is_binary {
            binary_files_skipped.push(path.clone());
        }

        let old_is_test = old_path
            .as_deref()
            .is_some_and(|op| is_discoverable_test_file(op) || registered_test_paths.contains(op));
        let new_is_test =
            is_discoverable_test_file(&path) || registered_test_paths.contains(&path);
        let renamed_test_to_non_test = status == "R" && old_is_test && !new_is_test;
        let is_test = new_is_test || renamed_test_to_non_test;
        let is_code = !is_binary && !is_test && is_supported_code_file(&path);
        let old_is_rs = old_path
            .as_deref()
            .is_some_and(|op| op.to_ascii_lowercase().ends_with(".rs"));
        let is_rust_inline_candidate = !is_binary
            && !is_test
            && (path.to_ascii_lowercase().ends_with(".rs") || (status == "R" && old_is_rs));

        // Tier 1A records pure Stage-2 stem match; Tier 1C `co_deletion` runs authoritative
        // 4-stage AST + test_graph resolution inside `pr_gate` / `verify`.
        let source_also_deleted = if status == "D" && is_test {
            let t_stem = normalized_test_stem(&path);
            !t_stem.is_empty() && deleted_source_stems.contains(&(lang_family_for_path(&path), t_stem))
        } else {
            false
        };

        let added_line_ranges = if is_binary || status == "D" {
            Vec::new()
        } else {
            added_ranges_map.get(&path).cloned().unwrap_or_default()
        };

        if !is_binary && status != "D" {
            let mut line_set = HashSet::new();
            for r in &added_line_ranges {
                for ln in r.start..=r.end {
                    line_set.insert(ln);
                }
            }
            added_lines_by_file.insert(path.clone(), line_set);
        } else {
            changed_hunk_lines_by_file.remove(&path);
        }

        if !is_binary {
            if is_test {
                changed_test_files.push(path.clone());
            } else if is_code && status != "D" {
                changed_code_files.push(path.clone());
            } else if is_code && status == "D" {
                deleted_code_files.push(path.clone());
            }
            if is_rust_inline_candidate {
                rust_inline_test_files.push(path.clone());
            }
        }

        files.push(FileDiffEntry {
            status,
            path,
            old_path,
            is_binary,
            is_test,
            is_code,
            is_rust_inline_candidate,
            renamed_test_to_non_test,
            source_also_deleted,
            added_line_ranges,
            lines_added,
            lines_deleted,
        });
    }

    let has_governance_or_runner_config = files.iter().any(|f| {
        is_governance_or_runner_config_path(&f.path)
            || f.old_path
                .as_deref()
                .is_some_and(is_governance_or_runner_config_path)
    });

    let is_docs_or_non_code_only = changed_code_files.is_empty()
        && deleted_code_files.is_empty()
        && changed_test_files.is_empty()
        && rust_inline_test_files.is_empty()
        && !has_governance_or_runner_config;

    PrDiffSummary {
        base_requested,
        base_resolved,
        head_requested,
        head_resolved,
        merge_base,
        files,
        changed_code_files,
        deleted_code_files,
        changed_test_files,
        rust_inline_test_files,
        binary_files_skipped,
        is_docs_or_non_code_only,
        added_lines_by_file,
        changed_hunk_lines_by_file,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_unified_zero_hunk_header_cases() {
        assert_eq!(
            parse_unified_zero_hunk_header("@@ -10,2 +12,4 @@ fn foo()"),
            Some(LineRange { start: 12, end: 15 })
        );
        assert_eq!(
            parse_unified_zero_hunk_header("@@ -5 +7 @@"),
            Some(LineRange { start: 7, end: 7 })
        );
        assert_eq!(parse_unified_zero_hunk_header("@@ -5,3 +7,0 @@"), None);
        assert_eq!(
            parse_unified_zero_hunk_header("@@ -0,0 +1,20 @@"),
            Some(LineRange { start: 1, end: 20 })
        );
    }

    #[test]
    fn test_is_safe_git_ref_rejects_flags_and_ranges() {
        assert!(is_safe_git_ref("main"));
        assert!(is_safe_git_ref("origin/main"));
        assert!(is_safe_git_ref("HEAD~1"));
        assert!(is_safe_git_ref("v1.0.0-rc.1"));
        assert!(!is_safe_git_ref("--upload-pack=evil"));
        assert!(!is_safe_git_ref("main..HEAD"));
        assert!(!is_safe_git_ref("main@{0}"));
        assert!(!is_safe_git_ref(""));
    }
}
