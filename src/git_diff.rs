use crate::ast_graph::{
    MAX_SOURCE_FILE_BYTES, detect_language_for_ext, is_declaration_file, is_test_file_path,
};
use crate::config::normalize_rel_path;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitDiffError {
    pub code: String,
    pub message: String,
    pub remediation: String,
}

impl std::fmt::Display for GitDiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {} ({})", self.code, self.message, self.remediation)
    }
}

impl std::error::Error for GitDiffError {}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub status: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub is_binary: bool,
    pub is_test: bool,
    pub is_code: bool,
    pub is_rust_inline_candidate: bool,
    pub renamed_test_to_non_test: bool,
    pub source_also_deleted: bool,
    pub added_line_ranges: Vec<LineRange>,
    pub lines_added: usize,
    pub lines_deleted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrDiffSummary {
    pub base_requested: String,
    pub base_resolved: String,
    pub head_requested: String,
    pub head_resolved: String,
    pub merge_base: String,
    pub files: Vec<FileDiffEntry>,
    pub changed_code_files: Vec<String>,
    pub changed_test_files: Vec<String>,
    pub rust_inline_test_files: Vec<String>,
    pub binary_files_skipped: Vec<String>,
    pub is_docs_or_non_code_only: bool,
    #[serde(skip)]
    pub added_lines_by_file: HashMap<String, HashSet<usize>>,
}

/// Validates a single git ref (`main`, `origin/main`, `HEAD~1`, 40-hex SHA, `v1.0.0-rc.1`)
/// against flag injection (`-`), range syntax (`..`), reflog syntax (`@{`), and shell metachars.
pub fn is_safe_git_ref(git_ref: &str) -> bool {
    let trimmed = git_ref.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains("@{")
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('*')
        || trimmed.contains('[')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.starts_with('/')
    {
        return false;
    }
    trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '-' | '/' | '~' | '^' | '+' | '@')
    })
}

fn run_git_bytes(repo_path: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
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

fn rev_parse_commit(repo_path: &Path, candidate: &str) -> Option<String> {
    let spec = format!("{}^{{commit}}", candidate);
    let bytes = run_git_bytes(repo_path, &["rev-parse", "--verify", "--quiet", &spec]).ok()?;
    let sha = String::from_utf8_lossy(&bytes).trim().to_string();
    if sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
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

/// Reads a single file's content at `<git_ref>:<rel_path>` via `git show`, bounded by `MAX_SOURCE_FILE_BYTES`.
pub fn git_show_file_at_ref(
    repo_path: &Path,
    git_ref: &str,
    rel_path: &str,
) -> Option<String> {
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
            // Rename/copy record in `-M -z`: `add\tdel\t\0old_path\0new_path\0`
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

/// Parses `git diff -U0 --no-ext-diff --no-color --src-prefix=a/ --dst-prefix=b/ -M` output
/// into per-file `Vec<LineRange>` of 1-based added/modified lines.
fn parse_u0_added_ranges(diff_text: &str) -> HashMap<String, Vec<LineRange>> {
    let mut map: HashMap<String, Vec<LineRange>> = HashMap::new();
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
            && let Some(range) = parse_unified_zero_hunk_header(line)
        {
            map.entry(rel.clone()).or_default().push(range);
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
    map
}

fn normalized_test_stem(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = fname
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(fname);
    let mut s = stem.to_ascii_lowercase();
    for suffix in [".test", ".spec", "_test", "_spec", "-test", "-spec", "tests", "test", "spec"] {
        if let Some(stripped) = s.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            s = stripped.to_string();
            break;
        }
    }
    for prefix in ["test_", "spec_", "test-", "spec-"] {
        if let Some(stripped) = s.strip_prefix(prefix)
            && !stripped.is_empty()
        {
            s = stripped.to_string();
            break;
        }
    }
    s
}

fn source_stem(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    fname
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(fname)
        .to_ascii_lowercase()
}

/// Returns `true` when `rel_path` matches actual test-runner discovery conventions
/// (so renaming `tests/test_a.py` -> `tests/disabled_a.py` or `tests/disabled_a.txt` is caught
/// as `TEST_FILE_DISABLED_BY_RENAME`, and non-code files like `tests/README.md` are ignored).
pub fn is_discoverable_test_file(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    let lower = norm.to_ascii_lowercase();
    let Some(ext) = Path::new(&lower).extension().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(lang) = detect_language_for_ext(ext) else {
        return false;
    };
    if is_declaration_file(&lower) {
        return false;
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    let in_tests_dir = lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.contains("/tests/")
        || lower.contains("/test/");
    let in_dunder_tests =
        lower.starts_with("__tests__/") || lower.contains("/__tests__/");

    let in_src_dir = lower.starts_with("src/") || lower.contains("/src/");
    match lang {
        "python" => fname.starts_with("test_") || fname.ends_with("_test.py"),
        "go" => fname.ends_with("_test.go"),
        "rust" => in_tests_dir || (!in_src_dir && fname.ends_with("_test.rs")),
        "typescript" | "javascript" => {
            in_dunder_tests
                || fname.contains(".test.")
                || fname.contains(".spec.")
                || fname.starts_with("test_")
                || fname.ends_with("_test.ts")
                || fname.ends_with("_test.tsx")
                || fname.ends_with("_test.mts")
                || fname.ends_with("_test.cts")
                || fname.ends_with("_test.js")
                || fname.ends_with("_test.jsx")
                || fname.ends_with("_test.mjs")
                || fname.ends_with("_test.cjs")
        }
        "java" => {
            in_tests_dir
                || fname.ends_with("test.java")
                || fname.ends_with("tests.java")
                || fname.ends_with("it.java")
        }
        "csharp" => {
            in_tests_dir
                || fname.ends_with("test.cs")
                || fname.ends_with("tests.cs")
                || fname.ends_with("spec.cs")
        }
        "cpp" => {
            in_tests_dir
                || fname.starts_with("test_")
                || fname.contains("_test.")
                || fname.ends_with("test.cpp")
                || fname.ends_with("test.cc")
                || fname.ends_with("test.cxx")
                || fname.ends_with("test.c")
        }
        _ => is_test_file_path(&norm),
    }
}

fn is_supported_code_file(rel_path: &str) -> bool {
    if is_declaration_file(rel_path) || is_discoverable_test_file(rel_path) {
        return false;
    }
    Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .and_then(detect_language_for_ext)
        .is_some()
}

/// Computes a hunk-aware git diff between `<base>` and `<head>` via `git merge-base`.
///
/// Never falls back to `WalkDir`: shallow clones, missing base refs, or non-git directories
/// return a structured `GitDiffError` with explicit `fetch-depth: 0` guidance (CLI exit `2`).
pub fn compute_pr_diff(
    repo_path: &Path,
    base: &str,
    head: &str,
) -> Result<PrDiffSummary, GitDiffError> {
    if !is_safe_git_ref(head) {
        return Err(GitDiffError {
            code: "INVALID_GIT_REF".to_string(),
            message: format!("Invalid or unsafe git head ref `{}`.", head),
            remediation: "Pass a valid branch, tag, or commit SHA via `--head <ref>`.".to_string(),
        });
    }

    let in_wt = run_git_bytes(repo_path, &["rev-parse", "--is-inside-work-tree"]);
    if in_wt.is_err() {
        return Err(GitDiffError {
            code: "NOT_A_GIT_REPO".to_string(),
            message: format!(
                "Directory `{}` is not inside a git repository.",
                repo_path.display()
            ),
            remediation: "Run `rebut` inside a git checkout (with `fetch-depth: 0` in CI)."
                .to_string(),
        });
    }

    let (base_resolved_ref, base_sha) = resolve_base_ref(repo_path, base)?;
    let head_sha = rev_parse_commit(repo_path, head.trim()).ok_or_else(|| GitDiffError {
        code: "HEAD_REF_UNRESOLVED".to_string(),
        message: format!("Could not resolve head ref `{}`.", head.trim()),
        remediation: "Pass a valid commit/branch to `--head` or ensure HEAD is checked out."
            .to_string(),
    })?;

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

    let ns_bytes = run_git_bytes(
        repo_path,
        &["diff", "--name-status", "-M", "-z", &merge_base, &head_sha],
    )
    .map_err(|err| GitDiffError {
        code: "GIT_COMMAND_FAILED".to_string(),
        message: format!("`git diff --name-status` failed: {}", err),
        remediation: "Verify repository integrity and `fetch-depth: 0`.".to_string(),
    })?;
    let numstat_bytes = run_git_bytes(
        repo_path,
        &["diff", "--numstat", "-M", "-z", &merge_base, &head_sha],
    )
    .map_err(|err| GitDiffError {
        code: "GIT_COMMAND_FAILED".to_string(),
        message: format!("`git diff --numstat` failed: {}", err),
        remediation: "Verify repository integrity and `fetch-depth: 0`.".to_string(),
    })?;
    let u0_bytes = run_git_bytes(
        repo_path,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "-U0",
            "--no-ext-diff",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-M",
            &merge_base,
            &head_sha,
        ],
    )
    .map_err(|err| GitDiffError {
        code: "GIT_COMMAND_FAILED".to_string(),
        message: format!("`git diff -U0` failed: {}", err),
        remediation: "Verify repository integrity and `fetch-depth: 0`.".to_string(),
    })?;

    let status_records = parse_name_status_z(&ns_bytes);
    let numstat_map = parse_numstat_z(&numstat_bytes);
    let u0_text = String::from_utf8_lossy(&u0_bytes);
    let added_ranges_map = parse_u0_added_ranges(&u0_text);

    // Collect deleted supported source files & `(lang_family, stem)` pairs for `source_also_deleted` exemption
    let lang_family = |p: &str| -> &'static str {
        let ext = Path::new(p)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        match detect_language_for_ext(ext).unwrap_or("") {
            "typescript" | "javascript" => "js_ts",
            other => other,
        }
    };
    let mut deleted_source_paths: HashSet<String> = HashSet::new();
    let mut deleted_source_stems: HashSet<(&'static str, String)> = HashSet::new();
    let mut added_nonempty_test_paths: Vec<String> = Vec::new();
    for (st, p, _) in &status_records {
        if st == "D" && is_supported_code_file(p) {
            deleted_source_paths.insert(p.clone());
            let s = source_stem(p);
            if !s.is_empty() {
                deleted_source_stems.insert((lang_family(p), s));
            }
        }
        if st == "A"
            && is_discoverable_test_file(p)
            && numstat_map
                .get(p)
                .is_some_and(|(is_bin, added, _)| !is_bin && *added > 0)
        {
            added_nonempty_test_paths.push(p.clone());
        }
    }
    let test_graph_store = crate::test_graph::load_test_graph_store(repo_path);
    let registered_test_paths: HashSet<String> = test_graph_store
        .bindings
        .iter()
        .map(|b| normalize_rel_path(&b.test_file))
        .collect();

    let mut files = Vec::new();
    let mut changed_code_files = Vec::new();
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

        let old_is_test = old_path.as_deref().is_some_and(|op| {
            is_discoverable_test_file(op) || registered_test_paths.contains(op)
        });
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

        let source_also_deleted = if status == "D" && is_test {
            let t_stem = normalized_test_stem(&path);
            let stem_match = !t_stem.is_empty()
                && deleted_source_stems.contains(&(lang_family(&path), t_stem));
            let binding_match = test_graph_store.bindings.iter().any(|b| {
                normalize_rel_path(&b.test_file) == path
                    && deleted_source_paths.contains(&normalize_rel_path(&b.source_file))
            });
            // Exempt splitting a test file `<dir>/<stem>.<ext>` into a same-stem test directory
            // `<dir>/<stem>/*` in the same PR, ONLY when at least one added file under `<dir>/<stem>/`
            // contains at least one real AST-parsed test case (blocks empty/comment-only bypasses).
            let split_dir_prefix = path
                .to_ascii_lowercase()
                .rsplit_once('.')
                .map(|(stem, _)| format!("{}/", stem))
                .unwrap_or_default();
            let split_into_dir_match = !split_dir_prefix.is_empty()
                && added_nonempty_test_paths.iter().any(|ap| {
                    if !ap.to_ascii_lowercase().starts_with(&split_dir_prefix) {
                        return false;
                    }
                    git_show_file_at_ref(repo_path, &head_sha, ap).is_some_and(|content| {
                        !crate::test_integrity::extract_test_cases(&content, ap).is_empty()
                    })
                });
            stem_match || binding_match || split_into_dir_match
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
        }

        if !is_binary {
            if is_test {
                changed_test_files.push(path.clone());
            } else if is_code && status != "D" {
                changed_code_files.push(path.clone());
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

    let is_docs_or_non_code_only = changed_code_files.is_empty()
        && changed_test_files.is_empty()
        && rust_inline_test_files.is_empty();

    Ok(PrDiffSummary {
        base_requested: base.trim().to_string(),
        base_resolved: base_resolved_ref,
        head_requested: head.trim().to_string(),
        head_resolved: head_sha,
        merge_base,
        files,
        changed_code_files,
        changed_test_files,
        rust_inline_test_files,
        binary_files_skipped,
        is_docs_or_non_code_only,
        added_lines_by_file,
    })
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
        assert_eq!(
            parse_unified_zero_hunk_header("@@ -5,3 +7,0 @@"),
            None
        );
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
