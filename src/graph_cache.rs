use crate::ast_graph::{ParsedFileSummary, parse_source_content, read_bounded_source_file};
use crate::config::{atomic_write_locked, ensure_rebut_gitignore, rebut_dot_dir, sha256_hex};
use crate::diag;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const GRAPH_CACHE_SCHEMA_VERSION: u32 = 1;
pub const PARSER_FINGERPRINT: &str = "ts_v1_9lang_ext_sync";
pub const RACY_MTIME_WINDOW_SECS: u64 = 2;

/// Compact per-function metadata cached on disk (intentionally omits `source` and `docstring` blobs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedFunctionSummary {
    pub function_id: String,
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub signature: String,
    pub language: String,
    #[serde(default)]
    pub calls: Vec<String>,
    #[serde(default)]
    pub uses: Vec<String>,
}

/// Compact per-file AST summary cached on disk. Graph nodes, disambiguated IDs, and edges are
/// always relinked fresh in RAM from the live file set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedFileSummary {
    pub rel_path: String,
    pub language: String,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub class_signatures: HashMap<String, String>,
    #[serde(default)]
    pub class_uses: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub functions: Vec<CachedFunctionSummary>,
}

impl CachedFileSummary {
    pub fn from_parsed(parsed: &ParsedFileSummary) -> Self {
        Self {
            rel_path: parsed.rel_path.clone(),
            language: parsed.language.clone(),
            imports: parsed.imports.clone(),
            classes: parsed.classes.clone(),
            class_signatures: parsed.class_signatures.clone(),
            class_uses: parsed.class_uses.clone(),
            functions: parsed
                .functions
                .iter()
                .map(|f| CachedFunctionSummary {
                    function_id: f.function_id.clone(),
                    name: f.name.clone(),
                    start: f.start,
                    end: f.end,
                    signature: f.signature.clone(),
                    language: f.language.clone(),
                    calls: f.calls.clone(),
                    uses: f.uses.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedFileEntry {
    pub size: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub content_sha256: String,
    pub summary: CachedFileSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedGitCommit {
    pub hash: String,
    pub author: String,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphCacheFile {
    pub schema_version: u32,
    pub rebut_version: String,
    pub parser_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    #[serde(default)]
    pub git_commits: Vec<CachedGitCommit>,
    #[serde(default)]
    pub files: BTreeMap<String, CachedFileEntry>,
}

impl GraphCacheFile {
    fn new_empty() -> Self {
        Self {
            schema_version: GRAPH_CACHE_SCHEMA_VERSION,
            rebut_version: env!("CARGO_PKG_VERSION").to_string(),
            parser_fingerprint: PARSER_FINGERPRINT.to_string(),
            git_head: None,
            git_commits: Vec::new(),
            files: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphCacheStats {
    pub hits: usize,
    pub misses: usize,
    pub racy_rechecks: usize,
    pub content_hash_reuses: usize,
    pub removed: usize,
    pub git_cache_hit: bool,
    pub wrote_cache: bool,
}

#[derive(Debug, Clone)]
pub struct LoadedGraphInputs {
    pub summaries: Vec<CachedFileSummary>,
    pub git_commits: Vec<CachedGitCommit>,
    pub stats: GraphCacheStats,
}

/// Returns the isolated cache path (`rebut_dot_dir(repo_path).join("graph_cache.json")`).
pub fn graph_cache_path(repo_path: &Path) -> PathBuf {
    rebut_dot_dir(repo_path).join("graph_cache.json")
}

fn system_time_to_parts(st: SystemTime) -> (u64, u32) {
    match st.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

fn resolve_git_dir(repo_path: &Path) -> Option<PathBuf> {
    let dot_git = repo_path.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let first_line = raw.lines().next()?.trim();
        let rel_or_abs = first_line.strip_prefix("gitdir:")?.trim();
        if rel_or_abs.is_empty() {
            return None;
        }
        let p = PathBuf::from(rel_or_abs);
        return Some(if p.is_absolute() {
            p
        } else {
            repo_path.join(p)
        });
    }
    None
}

fn lookup_packed_ref(git_dir: &Path, ref_rel: &str) -> Option<String> {
    let packed = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        if let Some((sha, name)) = trimmed.split_once(' ')
            && name.trim() == ref_rel
        {
            return Some(sha.trim().to_string());
        }
    }
    None
}

/// Resolves a stable key representing the current `.git/HEAD` target commit.
/// Returns `None` gracefully when `.git` is absent.
pub fn resolve_git_head_key(repo_path: &Path) -> Option<String> {
    let git_dir = resolve_git_dir(repo_path)?;
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_trimmed = head_raw.trim();
    if head_trimmed.is_empty() {
        return None;
    }

    if let Some(ref_rest) = head_trimmed.strip_prefix("ref:") {
        let ref_rel = ref_rest.trim();
        if ref_rel.is_empty() {
            return Some("ref:empty".to_string());
        }
        if let Ok(sha) = fs::read_to_string(git_dir.join(ref_rel)) {
            let clean = sha.trim();
            if !clean.is_empty() {
                return Some(format!("{}={}", ref_rel, clean));
            }
        }
        if let Ok(common_rel) = fs::read_to_string(git_dir.join("commondir")) {
            let common_trim = common_rel.trim();
            if !common_trim.is_empty() {
                let common_p = PathBuf::from(common_trim);
                let common_dir = if common_p.is_absolute() {
                    common_p
                } else {
                    git_dir.join(common_p)
                };
                if let Ok(sha) = fs::read_to_string(common_dir.join(ref_rel)) {
                    let clean = sha.trim();
                    if !clean.is_empty() {
                        return Some(format!("{}={}", ref_rel, clean));
                    }
                }
                if let Some(sha) = lookup_packed_ref(&common_dir, ref_rel) {
                    return Some(format!("{}={}", ref_rel, sha));
                }
            }
        }
        if let Some(sha) = lookup_packed_ref(&git_dir, ref_rel) {
            return Some(format!("{}={}", ref_rel, sha));
        }
        return Some(format!("{}=unborn", ref_rel));
    }

    Some(format!("detached={}", head_trimmed))
}

fn fetch_git_commits(repo_path: &Path) -> Vec<CachedGitCommit> {
    let output = Command::new("git")
        .args([
            "log",
            "-n",
            "50",
            "--pretty=format:COMMIT:%h|%an",
            "--name-only",
        ])
        .current_dir(repo_path)
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut commits: Vec<CachedGitCommit> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("COMMIT:") {
            let mut parts = rest.splitn(2, '|');
            let hash = parts.next().unwrap_or("unknown").trim().to_string();
            let author = parts.next().unwrap_or("unknown").trim().to_string();
            commits.push(CachedGitCommit {
                hash,
                author,
                files: Vec::new(),
            });
        } else if let Some(last) = commits.last_mut() {
            let norm_file = line.replace('\\', "/");
            if !last.files.contains(&norm_file) {
                last.files.push(norm_file);
            }
        }
    }
    commits
}

fn load_graph_cache(repo_path: &Path) -> (GraphCacheFile, bool) {
    let path = graph_cache_path(repo_path);
    if !path.is_file() {
        diag::debug(
            "cache",
            format!("Graph cache absent at {}; cold build", path.display()),
        );
        return (GraphCacheFile::new_empty(), false);
    }

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            diag::warn(
                "state",
                format!(
                    "Failed to read graph cache {}: {}; rebuilding",
                    path.display(),
                    e
                ),
            );
            return (GraphCacheFile::new_empty(), false);
        }
    };

    let parsed = match serde_json::from_str::<GraphCacheFile>(&raw) {
        Ok(c) => c,
        Err(e) => {
            diag::warn(
                "state",
                format!(
                    "Corrupt graph cache JSON at {} ({}); rebuilding",
                    path.display(),
                    e
                ),
            );
            return (GraphCacheFile::new_empty(), false);
        }
    };

    if parsed.schema_version != GRAPH_CACHE_SCHEMA_VERSION
        || parsed.rebut_version != env!("CARGO_PKG_VERSION")
        || parsed.parser_fingerprint != PARSER_FINGERPRINT
    {
        diag::debug(
            "cache",
            format!(
                "Graph cache metadata mismatch (schema={}, ver={}, fp={}); rebuilding",
                parsed.schema_version, parsed.rebut_version, parsed.parser_fingerprint
            ),
        );
        return (GraphCacheFile::new_empty(), false);
    }

    (parsed, true)
}

enum FileCheckOutcome {
    FastHit(CachedFileSummary),
    RacyHit(CachedFileSummary),
    ContentHashReuse(String, CachedFileEntry),
    Parsed(String, CachedFileEntry),
    Skipped,
}

/// Loads cached per-file AST summaries + git commits, incrementally re-parsing only stale/new
/// files (with a 2-second racy-mtime guard backed by SHA-256) and skipping cache writes entirely
/// when unchanged.
pub fn load_or_update_graph_inputs(
    repo_path: &Path,
    source_files: &[(PathBuf, String, String)],
) -> LoadedGraphInputs {
    let (mut cache, loaded_valid) = load_graph_cache(repo_path);
    let now = SystemTime::now();

    let outcomes: Vec<FileCheckOutcome> = source_files
        .par_iter()
        .map(|(abs_p, rel_p, lang)| {
            let meta = match fs::metadata(abs_p) {
                Ok(m) => m,
                Err(_) => return FileCheckOutcome::Skipped,
            };
            let size = meta.len();
            let modified = meta.modified().ok();
            let (mtime_secs, mtime_nanos) = modified
                .map(system_time_to_parts)
                .unwrap_or((0, 0));

            if let Some(entry) = cache.files.get(rel_p)
                && entry.size == size
                && entry.mtime_secs == mtime_secs
                && entry.mtime_nanos == mtime_nanos
                && entry.summary.language == *lang
            {
                let is_racy = modified.is_none_or(|m| {
                    now.duration_since(m)
                        .map(|d| d < Duration::from_secs(RACY_MTIME_WINDOW_SECS))
                        .unwrap_or(true)
                });
                if !is_racy {
                    return FileCheckOutcome::FastHit(entry.summary.clone());
                }
                let Some(content) = read_bounded_source_file(abs_p) else {
                    return FileCheckOutcome::Skipped;
                };
                let sha = sha256_hex(content.as_bytes());
                if sha == entry.content_sha256 {
                    return FileCheckOutcome::RacyHit(entry.summary.clone());
                }
                let parsed = parse_source_content(&content, rel_p, lang);
                let summary = CachedFileSummary::from_parsed(&parsed);
                return FileCheckOutcome::Parsed(
                    rel_p.clone(),
                    CachedFileEntry {
                        size,
                        mtime_secs,
                        mtime_nanos,
                        content_sha256: sha,
                        summary,
                    },
                );
            }

            let Some(content) = read_bounded_source_file(abs_p) else {
                return FileCheckOutcome::Skipped;
            };
            let sha = sha256_hex(content.as_bytes());
            if let Some(entry) = cache.files.get(rel_p)
                && entry.content_sha256 == sha
                && entry.summary.language == *lang
            {
                return FileCheckOutcome::ContentHashReuse(
                    rel_p.clone(),
                    CachedFileEntry {
                        size,
                        mtime_secs,
                        mtime_nanos,
                        content_sha256: sha,
                        summary: entry.summary.clone(),
                    },
                );
            }

            let parsed = parse_source_content(&content, rel_p, lang);
            let summary = CachedFileSummary::from_parsed(&parsed);
            FileCheckOutcome::Parsed(
                rel_p.clone(),
                CachedFileEntry {
                    size,
                    mtime_secs,
                    mtime_nanos,
                    content_sha256: sha,
                    summary,
                },
            )
        })
        .collect();

    let mut stats = GraphCacheStats::default();
    let mut dirty = !loaded_valid;
    let mut summaries = Vec::with_capacity(source_files.len());
    let mut live_rels: HashSet<String> = HashSet::with_capacity(source_files.len());

    for outcome in outcomes {
        match outcome {
            FileCheckOutcome::FastHit(summary) => {
                stats.hits += 1;
                live_rels.insert(summary.rel_path.clone());
                summaries.push(summary);
            }
            FileCheckOutcome::RacyHit(summary) => {
                stats.hits += 1;
                stats.racy_rechecks += 1;
                live_rels.insert(summary.rel_path.clone());
                summaries.push(summary);
            }
            FileCheckOutcome::ContentHashReuse(rel, entry) => {
                stats.hits += 1;
                stats.content_hash_reuses += 1;
                dirty = true;
                live_rels.insert(rel.clone());
                summaries.push(entry.summary.clone());
                cache.files.insert(rel, entry);
            }
            FileCheckOutcome::Parsed(rel, entry) => {
                stats.misses += 1;
                dirty = true;
                live_rels.insert(rel.clone());
                summaries.push(entry.summary.clone());
                cache.files.insert(rel, entry);
            }
            FileCheckOutcome::Skipped => {}
        }
    }

    let before_len = cache.files.len();
    cache.files.retain(|k, _| live_rels.contains(k));
    let removed = before_len.saturating_sub(cache.files.len());
    if removed > 0 {
        stats.removed = removed;
        dirty = true;
    }

    let head_key = resolve_git_head_key(repo_path);
    let git_commits = match head_key {
        None => {
            if cache.git_head.is_some() || !cache.git_commits.is_empty() {
                cache.git_head = None;
                cache.git_commits.clear();
                dirty = true;
            }
            stats.git_cache_hit = true;
            Vec::new()
        }
        Some(key) => {
            if loaded_valid && cache.git_head.as_deref() == Some(key.as_str()) {
                stats.git_cache_hit = true;
                cache.git_commits.clone()
            } else {
                let commits = fetch_git_commits(repo_path);
                cache.git_head = Some(key);
                cache.git_commits = commits.clone();
                dirty = true;
                commits
            }
        }
    };

    if dirty {
        ensure_rebut_gitignore(repo_path);
        let cache_path = graph_cache_path(repo_path);
        match serde_json::to_string(&cache) {
            Ok(serialized) => {
                match atomic_write_locked(repo_path, ".graph_cache.lock", &cache_path, &serialized) {
                    Ok(()) => {
                        stats.wrote_cache = true;
                        diag::debug(
                            "cache",
                            format!(
                                "Updated graph cache {} (hits={}, misses={}, racy={}, removed={}, git_hit={})",
                                cache_path.display(),
                                stats.hits,
                                stats.misses,
                                stats.racy_rechecks,
                                stats.removed,
                                stats.git_cache_hit
                            ),
                        );
                    }
                    Err(e) => {
                        diag::debug(
                            "cache",
                            format!(
                                "Best-effort graph cache write failed for {}: {}",
                                cache_path.display(),
                                e
                            ),
                        );
                    }
                }
            }
            Err(e) => {
                diag::debug("cache", format!("Failed to serialize graph cache: {}", e));
            }
        }
    } else {
        diag::debug(
            "cache",
            format!(
                "Graph cache fast-path hit (hits={}, racy={}, git_hit={}); skipped write",
                stats.hits, stats.racy_rechecks, stats.git_cache_hit
            ),
        );
    }

    LoadedGraphInputs {
        summaries,
        git_commits,
        stats,
    }
}

const FILE_GIT_LOG_CACHE_CAP: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileGitLogCacheFile {
    schema_version: u32,
    git_head: String,
    #[serde(default)]
    files: BTreeMap<String, Vec<(String, String)>>,
}

/// Returns the isolated per-file git log cache path (`rebut_dot_dir(repo_path).join("file_git_log_cache.json")`).
pub fn file_git_log_cache_path(repo_path: &Path) -> PathBuf {
    rebut_dot_dir(repo_path).join("file_git_log_cache.json")
}

fn load_file_git_log_cache(repo_path: &Path, head_key: &str) -> FileGitLogCacheFile {
    let path = file_git_log_cache_path(repo_path);
    if !path.is_file() {
        return FileGitLogCacheFile {
            schema_version: GRAPH_CACHE_SCHEMA_VERSION,
            git_head: head_key.to_string(),
            files: BTreeMap::new(),
        };
    }

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            diag::warn(
                "state",
                format!(
                    "Failed to read file git log cache {}: {}; rebuilding",
                    path.display(),
                    e
                ),
            );
            return FileGitLogCacheFile {
                schema_version: GRAPH_CACHE_SCHEMA_VERSION,
                git_head: head_key.to_string(),
                files: BTreeMap::new(),
            };
        }
    };

    match serde_json::from_str::<FileGitLogCacheFile>(&raw) {
        Ok(parsed)
            if parsed.schema_version == GRAPH_CACHE_SCHEMA_VERSION
                && parsed.git_head == head_key =>
        {
            parsed
        }
        Ok(_) => FileGitLogCacheFile {
            schema_version: GRAPH_CACHE_SCHEMA_VERSION,
            git_head: head_key.to_string(),
            files: BTreeMap::new(),
        },
        Err(e) => {
            diag::warn(
                "state",
                format!(
                    "Corrupt file git log cache JSON at {} ({}); rebuilding",
                    path.display(),
                    e
                ),
            );
            FileGitLogCacheFile {
                schema_version: GRAPH_CACHE_SCHEMA_VERSION,
                git_head: head_key.to_string(),
                files: BTreeMap::new(),
            }
        }
    }
}

/// Returns up to `limit` recent `(short_hash, subject)` commits for `rel_path`, backed by a
/// `.git/HEAD`-keyed cache in `rebut_dot_dir(repo_path)` so warm `blueprint` / `context` calls
/// avoid spawning `git log` repeatedly.
pub fn recent_git_commits_for_file(
    repo_path: &Path,
    rel_path: &str,
    limit: usize,
) -> Vec<(String, String)> {
    if limit == 0 || rel_path.trim().is_empty() {
        return Vec::new();
    }
    let Some(head_key) = resolve_git_head_key(repo_path) else {
        return Vec::new();
    };

    let norm_rel = rel_path.replace('\\', "/");
    let fetch_limit = limit.max(3);
    let mut cache = load_file_git_log_cache(repo_path, &head_key);

    if let Some(cached) = cache.files.get(&norm_rel)
        && (cached.len() >= limit || limit <= 3)
    {
        return cached.iter().take(limit).cloned().collect();
    }

    let limit_str = fetch_limit.to_string();
    let git_out = Command::new("git")
        .args([
            "log",
            "-n",
            &limit_str,
            "--pretty=format:%h|%s",
            "--",
            &norm_rel,
        ])
        .current_dir(repo_path)
        .output();

    let mut commits: Vec<(String, String)> = Vec::new();
    let mut git_ok = false;
    if let Ok(out) = git_out
        && out.status.success()
    {
        git_ok = true;
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let mut parts = line.splitn(2, '|');
            let hash = parts.next().unwrap_or("").trim();
            let subject = parts.next().unwrap_or("").trim();
            if !hash.is_empty() && !subject.is_empty() {
                commits.push((hash.to_string(), subject.to_string()));
            }
        }
    }

    if git_ok {
        if cache.files.len() >= FILE_GIT_LOG_CACHE_CAP {
            cache.files.clear();
        }
        cache.files.insert(norm_rel, commits.clone());
        ensure_rebut_gitignore(repo_path);
        let cache_path = file_git_log_cache_path(repo_path);
        if let Ok(serialized) = serde_json::to_string(&cache)
            && let Err(e) = atomic_write_locked(
                repo_path,
                ".file_git_log_cache.lock",
                &cache_path,
                &serialized,
            )
        {
            diag::debug(
                "cache",
                format!(
                    "Best-effort file git log cache write failed for {}: {}",
                    cache_path.display(),
                    e
                ),
            );
        }
    }

    commits.into_iter().take(limit).collect()
}
