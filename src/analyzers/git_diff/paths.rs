use crate::foundation::text::{
    is_declaration_file, is_test_file_path, is_test_helper_path, normalize_rel_path,
};
use crate::foundation::ts_lang::detect_language_for_ext;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Git's universal empty-tree object SHA used when diffing an unborn `HEAD` working tree.
pub const GIT_EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrDiffSummary {
    pub base_requested: String,
    pub base_resolved: String,
    pub head_requested: String,
    pub head_resolved: String,
    pub merge_base: String,
    pub files: Vec<FileDiffEntry>,
    pub changed_code_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_code_files: Vec<String>,
    pub changed_test_files: Vec<String>,
    pub rust_inline_test_files: Vec<String>,
    pub binary_files_skipped: Vec<String>,
    pub is_docs_or_non_code_only: bool,
    #[serde(skip)]
    pub added_lines_by_file: HashMap<String, HashSet<usize>>,
    #[serde(skip)]
    pub changed_hunk_lines_by_file: HashMap<String, HashSet<usize>>,
}

/// Normalizes a single path segment for Windows NTFS security matching (strips ADS `:<stream>`
/// and trailing dots/spaces).
fn normalize_security_path_segment(seg: &str) -> String {
    let no_ads = seg.split(':').next().unwrap_or(seg);
    no_ads.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

/// Normalizes a repo-relative path for security checks (slashes, NTFS ADS, trailing dots/spaces,
/// lowercase).
pub(crate) fn normalize_security_rel_path(rel: &str) -> String {
    normalize_rel_path(rel)
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(normalize_security_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns `true` when `rel` is a Rebut governance file or test-runner bootstrap config that
/// must NEVER be skipped by `is_docs_or_non_code_only` fast-passing in `pr-gate` / `verify`.
pub fn is_governance_or_runner_config_path(rel: &str) -> bool {
    let norm = normalize_security_rel_path(rel);
    if norm.is_empty() {
        return false;
    }
    let fname = norm.rsplit('/').next().unwrap_or("");
    norm == "rebut.toml"
        || norm == "docs/specs/test_graph.json"
        || norm == ".cargo/config.toml"
        || norm == ".cargo/config"
        || norm.ends_with("/.cargo/config.toml")
        || norm.ends_with("/.cargo/config")
        || matches!(
            fname,
            "sitecustomize.py"
                | "usercustomize.py"
                | "conftest.py"
                | "pyproject.toml"
                | "pytest.ini"
                | ".pytest.ini"
                | "setup.cfg"
                | "tox.ini"
                | "package.json"
        )
        || fname.starts_with("vitest.config.")
        || fname.starts_with("vite.config.")
        || fname.starts_with("jest.config.")
        || fname.starts_with(".mocharc")
}

pub(crate) fn normalized_test_stem(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    let stem = fname.rsplit_once('.').map(|(s, _)| s).unwrap_or(fname);
    let mut s = stem.to_ascii_lowercase();
    for suffix in [
        ".test", ".spec", "_test", "_spec", "-test", "-spec", "tests", "test", "spec",
    ] {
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

pub(crate) fn source_stem(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    fname
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(fname)
        .to_ascii_lowercase()
}

pub(crate) fn lang_family_for_path(rel_path: &str) -> &'static str {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    match detect_language_for_ext(ext).unwrap_or("") {
        "typescript" | "javascript" => "js_ts",
        other => other,
    }
}

/// Returns `true` when `rel_path` matches Core-4 test-runner discovery conventions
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
    let in_dunder_tests = lower.starts_with("__tests__/") || lower.contains("/__tests__/");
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
        _ => is_test_file_path(&norm),
    }
}

/// Returns `true` when `rel_path` is a Core-4 production source file (excluding declarations,
/// test files, and internal test helpers/fixtures so deleting a test helper never masquerades
/// as deleting a production source module).
pub fn is_supported_code_file(rel_path: &str) -> bool {
    if is_declaration_file(rel_path)
        || is_discoverable_test_file(rel_path)
        || is_test_file_path(rel_path)
        || is_test_helper_path(rel_path)
    {
        return false;
    }
    Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .and_then(detect_language_for_ext)
        .is_some()
}
