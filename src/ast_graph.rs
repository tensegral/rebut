use crate::graph_cache::{CachedFileSummary, CachedGitCommit, load_or_update_graph_inputs};
use crate::graph_rag::CodeGraphRAG;
use crate::memory_cls::GraphMemoryManager;
use crate::models::{FunctionSpan, GraphEdge, GraphNode, RepoGraph, TargetContext};
use crate::oracle::{
    audit_changed_files_env_keys, collect_unverified_literals, detect_concurrency_risk,
    detect_integration_slice, detect_missing_sibling_guards_in_file, discover_target_specs,
    infer_signature_invariants,
};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

pub const MAX_SOURCE_FILE_BYTES: u64 = 1_048_576; // 1 MB DoS guard

pub fn read_bounded_source_file(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

/// Masks out string literals (`"""..."""`, `'''...'''`, `"..."`, `'...'`) and Python `#` comments
/// with spaces of identical byte length, while preserving Python's `//` floor-division operator.
pub fn mask_python_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_quote: Option<&[u8]> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(delim) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b' ');
                out.push(b' ');
                i += 2;
                continue;
            }
            if i + delim.len() <= bytes.len() && &bytes[i..i + delim.len()] == delim {
                out.extend(std::iter::repeat_n(b' ', delim.len()));
                in_quote = None;
                i += delim.len();
                continue;
            }
            out.push(b' ');
            i += 1;
        } else {
            if b == b'#' {
                while i < bytes.len() {
                    out.push(b' ');
                    i += 1;
                }
                break;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                out.extend_from_slice(b"   ");
                in_quote = Some(b"\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                out.extend_from_slice(b"   ");
                in_quote = Some(b"'''");
                i += 3;
                continue;
            }
            if b == b'"' {
                in_quote = Some(b"\"");
                out.push(b' ');
                i += 1;
                continue;
            }
            if b == b'\'' {
                in_quote = Some(b"'");
                out.push(b' ');
                i += 1;
                continue;
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| line.to_string())
}

/// Detects whether an apostrophe `'` at `bytes[i]` in a brace-delimited language line is a
/// Rust lifetime/loop-label (`'static`, `'a`, `'_`, `'outer:`) or C++14 numeric digit separator
/// (`1'000`, `0xFF'FF`) rather than a character/string quote delimiter. Returns `Some(token_len)`
/// of bytes starting at `i` that should be emitted outside quote mode, or `None` for real quotes.
pub fn non_quote_apostrophe_len(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    // C++14 numeric digit separator: digit immediately before `'`, hex digit immediately after
    if i > 0
        && bytes[i - 1].is_ascii_digit()
        && !(i >= 2 && matches!(bytes[i - 2], b'u' | b'U') && bytes[i - 1] == b'8')
        && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
    {
        return Some(1);
    }
    // Do not treat prefixed char/raw literals (`b'x'`, `r'...'`, `L'x'`, `u'x'`, `U'x'`) as lifetimes
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let next = *bytes.get(i + 1)?;
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return None;
    }
    let mut end = i + 2;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    // Closed `'x'` char literal or `'ident'` single-word string literal
    if bytes.get(end) == Some(&b'\'') {
        return None;
    }
    let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
    if prev == Some(b'&') {
        return Some(end - i);
    }
    if prev == Some(b'<') && matches!(bytes.get(end), Some(b'>' | b',' | b':')) {
        return Some(end - i);
    }
    if bytes.get(end) == Some(&b':')
        && prev.is_none_or(|p| p.is_ascii_whitespace() || matches!(p, b'{' | b';' | b','))
    {
        return Some(end - i);
    }
    let rest = &bytes[end..];
    let mut k = 0;
    let mut next_unescaped_quote = None;
    while k < rest.len() {
        if rest[k] == b'\\' {
            k += 2;
            continue;
        }
        if rest[k] == b'\'' {
            next_unescaped_quote = Some(k);
            break;
        }
        k += 1;
    }
    match next_unescaped_quote {
        None if bytes.last() != Some(&b'\\') => Some(end - i),
        Some(qk)
            if rest
                .get(qk + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') =>
        {
            Some(end - i)
        }
        _ => None,
    }
}

/// Masks out string/template literals (`"..."`, `'...'`, `` `...` ``) and C-family comments
/// (`//...`, single-line and multi-line `/*...*/`) with spaces of identical byte length,
/// while preserving `#include`, `#[attribute]`, JS `#private` identifiers, and Rust lifetimes.
pub fn mask_brace_line(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if *in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                out.push(b' ');
                out.push(b' ');
                *in_block_comment = false;
                i += 2;
                continue;
            }
            out.push(b' ');
            i += 1;
            continue;
        }

        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b' ');
                out.push(b' ');
                i += 2;
                continue;
            }
            if b == q {
                out.push(b' ');
                in_quote = None;
                i += 1;
                continue;
            }
            out.push(b' ');
            i += 1;
        } else {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                while i < bytes.len() {
                    out.push(b' ');
                    i += 1;
                }
                break;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                out.push(b' ');
                out.push(b' ');
                *in_block_comment = true;
                i += 2;
                continue;
            }
            if b == b'\''
                && let Some(tok_len) = non_quote_apostrophe_len(bytes, i)
            {
                out.extend_from_slice(&bytes[i..i + tok_len]);
                i += tok_len;
                continue;
            }
            if b == b'"' || b == b'\'' || b == b'`' {
                in_quote = Some(b);
                out.push(b' ');
                i += 1;
                continue;
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| line.to_string())
}

/// Heuristic detector distinguishing brace-delimited languages (Rust, TS/JS, Go, Java, C/C++)
/// from Python source snippets. Scans for definitive language keywords first so Python files
/// with module-level dicts (`CONFIG = {`) or semicolons before `def` are never misclassified.
pub fn is_brace_language_source(source_code: &str) -> bool {
    let mut saw_brace_or_semi = false;
    for raw_line in source_code.lines() {
        let t = raw_line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if t.starts_with("def ")
            || t.starts_with("async def ")
            || t.starts_with("from ")
            || t.starts_with("elif ")
            || t.starts_with("except ")
            || t.starts_with("except:")
            || (t.starts_with("class ") && t.ends_with(':'))
        {
            return false;
        }
        if t.starts_with("fn ")
            || t.starts_with("pub fn ")
            || t.starts_with("pub async fn ")
            || t.starts_with("pub struct ")
            || t.starts_with("pub(")
            || t.starts_with("func ")
            || t.starts_with("function ")
            || t.starts_with("export function ")
            || t.starts_with("export async function ")
            || t.starts_with("export const ")
            || t.starts_with("public ")
            || t.starts_with("private ")
            || t.starts_with("protected ")
            || t.starts_with("#include ")
            || t.starts_with("package ")
            || t.starts_with("use ")
        {
            return true;
        }
        if t.ends_with('{') || t.ends_with(';') {
            saw_brace_or_semi = true;
        }
    }
    saw_brace_or_semi || source_code.contains("/*")
}

pub fn mask_line_with_block_comment(line: &str, in_block_comment: &mut bool) -> String {
    if *in_block_comment || line.contains("/*") {
        mask_brace_line(line, in_block_comment)
    } else {
        mask_python_line(line)
    }
}

/// Strips optional Python string literal prefixes (`r`, `u`, `b`, `f`, `fr`, `rf`, `br`, `rb`)
/// when immediately followed by a quote character.
pub fn strip_python_string_prefix(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut prefix_len = 0;
    while prefix_len < bytes.len() && prefix_len < 2 {
        let b = bytes[prefix_len].to_ascii_lowercase();
        if matches!(b, b'r' | b'u' | b'b' | b'f') {
            prefix_len += 1;
        } else {
            break;
        }
    }
    if prefix_len > 0
        && (s[prefix_len..].starts_with("\"\"\"")
            || s[prefix_len..].starts_with("'''")
            || s[prefix_len..].starts_with('"')
            || s[prefix_len..].starts_with('\''))
    {
        &s[prefix_len..]
    } else {
        s
    }
}

/// Scans a masked line of a signature header, tracking parenthesis/bracket depth (`()`, `[]`),
/// and returns the byte index of the header-terminating `:` at depth 0 after the opening `(`.
pub fn scan_python_signature_colon(
    masked_line: &str,
    paren_depth: &mut i32,
    seen_open_paren: &mut bool,
) -> Option<usize> {
    for (byte_idx, ch) in masked_line.char_indices() {
        match ch {
            '(' | '[' => {
                *paren_depth += 1;
                if ch == '(' {
                    *seen_open_paren = true;
                }
            }
            ')' | ']' => {
                *paren_depth -= 1;
            }
            ':' if *seen_open_paren && *paren_depth <= 0 => {
                return Some(byte_idx);
            }
            _ => {}
        }
    }
    None
}

/// Tracks Python multi-line triple-quoted string state (`"""` or `'''`) across lines.
/// Uses byte slices (`&bytes[i..i + 3]`) rather than `&str` slices so multi-byte UTF-8 characters
/// inside or outside docstrings never cause a char-boundary panic.
pub fn update_triple_quote_state<'a>(line: &str, mut state: Option<&'a str>) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(delim) = state {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == delim.as_bytes() {
                state = None;
                i += 3;
                continue;
            }
            i += 1;
        } else {
            if bytes[i] == b'#' {
                break;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                state = Some("\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                state = Some("'''");
                i += 3;
                continue;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
        }
    }
    state
}

pub fn is_declaration_file(rel_path: &str) -> bool {
    let lower = rel_path.to_lowercase();
    lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
}

/// Finds a matching function span by preferring exact ID/name matches first, and only falling
/// back to dot-qualified method matches (`Class.method`) or bare symbol matches (`method`),
/// avoiding false suffix collisions and preferring real implementation bodies over `@overload` stubs.
pub fn find_matching_function<'a>(
    functions: &'a [FunctionSpan],
    target_id: &str,
) -> Option<&'a FunctionSpan> {
    let raw_trim = target_id.trim();
    if raw_trim.is_empty() {
        return None;
    }
    let after_colons = raw_trim.rsplit("::").next().unwrap_or(raw_trim);
    let clean_sym = after_colons
        .strip_prefix("FUNC:")
        .or_else(|| after_colons.strip_prefix("CLASS:"))
        .or_else(|| after_colons.strip_prefix("FILE:"))
        .unwrap_or(after_colons)
        .trim();
    let short_sym = clean_sym.split('.').next_back().unwrap_or(clean_sym).trim();
    if clean_sym.is_empty() || short_sym.is_empty() {
        return None;
    }

    let prefer_impl = |a: &&'a FunctionSpan, b: &&'a FunctionSpan| {
        let len_a = a.end.saturating_sub(a.start);
        let len_b = b.end.saturating_sub(b.start);
        len_a.cmp(&len_b).then_with(|| b.start.cmp(&a.start))
    };

    // Pass 1: Exact full symbol match (e.g. `Range.__call__` must never match `URL.__call__`)
    let full_id = format!("FUNC:{}", clean_sym);
    if let Some(exact) = functions
        .iter()
        .filter(|f| f.function_id == raw_trim || f.function_id == full_id || f.name == clean_sym)
        .max_by(prefer_impl)
    {
        return Some(exact);
    }

    // Pass 2: Dot-qualified suffix match (`.short_sym`) or bare `short_sym` (for brace languages)
    // Never strip an explicit `Class.` prefix to match a different class (`ClassB.method`) or bare function.
    if clean_sym.contains('.') {
        return None;
    }

    let dot_suffix = format!(".{}", short_sym);
    if let Some(dot_match) = functions
        .iter()
        .filter(|f| f.name.ends_with(&dot_suffix))
        .max_by(prefer_impl)
    {
        return Some(dot_match);
    }

    functions
        .iter()
        .filter(|f| f.name == short_sym)
        .max_by(prefer_impl)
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
    let cleaned = rel_str.trim_start_matches("./").trim_start_matches('/').to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Security boundary: ensures `candidate` is a strictly relative path inside `repo_path`
/// with zero `..` traversal, zero external root escape, and no symlink escape outside `repo_path`.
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
    if let Ok(canon_repo) = repo_path.canonicalize() {
        let mut current = repo_path.to_path_buf();
        for comp in rel_path.components() {
            if let Component::Normal(part) = comp {
                current.push(part);
                if let Ok(sym_meta) = fs::symlink_metadata(&current)
                    && sym_meta.file_type().is_symlink() {
                        let Ok(canon_cur) = current.canonicalize() else {
                            return None;
                        };
                        if !canon_cur.starts_with(&canon_repo) {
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
            if !canon_probe.starts_with(&canon_repo) {
                return None;
            }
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

/// Security guard against Git argument/flag injection (e.g. `--output=...` or `--ext-diff`).
pub fn is_safe_git_ref(git_ref: &str) -> bool {
    let t = git_ref.trim();
    if t.is_empty() || t.starts_with('-') || t.contains("..") || t.len() > 128 {
        return false;
    }
    t.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '~' | '^' | '-'))
}

const ALWAYS_NOISY_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".venv",
    ".env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "node_modules",
    "bower_components",
    "target",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "site-packages",
    ".rebut",
    "temp_dirty",
    ".idea",
    ".vscode",
    "htmlcov",
];

const ROOT_ONLY_NOISY_DIRS: &[&str] = &[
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

pub fn detect_language_for_ext(ext: &str) -> Option<&'static str> {
    match ext.to_lowercase().as_str() {
        "py" => Some("python"),
        "rs" => Some("rust"),
        "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
        "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
        "go" => Some("go"),
        "java" => Some("java"),
        "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" => Some("cpp"),
        "cs" => Some("csharp"),
        _ => None,
    }
}

pub fn detect_repo_language(repo_path: &Path) -> String {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let walker = WalkDir::new(repo_path).into_iter().filter_entry(|e| {
        if e.file_type().is_dir() {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            let rel = e
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(e.path())
                .to_string_lossy();
            return !is_noisy_dir(&name, &rel);
        }
        true
    });

    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && let Some(lang) = detect_language_for_ext(ext) {
                    *counts.entry(lang).or_insert(0) += 1;
                }
    }
    counts
        .into_iter()
        .max_by_key(|&(_, count)| count)
        .map(|(lang, _)| lang.to_string())
        .unwrap_or_else(|| "python".to_string())
}

#[derive(Debug, Clone)]
pub struct ParsedFileSummary {
    pub rel_path: String,
    pub language: String,
    pub imports: Vec<String>,
    pub classes: Vec<String>,
    pub class_signatures: HashMap<String, String>,
    pub class_uses: HashMap<String, Vec<String>>,
    pub functions: Vec<FunctionSpan>,
}

pub fn parse_source_content(content: &str, rel_path: &str, lang: &str) -> ParsedFileSummary {
    crate::ts_parser::parse_file_with_treesitter(content, rel_path, lang).unwrap_or_else(|| {
        ParsedFileSummary {
            rel_path: rel_path.to_string(),
            language: lang.to_string(),
            imports: Vec::new(),
            classes: Vec::new(),
            class_signatures: HashMap::new(),
            class_uses: HashMap::new(),
            functions: Vec::new(),
        }
    })
}

fn strip_python_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<&[u8]> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(delim) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if i + delim.len() <= bytes.len() && &bytes[i..i + delim.len()] == delim {
                in_quote = None;
                i += delim.len();
                continue;
            }
            i += 1;
        } else {
            if b == b'#' {
                return &line[..i];
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                in_quote = Some(b"\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                in_quote = Some(b"'''");
                i += 3;
                continue;
            }
            if b == b'"' {
                in_quote = Some(b"\"");
                i += 1;
                continue;
            }
            if b == b'\'' {
                in_quote = Some(b"'");
                i += 1;
                continue;
            }
            i += 1;
        }
    }
    line
}

#[derive(Debug, Clone)]
struct IndexedSymbol {
    node_id: String,
    rel_path: String,
    dir_path: String,
    module_name: String,
    file_stem: String,
    full_name: String,
    short_name: String,
    enclosing_class: Option<String>,
}

struct ScopedSymbolIndex {
    by_full: HashMap<String, Vec<IndexedSymbol>>,
    by_short: HashMap<String, Vec<IndexedSymbol>>,
    known_scopes: HashSet<String>,
}

fn dir_from_rel(rel_path: &str) -> String {
    Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .replace('\\', "/")
}

fn stem_from_rel(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

fn split_ident_words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect()
}

fn resolve_relative_module_path(src_rel: &str, rel_spec: &str) -> String {
    let src_dir_owned = dir_from_rel(src_rel);
    let rel_spec_norm = rel_spec.replace('\\', "/");
    let mut stack: Vec<&str> = src_dir_owned
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in rel_spec_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

pub fn import_line_targets_file(
    imp: &str,
    src_rel: &str,
    cand_rel: &str,
    cand_module: &str,
    cand_stem: &str,
) -> bool {
    let norm_imp = imp.trim();
    if norm_imp.is_empty() || src_rel == cand_rel {
        return false;
    }
    let clean_rel_no_ext = cand_rel
        .rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(cand_rel)
        .replace('\\', "/");
    let full_dotted = clean_rel_no_ext
        .trim_end_matches("/__init__")
        .replace('/', ".");
    let cand_dir = dir_from_rel(cand_rel);

    if let Some(after_from) = norm_imp.strip_prefix("from ") {
        let mod_raw = after_from.split(" import ").next().unwrap_or("").trim();
        let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
        let leading_dots = mod_raw.chars().take_while(|&c| c == '.').count();
        if leading_dots > 0 {
            let src_dir_owned = dir_from_rel(src_rel);
            let mut base_parts: Vec<&str> = src_dir_owned
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();
            for _ in 1..leading_dots {
                base_parts.pop();
            }
            let mod_after_dots = mod_raw.trim_start_matches('.');
            if mod_after_dots.is_empty() {
                let base_dir = base_parts.join("/");
                if cand_dir == base_dir && !sym_spec.is_empty() {
                    let words = split_ident_words(sym_spec);
                    return words.contains(&cand_stem) || sym_spec.contains('*');
                }
                return false;
            }
            let rel_mod_path = mod_after_dots.replace('.', "/");
            if !base_parts.is_empty() {
                base_parts.push(&rel_mod_path);
            } else {
                base_parts = rel_mod_path.split('/').collect();
            }
            let target_prefix = base_parts.join("/");
            return clean_rel_no_ext == target_prefix
                || clean_rel_no_ext == format!("{}/__init__", target_prefix)
                || (cand_dir == target_prefix && split_ident_words(sym_spec).contains(&cand_stem));
        }
        let mod_spec = mod_raw;
        if mod_spec.is_empty() {
            return false;
        }
        if cand_module == mod_spec
            || full_dotted == mod_spec
            || format!("src.{}", cand_module) == mod_spec
            || format!("lib.{}", cand_module) == mod_spec
            || cand_module.ends_with(&format!(".{}", mod_spec))
        {
            return true;
        }
        let mod_as_dir = mod_spec.replace('.', "/");
        if (cand_dir == mod_as_dir || cand_dir.ends_with(&format!("/{}", mod_as_dir)))
            && !sym_spec.is_empty()
        {
            let sym_words = split_ident_words(sym_spec);
            return sym_words.contains(&cand_stem);
        }
        return false;
    }

    if norm_imp.starts_with("#include") {
        if let Some(q_start) = norm_imp.find('"')
            && let Some(q_end) = norm_imp[q_start + 1..].find('"')
        {
            let inc = norm_imp[q_start + 1..q_start + 1 + q_end].replace('\\', "/");
            let resolved = resolve_relative_module_path(src_rel, &inc);
            return cand_rel == resolved
                || cand_rel == inc
                || cand_rel.ends_with(&format!("/{}", inc));
        }
        return (!cand_stem.is_empty()
            && (norm_imp.contains(&format!("/{}.", cand_stem))
                || norm_imp.contains(&format!("<{}.", cand_stem))))
            || norm_imp.contains(&clean_rel_no_ext);
    }

    if let Some(after_use) = norm_imp.strip_prefix("use ") {
        let use_clean = after_use.trim_end_matches(';').trim();
        if use_clean.starts_with("std::") || use_clean.starts_with("core::") {
            return false;
        }
        let path_part = use_clean.split('{').next().unwrap_or(use_clean);
        let segs: Vec<&str> = path_part
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let cand_parent_dir = cand_dir.rsplit('/').next().unwrap_or("");
        let stem_is_generic = matches!(cand_stem, "mod" | "lib" | "main");
        if !stem_is_generic && segs.contains(&cand_stem) {
            return true;
        }
        if cand_stem == "mod" && !cand_parent_dir.is_empty() && segs.contains(&cand_parent_dir) {
            return true;
        }
        if let Some(brace_start) = use_clean.find('{') {
            let inside = &use_clean[brace_start..];
            let words = split_ident_words(inside);
            if !stem_is_generic && words.contains(&cand_stem) {
                return true;
            }
        }
        return false;
    }

    if let Some(after_import) = norm_imp.strip_prefix("import ") {
        let imp_body = after_import.trim_end_matches(';').trim();
        if let Some((_, from_part)) = imp_body.split_once(" from ") {
            let from_clean = from_part
                .trim()
                .trim_matches(|c| matches!(c, '\'' | '"'));
            if from_clean.starts_with('.') {
                let resolved = resolve_relative_module_path(src_rel, from_clean);
                return clean_rel_no_ext == resolved
                    || clean_rel_no_ext == format!("{}/index", resolved);
            }
            let from_norm = from_clean.trim_start_matches('/');
            return !from_norm.is_empty()
                && (clean_rel_no_ext == from_norm
                    || clean_rel_no_ext == format!("{}/index", from_norm)
                    || (from_norm.contains('/')
                        && clean_rel_no_ext.ends_with(&format!("/{}", from_norm))));
        }
        if imp_body.starts_with('"') || imp_body.starts_with('`') {
            let q = imp_body.trim_matches(|c| matches!(c, '"' | '`')).trim();
            if q.is_empty() {
                return false;
            }
            return !cand_dir.is_empty()
                && (q == cand_dir || q.ends_with(&format!("/{}", cand_dir)));
        }
        if norm_imp.ends_with(';') {
            return (!cand_module.is_empty() && imp_body.starts_with(cand_module))
                || (!cand_stem.is_empty() && imp_body.ends_with(&format!(".{}", cand_stem)));
        }
        for part in imp_body.split(',') {
            let mod_tok = part
                .split(" as ")
                .next()
                .unwrap_or(part)
                .trim();
            if !mod_tok.is_empty()
                && (full_dotted == mod_tok
                    || cand_module == mod_tok
                    || format!("src.{}", cand_module) == mod_tok
                    || format!("lib.{}", cand_module) == mod_tok)
            {
                return true;
            }
        }
        return false;
    }

    false
}

fn import_line_targets_symbol(
    imp: &str,
    cand_module: &str,
    cand_rel: &str,
    cand_stem: &str,
    cand_short: &str,
    cand_class: Option<&str>,
) -> bool {
    let norm_imp = imp.trim();
    if norm_imp.is_empty() {
        return false;
    }
    let clean_rel_no_ext = cand_rel
        .rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(cand_rel)
        .replace('\\', "/");
    let full_dotted = clean_rel_no_ext
        .trim_end_matches("/__init__")
        .replace('/', ".");
    let words = split_ident_words(norm_imp);

    let mod_parts: Vec<&str> = cand_module.split('.').filter(|s| !s.is_empty()).collect();
    if let Some(after_from) = norm_imp.strip_prefix("from ") {
        let mod_spec = after_from
            .split(" import ")
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('.');
        let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
        let mod_hit = !mod_spec.is_empty()
            && (cand_module == mod_spec
                || full_dotted == mod_spec
                || format!("src.{}", cand_module) == mod_spec
                || format!("lib.{}", cand_module) == mod_spec
                || cand_module.ends_with(&format!(".{}", mod_spec))
                || cand_stem == mod_spec);
        if !mod_hit {
            false
        } else if sym_spec.is_empty() || sym_spec.contains('*') {
            true
        } else {
            let sym_words = split_ident_words(sym_spec);
            sym_words.contains(&cand_short)
                || cand_class.is_some_and(|c| sym_words.contains(&c))
                || sym_words.contains(&cand_stem)
        }
    } else if norm_imp.starts_with("#include") {
        norm_imp.contains(&format!("/{}.", cand_stem))
            || norm_imp.contains(&format!("\"{}.", cand_stem))
            || norm_imp.contains(&format!("<{}.", cand_stem))
            || norm_imp.contains(&clean_rel_no_ext)
    } else if let Some(after_use) = norm_imp.strip_prefix("use ") {
        let use_clean = after_use.trim_end_matches(';').trim();
        let mod_hit = use_clean.contains(cand_stem)
            || (!mod_parts.is_empty()
                && mod_parts.iter().any(|p| *p != "src" && use_clean.contains(p)));
        if !mod_hit {
            false
        } else if let Some(brace_start) = use_clean.find('{') {
            let inside = &use_clean[brace_start..];
            let sym_words = split_ident_words(inside);
            sym_words.contains(&cand_short)
                || cand_class.is_some_and(|c| sym_words.contains(&c))
        } else {
            let tail = use_clean.rsplit("::").next().unwrap_or("");
            tail == "*" || tail == cand_stem || tail == cand_short || cand_class == Some(tail)
        }
    } else if norm_imp.starts_with("import ") {
        let imp_body = norm_imp.trim_start_matches("import ").trim_end_matches(';');
        if let Some((sym_part, from_part)) = imp_body.split_once(" from ") {
            let from_clean = from_part
                .trim()
                .trim_matches(|c| matches!(c, '\'' | '"'));
            let from_stem = Path::new(from_clean)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let from_norm = from_clean
                .trim_start_matches("./")
                .trim_start_matches("../");
            let mod_hit = (!from_norm.is_empty() && clean_rel_no_ext.ends_with(from_norm))
                || (!from_stem.is_empty() && from_stem == cand_stem);
            if !mod_hit {
                false
            } else if sym_part.contains('*') {
                true
            } else {
                let sym_words = split_ident_words(sym_part);
                sym_words.contains(&cand_short)
                    || cand_class.is_some_and(|c| sym_words.contains(&c))
                    || sym_words.contains(&cand_stem)
            }
        } else {
            (!cand_module.is_empty() && imp_body.contains(cand_module))
                || (!cand_stem.is_empty() && words.contains(&cand_stem))
        }
    } else {
        (!cand_module.is_empty() && norm_imp.contains(cand_module))
            || (!cand_stem.is_empty() && words.contains(&cand_stem))
    }
}

impl ScopedSymbolIndex {
    fn new() -> Self {
        Self {
            by_full: HashMap::new(),
            by_short: HashMap::new(),
            known_scopes: HashSet::new(),
        }
    }

    fn insert(&mut self, sym: IndexedSymbol) {
        if !sym.file_stem.is_empty() {
            self.known_scopes.insert(sym.file_stem.clone());
        }
        if !sym.module_name.is_empty() {
            self.known_scopes.insert(sym.module_name.clone());
        }
        if let Some(ref cls) = sym.enclosing_class {
            self.known_scopes.insert(cls.clone());
        }
        self.by_full
            .entry(sym.full_name.clone())
            .or_default()
            .push(sym.clone());
        self.by_short
            .entry(sym.short_name.clone())
            .or_default()
            .push(sym);
    }

    fn resolve(
        &self,
        callee: &str,
        caller_rel: &str,
        caller_dir: &str,
        caller_lang: &str,
        caller_class: Option<&str>,
        caller_imports: &[String],
    ) -> Option<String> {
        let (qualifier, target_short) = match callee.rsplit_once('.') {
            Some((q, s)) if !q.is_empty() && !s.is_empty() => (Some(q), s),
            _ => (None, callee),
        };

        let mut pool: Vec<&IndexedSymbol> = Vec::new();
        if let Some(exact) = self.by_full.get(callee) {
            for sym in exact {
                pool.push(sym);
            }
        }
        if let Some(by_s) = self.by_short.get(target_short) {
            for sym in by_s {
                if !pool.iter().any(|existing| existing.node_id == sym.node_id) {
                    pool.push(sym);
                }
            }
        }
        if pool.is_empty() {
            return None;
        }

        // Tier 1: Intra-scope resolution (same class -> same file -> same Go package dir)
        if qualifier.is_none()
            && let Some(c_cls) = caller_class
        {
            let same_cls: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| c.rel_path == caller_rel && c.enclosing_class.as_deref() == Some(c_cls))
                .collect();
            if same_cls.len() == 1 {
                return Some(same_cls[0].node_id.clone());
            }
        }

        if let Some(q) = qualifier {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            let same_file_qual: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| {
                    c.rel_path == caller_rel
                        && (c.enclosing_class.as_deref() == Some(q)
                            || c.enclosing_class.as_deref() == Some(q_tail)
                            || c.full_name == callee)
                })
                .collect();
            if same_file_qual.len() == 1 {
                return Some(same_file_qual[0].node_id.clone());
            }
        }

        let qual_names_other_scope = qualifier.is_some_and(|q| {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            self.known_scopes.contains(q) || self.known_scopes.contains(q_tail)
        });
        let same_file: Vec<&IndexedSymbol> = pool
            .iter()
            .copied()
            .filter(|c| c.rel_path == caller_rel)
            .collect();
        if same_file.len() == 1
            && (qualifier.is_none()
                || !qual_names_other_scope
                || qualifier == Some(same_file[0].file_stem.as_str()))
        {
            return Some(same_file[0].node_id.clone());
        }

        if caller_lang == "go" && qualifier.is_none() {
            let same_dir: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| c.dir_path == caller_dir)
                .collect();
            if same_dir.len() == 1 {
                return Some(same_dir[0].node_id.clone());
            }
        }

        // Tier 2: Explicit import / module / class qualifier resolution
        if let Some(q) = qualifier {
            let q_tail = q.rsplit('.').next().unwrap_or(q);
            let qual_matches: Vec<&IndexedSymbol> = pool
                .iter()
                .copied()
                .filter(|c| {
                    c.file_stem == q
                        || c.file_stem == q_tail
                        || c.module_name == q
                        || c.module_name.ends_with(&format!(".{}", q))
                        || c.enclosing_class.as_deref() == Some(q)
                        || c.enclosing_class.as_deref() == Some(q_tail)
                        || c.full_name == callee
                })
                .collect();
            if qual_matches.len() == 1 {
                return Some(qual_matches[0].node_id.clone());
            }
            if qual_matches.len() > 1 {
                let imp_filtered: Vec<&IndexedSymbol> = qual_matches
                    .into_iter()
                    .filter(|c| {
                        caller_imports.iter().any(|imp| {
                            import_line_targets_symbol(
                                imp,
                                &c.module_name,
                                &c.rel_path,
                                &c.file_stem,
                                &c.short_name,
                                c.enclosing_class.as_deref(),
                            )
                        })
                    })
                    .collect();
                if imp_filtered.len() == 1 {
                    return Some(imp_filtered[0].node_id.clone());
                }
            }
        }

        let import_matches: Vec<&IndexedSymbol> = pool
            .iter()
            .copied()
            .filter(|c| {
                caller_imports.iter().any(|imp| {
                    import_line_targets_symbol(
                        imp,
                        &c.module_name,
                        &c.rel_path,
                        &c.file_stem,
                        &c.short_name,
                        c.enclosing_class.as_deref(),
                    )
                })
            })
            .collect();
        if import_matches.len() == 1 {
            return Some(import_matches[0].node_id.clone());
        }

        // Tier 3: Unambiguous global fallback (rejects ambiguous unimported short names)
        if pool.len() == 1 {
            let sole = pool[0];
            if let Some(q) = qualifier {
                let q_tail = q.rsplit('.').next().unwrap_or(q);
                let scope_points_elsewhere = (self.known_scopes.contains(q)
                    || self.known_scopes.contains(q_tail))
                    && sole.file_stem != q
                    && sole.file_stem != q_tail
                    && sole.module_name != q
                    && sole.enclosing_class.as_deref() != Some(q)
                    && sole.enclosing_class.as_deref() != Some(q_tail);
                if scope_points_elsewhere {
                    return None;
                }
            }
            return Some(sole.node_id.clone());
        }

        None
    }
}

/// Precomputed incoming and outgoing edge lists for O(V + E) graph traversals.
#[derive(Debug, Default)]
pub struct GraphAdjacency<'a> {
    pub outgoing: HashMap<&'a str, Vec<&'a GraphEdge>>,
    pub incoming: HashMap<&'a str, Vec<&'a GraphEdge>>,
}

impl<'a> GraphAdjacency<'a> {
    pub fn outgoing_edges(&self, node_id: &str) -> &[&'a GraphEdge] {
        self.outgoing
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn incoming_edges(&self, node_id: &str) -> &[&'a GraphEdge] {
        self.incoming
            .get(node_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

impl RepoGraph {
    /// Builds incoming and outgoing adjacency indexes in O(E) time so BFS traversals run in O(V + E).
    pub fn build_adjacency(&self) -> GraphAdjacency<'_> {
        let mut outgoing: HashMap<&str, Vec<&GraphEdge>> = HashMap::with_capacity(self.nodes.len());
        let mut incoming: HashMap<&str, Vec<&GraphEdge>> = HashMap::with_capacity(self.nodes.len());
        for edge in &self.edges {
            outgoing.entry(edge.src.as_str()).or_default().push(edge);
            incoming.entry(edge.dst.as_str()).or_default().push(edge);
        }
        GraphAdjacency { outgoing, incoming }
    }
}

struct FileImportMeta {
    file_id: String,
    rel_path: String,
    module_name: String,
    stem: String,
}

struct ImportCandidateIndex {
    by_rel_no_ext: HashMap<String, Vec<usize>>,
    by_dir: HashMap<String, Vec<usize>>,
    by_dir_tail: HashMap<String, Vec<usize>>,
    by_stem: HashMap<String, Vec<usize>>,
    by_mod_suffix: HashMap<String, Vec<usize>>,
}

fn strip_ext_rel(path: &str) -> String {
    path.rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(path)
        .replace('\\', "/")
}

fn insert_dotted_suffixes(map: &mut HashMap<String, Vec<usize>>, dotted: &str, idx: usize) {
    if dotted.is_empty() {
        return;
    }
    map.entry(dotted.to_string()).or_default().push(idx);
    let mut rest = dotted;
    while let Some((_, tail)) = rest.split_once('.') {
        if tail.is_empty() {
            break;
        }
        map.entry(tail.to_string()).or_default().push(idx);
        rest = tail;
    }
}

impl ImportCandidateIndex {
    fn build(files: &[FileImportMeta]) -> Self {
        let mut by_rel_no_ext: HashMap<String, Vec<usize>> = HashMap::with_capacity(files.len());
        let mut by_dir: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_dir_tail: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_stem: HashMap<String, Vec<usize>> = HashMap::with_capacity(files.len());
        let mut by_mod_suffix: HashMap<String, Vec<usize>> = HashMap::with_capacity(files.len() * 2);

        for (idx, meta) in files.iter().enumerate() {
            let clean_rel_no_ext = strip_ext_rel(&meta.rel_path);
            let full_dotted = clean_rel_no_ext
                .trim_end_matches("/__init__")
                .replace('/', ".");
            let cand_dir = dir_from_rel(&meta.rel_path);
            let cand_dir_tail = cand_dir.rsplit('/').next().unwrap_or("");

            by_rel_no_ext
                .entry(clean_rel_no_ext)
                .or_default()
                .push(idx);
            by_dir.entry(cand_dir.clone()).or_default().push(idx);
            if !cand_dir_tail.is_empty() {
                by_dir_tail
                    .entry(cand_dir_tail.to_string())
                    .or_default()
                    .push(idx);
            }
            if !meta.stem.is_empty() {
                by_stem.entry(meta.stem.clone()).or_default().push(idx);
            }

            if !meta.module_name.is_empty() {
                insert_dotted_suffixes(&mut by_mod_suffix, &meta.module_name, idx);
                by_mod_suffix
                    .entry(format!("src.{}", meta.module_name))
                    .or_default()
                    .push(idx);
                by_mod_suffix
                    .entry(format!("lib.{}", meta.module_name))
                    .or_default()
                    .push(idx);
            }
            if !full_dotted.is_empty() {
                insert_dotted_suffixes(&mut by_mod_suffix, &full_dotted, idx);
            }
        }

        Self {
            by_rel_no_ext,
            by_dir,
            by_dir_tail,
            by_stem,
            by_mod_suffix,
        }
    }

    fn push_bucket(
        bucket: Option<&Vec<usize>>,
        stamps: &mut [u32],
        cur_stamp: u32,
        out: &mut Vec<usize>,
    ) {
        if let Some(indices) = bucket {
            for &idx in indices {
                if stamps[idx] != cur_stamp {
                    stamps[idx] = cur_stamp;
                    out.push(idx);
                }
            }
        }
    }

    fn collect_candidates(
        &self,
        imp: &str,
        src_rel: &str,
        stamps: &mut [u32],
        cur_stamp: u32,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        let norm_imp = imp.trim();
        if norm_imp.is_empty() {
            return;
        }

        if let Some(after_from) = norm_imp.strip_prefix("from ") {
            let mod_raw = after_from.split(" import ").next().unwrap_or("").trim();
            let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
            let leading_dots = mod_raw.chars().take_while(|&c| c == '.').count();
            if leading_dots > 0 {
                let src_dir_owned = dir_from_rel(src_rel);
                let mut base_parts: Vec<&str> = src_dir_owned
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                for _ in 1..leading_dots {
                    base_parts.pop();
                }
                let mod_after_dots = mod_raw.trim_start_matches('.');
                if mod_after_dots.is_empty() {
                    let base_dir = base_parts.join("/");
                    Self::push_bucket(self.by_dir.get(&base_dir), stamps, cur_stamp, out);
                    return;
                }
                let rel_mod_path = mod_after_dots.replace('.', "/");
                if !base_parts.is_empty() {
                    base_parts.push(&rel_mod_path);
                } else {
                    base_parts = rel_mod_path.split('/').collect();
                }
                let target_prefix = base_parts.join("/");
                Self::push_bucket(
                    self.by_rel_no_ext.get(&target_prefix),
                    stamps,
                    cur_stamp,
                    out,
                );
                Self::push_bucket(
                    self.by_rel_no_ext.get(&format!("{}/__init__", target_prefix)),
                    stamps,
                    cur_stamp,
                    out,
                );
                Self::push_bucket(self.by_dir.get(&target_prefix), stamps, cur_stamp, out);
                return;
            }

            if !mod_raw.is_empty() {
                Self::push_bucket(self.by_mod_suffix.get(mod_raw), stamps, cur_stamp, out);
                if !sym_spec.is_empty() {
                    for w in split_ident_words(sym_spec) {
                        Self::push_bucket(self.by_stem.get(w), stamps, cur_stamp, out);
                    }
                }
            }
            return;
        }

        if norm_imp.starts_with("#include") {
            if let Some(q_start) = norm_imp.find('"')
                && let Some(q_end) = norm_imp[q_start + 1..].find('"')
            {
                let inc = norm_imp[q_start + 1..q_start + 1 + q_end].replace('\\', "/");
                let resolved = resolve_relative_module_path(src_rel, &inc);
                let resolved_no_ext = strip_ext_rel(&resolved);
                let inc_no_ext = strip_ext_rel(&inc);
                let inc_stem = stem_from_rel(&inc);
                Self::push_bucket(
                    self.by_rel_no_ext.get(&resolved_no_ext),
                    stamps,
                    cur_stamp,
                    out,
                );
                Self::push_bucket(self.by_rel_no_ext.get(&inc_no_ext), stamps, cur_stamp, out);
                if !inc_stem.is_empty() {
                    Self::push_bucket(self.by_stem.get(&inc_stem), stamps, cur_stamp, out);
                }
                return;
            }
            if let Some(a_start) = norm_imp.find('<')
                && let Some(a_end) = norm_imp[a_start + 1..].find('>')
            {
                let inc = norm_imp[a_start + 1..a_start + 1 + a_end].replace('\\', "/");
                let inc_no_ext = strip_ext_rel(&inc);
                let inc_stem = stem_from_rel(&inc);
                Self::push_bucket(self.by_rel_no_ext.get(&inc_no_ext), stamps, cur_stamp, out);
                if !inc_stem.is_empty() {
                    Self::push_bucket(self.by_stem.get(&inc_stem), stamps, cur_stamp, out);
                }
            }
            for w in split_ident_words(norm_imp) {
                Self::push_bucket(self.by_stem.get(w), stamps, cur_stamp, out);
            }
            return;
        }

        if let Some(after_use) = norm_imp.strip_prefix("use ") {
            let use_clean = after_use.trim_end_matches(';').trim();
            if use_clean.starts_with("std::") || use_clean.starts_with("core::") {
                return;
            }
            let path_part = use_clean.split('{').next().unwrap_or(use_clean);
            for seg in path_part
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Self::push_bucket(self.by_stem.get(seg), stamps, cur_stamp, out);
                Self::push_bucket(self.by_dir_tail.get(seg), stamps, cur_stamp, out);
            }
            if let Some(brace_start) = use_clean.find('{') {
                for w in split_ident_words(&use_clean[brace_start..]) {
                    Self::push_bucket(self.by_stem.get(w), stamps, cur_stamp, out);
                    Self::push_bucket(self.by_dir_tail.get(w), stamps, cur_stamp, out);
                }
            }
            return;
        }

        if let Some(after_import) = norm_imp.strip_prefix("import ") {
            let imp_body = after_import.trim_end_matches(';').trim();
            if let Some((_, from_part)) = imp_body.split_once(" from ") {
                let from_clean = from_part
                    .trim()
                    .trim_matches(|c| matches!(c, '\'' | '"'));
                if from_clean.starts_with('.') {
                    let resolved = resolve_relative_module_path(src_rel, from_clean);
                    Self::push_bucket(self.by_rel_no_ext.get(&resolved), stamps, cur_stamp, out);
                    Self::push_bucket(
                        self.by_rel_no_ext.get(&format!("{}/index", resolved)),
                        stamps,
                        cur_stamp,
                        out,
                    );
                    return;
                }
                let from_norm = from_clean.trim_start_matches('/');
                if !from_norm.is_empty() {
                    Self::push_bucket(self.by_rel_no_ext.get(from_norm), stamps, cur_stamp, out);
                    Self::push_bucket(
                        self.by_rel_no_ext.get(&format!("{}/index", from_norm)),
                        stamps,
                        cur_stamp,
                        out,
                    );
                    if let Some((_, tail)) = from_norm.rsplit_once('/') {
                        Self::push_bucket(self.by_stem.get(tail), stamps, cur_stamp, out);
                    }
                }
                return;
            }
            if imp_body.starts_with('"') || imp_body.starts_with('`') {
                let q = imp_body.trim_matches(|c| matches!(c, '"' | '`')).trim();
                if !q.is_empty() {
                    Self::push_bucket(self.by_dir.get(q), stamps, cur_stamp, out);
                    let tail = q.rsplit('/').next().unwrap_or(q);
                    Self::push_bucket(self.by_dir_tail.get(tail), stamps, cur_stamp, out);
                }
                return;
            }
            if norm_imp.ends_with(';') {
                let java_body = imp_body.strip_prefix("static ").unwrap_or(imp_body).trim();
                let mut prefix = String::new();
                for (i, seg) in java_body.split('.').enumerate() {
                    if i > 0 {
                        prefix.push('.');
                    }
                    prefix.push_str(seg);
                    Self::push_bucket(self.by_mod_suffix.get(&prefix), stamps, cur_stamp, out);
                }
                if let Some(tail) = java_body.rsplit('.').next() {
                    Self::push_bucket(self.by_stem.get(tail), stamps, cur_stamp, out);
                }
                return;
            }
            for part in imp_body.split(',') {
                let mod_tok = part
                    .split(" as ")
                    .next()
                    .unwrap_or(part)
                    .trim();
                if !mod_tok.is_empty() {
                    Self::push_bucket(self.by_mod_suffix.get(mod_tok), stamps, cur_stamp, out);
                }
            }
        }
    }
}

/// Computes `(src_file_id, dst_file_id)` import edges in O(N) using the 5-key candidate index
/// verified by [`import_line_targets_file`].
pub fn match_import_edges_indexed(summaries: &[CachedFileSummary]) -> Vec<(String, String)> {
    let file_meta_list: Vec<FileImportMeta> = summaries
        .iter()
        .map(|s| FileImportMeta {
            file_id: format!("FILE:{}", s.rel_path),
            rel_path: s.rel_path.clone(),
            module_name: module_path_from_rel(&s.rel_path),
            stem: stem_from_rel(&s.rel_path),
        })
        .collect();

    let index = ImportCandidateIndex::build(&file_meta_list);
    let mut stamps: Vec<u32> = vec![0; file_meta_list.len()];
    let mut cur_stamp: u32 = 0;
    let mut candidates: Vec<usize> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut edges: Vec<(String, String)> = Vec::new();

    for summary in summaries {
        let src_file_id = format!("FILE:{}", summary.rel_path);
        for imp in &summary.imports {
            cur_stamp = cur_stamp.wrapping_add(1);
            if cur_stamp == 0 {
                stamps.fill(0);
                cur_stamp = 1;
            }
            index.collect_candidates(imp, &summary.rel_path, &mut stamps, cur_stamp, &mut candidates);
            for &cand_idx in &candidates {
                let meta = &file_meta_list[cand_idx];
                if meta.rel_path != summary.rel_path
                    && import_line_targets_file(
                        imp,
                        &summary.rel_path,
                        &meta.rel_path,
                        &meta.module_name,
                        &meta.stem,
                    )
                    && seen.insert((src_file_id.clone(), meta.file_id.clone()))
                {
                    edges.push((src_file_id.clone(), meta.file_id.clone()));
                }
            }
        }
    }
    edges
}

pub fn build_repo_graph_parallel(repo_path: &Path) -> RepoGraph {
    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();

    let walker = WalkDir::new(repo_path)
        .max_depth(16)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        });

    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && let Some(lang) = detect_language_for_ext(ext) {
                    let rel = entry
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(entry.path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !is_declaration_file(&rel) {
                        source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                    }
                }
    }

    source_files.sort_by(|a, b| a.1.cmp(&b.1));

    let loaded = load_or_update_graph_inputs(repo_path, &source_files);
    build_repo_graph_from_cached(&loaded.summaries, &loaded.git_commits)
}

/// Strictly read-only in-memory repository graph builder for `rebut verify` 2-hop impact analysis.
///
/// Guarantees ZERO disk writes (never creates `.rebut/graph_cache.json`), ZERO `git log` spawns,
/// and returns `None` immediately when the repository exceeds `max_files`.
pub(crate) fn build_repo_graph_read_only(repo_path: &Path, max_files: usize) -> Option<RepoGraph> {
    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(16)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        });

    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
            && let Some(lang) = detect_language_for_ext(ext)
        {
            let rel = entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if !is_declaration_file(&rel) {
                source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                if source_files.len() > max_files {
                    return None;
                }
            }
        }
    }

    source_files.sort_by(|a, b| a.1.cmp(&b.1));
    let summaries: Vec<CachedFileSummary> = source_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let content = read_bounded_source_file(abs_p)?;
            let parsed = parse_source_content(&content, rel_p, lang);
            Some(CachedFileSummary::from_parsed(&parsed))
        })
        .collect();

    Some(build_repo_graph_from_cached(&summaries, &[]))
}

pub fn build_repo_graph_from_cached(
    summaries: &[CachedFileSummary],
    git_commits: &[CachedGitCommit],
) -> RepoGraph {
    let mut graph = RepoGraph::default();
    let mut symbol_index = ScopedSymbolIndex::new();
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();

    let mut fn_name_counts: HashMap<String, usize> = HashMap::new();
    let mut cls_name_counts: HashMap<String, usize> = HashMap::new();
    for summary in summaries {
        for cls in &summary.classes {
            *cls_name_counts.entry(cls.clone()).or_insert(0) += 1;
        }
        for fn_span in &summary.functions {
            *fn_name_counts.entry(fn_span.name.clone()).or_insert(0) += 1;
        }
    }

    for summary in summaries {
        let file_id = format!("FILE:{}", summary.rel_path);
        let mod_name = module_path_from_rel(&summary.rel_path);
        let dir_path = dir_from_rel(&summary.rel_path);
        let file_stem = stem_from_rel(&summary.rel_path);

        graph.nodes.insert(
            file_id.clone(),
            GraphNode {
                id: file_id.clone(),
                node_type: "File".to_string(),
                name: summary.rel_path.clone(),
                kind: "project".to_string(),
                is_project_defined: true,
                defined_in: Some(summary.rel_path.clone()),
                module: Some(mod_name.clone()),
                start_line: Some(1),
                end_line: None,
                signature: None,
            },
        );

        for cls in &summary.classes {
            let cls_count = cls_name_counts.get(cls).copied().unwrap_or(1);
            let cls_id = if cls_count > 1 {
                format!("CLASS:{}::{}", summary.rel_path, cls)
            } else {
                format!("CLASS:{}", cls)
            };
            symbol_index.insert(IndexedSymbol {
                node_id: cls_id.clone(),
                rel_path: summary.rel_path.clone(),
                dir_path: dir_path.clone(),
                module_name: mod_name.clone(),
                file_stem: file_stem.clone(),
                full_name: cls.clone(),
                short_name: cls.clone(),
                enclosing_class: Some(cls.clone()),
            });
            graph.nodes.insert(
                cls_id.clone(),
                GraphNode {
                    id: cls_id.clone(),
                    node_type: "Class".to_string(),
                    name: cls.clone(),
                    kind: "project".to_string(),
                    is_project_defined: true,
                    defined_in: Some(summary.rel_path.clone()),
                    module: Some(mod_name.clone()),
                    start_line: None,
                    end_line: None,
                    signature: summary.class_signatures.get(cls).cloned(),
                },
            );
            if seen_edges.insert((file_id.clone(), cls_id.clone(), "defines".to_string())) {
                graph.edges.push(GraphEdge {
                    src: file_id.clone(),
                    dst: cls_id,
                    relation: "defines".to_string(),
                });
            }
        }

        for fn_span in &summary.functions {
            let fn_count = fn_name_counts.get(&fn_span.name).copied().unwrap_or(1);
            let fn_id = if fn_count > 1 {
                format!("FUNC:{}::{}", summary.rel_path, fn_span.name)
            } else {
                fn_span.function_id.clone()
            };
            let short_name = fn_span
                .name
                .split('.')
                .next_back()
                .unwrap_or(&fn_span.name)
                .to_string();
            let enclosing_class = fn_span
                .name
                .rsplit_once('.')
                .map(|(cls, _)| cls.to_string());

            symbol_index.insert(IndexedSymbol {
                node_id: fn_id.clone(),
                rel_path: summary.rel_path.clone(),
                dir_path: dir_path.clone(),
                module_name: mod_name.clone(),
                file_stem: file_stem.clone(),
                full_name: fn_span.name.clone(),
                short_name,
                enclosing_class,
            });

            graph.nodes.insert(
                fn_id.clone(),
                GraphNode {
                    id: fn_id.clone(),
                    node_type: "Function".to_string(),
                    name: fn_span.name.clone(),
                    kind: "project".to_string(),
                    is_project_defined: true,
                    defined_in: Some(summary.rel_path.clone()),
                    module: Some(mod_name.clone()),
                    start_line: Some(fn_span.start),
                    end_line: Some(fn_span.end),
                    signature: Some(fn_span.signature.clone()),
                },
            );
            if seen_edges.insert((file_id.clone(), fn_id.clone(), "defines".to_string())) {
                graph.edges.push(GraphEdge {
                    src: file_id.clone(),
                    dst: fn_id,
                    relation: "defines".to_string(),
                });
            }
        }
    }

    for (src_file_id, dst_file_id) in match_import_edges_indexed(summaries) {
        if seen_edges.insert((
            src_file_id.clone(),
            dst_file_id.clone(),
            "imports".to_string(),
        )) {
            graph.edges.push(GraphEdge {
                src: src_file_id,
                dst: dst_file_id,
                relation: "imports".to_string(),
            });
        }
    }

    for summary in summaries {
        let caller_dir = dir_from_rel(&summary.rel_path);
        for cls in &summary.classes {
            if let Some(cls_uses) = summary.class_uses.get(cls) {
                let cls_count = cls_name_counts.get(cls).copied().unwrap_or(1);
                let src_cls_id = if cls_count > 1 {
                    format!("CLASS:{}::{}", summary.rel_path, cls)
                } else {
                    format!("CLASS:{}", cls)
                };
                for used in cls_uses {
                    if let Some(dst_id) = symbol_index.resolve(
                        used,
                        &summary.rel_path,
                        &caller_dir,
                        &summary.language,
                        Some(cls.as_str()),
                        &summary.imports,
                    ) && dst_id != src_cls_id
                        && seen_edges.insert((
                            src_cls_id.clone(),
                            dst_id.clone(),
                            "uses".to_string(),
                        ))
                    {
                        graph.edges.push(GraphEdge {
                            src: src_cls_id.clone(),
                            dst: dst_id,
                            relation: "uses".to_string(),
                        });
                    }
                }
            }
        }

        for fn_span in &summary.functions {
            let fn_count = fn_name_counts.get(&fn_span.name).copied().unwrap_or(1);
            let src_id = if fn_count > 1 {
                format!("FUNC:{}::{}", summary.rel_path, fn_span.name)
            } else {
                fn_span.function_id.clone()
            };
            let caller_class = fn_span.name.rsplit_once('.').map(|(c, _)| c);

            for callee in &fn_span.calls {
                if let Some(dst_id) = symbol_index.resolve(
                    callee,
                    &summary.rel_path,
                    &caller_dir,
                    &summary.language,
                    caller_class,
                    &summary.imports,
                ) && dst_id != src_id
                {
                    let rel = if dst_id.starts_with("CLASS:") {
                        "instantiates"
                    } else {
                        "calls"
                    };
                    if seen_edges.insert((src_id.clone(), dst_id.clone(), rel.to_string())) {
                        graph.edges.push(GraphEdge {
                            src: src_id.clone(),
                            dst: dst_id.clone(),
                            relation: rel.to_string(),
                        });
                    }
                }
            }
            for used in &fn_span.uses {
                if let Some(dst_id) = symbol_index.resolve(
                    used,
                    &summary.rel_path,
                    &caller_dir,
                    &summary.language,
                    caller_class,
                    &summary.imports,
                ) && dst_id != src_id
                    && !seen_edges.contains(&(
                        src_id.clone(),
                        dst_id.clone(),
                        "instantiates".to_string(),
                    ))
                    && seen_edges.insert((src_id.clone(), dst_id.clone(), "uses".to_string()))
                {
                    graph.edges.push(GraphEdge {
                        src: src_id.clone(),
                        dst: dst_id.clone(),
                        relation: "uses".to_string(),
                    });
                }
            }
        }
    }

    enrich_graph_with_cached_git_commits(git_commits, &mut graph, &mut seen_edges);
    graph
}

fn enrich_graph_with_cached_git_commits(
    commits: &[CachedGitCommit],
    graph: &mut RepoGraph,
    seen_edges: &mut HashSet<(String, String, String)>,
) {
    for commit in commits {
        let commit_id = format!("COMMIT:{}", commit.hash);
        let dev_id = format!("DEV:{}", commit.author);

        graph.nodes.entry(dev_id.clone()).or_insert(GraphNode {
            id: dev_id.clone(),
            node_type: "Developer".to_string(),
            name: commit.author.clone(),
            kind: "git".to_string(),
            is_project_defined: true,
            defined_in: None,
            module: None,
            start_line: None,
            end_line: None,
            signature: None,
        });
        graph.nodes.insert(
            commit_id.clone(),
            GraphNode {
                id: commit_id.clone(),
                node_type: "Commit".to_string(),
                name: commit.hash.clone(),
                kind: "git".to_string(),
                is_project_defined: true,
                defined_in: None,
                module: None,
                start_line: None,
                end_line: None,
                signature: None,
            },
        );
        if seen_edges.insert((dev_id.clone(), commit_id.clone(), "authored_by".to_string())) {
            graph.edges.push(GraphEdge {
                src: dev_id,
                dst: commit_id.clone(),
                relation: "authored_by".to_string(),
            });
        }
        for norm_file in &commit.files {
            let file_id = format!("FILE:{}", norm_file);
            if graph.nodes.contains_key(&file_id)
                && seen_edges.insert((commit_id.clone(), file_id.clone(), "modifies".to_string()))
            {
                graph.edges.push(GraphEdge {
                    src: commit_id.clone(),
                    dst: file_id,
                    relation: "modifies".to_string(),
                });
            }
        }
    }
}

pub fn module_path_from_rel(rel_path: &str) -> String {
    let mut s = rel_path.replace('\\', "/");
    for prefix in ["src/", "lib/"] {
        if let Some(stripped) = s.strip_prefix(prefix) {
            s = stripped.to_string();
        }
    }
    for suffix in [
        "/__init__.py",
        ".py",
        ".rs",
        ".tsx",
        ".mts",
        ".cts",
        ".ts",
        ".jsx",
        ".mjs",
        ".cjs",
        ".js",
        ".go",
        ".java",
        ".cs",
        ".cpp",
        ".cxx",
        ".cc",
        ".c",
        ".hpp",
        ".h",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.to_string();
            break;
        }
    }
    s.replace('/', ".")
}

pub fn suggest_test_file(source_file: &str) -> String {
    let norm = source_file.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let Some(&filename) = parts.last() else {
        return "tests/test_generated.py".to_string();
    };
    let parent_dir = if parts.len() > 1 {
        parts[..parts.len() - 1].join("/")
    } else {
        String::new()
    };
    let (stem, raw_ext) = filename.rsplit_once('.').unwrap_or((filename, "py"));
    let ext = raw_ext.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => {
            if stem.ends_with("_test") {
                format!("tests/{}.rs", stem)
            } else {
                format!("tests/{}_test.rs", stem)
            }
        }
        "ts" | "tsx" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.ts", stem)
            } else {
                format!("tests/{}.test.ts", stem)
            }
        }
        "mts" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.mts", stem)
            } else {
                format!("tests/{}.test.mts", stem)
            }
        }
        "cts" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.cts", stem)
            } else {
                format!("tests/{}.test.cts", stem)
            }
        }
        "js" | "jsx" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.js", stem)
            } else {
                format!("tests/{}.test.js", stem)
            }
        }
        "mjs" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.mjs", stem)
            } else {
                format!("tests/{}.test.mjs", stem)
            }
        }
        "cjs" => {
            if stem.ends_with(".test") || stem.ends_with(".spec") {
                format!("tests/{}.cjs", stem)
            } else {
                format!("tests/{}.test.cjs", stem)
            }
        }
        "go" => {
            let test_name = if stem.ends_with("_test") {
                format!("{}.go", stem)
            } else {
                format!("{}_test.go", stem)
            };
            if parent_dir.is_empty() {
                test_name
            } else {
                format!("{}/{}", parent_dir, test_name)
            }
        }
        "java" => {
            let test_name = if stem.ends_with("Test") || stem.ends_with("Tests") {
                format!("{}.java", stem)
            } else {
                format!("{}Test.java", stem)
            };
            if let Some(rest) = parent_dir.strip_prefix("src/main/java") {
                let sub = rest.trim_start_matches('/');
                if sub.is_empty() {
                    format!("src/test/java/{}", test_name)
                } else {
                    format!("src/test/java/{}/{}", sub, test_name)
                }
            } else {
                format!("tests/{}", test_name)
            }
        }
        "cs" => {
            let test_name = if stem.ends_with("Tests") || stem.ends_with("Test") {
                format!("{}.cs", stem)
            } else {
                format!("{}Tests.cs", stem)
            };
            format!("tests/{}", test_name)
        }
        "c" => {
            if stem.ends_with("_test") {
                format!("tests/{}.c", stem)
            } else {
                format!("tests/{}_test.c", stem)
            }
        }
        "cpp" | "h" | "hpp" => {
            if stem.ends_with("_test") {
                format!("tests/{}.cpp", stem)
            } else {
                format!("tests/{}_test.cpp", stem)
            }
        }
        "cc" => {
            if stem.ends_with("_test") {
                format!("tests/{}.cc", stem)
            } else {
                format!("tests/{}_test.cc", stem)
            }
        }
        "cxx" => {
            if stem.ends_with("_test") {
                format!("tests/{}.cxx", stem)
            } else {
                format!("tests/{}_test.cxx", stem)
            }
        }
        _ => {
            let test_name = if stem.starts_with("test_") {
                format!("{}.py", stem)
            } else {
                format!("test_{}.py", stem)
            };
            if parts.len() > 1 && matches!(parts[0], "src" | "rebut" | "lib" | "app") {
                let sub = parts[1..parts.len() - 1].join("/");
                if !sub.is_empty() {
                    return format!("tests/{}/{}", sub, test_name);
                }
            }
            format!("tests/{}", test_name)
        }
    }
}

pub fn resolve_source_file(repo_path: &Path, target_id: &str, explicit_file: Option<&str>) -> Option<String> {
    if let Some(f) = explicit_file
        && !f.trim().is_empty() {
            return sanitize_repo_relative_path(repo_path, f);
        }
    let clean = target_id
        .trim()
        .strip_prefix("FILE:")
        .unwrap_or(target_id.trim())
        .replace('\\', "/");
    if clean.is_empty() {
        return None;
    }
    let candidate = clean.split("::").next().unwrap_or(&clean);
    let has_source_ext = Path::new(candidate)
        .extension()
        .and_then(|s| s.to_str())
        .and_then(detect_language_for_ext)
        .is_some();
    if clean.contains('/') || has_source_ext {
        if let Some(safe_rel) = sanitize_repo_relative_path(repo_path, candidate)
            && repo_path.join(&safe_rel).exists() {
                return Some(safe_rel);
            }
        return None;
    }

    let sym = target_id
        .trim()
        .strip_prefix("FUNC:")
        .or_else(|| target_id.trim().strip_prefix("CLASS:"))
        .unwrap_or(target_id.trim())
        .trim();
    let short_sym = sym.split('.').next_back().unwrap_or(sym).trim();
    if sym.is_empty() || short_sym.is_empty() {
        return None;
    }

    let index_path = crate::config::rebut_dot_dir(repo_path).join("ast_index.json");
    if let Ok(raw_idx) = fs::read_to_string(&index_path)
        && let Ok(idx_json) = serde_json::from_str::<Value>(&raw_idx)
        && let Some(files_map) = idx_json.get("files").and_then(|v| v.as_object())
        && let Some(map) = idx_json.get("symbol_to_file").and_then(|v| v.as_object())
    {
        for key in [target_id.trim(), sym, short_sym] {
            if let Some(rel) = map.get(key).and_then(|v| v.as_str())
                && let Some(safe_rel) = sanitize_repo_relative_path(repo_path, rel)
            {
                let abs_p = repo_path.join(&safe_rel);
                let Some(cached_meta) = files_map.get(&safe_rel).and_then(|v| v.as_object()) else {
                    continue;
                };
                let cached_mtime = cached_meta
                    .get("mtime_ns")
                    .and_then(|v| v.as_u64().map(u128::from).or_else(|| {
                        serde_json::from_value::<u128>(v.clone()).ok()
                    }));
                let cached_len = cached_meta.get("len").and_then(|v| v.as_u64());
                let disk_meta = fs::metadata(&abs_p).ok().filter(|m| m.is_file());
                let (Some(cm), Some(cl), Some(meta)) = (cached_mtime, cached_len, disk_meta) else {
                    continue;
                };
                let disk_mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                if disk_mtime != cm || meta.len() != cl {
                    continue;
                }
                if let Some(ext) = abs_p.extension().and_then(|s| s.to_str())
                    && let Some(lang) = detect_language_for_ext(ext)
                    && let Some(content) = read_bounded_source_file(&abs_p)
                {
                    let parsed = parse_source_content(&content, &safe_rel, lang);
                    if find_matching_function(&parsed.functions, target_id).is_some()
                        || parsed.classes.iter().any(|c| c == sym || c == short_sym)
                    {
                        return Some(safe_rel);
                    }
                }
            }
        }
    }

    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(16)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        });

    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && let Some(lang) = detect_language_for_ext(ext) {
                    let rel = entry
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(entry.path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !is_declaration_file(&rel) {
                        source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                    }
                }
    }

    source_files.sort_by(|a, b| a.1.cmp(&b.1));

    let summaries: Vec<ParsedFileSummary> = source_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let content = read_bounded_source_file(abs_p)?;
            Some(parse_source_content(&content, rel_p, lang))
        })
        .collect();

    let mut symbol_to_file: HashMap<String, String> = HashMap::new();
    let mut files_meta: HashMap<String, Value> = HashMap::new();
    let mut symbol_priority: HashMap<String, (bool, usize)> = HashMap::new();
    let mut functions_indexed: usize = 0;
    let mut classes_indexed: usize = 0;
    let mut edges_indexed: usize = 0;

    let mut best_match: Option<(String, (bool, bool, usize))> = None;

    for summary in &summaries {
        let abs_p = repo_path.join(&summary.rel_path);
        if let Ok(meta) = fs::metadata(&abs_p)
            && meta.is_file()
        {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            files_meta.insert(
                summary.rel_path.clone(),
                json!({
                    "mtime_ns": mtime_ns,
                    "len": meta.len(),
                }),
            );
        }
        let is_non_test = !is_test_file_path(&summary.rel_path);
        classes_indexed += summary.classes.len();
        functions_indexed += summary.functions.len();
        edges_indexed += summary.classes.len() + summary.functions.len();

        for cls in &summary.classes {
            for key in [format!("CLASS:{}", cls), cls.clone()] {
                let prio = (is_non_test, 1usize);
                let should_update = symbol_priority
                    .get(&key)
                    .map(|&old| prio > old)
                    .unwrap_or(true);
                if should_update {
                    symbol_priority.insert(key.clone(), prio);
                    symbol_to_file.insert(key, summary.rel_path.clone());
                }
            }
        }

        for fn_span in &summary.functions {
            edges_indexed += fn_span.calls.len() + fn_span.uses.len();
            let span_len = fn_span.end.saturating_sub(fn_span.start) + 1;
            let short_name = fn_span
                .name
                .split('.')
                .next_back()
                .unwrap_or(&fn_span.name)
                .to_string();
            for key in [
                fn_span.function_id.clone(),
                fn_span.name.clone(),
                format!("FUNC:{}", short_name),
                short_name,
            ] {
                let prio = (is_non_test, span_len);
                let should_update = symbol_priority
                    .get(&key)
                    .map(|&old| prio > old)
                    .unwrap_or(true);
                if should_update {
                    symbol_priority.insert(key.clone(), prio);
                    symbol_to_file.insert(key, summary.rel_path.clone());
                }
            }
        }

        if let Some(matched_fn) = find_matching_function(&summary.functions, target_id) {
            let is_exact = matched_fn.name == sym || matched_fn.function_id == target_id.trim();
            let span_len = matched_fn.end.saturating_sub(matched_fn.start) + 1;
            let rank = (is_non_test, is_exact, span_len);
            if best_match.as_ref().map(|(_, r)| rank > *r).unwrap_or(true) {
                best_match = Some((summary.rel_path.clone(), rank));
            }
        } else if summary.classes.iter().any(|c| c == sym || c == short_sym) {
            let is_exact = summary.classes.iter().any(|c| c == sym);
            let rank = (is_non_test, is_exact, 1usize);
            if best_match.as_ref().map(|(_, r)| rank > *r).unwrap_or(true) {
                best_match = Some((summary.rel_path.clone(), rank));
            }
        }
    }

    let ast_nodes = summaries.len() + classes_indexed + functions_indexed;
    let index_payload = json!({
        "schema_version": "1.1",
        "files_indexed": summaries.len(),
        "functions_indexed": functions_indexed,
        "classes_indexed": classes_indexed,
        "ast_nodes": ast_nodes,
        "edges_indexed": edges_indexed,
        "files": files_meta,
        "symbol_to_file": symbol_to_file,
    });
    crate::config::ensure_rebut_gitignore(repo_path);
    if let Ok(serialized) = serde_json::to_string(&index_payload) {
        let _ = crate::config::atomic_write_locked(
            repo_path,
            ".ast_index.lock",
            &index_path,
            &serialized,
        );
    }

    best_match.map(|(rel, _)| rel)
}

fn error_target_context(
    effective_tid: String,
    language: &str,
    resolved_rel: String,
    blind: bool,
) -> TargetContext {
    TargetContext {
        status: "error".to_string(),
        track: "rust_native".to_string(),
        target_id: effective_tid,
        language: language.to_string(),
        source_file: resolved_rel,
        module_path: String::new(),
        signature: String::new(),
        docstring: String::new(),
        source_code: String::new(),
        imports: Vec::new(),
        functions: Vec::new(),
        function_names: Vec::new(),
        callers: Vec::new(),
        callees: Vec::new(),
        suggested_test_file: String::new(),
        existing_test_file_exists: false,
        existing_test_preview: None,
        repo_memory: None,
        graph_rag_prompt: None,
        pinned_lessons: Vec::new(),
        blind_mode: blind,
        spec_source: None,
        discovered_specs: Vec::new(),
        inferred_invariants: Vec::new(),
        missing_sibling_guards: Vec::new(),
        unverified_literals: Vec::new(),
        integration_slice: None,
        concurrency_risk: None,
        config_audit: None,
        structured_spec: None,
        relevant_skills: Vec::new(),
        registered_test_files: Vec::new(),
    }
}

fn contains_ident_at(haystack: &str, ident: &str) -> Option<usize> {
    if ident.is_empty() {
        return None;
    }
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(ident) {
        let start = offset + rel;
        let end = start + ident.len();
        let prev_ok = start == 0
            || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        let next_ok =
            end >= bytes.len() || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_';
        if prev_ok && next_ok {
            return Some(start);
        }
        offset = start + 1;
    }
    None
}

fn find_call_excerpt_in_fn(fn_span: &FunctionSpan, short_sym: &str) -> String {
    if short_sym.is_empty() {
        return fn_span.signature.clone();
    }
    let raw_lines: Vec<&str> = fn_span.source.lines().collect();
    if raw_lines.is_empty() {
        return fn_span.signature.clone();
    }
    let is_brace = fn_span.language != "python" && is_brace_language_source(&fn_span.source);
    let mut masked_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut in_triple: Option<&str> = None;
    let mut in_bc = false;

    for &line in &raw_lines {
        if !is_brace {
            let was_triple = in_triple.is_some();
            in_triple = update_triple_quote_state(line, in_triple);
            if was_triple || in_triple.is_some() {
                masked_lines.push(String::new());
            } else {
                masked_lines.push(mask_python_line(line));
            }
        } else {
            masked_lines.push(mask_brace_line(line, &mut in_bc));
        }
    }

    let start_idx = if raw_lines.len() > 1 { 1 } else { 0 };
    for idx in start_idx..raw_lines.len() {
        let Some(sym_pos) = contains_ident_at(&masked_lines[idx], short_sym) else {
            continue;
        };
        let mut paren_depth = 0i32;
        let mut seen_open = false;
        let mut parts = Vec::new();
        let max_end = (idx + 12).min(raw_lines.len());

        for (cur_idx, &cur_raw) in raw_lines
            .iter()
            .enumerate()
            .take(max_end)
            .skip(idx)
        {
            let scan_slice = if cur_idx == idx {
                &masked_lines[cur_idx][sym_pos..]
            } else {
                masked_lines[cur_idx].as_str()
            };
            for ch in scan_slice.chars() {
                if ch == '(' {
                    paren_depth += 1;
                    seen_open = true;
                } else if ch == ')' && seen_open {
                    paren_depth -= 1;
                }
            }
            let cleaned = if !is_brace {
                strip_python_inline_comment(cur_raw).trim()
            } else {
                cur_raw.split("//").next().unwrap_or(cur_raw).trim()
            };
            if !cleaned.is_empty() {
                parts.push(cleaned);
            }
            if !seen_open || paren_depth <= 0 {
                break;
            }
        }

        if !parts.is_empty() {
            return parts.join(" ");
        }
    }

    fn_span.signature.clone()
}

struct ScopedCallerLookup {
    callers: Vec<String>,
    caller_snippets: Vec<(String, String, String)>,
    project_symbols: HashMap<String, String>,
}

fn collect_callers_and_project_symbols(
    repo_path: &Path,
    resolved_rel: &str,
    effective_tid: &str,
    clean_sym: &str,
    short_sym: &str,
    matched_fn: Option<&FunctionSpan>,
    parsed: &ParsedFileSummary,
) -> ScopedCallerLookup {
    let mut callers = Vec::new();
    let mut caller_snippets = Vec::new();
    let mut project_symbols: HashMap<String, String> = HashMap::new();
    let dot_suffix = format!(".{}", short_sym);
    let matched_fn_id = matched_fn.map(|f| f.function_id.as_str());
    let raw_callees: &[String] = matched_fn.map_or(&[], |f| f.calls.as_slice());

    for cls in &parsed.classes {
        project_symbols.insert(cls.clone(), format!("CLASS:{}", cls));
    }
    for f in &parsed.functions {
        let f_short = f.name.split('.').next_back().unwrap_or(&f.name);
        project_symbols.insert(f.name.clone(), f.function_id.clone());
        project_symbols.insert(f_short.to_string(), f.function_id.clone());

        let is_self = f.function_id == effective_tid
            || matched_fn_id == Some(f.function_id.as_str())
            || f.name == clean_sym;
        if !is_self
            && !short_sym.is_empty()
            && f.calls
                .iter()
                .any(|c| c == clean_sym || c == short_sym || c.ends_with(&dot_suffix))
        {
            callers.push(f.function_id.clone());
            caller_snippets.push((
                f.function_id.clone(),
                resolved_rel.to_string(),
                find_call_excerpt_in_fn(f, short_sym),
            ));
        }
    }

    let callee_shorts: Vec<String> = raw_callees
        .iter()
        .map(|c| c.split('.').next_back().unwrap_or(c).to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if short_sym.is_empty() && callee_shorts.is_empty() {
        return ScopedCallerLookup {
            callers,
            caller_snippets,
            project_symbols,
        };
    }

    let mut other_files: Vec<(PathBuf, String, String)> = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(12)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        });

    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
            && let Some(lang) = detect_language_for_ext(ext)
        {
            let rel = entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if rel != resolved_rel && !is_declaration_file(&rel) && !is_test_file_path(&rel) {
                other_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                if other_files.len() >= 400 {
                    break;
                }
            }
        }
    }
    other_files.sort_by(|a, b| a.1.cmp(&b.1));

    let matched_summaries: Vec<ParsedFileSummary> = other_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let txt = read_bounded_source_file(abs_p)?;
            let mentions_target = !short_sym.is_empty() && txt.contains(short_sym);
            let mentions_callee = callee_shorts.iter().any(|cs| txt.contains(cs.as_str()));
            if !mentions_target && !mentions_callee {
                return None;
            }
            Some(parse_source_content(&txt, rel_p, lang))
        })
        .collect();

    let target_mod = module_path_from_rel(resolved_rel);
    let target_stem = stem_from_rel(resolved_rel);
    let target_dir = dir_from_rel(resolved_rel);
    let target_cls = clean_sym.rsplit_once('.').map(|(c, _)| c);
    let total_short_defs = parsed
        .functions
        .iter()
        .filter(|f| f.name.split('.').next_back() == Some(short_sym))
        .count()
        + matched_summaries
            .iter()
            .flat_map(|s| s.functions.iter())
            .filter(|f| f.name.split('.').next_back() == Some(short_sym))
            .count();

    for summary in &matched_summaries {
        for cls in &summary.classes {
            project_symbols
                .entry(cls.clone())
                .or_insert_with(|| format!("CLASS:{}", cls));
        }
        let summary_has_own_short = !short_sym.is_empty()
            && summary
                .functions
                .iter()
                .any(|f| f.name.split('.').next_back() == Some(short_sym));
        let imports_target = summary.imports.iter().any(|imp| {
            import_line_targets_symbol(
                imp,
                &target_mod,
                resolved_rel,
                &target_stem,
                short_sym,
                target_cls,
            )
        });
        let same_go_pkg =
            summary.language == "go" && dir_from_rel(&summary.rel_path) == target_dir;
        let stem_prefix = format!("{}.", target_stem);

        for f in &summary.functions {
            let f_short = f.name.split('.').next_back().unwrap_or(&f.name);
            project_symbols
                .entry(f.name.clone())
                .or_insert_with(|| f.function_id.clone());
            project_symbols
                .entry(f_short.to_string())
                .or_insert_with(|| f.function_id.clone());

            let has_stem_qualified_call =
                !target_stem.is_empty() && f.calls.iter().any(|c| c.starts_with(&stem_prefix));
            let scope_allows_cross_file = if summary_has_own_short || total_short_defs > 1 {
                imports_target || same_go_pkg || has_stem_qualified_call
            } else {
                true
            };

            if scope_allows_cross_file
                && !short_sym.is_empty()
                && f.calls
                    .iter()
                    .any(|c| c == clean_sym || c == short_sym || c.ends_with(&dot_suffix))
                && !callers.contains(&f.function_id)
            {
                callers.push(f.function_id.clone());
                caller_snippets.push((
                    f.function_id.clone(),
                    summary.rel_path.clone(),
                    find_call_excerpt_in_fn(f, short_sym),
                ));
            }
        }
    }

    ScopedCallerLookup {
        callers,
        caller_snippets,
        project_symbols,
    }
}

pub fn extract_scoped_context(
    repo_path: &Path,
    target_id: Option<&str>,
    source_file: Option<&str>,
    include_graph_rag: bool,
) -> TargetContext {
    extract_scoped_context_with_options(
        repo_path,
        target_id,
        source_file,
        include_graph_rag,
        false,
        None,
    )
}

/// Strips inline `//`, `#`, `/* ... */` comments and default parameter values (`= <expr>`)
/// inside the top-level parameter list `(...)` of a function signature so `context --blind`
/// never leaks coder-authored comments or magic default constants (e.g. `rate = 0.15`).
fn sanitize_blind_signature(raw_sig: &str) -> String {
    let mut no_comments = String::with_capacity(raw_sig.len());
    let chars: Vec<char> = raw_sig.chars().collect();
    let mut i = 0usize;
    let mut in_str: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = in_str {
            no_comments.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                no_comments.push(chars[i]);
            } else if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            in_str = Some(ch);
            no_comments.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        no_comments.push(ch);
        i += 1;
    }

    // Now strip `= <default_expr>` inside top-level parameter list `(...)`
    let mut out = String::with_capacity(no_comments.len());
    let c2: Vec<char> = no_comments.chars().collect();
    let mut idx = 0usize;
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut angle_depth = 0i32;
    let mut skipping_default = false;
    let mut str_q: Option<char> = None;
    let mut saw_param_list = false;

    while idx < c2.len() {
        let ch = c2[idx];
        if let Some(q) = str_q {
            if !skipping_default {
                out.push(ch);
            }
            if ch == '\\' && idx + 1 < c2.len() {
                idx += 1;
                if !skipping_default {
                    out.push(c2[idx]);
                }
            } else if ch == q {
                str_q = None;
            }
            idx += 1;
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            str_q = Some(ch);
            if !skipping_default {
                out.push(ch);
            }
            idx += 1;
            continue;
        }

        if skipping_default {
            if paren_depth == 1 && bracket_depth == 0 && brace_depth == 0 && angle_depth == 0 {
                if ch == ',' {
                    skipping_default = false;
                    let trimmed_len = out.trim_end().len();
                    out.truncate(trimmed_len);
                    out.push(',');
                    idx += 1;
                    continue;
                }
                if ch == ')' {
                    skipping_default = false;
                    paren_depth -= 1;
                    let trimmed_len = out.trim_end().len();
                    out.truncate(trimmed_len);
                    out.push(')');
                    idx += 1;
                    continue;
                }
            }
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth -= 1,
                '[' => bracket_depth += 1,
                ']' => bracket_depth -= 1,
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                '<' => angle_depth += 1,
                '>' => angle_depth = (angle_depth - 1).max(0),
                _ => {}
            }
            idx += 1;
            continue;
        }

        if ch == '(' {
            paren_depth += 1;
            if paren_depth == 1 && !saw_param_list {
                saw_param_list = true;
            }
            out.push(ch);
            idx += 1;
            continue;
        }
        if ch == ')' {
            paren_depth = (paren_depth - 1).max(0);
            out.push(ch);
            idx += 1;
            continue;
        }
        if paren_depth == 1 && saw_param_list {
            match ch {
                '[' => bracket_depth += 1,
                ']' => bracket_depth = (bracket_depth - 1).max(0),
                '{' => brace_depth += 1,
                '}' => brace_depth = (brace_depth - 1).max(0),
                '<' => angle_depth += 1,
                '>' => angle_depth = (angle_depth - 1).max(0),
                '=' if bracket_depth == 0 && brace_depth == 0 && angle_depth == 0 => {
                    let prev = idx.checked_sub(1).map(|p| c2[p]);
                    let next = c2.get(idx + 1).copied();
                    let is_op = matches!(prev, Some('!' | '=' | '<' | '>'))
                        || matches!(next, Some('=' | '>'));
                    if !is_op {
                        let trimmed_len = out.trim_end().len();
                        out.truncate(trimmed_len);
                        skipping_default = true;
                        idx += 1;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(ch);
        idx += 1;
    }

    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_public_blind_symbol(fn_span: &FunctionSpan, all_fns: &[FunctionSpan], lang: &str) -> bool {
    // Exclude nested inner functions (strictly enclosed by another function's span in the same file)
    let is_nested = all_fns.iter().any(|other| {
        other.name != fn_span.name && other.start < fn_span.start && fn_span.end <= other.end
    });
    if is_nested {
        return false;
    }
    let short = fn_span
        .name
        .split('.')
        .next_back()
        .unwrap_or(&fn_span.name)
        .trim();
    let sig_t = fn_span.signature.trim();
    match lang {
        "python" => !short.starts_with('_') || (short.starts_with("__") && short.ends_with("__")),
        "rust" => {
            sig_t.starts_with("pub ")
                || sig_t.starts_with("pub(")
                || sig_t.starts_with("pub async ")
                || sig_t.starts_with("pub unsafe ")
                || sig_t.starts_with("pub const ")
        }
        "go" => short.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
        "typescript" | "javascript" | "tsx" => {
            !short.starts_with('_')
                && !short.starts_with('#')
                && !sig_t.starts_with("private ")
                && !sig_t.starts_with("protected ")
        }
        "java" | "csharp" => !sig_t.starts_with("private ") && !sig_t.starts_with("protected "),
        _ => !short.starts_with('_'),
    }
}

pub fn extract_scoped_context_with_options(
    repo_path: &Path,
    target_id: Option<&str>,
    source_file: Option<&str>,
    include_graph_rag: bool,
    blind: bool,
    explicit_spec: Option<&str>,
) -> TargetContext {
    let tid = target_id.unwrap_or("").trim();
    let is_empty_prefixed_target = matches!(tid, "FUNC:" | "CLASS:" | "FILE:");
    let resolved_rel = if is_empty_prefixed_target {
        String::new()
    } else {
        resolve_source_file(repo_path, tid, source_file).unwrap_or_default()
    };
    let effective_tid = if tid.is_empty() {
        format!("FILE:{}", resolved_rel)
    } else {
        tid.to_string()
    };

    let abs_source = repo_path.join(&resolved_rel);
    let Some(content) = (if resolved_rel.is_empty() {
        None
    } else {
        read_bounded_source_file(&abs_source)
    }) else {
        return error_target_context(effective_tid, "unknown", resolved_rel, blind);
    };

    let ext = abs_source
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let parsed = parse_source_content(&content, &resolved_rel, lang);

    let after_colons = effective_tid.rsplit("::").next().unwrap_or(&effective_tid);
    let clean_sym = after_colons
        .strip_prefix("FUNC:")
        .or_else(|| after_colons.strip_prefix("CLASS:"))
        .unwrap_or(after_colons);
    let short_sym = clean_sym.split('.').next_back().unwrap_or(clean_sym);

    let matched_fn = find_matching_function(&parsed.functions, &effective_tid);
    let has_class = parsed
        .classes
        .iter()
        .any(|c| c == clean_sym || c == short_sym);
    if (effective_tid.starts_with("FUNC:") && matched_fn.is_none())
        || (effective_tid.starts_with("CLASS:") && matched_fn.is_none() && !has_class)
    {
        return error_target_context(effective_tid, lang, resolved_rel, blind);
    }

    let (signature, docstring, raw_source_code, raw_callees, fn_sigs, fn_names, fn_start_line) =
        if let Some(fn_span) = matched_fn {
            let eff_sig = if blind {
                sanitize_blind_signature(&fn_span.signature)
            } else {
                fn_span.signature.clone()
            };
            let eff_doc = if blind {
                String::new()
            } else {
                fn_span.docstring.clone()
            };
            (
                eff_sig.clone(),
                eff_doc,
                fn_span.source.clone(),
                fn_span.calls.clone(),
                vec![eff_sig],
                vec![fn_span.name.clone()],
                fn_span.start,
            )
        } else {
            let visible_fns: Vec<&FunctionSpan> = if blind {
                parsed
                    .functions
                    .iter()
                    .filter(|f| is_public_blind_symbol(f, &parsed.functions, lang))
                    .collect()
            } else {
                parsed.functions.iter().collect()
            };
            let sigs: Vec<String> = visible_fns
                .iter()
                .map(|f| {
                    if blind {
                        sanitize_blind_signature(&f.signature)
                    } else {
                        f.signature.clone()
                    }
                })
                .collect();
            let names: Vec<String> = visible_fns.iter().map(|f| f.name.clone()).collect();
            (
                format!("File: {} ({} functions/methods)", resolved_rel, sigs.len()),
                String::new(),
                content.clone(),
                Vec::new(),
                sigs,
                names,
                1usize,
            )
        };

    let ScopedCallerLookup {
        callers,
        caller_snippets,
        project_symbols,
    } = collect_callers_and_project_symbols(
        repo_path,
        &resolved_rel,
        &effective_tid,
        clean_sym,
        short_sym,
        matched_fn,
        &parsed,
    );

    let discovered_specs = if blind {
        // Channel 1 leak protection: NEVER pass coder-authored docstrings or src caller snippets!
        discover_target_specs(repo_path, &resolved_rel, short_sym, "", explicit_spec, &[])
    } else {
        discover_target_specs(
            repo_path,
            &resolved_rel,
            short_sym,
            &docstring,
            explicit_spec,
            &caller_snippets,
        )
    };
    let inferred_invariants = if matched_fn.is_some() {
        infer_signature_invariants(&signature, lang)
    } else {
        Vec::new()
    };
    let missing_sibling_guards = if blind {
        Vec::new()
    } else if let Some(fn_span) = matched_fn {
        detect_missing_sibling_guards_in_file(fn_span, &parsed.functions, lang, Some(&content))
    } else {
        Vec::new()
    };

    let repo_memory = GraphMemoryManager::get_scoped_memory_prompt(repo_path, &effective_tid);
    let pinned_lessons = GraphMemoryManager::get_pinned_lessons(repo_path, Some(&effective_tid));

    let registered_test_files = crate::test_graph::get_registered_test_files(
        repo_path,
        &resolved_rel,
        matched_fn.map(|m| m.name.as_str()),
    );
    let suggested_test = registered_test_files
        .first()
        .cloned()
        .unwrap_or_else(|| suggest_test_file(&resolved_rel));
    let abs_test = repo_path.join(&suggested_test);
    let existing_test = read_bounded_source_file(&abs_test);
    let existing_test_exists = existing_test.is_some();
    // Channel 4 leak protection: when `blind == true` and `suggested_test == source_file`
    // (Rust inline `#[cfg(test)]`), expose ONLY test function names inside `#[cfg(test)]`,
    // NEVER top-level `src/` production code or imports!
    let existing_test_preview = if blind
        && crate::config::normalize_rel_path(&suggested_test)
            == crate::config::normalize_rel_path(&resolved_rel)
    {
        let inline_cases = crate::test_integrity::extract_rust_inline_test_cases(&content, &resolved_rel);
        if inline_cases.is_empty() {
            None
        } else {
            let names: Vec<String> = inline_cases.into_iter().map(|c| c.name).collect();
            Some(format!("// #[cfg(test)] existing test cases: {}", names.join(", ")))
        }
    } else {
        existing_test.map(|s| s.chars().take(2000).collect())
    };

    let (
        source_code,
        callees,
        graph_rag_prompt,
        unverified_literals,
        integration_slice,
        concurrency_risk,
        config_audit,
    ) = if blind {
        (String::new(), Vec::new(), None, Vec::new(), None, None, None)
    } else {
        let rag_opt = if include_graph_rag {
            let rag = CodeGraphRAG::build_prompt_with_neighbors(
                repo_path,
                &effective_tid,
                &callers,
                &raw_callees,
                120,
            );
            if rag.is_empty() { None } else { Some(rag) }
        } else {
            None
        };
        let unverified = collect_unverified_literals(
            &raw_source_code,
            lang,
            &discovered_specs,
            &content,
            fn_start_line,
        );
        let slice_hint = detect_integration_slice(
            &effective_tid,
            &raw_source_code,
            lang,
            &callers,
            &raw_callees,
            &project_symbols,
        );
        let conc_hint = detect_concurrency_risk(&signature, &raw_source_code, lang);
        let cfg_hint = if !resolved_rel.is_empty() {
            let audit =
                audit_changed_files_env_keys(repo_path, std::slice::from_ref(&resolved_rel));
            if audit.referenced_env_keys.is_empty() {
                None
            } else {
                Some(audit)
            }
        } else {
            None
        };
        (
            raw_source_code,
            raw_callees,
            rag_opt,
            unverified,
            slice_hint,
            conc_hint,
            cfg_hint,
        )
    };

    let structured_spec = if !resolved_rel.is_empty() && !short_sym.is_empty() {
        crate::spec_manager::find_function_spec(repo_path, &resolved_rel, short_sym)
            .map(|(_, c)| c)
            .filter(|c| !c.is_legacy_unverified)
    } else {
        None
    };
    let relevant_skills = if !resolved_rel.is_empty() {
        let skill_ctx = crate::skill_graph::SkillInspectionContext::new(repo_path);
        let insp = skill_ctx.inspect_target_with_parsed(
            &resolved_rel,
            if matched_fn.is_some() {
                Some(short_sym)
            } else {
                None
            },
            &content,
            &parsed,
        );
        let mut combined = Vec::new();
        let mut seen_sk = HashSet::new();
        for fb in &insp.file_bound_skills {
            if seen_sk.insert(fb.skill_id.clone()) {
                combined.push(fb.clone());
            }
        }
        for f_map in &insp.functions {
            for b in &f_map.bound_skills {
                if seen_sk.insert(b.skill_id.clone()) {
                    combined.push(b.clone());
                }
            }
            for s in &f_map.suggested_skills {
                if seen_sk.insert(s.skill_id.clone()) {
                    combined.push(s.clone());
                }
            }
        }
        for fs in &insp.file_suggested_skills {
            if seen_sk.insert(fs.skill_id.clone()) {
                combined.push(fs.clone());
            }
        }
        combined
    } else {
        Vec::new()
    };

    let has_locked_file_spec = structured_spec.is_some()
        || discovered_specs.iter().any(|s| {
            matches!(s.source.as_str(), "structured_spec" | "repo_doc")
                || (s.source == "explicit_spec" && s.location != "--spec")
        });
    let spec_source = if has_locked_file_spec {
        Some("locked_file".to_string())
    } else if explicit_spec.is_some_and(|s| !s.trim().is_empty()) {
        Some("inline_unlocked".to_string())
    } else {
        None
    };

    TargetContext {
        status: "success".to_string(),
        track: "rust_native".to_string(),
        target_id: effective_tid,
        language: lang.to_string(),
        source_file: resolved_rel.clone(),
        module_path: module_path_from_rel(&resolved_rel),
        signature,
        docstring,
        source_code,
        imports: if blind { Vec::new() } else { parsed.imports },
        functions: fn_sigs,
        function_names: fn_names,
        callers,
        callees,
        suggested_test_file: suggested_test,
        existing_test_file_exists: existing_test_exists,
        existing_test_preview,
        repo_memory,
        graph_rag_prompt,
        pinned_lessons,
        blind_mode: blind,
        spec_source,
        discovered_specs,
        inferred_invariants,
        missing_sibling_guards,
        unverified_literals,
        integration_slice,
        concurrency_risk,
        config_audit,
        structured_spec,
        relevant_skills,
        registered_test_files,
    }
}

pub fn is_test_file_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_lowercase();
    if lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    let raw_file_name = norm.rsplit('/').next().unwrap_or(&norm);
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    if file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.c")
        || file_name.ends_with("_test.cpp")
        || file_name.ends_with("_test.cc")
        || file_name.ends_with("_test.cxx")
        || file_name.ends_with(".test.ts")
        || file_name.ends_with(".test.tsx")
        || file_name.ends_with(".test.mts")
        || file_name.ends_with(".test.cts")
        || file_name.ends_with(".test.js")
        || file_name.ends_with(".test.jsx")
        || file_name.ends_with(".test.mjs")
        || file_name.ends_with(".test.cjs")
        || file_name.ends_with(".spec.ts")
        || file_name.ends_with(".spec.tsx")
        || file_name.ends_with(".spec.mts")
        || file_name.ends_with(".spec.cts")
        || file_name.ends_with(".spec.js")
        || file_name.ends_with(".spec.jsx")
        || file_name.ends_with(".spec.mjs")
        || file_name.ends_with(".spec.cjs")
    {
        return true;
    }
    if let Some((raw_stem, raw_ext)) = raw_file_name.rsplit_once('.') {
        let lower_ext = raw_ext.to_ascii_lowercase();
        let lower_stem = raw_stem.to_ascii_lowercase();
        if lower_ext == "java" {
            return raw_stem.ends_with("Test")
                || raw_stem.ends_with("Tests")
                || lower_stem.ends_with("_test");
        }
        if lower_ext == "cs" {
            return raw_stem.ends_with("Tests")
                || raw_stem.ends_with("Test")
                || lower_stem.ends_with("_test");
        }
    }
    false
}

pub fn scan_repository_changes(repo_path: &Path, base: &str, head: &str) -> Value {
    scan_repository_changes_with_options(repo_path, base, head, false)
}

fn push_valid_changed_source_file(repo_path: &Path, candidate: &str, out: &mut Vec<String>) {
    let f = candidate.trim().replace('\\', "/");
    if let Some(safe_f) = sanitize_repo_relative_path(repo_path, &f)
        && !is_noisy_dir(&safe_f, &safe_f)
        && !is_test_file_path(&safe_f)
        && !is_declaration_file(&safe_f)
    {
        let abs_f = repo_path.join(&safe_f);
        let is_supported_source = abs_f
            .extension()
            .and_then(|s| s.to_str())
            .and_then(detect_language_for_ext)
            .is_some();
        if is_supported_source
            && let Ok(meta) = fs::metadata(&abs_f)
            && meta.is_file()
            && meta.len() <= MAX_SOURCE_FILE_BYTES
        {
            out.push(safe_f);
        }
    }
}

fn git_ref_exists(repo_path: &Path, git_ref: &str) -> bool {
    if !is_safe_git_ref(git_ref) {
        return false;
    }
    Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", git_ref])
        .current_dir(repo_path)
        .output()
        .is_ok_and(|o| o.status.success())
}

struct CertLookup<'a> {
    repo_path: &'a Path,
    rel_file: &'a str,
    risk_tier: &'a str,
    live_file_hash: &'a str,
    live_file_ast_hash: &'a str,
    test_graph_store: &'a crate::test_graph::TestGraphStore,
    snapshots: &'a [crate::models::SpecSnapshot],
    session_state: &'a crate::config::SessionState,
}

fn is_function_already_certified(
    fn_span: &FunctionSpan,
    live_ast_hash: &str,
    cert: &CertLookup<'_>,
) -> bool {
    let norm_rel = crate::config::normalize_rel_path(cert.rel_file);
    let short_fn = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
    let file_target_id = format!("FILE:{}", norm_rel);

    let matching_bindings: Vec<&crate::models::TestProofBinding> = cert
        .test_graph_store
        .bindings
        .iter()
        .filter(|b| {
            if crate::config::normalize_rel_path(&b.source_file) != norm_rel {
                return false;
            }
            if b.symbol_id == file_target_id {
                b.ast_sha256 == cert.live_file_hash || b.ast_sha256 == cert.live_file_ast_hash
            } else {
                crate::skill_graph::symbols_match(&b.symbol_id, &fn_span.name)
                    && b.ast_sha256 == live_ast_hash
            }
        })
        .collect();

    let certified_in_test_graph = matching_bindings.iter().any(|b| {
        let has_real_assertions = if !b.verified_test_functions.is_empty() {
            b.verified_test_functions.iter().any(|f| f.has_assertions)
        } else {
            let tf = crate::config::normalize_rel_path(&b.test_file);
            !tf.is_empty()
                && read_bounded_source_file(&cert.repo_path.join(&tf))
                    .is_some_and(|tc| crate::mutation_gate::test_content_has_assertions(&tc, &tf))
        };
        let entry_trap_passed =
            b.mutation_gate_status.as_deref() == Some("verified_no_mutants");
        crate::models::is_proof_qualifying(
            &b.proof_grade,
            b.mutation_score,
            cert.risk_tier,
            has_real_assertions,
            entry_trap_passed,
        )
    });
    if certified_in_test_graph {
        return true;
    }

    let has_non_qualifying_current_binding = !matching_bindings.is_empty();

    let latest_snap = cert
        .snapshots
        .iter()
        .rev()
        .find(|s| crate::skill_graph::symbols_match(&s.symbol_id, &fn_span.name));
    if let Some(snap) = latest_snap
        && snap.ast_sha256.as_deref() == Some(live_ast_hash)
    {
        let snap_qualifies = match snap.verification_state.as_str() {
            "TITANIUM_VERIFIED" => true,
            "SILVER_VERIFIED" => !has_non_qualifying_current_binding,
            "NO_MUTANTS_VERIFIED" => {
                !has_non_qualifying_current_binding
                    && crate::models::is_proof_qualifying(
                        "NO_MUTANTS",
                        None,
                        cert.risk_tier,
                        true,
                        true,
                    )
            }
            _ => false,
        };
        if snap_qualifies {
            return true;
        }
    }

    let session_grade_qualifies = |grade: &str| -> bool {
        match grade {
            "TITANIUM" => true,
            "SILVER" => !has_non_qualifying_current_binding,
            "NO_MUTANTS" => {
                !has_non_qualifying_current_binding
                    && crate::models::is_proof_qualifying(
                        "NO_MUTANTS",
                        None,
                        cert.risk_tier,
                        true,
                        true,
                    )
            }
            _ => false,
        }
    };

    for key in [
        format!("{}::{}", norm_rel, short_fn),
        format!("{}::{}", norm_rel, fn_span.name),
        format!("{}::{}", norm_rel, fn_span.function_id),
        format!("{}::FUNC:{}", norm_rel, short_fn),
        fn_span.function_id.clone(),
        format!("FUNC:{}", short_fn),
    ] {
        if let Some(val) = cert.session_state.verified_targets.get(&key)
            && let Some((grade, hash)) = val.split_once(':')
            && session_grade_qualifies(grade)
            && hash == live_ast_hash
        {
            return true;
        }
    }

    for file_key in [norm_rel.as_str(), file_target_id.as_str()] {
        if let Some(val) = cert.session_state.verified_targets.get(file_key)
            && let Some((grade, hash)) = val.split_once(':')
            && session_grade_qualifies(grade)
            && (hash == cert.live_file_hash || hash == cert.live_file_ast_hash)
        {
            return true;
        }
    }

    false
}

pub fn scan_repository_changes_with_options(
    repo_path: &Path,
    base: &str,
    head: &str,
    fan_out: bool,
) -> Value {
    let mut changed_files: Vec<String> = Vec::new();
    let has_git = repo_path.join(".git").exists()
        || Command::new("git")
            .args(["rev-parse", "--is-inside-work-tree"])
            .current_dir(repo_path)
            .output()
            .is_ok_and(|o| o.status.success());

    if has_git && is_safe_git_ref(base) && is_safe_git_ref(head) {
        let mut base_candidates: Vec<&str> = vec![base];
        if base == "main" {
            base_candidates.extend(["master", "HEAD~1"]);
        } else if base == "master" {
            base_candidates.push("HEAD~1");
        }
        let head_exists = git_ref_exists(repo_path, head);
        let eff_base = if head_exists {
            base_candidates
                .into_iter()
                .find(|cand| git_ref_exists(repo_path, cand))
        } else {
            None
        };

        if let Some(resolved_base) = eff_base {
            let diff_out = Command::new("git")
                .args([
                    "diff",
                    "--name-only",
                    &format!("{}...{}", resolved_base, head),
                    "--",
                ])
                .current_dir(repo_path)
                .output();

            if let Ok(out) = diff_out
                && out.status.success()
            {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    push_valid_changed_source_file(repo_path, line, &mut changed_files);
                }
            }
        }

        if changed_files.is_empty() {
            if git_ref_exists(repo_path, "HEAD") {
                let wt_out = Command::new("git")
                    .args(["diff", "--name-only", "HEAD", "--"])
                    .current_dir(repo_path)
                    .output();
                if let Ok(out) = wt_out
                    && out.status.success()
                {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        push_valid_changed_source_file(repo_path, line, &mut changed_files);
                    }
                }
            }
            let untracked_out = Command::new("git")
                .args(["ls-files", "--others", "--exclude-standard"])
                .current_dir(repo_path)
                .output();
            if let Ok(out) = untracked_out
                && out.status.success()
            {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    push_valid_changed_source_file(repo_path, line, &mut changed_files);
                }
            }
        }
    }

    if changed_files.is_empty() {
        let walker = WalkDir::new(repo_path)
            .max_depth(16)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    if e.depth() == 0 {
                        return true;
                    }
                    let name = e.file_name().to_string_lossy();
                    let rel = e
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(e.path())
                        .to_string_lossy();
                    return !is_noisy_dir(&name, &rel);
                }
                true
            });
        for entry in walker.flatten() {
            if entry.file_type().is_file()
                && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && detect_language_for_ext(ext).is_some()
            {
                let rel = entry
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if !is_test_file_path(&rel)
                    && !is_declaration_file(&rel)
                    && let Ok(meta) = entry.metadata()
                    && meta.len() <= MAX_SOURCE_FILE_BYTES
                {
                    changed_files.push(rel);
                }
            }
        }
    }

    changed_files.sort();
    changed_files.dedup();

    let (_cfg, toml_warn) = crate::config::RebutConfig::load_with_warning(repo_path);
    let config_audit = audit_changed_files_env_keys(repo_path, &changed_files);
    let mut warnings: Vec<String> = Vec::new();
    if let Some(w) = toml_warn {
        warnings.push(format!("INVALID_REBUT_TOML: {}", w));
    }
    if !config_audit.missing_env_example_keys.is_empty() {
        warnings.push(format!(
            "Config audit: environment variable key(s) [{}] referenced in source files are missing from .env.example / .env.sample / .env.template.",
            config_audit.missing_env_example_keys.join(", ")
        ));
    }

    let test_graph_store = crate::test_graph::load_test_graph_store(repo_path);
    let session_state = crate::config::SessionState::load(repo_path);

    let mut changed_nodes = Vec::new();
    let mut missing_coverage = Vec::new();
    let mut fan_out_tasks = Vec::new();
    let mut seen_targets = HashSet::new();

    for rel_file in &changed_files {
        let abs_p = repo_path.join(rel_file);
        let Some(content) = read_bounded_source_file(&abs_p) else {
            continue;
        };
        let ext = abs_p.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let live_file_hash =
            crate::config::sha256_hex(crate::config::normalize_line_endings(&content).as_bytes());
        let live_file_ast_hash = crate::config::normalized_ast_sha256(&content, lang);
        let risk_tier =
            crate::blueprint::assess_file_risk_tier(repo_path, rel_file, Some(&content), 0);
        let snapshots = crate::spec_manager::load_snapshots_for_source(repo_path, rel_file);
        let summary = parse_source_content(&content, rel_file, lang);
        for fn_span in summary.functions {
            let short_fn = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short_fn.starts_with("test_") {
                continue;
            }
            let dedup_key = format!("{}::{}", rel_file, fn_span.function_id);
            if seen_targets.insert(dedup_key) {
                changed_nodes.push(json!({
                    "id": fn_span.function_id,
                    "label": fn_span.name,
                    "type": "Function",
                    "file": rel_file,
                }));
                let live_ast_hash = crate::config::normalized_ast_sha256(&fn_span.source, lang);
                let cert_ctx = CertLookup {
                    repo_path,
                    rel_file,
                    risk_tier: &risk_tier,
                    live_file_hash: &live_file_hash,
                    live_file_ast_hash: &live_file_ast_hash,
                    test_graph_store: &test_graph_store,
                    snapshots: &snapshots,
                    session_state: &session_state,
                };
                if is_function_already_certified(&fn_span, &live_ast_hash, &cert_ctx) {
                    continue;
                }
                let reg_tests = crate::test_graph::get_registered_test_files(
                    repo_path,
                    rel_file,
                    Some(short_fn),
                );
                let suggested = reg_tests
                    .first()
                    .cloned()
                    .unwrap_or_else(|| suggest_test_file(rel_file));
                missing_coverage.push(json!({
                    "target_id": fn_span.function_id,
                    "file": rel_file,
                    "reason": "Requires runtime execution and AST mutation proof",
                    "suggested_action": format!("Write tests in {} and run rebut verify-proof --mutation-check", suggested),
                    "suggested_test_file": suggested,
                }));
                if fan_out {
                    fan_out_tasks.push(json!({
                        "task_id": format!("TASK:{}", fn_span.function_id),
                        "target_id": fn_span.function_id,
                        "source_file": rel_file,
                        "suggested_test_file": suggested,
                        "blind_context_cmd": format!("rebut context --target \"{}\" --file \"{}\" --blind --json", fn_span.function_id, rel_file),
                        "context_cmd": format!("rebut context --target \"{}\" --file \"{}\" --json", fn_span.function_id, rel_file),
                        "verify_cmd": format!("rebut verify-proof --target \"{}\" --test \"{}\" --file \"{}\" --mutation-check --json", fn_span.function_id, suggested, rel_file),
                    }));
                }
            }
        }
    }

    let mut out = json!({
        "status": "success",
        "track": "rust_native",
        "language": detect_repo_language(repo_path),
        "changed_count": changed_nodes.len(),
        "missing_count": missing_coverage.len(),
        "changed_files": changed_files,
        "changed_nodes": changed_nodes,
        "missing_coverage": missing_coverage,
        "config_audit": config_audit,
        "warnings": warnings,
    });
    if fan_out {
        out["fan_out_tasks"] = json!(fan_out_tasks);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_sanitize_abs_nonexistent_and_noisy_dirs_and_pass2_match() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");

        let abs_new = repo.join("src").join("nested").join("new_mod.py");
        let rel = sanitize_repo_relative_path(repo, &abs_new.to_string_lossy())
            .expect("abs non-existent inside repo must normalize");
        assert_eq!(rel, "src/nested/new_mod.py");

        let outside = repo.parent().expect("parent").join("outside.py");
        assert!(sanitize_repo_relative_path(repo, &outside.to_string_lossy()).is_none());

        assert!(is_noisy_dir("env", "env"));
        assert!(is_noisy_dir("build", "build"));
        assert!(is_noisy_dir("node_modules", "src/node_modules"));
        assert!(is_noisy_dir("target", "rust/target"));
        assert!(!is_noisy_dir("env", "src/env"));
        assert!(!is_noisy_dir("build", "internal/build"));
        assert!(!is_noisy_dir("src/env/loader.py", "src/env/loader.py"));

        let fns = vec![FunctionSpan {
            function_id: "FUNC:ClassB.process".to_string(),
            name: "ClassB.process".to_string(),
            start: 1,
            end: 3,
            signature: "def process(self)".to_string(),
            docstring: String::new(),
            source: "def process(self):\n    return 1".to_string(),
            language: "python".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        }];
        assert!(find_matching_function(&fns, "FUNC:ClassB.process").is_some());
        assert!(
            find_matching_function(&fns, "FUNC:ClassA.process").is_none(),
            "ClassA.process must never match ClassB.process in Pass 2"
        );
        assert!(find_matching_function(&fns, "FUNC:process").is_some());
    }

    #[test]
    fn test_file_imports_ast_index_invalidation_and_scan_filtering() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/helper.py"),
            "def calc(x: int) -> int:\n    return x + 1\n",
        )
        .expect("write helper");
        fs::write(
            repo.join("src/app.py"),
            "from src.helper import calc\n\ndef run(x: int) -> int:\n    return calc(x)\n",
        )
        .expect("write app");

        let graph = build_repo_graph_parallel(repo);
        assert!(
            graph.edges.iter().any(|e| {
                e.src == "FILE:src/app.py"
                    && e.dst == "FILE:src/helper.py"
                    && e.relation == "imports"
            }),
            "File->File imports edge missing: {:?}",
            graph.edges
        );

        let resolved1 = resolve_source_file(repo, "FUNC:calc", None).expect("resolve 1");
        assert_eq!(resolved1, "src/helper.py");
        let idx_raw = fs::read_to_string(repo.join(".rebut/ast_index.json")).expect("read idx");
        let idx_val: Value = serde_json::from_str(&idx_raw).expect("parse idx");
        assert_eq!(idx_val["schema_version"], "1.1");
        assert!(idx_val["files"]["src/helper.py"]["len"].as_u64().is_some());

        // Move calc to a different file and verify stale ast_index entry is invalidated
        fs::write(
            repo.join("src/helper.py"),
            "def other(x: int) -> int:\n    return x\n",
        )
        .expect("rewrite helper");
        fs::write(
            repo.join("src/helper2.py"),
            "def calc(x: int) -> int:\n    return x + 2\n",
        )
        .expect("write helper2");
        let resolved2 = resolve_source_file(repo, "FUNC:calc", None).expect("resolve 2");
        assert_eq!(resolved2, "src/helper2.py");

        // Verify scan with invalid rebut.toml and without main branch
        fs::write(repo.join("rebut.toml"), "[gate\nbroken = ").expect("bad toml");
        let mut st = crate::config::SessionState::default();
        let calc_hash = crate::config::normalized_ast_sha256(
            "def calc(x: int) -> int:\n    return x + 2",
            "python",
        );
        st.verified_targets.insert(
            "src/helper2.py::calc".to_string(),
            format!("TITANIUM:{}", calc_hash),
        );
        st.save(repo).expect("save state");

        let scan = scan_repository_changes_with_options(repo, "main", "HEAD", true);
        assert_eq!(scan["status"], "success");
        assert!(
            scan["warnings"]
                .as_array()
                .expect("warnings")
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("INVALID_REBUT_TOML"))
        );
        let missing_ids: Vec<&str> = scan["missing_coverage"]
            .as_array()
            .expect("missing")
            .iter()
            .filter_map(|m| m["target_id"].as_str())
            .collect();
        assert!(!missing_ids.contains(&"FUNC:calc"), "certified fn must be excluded: {:?}", missing_ids);
        assert!(missing_ids.contains(&"FUNC:run"), "{:?}", missing_ids);
    }

    #[test]
    fn test_nine_language_extensions_test_paths_and_unknown_lang_parse() {
        assert_eq!(detect_language_for_ext("mts"), Some("typescript"));
        assert_eq!(detect_language_for_ext("cts"), Some("typescript"));
        assert_eq!(detect_language_for_ext("cjs"), Some("javascript"));
        assert_eq!(detect_language_for_ext("cxx"), Some("cpp"));
        assert_eq!(detect_language_for_ext("cs"), Some("csharp"));

        assert_eq!(module_path_from_rel("src/app/util.mts"), "app.util");
        assert_eq!(module_path_from_rel("src/app/util.cts"), "app.util");
        assert_eq!(module_path_from_rel("lib/app/util.cjs"), "app.util");
        assert_eq!(module_path_from_rel("src/native/math.cxx"), "native.math");
        assert_eq!(module_path_from_rel("src/Services/Order.cs"), "Services.Order");

        // suggest_test_file across all 9 languages
        assert_eq!(suggest_test_file("src/pkg/calc.py"), "tests/pkg/test_calc.py");
        assert_eq!(suggest_test_file("src/engine.rs"), "tests/engine_test.rs");
        assert_eq!(suggest_test_file("src/app.ts"), "tests/app.test.ts");
        assert_eq!(suggest_test_file("src/app.mts"), "tests/app.test.mts");
        assert_eq!(suggest_test_file("src/app.cts"), "tests/app.test.cts");
        assert_eq!(suggest_test_file("src/app.js"), "tests/app.test.js");
        assert_eq!(suggest_test_file("src/app.mjs"), "tests/app.test.mjs");
        assert_eq!(suggest_test_file("src/app.cjs"), "tests/app.test.cjs");
        assert_eq!(suggest_test_file("pkg/billing/foo.go"), "pkg/billing/foo_test.go");
        assert_eq!(suggest_test_file("foo.go"), "foo_test.go");
        assert_eq!(
            suggest_test_file("src/main/java/com/acme/Foo.java"),
            "src/test/java/com/acme/FooTest.java"
        );
        assert_eq!(suggest_test_file("src/Foo.java"), "tests/FooTest.java");
        assert_eq!(suggest_test_file("src/Order.cs"), "tests/OrderTests.cs");
        assert_eq!(suggest_test_file("src/hash.c"), "tests/hash_test.c");
        assert_eq!(suggest_test_file("src/hash.cpp"), "tests/hash_test.cpp");
        assert_eq!(suggest_test_file("src/hash.cc"), "tests/hash_test.cc");
        assert_eq!(suggest_test_file("src/hash.cxx"), "tests/hash_test.cxx");

        for non_py in [
            "src/engine.rs",
            "src/app.ts",
            "src/app.js",
            "pkg/foo.go",
            "src/Foo.java",
            "src/Order.cs",
            "src/hash.c",
            "src/hash.cpp",
            "src/hash.cxx",
        ] {
            let suggested = suggest_test_file(non_py);
            assert!(
                !suggested.ends_with(".py"),
                "non-Python file {non_py} must never suggest .py: {suggested}"
            );
            assert!(
                is_test_file_path(&suggested),
                "suggested test file {suggested} for {non_py} must be recognized as test path"
            );
        }

        // Expanded is_test_file_path patterns
        for test_path in [
            "__tests__/app.ts",
            "src/__tests__/app.tsx",
            "src/app.test.mts",
            "src/app.test.cts",
            "src/app.test.mjs",
            "src/app.test.cjs",
            "src/app.spec.tsx",
            "src/app.spec.jsx",
            "src/app.spec.ts",
            "src/app.spec.js",
            "src/app.spec.mts",
            "src/app.spec.cts",
            "src/app.spec.mjs",
            "src/app.spec.cjs",
            "src/UserServiceTest.java",
            "src/OrderTests.cs",
            "src/math_test.c",
            "src/math_test.cpp",
            "src/math_test.cc",
            "src/math_test.cxx",
        ] {
            assert!(
                is_test_file_path(test_path),
                "expected {test_path} to be detected as a test file"
            );
        }
        for non_test in [
            "src/Contest.java",
            "src/Latest.java",
            "src/Contests.cs",
            "src/math.cpp",
            "pkg/foo.go",
        ] {
            assert!(
                !is_test_file_path(non_test),
                "expected {non_test} NOT to be detected as a test file"
            );
        }

        // Unknown language returns empty ParsedFileSummary without regex fallback
        let unknown = parse_source_content("def foo\n  1\nend\n", "script.rb", "ruby");
        assert_eq!(unknown.rel_path, "script.rb");
        assert_eq!(unknown.language, "ruby");
        assert!(unknown.functions.is_empty());
        assert!(unknown.classes.is_empty());
        assert!(unknown.imports.is_empty());
    }
}
