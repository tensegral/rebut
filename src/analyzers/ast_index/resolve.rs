use crate::analyzers::ts_parser::parse_file_with_treesitter;
use crate::foundation::config::ensure_rebut_gitignore;
use crate::foundation::fs_util::{
    atomic_write_locked, read_bounded_source_file, rebut_dot_dir, sanitize_repo_relative_path,
    walk_repo_files,
};
use crate::foundation::text::{is_declaration_file, is_test_file_path};
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{FunctionSpan, ParsedFileSummary};
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn parse_source_content(content: &str, rel_path: &str, lang: &str) -> ParsedFileSummary {
    parse_file_with_treesitter(content, rel_path, lang).unwrap_or_else(|| ParsedFileSummary {
        rel_path: rel_path.to_string(),
        language: lang.to_string(),
        imports: Vec::new(),
        classes: Vec::new(),
        class_signatures: HashMap::new(),
        class_uses: HashMap::new(),
        functions: Vec::new(),
    })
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

    let full_id = format!("FUNC:{}", clean_sym);
    if let Some(exact) = functions
        .iter()
        .filter(|f| f.function_id == raw_trim || f.function_id == full_id || f.name == clean_sym)
        .max_by(prefer_impl)
    {
        return Some(exact);
    }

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

/// Suggests the idiomatic Core-4 test file path for a production source file.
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

fn try_resolve_from_cached_index(
    repo_path: &Path,
    index_path: &Path,
    target_id: &str,
    sym: &str,
    short_sym: &str,
) -> Option<String> {
    let raw_idx = fs::read_to_string(index_path).ok()?;
    let idx_json = serde_json::from_str::<Value>(&raw_idx).ok()?;
    let files_map = idx_json.get("files")?.as_object()?;
    let map = idx_json.get("symbol_to_file")?.as_object()?;

    for key in [target_id.trim(), sym, short_sym] {
        let Some(rel) = map.get(key).and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(safe_rel) = sanitize_repo_relative_path(repo_path, rel) else {
            continue;
        };
        let abs_p = repo_path.join(&safe_rel);
        let Some(cached_meta) = files_map.get(&safe_rel).and_then(|v| v.as_object()) else {
            continue;
        };
        let cached_mtime = cached_meta.get("mtime_ns").and_then(|v| {
            v.as_u64()
                .map(u128::from)
                .or_else(|| serde_json::from_value::<u128>(v.clone()).ok())
        });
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
    None
}

pub fn resolve_source_file(
    repo_path: &Path,
    target_id: &str,
    explicit_file: Option<&str>,
) -> Option<String> {
    if let Some(f) = explicit_file
        && !f.trim().is_empty()
    {
        return sanitize_repo_relative_path(repo_path, f);
    }
    let is_explicit_file_prefix = target_id.trim().starts_with("FILE:");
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
    if is_explicit_file_prefix || clean.contains('/') || has_source_ext {
        if let Some(safe_rel) = sanitize_repo_relative_path(repo_path, candidate)
            && repo_path.join(&safe_rel).is_file()
        {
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

    let index_path = rebut_dot_dir(repo_path).join("ast_index.json");
    if let Some(hit) =
        try_resolve_from_cached_index(repo_path, &index_path, target_id, sym, short_sym)
    {
        return Some(hit);
    }

    let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
    for entry in walk_repo_files(repo_path, Some(16), false) {
        if let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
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
                json!({ "mtime_ns": mtime_ns, "len": meta.len() }),
            );
        }
        let is_non_test = !is_test_file_path(&summary.rel_path);
        classes_indexed += summary.classes.len();
        functions_indexed += summary.functions.len();
        edges_indexed += summary.classes.len() + summary.functions.len();

        for cls in &summary.classes {
            for key in [format!("CLASS:{}", cls), cls.clone()] {
                let prio = (is_non_test, 1usize);
                if symbol_priority
                    .get(&key)
                    .map(|&old| prio > old)
                    .unwrap_or(true)
                {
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
                if symbol_priority
                    .get(&key)
                    .map(|&old| prio > old)
                    .unwrap_or(true)
                {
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
    ensure_rebut_gitignore(repo_path);
    if let Ok(serialized) = serde_json::to_string(&index_payload) {
        let _ = atomic_write_locked(repo_path, ".ast_index.lock", &index_path, &serialized);
    }

    best_match.map(|(rel, _)| rel)
}
