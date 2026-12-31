//! Auto-discovery of matching test files for changed production targets (`<= 6/6` fan-out).

use crate::analyzers::git_diff::{PrDiffSummary, is_discoverable_test_file};
use crate::analyzers::test_integrity::extract_rust_inline_test_cases;
use crate::foundation::fs_util::{read_bounded_source_file, walk_repo_files};
use crate::foundation::text::{contains_word_ci, normalize_rel_path};
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{FunctionSpan, TestProofBinding};
use std::fs;
use std::path::Path;

fn file_mentions_symbol_or_stem(content: &str, short_sym: &str, src_stem: &str) -> bool {
    let has_sym = !short_sym.is_empty() && contains_word_ci(content, short_sym);
    let has_stem = !src_stem.is_empty() && contains_word_ci(content, src_stem);
    has_sym || has_stem
}

fn discover_from_test_graph(
    repo_path: &Path,
    norm_src: &str,
    fn_span: &FunctionSpan,
    short_sym: &str,
    bindings: &[TestProofBinding],
) -> Option<String> {
    for b in bindings {
        if normalize_rel_path(&b.source_file) == norm_src {
            let b_sym = b
                .symbol_id
                .strip_prefix("FUNC:")
                .or_else(|| b.symbol_id.strip_prefix("CLASS:"))
                .unwrap_or(&b.symbol_id);
            let b_short = b_sym.split('.').next_back().unwrap_or(b_sym);
            if b_sym == fn_span.name || b_short == short_sym {
                let tf = normalize_rel_path(&b.test_file);
                if repo_path.join(&tf).is_file() {
                    return Some(tf);
                }
            }
        }
    }
    None
}

fn discover_from_changed_tests(
    repo_path: &Path,
    lang: &str,
    short_sym: &str,
    src_stem: &str,
    diff: &PrDiffSummary,
    is_non_core4_protocol: bool,
    is_proto_test: &dyn Fn(&str) -> bool,
) -> Option<String> {
    for tf in &diff.changed_test_files {
        let abs = repo_path.join(tf);
        if let Some(content) = read_bounded_source_file(&abs)
            && file_mentions_symbol_or_stem(&content, short_sym, src_stem)
        {
            return Some(tf.clone());
        }
    }
    if !is_non_core4_protocol {
        return None;
    }
    let src_stem_lower = src_stem.to_ascii_lowercase();
    let mut proto_diff_stem = Vec::new();
    let mut proto_diff_ref = Vec::new();
    for e in &diff.files {
        if e.is_binary || e.status == "D" {
            continue;
        }
        let rel = normalize_rel_path(&e.path);
        if !is_proto_test(&rel) || !repo_path.join(&rel).is_file() {
            continue;
        }
        let ext = Path::new(&rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !ext.eq_ignore_ascii_case(lang) {
            continue;
        }
        let fname_lower = rel.rsplit('/').next().unwrap_or(&rel).to_ascii_lowercase();
        let stem_only = fname_lower
            .rsplit_once('.')
            .map(|(s, _)| s)
            .unwrap_or(&fname_lower);
        if !src_stem_lower.is_empty()
            && (stem_only == format!("{}test", src_stem_lower)
                || stem_only == format!("{}tests", src_stem_lower)
                || stem_only == format!("test{}", src_stem_lower)
                || stem_only == format!("test_{}", src_stem_lower)
                || stem_only == format!("{}_test", src_stem_lower)
                || stem_only == format!("{}.test", src_stem_lower)
                || stem_only == format!("{}.spec", src_stem_lower))
        {
            proto_diff_stem.push(rel);
        } else if let Some(content) = read_bounded_source_file(&repo_path.join(&rel))
            && file_mentions_symbol_or_stem(&content, short_sym, src_stem)
        {
            proto_diff_ref.push(rel);
        }
    }
    proto_diff_stem.sort();
    if let Some(m) = proto_diff_stem.first() {
        return Some(m.clone());
    }
    proto_diff_ref.sort();
    proto_diff_ref.first().cloned()
}

fn discover_colocated_lang_test(
    repo_path: &Path,
    norm_src: &str,
    src_dir: &str,
    src_stem: &str,
    short_sym: &str,
    lang: &str,
) -> Option<String> {
    if lang == "rust"
        && let Some(src_content) = read_bounded_source_file(&repo_path.join(norm_src))
        && !extract_rust_inline_test_cases(&src_content, norm_src).is_empty()
    {
        return Some(norm_src.to_string());
    }

    if lang == "go" {
        let pkg_dir = if src_dir.is_empty() {
            repo_path.to_path_buf()
        } else {
            repo_path.join(src_dir)
        };
        if let Ok(entries) = fs::read_dir(&pkg_dir) {
            let mut go_tests: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_str()?;
                    if p.is_file() && name.ends_with("_test.go") {
                        let rel = if src_dir.is_empty() {
                            name.to_string()
                        } else {
                            format!("{}/{}", src_dir, name)
                        };
                        Some(normalize_rel_path(&rel))
                    } else {
                        None
                    }
                })
                .collect();
            go_tests.sort();
            let exact_name = format!("{}_test.go", src_stem);
            if let Some(exact) = go_tests.iter().find(|t| t.ends_with(&exact_name)) {
                return Some(exact.clone());
            }
            for gt in &go_tests {
                if let Some(content) = read_bounded_source_file(&repo_path.join(gt))
                    && contains_word_ci(&content, short_sym)
                {
                    return Some(gt.clone());
                }
            }
            if let Some(first) = go_tests.first() {
                return Some(first.clone());
            }
        }
    }

    if matches!(lang, "typescript" | "javascript") {
        let exts = ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];
        for ext in exts {
            for kind in ["test", "spec"] {
                let rel1 = if src_dir.is_empty() {
                    format!("{}.{}.{}", src_stem, kind, ext)
                } else {
                    format!("{}/{}.{}.{}", src_dir, src_stem, kind, ext)
                };
                if repo_path.join(&rel1).is_file() {
                    return Some(normalize_rel_path(&rel1));
                }
                let rel2 = if src_dir.is_empty() {
                    format!("__tests__/{}.{}.{}", src_stem, kind, ext)
                } else {
                    format!("{}/__tests__/{}.{}.{}", src_dir, src_stem, kind, ext)
                };
                if repo_path.join(&rel2).is_file() {
                    return Some(normalize_rel_path(&rel2));
                }
            }
        }
    }
    None
}

fn discover_from_repo_scan(
    repo_path: &Path,
    lang: &str,
    short_sym: &str,
    src_stem: &str,
    is_non_core4_protocol: bool,
    is_proto_test: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut stem_matches = Vec::new();
    let mut ref_matches = Vec::new();
    let src_stem_lower = src_stem.to_ascii_lowercase();

    for entry in walk_repo_files(repo_path, Some(8), false) {
        let rel = normalize_rel_path(
            &entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy(),
        );
        let is_cand_test = if is_non_core4_protocol {
            is_proto_test(&rel)
        } else {
            is_discoverable_test_file(&rel)
        };
        if !is_cand_test {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let lang_compatible = if is_non_core4_protocol {
            ext.eq_ignore_ascii_case(lang)
        } else {
            let test_lang = detect_language_for_ext(ext).unwrap_or("");
            test_lang == lang
                || (matches!(lang, "typescript" | "javascript")
                    && matches!(test_lang, "typescript" | "javascript"))
        };
        if !lang_compatible {
            continue;
        }
        let fname_lower = rel.rsplit('/').next().unwrap_or(&rel).to_ascii_lowercase();
        let stem_only = fname_lower
            .rsplit_once('.')
            .map(|(s, _)| s)
            .unwrap_or(&fname_lower);
        let matches_stem = !src_stem_lower.is_empty()
            && (fname_lower.starts_with(&format!("test_{}.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}_test.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}.test.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}.spec.", src_stem_lower))
                || (is_non_core4_protocol
                    && (stem_only == format!("{}test", src_stem_lower)
                        || stem_only == format!("{}tests", src_stem_lower)
                        || stem_only == format!("test{}", src_stem_lower))));
        if matches_stem {
            stem_matches.push(rel);
            continue;
        }
        if let Some(content) = read_bounded_source_file(entry.path())
            && !short_sym.is_empty()
            && contains_word_ci(&content, short_sym)
            && (src_stem_lower.is_empty() || contains_word_ci(&content, &src_stem_lower))
        {
            ref_matches.push(rel);
        }
    }

    stem_matches.sort();
    if let Some(m) = stem_matches.first() {
        return Some(m.clone());
    }
    ref_matches.sort();
    ref_matches.first().cloned()
}

/// Auto-discovers the best matching test file for `(src_rel, fn_span)` in strict priority order:
/// 1. `docs/specs/test_graph.json` bindings
/// 2. PR `changed_test_files` importing/mentioning target
/// 3. Language-native co-located / inline / package / bounded repo scan
/// 4. Same-language PR changed test file fallback
pub(super) fn discover_test_file_for_target(
    repo_path: &Path,
    src_rel: &str,
    lang: &str,
    fn_span: &FunctionSpan,
    bindings: &[TestProofBinding],
    diff: &PrDiffSummary,
    is_proto_test: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let norm_src = normalize_rel_path(src_rel);
    let short_sym = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
    let src_stem = Path::new(&norm_src)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let src_dir = Path::new(&norm_src)
        .parent()
        .map(|p| normalize_rel_path(&p.to_string_lossy()))
        .unwrap_or_default();
    let is_non_core4_protocol =
        !matches!(lang, "python" | "typescript" | "javascript" | "rust" | "go");

    if let Some(tf) = discover_from_test_graph(repo_path, &norm_src, fn_span, short_sym, bindings) {
        return Some(tf);
    }
    if let Some(tf) = discover_from_changed_tests(
        repo_path,
        lang,
        short_sym,
        src_stem,
        diff,
        is_non_core4_protocol,
        is_proto_test,
    ) {
        return Some(tf);
    }
    if let Some(tf) =
        discover_colocated_lang_test(repo_path, &norm_src, &src_dir, src_stem, short_sym, lang)
    {
        return Some(tf);
    }
    if let Some(tf) = discover_from_repo_scan(
        repo_path,
        lang,
        short_sym,
        src_stem,
        is_non_core4_protocol,
        is_proto_test,
    ) {
        return Some(tf);
    }

    let same_lang_changed_tests: Vec<String> = diff
        .changed_test_files
        .iter()
        .filter(|tf| {
            let norm = normalize_rel_path(tf);
            if !is_discoverable_test_file(&norm) || !repo_path.join(&norm).is_file() {
                return false;
            }
            let ext = Path::new(&norm)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let tlang = detect_language_for_ext(ext).unwrap_or("");
            tlang == lang
                || (matches!(lang, "typescript" | "javascript")
                    && matches!(tlang, "typescript" | "javascript"))
        })
        .cloned()
        .collect();
    if !same_lang_changed_tests.is_empty() {
        let pkg_token = src_dir
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !pkg_token.is_empty()
            && !matches!(pkg_token.as_str(), "src" | "lib" | "pkg" | "core" | "internal")
        {
            for tf in &same_lang_changed_tests {
                if let Some(content) = read_bounded_source_file(&repo_path.join(tf))
                    && contains_word_ci(&content, &pkg_token)
                {
                    return Some(normalize_rel_path(tf));
                }
            }
        }
        if same_lang_changed_tests.len() == 1 {
            return Some(normalize_rel_path(&same_lang_changed_tests[0]));
        }
    }
    None
}
