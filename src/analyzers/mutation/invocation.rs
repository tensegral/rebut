//! Static target invocation checks, assertion detection (Core-4 Tree-sitter + non-Core-4
//! comment/string-masked polyglot scan), and 6-hop transitive caller discovery (`<= 6/6` fan-out).

use super::ast_util::mask_c_style_comments_and_strings;
use crate::analyzers::ast_index::{
    is_brace_language_source, is_declaration_file, is_test_file_path, parse_source_content,
    read_bounded_source_file, strip_python_string_prefix,
};
use crate::analyzers::test_integrity::{body_contains_assertions, extract_verified_test_functions};
use crate::analyzers::ts_parser::mask_comments_and_strings_via_ast;
use crate::foundation::fs_util::walk_repo_files;
use crate::foundation::ts_lang::{detect_language_for_ext, infer_brace_ts_language_from_source};
use rayon::prelude::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Checks whether a test file actually invokes or references `short_sym` in executable test code
/// (ignoring comments, docstrings, multi-line imports, and `def test_` / `fn test_` headers).
pub(crate) fn is_target_invoked_in_test(test_content: &str, short_sym: &str) -> bool {
    let trimmed_sym = short_sym.trim();
    if trimmed_sym.is_empty() {
        return false;
    }
    let escaped = regex::escape(trimmed_sym);
    let Ok(sym_re) = Regex::new(&format!(r"\b{}\b", escaped)) else {
        return false;
    };
    let is_brace = is_brace_language_source(test_content);
    let inferred_lang = infer_brace_ts_language_from_source(test_content);
    let masked_content = mask_comments_and_strings_via_ast(test_content, "", inferred_lang);
    let mut in_multiline_import = false;
    let mut import_paren_depth: i32 = 0;

    for (line, code_only) in test_content.lines().zip(masked_content.lines()) {
        let code_trim = code_only.trim();
        let trimmed = line.trim();
        let stripped_prefix = strip_python_string_prefix(trimmed);

        if code_trim.is_empty()
            || (!is_brace && trimmed.starts_with('#'))
            || (is_brace && trimmed.starts_with("//"))
            || trimmed.starts_with("def test_")
            || trimmed.starts_with("async def test_")
            || trimmed.starts_with("fn test_")
            || trimmed.starts_with("pub fn test_")
            || trimmed.starts_with("async fn test_")
            || (!is_brace
                && (stripped_prefix.starts_with("\"\"\"") || stripped_prefix.starts_with("'''")))
        {
            continue;
        }

        if in_multiline_import {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth <= 0 && !code_trim.ends_with('\\') {
                in_multiline_import = false;
            }
            continue;
        }

        if code_trim.starts_with("import ")
            || code_trim.starts_with("from ")
            || (is_brace && code_trim.starts_with("use "))
        {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth > 0 || code_trim.ends_with('\\') {
                in_multiline_import = true;
            }
            continue;
        }

        if code_trim.contains("if False")
            || code_trim.contains("if false")
            || code_trim.contains("if (false)")
            || code_trim.contains("if 0:")
        {
            continue;
        }

        if sym_re.is_match(code_trim) {
            return true;
        }
    }
    false
}

/// Checks whether a test file contains real assertion statements.
/// For Core-4 extensions uses Tree-sitter test-function extraction; for non-Core-4 Open JSON
/// Runner Protocol test files (`.java`, `.cs`, `.cpp`, etc.) masks C-style comments & strings
/// first so commented-out assertions never spoof detection.
pub fn test_content_has_assertions(test_content: &str, rel_test_file: &str) -> bool {
    let ext = Path::new(rel_test_file)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if detect_language_for_ext(ext).is_some() {
        let extracted = extract_verified_test_functions(test_content, rel_test_file);
        if extracted.is_empty() {
            body_contains_assertions(test_content)
        } else {
            extracted.iter().any(|f| f.has_assertions)
        }
    } else {
        let masked = mask_c_style_comments_and_strings(test_content);
        body_contains_assertions(&masked)
            || masked.contains("assertEquals")
            || masked.contains("assertNotEquals")
            || masked.contains("assertTrue")
            || masked.contains("assertFalse")
            || masked.contains("assertThrows")
            || masked.contains("assertThat")
            || masked.contains("Assert.")
            || masked.contains("EXPECT_")
            || masked.contains("ASSERT_")
            || masked.contains("REQUIRE(")
            || masked.contains("CHECK(")
            || masked.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("assert ") || t.starts_with("assert(")
            })
    }
}

struct QualifiedGraphNode {
    rel_path: String,
    dir_rel: String,
    parent_dir: String,
    file_stem: String,
    language: String,
    is_class: bool,
    node_id: String,
    name: String,
    short_name: String,
    class_prefix: Option<String>,
    imports_text: String,
    calls: Vec<String>,
    uses: Vec<String>,
}

fn collect_qualified_graph_nodes(repo_path: &Path) -> Vec<QualifiedGraphNode> {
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
            if !is_declaration_file(&rel) && !is_test_file_path(&rel) {
                source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
            }
        }
    }
    source_files.sort_by(|a, b| a.1.cmp(&b.1));

    let summaries: Vec<_> = source_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let content = read_bounded_source_file(abs_p)?;
            Some(parse_source_content(&content, rel_p, lang))
        })
        .collect();

    let mut nodes: Vec<QualifiedGraphNode> = Vec::new();
    for summary in &summaries {
        let p = Path::new(&summary.rel_path);
        let dir_rel = p
            .parent()
            .and_then(|d| d.to_str())
            .unwrap_or("")
            .replace('\\', "/");
        let parent_dir = p
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let file_stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let imports_text = summary.imports.join("\n");

        for cls in &summary.classes {
            nodes.push(QualifiedGraphNode {
                rel_path: summary.rel_path.clone(),
                dir_rel: dir_rel.clone(),
                parent_dir: parent_dir.clone(),
                file_stem: file_stem.clone(),
                language: summary.language.clone(),
                is_class: true,
                node_id: format!("CLASS:{}", cls),
                name: cls.clone(),
                short_name: cls.clone(),
                class_prefix: Some(cls.clone()),
                imports_text: imports_text.clone(),
                calls: Vec::new(),
                uses: Vec::new(),
            });
        }
        for fn_span in &summary.functions {
            let (cls_opt, short) = if let Some((cls, meth)) = fn_span.name.rsplit_once('.') {
                (
                    Some(cls.split('.').next_back().unwrap_or(cls).to_string()),
                    meth.to_string(),
                )
            } else {
                (None, fn_span.name.clone())
            };
            nodes.push(QualifiedGraphNode {
                rel_path: summary.rel_path.clone(),
                dir_rel: dir_rel.clone(),
                parent_dir: parent_dir.clone(),
                file_stem: file_stem.clone(),
                language: summary.language.clone(),
                is_class: false,
                node_id: fn_span.function_id.clone(),
                name: fn_span.name.clone(),
                short_name: short,
                class_prefix: cls_opt,
                imports_text: imports_text.clone(),
                calls: fn_span.calls.clone(),
                uses: fn_span.uses.clone(),
            });
        }
    }
    nodes
}

struct GraphLookup<'a> {
    short_files: HashMap<&'a str, HashSet<&'a str>>,
    short_classes: HashMap<&'a str, HashSet<Option<&'a str>>>,
    file_defined_shorts: HashMap<&'a str, HashSet<&'a str>>,
    file_short_classes: HashMap<(&'a str, &'a str), HashSet<Option<&'a str>>>,
}

impl<'a> GraphLookup<'a> {
    fn build(nodes: &'a [QualifiedGraphNode]) -> Self {
        let mut short_files: HashMap<&'a str, HashSet<&'a str>> = HashMap::new();
        let mut short_classes: HashMap<&'a str, HashSet<Option<&'a str>>> = HashMap::new();
        let mut file_defined_shorts: HashMap<&'a str, HashSet<&'a str>> = HashMap::new();
        let mut file_short_classes: HashMap<(&'a str, &'a str), HashSet<Option<&'a str>>> =
            HashMap::new();

        for n in nodes {
            if n.is_class {
                continue;
            }
            short_files
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.rel_path.as_str());
            short_classes
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.class_prefix.as_deref());
            file_defined_shorts
                .entry(n.rel_path.as_str())
                .or_default()
                .insert(n.short_name.as_str());
            file_short_classes
                .entry((n.rel_path.as_str(), n.short_name.as_str()))
                .or_default()
                .insert(n.class_prefix.as_deref());
        }
        Self {
            short_files,
            short_classes,
            file_defined_shorts,
            file_short_classes,
        }
    }
}

fn caller_matches_callee(
    caller: &QualifiedGraphNode,
    callee: &QualifiedGraphNode,
    lookup: &GraphLookup<'_>,
) -> bool {
    let dot_callee = format!(".{}", callee.short_name);
    let raw_calls_callee = caller.calls.iter().any(|c| {
        c == &callee.name || c == &callee.short_name || c.ends_with(&dot_callee)
    }) || (callee.is_class
        && caller
            .uses
            .iter()
            .any(|u| u == &callee.name || u == &callee.short_name));
    if !raw_calls_callee {
        return false;
    }

    if caller.rel_path == callee.rel_path {
        if let Some(ref callee_cls) = callee.class_prefix {
            let same_file_cls_count = lookup
                .file_short_classes
                .get(&(callee.rel_path.as_str(), callee.short_name.as_str()))
                .map_or(1, HashSet::len);
            if same_file_cls_count > 1
                && caller.class_prefix.as_deref() != Some(callee_cls.as_str())
                && !caller.calls.iter().any(|c| c == &callee.name)
                && !caller.uses.iter().any(|u| u == callee_cls)
            {
                return false;
            }
        }
        return true;
    }

    let qualified_mod_call = format!("{}.{}", callee.file_stem, callee.short_name);
    let mentions_callee_origin = caller.calls.iter().any(|c| {
        c == &qualified_mod_call || (callee.name.contains('.') && c == &callee.name)
    }) || (!callee.file_stem.is_empty()
        && caller.imports_text.contains(&callee.file_stem))
        || (!callee.parent_dir.is_empty()
            && !matches!(
                callee.parent_dir.as_str(),
                "src" | "lib" | "app" | "pkg" | "cmd" | "internal"
            )
            && caller.imports_text.contains(&callee.parent_dir))
        || callee
            .class_prefix
            .as_ref()
            .is_some_and(|cls| {
                caller.imports_text.contains(cls.as_str()) || caller.uses.contains(cls)
            });

    let caller_shadows_short = lookup
        .file_defined_shorts
        .get(caller.rel_path.as_str())
        .is_some_and(|s| s.contains(callee.short_name.as_str()));
    if caller_shadows_short && !mentions_callee_origin {
        return false;
    }
    let callee_file_count = lookup
        .short_files
        .get(callee.short_name.as_str())
        .map_or(1, HashSet::len);
    if callee_file_count > 1 && !mentions_callee_origin {
        let same_pkg_no_import =
            caller.dir_rel == callee.dir_rel && caller.language.as_str() == "go";
        if !same_pkg_no_import {
            return false;
        }
    }
    true
}

fn is_caller_invoked_with_disambiguation(
    caller: &QualifiedGraphNode,
    lookup: &GraphLookup<'_>,
    test_content: &str,
    test_no_comments: &str,
    test_dir: &str,
) -> bool {
    let mut invoked = is_target_invoked_in_test(test_content, &caller.short_name);
    if !invoked
        && caller.short_name.starts_with("__")
        && caller.short_name.ends_with("__")
        && let Some(ref cls_short) = caller.class_prefix
    {
        invoked = is_target_invoked_in_test(test_content, cls_short);
    }
    if !invoked {
        return false;
    }

    let distinct_cls_count = lookup
        .short_classes
        .get(caller.short_name.as_str())
        .map_or(1, HashSet::len);
    if distinct_cls_count > 1
        && let Some(ref cls_short) = caller.class_prefix
        && !is_target_invoked_in_test(test_content, cls_short)
    {
        return false;
    }

    let distinct_file_count = lookup
        .short_files
        .get(caller.short_name.as_str())
        .map_or(1, HashSet::len);
    if distinct_file_count > 1 {
        let same_pkg_test = !test_dir.is_empty() && test_dir == caller.dir_rel;
        let test_mentions_origin = same_pkg_test
            || (!caller.file_stem.is_empty() && test_no_comments.contains(&caller.file_stem))
            || (!caller.parent_dir.is_empty()
                && !matches!(caller.parent_dir.as_str(), "src" | "lib" | "app")
                && test_no_comments.contains(&caller.parent_dir))
            || caller
                .class_prefix
                .as_ref()
                .is_some_and(|cls| is_target_invoked_in_test(test_content, cls));
        if !test_mentions_origin {
            return false;
        }
    }
    true
}

/// Searches file-qualified reverse `calls` / `instantiates` edges up to `max_hops` (`1..=6`)
/// to check whether `test_content` invokes an ancestor caller leading to `target_id`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn find_transitive_caller_invoked_in_test(
    repo_path: &Path,
    resolved_source: &str,
    safe_test_rel: &str,
    target_id: &str,
    after_file: &str,
    short_sym: &str,
    test_content: &str,
    max_hops: usize,
) -> Option<(String, usize)> {
    let nodes = collect_qualified_graph_nodes(repo_path);
    if nodes.is_empty() {
        return None;
    }
    let lookup = GraphLookup::build(&nodes);

    let dot_suffix = format!(".{}", short_sym);
    let dot_after = format!(".{}", after_file);
    let after_has_dot = after_file.contains('.');
    let full_func_id = format!("FUNC:{}", after_file);
    let full_class_id = format!("CLASS:{}", after_file);
    let trimmed_tid = target_id.trim();

    let mut visited: HashSet<usize> = HashSet::new();
    let mut frontier: Vec<usize> = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        if !resolved_source.is_empty() && node.rel_path != resolved_source {
            continue;
        }
        let matches_target = node.node_id == trimmed_tid
            || node.node_id == full_func_id
            || node.node_id == full_class_id
            || node.name == after_file
            || (after_has_dot && node.name.ends_with(&dot_after))
            || (!after_has_dot
                && (node.short_name == short_sym || node.name.ends_with(&dot_suffix)));
        if matches_target && visited.insert(idx) {
            frontier.push(idx);
        }
    }
    if frontier.is_empty() {
        return None;
    }

    let test_dir = Path::new(safe_test_rel)
        .parent()
        .and_then(|d| d.to_str())
        .unwrap_or("")
        .replace('\\', "/");
    let test_no_comments: String = test_content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with('#') && !t.starts_with("//")
        })
        .collect::<Vec<_>>()
        .join("\n");

    for hop in 1..=max_hops {
        let mut next_frontier = Vec::new();
        for &callee_idx in &frontier {
            let callee = &nodes[callee_idx];
            for (caller_idx, caller) in nodes.iter().enumerate() {
                if caller.is_class || visited.contains(&caller_idx) {
                    continue;
                }
                if !caller_matches_callee(caller, callee, &lookup) {
                    continue;
                }
                if is_caller_invoked_with_disambiguation(
                    caller,
                    &lookup,
                    test_content,
                    &test_no_comments,
                    &test_dir,
                ) {
                    return Some((caller.node_id.clone(), hop));
                }
                visited.insert(caller_idx);
                next_frontier.push(caller_idx);
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }
    None
}
